//! The compute role's job runner — port of `ComputeNode.runJob` (packages/storage-compute/src/compute-node.js) and
//! its `MarketPricing.calculateComputePrice` (pricing.js), over the wasmi sandbox in
//! [`xmbl_storage_compute::xcl::run_job`].
//!
//! A job is `{ jobId, wasmCode (base64 or bytes), functionName, args }`. It runs with no host imports, its memory
//! capped at `resource_caps.compute_mem_mb` and its time at `resource_caps.compute_cpu_ms` (the `ComputeNode`
//! `maxMemory` and `maxTime`): fuel bounds the run, and the wall clock kills it at `maxTime` as the worker's
//! timer does. A run that returns or is killed counts toward `computeJobsRun` and is priced; any other failure is
//! neither. The `compute_job` op wraps the whole run in the control socket's 5 s limit; a job heard on
//! `compute:job_request` is answered on `compute:job_response`.
use crate::contract_ops::base64_lenient;
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use xmbl_storage_compute::xcl::{run_job, JobError, JsVal};

const WASM_PAGE_BYTES: u64 = 65536;
/// The control socket's `SUBMIT_TIMEOUT_MS`.
const CONTROL_TIMEOUT_MS: u64 = 5000;
/// `ComputeNode`'s `requestTopic` and `responseTopic`.
pub const REQUEST_TOPIC: &str = "compute:job_request";
pub const RESPONSE_TOPIC: &str = "compute:job_response";
pub const COMPUTE_OFF: &str = "compute role not enabled (roles.compute)";

/// `MarketPricing.calculateComputePrice(durationMs, memoryMB)`.
pub fn compute_price(duration_ms: f64, memory_mb: f64) -> f64 {
    duration_ms / 1000.0 * 0.01 * (memory_mb / 64.0)
}

/// This thread's CPU time in ms (`process.threadCpuUsage`).
fn thread_cpu_ms() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) } != 0 {
        return 0.0;
    }
    ts.tv_sec as f64 * 1000.0 + ts.tv_nsec as f64 / 1e6
}

/// The compute role: its limits and `computeJobsRun`.
pub struct ComputeJobs {
    pub max_time_ms: u64,
    pub max_memory_bytes: u64,
    jobs_run: AtomicU64,
}

impl ComputeJobs {
    /// The limits from a normalized node config (`toCoreConfig`'s `compute.cpuMs` / `compute.memMb`).
    pub fn from_config(cfg: &Value) -> ComputeJobs {
        let caps = &cfg["resource_caps"];
        let pos = |v: &Value, d: f64| v.as_f64().filter(|x| *x > 0.0).unwrap_or(d);
        ComputeJobs {
            max_time_ms: pos(&caps["compute_cpu_ms"], 10000.0) as u64,
            max_memory_bytes: (pos(&caps["compute_mem_mb"], 512.0) * 1024.0 * 1024.0) as u64,
            jobs_run: AtomicU64::new(0),
        }
    }

    /// `computeJobsRun`.
    pub fn jobs_run(&self) -> u64 {
        self.jobs_run.load(Ordering::Relaxed)
    }

    /// `runJob(job)`: the reply `ComputeNode` gives, `jobId` first.
    pub fn run(&self, job: &Value) -> Value {
        let mut out = Map::new();
        if !job["jobId"].is_null() {
            out.insert("jobId".into(), job["jobId"].clone());
        }
        let fail = |mut out: Map<String, Value>, e: String| {
            out.insert("ok".into(), json!(false));
            out.insert("error".into(), json!(e));
            Value::Object(out)
        };
        let code: Option<Vec<u8>> = match &job["wasmCode"] {
            Value::String(s) if !s.is_empty() => Some(base64_lenient(s)),
            Value::Array(a) => Some(
                a.iter()
                    .map(|b| b.as_f64().unwrap_or(0.0) as i64 as u8)
                    .collect(),
            ),
            Value::Object(o) if o.get("type") == Some(&json!("Buffer")) => o["data"]
                .as_array()
                .map(|a| a.iter().map(|b| b.as_u64().unwrap_or(0) as u8).collect()),
            _ => None,
        };
        let name = job["functionName"].as_str().filter(|s| !s.is_empty());
        let (Some(code), Some(name)) = (code, name) else {
            return fail(out, "runJob requires wasmCode and functionName".into());
        };
        let args: Vec<JsVal> = job["args"]
            .as_array()
            .map(|a| a.iter().map(JsVal::from_json).collect())
            .unwrap_or_default();
        let (max_mem, max_time) = (self.max_memory_bytes, self.max_time_ms);
        let name = name.to_string();
        let (tx, rx) = mpsc::channel();
        let start = Instant::now();
        let spawned = std::thread::Builder::new()
            .name("xmbl-compute-job".into())
            .spawn(move || {
                let _ = tx.send(run_job(
                    &code,
                    &name,
                    &args,
                    max_mem,
                    max_time,
                    &thread_cpu_ms,
                ));
            });
        if let Err(e) = spawned {
            return fail(out, format!("WASM execution failed: {e}"));
        }
        let r = match rx.recv_timeout(Duration::from_millis(max_time)) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(JobError::Killed),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(JobError::Failed(
                "worker exited before result (code 1)".into(),
            )),
        };
        match r {
            Ok(run) => {
                self.jobs_run.fetch_add(1, Ordering::Relaxed);
                out.insert("ok".into(), json!(true));
                if let Some(v) = run.result.to_json() {
                    out.insert("result".into(), v);
                }
                let price =
                    compute_price(run.cpu_ms, run.peak_mem_bytes as f64 / (1024.0 * 1024.0));
                out.insert(
                    "metrics".into(),
                    json!({ "cpuMs": run.cpu_ms, "wallMs": run.wall_ms, "peakMemBytes": run.peak_mem_bytes,
                        "peakMemPages": run.peak_mem_bytes.div_ceil(WASM_PAGE_BYTES),
                        "heapUsedBytes": run.peak_mem_bytes, "killed": false }),
                );
                out.insert("price".into(), json!(price));
                Value::Object(out)
            }
            Err(JobError::Killed) => {
                self.jobs_run.fetch_add(1, Ordering::Relaxed);
                let wall = start.elapsed().as_secs_f64() * 1000.0;
                let price = compute_price(wall, max_mem as f64 / (1024.0 * 1024.0));
                out.insert("ok".into(), json!(false));
                out.insert("killed".into(), json!(true));
                out.insert("error".into(), json!("Execution time limit exceeded"));
                out.insert(
                    "metrics".into(),
                    json!({ "cpuMs": wall, "wallMs": wall, "peakMemBytes": max_mem,
                        "peakMemPages": max_mem.div_ceil(WASM_PAGE_BYTES), "heapUsedBytes": max_mem, "killed": true }),
                );
                out.insert("price".into(), json!(price));
                out.insert("billed".into(), json!(true));
                Value::Object(out)
            }
            Err(JobError::Failed(e)) => fail(out, e),
        }
    }

    /// The `compute_job` op: `runJob(req.job)` inside the control socket's 5 s limit (the run goes on, and is
    /// counted, when the limit answers first).
    pub fn op(self: &Arc<Self>, req: &Value) -> Value {
        if !req["job"].is_object() && !req["job"].is_array() {
            return json!({ "ok": false, "error": "compute_job requires a job object" });
        }
        let (me, job) = (self.clone(), req["job"].clone());
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("xmbl-compute-op".into())
            .spawn(move || {
                let _ = tx.send(me.run(&job));
            });
        if let Err(e) = spawned {
            return json!({ "ok": false, "error": e.to_string() });
        }
        rx.recv_timeout(Duration::from_millis(CONTROL_TIMEOUT_MS))
            .unwrap_or_else(|_| json!({ "ok": false, "error": "compute_job timed out" }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn price_matches_market_pricing() {
        // 1500 ms at 128 MB: 1.5 s * 0.01 * 2
        assert!((compute_price(1500.0, 128.0) - 0.03).abs() < 1e-12);
        assert_eq!(compute_price(0.0, 512.0), 0.0);
    }
}
