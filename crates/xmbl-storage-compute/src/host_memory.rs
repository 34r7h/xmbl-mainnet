//! Memory a host can give a new workload now — port of `packages/storage-compute/src/host-memory.js`.
//!
//! The kernel's "free" count is the wrong number on both platforms a slot host runs: macOS holds reclaimable memory
//! as inactive / purgeable / speculative pages (an 18 GB Mac read 80 MB free with 5.7 GB reclaimable), and inside a
//! Linux container the box's memory is not the container's. [`read_available_mem_bytes`] reads what the kernel would
//! hand over without swapping:
//! * macOS: `(free + inactive + purgeable + speculative) × page size`, from `vm_stat`;
//! * Linux: `MemAvailable` from `/proc/meminfo`, capped by the cgroup v2 headroom (`memory.max − memory.current`);
//! * otherwise, or when a read fails: `None` (JS falls back to `os.freemem()`, which std Rust has no call for).
use std::process::Command;
use std::time::{Duration, Instant};

/// `<name>: <n> kB` from meminfo text, in kB.
fn meminfo_kb(text: &str, name: &str) -> Option<u64> {
    let prefix = format!("{name}:");
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(prefix.as_str())?;
        let t = rest.trim_start_matches([' ', '\t']);
        if t.len() == rest.len() {
            return None;
        }
        let d: String = t.chars().take_while(char::is_ascii_digit).collect();
        if d.is_empty()
            || !t[d.len()..]
                .trim_start_matches([' ', '\t'])
                .starts_with("kB")
        {
            return None;
        }
        d.parse::<u64>().ok()
    })
}

/// Bytes `vm_stat` output says are available: free + inactive + purgeable + speculative pages × the page size
/// it states (4096 if it states none). A count that is missing counts 0.
pub fn parse_vm_stat(text: &str) -> u64 {
    let page = text
        .find("page size of ")
        .and_then(|i| {
            let rest = &text[i + 13..];
            let d: String = rest.chars().take_while(char::is_ascii_digit).collect();
            rest[d.len()..]
                .starts_with(" bytes")
                .then(|| d.parse::<u64>().ok())
                .flatten()
        })
        .filter(|&p| p > 0)
        .unwrap_or(4096);
    let pages = |name: &str| pages_of(text, name);
    (pages("free") + pages("inactive") + pages("purgeable") + pages("speculative")) * page
}

fn pages_of(text: &str, name: &str) -> u64 {
    // /^Pages <name>:\s+(\d+)/m
    let prefix = format!("Pages {name}:");
    text.lines()
        .find_map(|l| {
            let rest = l.strip_prefix(&prefix)?;
            let t = rest.trim_start_matches([' ', '\t']);
            if t.len() == rest.len() {
                return None; // \s+ needs at least one
            }
            let d: String = t.chars().take_while(char::is_ascii_digit).collect();
            d.parse().ok()
        })
        .unwrap_or(0)
}

/// `MemAvailable` from `/proc/meminfo` text, in bytes; `None` when the line is absent.
pub fn parse_mem_available(text: &str) -> Option<u64> {
    // /^MemAvailable:\s+(\d+)\s*kB/m
    meminfo_kb(text, "MemAvailable").map(|kb| kb * 1024)
}

/// cgroup v2 headroom: `memory.max − memory.current` (0 at the floor), `None` without a limit or a cgroup.
pub fn cgroup_headroom() -> Option<u64> {
    let max = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
    let max = max.trim();
    if max == "max" {
        return None;
    }
    let max: u64 = max.parse().ok()?;
    let cur: u64 = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(max.saturating_sub(cur))
}

/// Available memory on this host (see the module docs); `None` where it cannot be read.
pub fn read_available_mem_bytes() -> Option<u64> {
    if cfg!(target_os = "macos") {
        let out = Command::new("/usr/bin/vm_stat").output().ok()?;
        let v = parse_vm_stat(&String::from_utf8_lossy(&out.stdout));
        (v > 0).then_some(v)
    } else if cfg!(target_os = "linux") {
        let avail = parse_mem_available(&std::fs::read_to_string("/proc/meminfo").ok()?)?;
        Some(cgroup_headroom().map_or(avail, |cg| avail.min(cg)))
    } else {
        None
    }
}

/// Total memory, capped by the cgroup v2 limit when there is one (JS: `os.totalmem()` capped by
/// `os.constrainedMemory()`). `None` where it cannot be read.
pub fn total_mem_bytes() -> Option<u64> {
    let total = if cfg!(target_os = "macos") {
        let out = Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .ok()?
    } else if cfg!(target_os = "linux") {
        let t = std::fs::read_to_string("/proc/meminfo").ok()?;
        meminfo_kb(&t, "MemTotal")? * 1024
    } else {
        return None;
    };
    let cg = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    Some(match cg {
        Some(c) if c > 0 && c < total => c,
        _ => total,
    })
}

/// What a compute-slot host offers, as `ComputeSlots` reads it. Tests inject a scripted one.
pub trait HostProbe {
    fn totalmem(&mut self) -> f64;
    fn freemem(&mut self) -> f64;
    fn cpus(&mut self) -> f64;
}

/// The live host: available memory cached for `cache` (default 1 s) so a capacity check per request does not fork
/// `vm_stat` per request; CPUs from `std::thread::available_parallelism`.
pub struct LiveHost {
    cache: Duration,
    at: Option<Instant>,
    free: f64,
}

impl LiveHost {
    pub fn new(cache: Duration) -> Self {
        LiveHost {
            cache,
            at: None,
            free: 0.0,
        }
    }
}

impl Default for LiveHost {
    fn default() -> Self {
        LiveHost::new(Duration::from_millis(1000))
    }
}

impl HostProbe for LiveHost {
    fn totalmem(&mut self) -> f64 {
        total_mem_bytes().unwrap_or(0) as f64
    }
    fn freemem(&mut self) -> f64 {
        if self.at.map_or(true, |t| t.elapsed() >= self.cache) {
            self.free = read_available_mem_bytes().unwrap_or(0) as f64;
            self.at = Some(Instant::now());
        }
        self.free
    }
    fn cpus(&mut self) -> f64 {
        std::thread::available_parallelism().map_or(1, |n| n.get()) as f64
    }
}
