//! Compute capacity as leasable slots — port of the `ComputeSlots` state machine in
//! `packages/storage-compute/src/compute-slots.js`, with the clock passed in (`now`, ms) and the lease-id source
//! injectable.
//!
//! A host declares a slot shape (memory and CPUs per slot) and a reserve it keeps for itself; slots are leased to
//! named peers for a bounded time. Every lease gets a fresh, strictly larger FENCING EPOCH; renew and release must
//! present it, and an expired lease is gone — a lessee that went quiet past its ttl can never act on slots since
//! leased to someone else. The host software that runs workloads drains [`ComputeSlots::take_events`] and starts or
//! stops its own work. [`ComputeSlots::serve`] answers one `/xmbl/compute/1.0.0` request as the JS server does; the
//! stream itself is `net::serve_compute` (feature `net`).
use crate::host_memory::{HostProbe, LiveHost};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const MB: f64 = 1024.0 * 1024.0;

/// The error codes the JS raises (`err.code`), plus the uncoded refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotErrorCode {
    NoCapacity,
    StaleEpoch,
    NotLessee,
    NoLease,
    /// lessee missing or not allowed, slots < 1: the JS throws these without a code.
    Refused,
}

impl SlotErrorCode {
    /// The JS `code` string, or `None` for an uncoded refusal.
    pub fn js(self) -> Option<&'static str> {
        match self {
            SlotErrorCode::NoCapacity => Some("NO_CAPACITY"),
            SlotErrorCode::StaleEpoch => Some("STALE_EPOCH"),
            SlotErrorCode::NotLessee => Some("NOT_LESSEE"),
            SlotErrorCode::NoLease => Some("NO_LEASE"),
            SlotErrorCode::Refused => None,
        }
    }
}

/// A refusal, worded as the JS words it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotError {
    pub code: SlotErrorCode,
    pub message: String,
}

impl std::fmt::Display for SlotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for SlotError {}

fn err(code: SlotErrorCode, message: String) -> SlotError {
    SlotError { code, message }
}

/// Slot shape and policy. Defaults are the JS defaults.
#[derive(Debug, Clone, PartialEq)]
pub struct SlotConfig {
    pub slot_mem_mb: f64,
    pub slot_cpus: f64,
    pub reserve_mem_mb: f64,
    pub reserve_cpus: f64,
    /// Hard ceiling on slots offered; `None` = no ceiling beyond memory and CPUs.
    pub max_slots: Option<f64>,
    /// Peer ids allowed to lease; `None` = any peer.
    pub lessees: Option<Vec<String>>,
    pub default_ttl_ms: f64,
    pub max_ttl_ms: f64,
    pub failure_domain: Option<String>,
}

impl Default for SlotConfig {
    fn default() -> Self {
        SlotConfig {
            slot_mem_mb: 2048.0,
            slot_cpus: 1.0,
            reserve_mem_mb: 1024.0,
            reserve_cpus: 0.0,
            max_slots: None,
            lessees: None,
            default_ttl_ms: 60000.0,
            max_ttl_ms: 600000.0,
            failure_domain: None,
        }
    }
}

/// A lease as the JS `_view` shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct LeaseView {
    pub lease_id: String,
    pub epoch: u64,
    pub lessee: String,
    pub slots: u64,
    pub slot_mem_mb: f64,
    pub slot_cpus: f64,
    pub expires_at: f64,
    pub meta: Value,
}

impl LeaseView {
    /// The JS object, as JSON.
    pub fn to_json(&self) -> Value {
        json!({ "leaseId": self.lease_id, "epoch": self.epoch, "lessee": self.lessee, "slots": self.slots,
            "slotMemMb": num(self.slot_mem_mb), "slotCpus": num(self.slot_cpus), "expiresAt": num(self.expires_at), "meta": self.meta })
    }
}

/// Live capacity, as the JS `capacity()` returns it, plus the host's disk and KVM when its [`HostProbe`] says
/// (`diskFreeBytes`, `diskTotalBytes`, `kvm`; left out when it does not, as from a JS node).
#[derive(Debug, Clone, PartialEq)]
pub struct Capacity {
    pub slot_mem_mb: f64,
    pub slot_cpus: f64,
    pub total_slots: u64,
    pub leased_slots: u64,
    pub free_slots: u64,
    pub host_free_mem_mb: f64,
    pub reserve_mem_mb: f64,
    pub failure_domain: Option<String>,
    pub leases: usize,
    /// Free and total bytes of the host's data disk.
    pub disk: Option<(u64, u64)>,
    pub kvm: Option<bool>,
}

impl Capacity {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "slotMemMb": num(self.slot_mem_mb), "slotCpus": num(self.slot_cpus), "totalSlots": self.total_slots,
            "leasedSlots": self.leased_slots, "freeSlots": self.free_slots, "hostFreeMemMb": num(self.host_free_mem_mb),
            "reserveMemMb": num(self.reserve_mem_mb), "failureDomain": self.failure_domain, "leases": self.leases });
        if let Some((free, total)) = self.disk {
            v["diskFreeBytes"] = json!(free);
            v["diskTotalBytes"] = json!(total);
        }
        if let Some(k) = self.kvm {
            v["kvm"] = json!(k);
        }
        v
    }
}

/// A JS number as JSON prints it: integral values as integers.
fn num(x: f64) -> Value {
    if x.fract() == 0.0 && x.abs() < 9.007_199_254_740_992e15 {
        json!(x as i64)
    } else {
        json!(x)
    }
}

/// What happened to a lease, in order: the JS `'lease' | 'renew' | 'release' | 'expire'` events.
#[derive(Debug, Clone, PartialEq)]
pub enum SlotEvent {
    Lease(LeaseView),
    Renew(LeaseView),
    Release(LeaseView),
    Expire(LeaseView),
}

impl SlotEvent {
    pub fn name(&self) -> &'static str {
        match self {
            SlotEvent::Lease(_) => "lease",
            SlotEvent::Renew(_) => "renew",
            SlotEvent::Release(_) => "release",
            SlotEvent::Expire(_) => "expire",
        }
    }
    pub fn view(&self) -> &LeaseView {
        match self {
            SlotEvent::Lease(v)
            | SlotEvent::Renew(v)
            | SlotEvent::Release(v)
            | SlotEvent::Expire(v) => v,
        }
    }
}

#[derive(Debug, Clone)]
struct Lease {
    lease_id: String,
    epoch: u64,
    lessee: String,
    slots: u64,
    expires_at: f64,
    meta: Value,
}

/// 12 random bytes as hex, from the OS (`/dev/urandom`), else from std's per-process random hasher keys.
pub fn random_lease_id() -> String {
    use std::io::Read;
    let mut b = [0u8; 12];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    if !ok {
        use std::hash::{BuildHasher, Hasher};
        for (i, chunk) in b.chunks_mut(8).enumerate() {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_usize(i);
            h.write_u128(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
            );
            chunk.copy_from_slice(&h.finish().to_le_bytes()[..chunk.len()]);
        }
    }
    hex::encode(b)
}

/// The slot ledger of one host.
pub struct ComputeSlots<H: HostProbe = LiveHost> {
    pub cfg: SlotConfig,
    host: H,
    leases: Vec<Lease>,
    epoch: u64,
    events: Vec<SlotEvent>,
    lessees: Option<BTreeSet<String>>,
    next_id: Box<dyn FnMut() -> String + Send>,
}

impl<H: HostProbe> ComputeSlots<H> {
    /// `now` seeds the epoch: epochs start at the wall clock in ms and only grow, so they keep increasing across a
    /// restart (leases do not survive one).
    pub fn new(cfg: SlotConfig, host: H, now: u64) -> Result<Self, SlotError> {
        if cfg.slot_mem_mb.is_nan()
            || cfg.slot_mem_mb <= 0.0
            || cfg.slot_cpus.is_nan()
            || cfg.slot_cpus <= 0.0
        {
            return Err(err(
                SlotErrorCode::Refused,
                "ComputeSlots: slotMemMb and slotCpus must be > 0".into(),
            ));
        }
        let lessees = cfg.lessees.as_ref().map(|l| l.iter().cloned().collect());
        Ok(ComputeSlots {
            cfg,
            host,
            leases: Vec::new(),
            epoch: now,
            events: Vec::new(),
            lessees,
            next_id: Box::new(random_lease_id),
        })
    }

    /// Replace the lease-id source (tests make ids deterministic).
    pub fn with_lease_ids(mut self, f: impl FnMut() -> String + Send + 'static) -> Self {
        self.next_id = Box::new(f);
        self
    }

    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Replace the lessee allowlist; `None` admits any peer.
    pub fn set_lessees(&mut self, list: Option<Vec<String>>) {
        self.lessees = list.as_ref().map(|l| l.iter().cloned().collect());
        self.cfg.lessees = list;
    }

    /// Whether `peer` may lease here.
    pub fn admits(&self, peer: &str) -> bool {
        self.lessees.as_ref().map_or(true, |s| s.contains(peer))
    }

    /// Events since the last call, in order.
    pub fn take_events(&mut self) -> Vec<SlotEvent> {
        std::mem::take(&mut self.events)
    }

    /// Slots this host can offer at all, from its total memory and CPUs less the reserve.
    pub fn total_slots(&mut self) -> u64 {
        let mem =
            ((self.host.totalmem() / MB - self.cfg.reserve_mem_mb) / self.cfg.slot_mem_mb).floor();
        let cpu = ((self.host.cpus() - self.cfg.reserve_cpus) / self.cfg.slot_cpus).floor();
        let cap = self.cfg.max_slots.unwrap_or(f64::INFINITY);
        mem.min(cpu).min(cap).max(0.0) as u64
    }

    pub fn leased_slots(&mut self, now: u64) -> u64 {
        self.sweep(now);
        self.leases.iter().map(|l| l.slots).sum()
    }

    /// free = min(total − leased, what the host's available memory less the reserve can hold now).
    pub fn capacity(&mut self, now: u64) -> Capacity {
        let total = self.total_slots();
        let leased = self.leased_slots(now);
        let free_mem_mb = self.host.freemem() / MB;
        let by_mem = ((free_mem_mb - self.cfg.reserve_mem_mb) / self.cfg.slot_mem_mb)
            .floor()
            .max(0.0);
        let free = (total as f64 - leased as f64).min(by_mem).max(0.0) as u64;
        Capacity {
            slot_mem_mb: self.cfg.slot_mem_mb,
            slot_cpus: self.cfg.slot_cpus,
            total_slots: total,
            leased_slots: leased,
            free_slots: free,
            host_free_mem_mb: free_mem_mb.floor(),
            reserve_mem_mb: self.cfg.reserve_mem_mb,
            failure_domain: self.cfg.failure_domain.clone(),
            leases: self.leases.len(),
            disk: self.host.disk(),
            kvm: self.host.kvm(),
        }
    }

    /// Refuse a peer the lessee allowlist does not admit, in the JS words.
    pub fn assert_lessee(&self, lessee: &str) -> Result<(), SlotError> {
        if self.admits(lessee) {
            Ok(())
        } else {
            Err(err(
                SlotErrorCode::Refused,
                format!("peer {lessee} is not an allowed lessee on this node"),
            ))
        }
    }

    /// JS `Math.max(1, Math.min(maxTtlMs, Number(ttlMs) || defaultTtlMs))`: absent, 0 or NaN is the default.
    fn ttl(&self, ttl_ms: Option<f64>) -> f64 {
        let t = match ttl_ms {
            Some(x) if x != 0.0 && !x.is_nan() => x,
            _ => self.cfg.default_ttl_ms,
        };
        t.min(self.cfg.max_ttl_ms).max(1.0)
    }

    fn view(&self, l: &Lease) -> LeaseView {
        LeaseView {
            lease_id: l.lease_id.clone(),
            epoch: l.epoch,
            lessee: l.lessee.clone(),
            slots: l.slots,
            slot_mem_mb: self.cfg.slot_mem_mb,
            slot_cpus: self.cfg.slot_cpus,
            expires_at: l.expires_at,
            meta: l.meta.clone(),
        }
    }

    /// Lease `slots` slots (floored; must be >= 1) to `lessee` for `ttl_ms` (clamped to `[1, max_ttl_ms]`).
    pub fn lease(
        &mut self,
        lessee: Option<&str>,
        slots: f64,
        ttl_ms: Option<f64>,
        meta: Value,
        now: u64,
    ) -> Result<LeaseView, SlotError> {
        let lessee = lessee
            .ok_or_else(|| err(SlotErrorCode::Refused, "lease: lessee is required".into()))?;
        self.assert_lessee(lessee)?;
        let n = slots.floor();
        if n.is_nan() || n < 1.0 {
            return Err(err(
                SlotErrorCode::Refused,
                "lease: slots must be >= 1".into(),
            ));
        }
        let cap = self.capacity(now);
        if n > cap.free_slots as f64 {
            return Err(err(
                SlotErrorCode::NoCapacity,
                format!("lease: {n} slots asked, {} free", cap.free_slots),
            ));
        }
        self.epoch = (self.epoch + 1).max(now);
        let l = Lease {
            lease_id: (self.next_id)(),
            epoch: self.epoch,
            lessee: lessee.to_string(),
            slots: n as u64,
            expires_at: now as f64 + self.ttl(ttl_ms),
            meta,
        };
        let v = self.view(&l);
        self.leases.push(l);
        self.events.push(SlotEvent::Lease(v.clone()));
        Ok(v)
    }

    fn held(
        &mut self,
        lease_id: &str,
        epoch: f64,
        lessee: Option<&str>,
        now: u64,
    ) -> Result<usize, SlotError> {
        self.sweep(now);
        let i = self
            .leases
            .iter()
            .position(|l| l.lease_id == lease_id)
            .ok_or_else(|| {
                err(
                    SlotErrorCode::NoLease,
                    format!("lease {lease_id} is unknown or expired"),
                )
            })?;
        let l = &self.leases[i];
        if epoch != l.epoch as f64 {
            return Err(err(
                SlotErrorCode::StaleEpoch,
                format!(
                    "lease {lease_id}: stale epoch {} (current {})",
                    fmt_num(epoch),
                    l.epoch
                ),
            ));
        }
        if lessee.is_some_and(|p| p != l.lessee) {
            return Err(err(
                SlotErrorCode::NotLessee,
                format!("lease {lease_id} belongs to another peer"),
            ));
        }
        Ok(i)
    }

    /// Extend a lease by `ttl_ms` from now. Needs its epoch (and, over the mesh, the same lessee).
    pub fn renew(
        &mut self,
        lease_id: &str,
        epoch: f64,
        lessee: Option<&str>,
        ttl_ms: Option<f64>,
        now: u64,
    ) -> Result<LeaseView, SlotError> {
        let i = self.held(lease_id, epoch, lessee, now)?;
        let t = self.ttl(ttl_ms);
        self.leases[i].expires_at = now as f64 + t;
        let v = self.view(&self.leases[i]);
        self.events.push(SlotEvent::Renew(v.clone()));
        Ok(v)
    }

    /// End a lease now. Needs its epoch (and, over the mesh, the same lessee). Returns `(lease_id, epoch)`.
    pub fn release(
        &mut self,
        lease_id: &str,
        epoch: f64,
        lessee: Option<&str>,
        now: u64,
    ) -> Result<(String, u64), SlotError> {
        let i = self.held(lease_id, epoch, lessee, now)?;
        let l = self.leases.remove(i);
        let v = self.view(&l);
        self.events.push(SlotEvent::Release(v));
        Ok((l.lease_id, l.epoch))
    }

    /// Answer one `/xmbl/compute/1.0.0` request from `peer`, as the JS `_serve` does: `cap`, `lease`, `renew`,
    /// `release`; a refusal is `{ ok: false, error, code? }` (no `code` when the JS throws none).
    pub fn serve(&mut self, peer: &str, req: &Value, now: u64) -> Value {
        let r = self.answer(peer, req, now);
        match r {
            Ok(Value::Object(mut o)) => {
                let mut out = serde_json::Map::new();
                out.insert("ok".into(), json!(true));
                out.append(&mut o);
                Value::Object(out)
            }
            Ok(v) => json!({ "ok": true, "value": v }),
            Err(e) => {
                let mut v = json!({ "ok": false, "error": e.message });
                if let Some(c) = e.code.js() {
                    v["code"] = json!(c);
                }
                v
            }
        }
    }

    fn answer(&mut self, peer: &str, req: &Value, now: u64) -> Result<Value, SlotError> {
        use crate::js;
        let op = js::string(req.get("op"));
        let lease_id = js::string(req.get("leaseId"));
        let epoch = js::number(req.get("epoch"));
        let ttl = Some(js::number(req.get("ttlMs")));
        Ok(match op.as_str() {
            "cap" => {
                let mut v = self.capacity(now).to_json();
                v["lessee"] = json!(self.admits(peer));
                v
            }
            "lease" => {
                let slots = match req.get("slots") {
                    None => 1.0,
                    v => js::number(v),
                };
                let meta = req.get("meta").cloned().unwrap_or(Value::Null);
                json!({ "lease": self.lease(Some(peer), slots, ttl, meta, now)?.to_json() })
            }
            "renew" => {
                self.assert_lessee(peer)?;
                json!({ "lease": self.renew(&lease_id, epoch, Some(peer), ttl, now)?.to_json() })
            }
            "release" => {
                self.assert_lessee(peer)?;
                let (_, epoch) = self.release(&lease_id, epoch, Some(peer), now)?;
                json!({ "released": true, "leaseId": req.get("leaseId"), "epoch": epoch })
            }
            other => return Err(err(SlotErrorCode::Refused, format!("unknown op {other}"))),
        })
    }

    /// Every live lease, oldest first.
    pub fn leases(&mut self, now: u64) -> Vec<LeaseView> {
        self.sweep(now);
        self.leases.iter().map(|l| self.view(l)).collect()
    }

    /// Drop every lease whose time is up (`expires_at <= now`), emitting `Expire` for each.
    pub fn sweep(&mut self, now: u64) {
        let now = now as f64;
        let mut i = 0;
        while i < self.leases.len() {
            if self.leases[i].expires_at <= now {
                let l = self.leases.remove(i);
                let v = self.view(&l);
                self.events.push(SlotEvent::Expire(v));
            } else {
                i += 1;
            }
        }
    }
}

/// JS `String(n)` for the numbers an epoch can be.
fn fmt_num(x: f64) -> String {
    if x.fract() == 0.0 && x.abs() < 1e21 {
        format!("{}", x as i128)
    } else {
        format!("{x}")
    }
}
