//! Memory a host can give a new workload now — port of `packages/storage-compute/src/host-memory.js`.
//!
//! The kernel's "free" count is the wrong number on both platforms a slot host runs: macOS holds reclaimable memory
//! as inactive / purgeable / speculative pages (an 18 GB Mac read 80 MB free with 5.7 GB reclaimable), and inside a
//! Linux container the box's memory is not the container's. [`read_available_mem_bytes`] reads what the kernel would
//! hand over without swapping:
//! * macOS: `(free + inactive + purgeable + speculative) × page size`, from `vm_stat`;
//! * Linux: `MemAvailable` from `/proc/meminfo`, capped by the cgroup v2 headroom (`memory.max − memory.current`);
//! * otherwise, or when a read fails: `None` (JS falls back to `os.freemem()`, which std Rust has no call for).
//!
//! A host also says what a VM placed on it would get beyond memory and CPUs: the free and total bytes of the disk its
//! data lives on ([`disk_bytes`]) and whether this process can open `/dev/kvm` ([`kvm_usable`]). The JS node reports
//! neither.
use std::path::{Path, PathBuf};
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

/// The free bytes (what an unprivileged writer may still use) and total bytes of the filesystem holding `path`.
/// `None` when it cannot be read (no such path, or not a Unix host).
pub fn disk_bytes(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a NUL-terminated path and `st` a statvfs the call fills; nothing is kept past the call.
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        let unit = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        Some((
            (st.f_bavail as u64).saturating_mul(unit),
            (st.f_blocks as u64).saturating_mul(unit),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// True when this process can open `/dev/kvm` for reading and writing, so it could start a KVM-accelerated VM.
/// Always false off Linux.
pub fn kvm_usable() -> bool {
    cfg!(target_os = "linux")
        && std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
}

/// What a compute-slot host offers, as `ComputeSlots` reads it. Tests inject a scripted one. `disk` and `kvm` are
/// `None` for a host that does not say (the JS node, a scripted host), and a capacity report then leaves them out.
pub trait HostProbe {
    fn totalmem(&mut self) -> f64;
    fn freemem(&mut self) -> f64;
    fn cpus(&mut self) -> f64;
    /// Free and total bytes of the disk a workload's data would live on.
    fn disk(&mut self) -> Option<(u64, u64)> {
        None
    }
    /// Whether a workload could use KVM here.
    fn kvm(&mut self) -> Option<bool> {
        None
    }
}

/// The live host: available memory cached for `cache` (default 1 s) so a capacity check per request does not fork
/// `vm_stat` per request; CPUs from `std::thread::available_parallelism`.
pub struct LiveHost {
    cache: Duration,
    at: Option<Instant>,
    free: f64,
    disk_path: Option<PathBuf>,
    disk_at: Option<Instant>,
    disk: Option<(u64, u64)>,
}

impl LiveHost {
    pub fn new(cache: Duration) -> Self {
        LiveHost {
            cache,
            at: None,
            free: 0.0,
            disk_path: None,
            disk_at: None,
            disk: None,
        }
    }

    /// Report the disk holding `path` (a node's data dir), read at most once per cache period. Without it the host
    /// reports no disk.
    pub fn with_disk(mut self, path: impl Into<PathBuf>) -> Self {
        self.disk_path = Some(path.into());
        self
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
    fn disk(&mut self) -> Option<(u64, u64)> {
        let path = self.disk_path.as_ref()?;
        if self.disk_at.map_or(true, |t| t.elapsed() >= self.cache) {
            self.disk = disk_bytes(path);
            self.disk_at = Some(Instant::now());
        }
        self.disk
    }
    fn kvm(&mut self) -> Option<bool> {
        Some(kvm_usable())
    }
    fn cpus(&mut self) -> f64 {
        std::thread::available_parallelism().map_or(1, |n| n.get()) as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_host_reports_its_data_disk_and_kvm() {
        let dir = std::env::temp_dir();
        let (free, total) = disk_bytes(&dir).expect("statvfs of the temp dir");
        assert!(total > 0 && free <= total, "{free} {total}");
        assert_eq!(disk_bytes(Path::new("/no/such/xmbl/path")), None);
        let mut h = LiveHost::default().with_disk(&dir);
        assert_eq!(h.disk().map(|d| d.1), Some(total));
        assert_eq!(LiveHost::default().disk(), None);
        let kvm = h.kvm().unwrap();
        if !cfg!(target_os = "linux") {
            assert!(!kvm);
        }
        assert_eq!(kvm, kvm_usable());
    }
}
