//! Host & network probing (`xmbl-node probe --json`) and automatic config generation
//! (`xmbl-node init --auto`).
//!
//! Neither `probe` nor `init` installs a service or persists background state — only an explicit
//! `xmbl-node service install` does.
use crate::daemon::{bootstrap_peers, PUBLISHED_SEEDS};
use crate::node_config::{normalize_config, validate_config};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use xmbl_networking::net::{parse_addr, Keypair, Multiaddr, NetNode, NodeOptions, Protocol};
use xmbl_storage_compute::host_memory::{
    disk_bytes, kvm_usable, read_available_mem_bytes, total_mem_bytes,
};

const MIN_FULL_RAM_MB: u64 = 1024;
const MIN_FULL_DISK_MB: u64 = 2048;
const MAX_CAP_DISK_MB: u64 = 512 * 1024;
const MAX_CAP_MEM_MB: u64 = 64 * 1024;
const LITE_CAP_DISK_MB: u64 = 64;
const LITE_CAP_MEM_MB: u64 = 64;
const DEFAULT_SLOT_MEM_MB: u64 = 512;
const DEFAULT_RESERVE_MEM_MB: u64 = 1024;
const MAX_AUTO_SLOTS: u64 = 32;
/// Minimum `rustc` version required to build the `--locked` workspace (`cargo build --locked`).
pub const MIN_RUSTC_VERSION: &str = "1.88.0";

/// Options for [`cmd_probe`].
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub data_dir: PathBuf,
    pub timeout_ms: u64,
    /// Optional explicit seed list; `None` reads `XMBL_BOOTSTRAP_PEERS` (falling back to [`PUBLISHED_SEEDS`]).
    pub seeds: Option<Vec<String>>,
    /// Skip mDNS LAN discovery window when true (also skipped automatically when `XMBL_MDNS=0`).
    pub skip_lan_probe: bool,
    /// Allow non-global/loopback IPs in AutoNAT dial-back (automatically enabled if all seeds are loopback).
    pub allow_loopback_autonat: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        ProbeOptions {
            data_dir: PathBuf::from("./xmbl-data"),
            timeout_ms: 5000,
            seeds: None,
            skip_lan_probe: false,
            allow_loopback_autonat: false,
        }
    }
}

/// Owner overrides for [`cmd_init`] — any `Some(...)` value beats the probe recommendation.
#[derive(Debug, Clone, Default)]
pub struct InitOverrides {
    /// Explicit comma-separated role names (e.g. `storage,relay`); sets listed roles true and others false.
    pub roles: Option<Vec<String>>,
    pub disk_mb: Option<u64>,
    pub mem_mb: Option<u64>,
    pub max_slots: Option<u64>,
    pub lite: bool,
}

/// Options for [`cmd_init`].
#[derive(Debug, Clone)]
pub struct InitOptions {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub identity_path: Option<PathBuf>,
    pub force: bool,
    pub overrides: InitOverrides,
    pub probe: ProbeOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolPresence {
    pub present: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolchainInfo {
    pub cargo: ToolPresence,
    pub rustc: ToolPresence,
    pub min_rustc: String,
    pub meets_min: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedReachability {
    pub addr: String,
    pub reachable: bool,
    pub peer_id: Option<String>,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkProbe {
    pub outbound: Vec<SeedReachability>,
    pub any_seed_reachable: bool,
    pub inbound_reachable: bool,
    /// `"public"`, `"private"`, or `"unknown"`.
    pub nat_status: String,
    pub observed_addr: Option<String>,
    pub public_addr: Option<String>,
    pub lan_peers: Vec<String>,
    pub lan_peers_found: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub os: String,
    pub arch: String,
    pub cpus: u32,
    pub total_mem_bytes: u64,
    pub free_mem_bytes: u64,
    pub free_mem_mb: u64,
    pub data_dir: String,
    pub disk_probe_path: String,
    pub total_disk_bytes: u64,
    pub free_disk_bytes: u64,
    pub free_disk_mb: u64,
    pub kvm: bool,
    pub is_root: bool,
    /// `"systemd-system"`, `"systemd-user"`, `"launchd"`, `"cron"`, or `"none"`.
    pub supervisor: String,
    /// `"bare-metal"`, `"vm"`, or `"container"`.
    pub virt: String,
    pub data_dir_persistent: bool,
    pub toolchain: ToolchainInfo,
    pub network: NetworkProbe,
    pub recommended: Value,
}

/// Pure input for [`recommend`] so synthetic host/network scenarios can be tested deterministically.
#[derive(Debug, Clone)]
pub struct RecommendInput {
    pub cpus: u32,
    pub free_mem_mb: u64,
    pub free_disk_mb: u64,
    pub kvm: bool,
    pub inbound_reachable: bool,
    pub nat_status: String,
    pub public_addr: Option<String>,
    pub observed_addr: Option<String>,
    pub relay_seed: Option<String>,
}

/// Pure inputs for [`classify_virt`].
#[derive(Debug, Clone, Default)]
pub struct VirtHints {
    pub has_dockerenv: bool,
    pub has_containerenv: bool,
    pub cgroup_text: Option<String>,
    pub systemd_detect_virt: Option<String>,
    pub dmi_product_name: Option<String>,
    pub dmi_sys_vendor: Option<String>,
    pub macos_hv_vmm_present: bool,
}

/// Classify virtualization environment as `"container"`, `"vm"`, or `"bare-metal"`.
pub fn classify_virt(h: &VirtHints) -> &'static str {
    if h.has_dockerenv || h.has_containerenv {
        return "container";
    }
    if let Some(cg) = &h.cgroup_text {
        let lower = cg.to_ascii_lowercase();
        if [
            "docker",
            "containerd",
            "kubepods",
            "lxc",
            "podman",
            "libpod",
            "crio-",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        {
            return "container";
        }
    }
    if let Some(sdv) = h.systemd_detect_virt.as_deref().map(str::trim) {
        let lower = sdv.to_ascii_lowercase();
        if !lower.is_empty() && lower != "none" {
            if [
                "docker",
                "podman",
                "lxc",
                "lxc-libvirt",
                "systemd-nspawn",
                "openvz",
                "wsl",
                "proot",
                "pouch",
                "rkt",
                "container-other",
            ]
            .contains(&lower.as_str())
            {
                return "container";
            }
            return "vm";
        }
    }
    for dmi in [h.dmi_product_name.as_deref(), h.dmi_sys_vendor.as_deref()]
        .into_iter()
        .flatten()
    {
        let lower = dmi.to_ascii_lowercase();
        if [
            "kvm",
            "qemu",
            "vmware",
            "virtualbox",
            "innotek",
            "xen",
            "bochs",
            "hyper-v",
            "microsoft corporation",
            "google compute engine",
            "amazon ec2",
            "openstack",
            "bhyve",
            "parallels",
            "standard pc",
            "droplet",
            "hetzner",
            "linode",
            "vultr",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        {
            return "vm";
        }
    }
    if h.macos_hv_vmm_present {
        return "vm";
    }
    "bare-metal"
}

/// Best-guess classification of whether `data_dir` resides on persistent storage.
/// Returns `false` on ephemeral filesystems (`overlay`, `overlayfs`, `tmpfs`, `ramfs`, `rootfs`, `aufs`,
/// `squashfs`) and on container root filesystems (`/`).
pub fn classify_data_dir_persistent(
    fs_type: Option<&str>,
    mount_point: Option<&str>,
    virt: &str,
) -> bool {
    if let Some(fs) = fs_type.map(|s| s.trim().to_ascii_lowercase()) {
        if matches!(
            fs.as_str(),
            "overlay" | "overlayfs" | "tmpfs" | "ramfs" | "rootfs" | "aufs" | "squashfs" | "devfs"
        ) {
            return false;
        }
    }
    if virt == "container" {
        return match mount_point.map(str::trim) {
            // A dedicated mounted volume (not `/`) on a real filesystem is persistent.
            Some(mp) if !mp.is_empty() && mp != "/" => true,
            _ => false,
        };
    }
    true
}

/// Find the longest matching `(mount_point, fs_type)` entry in `/proc/mounts` text for `target`.
pub fn parse_proc_mounts_for_path(mounts_text: &str, target: &Path) -> Option<(String, String)> {
    let target_str = target.to_string_lossy();
    let mut best: Option<(usize, String, String)> = None;
    for line in mounts_text.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next()?;
        let Some(mp_raw) = parts.next() else { continue };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        let mp = mp_raw.replace("\\040", " ");
        let matches = if mp == "/" {
            target_str.starts_with('/')
        } else {
            target_str == mp
                || (target_str.starts_with(&mp)
                    && target_str.as_bytes().get(mp.len()) == Some(&b'/'))
        };
        if matches {
            let len = mp.len();
            if best.as_ref().map_or(true, |(b, _, _)| len > *b) {
                best = Some((len, mp, fs_type.to_string()));
            }
        }
    }
    best.map(|(_, mp, fs)| (mp, fs))
}

/// Pure supervisor classifier for testing and live detection.
pub fn detect_supervisor_with(
    os: &str,
    is_root: bool,
    has_systemd: bool,
    has_systemctl: bool,
    linger: bool,
    has_launchctl: bool,
    has_crontab: bool,
) -> &'static str {
    if os == "linux" {
        if has_systemd && has_systemctl {
            if is_root {
                return "systemd-system";
            }
            if linger {
                return "systemd-user";
            }
        }
        if has_crontab {
            return "cron";
        }
        return "none";
    }
    if os == "macos" {
        if has_launchctl {
            return "launchd";
        }
        if has_crontab {
            return "cron";
        }
        return "none";
    }
    if has_crontab {
        "cron"
    } else {
        "none"
    }
}

/// Locate an executable name on the current `PATH`.
pub fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

/// Detect the best available service supervisor on this host without requiring root.
pub fn detect_supervisor(is_root: bool) -> &'static str {
    let os = std::env::consts::OS;
    let has_systemd = os == "linux" && Path::new("/run/systemd/system").is_dir();
    let has_systemctl = find_in_path("systemctl").is_some();
    let linger = if has_systemd && has_systemctl && !is_root {
        has_systemd_user_linger()
    } else {
        false
    };
    let has_launchctl = os == "macos" && find_in_path("launchctl").is_some();
    let has_crontab = find_in_path("crontab").is_some();
    detect_supervisor_with(
        os,
        is_root,
        has_systemd,
        has_systemctl,
        linger,
        has_launchctl,
        has_crontab,
    )
}

fn current_username() -> Option<String> {
    if let Ok(u) = std::env::var("USER") {
        if !u.trim().is_empty() {
            return Some(u);
        }
    }
    if let Ok(u) = std::env::var("LOGNAME") {
        if !u.trim().is_empty() {
            return Some(u);
        }
    }
    let out = Command::new("id").arg("-un").output().ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn has_systemd_user_linger() -> bool {
    if let Some(user) = current_username() {
        if Path::new("/var/lib/systemd/linger").join(&user).exists() {
            return true;
        }
        if let Some(loginctl) = find_in_path("loginctl") {
            if let Ok(out) = Command::new(loginctl)
                .args(["show-user", &user, "-p", "Linger", "--value"])
                .output()
            {
                if out.status.success()
                    && String::from_utf8_lossy(&out.stdout)
                        .trim()
                        .eq_ignore_ascii_case("yes")
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Detect live host virtualization (`"bare-metal"`, `"vm"`, or `"container"`).
pub fn detect_virt() -> &'static str {
    let mut hints = VirtHints {
        has_dockerenv: Path::new("/.dockerenv").exists(),
        has_containerenv: Path::new("/run/.containerenv").exists(),
        cgroup_text: std::fs::read_to_string("/proc/1/cgroup").ok(),
        dmi_product_name: std::fs::read_to_string("/sys/class/dmi/id/product_name").ok(),
        dmi_sys_vendor: std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").ok(),
        ..VirtHints::default()
    };
    if let Some(sdv) = find_in_path("systemd-detect-virt") {
        if let Ok(out) = Command::new(sdv).output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                hints.systemd_detect_virt = Some(s);
            }
        }
    }
    if cfg!(target_os = "macos") {
        if let Ok(out) = Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.hv_vmm_present"])
            .output()
        {
            if String::from_utf8_lossy(&out.stdout).trim() == "1" {
                hints.macos_hv_vmm_present = true;
            }
        }
    }
    classify_virt(&hints)
}

/// Resolve the existing parent/ancestor directory used to probe free disk and filesystem persistence for `data_dir`.
pub fn resolve_disk_probe_path(data_dir: &Path) -> PathBuf {
    let abs = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(data_dir)
    };
    // Prefer the data_dir's parent when data_dir doesn't exist yet (or walk ancestors until one exists).
    let start = if abs.exists() {
        abs.as_path()
    } else {
        abs.parent().unwrap_or_else(|| Path::new("/"))
    };
    let mut cur = start;
    loop {
        if cur.exists() {
            return cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => return PathBuf::from("/"),
        }
    }
}

/// Detect whether `probe_path` sits on persistent storage.
pub fn detect_data_dir_persistent(probe_path: &Path, virt: &str) -> bool {
    if cfg!(target_os = "linux") {
        if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
            if let Some((mp, fs)) = parse_proc_mounts_for_path(&mounts, probe_path) {
                return classify_data_dir_persistent(Some(&fs), Some(&mp), virt);
            }
        }
        return classify_data_dir_persistent(None, None, virt);
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = std::ffi::CString::new(probe_path.as_os_str().as_bytes()) {
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: `c` is NUL-terminated and `st` is valid for `statfs`.
            if unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0 {
                let fs = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }
                    .to_string_lossy()
                    .to_string();
                let mp = unsafe { CStr::from_ptr(st.f_mntonname.as_ptr()) }
                    .to_string_lossy()
                    .to_string();
                return classify_data_dir_persistent(Some(&fs), Some(&mp), virt);
            }
        }
    }
    classify_data_dir_persistent(None, None, virt)
}

fn probe_tool(bin: &str) -> ToolPresence {
    let Some(path) = find_in_path(bin) else {
        return ToolPresence {
            present: false,
            version: None,
        };
    };
    match Command::new(path).arg("--version").output() {
        Ok(out) if out.status.success() => {
            let v = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            ToolPresence {
                present: true,
                version: v,
            }
        }
        _ => ToolPresence {
            present: true,
            version: None,
        },
    }
}

/// Parse the first `MAJOR.MINOR[.PATCH]` semver triple out of a tool version string such as
/// `"rustc 1.85.1 (4eb161250 2025-03-15)"` or `"1.88.0"`.
pub fn parse_semver_triple(version: &str) -> Option<(u32, u32, u32)> {
    for tok in version.split_whitespace() {
        let core = tok.split('-').next().unwrap_or(tok);
        let mut parts = core.split('.');
        let Ok(major) = parts.next()?.parse::<u32>() else {
            continue;
        };
        let Some(minor_s) = parts.next() else {
            continue;
        };
        let Ok(minor) = minor_s.parse::<u32>() else {
            continue;
        };
        let patch = match parts.next() {
            Some(p) => match p.parse::<u32>() {
                Ok(v) => v,
                Err(_) => continue,
            },
            None => 0,
        };
        if parts.next().is_some() {
            continue;
        }
        return Some((major, minor, patch));
    }
    None
}

/// Return `true` when `version` parses to a `rustc` release `>= min_version`.
pub fn rustc_meets_min(version: Option<&str>, min_version: &str) -> bool {
    let Some(v) = version.and_then(parse_semver_triple) else {
        return false;
    };
    let Some(min) = parse_semver_triple(min_version) else {
        return false;
    };
    v >= min
}

pub fn probe_toolchain() -> ToolchainInfo {
    let cargo = probe_tool("cargo");
    let rustc = probe_tool("rustc");
    let meets_min = rustc.present && rustc_meets_min(rustc.version.as_deref(), MIN_RUSTC_VERSION);
    ToolchainInfo {
        cargo,
        rustc,
        min_rustc: MIN_RUSTC_VERSION.to_string(),
        meets_min,
    }
}

/// Convert a possibly relative path into a clean normalized absolute path without requiring it to exist yet.
/// Necessary so configs written by `init` work regardless of the working directory used by systemd/launchd/cron.
pub fn absolutize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn is_loopback_multiaddr(s: &str) -> bool {
    let Ok(m) = parse_addr(s) else {
        return false;
    };
    m.iter().any(|p| match p {
        Protocol::Ip4(ip) => ip.is_loopback(),
        Protocol::Ip6(ip) => ip.is_loopback(),
        _ => false,
    })
}

/// Rewrite a multiaddr's TCP port to `port`, preserving IP/DNS components and dropping `/p2p/...`.
fn rewrite_tcp_port(addr: &str, port: u16) -> Option<String> {
    let parsed: Multiaddr = parse_addr(addr).ok()?;
    let mut out = Multiaddr::empty();
    let mut has_host = false;
    let mut has_tcp = false;
    for p in parsed.iter() {
        match p {
            Protocol::Ip4(_)
            | Protocol::Ip6(_)
            | Protocol::Dns(_)
            | Protocol::Dns4(_)
            | Protocol::Dns6(_) => {
                has_host = true;
                out.push(p);
            }
            Protocol::Tcp(_) => {
                has_tcp = true;
                out.push(Protocol::Tcp(port));
            }
            _ => {}
        }
    }
    if has_host && has_tcp {
        Some(out.to_string())
    } else if has_host {
        out.push(Protocol::Tcp(port));
        Some(out.to_string())
    } else {
        None
    }
}

/// Compute the `recommended` block purely from host and network probe inputs.
pub fn recommend(input: &RecommendInput) -> Value {
    let lite = input.free_mem_mb < MIN_FULL_RAM_MB || input.free_disk_mb < MIN_FULL_DISK_MB;
    let mode = if lite { "lite" } else { "full" };

    let storage = !lite && input.free_disk_mb >= MIN_FULL_DISK_MB;
    let compute =
        !lite && input.free_mem_mb >= MIN_FULL_RAM_MB && input.free_disk_mb >= MIN_FULL_DISK_MB;

    let roles = json!({
        "validate": false,
        "storage": storage,
        "compute": compute,
        "relay": true,
        "lead": false,
        "contracts": false,
    });

    let disk_cap_mb = if lite {
        (input.free_disk_mb / 2).min(LITE_CAP_DISK_MB)
    } else {
        (input.free_disk_mb / 2).min(MAX_CAP_DISK_MB)
    };
    let mem_cap_mb = if lite {
        (input.free_mem_mb / 2).min(LITE_CAP_MEM_MB)
    } else {
        (input.free_mem_mb / 2).min(MAX_CAP_MEM_MB)
    };

    let (slot_mem_mb, max_slots) = if !lite && input.kvm {
        let usable_mem = input.free_mem_mb / 2;
        let by_mem = usable_mem / DEFAULT_SLOT_MEM_MB;
        let by_cpu = u64::from(input.cpus.saturating_sub(1).max(1));
        let slots = by_mem.min(by_cpu).min(MAX_AUTO_SLOTS);
        if slots > 0 {
            (DEFAULT_SLOT_MEM_MB, slots)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };

    let (listen_addrs, announce_addrs) = if input.inbound_reachable {
        let mut announce = Vec::new();
        if let Some(pub_a) = input
            .public_addr
            .as_deref()
            .or(input.observed_addr.as_deref())
            .and_then(|a| rewrite_tcp_port(a, 4001))
        {
            announce.push(pub_a);
        }
        (vec!["/ip4/0.0.0.0/tcp/4001".to_string()], announce)
    } else {
        let seed = input
            .relay_seed
            .clone()
            .unwrap_or_else(|| PUBLISHED_SEEDS[0].to_string());
        let circuit_announce = if seed.is_empty() {
            Vec::new()
        } else if seed.ends_with("/p2p-circuit") {
            vec![seed]
        } else {
            vec![format!("{seed}/p2p-circuit")]
        };
        (
            vec!["/ip4/0.0.0.0/tcp/0".to_string(), "/p2p-circuit".to_string()],
            circuit_announce,
        )
    };

    json!({
        "mode": mode,
        "roles": roles,
        "resource_caps": {
            "disk_mb": disk_cap_mb,
            "compute_cpu_ms": 10000,
            "compute_mem_mb": mem_cap_mb,
        },
        "compute_slots": {
            "slot_mem_mb": slot_mem_mb,
            "slot_cpus": 1,
            "reserve_mem_mb": DEFAULT_RESERVE_MEM_MB,
            "reserve_cpus": if max_slots > 0 { 1 } else { 0 },
            "max_slots": max_slots,
            "max_ttl_ms": 600000,
        },
        "listen_addrs": listen_addrs,
        "announce_addrs": announce_addrs,
    })
}

/// Probe network reachability: dial each seed with timeout, run libp2p AutoNAT dial-back via a connected seed,
/// and optionally listen briefly on mDNS for LAN peers.
pub fn probe_network(opts: &ProbeOptions) -> NetworkProbe {
    let seeds = opts.seeds.clone().unwrap_or_else(|| {
        let env = std::env::var("XMBL_BOOTSTRAP_PEERS").ok();
        bootstrap_peers(&json!({}), env.as_deref())
    });

    let use_mdns = !opts.skip_lan_probe && std::env::var("XMBL_MDNS").ok().as_deref() != Some("0");

    // Fast path: if no seeds to dial AND mDNS is disabled, don't even spin up a swarm.
    if seeds.is_empty() && !use_mdns {
        return NetworkProbe {
            outbound: Vec::new(),
            any_seed_reachable: false,
            inbound_reachable: false,
            nat_status: "unknown".into(),
            observed_addr: None,
            public_addr: None,
            lan_peers: Vec::new(),
            lan_peers_found: false,
            detail: Some("no bootstrap seeds configured".into()),
        };
    }

    let timeout = Duration::from_millis(opts.timeout_ms.max(200));
    let allow_loopback = opts.allow_loopback_autonat
        || (!seeds.is_empty() && seeds.iter().all(|s| is_loopback_multiaddr(s)));

    let listen_addr: Multiaddr = if allow_loopback {
        "/ip4/127.0.0.1/tcp/0".parse().expect("static addr")
    } else {
        "/ip4/0.0.0.0/tcp/0".parse().expect("static addr")
    };

    let node = match NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec![listen_addr],
            mdns: use_mdns,
            autonat_only_global_ips: !allow_loopback,
            autonat_boot_delay: Duration::from_millis(100),
            ..NodeOptions::default()
        },
    ) {
        Ok(n) => n,
        Err(e) => {
            return NetworkProbe {
                outbound: seeds
                    .into_iter()
                    .map(|addr| SeedReachability {
                        addr,
                        reachable: false,
                        peer_id: None,
                        rtt_ms: None,
                        error: Some(format!("failed to start probe node: {e}")),
                    })
                    .collect(),
                any_seed_reachable: false,
                inbound_reachable: false,
                nat_status: "unknown".into(),
                observed_addr: None,
                public_addr: None,
                lan_peers: Vec::new(),
                lan_peers_found: false,
                detail: Some(e),
            };
        }
    };

    let probe_start = Instant::now();
    let mut outbound = Vec::with_capacity(seeds.len());
    let mut first_connected_peer = None;

    for seed in &seeds {
        let t0 = Instant::now();
        let res = match parse_addr(seed) {
            Err(e) => Err(format!("invalid multiaddr: {e}")),
            Ok(ma) => {
                let n = node.clone();
                match futures::executor::block_on(
                    node.runtime()
                        .spawn(async move { tokio::time::timeout(timeout, n.dial(ma)).await }),
                ) {
                    Ok(Ok(Ok(peer))) => Ok(peer),
                    Ok(Ok(Err(e))) => Err(e),
                    Ok(Err(_)) => Err(format!("dial timed out after {}ms", opts.timeout_ms)),
                    Err(e) => Err(e.to_string()),
                }
            }
        };
        match res {
            Ok(peer) => {
                if first_connected_peer.is_none() {
                    first_connected_peer = Some(peer);
                }
                outbound.push(SeedReachability {
                    addr: seed.clone(),
                    reachable: true,
                    peer_id: Some(peer.to_string()),
                    rtt_ms: Some(t0.elapsed().as_millis() as u64),
                    error: None,
                });
            }
            Err(e) => {
                outbound.push(SeedReachability {
                    addr: seed.clone(),
                    reachable: false,
                    peer_id: None,
                    rtt_ms: None,
                    error: Some(e),
                });
            }
        }
    }

    let any_seed_reachable = first_connected_peer.is_some();
    let (inbound_reachable, nat_status, observed_addr, public_addr, detail) =
        if let Some(seed_peer) = first_connected_peer {
            // Give identify a brief moment to deliver `observed_addr` before triggering AutoNAT.
            let id_deadline = Instant::now() + Duration::from_millis(600);
            while Instant::now() < id_deadline {
                if let Ok(obs) = futures::executor::block_on(node.observed_addrs()) {
                    if !obs.is_empty() {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            let n = node.clone();
            match futures::executor::block_on(
                node.runtime()
                    .spawn(async move { n.probe_nat(seed_peer, None, timeout).await }),
            ) {
                Ok(Ok(o)) => (
                    o.inbound_reachable,
                    o.nat_status,
                    o.observed_addr,
                    o.public_addr,
                    o.detail,
                ),
                Ok(Err(e)) => (false, "unknown".into(), None, None, Some(e)),
                Err(e) => (false, "unknown".into(), None, None, Some(e.to_string())),
            }
        } else {
            (
                false,
                "unknown".into(),
                None,
                None,
                Some(if seeds.is_empty() {
                    "no bootstrap seeds configured".into()
                } else {
                    "no seed reachable for AutoNAT probe".into()
                }),
            )
        };

    // If mDNS was enabled, ensure at least a short discovery window elapsed before reading LAN peers.
    if use_mdns {
        let min_lan_window = Duration::from_millis(1200);
        if let Some(rem) = min_lan_window.checked_sub(probe_start.elapsed()) {
            std::thread::sleep(rem);
        }
    }

    let lan_peers: Vec<String> = if use_mdns {
        futures::executor::block_on(node.mdns_peers())
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.to_string())
            .collect()
    } else {
        Vec::new()
    };
    let lan_peers_found = !lan_peers.is_empty();

    node.shutdown();

    NetworkProbe {
        outbound,
        any_seed_reachable,
        inbound_reachable,
        nat_status,
        observed_addr,
        public_addr,
        lan_peers,
        lan_peers_found,
        detail,
    }
}

/// Probe only LAN peer presence via mDNS (used by `service install` to decide whether to set `XMBL_MDNS=0`).
pub fn probe_lan_peers_found(timeout_ms: u64) -> bool {
    if std::env::var("XMBL_MDNS").ok().as_deref() == Some("0") {
        return false;
    }
    let Ok(node) = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/0.0.0.0/tcp/0".parse().expect("static addr")],
            mdns: true,
            ..NodeOptions::default()
        },
    ) else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(200, 3000));
    let mut found = false;
    while Instant::now() < deadline {
        if let Ok(peers) = futures::executor::block_on(node.mdns_peers()) {
            if !peers.is_empty() {
                found = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    node.shutdown();
    found
}

/// Run the full host + network probe and build the [`ProbeReport`]. Never writes or installs anything.
pub fn cmd_probe(opts: &ProbeOptions) -> Result<ProbeReport, String> {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let total_mem_bytes = total_mem_bytes().unwrap_or(0);
    let free_mem_bytes = read_available_mem_bytes().unwrap_or(0);
    let free_mem_mb = free_mem_bytes / (1024 * 1024);

    let disk_probe_path = resolve_disk_probe_path(&opts.data_dir);
    let (free_disk_bytes, total_disk_bytes) = disk_bytes(&disk_probe_path).unwrap_or((0, 0));
    let free_disk_mb = free_disk_bytes / (1024 * 1024);

    let kvm = kvm_usable();
    // SAFETY: geteuid has no preconditions and never fails.
    let is_root = unsafe { libc::geteuid() } == 0;
    let supervisor = detect_supervisor(is_root).to_string();
    let virt = detect_virt().to_string();
    let data_dir_persistent = detect_data_dir_persistent(&disk_probe_path, &virt);
    let toolchain = probe_toolchain();
    let network = probe_network(opts);

    let reachable_seeds: Vec<String> = network
        .outbound
        .iter()
        .filter(|s| s.reachable)
        .map(|s| s.addr.clone())
        .collect();
    let relay_seed = reachable_seeds
        .first()
        .cloned()
        .or_else(|| network.outbound.first().map(|s| s.addr.clone()));

    let mut recommended = recommend(&RecommendInput {
        cpus,
        free_mem_mb,
        free_disk_mb,
        kvm,
        inbound_reachable: network.inbound_reachable,
        nat_status: network.nat_status.clone(),
        public_addr: network.public_addr.clone(),
        observed_addr: network.observed_addr.clone(),
        relay_seed,
    });
    if !reachable_seeds.is_empty() {
        recommended["bootstrap_peers"] = json!(reachable_seeds);
    }

    Ok(ProbeReport {
        os,
        arch,
        cpus,
        total_mem_bytes,
        free_mem_bytes,
        free_mem_mb,
        data_dir: opts.data_dir.display().to_string(),
        disk_probe_path: disk_probe_path.display().to_string(),
        total_disk_bytes,
        free_disk_bytes,
        free_disk_mb,
        kvm,
        is_root,
        supervisor,
        virt,
        data_dir_persistent,
        toolchain,
        network,
        recommended,
    })
}

/// Build a validated node config JSON object from a [`ProbeReport`] and [`InitOptions`] (applying owner
/// overrides on top of the probe recommendation so overrides always win).
pub fn build_init_config(report: &ProbeReport, opts: &InitOptions) -> Result<Value, String> {
    let abs_data_dir = absolutize_path(&opts.data_dir);
    let abs_identity_path = opts
        .identity_path
        .as_deref()
        .map(absolutize_path)
        .unwrap_or_else(|| abs_data_dir.join("node").join("xmbl.json"));

    let mut partial = Map::new();
    partial.insert(
        "identity_path".into(),
        json!(abs_identity_path.display().to_string()),
    );
    partial.insert("data_dir".into(), json!(abs_data_dir.display().to_string()));

    if let Some(rec) = report.recommended.as_object() {
        for (k, v) in rec {
            partial.insert(k.clone(), v.clone());
        }
    }

    let reachable_seeds: Vec<String> = report
        .network
        .outbound
        .iter()
        .filter(|s| s.reachable)
        .map(|s| s.addr.clone())
        .collect();
    if !reachable_seeds.is_empty() {
        partial.insert("bootstrap_peers".into(), json!(reachable_seeds));
    }

    let mut cfg = normalize_config(&Value::Object(partial));

    // Apply owner overrides — these always beat probe results.
    if opts.overrides.lite {
        cfg["mode"] = json!("lite");
        if opts.overrides.roles.is_none() {
            cfg["roles"] = json!({
                "validate": false,
                "storage": false,
                "compute": false,
                "relay": true,
                "lead": false,
                "contracts": false,
            });
        }
        if opts.overrides.max_slots.is_none() {
            cfg["compute_slots"]["max_slots"] = json!(0);
            cfg["compute_slots"]["slot_mem_mb"] = json!(0);
        }
    }

    if let Some(role_list) = &opts.overrides.roles {
        const VALID_ROLES: [&str; 6] = [
            "validate",
            "storage",
            "compute",
            "relay",
            "lead",
            "contracts",
        ];
        let mut roles_map = Map::new();
        for r in VALID_ROLES {
            roles_map.insert(r.into(), json!(false));
        }
        for r in role_list {
            let trimmed = r.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !VALID_ROLES.contains(&trimmed) {
                return Err(format!(
                    "unknown role \"{trimmed}\" (expected one of: {})",
                    VALID_ROLES.join(", ")
                ));
            }
            roles_map.insert(trimmed.into(), json!(true));
        }
        // If user asked for storage/validate/lead without explicitly passing --lite, ensure full mode.
        let needs_full = roles_map.get("storage") == Some(&json!(true))
            || roles_map.get("validate") == Some(&json!(true))
            || roles_map.get("lead") == Some(&json!(true));
        if needs_full && !opts.overrides.lite {
            cfg["mode"] = json!("full");
        }
        cfg["roles"] = Value::Object(roles_map);
    }

    if let Some(disk_mb) = opts.overrides.disk_mb {
        cfg["resource_caps"]["disk_mb"] = json!(disk_mb);
    }
    if let Some(mem_mb) = opts.overrides.mem_mb {
        cfg["resource_caps"]["compute_mem_mb"] = json!(mem_mb);
    }
    if let Some(max_slots) = opts.overrides.max_slots {
        cfg["compute_slots"]["max_slots"] = json!(max_slots);
        if max_slots == 0 {
            cfg["compute_slots"]["slot_mem_mb"] = json!(0);
        } else if cfg["compute_slots"]["slot_mem_mb"].as_u64().unwrap_or(0) == 0 {
            cfg["compute_slots"]["slot_mem_mb"] = json!(DEFAULT_SLOT_MEM_MB);
        }
    }

    let errs = validate_config(&cfg);
    if !errs.is_empty() {
        return Err(format!(
            "generated config failed validation: {}",
            errs.join("; ")
        ));
    }
    Ok(cfg)
}

/// Run `xmbl-node init --auto`: probe host/network, build validated config with overrides, refuse to
/// overwrite existing config unless `--force` is given, write JSON, and return the written path.
/// Never installs a service or spawns background processes.
pub fn cmd_init(opts: &InitOptions) -> Result<PathBuf, String> {
    if opts.config_path.exists() && !opts.force {
        return Err(format!(
            "config already exists at {} (pass --force to overwrite)",
            opts.config_path.display()
        ));
    }
    let mut probe_opts = opts.probe.clone();
    probe_opts.data_dir = opts.data_dir.clone();
    let report = cmd_probe(&probe_opts)?;
    let cfg = build_init_config(&report, opts)?;

    if let Some(parent) = opts.config_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())? + "\n";
    if opts.force {
        std::fs::write(&opts.config_path, text)
            .map_err(|e| format!("{}: {e}", opts.config_path.display()))?;
    } else {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&opts.config_path)
            .map_err(|e| format!("{}: {e}", opts.config_path.display()))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("{}: {e}", opts.config_path.display()))?;
    }
    Ok(opts.config_path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommend_no_kvm_sets_max_slots_zero() {
        let rec = recommend(&RecommendInput {
            cpus: 8,
            free_mem_mb: 16_384,
            free_disk_mb: 100_000,
            kvm: false,
            inbound_reachable: true,
            nat_status: "public".into(),
            public_addr: Some("/ip4/203.0.113.10/tcp/54321".into()),
            observed_addr: None,
            relay_seed: None,
        });
        assert_eq!(rec["mode"], json!("full"));
        assert_eq!(rec["roles"]["storage"], json!(true));
        assert_eq!(rec["roles"]["compute"], json!(true));
        assert_eq!(rec["roles"]["relay"], json!(true));
        assert_eq!(rec["compute_slots"]["max_slots"], json!(0));
        assert_eq!(rec["compute_slots"]["slot_mem_mb"], json!(0));
        assert_eq!(rec["listen_addrs"], json!(["/ip4/0.0.0.0/tcp/4001"]));
        assert_eq!(rec["announce_addrs"], json!(["/ip4/203.0.113.10/tcp/4001"]));
    }

    #[test]
    fn recommend_900mb_ram_picks_lite() {
        let rec = recommend(&RecommendInput {
            cpus: 2,
            free_mem_mb: 900,
            free_disk_mb: 50_000,
            kvm: true,
            inbound_reachable: false,
            nat_status: "private".into(),
            public_addr: None,
            observed_addr: None,
            relay_seed: Some(PUBLISHED_SEEDS[0].into()),
        });
        assert_eq!(rec["mode"], json!("lite"));
        assert_eq!(rec["roles"]["relay"], json!(true));
        assert_eq!(rec["roles"]["storage"], json!(false));
        assert_eq!(rec["roles"]["compute"], json!(false));
        assert_eq!(rec["compute_slots"]["max_slots"], json!(0));
    }

    #[test]
    fn recommend_nat_picks_tcp0_and_seed_relay() {
        let seed =
            "/ip4/173.255.233.69/tcp/4001/p2p/12D3KooWFDF857ySmf1xGb9Mk3LPzCVPi6gGhavDCJfg9WpKoYd1";
        let rec = recommend(&RecommendInput {
            cpus: 4,
            free_mem_mb: 8192,
            free_disk_mb: 40_000,
            kvm: true,
            inbound_reachable: false,
            nat_status: "private".into(),
            public_addr: None,
            observed_addr: Some("/ip4/198.51.100.2/tcp/44444".into()),
            relay_seed: Some(seed.into()),
        });
        assert_eq!(rec["mode"], json!("full"));
        assert_eq!(
            rec["listen_addrs"],
            json!(["/ip4/0.0.0.0/tcp/0", "/p2p-circuit"])
        );
        assert_eq!(
            rec["announce_addrs"],
            json!([format!("{seed}/p2p-circuit")])
        );
        assert!(rec["compute_slots"]["max_slots"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn virt_and_persistence_classifiers_handle_containers_vms_and_bare_metal() {
        assert_eq!(
            classify_virt(&VirtHints {
                has_dockerenv: true,
                ..Default::default()
            }),
            "container"
        );
        assert_eq!(
            classify_virt(&VirtHints {
                has_containerenv: true,
                ..Default::default()
            }),
            "container"
        );
        assert_eq!(
            classify_virt(&VirtHints {
                cgroup_text: Some("0::/kubepods/burstable/pod123".into()),
                ..Default::default()
            }),
            "container"
        );
        assert_eq!(
            classify_virt(&VirtHints {
                systemd_detect_virt: Some("kvm".into()),
                ..Default::default()
            }),
            "vm"
        );
        assert_eq!(
            classify_virt(&VirtHints {
                dmi_product_name: Some("Standard PC (Q35 + ICH9, 2009)".into()),
                ..Default::default()
            }),
            "vm"
        );
        assert_eq!(classify_virt(&VirtHints::default()), "bare-metal");

        assert!(!classify_data_dir_persistent(
            Some("overlay"),
            Some("/"),
            "container"
        ));
        assert!(!classify_data_dir_persistent(
            Some("tmpfs"),
            Some("/tmp"),
            "bare-metal"
        ));
        assert!(!classify_data_dir_persistent(
            Some("ext4"),
            Some("/"),
            "container"
        ));
        assert!(classify_data_dir_persistent(
            Some("ext4"),
            Some("/var/lib/xmbl"),
            "container"
        ));
        assert!(classify_data_dir_persistent(
            Some("ext4"),
            Some("/"),
            "bare-metal"
        ));

        let mounts = "overlay / overlay rw 0 0\n\
                      tmpfs /tmp tmpfs rw 0 0\n\
                      /dev/vda1 /var/lib/xmbl ext4 rw 0 0\n";
        assert_eq!(
            parse_proc_mounts_for_path(mounts, Path::new("/var/lib/xmbl/data")),
            Some(("/var/lib/xmbl".into(), "ext4".into()))
        );
        assert_eq!(
            parse_proc_mounts_for_path(mounts, Path::new("/tmp/foo")),
            Some(("/tmp".into(), "tmpfs".into()))
        );
        assert_eq!(
            parse_proc_mounts_for_path(mounts, Path::new("/opt/xmbl")),
            Some(("/".into(), "overlay".into()))
        );
    }
}
