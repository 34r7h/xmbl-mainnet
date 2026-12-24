//! Service installation and supervision (`xmbl-node service install|uninstall|status` and
//! `xmbl-node run-supervised`).
//!
//! Picks the best available supervisor without needing root:
//! 1. `systemd-system` — `/etc/systemd/system/xmbl-node.service` when root and systemd is active
//! 2. `systemd-user` — `~/.config/systemd/user/xmbl-node.service` when user linger is enabled
//! 3. `launchd` — `~/Library/LaunchAgents/io.xmbl.node.plist` on macOS
//! 4. `cron` — `@reboot` crontab entry (managed via `crontab` on `PATH`)
//! 5. `loop` — detached `xmbl-node run-supervised` restart loop with exponential backoff (`setsid` + `SIGHUP` ignored)
//!
//! Sets `XMBL_MDNS=0` ONLY when probing finds no LAN peers.
use crate::daemon::{cmd_stop, is_alive, load_config};
use crate::probe::{detect_supervisor, find_in_path, probe_lan_peers_found};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const CRON_MARKER: &str = "# xmbl-node-service";
const SYSTEMD_UNIT_NAME: &str = "xmbl-node.service";
const LAUNCHD_LABEL: &str = "io.xmbl.node";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceBackend {
    SystemdSystem,
    SystemdUser,
    Launchd,
    Cron,
    Loop,
}

impl ServiceBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceBackend::SystemdSystem => "systemd-system",
            ServiceBackend::SystemdUser => "systemd-user",
            ServiceBackend::Launchd => "launchd",
            ServiceBackend::Cron => "cron",
            ServiceBackend::Loop => "loop",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "systemd-system" => Ok(ServiceBackend::SystemdSystem),
            "systemd-user" => Ok(ServiceBackend::SystemdUser),
            "launchd" => Ok(ServiceBackend::Launchd),
            "cron" => Ok(ServiceBackend::Cron),
            "loop" | "none" => Ok(ServiceBackend::Loop),
            other => Err(format!(
                "unknown service backend \"{other}\" (expected auto, systemd-system, systemd-user, launchd, cron, or loop)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceOptions {
    pub config_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    /// Optional explicit backend (`systemd-system`, `systemd-user`, `launchd`, `cron`, `loop`, or `auto`).
    pub backend: Option<String>,
    /// Override LAN-peer detection (primarily for deterministic testing).
    pub lan_peers_found: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceMetadata {
    pub backend: ServiceBackend,
    pub exe: String,
    pub config: String,
    pub data_dir: String,
    pub xmbl_mdns_off: bool,
    pub unit_path: Option<String>,
    pub pid_file: Option<String>,
    pub log_file: Option<String>,
    pub supervisor_pid: Option<i32>,
}

fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

pub fn service_state_dir(home: &Path) -> PathBuf {
    home.join(".xmbl").join("service")
}

pub fn service_meta_path(home: &Path) -> PathBuf {
    service_state_dir(home).join("service.json")
}

fn resolve_abs(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    if joined.exists() {
        joined.canonicalize().unwrap_or(joined)
    } else if let (Some(parent), Some(name)) = (joined.parent(), joined.file_name()) {
        parent
            .canonicalize()
            .map(|p| p.join(name))
            .unwrap_or(joined)
    } else {
        joined
    }
}

fn current_exe_abs() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    Ok(exe.canonicalize().unwrap_or(exe))
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Resolve the target [`ServiceBackend`] from an optional user override and the detected supervisor.
pub fn resolve_backend(requested: Option<&str>, detected: &str) -> Result<ServiceBackend, String> {
    match requested
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "auto")
    {
        Some(explicit) => ServiceBackend::parse(explicit),
        None => ServiceBackend::parse(detected),
    }
}

/// Render a systemd unit file (system or `--user`). Sets `XMBL_MDNS=0` only when `xmbl_mdns_off` is true.
pub fn render_systemd_unit(
    exe: &Path,
    config: &Path,
    xmbl_mdns_off: bool,
    system_wide: bool,
) -> String {
    let env_line = if xmbl_mdns_off {
        "Environment=\"XMBL_MDNS=0\"\n"
    } else {
        ""
    };
    let target = if system_wide {
        "multi-user.target"
    } else {
        "default.target"
    };
    format!(
        "[Unit]\n\
         Description=XMBL Node\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         {env_line}\
         ExecStart={exe} start --config {cfg}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy={target}\n",
        exe = exe.display(),
        cfg = config.display(),
    )
}

/// Render a macOS launchd LaunchAgent plist. Sets `XMBL_MDNS=0` only when `xmbl_mdns_off` is true.
pub fn render_launchd_plist(
    exe: &Path,
    config: &Path,
    log_file: &Path,
    xmbl_mdns_off: bool,
) -> String {
    let env_block = if xmbl_mdns_off {
        "  <key>EnvironmentVariables</key>\n  <dict>\n    <key>XMBL_MDNS</key>\n    <string>0</string>\n  </dict>\n"
    } else {
        ""
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>{LAUNCHD_LABEL}</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{exe}</string>\n\
             <string>start</string>\n\
             <string>--config</string>\n\
             <string>{cfg}</string>\n\
           </array>\n\
         {env_block}\
           <key>RunAtLoad</key>\n\
           <true/>\n\
           <key>KeepAlive</key>\n\
           <true/>\n\
           <key>StandardOutPath</key>\n\
           <string>{log}</string>\n\
           <key>StandardErrorPath</key>\n\
           <string>{log}</string>\n\
         </dict>\n\
         </plist>\n",
        exe = xml_escape(&exe.display().to_string()),
        cfg = xml_escape(&config.display().to_string()),
        log = xml_escape(&log_file.display().to_string()),
    )
}

/// Render the `@reboot` crontab line. Sets `XMBL_MDNS=0` only when `xmbl_mdns_off` is true.
pub fn render_cron_line(
    exe: &Path,
    config: &Path,
    pid_file: &Path,
    log_file: &Path,
    xmbl_mdns_off: bool,
) -> String {
    let mdns_prefix = if xmbl_mdns_off { "XMBL_MDNS=0 " } else { "" };
    format!(
        "@reboot {mdns_prefix}{} run-supervised --config {} --pid-file {} --log-file {} >/dev/null 2>&1 & {CRON_MARKER}",
        shell_quote(&exe.display().to_string()),
        shell_quote(&config.display().to_string()),
        shell_quote(&pid_file.display().to_string()),
        shell_quote(&log_file.display().to_string()),
    )
}

/// Strip any previously managed [`CRON_MARKER`] line from `existing` and optionally append `new_line`.
pub fn update_crontab_text(existing: &str, new_line: Option<&str>) -> String {
    let mut lines: Vec<&str> = existing
        .lines()
        .filter(|l| !l.contains(CRON_MARKER))
        .collect();
    if let Some(line) = new_line {
        lines.push(line);
    }
    if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    }
}

fn read_crontab() -> Result<String, String> {
    let bin =
        find_in_path("crontab").ok_or_else(|| "crontab binary not found on PATH".to_string())?;
    let out = Command::new(bin)
        .arg("-l")
        .output()
        .map_err(|e| format!("crontab -l: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        // Most `crontab -l` implementations exit non-zero when no crontab exists yet.
        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if stderr.contains("no crontab") || out.stdout.is_empty() {
            Ok(String::new())
        } else {
            Err(format!("crontab -l failed: {}", stderr.trim()))
        }
    }
}

fn write_crontab(content: &str) -> Result<(), String> {
    let bin =
        find_in_path("crontab").ok_or_else(|| "crontab binary not found on PATH".to_string())?;
    let mut child = Command::new(bin)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("crontab -: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(content.as_bytes())
            .map_err(|e| format!("crontab - write: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("crontab -: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "crontab - failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn read_meta(home: &Path) -> Option<ServiceMetadata> {
    let raw = std::fs::read_to_string(service_meta_path(home)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_meta(home: &Path, meta: &ServiceMetadata) -> Result<(), String> {
    let dir = service_state_dir(home);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let text = serde_json::to_string_pretty(meta).map_err(|e| e.to_string())? + "\n";
    std::fs::write(service_meta_path(home), text)
        .map_err(|e| format!("{}: {e}", service_meta_path(home).display()))
}

fn resolve_data_dir(opts: &ServiceOptions, config_abs: &Path) -> PathBuf {
    if let Some(d) = &opts.data_dir {
        return resolve_abs(d);
    }
    if let Ok(cfg) = load_config(config_abs) {
        if let Some(d) = cfg["data_dir"].as_str() {
            return resolve_abs(Path::new(d));
        }
    }
    resolve_abs(Path::new("./xmbl-data"))
}

/// Install the best available service supervisor without needing root.
pub fn cmd_service_install(opts: &ServiceOptions) -> Result<Value, String> {
    let home = home_dir()?;
    let exe = current_exe_abs()?;
    let config_abs = resolve_abs(&opts.config_path);
    let data_dir = resolve_data_dir(opts, &config_abs);
    let state_dir = service_state_dir(&home);
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;

    // SAFETY: geteuid never fails.
    let is_root = unsafe { libc::geteuid() } == 0;
    let detected = detect_supervisor(is_root);
    let backend = resolve_backend(opts.backend.as_deref(), detected)?;

    // Set XMBL_MDNS=0 ONLY when probe finds no LAN peers.
    let lan_peers_found = opts
        .lan_peers_found
        .unwrap_or_else(|| probe_lan_peers_found(1200));
    let xmbl_mdns_off = !lan_peers_found;

    let log_file = state_dir.join("xmbl-node.log");
    let pid_file = state_dir.join("supervisor.pid");

    let meta = match backend {
        ServiceBackend::SystemdSystem => {
            let unit_path = PathBuf::from("/etc/systemd/system").join(SYSTEMD_UNIT_NAME);
            let unit = render_systemd_unit(&exe, &config_abs, xmbl_mdns_off, true);
            std::fs::write(&unit_path, unit)
                .map_err(|e| format!("{}: {e}", unit_path.display()))?;
            let systemctl = find_in_path("systemctl")
                .ok_or_else(|| "systemctl not found on PATH".to_string())?;
            let _ = Command::new(&systemctl).arg("daemon-reload").status();
            let st = Command::new(&systemctl)
                .args(["enable", "--now", SYSTEMD_UNIT_NAME])
                .status()
                .map_err(|e| format!("systemctl enable: {e}"))?;
            if !st.success() {
                return Err(format!("systemctl enable --now {SYSTEMD_UNIT_NAME} failed"));
            }
            ServiceMetadata {
                backend,
                exe: exe.display().to_string(),
                config: config_abs.display().to_string(),
                data_dir: data_dir.display().to_string(),
                xmbl_mdns_off,
                unit_path: Some(unit_path.display().to_string()),
                pid_file: None,
                log_file: None,
                supervisor_pid: None,
            }
        }
        ServiceBackend::SystemdUser => {
            let unit_dir = home.join(".config").join("systemd").join("user");
            std::fs::create_dir_all(&unit_dir)
                .map_err(|e| format!("{}: {e}", unit_dir.display()))?;
            let unit_path = unit_dir.join(SYSTEMD_UNIT_NAME);
            let unit = render_systemd_unit(&exe, &config_abs, xmbl_mdns_off, false);
            std::fs::write(&unit_path, unit)
                .map_err(|e| format!("{}: {e}", unit_path.display()))?;
            let systemctl = find_in_path("systemctl")
                .ok_or_else(|| "systemctl not found on PATH".to_string())?;
            let _ = Command::new(&systemctl)
                .args(["--user", "daemon-reload"])
                .status();
            let st = Command::new(&systemctl)
                .args(["--user", "enable", "--now", SYSTEMD_UNIT_NAME])
                .status()
                .map_err(|e| format!("systemctl --user enable: {e}"))?;
            if !st.success() {
                return Err(format!(
                    "systemctl --user enable --now {SYSTEMD_UNIT_NAME} failed"
                ));
            }
            ServiceMetadata {
                backend,
                exe: exe.display().to_string(),
                config: config_abs.display().to_string(),
                data_dir: data_dir.display().to_string(),
                xmbl_mdns_off,
                unit_path: Some(unit_path.display().to_string()),
                pid_file: None,
                log_file: None,
                supervisor_pid: None,
            }
        }
        ServiceBackend::Launchd => {
            let agent_dir = home.join("Library").join("LaunchAgents");
            std::fs::create_dir_all(&agent_dir)
                .map_err(|e| format!("{}: {e}", agent_dir.display()))?;
            let plist_path = agent_dir.join(format!("{LAUNCHD_LABEL}.plist"));
            let plist = render_launchd_plist(&exe, &config_abs, &log_file, xmbl_mdns_off);
            std::fs::write(&plist_path, plist)
                .map_err(|e| format!("{}: {e}", plist_path.display()))?;
            if let Some(launchctl) = find_in_path("launchctl") {
                // SAFETY: getuid never fails.
                let uid = unsafe { libc::getuid() };
                let domain = format!("gui/{uid}");
                let _ = Command::new(&launchctl)
                    .args(["bootout", &format!("{domain}/{LAUNCHD_LABEL}")])
                    .output();
                let boot = Command::new(&launchctl)
                    .args(["bootstrap", &domain, &plist_path.display().to_string()])
                    .output();
                if !boot.as_ref().is_ok_and(|o| o.status.success()) {
                    let _ = Command::new(&launchctl)
                        .args(["load", "-w", &plist_path.display().to_string()])
                        .output();
                }
            }
            ServiceMetadata {
                backend,
                exe: exe.display().to_string(),
                config: config_abs.display().to_string(),
                data_dir: data_dir.display().to_string(),
                xmbl_mdns_off,
                unit_path: Some(plist_path.display().to_string()),
                pid_file: None,
                log_file: Some(log_file.display().to_string()),
                supervisor_pid: None,
            }
        }
        ServiceBackend::Cron => {
            let existing = read_crontab()?;
            let line = render_cron_line(&exe, &config_abs, &pid_file, &log_file, xmbl_mdns_off);
            let updated = update_crontab_text(&existing, Some(&line));
            write_crontab(&updated)?;
            ServiceMetadata {
                backend,
                exe: exe.display().to_string(),
                config: config_abs.display().to_string(),
                data_dir: data_dir.display().to_string(),
                xmbl_mdns_off,
                unit_path: None,
                pid_file: Some(pid_file.display().to_string()),
                log_file: Some(log_file.display().to_string()),
                supervisor_pid: None,
            }
        }
        ServiceBackend::Loop => {
            // Stop any previously running loop supervisor before spawning a fresh one.
            stop_supervisor_pid_file(&pid_file);
            let sup_pid =
                spawn_detached_supervisor(&exe, &config_abs, &pid_file, &log_file, xmbl_mdns_off)?;
            ServiceMetadata {
                backend,
                exe: exe.display().to_string(),
                config: config_abs.display().to_string(),
                data_dir: data_dir.display().to_string(),
                xmbl_mdns_off,
                unit_path: None,
                pid_file: Some(pid_file.display().to_string()),
                log_file: Some(log_file.display().to_string()),
                supervisor_pid: Some(sup_pid),
            }
        }
    };

    write_meta(&home, &meta)?;
    Ok(json!({
        "ok": true,
        "action": "install",
        "backend": meta.backend.as_str(),
        "config": meta.config,
        "data_dir": meta.data_dir,
        "xmbl_mdns_off": meta.xmbl_mdns_off,
        "lan_peers_found": lan_peers_found,
        "unit_path": meta.unit_path,
        "pid_file": meta.pid_file,
        "log_file": meta.log_file,
        "supervisor_pid": meta.supervisor_pid,
    }))
}

fn spawn_detached_supervisor(
    exe: &Path,
    config: &Path,
    pid_file: &Path,
    log_file: &Path,
    xmbl_mdns_off: bool,
) -> Result<i32, String> {
    if let Some(p) = log_file.parent() {
        std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let log_out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file)
        .map_err(|e| format!("{}: {e}", log_file.display()))?;
    let log_err = log_out.try_clone().map_err(|e| e.to_string())?;

    let mut cmd = Command::new(exe);
    cmd.args([
        "run-supervised",
        "--config",
        &config.display().to_string(),
        "--pid-file",
        &pid_file.display().to_string(),
        "--log-file",
        &log_file.display().to_string(),
    ]);
    if xmbl_mdns_off {
        cmd.env("XMBL_MDNS", "0");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    // Detach into its own session (setsid) and ignore SIGHUP (nohup semantics).
    // SAFETY: `setsid` and `signal(SIGHUP, SIG_IGN)` are async-signal-safe POSIX calls.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn run-supervised: {e}"))?;
    let pid = child.id() as i32;
    // Wait briefly for the supervisor to write its pid file (or confirm it is alive).
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if pid_file.exists() {
            break;
        }
        if !is_alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(pid)
}

fn read_pid_file(path: &Path) -> Option<i32> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|p| *p > 0)
}

fn terminate_pid(pid: i32) {
    if !is_alive(pid) {
        return;
    }
    // SAFETY: valid positive pid.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !is_alive(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if is_alive(pid) {
        // SAFETY: last-resort stop after SIGTERM grace period.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

fn stop_supervisor_pid_file(pid_file: &Path) {
    if let Some(pid) = read_pid_file(pid_file) {
        terminate_pid(pid);
    }
    let _ = std::fs::remove_file(pid_file);
}

/// Uninstall the installed service and stop any managed supervisor/daemon cleanly.
pub fn cmd_service_uninstall(opts: &ServiceOptions) -> Result<Value, String> {
    let home = home_dir()?;
    let meta = read_meta(&home);
    let backend = match (&opts.backend, &meta) {
        (Some(b), _) if b != "auto" => ServiceBackend::parse(b)?,
        (_, Some(m)) => m.backend,
        _ => {
            // SAFETY: geteuid never fails.
            let is_root = unsafe { libc::geteuid() } == 0;
            resolve_backend(None, detect_supervisor(is_root))?
        }
    };

    let state_dir = service_state_dir(&home);
    let pid_file = meta
        .as_ref()
        .and_then(|m| m.pid_file.as_deref())
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("supervisor.pid"));

    match backend {
        ServiceBackend::SystemdSystem => {
            if let Some(systemctl) = find_in_path("systemctl") {
                let _ = Command::new(&systemctl)
                    .args(["disable", "--now", SYSTEMD_UNIT_NAME])
                    .output();
                let _ = std::fs::remove_file(
                    PathBuf::from("/etc/systemd/system").join(SYSTEMD_UNIT_NAME),
                );
                let _ = Command::new(&systemctl).arg("daemon-reload").output();
            }
        }
        ServiceBackend::SystemdUser => {
            if let Some(systemctl) = find_in_path("systemctl") {
                let _ = Command::new(&systemctl)
                    .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
                    .output();
            }
            let _ = std::fs::remove_file(
                home.join(".config")
                    .join("systemd")
                    .join("user")
                    .join(SYSTEMD_UNIT_NAME),
            );
            if let Some(systemctl) = find_in_path("systemctl") {
                let _ = Command::new(&systemctl)
                    .args(["--user", "daemon-reload"])
                    .output();
            }
        }
        ServiceBackend::Launchd => {
            let plist_path = home
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{LAUNCHD_LABEL}.plist"));
            if let Some(launchctl) = find_in_path("launchctl") {
                // SAFETY: getuid never fails.
                let uid = unsafe { libc::getuid() };
                let _ = Command::new(&launchctl)
                    .args(["bootout", &format!("gui/{uid}/{LAUNCHD_LABEL}")])
                    .output();
                let _ = Command::new(&launchctl)
                    .args(["unload", &plist_path.display().to_string()])
                    .output();
            }
            let _ = std::fs::remove_file(&plist_path);
        }
        ServiceBackend::Cron => {
            if let Ok(existing) = read_crontab() {
                if existing.contains(CRON_MARKER) {
                    let cleaned = update_crontab_text(&existing, None);
                    write_crontab(&cleaned)?;
                }
            }
            stop_supervisor_pid_file(&pid_file);
        }
        ServiceBackend::Loop => {
            stop_supervisor_pid_file(&pid_file);
            if let Some(pid) = meta.as_ref().and_then(|m| m.supervisor_pid) {
                terminate_pid(pid);
            }
        }
    }

    if let Some(cfg_path) = meta.as_ref().map(|m| PathBuf::from(&m.config)) {
        if cfg_path.exists() {
            let _ = cmd_stop(&cfg_path);
        }
    }

    let _ = std::fs::remove_file(service_meta_path(&home));
    Ok(json!({
        "ok": true,
        "action": "uninstall",
        "backend": backend.as_str(),
        "installed": false,
    }))
}

/// Report the installed service backend, whether it is installed, and whether it is currently running.
pub fn cmd_service_status(opts: &ServiceOptions) -> Result<Value, String> {
    let home = home_dir()?;
    let meta = read_meta(&home);
    let backend = match (&opts.backend, &meta) {
        (Some(b), _) if b != "auto" => ServiceBackend::parse(b)?,
        (_, Some(m)) => m.backend,
        _ => {
            // SAFETY: geteuid never fails.
            let is_root = unsafe { libc::geteuid() } == 0;
            resolve_backend(None, detect_supervisor(is_root))?
        }
    };

    let state_dir = service_state_dir(&home);
    let pid_file = meta
        .as_ref()
        .and_then(|m| m.pid_file.as_deref())
        .map(PathBuf::from)
        .unwrap_or_else(|| state_dir.join("supervisor.pid"));

    let (installed, running, detail) = match backend {
        ServiceBackend::SystemdSystem => {
            let unit_exists = PathBuf::from("/etc/systemd/system")
                .join(SYSTEMD_UNIT_NAME)
                .exists();
            let active = find_in_path("systemctl")
                .and_then(|sc| {
                    Command::new(sc)
                        .args(["is-active", "--quiet", SYSTEMD_UNIT_NAME])
                        .status()
                        .ok()
                })
                .is_some_and(|s| s.success());
            (unit_exists, active, None)
        }
        ServiceBackend::SystemdUser => {
            let unit_exists = home
                .join(".config")
                .join("systemd")
                .join("user")
                .join(SYSTEMD_UNIT_NAME)
                .exists();
            let active = find_in_path("systemctl")
                .and_then(|sc| {
                    Command::new(sc)
                        .args(["--user", "is-active", "--quiet", SYSTEMD_UNIT_NAME])
                        .status()
                        .ok()
                })
                .is_some_and(|s| s.success());
            (unit_exists, active, None)
        }
        ServiceBackend::Launchd => {
            let plist_exists = home
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{LAUNCHD_LABEL}.plist"))
                .exists();
            let running = if plist_exists {
                find_in_path("launchctl")
                    .and_then(|lc| {
                        // SAFETY: getuid never fails.
                        let uid = unsafe { libc::getuid() };
                        Command::new(lc)
                            .args(["print", &format!("gui/{uid}/{LAUNCHD_LABEL}")])
                            .output()
                            .ok()
                    })
                    .is_some_and(|o| o.status.success())
            } else {
                false
            };
            (plist_exists, running, None)
        }
        ServiceBackend::Cron => {
            let cron_text = read_crontab().unwrap_or_default();
            let entry = cron_text
                .lines()
                .find(|l| l.contains(CRON_MARKER))
                .map(String::from);
            let installed = entry.is_some();
            let running = read_pid_file(&pid_file).is_some_and(is_alive);
            (installed, running, entry)
        }
        ServiceBackend::Loop => {
            let pid =
                read_pid_file(&pid_file).or_else(|| meta.as_ref().and_then(|m| m.supervisor_pid));
            let running = pid.is_some_and(is_alive);
            let installed = meta.is_some() || running;
            (
                installed,
                running,
                pid.map(|p| format!("supervisor pid {p}")),
            )
        }
    };

    Ok(json!({
        "ok": true,
        "backend": backend.as_str(),
        "installed": installed,
        "running": running,
        "config": meta.as_ref().map(|m| m.config.as_str()),
        "data_dir": meta.as_ref().map(|m| m.data_dir.as_str()),
        "xmbl_mdns_off": meta.as_ref().map(|m| m.xmbl_mdns_off),
        "supervisor_pid": read_pid_file(&pid_file).or_else(|| meta.as_ref().and_then(|m| m.supervisor_pid)),
        "detail": detail,
    }))
}

static STOP_SUPERVISOR: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_sig: libc::c_int) {
    STOP_SUPERVISOR.store(true, Ordering::SeqCst);
}

/// `xmbl-node run-supervised`: restart loop with exponential backoff (1s..60s), detached via setsid/nohup.
/// Forwards termination cleanly to its child `xmbl-node start` and exits on SIGTERM/SIGINT.
pub fn cmd_run_supervised(
    config: &Path,
    pid_file: Option<&Path>,
    _log_file: Option<&Path>,
    cli_lite: bool,
) -> Result<(), String> {
    STOP_SUPERVISOR.store(false, Ordering::SeqCst);
    // SAFETY: installing simple async-signal-safe handlers for SIGHUP/SIGTERM/SIGINT.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(
            libc::SIGTERM,
            on_stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_stop_signal as *const () as libc::sighandler_t,
        );
    }

    let my_pid = std::process::id() as i32;
    if let Some(pf) = pid_file {
        if let Some(p) = pf.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let _ = std::fs::write(pf, format!("{my_pid}\n"));
    }

    let exe = current_exe_abs()?;
    let mut backoff_ms: u64 = 1000;
    const MAX_BACKOFF_MS: u64 = 60_000;
    const RESET_UPTIME_SECS: u64 = 30;

    while !STOP_SUPERVISOR.load(Ordering::SeqCst) {
        let started = Instant::now();
        let mut cmd = Command::new(&exe);
        cmd.args([
            "start",
            "--config",
            &config.display().to_string(),
            "--ppid",
            &my_pid.to_string(),
        ]);
        if cli_lite {
            cmd.arg("--lite");
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("xmbl-node run-supervised: spawn failed: {e}");
                sleep_interruptible(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
                continue;
            }
        };

        loop {
            if STOP_SUPERVISOR.load(Ordering::SeqCst) {
                let cpid = child.id() as i32;
                terminate_pid(cpid);
                let _ = child.wait();
                break;
            }
            match child.try_wait() {
                Ok(Some(_status)) => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => break,
            }
        }

        if STOP_SUPERVISOR.load(Ordering::SeqCst) {
            break;
        }
        if started.elapsed() >= Duration::from_secs(RESET_UPTIME_SECS) {
            backoff_ms = 1000;
        }
        sleep_interruptible(Duration::from_millis(backoff_ms));
        backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
    }

    if let Some(pf) = pid_file {
        let _ = std::fs::remove_file(pf);
    }
    Ok(())
}

fn sleep_interruptible(dur: Duration) {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline && !STOP_SUPERVISOR.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_plist_and_cron_generators_set_mdns_zero_only_when_no_lan_peers() {
        let exe = Path::new("/usr/local/bin/xmbl-node");
        let cfg = Path::new("/home/u/.xmbl/config.node.json");
        let pid = Path::new("/home/u/.xmbl/service/supervisor.pid");
        let log = Path::new("/home/u/.xmbl/service/xmbl-node.log");

        let sys_off = render_systemd_unit(exe, cfg, true, true);
        let sys_on = render_systemd_unit(exe, cfg, false, false);
        assert!(sys_off.contains("Environment=\"XMBL_MDNS=0\""));
        assert!(sys_off.contains("WantedBy=multi-user.target"));
        assert!(!sys_on.contains("XMBL_MDNS"));
        assert!(sys_on.contains("WantedBy=default.target"));

        let pl_off = render_launchd_plist(exe, cfg, log, true);
        let pl_on = render_launchd_plist(exe, cfg, log, false);
        assert!(pl_off.contains("<key>XMBL_MDNS</key>"));
        assert!(!pl_on.contains("XMBL_MDNS"));

        let cr_off = render_cron_line(exe, cfg, pid, log, true);
        let cr_on = render_cron_line(exe, cfg, pid, log, false);
        assert!(cr_off.starts_with("@reboot XMBL_MDNS=0 "));
        assert!(cr_off.ends_with(CRON_MARKER));
        assert!(cr_on.starts_with("@reboot '"));
        assert!(!cr_on.contains("XMBL_MDNS=0"));

        let existing = "0 * * * * /usr/bin/backup\n@reboot old # xmbl-node-service\n";
        let updated = update_crontab_text(existing, Some(&cr_off));
        assert!(updated.contains("0 * * * * /usr/bin/backup"));
        assert_eq!(updated.matches(CRON_MARKER).count(), 1);
        assert!(updated.contains(&cr_off));

        let removed = update_crontab_text(&updated, None);
        assert!(removed.contains("0 * * * * /usr/bin/backup"));
        assert!(!removed.contains(CRON_MARKER));
    }
}
