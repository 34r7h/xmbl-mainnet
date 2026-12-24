//! `xmbl-node <start|stop|status|call|probe|init|service|run-supervised> ...` — the XMBL node daemon and
//! zero-friction onboarding CLI. See `xmbl_core::{daemon, probe, service}`.
#[cfg(unix)]
fn main() {
    use std::path::PathBuf;
    use xmbl_core::{daemon, probe, service};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_default();

    let arg_val = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let has_flag = |flag: &str| -> bool { args.iter().any(|a| a == flag) };

    let cfg =
        arg_val("--config").map_or_else(|| PathBuf::from("./config.node.json"), PathBuf::from);
    // `--ppid <pid>`: the launcher to outlive never (the coordinator passes its own pid); see `detach`.
    let ppid = arg_val("--ppid")
        .and_then(|p| p.parse::<i32>().ok())
        .filter(|p| *p > 0);
    let cli_lite = has_flag("--lite");
    let fail = |e: String| -> ! {
        eprintln!("xmbl-node: {e}");
        std::process::exit(1)
    };

    match cmd.as_str() {
        "start" => daemon::cmd_start_with_mode(&cfg, ppid, cli_lite).unwrap_or_else(|e| fail(e)),
        "stop" => println!("{}", daemon::cmd_stop(&cfg).unwrap_or_else(|e| fail(e))),
        "status" => {
            let s = daemon::cmd_status(&cfg).unwrap_or_else(|e| fail(e));
            println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
        }
        // `xmbl-node call '<json>'` or shorthand `xmbl-node call <op>` (e.g. `xmbl-node call debug.mem`).
        "call" => {
            let raw = args
                .get(1)
                .filter(|a| !a.starts_with("--"))
                .cloned()
                .unwrap_or_else(|| r#"{"op":"status"}"#.into());
            let trimmed = raw.trim();
            let req: serde_json::Value = if !trimmed.is_empty()
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            {
                serde_json::json!({ "op": trimmed })
            } else {
                serde_json::from_str(&raw).unwrap_or_else(|e| fail(format!("request: {e}")))
            };
            let c = daemon::load_config(&cfg).unwrap_or_else(|e| fail(e));
            let dir =
                std::path::Path::new(c["data_dir"].as_str().unwrap_or("./xmbl-data")).to_path_buf();
            let r = daemon::control_request(
                &daemon::sock_file(&dir),
                &req,
                std::time::Duration::from_secs(30),
            )
            .unwrap_or_else(|e| fail(e));
            println!("{r}");
        }
        "probe" => {
            let data_dir = arg_val("--data-dir")
                .map(PathBuf::from)
                .or_else(|| {
                    daemon::load_config(&cfg)
                        .ok()
                        .and_then(|c| c["data_dir"].as_str().map(PathBuf::from))
                })
                .unwrap_or_else(|| PathBuf::from("./xmbl-data"));
            let timeout_ms = arg_val("--timeout-ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5000);
            let opts = probe::ProbeOptions {
                data_dir,
                timeout_ms,
                seeds: None,
                skip_lan_probe: has_flag("--no-lan-probe"),
                allow_loopback_autonat: false,
            };
            let report = probe::cmd_probe(&opts).unwrap_or_else(|e| fail(e));
            if has_flag("--json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                println!(
                    "os={} arch={} cpus={} free_mem={}MB free_disk={}MB kvm={} virt={} persistent={} rustc_ok={} supervisor={} nat={} mode={}",
                    report.os,
                    report.arch,
                    report.cpus,
                    report.free_mem_mb,
                    report.free_disk_mb,
                    report.kvm,
                    report.virt,
                    report.data_dir_persistent,
                    report.toolchain.meets_min,
                    report.supervisor,
                    report.network.nat_status,
                    report.recommended["mode"].as_str().unwrap_or("full"),
                );
            }
        }
        "init" => {
            let data_dir = arg_val("--data-dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./xmbl-data"));
            let identity_path = arg_val("--identity-path").map(PathBuf::from);
            let timeout_ms = arg_val("--timeout-ms")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5000);
            let roles = arg_val("--roles")
                .map(|r| r.split(',').map(|s| s.trim().to_string()).collect::<Vec<_>>());
            let parse_u64 = |flag: &str| -> Option<u64> {
                arg_val(flag).map(|v| {
                    v.parse::<u64>()
                        .unwrap_or_else(|_| fail(format!("{flag} must be a non-negative integer")))
                })
            };
            let opts = probe::InitOptions {
                config_path: cfg,
                data_dir: data_dir.clone(),
                identity_path,
                force: has_flag("--force"),
                overrides: probe::InitOverrides {
                    roles,
                    disk_mb: parse_u64("--disk-mb"),
                    mem_mb: parse_u64("--mem-mb"),
                    max_slots: parse_u64("--max-slots"),
                    lite: cli_lite,
                },
                probe: probe::ProbeOptions {
                    data_dir,
                    timeout_ms,
                    seeds: None,
                    skip_lan_probe: has_flag("--no-lan-probe"),
                    allow_loopback_autonat: false,
                },
            };
            let written = probe::cmd_init(&opts).unwrap_or_else(|e| fail(e));
            println!("{}", written.display());
        }
        "service" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            let opts = service::ServiceOptions {
                config_path: cfg,
                data_dir: arg_val("--data-dir").map(PathBuf::from),
                backend: arg_val("--backend"),
                lan_peers_found: None,
            };
            let res = match sub {
                "install" => service::cmd_service_install(&opts),
                "uninstall" => service::cmd_service_uninstall(&opts),
                "status" => service::cmd_service_status(&opts),
                _ => Err("usage: xmbl-node service <install|uninstall|status> [--config <path>] [--data-dir <path>] [--backend <name>]".into()),
            }
            .unwrap_or_else(|e| fail(e));
            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        }
        "run-supervised" => {
            let pid_file = arg_val("--pid-file").map(PathBuf::from);
            let log_file = arg_val("--log-file").map(PathBuf::from);
            service::cmd_run_supervised(&cfg, pid_file.as_deref(), log_file.as_deref(), cli_lite)
                .unwrap_or_else(|e| fail(e));
        }
        _ => fail(
            "usage: xmbl-node <start|stop|status|call|probe|init|service|run-supervised> [--config <path>] [--ppid <pid>] [--lite]"
                .into(),
        ),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("xmbl-node: the daemon runs on unix hosts only (it serves a unix control socket)");
    std::process::exit(1);
}
