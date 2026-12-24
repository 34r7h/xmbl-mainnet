//! `xmbl-node <start|stop|status|call> [--config <path>] [--ppid <pid>]` — the storage and compute node daemon. See
//! `xmbl_core::daemon`.
#[cfg(unix)]
fn main() {
    use std::path::PathBuf;
    use xmbl_core::daemon;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_default();
    let cfg = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1))
        .map_or_else(|| PathBuf::from("./config.node.json"), PathBuf::from);
    // `--ppid <pid>`: the launcher to outlive never (the coordinator passes its own pid); see `detach`.
    let ppid = args
        .iter()
        .position(|a| a == "--ppid")
        .and_then(|i| args.get(i + 1))
        .and_then(|p| p.parse::<i32>().ok())
        .filter(|p| *p > 0);
    let cli_lite = args.iter().any(|a| a == "--lite");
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
        // `xmbl-node call '<json>'`: one control-socket request, e.g. '{"op":"compute_capacity"}'.
        "call" => {
            let req = args
                .get(1)
                .filter(|a| !a.starts_with("--"))
                .cloned()
                .unwrap_or_else(|| r#"{"op":"status"}"#.into());
            let req: serde_json::Value =
                serde_json::from_str(&req).unwrap_or_else(|e| fail(format!("request: {e}")));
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
        _ => fail(
            "usage: xmbl-node <start|stop|status|call> [--config <path>] [--ppid <pid>] [--lite]"
                .into(),
        ),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("xmbl-node: the daemon runs on unix hosts only (it serves a unix control socket)");
    std::process::exit(1);
}
