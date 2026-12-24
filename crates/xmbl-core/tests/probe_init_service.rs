//! Integration tests for `xmbl-node probe --json`, `xmbl-node init --auto`, and
//! `xmbl-node service install|uninstall|status` (plus `run-supervised`).
//!
//! Loopback only (`XMBL_MDNS=0`, `XMBL_BOOTSTRAP_PEERS=""` for anything that dials, or an ephemeral
//! loopback seed), `HOME=scratch`, fake `crontab` on `PATH` (never touching real crontab), all scratch
//! cleaned up on exit.
#![cfg(all(feature = "net", unix))]

use futures::executor::block_on;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use xmbl_core::daemon::{is_alive, PUBLISHED_SEEDS};
use xmbl_core::node_config::validate_config;
use xmbl_core::probe::{
    classify_data_dir_persistent, classify_virt, detect_supervisor_with,
    parse_proc_mounts_for_path, parse_semver_triple, recommend, rustc_meets_min, RecommendInput,
    VirtHints, MIN_RUSTC_VERSION,
};
use xmbl_networking::net::{Keypair, NetNode, NodeOptions};

const BIN: &str = env!("CARGO_BIN_EXE_xmbl-node");

static SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xp-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn base_cmd(home: &Path, lock: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.env("HOME", home)
        .env("XMBL_MDNS", "0")
        .env("XMBL_BOOTSTRAP_PEERS", "")
        .env("XMBL_MACHINE_LOCK", lock)
        .env("XMBL_ALLOW_COLOCATED_NODES", "1");
    c
}

/// Write a fake `crontab` script in `bin_dir/crontab` backed by `store_file` and logging invocations to `log_file`.
fn install_fake_crontab(bin_dir: &Path, store_file: &Path, log_file: &Path) {
    std::fs::create_dir_all(bin_dir).unwrap();
    let script = format!(
        "#!/bin/sh\n\
         STORE='{store}'\n\
         LOG='{log}'\n\
         echo \"$*\" >> \"$LOG\"\n\
         if [ \"$1\" = \"-l\" ]; then\n\
           if [ -f \"$STORE\" ]; then\n\
             /bin/cat \"$STORE\"\n\
             exit 0\n\
           else\n\
             echo \"no crontab for user\" >&2\n\
             exit 1\n\
           fi\n\
         elif [ \"$1\" = \"-\" ]; then\n\
           /bin/cat > \"$STORE\"\n\
           exit 0\n\
         fi\n\
         echo \"unexpected args: $*\" >&2\n\
         exit 2\n",
        store = store_file.display(),
        log = log_file.display(),
    );
    let path = bin_dir.join("crontab");
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn probe_json_schema_and_loopback_seed_autonat() {
    let root = scratch("probe-schema");
    let data_dir = root.join("nested").join("xmbl-data");
    let lock = root.join("node.lock");

    // 1. Offline probe (XMBL_BOOTSTRAP_PEERS="" dials nothing) — verify full JSON schema.
    let out = base_cmd(&root, &lock)
        .args([
            "probe",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "probe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();

    assert!(report["os"].is_string(), "{report}");
    assert!(report["arch"].is_string(), "{report}");
    assert!(report["cpus"].as_u64().unwrap_or(0) >= 1, "{report}");
    assert!(report["free_mem_bytes"].is_u64(), "{report}");
    assert!(report["free_mem_mb"].is_u64(), "{report}");
    assert!(report["free_disk_bytes"].is_u64(), "{report}");
    assert!(report["free_disk_mb"].is_u64(), "{report}");
    assert!(report["disk_probe_path"].is_string(), "{report}");
    assert!(report["kvm"].is_boolean(), "{report}");
    assert!(report["is_root"].is_boolean(), "{report}");
    assert!(
        ["systemd-system", "systemd-user", "launchd", "cron", "none"]
            .contains(&report["supervisor"].as_str().unwrap_or("")),
        "unexpected supervisor: {report}"
    );
    assert!(
        ["bare-metal", "vm", "container"].contains(&report["virt"].as_str().unwrap_or("")),
        "unexpected virt: {report}"
    );
    assert!(report["data_dir_persistent"].is_boolean(), "{report}");
    assert!(
        report["toolchain"]["cargo"]["present"].is_boolean(),
        "{report}"
    );
    assert!(
        report["toolchain"]["rustc"]["present"].is_boolean(),
        "{report}"
    );
    assert_eq!(
        report["toolchain"]["min_rustc"],
        json!(MIN_RUSTC_VERSION),
        "{report}"
    );
    assert!(report["toolchain"]["meets_min"].is_boolean(), "{report}");
    assert_eq!(
        parse_semver_triple("rustc 1.85.1 (4eb161250 2025-03-15)"),
        Some((1, 85, 1))
    );
    assert!(!rustc_meets_min(
        Some("rustc 1.85.1 (4eb161250 2025-03-15)"),
        MIN_RUSTC_VERSION
    ));
    assert!(rustc_meets_min(
        Some("rustc 1.88.0 (6b00bc388 2025-06-23)"),
        MIN_RUSTC_VERSION
    ));
    assert!(rustc_meets_min(
        Some("rustc 1.90.0-nightly (abc1234 2025-08-01)"),
        MIN_RUSTC_VERSION
    ));
    assert!(!rustc_meets_min(None, MIN_RUSTC_VERSION));

    let net = &report["network"];
    assert_eq!(net["outbound"], json!([]), "{report}");
    assert_eq!(net["any_seed_reachable"], json!(false), "{report}");
    assert_eq!(net["inbound_reachable"], json!(false), "{report}");
    assert_eq!(net["nat_status"], json!("unknown"), "{report}");
    assert!(net["lan_peers"].is_array(), "{report}");
    assert_eq!(net["lan_peers_found"], json!(false), "{report}");

    let rec = &report["recommended"];
    assert!(
        matches!(rec["mode"].as_str(), Some("full" | "lite")),
        "{rec}"
    );
    assert_eq!(rec["roles"]["relay"], json!(true), "{rec}");
    assert!(rec["resource_caps"]["disk_mb"].is_u64(), "{rec}");
    assert!(rec["resource_caps"]["compute_mem_mb"].is_u64(), "{rec}");
    assert!(rec["compute_slots"]["max_slots"].is_u64(), "{rec}");
    assert!(rec["listen_addrs"].is_array(), "{rec}");
    assert!(rec["announce_addrs"].is_array(), "{rec}");

    // 2. Loopback seed probe — verify per-seed outbound reachability and libp2p AutoNAT dial-back.
    let seed = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            relay_server: true,
            autonat_only_global_ips: false,
            autonat_boot_delay: Duration::from_millis(100),
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let seed_addr = block_on(seed.addrs()).unwrap()[0].to_string();
    let seed_peer = seed.peer_id().to_string();

    let out2 = base_cmd(&root, &lock)
        .env("XMBL_BOOTSTRAP_PEERS", &seed_addr)
        .args([
            "probe",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
            "--timeout-ms",
            "5000",
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "loopback probe failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let r2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(
        r2["network"]["outbound"].as_array().unwrap().len(),
        1,
        "{r2}"
    );
    assert_eq!(
        r2["network"]["outbound"][0]["addr"],
        json!(seed_addr),
        "{r2}"
    );
    assert_eq!(
        r2["network"]["outbound"][0]["reachable"],
        json!(true),
        "{r2}"
    );
    assert_eq!(
        r2["network"]["outbound"][0]["peer_id"],
        json!(seed_peer),
        "{r2}"
    );
    assert!(r2["network"]["outbound"][0]["rtt_ms"].is_u64(), "{r2}");
    assert_eq!(r2["network"]["any_seed_reachable"], json!(true), "{r2}");
    assert_eq!(r2["network"]["inbound_reachable"], json!(true), "{r2}");
    assert_eq!(r2["network"]["nat_status"], json!("public"), "{r2}");
    assert!(r2["network"]["public_addr"].is_string(), "{r2}");
    assert_eq!(
        r2["recommended"]["listen_addrs"],
        json!(["/ip4/0.0.0.0/tcp/4001"]),
        "{r2}"
    );

    seed.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn recommended_values_for_synthetic_inputs() {
    // 1. No KVM -> compute_slots.max_slots == 0.
    let no_kvm = recommend(&RecommendInput {
        cpus: 8,
        free_mem_mb: 16_384,
        free_disk_mb: 100_000,
        kvm: false,
        inbound_reachable: true,
        nat_status: "public".into(),
        public_addr: Some("/ip4/203.0.113.42/tcp/51000".into()),
        observed_addr: None,
        relay_seed: None,
    });
    assert_eq!(no_kvm["mode"], json!("full"));
    assert_eq!(no_kvm["roles"]["storage"], json!(true));
    assert_eq!(no_kvm["roles"]["compute"], json!(true));
    assert_eq!(no_kvm["roles"]["relay"], json!(true));
    assert_eq!(no_kvm["compute_slots"]["max_slots"], json!(0));
    assert_eq!(no_kvm["compute_slots"]["slot_mem_mb"], json!(0));
    assert_eq!(no_kvm["resource_caps"]["disk_mb"], json!(50_000));
    assert_eq!(no_kvm["resource_caps"]["compute_mem_mb"], json!(8_192));
    assert_eq!(no_kvm["listen_addrs"], json!(["/ip4/0.0.0.0/tcp/4001"]));
    assert_eq!(
        no_kvm["announce_addrs"],
        json!(["/ip4/203.0.113.42/tcp/4001"])
    );

    // 2. 900 MB RAM -> lite mode (relay only, no storage/compute, max_slots 0).
    let low_ram = recommend(&RecommendInput {
        cpus: 4,
        free_mem_mb: 900,
        free_disk_mb: 50_000,
        kvm: true,
        inbound_reachable: false,
        nat_status: "private".into(),
        public_addr: None,
        observed_addr: None,
        relay_seed: Some(PUBLISHED_SEEDS[0].into()),
    });
    assert_eq!(low_ram["mode"], json!("lite"));
    assert_eq!(low_ram["roles"]["relay"], json!(true));
    assert_eq!(low_ram["roles"]["storage"], json!(false));
    assert_eq!(low_ram["roles"]["compute"], json!(false));
    assert_eq!(low_ram["compute_slots"]["max_slots"], json!(0));

    // 3. Low disk (< 2 GB) -> lite mode.
    let low_disk = recommend(&RecommendInput {
        cpus: 4,
        free_mem_mb: 8_192,
        free_disk_mb: 1_500,
        kvm: true,
        inbound_reachable: true,
        nat_status: "public".into(),
        public_addr: None,
        observed_addr: None,
        relay_seed: None,
    });
    assert_eq!(low_disk["mode"], json!("lite"));
    assert_eq!(low_disk["roles"]["storage"], json!(false));
    assert_eq!(low_disk["roles"]["relay"], json!(true));

    // 4. NAT -> tcp/0 + /p2p-circuit relay through the seed.
    let nat = recommend(&RecommendInput {
        cpus: 4,
        free_mem_mb: 8_192,
        free_disk_mb: 60_000,
        kvm: true,
        inbound_reachable: false,
        nat_status: "private".into(),
        public_addr: None,
        observed_addr: Some("/ip4/198.51.100.5/tcp/45555".into()),
        relay_seed: Some(PUBLISHED_SEEDS[0].into()),
    });
    assert_eq!(nat["mode"], json!("full"));
    assert_eq!(
        nat["listen_addrs"],
        json!(["/ip4/0.0.0.0/tcp/0", "/p2p-circuit"])
    );
    assert_eq!(
        nat["announce_addrs"],
        json!([format!("{}/p2p-circuit", PUBLISHED_SEEDS[0])])
    );
    assert_eq!(nat["compute_slots"]["max_slots"], json!(3));

    // 5. Supervisor priority order (without root).
    assert_eq!(
        detect_supervisor_with("linux", true, true, true, false, false, true),
        "systemd-system"
    );
    assert_eq!(
        detect_supervisor_with("linux", false, true, true, true, false, true),
        "systemd-user"
    );
    assert_eq!(
        detect_supervisor_with("linux", false, true, true, false, false, true),
        "cron"
    );
    assert_eq!(
        detect_supervisor_with("linux", false, false, false, false, false, false),
        "none"
    );
    assert_eq!(
        detect_supervisor_with("macos", false, false, false, false, true, true),
        "launchd"
    );
    assert_eq!(
        detect_supervisor_with("macos", false, false, false, false, false, true),
        "cron"
    );
}

#[test]
fn addition_a_virt_and_data_dir_persistent_classification() {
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
            cgroup_text: Some("12:memory:/docker/abc123\n".into()),
            ..Default::default()
        }),
        "container"
    );
    assert_eq!(
        classify_virt(&VirtHints {
            systemd_detect_virt: Some("podman".into()),
            ..Default::default()
        }),
        "container"
    );
    assert_eq!(
        classify_virt(&VirtHints {
            systemd_detect_virt: Some("qemu".into()),
            ..Default::default()
        }),
        "vm"
    );
    assert_eq!(
        classify_virt(&VirtHints {
            dmi_product_name: Some("Google Compute Engine".into()),
            ..Default::default()
        }),
        "vm"
    );
    assert_eq!(
        classify_virt(&VirtHints {
            macos_hv_vmm_present: true,
            ..Default::default()
        }),
        "vm"
    );
    assert_eq!(classify_virt(&VirtHints::default()), "bare-metal");

    // Persistence classification.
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
        Some("/data"),
        "container"
    ));
    assert!(classify_data_dir_persistent(
        Some("apfs"),
        Some("/"),
        "bare-metal"
    ));

    let mounts = "overlay / overlay rw 0 0\n\
                  tmpfs /run tmpfs rw 0 0\n\
                  /dev/nvme0n1p1 /mnt/xmbl ext4 rw 0 0\n";
    assert_eq!(
        parse_proc_mounts_for_path(mounts, Path::new("/mnt/xmbl/node")),
        Some(("/mnt/xmbl".into(), "ext4".into()))
    );
    assert_eq!(
        parse_proc_mounts_for_path(mounts, Path::new("/run/xmbl")),
        Some(("/run".into(), "tmpfs".into()))
    );
    assert_eq!(
        parse_proc_mounts_for_path(mounts, Path::new("/var/xmbl")),
        Some(("/".into(), "overlay".into()))
    );
}

#[test]
fn init_auto_passes_validate_config_refuses_overwrite_and_honors_owner_overrides() {
    let root = scratch("init-auto");
    let cfg_path = root.join("config.node.json");
    let data_dir = root.join("data");
    let lock = root.join("node.lock");

    // 1. Fresh `init --auto` writes a valid config and prints the path.
    let out = base_cmd(&root, &lock)
        .args([
            "init",
            "--auto",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init --auto failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        cfg_path.display().to_string()
    );
    let raw1 = std::fs::read_to_string(&cfg_path).unwrap();
    let cfg1: Value = serde_json::from_str(&raw1).unwrap();
    assert!(
        validate_config(&cfg1).is_empty(),
        "generated config must pass validate_config: {:?}",
        validate_config(&cfg1)
    );
    assert_eq!(cfg1["data_dir"], json!(data_dir.display().to_string()));
    assert_eq!(cfg1["roles"]["relay"], json!(true));

    // 2. Refuses to overwrite existing config without --force.
    let refuse = base_cmd(&root, &lock)
        .args([
            "init",
            "--auto",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        !refuse.status.success(),
        "init must refuse overwrite without --force"
    );
    assert_eq!(
        std::fs::read_to_string(&cfg_path).unwrap(),
        raw1,
        "existing config must remain untouched"
    );

    // 3. Addition (d): owner overrides (--roles, --disk-mb, --mem-mb, --max-slots) beat probe results.
    let ov = base_cmd(&root, &lock)
        .args([
            "init",
            "--auto",
            "--force",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
            "--roles",
            "storage,relay",
            "--disk-mb",
            "4096",
            "--mem-mb",
            "2048",
            "--max-slots",
            "3",
        ])
        .output()
        .unwrap();
    assert!(
        ov.status.success(),
        "init with overrides failed: {}",
        String::from_utf8_lossy(&ov.stderr)
    );
    let cfg2: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(validate_config(&cfg2).is_empty(), "{cfg2}");
    assert_eq!(cfg2["mode"], json!("full"));
    assert_eq!(cfg2["roles"]["storage"], json!(true));
    assert_eq!(cfg2["roles"]["relay"], json!(true));
    assert_eq!(cfg2["roles"]["compute"], json!(false));
    assert_eq!(cfg2["resource_caps"]["disk_mb"], json!(4096));
    assert_eq!(cfg2["resource_caps"]["compute_mem_mb"], json!(2048));
    assert_eq!(cfg2["compute_slots"]["max_slots"], json!(3));

    // 4. Relative --data-dir / omitted --identity-path must be written as absolute paths, and
    // reachable seeds probed during `init --auto` must be written to `bootstrap_peers`.
    let seed = NetNode::start(
        Keypair::generate_ed25519(),
        NodeOptions {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            mdns: false,
            relay_server: true,
            autonat_only_global_ips: false,
            autonat_boot_delay: Duration::from_millis(100),
            ..NodeOptions::default()
        },
    )
    .unwrap();
    let seed_addr = block_on(seed.addrs()).unwrap()[0].to_string();
    let rel_cwd = root.join("workcwd");
    std::fs::create_dir_all(&rel_cwd).unwrap();
    let rel_cfg = rel_cwd.join("config.rel.json");
    let out_rel = base_cmd(&root, &lock)
        .current_dir(&rel_cwd)
        .env(
            "XMBL_BOOTSTRAP_PEERS",
            format!("{seed_addr},/ip4/127.0.0.1/tcp/1"),
        )
        .args([
            "init",
            "--auto",
            "--config",
            &rel_cfg.display().to_string(),
            "--data-dir",
            "./xmbl-data",
            "--timeout-ms",
            "5000",
        ])
        .output()
        .unwrap();
    assert!(
        out_rel.status.success(),
        "relative init --auto failed: {}",
        String::from_utf8_lossy(&out_rel.stderr)
    );
    let cfg_rel: Value = serde_json::from_str(&std::fs::read_to_string(&rel_cfg).unwrap()).unwrap();
    assert!(validate_config(&cfg_rel).is_empty(), "{cfg_rel}");
    let dd = Path::new(cfg_rel["data_dir"].as_str().unwrap());
    let idp = Path::new(cfg_rel["identity_path"].as_str().unwrap());
    assert!(
        dd.is_absolute(),
        "data_dir must be absolute, got {}",
        dd.display()
    );
    assert!(
        !dd.display().to_string().contains("/./"),
        "data_dir must be normalized, got {}",
        dd.display()
    );
    assert!(
        dd.ends_with("workcwd/xmbl-data"),
        "data_dir should resolve against cwd, got {}",
        dd.display()
    );
    assert!(
        idp.is_absolute(),
        "identity_path must be absolute, got {}",
        idp.display()
    );
    assert_eq!(
        idp,
        dd.join("node").join("xmbl.json"),
        "identity_path should derive from absolute data_dir"
    );
    assert_eq!(
        cfg_rel["bootstrap_peers"],
        json!([seed_addr]),
        "bootstrap_peers must include only reachable seeds: {cfg_rel}"
    );
    seed.shutdown();
    assert!(cfg2["compute_slots"]["slot_mem_mb"].as_u64().unwrap() > 0);

    // 4. Addition (d): `--lite` override beats probe results even on a large host.
    let lite_ov = base_cmd(&root, &lock)
        .args([
            "init",
            "--auto",
            "--force",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
            "--lite",
            "--disk-mb",
            "32",
            "--mem-mb",
            "32",
        ])
        .output()
        .unwrap();
    assert!(
        lite_ov.status.success(),
        "init --lite failed: {}",
        String::from_utf8_lossy(&lite_ov.stderr)
    );
    let cfg3: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(validate_config(&cfg3).is_empty(), "{cfg3}");
    assert_eq!(cfg3["mode"], json!("lite"));
    assert_eq!(cfg3["roles"]["relay"], json!(true));
    assert_eq!(cfg3["roles"]["storage"], json!(false));
    assert_eq!(cfg3["roles"]["compute"], json!(false));
    assert_eq!(cfg3["resource_caps"]["disk_mb"], json!(32));
    assert_eq!(cfg3["resource_caps"]["compute_mem_mb"], json!(32));
    assert_eq!(cfg3["compute_slots"]["max_slots"], json!(0));

    // 5. Invalid owner combo (`--lite --roles storage`) is rejected.
    let bad = base_cmd(&root, &lock)
        .args([
            "init",
            "--auto",
            "--force",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
            "--lite",
            "--roles",
            "storage",
        ])
        .output()
        .unwrap();
    assert!(
        !bad.status.success(),
        "--lite + --roles storage must fail validation"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn addition_e_probe_and_init_never_persist_or_install_services() {
    let root = scratch("no-persist");
    let home = root.join("home");
    let fake_bin = root.join("fake-bin");
    let cron_store = root.join("fake-crontab.txt");
    let cron_log = root.join("fake-crontab.log");
    let cfg_path = root.join("config.node.json");
    let data_dir = root.join("data");
    let lock = root.join("node.lock");

    std::fs::create_dir_all(&home).unwrap();
    install_fake_crontab(&fake_bin, &cron_store, &cron_log);

    let p = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "probe",
            "--json",
            "--data-dir",
            &data_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(p.status.success(), "{}", String::from_utf8_lossy(&p.stderr));

    let i = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "init",
            "--auto",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(i.status.success(), "{}", String::from_utf8_lossy(&i.stderr));

    // Neither probe nor init may touch crontab, write service state, or create unit/plist files.
    assert!(!cron_log.exists(), "probe/init must never invoke crontab");
    assert!(!cron_store.exists(), "probe/init must never write crontab");
    assert!(
        !home.join(".xmbl").join("service").exists(),
        "probe/init must never create ~/.xmbl/service"
    );
    assert!(!home.join("Library").join("LaunchAgents").exists());
    assert!(!home.join(".config").join("systemd").exists());

    let st = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "service",
            "status",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_v: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_v["installed"], json!(false), "{st_v}");
    assert_eq!(st_v["running"], json!(false), "{st_v}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn service_cron_install_uninstall_roundtrip_with_fake_crontab() {
    let root = scratch("svc-cron");
    let home = root.join("home");
    let fake_bin = root.join("fake-bin");
    let cron_store = root.join("fake-crontab.txt");
    let cron_log = root.join("fake-crontab.log");
    let cfg_path = root.join("config.node.json");
    let data_dir = root.join("data");
    let lock = root.join("node.lock");

    std::fs::create_dir_all(&home).unwrap();
    install_fake_crontab(&fake_bin, &cron_store, &cron_log);
    // Pre-populate a user cron entry to prove install/uninstall never clobbers unrelated entries.
    std::fs::write(&cron_store, "0 3 * * * /usr/bin/keep-me\n").unwrap();

    // Generate a valid config first.
    let init = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "init",
            "--auto",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
            "--lite",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Install service: PATH only has fake_bin (with fake crontab), so auto-detection selects "cron".
    let inst = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "service",
            "install",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "{}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_v: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_v["backend"], json!("cron"), "{inst_v}");
    assert_eq!(inst_v["xmbl_mdns_off"], json!(true), "{inst_v}");

    let cron_after_install = std::fs::read_to_string(&cron_store).unwrap();
    assert!(cron_after_install.contains("0 3 * * * /usr/bin/keep-me"));
    assert!(cron_after_install.contains("@reboot XMBL_MDNS=0 "));
    assert!(cron_after_install.contains("run-supervised"));
    assert!(cron_after_install.contains("# xmbl-node-service"));

    // Status reports installed=true on cron backend.
    let st = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "service",
            "status",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_v: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_v["backend"], json!("cron"), "{st_v}");
    assert_eq!(st_v["installed"], json!(true), "{st_v}");

    // Second install is idempotent (exactly one managed line).
    let inst2 = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "service",
            "install",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(inst2.status.success());
    let cron_after_reinstall = std::fs::read_to_string(&cron_store).unwrap();
    assert_eq!(
        cron_after_reinstall.matches("# xmbl-node-service").count(),
        1,
        "{cron_after_reinstall}"
    );

    // Uninstall removes only the managed line and preserves the existing user entry.
    let un = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "service",
            "uninstall",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        un.status.success(),
        "{}",
        String::from_utf8_lossy(&un.stderr)
    );
    let cron_after_uninstall = std::fs::read_to_string(&cron_store).unwrap();
    assert!(cron_after_uninstall.contains("0 3 * * * /usr/bin/keep-me"));
    assert!(!cron_after_uninstall.contains("# xmbl-node-service"));

    let st2 = base_cmd(&home, &lock)
        .env("PATH", &fake_bin)
        .args([
            "service",
            "status",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    let st2_v: Value = serde_json::from_slice(&st2.stdout).unwrap();
    assert_eq!(st2_v["installed"], json!(false), "{st2_v}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn service_loop_install_uninstall_roundtrip_under_scratch_home() {
    let root = scratch("svc-loop");
    let home = root.join("home");
    let empty_bin = root.join("empty-bin");
    let cfg_path = root.join("config.node.json");
    let data_dir = root.join("data");
    let lock = root.join("node.lock");

    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&empty_bin).unwrap();

    // Generate a valid lite config pointing at loopback (no external dials).
    let init = base_cmd(&home, &lock)
        .env("PATH", &empty_bin)
        .args([
            "init",
            "--auto",
            "--config",
            &cfg_path.display().to_string(),
            "--data-dir",
            &data_dir.display().to_string(),
            "--lite",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Patch listen_addrs to pure loopback 127.0.0.1:0 so the supervised child stays loopback-only.
    let mut cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg["listen_addrs"] = json!(["/ip4/127.0.0.1/tcp/0"]);
    cfg["announce_addrs"] = json!([]);
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    // Empty PATH -> no systemd, no launchctl, no crontab -> auto-selects "loop" backend.
    let inst = base_cmd(&home, &lock)
        .env("PATH", &empty_bin)
        .args([
            "service",
            "install",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "{}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_v: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_v["backend"], json!("loop"), "{inst_v}");
    assert_eq!(inst_v["xmbl_mdns_off"], json!(true), "{inst_v}");
    let sup_pid = inst_v["supervisor_pid"].as_i64().unwrap() as i32;
    assert!(
        sup_pid > 0 && is_alive(sup_pid),
        "supervisor pid must be alive: {inst_v}"
    );

    // Status reports installed=true and running=true.
    let st = base_cmd(&home, &lock)
        .env("PATH", &empty_bin)
        .args([
            "service",
            "status",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_v: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_v["backend"], json!("loop"), "{st_v}");
    assert_eq!(st_v["installed"], json!(true), "{st_v}");
    assert_eq!(st_v["running"], json!(true), "{st_v}");

    // Wait briefly so the supervised child node starts up too, then uninstall cleanly.
    std::thread::sleep(Duration::from_millis(600));
    let un = base_cmd(&home, &lock)
        .env("PATH", &empty_bin)
        .args([
            "service",
            "uninstall",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        un.status.success(),
        "{}",
        String::from_utf8_lossy(&un.stderr)
    );

    // Supervisor must be gone.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && is_alive(sup_pid) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !is_alive(sup_pid),
        "supervisor pid {sup_pid} survived uninstall"
    );

    let st2 = base_cmd(&home, &lock)
        .env("PATH", &empty_bin)
        .args([
            "service",
            "status",
            "--config",
            &cfg_path.display().to_string(),
        ])
        .output()
        .unwrap();
    let st2_v: Value = serde_json::from_slice(&st2.stdout).unwrap();
    assert_eq!(st2_v["installed"], json!(false), "{st2_v}");
    assert_eq!(st2_v["running"], json!(false), "{st2_v}");

    let _ = std::fs::remove_dir_all(&root);
}
