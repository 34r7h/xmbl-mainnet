//! XMBL module manager — port of `packages/core/modules.js`: which xmbl modules a node enables.
//!
//! Base modules (identity, networking, cubic-ledger, state-machine, consensus) are the node itself and cannot be
//! disabled. Each optional module is one `roles.<flag>` in the node config. Enabling refuses a module whose
//! required module is off (unless `with_required`); disabling refuses a module another enabled one requires.
//! Same manifest, same refusals and the same messages as the JS manager that `xmbl-node modules` runs;
//! `tests/vectors/modules.json` is the JS output these are checked against. The runtime probe half
//! (`moduleStatus` over a live XMBLCore) is JS-only until the Rust node runtime exists.
use crate::node_config::normalize_config;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    Base,
    Optional,
}
impl ModuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ModuleKind::Base => "base",
            ModuleKind::Optional => "optional",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmblModule {
    pub name: &'static str,
    pub kind: ModuleKind,
    /// the package (npm) that implements it
    pub pkg: &'static str,
    /// the `roles.<flag>` that enables it (optional modules)
    pub role: Option<&'static str>,
    pub requires: &'static [&'static str],
    pub summary: &'static str,
}

const fn base(name: &'static str, pkg: &'static str, summary: &'static str) -> XmblModule {
    XmblModule {
        name,
        kind: ModuleKind::Base,
        pkg,
        role: None,
        requires: &[],
        summary,
    }
}
const fn opt(
    name: &'static str,
    pkg: &'static str,
    requires: &'static [&'static str],
    summary: &'static str,
) -> XmblModule {
    XmblModule {
        name,
        kind: ModuleKind::Optional,
        pkg,
        role: Some(name),
        requires,
        summary,
    }
}

pub const XMBL_MODULES: &[XmblModule] = &[
    base("identity", "@xmbl/identity", "MAYO identity, signing, delegation"),
    base("networking", "@xmbl/networking", "libp2p mesh, pubsub, direct streams"),
    base("cubic-ledger", "@xmbl/cubic-ledger", "cubic ledger"),
    base("state-machine", "@xmbl/state-machine", "Verkle state machine"),
    base("consensus", "@xmbl/consensus", "transaction workflow and gossip"),
    opt("storage", "@xmbl/storage-compute", &[], "hold other nodes' shards (StorageNode acceptPeerPuts); off = this node stores only its own data"),
    opt("compute", "@xmbl/storage-compute", &[], "sell sandboxed WASM compute jobs (ComputeNode)"),
    opt("contracts", "@xmbl/contracts", &["compute"], "execute XCL contracts against this node's Verkle state (ContractHost)"),
    opt("validate", "@xmbl/consensus", &[], "claim and complete validation tasks (ValidationWorker)"),
    opt("lead", "@xmbl/core", &[], "finalize transactions and seal batches (LeadWorker)"),
    opt("relay", "@xmbl/networking", &[], "run the circuit-relay server for NAT'd peers; off = self-elect only when this box has a public address"),
];

pub fn get_module(name: &str) -> Result<&'static XmblModule, String> {
    XMBL_MODULES.iter().find(|m| m.name == name).ok_or_else(|| {
        format!(
            "unknown module \"{name}\" (known: {})",
            XMBL_MODULES
                .iter()
                .map(|m| m.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

/// Is `name` enabled by this (normalized) config. Base modules always are.
pub fn is_enabled(cfg: &Value, name: &str) -> Result<bool, String> {
    let m = get_module(name)?;
    Ok(m.kind == ModuleKind::Base || cfg["roles"][m.role.unwrap_or_default()] == json!(true))
}

/// The optional modules that require `name`.
pub fn dependents_of(name: &str) -> Vec<&'static str> {
    XMBL_MODULES
        .iter()
        .filter(|m| m.requires.contains(&name))
        .map(|m| m.name)
        .collect()
}

/// One row of [`list_modules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRow {
    pub module: &'static XmblModule,
    pub enabled: bool,
}
impl ModuleRow {
    /// The JSON shape `xmbl-node modules list --json` prints.
    pub fn to_json(&self) -> Value {
        let m = self.module;
        json!({ "name": m.name, "kind": m.kind.as_str(), "pkg": m.pkg, "role": m.role, "requires": m.requires,
                "enabled": self.enabled, "summary": m.summary })
    }
}

/// Every module with its configured state.
pub fn list_modules(cfg: &Value) -> Vec<ModuleRow> {
    let c = normalize_config(cfg);
    XMBL_MODULES
        .iter()
        .map(|m| ModuleRow {
            module: m,
            enabled: is_enabled(&c, m.name).expect("known"),
        })
        .collect()
}

/// The result of an enable/disable: the new normalized config, the modules that changed, and a note.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleEdit {
    pub config: Value,
    pub changed: Vec<&'static str>,
    pub note: Option<String>,
}

fn set_role(cfg: &mut Value, role: &str, on: bool) {
    cfg["roles"][role] = json!(on);
}

/// Enable `name`. Refuses when a required module is off unless `with_required`, which enables those too.
pub fn enable_module(cfg: &Value, name: &str, with_required: bool) -> Result<ModuleEdit, String> {
    let m = get_module(name)?;
    let mut out = normalize_config(cfg);
    if m.kind == ModuleKind::Base {
        return Ok(ModuleEdit {
            config: out,
            changed: vec![],
            note: Some(format!("{name} is a base module and always enabled")),
        });
    }
    let mut changed = Vec::new();
    for r in m.requires {
        if is_enabled(&out, r)? {
            continue;
        }
        if !with_required {
            return Err(format!("{name} requires {r}, which is disabled — enable {r} first (or pass --with-required)"));
        }
        let rm = get_module(r)?;
        set_role(&mut out, rm.role.expect("optional"), true);
        changed.push(rm.name);
    }
    let role = m.role.expect("optional");
    if out["roles"][role] != json!(true) {
        set_role(&mut out, role, true);
        changed.push(m.name);
    }
    Ok(ModuleEdit {
        config: out,
        changed,
        note: None,
    })
}

/// Disable `name`. Refuses base modules and modules an enabled module requires.
pub fn disable_module(cfg: &Value, name: &str) -> Result<ModuleEdit, String> {
    let m = get_module(name)?;
    if m.kind == ModuleKind::Base {
        return Err(format!(
            "{name} is a base module; every node runs it and it cannot be disabled"
        ));
    }
    let mut out = normalize_config(cfg);
    let live: Vec<&str> = dependents_of(name)
        .into_iter()
        .filter(|d| is_enabled(&out, d).unwrap_or(false))
        .collect();
    if !live.is_empty() {
        let l = live.join(", ");
        return Err(format!(
            "cannot disable {name}: {l} require{} it — disable {l} first",
            if live.len() == 1 { "s" } else { "" }
        ));
    }
    let role = m.role.expect("optional");
    let changed = if out["roles"][role] == json!(true) {
        vec![m.name]
    } else {
        vec![]
    };
    set_role(&mut out, role, false);
    Ok(ModuleEdit {
        config: out,
        changed,
        note: None,
    })
}

/// Problems with the module set a config asks for (empty = consistent).
pub fn check_modules(cfg: &Value) -> Vec<String> {
    let c = normalize_config(cfg);
    let mut problems = Vec::new();
    for m in XMBL_MODULES {
        if !is_enabled(&c, m.name).expect("known") {
            continue;
        }
        for r in m.requires {
            if !is_enabled(&c, r).expect("known") {
                problems.push(format!("{} requires {r}, which is disabled", m.name));
            }
        }
    }
    problems
}
