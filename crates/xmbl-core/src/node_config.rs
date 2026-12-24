//! xmbl-node config schema — port of `packages/core/node-config.js` (defaults, normalize, validate), with the
//! same error strings, so a config the JS daemon accepts or refuses is accepted or refused here for the same
//! stated reason. JS remains the source of truth; `tests/vectors/node_config.json` is what it outputs.
use serde_json::{json, Map, Value};

/// A field's type, as the JS schema names it (the name appears in error strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    String,
    Number,
    Boolean,
    StringArray,
    Object,
}
impl FieldType {
    pub fn name(self) -> &'static str {
        match self {
            FieldType::String => "string",
            FieldType::Number => "number",
            FieldType::Boolean => "boolean",
            FieldType::StringArray => "string[]",
            FieldType::Object => "object",
        }
    }
    fn check(self, v: &Value) -> bool {
        match self {
            FieldType::String => v.is_string(),
            FieldType::Number => v.as_f64().is_some_and(f64::is_finite),
            FieldType::Boolean => v.is_boolean(),
            FieldType::StringArray => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
            FieldType::Object => v.is_object(),
        }
    }
}

/// One schema entry. `fields` is set for `Object` entries.
pub struct Field {
    pub name: &'static str,
    pub ty: FieldType,
    pub required: bool,
    pub default: fn() -> Value,
    pub fields: &'static [Field],
}

const fn leaf(name: &'static str, ty: FieldType, default: fn() -> Value) -> Field {
    Field {
        name,
        ty,
        required: false,
        default,
        fields: &[],
    }
}

/// Role flags. All default false — a node opts in explicitly.
pub const ROLE_FIELDS: &[Field] = &[
    leaf("validate", FieldType::Boolean, || json!(false)),
    leaf("storage", FieldType::Boolean, || json!(false)),
    leaf("compute", FieldType::Boolean, || json!(false)),
    leaf("relay", FieldType::Boolean, || json!(false)),
    leaf("lead", FieldType::Boolean, || json!(false)),
    leaf("contracts", FieldType::Boolean, || json!(false)),
];
/// Leasable compute slots (`compute_slots`). `slot_mem_mb` 0 offers none; `max_slots` 0 = no ceiling.
pub const COMPUTE_SLOT_FIELDS: &[Field] = &[
    leaf("slot_mem_mb", FieldType::Number, || json!(0)),
    leaf("slot_cpus", FieldType::Number, || json!(1)),
    leaf("reserve_mem_mb", FieldType::Number, || json!(1024)),
    leaf("reserve_cpus", FieldType::Number, || json!(0)),
    leaf("max_slots", FieldType::Number, || json!(0)),
    leaf("max_ttl_ms", FieldType::Number, || json!(600000)),
];
pub const CAP_FIELDS: &[Field] = &[
    leaf("disk_mb", FieldType::Number, || json!(1024)),
    leaf("compute_cpu_ms", FieldType::Number, || json!(10000)),
    leaf("compute_mem_mb", FieldType::Number, || json!(512)),
];

/// The schema, in the JS field order.
pub const NODE_CONFIG_SCHEMA: &[Field] = &[
    Field {
        name: "identity_path",
        ty: FieldType::String,
        required: true,
        default: || json!(""),
        fields: &[],
    },
    leaf("data_dir", FieldType::String, || json!("./xmbl-data")),
    leaf("mode", FieldType::String, || json!("full")),
    leaf("trusted_validators", FieldType::StringArray, || json!([])),
    leaf("listen_addrs", FieldType::StringArray, || {
        json!(["/ip4/0.0.0.0/tcp/0"])
    }),
    leaf("bootstrap_peers", FieldType::StringArray, || json!([])),
    leaf("announce_addrs", FieldType::StringArray, || json!([])),
    leaf("failure_domain", FieldType::String, || json!("")),
    leaf("storage_writers", FieldType::StringArray, || json!([])),
    leaf("storage_writer_authorities", FieldType::StringArray, || {
        json!([])
    }),
    leaf("dial_timeout_ms", FieldType::Number, || json!(0)),
    Field {
        name: "compute_slots",
        ty: FieldType::Object,
        required: false,
        default: || json!({}),
        fields: COMPUTE_SLOT_FIELDS,
    },
    leaf("compute_lessees", FieldType::StringArray, || json!([])),
    Field {
        name: "roles",
        ty: FieldType::Object,
        required: false,
        default: || json!({}),
        fields: ROLE_FIELDS,
    },
    Field {
        name: "resource_caps",
        ty: FieldType::Object,
        required: false,
        default: || json!({}),
        fields: CAP_FIELDS,
    },
];

fn field(name: &str) -> Option<&'static Field> {
    NODE_CONFIG_SCHEMA.iter().find(|f| f.name == name)
}

/// The canonical default config (a template: `identity_path` is required and defaults to "").
pub fn default_config() -> Value {
    let mut out = Map::new();
    for f in NODE_CONFIG_SCHEMA {
        if f.ty == FieldType::Object {
            out.insert(
                f.name.into(),
                Value::Object(
                    f.fields
                        .iter()
                        .map(|s| (s.name.to_string(), (s.default)()))
                        .collect(),
                ),
            );
        } else {
            out.insert(f.name.into(), (f.default)());
        }
    }
    Value::Object(out)
}

/// Merge a partial config over the defaults (one level deep for `roles` / `resource_caps` / `compute_slots`). Does not validate.
pub fn normalize_config(partial: &Value) -> Value {
    let Value::Object(mut out) = default_config() else {
        unreachable!()
    };
    let empty = Map::new();
    let p = partial.as_object().unwrap_or(&empty);
    for (k, v) in p {
        out.insert(k.clone(), v.clone());
    }
    for key in ["roles", "resource_caps", "compute_slots"] {
        let Value::Object(mut merged) = default_config()[key].clone() else {
            unreachable!()
        };
        if let Some(Value::Object(sub)) = p.get(key) {
            for (k, v) in sub {
                merged.insert(k.clone(), v.clone());
            }
        }
        out.insert(key.into(), Value::Object(merged));
    }
    if out.get("mode").and_then(Value::as_str) == Some("lite") {
        if let Some(Value::Object(roles)) = out.get_mut("roles") {
            roles.insert("relay".into(), json!(true));
        }
    }
    Value::Object(out)
}

/// Apply `XMBL_NODE_MODE` and CLI `--lite` overrides onto a normalized config, enforce that lite always implies
/// `roles.relay = true`, and re-validate so `lite` combined with `storage`/`validate`/`lead` is always rejected.
pub fn apply_mode_override(
    cfg: &mut Value,
    env_mode: Option<&str>,
    cli_lite: bool,
) -> Result<(), String> {
    let mode = if cli_lite {
        Some("lite".to_string())
    } else if let Some(raw) = env_mode.map(str::trim).filter(|s| !s.is_empty()) {
        if raw != "full" && raw != "lite" {
            return Err(format!(
                "XMBL_NODE_MODE must be \"full\" or \"lite\" (got \"{raw}\")"
            ));
        }
        Some(raw.to_string())
    } else {
        None
    };
    if let Some(m) = mode {
        cfg["mode"] = json!(m);
    }
    if cfg["mode"].as_str() == Some("lite") {
        if let Some(roles) = cfg.get_mut("roles").and_then(Value::as_object_mut) {
            roles.insert("relay".into(), json!(true));
        }
    }
    let errs = validate_config(cfg);
    if !errs.is_empty() {
        return Err(format!("invalid xmbl-node config: {}", errs.join("; ")));
    }
    Ok(())
}

/// True when `cfg` is configured to run in lite mode.
pub fn is_lite(cfg: &Value) -> bool {
    cfg.get("mode").and_then(Value::as_str) == Some("lite")
}

/// Validate a config object; returns every error, worded as the JS validator words it.
pub fn validate_config(config: &Value) -> Vec<String> {
    let Some(obj) = config.as_object() else {
        return vec!["config must be an object".into()];
    };
    let mut errors = Vec::new();
    for k in obj.keys() {
        if field(k).is_none() {
            errors.push(format!("unknown field: {k}"));
        }
    }
    for spec in NODE_CONFIG_SCHEMA {
        let Some(value) = obj.get(spec.name) else {
            if spec.required {
                errors.push(format!("missing required field: {}", spec.name));
            }
            continue;
        };
        if !spec.ty.check(value) {
            errors.push(format!("field {} must be {}", spec.name, spec.ty.name()));
            continue;
        }
        if spec.required
            && spec.ty == FieldType::String
            && value.as_str().is_some_and(|s| s.trim().is_empty())
        {
            errors.push(format!(
                "field {} is required and must not be empty",
                spec.name
            ));
        }
        if spec.name == "mode" && value.as_str().is_some_and(|s| s != "full" && s != "lite") {
            errors.push("field mode must be \"full\" or \"lite\"".into());
        }
        if spec.ty == FieldType::Object {
            let sub = value.as_object().expect("checked");
            for k in sub.keys() {
                if !spec.fields.iter().any(|f| f.name == k) {
                    errors.push(format!("unknown field: {}.{k}", spec.name));
                }
            }
            for f in spec.fields {
                let Some(v) = sub.get(f.name) else { continue };
                if !f.ty.check(v) {
                    errors.push(format!(
                        "field {}.{} must be {}",
                        spec.name,
                        f.name,
                        f.ty.name()
                    ));
                } else if f.ty == FieldType::Number && v.as_f64().is_some_and(|n| n < 0.0) {
                    errors.push(format!("field {}.{} must be >= 0", spec.name, f.name));
                }
            }
        }
    }
    if obj.get("mode").and_then(Value::as_str) == Some("lite") {
        if let Some(roles) = obj.get("roles").and_then(Value::as_object) {
            for r in ["storage", "validate", "lead"] {
                if roles.get(r) == Some(&json!(true)) {
                    errors.push(format!("mode \"lite\" cannot be combined with roles.{r}"));
                }
            }
        }
    }
    errors
}

/// `path.posix.join(dir, leaf)`: join with `/`, then normalize (`.` dropped, `..` resolved, repeated `/` collapsed).
fn join(dir: &str, leaf: &str) -> String {
    let whole = format!("{dir}/{leaf}");
    let abs = whole.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in whole.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !abs {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    let body = parts.join("/");
    match (abs, body.is_empty()) {
        (true, _) => format!("/{body}"),
        (false, true) => ".".into(),
        (false, false) => body,
    }
}

fn num(v: &Value) -> f64 {
    v.as_f64().unwrap_or(f64::NAN)
}

/// A JS number as JSON prints it: integral values as integers.
fn jnum(x: f64) -> Value {
    if x.fract() == 0.0 && x.abs() < 9.007_199_254_740_992e15 {
        json!(x as i64)
    } else {
        json!(x)
    }
}

fn non_empty_strs(v: &Value) -> Option<Value> {
    v.as_array().filter(|a| !a.is_empty()).map(|_| v.clone())
}

/// Map a normalized node config onto the XMBLCore config shape — port of `toCoreConfig` in
/// `packages/core/core-config.js`. The result is what `JSON.stringify` of the JS object gives: an unlimited
/// `compute.slots.maxSlots` (JS `Infinity`) is `null`, and `failureDomain: undefined` is absent.
pub fn to_core_config(cfg: &Value, data_dir: &str) -> Value {
    let mut network = json!({
        "addresses": cfg["listen_addrs"], "bootstrap": cfg["bootstrap_peers"],
        "announce": if cfg["announce_addrs"].is_null() { json!([]) } else { cfg["announce_addrs"].clone() },
        "peerCache": join(data_dir, "known-peers.json"),
    });
    if num(&cfg["dial_timeout_ms"]) > 0.0 {
        network["dialTimeoutMs"] = cfg["dial_timeout_ms"].clone();
    }
    let caps = &cfg["resource_caps"];
    let mut storage = json!({ "dbPath": join(data_dir, "storage"), "capacity": jnum(num(&caps["disk_mb"]) * 1024.0 * 1024.0) });
    let fd = cfg["failure_domain"].as_str().filter(|s| !s.is_empty());
    if let Some(fd) = fd {
        storage["failureDomain"] = json!(fd);
    }
    if let Some(w) = non_empty_strs(&cfg["storage_writers"]) {
        storage["writers"] = w;
    }
    let mut compute = json!({ "cpuMs": caps["compute_cpu_ms"], "memMb": caps["compute_mem_mb"] });
    let cs = &cfg["compute_slots"];
    if num(&cs["slot_mem_mb"]) > 0.0 {
        let mut slots = json!({
            "slotMemMb": cs["slot_mem_mb"], "slotCpus": cs["slot_cpus"], "reserveMemMb": cs["reserve_mem_mb"],
            "reserveCpus": cs["reserve_cpus"],
            "maxSlots": if num(&cs["max_slots"]) > 0.0 { cs["max_slots"].clone() } else { Value::Null },
            "maxTtlMs": cs["max_ttl_ms"], "failureDomain": fd.map_or(Value::Null, |f| json!(f)),
        });
        if let Some(l) = non_empty_strs(&cfg["compute_lessees"]) {
            slots["lessees"] = l;
        }
        compute["slots"] = slots;
    }
    json!({
        "network": network,
        "ledger": { "dbPath": join(data_dir, "ledger") },
        "stateMachine": { "dbPath": join(data_dir, "xvsm"), "totalShards": 4 },
        "consensus": { "dbPath": join(data_dir, "xpc") },
        "storage": storage,
        "compute": compute,
        "logging": { "level": "info" },
        "roles": cfg["roles"],
    })
}
