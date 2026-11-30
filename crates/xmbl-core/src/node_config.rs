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
    Field { name, ty, required: false, default, fields: &[] }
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
pub const CAP_FIELDS: &[Field] = &[
    leaf("disk_mb", FieldType::Number, || json!(1024)),
    leaf("compute_cpu_ms", FieldType::Number, || json!(10000)),
    leaf("compute_mem_mb", FieldType::Number, || json!(512)),
];

/// The schema, in the JS field order.
pub const NODE_CONFIG_SCHEMA: &[Field] = &[
    Field { name: "identity_path", ty: FieldType::String, required: true, default: || json!(""), fields: &[] },
    leaf("data_dir", FieldType::String, || json!("./xmbl-data")),
    leaf("listen_addrs", FieldType::StringArray, || json!(["/ip4/0.0.0.0/tcp/0"])),
    leaf("bootstrap_peers", FieldType::StringArray, || json!([])),
    leaf("announce_addrs", FieldType::StringArray, || json!([])),
    leaf("failure_domain", FieldType::String, || json!("")),
    Field { name: "roles", ty: FieldType::Object, required: false, default: || json!({}), fields: ROLE_FIELDS },
    Field { name: "resource_caps", ty: FieldType::Object, required: false, default: || json!({}), fields: CAP_FIELDS },
];

fn field(name: &str) -> Option<&'static Field> {
    NODE_CONFIG_SCHEMA.iter().find(|f| f.name == name)
}

/// The canonical default config (a template: `identity_path` is required and defaults to "").
pub fn default_config() -> Value {
    let mut out = Map::new();
    for f in NODE_CONFIG_SCHEMA {
        if f.ty == FieldType::Object {
            out.insert(f.name.into(), Value::Object(f.fields.iter().map(|s| (s.name.to_string(), (s.default)())).collect()));
        } else {
            out.insert(f.name.into(), (f.default)());
        }
    }
    Value::Object(out)
}

/// Merge a partial config over the defaults (one level deep for `roles` / `resource_caps`). Does not validate.
pub fn normalize_config(partial: &Value) -> Value {
    let Value::Object(mut out) = default_config() else { unreachable!() };
    let empty = Map::new();
    let p = partial.as_object().unwrap_or(&empty);
    for (k, v) in p {
        out.insert(k.clone(), v.clone());
    }
    for key in ["roles", "resource_caps"] {
        let Value::Object(mut merged) = default_config()[key].clone() else { unreachable!() };
        if let Some(Value::Object(sub)) = p.get(key) {
            for (k, v) in sub {
                merged.insert(k.clone(), v.clone());
            }
        }
        out.insert(key.into(), Value::Object(merged));
    }
    Value::Object(out)
}

/// Validate a config object; returns every error, worded as the JS validator words it.
pub fn validate_config(config: &Value) -> Vec<String> {
    let Some(obj) = config.as_object() else { return vec!["config must be an object".into()] };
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
        if spec.required && spec.ty == FieldType::String && value.as_str().is_some_and(|s| s.trim().is_empty()) {
            errors.push(format!("field {} is required and must not be empty", spec.name));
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
                    errors.push(format!("field {}.{} must be {}", spec.name, f.name, f.ty.name()));
                } else if f.ty == FieldType::Number && v.as_f64().is_some_and(|n| n < 0.0) {
                    errors.push(format!("field {}.{} must be >= 0", spec.name, f.name));
                }
            }
        }
    }
    errors
}
