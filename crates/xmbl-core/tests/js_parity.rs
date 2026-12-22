//! Parity with `packages/core/node-config.js` and `packages/core/modules.js`: every vector is the JS output.
use serde_json::{json, Value};
use xmbl_core::modules::*;
use xmbl_core::node_config::*;

fn v(s: &str) -> Value {
    serde_json::from_str(s).expect("vector json")
}

#[test]
fn node_config_defaults_normalize_and_validate_match_js() {
    let vec = v(include_str!("vectors/node_config.json"));
    assert_eq!(default_config(), vec["default"]);
    let cases = vec["cases"].as_array().unwrap();
    for c in cases {
        let errs = validate_config(&c["input"]);
        let js: Vec<String> = c["result"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_string())
            .collect();
        assert_eq!(errs, js, "errors for {}", c["input"]);
        assert_eq!(errs.is_empty(), c["result"]["valid"].as_bool().unwrap());
        if !c["normalized"].is_null() {
            assert_eq!(
                normalize_config(&c["input"]),
                c["normalized"],
                "normalize {}",
                c["input"]
            );
        }
    }
    assert!(cases.len() >= 27);
}

#[test]
fn to_core_config_matches_js() {
    let vec = v(include_str!("vectors/node_config.json"));
    let core = vec["core"].as_array().unwrap();
    for c in core {
        let dir = c["dataDir"].as_str().unwrap();
        assert_eq!(
            to_core_config(&normalize_config(&c["input"]), dir),
            c["core"],
            "toCoreConfig {} in {dir}",
            c["input"]
        );
    }
    assert!(core.len() >= 18);
    // the slots, writers and lessees branches are all exercised
    assert!(core
        .iter()
        .any(|c| c["core"]["compute"]["slots"]["maxSlots"].is_null()
            && c["core"]["compute"]["slots"].is_object()));
    assert!(core
        .iter()
        .any(|c| c["core"]["compute"]["slots"]["maxSlots"].is_number()));
    assert!(core
        .iter()
        .any(|c| c["core"]["storage"]["writers"].is_array()));
    assert!(core
        .iter()
        .any(|c| c["core"]["network"]["dialTimeoutMs"].is_number()));
}

fn edit_json(e: &ModuleEdit) -> Value {
    let mut o = json!({ "config": e.config, "changed": e.changed });
    if let Some(n) = &e.note {
        o["note"] = json!(n);
    }
    o
}

#[test]
fn module_manifest_and_every_operation_match_js() {
    let vec = v(include_str!("vectors/modules.json"));
    let rows: Vec<Value> = XMBL_MODULES.iter().map(|m| json!({ "name": m.name, "kind": m.kind.as_str(), "pkg": m.pkg, "role": m.role, "requires": m.requires, "summary": m.summary })).collect();
    assert_eq!(Value::Array(rows), vec["manifest"]);
    let ops = vec["ops"].as_array().unwrap();
    let mut seen = 0;
    for op in ops {
        let label = op["label"].as_str().unwrap();
        let got: Result<Value, String> = match label {
            "list default" => Ok(Value::Array(
                list_modules(&json!({}))
                    .iter()
                    .map(ModuleRow::to_json)
                    .collect(),
            )),
            "list storage+relay" => Ok(Value::Array(
                list_modules(&json!({"roles": {"storage": true, "relay": true}}))
                    .iter()
                    .map(ModuleRow::to_json)
                    .collect(),
            )),
            "enable contracts" => {
                enable_module(&json!({}), "contracts", false).map(|e| edit_json(&e))
            }
            "enable contracts with required" => {
                enable_module(&json!({}), "contracts", true).map(|e| edit_json(&e))
            }
            "enable compute" => enable_module(&json!({}), "compute", false).map(|e| edit_json(&e)),
            "enable compute twice" => {
                enable_module(&json!({"roles": {"compute": true}}), "compute", false)
                    .map(|e| edit_json(&e))
            }
            "enable base" => enable_module(&json!({}), "identity", false).map(|e| edit_json(&e)),
            "enable unknown" => enable_module(&json!({}), "storag", false).map(|e| edit_json(&e)),
            "disable compute under contracts" => disable_module(
                &json!({"roles": {"compute": true, "contracts": true}}),
                "compute",
            )
            .map(|e| edit_json(&e)),
            "disable contracts" => disable_module(
                &json!({"roles": {"compute": true, "contracts": true}}),
                "contracts",
            )
            .map(|e| edit_json(&e)),
            "disable off module" => disable_module(&json!({}), "lead").map(|e| edit_json(&e)),
            "disable base" => disable_module(&json!({}), "consensus").map(|e| edit_json(&e)),
            "check contracts alone" => {
                Ok(json!(check_modules(&json!({"roles": {"contracts": true}}))))
            }
            "check consistent" => Ok(json!(check_modules(
                &json!({"roles": {"contracts": true, "compute": true}})
            ))),
            other => panic!("vector op {other} has no Rust counterpart"),
        };
        match (&op["error"], got) {
            (Value::String(e), Err(g)) => assert_eq!(&g, e, "{label}"),
            (Value::Null, Ok(g)) => assert_eq!(g, op["ok"], "{label}"),
            (want, got) => panic!("{label}: JS {want} vs Rust {got:?}"),
        }
        seen += 1;
    }
    assert_eq!(seen, 14);
}

/// `packages/networking/src/addr.js` isPublicMultiaddr and `node.js`'s relay-server election (forced by
/// `XMBL_RELAY_SERVER`, `roles.relay`, or self-elected on the node's own announce + listen addresses).
#[cfg(all(feature = "net", unix))]
#[test]
fn relay_election_matches_js() {
    use xmbl_core::daemon::{is_public_multiaddr, relay_server, settlement_chains};
    let vec = v(include_str!("vectors/relay.json"));
    assert_eq!(settlement_chains(), vec["settlement_chains"]);
    for c in vec["public"].as_array().unwrap() {
        let a = c["addr"].as_str().unwrap();
        assert_eq!(
            is_public_multiaddr(a),
            c["public"].as_bool().unwrap(),
            "isPublicMultiaddr({a:?})"
        );
    }
    let strs = |x: &Value| -> Vec<String> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    let cases = vec["elections"].as_array().unwrap();
    assert_eq!(cases.len(), 32);
    for c in cases {
        let got = relay_server(
            c["env"].as_str(),
            c["role"].as_bool().unwrap(),
            &strs(&c["announce"]),
            &strs(&c["listen"]),
        );
        assert_eq!(got.as_deref(), c["out"].as_str(), "election {c}");
    }
}
