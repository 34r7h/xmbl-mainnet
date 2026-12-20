//! Parity with `packages/cubic-ledger/src/transaction-validator.js`: every case is wire text, read by JS with
//! `JSON.parse` and here with `jsjson::parse`, and every stage must give the JS verdict, message and code.
use serde_json::{json, Value};
use xmbl_cubic_ledger::tx_validator::*;
use xmbl_identity::jsjson;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/tx_validator.json")).unwrap()
}

fn verdict(r: Result<(), Refusal>) -> Value {
    match r {
        Ok(()) => json!({"ok": true}),
        Err(e) => json!({"error": e.message, "code": e.code.map(|c| c.as_str())}),
    }
}

fn text(r: Result<Value, String>) -> Value {
    match r {
        Ok(v) => json!({"ok": jsjson::stringify(&v)}),
        Err(e) => json!({"error": e, "code": null}),
    }
}

#[test]
fn every_stage_of_every_case_matches_js() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 390, "{}", cases.len());
    let (mut ok, mut untyped, mut mismatch) = (0, 0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let tx = jsjson::parse(c["text"].as_str().unwrap()).unwrap();
        let t = validate_transaction(&tx);
        match &t {
            Ok(()) => ok += 1,
            Err(Refusal {
                code: Some(RefusalCode::Untyped),
                ..
            }) => untyped += 1,
            Err(Refusal {
                code: Some(RefusalCode::XidMismatch),
                ..
            }) => mismatch += 1,
            Err(_) => {}
        }
        assert_eq!(verdict(validate_shape(&tx)), c["shape"], "shape: {name}");
        assert_eq!(verdict(validate_xid(&tx)), c["xid"], "xid: {name}");
        assert_eq!(verdict(t), c["transaction"], "transaction: {name}");
        assert_eq!(text(micromine_body(&tx)), c["body"], "body: {name}");
        assert_eq!(text(micromine_tx(&tx)), c["mined"], "mined: {name}");
        let w = match state_diff_writes(&tx) {
            Ok(m) => json!({"ok": jsjson::stringify(&Value::Object(m))}),
            Err(e) => json!({"error": e}),
        };
        assert_eq!(w, c["writes"], "writes: {name}");
    }
    assert!(
        ok >= 80 && untyped >= 100 && mismatch >= 80,
        "{ok} {untyped} {mismatch}"
    );
}

#[test]
fn type_tables_match_js() {
    let v = vectors();
    for t in v["typeCode"].as_array().unwrap() {
        let name = t[0].as_str().unwrap();
        let r = type_code_of(name);
        match &t[1]["ok"] {
            Value::Bool(true) => assert_eq!(r.unwrap() as u64, t[2].as_u64().unwrap(), "{name}"),
            _ => assert_eq!(r.unwrap_err(), t[1]["error"].as_str().unwrap(), "{name}"),
        }
    }
    for t in v["authority"].as_array().unwrap() {
        assert_eq!(authority_of(t[0].as_str().unwrap()), t[1], "{t}");
    }
    assert_eq!(json!(content_addressed_types()), v["contentAddressed"]);
    for t in v["typeOfXid"].as_array().unwrap() {
        assert_eq!(json!(type_of_xid(t[0].as_str().unwrap())), t[1], "{t}");
    }
    for t in v["appTypeOf"].as_array().unwrap() {
        let x: Value = serde_json::from_str(t[0].as_str().unwrap()).unwrap();
        assert_eq!(app_type_of(Some(&x)), t[1], "{t}");
    }
    assert_eq!(app_type_of(None), "undefined");
    assert_eq!(json!(APP_LEXICON), v["lexicon"]);
    assert_eq!(json!(APP_LEXICON), app_types_json()["lexicon"]);
    assert_eq!(json!(OBJECT_PROTOTYPE), v["objectPrototype"]);
    for t in v["datumWrite"].as_array().unwrap() {
        let d = jsjson::parse(t[0].as_str().unwrap()).unwrap();
        let w = datum_write(&d, t[1].as_u64().unwrap() as u32).unwrap();
        assert_eq!(
            jsjson::stringify(&Value::Object(w)),
            t[2].as_str().unwrap(),
            "{t}"
        );
    }
    for t in v["transactionType"].as_array().unwrap() {
        let got = get_transaction_type(&json!({"type": t[0]})).unwrap();
        assert_eq!(jsjson::stringify(got), t[1].as_str().unwrap());
    }
    assert!(get_transaction_type(&json!({"type": "constructor"})).is_none());
}

/// The crate carries its own copies of the package's type tables: they must stay byte-identical.
#[test]
fn type_tables_are_the_packages_own() {
    let pkg = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/cubic-ledger");
    if !pkg.join("tokens.json").exists() {
        if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
            panic!("XMBL_INTEROP_REQUIRED=1 but packages/cubic-ledger is missing");
        }
        eprintln!("skipped: packages/cubic-ledger is not beside this crate");
        return;
    }
    for f in ["tokens.json", "app-types.json"] {
        let theirs = std::fs::read(pkg.join(f)).unwrap();
        let ours = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tables")
                .join(f),
        )
        .unwrap();
        assert!(
            theirs == ours,
            "crates/xmbl-cubic-ledger/tables/{f} drifted from packages/cubic-ledger/{f}"
        );
    }
}
