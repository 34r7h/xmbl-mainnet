//! The LNG compiler against @xmbl/lng (scripts/gen-rust-vectors.mjs → tests/vectors/lng.json): every corpus source
//! under every option set must compile to the SAME bytes (so a contract's content-addressed id is the same on a Rust
//! and a JS node) or be refused with the SAME error text; the lexer, determinism gate and contractFields likewise.

use serde_json::Value;
use sha2::{Digest, Sha256};
use xmbl_storage_compute::lng::{
    assert_deterministic, check_determinism, compile, contract_fields, lex, CompileOpts, TokVal,
};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/lng.json")).unwrap()
}

fn opts_of(o: &Value) -> CompileOpts {
    let f = |k: &str| o.get(k).and_then(Value::as_bool).unwrap_or(false);
    CompileOpts {
        host_state: f("hostState"),
        compose: f("compose"),
        crypto: f("crypto"),
        utxo: f("utxo"),
    }
}

#[test]
fn lng_compile_matches_js_bytes_and_errors() {
    let v = vectors();
    let opts: Vec<CompileOpts> = v["opts"].as_array().unwrap().iter().map(opts_of).collect();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 140, "corpus shrank: {}", cases.len());
    let (mut ok, mut refused, mut full) = (0, 0, 0);
    let mut fails = Vec::new();
    for (ci, c) in cases.iter().enumerate() {
        let src = c["src"].as_str().unwrap();
        for (oi, want) in c["compiled"].as_array().unwrap().iter().enumerate() {
            let got = compile(src, &opts[oi]);
            match (want.get("error").and_then(Value::as_str), got) {
                (Some(e), Err(g)) if g == e => refused += 1,
                (None, Ok(b)) => {
                    let h = hex::encode(Sha256::digest(&b));
                    if h != want["sha256"].as_str().unwrap()
                        || b.len() as u64 != want["len"].as_u64().unwrap()
                    {
                        let at = want
                            .get("hex")
                            .and_then(Value::as_str)
                            .map(|x| hex::decode(x).unwrap())
                            .map(|w| {
                                w.iter()
                                    .zip(&b)
                                    .position(|(a, b)| a != b)
                                    .unwrap_or(w.len().min(b.len()))
                            });
                        fails.push(format!(
                            "case {ci} opts {oi}: bytes differ (len {} vs {}, first diff {at:?})",
                            b.len(),
                            want["len"]
                        ));
                        continue;
                    }
                    if let Some(x) = want.get("hex").and_then(Value::as_str) {
                        assert_eq!(hex::encode(&b), x);
                        full += 1;
                    }
                    ok += 1;
                }
                (w, g) => fails.push(format!(
                    "case {ci} opts {oi}: want {w:?}, got {:?}",
                    g.map(|b| b.len())
                )),
            }
        }
    }
    assert!(
        fails.is_empty(),
        "{} mismatches:\n{}",
        fails.len(),
        fails.join("\n")
    );
    assert!(
        ok >= 300 && refused >= 400 && full >= 16,
        "ok {ok} refused {refused} full {full}"
    );
}

#[test]
fn lng_lex_gate_and_fields_match_js() {
    let v = vectors();
    let mut fails = Vec::new();
    for (ci, c) in v["cases"].as_array().unwrap().iter().enumerate() {
        let src = c["src"].as_str().unwrap();
        // lexer
        match (&c["lex"]["error"], lex(src)) {
            (Value::String(e), Err(g)) if *e == g => {}
            (Value::Null, Ok(toks)) => {
                let want = c["lex"]["ok"].as_array().unwrap();
                if want.len() != toks.len() {
                    fails.push(format!(
                        "case {ci}: {} tokens vs {}",
                        toks.len(),
                        want.len()
                    ));
                } else {
                    for (w, t) in want.iter().zip(&toks) {
                        let val_ok = match (&w["value"], &t.value) {
                            (Value::Null, TokVal::Null) => true,
                            (Value::String(a), TokVal::S(b)) => a == b,
                            (Value::Number(a), TokVal::N(b)) => a.as_f64() == Some(*b),
                            _ => false,
                        };
                        let space_ok = w
                            .get("space")
                            .and_then(Value::as_bool)
                            .map_or(true, |s| s == t.space);
                        if !val_ok
                            || w["type"] != t.ty
                            || w["line"].as_u64() != Some(t.line as u64)
                            || !space_ok
                        {
                            fails.push(format!("case {ci}: token {w} vs {t:?}"));
                            break;
                        }
                    }
                }
            }
            (w, g) => fails.push(format!(
                "case {ci} lex: want {w}, got {:?}",
                g.map(|t| t.len())
            )),
        }
        // determinism diagnostics
        match (&c["determinism"]["error"], check_determinism(src)) {
            (Value::String(e), Err(g)) if *e == g => {}
            (Value::Null, Ok(d)) => {
                let want: Vec<(u64, String)> = c["determinism"]["ok"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| {
                        (
                            x["line"].as_u64().unwrap(),
                            x["message"].as_str().unwrap().to_string(),
                        )
                    })
                    .collect();
                let got: Vec<(u64, String)> = d.into_iter().map(|(l, m)| (l as u64, m)).collect();
                if want != got {
                    fails.push(format!("case {ci} determinism: want {want:?}, got {got:?}"));
                }
            }
            (w, g) => fails.push(format!("case {ci} determinism: want {w}, got {g:?}")),
        }
        // the compile gate
        match (
            &c["gate"]["error"],
            assert_deterministic(src, Some("WASM backend")),
        ) {
            (Value::String(e), Err(g)) if *e == g => {}
            (Value::Null, Ok(())) => {}
            (w, g) => fails.push(format!("case {ci} gate: want {w}, got {g:?}")),
        }
        // contractFields
        match (&c["fields"]["error"], contract_fields(src)) {
            (Value::String(e), Err(g)) if *e == g => {}
            (Value::Null, Ok(f)) => {
                let want: Vec<String> = c["fields"]["ok"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
                if want != f {
                    fails.push(format!("case {ci} fields: want {want:?}, got {f:?}"));
                }
            }
            (w, g) => fails.push(format!("case {ci} fields: want {w}, got {g:?}")),
        }
    }
    assert!(
        fails.is_empty(),
        "{} mismatches:\n{}",
        fails.len(),
        fails.join("\n")
    );
}
