//! Parity with `packages/networking`: every vector under `tests/vectors/` is the JS output.
use serde_json::Value;
use xmbl_networking::dial_timeouts;

/// A JS budget as Rust holds it: a u64, saturating where JS keeps a float past 2^64 (documented in `dial`).
fn ms(v: Option<&Value>) -> Option<u64> {
    v.map(|x| {
        x.as_u64().unwrap_or_else(|| {
            if x.as_f64().unwrap() >= u64::MAX as f64 {
                u64::MAX
            } else {
                panic!("non-integral budget {x}")
            }
        })
    })
}

#[test]
fn dial_timeouts_match_js() {
    let vec: Value = serde_json::from_str(include_str!("vectors/dial.json")).unwrap();
    let cases = vec["cases"].as_array().unwrap();
    for c in cases {
        let env = c["env"].clone();
        let got = dial_timeouts(&c["options"], |k| {
            env.get(k).and_then(Value::as_str).map(String::from)
        });
        let js = &c["out"];
        match got {
            None => assert!(js.is_null(), "{} {} -> JS {js}", c["options"], c["env"]),
            Some(t) => {
                assert_eq!(
                    t.dial_timeout,
                    ms(js.get("dialTimeout")),
                    "dial {} {}",
                    c["options"],
                    c["env"]
                );
                assert_eq!(
                    t.address_dial_timeout,
                    ms(js.get("addressDialTimeout")),
                    "addr {} {}",
                    c["options"],
                    c["env"]
                );
            }
        }
    }
    assert!(cases.len() >= 100);
}
