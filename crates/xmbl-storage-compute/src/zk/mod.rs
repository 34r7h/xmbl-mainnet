//! `@xmbl/zero-knowledge` (packages/zero-knowledge): the hash-based FRI low-degree test, the xzk cube-curve
//! commitment, and the AIR statements a contract can gate on.
//!
//! EXPERIMENTAL and UNAUDITED, as the JS is: it backs the opt-in `zkHost` / `airHost` contract hosts and the
//! `XZK_COMMIT=1` face commitments, and never feeds consensus, the ledger or sealing.
//!
//! A proof a contract call stages arrives as JSON with its BigInts tagged `{"__bigint__": "…"}`, and the JS verifier
//! reads it with JS semantics: a value it hashes is hashed as its `toString()`, a value it does arithmetic on must
//! be a BigInt (anything else throws, and a throw is a rejection), and a comparison is `===`. The verifiers here read
//! the same JSON the same way, so a node of either kind reaches the same verdict on the same staged bytes.
pub mod air;
pub mod fri;
pub mod xzk;

use num_bigint::BigInt;
use serde_json::Value;

/// `reviveBigInts`: an object whose `__bigint__` is a string is that BigInt.
pub(crate) fn big(v: &Value) -> Option<BigInt> {
    match v.get("__bigint__") {
        Some(Value::String(s)) => xmbl_identity::cubic_sig::parse_js_bigint(s),
        _ => None,
    }
}

/// A tagged BigInt, as the JS writes one into a proof.
pub(crate) fn tag(b: impl ToString) -> Value {
    serde_json::json!({ "__bigint__": b.to_string() })
}

/// JS `Number.prototype.toString()`.
pub(crate) fn num_str(x: f64) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if x == 0.0 {
        return "0".into();
    }
    let a = x.abs();
    if (1e-7..1e21).contains(&a) {
        return format!("{x}");
    }
    let e = format!("{x:e}");
    match e.split_once('e') {
        Some((m, exp)) if !exp.starts_with('-') => format!("{m}e+{exp}"),
        _ => e,
    }
}

/// JS `String(v)` of a revived value; `None` is `undefined`.
pub(crate) fn js_str(v: Option<&Value>) -> String {
    let Some(v) = v else {
        return "undefined".into();
    };
    if let Some(b) = big(v) {
        return b.to_string();
    }
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => num_str(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| match x {
                Value::Null => String::new(),
                x => js_str(Some(x)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

/// `v[k]` for a property name: an object's own key (not a revived BigInt's).
pub(crate) fn prop<'a>(v: Option<&'a Value>, k: &str) -> Option<&'a Value> {
    match v? {
        o @ Value::Object(_) if big(o).is_none() => o.get(k),
        _ => None,
    }
}

/// `v[i]`: an array element, or an object's key `"i"`. A string's characters are not needed: no accepted proof
/// carries one where an element is read (each would fail the very next check).
pub(crate) fn at(v: Option<&Value>, i: usize) -> Option<&Value> {
    match v? {
        Value::Array(a) => a.get(i),
        o @ Value::Object(_) if big(o).is_none() => o.get(i.to_string().as_str()),
        _ => None,
    }
}

/// `v.length` as a number: an array's length, an object's `length` key, a string's UTF-16 length.
pub(crate) fn len(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Array(a) => Some(a.len() as f64),
        Value::String(s) => Some(s.encode_utf16().count() as f64),
        o @ Value::Object(_) if big(o).is_none() => o.get("length").and_then(num),
        _ => None,
    }
}

/// A JS number (`typeof v === 'number'`).
pub(crate) fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// `v === x` for a number `x`.
pub(crate) fn is_num(v: Option<&Value>, x: f64) -> bool {
    v.and_then(num) == Some(x)
}

/// JS truthiness of a revived value; `None` is `undefined`.
pub(crate) fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(o) => !matches!(big(o), Some(b) if b == BigInt::from(0)),
    }
}

/// `for (const s of v)`: an array's elements or a string's code points (as strings); anything else is not iterable.
pub(crate) fn iter_strs(v: Option<&Value>) -> Option<Vec<String>> {
    match v? {
        Value::Array(a) => Some(a.iter().map(|x| js_str(Some(x))).collect()),
        Value::String(s) => Some(s.chars().map(String::from).collect()),
        _ => None,
    }
}
