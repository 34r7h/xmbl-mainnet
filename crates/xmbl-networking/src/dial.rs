//! libp2p dial budgets — port of `dialTimeouts` in `packages/networking/src/node.js`.
//!
//! A whole dial and each address dial get a budget in ms from the options `dialTimeoutMs` / `addressDialTimeoutMs`,
//! else the env `XMBL_DIAL_TIMEOUT_MS` / `XMBL_ADDRESS_DIAL_TIMEOUT_MS`, else none (the library defaults: 10 s a
//! dial, 6 s an address). A value counts when JS `Number(v)` is finite and > 0, and is floored. The address budget
//! never exceeds the dial budget. The one difference from JS: a budget past `u64::MAX` ms saturates to `u64::MAX`
//! (JS keeps the float); either is a dial that never times out.
use serde_json::Value;

/// The budgets a node dials with. Both `None` is never returned: that case is `dial_timeouts(..) == None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DialTimeouts {
    pub dial_timeout: Option<u64>,
    pub address_dial_timeout: Option<u64>,
}

/// JS `Number(s)` for a string: trimmed, empty is 0, `0x`/`0o`/`0b` prefixes, otherwise a decimal literal.
pub fn js_number_str(s: &str) -> f64 {
    let t = s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if t.is_empty() {
        return 0.0;
    }
    for (p, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(d) = t.strip_prefix(p) {
            return u64::from_str_radix(d, radix)
                .map(|n| n as f64)
                .unwrap_or(f64::NAN);
        }
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    // Rust accepts spellings JS does not ("inf", "nan", "infinity"); none of them is finite, and only finite
    // values are used, so accepting them changes no result.
    if t.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        t.parse::<f64>().unwrap_or(f64::NAN)
    } else {
        f64::NAN
    }
}

/// JS `Number(v)` for a JSON value (absent/undefined is `NaN`, null 0, booleans 1/0, one-element arrays unwrap).
pub fn js_number(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => js_number_str(s),
        Some(Value::Array(a)) => match a.len() {
            0 => 0.0,
            1 => match &a[0] {
                Value::Null => 0.0,
                Value::String(s) => js_number_str(s),
                Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
                Value::Array(_) => js_number(Some(&a[0])),
                _ => f64::NAN,
            },
            _ => f64::NAN,
        },
        Some(Value::Object(_)) => f64::NAN,
    }
}

fn budget(x: f64) -> Option<u64> {
    (x.is_finite() && x > 0.0).then(|| x.floor() as u64)
}

/// The dial budgets from `options` (a JSON object, as the JS node options) and `env` (a variable lookup).
pub fn dial_timeouts(
    options: &Value,
    env: impl Fn(&str) -> Option<String>,
) -> Option<DialTimeouts> {
    let opt = |k: &str| budget(js_number(options.get(k)));
    let var = |k: &str| env(k).and_then(|s| budget(js_number_str(&s)));
    let dial = opt("dialTimeoutMs").or_else(|| var("XMBL_DIAL_TIMEOUT_MS"));
    let mut addr = opt("addressDialTimeoutMs").or_else(|| var("XMBL_ADDRESS_DIAL_TIMEOUT_MS"));
    if dial.is_none() && addr.is_none() {
        return None;
    }
    if let (Some(d), Some(a)) = (dial, addr) {
        if a > d {
            addr = Some(d);
        }
    }
    Some(DialTimeouts {
        dial_timeout: dial,
        address_dial_timeout: addr,
    })
}

/// [`dial_timeouts`] against the process environment.
pub fn dial_timeouts_from_env(options: &Value) -> Option<DialTimeouts> {
    dial_timeouts(options, |k| std::env::var(k).ok())
}
