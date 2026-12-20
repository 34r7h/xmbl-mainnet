//! `JSON.parse` then `JSON.stringify`, byte for byte as V8 does it, for the bytes a signature covers.
//!
//! What has to match, and does:
//! - **key order**: insertion order, except that canonical array-index keys (`"0"` … `"4294967294"`, no leading
//!   zeros) come first in ascending numeric order, at every level. A duplicate key keeps its first position and its
//!   last value. This needs serde_json's `preserve_order`, which this crate turns on itself.
//! - **numbers**: every number is an IEEE double (`9007199254740993` is `9007199254740992`, `1.0` is `1`, `-0` is
//!   `0`) printed as ES `Number::prototype.toString` prints it (`1e+21`, `1e-7`, `0.000001`).
//! - **strings**: only `"`, `\` and controls below U+0020 are escaped (`\b \t \n \f \r`, else lowercase `\u00xx`);
//!   U+2028, U+2029 and DEL stay raw.
//!
//! What does NOT match, and is refused instead: text JS reads but serde_json does not — a lone surrogate escape
//! (`"\ud800"`) and a number too large for a double (`1e400`, which JS reads as `Infinity` and writes as `null`).
//! [`parse`] returns an error for those, so a Rust node refuses such a transaction where a JS node would accept it.
use serde_json::{Map, Value};

/// `JSON.parse(text)`, keeping key order. Errors where serde_json cannot read text that JS can (see module docs).
pub fn parse(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("not JSON this node can read: {e}"))
}

/// `JSON.stringify(value)`.
pub fn stringify(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

/// `JSON.stringify` of an object with some top-level keys left out (`const { a, b, ...rest } = o`).
pub fn stringify_without(object: &Map<String, Value>, omit: &[&str]) -> String {
    let mut out = String::new();
    write_object(&mut out, object, omit);
    out
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_to_string(n.as_f64().unwrap_or(f64::NAN))),
        Value::String(s) => write_string(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, x);
            }
            out.push(']');
        }
        Value::Object(o) => write_object(out, o, &[]),
    }
}

fn write_object(out: &mut String, o: &Map<String, Value>, omit: &[&str]) {
    let mut index: Vec<(u32, &String, &Value)> = Vec::new();
    let mut named: Vec<(&String, &Value)> = Vec::new();
    for (k, v) in o {
        if omit.contains(&k.as_str()) {
            continue;
        }
        match array_index(k) {
            Some(i) => index.push((i, k, v)),
            None => named.push((k, v)),
        }
    }
    index.sort_by_key(|e| e.0);
    out.push('{');
    let mut first = true;
    for (k, v) in index.iter().map(|e| (e.1, e.2)).chain(named) {
        if !first {
            out.push(',');
        }
        first = false;
        write_string(out, k);
        out.push(':');
        write_value(out, v);
    }
    out.push('}');
}

/// A canonical array index: `"0"`, or a digit string without a leading zero, at most 2^32 − 2.
pub fn array_index(k: &str) -> Option<u32> {
    let b = k.as_bytes();
    if b.is_empty()
        || b.len() > 10
        || !b.iter().all(u8::is_ascii_digit)
        || (b.len() > 1 && b[0] == b'0')
    {
        return None;
    }
    let n: u64 = k.parse().ok()?;
    (n <= 4_294_967_294).then_some(n as u32)
}

fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ES `Number::toString(x)` (radix 10); `JSON.stringify` writes non-finite numbers as `null`.
pub fn number_to_string(x: f64) -> String {
    if !x.is_finite() {
        return "null".into();
    }
    if x == 0.0 {
        return "0".into();
    }
    if x < 0.0 {
        return format!("-{}", number_to_string(-x));
    }
    // Rust's `{:e}` prints the shortest digits that read back as x: "d.ddddde<exp>".
    let e = format!("{x:e}");
    let (mant, exp) = e.split_once('e').expect("LowerExp has an exponent");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().expect("LowerExp exponent") + 1;
    if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let sign = if n - 1 < 0 { '-' } else { '+' };
        let e = (n - 1).abs();
        if k == 1 {
            format!("{digits}e{sign}{e}")
        } else {
            format!("{}.{}e{sign}{e}", &digits[..1], &digits[1..])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(t: &str) -> String {
        stringify(&parse(t).unwrap())
    }

    #[test]
    fn numbers_print_as_js() {
        for (x, s) in [
            (1.0, "1"),
            (-0.0, "0"),
            (0.1, "0.1"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (1e-7, "1e-7"),
            (1e-6, "0.000001"),
            (1.5e-7, "1.5e-7"),
            (123456.789, "123456.789"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (-2.5, "-2.5"),
            (9007199254740993.0, "9007199254740992"),
        ] {
            assert_eq!(number_to_string(x), s, "{x:e}");
        }
    }

    #[test]
    fn keys_strings_and_refusals() {
        assert_eq!(
            rt(r#"{"b":1,"a":2,"1":3,"0":4}"#),
            r#"{"0":4,"1":3,"b":1,"a":2}"#
        );
        assert_eq!(
            rt(r#"{"01":1,"-1":2,"4294967295":3,"4294967294":4}"#),
            r#"{"4294967294":4,"01":1,"-1":2,"4294967295":3}"#
        );
        assert_eq!(rt(r#"{"a":1,"b":2,"a":3}"#), r#"{"a":3,"b":2}"#);
        assert_eq!(
            rt(r#"[1.0,-0,1E2,"\u0001\u001f\u007f\u2028/"]"#),
            "[1,0,100,\"\\u0001\\u001f\u{7f}\u{2028}/\"]"
        );
        assert!(parse(r#""\ud800""#).is_err());
        assert!(parse("1e400").is_err());
    }
}
