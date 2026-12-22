//! The JS values a contract call carries across the wasm boundary, and the coercions V8 applies to them.
use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};
use serde_json::Value;

/// A JS value as a contract call sees it: a call argument, a host function's argument or return.
#[derive(Clone, Debug, PartialEq)]
pub enum JsVal {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Big(BigInt),
    /// An array or object, passed through as JSON.
    Json(Value),
}

impl JsVal {
    /// A JSON value as JS holds it after `JSON.parse` and the control socket's bigint revival
    /// (`{"__bigint__": "…"}` becomes a BigInt).
    pub fn from_json(v: &Value) -> JsVal {
        match v {
            Value::Null => JsVal::Null,
            Value::Bool(b) => JsVal::Bool(*b),
            Value::Number(n) => JsVal::Num(n.as_f64().unwrap_or(f64::NAN)),
            Value::String(s) => JsVal::Str(s.clone()),
            Value::Object(o) if o.len() == 1 => match o.get("__bigint__") {
                Some(Value::String(s)) => match xmbl_identity::cubic_sig::parse_js_bigint(s) {
                    Some(b) => JsVal::Big(b),
                    None => JsVal::Json(v.clone()),
                },
                _ => JsVal::Json(v.clone()),
            },
            v => JsVal::Json(v.clone()),
        }
    }
}

/// A call's result as JS returns it: `undefined` for no results, a number or BigInt for one, an array for several.
#[derive(Clone, Debug, PartialEq)]
pub enum JsOut {
    Undefined,
    Null,
    Num(f64),
    Big(BigInt),
    List(Vec<JsOut>),
}

impl JsOut {
    /// The control socket's reply form: a BigInt as its decimal string, a number as JSON prints it (`NaN` → null),
    /// `undefined` as `None` (the key is dropped).
    pub fn to_json(&self) -> Option<Value> {
        match self {
            JsOut::Undefined => None,
            JsOut::Null => Some(Value::Null),
            JsOut::Num(x) => Some(num_json(*x)),
            JsOut::Big(b) => Some(Value::String(b.to_string())),
            JsOut::List(v) => Some(Value::Array(
                v.iter()
                    .map(|x| x.to_json().unwrap_or(Value::Null))
                    .collect(),
            )),
        }
    }
}

/// A JS number as `JSON.stringify` writes it.
pub fn num_json(x: f64) -> Value {
    if !x.is_finite() {
        Value::Null
    } else if x == x.trunc() && x.abs() < 9.007_199_254_740_992e15 {
        Value::from(x as i64)
    } else {
        serde_json::Number::from_f64(x)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

const BIGINT_TO_NUMBER: &str = "Cannot convert a BigInt value to a number";

/// JS `ToNumber`.
pub fn to_number(v: &JsVal) -> Result<f64, String> {
    Ok(match v {
        JsVal::Undefined => f64::NAN,
        JsVal::Null => 0.0,
        JsVal::Bool(b) => f64::from(u8::from(*b)),
        JsVal::Num(x) => *x,
        JsVal::Str(s) => str_number(s),
        JsVal::Big(_) => return Err(BIGINT_TO_NUMBER.into()),
        JsVal::Json(j) => crate::js::number(Some(j)),
    })
}

/// `Number(s)`, with the hex, octal and binary literal forms JS also reads.
fn str_number(s: &str) -> f64 {
    let t = s.trim();
    let radix = |p: &str, r: u32| -> Option<f64> {
        let d = t
            .strip_prefix(p)
            .or_else(|| t.strip_prefix(&p.to_uppercase()))?;
        if d.is_empty() {
            return Some(f64::NAN);
        }
        let mut x = 0f64;
        for c in d.chars() {
            x = x * f64::from(r) + f64::from(c.to_digit(r)?);
        }
        Some(x)
    };
    for (p, r) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if t.len() >= 2 && t[..2].eq_ignore_ascii_case(p) {
            return radix(p, r).unwrap_or(f64::NAN);
        }
    }
    crate::js::number(Some(&Value::String(s.to_string())))
}

/// JS `ToInt32`.
pub fn to_int32(x: f64) -> i32 {
    if !x.is_finite() {
        return 0;
    }
    let m = x.trunc().rem_euclid(4_294_967_296.0);
    (m as u64 as u32) as i32
}

/// `BigInt.asIntN(64, b)`.
pub fn wrap_i64(b: &BigInt) -> i64 {
    let m: BigInt = b & ((BigInt::from(1) << 64) - 1);
    m.to_u64().unwrap_or(0) as i64
}

fn parse_bigint(s: &str) -> Result<BigInt, String> {
    xmbl_identity::cubic_sig::parse_js_bigint(s)
        .ok_or_else(|| format!("Cannot convert {s} to a BigInt"))
}

/// JS `ToBigInt` (the JS-to-wasm conversion for an `i64`).
pub fn to_bigint(v: &JsVal) -> Result<BigInt, String> {
    match v {
        JsVal::Undefined => Err("Cannot convert undefined to a BigInt".into()),
        JsVal::Null => Err("Cannot convert null to a BigInt".into()),
        JsVal::Bool(b) => Ok(BigInt::from(u8::from(*b))),
        JsVal::Num(x) => Err(format!(
            "Cannot convert {} to a BigInt",
            crate::js::number_string(*x)
        )),
        JsVal::Str(s) => parse_bigint(s),
        JsVal::Big(b) => Ok(b.clone()),
        JsVal::Json(Value::Number(n)) => to_bigint(&JsVal::Num(n.as_f64().unwrap_or(f64::NAN))),
        JsVal::Json(j) => parse_bigint(&crate::js::string(Some(j))),
    }
}

/// The JS `BigInt(v)` constructor: as [`to_bigint`], except that an integral number converts.
pub fn bigint_ctor(v: &JsVal) -> Result<BigInt, String> {
    match v {
        JsVal::Num(x) => {
            if x.is_finite() && *x == x.trunc() {
                Ok(f64_to_bigint(*x))
            } else {
                Err(format!(
                    "The number {} cannot be converted to a BigInt because it is not an integer",
                    crate::js::number_string(*x)
                ))
            }
        }
        JsVal::Json(Value::Number(n)) => bigint_ctor(&JsVal::Num(n.as_f64().unwrap_or(f64::NAN))),
        v => to_bigint(v),
    }
}

fn f64_to_bigint(x: f64) -> BigInt {
    if x.abs() < 9.2e18 {
        return BigInt::from(x as i64);
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64 - 1075;
    let mant = BigInt::from((bits & ((1u64 << 52) - 1)) | (1u64 << 52));
    let mag = if exp >= 0 {
        mant << exp as usize
    } else {
        mant >> (-exp) as usize
    };
    if x < 0.0 {
        -mag
    } else {
        mag
    }
}

/// A DataView offset (`ToIndex`): NaN is 0, a negative offset has no index.
pub fn to_index(x: f64) -> Option<usize> {
    if x.is_nan() {
        return Some(0);
    }
    let t = x.trunc();
    if t < 0.0 || !t.is_finite() {
        return None;
    }
    Some(t as usize)
}

/// JS `String(v)` for a value a contract returned or was handed.
pub fn js_string(v: &JsVal) -> String {
    match v {
        JsVal::Undefined => "undefined".into(),
        JsVal::Null => "null".into(),
        JsVal::Bool(b) => b.to_string(),
        JsVal::Num(x) => crate::js::number_string(*x),
        JsVal::Str(s) => s.clone(),
        JsVal::Big(b) => b.to_string(),
        JsVal::Json(j) => crate::js::string(Some(j)),
    }
}

/// `x | 0` on a JSON value.
pub fn int32_json(v: Option<&Value>) -> i32 {
    to_int32(crate::js::number(v))
}

/// `BigInt(x || 0)` on a JSON value (a fee).
pub fn bigint_or_zero(v: Option<&Value>) -> Result<BigInt, String> {
    if !crate::js::truthy(v) {
        return Ok(BigInt::zero());
    }
    bigint_ctor(&JsVal::from_json(v.unwrap_or(&Value::Null)))
}
