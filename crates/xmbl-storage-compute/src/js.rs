//! The few JS coercions the wire protocols lean on, so a request a JS peer would accept means the same here.
use serde_json::Value;

/// JS `Number(v)`: numbers as they are, numeric strings parsed (`""` is 0), `true`/`false` 1/0, `null` 0, the rest NaN.
pub fn number(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => {
            let t = s.trim();
            match t {
                "" => 0.0,
                "Infinity" | "+Infinity" => f64::INFINITY,
                "-Infinity" => f64::NEG_INFINITY,
                // Rust also reads "inf" and "nan", which JS does not.
                t if t.chars().any(|c| c.is_alphabetic() && c != 'e' && c != 'E') => f64::NAN,
                t => t.parse::<f64>().unwrap_or(f64::NAN),
            }
        }
        Some(Value::Array(a)) if a.is_empty() => 0.0,
        Some(Value::Array(a)) if a.len() == 1 => number(Some(&a[0])),
        Some(_) => f64::NAN,
    }
}

/// A JS number as `String(n)` prints it (integral values without a fraction, short-form otherwise).
pub fn number_string(x: f64) -> String {
    if x.is_nan() {
        "NaN".into()
    } else if x.is_infinite() {
        if x > 0.0 {
            "Infinity".into()
        } else {
            "-Infinity".into()
        }
    } else if x == x.trunc() && x.abs() < 1e21 {
        format!("{x:.0}")
    } else {
        format!("{x}")
    }
}

/// JS `String(v)` (`undefined` → `"undefined"`).
pub fn string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => i.to_string(),
            (_, Some(u)) => u.to_string(),
            _ => number_string(n.as_f64().unwrap_or(f64::NAN)),
        },
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                Value::Null => String::new(),
                x => string(Some(x)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

/// JS `v.toString()`: [`string`], except that `undefined` and `null` throw.
pub fn to_string(v: Option<&Value>) -> Result<String, String> {
    match v {
        None => Err("Cannot read properties of undefined (reading 'toString')".into()),
        Some(Value::Null) => Err("Cannot read properties of null (reading 'toString')".into()),
        v => Ok(string(v)),
    }
}

/// `v == null` in JS: absent or `null`.
pub fn nullish(v: Option<&Value>) -> bool {
    matches!(v, None | Some(Value::Null))
}

/// JS truthiness.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn coercions() {
        assert_eq!(string(Some(&json!(3))), "3");
        assert_eq!(string(Some(&json!(1.5))), "1.5");
        assert_eq!(string(Some(&json!("ab"))), "ab");
        assert_eq!(string(Some(&json!([1, null, "x"]))), "1,,x");
        assert_eq!(string(None), "undefined");
        assert!(to_string(None).is_err());
        assert_eq!(number(Some(&json!("5"))), 5.0);
        assert_eq!(number(Some(&json!(""))), 0.0);
        assert!(number(Some(&json!("x"))).is_nan());
        assert!(number(Some(&json!("inf"))).is_nan());
        assert!(number(None).is_nan());
        assert_eq!(number_string(2.0), "2");
    }
}
