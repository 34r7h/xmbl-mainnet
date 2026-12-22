//! The `fheHost` capability (`env.xmbl_fhe_add` / `_mul` / `_digest`), read the way the JS host reads it.
//!
//! The JS init (`HOST_ABI_FHE_INIT_SOURCE`) copies `ctx.data.fhe.inputs` into a handle table once per call and keeps
//! `ctx.data.fhe.rlk`; `add` and `mul` run `@xmbl/identity`'s `fheAdd` / `fheMul` on two table entries inside a
//! `try` (a throw answers -1) and push the result, and `digest` writes the sha256 of a ciphertext's serialization
//! into guest memory (a throw there fails the call). A staged input arrives as JSON with its BigInts tagged
//! `{"__bigint__": "…"}`, and the JS reads it with JS semantics — a coefficient it does arithmetic on must be a
//! BigInt (anything else throws), a missing component is the zero polynomial, `c.length` goes through `Math.max`.
//! The functions here make the same decisions on the same JSON, so a JS node and a Rust node answer alike; the
//! ring arithmetic itself is [`xmbl_identity::bfv`].
use crate::zk::{at, big, js_str, prop, truthy};
use num_bigint::BigInt;
use serde_json::Value;
use sha2::{Digest, Sha256};
use xmbl_identity::bfv::{self, RlkDigit, N};

/// A handle-table entry: a staged input as it arrived, or a ciphertext this call computed.
#[derive(Clone)]
pub(crate) enum Entry {
    Staged(Value),
    Ct(Vec<Vec<BigInt>>),
}

impl Entry {
    /// `!entry` is false: a computed ciphertext is an object.
    pub fn truthy(&self) -> bool {
        match self {
            Entry::Staged(v) => truthy(Some(v)),
            Entry::Ct(_) => true,
        }
    }
}

/// The most ciphertexts one call may compute. The JS table grows until the call's time limit; a Rust node bounds
/// the memory instead (each entry is up to three 4096-coefficient polynomials).
pub(crate) const MAX_COMPUTED: usize = 256;

/// The most components an `add` result may have (`Math.max` of two staged `c.length`s can be any number).
const MAX_PARTS: f64 = 64.0;

/// The binding the JS init makes: the handle table and the relinearization key.
pub(crate) struct Bind {
    pub table: Vec<Entry>,
    pub computed: usize,
    pub rlk: Option<Value>,
}

/// `staged = ctx.data.fhe || {}`, `table = (staged.inputs || []).slice()`, `rlk = staged.rlk || null`.
pub(crate) fn bind(staged: &Value) -> Result<Bind, String> {
    let st = Some(staged).filter(|v| truthy(Some(v)));
    let table = match prop(st, "inputs").filter(|v| truthy(Some(v))) {
        None => Vec::new(),
        Some(Value::Array(a)) => a.iter().cloned().map(Entry::Staged).collect(),
        // `String.prototype.slice()`: the table is the string, each entry one of its UTF-16 units (a non-empty
        // string, which `add` / `mul` refuse and `digest` throws on, the way they treat any string entry).
        Some(Value::String(s)) => s
            .encode_utf16()
            .map(|_| Entry::Staged(Value::String("?".into())))
            .collect(),
        Some(_) => return Err("(staged.inputs || []).slice is not a function".into()),
    };
    let rlk = prop(st, "rlk").filter(|v| truthy(Some(v))).cloned();
    Ok(Bind {
        table,
        computed: 0,
        rlk,
    })
}

/// `get(h)`: the entry at `h` when `0 <= h < table.length`.
pub(crate) fn get(b: &Bind, h: i32) -> Option<&Entry> {
    usize::try_from(h).ok().and_then(|h| b.table.get(h))
}

/// `push(ct)`: the new handle.
pub(crate) fn push(b: &mut Bind, ct: Vec<Vec<BigInt>>) -> Result<i32, String> {
    if b.computed >= MAX_COMPUTED {
        return Err(format!(
            "fhe: a call may compute at most {MAX_COMPUTED} ciphertexts"
        ));
    }
    b.computed += 1;
    b.table.push(Entry::Ct(ct));
    Ok(b.table.len() as i32 - 1)
}

/// `p[j]` for `j < N`, each a BigInt — the reads `rAdd` / `ringMul` make of a polynomial. `None`: one would throw.
fn indexed(p: &Value) -> Option<Vec<BigInt>> {
    (0..N).map(|j| at(Some(p), j).and_then(big)).collect()
}

/// `lift(p)`: `p.map(...)` over every element, so `p` must be an array of BigInts; `ringMul` then reads `p[j]` for
/// `j < N`, so it must be at least N long.
fn mapped(p: Option<&Value>) -> Option<Vec<BigInt>> {
    match p? {
        Value::Array(a) if a.len() >= N => a.iter().map(big).collect(),
        _ => None,
    }
}

/// `x.c` of a staged entry; `None` when it is `undefined` or `null` (reading a property of it throws).
fn staged_c(v: &Value) -> Option<&Value> {
    prop(Some(v), "c").filter(|c| !c.is_null())
}

/// `Number(v)` as `Math.max` coerces it; a BigInt throws.
fn to_number(v: &Value) -> Result<f64, ()> {
    if big(v).is_some() {
        return Err(());
    }
    Ok(match v {
        // `ToPrimitive` of a one-element array is its element's string.
        Value::Array(a) if a.len() == 1 => {
            crate::js::number(Some(&Value::String(js_str(Some(&a[0])))))
        }
        v => crate::js::number(Some(v)),
    })
}

/// `x.c.length` as a number (NaN when it is not one); `Err` when reading it throws.
fn parts(x: &Entry) -> Result<f64, ()> {
    let c = match x {
        Entry::Ct(c) => return Ok(c.len() as f64),
        Entry::Staged(v) => staged_c(v).ok_or(())?,
    };
    match c {
        Value::Array(a) => Ok(a.len() as f64),
        Value::String(s) => Ok(s.encode_utf16().count() as f64),
        o @ Value::Object(_) if big(o).is_none() => o.get("length").map_or(Ok(f64::NAN), to_number),
        _ => Ok(f64::NAN),
    }
}

/// `x.c[i] || zero()` as `rAdd` reads it; `Err` when a coefficient it reads is not a BigInt.
fn component(x: &Entry, i: usize) -> Result<Vec<BigInt>, ()> {
    let c = match x {
        Entry::Ct(c) => return Ok(c.get(i).cloned().unwrap_or_else(bfv::zero)),
        Entry::Staged(v) => staged_c(v).ok_or(())?,
    };
    let el = match c {
        Value::String(s) => {
            // A string's unit is a non-empty string: `"x"[j]` gives strings, which BigInt addition refuses.
            return if s.encode_utf16().nth(i).is_some() {
                Err(())
            } else {
                Ok(bfv::zero())
            };
        }
        c => at(Some(c), i),
    };
    match el {
        Some(e) if truthy(Some(e)) => indexed(e).ok_or(()),
        _ => Ok(bfv::zero()),
    }
}

/// `fheAdd(x, y)`: `Ok(None)` when it throws (the host answers -1); `Err` when the result would be too large.
pub(crate) fn add(x: &Entry, y: &Entry) -> Result<Option<Vec<Vec<BigInt>>>, String> {
    let (Ok(lx), Ok(ly)) = (parts(x), parts(y)) else {
        return Ok(None);
    };
    let n = if lx.is_nan() || ly.is_nan() {
        0.0
    } else {
        lx.max(ly).max(0.0).ceil()
    };
    if n > MAX_PARTS {
        return Err(format!(
            "fhe: a ciphertext may have at most {MAX_PARTS} components"
        ));
    }
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..n as usize {
        let (Ok(a), Ok(b)) = (component(x, i), component(y, i)) else {
            return Ok(None);
        };
        out.push(bfv::add_poly(&a, &b));
    }
    Ok(Some(out))
}

/// `x.c[i]` as `mulCipher` lifts it.
fn lifted(x: &Entry, i: usize) -> Option<Vec<BigInt>> {
    match x {
        Entry::Ct(c) => c.get(i).cloned(),
        Entry::Staged(v) => mapped(at(staged_c(v), i)),
    }
}

/// `rlk[i].b` / `rlk[i].a` for `i < L`, as `relinearize` reads them.
fn rlk_digits(rlk: &Value) -> Option<Vec<(Vec<BigInt>, Vec<BigInt>)>> {
    (0..bfv::L)
        .map(|i| {
            let d = at(Some(rlk), i);
            let part = |k| prop(d, k).and_then(indexed);
            Some((part("b")?, part("a")?))
        })
        .collect()
}

/// `fheMul(x, y, rlk || undefined)`; `None` when it throws.
pub(crate) fn mul(x: &Entry, y: &Entry, rlk: Option<&Value>) -> Option<Vec<Vec<BigInt>>> {
    let (c0, c1) = (lifted(x, 0)?, lifted(x, 1)?);
    let (d0, d1) = (lifted(y, 0)?, lifted(y, 1)?);
    let digits = match rlk {
        Some(r) => Some(rlk_digits(r)?),
        None => None,
    };
    let keys: Option<Vec<RlkDigit>> = digits
        .as_ref()
        .map(|d| d.iter().map(|(b, a)| RlkDigit { b, a }).collect());
    Some(bfv::mul(&c0, &c1, &d0, &d1, keys.as_deref()))
}

/// `v.toString(16)` of one element of `c.flat()`.
fn hex_str(v: &Value) -> Result<String, String> {
    if let Some(b) = big(v) {
        return Ok(b.to_str_radix(16));
    }
    Ok(match v {
        Value::Null => return Err("Cannot read properties of null (reading 'toString')".into()),
        Value::Number(n) => radix16(n.as_f64().unwrap_or(f64::NAN)),
        Value::Array(_) => js_str(Some(v)),
        Value::Object(_) => "[object Object]".into(),
        v => js_str(Some(v)),
    })
}

/// The host's `digestOf(ct)`: sha256 of `[String(parts), ...data.map(x => x.toString(16))].join(',')` over
/// `fheSerialize(ct) = { parts: ct.c.length, data: ct.c.flat() }`. `Err` is the JS throw's message.
pub(crate) fn digest(x: &Entry) -> Result<[u8; 32], String> {
    let v = match x {
        Entry::Ct(c) => return Ok(bfv::digest(c)),
        Entry::Staged(v) => v,
    };
    let c = match prop(Some(v), "c") {
        None => return Err("Cannot read properties of undefined (reading 'length')".into()),
        Some(Value::Null) => return Err("Cannot read properties of null (reading 'length')".into()),
        Some(Value::Array(a)) => a,
        Some(_) => return Err("ct.c.flat is not a function".into()),
    };
    let mut h = Sha256::new();
    h.update(c.len().to_string().as_bytes());
    for el in c {
        let items: &[Value] = match el {
            Value::Array(inner) => inner,
            one => std::slice::from_ref(one),
        };
        for it in items {
            h.update(b",");
            h.update(hex_str(it)?.as_bytes());
        }
    }
    Ok(h.finalize().into())
}

/// The next double above a non-negative finite `x`.
fn next_up(x: f64) -> f64 {
    f64::from_bits(x.to_bits() + 1)
}

/// V8's `Double::Exponent()`: `x = significand * 2^e` with a 53-bit integral significand.
fn exponent(x: f64) -> i32 {
    let bits = x.to_bits();
    let biased = ((bits >> 52) & 0x7ff) as i32;
    if biased == 0 {
        -1074
    } else {
        biased - 1075
    }
}

/// `Number.prototype.toString(16)`: V8's `DoubleToRadixCString` (shortest digits that read back to the same
/// double, with round-half-even on the last fraction digit).
pub(crate) fn radix16(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    const R: f64 = 16.0;
    const CH: &[u8; 16] = b"0123456789abcdef";
    let negative = value < 0.0;
    let value = value.abs();
    let mut integer = value.floor();
    let mut fraction = value - integer;
    let mut delta = (0.5 * (next_up(value) - value)).max(next_up(0.0));
    let mut frac: Vec<u8> = Vec::new();
    if fraction >= delta {
        loop {
            fraction *= R;
            delta *= R;
            let digit = fraction as usize;
            frac.push(CH[digit]);
            fraction -= digit as f64;
            if (fraction > 0.5 || (fraction == 0.5 && digit & 1 == 1)) && fraction + delta > 1.0 {
                // Round up, carrying back through the digits already written.
                loop {
                    match frac.pop() {
                        None => {
                            integer += 1.0;
                            break;
                        }
                        Some(c) => {
                            let d = if c > b'9' { c - b'a' + 10 } else { c - b'0' } as usize;
                            if d + 1 < 16 {
                                frac.push(CH[d + 1]);
                                break;
                            }
                        }
                    }
                }
                break;
            }
            if fraction < delta {
                break;
            }
        }
    }
    let mut int: Vec<u8> = Vec::new();
    while exponent(integer / R) > 0 {
        integer /= R;
        int.push(b'0');
    }
    loop {
        let rem = integer % R;
        int.push(CH[rem as usize]);
        integer = (integer - rem) / R;
        if integer <= 0.0 {
            break;
        }
    }
    if negative {
        int.push(b'-');
    }
    int.reverse();
    let mut s = String::from_utf8(int).expect("ascii");
    if !frac.is_empty() {
        s.push('.');
        s.push_str(std::str::from_utf8(&frac).expect("ascii"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::radix16;

    #[test]
    #[allow(clippy::approx_constant)]
    fn radix16_matches_v8() {
        // `(x).toString(16)` in node.
        for (x, want) in [
            (1.5, "1.8"),
            (0.1, "0.1999999999999a"),
            (-255.0, "-ff"),
            (1e21, "3635c9adc5dea00000"),
            (9007199254740994.0, "20000000000002"),
            (3.14159, "3.243f3e0370cdc"),
            (1e-7, "0.000001ad7f29abcaf48"),
            (123.456e10, "11f7182a000"),
            (0.0, "0"),
            (-0.0, "0"),
            (0.5, "0.8"),
            (1.0 / 3.0, "0.55555555555554"),
            (255.99999999999997, "ff.fffffffffff8"),
        ] {
            assert_eq!(radix16(x), want, "{x}");
        }
        let tiny = radix16(5e-324);
        assert!(tiny.starts_with("0.000") && tiny.ends_with('4'), "{tiny}");
        assert_eq!(tiny.len(), 271);
        assert!(radix16(15e-324).ends_with("0000c"));
        assert_eq!(radix16(1e300).len(), 250);
        assert!(radix16(f64::MAX).starts_with("fffffffffffff8000000"));
    }
}
