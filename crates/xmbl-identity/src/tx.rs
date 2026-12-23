//! The bytes a transaction signature covers, and signing and verifying a transaction, as `identity.js` does them.
//!
//! [`signing_message`] is JS `signingMessage(tx)`: `JSON.stringify` of the tx without its top-level `sig` and
//! `publicKey`, byte for byte ([`crate::jsjson`]). `sign_transaction` and `verify_transaction` (feature `mayo`)
//! are `Identity.prototype.signTransaction` and `Identity.verifyTransaction` for the `mayo` scheme.
use serde_json::Value;

/// The two top-level fields a signature does not cover.
pub const UNSIGNED_FIELDS: [&str; 2] = ["sig", "publicKey"];

/// JS `signingMessage(tx)`. Only objects are transactions.
pub fn signing_message(tx: &Value) -> Result<String, String> {
    match tx {
        Value::Object(o) => Ok(crate::jsjson::stringify_without(o, &UNSIGNED_FIELDS)),
        _ => Err("a transaction is a JSON object".into()),
    }
}

/// JS truthiness of a field.
#[cfg(feature = "mayo")]
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `signTransaction(tx)` for the identity holding `public_key_b64` and `secret_key_b64`: `from` set to the
/// identity's address (in place if the tx has one, else last), inbound `publicKey` and `sig` dropped, and `sig`
/// appended over [`signing_message`] of the rest.
#[cfg(feature = "mayo")]
pub fn sign_transaction(
    tx: &Value,
    public_key_b64: &str,
    secret_key_b64: &str,
) -> Result<Value, String> {
    let Value::Object(o) = tx else {
        return Err("a transaction is a JSON object".into());
    };
    let address = crate::address_of(public_key_b64)?;
    let mut body = o.clone();
    body.insert("from".into(), Value::String(address.0));
    for f in UNSIGNED_FIELDS {
        body.shift_remove(f);
    }
    let message = crate::jsjson::stringify(&Value::Object(body.clone()));
    let sig = crate::mayo::sign_b64(message.as_bytes(), secret_key_b64)?;
    body.insert("sig".into(), Value::String(sig));
    Ok(Value::Object(body))
}

/// `Identity.verifyTransaction(tx, publicKey, scheme)`: a truthy `sig` and `from`, a MAYO signature over
/// [`signing_message`] that verifies under `public_key_b64`, and that key's address equal to `from`. Only the
/// `mayo` scheme is ported; any other scheme does not verify here.
#[cfg(feature = "mayo")]
pub fn verify_transaction(tx: &Value, public_key_b64: &str, scheme: Option<&str>) -> bool {
    if scheme.is_some_and(|s| s != "mayo") {
        return false;
    }
    let Value::Object(o) = tx else { return false };
    if !truthy(o.get("sig")) || !truthy(o.get("from")) {
        return false;
    }
    let (Some(sig), Ok(message)) = (o.get("sig").and_then(Value::as_str), signing_message(tx))
    else {
        return false;
    };
    if public_key_b64.is_empty()
        || !crate::mayo::verify_b64(message.as_bytes(), sig, public_key_b64)
    {
        return false;
    }
    matches!((crate::address_of(public_key_b64), o.get("from")), (Ok(a), Some(Value::String(f))) if a.0 == *f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_only_top_level_unsigned_fields() {
        let tx = crate::jsjson::parse(
            r#"{"sig":"s","a":{"sig":1,"publicKey":2},"publicKey":"p","to":"x"}"#,
        )
        .unwrap();
        assert_eq!(
            signing_message(&tx).unwrap(),
            r#"{"a":{"sig":1,"publicKey":2},"to":"x"}"#
        );
        assert!(signing_message(&Value::Array(vec![])).is_err());
    }

    #[cfg(feature = "mayo")]
    #[test]
    fn sign_then_verify() {
        use base64::Engine as _;
        let b = base64::engine::general_purpose::STANDARD;
        let (pk, sk) = crate::mayo::keypair().unwrap();
        let (pk, sk) = (b.encode(pk), b.encode(sk));
        let tx = crate::jsjson::parse(
            r#"{"type":1,"from":"nobody","to":"xmbabc","amount":5,"publicKey":"zz"}"#,
        )
        .unwrap();
        let signed = sign_transaction(&tx, &pk, &sk).unwrap();
        let keys: Vec<&String> = signed.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["type", "from", "to", "amount", "sig"]);
        assert!(verify_transaction(&signed, &pk, None));
        assert!(!verify_transaction(&signed, &pk, Some("cubic")));
        let mut t = signed.clone();
        t["amount"] = 6.into();
        assert!(!verify_transaction(&t, &pk, None));
        let mut t = signed.clone();
        t["from"] = "xmb0".into();
        assert!(!verify_transaction(&t, &pk, None));
        // `signtx-invariant.test.mjs`: a node-authored `from` is overwritten to the signer, so verify's
        // address === from ownership check holds; a content-addressed `from` (an array, a mined body field) is
        // overwritten too, which is why submit forwards a type-6 unsigned rather than through this signer
        let me = Value::String(crate::address_of(&pk).unwrap().0);
        assert_eq!(signed["from"], me);
        let ca = crate::jsjson::parse(
            r#"{"type":"tx","xid":"06abc","nonce":1,"chain":"xmbl","from":["xmbPAYER"],"to":["xmbPAYEE"],"asset":"USDC","amount":"1.50","seq":0,"prev":"","unspent":""}"#,
        )
        .unwrap();
        let mangled = sign_transaction(&ca, &pk, &sk).unwrap();
        assert_eq!(mangled["from"], me);
        assert!(!mangled["sig"].as_str().unwrap().is_empty());
    }
}
