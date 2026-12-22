//! `packages/consensus/src/validate.js`: the stages a transaction passes before any node will hold it.
use serde_json::Value;
use xmbl_cubic_ledger::tx_validator::{authority_of, validate_shape, validate_xid};
use xmbl_identity::jsjson;

use crate::js::number;

/// A failed stage: `can-happen` or `xid`, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageFailure {
    pub stage: &'static str,
    pub reason: String,
}

fn fail(stage: &'static str, reason: impl Into<String>) -> Result<(), StageFailure> {
    Err(StageFailure {
        stage,
        reason: reason.into(),
    })
}

/// `validateCanHappen(tx)`.
pub fn validate_can_happen(tx: &Value) -> Result<(), StageFailure> {
    let Value::Object(m) = tx else {
        return fail("can-happen", "not a transaction object");
    };
    if let Err(e) = validate_shape(tx) {
        return fail("can-happen", e.message);
    }
    let has_sender = match m.get("from") {
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        _ => false,
    };
    let ty = m.get("type").and_then(Value::as_str);
    let content_addressed = ty.is_some_and(|t| authority_of(t) == "content-addressed");
    let signed = matches!(m.get("sig"), Some(Value::String(s)) if !s.is_empty()) && has_sender;
    if !content_addressed && !signed {
        return fail(
            "can-happen",
            "unsigned: no signature or no sender — nothing can ever validate it",
        );
    }
    if ty == Some("tx") && !has_sender {
        return fail("can-happen", "type-6 with no payer");
    }
    if matches!(ty, Some("utxo") | Some("tx")) {
        if let Some(a) = m.get("amount") {
            let n = number(a);
            if !n.is_finite() || n < 0.0 {
                return fail(
                    "can-happen",
                    format!("amount {} cannot happen", jsjson::stringify(a)),
                );
            }
        }
    }
    Ok(())
}

/// `validateForConsensus(tx)`: can-happen, then the xid.
pub fn validate_for_consensus(tx: &Value) -> Result<(), StageFailure> {
    validate_can_happen(tx)?;
    validate_xid(tx).map_err(|e| StageFailure {
        stage: "xid",
        reason: e.message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unsigned_signed_types_cannot_happen() {
        let r = validate_can_happen(&json!({"type":"utxo","from":"a","to":"b","amount":1}));
        assert_eq!(r.unwrap_err().stage, "can-happen");
        assert_eq!(
            validate_can_happen(&json!("nope")).unwrap_err().reason,
            "not a transaction object"
        );
    }
}
