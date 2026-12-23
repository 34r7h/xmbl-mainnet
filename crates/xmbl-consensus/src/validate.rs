//! `packages/consensus/src/validate.js`: the stages a transaction passes before any node will hold it.
use serde_json::Value;
use xmbl_cubic_ledger::tx_validator::{authority_of, validate_shape, validate_xid};
use xmbl_identity::jsjson;

use crate::js::number;

/// A failed stage: `can-happen`, `xid` or `placement`, and why.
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

/// `validatePlacementStage(faceOrCube)`, stage 3, for a sealed face or a cube payload
/// (`{faces:[{blocks:[{hash, tx, location?}]}]}`): each face's positions are its blocks' hash ranks and, in a cube,
/// each face's index its root's rank. The faces as placed, or the `placement` failure.
pub fn validate_placement_stage(
    face_or_cube: &Value,
) -> Result<Vec<xmbl_cubic_ledger::deterministic_placement::PlacedFace>, StageFailure> {
    xmbl_cubic_ledger::deterministic_placement::verify_placement(face_or_cube).map_err(|reason| {
        StageFailure {
            stage: "placement",
            reason,
        }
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

    /// Stage 3 answers with the JS `verifyPlacement` verdict and reason for every recorded payload.
    #[test]
    fn placement_stage_gives_the_js_verdict() {
        let v: Value = serde_json::from_str(include_str!(
            "../../xmbl-cubic-ledger/tests/vectors/cube_sync.json"
        ))
        .unwrap();
        let cases = v["placement"].as_array().unwrap();
        assert!(cases.iter().any(|c| c["out"]["ok"] == json!(false)));
        for c in cases {
            let payload: Value = serde_json::from_str(c["payload"].as_str().unwrap()).unwrap();
            match validate_placement_stage(&payload) {
                Ok(faces) => {
                    assert_eq!(c["out"]["ok"], json!(true), "{}", c["name"]);
                    assert_eq!(faces.len(), c["out"]["faces"].as_array().unwrap().len());
                }
                Err(f) => {
                    assert_eq!(f.stage, "placement");
                    assert_eq!(json!(f.reason), c["out"]["reason"], "{}", c["name"]);
                }
            }
        }
    }
}
