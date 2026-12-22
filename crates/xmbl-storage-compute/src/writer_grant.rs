//! Writer grants (feature `net`, Rust-only): a storage node with a `storage_writers` allowlist also admits a peer that
//! presents a grant signed by one of its writer authorities, so a new writer needs no edit to every holder's config.
//!
//! A grant is the JSON `{ "writer": <peer id>, "by": <authority peer id>, "expires": <unix ms>, "sig": <hex> }`, where
//! `sig` is the authority's libp2p key signing the UTF-8 bytes of
//! `xmbl-storage-writer-grant/1\n<by>\n<writer>\n<expires>` (`expires` in decimal). The writer attaches it as `grant`
//! to its `put`, `unref` and `list` requests ([`crate::net::ShardClient::with_grant`]). A holder admits the request
//! when peer puts are on there, `by` is one of its authorities, `writer` is the peer id the connection authenticated,
//! `expires` is in the future and `sig` verifies against the public key inside `by`. A grant never overrides
//! `acceptPeerPuts` off, and there is no revocation short of expiry: authorities should issue short-lived grants and
//! renew them ([`crate::net::ShardClient::set_grant`]).
//!
//! Authorities must be peer ids that carry their public key (ed25519 ids, `12D3KooW…`).
use serde_json::{json, Value};
use xmbl_networking::net::{Keypair, PeerId, PublicKey};

/// The domain tag in the signed bytes.
pub const GRANT_DOMAIN: &str = "xmbl-storage-writer-grant/1";

/// A writer grant, as it travels in a request's `grant` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterGrant {
    pub writer: String,
    pub by: String,
    pub expires: u64,
    pub sig: String,
}

/// The bytes an authority signs.
pub fn grant_message(by: &str, writer: &str, expires: u64) -> Vec<u8> {
    format!("{GRANT_DOMAIN}\n{by}\n{writer}\n{expires}").into_bytes()
}

/// The public key inside a peer id (identity multihash), when it carries one.
pub fn peer_public_key(peer: &PeerId) -> Option<PublicKey> {
    let mh = peer.as_ref();
    if mh.code() != 0 {
        return None;
    }
    PublicKey::try_decode_protobuf(mh.digest()).ok()
}

impl WriterGrant {
    /// Sign a grant with `authority`'s key, admitting `writer` until `expires` (unix ms).
    pub fn sign(authority: &Keypair, writer: &str, expires: u64) -> Result<WriterGrant, String> {
        writer
            .parse::<PeerId>()
            .map_err(|e| format!("writer {writer} is not a peer id: {e}"))?;
        let by = authority.public().to_peer_id().to_string();
        let sig = authority
            .sign(&grant_message(&by, writer, expires))
            .map_err(|e| format!("could not sign the grant: {e}"))?;
        Ok(WriterGrant {
            writer: writer.to_string(),
            by,
            expires,
            sig: hex::encode(sig),
        })
    }

    pub fn to_json(&self) -> Value {
        json!({ "writer": self.writer, "by": self.by, "expires": self.expires, "sig": self.sig })
    }

    pub fn from_json(v: &Value) -> Result<WriterGrant, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(String::from)
                .ok_or_else(|| format!("grant.{k} is missing or not a string"))
        };
        Ok(WriterGrant {
            writer: s("writer")?,
            by: s("by")?,
            expires: v
                .get("expires")
                .and_then(Value::as_u64)
                .ok_or("grant.expires is missing or not a whole number of ms")?,
            sig: s("sig")?,
        })
    }

    /// Does this grant admit `peer` at `now` (unix ms), given the holder's `authorities`?
    pub fn verify(&self, peer: &str, authorities: &[String], now: u64) -> Result<(), String> {
        if !authorities.iter().any(|a| a == &self.by) {
            return Err(format!(
                "{} is not a writer authority on this node",
                self.by
            ));
        }
        if self.writer != peer {
            return Err(format!("grant is for {}, not {peer}", self.writer));
        }
        if self.expires <= now {
            return Err(format!("grant expired at {}", self.expires));
        }
        let by: PeerId = self
            .by
            .parse()
            .map_err(|e| format!("authority {} is not a peer id: {e}", self.by))?;
        let key = peer_public_key(&by)
            .ok_or_else(|| format!("authority {} carries no public key", self.by))?;
        let sig = hex::decode(&self.sig).map_err(|_| "grant.sig is not hex".to_string())?;
        if !key.verify(&grant_message(&self.by, &self.writer, self.expires), &sig) {
            return Err("grant signature does not verify".into());
        }
        Ok(())
    }
}

/// Check the `grant` value of a request: [`WriterGrant::from_json`] then [`WriterGrant::verify`].
pub fn verify_grant_json(
    grant: &Value,
    peer: &str,
    authorities: &[String],
    now: u64,
) -> Result<(), String> {
    WriterGrant::from_json(grant)?.verify(peer, authorities, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(k: &Keypair) -> String {
        k.public().to_peer_id().to_string()
    }

    #[test]
    fn grant_admits_only_its_writer_from_a_listed_authority_until_expiry() {
        let cp = Keypair::generate_ed25519();
        let other = Keypair::generate_ed25519();
        let w = id(&Keypair::generate_ed25519());
        let auth = vec![id(&cp)];
        let g = WriterGrant::sign(&cp, &w, 2_000).unwrap();
        let back = WriterGrant::from_json(&g.to_json()).unwrap();
        assert_eq!(back, g);
        assert_eq!(back.verify(&w, &auth, 1_999), Ok(()));
        assert!(back
            .verify(&w, &auth, 2_000)
            .unwrap_err()
            .contains("expired"));
        let stranger = id(&Keypair::generate_ed25519());
        assert!(back
            .verify(&stranger, &auth, 1)
            .unwrap_err()
            .contains("not "));
        assert!(back
            .verify(&w, &[id(&other)], 1)
            .unwrap_err()
            .contains("not a writer authority"));
        // a grant signed by a key that is not the one `by` names
        let mut forged = WriterGrant::sign(&other, &w, 2_000).unwrap();
        forged.by = id(&cp);
        assert_eq!(
            forged.verify(&w, &auth, 1),
            Err("grant signature does not verify".into())
        );
        // a stretched expiry breaks the signature
        let mut stretched = g.clone();
        stretched.expires = 9_999_999;
        assert!(stretched.verify(&w, &auth, 1).is_err());
        assert!(WriterGrant::sign(&cp, "not-a-peer", 1).is_err());
        assert!(verify_grant_json(&json!({ "writer": w }), &w, &auth, 1).is_err());
    }
}
