//! Reading a node's keystore record, as `packages/identity/src/agent-keystore.js` writes it.
//!
//! The record is `<agents dir>/<agent_id>/xmbl.json`:
//! `{ version, agent_id, address, public_key, secret_key_encrypted, created_at }`. The secret key (the base64 MAYO
//! secret) is sealed in an envelope `{ v: 1, alg: "AES-256-GCM", kdf: "HKDF-SHA256", salt, iv, tag, ct }`: AES-256-GCM
//! under `HKDF-SHA256(ikm = machine master key, salt, info = "xmbl/agent-secret/<agent_id>")`, with `agent_id` as the
//! associated data, so a record moved to another agent id does not open.
//!
//! The master key is 32 bytes, from `HANDOFF_XMBL_MASTER_KEY` (64 hex digits, else base64), else the file
//! `~/.handoff/keys/xmbl-master.key`, else the legacy `~/.handoff/xmbl-master.key`. ⛔ This module only reads it. The
//! JS keystore creates it on a box's first keygen; a second reader that minted its own would leave every identity on
//! the box sealed under a key nothing else has.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Bytes in the machine master key.
pub const MASTER_KEY_BYTES: usize = 32;

/// Node's `Buffer.from(s, 'base64')`, exactly: standard and URL-safe alphabets, every other character skipped,
/// decoding stops at the first `=`, and a trailing partial byte is dropped. It never fails (the `Result` is kept for
/// callers); what JS reads from a string, this reads too.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// A master key string: 64 hex digits, otherwise base64; either way 32 bytes.
pub fn decode_master_key(s: &str) -> Result<[u8; MASTER_KEY_BYTES], String> {
    let s = s.trim();
    let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(s).map_err(|e| e.to_string())?
    } else {
        base64_decode(s).map_err(|e| format!("master key: {e}"))?
    };
    bytes.try_into().map_err(|b: Vec<u8>| {
        format!(
            "master key must be {MASTER_KEY_BYTES} bytes, got {}",
            b.len()
        )
    })
}

/// Where the master key file is under `home`: `keys/` first, then the legacy root, as the JS keystore looks.
pub fn master_key_path(home: &Path) -> PathBuf {
    let moved = home.join(".handoff").join("keys").join("xmbl-master.key");
    if moved.exists() {
        moved
    } else {
        home.join(".handoff").join("xmbl-master.key")
    }
}

/// The machine master key, in the JS keystore's order: `HANDOFF_XMBL_MASTER_KEY`, then the file `path` when one is
/// given (a node whose keystore sits under its own master key), then the master key file under the home directory.
/// Never creates one.
pub fn load_master_key(path: Option<&Path>) -> Result<[u8; MASTER_KEY_BYTES], String> {
    if let Ok(s) = std::env::var("HANDOFF_XMBL_MASTER_KEY") {
        if !s.trim().is_empty() {
            return decode_master_key(&s).map_err(|e| format!("HANDOFF_XMBL_MASTER_KEY: {e}"));
        }
    }
    let p = match path {
        Some(p) => p.to_path_buf(),
        None => master_key_path(
            &std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
                .ok_or("no home directory to find the master key under")?,
        ),
    };
    match std::fs::read_to_string(&p) {
        Ok(s) => decode_master_key(&s).map_err(|e| format!("{}: {e}", p.display())),
        Err(e) => Err(format!(
            "no master key at {} ({e}); this node does not create one: the JS keystore creates it with the identity",
            p.display()
        )),
    }
}

/// Whether `id` is an agent id the JS keystore accepts as a path segment.
pub fn valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// The agent id of a record at `<dir>/<agent_id>/xmbl.json`: its parent directory's name.
pub fn agent_id_of(identity_path: &Path) -> Result<String, String> {
    let abs = if identity_path.is_absolute() {
        identity_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(identity_path)
    };
    if abs.file_name().and_then(|n| n.to_str()) != Some("xmbl.json") {
        return Err(format!(
            "{}: an identity_path is a <dir>/<agent_id>/xmbl.json keystore file",
            identity_path.display()
        ));
    }
    let id = abs
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: no agent directory", identity_path.display()))?;
    if !valid_agent_id(id) {
        return Err(format!(
            "{}: invalid agent id {id:?}",
            identity_path.display()
        ));
    }
    Ok(id.to_string())
}

fn kek(master: &[u8; MASTER_KEY_BYTES], salt: &[u8], agent_id: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), master)
        .expand(format!("xmbl/agent-secret/{agent_id}").as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

/// Open a `secret_key_encrypted` envelope. Fails on a wrong master key, a wrong agent id, or any tampering.
pub fn decrypt_secret(
    envelope: &Value,
    master: &[u8; MASTER_KEY_BYTES],
    agent_id: &str,
) -> Result<String, String> {
    let field = |k: &str| -> Result<Vec<u8>, String> {
        let s = envelope[k]
            .as_str()
            .ok_or_else(|| format!("secret envelope has no {k}"))?;
        base64_decode(s).map_err(|e| format!("secret envelope {k}: {e}"))
    };
    if let Some(alg) = envelope["alg"].as_str() {
        if alg != "AES-256-GCM" {
            return Err(format!("secret envelope alg {alg:?} is not AES-256-GCM"));
        }
    }
    let (salt, iv, tag, mut ct) = (field("salt")?, field("iv")?, field("tag")?, field("ct")?);
    let iv: [u8; 12] = iv
        .try_into()
        .map_err(|_| "secret envelope: iv must be 12 bytes".to_string())?;
    if tag.len() != 16 {
        return Err("secret envelope: tag must be 16 bytes".into());
    }
    let key = kek(master, &salt, agent_id);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    ct.extend_from_slice(&tag);
    let pt = cipher
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &ct,
                aad: agent_id.as_bytes(),
            },
        )
        .map_err(|_| {
            "secret envelope does not open: wrong master key, wrong agent id, or tampered"
                .to_string()
        })?;
    String::from_utf8(pt).map_err(|_| "secret is not UTF-8".to_string())
}

/// A keystore record read from disk.
#[derive(Debug, Clone)]
pub struct Record {
    /// The agent id, from the record's directory.
    pub agent_id: String,
    /// The `address` the record stores. The node's address is [`crate::address_of`] its `public_key`, as the JS
    /// `Identity` derives it; [`Record::address_consistent`] says whether the two agree.
    pub stored_address: String,
    /// The base64 public key.
    pub public_key: String,
    /// The sealed secret, if the record has one.
    pub secret_key_encrypted: Option<Value>,
}

impl Record {
    /// Read `<dir>/<agent_id>/xmbl.json`. Needs `public_key`; the secret stays sealed.
    pub fn read(identity_path: &Path) -> Result<Record, String> {
        let raw = std::fs::read_to_string(identity_path)
            .map_err(|e| format!("{}: {e}", identity_path.display()))?;
        let rec: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("{}: not JSON: {e}", identity_path.display()))?;
        let public_key = rec["public_key"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{}: no public_key", identity_path.display()))?
            .to_string();
        Ok(Record {
            agent_id: agent_id_of(identity_path)?,
            stored_address: rec["address"].as_str().unwrap_or("").to_string(),
            public_key,
            secret_key_encrypted: rec
                .get("secret_key_encrypted")
                .filter(|v| v.is_object())
                .cloned(),
        })
    }

    /// The node's address: derived from the public key.
    pub fn address(&self) -> Result<String, String> {
        crate::address_of(&self.public_key).map(|a| a.0)
    }

    /// Whether the stored address is the one the public key derives.
    pub fn address_consistent(&self) -> bool {
        self.address().is_ok_and(|a| a == self.stored_address)
    }

    /// The base64 secret key, opened with `master`.
    pub fn secret_key(&self, master: &[u8; MASTER_KEY_BYTES]) -> Result<String, String> {
        let env = self
            .secret_key_encrypted
            .as_ref()
            .ok_or("the record has no secret_key_encrypted")?;
        decrypt_secret(env, master, &self.agent_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_strings() {
        let hex64 = "00".repeat(31) + "ff";
        assert_eq!(decode_master_key(&hex64).unwrap()[31], 0xff);
        use base64::Engine as _;
        let b = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        assert_eq!(decode_master_key(&format!("{b}\n")).unwrap(), [7u8; 32]);
        assert!(decode_master_key("AAAA").is_err());
    }

    #[test]
    fn agent_ids() {
        assert_eq!(
            agent_id_of(Path::new("/k/agent-1/xmbl.json")).unwrap(),
            "agent-1"
        );
        assert!(agent_id_of(Path::new("/k/../xmbl.json")).is_err());
        assert!(!valid_agent_id("a/b"));
        assert!(!valid_agent_id(".."));
    }
}
