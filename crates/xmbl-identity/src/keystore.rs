//! Reading a node's keystore record, as `packages/identity/src/agent-keystore.js` writes it.
//!
//! The record is `<agents dir>/<agent_id>/xmbl.json`:
//! `{ version, agent_id, address, public_key, secret_key_encrypted, created_at }`. The secret key (the base64 MAYO
//! secret) is sealed in an envelope `{ v: 1, alg: "AES-256-GCM", kdf: "HKDF-SHA256", salt, iv, tag, ct }`: AES-256-GCM
//! under `HKDF-SHA256(ikm = machine master key, salt, info = "xmbl/agent-secret/<agent_id>")`, with `agent_id` as the
//! associated data, so a record moved to another agent id does not open.
//!
//! The master key is 32 bytes, from `XMBL_MASTER_KEY` (64 hex digits, else base64), else the legacy
//! `HANDOFF_XMBL_MASTER_KEY`, else the first file of `~/.xmbl/keys/xmbl-master.key`, the legacy
//! `~/.handoff/keys/xmbl-master.key` and the legacy `~/.handoff/xmbl-master.key` that exists; a box with none of them
//! gets its key at `~/.xmbl/keys/xmbl-master.key`. A box keeps the key it has: a legacy file is read where it is and
//! never moved or shadowed by a fresh one. [`load_master_key`] only reads it;
//! [`ensure_master_key`] creates it on a box's first keygen exactly as the JS keystore does: one exclusive create of
//! the final path, so two first keygens racing (JS or Rust) agree on one key, the loser adopting the winner's. A
//! creator that wrote a temp file and renamed would leave every identity the other sealed under a key nothing has.
//!
//! [`ensure_identity_at_path`] (feature `mayo`) is `ensureIdentityAtPath`: create-once, 0600, a record that exists is
//! never regenerated, and one missing a field is refused rather than overwritten.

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

/// The master key files under `home`, in the order they are looked for: xmbl's own, then the two legacy places a
/// box set up before xmbl kept its own directory has it.
pub fn master_key_candidates(home: &Path) -> [PathBuf; 3] {
    [
        home.join(".xmbl").join("keys").join("xmbl-master.key"),
        home.join(".handoff").join("keys").join("xmbl-master.key"),
        home.join(".handoff").join("xmbl-master.key"),
    ]
}

/// Where the master key file is under `home`: the first of [`master_key_candidates`] that exists, else xmbl's own
/// place, where a first keygen creates it. The JS keystore looks the same way.
pub fn master_key_path(home: &Path) -> PathBuf {
    let [own, moved, root] = master_key_candidates(home);
    if own.exists() {
        own
    } else if moved.exists() {
        moved
    } else if root.exists() {
        root
    } else {
        own
    }
}

/// The master key from the environment: `XMBL_MASTER_KEY`, else the legacy `HANDOFF_XMBL_MASTER_KEY`. `None` when
/// neither is set to anything.
fn env_master_key() -> Option<Result<[u8; MASTER_KEY_BYTES], String>> {
    ["XMBL_MASTER_KEY", "HANDOFF_XMBL_MASTER_KEY"]
        .into_iter()
        .find_map(|name| {
            let s = std::env::var(name).ok()?;
            if s.trim().is_empty() {
                return None;
            }
            Some(decode_master_key(&s).map_err(|e| format!("{name}: {e}")))
        })
}

/// The machine master key, in the JS keystore's order: `XMBL_MASTER_KEY` (else the legacy `HANDOFF_XMBL_MASTER_KEY`),
/// then the file `path` when one is
/// given (a node whose keystore sits under its own master key), then the master key file under the home directory.
/// Never creates one ([`ensure_master_key`] does).
pub fn load_master_key(path: Option<&Path>) -> Result<[u8; MASTER_KEY_BYTES], String> {
    if let Some(k) = env_master_key() {
        return k;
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
            "no master key at {} ({e}); one is created with the box's first identity",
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

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    Ok(b)
}

fn b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Seal `plaintext` for `agent_id` under `master`: the JS `encryptSecret` envelope, fresh salt and iv.
pub fn encrypt_secret(
    plaintext: &str,
    master: &[u8; MASTER_KEY_BYTES],
    agent_id: &str,
) -> Result<Value, String> {
    let salt = random_bytes::<16>()?;
    let iv = random_bytes::<12>()?;
    let key = kek(master, &salt, agent_id);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: plaintext.as_bytes(),
                aad: agent_id.as_bytes(),
            },
        )
        .map_err(|_| "secret does not seal".to_string())?;
    let tag = ct.split_off(ct.len() - 16);
    Ok(serde_json::json!({
        "v": 1, "alg": "AES-256-GCM", "kdf": "HKDF-SHA256",
        "salt": b64(&salt), "iv": b64(&iv), "tag": b64(&tag), "ct": b64(&ct),
    }))
}

#[cfg(unix)]
fn chmod600(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(not(unix))]
fn chmod600(_: &Path) -> Result<(), String> {
    Ok(())
}

fn create_600(p: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)
}

/// The machine master key as the JS keystore's `loadMasterKey` resolves it, creating it on first use:
/// `XMBL_MASTER_KEY` (else the legacy `HANDOFF_XMBL_MASTER_KEY`), else the file at `path` (or [`master_key_path`]
/// under the home directory), else a fresh key
/// written there with one exclusive create (0600, base64 and a newline). A create that loses the race to another
/// first keygen adopts the key the winner wrote.
pub fn ensure_master_key(path: Option<&Path>) -> Result<[u8; MASTER_KEY_BYTES], String> {
    use std::io::Write as _;
    if let Some(k) = env_master_key() {
        return k;
    }
    let p = match path {
        Some(p) => p.to_path_buf(),
        None => master_key_path(
            &std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
                .ok_or("no home directory to keep the master key under")?,
        ),
    };
    if p.exists() {
        chmod600(&p)?;
        let s = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        return decode_master_key(&s).map_err(|e| format!("{}: {e}", p.display()));
    }
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let key = random_bytes::<MASTER_KEY_BYTES>()?;
    match create_600(&p) {
        Ok(mut f) => {
            f.write_all(format!("{}\n", b64(&key)).as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("{}: {e}", p.display()))?;
            chmod600(&p)?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Lost the create race: the winner's bytes land within microseconds of its create.
            let mut last = String::from("empty file");
            for _ in 0..200 {
                match std::fs::read_to_string(&p) {
                    Ok(s) if !s.trim().is_empty() => {
                        let k =
                            decode_master_key(&s).map_err(|e| format!("{}: {e}", p.display()))?;
                        chmod600(&p)?;
                        return Ok(k);
                    }
                    Ok(_) => {}
                    Err(e) => last = e.to_string(),
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(format!(
                "master key at {} unreadable after wait: {last}",
                p.display()
            ))
        }
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// What [`ensure_identity_at_path`] found or made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ensured {
    /// The record's address.
    pub address: String,
    /// The base64 public key.
    pub public_key: String,
    /// Whether this call minted the record.
    pub created: bool,
}

/// `ensureIdentityAtPath`: the record at `<dir>/<agent_id>/xmbl.json` if there is one (0600 enforced, never
/// regenerated; one missing `public_key`, `address` or `secret_key_encrypted` is refused, not overwritten), else a
/// fresh MAYO keypair sealed under the machine master key ([`ensure_master_key`]) and written atomically 0600, in
/// the JS record's shape. `created_at` is the caller's `new Date().toISOString()`.
#[cfg(feature = "mayo")]
pub fn ensure_identity_at_path(
    identity_path: &Path,
    master_key_path: Option<&Path>,
    created_at: &str,
) -> Result<Ensured, String> {
    use std::io::Write as _;
    let agent_id = agent_id_of(identity_path)?;
    if identity_path.exists() {
        let raw = std::fs::read_to_string(identity_path)
            .map_err(|e| format!("{}: {e}", identity_path.display()))?;
        let rec: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("{}: not JSON: {e}", identity_path.display()))?;
        // JS `!rec[k]`: missing, null, false, 0, NaN and "" are all missing.
        let field = |k: &str| match &rec[k] {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.is_empty(),
            Value::Number(n) => n.as_f64() != Some(0.0),
            _ => true,
        };
        if !field("public_key") || !field("address") || !field("secret_key_encrypted") {
            return Err(format!(
                "{} exists but is missing fields; refusing to overwrite",
                identity_path.display()
            ));
        }
        chmod600(identity_path)?;
        let s = |k: &str| match &rec[k] {
            Value::String(s) => s.clone(),
            v => v.to_string(),
        };
        return Ok(Ensured {
            address: s("address"),
            public_key: s("public_key"),
            created: false,
        });
    }
    let master = ensure_master_key(master_key_path)?;
    let (pk, sk) = crate::mayo::keypair()?;
    let (public_key, secret) = (b64(&pk), b64(&sk));
    let address = crate::address_of(&public_key)?.0;
    let record = serde_json::json!({
        "version": 1,
        "agent_id": agent_id,
        "address": address,
        "public_key": public_key,
        "secret_key_encrypted": encrypt_secret(&secret, &master, &agent_id)?,
        "created_at": created_at,
    });
    let text = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n";
    let dir = identity_path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".xmbl.json.tmp-{}-{}",
        std::process::id(),
        hex::encode(random_bytes::<4>()?)
    ));
    let write = || -> std::io::Result<()> {
        let mut f = create_600(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", tmp.display()));
    }
    std::fs::rename(&tmp, identity_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", identity_path.display())
    })?;
    chmod600(identity_path)?;
    Ok(Ensured {
        address,
        public_key,
        created: true,
    })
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
