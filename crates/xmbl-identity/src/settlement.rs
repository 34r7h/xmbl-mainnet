//! Settlement key release (`packages/identity/src/settlement.js` `sealChainKey`, over `seal.js` `sealSecret` and
//! `cubic-lwe.js` `encapsulate`): mint a fresh account key for a settling chain (evm, bitcoin, solana, sui) and seal
//! it to a payee's PQ-Cubic-LWE public key, bound by AES-256-GCM AAD to the receiver and the authorization. The secret
//! never leaves [`seal_chain_key`]: it returns the address to fund and the envelope to publish.
//!
//! The payee half is here too: [`release_and_sign`] opens a sealed key and signs as the settling chain expects, and
//! [`verify_release`] checks it. Sealing is randomized (key, KEM, IV); [`seal_secret_with`] takes the randomness, so
//! `tests/js_settlement.rs` shows parity byte for byte from a seeded stream, and both ways on fresh keys.
use crate::cubic_lwe::{self, Ciphertext, SecretKey};
use crate::entropy::{Entropy, OsEntropy};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The chains a seal can mint for, in `CHAINS` key order.
pub const SUPPORTED_CHAINS: [&str; 4] = ["evm", "bitcoin", "solana", "sui"];
const ALG: &str = "xmbl-seal-v1";
/// `cubic-lwe.js` `MAINNET_N`: `sealSecret` refuses a value seal to any smaller ring.
pub use crate::cubic_lwe::MAINNET_N;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

// ---- addresses: the only chain-specific code ----

/// `base58` (Bitcoin alphabet).
pub fn base58(bytes: &[u8]) -> String {
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new(); // little-endian base-58 digits
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out: String = bytes.iter().take_while(|&&b| b == 0).map(|_| '1').collect();
    out.extend(digits.iter().rev().map(|&d| A[d as usize] as char));
    if out.is_empty() {
        "1".into()
    } else {
        out
    }
}

fn bech32_polymod(values: &[u32]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// `bech32` (BIP-173) of a witness program.
pub fn bech32(hrp: &str, witness_version: u8, program: &[u8]) -> String {
    const C: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = vec![u32::from(witness_version)];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &v in program {
        acc = (acc << 8) | u32::from(v);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push((acc >> bits) & 31);
        }
    }
    if bits > 0 {
        data.push((acc << (5 - bits)) & 31);
    }
    let mut vals: Vec<u32> = hrp.bytes().map(|c| u32::from(c) >> 5).collect();
    vals.push(0);
    vals.extend(hrp.bytes().map(|c| u32::from(c) & 31));
    vals.extend(&data);
    vals.extend([0; 6]);
    let chk = bech32_polymod(&vals) ^ 1;
    data.extend((0..6).map(|i| (chk >> (5 * (5 - i))) & 31));
    format!(
        "{hrp}1{}",
        data.iter()
            .map(|&d| C[d as usize] as char)
            .collect::<String>()
    )
}

/// `chainAddress(chain, publicKey)`: the address a public key settles to (EVM decompresses whatever it is given).
pub fn chain_address(chain: &str, public_key: &[u8]) -> Result<String, String> {
    use sha3::Keccak256;
    match chain {
        "evm" => {
            let p = k256::PublicKey::from_sec1_bytes(public_key)
                .map_err(|e| format!("evm public key: {e}"))?;
            let unc = k256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&p, false);
            let h = Keccak256::digest(&unc.as_bytes()[1..]);
            Ok(format!("0x{}", hex::encode(&h[12..])))
        }
        "bitcoin" => {
            let h = ripemd::Ripemd160::digest(Sha256::digest(public_key));
            Ok(bech32("bc", 0, &h))
        }
        "solana" => Ok(base58(public_key)),
        "sui" => {
            use blake2::digest::{Update, VariableOutput};
            let mut h = blake2::Blake2bVar::new(32).expect("32-byte blake2b");
            h.update(&[0u8]);
            h.update(public_key);
            let mut out = [0u8; 32];
            h.finalize_variable(&mut out).expect("32 bytes");
            Ok(format!("0x{}", hex::encode(out)))
        }
        _ => Err(format!("settlement: unsupported chain {chain}")),
    }
}

/// A fresh key for `chain`: `(secret, public)`. secp256k1 public keys are uncompressed for EVM, compressed for
/// Bitcoin; ed25519 secrets are the 32-byte seed.
fn new_key(chain: &str) -> (Vec<u8>, Vec<u8>) {
    if chain == "solana" || chain == "sui" {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        return (seed.to_vec(), pk.to_vec());
    }
    let sk = k256::SecretKey::random(&mut OsRng);
    let enc = k256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(
        &sk.public_key(),
        chain == "bitcoin",
    );
    (sk.to_bytes().to_vec(), enc.as_bytes().to_vec())
}

// ---- PQ-Cubic-LWE public key and KEM ----

/// A revived Cubic-LWE public key (`{A, b, n, q}`).
pub use crate::cubic_lwe::PublicKey as LwePublicKey;

fn residue(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Object(o) => o
            .get("__bigint__")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse().ok()),
        _ => None,
    }
}

impl LwePublicKey {
    /// Read a receiver pk as the control socket hands it over (`{"__bigint__"}` tags, or plain numbers), with
    /// `sealSecret`'s own refusals.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        Self::from_json_with(v, false)
    }

    /// [`Self::from_json`], with `sealSecret`'s `allowWeak`: a sub-mainnet ring is read, for a non-value demo.
    pub fn from_json_with(v: &Value, allow_weak: bool) -> Result<Self, String> {
        let n = match v.get("n") {
            Some(Value::Number(x)) => x.as_f64().unwrap_or(f64::NAN),
            _ => return Err("seal: receiver pk missing lattice dimension n".into()),
        };
        if n < MAINNET_N as f64 && !allow_weak {
            return Err(format!(
                "seal: receiver lattice N={} is below mainnet N={MAINNET_N} — refusing to seal value to a sub-mainnet ring (pass allowWeak for a non-value demo)",
                crate::jsjson::number_to_string(n)
            ));
        }
        if n.fract() != 0.0 || n > 1e6 {
            return Err(format!(
                "seal: receiver lattice N={} is not a dimension",
                crate::jsjson::number_to_string(n)
            ));
        }
        let n = n as usize;
        let q = v
            .get("q")
            .and_then(residue)
            .filter(|&q| q > 1 && q <= 65536)
            .ok_or("seal: receiver pk q is not a modulus this envelope can carry")?;
        let rows = v
            .get("A")
            .and_then(Value::as_array)
            .ok_or("seal: receiver pk has no matrix A")?;
        let b = v
            .get("b")
            .and_then(Value::as_array)
            .ok_or("seal: receiver pk has no vector b")?;
        if rows.len() != n || b.len() != n {
            return Err(format!("seal: receiver pk A/b do not have dimension {n}"));
        }
        let mut a = Vec::with_capacity(n);
        for r in rows {
            let r = r
                .as_array()
                .filter(|r| r.len() == n)
                .ok_or_else(|| format!("seal: receiver pk A row is not length {n}"))?;
            a.push(
                r.iter()
                    .map(|x| residue(x).map(|x| x % q))
                    .collect::<Option<Vec<_>>>()
                    .ok_or("seal: receiver pk A holds a non-integer")?,
            );
        }
        let b = b
            .iter()
            .map(|x| residue(x).map(|x| x % q))
            .collect::<Option<Vec<_>>>()
            .ok_or("seal: receiver pk b holds a non-integer")?;
        Ok(Self { a, b, n, q })
    }
}

/// `seal.js` canonical AAD: `${ALG}|${receiver}|${canon(meta)}` with sorted keys.
fn aad_bytes(receiver: &str, meta: &Value) -> Vec<u8> {
    fn canon(v: &Value, out: &mut String) {
        match v {
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    canon(x, out);
                }
                out.push(']');
            }
            Value::Object(o) => {
                let mut keys: Vec<&String> = o.keys().collect();
                keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&crate::jsjson::stringify(&Value::String((*k).clone())));
                    out.push(':');
                    canon(&o[*k], out);
                }
                out.push('}');
            }
            other => out.push_str(&crate::jsjson::stringify(other)),
        }
    }
    let mut s = format!("{ALG}|{receiver}|");
    canon(meta, &mut s);
    s.into_bytes()
}

fn aes_key(shared: &[u8], receiver: &str) -> [u8; 32] {
    let salt = Sha256::digest(format!("{ALG}|salt|{receiver}"));
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(format!("{ALG}|aes-key|{receiver}").as_bytes(), &mut key)
        .expect("32-byte okm");
    key
}

/// `sealSecret(receiverPk, secret, {receiver, meta})` at the mainnet ring, with fresh randomness: the envelope, in
/// the JS key order.
pub fn seal_secret(
    pk: &LwePublicKey,
    secret: &[u8],
    receiver: &str,
    meta: &Value,
) -> Result<Value, String> {
    seal_secret_with(pk, secret, receiver, meta, false, &mut OsEntropy)
}

/// `sealSecret(receiverPk, secret, {receiver, meta, allowWeak})`, drawing the KEM and then the IV from `rng` in the
/// JS order, so a seeded stream gives the JS envelope byte for byte. A sub-mainnet ring is refused unless
/// `allow_weak`, and then stamped `weak: true`.
pub fn seal_secret_with(
    pk: &LwePublicKey,
    secret: &[u8],
    receiver: &str,
    meta: &Value,
    allow_weak: bool,
    rng: &mut dyn Entropy,
) -> Result<Value, String> {
    if pk.n < MAINNET_N && !allow_weak {
        return Err(format!(
            "seal: receiver lattice N={} is below mainnet N={MAINNET_N} — refusing to seal value to a sub-mainnet ring (pass allowWeak for a non-value demo)",
            pk.n
        ));
    }
    if pk.q > 65536 {
        return Err("seal: receiver pk q is not a modulus this envelope can carry".into());
    }
    let (kem, shared) = cubic_lwe::encapsulate(pk, 256, rng);
    let key = aes_key(&shared, receiver);
    let iv = rng.bytes(12);
    let aad = aad_bytes(receiver, meta);
    let sealed = Aes256Gcm::new_from_slice(&key)
        .expect("32-byte key")
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .map_err(|_| "seal: AES-GCM failed".to_string())?;
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    let mut ubuf = Vec::with_capacity(kem.len() * pk.n * 2);
    for c in &kem {
        for x in &c.u {
            ubuf.extend_from_slice(&(*x as u16).to_le_bytes());
        }
    }
    let vbuf: Vec<u8> = kem
        .iter()
        .flat_map(|c| (c.v as u16).to_le_bytes())
        .collect();
    let mut env = json!({
        "alg": ALG, "enc": "u16le", "receiver": receiver, "meta": meta,
        "kemU": b64(&ubuf), "kemV": b64(&vbuf), "count": kem.len(), "n": pk.n, "q": pk.q.to_string(),
        "iv": b64(&iv), "ct": b64(ct), "tag": b64(tag),
    });
    if pk.n < MAINNET_N {
        env["weak"] = json!(true);
    }
    Ok(env)
}

/// `sealKeyPair({ n })`: a fresh receiver identity, at [`MAINNET_N`] unless `n` is given.
pub fn seal_key_pair(n: Option<usize>, rng: &mut dyn Entropy) -> (SecretKey, LwePublicKey) {
    cubic_lwe::key_gen(n.unwrap_or(MAINNET_N), cubic_lwe::DEFAULT_Q, rng)
}

/// A template literal's rendering of a JSON value, for the refusals that quote the envelope.
fn js_text(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(crate::jsjson::number_to_string)
            .unwrap_or_else(|| n.to_string()),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(_)) => "[array]".into(),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

fn big(v: Option<&Value>) -> Result<u128, String> {
    let bad = || format!("Cannot convert {} to a BigInt", js_text(v));
    match v {
        Some(Value::Number(n)) => n.as_u64().map(u128::from).ok_or_else(bad),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(0)
            } else {
                t.parse().map_err(|_| bad())
            }
        }
        _ => Err(bad()),
    }
}

/// `openSecret(receiverSk, envelope)`, with `s` as residues mod `q`: the compact (`u16le`) form and the legacy
/// decimal-string `kem` form. The ring is pinned to the receiver's key: an envelope naming another `n` or `q` is
/// refused before anything is decapsulated.
pub fn open_secret(s: &[u64], q: u64, env: &Value) -> Result<Vec<u8>, String> {
    if env.get("alg").and_then(Value::as_str) != Some(ALG) {
        return Err(format!(
            "seal: unknown envelope alg '{}'",
            js_text(env.get("alg"))
        ));
    }
    let n = s.len();
    if env.get("n").and_then(Value::as_f64) != Some(n as f64) {
        return Err(format!(
            "seal: envelope n={} does not match the receiver key n={n}",
            js_text(env.get("n"))
        ));
    }
    if big(env.get("q"))? != u128::from(q) {
        return Err(format!(
            "seal: envelope q={} does not match the receiver key q={q}",
            js_text(env.get("q"))
        ));
    }
    let d = |k: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(env.get(k).and_then(Value::as_str).unwrap_or(""))
            .map_err(|e| format!("seal: {k}: {e}"))
    };
    let compact = env.get("enc").and_then(Value::as_str) == Some("u16le")
        && env
            .get("kemU")
            .and_then(Value::as_str)
            .is_some_and(|x| !x.is_empty());
    let kem: Vec<Ciphertext> = if compact {
        let (ub, vb) = (d("kemU")?, d("kemV")?);
        let count = env
            .get("count")
            .and_then(Value::as_u64)
            .ok_or("seal: envelope has no count")? as usize;
        if ub.len() < count * n * 2 || vb.len() < count * 2 {
            return Err("seal: envelope KEM is truncated".into());
        }
        let rd = |b: &[u8], i: usize| u64::from(u16::from_le_bytes([b[i], b[i + 1]]));
        (0..count)
            .map(|i| Ciphertext {
                u: (0..n).map(|j| rd(&ub, (i * n + j) * 2)).collect(),
                v: rd(&vb, i * 2),
            })
            .collect()
    } else {
        let cts = env
            .get("kem")
            .and_then(Value::as_array)
            .ok_or("seal: envelope has no KEM ciphertext")?;
        let res = |x: &Value| big(Some(x)).map(|x| (x % u128::from(q)) as u64);
        cts.iter()
            .map(|c| {
                let u = c
                    .get("u")
                    .and_then(Value::as_array)
                    .ok_or("seal: envelope KEM entry has no u")?;
                Ok(Ciphertext {
                    u: u.iter().map(res).collect::<Result<_, _>>()?,
                    v: res(c.get("v").unwrap_or(&Value::Null))?,
                })
            })
            .collect::<Result<_, String>>()?
    };
    if kem.iter().any(|c| c.u.len() < n) {
        return Err("seal: envelope KEM is truncated".into());
    }
    let shared = cubic_lwe::decapsulate(
        &SecretKey {
            s: s.to_vec(),
            n,
            q,
        },
        &kem,
    );
    let receiver = env.get("receiver").and_then(Value::as_str).unwrap_or("");
    let key = aes_key(&shared, receiver);
    let aad = aad_bytes(
        receiver,
        env.get("meta")
            .filter(|m| !m.is_null())
            .unwrap_or(&json!({})),
    );
    let mut msg = d("ct")?;
    msg.extend(d("tag")?);
    let iv = d("iv")?;
    if iv.len() != 12 {
        return Err("Invalid initialization vector".into());
    }
    Aes256Gcm::new_from_slice(&key)
        .expect("32-byte key")
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &msg,
                aad: &aad,
            },
        )
        .map_err(|_| "Unsupported state or unable to authenticate data".to_string())
}

/// What [`seal_chain_key`] returns: no secret.
pub struct Minted {
    pub address: String,
    pub public_key: String,
    pub envelope: Value,
}

/// `sealChainKey(chain, receiverPk, receiver, authorization)`.
pub fn seal_chain_key(
    chain: &str,
    receiver_pk: &Value,
    receiver: &str,
    authorization: &Value,
) -> Result<Minted, String> {
    if !SUPPORTED_CHAINS.contains(&chain) {
        return Err(format!(
            "settlement: unsupported chain {chain} (have {})",
            SUPPORTED_CHAINS.join(", ")
        ));
    }
    if receiver.is_empty() {
        return Err(
            "settlement: a receiver XMBL address is required — it is bound into the AAD".into(),
        );
    }
    let contract_set = match authorization.get("contract") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(_) => true,
    };
    if !contract_set {
        return Err("settlement: authorization.contract is required — an envelope not bound to an authorizing contract is an ungated key release".into());
    }
    let pk = LwePublicKey::from_json(receiver_pk)?;
    let (sk, public) = new_key(chain);
    let address = chain_address(chain, &public)?;
    let mut meta: Map<String, Value> = authorization.as_object().cloned().unwrap_or_default();
    meta.insert("chain".into(), json!(chain));
    meta.insert("address".into(), json!(address));
    let envelope = seal_secret(&pk, &sk, receiver, &Value::Object(meta))?;
    Ok(Minted {
        address,
        public_key: hex::encode(public),
        envelope,
    })
}

/// What [`release_and_sign`] returns: the account the opened key controls, its public key, the chain's own
/// signature encoding, and the digest the chain signs.
#[derive(Clone, Debug, PartialEq)]
pub struct Released {
    pub chain: String,
    pub address: String,
    pub public_key: String,
    pub signature: Value,
    pub digest: String,
}

/// `spec.digest(msg)`: what each chain actually signs.
fn chain_digest(chain: &str, msg: &[u8]) -> Vec<u8> {
    use sha3::Keccak256;
    match chain {
        "evm" => Keccak256::digest(msg).to_vec(),
        "bitcoin" => Sha256::digest(Sha256::digest(msg)).to_vec(),
        "sui" => {
            use blake2::digest::{Update, VariableOutput};
            let mut h = blake2::Blake2bVar::new(32).expect("32-byte blake2b");
            h.update(msg);
            let mut out = [0u8; 32];
            h.finalize_variable(&mut out).expect("32 bytes");
            out.to_vec()
        }
        _ => msg.to_vec(),
    }
}

/// `releaseAndSign(chain, receiverSk, envelope, payload)`: open the sealed account key with the payee's XMBL
/// secret and sign `payload` (a string's UTF-8 bytes, or bytes) as the settling chain expects. ECDSA nonces are
/// RFC 6979 with low S, as noble's defaults, so a signature is byte-identical to the JS one.
pub fn release_and_sign(
    chain: &str,
    s: &[u64],
    q: u64,
    envelope: &Value,
    payload: &[u8],
) -> Result<Released, String> {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    if !SUPPORTED_CHAINS.contains(&chain) {
        return Err(format!(
            "settlement: unsupported chain {chain} (have {})",
            SUPPORTED_CHAINS.join(", ")
        ));
    }
    let sk = open_secret(s, q, envelope)?;
    let digest = chain_digest(chain, payload);
    let (public, signature) = if chain == "solana" || chain == "sui" {
        let seed: [u8; 32] = sk
            .as_slice()
            .try_into()
            .map_err(|_| "ed25519: the sealed key is not 32 bytes".to_string())?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes().to_vec();
        let raw = ed25519_dalek::Signer::sign(&key, &digest).to_bytes();
        let sig = if chain == "solana" {
            json!({ "sig": hex::encode(raw), "encoding": "ed25519-raw" })
        } else {
            let serialized: Vec<u8> = [&[0u8][..], &raw, &public].concat();
            json!({ "sig": hex::encode(raw), "serialized": hex::encode(serialized), "encoding": "sui-flag-sig-pk" })
        };
        (public, sig)
    } else {
        let key =
            k256::ecdsa::SigningKey::from_slice(&sk).map_err(|e| format!("secp256k1: {e}"))?;
        let public = k256::elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(
            &k256::PublicKey::from(key.verifying_key()),
            chain == "bitcoin",
        )
        .as_bytes()
        .to_vec();
        let sig = if chain == "evm" {
            let (sig, rec) = key
                .sign_prehash_recoverable(&digest)
                .map_err(|e| format!("secp256k1: {e}"))?;
            let rs = sig.to_bytes();
            json!({ "r": hex::encode(&rs[..32]), "s": hex::encode(&rs[32..]), "v": 27 + rec.to_byte(), "encoding": "eip155-rsv" })
        } else {
            let sig: k256::ecdsa::Signature = key
                .sign_prehash(&digest)
                .map_err(|e| format!("secp256k1: {e}"))?;
            json!({ "der": hex::encode(sig.to_der().as_bytes()), "encoding": "der", "sighash": "SIGHASH_ALL" })
        };
        (public, sig)
    };
    Ok(Released {
        chain: chain.into(),
        address: chain_address(chain, &public)?,
        public_key: hex::encode(&public),
        signature,
        digest: hex::encode(digest),
    })
}

/// `Buffer.from(x, 'hex')`: pairs up to the first that is not hex.
fn lenient_hex(v: Option<&Value>) -> Vec<u8> {
    let s = v.and_then(Value::as_str).unwrap_or("").as_bytes();
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len() / 2);
    for p in s.chunks_exact(2) {
        match (nib(p[0]), nib(p[1])) {
            (Some(h), Some(l)) => out.push(h << 4 | l),
            _ => break,
        }
    }
    out
}

/// `verifyRelease(chain, payload, signature, publicKey)`: check a release as the settling chain would — ECDSA
/// with low S over the chain's digest, or ed25519. A malformed signature or key is `false`.
pub fn verify_release(
    chain: &str,
    payload: &[u8],
    signature: &Value,
    public_key: &[u8],
) -> Result<bool, String> {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    if !SUPPORTED_CHAINS.contains(&chain) {
        return Err(format!("settlement: unsupported chain {chain}"));
    }
    let digest = chain_digest(chain, payload);
    Ok(match chain {
        "solana" | "sui" => {
            let (Ok(pk), Ok(sig)) = (
                <[u8; 32]>::try_from(public_key),
                <[u8; 64]>::try_from(lenient_hex(signature.get("sig")).as_slice()),
            ) else {
                return Ok(false);
            };
            ed25519_dalek::VerifyingKey::from_bytes(&pk)
                .map(|k| {
                    k.verify_strict(&digest, &ed25519_dalek::Signature::from_bytes(&sig))
                        .is_ok()
                })
                .unwrap_or(false)
        }
        _ => {
            let Ok(key) = k256::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
                return Ok(false);
            };
            let sig = if chain == "evm" {
                let raw = [
                    lenient_hex(signature.get("r")),
                    lenient_hex(signature.get("s")),
                ]
                .concat();
                k256::ecdsa::Signature::from_slice(&raw)
            } else {
                k256::ecdsa::Signature::from_der(&lenient_hex(signature.get("der")))
            };
            match sig {
                Ok(sig) if sig.normalize_s().is_none() => key.verify_prehash(&digest, &sig).is_ok(),
                _ => false,
            }
        }
    })
}
