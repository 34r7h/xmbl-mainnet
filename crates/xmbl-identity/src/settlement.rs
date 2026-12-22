//! Settlement key release (`packages/identity/src/settlement.js` `sealChainKey`, over `seal.js` `sealSecret` and
//! `cubic-lwe.js` `encapsulate`): mint a fresh account key for a settling chain (evm, bitcoin, solana, sui) and seal
//! it to a payee's PQ-Cubic-LWE public key, bound by AES-256-GCM AAD to the receiver and the authorization. The secret
//! never leaves [`seal_chain_key`]: it returns the address to fund and the envelope to publish.
//!
//! Sealing is randomized (key, KEM, IV), so parity is shown by the JS opening what this seals
//! (`tests/js_settlement.rs`), and by [`open_secret`] opening what the JS seals.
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
pub const MAINNET_N: usize = 729;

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
pub struct LwePublicKey {
    pub a: Vec<Vec<u64>>,
    pub b: Vec<u64>,
    pub n: usize,
    pub q: u64,
}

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
        let n = match v.get("n") {
            Some(Value::Number(x)) => x.as_f64().unwrap_or(f64::NAN),
            _ => return Err("seal: receiver pk missing lattice dimension n".into()),
        };
        if n < MAINNET_N as f64 {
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

fn ternary(dim: usize, q: u64) -> Vec<u64> {
    let mut rb = vec![0u8; dim];
    OsRng.fill_bytes(&mut rb);
    rb.iter()
        .map(|&r| match r % 3 {
            0 => q - 1,
            1 => 0,
            _ => 1,
        })
        .collect()
}

/// `encapsulate(pk, {secretBits: 256})`: `(u per bit, v per bit, sharedSecret)`.
fn encapsulate(pk: &LwePublicKey) -> (Vec<Vec<u64>>, Vec<u64>, [u8; 32]) {
    let (n, q) = (pk.n, pk.q);
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let half = q / 2;
    let (mut us, mut vs) = (Vec::with_capacity(256), Vec::with_capacity(256));
    for k in 0..256 {
        let bit = u64::from((secret[k >> 3] >> (7 - (k & 7))) & 1);
        let (r, e1, e2) = (ternary(n, q), ternary(n, q), ternary(1, q)[0]);
        let mut u = vec![0u64; n];
        for (i, ui) in u.iter_mut().enumerate() {
            let mut s: u128 = 0;
            for (j, rj) in r.iter().enumerate() {
                s += u128::from(pk.a[j][i]) * u128::from(*rj);
            }
            *ui = ((s + u128::from(e1[i])) % u128::from(q)) as u64;
        }
        let btr: u128 =
            pk.b.iter()
                .zip(&r)
                .map(|(b, r)| u128::from(*b) * u128::from(*r))
                .sum();
        let v = ((btr + u128::from(e2) + u128::from(bit * half)) % u128::from(q)) as u64;
        us.push(u);
        vs.push(v);
    }
    (us, vs, Sha256::digest(secret).into())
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

/// `sealSecret(receiverPk, secret, {receiver, meta})` at the mainnet ring: the envelope, in the JS key order.
pub fn seal_secret(
    pk: &LwePublicKey,
    secret: &[u8],
    receiver: &str,
    meta: &Value,
) -> Result<Value, String> {
    let (us, vs, shared) = encapsulate(pk);
    let key = aes_key(&shared, receiver);
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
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
    let mut ubuf = Vec::with_capacity(us.len() * pk.n * 2);
    for u in &us {
        for x in u {
            ubuf.extend_from_slice(&(*x as u16).to_le_bytes());
        }
    }
    let vbuf: Vec<u8> = vs.iter().flat_map(|v| (*v as u16).to_le_bytes()).collect();
    Ok(json!({
        "alg": ALG, "enc": "u16le", "receiver": receiver, "meta": meta,
        "kemU": b64(&ubuf), "kemV": b64(&vbuf), "count": us.len(), "n": pk.n, "q": pk.q.to_string(),
        "iv": b64(&iv), "ct": b64(ct), "tag": b64(tag),
    }))
}

/// `openSecret(receiverSk, envelope)` for the compact (`u16le`) form, with `s` as residues mod `q`.
pub fn open_secret(s: &[u64], q: u64, env: &Value) -> Result<Vec<u8>, String> {
    if env.get("alg").and_then(Value::as_str) != Some(ALG) {
        return Err(format!(
            "seal: unknown envelope alg '{}'",
            env.get("alg")
                .and_then(Value::as_str)
                .unwrap_or("undefined")
        ));
    }
    let n = env["n"].as_u64().ok_or("seal: envelope has no n")? as usize;
    if n != s.len() {
        return Err(format!(
            "seal: envelope n={n} does not match the receiver key n={}",
            s.len()
        ));
    }
    let d = |k: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(env[k].as_str().unwrap_or(""))
            .map_err(|e| format!("seal: {k}: {e}"))
    };
    let (ub, vb) = (d("kemU")?, d("kemV")?);
    let count = env["count"].as_u64().ok_or("seal: envelope has no count")? as usize;
    if ub.len() < count * n * 2 || vb.len() < count * 2 {
        return Err("seal: envelope KEM is truncated".into());
    }
    let rd = |b: &[u8], i: usize| u128::from(u16::from_le_bytes([b[i], b[i + 1]]));
    let (qq, quarter) = (u128::from(q), u128::from(q / 4));
    let mut secret = vec![0u8; count.div_ceil(8)];
    for i in 0..count {
        let stu: u128 = (0..n)
            .map(|j| u128::from(s[j]) * rd(&ub, (i * n + j) * 2))
            .sum::<u128>()
            % qq;
        let dd = (rd(&vb, i * 2) + qq - stu) % qq;
        if dd > quarter && dd < 3 * quarter {
            secret[i >> 3] |= 1 << (7 - (i & 7));
        }
    }
    let receiver = env["receiver"].as_str().unwrap_or("");
    let key = aes_key(&Sha256::digest(&secret), receiver);
    let aad = aad_bytes(receiver, env.get("meta").unwrap_or(&json!({})));
    let mut msg = d("ct")?;
    msg.extend(d("tag")?);
    Aes256Gcm::new_from_slice(&key)
        .expect("32-byte key")
        .decrypt(
            Nonce::from_slice(&d("iv")?),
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
