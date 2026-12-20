//! AMD SEV-SNP attestation — partial port of `packages/identity/src/attestation.js`.
//!
//! ⛔ NOT A VERIFIER. This module does NOT verify the ARK → ASK → VCEK certificate chain, certificate
//! validity periods, or the ARK pin. [`check_report_with_vcek`] trusts the VCEK it is handed, so on its own it
//! proves nothing about AMD hardware: anyone can mint a VCEK-shaped certificate. Use it only behind a chain
//! check (the JS `snpVerifier` does both), and never treat `Verdict::attested` from here as attestation.
//!
//! What IS ported, byte-for-byte against `tests/vectors/snp.json` (emitted by the JS verifier over an
//! openssl-minted AMD-shaped chain): the report parser, REPORT_DATA binding, the P-384 report signature
//! check against the VCEK key, the VCEK TCB / hwID extension checks, the measurement / DEBUG / VMPL /
//! minimum-TCB / binding policy — each refusing with the same `reason` string as JS — and opening a box
//! key that JS sealed to an attested VM's X25519 key (the VM side of key release).
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hkdf::Hkdf;
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

pub const SNP_REPORT_SIZE: usize = 0x4A0;
pub const SNP_SIGNED_LEN: usize = 0x2A0;
const OID_TCB: [(&str, &str); 4] = [
    ("bootloader", "1.3.6.1.4.1.3704.1.3.1"),
    ("tee", "1.3.6.1.4.1.3704.1.3.2"),
    ("snp", "1.3.6.1.4.1.3704.1.3.3"),
    ("microcode", "1.3.6.1.4.1.3704.1.3.8"),
];
const OID_HWID: &str = "1.3.6.1.4.1.3704.1.4";
const POLICY_DEBUG_BIT: u64 = 19;

/// REPORT_DATA a verifier expects for `bind`: SHA-512("xmbl-snp-v1|" + bind).
pub fn snp_report_data(bind: &str) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"xmbl-snp-v1|");
    h.update(bind.as_bytes());
    h.finalize().into()
}

/// The binding string a VM's REPORT_DATA commits to for key release.
pub fn key_release_binding(recipient_pub: &str, nonce: &str) -> String {
    format!("{recipient_pub}|{nonce}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}
impl Tcb {
    fn from_u64(v: u64) -> Tcb {
        Tcb {
            bootloader: v as u8,
            tee: (v >> 8) as u8,
            snp: (v >> 48) as u8,
            microcode: (v >> 56) as u8,
        }
    }
    pub fn get(&self, k: &str) -> u8 {
        match k {
            "bootloader" => self.bootloader,
            "tee" => self.tee,
            "snp" => self.snp,
            _ => self.microcode,
        }
    }
}

/// A parsed ATTESTATION_REPORT (AMD SEV-SNP ABI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub vmpl: u32,
    pub signature_algo: u32,
    pub current_tcb: Tcb,
    pub platform_info: u64,
    pub flags: u32,
    pub signing_key: u32,
    pub mask_chip_id: bool,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub id_key_digest: [u8; 48],
    pub report_id: [u8; 32],
    pub reported_tcb: Tcb,
    pub chip_id: [u8; 64],
    /// bytes `[0, 0x2A0)`, what the signature covers
    pub signed: Vec<u8>,
    /// r ‖ s, 48 bytes each, big-endian (IEEE P1363)
    pub signature: [u8; 96],
}

fn arr<const N: usize>(b: &[u8], o: usize) -> [u8; N] {
    b[o..o + N].try_into().expect("in range")
}

pub fn parse_snp_report(b: &[u8]) -> Result<SnpReport, String> {
    if b.len() < SNP_REPORT_SIZE {
        return Err(format!(
            "report is {} bytes, need {SNP_REPORT_SIZE}",
            b.len()
        ));
    }
    let u32le = |o: usize| u32::from_le_bytes(arr(b, o));
    let u64le = |o: usize| u64::from_le_bytes(arr(b, o));
    let mut signature = [0u8; 96];
    for (dst, src) in [(0usize, 0x2A0usize), (48, 0x2A0 + 72)] {
        let mut part: [u8; 48] = arr(b, src);
        part.reverse();
        signature[dst..dst + 48].copy_from_slice(&part);
    }
    let flags = u32le(0x48);
    Ok(SnpReport {
        version: u32le(0x00),
        guest_svn: u32le(0x04),
        policy: u64le(0x08),
        vmpl: u32le(0x30),
        signature_algo: u32le(0x34),
        current_tcb: Tcb::from_u64(u64le(0x38)),
        platform_info: u64le(0x40),
        flags,
        signing_key: (flags >> 2) & 7,
        mask_chip_id: flags & 2 != 0,
        report_data: arr(b, 0x50),
        measurement: arr(b, 0x90),
        host_data: arr(b, 0xC0),
        id_key_digest: arr(b, 0xE0),
        report_id: arr(b, 0x140),
        reported_tcb: Tcb::from_u64(u64le(0x180)),
        chip_id: arr(b, 0x1A0),
        signed: b[..SNP_SIGNED_LEN].to_vec(),
        signature,
    })
}

// ── minimal DER walk (same shape as the JS one) ──

#[derive(Clone, Copy)]
struct Tlv {
    tag: u8,
    start: usize,
    end: usize,
}
fn tlv(b: &[u8], o: usize) -> Option<Tlv> {
    let tag = *b.get(o)?;
    let mut len = *b.get(o + 1)? as usize;
    let mut p = o + 2;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n > 4 {
            return None;
        }
        len = 0;
        for i in 0..n {
            len = len * 256 + *b.get(p + i)? as usize;
        }
        p += n;
    }
    let end = p.checked_add(len)?;
    (end <= b.len()).then_some(Tlv { tag, start: p, end })
}
fn children(b: &[u8], t: Tlv) -> Vec<Tlv> {
    let mut out = Vec::new();
    let mut q = t.start;
    while q < t.end {
        let Some(k) = tlv(b, q) else { break };
        q = k.end;
        out.push(k);
    }
    out
}
fn oid_str(b: &[u8]) -> String {
    if b.is_empty() {
        return String::new();
    }
    let mut out = vec![(b[0] / 40) as u64, (b[0] % 40) as u64];
    let mut v: u64 = 0;
    for &x in &b[1..] {
        v = v * 128 + (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            out.push(v);
            v = 0;
        }
    }
    out.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}
fn extensions(der: &[u8]) -> Vec<(String, Vec<u8>)> {
    fn walk(der: &[u8], s: usize, e: usize, found: &mut Vec<(String, Vec<u8>)>) {
        let mut o = s;
        while o < e {
            let Some(t) = tlv(der, o) else { return };
            if t.end > e {
                return;
            }
            if t.tag == 0x30 || t.tag == 0x31 || (t.tag & 0xe0) == 0xa0 {
                if let Some(first) = tlv(der, t.start) {
                    if t.tag == 0x30 && first.tag == 0x06 {
                        let kids = children(der, t);
                        if let Some(val) = kids.last() {
                            if kids.len() >= 2 && val.tag == 0x04 {
                                found.push((
                                    oid_str(&der[first.start..first.end]),
                                    der[val.start..val.end].to_vec(),
                                ));
                            }
                        }
                    }
                }
                walk(der, t.start, t.end, found);
            }
            o = t.end;
        }
    }
    let mut found = Vec::new();
    walk(der, 0, der.len(), &mut found);
    found
}
fn ext<'a>(exts: &'a [(String, Vec<u8>)], oid: &str) -> Option<&'a [u8]> {
    exts.iter()
        .find(|(o, _)| o == oid)
        .map(|(_, v)| v.as_slice())
}
fn ext_int(v: Option<&[u8]>) -> Option<u64> {
    let v = v?;
    if v.first() != Some(&0x02) {
        return None;
    }
    let t = tlv(v, 0)?;
    Some(
        v[t.start..t.end]
            .iter()
            .fold(0u64, |n, &b| n * 256 + b as u64),
    )
}
fn ext_bytes(v: Option<&[u8]>) -> Option<&[u8]> {
    let v = v?;
    if v.first() == Some(&0x04) {
        if let Some(t) = tlv(v, 0) {
            if t.end == v.len() {
                return Some(&v[t.start..t.end]);
            }
        }
    }
    Some(v)
}

/// PEM (or raw DER) certificate → DER bytes.
pub fn cert_der(pem_or_der: &[u8]) -> Result<Vec<u8>, String> {
    let s = String::from_utf8_lossy(pem_or_der);
    if let Some(i) = s.find("-----BEGIN CERTIFICATE-----") {
        let body = &s[i + 27..];
        let j = body
            .find("-----END CERTIFICATE-----")
            .ok_or("unterminated PEM")?;
        let b64: String = body[..j].chars().filter(|c| !c.is_whitespace()).collect();
        return B64.decode(b64).map_err(|e| format!("bad PEM base64: {e}"));
    }
    Ok(pem_or_der.to_vec())
}

/// The SubjectPublicKeyInfo key bytes of a certificate (for a VCEK: the SEC1 P-384 point).
pub fn cert_public_key(der: &[u8]) -> Result<Vec<u8>, String> {
    let cert = tlv(der, 0).ok_or("not DER")?;
    let tbs = *children(der, cert).first().ok_or("no tbsCertificate")?;
    let mut f = children(der, tbs);
    if f.first().map(|t| t.tag) == Some(0xa0) {
        f.remove(0);
    }
    // serial, signature alg, issuer, validity, subject, subjectPublicKeyInfo
    let spki = *f.get(5).ok_or("no subjectPublicKeyInfo")?;
    let bits = *children(der, spki).get(1).ok_or("no subjectPublicKey")?;
    if bits.tag != 0x03 || bits.end <= bits.start || der[bits.start] != 0 {
        return Err("subjectPublicKey is not a whole-byte BIT STRING".into());
    }
    Ok(der[bits.start + 1..bits.end].to_vec())
}

/// SHA-256 fingerprint (hex) of a certificate's DER — the form an ARK pin takes.
pub fn cert_fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// The report policy a deployment allows.
#[derive(Debug, Clone, Default)]
pub struct ReportPolicy {
    /// allowed launch measurements, hex (48 bytes each). Empty → nothing passes.
    pub measurements: Vec<String>,
    pub allow_debug: bool,
    pub vmpls: Option<Vec<u32>>,
    pub min_tcb: Option<Vec<(&'static str, u8)>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// true only means "report checks passed against THIS VCEK" — see the module warning.
    pub attested: bool,
    pub reason: Option<String>,
}
fn no(r: impl Into<String>) -> Verdict {
    Verdict {
        attested: false,
        reason: Some(r.into()),
    }
}

/// Every report check the JS verifier makes AFTER the chain check, in the same order and with the same
/// `reason` strings. ⛔ Does not verify the VCEK came from AMD — see the module docs.
pub fn check_report_with_vcek(
    report: &[u8],
    vcek_pem_or_der: &[u8],
    policy: &ReportPolicy,
    bind: Option<&str>,
) -> Verdict {
    if policy.measurements.is_empty() {
        return no("no-measurement-policy");
    }
    let inner = || -> Result<Verdict, String> {
        let vcek = cert_der(vcek_pem_or_der)?;
        let r = parse_snp_report(report)?;
        if r.signature_algo != 1 {
            return Ok(no(format!("signature-algo-{}", r.signature_algo)));
        }
        if r.signing_key != 0 {
            return Ok(no("not-signed-by-vcek"));
        }
        let key = VerifyingKey::from_sec1_bytes(&cert_public_key(&vcek)?)
            .map_err(|e| format!("vcek key: {e}"))?;
        let sig_ok = Signature::from_slice(&r.signature)
            .map(|s| key.verify(&r.signed, &s).is_ok())
            .unwrap_or(false);
        if !sig_ok {
            return Ok(no("report-signature"));
        }
        let exts = extensions(&vcek);
        for (k, oid) in OID_TCB {
            let Some(v) = ext_int(ext(&exts, oid)) else {
                return Ok(no(format!("vcek-missing-tcb-{k}")));
            };
            if v != r.reported_tcb.get(k) as u64 {
                return Ok(no(format!("tcb-mismatch-{k}")));
            }
        }
        if !r.mask_chip_id && ext_bytes(ext(&exts, OID_HWID)) != Some(&r.chip_id[..]) {
            return Ok(no("chip-id-mismatch"));
        }
        let meas = hex::encode(r.measurement);
        if !policy
            .measurements
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&meas))
        {
            return Ok(no("measurement-not-allowed"));
        }
        if !policy.allow_debug && (r.policy >> POLICY_DEBUG_BIT) & 1 == 1 {
            return Ok(no("debug-policy"));
        }
        if let Some(v) = &policy.vmpls {
            if !v.contains(&r.vmpl) {
                return Ok(no("vmpl-not-allowed"));
            }
        }
        if let Some(min) = &policy.min_tcb {
            for (k, m) in min {
                if r.reported_tcb.get(k) < *m {
                    return Ok(no(format!("tcb-below-minimum-{k}")));
                }
            }
        }
        let Some(bind) = bind else {
            return Ok(no("no-binding"));
        };
        if r.report_data != snp_report_data(bind) {
            return Ok(no("report-data-binding"));
        }
        Ok(Verdict {
            attested: true,
            reason: None,
        })
    };
    inner().unwrap_or_else(|_| no("malformed"))
}

/// A box key sealed by `releaseKeyToAttested` (all fields base64).
#[derive(Debug, Clone)]
pub struct SealedKey {
    pub epk: String,
    pub salt: String,
    pub iv: String,
    pub ct: String,
    pub tag: String,
}

/// Inside the VM: open a key sealed to the VM's X25519 key. `recipient_pub` is the base64 public key the
/// VM's REPORT_DATA committed to (it is also the GCM AAD, so a key sealed to another VM does not open).
pub fn open_attested_key(
    sealed: &SealedKey,
    vm_private: &[u8; 32],
    recipient_pub: &str,
) -> Result<Vec<u8>, String> {
    let d = |s: &str, what: &str| B64.decode(s).map_err(|e| format!("{what}: {e}"));
    let epk: [u8; 32] = d(&sealed.epk, "epk")?
        .try_into()
        .map_err(|_| "epk must be 32 bytes")?;
    let shared = x25519_dalek::StaticSecret::from(*vm_private)
        .diffie_hellman(&x25519_dalek::PublicKey::from(epk));
    let mut wrap = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&d(&sealed.salt, "salt")?), shared.as_bytes())
        .expand(b"xmbl-attested-key-release-v1", &mut wrap)
        .expect("32 bytes is valid");
    let iv: [u8; 12] = d(&sealed.iv, "iv")?
        .try_into()
        .map_err(|_| "iv must be 12 bytes")?;
    let mut msg = d(&sealed.ct, "ct")?;
    msg.extend_from_slice(&d(&sealed.tag, "tag")?);
    Aes256Gcm::new((&wrap).into())
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &msg,
                aad: recipient_pub.as_bytes(),
            },
        )
        .map_err(|_| {
            "attested key release: authentication failed (wrong VM key or tampered envelope)".into()
        })
}
