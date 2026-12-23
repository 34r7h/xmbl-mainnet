//! AMD SEV-SNP attestation — port of `packages/identity/src/attestation.js`.
//!
//! [`SnpVerifier`] is the JS `snpVerifier`: the ARK pin, each certificate's validity window, the ARK → ASK → VCEK
//! chain (OpenSSL's `X509_check_issued` — issuer name, key identifiers, keyCertSign — and each signature), the
//! report's P-384 signature under the VCEK, the VCEK's TCB and hwID extensions, and the measurement / DEBUG /
//! VMPL / minimum-TCB / REPORT_DATA policy, refusing with the same `reason` string at the same step as the JS.
//! [`release_key_to_attested`] seals a box key to an attested VM's X25519 key only after that verdict, and
//! [`open_attested_key`] opens it inside the VM; both interoperate with the JS (`tests/js_snp.rs`).
//!
//! Certificate signatures verified: RSASSA-PSS and PKCS#1 v1.5 with SHA-256/384/512 (AMD signs its chain with
//! RSASSA-PSS SHA-384), and ECDSA P-384 with SHA-384. Any other algorithm (SHA-1 included) is refused, where
//! OpenSSL might accept it. Certificates OpenSSL cannot parse are `malformed` here too; a DER oddity outside the
//! cases `tests/js_snp.rs` covers may still be judged differently. RSA here is public-key only (`s^e mod n` over `num-bigint`), so the timing attacks on
//! RSA private-key operations (RUSTSEC-2023-0071 and kin) do not apply.
//!
//! ⛔ AUDIT: this decides who receives a box's key. It is unaudited, as the JS is (MAINNET-GATES.md).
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
    /// where the tag byte sits (a signed TBSCertificate is its whole TLV)
    at: usize,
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
    (end <= b.len()).then_some(Tlv {
        tag,
        at: o,
        start: p,
        end,
    })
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
    pub attested: bool,
    pub reason: Option<String>,
    /// when attested, the JS `claims`: `measurement`, `reportedTcb`, `vmpl`, `chipId`, `hostData`
    pub claims: Option<serde_json::Value>,
}
fn no(r: impl Into<String>) -> Verdict {
    Verdict {
        attested: false,
        reason: Some(r.into()),
        claims: None,
    }
}

/// Every report check the JS verifier makes AFTER the chain check, in the same order and with the same
/// `reason` strings. ⛔ On its own this trusts the VCEK it is handed: [`SnpVerifier::verify`] checks the VCEK
/// came from the pinned AMD root first.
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
        let t = r.reported_tcb;
        Ok(Verdict {
            attested: true,
            reason: None,
            claims: Some(serde_json::json!({
                "measurement": meas,
                "reportedTcb": { "bootloader": t.bootloader, "tee": t.tee, "snp": t.snp, "microcode": t.microcode },
                "vmpl": r.vmpl,
                "chipId": hex::encode(r.chip_id),
                "hostData": hex::encode(r.host_data),
            })),
        })
    };
    inner().unwrap_or_else(|_| no("malformed"))
}

// ── X.509: as much as the ARK → ASK → VCEK chain needs ──

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_EC_KEY: &str = "1.2.840.10045.2.1";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_SKID: &str = "2.5.29.14";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_AKID: &str = "2.5.29.35";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}
impl Hash {
    fn from_oid(oid: &str) -> Option<Hash> {
        match oid {
            "2.16.840.1.101.3.4.2.1" => Some(Hash::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(Hash::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(Hash::Sha512),
            _ => None,
        }
    }
    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn d<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            Hash::Sha256 => d::<Sha256>(parts),
            Hash::Sha384 => d::<sha2::Sha384>(parts),
            Hash::Sha512 => d::<Sha512>(parts),
        }
    }
    fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }
    /// The DER DigestInfo prefix PKCS#1 v1.5 puts before the digest.
    fn digest_info(self) -> &'static [u8] {
        match self {
            Hash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Hash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Hash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

fn oid_at(der: &[u8], t: Tlv) -> Option<String> {
    (t.tag == 0x06).then(|| oid_str(&der[t.start..t.end]))
}
/// The OID of an AlgorithmIdentifier.
fn alg_oid(der: &[u8], alg: Tlv) -> Option<String> {
    oid_at(der, *children(der, alg).first()?)
}

/// A certificate, read far enough to check who issued it and when it is valid.
struct Cert {
    der: Vec<u8>,
    tbs: Tlv,
    tbs_sig_alg: Tlv,
    sig_alg: Tlv,
    /// the signatureValue BIT STRING's bytes (`None` with unused bits: OpenSSL refuses to verify it)
    signature: Option<Vec<u8>>,
    serial: Vec<u8>,
    /// issuer and subject in OpenSSL's canonical form (`X509_NAME_cmp` compares these)
    issuer: Vec<u8>,
    subject: Vec<u8>,
    /// a recognised extension that is repeated or does not decode (OpenSSL's EXFLAG_INVALID): never an issuer link
    invalid_exts: bool,
    /// the validity window, ms since the epoch, at the second precision the certificate states
    not_before: i64,
    not_after: i64,
    key_alg: String,
    /// the subjectPublicKey BIT STRING's bytes (RSAPublicKey DER, or a SEC1 point)
    key: Vec<u8>,
    /// extnID → extnValue's contents
    exts: Vec<(String, Vec<u8>)>,
}

fn whole_bits(der: &[u8], t: Tlv) -> Option<Vec<u8>> {
    (t.tag == 0x03 && t.end > t.start && der[t.start] == 0)
        .then(|| der[t.start + 1..t.end].to_vec())
}

fn parse_cert(der: Vec<u8>) -> Result<Cert, String> {
    let bad = |what: &str| format!("certificate: {what}");
    let c = tlv(&der, 0)
        .filter(|t| t.tag == 0x30)
        .ok_or_else(|| bad("not DER"))?;
    let &[tbs, sig_alg, sig] = &children(&der, c)[..] else {
        return Err(bad(
            "not tbsCertificate, signatureAlgorithm, signatureValue",
        ));
    };
    if tbs.tag != 0x30 || sig_alg.tag != 0x30 {
        return Err(bad("not a SEQUENCE"));
    }
    if sig.tag != 0x03 || sig.end == sig.start || der[sig.start] > 7 {
        return Err(bad("signatureValue"));
    }
    let signature = whole_bits(&der, sig);
    let mut f = children(&der, tbs);
    if f.first().map(|t| t.tag) == Some(0xa0) {
        f.remove(0);
    }
    if f.len() < 6 {
        return Err(bad("short tbsCertificate"));
    }
    let (serial, tbs_sig_alg, issuer, validity, subject, spki) =
        (f[0], f[1], f[2], f[3], f[4], f[5]);
    if serial.tag != 0x02 || tbs_sig_alg.tag != 0x30 || issuer.tag != 0x30 || subject.tag != 0x30 {
        return Err(bad("tbsCertificate fields"));
    }
    let &[nb, na] = &children(&der, validity)[..] else {
        return Err(bad("validity"));
    };
    let not_before = asn1_time(&der, nb).ok_or_else(|| bad("notBefore"))?;
    let not_after = asn1_time(&der, na).ok_or_else(|| bad("notAfter"))?;
    let sk = children(&der, spki);
    let (Some(&ka), Some(&kb)) = (sk.first(), sk.get(1)) else {
        return Err(bad("subjectPublicKeyInfo"));
    };
    let key_alg = alg_oid(&der, ka).ok_or_else(|| bad("key algorithm"))?;
    let key = whole_bits(&der, kb).ok_or_else(|| bad("subjectPublicKey"))?;
    let mut exts: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(&x) = f[6..].iter().find(|t| t.tag == 0xa3) {
        let list = *children(&der, x).first().ok_or_else(|| bad("extensions"))?;
        for e in children(&der, list) {
            let k = children(&der, e);
            let (Some(oid), Some(v)) = (k.first().and_then(|t| oid_at(&der, *t)), k.last()) else {
                return Err(bad("extension"));
            };
            if v.tag != 0x04 {
                return Err(bad("extnValue"));
            }
            exts.push((oid, der[v.start..v.end].to_vec()));
        }
    }
    let invalid_exts = exts_invalid(&exts);
    Ok(Cert {
        serial: der[serial.start..serial.end].to_vec(),
        issuer: name_canon(&der, issuer).ok_or_else(|| bad("issuer name"))?,
        subject: name_canon(&der, subject).ok_or_else(|| bad("subject name"))?,
        invalid_exts,
        tbs,
        tbs_sig_alg,
        sig_alg,
        signature,
        not_before,
        not_after,
        key_alg,
        key,
        exts,
        der,
    })
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let len = n.to_be_bytes();
        let skip = len.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (len.len() - skip) as u8);
        out.extend(&len[skip..]);
    }
    out.extend(content);
    out
}

/// OpenSSL's canonical Name encoding (`x509_name_canon`): every RDN's AVAs with text values turned to UTF-8,
/// ASCII-lowercased, trimmed and inner whitespace runs collapsed to one space, re-encoded as UTF8String; each RDN a
/// DER SET OF (sorted); the RDNs concatenated with no outer SEQUENCE; empty RDNs dropped. `None` where OpenSSL fails
/// to parse the name (text that is not valid in its string type).
fn name_canon(der: &[u8], name: Tlv) -> Option<Vec<u8>> {
    let sp = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut out = Vec::new();
    for rdn in children(der, name) {
        if rdn.tag != 0x31 {
            return None;
        }
        let mut avas = Vec::new();
        for ava in children(der, rdn) {
            let k = children(der, ava);
            let (&[oid, val], 0x30) = (&k[..], ava.tag) else {
                return None;
            };
            if oid.tag != 0x06 {
                return None;
            }
            let raw = &der[val.start..val.end];
            let text: Option<String> = match val.tag {
                0x0c => Some(std::str::from_utf8(raw).ok()?.to_owned()),
                0x13 | 0x14 | 0x16 | 0x1a => Some(raw.iter().map(|&b| b as char).collect()),
                0x1e => {
                    if raw.len() % 2 != 0 {
                        return None;
                    }
                    let u: Vec<u16> = raw
                        .chunks(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    Some(
                        u.iter()
                            .map(|&c| char::from_u32(c as u32))
                            .collect::<Option<String>>()?,
                    )
                }
                0x1c => {
                    if raw.len() % 4 != 0 {
                        return None;
                    }
                    Some(
                        raw.chunks(4)
                            .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
                            .collect::<Option<String>>()?,
                    )
                }
                _ => None,
            };
            let value = match text {
                Some(t) => {
                    let b = t.as_bytes();
                    let (mut i, mut j) = (0, b.len());
                    while i < j && sp(b[i]) {
                        i += 1;
                    }
                    while j > i && sp(b[j - 1]) {
                        j -= 1;
                    }
                    let mut c = Vec::with_capacity(j - i);
                    let mut q = i;
                    while q < j {
                        if sp(b[q]) {
                            c.push(b' ');
                            while sp(b[q]) {
                                q += 1;
                            }
                        } else {
                            c.push(b[q].to_ascii_lowercase());
                            q += 1;
                        }
                    }
                    der_tlv(0x0c, &c)
                }
                None => der[val.at..val.end].to_vec(),
            };
            avas.push(der_tlv(0x30, &[&der[oid.at..oid.end], &value[..]].concat()));
        }
        if avas.is_empty() {
            continue;
        }
        avas.sort();
        out.extend(der_tlv(0x31, &avas.concat()));
    }
    Some(out)
}

/// OpenSSL marks a certificate's extensions invalid (`EXFLAG_INVALID`), and then never treats it as an issuer
/// link, when an extension it caches is repeated or one of those this check reads does not decode.
fn exts_invalid(exts: &[(String, Vec<u8>)]) -> bool {
    const CACHED: [&str; 10] = [
        "2.5.29.19",
        OID_KEY_USAGE,
        "2.5.29.37",
        OID_SKID,
        OID_AKID,
        "2.5.29.17",
        "2.5.29.30",
        "2.5.29.31",
        "1.3.6.1.5.5.7.1.14",
        "2.16.840.1.113730.1.1",
    ];
    let whole = |v: &[u8], tag: u8| tlv(v, 0).filter(|t| t.tag == tag && t.end == v.len());
    CACHED
        .iter()
        .any(|o| exts.iter().filter(|(x, _)| x == o).count() > 1)
        || ext(exts, OID_KEY_USAGE).is_some_and(|v| {
            // a keyUsage that does not decode, or (RFC 5280 4.2.1.3, OpenSSL 3) one with no bit set in its first
            // nine, is invalid
            let Some(t) = whole(v, 0x03) else { return true };
            if t.end == t.start || v[t.start] > 7 {
                return true;
            }
            let mut d = v[t.start + 1..t.end].to_vec();
            if let Some(last) = d.last_mut() {
                *last &= 0xff << v[t.start];
            }
            d.iter().take(2).all(|&b| b == 0)
        })
        || ext(exts, OID_SKID).is_some_and(|v| whole(v, 0x04).is_none())
        || ext(exts, OID_AKID).is_some_and(|v| whole(v, 0x30).is_none())
        || ext(exts, "2.5.29.19").is_some_and(|v| {
            // BasicConstraints { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }: one that does not
            // decode, or has a negative pathlen, is invalid (OpenSSL 3 leaves a pathlen without cA to strict mode)
            let Some(t) = whole(v, 0x30) else { return true };
            let k = children(v, t);
            let mut it = k.iter().peekable();
            if let Some(b) = it.peek().filter(|b| b.tag == 0x01) {
                if b.end - b.start != 1 {
                    return true;
                }
                it.next();
            }
            match it.next() {
                None => false,
                Some(p) if p.tag == 0x02 && p.end > p.start => {
                    let d = &v[p.start..p.end];
                    let padded = d.len() > 1
                        && ((d[0] == 0 && d[1] < 0x80) || (d[0] == 0xff && d[1] >= 0x80));
                    padded || d[0] & 0x80 != 0 || it.next().is_some()
                }
                Some(_) => true,
            }
        })
}

/// UTCTime (`YYMMDDHHMMSSZ`, YY < 50 is 20YY) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) → ms since the epoch.
fn asn1_time(der: &[u8], t: Tlv) -> Option<i64> {
    let s = std::str::from_utf8(&der[t.start..t.end]).ok()?;
    let digits = s.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, rest) = match (t.tag, digits.len()) {
        (0x17, 12) => {
            let yy: i64 = digits[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        (0x18, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let n = |i: usize| rest[i..i + 2].parse::<i64>().unwrap_or(-1);
    let (mo, d, h, mi, se) = (n(0), n(2), n(4), n(6), n(8));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    Some((days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se) * 1000)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The validity window of a certificate (PEM or DER), ms since the epoch: `(notBefore, notAfter)`.
pub fn cert_validity(pem_or_der: &[u8]) -> Result<(i64, i64), String> {
    let c = parse_cert(cert_der(pem_or_der)?)?;
    Ok((c.not_before, c.not_after))
}

/// `s^e mod n` for an RSAPublicKey: the encoded message, left-padded to `len(modulus)` bytes, and the modulus bits.
use num_bigint::BigInt;

fn rsa_open(key: &[u8], sig: &[u8]) -> Option<(Vec<u8>, usize)> {
    use num_bigint::BigUint;
    let seq = tlv(key, 0).filter(|t| t.tag == 0x30)?;
    let k = children(key, seq);
    let (n, e) = (
        k.first().filter(|t| t.tag == 0x02)?,
        k.get(1).filter(|t| t.tag == 0x02)?,
    );
    let n = BigUint::from_bytes_be(&key[n.start..n.end]);
    let e = BigUint::from_bytes_be(&key[e.start..e.end]);
    let bits = n.bits() as usize;
    let len = bits.div_ceil(8);
    let s = BigUint::from_bytes_be(sig);
    if bits == 0 || sig.len() > len || s >= n {
        return None;
    }
    let m = s.modpow(&e, &n).to_bytes_be();
    let mut em = vec![0u8; len - m.len()];
    em.extend(m);
    Some((em, bits))
}

fn pkcs1_ok(key: &[u8], sig: &[u8], h: Hash, msg: &[u8]) -> bool {
    let Some((em, _)) = rsa_open(key, sig) else {
        return false;
    };
    // OpenSSL's RSA_verify takes only a signature exactly the modulus' length
    if sig.len() != em.len() {
        return false;
    }
    let t = [h.digest_info(), &h.digest(&[msg])].concat();
    let k = em.len();
    if k < t.len() + 11 {
        return false;
    }
    let mut want = vec![0xffu8; k];
    want[0] = 0;
    want[1] = 1;
    want[k - t.len() - 1] = 0;
    want[k - t.len()..].copy_from_slice(&t);
    em == want
}

fn mgf1(h: Hash, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + h.len());
    let mut c: u32 = 0;
    while out.len() < len {
        out.extend(h.digest(&[seed, &c.to_be_bytes()]));
        c += 1;
    }
    out.truncate(len);
    out
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) with the salt length the signature's parameters state.
fn pss_ok(key: &[u8], sig: &[u8], h: Hash, mgf: Hash, salt_len: usize, msg: &[u8]) -> bool {
    let Some((full, bits)) = rsa_open(key, sig) else {
        return false;
    };
    let em_bits = bits - 1;
    let em_len = em_bits.div_ceil(8);
    // EM is the low em_len bytes; anything above them must be zero
    let (high, em) = full.split_at(full.len() - em_len);
    let hl = h.len();
    if high.iter().any(|&b| b != 0) || em_len < hl + salt_len + 2 || em[em_len - 1] != 0xbc {
        return false;
    }
    let (masked, hh) = em[..em_len - 1].split_at(em_len - hl - 1);
    let top = 8 * em_len - em_bits;
    let lead: u8 = if top == 0 { 0 } else { 0xff << (8 - top) };
    if masked[0] & lead != 0 {
        return false;
    }
    let mut db = mgf1(mgf, hh, masked.len());
    for (d, m) in db.iter_mut().zip(masked) {
        *d ^= m;
    }
    db[0] &= !lead;
    let ps = em_len - hl - salt_len - 2;
    if db[..ps].iter().any(|&b| b != 0) || db[ps] != 1 {
        return false;
    }
    let salt = &db[db.len() - salt_len..];
    h.digest(&[&[0u8; 8], &h.digest(&[msg]), salt]) == hh
}

/// RSASSA-PSS-params: (hash, MGF1 hash, salt length). The defaults (SHA-1) are not supported: `None`.
fn pss_params(der: &[u8], alg: Tlv) -> Option<(Hash, Hash, usize)> {
    let p = *children(der, alg).get(1).filter(|t| t.tag == 0x30)?;
    let (mut h, mut mgf, mut salt) = (None, None, 20usize);
    for f in children(der, p) {
        let inner = *children(der, f).first()?;
        match f.tag {
            0xa0 => h = Some(Hash::from_oid(&alg_oid(der, inner)?)?),
            0xa1 => {
                let k = children(der, inner);
                if oid_at(der, *k.first()?)? != OID_MGF1 {
                    return None;
                }
                mgf = Some(Hash::from_oid(&alg_oid(der, *k.get(1)?)?)?);
            }
            0xa2 | 0xa3 => {
                let v = (inner.tag == 0x02 && inner.end - inner.start <= 2).then(|| {
                    der[inner.start..inner.end]
                        .iter()
                        .fold(0usize, |n, &b| n * 256 + b as usize)
                })?;
                if f.tag == 0xa2 {
                    salt = v;
                } else if v != 1 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((h?, mgf?, salt))
}

/// Whether `cert`'s signature verifies under `key` (an `issuer`'s subjectPublicKey of algorithm `key_alg`).
fn signed_by(cert: &Cert, issuer: &Cert) -> bool {
    let der = &cert.der;
    let tbs = &der[cert.tbs.at..cert.tbs.end];
    // the algorithm inside the signed part must be the one outside it (OpenSSL's X509_verify)
    if der[cert.tbs_sig_alg.at..cert.tbs_sig_alg.end] != der[cert.sig_alg.at..cert.sig_alg.end] {
        return false;
    }
    let Some(sig) = cert.signature.as_deref() else {
        return false;
    };
    let (key, rsa) = (
        &issuer.key,
        issuer.key_alg == OID_RSA || issuer.key_alg == OID_RSA_PSS,
    );
    let pkcs1 = |h| issuer.key_alg == OID_RSA && pkcs1_ok(key, sig, h, tbs);
    match alg_oid(der, cert.sig_alg).as_deref() {
        Some(OID_RSA_PSS) if rsa => {
            pss_params(der, cert.sig_alg).is_some_and(|(h, m, s)| pss_ok(key, sig, h, m, s, tbs))
        }
        Some("1.2.840.113549.1.1.11") => pkcs1(Hash::Sha256),
        Some("1.2.840.113549.1.1.12") => pkcs1(Hash::Sha384),
        Some("1.2.840.113549.1.1.13") => pkcs1(Hash::Sha512),
        Some(OID_ECDSA_SHA384) if issuer.key_alg == OID_EC_KEY => {
            match (VerifyingKey::from_sec1_bytes(key), Signature::from_der(sig)) {
                (Ok(k), Ok(s)) => k.verify(tbs, &s).is_ok(),
                _ => false,
            }
        }
        _ => false,
    }
}

/// OpenSSL's `X509_check_issued` without the signature: the issuer's subject is `cert`'s issuer, the authority key
/// identifier (when both sides state one) and serial (when stated) name the issuer, and the issuer may sign
/// certificates (keyCertSign, when it states a key usage).
fn names_issuer(issuer: &Cert, cert: &Cert) -> bool {
    if issuer.invalid_exts || cert.invalid_exts || issuer.subject != cert.issuer {
        return false;
    }
    if let Some(akid) = ext(&cert.exts, OID_AKID) {
        let Some(seq) = tlv(akid, 0).filter(|t| t.tag == 0x30) else {
            return false;
        };
        for f in children(akid, seq) {
            let v = &akid[f.start..f.end];
            match f.tag {
                0x80 => {
                    let skid = ext(&issuer.exts, OID_SKID).and_then(|s| {
                        tlv(s, 0)
                            .filter(|t| t.tag == 0x04)
                            .map(|t| &s[t.start..t.end])
                    });
                    if skid.is_some_and(|s| s != v) {
                        return false;
                    }
                }
                // ASN1_INTEGER_cmp: by value
                0x82 if BigInt::from_signed_bytes_be(v)
                    != BigInt::from_signed_bytes_be(&issuer.serial) =>
                {
                    return false
                }
                // authorityCertIssuer: its first directoryName must be the issuer's own issuer
                0xa1 => {
                    if let Some(d) = children(akid, f).into_iter().find(|g| g.tag == 0xa4) {
                        let same = children(akid, d)
                            .first()
                            .filter(|n| n.tag == 0x30)
                            .and_then(|n| name_canon(akid, *n))
                            .is_some_and(|n| n == issuer.issuer);
                        if !same {
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(ku) = ext(&issuer.exts, OID_KEY_USAGE) {
        let ok = tlv(ku, 0)
            .filter(|t| t.tag == 0x03 && t.end - t.start >= 2)
            .is_some_and(|t| ku[t.start + 1] & 0x04 != 0);
        if !ok {
            return false;
        }
    }
    true
}

/// Base64 read as Node's `Buffer.from(s, 'base64')` reads it: URL-safe letters too, anything else skipped, the
/// first `=` ends it, and a dangling sixth of a byte dropped.
fn b64_loose(s: &str) -> Vec<u8> {
    use base64::engine::{
        general_purpose::GeneralPurposeConfig, DecodePaddingMode, GeneralPurpose,
    };
    let mut t = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' => t.push(c),
            '-' => t.push('+'),
            '_' => t.push('/'),
            '=' => break,
            _ => {}
        }
    }
    if t.len() % 4 == 1 {
        t.pop();
    }
    let e = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    e.decode(t).unwrap_or_default()
}

/// `Uint8Array.from(values)`: each value to a number, then modulo 256 (NaN and ±Infinity are 0).
fn js_bytes(a: &[serde_json::Value]) -> Vec<u8> {
    use serde_json::Value;
    a.iter()
        .map(|v| {
            let n = match v {
                Value::Number(n) => n.as_f64().unwrap_or(0.0),
                Value::Bool(b) => *b as u8 as f64,
                Value::String(s) if s.trim().is_empty() => 0.0,
                Value::String(s) => s.trim().parse::<f64>().unwrap_or(f64::NAN),
                Value::Array(x) if x.is_empty() => 0.0,
                Value::Array(x) if x.len() == 1 => return js_bytes(x)[0],
                _ => f64::NAN,
            };
            if n.is_finite() {
                n.trunc().rem_euclid(256.0) as u8
            } else {
                0
            }
        })
        .collect()
}

/// `String(v)` for an envelope's `type` in the JS `unknown-type:` reason.
fn js_string(v: Option<&serde_json::Value>) -> String {
    use serde_json::Value;
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e21 => format!("{}", f as i128),
            _ => n.to_string(),
        },
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_string(Some(x))
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The JS `snpVerifier`: a SEV-SNP envelope `{ type: 'sev-snp', report (base64), vcek, ask, ark (PEM) }` is
/// attested only when its ARK is pinned, the chain is valid now and signed link by link, and the report passes
/// [`check_report_with_vcek`]. There is no built-in trust anchor: with none pinned, nothing attests.
#[derive(Clone)]
pub struct SnpVerifier {
    pinned: Vec<String>,
    policy: ReportPolicy,
    now: std::sync::Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl std::fmt::Debug for SnpVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnpVerifier")
            .field("pinned", &self.pinned)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl SnpVerifier {
    /// `trusted_arks`: AMD ARK certificates (PEM or DER) and/or their SHA-256 fingerprints (hex, colons allowed),
    /// as the JS `trustedArks`. A certificate that does not parse is an error, as it throws in the JS.
    pub fn new<A: AsRef<[u8]>>(
        trusted_arks: &[A],
        policy: ReportPolicy,
    ) -> Result<SnpVerifier, String> {
        let mut pinned = Vec::new();
        for a in trusted_arks {
            let a = a.as_ref();
            let fp = std::str::from_utf8(a).ok().filter(|s| {
                (64..=95).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
            });
            pinned.push(match fp {
                Some(s) => s.replace(':', "").to_ascii_lowercase(),
                None => cert_fingerprint(&parse_cert(cert_der(a)?)?.der),
            });
        }
        Ok(SnpVerifier {
            pinned,
            policy,
            now: std::sync::Arc::new(now_ms),
        })
    }

    /// The clock the validity windows are read against (ms since the epoch), as the JS `now` option.
    pub fn with_now(mut self, now: impl Fn() -> i64 + Send + Sync + 'static) -> SnpVerifier {
        self.now = std::sync::Arc::new(now);
        self
    }

    /// `verify(tee, { bind })`: `bind` is the exact string REPORT_DATA must commit to (for a grant, its
    /// `coordinator_pub`). Every refusal is `attested: false` with the JS `reason`; nothing here panics or
    /// defaults open.
    pub fn verify(&self, tee: &serde_json::Value, bind: Option<&str>) -> Verdict {
        if !(tee.is_object() || tee.is_array()) {
            return no("no-envelope");
        }
        match tee.get("type").and_then(|t| t.as_str()) {
            Some("tdx") => return no("tdx-unsupported"),
            Some("sev-snp") => {}
            _ => return no(format!("unknown-type:{}", js_string(tee.get("type")))),
        }
        if self.pinned.is_empty() {
            return no("no-trust-anchor");
        }
        if self.policy.measurements.is_empty() {
            return no("no-measurement-policy");
        }
        let inner = || -> Result<Verdict, String> {
            let cert = |k: &str| match tee.get(k).and_then(|v| v.as_str()) {
                Some(s) => parse_cert(cert_der(s.as_bytes())?),
                None => Err(format!("{k} is not a certificate")),
            };
            let (ark, ask, vcek) = (cert("ark")?, cert("ask")?, cert("vcek")?);
            if !self.pinned.contains(&cert_fingerprint(&ark.der)) {
                return Ok(no("ark-not-pinned"));
            }
            let t = (self.now)();
            for (n, c) in [("ark", &ark), ("ask", &ask), ("vcek", &vcek)] {
                if t < c.not_before || t > c.not_after {
                    return Ok(no(format!("{n}-expired")));
                }
            }
            if !signed_by(&ark, &ark) {
                return Ok(no("ark-self-signature"));
            }
            if !names_issuer(&ark, &ask) || !signed_by(&ask, &ark) {
                return Ok(no("ask-not-issued-by-ark"));
            }
            if !names_issuer(&ask, &vcek) || !signed_by(&vcek, &ask) {
                return Ok(no("vcek-not-issued-by-ask"));
            }
            let report = match tee.get("report") {
                Some(serde_json::Value::String(s)) => b64_loose(s),
                // Buffer.from(array) and Buffer.from({ type: 'Buffer', data }) take bytes, not base64
                Some(serde_json::Value::Array(a)) => js_bytes(a),
                Some(o @ serde_json::Value::Object(_))
                    if o["type"] == "Buffer" && o["data"].is_array() =>
                {
                    js_bytes(o["data"].as_array().unwrap())
                }
                _ => return Err("report is not base64".into()),
            };
            Ok(check_report_with_vcek(
                &report,
                &vcek.der,
                &self.policy,
                bind,
            ))
        };
        inner().unwrap_or_else(|_| no("malformed"))
    }
}

/// Inside the VM: a fresh X25519 key pair — `(pub, private)`, `pub` base64 of the raw 32 bytes, as the JS
/// `attestedKeyPair`.
pub fn attested_key_pair() -> Result<(String, [u8; 32]), String> {
    let mut sk = [0u8; 32];
    getrandom::getrandom(&mut sk).map_err(|e| format!("getrandom: {e}"))?;
    let pk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(sk));
    Ok((B64.encode(pk.as_bytes()), sk))
}

/// The JS `releaseKeyToAttested`: verify `tee` against the binding `recipient_pub|nonce` first, and only then
/// seal `secret` to the VM's X25519 key (ephemeral X25519, HKDF-SHA256 with a random salt, AES-256-GCM with
/// `recipient_pub` as AAD). Returns the sealed key and the verdict's claims; refuses with the JS errors.
pub fn release_key_to_attested(
    secret: &[u8],
    tee: &serde_json::Value,
    verifier: &SnpVerifier,
    recipient_pub: &str,
    nonce: &str,
) -> Result<(SealedKey, serde_json::Value), String> {
    if recipient_pub.is_empty() || nonce.is_empty() {
        return Err("releaseKeyToAttested needs recipientPub and a fresh nonce".into());
    }
    let v = verifier.verify(tee, Some(&key_release_binding(recipient_pub, nonce)));
    if !v.attested {
        return Err(format!("not attested: {}", v.reason.unwrap_or_default()));
    }
    let rp: [u8; 32] = b64_loose(recipient_pub)
        .try_into()
        .map_err(|_| "recipientPub must be a 32-byte X25519 key")?;
    let mut rnd = [0u8; 60];
    getrandom::getrandom(&mut rnd).map_err(|e| format!("getrandom: {e}"))?;
    let (eph, salt, iv) = (&rnd[..32], &rnd[32..48], &rnd[48..60]);
    let eph = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(eph).expect("32"));
    let epk = x25519_dalek::PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&x25519_dalek::PublicKey::from(rp));
    if !shared.was_contributory() {
        return Err("recipientPub is a low-order X25519 point".into());
    }
    let mut wrap = [0u8; 32];
    Hkdf::<Sha256>::new(Some(salt), shared.as_bytes())
        .expand(b"xmbl-attested-key-release-v1", &mut wrap)
        .expect("32 bytes is valid");
    let mut ct = Aes256Gcm::new((&wrap).into())
        .encrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: secret,
                aad: recipient_pub.as_bytes(),
            },
        )
        .map_err(|_| "aes-gcm")?;
    let tag = ct.split_off(ct.len() - 16);
    Ok((
        SealedKey {
            epk: B64.encode(epk.as_bytes()),
            salt: B64.encode(salt),
            iv: B64.encode(iv),
            ct: B64.encode(ct),
            tag: B64.encode(tag),
        },
        v.claims.unwrap_or_default(),
    ))
}

/// A box key sealed by `releaseKeyToAttested` (all fields base64).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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
