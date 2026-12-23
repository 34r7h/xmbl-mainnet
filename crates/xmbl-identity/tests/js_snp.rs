//! SEV-SNP chain and report verification against the JS node's own code (tests/js_snp.mjs): every envelope here
//! — the JS-minted RSA-PSS vector chains, and ECDSA chains this test mints and bends (names, key identifiers, key
//! usage, validity edges, signatures, algorithm identifiers, pins, envelope shapes, report fields) — gets the same
//! verdict, reason and claims from `SnpVerifier` as from the JS `snpVerifier`. Keys released by Rust open in JS and
//! keys released by JS open in Rust. Needs node and the monorepo's packages; without them the test is skipped,
//! unless XMBL_INTEROP_REQUIRED=1 makes that a failure.
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use p384::ecdsa::{signature::Signer, Signature as EcSig, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::snp::*;

struct Js {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    seq: u64,
}

impl Js {
    fn start() -> Option<Js> {
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ok = here
            .join("../../packages/identity/src/attestation.js")
            .exists()
            && Command::new("node")
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if !ok {
            if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
                panic!("XMBL_INTEROP_REQUIRED=1 but node or the monorepo packages are missing");
            }
            eprintln!("skipping: node or the monorepo packages are missing");
            return None;
        }
        let mut child = Command::new("node")
            .arg(here.join("tests/js_snp.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn node");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "js exited before ready"
        );
        Some(Js {
            child,
            stdin,
            out,
            seq: 0,
        })
    }

    fn call(&mut self, mut req: Value) -> Value {
        self.seq += 1;
        req["id"] = json!(self.seq);
        writeln!(self.stdin, "{req}").unwrap();
        let mut line = String::new();
        assert!(self.out.read_line(&mut line).unwrap() > 0, "js exited");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], json!(true), "js {}: {v}", req["op"]);
        v
    }
}

impl Drop for Js {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ── a policy, as the JS options and as ReportPolicy ──

#[derive(Clone)]
struct Pol {
    measurements: Vec<String>,
    allow_debug: bool,
    vmpls: Option<Vec<u32>>,
    min_tcb: Option<Vec<(&'static str, u8)>>,
}
impl Pol {
    fn js(&self) -> Value {
        let mut o = json!({ "measurements": self.measurements, "allowDebug": self.allow_debug });
        if let Some(v) = &self.vmpls {
            o["vmpls"] = json!(v);
        }
        if let Some(m) = &self.min_tcb {
            o["minTcb"] = Value::Object(m.iter().map(|(k, v)| (k.to_string(), json!(v))).collect());
        }
        o
    }
    fn rust(&self) -> ReportPolicy {
        ReportPolicy {
            measurements: self.measurements.clone(),
            allow_debug: self.allow_debug,
            vmpls: self.vmpls.clone(),
            min_tcb: self.min_tcb.clone(),
        }
    }
}

/// One verdict from both sides; they must agree on attested, reason and claims. Returns the reason.
fn both(
    js: &mut Js,
    arks: &[String],
    pol: &Pol,
    now: i64,
    tee: &Value,
    bind: Option<&str>,
    label: &str,
) -> Option<String> {
    let mut req =
        json!({ "op": "verify", "arks": arks, "policy": pol.js(), "now": now, "tee": tee });
    if let Some(b) = bind {
        req["bind"] = json!(b);
    }
    let j = js.call(req);
    let r = SnpVerifier::new(arks, pol.rust())
        .unwrap()
        .with_now(move || now)
        .verify(tee, bind);
    assert_eq!(
        r.attested,
        j["attested"].as_bool().unwrap(),
        "{label}: rust {r:?} js {j}"
    );
    assert_eq!(
        r.reason.as_deref(),
        j["reason"].as_str(),
        "{label}: rust {r:?} js {j}"
    );
    assert_eq!(
        r.claims.clone().unwrap_or(Value::Null),
        j["claims"],
        "{label}"
    );
    r.reason
}

// ── DER, enough to mint certificates ──

fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    let n = c.len();
    let mut o = vec![tag];
    if n < 0x80 {
        o.push(n as u8);
    } else if n < 0x100 {
        o.extend([0x81, n as u8]);
    } else {
        o.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    o.extend(c);
    o
}
fn seq(p: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &p.concat())
}
fn oid(s: &str) -> Vec<u8> {
    let a: Vec<u64> = s.split('.').map(|x| x.parse().unwrap()).collect();
    let mut b = vec![(a[0] * 40 + a[1]) as u8];
    for &v in &a[2..] {
        let mut t = vec![(v & 0x7f) as u8];
        let mut v = v >> 7;
        while v > 0 {
            t.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        t.reverse();
        b.extend(t);
    }
    tlv(0x06, &b)
}
fn int(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut s: Vec<u8> = b.iter().copied().skip_while(|&x| x == 0).collect();
    if s.first().map_or(true, |&x| x & 0x80 != 0) {
        s.insert(0, 0);
    }
    tlv(0x02, &s)
}
fn name(cn: &str, tag: u8) -> Vec<u8> {
    seq(&[tlv(0x31, &seq(&[oid("2.5.4.3"), tlv(tag, cn.as_bytes())]))])
}
fn civil(ms: i64) -> (i64, i64, i64, i64, i64, i64) {
    let s = ms.div_euclid(1000);
    let (days, rem) = (s.div_euclid(86_400), s.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, rem / 3600, rem / 60 % 60, rem % 60)
}
/// UTCTime before 2050, GeneralizedTime from 2050, as RFC 5280 has it.
fn time(ms: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = civil(ms);
    if y < 2050 {
        tlv(
            0x17,
            format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes(),
        )
    } else {
        tlv(
            0x18,
            format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes(),
        )
    }
}
fn ext(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut p = vec![oid(id)];
    if critical {
        p.push(tlv(0x01, &[0xff]));
    }
    p.push(tlv(0x04, value));
    seq(&p)
}
fn key(seed: &str) -> SigningKey {
    SigningKey::from_slice(&Sha384::digest(seed.as_bytes())).unwrap()
}
fn point(k: &SigningKey) -> Vec<u8> {
    k.verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}
fn key_id(k: &SigningKey) -> Vec<u8> {
    Sha384::digest(point(k))[..20].to_vec()
}
fn ecdsa_alg() -> Vec<u8> {
    seq(&[oid("1.2.840.10045.4.3.3")])
}
fn pem(der: &[u8]) -> String {
    let b = B64.encode(der);
    let lines: Vec<&str> = b
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

#[derive(Clone)]
struct Spec {
    serial: u64,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    nb: i64,
    na: i64,
    key: SigningKey,
    signer: SigningKey,
    exts: Vec<Vec<u8>>,
    tbs_alg: Vec<u8>,
    outer_alg: Vec<u8>,
    unused_bits: u8,
    flip_sig: bool,
}
impl Spec {
    fn der(&self) -> Vec<u8> {
        let spki = seq(&[
            seq(&[oid("1.2.840.10045.2.1"), oid("1.3.132.0.34")]),
            tlv(0x03, &[&[0u8][..], &point(&self.key)].concat()),
        ]);
        let mut tbs = vec![
            tlv(0xa0, &int(2)),
            int(self.serial),
            self.tbs_alg.clone(),
            self.issuer.clone(),
            seq(&[time(self.nb), time(self.na)]),
            self.subject.clone(),
            spki,
        ];
        if !self.exts.is_empty() {
            tbs.push(tlv(0xa3, &seq(&self.exts)));
        }
        let tbs = seq(&tbs);
        let sig: EcSig = self.signer.sign(&tbs);
        let mut sig = sig.to_der().as_bytes().to_vec();
        if self.flip_sig {
            let n = sig.len();
            sig[n - 3] ^= 1;
        }
        seq(&[
            tbs,
            self.outer_alg.clone(),
            tlv(0x03, &[&[self.unused_bits][..], &sig].concat()),
        ])
    }
}

const YEAR: i64 = 365 * 86_400_000;
/// 2026-11-30T00:00:00Z
const T0: i64 = 1_796_083_200_000;

#[derive(Clone)]
struct Chain {
    ark: Spec,
    ask: Spec,
    vcek: Spec,
    report: Vec<u8>,
    bind: String,
    report_key: SigningKey,
}

fn template() -> (Vec<u8>, Pol, String) {
    let v: Value = serde_json::from_str(include_str!("vectors/snp.json")).unwrap();
    let r = hex::decode(v["cases"][0]["report"].as_str().unwrap()).unwrap();
    let pol = Pol {
        measurements: vec![v["policy"]["measurements"][0].as_str().unwrap().to_string()],
        allow_debug: false,
        vmpls: Some(vec![0]),
        min_tcb: None,
    };
    (r, pol, v["trustedArk"].as_str().unwrap().to_string())
}

impl Chain {
    fn new() -> Chain {
        let (report, _, _) = template();
        let (ark_k, ask_k, vcek_k) = (key("ark"), key("ask"), key("vcek"));
        let ca = |k: &SigningKey| {
            vec![
                ext("2.5.29.19", true, &seq(&[tlv(0x01, &[0xff])])),
                ext("2.5.29.15", true, &tlv(0x03, &[0x01, 0x06])),
                ext("2.5.29.14", false, &tlv(0x04, &key_id(k))),
            ]
        };
        let akid = |k: &SigningKey| ext("2.5.29.35", false, &seq(&[tlv(0x80, &key_id(k))]));
        let mut ask_exts = ca(&ask_k);
        ask_exts.push(akid(&ark_k));
        let chip = &report[0x1A0..0x1E0];
        let tcb = |v: u64| int(v);
        let vcek_exts = vec![
            ext("2.5.29.19", true, &seq(&[])),
            ext("1.3.6.1.4.1.3704.1.3.1", false, &tcb(3)),
            ext("1.3.6.1.4.1.3704.1.3.2", false, &tcb(0)),
            ext("1.3.6.1.4.1.3704.1.3.3", false, &tcb(14)),
            ext("1.3.6.1.4.1.3704.1.3.8", false, &tcb(209)),
            ext("1.3.6.1.4.1.3704.1.4", false, &tlv(0x04, chip)),
            akid(&ask_k),
        ];
        let spec = |serial,
                    issuer: &str,
                    subject: &str,
                    nb,
                    na,
                    key: &SigningKey,
                    signer: &SigningKey,
                    exts| Spec {
            serial,
            issuer: name(issuer, 0x0c),
            subject: name(subject, 0x0c),
            nb,
            na,
            key: key.clone(),
            signer: signer.clone(),
            exts,
            tbs_alg: ecdsa_alg(),
            outer_alg: ecdsa_alg(),
            unused_bits: 0,
            flip_sig: false,
        };
        Chain {
            ark: spec(
                1,
                "ARK-Test",
                "ARK-Test",
                T0,
                T0 + 30 * YEAR,
                &ark_k,
                &ark_k,
                ca(&ark_k),
            ),
            ask: spec(
                2,
                "ARK-Test",
                "ASK-Test",
                T0 + 1000,
                T0 + 25 * YEAR,
                &ask_k,
                &ark_k,
                ask_exts,
            ),
            vcek: spec(
                3,
                "ASK-Test",
                "SEV-VCEK",
                T0 + 2000,
                T0 + 20 * YEAR,
                &vcek_k,
                &ask_k,
                vcek_exts,
            ),
            report,
            bind: "coordinator-pub-AAAA".into(),
            report_key: vcek_k,
        }
    }
    fn report_bytes(&self) -> Vec<u8> {
        let mut b = self.report.clone();
        b[0x50..0x90].copy_from_slice(&snp_report_data(&self.bind));
        let sig: EcSig = self.report_key.sign(&b[..0x2A0]);
        let rs = sig.to_bytes();
        for (src, dst) in [(0usize, 0x2A0usize), (48, 0x2A0 + 72)] {
            let mut part = rs[src..src + 48].to_vec();
            part.reverse();
            b[dst..dst + 48].copy_from_slice(&part);
            b[dst + 48..dst + 72].fill(0);
        }
        b
    }
    fn tee(&self) -> Value {
        json!({
            "type": "sev-snp",
            "report": B64.encode(self.report_bytes()),
            "vcek": pem(&self.vcek.der()),
            "ask": pem(&self.ask.der()),
            "ark": pem(&self.ark.der()),
        })
    }
    fn pin(&self) -> String {
        pem(&self.ark.der())
    }
}

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn verdicts_match_js_on_minted_and_bent_chains() {
    let Some(mut js) = Js::start() else { return };
    let (_, pol, _) = template();
    let mid = T0 + 5 * YEAR;
    let bind = Some("coordinator-pub-AAAA");
    let mut reasons = std::collections::BTreeMap::<String, usize>::new();
    let mut run = |js: &mut Js, c: &Chain, pol: &Pol, now: i64, bind: Option<&str>, label: &str| {
        let r = both(js, &[c.pin()], pol, now, &c.tee(), bind, label);
        *reasons
            .entry(r.unwrap_or_else(|| "attested".into()))
            .or_default() += 1;
    };

    let base = Chain::new();
    run(&mut js, &base, &pol, mid, bind, "genuine");

    // every validity edge of every certificate
    for (who, nb, na) in [
        ("ark", base.ark.nb, base.ark.na),
        ("ask", base.ask.nb, base.ask.na),
        ("vcek", base.vcek.nb, base.vcek.na),
    ] {
        for t in [nb - 1, nb, nb + 1, na - 1, na, na + 1] {
            run(&mut js, &base, &pol, t, bind, &format!("{who} edge {t}"));
        }
    }
    // a window past 2049: GeneralizedTime
    let mut c = base.clone();
    c.ark.na = T0 + 60 * YEAR;
    c.ask.na = T0 + 55 * YEAR;
    c.vcek.na = T0 + 50 * YEAR;
    for t in [mid, c.vcek.na, c.vcek.na + 1, c.ark.na + 1] {
        run(&mut js, &c, &pol, t, bind, "generalized time");
    }

    // names: OpenSSL compares canonical forms (case, space runs, string type)
    for (issuer, tag) in [
        ("ark-test", 0x0c),
        ("  ARK-TEST ", 0x13),
        ("ARK-Test", 0x16),
        ("ARK-Test", 0x14),
        ("ARK  -Test", 0x0c),
        ("ARK-Tesu", 0x0c),
        ("ARK-Test\u{e9}", 0x0c),
    ] {
        let mut c = base.clone();
        c.ask.issuer = name(issuer, tag);
        run(
            &mut js,
            &c,
            &pol,
            mid,
            bind,
            &format!("ask issuer {issuer:?}/{tag:#x}"),
        );
    }
    let mut c = base.clone();
    c.ark.subject = name("ARK  test", 0x13);
    c.ark.issuer = c.ark.subject.clone();
    run(&mut js, &c, &pol, mid, bind, "ark subject printable");
    let mut c = base.clone();
    c.vcek.issuer = name("ask-test", 0x0c);
    run(&mut js, &c, &pol, mid, bind, "vcek issuer lowercase");
    let mut c = base.clone();
    c.vcek.issuer = name("ASK-Other", 0x0c);
    run(&mut js, &c, &pol, mid, bind, "vcek issuer other");

    // authority key identifier: key id, serial, issuer directoryName
    let ark_k = base.ark.key.clone();
    for (label, akid) in [
        ("akid wrong keyid", seq(&[tlv(0x80, &[1u8; 20])])),
        (
            "akid serial ok",
            seq(&[
                tlv(0x80, &key_id(&ark_k)),
                tlv(0xa1, &tlv(0xa4, &name("ARK-Test", 0x0c))),
                tlv(0x82, &[1]),
            ]),
        ),
        (
            "akid serial wrong",
            seq(&[tlv(0x80, &key_id(&ark_k)), tlv(0x82, &[9])]),
        ),
        (
            "akid dirname canon",
            seq(&[
                tlv(0xa1, &tlv(0xa4, &name(" ark-TEST", 0x13))),
                tlv(0x82, &[1]),
            ]),
        ),
        (
            "akid dirname wrong",
            seq(&[
                tlv(0xa1, &tlv(0xa4, &name("Somebody", 0x0c))),
                tlv(0x82, &[1]),
            ]),
        ),
        ("akid empty", seq(&[])),
        ("akid not a sequence", tlv(0x04, &[1, 2])),
    ] {
        let mut c = base.clone();
        let n = c.ask.exts.len();
        c.ask.exts[n - 1] = ext("2.5.29.35", false, &akid);
        run(&mut js, &c, &pol, mid, bind, label);
    }
    // the issuer has no SKID: a key id in the AKID is not compared
    let mut c = base.clone();
    c.ark
        .exts
        .retain(|e| !e.windows(5).any(|w| w == oid("2.5.29.14").as_slice()));
    run(&mut js, &c, &pol, mid, bind, "ark without skid");
    let mut c = base.clone();
    c.ark
        .exts
        .push(ext("2.5.29.14", false, &tlv(0x04, &[7; 20])));
    run(&mut js, &c, &pol, mid, bind, "ark skid twice");

    // key usage of the issuer
    for (label, ku) in [
        ("ku digitalSignature only", Some(tlv(0x03, &[0x07, 0x80]))),
        ("ku keyCertSign alone", Some(tlv(0x03, &[0x02, 0x04]))),
        ("ku empty bits", Some(tlv(0x03, &[0x00]))),
        ("ku none", None),
    ] {
        let mut c = base.clone();
        c.ark.exts.remove(1);
        if let Some(ku) = &ku {
            c.ark.exts.insert(1, ext("2.5.29.15", true, ku));
        }
        run(&mut js, &c, &pol, mid, bind, label);
        let mut c = base.clone();
        c.ask.exts.remove(1);
        if let Some(ku) = &ku {
            c.ask.exts.insert(1, ext("2.5.29.15", true, ku));
        }
        run(&mut js, &c, &pol, mid, bind, &format!("ask {label}"));
    }
    // basic constraints that OpenSSL calls invalid
    for (label, bc) in [
        ("pathlen without ca", seq(&[int(1)])),
        ("ca with pathlen", seq(&[tlv(0x01, &[0xff]), int(0)])),
        (
            "ca negative pathlen",
            seq(&[tlv(0x01, &[0xff]), tlv(0x02, &[0xff])]),
        ),
    ] {
        let mut c = base.clone();
        c.ask.exts[0] = ext("2.5.29.19", true, &bc);
        run(&mut js, &c, &pol, mid, bind, label);
    }

    // signatures and algorithm identifiers
    for who in ["ark", "ask", "vcek"] {
        for bend in 0..3 {
            let mut c = base.clone();
            let s = match who {
                "ark" => &mut c.ark,
                "ask" => &mut c.ask,
                _ => &mut c.vcek,
            };
            match bend {
                0 => s.flip_sig = true,
                1 => s.unused_bits = 1,
                _ => s.outer_alg = seq(&[oid("1.2.840.10045.4.3.3"), tlv(0x05, &[])]),
            }
            run(&mut js, &c, &pol, mid, bind, &format!("{who} bend {bend}"));
        }
    }
    let mut c = base.clone();
    c.ask.signer = key("not-the-ark");
    run(&mut js, &c, &pol, mid, bind, "ask signed by a stranger");
    let mut c = base.clone();
    c.vcek.signer = c.ark.key.clone();
    run(&mut js, &c, &pol, mid, bind, "vcek signed by the ark");
    let mut c = base.clone();
    c.ark.signer = key("x");
    run(&mut js, &c, &pol, mid, bind, "ark not self-signed");

    // the report under this chain
    for (label, f) in [
        (
            "other measurement",
            Box::new(|b: &mut Vec<u8>| b[0x90] ^= 1) as Box<dyn Fn(&mut Vec<u8>)>,
        ),
        ("debug", Box::new(|b: &mut Vec<u8>| b[0x0a] |= 0x08)),
        ("vmpl 1", Box::new(|b: &mut Vec<u8>| put_u32(b, 0x30, 1))),
        ("algo 2", Box::new(|b: &mut Vec<u8>| put_u32(b, 0x34, 2))),
        ("vlek", Box::new(|b: &mut Vec<u8>| put_u32(b, 0x48, 1 << 2))),
        (
            "mask chip",
            Box::new(|b: &mut Vec<u8>| {
                put_u32(b, 0x48, 2);
                b[0x1A0] ^= 1
            }),
        ),
        ("chip", Box::new(|b: &mut Vec<u8>| b[0x1A0] ^= 1)),
        ("tcb snp", Box::new(|b: &mut Vec<u8>| b[0x186] = 15)),
        ("tcb microcode", Box::new(|b: &mut Vec<u8>| b[0x187] = 1)),
        (
            "host data",
            Box::new(|b: &mut Vec<u8>| b[0xC0..0xE0].fill(0xab)),
        ),
    ] {
        let mut c = base.clone();
        f(&mut c.report);
        run(&mut js, &c, &pol, mid, bind, label);
    }
    let mut c = base.clone();
    c.report_key = key("someone");
    run(&mut js, &c, &pol, mid, bind, "report signed by another key");
    run(&mut js, &base, &pol, mid, None, "no binding");
    run(
        &mut js,
        &base,
        &pol,
        mid,
        Some("coordinator-pub-AAAB"),
        "wrong binding",
    );
    let mut p = pol.clone();
    p.allow_debug = true;
    let mut c = base.clone();
    c.report[0x0a] |= 0x08;
    run(&mut js, &c, &p, mid, bind, "debug allowed");
    for (label, m) in [
        ("min snp 15", vec![("snp", 15)]),
        ("min ok", vec![("bootloader", 3), ("microcode", 209)]),
        ("min tee 1", vec![("tee", 1)]),
    ] {
        let mut p = pol.clone();
        p.min_tcb = Some(m);
        run(&mut js, &base, &p, mid, bind, label);
    }
    let mut p = pol.clone();
    p.vmpls = None;
    let mut c = base.clone();
    put_u32(&mut c.report, 0x30, 3);
    run(&mut js, &c, &p, mid, bind, "any vmpl");
    let mut p = pol.clone();
    p.measurements = vec![pol.measurements[0].to_uppercase()];
    run(&mut js, &base, &p, mid, bind, "measurement upper");
    let mut p = pol.clone();
    p.measurements.clear();
    run(&mut js, &base, &p, mid, bind, "no measurement policy");

    // pins
    let fp = cert_fingerprint(&base.ark.der());
    let colons: String = fp
        .to_uppercase()
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(":");
    for (label, arks) in [
        ("fp", vec![fp.clone()]),
        ("fp colons upper", vec![colons]),
        ("fp wrong", vec!["ab".repeat(32)]),
        ("other ark pem", vec![template().2]),
        ("two pins", vec![template().2, fp.clone()]),
        ("none", vec![]),
    ] {
        both(&mut js, &arks, &pol, mid, &base.tee(), bind, label);
    }

    // envelope shapes
    let tee = base.tee();
    let mut shapes = vec![
        ("string", json!("sev-snp")),
        ("null", Value::Null),
        ("number", json!(5)),
        ("false", json!(false)),
        ("array", json!([1, 2])),
        ("empty", json!({})),
        ("tdx", json!({ "type": "tdx" })),
        ("type number", json!({ "type": 5.5 })),
        ("type big", json!({ "type": 1e21 })),
        ("type array", json!({ "type": [1, null, "a"] })),
        ("type object", json!({ "type": {} })),
        ("type null", json!({ "type": null })),
        ("type bool", json!({ "type": true })),
        ("snp bare", json!({ "type": "sev-snp" })),
    ];
    for (k, v) in [
        (
            "bad pem",
            json!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
        ),
        ("number cert", json!(7)),
        ("no report", Value::Null),
    ] {
        let mut t = tee.clone();
        match k {
            "no report" => t.as_object_mut().unwrap().remove("report"),
            _ => t.as_object_mut().unwrap().insert("ask".into(), v),
        };
        shapes.push((k, t));
    }
    let rb = base.report_bytes();
    for (k, r) in [
        (
            "report url-safe",
            json!(B64.encode(&rb).replace('+', "-").replace('/', "_")),
        ),
        (
            "report spaced",
            json!(B64
                .encode(&rb)
                .chars()
                .flat_map(|c| [c, ' '])
                .collect::<String>()),
        ),
        (
            "report padded early",
            json!(format!("{}=AAAA", B64.encode(&rb))),
        ),
        ("report short", json!(B64.encode(&rb[..100]))),
        ("report array", json!(rb)),
        (
            "report buffer json",
            json!({ "type": "Buffer", "data": rb }),
        ),
        ("report number", json!(5)),
    ] {
        let mut t = tee.clone();
        t["report"] = r;
        shapes.push((k, t));
    }
    for (k, t) in &shapes {
        both(&mut js, &[base.pin()], &pol, mid, t, bind, k);
    }

    // the JS-minted RSA-PSS chains, at every edge of their windows, and with their signatures bent
    let v: Value = serde_json::from_str(include_str!("vectors/snp.json")).unwrap();
    let vpol = template().1;
    let ark = v["trustedArk"].as_str().unwrap().to_string();
    let mut edges = vec![];
    for c in v["cases"].as_array().unwrap() {
        for k in ["ark", "ask", "vcek"] {
            let (nb, na) = cert_validity(c[k].as_str().unwrap().as_bytes()).unwrap();
            edges.extend([nb - 1, nb, na, na + 1]);
        }
    }
    edges.sort();
    edges.dedup();
    edges.push(edges[edges.len() / 2] + YEAR);
    for c in v["cases"].as_array().unwrap() {
        let tee = json!({
            "type": "sev-snp",
            "report": B64.encode(hex::decode(c["report"].as_str().unwrap()).unwrap()),
            "vcek": c["vcek"], "ask": c["ask"], "ark": c["ark"],
        });
        for &t in &edges {
            both(
                &mut js,
                std::slice::from_ref(&ark),
                &vpol,
                t,
                &tee,
                c["bind"].as_str(),
                c["name"].as_str().unwrap(),
            );
        }
        if c["name"] == "genuine" {
            for k in ["ark", "ask", "vcek"] {
                let mut der = cert_der(c[k].as_str().unwrap().as_bytes()).unwrap();
                let n = der.len();
                der[n - 5] ^= 1;
                let mut t = tee.clone();
                t[k] = json!(pem(&der));
                let pins = if k == "ark" {
                    vec![cert_fingerprint(&der)]
                } else {
                    vec![ark.clone()]
                };
                let r = both(
                    &mut js,
                    &pins,
                    &vpol,
                    edges[edges.len() - 1],
                    &t,
                    c["bind"].as_str(),
                    &format!("rsa {k} bent"),
                );
                assert!(r.is_some());
            }
        }
    }

    // the cases above reach every refusal the chain check has
    for r in [
        "attested",
        "ark-expired",
        "ask-expired",
        "vcek-expired",
        "ark-self-signature",
        "ask-not-issued-by-ark",
        "vcek-not-issued-by-ask",
        "report-signature",
        "chip-id-mismatch",
        "tcb-mismatch-snp",
        "debug-policy",
        "vmpl-not-allowed",
        "tcb-below-minimum-snp",
        "no-binding",
        "report-data-binding",
        "not-signed-by-vcek",
        "signature-algo-2",
        "measurement-not-allowed",
    ] {
        assert!(reasons.contains_key(r), "no case reached {r}: {reasons:?}");
    }
}

#[test]
fn keys_released_by_either_side_open_on_the_other() {
    let Some(mut js) = Js::start() else { return };
    let (_, pol, _) = template();
    let now = T0 + 5 * YEAR;
    let (vm_pub, vm_priv) = attested_key_pair().unwrap();
    let nonce = "nonce-1";
    let mut c = Chain::new();
    c.bind = key_release_binding(&vm_pub, nonce);
    let tee = c.tee();
    let arks = [c.pin()];
    let secret = b"a box key, 32 bytes long........";

    // Rust releases; JS opens inside the VM
    let ver = SnpVerifier::new(&arks, pol.rust())
        .unwrap()
        .with_now(move || now);
    let (sealed, claims) = release_key_to_attested(secret, &tee, &ver, &vm_pub, nonce).unwrap();
    assert_eq!(claims["measurement"], json!(pol.measurements[0]));
    let o = js.call(json!({ "op": "open", "sealed": sealed, "vmPriv": hex::encode(vm_priv), "recipientPub": vm_pub }));
    assert_eq!(o["secret"], json!(hex::encode(secret)), "{o}");
    let o = js.call(json!({ "op": "open", "sealed": sealed, "vmPriv": hex::encode([9u8; 32]), "recipientPub": vm_pub }));
    assert!(o["error"].is_string(), "another key must not open it: {o}");

    // JS releases; Rust opens
    let r = js.call(json!({ "op": "release", "secret": hex::encode(secret), "tee": tee, "arks": arks, "policy": pol.js(), "now": now, "recipientPub": vm_pub, "nonce": nonce }));
    let js_sealed: SealedKey = serde_json::from_value(r["sealed"].clone()).unwrap();
    assert_eq!(
        open_attested_key(&js_sealed, &vm_priv, &vm_pub).unwrap(),
        secret
    );
    assert_eq!(r["sealed"]["claims"], claims);

    // both refuse the same way: a stale nonce, a lapsed chain, no recipient
    for (pubk, n, t) in [
        (vm_pub.as_str(), "nonce-2", now),
        (vm_pub.as_str(), nonce, T0 + 40 * YEAR),
        ("", nonce, now),
    ] {
        let ver = SnpVerifier::new(&arks, pol.rust())
            .unwrap()
            .with_now(move || t);
        let re = release_key_to_attested(secret, &tee, &ver, pubk, n).unwrap_err();
        let je = js.call(json!({ "op": "release", "secret": hex::encode(secret), "tee": tee, "arks": arks, "policy": pol.js(), "now": t, "recipientPub": pubk, "nonce": n }));
        assert_eq!(json!(re), je["error"]);
    }
}
