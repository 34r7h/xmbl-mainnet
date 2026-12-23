//! Parity with `packages/identity/src/attestation.js`. `tests/vectors/snp.json` holds reports and an
//! openssl-minted AMD-shaped chain run through the JS `snpVerifier`, with its verdicts.
use serde_json::Value;
use xmbl_identity::snp::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/snp.json")).expect("vector json")
}
fn policy(v: &Value) -> ReportPolicy {
    ReportPolicy {
        measurements: v["policy"]["measurements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap().to_string())
            .collect(),
        vmpls: Some(
            v["policy"]["vmpls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as u32)
                .collect(),
        ),
        ..Default::default()
    }
}

#[test]
fn report_data_binding_matches_js() {
    let v = vectors();
    for pair in v["reportData"].as_array().unwrap() {
        assert_eq!(
            hex::encode(snp_report_data(pair[0].as_str().unwrap())),
            pair[1].as_str().unwrap()
        );
    }
    let kr = &v["keyRelease"];
    assert_eq!(
        key_release_binding(kr["vmPub"].as_str().unwrap(), kr["nonce"].as_str().unwrap()),
        kr["binding"].as_str().unwrap()
    );
}

#[test]
fn parser_matches_js_on_every_report() {
    let v = vectors();
    for c in v["cases"].as_array().unwrap() {
        let r = parse_snp_report(&hex::decode(c["report"].as_str().unwrap()).unwrap()).unwrap();
        let p = &c["parsed"];
        let name = c["name"].as_str().unwrap();
        assert_eq!(r.version as u64, p["version"].as_u64().unwrap(), "{name}");
        assert_eq!(
            r.policy.to_string(),
            p["policy"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(r.vmpl as u64, p["vmpl"].as_u64().unwrap(), "{name}");
        assert_eq!(
            r.signature_algo as u64,
            p["signatureAlgo"].as_u64().unwrap()
        );
        assert_eq!(
            r.signing_key as u64,
            p["signingKey"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(r.mask_chip_id, p["maskChipId"].as_bool().unwrap());
        assert_eq!(
            hex::encode(r.measurement),
            p["measurement"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            hex::encode(r.report_data),
            p["reportData"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(r.chip_id),
            p["chipId"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            hex::encode(r.signature),
            p["signature"].as_str().unwrap(),
            "{name}"
        );
        for (tcb, key) in [
            (r.reported_tcb, "reportedTcb"),
            (r.current_tcb, "currentTcb"),
        ] {
            for k in ["bootloader", "tee", "snp", "microcode"] {
                assert_eq!(
                    tcb.get(k) as u64,
                    p[key][k].as_u64().unwrap(),
                    "{name} {key}.{k}"
                );
            }
        }
    }
    assert!(parse_snp_report(&[0u8; 100])
        .unwrap_err()
        .contains("need 1184"));
}

/// The envelope the JS `snpVerifier` reads: the report base64, the chain as PEM.
fn envelope(c: &Value) -> Value {
    use base64::Engine as _;
    serde_json::json!({
        "type": "sev-snp",
        "report": base64::engine::general_purpose::STANDARD.encode(hex::decode(c["report"].as_str().unwrap()).unwrap()),
        "vcek": c["vcek"], "ask": c["ask"], "ark": c["ark"],
    })
}

/// A clock inside every case's chain window: the latest notBefore (the vectors do not record the JS `now`).
fn inside_window(v: &Value) -> i64 {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|c| {
            ["ark", "ask", "vcek"]
                .map(|k| cert_validity(c[k].as_str().unwrap().as_bytes()).unwrap().0)
        })
        .max()
        .unwrap()
        + 1000
}

/// Every verdict, the chain included, is the JS verdict reason for reason.
#[test]
fn verifier_matches_js_verdicts_on_every_case() {
    let v = vectors();
    let now = inside_window(&v);
    let ver = SnpVerifier::new(&[v["trustedArk"].as_str().unwrap()], policy(&v))
        .unwrap()
        .with_now(move || now);
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let got = ver.verify(&envelope(c), c["bind"].as_str());
        assert_eq!(
            got.attested,
            c["attested"].as_bool().unwrap(),
            "{name}: {got:?}"
        );
        assert_eq!(got.reason.as_deref(), c["reason"].as_str(), "{name}");
        if got.attested {
            let cl = got.claims.as_ref().unwrap();
            assert_eq!(cl["measurement"], c["parsed"]["measurement"], "{name}");
            assert_eq!(cl["reportedTcb"], c["parsed"]["reportedTcb"], "{name}");
            assert_eq!(cl["chipId"], c["parsed"]["chipId"], "{name}");
        }
        n += 1;
    }
    assert_eq!(n, 12);
    let genuine = &v["cases"][0];
    let (nb, na) = cert_validity(genuine["ark"].as_str().unwrap().as_bytes()).unwrap();
    let (vnb, _) = cert_validity(genuine["vcek"].as_str().unwrap().as_bytes()).unwrap();
    // the ARK was minted a second before the ASK and VCEK: inside the ARK's window first, the VCEK refuses
    assert!(vnb > nb);
    for (t, want) in [
        (nb - 1, Some("ark-expired")),
        (na + 1, Some("ark-expired")),
        (nb, Some("ask-expired")),
    ] {
        let late = SnpVerifier::new(&[v["trustedArk"].as_str().unwrap()], policy(&v))
            .unwrap()
            .with_now(move || t);
        assert_eq!(
            late.verify(&envelope(genuine), Some("coordinator-pub-AAAA"))
                .reason
                .as_deref(),
            want
        );
    }
    let none: [&str; 0] = [];
    let unpinned = SnpVerifier::new(&none, policy(&v)).unwrap();
    assert_eq!(
        unpinned.verify(&envelope(genuine), None).reason.as_deref(),
        Some("no-trust-anchor")
    );
}

/// Rust releases only to an envelope the verifier attests, bound to the VM key and nonce, and the sealed key
/// opens with the VM's private key.
#[test]
fn releases_only_to_the_attested_binding() {
    let v = vectors();
    let now = inside_window(&v);
    let ver = SnpVerifier::new(&[v["trustedArk"].as_str().unwrap()], policy(&v))
        .unwrap()
        .with_now(move || now);
    let genuine = envelope(&v["cases"][0]);
    let (pubk, _sk) = attested_key_pair().unwrap();
    // the genuine report binds 'coordinator-pub-AAAA', not this key|nonce
    let e = release_key_to_attested(b"box", &genuine, &ver, &pubk, "n1").unwrap_err();
    assert_eq!(e, "not attested: report-data-binding");
    assert_eq!(
        release_key_to_attested(b"box", &genuine, &ver, "", "n1").unwrap_err(),
        "releaseKeyToAttested needs recipientPub and a fresh nonce"
    );
}

#[test]
fn policy_edges() {
    let v = vectors();
    let genuine = &v["cases"][0];
    assert_eq!(genuine["name"], "genuine");
    let rep = hex::decode(genuine["report"].as_str().unwrap()).unwrap();
    let vcek = genuine["vcek"].as_str().unwrap().as_bytes();
    let bind = genuine["bind"].as_str();
    assert_eq!(
        check_report_with_vcek(&rep, vcek, &ReportPolicy::default(), bind)
            .reason
            .as_deref(),
        Some("no-measurement-policy")
    );
    let mut p = policy(&v);
    assert_eq!(
        check_report_with_vcek(&rep, vcek, &p, None)
            .reason
            .as_deref(),
        Some("no-binding")
    );
    p.min_tcb = Some(vec![("snp", 15)]);
    assert_eq!(
        check_report_with_vcek(&rep, vcek, &p, bind)
            .reason
            .as_deref(),
        Some("tcb-below-minimum-snp")
    );
    assert_eq!(
        check_report_with_vcek(&rep[..500], vcek, &policy(&v), bind)
            .reason
            .as_deref(),
        Some("malformed")
    );
    // the debug report is refused by default and passes the DEBUG check when allowed (then fails nothing else)
    let debug = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "debug")
        .unwrap();
    let mut pd = policy(&v);
    pd.allow_debug = true;
    assert!(
        check_report_with_vcek(
            &hex::decode(debug["report"].as_str().unwrap()).unwrap(),
            vcek,
            &pd,
            bind
        )
        .attested
    );
}

#[test]
fn opens_a_key_js_sealed_to_the_attested_vm_and_nothing_else() {
    let v = vectors();
    let kr = &v["keyRelease"];
    let s = &kr["sealed"];
    let sealed = SealedKey {
        epk: s["epk"].as_str().unwrap().into(),
        salt: s["salt"].as_str().unwrap().into(),
        iv: s["iv"].as_str().unwrap().into(),
        ct: s["ct"].as_str().unwrap().into(),
        tag: s["tag"].as_str().unwrap().into(),
    };
    let vm: [u8; 32] = hex::decode(kr["vmPriv"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let pubk = kr["vmPub"].as_str().unwrap();
    assert_eq!(
        hex::encode(open_attested_key(&sealed, &vm, pubk).unwrap()),
        kr["secret"].as_str().unwrap()
    );
    let mut other = vm;
    other[5] ^= 1;
    assert!(
        open_attested_key(&sealed, &other, pubk).is_err(),
        "another VM's key must not open it"
    );
    assert!(
        open_attested_key(&sealed, &vm, "someone-elses-pub").is_err(),
        "AAD binds the recipient"
    );
    // the Rust X25519 public key of the VM private key is the one JS sealed to
    assert_eq!(base64_pub(&vm), pubk);
}

fn base64_pub(sk: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .encode(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*sk)).as_bytes())
}

/// `signingMessage(JSON.parse(text))` from the JS, for wire text with every key-order, number and string trap.
#[test]
fn signing_message_is_byte_identical_to_js() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/signing_message.json")).expect("vector json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 29);
    for c in cases {
        let input = c["input"].as_str().unwrap();
        let tx = xmbl_identity::jsjson::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        let got = xmbl_identity::tx::signing_message(&tx).unwrap();
        assert_eq!(got, c["message"].as_str().unwrap(), "{input}");
    }
    // JS reads these and Rust refuses them: the gap is asserted, so closing it means changing this test.
    let refused = v["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 4);
    for c in refused {
        let input = c["input"].as_str().unwrap();
        assert!(
            xmbl_identity::jsjson::parse(input).is_err(),
            "{input} now parses: port its message too"
        );
    }
}
