//! Cubic-SIG and curve-source parity with the JS node's own `cubic-sig.js`, `curve-source.js` and the `signer.js`
//! cubic seam (`tests/js_cubic_sig.mjs`): from the same seeded byte stream both sides generate the same keys and
//! signatures; verify, verifyDetail and planeNormal agree both ways and on tampering; the base64 envelopes are
//! byte-identical and read alike, malformed ones included; the curve parameter block, the full derivation trace and
//! the canonical form agree for numeric, string, BigInt and odd contexts, refusals by their JS text; and
//! `CubicField` and `matrixRankModP` agree. Needs node and the monorepo's packages; without them the test is skipped,
//! unless XMBL_INTEROP_REQUIRED=1 makes that a failure.
use num_bigint::BigInt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use xmbl_identity::cubic_sig::{self as cs, Affine, Signature};
use xmbl_identity::curve_source::{
    canonicalize_request, matrix_rank_mod_p, CubicCurveSource, CubicField, CurveSource, HashArg,
};
use xmbl_identity::entropy::Entropy;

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
            .join("../../packages/identity/src/cubic-sig.js")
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
            .arg(here.join("tests/js_cubic_sig.mjs"))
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

/// The harness's seeded stream: SHA-256(seed ‖ u32be(counter)) blocks, consumed in order.
struct Stream {
    seed: Vec<u8>,
    ctr: u32,
    buf: Vec<u8>,
}

impl Stream {
    fn new(seed: &str) -> Self {
        Stream {
            seed: hex::decode(seed).unwrap(),
            ctr: 0,
            buf: Vec::new(),
        }
    }
}

impl Entropy for Stream {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            let mut h = Sha256::new();
            h.update(&self.seed);
            h.update(self.ctr.to_be_bytes());
            self.ctr += 1;
            self.buf.extend_from_slice(&h.finalize());
        }
        self.buf.drain(..n).collect()
    }
}

fn h(x: &BigInt) -> String {
    x.to_str_radix(16)
}

fn tag(s: &str) -> Value {
    json!({ "__bigint__": s })
}

fn pt(p: &Option<Affine>) -> Value {
    p.as_ref()
        .map_or(Value::Null, |p| json!({ "x": h(&p.0), "y": h(&p.1) }))
}

fn pk_json(p: &Affine) -> Value {
    pt(&Some(p.clone()))
}

fn sig_json(s: &Signature) -> Value {
    json!({ "Rx": h(&s.r.0), "Ry": h(&s.r.1), "s": h(&s.s), "e": h(&s.e) })
}

fn err(e: String) -> Value {
    json!({ "error": e })
}

fn or_err<T>(r: Result<T, String>, f: impl FnOnce(T) -> Value) -> Value {
    r.map_or_else(err, f)
}

fn c(x: Value, y: Value, z: Value) -> Value {
    json!({ "x": x, "y": y, "z": z })
}

/// Contexts every signature and curve check runs over: numbers, strings, a magnitude and a fourth point, BigInt tags,
/// JS-coerced strings and a number past i128.
fn good_contexts() -> Vec<Value> {
    vec![
        cs::default_signer_context(),
        json!({ "cubeAddress": "cube-0001", "coordinates": [
            { "x": 1, "y": 2, "z": 3, "magnitude": 7 }, c(json!(4), json!(0), json!(-1)),
            c(json!(-2), json!(5), json!(2)), c(json!(9), json!(9), json!(9)) ] }),
        json!({ "cubeAddress": tag("123456789012345678901234567890"), "coordinates": [
            c(tag("1"), tag("-2"), tag("3")), c(tag("99999999999999999999999"), tag("0"), tag("5")),
            c(tag("-7"), tag("8"), tag("-115792089237316195423570985008687907853269984665640564039457584007908834671663")) ] }),
        json!({ "cubeAddress": "s", "coordinates": [
            c(json!("3"), json!("1"), json!("0")), c(json!("5"), json!("0x10"), json!(" 2 ")),
            c(json!(1e300), json!(-7), json!(2)) ] }),
        json!({ "cubeAddress": 1.5, "coordinates": [
            c(json!(0), json!(0), json!(0)), c(json!(1e20), json!(0), json!(0)), { "x": 0, "y": 2.5e10, "z": 1, "magnitude": "m" } ] }),
    ]
}

/// Requests every curve source and the signer must refuse, by the JS text.
fn bad_contexts() -> Vec<Value> {
    let p = |x: i64, y: i64, z: i64| c(json!(x), json!(y), json!(z));
    vec![
        json!({ "cubeAddress": "c", "coordinates": [p(2, 2, 2), p(3, 3, 3), p(4, 4, 4)] }),
        json!({ "cubeAddress": "c", "coordinates": [p(1, 2, 3), p(4, 0, -1)] }),
        json!({ "cubeAddress": "c", "coordinates": [c(json!(1.5), json!(0), json!(0)), p(1, 0, 0), p(0, 1, 0)] }),
        json!({ "cubeAddress": "c", "coordinates": [c(tag("1"), json!(0), json!(0)), p(2, 0, 0), p(0, 1, 0)] }),
        json!({ "cubeAddress": "c", "coordinates": [p(1, 0, 0), null, p(0, 1, 0)] }),
        json!({ "cubeAddress": "c", "coordinates": [p(0, 0, 0), p(1, 0, 0), c(json!(0), json!(true), json!(0))] }),
        json!({ "cubeAddress": "c", "coordinates": [p(0, 0, 0), p(1, 0, 0), p(0, 1, 0), { "x": 1, "y": 1 }] }),
        json!({ "coordinates": [p(0, 0, 0), p(1, 0, 0), p(0, 1, 0)] }),
        json!({ "cubeAddress": null, "coordinates": [p(0, 0, 0), p(1, 0, 0), p(0, 1, 0)] }),
        json!({ "cubeAddress": false, "coordinates": [p(0, 0, 0), p(1, 0, 0), p(0, 1, 0)] }),
        json!({ "cubeAddress": 1, "coordinates": "abc" }),
        json!({ "cubeAddress": 1, "coordinates": [p(0, 0, 0), { "y": 0, "z": 0 }, p(0, 1, 0)] }),
        json!({ "cubeAddress": 1, "coordinates": [p(0, 0, 0), [1, 2, 3], p(0, 1, 0)] }),
        json!([]),
        json!(5),
        Value::Null,
    ]
}

fn curve_rust(req: &Value) -> Value {
    let src = CubicCurveSource;
    let block = or_err(src.get_curve_params(req), |b| {
        let (a, bb) = CubicCurveSource::unpack_params(&b).unwrap();
        json!({ "block": hex::encode(b), "a": h(&a), "b": h(&bb) })
    });
    let trace = or_err(src.describe_derivation(req), |d| {
        json!({
            "p": h(&d.p), "canonical": d.canonical, "d12": d.d12.iter().map(h).collect::<Vec<_>>(),
            "d13": d.d13.iter().map(h).collect::<Vec<_>>(), "normal": d.normal.iter().map(h).collect::<Vec<_>>(),
            "seed": h(&d.seed), "a": h(&d.a), "b": h(&d.b), "delta": h(&d.delta), "nonSingular": d.non_singular,
            "attempts": d.attempts, "point": d.point.as_ref().map(|(x, y)| json!([h(x), h(y)])),
            "pointOnCurve": d.point_on_curve,
        })
    });
    let canonical = or_err(canonicalize_request(req), |s| json!({ "canonical": s }));
    json!({ "block": block, "trace": trace, "canonical": canonical, "describe": src.describe() })
}

fn strip(mut v: Value) -> Value {
    let o = v.as_object_mut().unwrap();
    o.remove("id");
    o.remove("ok");
    v
}

#[test]
fn curve_source_matches_js() {
    let Some(mut js) = Js::start() else { return };
    let mut refused = 0;
    for req in good_contexts().iter().chain(bad_contexts().iter()) {
        let theirs = strip(js.call(json!({ "op": "curve", "req": req })));
        let ours = curve_rust(req);
        assert_eq!(ours, theirs, "curve source for {req}");
        if theirs["block"].get("error").is_some() {
            refused += 1;
        }
    }
    assert_eq!(
        refused,
        bad_contexts().len(),
        "every bad request is refused"
    );
    for req in good_contexts() {
        assert!(curve_rust(&req)["trace"]["pointOnCurve"] == json!(true));
    }

    // CubicField: Tonelli–Shanks primes (p ≡ 1 mod 4), the secp256k1 prime's direct root, inverse, pow, hashToField.
    let p = cs_p();
    for (prime, e) in [
        (p.clone(), "5"),
        (BigInt::from(13), "7"),
        (BigInt::from(17), "3"),
        (BigInt::from(7681), "100"),
        (BigInt::from(3329), "2"),
    ] {
        let ns: Vec<String> = (-3..40)
            .map(|n: i64| n.to_string())
            .chain(["123456789123456789123456789".into(), p.to_string()])
            .collect();
        let args = json!([
            ["s", "xmbl"],
            ["b", "255"],
            ["h", "00ff10"],
            ["b", "-5"],
            ["s", ""]
        ]);
        let theirs = strip(js.call(
            json!({ "op": "field", "p": prime.to_string(), "e": e, "ns": ns, "args": args }),
        ));
        let f = CubicField::new(prime.clone());
        let nb: Vec<BigInt> = ns.iter().map(|n| n.parse().unwrap()).collect();
        let e: BigInt = e.parse().unwrap();
        let ours = json!({
            "sqrt": nb.iter().map(|n| f.sqrt(n).map(|r| h(&r))).collect::<Vec<_>>(),
            "inv": nb.iter().map(|n| h(&f.inv(n))).collect::<Vec<_>>(),
            "pow": nb.iter().map(|n| h(&f.pow(n, &e))).collect::<Vec<_>>(),
            "hash": h(&f.hash_to_field(&[HashArg::Str("xmbl"), HashArg::Big(&BigInt::from(255)),
                HashArg::Bytes(&[0, 0xff, 0x10]), HashArg::Big(&BigInt::from(-5)), HashArg::Str("")])),
        });
        assert_eq!(ours, theirs, "CubicField mod {prime}");
    }

    // matrixRankModP over hand-picked and seeded matrices.
    let mut rng = Stream::new("aa55");
    let mut cases: Vec<(Vec<Vec<i64>>, i64)> = vec![
        (vec![vec![1, 2, 3], vec![2, 4, 6], vec![0, 1, 1]], 7),
        (vec![], 7),
        (vec![vec![]], 7),
        (vec![vec![0, 0], vec![0, 0]], 13),
        (vec![vec![-1, 5], vec![6, -30]], 7),
    ];
    for _ in 0..12 {
        let b = rng.bytes(36);
        let rows = (0..4)
            .map(|r| (0..9).map(|c| i64::from(b[r * 9 + c] % 5)).collect())
            .collect();
        cases.push((rows, 5));
    }
    for (rows, p) in cases {
        let theirs = js.call(json!({ "op": "rank", "rows": rows, "p": p }));
        let rb: Vec<Vec<BigInt>> = rows
            .iter()
            .map(|r| r.iter().map(|&v| BigInt::from(v)).collect())
            .collect();
        assert_eq!(
            json!(matrix_rank_mod_p(&rb, &BigInt::from(p))),
            theirs["rank"],
            "rank of {rows:?} mod {p}"
        );
    }
}

fn cs_p() -> BigInt {
    xmbl_identity::curve_source::secp256k1_p()
}

#[test]
fn cubic_sig_matches_js() {
    let Some(mut js) = Js::start() else { return };
    let msgs = ["", "58424c2d5452414e534645522d34322d58594d", "ff00fe"];
    let ctxs = good_contexts();
    let mut keys = Vec::new();
    for i in 0..3 {
        let seed = format!("c0ffee{i:02x}");
        let theirs = js.call(json!({ "op": "keygen", "seed": seed }));
        let (sk, pk) = cs::key_gen(&mut Stream::new(&seed));
        assert_eq!(theirs["sk"], json!(h(&sk)), "keyGen sk from {seed}");
        assert_eq!(theirs["pk"], pk_json(&pk), "keyGen pk from {seed}");
        keys.push((sk, pk));
    }
    let mut verified = 0;
    for (ci, ctx) in ctxs.iter().enumerate() {
        for (mi, m) in msgs.iter().enumerate() {
            let (sk, pk) = &keys[(ci + mi) % keys.len()];
            let seed = format!("5e{ci:02x}{mi:02x}");
            let theirs = strip(js.call(json!({ "op": "sign", "seed": seed, "msgHex": m, "sk": h(sk), "pk": pk_json(pk), "ctx": ctx })));
            let bytes = hex::decode(m).unwrap();
            let sig = cs::sign(&bytes, sk, pk, ctx, &mut Stream::new(&seed)).unwrap();
            assert_eq!(sig_json(&sig), theirs, "sign {m} in {ctx}");
            // verify, verifyDetail and planeNormal: genuine, tampered message, another plane, another key, a
            // negated s, a context short of 3 points and a null one.
            let other_ctx = &ctxs[(ci + 1) % ctxs.len()];
            let (_, other_pk) = &keys[(ci + mi + 1) % keys.len()];
            let mut neg = sig.clone();
            neg.s = -neg.s;
            let short = json!({ "cubeAddress": 0, "coordinates": [c(json!(1), json!(2), json!(3)), c(json!(4), json!(0), json!(-1))] });
            let no_coords = json!({ "cubeAddress": 3 });
            let trials: Vec<(Vec<u8>, &Signature, &Affine, &Value)> = vec![
                (bytes.clone(), &sig, pk, ctx),
                ([bytes.clone(), b"-x".to_vec()].concat(), &sig, pk, ctx),
                (bytes.clone(), &sig, pk, other_ctx),
                (bytes.clone(), &sig, other_pk, ctx),
                (bytes.clone(), &neg, pk, ctx),
                (bytes.clone(), &sig, pk, &short),
                (bytes.clone(), &sig, pk, &Value::Null),
                (bytes.clone(), &sig, pk, &no_coords),
            ];
            for (ti, (mb, s, k, cx)) in trials.into_iter().enumerate() {
                let theirs = strip(js.call(json!({ "op": "verify", "msgHex": hex::encode(&mb), "sig": sig_json(s), "pk": pk_json(k), "ctx": cx })));
                let ours = json!({
                    "verify": or_err(cs::verify(&mb, s, k, cx), |ok| json!({ "ok": ok })),
                    "detail": or_err(cs::verify_detail(&mb, s, k, cx), |d| json!({ "ok": d.ok, "e": h(&d.e), "lhs": pt(&d.lhs), "rhs": pt(&d.rhs) })),
                    "normal": or_err(cs::plane_normal(cx), |n| json!({ "n": n.iter().map(h).collect::<Vec<_>>() })),
                });
                assert_eq!(ours, theirs, "verify trial {ti} of {m} in {ctx}");
                if ti == 0 {
                    assert_eq!(ours["verify"]["ok"], json!(true));
                    verified += 1;
                } else if ti < 5 {
                    assert_eq!(
                        ours["verify"]["ok"],
                        json!(false),
                        "trial {ti} must not verify"
                    );
                }
            }
            // The envelopes: byte-identical, and each side reads the other's.
            let theirs = strip(js.call(
                json!({ "op": "ser", "sig": sig_json(&sig), "pk": pk_json(pk), "sk": h(sk) }),
            ));
            let ours = json!({ "sig": cs::serialize_signature(&sig), "pk": cs::serialize_public_key(pk), "sk": cs::serialize_private_key(sk) });
            assert_eq!(ours, theirs, "serialization");
            assert_eq!(
                cs::deserialize_signature(theirs["sig"].as_str().unwrap()).unwrap(),
                sig
            );
            assert_eq!(
                &cs::deserialize_public_key(theirs["pk"].as_str().unwrap()).unwrap(),
                pk
            );
            assert_eq!(
                &cs::deserialize_private_key(theirs["sk"].as_str().unwrap()).unwrap(),
                sk
            );
        }
    }
    assert_eq!(verified, ctxs.len() * msgs.len());

    // Refusals at signing, by the JS text, before any draw.
    let (sk, pk) = &keys[0];
    for ctx in bad_contexts()
        .iter()
        .chain([json!({ "cubeAddress": 1 })].iter())
    {
        let theirs = strip(js.call(json!({ "op": "sign", "seed": "00", "msgHex": "00", "sk": h(sk), "pk": pk_json(pk), "ctx": ctx })));
        let ours = cs::sign(&[0], sk, pk, ctx, &mut Stream::new("00"));
        match ours {
            Ok(s) => assert_eq!(sig_json(&s), theirs, "sign in {ctx}"),
            Err(e) => assert_eq!(json!({ "error": e }), theirs, "sign refusal in {ctx}"),
        }
    }

    // Envelopes read alike, malformed ones included (a body that is not JSON is refused by both, in V8's words or
    // serde's).
    let b = |s: &str| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(s)
    };
    let url = |s: &str| {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
    };
    let real =
        cs::serialize_signature(&cs::sign(b"m", sk, pk, &ctxs[0], &mut Stream::new("01")).unwrap());
    let real_pk = cs::serialize_public_key(pk);
    let sigs = [
        real.clone(),
        url(&String::from_utf8(base64_std_decode(&real)).unwrap()),
        format!(" {real}\n"),
        b("null"),
        b("[]"),
        b("\"str\""),
        b(r#"{"Rx":"10","Ry":10,"s":"zz"}"#),
        b(r#"{"Rx":"a","Ry":"b","s":"c","e":0}"#),
        b(r#"{"Rx":"a","Ry":"b","s":"c","e":""}"#),
        b(r#"{"Rx":"a","Ry":"b","s":"c","e":"ff"}"#),
        b(r#"{"Rx":[1,2],"Ry":"b","s":"c"}"#),
        b(r#"{"Rx":{"a":1},"Ry":"b","s":"c"}"#),
        b(r#"{"Rx":"-a","Ry":"b","s":"c"}"#),
        b(r#"{"Rx":" a ","Ry":"B","s":"c","e":true}"#),
        b(r#"{"Rx":"a","Ry":"b","s":1e21}"#),
        b("!!!"),
        String::new(),
    ];
    let pks = [
        real_pk.clone(),
        b("null"),
        b(r#"{"x":"1"}"#),
        b(r#"{"x":"1","y":null}"#),
        b(r#"{"x":5,"y":"0x5"}"#),
        b("{"),
        String::new(),
    ];
    let sks = [
        cs::serialize_private_key(sk),
        String::new(),
        "AAAA".into(),
        "////".into(),
        "=".into(),
        "-_".into(),
    ];
    for i in 0..sigs.len().max(pks.len()).max(sks.len()) {
        let (s, p, k) = (
            &sigs[i % sigs.len()],
            &pks[i % pks.len()],
            &sks[i % sks.len()],
        );
        let theirs = strip(js.call(json!({ "op": "de", "sig": s, "pk": p, "sk": k })));
        let ours = json!({
            "sig": or_err(cs::deserialize_signature(s), |s| sig_json(&s)),
            "pk": or_err(cs::deserialize_public_key(p), |p| pk_json(&p)),
            "sk": or_err(cs::deserialize_private_key(k), |k| json!({ "sk": h(&k) })),
        });
        for f in ["sig", "pk", "sk"] {
            let (o, t) = (&ours[f], &theirs[f]);
            let not_json = o["error"]
                .as_str()
                .is_some_and(|e| e.starts_with("cubic-sig: envelope is not JSON"));
            if not_json {
                assert!(t.get("error").is_some(), "{f} {s} {p} {k}: js read {t}");
            } else {
                assert_eq!(o, t, "{f} of {s} / {p} / {k}");
            }
        }
    }

    // Odd private keys serialize alike (past 2^256: an odd hex length; negative: Node's hex reader stops at '-').
    for sk in [
        BigInt::from(0),
        BigInt::from(1),
        BigInt::from(-5),
        BigInt::from(1) << 260,
        (BigInt::from(1) << 256) - 1,
    ] {
        let theirs = js.call(json!({ "op": "ser", "sig": sig_json(&Signature { r: (1.into(), 2.into()), s: 3.into(), e: 0.into() }), "pk": json!({ "x": "1", "y": "2" }), "sk": h(&sk) }));
        assert_eq!(
            json!(cs::serialize_private_key(&sk)),
            theirs["sk"],
            "serializePrivateKey({sk})"
        );
        assert_eq!(
            theirs["sig"]
                .as_str()
                .map(|s| String::from_utf8(base64_std_decode(s)).unwrap()),
            Some(r#"{"Rx":"1","Ry":"2","s":"3","e":"0"}"#.into())
        );
    }
}

fn base64_std_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

#[test]
fn signer_cubic_seam_matches_js() {
    let Some(mut js) = Js::start() else { return };
    let (sk, pk) = cs::key_gen(&mut Stream::new("5160"));
    let sk64 = cs::serialize_private_key(&sk);
    let pk64 = cs::serialize_public_key(&pk);
    let ctxs = good_contexts();
    let cases: Vec<(Option<&Value>, Option<&Affine>)> = vec![
        (None, Some(&pk)),
        (Some(&ctxs[1]), Some(&pk)),
        (Some(&ctxs[2]), None),
        (None, None),
        (Some(&Value::Null), Some(&pk)),
        (Some(&ctxs[3]), Some(&pk)),
    ];
    for (i, (ctx, with_pk)) in cases.into_iter().enumerate() {
        let seed = format!("516e{i:02x}");
        let mut req = json!({ "op": "signer", "seed": seed, "msgHex": "6869", "sk": sk64 });
        if let Some(c) = ctx {
            req["ctx"] = c.clone();
        }
        if let Some(p) = with_pk {
            req["pk"] = pk_json(p);
        }
        let theirs = js.call(req);
        let ours = cs::signer_sign(b"hi", &sk64, ctx, with_pk, &mut Stream::new(&seed)).unwrap();
        assert_eq!(json!(ours), theirs["sig"], "signer.sign case {i}");
        // Verify both ways; with no pk both bind an ephemeral key's, so neither verifies under the signer's.
        let mut vreq = json!({ "op": "signerVerify", "msgHex": "6869", "sig": ours, "pk": pk64 });
        if let Some(c) = ctx {
            vreq["ctx"] = c.clone();
        }
        let theirs = js.call(vreq);
        let mine = cs::signer_verify(b"hi", &ours, &pk64, ctx).unwrap();
        assert_eq!(json!(mine), theirs["valid"], "signer.verify case {i}");
        assert_eq!(mine, with_pk.is_some(), "signer.verify case {i}");
    }
    // A refusal through the seam, and a malformed key.
    let bad = bad_contexts();
    let theirs = js.call(json!({ "op": "signer", "seed": "00", "msgHex": "00", "sk": sk64, "pk": pk_json(&pk), "ctx": bad[0] }));
    assert_eq!(
        json!(cs::signer_sign(
            &[0],
            &sk64,
            Some(&bad[0]),
            Some(&pk),
            &mut Stream::new("00")
        )
        .unwrap_err()),
        theirs["error"]
    );
    let theirs = js.call(
        json!({ "op": "signer", "seed": "00", "msgHex": "00", "sk": "", "pk": pk_json(&pk) }),
    );
    assert_eq!(
        json!(cs::signer_sign(&[0], "", None, Some(&pk), &mut Stream::new("00")).unwrap_err()),
        theirs["error"]
    );
}
