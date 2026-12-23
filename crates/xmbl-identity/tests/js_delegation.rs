//! Delegation against the JS node's own `delegation.js`: the same grants, tokens and action signatures minted on
//! both sides, and the same verdict (or the same throw) from `verifyChain` over thousands of bent presentations —
//! fields deleted, retyped, swapped between parties, re-signed honestly or not — under varied policies. Real MAYO
//! chains are minted on each side and verified on the other. The single-use burn is checked here too.
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use xmbl_identity::delegation::*;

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
            .join("../../packages/identity/src/delegation.js")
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
            .arg(here.join("tests/js_delegation.mjs"))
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

// ── the fake signer of delegation.test.mjs ──

fn sha_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// `s.slice(2)` (UTF-16 code units; a split pair hashes as U+FFFD, as Node encodes a lone surrogate).
fn slice2(s: &str) -> String {
    String::from_utf16_lossy(&s.encode_utf16().skip(2).collect::<Vec<u16>>())
}

/// `String(v)` for the values this test puts in a presentation.
fn js_string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => xmbl_identity::jsjson::number_to_string(n.as_f64().unwrap()),
        Some(Value::String(s)) => s.clone(),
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

/// The seed the fake signer reads from a public key: `Buffer.from(String(pub), 'base64').toString().slice(2)`.
fn seed_of(public_key: Option<&Value>) -> String {
    let bytes = xmbl_identity::keystore::base64_decode(&js_string(public_key)).unwrap();
    slice2(&String::from_utf8_lossy(&bytes))
}

struct Fake;
impl Signer for Fake {
    fn sign(&self, message: &str, secret_key: &str) -> Result<String, String> {
        Ok(format!(
            "sig:{}",
            sha_hex(&format!("{}|{message}", slice2(secret_key)))
        ))
    }
    fn verify(
        &self,
        message: &str,
        signature: Option<&Value>,
        public_key: Option<&Value>,
    ) -> Result<bool, String> {
        let want = format!(
            "sig:{}",
            sha_hex(&format!("{}|{message}", seed_of(public_key)))
        );
        Ok(matches!(signature, Some(Value::String(s)) if *s == want))
    }
}

fn fake(seed: &str) -> Party {
    let public_key = B64.encode(format!("K:{seed}"));
    Party {
        address: xmbl_identity::address_of(&public_key).unwrap().0,
        public_key,
        private_key: format!("S:{seed}"),
    }
}

fn party_js(p: &Party) -> Value {
    json!({ "address": p.address, "publicKey": p.public_key, "privateKey": p.private_key })
}

const NBF: f64 = 1_700_000_000.0;

struct Minted {
    grant: Value,
    token: Value,
    action_sig: String,
    nonce: String,
}

#[allow(clippy::too_many_arguments)]
fn mint_both(
    js: &mut Js,
    signer: (&str, &dyn Signer),
    (root, coord, agent): (&Party, &Party, &Party),
    tee: Option<Value>,
    ttl: f64,
    token_scope: &[&str],
    action: &str,
    args: Value,
) -> (Minted, Value) {
    let scope: Vec<String> = ["update_task", "submit_result", "inc"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let tscope: Vec<String> = token_scope.iter().map(|s| s.to_string()).collect();
    let grant = mint_grant(
        root,
        &GrantParams {
            coordinator_pub: coord.public_key.clone(),
            scope: scope.clone(),
            exp: 4_000_000_000.0,
            tee: tee.clone(),
            nbf: Some(NBF),
            nonce: Some("g1".into()),
        },
        signer.1,
    )
    .unwrap();
    let token = mint_zsp_token(
        coord,
        &TokenParams {
            grant: grant.clone(),
            agent_pub: agent.public_key.clone(),
            aud: "contract:xc1_demo".into(),
            scope: tscope.clone(),
            ttl_seconds: ttl,
            nbf: Some(NBF),
            nonce: Some("t1".into()),
        },
        signer.1,
    )
    .unwrap();
    let (action_sig, nonce) =
        sign_action(agent, &token, action, &args, Some("a1"), signer.1).unwrap();
    let mut g = json!({ "coordinatorPub": coord.public_key, "scope": scope, "exp": 4_000_000_000u64, "nbf": NBF as u64, "nonce": "g1" });
    if let Some(t) = tee {
        g["tee"] = t;
    }
    let j = js.call(json!({
        "op": "mint", "signer": signer.0,
        "root": party_js(root), "coord": party_js(coord), "agent": party_js(agent),
        "grant": g,
        "token": { "agentPub": agent.public_key, "aud": "contract:xc1_demo", "scope": tscope, "ttlSeconds": ttl, "nbf": NBF as u64, "nonce": "t1" },
        "action": action, "args": args, "nonce": "a1",
    }));
    (
        Minted {
            grant,
            token,
            action_sig,
            nonce,
        },
        j,
    )
}

struct Pol {
    root_address: String,
    now: f64,
    aud: Option<Option<String>>, // None: absent; Some(None) never used
    require_attestation: bool,
    revoked: Option<Vec<String>>,
    snp: bool,
    signer: &'static str,
}

const SNP_PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn rust_policy(p: &Pol, signer: Arc<dyn Signer>) -> Policy {
    let revoked = p.revoked.clone();
    Policy {
        root_address: p.root_address.clone(),
        now: Some(p.now),
        aud: p.aud.clone().flatten(),
        attestation: p.snp.then(|| {
            let v = xmbl_identity::snp::SnpVerifier::new(
                &[SNP_PIN],
                xmbl_identity::snp::ReportPolicy {
                    measurements: vec!["00".repeat(48)],
                    allow_debug: false,
                    vmpls: None,
                    min_tcb: None,
                },
            )
            .unwrap();
            Arc::new(v) as Arc<dyn Attest>
        }),
        require_attestation: p.require_attestation,
        is_revoked: revoked
            .map(|r| Arc::new(move |h: &str| r.iter().any(|x| x == h)) as RevokedCheck),
        signer,
    }
}

fn js_policy(p: &Pol) -> Value {
    let mut o = json!({ "rootAddress": p.root_address, "now": p.now, "requireAttestation": p.require_attestation, "signer": p.signer });
    if let Some(a) = &p.aud {
        o["aud"] = json!(a);
    }
    if let Some(r) = &p.revoked {
        o["revoked"] = json!(r);
    }
    if p.snp {
        o["snp"] = json!({ "arks": [SNP_PIN], "measurements": ["00".repeat(48)] });
    }
    o
}

/// Both verdicts on one presentation; the outcome name (a reason, `ok`, or `throw`).
fn compare(js: &mut Js, pres: &Value, pol: &Pol, signer: Arc<dyn Signer>) -> String {
    let r = verify_chain(pres, &rust_policy(pol, signer));
    let j = js.call(json!({ "op": "verify", "pres": pres, "policy": js_policy(pol) }));
    match (&r, j.get("decision")) {
        (Ok(d), Some(jd)) => {
            assert_eq!(
                &d.to_json(),
                jd,
                "verdicts differ\n pres {pres}\n policy {}",
                js_policy(pol)
            );
            d.reason.clone().unwrap_or_else(|| "ok".into())
        }
        (Err(_), None) => "throw".into(),
        _ => panic!(
            "rust {r:?} / js {j}\n pres {pres}\n policy {}",
            js_policy(pol)
        ),
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, p: f64) -> bool {
        (self.next() % 1_000_000) as f64 / 1_000_000.0 < p
    }
    fn pick<T: Clone>(&mut self, v: &[T]) -> T {
        v[self.below(v.len())].clone()
    }
}

const GRANT_FIELDS: [&str; 11] = [
    "v",
    "root_address",
    "root_pub",
    "coordinator_address",
    "coordinator_pub",
    "tee",
    "scope",
    "nbf",
    "exp",
    "nonce",
    "extra",
];
const TOKEN_FIELDS: [&str; 11] = [
    "v",
    "grant_ref",
    "coordinator_pub",
    "agent_address",
    "agent_pub",
    "aud",
    "scope",
    "nbf",
    "exp",
    "nonce",
    "extra",
];
const PRES_FIELDS: [&str; 6] = ["grant", "token", "action", "args", "actionSig", "nonce"];

fn set(o: &mut Value, k: &str, v: &Option<Value>) {
    if let Value::Object(m) = o {
        match v {
            None => {
                m.shift_remove(k);
            }
            Some(v) => {
                m.insert(k.into(), v.clone());
            }
        }
    }
}

#[test]
fn delegation_matches_js_on_minted_and_bent_chains() {
    let Some(mut js) = Js::start() else { return };
    let (root, coord, agent, other) = (fake("root"), fake("coord"), fake("agent"), fake("other"));
    let parties = (&root, &coord, &agent);

    // ── mint: the same records, byte for byte ──
    let mut base = None;
    for (tee, ttl, scope, action, args) in [
        (
            Some(json!({ "quote": "stub" })),
            3600.0,
            vec!["update_task", "inc"],
            "inc",
            json!([8]),
        ),
        (None, 3600.9, vec!["inc"], "inc", json!([])),
        (
            Some(json!({ "type": "sev-snp" })),
            -1.0,
            vec!["update_task"],
            "update_task",
            json!([{ "b": 1, "a": [null, "x"] }]),
        ),
        (Some(json!(null)), 4_294_967_301.0, vec![], "x", json!(null)),
        (
            None,
            1e12,
            vec!["submit_result", "inc"],
            "\u{ffff}\u{10000}",
            json!({ "z": 1, "\u{e9}": 2 }),
        ),
    ] {
        let (m, j) = mint_both(
            &mut js,
            ("fake", &Fake),
            parties,
            tee,
            ttl,
            &scope,
            action,
            args,
        );
        assert_eq!(m.grant, j["grant"], "grant");
        assert_eq!(m.token, j["token"], "token");
        assert_eq!(json!(m.action_sig), j["actionSig"], "action sig");
        assert_eq!(json!(m.nonce), j["nonce"]);
        assert_eq!(json!(grant_hash(&m.grant)), j["grantHash"]);
        assert_eq!(json!(token_hash(&m.token)), j["tokenHash"]);
        base.get_or_insert(m);
    }
    let base = base.unwrap();
    let base_pres = json!({
        "grant": base.grant, "token": base.token, "action": "inc", "args": [8],
        "actionSig": base.action_sig, "nonce": base.nonce,
    });

    // ── verify: thousands of bent presentations under varied policies ──
    let keys: Vec<Value> = [&root, &coord, &agent, &other]
        .iter()
        .map(|p| json!(p.public_key))
        .collect();
    let addrs: Vec<Value> = [&root, &coord, &agent, &other]
        .iter()
        .map(|p| json!(p.address))
        .collect();
    let mut pool: Vec<Option<Value>> = vec![
        None,
        Some(json!(null)),
        Some(json!(true)),
        Some(json!(false)),
        Some(json!(0)),
        Some(json!(1)),
        Some(json!(-1)),
        Some(json!(1.5)),
        Some(json!(1_700_000_000u64)),
        Some(json!(1_700_003_600u64)),
        Some(json!(4_000_000_000u64)),
        Some(json!(1e21)),
        Some(json!("")),
        Some(json!("x")),
        Some(json!("inc")),
        Some(json!("update_task")),
        Some(json!("1700000000")),
        Some(json!(" 1700003600 ")),
        Some(json!("0x10")),
        Some(json!("Infinity")),
        Some(json!([])),
        Some(json!(["inc"])),
        Some(json!(["update_task", "inc"])),
        Some(json!(["inc", "nope"])),
        Some(json!("update_task,inc")),
        Some(json!("update_task,submit_result,inc")),
        Some(json!({})),
        Some(json!({ "a": 1 })),
        Some(json!([8])),
        Some(json!([[1]])),
        Some(json!([1_700_000_000u64])),
        Some(json!("contract:xc1_demo")),
        Some(json!("contract:other")),
        Some(json!({ "type": "Buffer", "data": [75, 58, 99] })),
        Some(json!({ "length": 2, "0": 75, "1": 58 })),
        Some(json!({ "length": "2" })),
        Some(json!({ "quote": "stub" })),
        Some(json!({ "type": "tdx" })),
        Some(json!({ "type": "sev-snp" })),
        Some(json!(grant_hash(&base.grant))),
        Some(json!(token_hash(&base.token))),
        Some(json!("a1")),
        Some(json!("K:root")),
        Some(json!("S0s6cm9vdA")),
        Some(json!("S0s6cm9vdA==junk")),
        Some(json!("\u{1F600}")),
    ];
    pool.extend(keys.iter().cloned().map(Some));
    pool.extend(addrs.iter().cloned().map(Some));
    let nows = [
        NBF - 1.0,
        NBF,
        NBF + 1000.0,
        NBF + 1000.0,
        NBF + 1000.0,
        1_700_003_600.0,
        1_700_003_601.0,
        4_000_000_001.0,
    ];

    // XMBL_DELEGATION_CASES / XMBL_DELEGATION_SEED widen a local run past the CI default
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
    let mut rng = Rng(env("XMBL_DELEGATION_SEED").unwrap_or(0x9e37_79b9_7f4a_7c15) | 1);
    let mut seen = BTreeSet::new();
    let cases = env("XMBL_DELEGATION_CASES").unwrap_or(6000);
    for i in 0..cases {
        let mut pres = base_pres.clone();
        let mut grant = base.grant.clone();
        let mut token = base.token.clone();
        if i > 0 {
            for _ in 0..rng.below(3) {
                let k = rng.pick(&GRANT_FIELDS);
                set(&mut grant, k, &rng.pick(&pool));
            }
            if rng.chance(0.85) {
                let sk = format!("S:{}", seed_of(grant.get("root_pub")));
                grant["sig"] = json!(Fake.sign(&grant_signing_text(&grant), &sk).unwrap());
            }
            if rng.chance(0.85) {
                token["grant_ref"] = json!(grant_hash(&grant));
            }
            for _ in 0..rng.below(3) {
                let k = rng.pick(&TOKEN_FIELDS);
                set(&mut token, k, &rng.pick(&pool));
            }
            if rng.chance(0.85) {
                let sk = format!("S:{}", seed_of(token.get("coordinator_pub")));
                token["sig"] = json!(Fake.sign(&token_signing_text(&token), &sk).unwrap());
            }
            pres["grant"] = grant.clone();
            pres["token"] = token.clone();
            if rng.chance(0.4) {
                let k = rng.pick(&PRES_FIELDS);
                set(&mut pres, k, &rng.pick(&pool));
            }
            if rng.chance(0.85) {
                if let (Some(t @ Value::Object(_)), Some(Value::String(n))) =
                    (pres.get("token"), pres.get("nonce"))
                {
                    let sk = format!("S:{}", seed_of(t.get("agent_pub")));
                    let text = action_signing_text(t, pres.get("action"), pres.get("args"), n);
                    pres["actionSig"] = json!(Fake.sign(&text, &sk).unwrap());
                }
            }
            if rng.chance(0.1) {
                match rng.below(3) {
                    0 => set(&mut pres["grant"], "sig", &rng.pick(&pool)),
                    1 => set(&mut pres["token"], "sig", &rng.pick(&pool)),
                    _ => set(&mut pres, "actionSig", &rng.pick(&pool)),
                }
            }
        }
        let th = match pres.get("token") {
            Some(t @ Value::Object(_)) => Some(token_hash(t)),
            _ => None,
        };
        let pol = Pol {
            root_address: if rng.chance(0.9) {
                root.address.clone()
            } else {
                coord.address.clone()
            },
            now: if i == 0 {
                NBF + 1000.0
            } else {
                rng.pick(&nows)
            },
            aud: match rng.below(6) {
                0 => None,
                1 => Some(Some("contract:other".into())),
                _ => Some(Some("contract:xc1_demo".into())),
            },
            require_attestation: i > 0 && rng.chance(0.12),
            revoked: match (rng.below(10), &th) {
                (0, Some(h)) => Some(vec![h.clone()]),
                (1, _) => Some(vec![]),
                _ => None,
            },
            snp: rng.chance(0.2),
            signer: "fake",
        };
        let pol = if i == 0 {
            Pol {
                root_address: root.address.clone(),
                aud: Some(Some("contract:xc1_demo".into())),
                revoked: None,
                ..pol
            }
        } else {
            pol
        };
        let outcome = compare(&mut js, &pres, &pol, Arc::new(Fake));
        if i == 0 {
            assert_eq!(outcome, "ok", "the minted chain verifies");
        }
        seen.insert(outcome);
    }
    let want = [
        "ok",
        "throw",
        "malformed-presentation",
        "grant-sig",
        "grant-root-address",
        "untrusted-root",
        "grant-not-yet-valid",
        "grant-expired",
        "token-sig",
        "token-coordinator-mismatch",
        "token-coordinator-address",
        "token-grant-ref",
        "token-not-yet-valid",
        "token-expired",
        "scope-exceeds-grant",
        "action-out-of-scope",
        "aud-mismatch",
        "token-agent-address",
        "revoked",
        "tee-unattested",
        "action-unsigned",
        "action-nonce-missing",
        "action-sig",
    ];
    let missing: Vec<_> = want.iter().filter(|w| !seen.contains(**w)).collect();
    assert!(
        missing.is_empty(),
        "outcomes never reached: {missing:?} (reached {seen:?})"
    );
    eprintln!("{cases} presentations, {} outcomes: {seen:?}", seen.len());
}

#[test]
fn mayo_chains_minted_on_either_side_verify_on_the_other() {
    let Some(mut js) = Js::start() else { return };
    let mk = || {
        let (pk, sk) = xmbl_identity::mayo::keypair().unwrap();
        let public_key = B64.encode(pk);
        Party {
            address: xmbl_identity::address_of(&public_key).unwrap().0,
            public_key,
            private_key: B64.encode(sk),
        }
    };
    let (root, coord, agent) = (mk(), mk(), mk());
    let (m, j) = mint_both(
        &mut js,
        ("mayo", &MayoSigner),
        (&root, &coord, &agent),
        Some(json!({ "quote": "stub" })),
        3600.0,
        &["update_task", "inc"],
        "inc",
        json!([8]),
    );
    // the bodies match; MAYO signatures are salted, so each side's signatures are checked by the other
    for k in [
        "v",
        "root_address",
        "root_pub",
        "coordinator_address",
        "coordinator_pub",
        "tee",
        "scope",
        "nbf",
        "exp",
        "nonce",
    ] {
        assert_eq!(m.grant[k], j["grant"][k], "grant.{k}");
    }
    assert_eq!(json!(token_hash(&m.token)), j["tokenHash"]);
    let ours = json!({ "grant": m.grant, "token": m.token, "action": "inc", "args": [8], "actionSig": m.action_sig, "nonce": m.nonce });
    let theirs = json!({ "grant": j["grant"], "token": j["token"], "action": "inc", "args": [8], "actionSig": j["actionSig"], "nonce": j["nonce"] });
    let pol = |root_address: &str| Pol {
        root_address: root_address.into(),
        now: NBF + 10.0,
        aud: Some(Some("contract:xc1_demo".into())),
        require_attestation: false,
        revoked: None,
        snp: false,
        signer: "mayo",
    };
    let mut outcomes = Vec::new();
    for pres in [&ours, &theirs] {
        outcomes.push(compare(
            &mut js,
            pres,
            &pol(&root.address),
            Arc::new(MayoSigner),
        ));
        let mut bent = pres.clone();
        bent["args"] = json!([9]);
        outcomes.push(compare(
            &mut js,
            &bent,
            &pol(&root.address),
            Arc::new(MayoSigner),
        ));
        let mut bent = pres.clone();
        bent["grant"]["sig"] = pres["token"]["sig"].clone();
        outcomes.push(compare(
            &mut js,
            &bent,
            &pol(&root.address),
            Arc::new(MayoSigner),
        ));
        let mut bent = pres.clone();
        bent["token"]["coordinator_pub"] = json!(5);
        outcomes.push(compare(
            &mut js,
            &bent,
            &pol(&root.address),
            Arc::new(MayoSigner),
        ));
        let mut bent = pres.clone();
        bent["grant"]["root_pub"] = json!(["a"]);
        outcomes.push(compare(
            &mut js,
            &bent,
            &pol(&root.address),
            Arc::new(MayoSigner),
        ));
    }
    assert_eq!(
        outcomes,
        [
            "ok",
            "action-sig",
            "grant-sig",
            "throw",
            "grant-sig",
            "ok",
            "action-sig",
            "grant-sig",
            "throw",
            "grant-sig"
        ]
    );
}

#[test]
fn an_authorization_is_spent_once_even_across_a_restart() {
    let (root, coord, agent) = (fake("root"), fake("coord"), fake("agent"));
    let grant = mint_grant(
        &root,
        &GrantParams {
            coordinator_pub: coord.public_key.clone(),
            scope: vec!["inc".into()],
            exp: 4_000_000_000.0,
            ..Default::default()
        },
        &Fake,
    )
    .unwrap();
    let token = mint_zsp_token(
        &coord,
        &TokenParams {
            grant: grant.clone(),
            agent_pub: agent.public_key.clone(),
            aud: "contract:c".into(),
            scope: vec!["inc".into()],
            ttl_seconds: 600.0,
            ..Default::default()
        },
        &Fake,
    )
    .unwrap();
    let (sig, nonce) = sign_action(&agent, &token, "inc", &json!([1]), None, &Fake).unwrap();
    let pres = json!({ "grant": grant, "token": token, "action": "inc", "args": [1], "actionSig": sig, "nonce": nonce });
    let policy = Policy {
        root_address: root.address.clone(),
        now: None,
        aud: Some("contract:c".into()),
        attestation: None,
        require_attestation: false,
        is_revoked: None,
        signer: Arc::new(Fake),
    };

    let mem = Authorizer::new(policy.clone(), None);
    assert!(mem.authorize(&pres).unwrap().ok);
    assert_eq!(
        mem.authorize(&pres).unwrap().reason.as_deref(),
        Some("action-replayed")
    );

    let dir = std::env::temp_dir().join(format!("xmbl-authz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let durable = Authorizer::new(
            policy.clone(),
            Some(Arc::new(
                DurableNonceRegistry::open(Some(&dir), 1024).unwrap(),
            )),
        );
        let first = durable.authorize(&pres).unwrap();
        assert!(first.ok, "{first:?}");
    }
    let durable = Authorizer::new(
        policy,
        Some(Arc::new(
            DurableNonceRegistry::open(Some(&dir), 1024).unwrap(),
        )),
    );
    let again = durable.authorize(&pres).unwrap();
    assert_eq!(
        (again.reason.as_deref(), again.tier),
        (Some("action-replayed"), Some(3))
    );
    drop(durable);
    let _ = std::fs::remove_dir_all(&dir);
}
