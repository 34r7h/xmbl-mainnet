//! A gated contract on a host with the Rust delegation authorizer: a MAYO-signed chain (root grant → coordinator
//! token → agent action) runs the function it names once; a missing, bent, out-of-scope or replayed presentation is
//! refused with the `verifyChain` reason, and a host with no authorizer fails closed as the JS host does.
#![cfg(feature = "contracts")]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::Arc;
use xmbl_identity::delegation::{
    mint_grant, mint_zsp_token, sign_action, Authorizer, GrantParams, MayoSigner, Party, Policy,
    TokenParams,
};
use xmbl_state_machine::verkle_tree::VerkleStateTree;
use xmbl_storage_compute::xcl::{
    CallOpts, ContractHost, ContractState, DeployOpts, JsOut, JsVal, Limits,
};

struct Verkle(VerkleStateTree);

impl ContractState for Verkle {
    fn get(&self, key: &str) -> Option<Value> {
        self.0.get(key).cloned()
    }
    fn insert_all(&mut self, entries: Vec<(String, Value)>) {
        for (k, v) in entries {
            self.0.insert(&k, v);
        }
    }
    fn root(&mut self) -> String {
        self.0.get_root()
    }
}

/// `increment`: reads slot 0, adds one, writes it back and returns it (the `slot abi` vector's module).
const COUNTER: &str = "0061736d0100000001100360017f017f60027f7f017f6000017f022d0203656e760f786d626c5f7665726b6c655f676574000003656e760f786d626c5f7665726b6c655f736574000103020102070d0109696e6372656d656e7400020a18011601017f4100100041016a21004100200010011a20000b";

fn party() -> Party {
    let (pk, sk) = xmbl_identity::mayo::keypair().unwrap();
    let public_key = B64.encode(pk);
    Party {
        address: xmbl_identity::address_of(&public_key).unwrap().0,
        public_key,
        private_key: B64.encode(sk),
    }
}

struct Chain {
    agent: Party,
    grant: Value,
    token: Value,
}

fn chain(root: &Party, token_scope: &[&str]) -> Chain {
    let (coord, agent) = (party(), party());
    let grant = mint_grant(
        root,
        &GrantParams {
            coordinator_pub: coord.public_key.clone(),
            scope: vec!["increment".into(), "read".into()],
            exp: 4_000_000_000.0,
            ..Default::default()
        },
        &MayoSigner,
    )
    .unwrap();
    let token = mint_zsp_token(
        &coord,
        &TokenParams {
            grant: grant.clone(),
            agent_pub: agent.public_key.clone(),
            aud: "xcl".into(),
            scope: token_scope.iter().map(|s| s.to_string()).collect(),
            ttl_seconds: 3600.0,
            ..Default::default()
        },
        &MayoSigner,
    )
    .unwrap();
    Chain {
        agent,
        grant,
        token,
    }
}

impl Chain {
    fn present(&self, action: &str, args: Value) -> Value {
        let (sig, nonce) =
            sign_action(&self.agent, &self.token, action, &args, None, &MayoSigner).unwrap();
        json!({ "grant": self.grant, "token": self.token, "actionSig": sig, "nonce": nonce })
    }
}

fn opts(auth: Option<Value>) -> CallOpts {
    CallOpts {
        auth,
        ..Default::default()
    }
}

#[test]
fn a_gated_contract_runs_only_under_a_delegation_the_authorizer_accepts() {
    let root = party();
    let mut host = ContractHost::new(Limits::new(16 * 1024 * 1024, 5_000));
    let mut state = Verkle(VerkleStateTree::new());
    let (id, _) = host.deploy(
        &hex::decode(COUNTER).unwrap(),
        &[0],
        DeployOpts::from_json(&json!({ "gated": true })),
    );
    let good = chain(&root, &["increment"]);

    // No authorizer: fail closed, whatever is presented.
    let e = host
        .call(
            &mut state,
            &id,
            "increment",
            &[],
            &opts(Some(good.present("increment", json!([])))),
        )
        .unwrap_err();
    assert_eq!(e, format!("ContractHost.call: contract {id} is gated but no authorizer is configured (fail-closed)"));

    host.authorizer = Some(Arc::new(Authorizer::new(
        Policy {
            root_address: root.address.clone(),
            now: None,
            aud: Some("xcl".into()),
            attestation: None,
            require_attestation: false,
            is_revoked: None,
            signer: Arc::new(MayoSigner),
        },
        None,
    )));
    let refused =
        |host: &mut ContractHost, state: &mut Verkle, auth: Option<Value>, args: &[JsVal]| {
            let root_before = state.root();
            let e = host
                .call(state, &id, "increment", args, &opts(auth))
                .unwrap_err();
            assert_eq!(state.root(), root_before, "a refused call wrote state");
            e
        };
    let why =
        |reason: &str| format!("ContractHost.call: unauthorized ({reason}) for increment on {id}");

    assert_eq!(
        refused(&mut host, &mut state, None, &[]),
        why("no-authorization-presented")
    );
    // Signed for another function, or for other arguments.
    assert_eq!(
        refused(
            &mut host,
            &mut state,
            Some(good.present("read", json!([]))),
            &[]
        ),
        why("action-sig")
    );
    assert_eq!(
        refused(
            &mut host,
            &mut state,
            Some(good.present("increment", json!([7]))),
            &[]
        ),
        why("action-sig")
    );
    // A token that does not carry the function.
    let narrow = chain(&root, &["read"]);
    assert_eq!(
        refused(
            &mut host,
            &mut state,
            Some(narrow.present("increment", json!([]))),
            &[]
        ),
        why("action-out-of-scope")
    );
    // A chain from another root.
    let stranger = chain(&party(), &["increment"]);
    assert_eq!(
        refused(
            &mut host,
            &mut state,
            Some(stranger.present("increment", json!([]))),
            &[]
        ),
        why("untrusted-root")
    );
    // A BigInt argument cannot be signed in JS: refused before the chain is read.
    let big = JsVal::from_json(&json!({ "__bigint__": "1" }));
    assert!(matches!(big, JsVal::Big(_)));
    assert!(refused(
        &mut host,
        &mut state,
        Some(good.present("increment", json!([]))),
        &[big]
    )
    .contains("BigInt"));

    // Accepted: runs once.
    let auth = good.present("increment", json!([]));
    let out = host
        .call(&mut state, &id, "increment", &[], &opts(Some(auth.clone())))
        .unwrap();
    assert!(matches!(out.result, JsOut::Num(x) if x == 1.0));
    // The same presentation again is a replay.
    assert_eq!(
        refused(&mut host, &mut state, Some(auth), &[]),
        why("action-replayed")
    );
    // A fresh action under the same token runs.
    let out = host
        .call(
            &mut state,
            &id,
            "increment",
            &[],
            &opts(Some(good.present("increment", json!([])))),
        )
        .unwrap();
    assert!(matches!(out.result, JsOut::Num(x) if x == 2.0));
}
