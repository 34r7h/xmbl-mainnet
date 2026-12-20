//! `signer-keys.test.mjs`, case for case, with real MAYO identities: the signer's own key is kept and a tx signed
//! under it verifies with what was kept; another identity's key is refused and the kept key stays; a key that is
//! not base64, or no key, is refused without a panic; a known key costs no second derive; at most `max` signers.
use base64::Engine as _;
use serde_json::json;
use std::cell::Cell;
use xmbl_consensus::signer_keys::SignerKeys;
use xmbl_identity::{address_of, mayo, tx};

struct Id {
    pk: String,
    sk: String,
    address: String,
}

fn id() -> Id {
    let b = base64::engine::general_purpose::STANDARD;
    let (pk, sk) = mayo::keypair().unwrap();
    let pk = b.encode(pk);
    Id {
        address: address_of(&pk).unwrap().0,
        pk,
        sk: b.encode(sk),
    }
}

#[test]
fn signer_keys_match_the_js_suite() {
    let (alice, mallory, carol) = (id(), id(), id());
    let derives = Cell::new(0u32);
    let mk = |max: usize| {
        SignerKeys::with(
            |pk: &str| {
                derives.set(derives.get() + 1);
                address_of(pk).ok().map(|a| a.0)
            },
            max,
        )
    };

    // the signer's own key is kept, and a tx signed under it verifies with what was kept
    let mut k = mk(4096);
    assert!(k.learn(&alice.address, &alice.pk));
    assert_eq!(k.get(&alice.address), Some(alice.pk.as_str()));
    let signed = tx::sign_transaction(
        &json!({"type": "anchor", "to": format!("xmb{}", "0".repeat(40)), "amount": 1, "ts": 7}),
        &alice.pk,
        &alice.sk,
    )
    .unwrap();
    let from = signed["from"].as_str().unwrap();
    assert!(tx::verify_transaction(&signed, k.get(from).unwrap(), None));

    // another identity's key offered for the address is refused, and the kept key stays
    let mut k = mk(4096);
    k.learn(&alice.address, &alice.pk);
    assert!(!k.learn(&alice.address, &mallory.pk));
    assert_eq!(k.get(&alice.address), Some(alice.pk.as_str()));
    assert_eq!(k.refused, 1);
    assert!(!mk(4096).learn(&alice.address, &mallory.pk));

    // a key that is not base64, or no key, is refused without a panic
    let mut k = mk(4096);
    assert!(!k.learn(&alice.address, "%%%not base64%%%"));
    assert!(!k.learn(&alice.address, ""));
    assert_eq!(k.len(), 0);
    assert_eq!(k.get(&alice.address), None);

    // a key already kept for its address costs no second derive
    let mut k = mk(4096);
    k.learn(&alice.address, &alice.pk);
    let before = derives.get();
    for _ in 0..100 {
        k.learn(&alice.address, &alice.pk);
    }
    assert_eq!(derives.get() - before, 0);

    // at most max signers are kept, the oldest out first
    let mut k = mk(2);
    k.learn(&alice.address, &alice.pk);
    k.learn(&mallory.address, &mallory.pk);
    k.learn(&carol.address, &carol.pk);
    assert_eq!(k.len(), 2);
    assert_eq!(k.get(&alice.address), None);
    assert_eq!(k.get(&carol.address), Some(carol.pk.as_str()));

    // the default derive is the JS address form
    assert!(SignerKeys::new().learn(&carol.address, &carol.pk));
}
