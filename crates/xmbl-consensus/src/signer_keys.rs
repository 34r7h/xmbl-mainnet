//! `signer-keys.js`: the key a raw tx carries for its signer, kept only when it derives to the address it is
//! offered for, so a carried key needs no trust in whoever relayed it. At most `max` signers (oldest out first).
use std::collections::HashMap;
use std::collections::VecDeque;

/// Address → public key, each checked to derive to its address.
pub struct SignerKeys<D: Fn(&str) -> Option<String>> {
    derive: D,
    max: usize,
    keys: HashMap<String, String>,
    order: VecDeque<String>,
    /// Keys offered for an address they do not derive to.
    pub refused: u64,
}

impl SignerKeys<fn(&str) -> Option<String>> {
    /// With the address JS `Identity.deriveAddress` gives (`xmbl_identity::address_of`) and the JS default `max`.
    pub fn new() -> Self {
        Self::with(|pk| xmbl_identity::address_of(pk).ok().map(|a| a.0), 4096)
    }
}

impl Default for SignerKeys<fn(&str) -> Option<String>> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Fn(&str) -> Option<String>> SignerKeys<D> {
    /// `new SignerKeys({ derive, max })`; `derive` returns `None` where the JS one throws.
    pub fn with(derive: D, max: usize) -> Self {
        SignerKeys {
            derive,
            max,
            keys: HashMap::new(),
            order: VecDeque::new(),
            refused: 0,
        }
    }

    /// `learn(address, publicKey)`: true when the key is held after the call. A key already held costs no derive.
    pub fn learn(&mut self, address: &str, public_key: &str) -> bool {
        if address.is_empty() || public_key.is_empty() {
            return false;
        }
        if self.keys.get(address).is_some_and(|k| k == public_key) {
            return true;
        }
        if (self.derive)(public_key).as_deref() != Some(address) {
            self.refused += 1;
            return false;
        }
        if self.keys.remove(address).is_some() {
            self.order.retain(|a| a != address);
        }
        self.keys
            .insert(address.to_string(), public_key.to_string());
        self.order.push_back(address.to_string());
        if self.keys.len() > self.max {
            if let Some(old) = self.order.pop_front() {
                self.keys.remove(&old);
            }
        }
        true
    }

    /// `get(address)`.
    pub fn get(&self, address: &str) -> Option<&str> {
        self.keys.get(address).map(String::as_str)
    }

    /// `size`.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// `size === 0`.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}
