//! Where the randomized halves of the FHE and KEM ports draw their bytes: `node:crypto` `randomBytes(n)` in the JS,
//! one call per sampler. The OS source is the production one; a test hands in a seeded stream and the JS harness
//! the same stream, so keys and ciphertexts come out byte-identical on both sides.

/// A source of random bytes, called once per JS `randomBytes(n)`.
pub trait Entropy {
    fn bytes(&mut self, n: usize) -> Vec<u8>;
}

/// The operating system's CSPRNG (`getrandom`), as `randomBytes` is on Node.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        getrandom::getrandom(&mut b).expect("the OS random source");
        b
    }
}

impl<F: FnMut(usize) -> Vec<u8>> Entropy for F {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        self(n)
    }
}
