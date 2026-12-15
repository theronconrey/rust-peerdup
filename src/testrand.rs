// SPDX-License-Identifier: MIT
//! A small deterministic generator for the property tests (test builds
//! only).
//!
//! The property tests run a check over many generated inputs. They use
//! this instead of `proptest` or `cargo fuzz` so that they add no crate
//! (CONTRIBUTING.md, sections 3 and 4: every crate is vendored and lands in
//! `License:`, and `cargo fuzz` needs a nightly compiler Fedora doesn't
//! ship). Every run is the same: a failing case names its seed, and
//! `Rng::new(seed)` reproduces it.

/// xorshift64*: fast, and good enough to vary test inputs. Not for keys.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        // Spread small seeds (1, 2, 3, ...) over the state; never zero.
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A value in `0..n`. `n` must not be 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() >> 32) as u8).collect()
    }

    /// One of `items`, which must not be empty.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[cfg(test)]
mod tests {
    use super::Rng;

    #[test]
    fn the_same_seed_gives_the_same_values() {
        let (mut a, mut b) = (Rng::new(7), Rng::new(7));
        assert_eq!(a.bytes(64), b.bytes(64));
        assert_eq!(a.next_u64(), b.next_u64());
        assert_ne!(Rng::new(1).bytes(16), Rng::new(2).bytes(16));
        for _ in 0..1000 {
            assert!(a.below(10) < 10);
        }
        assert_eq!(*a.pick(&[5]), 5);
    }
}
