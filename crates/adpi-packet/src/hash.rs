//! FNV-1a 64-bit hashing shared by the packet fingerprints.
//!
//! The exact hash values are part of the behaviour: the per-ClientHello split
//! seed, the fake-TLS random and the retransmission fingerprint all derive from
//! them, so a faster formulation may not change a single bit of the result.

/// FNV-1a 64-bit offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Returns the FNV-1a 64-bit hash of `bytes`.
///
/// The loop consumes eight bytes per iteration to cut the loop bookkeeping.
/// FNV-1a folds one byte at a time (XOR into the state, then one multiply), and
/// multiplication is not linear over XOR, so the eight steps cannot be
/// collapsed into a single multiply with a precomputed `prime^k` constant: such
/// a shortcut would produce different hashes. The byte order and the resulting
/// values are exactly those of the byte-at-a-time reference in the tests.
#[must_use]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let block = [
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ];
        for byte in block {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    for byte in chunks.remainder() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::fnv1a64;

    /// Byte-at-a-time reference implementation.
    fn reference(bytes: &[u8]) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    /// Deterministic pseudo-random bytes of the requested length.
    fn sample(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    #[test]
    fn matches_byte_loop_for_every_short_length() {
        for len in 0..=64 {
            let bytes = sample(len);
            assert_eq!(fnv1a64(&bytes), reference(&bytes), "length {len}");
        }
        // Whole eight-byte blocks with an even and an odd tail.
        for len in [65_usize, 67, 70, 1500, 1501] {
            let bytes = sample(len);
            assert_eq!(fnv1a64(&bytes), reference(&bytes), "length {len}");
        }
    }

    proptest! {
        #[test]
        fn matches_byte_loop_for_random_buffers(
            bytes in proptest::collection::vec(any::<u8>(), 0..=256),
        ) {
            prop_assert_eq!(fnv1a64(&bytes), reference(&bytes));
        }
    }
}
