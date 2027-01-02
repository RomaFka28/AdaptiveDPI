//! Dependency-free QUIC v1 crypto foundation.
//!
//! This module implements the primitives a QUIC Initial parser needs, without
//! external crates: SHA-256, HMAC-SHA256, HKDF-SHA256 (RFC 5869), the AES-128
//! block cipher, AES-128-GCM (NIST SP 800-38D) and the RFC 9001 Initial key
//! schedule (HKDF-Expand-Label, packet nonce, header-protection mask).
//!
//! The scope is traffic deobfuscation, not secret-key storage. The tag
//! comparison and the GF(2^128) multiplication used by GHASH are branch-free;
//! AES uses the usual table-based implementation, so it is not hardened
//! against a local cache-timing attacker. None of the functions panic on
//! arbitrary input lengths; oversized or impossible parameters are rejected by
//! returning an empty vector or `None`, as documented on each function.
//!
//! Everything here is validated against published known-answer vectors, most
//! importantly the full RFC 9001 Appendix A.2 client Initial packet, which
//! exercises SHA-256, HKDF, AES-128 and AES-128-GCM together.

/// RFC 9001 v1 Initial salt.
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 v2 Initial salt.
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// AES S-box.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// SHA-256 round constants.
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 initial state.
const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Compresses one 64-byte block into the SHA-256 state.
fn sha256_compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(value);
    }
}

/// Computes the SHA-256 digest of `data`.
///
/// Accepts any input length and never panics.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_INIT;
    let (blocks, remainder) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let mut tail = [0u8; 128];
    let tail_len = if remainder.len() < 56 { 64 } else { 128 };
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[tail_len - 8..tail_len].copy_from_slice(&bit_len.to_be_bytes());
    for block in tail[..tail_len].as_chunks::<64>().0 {
        sha256_compress(&mut state, block);
    }

    let mut digest = [0u8; 32];
    for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Computes HMAC-SHA256 (RFC 2104) over `data` with `key`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut padded_key = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        padded_key[..32].copy_from_slice(&sha256(key));
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + data.len());
    inner.extend(padded_key.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(BLOCK_LEN + 32);
    outer.extend(padded_key.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// HKDF-Extract from RFC 5869: `HMAC-SHA256(salt, ikm)`.
///
/// An empty salt is equivalent to 32 zero bytes, as the RFC requires.
#[must_use]
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

/// HKDF-Expand from RFC 5869 with SHA-256 as the hash.
///
/// Returns at most `length` bytes. Lengths above `255 * 32` cannot be encoded
/// in the single-byte block counter, so they are rejected by returning an empty
/// vector. A `length` of zero also returns an empty vector.
#[must_use]
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], length: usize) -> Vec<u8> {
    const MAX_LEN: usize = 255 * 32;
    if length > MAX_LEN {
        return Vec::new();
    }

    let mut okm = Vec::with_capacity(length);
    let mut block: [u8; 32] = [0u8; 32];
    let mut counter = 1u8;
    while okm.len() < length {
        let mut input = Vec::with_capacity(info.len() + 33);
        if counter > 1 {
            input.extend_from_slice(&block);
        }
        input.extend_from_slice(info);
        input.push(counter);
        block = hmac_sha256(prk, &input);
        okm.extend_from_slice(&block);
        if counter == u8::MAX {
            break;
        }
        counter += 1;
    }
    okm.truncate(length);
    okm
}

/// Applies the AES S-box to every byte of the state.
fn aes_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = AES_SBOX[*byte as usize];
    }
}

/// Rotates the rows of the AES state.
fn aes_shift_rows(state: &mut [u8; 16]) {
    let input = *state;
    state[1] = input[5];
    state[5] = input[9];
    state[9] = input[13];
    state[13] = input[1];
    state[2] = input[10];
    state[6] = input[14];
    state[10] = input[2];
    state[14] = input[6];
    state[3] = input[15];
    state[7] = input[3];
    state[11] = input[7];
    state[15] = input[11];
}

/// Doubles a byte in GF(2^8) modulo the AES polynomial.
const fn aes_xtime(byte: u8) -> u8 {
    (byte << 1) ^ (((byte >> 7) & 1) * 0x1b)
}

/// Mixes the columns of the AES state.
fn aes_mix_columns(state: &mut [u8; 16]) {
    for column in state.as_chunks_mut::<4>().0 {
        let [a0, a1, a2, a3] = *column;
        column[0] = aes_xtime(a0 ^ a1) ^ a1 ^ a2 ^ a3;
        column[1] = aes_xtime(a1 ^ a2) ^ a2 ^ a3 ^ a0;
        column[2] = aes_xtime(a2 ^ a3) ^ a3 ^ a0 ^ a1;
        column[3] = aes_xtime(a3 ^ a0) ^ a0 ^ a1 ^ a2;
    }
}

/// XORs the round key into the AES state.
fn aes_add_round_key(state: &mut [u8; 16], round_keys: &[u32; 44], round: usize) {
    for (index, chunk) in state.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = round_keys[round * 4 + index].to_be_bytes();
        chunk[0] ^= word[0];
        chunk[1] ^= word[1];
        chunk[2] ^= word[2];
        chunk[3] ^= word[3];
    }
}

/// Expands a 128-bit AES key into 44 round-key words.
fn aes128_expand_key(key: &[u8; 16]) -> [u32; 44] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut words = [0u32; 44];
    for (word, chunk) in words.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    for index in 4..44 {
        let mut temp = words[index - 1];
        if index % 4 == 0 {
            temp = temp.rotate_left(8);
            let bytes = temp.to_be_bytes();
            temp = u32::from_be_bytes([
                AES_SBOX[bytes[0] as usize],
                AES_SBOX[bytes[1] as usize],
                AES_SBOX[bytes[2] as usize],
                AES_SBOX[bytes[3] as usize],
            ]);
            temp ^= u32::from(RCON[index / 4 - 1]) << 24;
        }
        words[index] = words[index - 4] ^ temp;
    }
    words
}

/// AES-128 in the encryption direction, also used for header protection.
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [u32; 44],
}

impl core::fmt::Debug for Aes128 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Aes128(..)")
    }
}

impl Aes128 {
    /// Creates an AES-128 cipher for the given 16-byte key.
    #[must_use]
    pub fn new(key: [u8; 16]) -> Self {
        Self {
            round_keys: aes128_expand_key(&key),
        }
    }

    /// Encrypts one 16-byte block.
    ///
    /// Only encryption is provided: GCM and QUIC header protection never need
    /// the inverse cipher.
    #[must_use]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut state = block;
        aes_add_round_key(&mut state, &self.round_keys, 0);
        for round in 1..10 {
            aes_sub_bytes(&mut state);
            aes_shift_rows(&mut state);
            aes_mix_columns(&mut state);
            aes_add_round_key(&mut state, &self.round_keys, round);
        }
        aes_sub_bytes(&mut state);
        aes_shift_rows(&mut state);
        aes_add_round_key(&mut state, &self.round_keys, 10);
        state
    }
}

/// Multiplies two field elements in GF(2^128) as used by GHASH.
///
/// Branch-free: the bit of `x` selects `v` with a full-width mask.
fn ghash_mul(x: u128, y: u128) -> u128 {
    const REDUCTION: u128 = 0xe1 << 120;
    let mut product = 0u128;
    let mut v = y;
    for shift in (0..128).rev() {
        let bit = (x >> shift) & 1;
        product ^= v & 0u128.wrapping_sub(bit);
        let low_bit = v & 1;
        v = (v >> 1) ^ (REDUCTION & 0u128.wrapping_sub(low_bit));
    }
    product
}

/// Reads up to 16 bytes as a big-endian field element, zero-padded on the
/// right, which is how GHASH pads a short final block.
fn ghash_block(bytes: &[u8]) -> u128 {
    let mut block = [0u8; 16];
    let copied = bytes.len().min(16);
    block[..copied].copy_from_slice(&bytes[..copied]);
    u128::from_be_bytes(block)
}

/// Absorbs `data`, zero-padded to 16-byte blocks, into the GHASH accumulator.
fn ghash_absorb(accumulator: &mut u128, h: u128, data: &[u8]) {
    let (blocks, remainder) = data.as_chunks::<16>();
    for block in blocks {
        *accumulator = ghash_mul(*accumulator ^ ghash_block(block), h);
    }
    if !remainder.is_empty() {
        *accumulator = ghash_mul(*accumulator ^ ghash_block(remainder), h);
    }
}

/// Computes the GHASH authenticator over the AAD and ciphertext.
fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut accumulator = 0u128;
    ghash_absorb(&mut accumulator, h, aad);
    ghash_absorb(&mut accumulator, h, ciphertext);
    let lengths = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
    ghash_mul(accumulator ^ lengths, h)
}

/// Encrypts (or decrypts) `data` in GCM counter mode starting after `j0`.
fn gcm_ctr(cipher: &Aes128, j0: [u8; 16], data: &[u8]) -> Vec<u8> {
    let mut counter = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    let mut output = Vec::with_capacity(data.len());
    for block in data.chunks(16) {
        counter = counter.wrapping_add(1);
        let mut counter_block = j0;
        counter_block[12..].copy_from_slice(&counter.to_be_bytes());
        let keystream = cipher.encrypt_block(counter_block);
        output.extend(
            block
                .iter()
                .zip(keystream.iter())
                .map(|(byte, key)| byte ^ key),
        );
    }
    output
}

/// Compares two byte strings without an early exit.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Builds the GCM nonce block from a 96-bit nonce.
fn gcm_j0(nonce: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    j0
}

/// Encrypts and authenticates with AES-128-GCM.
///
/// Returns `ciphertext || tag` with a 16-byte tag. The nonce is 96 bits,
/// which is the only size QUIC uses.
#[must_use]
pub fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(*key);
    let j0 = gcm_j0(nonce);
    let h = u128::from_be_bytes(cipher.encrypt_block([0u8; 16]));
    let ciphertext = gcm_ctr(&cipher, j0, plaintext);
    let tag = u128::from_be_bytes(cipher.encrypt_block(j0)) ^ ghash(h, aad, &ciphertext);

    let mut sealed = Vec::with_capacity(ciphertext.len() + 16);
    sealed.extend_from_slice(&ciphertext);
    sealed.extend_from_slice(&tag.to_be_bytes());
    sealed
}

/// Verifies and decrypts with AES-128-GCM.
///
/// Input is `ciphertext || tag`. Returns `None` when the input is shorter
/// than the 16-byte tag or when authentication fails.
#[must_use]
pub fn aes128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);

    let cipher = Aes128::new(*key);
    let j0 = gcm_j0(nonce);
    let h = u128::from_be_bytes(cipher.encrypt_block([0u8; 16]));
    let expected = u128::from_be_bytes(cipher.encrypt_block(j0)) ^ ghash(h, aad, ciphertext);
    if !constant_time_eq(&expected.to_be_bytes(), tag) {
        return None;
    }

    Some(gcm_ctr(&cipher, j0, ciphertext))
}

/// HKDF-Expand-Label from TLS 1.3 and RFC 9001.
///
/// Encodes `length` as a `u16`, prefixes `label` with the TLS 1.3 handshake
/// prefix, and expands `secret` with `context`. Labels longer than 249 bytes,
/// contexts longer than 255 bytes or lengths above 65535 cannot be encoded and
/// yield an empty vector.
#[must_use]
pub fn hkdf_expand_label(
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Vec<u8> {
    const PREFIX: &[u8] = b"tls13 ";
    if length > u16::MAX as usize
        || label.len() > 255 - PREFIX.len()
        || context.len() > u8::MAX as usize
    {
        return Vec::new();
    }

    let mut info = Vec::with_capacity(4 + PREFIX.len() + label.len() + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((PREFIX.len() + label.len()) as u8);
    info.extend_from_slice(PREFIX);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_sha256_expand(secret, &info, length)
}

/// Copies at most `N` bytes into a fixed-size array, zero-padding the rest.
fn fixed<const N: usize>(source: &[u8]) -> [u8; N] {
    let mut output = [0u8; N];
    let copied = source.len().min(N);
    output[..copied].copy_from_slice(&source[..copied]);
    output
}

/// Packet-protection keys derived from one QUIC Initial secret.
#[derive(Clone, PartialEq, Eq)]
pub struct QuicPacketKeys {
    /// AES-128-GCM key.
    pub key: [u8; 16],
    /// 96-bit packet-protection IV.
    pub iv: [u8; 12],
    /// AES-128 header-protection key.
    pub hp: [u8; 16],
}

impl core::fmt::Debug for QuicPacketKeys {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("QuicPacketKeys(..)")
    }
}

impl QuicPacketKeys {
    /// Derives the key, IV and header-protection key from an Initial secret
    /// using RFC 9001 (v1) or RFC 9369 (v2) HKDF labels.
    fn from_secret_for_version(secret: &[u8; 32], is_v2: bool) -> Self {
        let (key_label, iv_label, hp_label): (&[u8], &[u8], &[u8]) = if is_v2 {
            (b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
        } else {
            (b"quic key", b"quic iv", b"quic hp")
        };
        Self {
            key: fixed(&hkdf_expand_label(secret, key_label, b"", 16)),
            iv: fixed(&hkdf_expand_label(secret, iv_label, b"", 12)),
            hp: fixed(&hkdf_expand_label(secret, hp_label, b"", 16)),
        }
    }
}

/// Derives the QUIC v1 client Initial keys from a destination connection ID.
///
/// Any connection ID length is accepted; RFC 9001 only requires at least 8
/// bytes for a real Initial.
#[must_use]
pub fn quic_v1_client_initial_keys(destination_connection_id: &[u8]) -> QuicPacketKeys {
    let initial_secret = hkdf_sha256_extract(&QUIC_V1_INITIAL_SALT, destination_connection_id);
    derive_initial_keys(&initial_secret, b"client in", false)
}

/// Derives the QUIC v2 client Initial keys from a destination connection ID
/// (RFC 9369).
#[must_use]
pub fn quic_v2_client_initial_keys(destination_connection_id: &[u8]) -> QuicPacketKeys {
    let initial_secret = hkdf_sha256_extract(&QUIC_V2_INITIAL_SALT, destination_connection_id);
    derive_initial_keys(&initial_secret, b"client in", true)
}

/// Derives the QUIC v1 client and server Initial keys from a destination
/// connection ID.
///
/// Returns `(client_keys, server_keys)`. Any connection ID length is
/// accepted; RFC 9001 only requires at least 8 bytes for a real Initial.
#[must_use]
pub fn quic_v1_initial_keys(destination_connection_id: &[u8]) -> (QuicPacketKeys, QuicPacketKeys) {
    let initial_secret = hkdf_sha256_extract(&QUIC_V1_INITIAL_SALT, destination_connection_id);
    (
        derive_initial_keys(&initial_secret, b"client in", false),
        derive_initial_keys(&initial_secret, b"server in", false),
    )
}

/// Derives the QUIC v2 client and server Initial keys from a destination
/// connection ID (RFC 9369).
///
/// Returns `(client_keys, server_keys)`.
#[must_use]
pub fn quic_v2_initial_keys(destination_connection_id: &[u8]) -> (QuicPacketKeys, QuicPacketKeys) {
    let initial_secret = hkdf_sha256_extract(&QUIC_V2_INITIAL_SALT, destination_connection_id);
    (
        derive_initial_keys(&initial_secret, b"client in", true),
        derive_initial_keys(&initial_secret, b"server in", true),
    )
}

fn derive_initial_keys(initial_secret: &[u8; 32], label: &[u8], is_v2: bool) -> QuicPacketKeys {
    let secret = fixed::<32>(&hkdf_expand_label(initial_secret, label, b"", 32));
    QuicPacketKeys::from_secret_for_version(&secret, is_v2)
}

/// Derives the AES-GCM nonce for a packet number: `iv XOR packet_number`.
///
/// The 64-bit packet number is XORed into the low 8 bytes of the IV.
#[must_use]
pub fn quic_nonce(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for (byte, pn_byte) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
        *byte ^= pn_byte;
    }
    nonce
}

/// Computes the 5-byte header-protection mask from a 16-byte sample.
///
/// QUIC takes the sample starting 4 bytes after the packet-number offset and
/// applies `mask[0] & 0x0f` to the first byte, then `mask[1..5]` to the
/// packet number.
#[must_use]
pub fn aes128_header_protection_mask(hp_key: &[u8; 16], sample: &[u8; 16]) -> [u8; 5] {
    let block = Aes128::new(*hp_key).encrypt_block(*sample);
    let mut mask = [0u8; 5];
    mask.copy_from_slice(&block[..5]);
    mask
}
