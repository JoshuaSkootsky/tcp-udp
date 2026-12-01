//! KMAC256 (NIST SP 800-185) over the `sha3` cSHAKE256 primitive.
//!
//! KMAC is the keyed combiner for the handshake: the KEM shared secret keys a
//! KMAC256 invocation whose input is the canonical handshake transcript, and
//! the resulting 256-bit value is the session master key. Direction keys and
//! the key-confirmation tag are separate KMAC256 invocations with distinct
//! customization strings.
//!
//! This module implements only the SP 800-185 encoding around cSHAKE256
//! (`bytepad`, `encode_string`, `right_encode`). The permutation and cSHAKE
//! domain separation come from `sha3`; no Keccak code lives here.
//!
//! ```text
//! KMAC256(K, X, L, S) =
//!     cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)
//! ```

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{CShake256, CShake256Core};

/// cSHAKE256 rate in bytes (`(1600 - 2*256) / 8`).
const RATE: usize = 136;

/// Encodes `x` as `n || x` with the length byte on the left (SP 800-185).
fn left_encode(x: u64) -> ([u8; 9], usize) {
    let mut out = [0u8; 9];
    let bytes = x.to_be_bytes();
    let mut n = 8;
    while n > 1 && bytes[8 - n] == 0 {
        n -= 1;
    }
    out[0] = n as u8;
    out[1..1 + n].copy_from_slice(&bytes[8 - n..]);
    (out, 1 + n)
}

/// Encodes `x` as `x || n` with the length byte on the right (SP 800-185).
fn right_encode(x: u64) -> ([u8; 9], usize) {
    let mut out = [0u8; 9];
    let bytes = x.to_be_bytes();
    let mut n = 8;
    while n > 1 && bytes[8 - n] == 0 {
        n -= 1;
    }
    out[..n].copy_from_slice(&bytes[8 - n..]);
    out[n] = n as u8;
    (out, n + 1)
}

/// Computes KMAC256 with an explicit output length in bytes and customization.
///
/// `L` is bound into the computation, so a 16-byte tag is not a truncation of
/// a 32-byte tag. The key is absorbed directly; it is never copied into a
/// temporary buffer.
pub fn kmac256(key: &[u8], input: &[u8], output_len: usize, customization: &[u8]) -> Vec<u8> {
    let core = CShake256Core::new_with_function_name(b"KMAC", customization);
    let mut mac = CShake256::from_core(core);

    // bytepad(encode_string(K), 136)
    let (rate, rate_len) = left_encode(RATE as u64);
    mac.update(&rate[..rate_len]);

    let (key_bits, key_bits_len) = left_encode((key.len() as u64) * 8);
    mac.update(&key_bits[..key_bits_len]);
    mac.update(key);

    let absorbed = rate_len + key_bits_len + key.len();
    let pad = (RATE - (absorbed % RATE)) % RATE;
    if pad > 0 {
        let zeros = [0u8; RATE];
        mac.update(&zeros[..pad]);
    }

    // X || right_encode(L)
    mac.update(input);
    let (out_bits, out_bits_len) = right_encode((output_len as u64) * 8);
    mac.update(&out_bits[..out_bits_len]);

    let mut out = vec![0u8; output_len];
    mac.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST SP 800-185, KMAC256 Sample #4.
    #[test]
    fn kmac256_nist_sample_4() {
        let key: Vec<u8> = (0x40u8..=0x5F).collect();
        let input = [0x00u8, 0x01, 0x02, 0x03];
        let out = kmac256(&key, &input, 64, b"My Tagged Application");
        assert_eq!(
            hex::encode(out),
            concat!(
                "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7",
                "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
            )
        );
    }

    #[test]
    fn output_length_is_domain_separated() {
        let key = [0x11u8; 32];
        let short = kmac256(&key, b"message", 32, b"ctx");
        let long = kmac256(&key, b"message", 64, b"ctx");
        assert_eq!(short.len(), 32);
        assert_eq!(long.len(), 64);
        assert_ne!(short, long[..32]);
    }

    #[test]
    fn key_input_and_customization_all_matter() {
        let base = kmac256(b"key", b"input", 32, b"ctx");

        assert_ne!(base, kmac256(b"other", b"input", 32, b"ctx"));
        assert_ne!(base, kmac256(b"key", b"other", 32, b"ctx"));
        assert_ne!(base, kmac256(b"key", b"input", 32, b"other"));
        assert_eq!(base, kmac256(b"key", b"input", 32, b"ctx"));
    }

    #[test]
    fn supports_empty_key_and_input() {
        let out = kmac256(b"", b"", 32, b"");
        assert_eq!(out.len(), 32);
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn left_and_right_encode_match_sp800_185_examples() {
        // left_encode(0) = 01 00, left_encode(136) = 01 88.
        let (v, n) = left_encode(0);
        assert_eq!(&v[..n], &[0x01, 0x00]);
        let (v, n) = left_encode(136);
        assert_eq!(&v[..n], &[0x01, 0x88]);
        let (v, n) = left_encode(0x0100);
        assert_eq!(&v[..n], &[0x02, 0x01, 0x00]);

        // right_encode(0) = 00 01, right_encode(136) = 88 01.
        let (v, n) = right_encode(0);
        assert_eq!(&v[..n], &[0x00, 0x01]);
        let (v, n) = right_encode(136);
        assert_eq!(&v[..n], &[0x88, 0x01]);
        let (v, n) = right_encode(0x0100);
        assert_eq!(&v[..n], &[0x01, 0x00, 0x02]);
    }

    #[test]
    fn handles_key_lengths_around_the_rate_boundary() {
        // Exercise the bytepad zero-padding path for several key sizes.
        for len in [0usize, 1, 31, 32, 132, 133, 134, 135, 136, 137, 300] {
            let key = vec![0x5Au8; len];
            let out = kmac256(&key, b"boundary", 32, b"test");
            assert_eq!(out.len(), 32, "key length {len}");
        }
    }
}
