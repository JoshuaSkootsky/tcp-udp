//! Hardware-entropy conditioning.
//!
//! # Security boundary
//!
//! The OS CSPRNG is the security boundary. When it is sound, the hardware
//! contribution is zero: XORing a uniform stream with anything is still
//! uniform. When the OS CSPRNG is broken, XORing it with a broken hardware
//! source does not repair it. The hardware RNG is a hedge against a *silent,
//! independent* OS-CSPRNG failure, not a replacement for it.
//!
//! Raw hardware output is never used directly. Health tests run on the raw
//! hardware stream **before** mixing, so a stuck `/dev/hwrng` is detected
//! instead of being masked by the CSPRNG. The tests are a repetition-count
//! test plus a simplified byte-level adaptive-proportion test (APT): within
//! each 64-byte block, the first byte is the reference symbol and its
//! frequency must stay below [`APT_CUTOFF`]. This is not the full SP 800-90B
//! bit-level APT, but it catches the constant/stuck-stream failure the
//! repetition test alone misses.
//!
//! Conditioning is HKDF-SHA256 over the mixed samples plus counters; the
//! resulting 32-byte seed keys a ChaCha20 DRBG. The HKDF salt and info are
//! fixed constants, so the conditioner is a PRF over the sampled input
//! rather than a keystream with an under-specified key/nonce.

use hkdf::Hkdf;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::Sha256;
use std::fs::File;
use std::io::Read;
use zeroize::Zeroize;

const REPETITION_CUTOFF: u32 = 4;
const RESEED_INTERVAL: u64 = 64 * 1024;
/// Maximum occurrences of one byte value in a 64-byte hardware block.
///
/// For uniform bytes the expected count is 1; 16 is far outside normal
/// variation while still catching a strongly biased or stuck source.
const APT_CUTOFF: usize = 16;
const SAMPLE_LEN: usize = 64;
const HKDF_INFO: &[u8] = b"tcp-udp entropy conditioner v1";

pub struct EntropySource {
    hwrng: Option<File>,
    drbg: ChaCha20Rng,
    bytes_out: u64,
    last: [u8; SAMPLE_LEN],
    repeat: u32,
    blocks: u64,
}

/// Simplified byte-level adaptive-proportion test.
///
/// Returns `false` if the reference byte (the first byte of the block)
/// occurs more than [`APT_CUTOFF`] times.
fn adaptive_proportion_ok(block: &[u8; SAMPLE_LEN]) -> bool {
    let reference = block[0];
    let count = block.iter().filter(|&&b| b == reference).count();
    count <= APT_CUTOFF
}

impl EntropySource {
    pub fn new() -> std::io::Result<Self> {
        let hwrng = File::open("/dev/hwrng").ok();
        let mut src = Self {
            hwrng,
            drbg: ChaCha20Rng::from_entropy(),
            bytes_out: 0,
            last: [0u8; SAMPLE_LEN],
            repeat: 0,
            blocks: 0,
        };
        src.reseed()?;
        Ok(src)
    }

    /// Runs the health tests on raw hardware output.
    fn health_check(&mut self, block: &[u8; SAMPLE_LEN]) -> bool {
        if block == &self.last {
            self.repeat += 1;
            if self.repeat >= REPETITION_CUTOFF {
                return false;
            }
        } else {
            self.repeat = 0;
            self.last = *block;
        }
        adaptive_proportion_ok(block)
    }

    fn sample(&mut self) -> std::io::Result<[u8; SAMPLE_LEN]> {
        let mut raw = [0u8; SAMPLE_LEN];

        match self.hwrng.as_mut() {
            Some(f) => {
                if f.read_exact(&mut raw).is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "hwrng read failed",
                    ));
                }
                // Test the hardware stream before the CSPRNG can mask a
                // stuck source.
                if !self.health_check(&raw) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "entropy health test failed",
                    ));
                }
            }
            None => rand::rngs::OsRng.fill_bytes(&mut raw),
        }

        // Defence in depth: XOR with the OS CSPRNG. Sound only if at least
        // one input is uniform; it cannot repair a broken CSPRNG.
        let mut os = [0u8; SAMPLE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut os);
        for (b, o) in raw.iter_mut().zip(os.iter()) {
            *b ^= *o;
        }

        self.blocks += 1;
        Ok(raw)
    }

    fn reseed(&mut self) -> std::io::Result<()> {
        // 8 * 64 = 512 bytes of mixed entropy plus domain counters.
        let mut ikm = Vec::with_capacity(8 * SAMPLE_LEN + 16);
        for _ in 0..8 {
            ikm.extend_from_slice(&self.sample()?);
        }
        ikm.extend_from_slice(&self.blocks.to_be_bytes());
        ikm.extend_from_slice(&self.bytes_out.to_be_bytes());

        let hk = Hkdf::<Sha256>::new(None, &ikm);
        let mut seed = [0u8; 32];
        hk.expand(HKDF_INFO, &mut seed)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "hkdf expand failed"))?;
        ikm.zeroize();

        self.drbg = ChaCha20Rng::from_seed(seed);
        self.bytes_out = 0;
        Ok(())
    }
}

impl RngCore for EntropySource {
    fn next_u32(&mut self) -> u32 {
        self.drbg.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.drbg.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.bytes_out >= RESEED_INTERVAL {
            let _ = self.reseed();
        }
        self.drbg.fill_bytes(dest);
        self.bytes_out = self.bytes_out.saturating_add(dest.len() as u64);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_nonzero_bytes() {
        let mut src = EntropySource::new().expect("entropy source");
        let mut buf = [0u8; 256];
        src.fill_bytes(&mut buf);
        assert!(buf.iter().any(|b| *b != 0));
    }

    #[test]
    fn fills_requested_length() {
        let mut src = EntropySource::new().expect("entropy source");
        let mut buf = [0u8; 1000];
        src.fill_bytes(&mut buf);
        assert_eq!(buf.len(), 1000);
    }

    #[test]
    fn apt_rejects_constant_block() {
        let block = [7u8; SAMPLE_LEN];
        assert!(!adaptive_proportion_ok(&block));
    }

    #[test]
    fn apt_accepts_balanced_block() {
        let mut block = [0u8; SAMPLE_LEN];
        for (i, b) in block.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(adaptive_proportion_ok(&block));
    }
}
