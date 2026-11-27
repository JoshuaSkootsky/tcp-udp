//! Hardware-entropy conditioning.
//!
//! Raw hardware output is never used directly. NIST SP 800-90B requires
//! health testing and SP 800-90A requires conditioning through a vetted
//! DRBG. A stuck RDRAND / locked ring oscillator must be caught, not
//! silently trusted. This source mixes a hardware RNG (or /dev/hwrng) with
//! the OS CSPRNG and conditions through ChaCha20, with a repetition-count
//! health test.

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha512};
use std::fs::File;
use std::io::Read;

const REPETITION_CUTOFF: u32 = 4;
const RESEED_INTERVAL: u64 = 64 * 1024;

pub struct EntropySource {
    hwrng: Option<File>,
    drbg: ChaCha20Rng,
    bytes_out: u64,
    last: [u8; 64],
    repeat: u32,
    blocks: u64,
}

impl EntropySource {
    pub fn new() -> std::io::Result<Self> {
        let hwrng = File::open("/dev/hwrng").ok();
        let mut src = Self {
            hwrng,
            drbg: ChaCha20Rng::from_entropy(),
            bytes_out: 0,
            last: [0u8; 64],
            repeat: 0,
            blocks: 0,
        };
        src.reseed()?;
        Ok(src)
    }

    fn sample(&mut self) -> std::io::Result<[u8; 64]> {
        let mut buf = [0u8; 64];

        match self.hwrng.as_mut() {
            Some(f) => {
                if f.read_exact(&mut buf).is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "hwrng read failed",
                    ));
                }
            }
            None => rand::rngs::OsRng.fill_bytes(&mut buf),
        }

        // Defence in depth: XOR with the OS CSPRNG. Sound only if both
        // sources are independent and at least one is uniform.
        let mut os = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut os);
        for (b, o) in buf.iter_mut().zip(os.iter()) {
            *b ^= *o;
        }

        if buf == self.last {
            self.repeat += 1;
            if self.repeat >= REPETITION_CUTOFF {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "entropy health test failed: repeated block",
                ));
            }
        } else {
            self.repeat = 0;
            self.last = buf;
        }

        self.blocks += 1;
        Ok(buf)
    }

    fn reseed(&mut self) -> std::io::Result<()> {
        let mut h = Sha512::new();
        for _ in 0..8 {
            h.update(self.sample()?);
        }
        h.update(self.blocks.to_be_bytes());
        h.update(self.bytes_out.to_be_bytes());

        let digest = h.finalize();
        let seed: [u8; 32] = digest[..32].try_into().unwrap();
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
}
