//! On-disk pad format.
//!
//! Layout (all integers big-endian):
//! ```text
//! [4]  magic "OTP1"
//! [1]  version (2)
//! [16] pad_id
//! [1]  direction (0=AtoB, 1=BtoA)
//! [8]  total_len
//! [8]  created_at (unix seconds)
//! [8]  epoch (bundle generation this pad belongs to)
//! [32] commitment (SHA-256 of "tcp-udp padfile commitment v2"
//!       || epoch || pad_id || direction || total_len || created_at || body)
//! [total_len] body
//! ```
//!
//! The commitment binds the **direction**: a pad accepted for A→B cannot be
//! replayed as the B→A pad, which would be a two-time pad. The **epoch**
//! binds the pad to one bundle generation, so a pad pair cannot be silently
//! carried into a different signed bundle. Version 1 files (no epoch, no
//! domain separator) are refused.
//!
//! The commitment is recomputed from the file's own fields; the bundle
//! verifier then checks the file's epoch against the manifest's signed
//! epoch (see `bundle::VerifiedBundle::check_pad_meta`).

use crate::pad::{Direction, Pad, PadId};
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

const MAGIC: &[u8; 4] = b"OTP1";
const VERSION: u8 = 2;
const COMMITMENT_DOMAIN: &[u8] = b"tcp-udp padfile commitment v2";
const HEADER_LEN: usize = 4 + 1 + 16 + 1 + 8 + 8 + 8 + 32; // 78

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PadMeta {
    pub id: PadId,
    pub direction: Direction,
    pub total_len: usize,
    pub created_at: u64,
    /// Bundle generation this pad was provisioned for.
    pub epoch: u64,
    pub commitment: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum PadFileError {
    Truncated,
    BadMagic,
    BadVersion,
    BadDirection,
    LengthMismatch,
    BadCommitment,
}

impl std::fmt::Display for PadFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for PadFileError {}

fn compute_commitment(
    epoch: u64,
    id: PadId,
    direction: Direction,
    total_len: usize,
    created_at: u64,
    body: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COMMITMENT_DOMAIN);
    h.update(epoch.to_be_bytes());
    h.update(id);
    h.update([direction.as_u8()]);
    h.update(total_len.to_be_bytes());
    h.update(created_at.to_be_bytes());
    h.update(body);
    h.finalize().into()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Generates a pad: fills `size` bytes from `rng`, computes the commitment,
/// and returns the in-memory [`Pad`], the serialized file bytes, and the
/// commitment (for out-of-band delivery to the peer).
///
/// `epoch` is the bundle generation this pad belongs to; the verifier
/// refuses the pad against any bundle with a different epoch.
pub fn create<R: rand::RngCore>(
    id: PadId,
    direction: Direction,
    size: usize,
    epoch: u64,
    rng: &mut R,
) -> (Pad, Vec<u8>, [u8; 32]) {
    let mut body = vec![0u8; size];
    rng.fill_bytes(&mut body);

    let created_at = now_unix();
    let commitment = compute_commitment(epoch, id, direction, size, created_at, &body);

    let mut file = Vec::with_capacity(HEADER_LEN + size);
    file.extend_from_slice(MAGIC);
    file.push(VERSION);
    file.extend_from_slice(&id);
    file.push(direction.as_u8());
    file.extend_from_slice(&(size as u64).to_be_bytes());
    file.extend_from_slice(&created_at.to_be_bytes());
    file.extend_from_slice(&epoch.to_be_bytes());
    file.extend_from_slice(&commitment);
    file.extend_from_slice(&body);

    let pad = Pad::from_bytes(body, id, direction);
    (pad, file, commitment)
}

/// Parses and verifies a pad file. Returns the [`Pad`] (cursor at 0) and
/// its metadata. Fails on bad magic/version/direction, length mismatch, or
/// commitment mismatch.
pub fn parse(bytes: &[u8]) -> Result<(Pad, PadMeta), PadFileError> {
    if bytes.len() < HEADER_LEN {
        return Err(PadFileError::Truncated);
    }
    if &bytes[0..4] != MAGIC {
        return Err(PadFileError::BadMagic);
    }
    if bytes[4] != VERSION {
        return Err(PadFileError::BadVersion);
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[5..21]);
    let direction = Direction::from_u8(bytes[21]).ok_or(PadFileError::BadDirection)?;
    let total_len = usize::try_from(u64::from_be_bytes(bytes[22..30].try_into().unwrap()))
        .map_err(|_| PadFileError::LengthMismatch)?;
    let created_at = u64::from_be_bytes(bytes[30..38].try_into().unwrap());
    let epoch = u64::from_be_bytes(bytes[38..46].try_into().unwrap());
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&bytes[46..78]);

    // Guard against overflow from a hostile length field.
    let expected = HEADER_LEN
        .checked_add(total_len)
        .ok_or(PadFileError::LengthMismatch)?;
    if bytes.len() != expected {
        return Err(PadFileError::LengthMismatch);
    }
    let body = &bytes[HEADER_LEN..];

    let recomputed = compute_commitment(epoch, id, direction, total_len, created_at, body);
    if commitment != recomputed {
        return Err(PadFileError::BadCommitment);
    }

    let pad = Pad::from_bytes(body.to_vec(), id, direction);
    let meta = PadMeta {
        id,
        direction,
        total_len,
        created_at,
        epoch,
        commitment,
    };
    Ok((pad, meta))
}

/// Writes `bytes` to `path` and fsyncs. Use for pad files and any other
/// data that must survive a crash.
pub fn write_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::fsutil::write_sync(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::EntropySource;

    const EPOCH: u64 = 7;

    #[test]
    fn round_trip_create_parse() {
        let mut rng = EntropySource::new().unwrap();
        let id = [5u8; 16];
        let (pad, file, commitment) = create(id, Direction::AtoB, 128, EPOCH, &mut rng);
        assert_eq!(pad.total_len(), 128);

        let (parsed, meta) = parse(&file).unwrap();
        assert_eq!(parsed.total_len(), 128);
        assert_eq!(parsed.id(), id);
        assert_eq!(parsed.direction(), Direction::AtoB);
        assert_eq!(meta.commitment, commitment);
    }

    #[test]
    fn commitment_mismatch_is_rejected() {
        let mut rng = EntropySource::new().unwrap();
        let id = [7u8; 16];
        let (_pad, mut file, _c) = create(id, Direction::BtoA, 64, EPOCH, &mut rng);
        // Flip a body byte -> commitment no longer matches.
        let last = file.len() - 1;
        file[last] ^= 0x01;
        assert!(matches!(parse(&file), Err(PadFileError::BadCommitment)));
    }

    #[test]
    fn commitment_covers_header_fields() {
        let mut rng = EntropySource::new().unwrap();
        let (_pad, file, _c) = create([9u8; 16], Direction::AtoB, 32, EPOCH, &mut rng);

        // Direction is a valid value after tampering, so only the commitment
        // can catch it.
        let mut tampered = file.clone();
        tampered[21] = Direction::BtoA.as_u8();
        assert!(matches!(parse(&tampered), Err(PadFileError::BadCommitment)));

        // Pad id is also part of the commitment pre-image.
        let mut tampered = file.clone();
        tampered[5] ^= 0x01;
        assert!(matches!(parse(&tampered), Err(PadFileError::BadCommitment)));

        // Creation time too.
        let mut tampered = file.clone();
        tampered[30] ^= 0x01;
        assert!(matches!(parse(&tampered), Err(PadFileError::BadCommitment)));

        // And the epoch: a pad cannot be silently re-badged as belonging to
        // a different bundle generation.
        let mut tampered = file.clone();
        tampered[38] ^= 0x01;
        assert!(matches!(parse(&tampered), Err(PadFileError::BadCommitment)));
    }

    #[test]
    fn bad_magic_rejected() {
        let mut rng = EntropySource::new().unwrap();
        let (_pad, mut file, _c) = create([1u8; 16], Direction::AtoB, 16, EPOCH, &mut rng);
        file[0] = b'X';
        assert!(matches!(parse(&file), Err(PadFileError::BadMagic)));
    }

    #[test]
    fn truncated_rejected() {
        let bytes = [0u8; 10];
        assert!(matches!(parse(&bytes), Err(PadFileError::Truncated)));
    }

    #[test]
    fn length_mismatch_rejected() {
        let mut rng = EntropySource::new().unwrap();
        let (_pad, mut file, _c) = create([2u8; 16], Direction::AtoB, 16, EPOCH, &mut rng);
        file.pop(); // drop a body byte
        assert!(matches!(parse(&file), Err(PadFileError::LengthMismatch)));
    }

    #[test]
    fn write_sync_round_trips() {
        let mut rng = EntropySource::new().unwrap();
        let (_pad, file, _c) = create([3u8; 16], Direction::AtoB, 32, EPOCH, &mut rng);
        let path = std::env::temp_dir().join(format!("padfile_write_{}", std::process::id()));
        write_sync(&path, &file).unwrap();
        let read = std::fs::read(&path).unwrap();
        assert_eq!(read, file);
        std::fs::remove_file(&path).ok();
    }
}
