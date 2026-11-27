//! Burned-range ledger for a pad.
//!
//! A pad byte may be consumed exactly once. The ledger records which ranges
//! have been claimed; a second claim of an overlapping range is rejected
//! (replay). Persistence is file-backed with a checksum and fsynced on
//! every claim.
//!
//! True rollback protection (refusing a restored older ledger) requires a
//! hardware monotonic counter; the [`MonotonicCounter`] trait is the
//! extension point for that. The provided [`FileCounter`] is a
//! best-effort, file-backed fallback.
//!
//! # Accepted limitations
//!
//! * **Rollback:** an attacker who restores an older but internally valid
//!   ledger can replay the pad ranges it has forgotten. Only a hardware
//!   monotonic counter fixes this.
//! * **Truncation:** an attacker who drops the final frames leaves no hole
//!   and no overlap, so "all frames consumed" and "the last frames were
//!   deleted" look identical. Detecting this needs an explicit
//!   end-of-stream marker or a frame count bound into the authenticated
//!   header; neither is implemented here.

use crate::pad::Direction;
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::PathBuf;

/// A half-open byte range `[start, end)` claimed from a pad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub enum LedgerError {
    /// The requested range overlaps an already-claimed range (replay).
    Overlap { start: usize, end: usize },
    /// Underlying I/O failure.
    Io(io::Error),
    /// Persisted ledger is corrupt or has a bad checksum.
    Corrupt(String),
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for LedgerError {}

impl From<io::Error> for LedgerError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Extension point for a monotonic counter (TPM NV counter in production).
pub trait MonotonicCounter {
    fn read(&self) -> u64;
    fn increment(&mut self, by: u64) -> io::Result<()>;
}

/// Best-effort file-backed counter. Refuses to move backwards within a
/// single process; cross-process rollback is not detectable here — that is
/// what a hardware counter is for.
pub struct FileCounter {
    path: PathBuf,
    value: u64,
}

impl FileCounter {
    pub fn new(path: PathBuf) -> io::Result<Self> {
        let value = if path.exists() {
            let bytes = fs::read(&path)?;
            if bytes.len() != 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "counter file has wrong length",
                ));
            }
            u64::from_be_bytes(bytes.try_into().unwrap())
        } else {
            0
        };
        Ok(Self { path, value })
    }
}

impl MonotonicCounter for FileCounter {
    fn read(&self) -> u64 {
        self.value
    }

    fn increment(&mut self, by: u64) -> io::Result<()> {
        let new = self.value.checked_add(by).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "counter overflow")
        })?;
        // Refuse to move backwards (rewind).
        if new < self.value {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "counter rewind refused",
            ));
        }
        crate::fsutil::write_atomic_sync(&self.path, &new.to_be_bytes())?;
        self.value = new;
        Ok(())
    }
}

const MAGIC: &[u8; 4] = b"LDG1";
const VERSION: u8 = 1;
const HEADER_FIXED: usize = 4 + 1 + 16 + 1 + 4; // magic, version, pad_id, direction, num_ranges
const RANGE_SIZE: usize = 8 + 8; // start, end

fn parse_ledger(bytes: &[u8]) -> Result<(Vec<Range>, usize), LedgerError> {
    if bytes.len() < HEADER_FIXED + 8 + 32 {
        return Err(LedgerError::Corrupt("truncated".into()));
    }
    if &bytes[0..4] != MAGIC {
        return Err(LedgerError::Corrupt("bad magic".into()));
    }
    if bytes[4] != VERSION {
        return Err(LedgerError::Corrupt("bad version".into()));
    }
    // bytes[5..21] pad_id, bytes[21] direction (not re-validated here)
    let num = u32::from_be_bytes(bytes[22..26].try_into().unwrap()) as usize;
    // Guard against overflow from a hostile range count.
    let expected_len = num
        .checked_mul(RANGE_SIZE)
        .and_then(|n| HEADER_FIXED.checked_add(n))
        .and_then(|n| n.checked_add(8 + 32))
        .ok_or_else(|| LedgerError::Corrupt("length overflow".into()))?;
    if bytes.len() != expected_len {
        return Err(LedgerError::Corrupt("length mismatch".into()));
    }

    let mut ranges = Vec::with_capacity(num);
    let mut off = HEADER_FIXED;
    for _ in 0..num {
        let start = u64::from_be_bytes(bytes[off..off + 8].try_into().unwrap()) as usize;
        let end = u64::from_be_bytes(bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        ranges.push(Range { start, end });
        off += RANGE_SIZE;
    }
    let high_water = u64::from_be_bytes(bytes[off..off + 8].try_into().unwrap()) as usize;
    off += 8;
    let stored_checksum = &bytes[off..off + 32];

    // Recompute checksum over everything before it.
    let mut h = Sha256::new();
    h.update(&bytes[..off]);
    let recomputed: [u8; 32] = h.finalize().into();
    if stored_checksum != recomputed {
        return Err(LedgerError::Corrupt("bad checksum".into()));
    }

    Ok((ranges, high_water))
}

fn serialize_ledger(
    pad_id: [u8; 16],
    direction: Direction,
    ranges: &[Range],
    high_water: usize,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIC);
    buf.push(VERSION);
    buf.extend_from_slice(&pad_id);
    buf.push(direction.as_u8());
    buf.extend_from_slice(&(ranges.len() as u32).to_be_bytes());
    for r in ranges {
        buf.extend_from_slice(&(r.start as u64).to_be_bytes());
        buf.extend_from_slice(&(r.end as u64).to_be_bytes());
    }
    buf.extend_from_slice(&(high_water as u64).to_be_bytes());

    let mut h = Sha256::new();
    h.update(&buf);
    let checksum: [u8; 32] = h.finalize().into();
    buf.extend_from_slice(&checksum);
    buf
}

/// A burned-range ledger for one pad.
#[derive(Debug)]
pub struct Ledger {
    pad_id: [u8; 16],
    direction: Direction,
    ranges: Vec<Range>,
    high_water: usize,
    path: PathBuf,
}

impl Ledger {
    /// Opens or creates a ledger for the given pad at `path`.
    pub fn new(pad_id: [u8; 16], direction: Direction, path: PathBuf) -> io::Result<Self> {
        if path.exists() {
            let bytes = fs::read(&path)?;
            let (ranges, high_water) = parse_ledger(&bytes).map_err(|e| match e {
                LedgerError::Corrupt(m) => io::Error::new(io::ErrorKind::InvalidData, m),
                LedgerError::Io(e) => e,
                LedgerError::Overlap { .. } => {
                    io::Error::new(io::ErrorKind::InvalidData, "unexpected overlap")
                }
            })?;
            Ok(Self {
                pad_id,
                direction,
                ranges,
                high_water,
                path,
            })
        } else {
            Ok(Self {
                pad_id,
                direction,
                ranges: Vec::new(),
                high_water: 0,
                path,
            })
        }
    }

    /// Claims `[start, start+len)` for consumption. Fails if it overlaps an
    /// already-claimed range (replay) or if persistence fails.
    pub fn claim(&mut self, start: usize, len: usize) -> Result<(), LedgerError> {
        let end = start.saturating_add(len);
        if self.ranges.iter().any(|r| r.start < end && start < r.end) {
            return Err(LedgerError::Overlap { start, end });
        }
        self.ranges.push(Range { start, end });
        if end > self.high_water {
            self.high_water = end;
        }
        self.persist()?;
        Ok(())
    }

    /// Whether `[start, start+len)` overlaps a claimed range.
    pub fn is_claimed(&self, start: usize, len: usize) -> bool {
        let end = start.saturating_add(len);
        self.ranges.iter().any(|r| r.start < end && start < r.end)
    }

    pub fn high_water(&self) -> usize {
        self.high_water
    }

    pub fn pad_id(&self) -> [u8; 16] {
        self.pad_id
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }

    pub fn ranges(&self) -> &[Range] {
        &self.ranges
    }

    /// Durably persists the ledger. Crash-safe: temp file -> fsync ->
    /// rename -> fsync parent dir. [`Ledger::claim`] does not return until
    /// this completes, so a caller that transmits after `claim` can never
    /// transmit a frame whose pad consumption is not durable.
    fn persist(&self) -> Result<(), LedgerError> {
        let bytes = serialize_ledger(self.pad_id, self.direction, &self.ranges, self.high_water);
        crate::fsutil::write_atomic_sync(&self.path, &bytes)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn temp_path(tag: &str) -> PathBuf {
        env::temp_dir().join(format!("ledger_{}_{}", tag, std::process::id()))
    }

    #[test]
    fn claim_succeeds_and_records_range() {
        let path = temp_path("claim");
        let _ = fs::remove_file(&path);
        let mut l = Ledger::new([1u8; 16], Direction::AtoB, path.clone()).unwrap();
        l.claim(0, 10).unwrap();
        assert!(l.is_claimed(0, 10));
        assert_eq!(l.high_water(), 10);
        assert_eq!(l.ranges().len(), 1);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn replay_of_same_range_is_rejected() {
        let path = temp_path("replay");
        let _ = fs::remove_file(&path);
        let mut l = Ledger::new([2u8; 16], Direction::AtoB, path.clone()).unwrap();
        l.claim(0, 10).unwrap();
        let err = l.claim(0, 10).unwrap_err();
        assert!(matches!(err, LedgerError::Overlap { .. }));
        fs::remove_file(&path).ok();
    }

    #[test]
    fn overlapping_range_is_rejected() {
        let path = temp_path("overlap");
        let _ = fs::remove_file(&path);
        let mut l = Ledger::new([3u8; 16], Direction::AtoB, path.clone()).unwrap();
        l.claim(5, 10).unwrap(); // [5,15)
        assert!(l.claim(12, 3).is_err()); // [12,15) overlaps
        assert!(l.claim(0, 6).is_err()); // [0,6) overlaps
        // Non-overlapping is fine.
        l.claim(15, 5).unwrap();
        fs::remove_file(&path).ok();
    }

    #[test]
    fn gap_is_allowed() {
        let path = temp_path("gap");
        let _ = fs::remove_file(&path);
        let mut l = Ledger::new([4u8; 16], Direction::AtoB, path.clone()).unwrap();
        l.claim(0, 4).unwrap();
        // Skip bytes [4,8), claim later range.
        l.claim(8, 4).unwrap();
        assert!(!l.is_claimed(4, 4));
        assert!(l.is_claimed(8, 4));
        fs::remove_file(&path).ok();
    }

    #[test]
    fn persists_and_reloads() {
        let path = temp_path("persist");
        let _ = fs::remove_file(&path);
        {
            let mut l = Ledger::new([5u8; 16], Direction::AtoB, path.clone()).unwrap();
            l.claim(0, 7).unwrap();
            l.claim(20, 3).unwrap();
        }
        let l2 = Ledger::new([5u8; 16], Direction::AtoB, path.clone()).unwrap();
        assert!(l2.is_claimed(0, 7));
        assert!(l2.is_claimed(20, 3));
        assert!(!l2.is_claimed(7, 1));
        assert_eq!(l2.high_water(), 23);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn corrupt_checksum_refused() {
        let path = temp_path("corrupt");
        let _ = fs::remove_file(&path);
        {
            let mut l = Ledger::new([6u8; 16], Direction::AtoB, path.clone()).unwrap();
            l.claim(0, 4).unwrap();
        }
        // Tamper with the file.
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let err = Ledger::new([6u8; 16], Direction::AtoB, path.clone()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn hostile_range_count_refused() {
        let path = temp_path("hostile");
        let _ = fs::remove_file(&path);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"LDG1");
        bytes.push(1);
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.push(0);
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 40]); // reach the minimum length
        fs::write(&path, &bytes).unwrap();

        let err = Ledger::new([9u8; 16], Direction::AtoB, path.clone()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn file_counter_increments_and_persists() {
        let path = temp_path("counter");
        let _ = fs::remove_file(&path);
        let mut c = FileCounter::new(path.clone()).unwrap();
        assert_eq!(c.read(), 0);
        c.increment(5).unwrap();
        assert_eq!(c.read(), 5);
        // Reload.
        let c2 = FileCounter::new(path.clone()).unwrap();
        assert_eq!(c2.read(), 5);
        fs::remove_file(&path).ok();
    }
}
