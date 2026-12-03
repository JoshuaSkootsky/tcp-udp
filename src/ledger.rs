//! Burned-range ledger for a pad, gated by a monotonic counter.
//!
//! A pad byte may be consumed exactly once. The ledger records which ranges
//! have been claimed; a second claim of an overlapping range is rejected
//! (replay). Persistence is file-backed with a checksum and fsynced on
//! every claim.
//!
//! # Counter contract
//!
//! [`Ledger::new`] requires a [`MonotonicCounter`] dedicated to this ledger
//! (one TPM/secure-element NV counter per pad, not a global counter shared
//! between ledgers). The ledger stores the counter value at its last durable
//! claim, and opening it requires an exact match:
//!
//! * a restored older ledger has a smaller stored value and is refused,
//! * a deleted ledger with an advanced counter is refused,
//! * a crash between the counter increment and the ledger write leaves the
//!   counter ahead and is refused (fail closed; re-provision the pad).
//!
//! [`Ledger::claim`] increments the counter **before** persisting the range.
//! A crash after the increment can burn a range that was never handed out,
//! which costs availability but never confidentiality. It cannot cause reuse:
//! the next open sees the mismatch and refuses to proceed.
//!
//! [`Ledger::new_insecure_file_counter`] is the explicit fallback for demos
//! and tests. A file-backed counter survives crashes but not an attacker with
//! write access, who can roll back both files together. It must not be used
//! where OTP confidentiality matters.
//!
//! # Accepted limitations
//!
//! * **The file is not authenticated.** The counter detects rollback to an
//!   older ledger, but a writer who can recompute the unkeyed checksum can
//!   forge a ledger carrying the current counter value with ranges omitted.
//!   Full tamper resistance needs TPM-sealed ledger storage or a counter that
//!   commits to the ledger content, not just a counter value stored beside it.
//! * **Truncation:** an attacker who drops the final frames leaves no hole
//!   and no overlap, so "all frames consumed" and "the last frames were
//!   deleted" look identical. Detecting this needs an explicit
//!   end-of-stream marker or a frame count bound into the authenticated
//!   header; neither is implemented here.
//! * **One writer:** the whole file is rewritten on each claim and there is
//!   no lock. Exactly one process may own a ledger path.

use crate::pad::Direction;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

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

/// How the counter backing a ledger is implemented. This is the mode a
/// deployment must **emit at startup** (roadmap item 1b): it tells an
/// operator which rollback guarantee they actually have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterMode {
    /// A TPM / secure-element NV counter. Cannot be rolled back by software;
    /// the counter is a floor and the ledger may be ahead of it, never
    /// behind.
    HardwareFloor,
    /// The explicitly insecure file-backed fallback. Survives crashes, not an
    /// attacker with write access, who can roll the counter back with the
    /// ledger.
    FileBacked,
    /// A custom counter implementation that did not report its mode. Consult
    /// that implementation before relying on any rollback guarantee.
    Unknown,
}

/// Extension point for a monotonic counter (TPM NV counter in production).
///
/// The counter must be dedicated to one ledger. `increment` must be durable
/// before it returns; a crash after it returns may leave the counter ahead of
/// the ledger, which is safe (fail closed) but requires re-provisioning.
pub trait MonotonicCounter: Send {
    fn read(&self) -> u64;
    fn increment(&mut self, by: u64) -> io::Result<()>;
    /// How this counter is backed, so callers can report (and refuse to
    /// over-claim) their rollback guarantee. Default: `Unknown`.
    fn mode(&self) -> CounterMode {
        CounterMode::Unknown
    }
}

/// Best-effort file-backed counter.
///
/// Refuses to move backwards within a single process; cross-process rollback
/// is not detectable here. This is the explicitly insecure fallback used by
/// the demo and tests, not a production counter.
#[derive(Debug)]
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

    fn mode(&self) -> CounterMode {
        CounterMode::FileBacked
    }

    fn increment(&mut self, by: u64) -> io::Result<()> {
        let new = self
            .value
            .checked_add(by)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "counter overflow"))?;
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
const VERSION: u8 = 2;
const HEADER_FIXED: usize = 4 + 1 + 16 + 1 + 4; // magic, version, pad_id, direction, num_ranges
const RANGE_SIZE: usize = 8 + 8; // start, end
const TAIL_LEN: usize = 8 + 8 + 32; // high_water, counter, checksum

/// Path of the counter file used by [`Ledger::new_insecure_file_counter`].
pub fn file_counter_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.counter", path.display()))
}

type ParsedLedger = ([u8; 16], Direction, Vec<Range>, usize, u64);

fn parse_ledger(bytes: &[u8]) -> Result<ParsedLedger, LedgerError> {
    if bytes.len() < HEADER_FIXED + TAIL_LEN {
        return Err(LedgerError::Corrupt("truncated".into()));
    }
    if &bytes[0..4] != MAGIC {
        return Err(LedgerError::Corrupt("bad magic".into()));
    }
    if bytes[4] != VERSION {
        return Err(LedgerError::Corrupt("bad version".into()));
    }
    let mut pad_id = [0u8; 16];
    pad_id.copy_from_slice(&bytes[5..21]);
    let direction = Direction::from_u8(bytes[21])
        .ok_or_else(|| LedgerError::Corrupt("bad direction".into()))?;
    let num = u32::from_be_bytes(bytes[22..26].try_into().unwrap()) as usize;
    // Guard against overflow from a hostile range count.
    let expected_len = num
        .checked_mul(RANGE_SIZE)
        .and_then(|n| HEADER_FIXED.checked_add(n))
        .and_then(|n| n.checked_add(TAIL_LEN))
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
    let counter = u64::from_be_bytes(bytes[off..off + 8].try_into().unwrap());
    off += 8;
    let stored_checksum = &bytes[off..off + 32];

    // Recompute checksum over everything before it.
    let mut h = Sha256::new();
    h.update(&bytes[..off]);
    let recomputed: [u8; 32] = h.finalize().into();
    if stored_checksum != recomputed {
        return Err(LedgerError::Corrupt("bad checksum".into()));
    }

    Ok((pad_id, direction, ranges, high_water, counter))
}

fn serialize_ledger(
    pad_id: [u8; 16],
    direction: Direction,
    ranges: &[Range],
    high_water: usize,
    counter: u64,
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
    buf.extend_from_slice(&counter.to_be_bytes());

    let mut h = Sha256::new();
    h.update(&buf);
    let checksum: [u8; 32] = h.finalize().into();
    buf.extend_from_slice(&checksum);
    buf
}

/// A burned-range ledger for one pad.
pub struct Ledger {
    pad_id: [u8; 16],
    direction: Direction,
    ranges: Vec<Range>,
    high_water: usize,
    counter_value: u64,
    counter: Box<dyn MonotonicCounter>,
    path: PathBuf,
}

impl fmt::Debug for Ledger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ledger")
            .field("pad_id", &self.pad_id)
            .field("direction", &self.direction)
            .field("ranges", &self.ranges)
            .field("high_water", &self.high_water)
            .field("counter", &self.counter_value)
            .field("path", &self.path)
            .finish()
    }
}

impl Ledger {
    /// Opens or creates a ledger, requiring a counter dedicated to it.
    ///
    /// The stored counter must equal the counter's current value. A mismatch
    /// is refused as a rollback or interrupted claim.
    pub fn new(
        pad_id: [u8; 16],
        direction: Direction,
        path: PathBuf,
        counter: Box<dyn MonotonicCounter>,
    ) -> io::Result<Self> {
        let counter_value = counter.read();
        if path.exists() {
            let bytes = fs::read(&path)?;
            let (stored_id, stored_direction, ranges, high_water, stored_counter) =
                parse_ledger(&bytes).map_err(|e| match e {
                    LedgerError::Corrupt(m) => io::Error::new(io::ErrorKind::InvalidData, m),
                    LedgerError::Io(e) => e,
                    LedgerError::Overlap { .. } => {
                        io::Error::new(io::ErrorKind::InvalidData, "unexpected overlap")
                    }
                })?;
            if stored_id != pad_id || stored_direction != direction {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ledger pad id or direction does not match",
                ));
            }
            if stored_counter != counter_value {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "ledger counter mismatch (stored {stored_counter}, counter {counter_value}): rollback or interrupted claim"
                    ),
                ));
            }
            Ok(Self {
                pad_id,
                direction,
                ranges,
                high_water,
                counter_value,
                counter,
                path,
            })
        } else {
            if counter_value != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ledger file is missing but its monotonic counter has advanced: rollback",
                ));
            }
            Ok(Self {
                pad_id,
                direction,
                ranges: Vec::new(),
                high_water: 0,
                counter_value: 0,
                counter,
                path,
            })
        }
    }

    /// Opens or creates a ledger with the file-backed counter.
    ///
    /// **Insecure:** an attacker with write access can roll back the ledger
    /// and the counter file together. Use [`Ledger::new`] with a hardware
    /// counter wherever OTP confidentiality matters.
    pub fn new_insecure_file_counter(
        pad_id: [u8; 16],
        direction: Direction,
        path: PathBuf,
    ) -> io::Result<Self> {
        let counter = FileCounter::new(file_counter_path(&path))?;
        Self::new(pad_id, direction, path, Box::new(counter))
    }

    /// Claims `[start, start+len)` for consumption. Fails if it overlaps an
    /// already-claimed range (replay) or if the counter or persistence fails.
    ///
    /// The counter is advanced before the range is persisted. A crash after
    /// the counter advance may burn a range, but cannot cause reuse.
    pub fn claim(&mut self, start: usize, len: usize) -> Result<(), LedgerError> {
        if len == 0 {
            return Err(LedgerError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot claim an empty range",
            )));
        }
        let end = start.checked_add(len).ok_or_else(|| {
            LedgerError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "claimed range overflows",
            ))
        })?;
        if self.ranges.iter().any(|r| r.start < end && start < r.end) {
            return Err(LedgerError::Overlap { start, end });
        }

        // Durable counter advance before anything is recorded or handed out.
        let expected = self.counter_value.checked_add(1).ok_or_else(|| {
            LedgerError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "monotonic counter overflow",
            ))
        })?;
        self.counter.increment(1)?;
        let new_value = self.counter.read();
        if new_value != expected {
            return Err(LedgerError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "monotonic counter advanced unexpectedly (expected {expected}, got {new_value})"
                ),
            )));
        }

        self.ranges.push(Range { start, end });
        if end > self.high_water {
            self.high_water = end;
        }
        self.counter_value = new_value;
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

    /// Counter value at the last durable claim.
    pub fn counter_value(&self) -> u64 {
        self.counter_value
    }

    /// How the backing counter is implemented; see [`CounterMode`].
    pub fn counter_mode(&self) -> CounterMode {
        self.counter.mode()
    }

    /// Durably persists the ledger. Crash-safe: temp file -> fsync ->
    /// rename -> fsync parent dir. [`Ledger::claim`] does not return until
    /// this completes, so a caller that consumes after `claim` can never
    /// consume a range whose retirement is not durable.
    fn persist(&self) -> Result<(), LedgerError> {
        let bytes = serialize_ledger(
            self.pad_id,
            self.direction,
            &self.ranges,
            self.high_water,
            self.counter_value,
        );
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

    fn clean(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(file_counter_path(path));
    }

    fn open(path: &Path, id: [u8; 16]) -> io::Result<Ledger> {
        Ledger::new_insecure_file_counter(id, Direction::AtoB, path.to_path_buf())
    }

    #[test]
    fn claim_succeeds_and_records_range() {
        let path = temp_path("claim");
        clean(&path);
        let mut l = open(&path, [1u8; 16]).unwrap();
        l.claim(0, 10).unwrap();
        assert!(l.is_claimed(0, 10));
        assert_eq!(l.high_water(), 10);
        assert_eq!(l.ranges().len(), 1);
        assert_eq!(l.counter_value(), 1);
        clean(&path);
    }

    #[test]
    fn replay_of_same_range_is_rejected() {
        let path = temp_path("replay");
        clean(&path);
        let mut l = open(&path, [2u8; 16]).unwrap();
        l.claim(0, 10).unwrap();
        let err = l.claim(0, 10).unwrap_err();
        assert!(matches!(err, LedgerError::Overlap { .. }));
        clean(&path);
    }

    #[test]
    fn overlapping_range_is_rejected() {
        let path = temp_path("overlap");
        clean(&path);
        let mut l = open(&path, [3u8; 16]).unwrap();
        l.claim(5, 10).unwrap(); // [5,15)
        assert!(l.claim(12, 3).is_err()); // [12,15) overlaps
        assert!(l.claim(0, 6).is_err()); // [0,6) overlaps
                                         // Non-overlapping is fine.
        l.claim(15, 5).unwrap();
        clean(&path);
    }

    #[test]
    fn gap_is_allowed() {
        let path = temp_path("gap");
        clean(&path);
        let mut l = open(&path, [4u8; 16]).unwrap();
        l.claim(0, 4).unwrap();
        // Skip bytes [4,8), claim later range.
        l.claim(8, 4).unwrap();
        assert!(!l.is_claimed(4, 4));
        assert!(l.is_claimed(8, 4));
        clean(&path);
    }

    #[test]
    fn persists_and_reloads() {
        let path = temp_path("persist");
        clean(&path);
        {
            let mut l = open(&path, [5u8; 16]).unwrap();
            l.claim(0, 7).unwrap();
            l.claim(20, 3).unwrap();
            assert_eq!(l.counter_value(), 2);
        }
        let l2 = open(&path, [5u8; 16]).unwrap();
        assert!(l2.is_claimed(0, 7));
        assert!(l2.is_claimed(20, 3));
        assert!(!l2.is_claimed(7, 1));
        assert_eq!(l2.high_water(), 23);
        assert_eq!(l2.counter_value(), 2);
        clean(&path);
    }

    #[test]
    fn corrupt_checksum_refused() {
        let path = temp_path("corrupt");
        clean(&path);
        {
            let mut l = open(&path, [6u8; 16]).unwrap();
            l.claim(0, 4).unwrap();
        }
        // Tamper with the file.
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let err = open(&path, [6u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        clean(&path);
    }

    #[test]
    fn hostile_range_count_refused() {
        let path = temp_path("hostile");
        clean(&path);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION);
        bytes.extend_from_slice(&[0u8; 16]);
        bytes.push(0);
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        bytes.extend_from_slice(&[0u8; TAIL_LEN]); // reach the minimum length
        fs::write(&path, &bytes).unwrap();

        let err = open(&path, [9u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        clean(&path);
    }

    #[test]
    fn rollback_to_an_older_ledger_is_refused() {
        let path = temp_path("rollback");
        clean(&path);
        let old_bytes;
        {
            let mut l = open(&path, [7u8; 16]).unwrap();
            l.claim(0, 4).unwrap();
            old_bytes = fs::read(&path).unwrap();
            l.claim(8, 4).unwrap();
        }
        // Restore the older valid ledger while the counter stays advanced.
        fs::write(&path, &old_bytes).unwrap();
        let err = open(&path, [7u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("rollback"));
        clean(&path);
    }

    #[test]
    fn deleted_ledger_with_an_advanced_counter_is_refused() {
        let path = temp_path("deleted");
        clean(&path);
        {
            let mut l = open(&path, [8u8; 16]).unwrap();
            l.claim(0, 4).unwrap();
        }
        fs::remove_file(&path).unwrap();
        let err = open(&path, [8u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        clean(&path);
    }

    #[test]
    fn ledger_for_another_pad_is_refused() {
        let path = temp_path("wrong_pad");
        clean(&path);
        {
            let mut l = open(&path, [14u8; 16]).unwrap();
            l.claim(0, 4).unwrap();
        }
        let err = open(&path, [15u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        clean(&path);
    }

    #[test]
    fn empty_claim_is_refused() {
        let path = temp_path("empty_claim");
        clean(&path);
        let mut l = open(&path, [16u8; 16]).unwrap();
        assert!(l.claim(0, 0).is_err());
        assert!(l.ranges().is_empty());
        assert_eq!(l.counter_value(), 0);
        clean(&path);
    }

    #[test]
    fn interrupted_claim_with_counter_ahead_is_refused() {
        let path = temp_path("interrupted");
        clean(&path);
        {
            let mut l = open(&path, [9u8; 16]).unwrap();
            l.claim(0, 4).unwrap();
        }
        // Simulate a crash after the counter advance but before the ledger
        // write: advance the counter without touching the ledger.
        let mut counter = FileCounter::new(file_counter_path(&path)).unwrap();
        counter.increment(1).unwrap();
        let err = open(&path, [9u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        clean(&path);
    }

    #[test]
    fn overlap_does_not_advance_the_counter() {
        let path = temp_path("no_advance");
        clean(&path);
        let mut l = open(&path, [10u8; 16]).unwrap();
        l.claim(0, 4).unwrap();
        assert_eq!(l.counter_value(), 1);
        assert!(l.claim(0, 4).is_err());
        assert_eq!(l.counter_value(), 1);
        let counter = FileCounter::new(file_counter_path(&path)).unwrap();
        assert_eq!(counter.read(), 1);
        clean(&path);
    }

    struct FailingCounter;
    impl MonotonicCounter for FailingCounter {
        fn read(&self) -> u64 {
            0
        }
        fn increment(&mut self, _by: u64) -> io::Result<()> {
            Err(io::Error::other("injected counter failure"))
        }
    }

    #[test]
    fn counter_failure_blocks_the_claim() {
        let path = temp_path("counter_fail");
        clean(&path);
        let mut l = Ledger::new(
            [11u8; 16],
            Direction::AtoB,
            path.clone(),
            Box::new(FailingCounter),
        )
        .unwrap();
        assert!(l.claim(0, 4).is_err());
        assert!(l.ranges().is_empty());
        assert_eq!(l.high_water(), 0);
        clean(&path);
    }

    struct StuckCounter;
    impl MonotonicCounter for StuckCounter {
        fn read(&self) -> u64 {
            0
        }
        fn increment(&mut self, _by: u64) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn counter_that_does_not_advance_blocks_the_claim() {
        let path = temp_path("counter_stuck");
        clean(&path);
        let mut l = Ledger::new(
            [12u8; 16],
            Direction::AtoB,
            path.clone(),
            Box::new(StuckCounter),
        )
        .unwrap();
        assert!(l.claim(0, 4).is_err());
        assert!(l.ranges().is_empty());
        clean(&path);
    }

    #[test]
    fn range_overflow_is_refused() {
        let path = temp_path("overflow");
        clean(&path);
        let mut l = open(&path, [13u8; 16]).unwrap();
        assert!(l.claim(usize::MAX, 1).is_err());
        assert!(l.ranges().is_empty());
        clean(&path);
    }

    #[test]
    fn corrupt_counter_file_is_refused() {
        // The torn-write question, answered mechanically: rename atomicity
        // means the counter file is always the old value or the new one,
        // never a mix, so a torn-earlier state cannot occur. The corruption
        // case that CAN occur is a garbage or truncated file, and it must
        // fail closed at load rather than being read as a counter value.
        let path = temp_path("corrupt_counter");
        clean(&path);
        {
            let mut l = open(&path, [18u8; 16]).unwrap();
            l.claim(0, 64).unwrap();
        }
        // Truncated counter: seven bytes where eight are required.
        fs::write(file_counter_path(&path), [0u8; 7]).unwrap();
        let err = FileCounter::new(file_counter_path(&path)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // And through the ledger's own load path, so the whole artifact
        // fails closed on a corrupt counter, not just the counter type.
        let err = open(&path, [18u8; 16]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        clean(&path);
    }

    #[test]
    fn file_counter_increments_and_persists() {
        let path = temp_path("counter");
        clean(&path);
        let mut c = FileCounter::new(path.clone()).unwrap();
        assert_eq!(c.read(), 0);
        c.increment(5).unwrap();
        assert_eq!(c.read(), 5);
        // Reload.
        let c2 = FileCounter::new(path.clone()).unwrap();
        assert_eq!(c2.read(), 5);
        clean(&path);
    }
}
