//! Durable pad consumption.
//!
//! [`PadSource`] owns a [`Pad`] and its [`Ledger`] and is the only public way
//! to take pad bytes. It claims a range durably before handing out the bytes,
//! so a caller cannot accidentally consume pad material whose retirement was
//! not persisted. The underlying [`Pad::take`](crate::pad::Pad::take) and
//! [`Pad::take_at`](crate::pad::Pad::take_at) are crate-private.
//!
//! The sender uses [`PadSource::retire`] (sequential); the receiver uses
//! [`PadSource::retire_at`] (explicit offset, for UDP reordering). Both paths
//! go through the ledger's counter-gated claim.

use std::fmt;

use crate::ledger::{Ledger, LedgerError, Range};
use crate::pad::{Direction, Pad, PadError, PadId};

/// Errors returned by [`PadSource`].
#[derive(Debug)]
pub enum PadSourceError {
    /// Pad id or direction does not match the ledger.
    Mismatch,
    /// The durable claim failed.
    Ledger(LedgerError),
    /// The requested range is outside the pad or the pad is exhausted.
    Pad(PadError),
}

impl fmt::Display for PadSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mismatch => write!(f, "pad and ledger do not describe the same pad"),
            Self::Ledger(e) => write!(f, "ledger error: {e}"),
            Self::Pad(e) => write!(f, "pad error: {e}"),
        }
    }
}

impl std::error::Error for PadSourceError {}

impl From<LedgerError> for PadSourceError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}

impl From<PadError> for PadSourceError {
    fn from(e: PadError) -> Self {
        Self::Pad(e)
    }
}

/// A pad paired with its durable ledger.
pub struct PadSource {
    pad: Pad,
    ledger: Ledger,
}

impl PadSource {
    /// Wraps a pad and ledger after checking that they agree.
    ///
    /// If the ledger already records spent ranges, the pad cursor is advanced
    /// past them (burning holes left by lost frames) before any new range is
    /// served.
    pub fn new(mut pad: Pad, ledger: Ledger) -> Result<Self, PadSourceError> {
        if pad.id() != ledger.pad_id() || pad.direction() != ledger.direction() {
            return Err(PadSourceError::Mismatch);
        }
        let high = ledger.high_water();
        if high > 0 {
            pad.burn_through(high).map_err(PadSourceError::Pad)?;
        }
        Ok(Self { pad, ledger })
    }

    pub fn id(&self) -> PadId {
        self.pad.id()
    }

    pub fn direction(&self) -> Direction {
        self.pad.direction()
    }

    /// Cursor for sequential (sender-side) consumption.
    pub fn offset(&self) -> usize {
        self.pad.offset()
    }

    pub fn remaining(&self) -> usize {
        self.pad.remaining()
    }

    pub fn total_len(&self) -> usize {
        self.pad.total_len()
    }

    pub fn high_water(&self) -> usize {
        self.ledger.high_water()
    }

    pub fn ledger_ranges(&self) -> &[Range] {
        self.ledger.ranges()
    }

    pub fn counter_value(&self) -> u64 {
        self.ledger.counter_value()
    }

    /// How the ledger's counter is backed — the rollback guarantee this
    /// deployment actually has. Surface this; do not assume it.
    pub fn counter_mode(&self) -> crate::ledger::CounterMode {
        self.ledger.counter_mode()
    }

    /// Whether `[offset, offset+len)` was already durably retired.
    ///
    /// Cheap (in-memory range scan) and public so the receiver can reject a
    /// known-spent range **before** spending AEAD work on it. Pad offsets are
    /// public on the wire, so answering this early leaks nothing an
    /// eavesdropper does not already know.
    pub fn is_retired(&self, offset: usize, len: usize) -> bool {
        self.ledger.is_claimed(offset, len)
    }

    /// Durably retires the next `len` bytes and returns them.
    ///
    /// The ledger claim (including its counter advance) completes before the
    /// bytes are handed out. A failure leaves the pad unread and the session
    /// in a failed state at the caller.
    pub fn retire(&mut self, len: usize) -> Result<Vec<u8>, PadSourceError> {
        if len > self.pad.remaining() {
            return Err(PadSourceError::Pad(PadError::Exhausted {
                needed: len,
                left: self.pad.remaining(),
            }));
        }
        let offset = self.pad.offset();
        self.ledger.claim(offset, len)?;
        self.pad.take(len).map_err(PadSourceError::Pad)
    }

    /// Durably retires `[offset, offset+len)` and returns those bytes.
    ///
    /// Used by the receiver for out-of-order frames. The ledger rejects a
    /// repeated or overlapping range before the pad is read.
    pub fn retire_at(&mut self, offset: usize, len: usize) -> Result<Vec<u8>, PadSourceError> {
        let end = offset
            .checked_add(len)
            .ok_or(PadSourceError::Pad(PadError::Exhausted {
                needed: len,
                left: 0,
            }))?;
        if end > self.pad.total_len() {
            return Err(PadSourceError::Pad(PadError::Exhausted {
                needed: len,
                left: self.pad.total_len().saturating_sub(offset),
            }));
        }

        self.ledger.claim(offset, len)?;
        self.pad.take_at(offset, len).map_err(PadSourceError::Pad)
    }
}

impl fmt::Debug for PadSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PadSource")
            .field("pad", &self.pad)
            .field("ledger", &self.ledger)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{file_counter_path, Ledger, MonotonicCounter};
    use std::fs;
    use std::io;
    use std::path::PathBuf;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("padsource_{}_{}", tag, std::process::id()))
    }

    fn clean(path: &std::path::Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(file_counter_path(path));
    }

    fn source(tag: &str, size: usize, id: [u8; 16]) -> PadSource {
        let path = temp_path(tag);
        clean(&path);
        let pad = Pad::from_bytes(vec![0x5A; size], id, Direction::AtoB);
        let ledger = Ledger::new_insecure_file_counter(id, Direction::AtoB, path).unwrap();
        PadSource::new(pad, ledger).unwrap()
    }

    #[test]
    fn retire_claims_before_returning_bytes() {
        let mut s = source("retire", 64, [1u8; 16]);
        assert_eq!(s.offset(), 0);
        assert_eq!(s.counter_value(), 0);
        let bytes = s.retire(16).unwrap();
        assert_eq!(bytes, vec![0x5A; 16]);
        assert_eq!(s.offset(), 16);
        assert_eq!(s.counter_value(), 1);
        assert_eq!(s.ledger_ranges().len(), 1);
    }

    #[test]
    fn retire_at_serves_out_of_order_ranges() {
        let mut s = source("at", 64, [2u8; 16]);
        s.retire_at(32, 16).unwrap();
        assert_eq!(s.offset(), 48);
        // An earlier range is still available if the ledger has not seen it.
        s.retire_at(0, 16).unwrap();
        assert_eq!(s.offset(), 48);
    }

    #[test]
    fn repeated_range_is_refused() {
        let mut s = source("repeat", 64, [3u8; 16]);
        s.retire_at(0, 16).unwrap();
        assert!(matches!(
            s.retire_at(0, 16),
            Err(PadSourceError::Ledger(LedgerError::Overlap { .. }))
        ));
    }

    #[test]
    fn out_of_bounds_is_refused_before_claiming() {
        let mut s = source("oob", 32, [4u8; 16]);
        assert!(matches!(
            s.retire_at(24, 16),
            Err(PadSourceError::Pad(PadError::Exhausted { .. }))
        ));
        assert!(s.ledger_ranges().is_empty());
        assert_eq!(s.counter_value(), 0);
    }

    #[test]
    fn mismatch_is_refused() {
        let path = temp_path("mismatch");
        clean(&path);
        let pad = Pad::from_bytes(vec![0u8; 16], [1u8; 16], Direction::AtoB);
        let ledger =
            Ledger::new_insecure_file_counter([2u8; 16], Direction::AtoB, path.clone()).unwrap();
        assert!(matches!(
            PadSource::new(pad, ledger),
            Err(PadSourceError::Mismatch)
        ));
        clean(&path);
    }

    #[test]
    fn crash_between_persist_and_use_burns_the_range() {
        // Fault injection: the sender durably claimed [0,64) and the process
        // died before the bytes were consumed or transmitted. On resume the
        // claimed range must be burned, never re-served — burning costs
        // availability, re-serving costs confidentiality.
        let path = temp_path("crash_persist");
        clean(&path);
        {
            let mut ledger =
                Ledger::new_insecure_file_counter([8u8; 16], Direction::AtoB, path.clone())
                    .unwrap();
            ledger.claim(0, 64).unwrap();
        }

        let pad = Pad::from_bytes(vec![0x5A; 256], [8u8; 16], Direction::AtoB);
        let ledger =
            Ledger::new_insecure_file_counter([8u8; 16], Direction::AtoB, path.clone()).unwrap();
        let mut s = PadSource::new(pad, ledger).unwrap();

        // The claimed range is burned on resume, and fresh material starts
        // after it.
        assert_eq!(s.offset(), 64);
        assert!(s.is_retired(0, 64));
        let bytes = s.retire(64).unwrap();
        assert_eq!(bytes, vec![0x5A; 64]);
        clean(&path);
    }

    #[test]
    fn concurrent_claims_land_exactly_at_capacity() {
        // Concurrency answer: PadSource is Send but not Sync (its counter is
        // Send-only), so threads must serialize through a lock — and a lock is
        // sufficient. Four threads each retire sixteen 64-byte ranges through
        // one Mutex and the ledger lands exactly at capacity: no double-claim,
        // nothing past the end, the classic off-by-one nowhere to live.
        use std::sync::{Arc, Mutex};
        const THREADS: usize = 4;
        const FRAMES: usize = 16;
        const FRAME_BYTES: usize = 64;
        let total = THREADS * FRAMES * FRAME_BYTES;

        let path = temp_path("concurrent");
        clean(&path);
        let pad = Pad::from_bytes(vec![0x5A; total], [9u8; 16], Direction::AtoB);
        let ledger =
            Ledger::new_insecure_file_counter([9u8; 16], Direction::AtoB, path.clone()).unwrap();
        let shared = Arc::new(Mutex::new(PadSource::new(pad, ledger).unwrap()));

        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let shared = Arc::clone(&shared);
            handles.push(std::thread::spawn(move || {
                for _ in 0..FRAMES {
                    shared
                        .lock()
                        .expect("poisoned")
                        .retire(FRAME_BYTES)
                        .expect("claim failed");
                }
            }));
        }
        for h in handles {
            h.join().expect("thread panicked");
        }

        let s = shared.lock().expect("poisoned");
        assert_eq!(s.remaining(), 0);
        assert_eq!(s.offset(), total);
        assert_eq!(s.high_water(), total);
        assert_eq!(s.ledger_ranges().len(), THREADS * FRAMES);
        assert_eq!(s.counter_value(), (THREADS * FRAMES) as u64);
        // No overlaps ever occurred: every range is distinct and exact.
        let mut sorted: Vec<_> = s.ledger_ranges().to_vec();
        sorted.sort_by_key(|r| r.start);
        for pair in sorted.windows(2) {
            assert!(pair[0].end <= pair[1].start, "ranges overlap");
        }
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
    fn claim_failure_does_not_consume_pad() {
        let path = temp_path("claim_fail");
        clean(&path);
        let pad = Pad::from_bytes(vec![0x5A; 64], [6u8; 16], Direction::AtoB);
        let ledger = Ledger::new(
            [6u8; 16],
            Direction::AtoB,
            path.clone(),
            Box::new(FailingCounter),
        )
        .unwrap();
        let mut s = PadSource::new(pad, ledger).unwrap();

        assert!(s.retire(16).is_err());
        assert_eq!(s.remaining(), 64);
        assert_eq!(s.offset(), 0);
        assert!(s.ledger_ranges().is_empty());
        clean(&path);
    }

    #[test]
    fn resume_advances_past_claimed_ranges() {
        let path = temp_path("resume");
        clean(&path);
        {
            let pad = Pad::from_bytes(vec![0x5A; 64], [5u8; 16], Direction::AtoB);
            let ledger =
                Ledger::new_insecure_file_counter([5u8; 16], Direction::AtoB, path.clone())
                    .unwrap();
            let mut s = PadSource::new(pad, ledger).unwrap();
            s.retire(16).unwrap();
        }
        let pad = Pad::from_bytes(vec![0x5A; 64], [5u8; 16], Direction::AtoB);
        let ledger =
            Ledger::new_insecure_file_counter([5u8; 16], Direction::AtoB, path.clone()).unwrap();
        let s = PadSource::new(pad, ledger).unwrap();
        assert_eq!(s.offset(), 16);
        assert_eq!(s.high_water(), 16);
        clean(&path);
    }
}
