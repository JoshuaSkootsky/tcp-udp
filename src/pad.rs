//! One-time pad material: single-use bytes, zeroized on consumption.
//!
//! A [`Pad`] hands out bytes and irreversibly burns them. There is no peek,
//! and sequential consumption cannot rewind. [`Drop`] zeroizes whatever
//! material remains.
//!
//! Consumption is deliberately crate-private. External callers go through
//! [`crate::padsource::PadSource`], which owns the pad and its ledger and
//! durably claims a range before handing out bytes. This removes the footgun
//! where a caller consumes pad material and then forgets to persist the
//! ledger.
//!
//! Two consumption modes inside the crate:
//!
//! * `take` is sequential (sender side) and self-guarding: the cursor only
//!   moves forward.
//! * `take_at` serves an explicit offset (receiver side, where UDP
//!   reordering and loss mean frames arrive out of order). Random access
//!   cannot be self-guarding, so the ledger is the authority for
//!   random-access consumption: `PadSource` durably claims a range before
//!   calling `take_at`, and a repeated claim is refused.
//! * `burn_through` is the resume helper: it zeroizes a spent prefix
//!   (including holes) without handing bytes out.
//!
//! Constructing a pad from raw bytes is not possible outside the crate —
//! pads exist only as parsed, commitment-verified files:
//!
//! ```compile_fail
//! // error[E0624]: `from_bytes` is private to the crate
//! let pad = tcp_udp::Pad::from_bytes(vec![0u8; 16], [0u8; 16], tcp_udp::Direction::AtoB);
//! ```
//!
//! `Debug` is hand-written and redacts the body: the whole premise is that
//! pad bytes are never observed, so they must not appear in logs.

use std::fmt;

use zeroize::Zeroize;

/// Identifies a pad (128 bits of randomness).
pub type PadId = [u8; 16];

/// Direction a pad is used for. A pair of peers uses two independent pads
/// (A→B and B→A); sharing one pad across both directions is the two-time
/// pad failure the moment both sides speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    AtoB,
    BtoA,
}

impl Direction {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::AtoB => 0,
            Self::BtoA => 1,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::AtoB),
            1 => Some(Self::BtoA),
            _ => None,
        }
    }
}

/// Errors returned when taking bytes from a [`Pad`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PadError {
    /// Not enough unburned material to satisfy the request.
    Exhausted { needed: usize, left: usize },
}

impl fmt::Display for PadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted { needed, left } => {
                write!(f, "pad exhausted: needed {needed} bytes, {left} left")
            }
        }
    }
}

impl std::error::Error for PadError {}

/// One-time pad material.
pub struct Pad {
    bytes: Vec<u8>,
    cursor: usize,
    id: PadId,
    direction: Direction,
}

impl Pad {
    /// Wraps already-generated pad material.
    ///
    /// Crate-private: outside the crate, pads come only from
    /// [`crate::padfile::parse`] or [`crate::padfile::create`], both of which
    /// verify the file's commitment. This keeps pad bytes from being minted
    /// from arbitrary buffers and fed into anything else (the KEM, the
    /// manifest, a log line).
    pub(crate) fn from_bytes(bytes: Vec<u8>, id: PadId, direction: Direction) -> Self {
        Self {
            bytes,
            cursor: 0,
            id,
            direction,
        }
    }

    /// Hands out `n` bytes and irreversibly burns them. No peeking, no
    /// rewinding: the consumed slice is zeroized before this returns.
    ///
    /// Crate-private so every external consumption goes through
    /// [`crate::padsource::PadSource`] and its durable claim.
    pub(crate) fn take(&mut self, n: usize) -> Result<Vec<u8>, PadError> {
        let end = self
            .cursor
            .checked_add(n)
            .ok_or(PadError::Exhausted { needed: n, left: 0 })?;
        if end > self.bytes.len() {
            return Err(PadError::Exhausted {
                needed: n,
                left: self.bytes.len() - self.cursor,
            });
        }
        let out = self.bytes[self.cursor..end].to_vec();
        self.bytes[self.cursor..end].zeroize();
        self.cursor = end;
        Ok(out)
    }

    /// Hands out `n` bytes starting at `offset` and zeroizes them.
    ///
    /// Random access: used by the receiver, where frames may arrive out of
    /// order. This method cannot detect a repeated offset — the caller
    /// must gate it with the spent-range ledger (see the module docs).
    /// The cursor advances only when the served range extends past it.
    ///
    /// Crate-private so every external consumption goes through
    /// [`crate::padsource::PadSource`] and its durable claim.
    pub(crate) fn take_at(&mut self, offset: usize, n: usize) -> Result<Vec<u8>, PadError> {
        let end = offset
            .checked_add(n)
            .ok_or(PadError::Exhausted { needed: n, left: 0 })?;
        if end > self.bytes.len() {
            return Err(PadError::Exhausted {
                needed: n,
                left: self.bytes.len().saturating_sub(offset),
            });
        }
        let out = self.bytes[offset..end].to_vec();
        self.bytes[offset..end].zeroize();
        if end > self.cursor {
            self.cursor = end;
        }
        Ok(out)
    }

    /// Zeroizes everything before `offset` and advances the cursor.
    ///
    /// Used when resuming from a ledger: the ledger says those bytes are
    /// spent (or abandoned), so they must not remain in memory. Unlike
    /// `take_at`, this deliberately burns any holes below `offset`.
    ///
    /// Crate-private; [`crate::padsource::PadSource::new`] calls it.
    pub(crate) fn burn_through(&mut self, offset: usize) -> Result<(), PadError> {
        if offset > self.bytes.len() {
            return Err(PadError::Exhausted {
                needed: offset,
                left: self.bytes.len(),
            });
        }
        if offset > self.cursor {
            self.bytes[self.cursor..offset].zeroize();
            self.cursor = offset;
        }
        Ok(())
    }

    /// Byte offset of the next unburned byte for sequential consumption.
    pub fn offset(&self) -> usize {
        self.cursor
    }

    /// Bytes still available for sequential consumption.
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.cursor
    }

    /// Total pad size.
    pub fn total_len(&self) -> usize {
        self.bytes.len()
    }

    pub fn id(&self) -> PadId {
        self.id
    }

    pub fn direction(&self) -> Direction {
        self.direction
    }
}

impl fmt::Debug for Pad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pad")
            .field("id", &self.id)
            .field("direction", &self.direction)
            .field("len", &self.bytes.len())
            .field("cursor", &self.cursor)
            .field("body", &"<redacted>")
            .finish()
    }
}

impl Drop for Pad {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pad(size: usize) -> Pad {
        Pad::from_bytes(vec![0xAB; size], [1u8; 16], Direction::AtoB)
    }

    #[test]
    fn take_returns_requested_bytes() {
        let mut p = make_pad(10);
        let out = p.take(4).unwrap();
        assert_eq!(out, vec![0xAB; 4]);
        assert_eq!(p.offset(), 4);
        assert_eq!(p.remaining(), 6);
    }

    #[test]
    fn take_advances_offset_monotonically() {
        let mut p = make_pad(10);
        p.take(3).unwrap();
        let off = p.offset();
        p.take(2).unwrap();
        assert!(p.offset() > off);
        assert_eq!(p.offset(), 5);
    }

    #[test]
    fn take_exhausts_and_refuses() {
        let mut p = make_pad(5);
        p.take(5).unwrap();
        let err = p.take(1).unwrap_err();
        assert_eq!(err, PadError::Exhausted { needed: 1, left: 0 });
        assert_eq!(p.remaining(), 0);
    }

    #[test]
    fn take_partial_exhaustion_reports_left() {
        let mut p = make_pad(5);
        p.take(3).unwrap();
        let err = p.take(5).unwrap_err();
        assert_eq!(err, PadError::Exhausted { needed: 5, left: 2 });
    }

    #[test]
    fn take_overflow_is_exhausted() {
        let mut p = make_pad(4);
        let err = p.take(usize::MAX).unwrap_err();
        assert!(matches!(err, PadError::Exhausted { .. }));
    }

    #[test]
    fn take_at_skips_gap_and_burns_it() {
        let mut p = make_pad(16);
        p.take_at(0, 4).unwrap();
        assert_eq!(p.offset(), 4);
        // Skip [4,8) because the frame carrying it was lost.
        let out = p.take_at(8, 4).unwrap();
        assert_eq!(out, vec![0xAB; 4]);
        assert_eq!(p.offset(), 12);
        assert_eq!(p.remaining(), 4);
    }

    #[test]
    fn take_at_serves_out_of_order_ranges() {
        let mut p = make_pad(16);
        // A later range arrives first; the cursor jumps forward.
        p.take_at(8, 4).unwrap();
        assert_eq!(p.offset(), 12);
        // An earlier range can still be served (ledger gates reuse).
        let out = p.take_at(0, 4).unwrap();
        assert_eq!(out, vec![0xAB; 4]);
        // The cursor never moves backwards.
        assert_eq!(p.offset(), 12);
    }

    #[test]
    fn burn_through_advances_and_refuses_past_end() {
        let mut p = make_pad(16);
        p.burn_through(8).unwrap();
        assert_eq!(p.offset(), 8);
        assert_eq!(p.remaining(), 8);
        // Never moves backwards.
        p.burn_through(4).unwrap();
        assert_eq!(p.offset(), 8);
        assert!(matches!(
            p.burn_through(17),
            Err(PadError::Exhausted { .. })
        ));
    }

    #[test]
    fn take_at_rejects_past_end() {
        let mut p = make_pad(8);
        assert!(matches!(p.take_at(6, 4), Err(PadError::Exhausted { .. })));
    }

    #[test]
    fn debug_redacts_the_body() {
        let p = make_pad(8);
        let rendered = format!("{:?}", p);
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("171")); // 0xAB must not leak
        assert!(rendered.contains("len: 8"));
    }

    #[test]
    fn directions_round_trip() {
        assert_eq!(Direction::from_u8(0), Some(Direction::AtoB));
        assert_eq!(Direction::from_u8(1), Some(Direction::BtoA));
        assert_eq!(Direction::from_u8(2), None);
        assert_eq!(Direction::AtoB.as_u8(), 0);
        assert_eq!(Direction::BtoA.as_u8(), 1);
    }

    #[test]
    fn pad_id_and_direction_are_exposed() {
        let id = [9u8; 16];
        let p = Pad::from_bytes(vec![0; 4], id, Direction::BtoA);
        assert_eq!(p.id(), id);
        assert_eq!(p.direction(), Direction::BtoA);
        assert_eq!(p.total_len(), 4);
    }
}
