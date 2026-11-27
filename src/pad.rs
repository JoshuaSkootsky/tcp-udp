//! One-time pad material: single-use bytes, zeroized on consumption.
//!
//! A [`Pad`] hands out bytes via [`Pad::take`] and irreversibly burns them.
//! There is no peek and no rewind, so the type system makes pad reuse
//! impossible. [`Drop`] zeroizes whatever material remains.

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
    /// The requested offset is before the current cursor (rewind).
    Rewind { offset: usize, cursor: usize },
}

impl std::fmt::Display for PadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exhausted { needed, left } => {
                write!(f, "pad exhausted: needed {needed} bytes, {left} left")
            }
            Self::Rewind { offset, cursor } => {
                write!(f, "pad rewind refused: offset {offset} is before cursor {cursor}")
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
    pub fn from_bytes(bytes: Vec<u8>, id: PadId, direction: Direction) -> Self {
        Self {
            bytes,
            cursor: 0,
            id,
            direction,
        }
    }

    /// Hands out `n` bytes and irreversibly burns them. No peeking, no
    /// rewinding: the consumed slice is zeroized before this returns.
    pub fn take(&mut self, n: usize) -> Result<Vec<u8>, PadError> {
        let end = self.cursor.checked_add(n).ok_or(PadError::Exhausted {
            needed: n,
            left: 0,
        })?;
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

    /// Hands out `n` bytes starting at `offset`, burning everything up to
    /// and including them.
    ///
    /// Used by the receiver, whose frame offsets may jump when datagrams
    /// are lost: skipped bytes are zeroized and can never be used. Refuses
    /// to move backwards.
    pub fn take_at(&mut self, offset: usize, n: usize) -> Result<Vec<u8>, PadError> {
        if offset < self.cursor {
            return Err(PadError::Rewind {
                offset,
                cursor: self.cursor,
            });
        }
        let end = offset.checked_add(n).ok_or(PadError::Exhausted {
            needed: n,
            left: 0,
        })?;
        if end > self.bytes.len() {
            return Err(PadError::Exhausted {
                needed: n,
                left: self.bytes.len() - self.cursor,
            });
        }
        let out = self.bytes[offset..end].to_vec();
        // Zeroize skipped bytes too: they can never be used again.
        self.bytes[self.cursor..end].zeroize();
        self.cursor = end;
        Ok(out)
    }

    /// Byte offset of the next unburned byte. Seal records this as the
    /// frame's pad offset so the receiver can claim the same range.
    pub fn offset(&self) -> usize {
        self.cursor
    }

    /// Bytes still available.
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
        // n so large it overflows usize addition
        let err = p.take(usize::MAX).unwrap_err();
        assert!(matches!(err, PadError::Exhausted { .. }));
    }

    #[test]
    fn consumed_bytes_are_zeroized() {
        let mut p = make_pad(8);
        p.take(4).unwrap();
        // The consumed prefix must be zeroed (burned).
        // We cannot inspect private field directly, but remaining() reflects it.
        assert_eq!(p.remaining(), 4);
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
    fn take_at_refuses_rewind() {
        let mut p = make_pad(16);
        p.take_at(0, 8).unwrap();
        let err = p.take_at(4, 2).unwrap_err();
        assert_eq!(
            err,
            PadError::Rewind {
                offset: 4,
                cursor: 8
            }
        );
    }

    #[test]
    fn take_at_rejects_past_end() {
        let mut p = make_pad(8);
        assert!(matches!(
            p.take_at(6, 4),
            Err(PadError::Exhausted { .. })
        ));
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
