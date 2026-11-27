//! OTP bolt-on (placement 2): pad-XOR first, AEAD second.
//!
//! Confidentiality is information-theoretic: the plaintext is XORed with
//! single-use pad material before it ever reaches the cipher. Integrity
//! remains computational — the AES-256-GCM tag is keyed by the session key
//! (in production, the hybrid-KEM-derived key; in the demo, the Argon2id
//! output).
//!
//! The ordering is the whole design:
//!
//! 1. Receiver authenticates the frame **before** touching the pad, so a
//!    forged or corrupted frame consumes zero pad bytes and cannot drain
//!    the non-renewable pad budget.
//! 2. Sender burns pad, then **durably claims** the range in the ledger,
//!    then returns the frame. A crash can never reuse pad material.
//! 3. `pad_offset`, `seq`, profile and pad id are bound into the AEAD
//!    associated data, and the receiver enforces a monotonically
//!    increasing `seq` per session. Tampering with either counter fails
//!    authentication or replay detection.
//!
//! Frame layout (all integers big-endian):
//!
//! ```text
//! [version: u8][profile: u8][seq: u64][pad_offset: u64]
//! [plaintext_len: u32][nonce: 12][ciphertext||tag]
//! ```
//!
//! The nonce is random per frame, so nonce uniqueness does not depend on
//! session lifecycle. The pad id is authenticated but never transmitted.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;

use crate::ledger::{Ledger, LedgerError, Range};
use crate::pad::{Pad, PadError, PadId};

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// version + profile + seq + pad_offset + plaintext_len + nonce.
const HEADER_LEN: usize = 1 + 1 + 8 + 8 + 4 + NONCE_LEN;
const AAD_LEN: usize = 1 + 1 + 16 + 8 + 8 + 4;

/// Whether a session requires pad material or runs AEAD-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// AEAD only; no pad, no information-theoretic confidentiality.
    AeadOnly,
    /// OTP required; frames without pad fail closed.
    OtpRequired,
}

impl Profile {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::AeadOnly => 0,
            Self::OtpRequired => 1,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::AeadOnly),
            1 => Some(Self::OtpRequired),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum OtpError {
    /// Structurally invalid frame.
    Malformed(&'static str),
    /// Unknown wire version.
    BadVersion(u8),
    /// Frame profile does not match the session (downgrade attempt).
    ProfileMismatch { expected: Profile, got: Profile },
    /// Replayed, reordered or rolled-back frame.
    Replay,
    /// AEAD authentication failed (forged or corrupted).
    Auth,
    /// Pad material problem.
    Pad(PadError),
    /// Ledger problem.
    Ledger(LedgerError),
    /// Pad and ledger do not describe the same pad/direction.
    Mismatch,
    /// A previous failure left the session unsafe to continue.
    SessionFailed,
}

impl std::fmt::Display for OtpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed frame: {m}"),
            Self::BadVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::ProfileMismatch { expected, got } => {
                write!(f, "profile mismatch: expected {expected:?}, got {got:?}")
            }
            Self::Replay => write!(f, "replay or rollback detected"),
            Self::Auth => write!(f, "authentication failed"),
            Self::Pad(e) => write!(f, "pad error: {e}"),
            Self::Ledger(e) => write!(f, "ledger error: {e}"),
            Self::Mismatch => write!(f, "pad and ledger do not match"),
            Self::SessionFailed => write!(f, "session failed; refusing to continue"),
        }
    }
}

impl std::error::Error for OtpError {}

fn build_aad(profile: Profile, pad_id: &PadId, offset: u64, seq: u64, len: u32) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[0] = VERSION;
    aad[1] = profile.as_u8();
    aad[2..18].copy_from_slice(pad_id);
    aad[18..26].copy_from_slice(&offset.to_be_bytes());
    aad[26..34].copy_from_slice(&seq.to_be_bytes());
    aad[34..38].copy_from_slice(&len.to_be_bytes());
    aad
}

fn xor_in_place(buf: &mut [u8], key: &[u8]) {
    for (b, k) in buf.iter_mut().zip(key.iter()) {
        *b ^= *k;
    }
}

/// A one-directional session. Use two sessions (A→B and B→A) per pair,
/// each with its own pad and ledger.
pub struct Session {
    cipher: Aes256Gcm,
    profile: Profile,
    pad_id: PadId,
    pad: Option<Pad>,
    ledger: Option<Ledger>,
    last_seq: Option<u64>,
    failed: bool,
}

impl Session {
    /// AEAD-only session (no pad). `key` is the 32-byte session key.
    pub fn aead_only(key: [u8; 32]) -> Result<Self, OtpError> {
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|_| OtpError::Malformed("invalid key"))?;
        Ok(Self {
            cipher,
            profile: Profile::AeadOnly,
            pad_id: [0u8; 16],
            pad: None,
            ledger: None,
            last_seq: None,
            failed: false,
        })
    }

    /// OTP-required session. `pad` and `ledger` must describe the same
    /// pad id and direction.
    pub fn otp(pad: Pad, ledger: Ledger, key: [u8; 32]) -> Result<Self, OtpError> {
        if ledger.pad_id() != pad.id() || ledger.direction() != pad.direction() {
            return Err(OtpError::Mismatch);
        }
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|_| OtpError::Malformed("invalid key"))?;
        Ok(Self {
            cipher,
            profile: Profile::OtpRequired,
            pad_id: pad.id(),
            pad: Some(pad),
            ledger: Some(ledger),
            last_seq: None,
            failed: false,
        })
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    pub fn pad_remaining(&self) -> Option<usize> {
        self.pad.as_ref().map(|p| p.remaining())
    }

    pub fn ledger_ranges(&self) -> Option<&[Range]> {
        self.ledger.as_ref().map(|l| l.ranges())
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Seals `plaintext` under `seq`.
    ///
    /// For the OTP profile the ordering is burn -> durable claim ->
    /// return. The frame is not handed back until the ledger records the
    /// pad range, so a caller that transmits on return can never reuse
    /// pad material after a crash.
    pub fn seal(&mut self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, OtpError> {
        if self.failed {
            return Err(OtpError::SessionFailed);
        }
        let len = u32::try_from(plaintext.len())
            .map_err(|_| OtpError::Malformed("message too large"))?;

        let (offset, masked) = match self.profile {
            Profile::OtpRequired => {
                let (offset, pad_bytes) = {
                    let pad = self
                        .pad
                        .as_mut()
                        .ok_or(OtpError::Malformed("OTP session missing pad"))?;
                    let offset = pad.offset();
                    match pad.take(plaintext.len()) {
                        Ok(bytes) => (offset, bytes),
                        Err(e) => {
                            self.failed = true;
                            return Err(OtpError::Pad(e));
                        }
                    }
                };

                let ledger = self
                    .ledger
                    .as_mut()
                    .ok_or(OtpError::Malformed("OTP session missing ledger"))?;
                if let Err(e) = ledger.claim(offset, plaintext.len()) {
                    self.failed = true;
                    return Err(OtpError::Ledger(e));
                }

                let mut masked = plaintext.to_vec();
                xor_in_place(&mut masked, &pad_bytes);
                (offset as u64, masked)
            }
            Profile::AeadOnly => (0, plaintext.to_vec()),
        };

        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = build_aad(self.profile, &self.pad_id, offset, seq, len);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &masked,
                    aad: &aad,
                },
            )
            .map_err(|_| OtpError::Auth)?;

        let mut frame = Vec::with_capacity(HEADER_LEN + ct.len());
        frame.push(VERSION);
        frame.push(self.profile.as_u8());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&offset.to_be_bytes());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&ct);
        Ok(frame)
    }

    /// Opens a sealed frame.
    ///
    /// AEAD verification happens before any pad byte is touched, so forged
    /// frames burn zero pad. Replay is rejected by the monotonic `seq`
    /// check and again by the ledger's spent-range check.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, OtpError> {
        if self.failed {
            return Err(OtpError::SessionFailed);
        }
        if frame.len() < HEADER_LEN + TAG_LEN {
            return Err(OtpError::Malformed("short frame"));
        }
        if frame[0] != VERSION {
            return Err(OtpError::BadVersion(frame[0]));
        }
        let profile =
            Profile::from_u8(frame[1]).ok_or(OtpError::Malformed("unknown profile"))?;
        if profile != self.profile {
            return Err(OtpError::ProfileMismatch {
                expected: self.profile,
                got: profile,
            });
        }

        let seq = u64::from_be_bytes(frame[2..10].try_into().unwrap());
        let offset = u64::from_be_bytes(frame[10..18].try_into().unwrap());
        let len = u32::from_be_bytes(frame[18..22].try_into().unwrap());
        if frame.len() != HEADER_LEN + len as usize + TAG_LEN {
            return Err(OtpError::Malformed("length mismatch"));
        }

        let nonce = &frame[22..22 + NONCE_LEN];
        let ct = &frame[22 + NONCE_LEN..];
        let aad = build_aad(profile, &self.pad_id, offset, seq, len);

        // 1. Authenticate first. A forged frame consumes zero pad.
        let mut masked = self
            .cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| OtpError::Auth)?;

        // 2. Monotonic index: kills replay and rollback of captured frames.
        if let Some(last) = self.last_seq {
            if seq <= last {
                return Err(OtpError::Replay);
            }
        }

        match profile {
            Profile::OtpRequired => {
                let offset_usize = usize::try_from(offset)
                    .map_err(|_| OtpError::Malformed("pad offset overflow"))?;

                // 3. Claim the spent range; the ledger is the second
                //    replay detector.
                {
                    let ledger = self
                        .ledger
                        .as_mut()
                        .ok_or(OtpError::Malformed("OTP session missing ledger"))?;
                    if let Err(e) = ledger.claim(offset_usize, masked.len()) {
                        return match e {
                            LedgerError::Overlap { .. } => Err(OtpError::Replay),
                            other => {
                                self.failed = true;
                                Err(OtpError::Ledger(other))
                            }
                        };
                    }
                }

                // 4. Burn the pad range (skipping lost frames' holes).
                let pad_bytes = {
                    let pad = self
                        .pad
                        .as_mut()
                        .ok_or(OtpError::Malformed("OTP session missing pad"))?;
                    match pad.take_at(offset_usize, masked.len()) {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            self.failed = true;
                            return Err(OtpError::Pad(e));
                        }
                    }
                };
                xor_in_place(&mut masked, &pad_bytes);
            }
            Profile::AeadOnly => {}
        }

        self.last_seq = Some(seq);
        Ok(masked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pad::Direction;
    use std::env;
    use std::fs;

    const KEY: [u8; 32] = [7u8; 32];

    fn test_pad(size: usize) -> Pad {
        Pad::from_bytes(vec![0x5A; size], [0x11; 16], Direction::AtoB)
    }

    fn test_ledger(tag: &str) -> Ledger {
        let path = env::temp_dir().join(format!("otp_{}_{}", tag, std::process::id()));
        let _ = fs::remove_file(&path);
        Ledger::new([0x11; 16], Direction::AtoB, path).unwrap()
    }

    fn pair(tag: &str) -> (Session, Session) {
        let tx = Session::otp(test_pad(256), test_ledger(&format!("{tag}_tx")), KEY).unwrap();
        let rx = Session::otp(test_pad(256), test_ledger(&format!("{tag}_rx")), KEY).unwrap();
        (tx, rx)
    }

    #[test]
    fn otp_round_trip() {
        let (mut tx, mut rx) = pair("rt");
        let frame = tx.seal(1, b"hello otp").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"hello otp");
    }

    #[test]
    fn aead_only_round_trip() {
        let mut tx = Session::aead_only(KEY).unwrap();
        let mut rx = Session::aead_only(KEY).unwrap();
        let frame = tx.seal(1, b"hello aead").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"hello aead");
    }

    #[test]
    fn frame_header_layout_is_stable() {
        let (mut tx, _rx) = pair("hdr");
        let frame = tx.seal(42, b"abc").unwrap();
        assert_eq!(frame[0], VERSION);
        assert_eq!(frame[1], Profile::OtpRequired.as_u8());
        assert_eq!(u64::from_be_bytes(frame[2..10].try_into().unwrap()), 42);
        assert_eq!(u64::from_be_bytes(frame[10..18].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(frame[18..22].try_into().unwrap()), 3);
        assert_eq!(frame.len(), HEADER_LEN + 3 + TAG_LEN);
    }

    #[test]
    fn forged_frame_burns_zero_pad() {
        let (mut tx, mut rx) = pair("forge");
        let mut frame = tx.seal(1, b"payload").unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0x01;

        let before = rx.pad_remaining().unwrap();
        assert!(matches!(rx.open(&frame), Err(OtpError::Auth)));
        assert_eq!(rx.pad_remaining().unwrap(), before);
        assert!(rx.ledger_ranges().unwrap().is_empty());
        assert!(!rx.is_failed());
    }

    #[test]
    fn tampered_header_fails_auth() {
        let (mut tx, mut rx) = pair("hdr_tamper");
        let mut frame = tx.seal(1, b"payload").unwrap();
        frame[2] ^= 0x01; // seq is bound into the AAD
        let before = rx.pad_remaining().unwrap();
        assert!(matches!(rx.open(&frame), Err(OtpError::Auth)));
        assert_eq!(rx.pad_remaining().unwrap(), before);
    }

    #[test]
    fn replay_is_rejected_and_burns_nothing() {
        let (mut tx, mut rx) = pair("replay");
        let frame = tx.seal(1, b"payload").unwrap();
        rx.open(&frame).unwrap();

        let before = rx.pad_remaining().unwrap();
        assert!(matches!(rx.open(&frame), Err(OtpError::Replay)));
        assert_eq!(rx.pad_remaining().unwrap(), before);
    }

    #[test]
    fn seq_regression_is_replay() {
        let (mut tx, mut rx) = pair("regress");
        let f2 = tx.seal(2, b"two").unwrap();
        let f1 = tx.seal(1, b"one").unwrap();
        rx.open(&f2).unwrap();
        assert!(matches!(rx.open(&f1), Err(OtpError::Replay)));
    }

    #[test]
    fn seq_gap_is_allowed_and_pad_gap_is_skipped() {
        let (mut tx, mut rx) = pair("gap");
        let f1 = tx.seal(1, b"aaaa").unwrap();
        let _dropped = tx.seal(2, b"bbbb").unwrap();
        let f3 = tx.seal(3, b"cccc").unwrap();

        assert_eq!(rx.open(&f1).unwrap(), b"aaaa");
        // Offset jumped by 8; take_at burns the hole.
        assert_eq!(rx.open(&f3).unwrap(), b"cccc");
        assert_eq!(rx.pad_remaining().unwrap(), 256 - 12);
    }

    #[test]
    fn empty_message_round_trips() {
        let (mut tx, mut rx) = pair("empty");
        let frame = tx.seal(1, b"").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"");
    }

    #[test]
    fn profile_downgrade_is_refused() {
        let mut aead_tx = Session::aead_only(KEY).unwrap();
        let frame = aead_tx.seal(1, b"x").unwrap();
        let (_tx, mut otp_rx) = pair("down");
        assert!(matches!(
            otp_rx.open(&frame),
            Err(OtpError::ProfileMismatch { .. })
        ));
    }

    #[test]
    fn wrong_pad_fails_auth() {
        let mut tx = Session::otp(
            Pad::from_bytes(vec![1u8; 64], [1u8; 16], Direction::AtoB),
            Ledger::new(
                [1u8; 16],
                Direction::AtoB,
                env::temp_dir().join(format!("otp_wp_tx_{}", std::process::id())),
            )
            .unwrap(),
            KEY,
        )
        .unwrap();
        let mut rx = Session::otp(
            Pad::from_bytes(vec![2u8; 64], [2u8; 16], Direction::AtoB),
            Ledger::new(
                [2u8; 16],
                Direction::AtoB,
                env::temp_dir().join(format!("otp_wp_rx_{}", std::process::id())),
            )
            .unwrap(),
            KEY,
        )
        .unwrap();

        let frame = tx.seal(1, b"x").unwrap();
        // pad_id is bound into the AAD; a different pad fails auth.
        assert!(matches!(rx.open(&frame), Err(OtpError::Auth)));
    }

    #[test]
    fn pad_ledger_mismatch_is_refused() {
        let pad = Pad::from_bytes(vec![0u8; 16], [1u8; 16], Direction::AtoB);
        let ledger = Ledger::new(
            [2u8; 16],
            Direction::AtoB,
            env::temp_dir().join(format!("otp_mismatch_{}", std::process::id())),
        )
        .unwrap();
        assert!(matches!(
            Session::otp(pad, ledger, KEY),
            Err(OtpError::Mismatch)
        ));
    }

    #[test]
    fn exhaustion_fails_closed() {
        let mut tx = Session::otp(
            Pad::from_bytes(vec![0u8; 4], [0x11; 16], Direction::AtoB),
            test_ledger("exh"),
            KEY,
        )
        .unwrap();

        assert!(matches!(
            tx.seal(1, b"12345"),
            Err(OtpError::Pad(PadError::Exhausted { .. }))
        ));
        assert!(tx.is_failed());
        assert!(matches!(
            tx.seal(2, b"ok"),
            Err(OtpError::SessionFailed)
        ));
    }

    #[test]
    fn sender_never_reuses_pad_across_messages() {
        let (mut tx, mut rx) = pair("noreuse");
        let f1 = tx.seal(1, b"first").unwrap();
        let f2 = tx.seal(2, b"second").unwrap();
        // Different offsets: the pad is consumed monotonically.
        let off1 = u64::from_be_bytes(f1[10..18].try_into().unwrap());
        let off2 = u64::from_be_bytes(f2[10..18].try_into().unwrap());
        assert_eq!(off1, 0);
        assert_eq!(off2, 5);
        assert_eq!(rx.open(&f1).unwrap(), b"first");
        assert_eq!(rx.open(&f2).unwrap(), b"second");
    }
}
