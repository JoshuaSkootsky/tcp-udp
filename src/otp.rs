//! OTP bolt-on (placement 2): pad-XOR first, AEAD second.
//!
//! # What this actually buys
//!
//! The wire is `AEAD(pad ⊕ plaintext)`. The AEAD alone already provides
//! confidentiality; the pad is **defense in depth**, not information-theoretic
//! secrecy. Concretely:
//!
//! * If the AEAD key is compromised but the pad is not, the plaintext stays
//!   hidden (the attacker sees a one-time-pad mask).
//! * If both are compromised, the message is lost.
//! * An attacker who can break AES-256-GCM does not need the pad.
//!
//! So this is "AEAD, plus a key-leak hedge that costs one pad bit per
//! message bit". It is not a one-time pad in the Shannon sense, and the docs
//! here should never claim otherwise. The finite pad budget is therefore a
//! first-class protocol quantity: messages are padded to a small fixed set of
//! buckets so consumption is predictable and independent of plaintext length.
//!
//! # Ordering (the security-critical part)
//!
//! Sender, for the OTP profile:
//!
//! 1. Refuse before touching anything if the pad cannot cover one bucket.
//! 2. Durably claim the range in the ledger (`claim` fsyncs before it
//!    returns).
//! 3. Consume the pad (`take` zeroizes the bytes).
//! 4. Encrypt and return the frame.
//!
//! Receiver:
//!
//! 1. Validate the header and length, then **authenticate the AEAD first**.
//!    A forged or corrupted frame therefore burns zero pad.
//! 2. Check the sliding replay window over `seq`.
//! 3. Claim the pad range in the ledger (the authoritative pad-side replay
//!    check).
//! 4. Consume the pad with `take_at` (which can serve reordered ranges) and
//!    decrypt.
//!
//! Claim-before-consume means a failed consume fails closed after the range
//! is already burned, rather than leaking an unbudgeted message.
//!
//! # Nonce uniqueness domain
//!
//! With AES-256-GCM, a repeated nonce under one key is not a degradation
//! but a break: keystream reuse plus effectively universal forgery. The
//! nonce is therefore a pure function of session and frame position —
//! never random, never caller-supplied — derived as
//! `HKDF-SHA256(nonce_key, session_id || counter)`:
//!
//! * **OTP profile:** `counter = pad_offset`. Each offset is claimed exactly
//!   once in the ledger, so `(pad_id, offset)` never repeats for the life of
//!   the pad, across restarts and across rekeys that resume the same ledger.
//! * **AEAD-only profile:** `counter = seq`, and the session rejects a
//!   non-increasing `seq` on the sender.
//! * Both are additionally bound to `session_id`, which is derived per
//!   handshake over a transcript containing fresh 256-bit nonces, so two
//!   distinct handshakes structurally cannot share a session id. A caller
//!   who wrongly reuses one *key* across two sessions therefore still gets
//!   disjoint nonce spaces unless they also force the same session id —
//!   which the handshake makes unrepresentable.
//! * The counter cannot wrap within a pad: the OTP counter is a pad byte
//!   offset bounded by the pad's length, and the AEAD-only counter is a
//!   `u64` sequence number.
//!
//! # Frame layout (all integers big-endian)
//!
//! ```text
//! [version: u8][profile: u8][seq: u64][pad_offset: u64]
//! [plaintext_len: u32][nonce: 12][ciphertext||tag]
//! ```
//!
//! `plaintext_len` is the real length; the ciphertext covers the padded
//! bucket length, which is derived from `plaintext_len`. The pad id is
//! authenticated in the AAD but never transmitted.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::ledger::{Ledger, LedgerError, Range};
use crate::pad::{Direction, Pad, PadError, PadId};
use crate::padsource::{PadSource, PadSourceError};

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// version + profile + seq + pad_offset + plaintext_len + nonce.
const HEADER_LEN: usize = 1 + 1 + 8 + 8 + 4 + NONCE_LEN;
/// version + profile + pad_id + offset + seq + plaintext_len + padded_len.
const AAD_LEN: usize = 1 + 1 + 16 + 1 + 16 + 8 + 8 + 4 + 4;

/// Largest AEAD-only plaintext whose frame still fits one datagram packet.
pub const AEAD_ONLY_MAX_PLAINTEXT: usize =
    crate::MAX_DATAGRAM_SIZE - crate::PACKET_HEADER_LEN - HEADER_LEN - TAG_LEN;

/// Fixed plaintext buckets for the OTP profile.
///
/// Every OTP frame consumes exactly one bucket of pad, so pad consumption is
/// a function of the bucket, not of the attacker-visible message length.
/// Buckets stay small enough that a full frame fits in
/// [`crate::MAX_DATAGRAM_SIZE`] once wrapped in a [`crate::Packet`].
pub const OTP_BUCKETS: [usize; 3] = [64, 256, 1024];

/// Largest plaintext the OTP profile accepts.
pub const OTP_MAX_PLAINTEXT: usize = OTP_BUCKETS[OTP_BUCKETS.len() - 1];

/// Sliding replay window width, in frames.
const REPLAY_WINDOW: u64 = 64;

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
    /// Replayed, reordered outside the window, or rolled-back frame.
    Replay,
    /// AEAD authentication failed (forged or corrupted).
    Auth,
    /// Not enough unburned pad for this frame. A protocol event: the caller
    /// should stop sending and renegotiate.
    Exhausted { needed: usize, remaining: usize },
    /// Plaintext does not fit the profile's frame budget.
    TooLarge { len: usize, max: usize },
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
            Self::Exhausted { needed, remaining } => {
                write!(
                    f,
                    "pad exhausted: frame needs {needed} bytes, {remaining} left"
                )
            }
            Self::TooLarge { len, max } => {
                write!(f, "plaintext of {len} bytes exceeds the {max}-byte limit")
            }
            Self::Pad(e) => write!(f, "pad error: {e}"),
            Self::Ledger(e) => write!(f, "ledger error: {e}"),
            Self::Mismatch => write!(f, "pad and ledger do not match"),
            Self::SessionFailed => write!(f, "session failed; refusing to continue"),
        }
    }
}

impl std::error::Error for OtpError {}

impl From<PadSourceError> for OtpError {
    fn from(e: PadSourceError) -> Self {
        match e {
            PadSourceError::Mismatch => Self::Mismatch,
            PadSourceError::Ledger(e) => Self::Ledger(e),
            PadSourceError::Pad(e) => Self::Pad(e),
        }
    }
}

#[allow(clippy::too_many_arguments)] // fixed wire layout; see AAD_LEN
fn build_aad(
    profile: Profile,
    pad_id: &PadId,
    session_id: &[u8; 16],
    direction: Direction,
    offset: u64,
    seq: u64,
    len: u32,
    padded_len: u32,
) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[0] = VERSION;
    aad[1] = profile.as_u8();
    aad[2..18].copy_from_slice(session_id);
    aad[18] = direction.as_u8();
    aad[19..35].copy_from_slice(pad_id);
    aad[35..43].copy_from_slice(&offset.to_be_bytes());
    aad[43..51].copy_from_slice(&seq.to_be_bytes());
    aad[51..55].copy_from_slice(&len.to_be_bytes());
    aad[55..59].copy_from_slice(&padded_len.to_be_bytes());
    aad
}

fn xor_in_place(buf: &mut [u8], key: &[u8]) {
    for (b, k) in buf.iter_mut().zip(key.iter()) {
        *b ^= *k;
    }
}

/// Derives the AEAD key and nonce key for a session.
///
/// The salt and info domain-separate the OTP profile (per pad, per
/// direction) from the AEAD-only profile.
fn derive_session_keys(
    master: &[u8; 32],
    salt: &[u8],
    info: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hk = Hkdf::<Sha256>::new(Some(salt), master);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(info, &mut okm[..])
        .expect("64 bytes is a valid HKDF-SHA256 output length");
    let mut aead = Zeroizing::new([0u8; 32]);
    let mut nonce = Zeroizing::new([0u8; 32]);
    aead.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..]);
    (aead, nonce)
}

/// Derives a 96-bit nonce from the session nonce key and a counter.
///
/// The counter's uniqueness domain is the caller's responsibility: pad
/// offset for OTP (ledger-enforced), `seq` for AEAD-only (sender-enforced
/// monotonicity + a fresh key per session).
/// Derives the GCM nonce for one frame.
///
/// `info = session_id || counter` (both big-endian), so the nonce is a pure
/// function of the session and the frame's position: never random, never
/// caller-supplied. `counter` is the pad offset (OTP) or the sequence number
/// (AEAD-only).
fn derive_nonce(nonce_key: &[u8; 32], session_id: &[u8; 16], counter: u64) -> [u8; NONCE_LEN] {
    let hk = Hkdf::<Sha256>::from_prk(nonce_key).expect("nonce key is a 32-byte PRK");
    let mut info = [0u8; 16 + 8];
    info[..16].copy_from_slice(session_id);
    info[16..].copy_from_slice(&counter.to_be_bytes());
    let mut nonce = [0u8; NONCE_LEN];
    hk.expand(&info, &mut nonce)
        .expect("12 bytes is a valid HKDF-SHA256 output length");
    nonce
}

/// Returns the padded length for an OTP plaintext, or `None` if too large.
fn bucket_len(len: usize) -> Option<usize> {
    OTP_BUCKETS.iter().copied().find(|&b| len <= b)
}

/// Sliding anti-replay window (RFC 6479 style 64-bit bitmap).
///
/// Accepts frames that arrive out of order within the window, rejects exact
/// replays and frames older than the window. For the OTP profile the ledger
/// remains the authoritative pad-side check; this window is a cheap
/// pre-filter that also covers the AEAD-only profile.
#[derive(Debug)]
struct ReplayWindow {
    max: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            max: None,
            bitmap: 0,
        }
    }

    /// Records `seq` and returns `true` if it is fresh, `false` on replay or
    /// if it is too old for the window.
    fn accept(&mut self, seq: u64) -> bool {
        match self.max {
            None => {
                self.max = Some(seq);
                self.bitmap = 1;
                true
            }
            Some(max) if seq > max => {
                let shift = seq - max;
                self.bitmap = if shift >= REPLAY_WINDOW {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.max = Some(seq);
                true
            }
            Some(max) => {
                let age = max - seq;
                if age >= REPLAY_WINDOW {
                    return false;
                }
                let bit = 1u64 << age;
                if self.bitmap & bit != 0 {
                    false
                } else {
                    self.bitmap |= bit;
                    true
                }
            }
        }
    }
}

/// Point-in-time budget for one OTP session's pad, taken in a single read.
///
/// **Consistency:** built under one shared borrow of the session's
/// `PadSource`, so every field describes the same instant. Any `seal`/`open`
/// mutates the pad and invalidates the snapshot — treat this as a read-only
/// view, never as a reservation.
///
/// **Authority:** these numbers describe *your* send budget (for the
/// direction this session covers) as fact. What you can *receive* is the
/// peer's budget, which you cannot observe: both peers hold the same pad
/// files, so a caller may report `total_len - high_water` of its
/// receive-direction pad as an **upper bound** on the peer's remaining
/// budget — the peer may have burned more that never arrived — and it must
/// be labelled as inference when shown to a user.
///
/// **Counts, not rates:** there are deliberately no timestamps here. The
/// ledger records a monotonic claim sequence, never wall-clock time; a rate
/// extrapolated from a clock an attacker can restore is false comfort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// The pad this session consumes.
    pub pad_id: PadId,
    /// Direction of this session (A→B or B→A).
    pub direction: Direction,
    /// Total pad size as provisioned.
    pub total_len: usize,
    /// Furthest offset durably consumed.
    pub high_water: usize,
    /// Bytes left to consume sequentially.
    pub remaining_bytes: usize,
    /// Guaranteed whole maximum-size frames remaining
    /// (`remaining_bytes / OTP_MAX_PLAINTEXT`).
    pub remaining_frames: usize,
    /// Largest plaintext one frame can carry (`OTP_MAX_PLAINTEXT`).
    pub max_frame_bytes: usize,
    /// Number of durably retired ranges (claims ever made on this pad).
    pub claimed_ranges: usize,
    /// How the ledger's counter is backed — this is the rollback guarantee
    /// the deployment actually has, and it must be surfaced, not assumed.
    pub counter_mode: crate::ledger::CounterMode,
    /// Counter value at the last durable claim.
    pub counter_value: u64,
}

/// Advisory cost of one [`Session::seal`] — advisory and non-binding.
///
/// `quote` does not reserve anything: between calling it and sealing, the
/// budget can change. `seal` remains the authority, and its
/// `OtpError::Exhausted { needed, remaining }` error carries the same numbers
/// at the moment of failure.
///
/// `shortfall` is `Some(bytes_short)` when the pad cannot cover the request;
/// `None` with `feasible == false` means the request itself exceeds the frame
/// cap and will fail with `OtpError::TooLarge` regardless of budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quote {
    /// Plaintext length the caller asked about.
    pub requested: usize,
    /// Pad bytes one seal of `requested` would consume (the bucket size);
    /// `0` when the request exceeds the frame cap.
    pub pad_bytes: usize,
    /// Whether the current budget covers the request.
    pub feasible: bool,
    /// Bytes short when infeasible due to budget.
    pub shortfall: Option<usize>,
}

/// A one-directional session. Use two sessions (A→B and B→A) per pair,
/// each with its own pad and ledger.
pub struct Session {
    cipher: Aes256Gcm,
    profile: Profile,
    pad_id: PadId,
    /// Binds every frame to one handshake. Production callers pass
    /// `SessionKeys::session_id()`; the zero default exists for standalone
    /// use and tests.
    session_id: [u8; 16],
    /// Direction byte bound into the AAD. For OTP sessions this is the pad's
    /// direction; for AEAD-only sessions it is nominal.
    direction: Direction,
    pad_source: Option<PadSource>,
    nonce_key: [u8; 32],
    replay: ReplayWindow,
    last_seal_seq: Option<u64>,
    failed: bool,
}

impl Session {
    /// AEAD-only session (no pad). `key` is the 32-byte session key and must
    /// not be reused across sessions that restart `seq`.
    ///
    /// Frames are not bound to a handshake; prefer
    /// [`Session::aead_only_with_session`] with
    /// [`crate::handshake::SessionKeys::session_id`] in production.
    pub fn aead_only(key: &[u8; 32]) -> Result<Self, OtpError> {
        Self::aead_only_with_session(key, &[0u8; 16])
    }

    /// AEAD-only session whose frames are bound to `session_id`.
    pub fn aead_only_with_session(key: &[u8; 32], session_id: &[u8; 16]) -> Result<Self, OtpError> {
        let (aead_key, nonce_key) = derive_session_keys(
            key,
            b"tcp-udp aead-only salt v1",
            b"tcp-udp aead-only session keys v1",
        );
        let cipher = Aes256Gcm::new_from_slice(&aead_key[..])
            .map_err(|_| OtpError::Malformed("invalid key"))?;
        Ok(Self {
            cipher,
            profile: Profile::AeadOnly,
            pad_id: [0u8; 16],
            session_id: *session_id,
            direction: Direction::AtoB,
            pad_source: None,
            nonce_key: *nonce_key,
            replay: ReplayWindow::new(),
            last_seal_seq: None,
            failed: false,
        })
    }

    /// OTP-required session. `pad` and `ledger` must describe the same
    /// pad id and direction.
    ///
    /// The pad is advanced to the ledger's high-water mark, so a session can
    /// restart against an existing ledger without replaying spent material.
    ///
    /// Frames are not bound to a handshake; prefer
    /// [`Session::otp_with_session`] with
    /// [`crate::handshake::SessionKeys::session_id`] in production.
    pub fn otp(pad: Pad, ledger: Ledger, key: &[u8; 32]) -> Result<Self, OtpError> {
        Self::otp_with_session(pad, ledger, key, &[0u8; 16])
    }

    /// OTP-required session whose frames are bound to `session_id`, so a
    /// frame from one handshake can never authenticate as a frame of
    /// another.
    pub fn otp_with_session(
        pad: Pad,
        ledger: Ledger,
        key: &[u8; 32],
        session_id: &[u8; 16],
    ) -> Result<Self, OtpError> {
        // `PadSource::new` validates the pair and resumes past any ranges the
        // ledger already records, so the session cannot replay spent pad.
        let source = PadSource::new(pad, ledger)?;
        let mut salt = [0u8; 17];
        salt[..16].copy_from_slice(&source.id());
        salt[16] = source.direction().as_u8();
        let (aead_key, nonce_key) = derive_session_keys(key, &salt, b"tcp-udp otp session keys v1");
        let cipher = Aes256Gcm::new_from_slice(&aead_key[..])
            .map_err(|_| OtpError::Malformed("invalid key"))?;
        Ok(Self {
            cipher,
            profile: Profile::OtpRequired,
            pad_id: source.id(),
            session_id: *session_id,
            direction: source.direction(),
            pad_source: Some(source),
            nonce_key: *nonce_key,
            replay: ReplayWindow::new(),
            last_seal_seq: None,
            failed: false,
        })
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Current pad cursor, if this is an OTP session.
    pub fn pad_offset(&self) -> Option<usize> {
        self.pad_source.as_ref().map(|s| s.offset())
    }

    /// Bytes still available for sequential consumption, if this is an OTP
    /// session.
    ///
    /// **Snapshot:** invalidated by any seal/open on this session. Checking
    /// this and then sending is check-then-send; the `OtpError::Exhausted`
    /// error from `seal` is the contract.
    pub fn pad_remaining(&self) -> Option<usize> {
        self.pad_source.as_ref().map(|s| s.remaining())
    }

    /// Whether the pad cannot cover even one maximum-size frame.
    ///
    /// **A convenience, not a gate.** Branching on this before sending is a
    /// check-then-send TOCTOU: the budget can change between the check and
    /// the seal. `seal`'s `OtpError::Exhausted { needed, remaining }` error
    /// is the authoritative signal, and arrives exactly when the caller must
    /// decide what to do. Do not build schedulers on this predicate.
    pub fn is_exhausted(&self) -> bool {
        self.pad_source
            .as_ref()
            .map(|s| s.remaining() < OTP_MAX_PLAINTEXT)
            .unwrap_or(false)
    }

    /// Guaranteed number of maximum-size frames the pad can still send.
    ///
    /// Snapshot semantics as [`Session::pad_remaining`].
    pub fn remaining_frames(&self) -> Option<usize> {
        self.pad_source
            .as_ref()
            .map(|s| s.remaining() / OTP_MAX_PLAINTEXT)
    }

    /// A consistent point-in-time budget for this session's pad, read in a
    /// single pass. `None` for AEAD-only sessions (no pad, no budget).
    ///
    /// The numbers are facts about **your** send budget for this direction.
    /// See [`Budget`] for the peer-budget inference rule and for why there
    /// are no timestamps.
    pub fn budget(&self) -> Option<Budget> {
        let s = self.pad_source.as_ref()?;
        Some(Budget {
            pad_id: s.id(),
            direction: s.direction(),
            total_len: s.total_len(),
            high_water: s.high_water(),
            remaining_bytes: s.remaining(),
            remaining_frames: s.remaining() / OTP_MAX_PLAINTEXT,
            max_frame_bytes: OTP_MAX_PLAINTEXT,
            claimed_ranges: s.ledger_ranges().len(),
            counter_mode: s.counter_mode(),
            counter_value: s.counter_value(),
        })
    }

    /// Advisory cost of one seal of `requested` bytes: which bucket it lands
    /// in and whether the current budget covers it. `None` for AEAD-only
    /// sessions.
    ///
    /// **Non-binding:** nothing is reserved; `seal` is the authority. When
    /// `feasible` is false due to budget, `shortfall` says by how much, and
    /// the subsequent `seal` will fail with
    /// `OtpError::Exhausted { needed, remaining }` carrying the same numbers
    /// at the moment of failure.
    pub fn quote(&self, requested: usize) -> Option<Quote> {
        let remaining = self.pad_source.as_ref()?.remaining();
        let bucket = bucket_len(requested);
        let (pad_bytes, feasible, shortfall) = match bucket {
            // Over the frame cap: infeasible regardless of budget.
            None => (0, false, None),
            Some(b) if b <= remaining => (b, true, None),
            Some(b) => (b, false, Some(b - remaining)),
        };
        Some(Quote {
            requested,
            pad_bytes,
            feasible,
            shortfall,
        })
    }

    pub fn ledger_ranges(&self) -> Option<&[Range]> {
        self.pad_source.as_ref().map(|s| s.ledger_ranges())
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Padded length for `plaintext` under this profile, or a size error.
    fn padded_len(&self, len: usize) -> Result<usize, OtpError> {
        match self.profile {
            Profile::OtpRequired => bucket_len(len).ok_or(OtpError::TooLarge {
                len,
                max: OTP_MAX_PLAINTEXT,
            }),
            Profile::AeadOnly => {
                if len > AEAD_ONLY_MAX_PLAINTEXT {
                    Err(OtpError::TooLarge {
                        len,
                        max: AEAD_ONLY_MAX_PLAINTEXT,
                    })
                } else {
                    Ok(len)
                }
            }
        }
    }

    /// Seals `plaintext` under `seq`.
    ///
    /// For the OTP profile the ordering is: exhaustion check -> durable
    /// ledger claim -> pad consume -> return. The frame is not handed back
    /// until the ledger records the pad range, so a caller that transmits on
    /// return can never reuse pad material after a crash.
    pub fn seal(&mut self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, OtpError> {
        if self.failed {
            return Err(OtpError::SessionFailed);
        }
        // Sender-side monotonicity keeps AEAD-only nonces unique and makes
        // the OTP `seq` field meaningful. The pad offset, not `seq`, is the
        // OTP replay authority on the wire.
        if let Some(last) = self.last_seal_seq {
            if seq <= last {
                return Err(OtpError::Replay);
            }
        }

        let len = plaintext.len();
        let padded_len = self.padded_len(len)?;
        let len_u32 = u32::try_from(len).map_err(|_| OtpError::Malformed("message too large"))?;
        let padded_u32 =
            u32::try_from(padded_len).map_err(|_| OtpError::Malformed("message too large"))?;

        let (offset, masked) = match self.profile {
            Profile::OtpRequired => {
                // 1. Exhaustion is a protocol event, checked before anything
                //    is spent or persisted.
                let remaining = self
                    .pad_source
                    .as_ref()
                    .ok_or(OtpError::Malformed("OTP session missing pad"))?
                    .remaining();
                if remaining < padded_len {
                    return Err(OtpError::Exhausted {
                        needed: padded_len,
                        remaining,
                    });
                }
                let offset = self.pad_source.as_ref().expect("checked above").offset();

                // 2. `retire` durably claims the range (counter + ledger
                //    fsync) before handing out the bytes. A failure here
                //    fails closed: nothing is consumed and the session stops.
                let pad_bytes = self
                    .pad_source
                    .as_mut()
                    .ok_or(OtpError::Malformed("OTP session missing pad"))?
                    .retire(padded_len)
                    .map_err(|e| {
                        self.failed = true;
                        OtpError::from(e)
                    })?;

                let mut masked = vec![0u8; padded_len];
                masked[..len].copy_from_slice(plaintext);
                xor_in_place(&mut masked, &pad_bytes);
                (offset as u64, masked)
            }
            Profile::AeadOnly => (0, plaintext.to_vec()),
        };

        // OTP nonces are scoped to the pad offset (never reused); AEAD-only
        // nonces are scoped to seq (sender monotonicity enforced above).
        let nonce = match self.profile {
            Profile::OtpRequired => derive_nonce(&self.nonce_key, &self.session_id, offset),
            Profile::AeadOnly => derive_nonce(&self.nonce_key, &self.session_id, seq),
        };
        let aad = build_aad(
            self.profile,
            &self.pad_id,
            &self.session_id,
            self.direction,
            offset,
            seq,
            len_u32,
            padded_u32,
        );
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
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&ct);

        self.last_seal_seq = Some(seq);
        Ok(frame)
    }

    /// Opens a sealed frame.
    ///
    /// Ordering for the OTP profile: a **spent-range check first** (a cheap
    /// in-memory scan — a range the ledger has already retired is a replay
    /// regardless of the tag, and rejecting it costs no AES-GCM work), then
    /// AEAD verification, then the sliding window, then the durable claim.
    /// AEAD verification happens before any pad byte is touched, so forged
    /// frames burn zero pad; replay is therefore rejected three times over
    /// (spent range, window, ledger overlap).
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
        let profile = Profile::from_u8(frame[1]).ok_or(OtpError::Malformed("unknown profile"))?;
        if profile != self.profile {
            return Err(OtpError::ProfileMismatch {
                expected: self.profile,
                got: profile,
            });
        }

        let seq = u64::from_be_bytes(frame[2..10].try_into().unwrap());
        let offset = u64::from_be_bytes(frame[10..18].try_into().unwrap());
        let len = u32::from_be_bytes(frame[18..22].try_into().unwrap());
        let len_usize = usize::try_from(len).map_err(|_| OtpError::Malformed("length overflow"))?;

        let padded_len = match profile {
            Profile::OtpRequired => bucket_len(len_usize)
                .ok_or(OtpError::Malformed("plaintext length exceeds OTP budget"))?,
            Profile::AeadOnly => len_usize,
        };
        let expected = HEADER_LEN
            .checked_add(padded_len)
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or(OtpError::Malformed("length overflow"))?;
        if frame.len() != expected {
            return Err(OtpError::Malformed("length mismatch"));
        }

        let nonce = &frame[22..22 + NONCE_LEN];
        let ct = &frame[22 + NONCE_LEN..];
        let padded_u32 =
            u32::try_from(padded_len).map_err(|_| OtpError::Malformed("length overflow"))?;
        let aad = build_aad(
            profile,
            &self.pad_id,
            &self.session_id,
            self.direction,
            offset,
            seq,
            len,
            padded_u32,
        );

        match profile {
            Profile::OtpRequired => {
                let offset_usize = usize::try_from(offset)
                    .map_err(|_| OtpError::Malformed("pad offset overflow"))?;

                // 1. Cheap spent-range check before any AEAD work: a range
                //    the ledger has already retired is a replay no matter
                //    what the tag says, and rejecting it here costs a range
                //    scan instead of an AES-GCM invocation. Offsets are
                //    public on the wire, so this leaks nothing.
                if self
                    .pad_source
                    .as_ref()
                    .map(|s| s.is_retired(offset_usize, padded_len))
                    .unwrap_or(false)
                {
                    return Err(OtpError::Replay);
                }

                // 2. Authenticate. A forged frame consumes zero pad.
                let mut masked = self
                    .cipher
                    .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                    .map_err(|_| OtpError::Auth)?;

                // 3. Sliding replay window over seq (allows UDP
                //    reordering). Bounded: a fixed 64-entry bitmap, not a
                //    growable structure.
                if !self.replay.accept(seq) {
                    return Err(OtpError::Replay);
                }

                // 4. `retire_at` durably claims the spent range before
                //    reading any pad byte. The ledger is the authoritative
                //    pad-side replay check.
                let pad_bytes = match self
                    .pad_source
                    .as_mut()
                    .ok_or(OtpError::Malformed("OTP session missing pad"))?
                    .retire_at(offset_usize, padded_len)
                {
                    Ok(bytes) => bytes,
                    Err(PadSourceError::Ledger(LedgerError::Overlap { .. })) => {
                        return Err(OtpError::Replay)
                    }
                    Err(e) => {
                        self.failed = true;
                        return Err(OtpError::from(e));
                    }
                };
                xor_in_place(&mut masked, &pad_bytes);
                masked.truncate(len_usize);
                Ok(masked)
            }
            Profile::AeadOnly => {
                // Authenticate, then window. No pad to consult first.
                let masked = self
                    .cipher
                    .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                    .map_err(|_| OtpError::Auth)?;
                if !self.replay.accept(seq) {
                    return Err(OtpError::Replay);
                }
                Ok(masked)
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.nonce_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{file_counter_path, CounterMode};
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
        let _ = fs::remove_file(file_counter_path(&path));
        Ledger::new_insecure_file_counter([0x11; 16], Direction::AtoB, path).unwrap()
    }

    fn pair(tag: &str) -> (Session, Session) {
        let tx = Session::otp(test_pad(4096), test_ledger(&format!("{tag}_tx")), &KEY).unwrap();
        let rx = Session::otp(test_pad(4096), test_ledger(&format!("{tag}_rx")), &KEY).unwrap();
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
        let mut tx = Session::aead_only(&KEY).unwrap();
        let mut rx = Session::aead_only(&KEY).unwrap();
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
        // Three plaintext bytes consume one 64-byte bucket.
        assert_eq!(frame.len(), HEADER_LEN + OTP_BUCKETS[0] + TAG_LEN);
    }

    #[test]
    fn buckets_hide_plaintext_length() {
        let (mut tx, _rx) = pair("bucket");
        let short = tx.seal(1, b"a").unwrap();
        let long = tx.seal(2, &[b'a'; OTP_BUCKETS[0]]).unwrap();
        assert_eq!(short.len(), long.len());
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
    fn tampered_offset_fails_auth() {
        let (mut tx, mut rx) = pair("off_tamper");
        let mut frame = tx.seal(1, b"payload").unwrap();
        frame[10] ^= 0x01; // offset drives the nonce and is bound into the AAD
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
    fn reordered_frames_are_accepted_within_the_window() {
        let (mut tx, mut rx) = pair("reorder");
        let f1 = tx.seal(1, b"one").unwrap(); // offset 0
        let f2 = tx.seal(2, b"two").unwrap(); // offset 64
                                              // UDP reorders: the later frame arrives first.
        assert_eq!(rx.open(&f2).unwrap(), b"two");
        // The earlier frame is still fresh and its pad range is unclaimed.
        assert_eq!(rx.open(&f1).unwrap(), b"one");
    }

    #[test]
    fn replay_window_rejects_frames_older_than_the_window() {
        let mut tx = Session::aead_only(&KEY).unwrap();
        let mut rx = Session::aead_only(&KEY).unwrap();
        let mut frames = Vec::new();
        for seq in 1..=(REPLAY_WINDOW + 2) {
            frames.push(tx.seal(seq, b"x").unwrap());
        }
        // Advance the window to the newest frame.
        rx.open(frames.last().unwrap()).unwrap();
        // The oldest frame is now outside the 64-frame window.
        assert!(matches!(rx.open(&frames[0]), Err(OtpError::Replay)));
    }

    #[test]
    fn seq_gap_is_allowed_and_pad_gap_is_skipped() {
        let (mut tx, mut rx) = pair("gap");
        let f1 = tx.seal(1, b"aaaa").unwrap(); // bucket [0,64)
        let _dropped = tx.seal(2, b"bbbb").unwrap(); // bucket [64,128)
        let f3 = tx.seal(3, b"cccc").unwrap(); // bucket [128,192)

        assert_eq!(rx.open(&f1).unwrap(), b"aaaa");
        // Offset jumped by 64; take_at burns the lost frame's hole.
        assert_eq!(rx.open(&f3).unwrap(), b"cccc");
        assert_eq!(rx.pad_remaining().unwrap(), 4096 - 192);
    }

    #[test]
    fn empty_message_round_trips() {
        let (mut tx, mut rx) = pair("empty");
        let frame = tx.seal(1, b"").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"");
    }

    #[test]
    fn profile_downgrade_is_refused() {
        let mut aead_tx = Session::aead_only(&KEY).unwrap();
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
            Pad::from_bytes(vec![1u8; 4096], [1u8; 16], Direction::AtoB),
            Ledger::new_insecure_file_counter(
                [1u8; 16],
                Direction::AtoB,
                env::temp_dir().join(format!("otp_wp_tx_{}", std::process::id())),
            )
            .unwrap(),
            &KEY,
        )
        .unwrap();
        let mut rx = Session::otp(
            Pad::from_bytes(vec![2u8; 4096], [2u8; 16], Direction::AtoB),
            Ledger::new_insecure_file_counter(
                [2u8; 16],
                Direction::AtoB,
                env::temp_dir().join(format!("otp_wp_rx_{}", std::process::id())),
            )
            .unwrap(),
            &KEY,
        )
        .unwrap();

        let frame = tx.seal(1, b"x").unwrap();
        // The pad id is bound into the key derivation and the AAD.
        assert!(matches!(rx.open(&frame), Err(OtpError::Auth)));
    }

    #[test]
    fn session_binding_mismatch_is_rejected() {
        // Same key, same pad bytes, different handshakes: a frame from
        // session 1 must not authenticate as a frame of session 2.
        let id = [0x33u8; 16];
        let ledger = |tag: &str| {
            let path = env::temp_dir().join(format!("otp_bind_{tag}_{}", std::process::id()));
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(file_counter_path(&path));
            Ledger::new_insecure_file_counter(id, Direction::AtoB, path).unwrap()
        };
        let seal_with = |sid: &[u8; 16]| {
            let mut tx = Session::otp_with_session(
                Pad::from_bytes(vec![0x5A; 1024], id, Direction::AtoB),
                ledger("tx"),
                &KEY,
                sid,
            )
            .unwrap();
            tx.seal(1, b"bound").unwrap()
        };

        let frame1 = seal_with(&[1u8; 16]);
        // Give session 2's sender a head start on the same pad so its frame
        // lands on an offset the receiver has *not* retired: that isolates
        // the AAD binding (an already-retired offset would be rejected by
        // the cheap spent-range check before AEAD even runs).
        let mut tx2 = Session::otp_with_session(
            Pad::from_bytes(vec![0x5A; 2048], id, Direction::AtoB),
            ledger("tx2"),
            &KEY,
            &[2u8; 16],
        )
        .unwrap();
        tx2.seal(1, b"warmup").unwrap();
        let frame2 = tx2.seal(2, b"bound").unwrap();

        let mut rx = Session::otp_with_session(
            Pad::from_bytes(vec![0x5A; 2048], id, Direction::AtoB),
            ledger("rx"),
            &KEY,
            &[1u8; 16],
        )
        .unwrap();
        assert_eq!(rx.open(&frame1).unwrap(), b"bound");
        // Same key, same pad, different session id: the AEAD associated data
        // binds the session, so authentication fails and nothing is burned.
        let before = rx.pad_remaining().unwrap();
        assert!(matches!(rx.open(&frame2), Err(OtpError::Auth)));
        assert_eq!(rx.pad_remaining().unwrap(), before);
        assert_eq!(rx.ledger_ranges().unwrap().len(), 1);
    }

    #[test]
    fn nonce_is_bound_to_the_session() {
        // The structural anti-nonce-reuse guarantee, isolated: same key,
        // same pad bytes, same offset, same seq — only the session id
        // differs, so any divergence in the frame is attributable to the
        // session id being mixed into the nonce (and the AAD).
        let id = [0x44u8; 16];
        let seal_with = |sid: &[u8; 16]| {
            let path =
                env::temp_dir().join(format!("otp_nonce_tx_{}_{}", std::process::id(), sid[0]));
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(file_counter_path(&path));
            let mut tx = Session::otp_with_session(
                Pad::from_bytes(vec![0x5A; 1024], id, Direction::AtoB),
                Ledger::new_insecure_file_counter(id, Direction::AtoB, path).unwrap(),
                &KEY,
                sid,
            )
            .unwrap();
            tx.seal(1, b"same key, same offset").unwrap()
        };

        let frame1 = seal_with(&[1u8; 16]);
        let frame2 = seal_with(&[2u8; 16]);
        // Nonce field diverges...
        assert_ne!(&frame1[22..34], &frame2[22..34]);
        // ...and therefore the ciphertext under the identical pad bytes
        // diverges too. Cross-session *rejection* on the receiver is covered
        // by session_binding_mismatch_is_rejected.
        assert_ne!(&frame1[34..], &frame2[34..]);
    }

    #[test]
    fn budget_and_quote_agree_by_exactly_one_frame() {
        let mut tx = Session::otp(
            Pad::from_bytes(vec![0x5A; OTP_MAX_PLAINTEXT], [0x11; 16], Direction::AtoB),
            test_ledger("budget"),
            &KEY,
        )
        .unwrap();

        let before = tx.budget().unwrap();
        assert_eq!(before.remaining_bytes, OTP_MAX_PLAINTEXT);
        assert_eq!(before.remaining_frames, 1);
        assert_eq!(before.max_frame_bytes, OTP_MAX_PLAINTEXT);
        assert_eq!(before.high_water, 0);
        assert_eq!(before.claimed_ranges, 0);
        assert_eq!(before.counter_mode, CounterMode::FileBacked);

        let q = tx.quote(64).unwrap();
        assert!(q.feasible);
        assert_eq!(q.pad_bytes, 64);
        let q_max = tx.quote(OTP_MAX_PLAINTEXT).unwrap();
        assert!(q_max.feasible);
        assert_eq!(q_max.pad_bytes, OTP_MAX_PLAINTEXT);
        // Over the frame cap: infeasible for a reason no budget can fix.
        let q_over = tx.quote(OTP_MAX_PLAINTEXT + 1).unwrap();
        assert!(!q_over.feasible);
        assert_eq!(q_over.pad_bytes, 0);
        assert_eq!(q_over.shortfall, None);

        // One maximum-size seal consumes exactly the budget the quote named.
        tx.seal(1, &vec![0u8; OTP_MAX_PLAINTEXT]).unwrap();
        let after = tx.budget().unwrap();
        assert_eq!(after.remaining_bytes, 0);
        assert_eq!(after.remaining_frames, 0);
        assert_eq!(after.high_water, OTP_MAX_PLAINTEXT);
        assert_eq!(after.claimed_ranges, 1);

        let q = tx.quote(64).unwrap();
        assert!(!q.feasible);
        assert_eq!(q.shortfall, Some(64));
    }

    #[test]
    fn quote_is_advisory_and_matches_the_exhaustion_error() {
        // The quote is a forecast; the seal error is the contract. When the
        // forecast says "short by S", the error says the same thing at the
        // moment of failure.
        let mut tx = Session::otp(
            Pad::from_bytes(vec![0u8; 4], [0x11; 16], Direction::AtoB),
            test_ledger("quote_err"),
            &KEY,
        )
        .unwrap();

        let q = tx.quote(64).unwrap();
        assert!(!q.feasible);
        assert_eq!(q.shortfall, Some(60));

        match tx.seal(1, b"12345") {
            Err(OtpError::Exhausted { needed, remaining }) => {
                assert_eq!(needed, 64);
                assert_eq!(remaining, 4);
                assert_eq!(needed - remaining, q.shortfall.unwrap());
            }
            other => panic!("expected exhaustion, got {other:?}"),
        }
    }

    #[test]
    fn aead_only_sessions_have_no_budget_or_quote() {
        let tx = Session::aead_only(&KEY).unwrap();
        assert!(tx.budget().is_none());
        assert!(tx.quote(64).is_none());
    }

    #[test]
    fn pad_ledger_mismatch_is_refused() {
        let pad = Pad::from_bytes(vec![0u8; 16], [1u8; 16], Direction::AtoB);
        let ledger = Ledger::new_insecure_file_counter(
            [2u8; 16],
            Direction::AtoB,
            env::temp_dir().join(format!("otp_mismatch_{}", std::process::id())),
        )
        .unwrap();
        assert!(matches!(
            Session::otp(pad, ledger, &KEY),
            Err(OtpError::Mismatch)
        ));
    }

    #[test]
    fn exhaustion_refuses_before_touching_the_ledger() {
        let mut tx = Session::otp(
            Pad::from_bytes(vec![0u8; 4], [0x11; 16], Direction::AtoB),
            test_ledger("exh"),
            &KEY,
        )
        .unwrap();

        assert!(matches!(
            tx.seal(1, b"12345"),
            Err(OtpError::Exhausted {
                needed: 64,
                remaining: 4
            })
        ));
        // Nothing was claimed, nothing was consumed.
        assert!(tx.ledger_ranges().unwrap().is_empty());
        assert_eq!(tx.pad_remaining().unwrap(), 4);
        assert!(tx.is_exhausted());
        assert!(!tx.is_failed());
        // A smaller frame still does not fit the minimum bucket.
        assert!(matches!(tx.seal(2, b"ok"), Err(OtpError::Exhausted { .. })));
    }

    #[test]
    fn sender_refuses_reused_seq() {
        let (mut tx, _rx) = pair("seqreuse");
        tx.seal(1, b"a").unwrap();
        assert!(matches!(tx.seal(1, b"b"), Err(OtpError::Replay)));
    }

    #[test]
    fn oversized_plaintext_is_refused() {
        let (mut tx, _rx) = pair("big");
        let big = vec![0u8; OTP_MAX_PLAINTEXT + 1];
        assert!(matches!(tx.seal(1, &big), Err(OtpError::TooLarge { .. })));
    }

    #[test]
    fn session_resumes_after_restart() {
        let path = env::temp_dir().join(format!("otp_resume_{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(file_counter_path(&path));

        {
            let pad = Pad::from_bytes(vec![0x5A; 256], [0x11; 16], Direction::AtoB);
            let ledger =
                Ledger::new_insecure_file_counter([0x11; 16], Direction::AtoB, path.clone())
                    .unwrap();
            let mut tx = Session::otp(pad, ledger, &KEY).unwrap();
            tx.seal(1, b"hello").unwrap();
        }

        // Restart: fresh pad bytes, same ledger on disk.
        let pad = Pad::from_bytes(vec![0x5A; 256], [0x11; 16], Direction::AtoB);
        let ledger =
            Ledger::new_insecure_file_counter([0x11; 16], Direction::AtoB, path.clone()).unwrap();
        let mut tx = Session::otp(pad, ledger, &KEY).unwrap();
        let frame = tx.seal(2, b"world").unwrap();
        // Resumed at the high-water mark instead of replaying offset 0.
        assert_eq!(
            u64::from_be_bytes(frame[10..18].try_into().unwrap()),
            OTP_BUCKETS[0] as u64
        );
        fs::remove_file(&path).ok();
        fs::remove_file(file_counter_path(&path)).ok();
    }

    #[test]
    fn sender_never_reuses_pad_across_messages() {
        let (mut tx, mut rx) = pair("noreuse");
        let f1 = tx.seal(1, b"first").unwrap();
        let f2 = tx.seal(2, b"second").unwrap();
        // Different buckets: the pad is consumed monotonically.
        let off1 = u64::from_be_bytes(f1[10..18].try_into().unwrap());
        let off2 = u64::from_be_bytes(f2[10..18].try_into().unwrap());
        assert_eq!(off1, 0);
        assert_eq!(off2, OTP_BUCKETS[0] as u64);
        assert_eq!(rx.open(&f1).unwrap(), b"first");
        assert_eq!(rx.open(&f2).unwrap(), b"second");
    }
}
