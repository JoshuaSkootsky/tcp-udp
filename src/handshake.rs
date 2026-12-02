//! Two-datagram session handshake.
//!
//! ```text
//! initiator                                              responder
//!   encapsulate to responder's static KEM key
//!   SessionRequest  ------------------------------------>
//!                     decapsulate, derive keys, confirm
//!   SessionResponse <------------------------------------
//!   verify confirmation tag, install session keys
//! ```
//!
//! # What is authenticated
//!
//! The initiator pins the responder's KEM public key fingerprint (from the
//! signed bundle) and encapsulates to it. The KEM shared secret keys a
//! KMAC256 invocation over a canonical transcript containing:
//!
//! * the protocol version and KEM algorithm id,
//! * the profile (OTP-required or AEAD-only),
//! * the pinned public-key fingerprint,
//! * both pad ids (all-zero for AEAD-only),
//! * the initiator and responder nonces,
//! * the request timestamp, and
//! * the KEM ciphertext.
//!
//! The responder returns a confirmation tag over the same transcript. Because
//! Classic McEliece uses implicit rejection (an invalid ciphertext decapsulates
//! to a pseudorandom secret rather than an error), the confirmation tag is the
//! actual authentication check. A wrong or forged request never yields usable
//! keys on the initiator.
//!
//! # The provisioned auth secret
//!
//! Both peers hold a 32-byte auth secret, distributed out of band alongside
//! the pads — a separate file, never a slice of pad material. The session
//! master key is KMAC256 keyed by that secret and absorbing the KEM shared
//! secret plus the transcript. Consequently a KEM break alone is not forgery
//! (the attacker still lacks the auth secret), and auth-secret compromise
//! alone is not forgery (the attacker still lacks the session secret). The
//! KEM here provides liveness, freshness, and session binding; it is
//! insufficient alone for authenticity, and it is never a confidentiality
//! mechanism. The AEAD keys are not forward-secret against auth-secret
//! compromise — acceptable, because confidentiality never depended on them.
//!
//! The derivation also yields a public `session_id`; callers must place it
//! in the AEAD associated data of every frame so frames are bound to exactly
//! one handshake.
//!
//! # What this does not provide
//!
//! * **Forward secrecy against static-key compromise.** Classic McEliece
//!   decapsulation with the long-term secret key recovers the secret from a
//!   recorded handshake. The pad remains the information-theoretic
//!   confidentiality layer for payloads; losing the KEM key costs integrity
//!   and availability (an attacker can force pad burn), not pad-protected
//!   plaintext. The AEAD-only profile has no such hedge.
//! * **Persistent replay protection.** [`ReplayCache`] is in-memory. A
//!   restarted responder accepts an old request again within the clock-skew
//!   window, but the fresh responder nonce still yields a fresh session key,
//!   so replay does not reveal the key. Callers that need durable replay
//!   protection must supply it above this module.
//! * **Clock accuracy.** The timestamp is an advisory anti-DoS filter, not an
//!   authentication primitive. Deployments need loose clock synchronisation
//!   (a few minutes), which is a weaker requirement than certificate validity.
//!
//! # Pad binding
//!
//! Both pad ids are bound into the transcript. A peer cannot swap the
//! A→B and B→A pads, reuse one pad in both directions, or mix material from a
//! different pad file without failing the confirmation tag. For the
//! OTP-required profile the two ids must differ.

use std::collections::VecDeque;
use std::fmt;

use rand::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::kem::{
    ciphertext_len, Ciphertext, Kem, KemError, PublicKey, SecretKey, SharedSecret,
    SHARED_SECRET_LEN,
};
use crate::kmac::kmac256;
use crate::otp::Profile;
use crate::PACKET_HEADER_LEN;

/// Handshake wire version.
const VERSION: u8 = 1;
/// Nonce length in bytes.
const NONCE_LEN: usize = 32;
/// Confirmation tag length in bytes.
const TAG_LEN: usize = 32;
/// Pad id length in bytes.
pub const PAD_ID_LEN: usize = 16;
/// Timestamp length in bytes.
const TIMESTAMP_LEN: usize = 8;

/// `[version][alg][profile][client_nonce][pad_a][pad_b][timestamp]`.
const REQUEST_FIXED_LEN: usize = 1 + 2 + 1 + NONCE_LEN + 2 * PAD_ID_LEN + TIMESTAMP_LEN;
/// `[version][alg][client_nonce][server_nonce][confirm_tag]`.
const RESPONSE_LEN: usize = 1 + 2 + NONCE_LEN + NONCE_LEN + TAG_LEN;

/// Default acceptable clock skew for request timestamps, in seconds.
pub const DEFAULT_MAX_CLOCK_SKEW: u64 = 5 * 60;

/// Packet id carrying a [`SessionRequest`].
pub const REQUEST_PACKET_ID: u16 = 0x1001;
/// Packet id carrying a [`SessionResponse`].
pub const RESPONSE_PACKET_ID: u16 = 0x1002;

const TRANSCRIPT_DOMAIN: &[u8] = b"tcp-udp handshake transcript v1";
const MASTER_CUSTOM: &[u8] = b"tcp-udp session master v1";
const CONFIRM_CUSTOM: &[u8] = b"tcp-udp key confirmation v1";
const DIRECTION_CUSTOM: &[u8] = b"tcp-udp direction key v1";
const SESSION_ID_CUSTOM: &[u8] = b"tcp-udp session id v1";
/// Session identifier length in bytes.
pub const SESSION_ID_LEN: usize = 16;

/// Errors returned by the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// Structurally invalid message.
    Malformed(&'static str),
    /// Unknown handshake version.
    BadVersion(u8),
    /// Algorithm id is not supported by this build.
    UnsupportedAlgorithm(u16),
    /// Message algorithm does not match the selected KEM.
    AlgorithmMismatch { expected: u16, got: u16 },
    /// Profile does not match the configured policy.
    ProfileMismatch { expected: Profile, got: Profile },
    /// Pads, fingerprint, or policy disagree with the pinned configuration.
    ParamsMismatch(&'static str),
    /// Request timestamp is outside the accepted clock skew.
    Stale { skew: u64, max: u64 },
    /// The initiator nonce was already seen by this responder.
    Replay,
    /// KEM failure.
    Kem(KemError),
    /// The responder could not confirm the derived key.
    ConfirmationFailed,
    /// The response does not echo the request nonce.
    NonceMismatch,
    /// The serialized handshake message would exceed one datagram.
    TooLarge { len: usize, max: usize },
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed handshake message: {m}"),
            Self::BadVersion(v) => write!(f, "unsupported handshake version {v}"),
            Self::UnsupportedAlgorithm(a) => write!(f, "unsupported KEM algorithm 0x{a:04x}"),
            Self::AlgorithmMismatch { expected, got } => {
                write!(
                    f,
                    "KEM algorithm mismatch: expected 0x{expected:04x}, got 0x{got:04x}"
                )
            }
            Self::ProfileMismatch { expected, got } => {
                write!(f, "profile mismatch: expected {expected:?}, got {got:?}")
            }
            Self::ParamsMismatch(m) => write!(f, "handshake parameters rejected: {m}"),
            Self::Stale { skew, max } => {
                write!(f, "stale handshake request: skew {skew}s exceeds {max}s")
            }
            Self::Replay => write!(f, "replayed handshake request"),
            Self::Kem(e) => write!(f, "KEM error: {e}"),
            Self::ConfirmationFailed => write!(f, "handshake key confirmation failed"),
            Self::NonceMismatch => write!(f, "handshake response nonce does not match"),
            Self::TooLarge { len, max } => {
                write!(
                    f,
                    "handshake message of {len} bytes exceeds the {max}-byte limit"
                )
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<KemError> for HandshakeError {
    fn from(e: KemError) -> Self {
        Self::Kem(e)
    }
}

fn validate_pads(
    profile: Profile,
    pad_a: &[u8; PAD_ID_LEN],
    pad_b: &[u8; PAD_ID_LEN],
) -> Result<(), HandshakeError> {
    match profile {
        Profile::AeadOnly => {
            if pad_a != &[0u8; PAD_ID_LEN] || pad_b != &[0u8; PAD_ID_LEN] {
                return Err(HandshakeError::ParamsMismatch(
                    "AEAD-only handshakes must use all-zero pad ids",
                ));
            }
        }
        Profile::OtpRequired => {
            if pad_a == pad_b {
                return Err(HandshakeError::ParamsMismatch(
                    "the two directions must use different pads",
                ));
            }
        }
    }
    Ok(())
}

fn push_field(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
    buf.extend_from_slice(field);
}

fn transcript(
    request: &SessionRequest,
    public_key_fingerprint: &[u8; 32],
    server_nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        TRANSCRIPT_DOMAIN.len()
            + 4
            + 1
            + 2
            + 1
            + (4 + 32)
            + (4 + NONCE_LEN)
            + (4 + PAD_ID_LEN) * 2
            + TIMESTAMP_LEN
            + (4 + request.ciphertext.len())
            + (4 + NONCE_LEN),
    );
    buf.extend_from_slice(TRANSCRIPT_DOMAIN);
    buf.push(request.version);
    buf.extend_from_slice(&request.algorithm.to_be_bytes());
    buf.push(request.profile.as_u8());
    push_field(&mut buf, public_key_fingerprint);
    push_field(&mut buf, &request.client_nonce);
    push_field(&mut buf, &request.pad_a);
    push_field(&mut buf, &request.pad_b);
    buf.extend_from_slice(&request.timestamp.to_be_bytes());
    push_field(&mut buf, &request.ciphertext);
    push_field(&mut buf, server_nonce);
    buf
}

fn key_from_kmac(bytes: Vec<u8>) -> Zeroizing<[u8; 32]> {
    let bytes = Zeroizing::new(bytes);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    key
}

/// Derives the direction keys and the confirmation tag from the KEM secret
/// and the full transcript.
/// Derives the session keys, session id, and confirmation tag.
///
/// The master key is KMAC256 keyed by the **provisioned auth secret** (a
/// 32-byte secret distributed out-of-band alongside the pads, never a pad
/// slice) absorbing the KEM shared secret and the transcript. Neither input
/// alone yields the master: a KEM break is not forgery by itself, and auth
/// secret compromise is not forgery by itself.
fn derive_session(
    shared: &SharedSecret,
    transcript: &[u8],
    auth_secret: &[u8; 32],
) -> (SessionKeys, [u8; TAG_LEN]) {
    // Canonical framing: both variable-position inputs are length-prefixed
    // (big-endian, for consistency with the rest of the crate) so no
    // concatenation ambiguity is possible even if a future field changes
    // length. Pinned here before any KATs freeze the format.
    let mut input = Vec::with_capacity(8 + SHARED_SECRET_LEN + 8 + transcript.len());
    input.extend_from_slice(&(SHARED_SECRET_LEN as u64).to_be_bytes());
    input.extend_from_slice(shared.as_bytes());
    input.extend_from_slice(&(transcript.len() as u64).to_be_bytes());
    input.extend_from_slice(transcript);
    let master = Zeroizing::new(kmac256(auth_secret, &input, 32, MASTER_CUSTOM));

    let a_to_b = key_from_kmac(kmac256(&master, b"a->b", 32, DIRECTION_CUSTOM));
    let b_to_a = key_from_kmac(kmac256(&master, b"b->a", 32, DIRECTION_CUSTOM));

    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id.copy_from_slice(&kmac256(
        &master,
        transcript,
        SESSION_ID_LEN,
        SESSION_ID_CUSTOM,
    ));

    let tag_bytes = kmac256(&master, transcript, TAG_LEN, CONFIRM_CUSTOM);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&tag_bytes);

    (
        SessionKeys {
            session_id,
            a_to_b,
            b_to_a,
        },
        tag,
    )
}

/// Session keys established by a handshake.
///
/// The two directions are derived independently from the same master key.
/// They are zeroized on drop and never printed. `session_id` is a public
/// binding value: it is not a secret, and callers must put it into the AEAD
/// associated data (see `Session::otp_with_session`) so every frame is bound
/// to this handshake.
pub struct SessionKeys {
    session_id: [u8; SESSION_ID_LEN],
    a_to_b: Zeroizing<[u8; 32]>,
    b_to_a: Zeroizing<[u8; 32]>,
}

impl SessionKeys {
    /// Key for initiator→responder frames.
    pub fn a_to_b(&self) -> &[u8; 32] {
        &self.a_to_b
    }

    /// Key for responder→initiator frames.
    pub fn b_to_a(&self) -> &[u8; 32] {
        &self.b_to_a
    }

    /// Identifier binding both directions to this handshake. Put it in the
    /// AEAD associated data of every frame.
    pub fn session_id(&self) -> &[u8; SESSION_ID_LEN] {
        &self.session_id
    }
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("session_id", &hex::encode(self.session_id))
            .field("a_to_b", &"-- redacted --")
            .field("b_to_a", &"-- redacted --")
            .finish()
    }
}

/// Pinned handshake policy.
///
/// Both peers construct this from the same out-of-band bundle. The responder
/// checks the incoming request against it, so a request cannot downgrade the
/// profile, swap pad ids, or select a different responder key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeParams {
    pub profile: Profile,
    pub pad_a: [u8; PAD_ID_LEN],
    pub pad_b: [u8; PAD_ID_LEN],
    pub public_key_fingerprint: [u8; 32],
}

impl HandshakeParams {
    pub fn new(
        profile: Profile,
        pad_a: [u8; PAD_ID_LEN],
        pad_b: [u8; PAD_ID_LEN],
        public_key_fingerprint: [u8; 32],
    ) -> Result<Self, HandshakeError> {
        validate_pads(profile, &pad_a, &pad_b)?;
        Ok(Self {
            profile,
            pad_a,
            pad_b,
            public_key_fingerprint,
        })
    }

    fn validate(&self) -> Result<(), HandshakeError> {
        validate_pads(self.profile, &self.pad_a, &self.pad_b)
    }
}

/// The first handshake datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRequest {
    version: u8,
    algorithm: u16,
    profile: Profile,
    client_nonce: [u8; NONCE_LEN],
    pad_a: [u8; PAD_ID_LEN],
    pad_b: [u8; PAD_ID_LEN],
    timestamp: u64,
    ciphertext: Vec<u8>,
}

impl SessionRequest {
    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn client_nonce(&self) -> &[u8; NONCE_LEN] {
        &self.client_nonce
    }

    pub fn pad_ids(&self) -> (&[u8; PAD_ID_LEN], &[u8; PAD_ID_LEN]) {
        (&self.pad_a, &self.pad_b)
    }

    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Serializes the request. The result must still be wrapped in a
    /// [`crate::Packet`], so the cap check includes the packet header.
    pub fn serialize(&self) -> Result<Vec<u8>, HandshakeError> {
        let ct_len = ciphertext_len(self.algorithm)
            .ok_or(HandshakeError::UnsupportedAlgorithm(self.algorithm))?;
        if self.ciphertext.len() != ct_len {
            return Err(HandshakeError::Malformed("KEM ciphertext length mismatch"));
        }
        validate_pads(self.profile, &self.pad_a, &self.pad_b)?;

        let total = REQUEST_FIXED_LEN
            .checked_add(ct_len)
            .ok_or(HandshakeError::Malformed("length overflow"))?;
        let on_wire = total
            .checked_add(PACKET_HEADER_LEN)
            .ok_or(HandshakeError::Malformed("length overflow"))?;
        if on_wire > crate::MAX_DATAGRAM_SIZE {
            return Err(HandshakeError::TooLarge {
                len: on_wire,
                max: crate::MAX_DATAGRAM_SIZE,
            });
        }

        let mut out = Vec::with_capacity(total);
        out.push(self.version);
        out.extend_from_slice(&self.algorithm.to_be_bytes());
        out.push(self.profile.as_u8());
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.pad_a);
        out.extend_from_slice(&self.pad_b);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Parses a request. Returns `None` for any structural problem.
    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.len() < REQUEST_FIXED_LEN {
            return None;
        }
        if data[0] != VERSION {
            return None;
        }
        let algorithm = u16::from_be_bytes([data[1], data[2]]);
        let ct_len = ciphertext_len(algorithm)?;
        let total = REQUEST_FIXED_LEN.checked_add(ct_len)?;
        if data.len() != total {
            return None;
        }
        // The payload plus its packet header must fit one datagram.
        if data.len() + PACKET_HEADER_LEN > crate::MAX_DATAGRAM_SIZE {
            return None;
        }
        let profile = Profile::from_u8(data[3])?;

        let mut client_nonce = [0u8; NONCE_LEN];
        client_nonce.copy_from_slice(&data[4..4 + NONCE_LEN]);
        let mut pad_a = [0u8; PAD_ID_LEN];
        let mut pad_b = [0u8; PAD_ID_LEN];
        let pad_start = 4 + NONCE_LEN;
        pad_a.copy_from_slice(&data[pad_start..pad_start + PAD_ID_LEN]);
        pad_b.copy_from_slice(&data[pad_start + PAD_ID_LEN..pad_start + 2 * PAD_ID_LEN]);
        let ts_start = pad_start + 2 * PAD_ID_LEN;
        let timestamp =
            u64::from_be_bytes(data[ts_start..ts_start + TIMESTAMP_LEN].try_into().ok()?);
        let ct_start = REQUEST_FIXED_LEN;

        validate_pads(profile, &pad_a, &pad_b).ok()?;

        Some(Self {
            version: VERSION,
            algorithm,
            profile,
            client_nonce,
            pad_a,
            pad_b,
            timestamp,
            ciphertext: data[ct_start..].to_vec(),
        })
    }
}

/// The second handshake datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionResponse {
    version: u8,
    algorithm: u16,
    client_nonce: [u8; NONCE_LEN],
    server_nonce: [u8; NONCE_LEN],
    confirm_tag: [u8; TAG_LEN],
}

impl SessionResponse {
    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub fn client_nonce(&self) -> &[u8; NONCE_LEN] {
        &self.client_nonce
    }

    pub fn server_nonce(&self) -> &[u8; NONCE_LEN] {
        &self.server_nonce
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESPONSE_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.algorithm.to_be_bytes());
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.confirm_tag);
        out
    }

    /// Parses a response. Returns `None` for any structural problem.
    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.len() != RESPONSE_LEN {
            return None;
        }
        if data[0] != VERSION {
            return None;
        }
        let algorithm = u16::from_be_bytes([data[1], data[2]]);
        // Reject unknown algorithm ids even though the tag check would fail
        // later; failing at the decoder keeps the parser total.
        ciphertext_len(algorithm)?;

        let mut client_nonce = [0u8; NONCE_LEN];
        client_nonce.copy_from_slice(&data[3..3 + NONCE_LEN]);
        let mut server_nonce = [0u8; NONCE_LEN];
        server_nonce.copy_from_slice(&data[3 + NONCE_LEN..3 + 2 * NONCE_LEN]);
        let mut confirm_tag = [0u8; TAG_LEN];
        confirm_tag.copy_from_slice(&data[3 + 2 * NONCE_LEN..RESPONSE_LEN]);

        Some(Self {
            version: VERSION,
            algorithm,
            client_nonce,
            server_nonce,
            confirm_tag,
        })
    }
}

/// In-memory FIFO cache of initiator nonces.
///
/// Bounded so a flood cannot grow memory without limit. Eviction is FIFO;
/// the timestamp window bounds how long an evicted nonce could still be
/// useful. This is an anti-DoS filter, not a durable replay database.
#[derive(Debug)]
pub struct ReplayCache {
    seen: VecDeque<[u8; NONCE_LEN]>,
    capacity: usize,
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: VecDeque::with_capacity(capacity.max(1)),
            capacity: capacity.max(1),
        }
    }

    /// Records a nonce, returning `false` if it has already been seen.
    pub fn check_and_insert(&mut self, nonce: [u8; NONCE_LEN]) -> bool {
        if self.seen.contains(&nonce) {
            return false;
        }
        if self.seen.len() == self.capacity {
            self.seen.pop_front();
        }
        self.seen.push_back(nonce);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(1024)
    }
}

/// Initiator side of the handshake.
///
/// Returns the request to send and a pending state that consumes the KEM
/// shared secret. A pending state that is dropped without [`PendingSession::finish`]
/// zeroizes the secret.
pub struct PendingSession {
    request: SessionRequest,
    shared: SharedSecret,
    auth_secret: Zeroizing<[u8; 32]>,
    public_key_fingerprint: [u8; 32],
}

impl PendingSession {
    pub fn request(&self) -> &SessionRequest {
        &self.request
    }

    /// Verifies the responder's confirmation and returns the session keys.
    pub fn finish(self, response: &SessionResponse) -> Result<SessionKeys, HandshakeError> {
        if response.version != VERSION {
            return Err(HandshakeError::BadVersion(response.version));
        }
        if response.algorithm != self.request.algorithm {
            return Err(HandshakeError::AlgorithmMismatch {
                expected: self.request.algorithm,
                got: response.algorithm,
            });
        }
        if response.client_nonce != self.request.client_nonce {
            return Err(HandshakeError::NonceMismatch);
        }

        let t = transcript(
            &self.request,
            &self.public_key_fingerprint,
            &response.server_nonce,
        );
        let (keys, expected) = derive_session(&self.shared, &t, &self.auth_secret);
        if expected
            .as_slice()
            .ct_eq(response.confirm_tag.as_slice())
            .unwrap_u8()
            != 1
        {
            return Err(HandshakeError::ConfirmationFailed);
        }
        Ok(keys)
    }
}

impl fmt::Debug for PendingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSession")
            .field("request", &self.request)
            .field("shared", &"-- redacted --")
            .finish()
    }
}

/// Initiator: encapsulates to the pinned responder key and builds the request.
///
/// `auth_secret` is the 32-byte provisioning secret shared out of band
/// alongside the pads. It keys the KMAC that combines the KEM secret with
/// the transcript, so a KEM break alone cannot forge a session key.
pub fn initiate<K: Kem, R: RngCore + CryptoRng>(
    kem: &K,
    responder_public_key: &PublicKey,
    params: &HandshakeParams,
    auth_secret: &[u8; 32],
    timestamp: u64,
    rng: &mut R,
) -> Result<(SessionRequest, PendingSession), HandshakeError> {
    params.validate()?;

    if responder_public_key.fingerprint() != params.public_key_fingerprint {
        return Err(HandshakeError::ParamsMismatch(
            "responder public key does not match the pinned fingerprint",
        ));
    }

    let mut client_nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut client_nonce);

    let (ciphertext, shared) = kem.encapsulate(responder_public_key, rng)?;

    let request = SessionRequest {
        version: VERSION,
        algorithm: K::ALGORITHM_ID,
        profile: params.profile,
        client_nonce,
        pad_a: params.pad_a,
        pad_b: params.pad_b,
        timestamp,
        ciphertext: ciphertext.as_bytes().to_vec(),
    };
    // Validate the encoding now rather than after the caller has sent it.
    request.serialize()?;

    Ok((
        request.clone(),
        PendingSession {
            request,
            shared,
            auth_secret: Zeroizing::new(*auth_secret),
            public_key_fingerprint: params.public_key_fingerprint,
        },
    ))
}

/// Responder: validates the request, decapsulates, derives keys, and builds
/// the confirmation response.
///
/// `now` and `max_skew` control the timestamp check. `replay` must be retained
/// across requests for its check to be meaningful.
#[allow(clippy::too_many_arguments)]
pub fn respond<K: Kem, R: RngCore + CryptoRng>(
    kem: &K,
    responder_secret_key: &SecretKey,
    params: &HandshakeParams,
    auth_secret: &[u8; 32],
    request: &SessionRequest,
    now: u64,
    max_skew: u64,
    replay: &mut ReplayCache,
    rng: &mut R,
) -> Result<(SessionResponse, SessionKeys), HandshakeError> {
    params.validate()?;

    if request.version != VERSION {
        return Err(HandshakeError::BadVersion(request.version));
    }
    if request.algorithm != K::ALGORITHM_ID {
        return Err(HandshakeError::AlgorithmMismatch {
            expected: K::ALGORITHM_ID,
            got: request.algorithm,
        });
    }
    if request.profile != params.profile {
        return Err(HandshakeError::ProfileMismatch {
            expected: params.profile,
            got: request.profile,
        });
    }
    if request.pad_a != params.pad_a || request.pad_b != params.pad_b {
        return Err(HandshakeError::ParamsMismatch(
            "request pad ids do not match the pinned bundle",
        ));
    }

    let skew = now.abs_diff(request.timestamp);
    if skew > max_skew {
        return Err(HandshakeError::Stale {
            skew,
            max: max_skew,
        });
    }

    if !replay.check_and_insert(request.client_nonce) {
        return Err(HandshakeError::Replay);
    }

    let ciphertext = Ciphertext::from_bytes(request.ciphertext.clone());
    let shared = kem.decapsulate(responder_secret_key, &ciphertext)?;

    let mut server_nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut server_nonce);

    let t = transcript(request, &params.public_key_fingerprint, &server_nonce);
    let (keys, confirm_tag) = derive_session(&shared, &t, auth_secret);

    let response = SessionResponse {
        version: VERSION,
        algorithm: K::ALGORITHM_ID,
        client_nonce: request.client_nonce,
        server_nonce,
        confirm_tag,
    };

    Ok((response, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::{InsecureTestKem, ALG_CLASSIC_MCELIECE_6960119F};
    use crate::ledger::Ledger;
    use crate::pad::{Direction, Pad};
    use crate::Session;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    const NOW: u64 = 1_800_000_000;
    const SKEW: u64 = DEFAULT_MAX_CLOCK_SKEW;
    const AUTH: [u8; 32] = [0xA5; 32];

    fn rng(seed: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([seed; 32])
    }

    fn setup(profile: Profile) -> (InsecureTestKem, PublicKey, SecretKey, HandshakeParams) {
        let kem = InsecureTestKem;
        let mut r = rng(9);
        let (public, secret) = kem.generate(&mut r).unwrap();
        let params = match profile {
            Profile::OtpRequired => {
                HandshakeParams::new(profile, [0xA1; 16], [0xB2; 16], public.fingerprint()).unwrap()
            }
            Profile::AeadOnly => {
                HandshakeParams::new(profile, [0u8; 16], [0u8; 16], public.fingerprint()).unwrap()
            }
        };
        (kem, public, secret, params)
    }

    #[test]
    fn aead_only_handshake_round_trip() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(1);
        let (request, pending) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let wire = request.serialize().unwrap();
        let parsed = SessionRequest::deserialize(&wire).unwrap();
        assert_eq!(parsed, request);

        let mut rr = rng(2);
        let mut cache = ReplayCache::default();
        let (response, server_keys) = respond(
            &kem, &secret, &params, &AUTH, &parsed, NOW, SKEW, &mut cache, &mut rr,
        )
        .unwrap();

        let resp_wire = response.serialize();
        let resp = SessionResponse::deserialize(&resp_wire).unwrap();
        let client_keys = pending.finish(&resp).unwrap();

        assert_eq!(client_keys.a_to_b(), server_keys.a_to_b());
        assert_eq!(client_keys.b_to_a(), server_keys.b_to_a());
        assert_eq!(client_keys.session_id(), server_keys.session_id());
        assert_ne!(client_keys.a_to_b(), client_keys.b_to_a());
    }

    #[test]
    fn otp_handshake_round_trip_and_feeds_sessions() {
        let (kem, public, secret, params) = setup(Profile::OtpRequired);
        let mut ir = rng(3);
        let (request, pending) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let request = SessionRequest::deserialize(&request.serialize().unwrap()).unwrap();

        let mut rr = rng(4);
        let mut cache = ReplayCache::default();
        let (response, server_keys) = respond(
            &kem, &secret, &params, &AUTH, &request, NOW, SKEW, &mut cache, &mut rr,
        )
        .unwrap();
        let client_keys = pending.finish(&response).unwrap();

        // A -> B: initiator seals with the a_to_b key and the A pad.
        let mut tx = Session::otp(
            Pad::from_bytes(vec![0x11; 4096], [0xA1; 16], Direction::AtoB),
            Ledger::new_insecure_file_counter(
                [0xA1; 16],
                Direction::AtoB,
                std::env::temp_dir().join(format!("hs_tx_{}", std::process::id())),
            )
            .unwrap(),
            client_keys.a_to_b(),
        )
        .unwrap();
        let mut rx = Session::otp(
            Pad::from_bytes(vec![0x11; 4096], [0xA1; 16], Direction::AtoB),
            Ledger::new_insecure_file_counter(
                [0xA1; 16],
                Direction::AtoB,
                std::env::temp_dir().join(format!("hs_rx_{}", std::process::id())),
            )
            .unwrap(),
            server_keys.a_to_b(),
        )
        .unwrap();
        let frame = tx.seal(1, b"hello handshake").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"hello handshake");

        // B -> A: the opposite direction uses the other key and the B pad.
        let mut tx = Session::otp(
            Pad::from_bytes(vec![0x22; 4096], [0xB2; 16], Direction::BtoA),
            Ledger::new_insecure_file_counter(
                [0xB2; 16],
                Direction::BtoA,
                std::env::temp_dir().join(format!("hs_tx2_{}", std::process::id())),
            )
            .unwrap(),
            server_keys.b_to_a(),
        )
        .unwrap();
        let mut rx = Session::otp(
            Pad::from_bytes(vec![0x22; 4096], [0xB2; 16], Direction::BtoA),
            Ledger::new_insecure_file_counter(
                [0xB2; 16],
                Direction::BtoA,
                std::env::temp_dir().join(format!("hs_rx2_{}", std::process::id())),
            )
            .unwrap(),
            client_keys.b_to_a(),
        )
        .unwrap();
        let frame = tx.seal(1, b"reverse").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"reverse");
    }

    #[test]
    fn aead_only_keys_feed_sessions() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(5);
        let (request, pending) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let request = SessionRequest::deserialize(&request.serialize().unwrap()).unwrap();
        let mut rr = rng(6);
        let mut cache = ReplayCache::default();
        let (response, server_keys) = respond(
            &kem, &secret, &params, &AUTH, &request, NOW, SKEW, &mut cache, &mut rr,
        )
        .unwrap();
        let client_keys = pending.finish(&response).unwrap();

        let mut tx = Session::aead_only(client_keys.a_to_b()).unwrap();
        let mut rx = Session::aead_only(server_keys.a_to_b()).unwrap();
        let frame = tx.seal(1, b"aead handshake").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"aead handshake");
    }

    #[test]
    fn fresh_handshakes_derive_fresh_keys() {
        let (kem, public, secret, params) = setup(Profile::OtpRequired);
        let mut cache = ReplayCache::default();

        let mut ir = rng(7);
        let (r1, p1) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let (resp1, k1) = respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &r1,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(8),
        )
        .unwrap();
        let c1 = p1.finish(&resp1).unwrap();

        let (r2, p2) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let (resp2, k2) = respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &r2,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(10),
        )
        .unwrap();
        let c2 = p2.finish(&resp2).unwrap();

        assert_ne!(k1.a_to_b(), k2.a_to_b());
        assert_ne!(c1.a_to_b(), c2.a_to_b());
        assert_ne!(k1.session_id(), k2.session_id());
        assert_eq!(c1.a_to_b(), k1.a_to_b());
    }

    #[test]
    fn auth_secret_is_mixed_into_the_master() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut cache = ReplayCache::default();

        // Matching secrets confirm and agree on the session id.
        let (r1, p1) = initiate(&kem, &public, &params, &AUTH, NOW, &mut rng(30)).unwrap();
        let (resp1, k1) = respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &r1,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(31),
        )
        .unwrap();
        let c1 = p1.finish(&resp1).unwrap();
        assert_eq!(c1.session_id(), k1.session_id());

        // A responder holding a different auth secret derives different keys,
        // so the confirmation tag cannot match: a KEM secret alone is not
        // enough to forge a session.
        let (r2, p2) = initiate(&kem, &public, &params, &AUTH, NOW, &mut rng(32)).unwrap();
        let (resp2, k2) = respond(
            &kem,
            &secret,
            &params,
            &[0x99; 32],
            &r2,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(33),
        )
        .unwrap();
        assert!(matches!(
            p2.finish(&resp2),
            Err(HandshakeError::ConfirmationFailed)
        ));
        assert_ne!(k1.a_to_b(), k2.a_to_b());
        assert_ne!(k1.session_id(), k2.session_id());
    }

    #[test]
    fn tampered_ciphertext_fails_confirmation() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(11);
        let (request, pending) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();

        let mut bytes = request.serialize().unwrap();
        // The ciphertext is the trailing 32 bytes for the test KEM.
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let tampered = SessionRequest::deserialize(&bytes).unwrap();

        let mut cache = ReplayCache::default();
        let (response, _) = respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &tampered,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(12),
        )
        .unwrap();
        // The response is structurally valid but the initiator's transcript
        // and secret differ, so the confirmation tag cannot match.
        assert!(matches!(
            pending.finish(&response),
            Err(HandshakeError::ConfirmationFailed)
        ));
    }

    #[test]
    fn wrong_response_nonce_is_rejected() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(13);
        let (request, pending) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let mut cache = ReplayCache::default();
        let (mut response, _) = respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &request,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(14),
        )
        .unwrap();
        response.client_nonce[0] ^= 0x01;
        assert!(matches!(
            pending.finish(&response),
            Err(HandshakeError::NonceMismatch)
        ));
    }

    #[test]
    fn stale_request_is_rejected() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(15);
        let (request, _) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let mut cache = ReplayCache::default();
        assert!(matches!(
            respond(
                &kem,
                &secret,
                &params,
                &AUTH,
                &request,
                NOW + SKEW + 1,
                SKEW,
                &mut cache,
                &mut rng(16)
            ),
            Err(HandshakeError::Stale { .. })
        ));
    }

    #[test]
    fn replayed_request_is_rejected() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(17);
        let (request, _) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let mut cache = ReplayCache::default();
        respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &request,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(18),
        )
        .unwrap();
        assert!(matches!(
            respond(
                &kem,
                &secret,
                &params,
                &AUTH,
                &request,
                NOW,
                SKEW,
                &mut cache,
                &mut rng(19)
            ),
            Err(HandshakeError::Replay)
        ));
    }

    #[test]
    fn pad_swap_is_rejected() {
        let (kem, public, secret, params) = setup(Profile::OtpRequired);
        let mut ir = rng(20);
        let (request, _) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();

        let swapped = HandshakeParams {
            pad_a: params.pad_b,
            pad_b: params.pad_a,
            ..params
        };
        let mut cache = ReplayCache::default();
        assert!(matches!(
            respond(
                &kem,
                &secret,
                &swapped,
                &AUTH,
                &request,
                NOW,
                SKEW,
                &mut cache,
                &mut rng(21)
            ),
            Err(HandshakeError::ParamsMismatch(_))
        ));
    }

    #[test]
    fn profile_downgrade_is_rejected() {
        let (kem, public, secret, params) = setup(Profile::OtpRequired);
        let mut ir = rng(22);
        let (request, _) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let aead = HandshakeParams {
            profile: Profile::AeadOnly,
            pad_a: [0u8; 16],
            pad_b: [0u8; 16],
            ..params
        };
        let mut cache = ReplayCache::default();
        assert!(matches!(
            respond(
                &kem,
                &secret,
                &aead,
                &AUTH,
                &request,
                NOW,
                SKEW,
                &mut cache,
                &mut rng(23)
            ),
            Err(HandshakeError::ProfileMismatch { .. })
        ));
    }

    #[test]
    fn mismatched_pinned_key_is_rejected() {
        let (kem, public, _, mut params) = setup(Profile::AeadOnly);
        params.public_key_fingerprint[0] ^= 0x01;
        assert!(matches!(
            initiate(&kem, &public, &params, &AUTH, NOW, &mut rng(24)),
            Err(HandshakeError::ParamsMismatch(_))
        ));
    }

    #[test]
    fn otp_params_reject_identical_pads() {
        assert!(
            HandshakeParams::new(Profile::OtpRequired, [1u8; 16], [1u8; 16], [0u8; 32]).is_err()
        );
    }

    #[test]
    fn aead_params_require_zero_pads() {
        assert!(HandshakeParams::new(Profile::AeadOnly, [1u8; 16], [0u8; 16], [0u8; 32]).is_err());
    }

    #[test]
    fn golden_request_wire_vector() {
        // Build a request with the deterministic test KEM, then pin the bytes.
        let (kem, public, _, params) = setup(Profile::AeadOnly);
        let mut ir = rng(0);
        let (request, _) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let bytes = request.serialize().unwrap();

        assert_eq!(bytes[0], VERSION);
        assert_eq!(u16::from_be_bytes([bytes[1], bytes[2]]), 0xFFFF);
        assert_eq!(bytes[3], Profile::AeadOnly.as_u8());
        assert_eq!(bytes.len(), REQUEST_FIXED_LEN + 32);
        assert_eq!(request.client_nonce(), &bytes[4..36]);
        assert_eq!(&bytes[36..52], &[0u8; 16]);
        assert_eq!(&bytes[52..68], &[0u8; 16]);
        assert_eq!(u64::from_be_bytes(bytes[68..76].try_into().unwrap()), NOW);
    }

    #[test]
    fn mceliece_handshake_fits_one_datagram() {
        let ct = <crate::kem::ClassicMcEliece6960119f as Kem>::CIPHERTEXT_LEN;
        let request_on_wire = REQUEST_FIXED_LEN + ct + PACKET_HEADER_LEN;
        let response_on_wire = RESPONSE_LEN + PACKET_HEADER_LEN;
        assert!(request_on_wire <= crate::MAX_DATAGRAM_SIZE);
        assert!(response_on_wire <= crate::MAX_DATAGRAM_SIZE);
    }

    #[test]
    fn golden_response_wire_vector() {
        let response = SessionResponse {
            version: VERSION,
            algorithm: ALG_CLASSIC_MCELIECE_6960119F,
            client_nonce: [0x11; NONCE_LEN],
            server_nonce: [0x22; NONCE_LEN],
            confirm_tag: [0x33; TAG_LEN],
        };
        let bytes = response.serialize();
        assert_eq!(bytes.len(), RESPONSE_LEN);
        assert_eq!(bytes[0], VERSION);
        assert_eq!(&bytes[1..3], &ALG_CLASSIC_MCELIECE_6960119F.to_be_bytes());
        assert_eq!(&bytes[3..35], &[0x11; NONCE_LEN]);
        assert_eq!(&bytes[35..67], &[0x22; NONCE_LEN]);
        assert_eq!(&bytes[67..99], &[0x33; TAG_LEN]);
        assert_eq!(SessionResponse::deserialize(&bytes), Some(response));
    }

    #[test]
    fn decoders_reject_malformed_messages() {
        assert!(SessionRequest::deserialize(&[]).is_none());

        // Unknown algorithm.
        let mut bytes = vec![VERSION, 0x00, 0x99];
        bytes.extend_from_slice(&[0u8; REQUEST_FIXED_LEN - 3]);
        assert!(SessionRequest::deserialize(&bytes).is_none());

        // Bad version.
        let mut bytes = vec![VERSION + 1, 0x00, 0x01];
        bytes.extend_from_slice(&[0u8; REQUEST_FIXED_LEN - 3]);
        assert!(SessionRequest::deserialize(&bytes).is_none());

        // Truncated and trailing bytes.
        let (kem, public, _, params) = setup(Profile::AeadOnly);
        let mut ir = rng(25);
        let (request, _) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let bytes = request.serialize().unwrap();
        assert!(SessionRequest::deserialize(&bytes[..bytes.len() - 1]).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(SessionRequest::deserialize(&long).is_none());

        // Response length is fixed.
        let response = SessionResponse::deserialize(&[0u8; RESPONSE_LEN - 1]);
        assert!(response.is_none());
        let response = SessionResponse::deserialize(&[0u8; RESPONSE_LEN + 1]);
        assert!(response.is_none());
    }

    #[test]
    fn decoders_never_panic_on_arbitrary_bytes() {
        let mut state = 0xDEAD_BEEF_CAFE_1234u64;
        for len in 0..512 {
            let mut data = vec![0u8; len];
            for b in data.iter_mut() {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *b = (state >> 33) as u8;
            }
            let _ = SessionRequest::deserialize(&data);
            let _ = SessionResponse::deserialize(&data);
        }
    }

    #[test]
    fn replay_cache_is_fifo_bounded() {
        let mut cache = ReplayCache::new(2);
        assert!(cache.check_and_insert([1u8; 32]));
        assert!(cache.check_and_insert([2u8; 32]));
        assert!(!cache.check_and_insert([1u8; 32]));
        assert!(cache.check_and_insert([3u8; 32])); // evicts 1
        assert!(cache.check_and_insert([1u8; 32])); // now fresh again
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn transcripts_and_keys_are_domain_separated() {
        let (kem, public, secret, params) = setup(Profile::AeadOnly);
        let mut ir = rng(26);
        let (request, pending) = initiate(&kem, &public, &params, &AUTH, NOW, &mut ir).unwrap();
        let mut cache = ReplayCache::default();
        let (response, keys) = respond(
            &kem,
            &secret,
            &params,
            &AUTH,
            &request,
            NOW,
            SKEW,
            &mut cache,
            &mut rng(27),
        )
        .unwrap();
        let client = pending.finish(&response).unwrap();
        assert_eq!(client.a_to_b(), keys.a_to_b());
        // A direction key must not be usable as the other direction.
        assert_ne!(client.a_to_b(), client.b_to_a());
    }
}
