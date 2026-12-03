//! Signed out-of-band bundle: long-lived KEM key, pad commitments, epoch.
//!
//! The bundle is the trust root that a peer loads once, out of band. It
//! carries:
//!
//! * the responder's Classic McEliece **public** key (the ~1 MiB blob that is
//!   too large for the handshake),
//! * the two pad-file commitments (A→B and B→A),
//! * the KEM algorithm id,
//! * a monotonic `epoch`, and an optional expiry time.
//!
//! It never carries pad bytes or anything derived from them: the commitments
//! are the only pad-related content. The pads travel out of band, and the
//! KEM in the handshake never transports or wraps them (see the `kem` module
//! docs). That separation is what keeps a KEM break from becoming a
//! confidentiality break.
//!
//! The whole manifest is signed with SLH-DSA (FIPS 205). Verification happens
//! **before** the manifest is parsed, using the verifying key pinned by the
//! caller. A bundle that fails the signature check is never interpreted.
//!
//! # Rollback and expiry are caller policy
//!
//! A signature proves authenticity, not freshness. An attacker can replay an
//! older, validly signed bundle. The caller must persist the highest accepted
//! `epoch` and pass it as `min_epoch`; [`verify`] then rejects anything older.
//! `expires_at == 0` means "no expiry"; otherwise the caller passes the
//! current time and an expired bundle is rejected. Fail closed: if the caller
//! cannot establish freshness, it must not accept the bundle.
//!
//! # Parameter sets
//!
//! **Composite security is the minimum across components**, and the anchor
//! signature is where "go up a category" costs bytes and nothing else — no
//! structure to re-argue, no new hardness assumption, no conformance question
//! that gets worse. [`SlhDsaShake256s`] is therefore the anchor set: it lifts
//! the signature to Category 5, matching the KEM's mapping, so the composite
//! suite is Cat 5 across the board instead of being silently governed by a
//! Cat 1 signature. [`SlhDsaShake128f`] remains for fast tests. On the
//! reference machine (release, 1 KiB message):
//!
//! | set | keygen | sign | verify | signature | category |
//! | --- | --- | --- | --- | --- | --- |
//! | SHAKE-256s (anchor) | 222 ms | 2.61 s | 3.48 ms | 29,792 B | 5 |
//! | SHAKE-128s | 232 ms | 1.77 s | 1.70 ms | 7,856 B | 1 |
//! | SHAKE-128f (tests) | 3.6 ms | 85 ms | 5.0 ms | 17,088 B | 1 |
//!
//! Signing is a provisioning operation, not a data-path operation, so the
//! 256s cost is paid once per generation. `slh-dsa` is not audited; treat
//! that as a dependency risk, not a reason to skip verification.

use std::fmt;

use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use slh_dsa::signature::{Keypair, Signer, Verifier};
use zeroize::Zeroizing;

use crate::kem::{self, PublicKey};
use crate::otp::Profile;
use crate::pad::Direction;
use crate::padfile::PadMeta;

/// File magic.
const MAGIC: &[u8; 4] = b"OTPB";
/// File format version.
const FILE_VERSION: u8 = 1;
/// Manifest format version.
const MANIFEST_VERSION: u8 = 1;
/// Fixed file header: magic + version + sig alg + signer fingerprint + manifest length.
const HEADER_LEN: usize = 4 + 1 + 2 + 32 + 4;
/// `version + profile + kem_alg + pk_len` prefix of the manifest.
const MANIFEST_PREFIX_LEN: usize = 1 + 1 + 2 + 4;
/// id + direction + total_len + commitment.
const PAD_REF_LEN: usize = 16 + 1 + 8 + 32;
/// Manifest tail: epoch + expires_at.
const MANIFEST_TAIL_LEN: usize = 8 + 8;
/// Domain separation for the signature.
const SIGNING_DOMAIN: &[u8] = b"tcp-udp signed bundle v1";

/// Local algorithm id for SLH-DSA-SHAKE-128s (demo/anchor).
pub const SIG_SLH_DSA_SHAKE128S: u16 = 0x0101;
/// Local algorithm id for SLH-DSA-SHAKE-128f (fast/tests).
pub const SIG_SLH_DSA_SHAKE128F: u16 = 0x0102;
/// Local algorithm id for SLH-DSA-SHAKE-256s (anchor; Category 5).
pub const SIG_SLH_DSA_SHAKE256S: u16 = 0x0103;

/// Errors returned while creating or verifying a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// Input ended before a field was complete.
    Truncated,
    /// Wrong file magic.
    BadMagic,
    /// Unknown file format version.
    BadVersion(u8),
    /// Unknown manifest version.
    BadManifestVersion(u8),
    /// Signature algorithm is not supported by this build.
    UnsupportedSignatureAlgorithm(u16),
    /// KEM algorithm is not supported by this build.
    UnsupportedKemAlgorithm(u16),
    /// Signature algorithm in the file does not match the pinned anchor.
    SignatureAlgorithmMismatch { expected: u16, got: u16 },
    /// The bundle was signed by a different key than the pinned anchor.
    SignerMismatch,
    /// Signature verification failed.
    BadSignature,
    /// KEM public key length does not match its algorithm.
    BadPublicKeyLength { expected: usize, got: usize },
    /// Pad references are inconsistent with the profile.
    BadPad(&'static str),
    /// A pad file does not match the signed commitment.
    PadMismatch { direction: Direction },
    /// The bundle has expired.
    Expired { now: u64, expires_at: u64 },
    /// The bundle is older than the caller's rollback floor.
    RolledBack { epoch: u64, min_epoch: u64 },
    /// Structurally invalid field.
    Malformed(&'static str),
    /// Signing failed.
    Signing(&'static str),
    /// Signature-scheme key material is malformed.
    BadSigningKey,
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "bundle is truncated"),
            Self::BadMagic => write!(f, "not a bundle (bad magic)"),
            Self::BadVersion(v) => write!(f, "unsupported bundle version {v}"),
            Self::BadManifestVersion(v) => write!(f, "unsupported manifest version {v}"),
            Self::UnsupportedSignatureAlgorithm(a) => {
                write!(f, "unsupported signature algorithm 0x{a:04x}")
            }
            Self::UnsupportedKemAlgorithm(a) => write!(f, "unsupported KEM algorithm 0x{a:04x}"),
            Self::SignatureAlgorithmMismatch { expected, got } => write!(
                f,
                "signature algorithm mismatch: expected 0x{expected:04x}, got 0x{got:04x}"
            ),
            Self::SignerMismatch => write!(f, "bundle signer does not match the pinned anchor"),
            Self::BadSignature => write!(f, "bundle signature verification failed"),
            Self::BadPublicKeyLength { expected, got } => {
                write!(f, "KEM public key is {got} bytes, expected {expected}")
            }
            Self::BadPad(m) => write!(f, "invalid pad reference: {m}"),
            Self::PadMismatch { direction } => {
                write!(
                    f,
                    "pad file does not match the signed commitment ({direction:?})"
                )
            }
            Self::Expired { now, expires_at } => {
                write!(f, "bundle expired at {expires_at} (now {now})")
            }
            Self::RolledBack { epoch, min_epoch } => {
                write!(
                    f,
                    "bundle epoch {epoch} is below the rollback floor {min_epoch}"
                )
            }
            Self::Malformed(m) => write!(f, "malformed bundle: {m}"),
            Self::Signing(m) => write!(f, "bundle signing failed: {m}"),
            Self::BadSigningKey => write!(f, "malformed signing key"),
        }
    }
}

impl std::error::Error for BundleError {}

/// A long-lived signature scheme for bundle signing.
pub trait SignatureScheme {
    /// Stable algorithm id for the bundle header.
    const ALGORITHM_ID: u16;
    /// Human-readable name.
    const NAME: &'static str;

    type SigningKey;
    type VerifyingKey;

    /// Generates a fresh keypair from `rng`.
    fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> (Self::SigningKey, Self::VerifyingKey);

    /// Serializes a signing key (secret; caller must zeroize).
    fn signing_key_to_bytes(sk: &Self::SigningKey) -> Zeroizing<Vec<u8>>;

    /// Parses a signing key.
    fn signing_key_from_bytes(bytes: &[u8]) -> Result<Self::SigningKey, BundleError>;

    /// Serializes a verifying key.
    fn verifying_key_to_bytes(vk: &Self::VerifyingKey) -> Vec<u8>;

    /// Parses a verifying key.
    fn verifying_key_from_bytes(bytes: &[u8]) -> Result<Self::VerifyingKey, BundleError>;

    /// Returns the verifying key belonging to `sk`, serialized.
    fn verifying_key_of(sk: &Self::SigningKey) -> Vec<u8>;

    /// Signs `message`.
    fn sign(sk: &Self::SigningKey, message: &[u8]) -> Result<Vec<u8>, BundleError>;

    /// Verifies `signature` over `message`.
    fn verify(vk: &Self::VerifyingKey, message: &[u8], signature: &[u8]) -> bool;
}

macro_rules! impl_slh_dsa {
    ($marker:ident, $param:ty, $alg:expr, $name:expr, $seed_len:expr) => {
        #[derive(Debug, Default, Clone, Copy)]
        pub struct $marker;

        impl SignatureScheme for $marker {
            const ALGORITHM_ID: u16 = $alg;
            const NAME: &'static str = $name;

            type SigningKey = slh_dsa::SigningKey<$param>;
            type VerifyingKey = slh_dsa::VerifyingKey<$param>;

            fn generate<R: RngCore + CryptoRng>(
                rng: &mut R,
            ) -> (Self::SigningKey, Self::VerifyingKey) {
                let mut sk_seed = Zeroizing::new([0u8; $seed_len]);
                let mut sk_prf = Zeroizing::new([0u8; $seed_len]);
                let mut pk_seed = Zeroizing::new([0u8; $seed_len]);
                rng.fill_bytes(&mut sk_seed[..]);
                rng.fill_bytes(&mut sk_prf[..]);
                rng.fill_bytes(&mut pk_seed[..]);

                // `slh_keygen_internal` is the FIPS 205 key generation
                // function with explicitly supplied seeds. Using it here
                // avoids tying the public API to the crate's rand_core
                // version; the seeds come from the caller's CSPRNG.
                let sk = slh_dsa::SigningKey::<$param>::slh_keygen_internal(
                    &sk_seed[..],
                    &sk_prf[..],
                    &pk_seed[..],
                );
                let vk = sk.verifying_key().clone();
                (sk, vk)
            }

            fn signing_key_to_bytes(sk: &Self::SigningKey) -> Zeroizing<Vec<u8>> {
                Zeroizing::new(sk.to_vec())
            }

            fn signing_key_from_bytes(bytes: &[u8]) -> Result<Self::SigningKey, BundleError> {
                slh_dsa::SigningKey::<$param>::try_from(bytes)
                    .map_err(|_| BundleError::BadSigningKey)
            }

            fn verifying_key_to_bytes(vk: &Self::VerifyingKey) -> Vec<u8> {
                vk.to_vec()
            }

            fn verifying_key_from_bytes(bytes: &[u8]) -> Result<Self::VerifyingKey, BundleError> {
                slh_dsa::VerifyingKey::<$param>::try_from(bytes)
                    .map_err(|_| BundleError::Malformed("bad verifying key"))
            }

            fn verifying_key_of(sk: &Self::SigningKey) -> Vec<u8> {
                sk.verifying_key().to_vec()
            }

            fn sign(sk: &Self::SigningKey, message: &[u8]) -> Result<Vec<u8>, BundleError> {
                sk.try_sign(message)
                    .map(|sig| sig.to_vec())
                    .map_err(|_| BundleError::Signing("SLH-DSA signing error"))
            }

            fn verify(vk: &Self::VerifyingKey, message: &[u8], signature: &[u8]) -> bool {
                match slh_dsa::Signature::<$param>::try_from(signature) {
                    Ok(sig) => vk.verify(message, &sig).is_ok(),
                    Err(_) => false,
                }
            }
        }
    };
}

impl_slh_dsa!(
    SlhDsaShake128s,
    slh_dsa::Shake128s,
    SIG_SLH_DSA_SHAKE128S,
    "slh-dsa-shake-128s",
    16
);
impl_slh_dsa!(
    SlhDsaShake128f,
    slh_dsa::Shake128f,
    SIG_SLH_DSA_SHAKE128F,
    "slh-dsa-shake-128f",
    16
);
// The anchor parameter set: Category 5, so the composite suite is not
// governed by a Category 1 signature.
impl_slh_dsa!(
    SlhDsaShake256s,
    slh_dsa::Shake256s,
    SIG_SLH_DSA_SHAKE256S,
    "slh-dsa-shake-256s",
    32
);

/// A pinned SLH-DSA verifying key.
pub struct TrustAnchor<S: SignatureScheme> {
    verifying_key: S::VerifyingKey,
    fingerprint: [u8; 32],
}

impl<S: SignatureScheme> TrustAnchor<S> {
    /// Wraps a verifying key and computes its fingerprint.
    pub fn new(verifying_key: S::VerifyingKey) -> Self {
        let fingerprint: [u8; 32] =
            Sha256::digest(S::verifying_key_to_bytes(&verifying_key)).into();
        Self {
            verifying_key,
            fingerprint,
        }
    }

    /// Parses a pinning file containing the encoded verifying key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        let verifying_key = S::verifying_key_from_bytes(bytes)?;
        Ok(Self::new(verifying_key))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub fn verifying_key(&self) -> &S::VerifyingKey {
        &self.verifying_key
    }
}

impl<S: SignatureScheme> fmt::Debug for TrustAnchor<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAnchor")
            .field("scheme", &S::NAME)
            .field("fingerprint", &hex::encode(self.fingerprint))
            .finish()
    }
}

/// Commitment to one pad file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PadRef {
    pub id: [u8; 16],
    pub direction: Direction,
    pub total_len: u64,
    pub commitment: [u8; 32],
}

impl PadRef {
    /// Builds a reference from parsed pad-file metadata.
    pub fn from_meta(meta: &PadMeta) -> Self {
        Self {
            id: meta.id,
            direction: meta.direction,
            total_len: meta.total_len as u64,
            commitment: meta.commitment,
        }
    }

    /// An all-zero reference for the AEAD-only profile.
    pub fn zero(direction: Direction) -> Self {
        Self {
            id: [0u8; 16],
            direction,
            total_len: 0,
            commitment: [0u8; 32],
        }
    }

    /// Whether parsed pad metadata matches this signed reference.
    pub fn matches(&self, meta: &PadMeta) -> bool {
        self.id == meta.id
            && self.direction == meta.direction
            && self.total_len == meta.total_len as u64
            && self.commitment == meta.commitment
    }

    fn is_zero(&self) -> bool {
        self.id == [0u8; 16] && self.total_len == 0 && self.commitment == [0u8; 32]
    }
}

fn encode_pad_ref(out: &mut Vec<u8>, pad: &PadRef) {
    out.extend_from_slice(&pad.id);
    out.push(pad.direction.as_u8());
    out.extend_from_slice(&pad.total_len.to_be_bytes());
    out.extend_from_slice(&pad.commitment);
}

fn parse_pad_ref(data: &[u8]) -> Option<PadRef> {
    if data.len() != PAD_REF_LEN {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&data[..16]);
    let direction = Direction::from_u8(data[16])?;
    let total_len = u64::from_be_bytes(data[17..25].try_into().ok()?);
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&data[25..57]);
    Some(PadRef {
        id,
        direction,
        total_len,
        commitment,
    })
}

fn validate_profile_pads(
    profile: Profile,
    pad_ab: &PadRef,
    pad_ba: &PadRef,
) -> Result<(), BundleError> {
    match profile {
        Profile::OtpRequired => {
            if pad_ab.id == pad_ba.id {
                return Err(BundleError::BadPad(
                    "the two directions must use different pad ids",
                ));
            }
            if pad_ab.direction != Direction::AtoB || pad_ba.direction != Direction::BtoA {
                return Err(BundleError::BadPad("pad directions are reversed"));
            }
            if pad_ab.total_len == 0 || pad_ba.total_len == 0 {
                return Err(BundleError::BadPad("OTP pads must not be empty"));
            }
        }
        Profile::AeadOnly => {
            if !pad_ab.is_zero() || !pad_ba.is_zero() {
                return Err(BundleError::BadPad(
                    "AEAD-only bundles must use zero pad references",
                ));
            }
            if pad_ab.direction != Direction::AtoB || pad_ba.direction != Direction::BtoA {
                return Err(BundleError::BadPad("pad directions are reversed"));
            }
        }
    }
    Ok(())
}

/// Everything needed to sign a bundle.
///
/// `kem_public_key` is a [`PublicKey`], not raw bytes: outside the crate a
/// `PublicKey` can only come from [`crate::kem::Kem::generate`] or from a
/// verified bundle, so no arbitrary buffer — pad material in particular —
/// can be placed in the manifest and shipped inside the signed artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleSpec {
    pub profile: Profile,
    pub kem_algorithm: u16,
    pub kem_public_key: PublicKey,
    pub pad_ab: PadRef,
    pub pad_ba: PadRef,
    pub epoch: u64,
    /// Unix seconds; `0` means no expiry.
    pub expires_at: u64,
}

impl BundleSpec {
    fn validate(&self) -> Result<(), BundleError> {
        let expected = kem::public_key_len(self.kem_algorithm)
            .ok_or(BundleError::UnsupportedKemAlgorithm(self.kem_algorithm))?;
        if self.kem_public_key.len() != expected {
            return Err(BundleError::BadPublicKeyLength {
                expected,
                got: self.kem_public_key.len(),
            });
        }
        validate_profile_pads(self.profile, &self.pad_ab, &self.pad_ba)
    }
}

fn encode_manifest(spec: &BundleSpec) -> Vec<u8> {
    let pk = spec.kem_public_key.as_bytes();
    let mut out =
        Vec::with_capacity(MANIFEST_PREFIX_LEN + pk.len() + 2 * PAD_REF_LEN + MANIFEST_TAIL_LEN);
    out.push(MANIFEST_VERSION);
    out.push(spec.profile.as_u8());
    out.extend_from_slice(&spec.kem_algorithm.to_be_bytes());
    out.extend_from_slice(&(pk.len() as u32).to_be_bytes());
    out.extend_from_slice(pk);
    encode_pad_ref(&mut out, &spec.pad_ab);
    encode_pad_ref(&mut out, &spec.pad_ba);
    out.extend_from_slice(&spec.epoch.to_be_bytes());
    out.extend_from_slice(&spec.expires_at.to_be_bytes());
    out
}

fn signing_message(sig_alg: u16, signer_fingerprint: &[u8; 32], manifest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_DOMAIN.len() + 2 + 32 + manifest.len());
    out.extend_from_slice(SIGNING_DOMAIN);
    out.extend_from_slice(&sig_alg.to_be_bytes());
    out.extend_from_slice(signer_fingerprint);
    out.extend_from_slice(manifest);
    out
}

/// Signs a bundle and returns the serialized file.
pub fn sign<S: SignatureScheme>(
    signing_key: &S::SigningKey,
    spec: &BundleSpec,
) -> Result<Vec<u8>, BundleError> {
    spec.validate()?;
    let manifest = encode_manifest(spec);
    let verifying_key = S::verifying_key_of(signing_key);
    let fingerprint: [u8; 32] = Sha256::digest(&verifying_key).into();
    let message = signing_message(S::ALGORITHM_ID, &fingerprint, &manifest);
    let signature = S::sign(signing_key, &message)?;

    let mut out = Vec::with_capacity(HEADER_LEN + manifest.len() + 4 + signature.len());
    out.extend_from_slice(MAGIC);
    out.push(FILE_VERSION);
    out.extend_from_slice(&S::ALGORITHM_ID.to_be_bytes());
    out.extend_from_slice(&fingerprint);
    out.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
    out.extend_from_slice(&manifest);
    out.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    out.extend_from_slice(&signature);
    Ok(out)
}

/// A bundle whose signature and internal consistency have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    profile: Profile,
    kem_algorithm: u16,
    kem_public_key: PublicKey,
    pad_ab: PadRef,
    pad_ba: PadRef,
    epoch: u64,
    expires_at: u64,
}

impl VerifiedBundle {
    pub fn profile(&self) -> Profile {
        self.profile
    }

    pub fn kem_algorithm(&self) -> u16 {
        self.kem_algorithm
    }

    pub fn kem_public_key(&self) -> &PublicKey {
        &self.kem_public_key
    }

    pub fn pad_ab(&self) -> &PadRef {
        &self.pad_ab
    }

    pub fn pad_ba(&self) -> &PadRef {
        &self.pad_ba
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Pinned handshake policy derived from the bundle.
    pub fn handshake_params(&self) -> Result<crate::handshake::HandshakeParams, BundleError> {
        crate::handshake::HandshakeParams::new(
            self.profile,
            self.pad_ab.id,
            self.pad_ba.id,
            self.kem_public_key.fingerprint(),
        )
        .map_err(|_| BundleError::BadPad("bundle pads are not usable in a handshake"))
    }

    /// Checks one parsed pad file against its signed commitment.
    /// Checks one parsed pad file against its signed commitment, including
    /// the bundle generation: a pad provisioned for epoch N is refused
    /// against a bundle for epoch M, so pad pairs cannot be carried between
    /// bundles.
    pub fn check_pad_meta(&self, meta: &PadMeta) -> Result<(), BundleError> {
        if self.profile == Profile::AeadOnly {
            return Err(BundleError::BadPad(
                "AEAD-only bundles have no pad commitments",
            ));
        }
        if meta.epoch != self.epoch {
            return Err(BundleError::PadMismatch {
                direction: meta.direction,
            });
        }
        let reference = match meta.direction {
            Direction::AtoB => &self.pad_ab,
            Direction::BtoA => &self.pad_ba,
        };
        if reference.matches(meta) {
            Ok(())
        } else {
            Err(BundleError::PadMismatch {
                direction: meta.direction,
            })
        }
    }

    /// Checks both pad files in one call.
    pub fn check_pad_files(&self, ab: &PadMeta, ba: &PadMeta) -> Result<(), BundleError> {
        if ab.direction != Direction::AtoB {
            return Err(BundleError::BadPad("first pad is not A→B"));
        }
        if ba.direction != Direction::BtoA {
            return Err(BundleError::BadPad("second pad is not B→A"));
        }
        self.check_pad_meta(ab)?;
        self.check_pad_meta(ba)
    }
}

fn parse_manifest(manifest: &[u8]) -> Result<VerifiedBundle, BundleError> {
    if manifest.len() < MANIFEST_PREFIX_LEN {
        return Err(BundleError::Truncated);
    }
    let version = manifest[0];
    if version != MANIFEST_VERSION {
        return Err(BundleError::BadManifestVersion(version));
    }
    let profile = Profile::from_u8(manifest[1]).ok_or(BundleError::Malformed("unknown profile"))?;
    let kem_algorithm = u16::from_be_bytes([manifest[2], manifest[3]]);
    let pk_len = u32::from_be_bytes(manifest[4..8].try_into().unwrap()) as usize;

    let expected_pk = kem::public_key_len(kem_algorithm)
        .ok_or(BundleError::UnsupportedKemAlgorithm(kem_algorithm))?;
    if pk_len != expected_pk {
        return Err(BundleError::BadPublicKeyLength {
            expected: expected_pk,
            got: pk_len,
        });
    }
    let expected_len = MANIFEST_PREFIX_LEN
        .checked_add(pk_len)
        .and_then(|n| n.checked_add(2 * PAD_REF_LEN))
        .and_then(|n| n.checked_add(MANIFEST_TAIL_LEN))
        .ok_or(BundleError::Malformed("length overflow"))?;
    if manifest.len() != expected_len {
        return Err(BundleError::Malformed("manifest length mismatch"));
    }

    let pk_start = MANIFEST_PREFIX_LEN;
    let pk_end = pk_start + pk_len;
    let ab_start = pk_end;
    let ab_end = ab_start + PAD_REF_LEN;
    let ba_start = ab_end;
    let ba_end = ba_start + PAD_REF_LEN;
    let tail_start = ba_end;

    let pad_ab = parse_pad_ref(&manifest[ab_start..ab_end])
        .ok_or(BundleError::Malformed("bad A→B pad reference"))?;
    let pad_ba = parse_pad_ref(&manifest[ba_start..ba_end])
        .ok_or(BundleError::Malformed("bad B→A pad reference"))?;
    validate_profile_pads(profile, &pad_ab, &pad_ba)?;

    let epoch = u64::from_be_bytes(manifest[tail_start..tail_start + 8].try_into().unwrap());
    let expires_at = u64::from_be_bytes(
        manifest[tail_start + 8..tail_start + 16]
            .try_into()
            .unwrap(),
    );

    Ok(VerifiedBundle {
        profile,
        kem_algorithm,
        kem_public_key: PublicKey::from_bytes(manifest[pk_start..pk_end].to_vec()),
        pad_ab,
        pad_ba,
        epoch,
        expires_at,
    })
}

/// Verifies a serialized bundle against a pinned SLH-DSA key.
///
/// The signature is checked before the manifest is parsed. `min_epoch` is the
/// caller's persisted rollback floor (use `0` only when no state exists yet).
/// `now` is unix seconds; it is consulted only when `expires_at != 0`.
pub fn verify<S: SignatureScheme>(
    bytes: &[u8],
    anchor: &TrustAnchor<S>,
    min_epoch: u64,
    now: u64,
) -> Result<VerifiedBundle, BundleError> {
    if bytes.len() < HEADER_LEN + 4 {
        return Err(BundleError::Truncated);
    }
    if &bytes[..4] != MAGIC {
        return Err(BundleError::BadMagic);
    }
    let version = bytes[4];
    if version != FILE_VERSION {
        return Err(BundleError::BadVersion(version));
    }
    let sig_alg = u16::from_be_bytes([bytes[5], bytes[6]]);
    if sig_alg != S::ALGORITHM_ID {
        return Err(BundleError::SignatureAlgorithmMismatch {
            expected: S::ALGORITHM_ID,
            got: sig_alg,
        });
    }
    let mut signer_fingerprint = [0u8; 32];
    signer_fingerprint.copy_from_slice(&bytes[7..39]);
    if signer_fingerprint != anchor.fingerprint() {
        return Err(BundleError::SignerMismatch);
    }
    let manifest_len = u32::from_be_bytes(bytes[39..43].try_into().unwrap()) as usize;
    let manifest_start = HEADER_LEN;
    let manifest_end = manifest_start
        .checked_add(manifest_len)
        .ok_or(BundleError::Malformed("manifest length overflow"))?;
    let signature_len_end = manifest_end
        .checked_add(4)
        .ok_or(BundleError::Malformed("signature length overflow"))?;
    if signature_len_end > bytes.len() {
        return Err(BundleError::Truncated);
    }
    let signature_len =
        u32::from_be_bytes(bytes[manifest_end..signature_len_end].try_into().unwrap()) as usize;
    let signature_start = signature_len_end;
    let signature_end = signature_start
        .checked_add(signature_len)
        .ok_or(BundleError::Malformed("signature length overflow"))?;
    if signature_end > bytes.len() {
        return Err(BundleError::Truncated);
    }
    if signature_end != bytes.len() {
        return Err(BundleError::Malformed("trailing bytes after signature"));
    }

    let manifest = &bytes[manifest_start..manifest_end];
    let signature = &bytes[signature_start..signature_end];
    let message = signing_message(sig_alg, &signer_fingerprint, manifest);
    if !S::verify(anchor.verifying_key(), &message, signature) {
        return Err(BundleError::BadSignature);
    }

    // Only now is the manifest trusted enough to interpret.
    let bundle = parse_manifest(manifest)?;
    if bundle.epoch < min_epoch {
        return Err(BundleError::RolledBack {
            epoch: bundle.epoch,
            min_epoch,
        });
    }
    if bundle.expires_at != 0 && now > bundle.expires_at {
        return Err(BundleError::Expired {
            now,
            expires_at: bundle.expires_at,
        });
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::ALG_INSECURE_TEST;
    use rand::rngs::OsRng;
    use std::sync::OnceLock;

    const EPOCH: u64 = 7;
    const EXPIRES: u64 = 2_000_000_000;
    const AB_ID: [u8; 16] = [0xA1; 16];
    const BA_ID: [u8; 16] = [0xB2; 16];

    struct Fixture {
        vk_bytes: Vec<u8>,
        otp_bundle: Vec<u8>,
        /// Secret key matching the public key inside `otp_bundle`.
        kem_secret: crate::kem::SecretKey,
    }

    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let (sk, vk) = SlhDsaShake128f::generate(&mut OsRng);
            let vk_bytes = SlhDsaShake128f::verifying_key_to_bytes(&vk);
            let kem = crate::kem::InsecureTestKem;
            let (kem_public, kem_secret) = crate::kem::Kem::generate(&kem, &mut OsRng).unwrap();
            let spec = otp_spec_with_public_key(kem_public);
            let otp_bundle = sign::<SlhDsaShake128f>(&sk, &spec).unwrap();
            Fixture {
                vk_bytes,
                otp_bundle,
                kem_secret,
            }
        })
    }

    fn anchor() -> TrustAnchor<SlhDsaShake128f> {
        TrustAnchor::from_bytes(&fixture().vk_bytes).unwrap()
    }

    fn otp_spec() -> BundleSpec {
        otp_spec_with_public_key(PublicKey::from_bytes(vec![0x42; 32]))
    }

    fn otp_spec_with_public_key(kem_public_key: PublicKey) -> BundleSpec {
        BundleSpec {
            profile: Profile::OtpRequired,
            kem_algorithm: ALG_INSECURE_TEST,
            kem_public_key,
            pad_ab: PadRef {
                id: AB_ID,
                direction: Direction::AtoB,
                total_len: 4096,
                commitment: [0x11; 32],
            },
            pad_ba: PadRef {
                id: BA_ID,
                direction: Direction::BtoA,
                total_len: 4096,
                commitment: [0x22; 32],
            },
            epoch: EPOCH,
            expires_at: EXPIRES,
        }
    }

    fn meta(id: [u8; 16], direction: Direction, total_len: usize, commitment: [u8; 32]) -> PadMeta {
        PadMeta {
            id,
            direction,
            total_len,
            created_at: 123,
            epoch: EPOCH,
            commitment,
        }
    }

    #[test]
    fn pad_from_another_bundle_generation_is_refused() {
        let bundle = verify(&fixture().otp_bundle, &anchor(), EPOCH, 0).unwrap();
        let mut ab = meta(AB_ID, Direction::AtoB, 4096, [0x11; 32]);
        ab.epoch = EPOCH + 1;
        assert!(matches!(
            bundle.check_pad_meta(&ab),
            Err(BundleError::PadMismatch {
                direction: Direction::AtoB
            })
        ));
        // The correctly-badged pad still passes.
        bundle
            .check_pad_meta(&meta(AB_ID, Direction::AtoB, 4096, [0x11; 32]))
            .unwrap();
    }

    #[test]
    fn otp_bundle_round_trip() {
        let bundle = verify(&fixture().otp_bundle, &anchor(), EPOCH, EXPIRES - 1).unwrap();
        assert_eq!(bundle.profile(), Profile::OtpRequired);
        assert_eq!(bundle.kem_algorithm(), ALG_INSECURE_TEST);
        assert_eq!(bundle.kem_public_key().len(), 32);
        assert_eq!(bundle.pad_ab().id, AB_ID);
        assert_eq!(bundle.pad_ba().id, BA_ID);
        assert_eq!(bundle.epoch(), EPOCH);
        assert_eq!(bundle.expires_at(), EXPIRES);

        let params = bundle.handshake_params().unwrap();
        assert_eq!(params.profile, Profile::OtpRequired);
        assert_eq!(params.pad_a, AB_ID);
        assert_eq!(params.pad_b, BA_ID);
        assert_eq!(
            params.public_key_fingerprint,
            bundle.kem_public_key().fingerprint()
        );
    }

    #[test]
    fn pad_metadata_is_checked_against_the_bundle() {
        let bundle = verify(&fixture().otp_bundle, &anchor(), EPOCH, 0).unwrap();
        let ab = meta(AB_ID, Direction::AtoB, 4096, [0x11; 32]);
        let ba = meta(BA_ID, Direction::BtoA, 4096, [0x22; 32]);
        bundle.check_pad_files(&ab, &ba).unwrap();

        let wrong_len = meta(AB_ID, Direction::AtoB, 4095, [0x11; 32]);
        assert!(matches!(
            bundle.check_pad_meta(&wrong_len),
            Err(BundleError::PadMismatch {
                direction: Direction::AtoB
            })
        ));

        let wrong_commitment = meta(AB_ID, Direction::AtoB, 4096, [0x12; 32]);
        assert!(bundle.check_pad_meta(&wrong_commitment).is_err());

        let wrong_direction = meta(AB_ID, Direction::BtoA, 4096, [0x11; 32]);
        assert!(bundle.check_pad_meta(&wrong_direction).is_err());
    }

    #[test]
    fn signed_bundle_drives_handshake_and_otp_session() {
        use crate::handshake::{initiate, respond, ReplayCache, DEFAULT_MAX_CLOCK_SKEW};
        use crate::kem::InsecureTestKem;
        use crate::ledger::Ledger;
        use crate::otp::Session;
        use crate::pad::Pad;

        const NOW: u64 = 1_800_000_000;
        const AUTH: [u8; 32] = [0x5A; 32];

        let fixture = fixture();
        let kem = InsecureTestKem;
        let bundle = verify(&fixture.otp_bundle, &anchor(), EPOCH, 0).unwrap();
        let params = bundle.handshake_params().unwrap();
        let mut rng = OsRng;

        let (request, pending) =
            initiate(&kem, bundle.kem_public_key(), &params, &AUTH, NOW, &mut rng).unwrap();
        let mut cache = ReplayCache::default();
        let (response, server_keys) = respond(
            &kem,
            &fixture.kem_secret,
            &params,
            &AUTH,
            &request,
            NOW,
            DEFAULT_MAX_CLOCK_SKEW,
            &mut cache,
            &mut rng,
        )
        .unwrap();
        let client_keys = pending.finish(&response).unwrap();
        assert_eq!(client_keys.session_id(), server_keys.session_id());

        let ledger = |tag: &str, direction| {
            Ledger::new_insecure_file_counter(
                match direction {
                    Direction::AtoB => AB_ID,
                    Direction::BtoA => BA_ID,
                },
                direction,
                std::env::temp_dir().join(format!("bundle_stack_{}_{tag}", std::process::id())),
            )
            .unwrap()
        };

        let mut tx = Session::otp_with_session(
            Pad::from_bytes(vec![0x33; 4096], AB_ID, Direction::AtoB),
            ledger("tx", Direction::AtoB),
            client_keys.a_to_b(),
            client_keys.session_id(),
        )
        .unwrap();
        let mut rx = Session::otp_with_session(
            Pad::from_bytes(vec![0x33; 4096], AB_ID, Direction::AtoB),
            ledger("rx", Direction::AtoB),
            server_keys.a_to_b(),
            server_keys.session_id(),
        )
        .unwrap();

        let frame = tx.seal(1, b"bundle to session").unwrap();
        assert_eq!(rx.open(&frame).unwrap(), b"bundle to session");
    }

    #[test]
    fn golden_file_header_layout() {
        let bytes = &fixture().otp_bundle;
        let anchor = anchor();
        let verified = verify(bytes, &anchor, EPOCH, 0).unwrap();
        let spec = otp_spec_with_public_key(PublicKey::from_bytes(
            verified.kem_public_key().as_bytes().to_vec(),
        ));
        let manifest = encode_manifest(&spec);

        assert_eq!(&bytes[..4], MAGIC);
        assert_eq!(bytes[4], FILE_VERSION);
        assert_eq!(
            u16::from_be_bytes([bytes[5], bytes[6]]),
            SlhDsaShake128f::ALGORITHM_ID
        );
        assert_eq!(&bytes[7..39], &anchor.fingerprint());
        assert_eq!(
            u32::from_be_bytes(bytes[39..43].try_into().unwrap()) as usize,
            manifest.len()
        );
        assert_eq!(
            &bytes[HEADER_LEN..HEADER_LEN + manifest.len()],
            &manifest[..]
        );

        // The manifest starts with its own version and the profile byte.
        assert_eq!(manifest[0], MANIFEST_VERSION);
        assert_eq!(manifest[1], Profile::OtpRequired.as_u8());
        assert_eq!(
            u16::from_be_bytes([manifest[2], manifest[3]]),
            ALG_INSECURE_TEST
        );
    }

    #[test]
    fn tampered_manifest_fails_the_signature() {
        let mut bytes = fixture().otp_bundle.clone();
        // Change the epoch inside the signed manifest.
        let pos = HEADER_LEN + MANIFEST_PREFIX_LEN + 32 + 2 * PAD_REF_LEN;
        bytes[pos] ^= 0x01;
        assert_eq!(
            verify(&bytes, &anchor(), 0, 0),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn tampered_signature_fails() {
        let mut bytes = fixture().otp_bundle.clone();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        assert_eq!(
            verify(&bytes, &anchor(), 0, 0),
            Err(BundleError::BadSignature)
        );
    }

    #[test]
    fn wrong_anchor_is_rejected_before_verification() {
        let (_, other_vk) = SlhDsaShake128f::generate(&mut OsRng);
        let other = TrustAnchor::<SlhDsaShake128f>::new(other_vk);
        assert_eq!(
            verify(&fixture().otp_bundle, &other, 0, 0),
            Err(BundleError::SignerMismatch)
        );
    }

    #[test]
    fn signature_algorithm_mismatch_is_rejected() {
        let mut bytes = fixture().otp_bundle.clone();
        bytes[5..7].copy_from_slice(&SIG_SLH_DSA_SHAKE128S.to_be_bytes());
        assert_eq!(
            verify(&bytes, &anchor(), 0, 0),
            Err(BundleError::SignatureAlgorithmMismatch {
                expected: SIG_SLH_DSA_SHAKE128F,
                got: SIG_SLH_DSA_SHAKE128S,
            })
        );
    }

    #[test]
    fn expired_bundle_is_rejected() {
        assert_eq!(
            verify(&fixture().otp_bundle, &anchor(), 0, EXPIRES + 1),
            Err(BundleError::Expired {
                now: EXPIRES + 1,
                expires_at: EXPIRES,
            })
        );
    }

    #[test]
    fn rolled_back_bundle_is_rejected() {
        assert_eq!(
            verify(&fixture().otp_bundle, &anchor(), EPOCH + 1, 0),
            Err(BundleError::RolledBack {
                epoch: EPOCH,
                min_epoch: EPOCH + 1,
            })
        );
    }

    #[test]
    fn truncated_and_trailing_inputs_are_rejected() {
        let ok = &fixture().otp_bundle;
        for cut in [0, 1, 4, HEADER_LEN - 1, HEADER_LEN, ok.len() - 1] {
            assert!(verify(&ok[..cut], &anchor(), 0, 0).is_err(), "cut {cut}");
        }
        let mut long = ok.clone();
        long.push(0);
        assert_eq!(
            verify(&long, &anchor(), 0, 0),
            Err(BundleError::Malformed("trailing bytes after signature"))
        );
    }

    #[test]
    fn invalid_specs_are_rejected_before_signing() {
        let mut spec = otp_spec();
        spec.pad_ba.id = AB_ID;
        assert!(matches!(spec.validate(), Err(BundleError::BadPad(_))));

        let mut spec = otp_spec();
        spec.pad_ab.direction = Direction::BtoA;
        assert!(spec.validate().is_err());

        let mut spec = otp_spec();
        spec.pad_ab.total_len = 0;
        assert!(spec.validate().is_err());

        let mut spec = otp_spec();
        spec.kem_public_key = PublicKey::from_bytes(vec![0x42; 31]);
        assert!(matches!(
            spec.validate(),
            Err(BundleError::BadPublicKeyLength { .. })
        ));

        let mut spec = otp_spec();
        spec.kem_algorithm = 0x1234;
        assert!(matches!(
            spec.validate(),
            Err(BundleError::UnsupportedKemAlgorithm(0x1234))
        ));
    }

    #[test]
    fn aead_only_spec_requires_zero_pads() {
        let mut spec = otp_spec();
        spec.profile = Profile::AeadOnly;
        spec.pad_ab = PadRef::zero(Direction::AtoB);
        spec.pad_ba = PadRef::zero(Direction::BtoA);
        spec.validate().unwrap();

        spec.pad_ab.id = AB_ID;
        assert!(spec.validate().is_err());
    }

    #[test]
    fn aead_only_bundle_handshake_params_are_zero_padded() {
        let bundle = VerifiedBundle {
            profile: Profile::AeadOnly,
            kem_algorithm: ALG_INSECURE_TEST,
            kem_public_key: PublicKey::from_bytes(vec![0x42; 32]),
            pad_ab: PadRef::zero(Direction::AtoB),
            pad_ba: PadRef::zero(Direction::BtoA),
            epoch: 1,
            expires_at: 0,
        };
        let params = bundle.handshake_params().unwrap();
        assert_eq!(params.profile, Profile::AeadOnly);
        assert_eq!(params.pad_a, [0u8; 16]);
        assert_eq!(params.pad_b, [0u8; 16]);
        assert!(bundle
            .check_pad_meta(&meta(AB_ID, Direction::AtoB, 1, [0u8; 32]))
            .is_err());
    }

    #[test]
    fn decoders_never_panic_on_arbitrary_bytes() {
        let anchor = anchor();
        let mut state = 0x0123_4567_89AB_CDEFu64;
        for len in 0..512 {
            let mut data = vec![0u8; len];
            for b in data.iter_mut() {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *b = (state >> 33) as u8;
            }
            let _ = verify(&data, &anchor, 0, 0);
            // `verify` only reaches the manifest parser after a valid
            // signature, so exercise that parser directly as well.
            let _ = parse_manifest(&data);
        }
    }

    /// The anchor KAT: the parameter set production actually signs with.
    /// Ignored by default because SHAKE-256s signing is minutes in debug;
    /// run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore = "SLH-DSA SHAKE-256s is slow in debug; run in release"]
    fn shake256s_anchor_sign_verify() {
        let (sk, _) = SlhDsaShake256s::generate(&mut OsRng);
        let vk_bytes = SlhDsaShake256s::verifying_key_of(&sk);
        let anchor = TrustAnchor::<SlhDsaShake256s>::from_bytes(&vk_bytes).unwrap();
        let spec = otp_spec();
        let bundle = sign::<SlhDsaShake256s>(&sk, &spec).unwrap();
        let parsed = verify(&bundle, &anchor, EPOCH, 0).unwrap();
        assert_eq!(parsed.epoch(), EPOCH);
        assert_eq!(parsed.kem_algorithm(), ALG_INSECURE_TEST);
        assert_eq!(parsed.kem_public_key().len(), 32);
    }

    /// Secondary parameter set (Category 1, no longer the anchor). Ignored by
    /// default; run with `cargo test --release -- --ignored`.
    #[test]
    #[ignore = "SLH-DSA SHAKE-128s is slow in debug; run in release"]
    fn shake128s_sign_verify() {
        let (sk, _) = SlhDsaShake128s::generate(&mut OsRng);
        let vk_bytes = SlhDsaShake128s::verifying_key_of(&sk);
        let anchor = TrustAnchor::<SlhDsaShake128s>::from_bytes(&vk_bytes).unwrap();
        let spec = otp_spec();
        let bundle = sign::<SlhDsaShake128s>(&sk, &spec).unwrap();
        let parsed = verify(&bundle, &anchor, EPOCH, 0).unwrap();
        assert_eq!(parsed.epoch(), EPOCH);
        assert_eq!(parsed.kem_algorithm(), ALG_INSECURE_TEST);
    }
}
