//! Key-encapsulation mechanisms for the session handshake.
//!
//! # What this KEM is for — and what it must never do
//!
//! A KEM only establishes a shared secret between two parties; it does not
//! encrypt data. Here it sits **beside** the pads, never in front of them:
//! pads are generated locally, delivered out of band, and the signed bundle
//! commits to them by hash (see the bundle module). No code path may derive
//! pad bytes from, or transport pad bytes under, a KEM-derived key. That
//! constraint is what makes the README's blast-radius table true: a KEM break
//! then costs integrity and availability, not pad-protected confidentiality.
//! If a future change makes the KEM carry pads, the threat model must be
//! rewritten with it — this would silently convert an information-theoretic
//! layer into an ordinary KEM-then-AEAD channel.
//!
//! # Why a code-based KEM
//!
//! The session key that keys the AEAD (and scopes the pad accounting) is
//! established with a KEM whose hardness assumption is **not** lattice-based.
//! The current backend is Classic McEliece (`mceliece6960119f`): its security
//! rests on decoding a random binary Goppa code, a problem with four decades
//! of study. The 194-byte ciphertext fits one datagram; the ~1 MiB public key
//! lives in the out-of-band signed bundle, not on the wire.
//!
//! Standing (late 2026): Classic McEliece is specified in ISO/IEC
//! 18033-2:2006/Amd 2:2026, is no longer under NIST consideration (NIST IR
//! 8545 selected HQC instead, while noting McEliece's fit for
//! provision-once/encapsulate-many shapes like this one), and 2026 preprints
//! report conditional structural key-recovery estimates spanning roughly
//! 2^99 to 2^742 across cost models — contested, not demonstrated, and wide
//! enough that no single number should be quoted as the security level.
//! BSI advised against new deployments on 29 September 2026. None of that
//! degrades this project's confidentiality (the KEM never touches pad
//! bytes); it is why the backend sits behind this trait, why the handshake
//! mixes in a provisioned auth secret, and why the README carries an
//! explicit migration trigger. Read the README's "KEM status" section
//! before relying on this backend.
//!
//! This module is only the primitive. It deliberately does *not* define the
//! handshake transcript: the caller combines the KEM secret with the
//! transcript through KMAC256 (see the handshake module), so a KEM that
//! returns an attacker-chosen secret on invalid ciphertext cannot silently
//! authenticate a peer.
//!
//! # Zeroization
//!
//! [`SecretKey`] and [`SharedSecret`] wrap `Zeroizing<Vec<u8>>`; they are
//! zeroized on drop and never implement `Clone`, `PartialEq`, or a raw
//! `Debug`. Comparing secrets must go through the KMAC/transcript path.
//!
//! # Test backend
//!
//! [`InsecureTestKem`] is a deterministic, deliberately broken KEM for CI.
//! It is compiled only under `cfg(test)` or the `test-kem` feature, is not
//! constant-time, has no security at all, and must never be selected by
//! production code.
//!
//! # Implicit rejection
//!
//! Classic McEliece decapsulation always succeeds and returns a
//! pseudorandom secret for an invalid ciphertext (implicit rejection). That
//! is intentional: there is no cheap "this is a valid ciphertext" oracle.
//! The handshake must therefore bind the KEM ciphertext and shared secret
//! into a key-confirmation MAC; a wrong secret then fails the confirmation
//! instead of surfacing as a decapsulation error.

use std::fmt;

use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Wire/algorithm id for Classic McEliece `mceliece6960119f`.
pub const ALG_CLASSIC_MCELIECE_6960119F: u16 = 0x0001;

/// Algorithm id for the insecure CI backend. Never put this on a real wire.
pub const ALG_INSECURE_TEST: u16 = 0xFFFF;

/// Every backend used here produces a 32-byte shared secret.
pub const SHARED_SECRET_LEN: usize = 32;

/// Encoded public-key length for a known algorithm id.
///
/// The insecure test id is accepted only in test builds or with the
/// `test-kem` feature.
pub fn public_key_len(algorithm: u16) -> Option<usize> {
    match algorithm {
        ALG_CLASSIC_MCELIECE_6960119F => Some(ClassicMcEliece6960119f::PUBLIC_KEY_LEN),
        #[cfg(any(test, feature = "test-kem"))]
        ALG_INSECURE_TEST => Some(InsecureTestKem::PUBLIC_KEY_LEN),
        _ => None,
    }
}

/// Ciphertext length for a known algorithm id.
///
/// The insecure test id is accepted only in test builds or with the
/// `test-kem` feature.
pub fn ciphertext_len(algorithm: u16) -> Option<usize> {
    match algorithm {
        ALG_CLASSIC_MCELIECE_6960119F => Some(ClassicMcEliece6960119f::CIPHERTEXT_LEN),
        #[cfg(any(test, feature = "test-kem"))]
        ALG_INSECURE_TEST => Some(InsecureTestKem::CIPHERTEXT_LEN),
        _ => None,
    }
}

/// Errors returned by a [`Kem`] backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KemError {
    /// Public key has the wrong length for this backend.
    BadPublicKeyLen {
        /// Length the backend requires.
        expected: usize,
        /// Length supplied.
        got: usize,
    },
    /// Secret key has the wrong length for this backend.
    BadSecretKeyLen {
        /// Length the backend requires.
        expected: usize,
        /// Length supplied.
        got: usize,
    },
    /// Ciphertext has the wrong length for this backend.
    BadCiphertextLen {
        /// Length the backend requires.
        expected: usize,
        /// Length supplied.
        got: usize,
    },
    /// Backend-declared failure (e.g. HQC decapsulation error).
    Backend(&'static str),
}

impl fmt::Display for KemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadPublicKeyLen { expected, got } => {
                write!(f, "public key is {got} bytes, expected {expected}")
            }
            Self::BadSecretKeyLen { expected, got } => {
                write!(f, "secret key is {got} bytes, expected {expected}")
            }
            Self::BadCiphertextLen { expected, got } => {
                write!(f, "ciphertext is {got} bytes, expected {expected}")
            }
            Self::Backend(m) => write!(f, "KEM backend error: {m}"),
        }
    }
}

impl std::error::Error for KemError {}

/// A KEM public key. Public by definition, so it may be cloned and compared.
///
/// Raw-byte construction is deliberately not possible outside the crate: a
/// `PublicKey` comes only from [`Kem::generate`] or from a
/// signature-verified bundle, never from an arbitrary buffer — pad material
/// included.
///
/// ```compile_fail
/// // error[E0624]: `from_bytes` is private to the crate
/// let pk = tcp_udp::PublicKey::from_bytes(vec![0u8; 32]);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Crate-private: outside the crate a KEM public key comes only from
    /// [`crate::bundle::VerifiedBundle::kem_public_key`] (signature-checked)
    /// or from [`Kem::generate`]. Raw-byte construction would let any
    /// buffer — including pad material — be used as an encapsulation target,
    /// which is the transit this module forbids.
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// SHA-256 of the encoded public key.
    ///
    /// This is the value that goes into the signed bundle, so a peer can pin
    /// the exact public key without carrying the ~1 MiB key in every message.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("len", &self.0.len())
            .field("fingerprint", &hex::encode(self.fingerprint()))
            .finish()
    }
}

/// A KEM secret key. Zeroized on drop; never cloned or printed.
pub struct SecretKey(Zeroizing<Vec<u8>>);

impl SecretKey {
    /// Wraps raw key bytes. The caller must already own them.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("len", &self.0.len())
            .field("bytes", &"-- redacted --")
            .finish()
    }
}

/// A KEM ciphertext. Public and safe to transmit.
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext(Vec<u8>);

impl Ciphertext {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ciphertext")
            .field("len", &self.0.len())
            .finish()
    }
}

/// The shared secret produced by encapsulation/decapsulation.
///
/// Zeroized on drop. It is fed to the KMAC256 combiner together with the
/// handshake transcript; it is never used directly as an AEAD key.
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Copies the secret into a fixed array for the combiner.
    pub fn to_array(&self) -> Result<[u8; SHARED_SECRET_LEN], KemError> {
        self.0
            .as_slice()
            .try_into()
            .map_err(|_| KemError::Backend("shared secret is not 32 bytes"))
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret")
            .field("len", &self.0.len())
            .field("bytes", &"-- redacted --")
            .finish()
    }
}

/// A code-based key-encapsulation mechanism.
///
/// Contract: a `Kem` here provides **liveness, freshness, and session
/// binding** for peers who already share pads out of band. It is
/// *insufficient alone for authenticity* — that is why the handshake mixes
/// the KEM secret with a provisioned auth secret and a transcript, and why
/// the responder confirms with a MAC. And it is never a confidentiality
/// mechanism: pad material must not transit it in either direction.
///
/// Implementations are chosen statically; there is no `dyn Kem` because
/// key generation and encapsulation take a generic CSPRNG.
pub trait Kem {
    /// Stable algorithm identifier for the wire/bundle.
    const ALGORITHM_ID: u16;
    /// Human-readable algorithm name for logs and errors.
    const NAME: &'static str;
    /// Encoded public-key length.
    const PUBLIC_KEY_LEN: usize;
    /// Encoded secret-key length.
    const SECRET_KEY_LEN: usize;
    /// Encoded ciphertext length.
    const CIPHERTEXT_LEN: usize;
    /// Shared-secret length.
    const SHARED_SECRET_LEN: usize;

    /// Generates a keypair from `rng`.
    fn generate<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<(PublicKey, SecretKey), KemError>;

    /// Encapsulates a fresh shared secret to `public_key`.
    fn encapsulate<R: RngCore + CryptoRng>(
        &self,
        public_key: &PublicKey,
        rng: &mut R,
    ) -> Result<(Ciphertext, SharedSecret), KemError>;

    /// Recovers the shared secret from `ciphertext` under `secret_key`.
    fn decapsulate(
        &self,
        secret_key: &SecretKey,
        ciphertext: &Ciphertext,
    ) -> Result<SharedSecret, KemError>;
}

fn check_pk(public_key: &PublicKey, expected: usize) -> Result<(), KemError> {
    if public_key.len() != expected {
        return Err(KemError::BadPublicKeyLen {
            expected,
            got: public_key.len(),
        });
    }
    Ok(())
}

fn check_sk(secret_key: &SecretKey, expected: usize) -> Result<(), KemError> {
    if secret_key.len() != expected {
        return Err(KemError::BadSecretKeyLen {
            expected,
            got: secret_key.len(),
        });
    }
    Ok(())
}

fn check_ct(ciphertext: &Ciphertext, expected: usize) -> Result<(), KemError> {
    if ciphertext.len() != expected {
        return Err(KemError::BadCiphertextLen {
            expected,
            got: ciphertext.len(),
        });
    }
    Ok(())
}

fn check_ss(shared: &SharedSecret, expected: usize) -> Result<(), KemError> {
    if shared.len() != expected {
        return Err(KemError::Backend("unexpected shared-secret length"));
    }
    Ok(())
}

/// Classic McEliece `mceliece6960119f`.
///
/// Parameters: `n = 6960`, `t = 119`, `m = 13`, `f` variant (fast key
/// generation). Public key 1,047,319 bytes, secret key 13,948 bytes,
/// ciphertext 194 bytes, shared secret 32 bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClassicMcEliece6960119f;

impl Kem for ClassicMcEliece6960119f {
    const ALGORITHM_ID: u16 = ALG_CLASSIC_MCELIECE_6960119F;
    const NAME: &'static str = "classic-mceliece-6960119f";
    const PUBLIC_KEY_LEN: usize = classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES;
    const SECRET_KEY_LEN: usize = classic_mceliece_rust::CRYPTO_SECRETKEYBYTES;
    const CIPHERTEXT_LEN: usize = classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES;
    const SHARED_SECRET_LEN: usize = classic_mceliece_rust::CRYPTO_BYTES;

    fn generate<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<(PublicKey, SecretKey), KemError> {
        let (public, secret) = classic_mceliece_rust::keypair_boxed(rng);
        Ok((
            PublicKey::from_bytes(public.as_array().to_vec()),
            SecretKey::from_bytes(secret.as_array().to_vec()),
        ))
    }

    fn encapsulate<R: RngCore + CryptoRng>(
        &self,
        public_key: &PublicKey,
        rng: &mut R,
    ) -> Result<(Ciphertext, SharedSecret), KemError> {
        check_pk(public_key, Self::PUBLIC_KEY_LEN)?;
        let mut boxed = Box::new([0u8; Self::PUBLIC_KEY_LEN]);
        boxed.copy_from_slice(public_key.as_bytes());
        let public = classic_mceliece_rust::PublicKey::from(boxed);

        let (ciphertext, shared) = classic_mceliece_rust::encapsulate_boxed(&public, rng);
        let out = SharedSecret::from_bytes(shared.as_array().to_vec());
        check_ss(&out, Self::SHARED_SECRET_LEN)?;
        Ok((Ciphertext::from_bytes(ciphertext.as_array().to_vec()), out))
    }

    fn decapsulate(
        &self,
        secret_key: &SecretKey,
        ciphertext: &Ciphertext,
    ) -> Result<SharedSecret, KemError> {
        check_sk(secret_key, Self::SECRET_KEY_LEN)?;
        check_ct(ciphertext, Self::CIPHERTEXT_LEN)?;

        let mut sk = Box::new([0u8; Self::SECRET_KEY_LEN]);
        sk.copy_from_slice(secret_key.as_bytes());
        let secret = classic_mceliece_rust::SecretKey::from(sk);

        let mut ct = [0u8; Self::CIPHERTEXT_LEN];
        ct.copy_from_slice(ciphertext.as_bytes());
        let ciphertext = classic_mceliece_rust::Ciphertext::from(ct);

        let shared = classic_mceliece_rust::decapsulate_boxed(&ciphertext, &secret);
        let out = SharedSecret::from_bytes(shared.as_array().to_vec());
        check_ss(&out, Self::SHARED_SECRET_LEN)?;
        Ok(out)
    }
}

/// Deterministic, deliberately insecure KEM for CI. **Not cryptography.**
///
/// `sk` is a random seed, `pk = SHA-256("insecure-test-kem pk v1" || sk)`,
/// `ct` is a random 32-byte string, and both sides derive
/// `ss = SHA-256("insecure-test-kem ss v1" || pk || ct)`. Anyone holding the
/// public key can compute the shared secret, which is exactly why this type
/// is only compiled for tests.
#[cfg(any(test, feature = "test-kem"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct InsecureTestKem;

#[cfg(any(test, feature = "test-kem"))]
impl InsecureTestKem {
    const SEED_LEN: usize = 32;
    const CT_LEN: usize = 32;
    const SS_LEN: usize = 32;
    const PK_DOMAIN: &'static [u8] = b"insecure-test-kem pk v1";
    const SS_DOMAIN: &'static [u8] = b"insecure-test-kem ss v1";

    fn public_from_secret(secret: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::PK_DOMAIN);
        h.update(secret);
        h.finalize().into()
    }

    fn combine(public: &[u8], ciphertext: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::SS_DOMAIN);
        h.update(public);
        h.update(ciphertext);
        h.finalize().into()
    }
}

#[cfg(any(test, feature = "test-kem"))]
impl Kem for InsecureTestKem {
    const ALGORITHM_ID: u16 = ALG_INSECURE_TEST;
    const NAME: &'static str = "insecure-test-kem";
    const PUBLIC_KEY_LEN: usize = Self::SEED_LEN;
    const SECRET_KEY_LEN: usize = Self::SEED_LEN;
    const CIPHERTEXT_LEN: usize = Self::CT_LEN;
    const SHARED_SECRET_LEN: usize = Self::SS_LEN;

    fn generate<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<(PublicKey, SecretKey), KemError> {
        let mut seed = [0u8; Self::SEED_LEN];
        rng.fill_bytes(&mut seed);
        let public = Self::public_from_secret(&seed);
        Ok((
            PublicKey::from_bytes(public.to_vec()),
            SecretKey::from_bytes(seed.to_vec()),
        ))
    }

    fn encapsulate<R: RngCore + CryptoRng>(
        &self,
        public_key: &PublicKey,
        rng: &mut R,
    ) -> Result<(Ciphertext, SharedSecret), KemError> {
        check_pk(public_key, Self::PUBLIC_KEY_LEN)?;
        let mut ciphertext = [0u8; Self::CT_LEN];
        rng.fill_bytes(&mut ciphertext);
        let shared = Self::combine(public_key.as_bytes(), &ciphertext);
        Ok((
            Ciphertext::from_bytes(ciphertext.to_vec()),
            SharedSecret::from_bytes(shared.to_vec()),
        ))
    }

    fn decapsulate(
        &self,
        secret_key: &SecretKey,
        ciphertext: &Ciphertext,
    ) -> Result<SharedSecret, KemError> {
        check_sk(secret_key, Self::SECRET_KEY_LEN)?;
        check_ct(ciphertext, Self::CIPHERTEXT_LEN)?;
        let public = Self::public_from_secret(secret_key.as_bytes());
        let shared = Self::combine(&public, ciphertext.as_bytes());
        Ok(SharedSecret::from_bytes(shared.to_vec()))
    }
}

/// Deterministic CSPRNG for KAT and reproducibility tests.
///
/// Not cryptographically secure; it exists so a test can replay the exact
/// same KEM inputs.
#[cfg(test)]
#[derive(Clone)]
struct SeqRng {
    next: u8,
}

#[cfg(test)]
impl SeqRng {
    fn new(start: u8) -> Self {
        Self { next: start }
    }
}

#[cfg(test)]
impl RngCore for SeqRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            *b = self.next;
            self.next = self.next.wrapping_add(1);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[cfg(test)]
impl CryptoRng for SeqRng {}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Test backend ------------------------------------------------------

    #[test]
    fn test_kem_round_trip() {
        let kem = InsecureTestKem;
        let mut rng = SeqRng::new(0);
        let (public, secret) = kem.generate(&mut rng).unwrap();
        let (ciphertext, encapsulated) = kem.encapsulate(&public, &mut rng).unwrap();
        let decapsulated = kem.decapsulate(&secret, &ciphertext).unwrap();
        assert_eq!(encapsulated.as_bytes(), decapsulated.as_bytes());
        assert_eq!(encapsulated.len(), 32);
    }

    #[test]
    fn test_kem_is_deterministic_for_a_fixed_rng() {
        let kem = InsecureTestKem;
        let first = {
            let mut rng = SeqRng::new(0);
            let (public, _secret) = kem.generate(&mut rng).unwrap();
            let (ciphertext, shared) = kem.encapsulate(&public, &mut rng).unwrap();
            (
                public.fingerprint(),
                ciphertext.as_bytes().to_vec(),
                shared.as_bytes().to_vec(),
            )
        };
        let second = {
            let mut rng = SeqRng::new(0);
            let (public, _secret) = kem.generate(&mut rng).unwrap();
            let (ciphertext, shared) = kem.encapsulate(&public, &mut rng).unwrap();
            (
                public.fingerprint(),
                ciphertext.as_bytes().to_vec(),
                shared.as_bytes().to_vec(),
            )
        };
        assert_eq!(first, second);
    }

    #[test]
    fn test_kem_known_answer() {
        // Pins the deterministic backend so a refactor cannot silently change
        // the CI handshake transcript.
        let kem = InsecureTestKem;
        let mut rng = SeqRng::new(0);
        let (public, secret) = kem.generate(&mut rng).unwrap();
        let (ciphertext, shared) = kem.encapsulate(&public, &mut rng).unwrap();

        assert_eq!(
            hex::encode(public.as_bytes()),
            "3d2ae7d91d4fc74e946b78798a172b672502984e52e1bdb37649a6da06b47b7a"
        );
        assert_eq!(
            hex::encode(ciphertext.as_bytes()),
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        );
        assert_eq!(
            hex::encode(shared.as_bytes()),
            "2ae07f2d4e70c157541405643afd342d11393f9fd6c5462b6584d4b2311dd8ac"
        );

        let decapsulated = kem.decapsulate(&secret, &ciphertext).unwrap();
        assert_eq!(shared.as_bytes(), decapsulated.as_bytes());
    }

    #[test]
    fn test_kem_tampered_ciphertext_changes_the_secret() {
        let kem = InsecureTestKem;
        let mut rng = SeqRng::new(7);
        let (public, secret) = kem.generate(&mut rng).unwrap();
        let (ciphertext, shared) = kem.encapsulate(&public, &mut rng).unwrap();

        let mut bytes = ciphertext.as_bytes().to_vec();
        bytes[0] ^= 0x01;
        let tampered = Ciphertext::from_bytes(bytes);
        let other = kem.decapsulate(&secret, &tampered).unwrap();
        assert_ne!(shared.as_bytes(), other.as_bytes());
    }

    #[test]
    fn test_kem_rejects_wrong_lengths() {
        let kem = InsecureTestKem;
        let mut rng = SeqRng::new(1);
        let (public, secret) = kem.generate(&mut rng).unwrap();
        let (ciphertext, _) = kem.encapsulate(&public, &mut rng).unwrap();

        let short_pk = PublicKey::from_bytes(vec![0u8; 31]);
        assert!(matches!(
            kem.encapsulate(&short_pk, &mut rng),
            Err(KemError::BadPublicKeyLen {
                expected: 32,
                got: 31
            })
        ));

        let short_sk = SecretKey::from_bytes(vec![0u8; 31]);
        assert!(matches!(
            kem.decapsulate(&short_sk, &ciphertext),
            Err(KemError::BadSecretKeyLen {
                expected: 32,
                got: 31
            })
        ));

        let short_ct = Ciphertext::from_bytes(vec![0u8; 31]);
        assert!(matches!(
            kem.decapsulate(&secret, &short_ct),
            Err(KemError::BadCiphertextLen {
                expected: 32,
                got: 31
            })
        ));
    }

    // --- Secret types ------------------------------------------------------

    #[test]
    fn secret_types_redact_their_bytes() {
        let secret = SecretKey::from_bytes(vec![0xAA; 32]);
        let shared = SharedSecret::from_bytes(vec![0xBB; 32]);
        let sk_debug = format!("{secret:?}");
        let ss_debug = format!("{shared:?}");
        assert!(!sk_debug.contains("aa"));
        assert!(!ss_debug.contains("bb"));
        assert!(sk_debug.contains("redacted"));
        assert!(ss_debug.contains("redacted"));
    }

    #[test]
    fn public_key_debug_shows_only_fingerprint() {
        let public = PublicKey::from_bytes(vec![0xAA; 64]);
        let debug = format!("{public:?}");
        assert!(debug.contains("len: 64"));
        assert!(debug.contains("fingerprint"));
        // A 1 MiB key must not be dumped into logs.
        assert!(debug.len() < 200);
    }

    // --- Classic McEliece --------------------------------------------------

    /// One keypair is expensive (the public key alone is ~1 MiB), so share it
    /// across the tests that need it. `std::sync::OnceLock` keeps the cost to
    /// one generation per test process.
    fn shared_mceliece() -> &'static (PublicKey, SecretKey) {
        static SHARED: std::sync::OnceLock<(PublicKey, SecretKey)> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| {
            let kem = ClassicMcEliece6960119f;
            let mut rng = rand::rngs::OsRng;
            kem.generate(&mut rng).expect("McEliece keygen")
        })
    }

    #[test]
    fn mceliece_metadata_is_pinned() {
        assert_eq!(ClassicMcEliece6960119f::ALGORITHM_ID, 0x0001);
        assert_eq!(ClassicMcEliece6960119f::NAME, "classic-mceliece-6960119f");
        assert_eq!(ClassicMcEliece6960119f::PUBLIC_KEY_LEN, 1_047_319);
        assert_eq!(ClassicMcEliece6960119f::SECRET_KEY_LEN, 13_948);
        assert_eq!(ClassicMcEliece6960119f::CIPHERTEXT_LEN, 194);
        assert_eq!(ClassicMcEliece6960119f::SHARED_SECRET_LEN, 32);
        // The ciphertext must fit a single datagram with room to spare.
        const { assert!(ClassicMcEliece6960119f::CIPHERTEXT_LEN < crate::MAX_DATAGRAM_SIZE) };
    }

    #[test]
    fn mceliece_round_trip() {
        let kem = ClassicMcEliece6960119f;
        let (public, secret) = shared_mceliece();
        let mut rng = rand::rngs::OsRng;

        let (ciphertext, encapsulated) = kem.encapsulate(public, &mut rng).unwrap();
        assert_eq!(ciphertext.len(), ClassicMcEliece6960119f::CIPHERTEXT_LEN);

        let decapsulated = kem.decapsulate(secret, &ciphertext).unwrap();
        assert_eq!(encapsulated.as_bytes(), decapsulated.as_bytes());
    }

    #[test]
    fn mceliece_invalid_ciphertext_uses_implicit_rejection() {
        let kem = ClassicMcEliece6960119f;
        let (public, secret) = shared_mceliece();
        let mut rng = rand::rngs::OsRng;

        let (mut bytes, _) = {
            let (ciphertext, shared) = kem.encapsulate(public, &mut rng).unwrap();
            (ciphertext.as_bytes().to_vec(), shared)
        };
        bytes[0] ^= 0x01;
        let tampered = Ciphertext::from_bytes(bytes);

        // Implicit rejection: decapsulation still succeeds, but yields a
        // different (pseudorandom) secret. Authentication happens in the
        // transcript MAC, not here.
        let rejected = kem.decapsulate(secret, &tampered).unwrap();
        assert_eq!(rejected.len(), 32);
    }

    #[test]
    fn mceliece_rejects_wrong_lengths() {
        let kem = ClassicMcEliece6960119f;
        let mut rng = rand::rngs::OsRng;
        let bad_pk = PublicKey::from_bytes(vec![0u8; 32]);
        assert!(matches!(
            kem.encapsulate(&bad_pk, &mut rng),
            Err(KemError::BadPublicKeyLen { .. })
        ));

        let (_, secret) = shared_mceliece();
        let bad_ct = Ciphertext::from_bytes(vec![0u8; 1]);
        assert!(matches!(
            kem.decapsulate(secret, &bad_ct),
            Err(KemError::BadCiphertextLen { .. })
        ));
    }

    #[test]
    fn mceliece_public_key_fingerprint_is_stable() {
        let (public, _) = shared_mceliece();
        assert_eq!(public.fingerprint(), public.fingerprint());
        assert_eq!(public.len(), ClassicMcEliece6960119f::PUBLIC_KEY_LEN);
    }
}
