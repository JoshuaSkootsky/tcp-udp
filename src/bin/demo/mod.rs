#![allow(dead_code)]

//! Shared helpers for the local UDP demo binaries.
//!
//! The demo treats a directory as the out-of-band channel: it contains the
//! pinned SLH-DSA verifying key, the signed bundle, the KEM secret key, and
//! both pad files. `provision` creates that directory; the server and client
//! only ever read it and fail closed if verification fails.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tcp_udp::bundle::{
    verify as verify_bundle, SignatureScheme, SlhDsaShake256s, TrustAnchor, VerifiedBundle,
};
use tcp_udp::padfile;
use tcp_udp::{CounterMode, Direction, Pad, PadMeta};

/// Packet id for demo data frames. Handshake ids are separate.
pub const DATA_PACKET_ID: u16 = 0x2001;

/// Demo directory from the first argument, `OTP_DEMO_DIR`, or `demo`.
pub fn data_dir() -> PathBuf {
    std::env::args()
        .nth(1)
        .or_else(|| std::env::var("OTP_DEMO_DIR").ok())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("demo"))
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn epoch_path(dir: &Path) -> PathBuf {
    dir.join("epoch")
}

fn read_epoch_floor(dir: &Path) -> Result<u64, Box<dyn Error>> {
    let path = epoch_path(dir);
    if !path.exists() {
        return Ok(0);
    }
    let bytes = fs::read(&path)?;
    if bytes.len() != 8 {
        return Err(io_error("epoch file must be exactly 8 bytes"));
    }
    Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
}

fn persist_epoch(dir: &Path, epoch: u64) -> Result<(), Box<dyn Error>> {
    tcp_udp::write_atomic_sync(&epoch_path(dir), &epoch.to_be_bytes())?;
    Ok(())
}

fn io_error(message: &str) -> Box<dyn Error> {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message.to_string(),
    ))
}

/// Loads and verifies the signed bundle, enforcing the persisted epoch floor.
///
/// On success the floor is advanced to the accepted epoch, so a later run
/// rejects an older bundle.
pub fn load_verified_bundle(dir: &Path) -> Result<VerifiedBundle, Box<dyn Error>> {
    let anchor_bytes = fs::read(dir.join("anchor.vk"))?;
    let anchor = TrustAnchor::<SlhDsaShake256s>::from_bytes(&anchor_bytes)?;

    let min_epoch = read_epoch_floor(dir)?;
    let bundle_bytes = fs::read(dir.join("bundle.otp"))?;
    let bundle = verify_bundle(&bundle_bytes, &anchor, min_epoch, now())?;

    persist_epoch(dir, bundle.epoch())?;
    Ok(bundle)
}

/// Loads one pad file, checks its direction, and checks its signed
/// commitment before returning it.
pub fn load_pad(
    dir: &Path,
    name: &str,
    direction: Direction,
    bundle: &VerifiedBundle,
) -> Result<(Pad, PadMeta), Box<dyn Error>> {
    let (pad, meta) = padfile::parse(&fs::read(dir.join(name))?)?;
    if meta.direction != direction {
        return Err(io_error("pad direction does not match its file name"));
    }
    bundle.check_pad_meta(&meta)?;
    Ok((pad, meta))
}

/// Loads the 32-byte provisioned auth secret. Fails closed if it is missing
/// or not exactly 32 bytes: without it the handshake cannot derive keys.
pub fn load_auth_secret(dir: &Path) -> Result<[u8; 32], Box<dyn Error>> {
    let bytes = fs::read(dir.join("auth.secret"))?;
    if bytes.len() != 32 {
        return Err(io_error("auth.secret must be exactly 32 bytes"));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&bytes);
    Ok(secret)
}

/// Short human-comparable verification code for the identity block: the first
/// eight bytes of SHA-256 over the block's binding fields, printed as
/// sixteen hex characters in four groups.
///
/// The preimage deliberately includes the **algorithm ids and expiry**, not
/// just the fingerprints: a code derived from a subset would stay stable
/// while an attacker swapped the suite line, and the honest suite reporting
/// would become the thing swapped out from under it. The signature algorithm
/// is also pinned by the loader's anchor type and the KEM algorithm by the
/// handshake check, but the code must not be the one place a downgrade is
/// invisible.
///
/// Collision bound: an attacker substituting their own self-consistent,
/// validly signed bundle matches the victim's code by chance with
/// probability 2^-64, and offline grinding for a matching bundle costs 2^64
/// hash evaluations. The full block is printed alongside for exact
/// comparison; the code is an accelerator, never the check.
#[allow(clippy::too_many_arguments)]
pub fn identity_code(
    anchor_fingerprint: &[u8; 32],
    kem_fingerprint: &[u8; 32],
    ab_id: &[u8; 16],
    ab_commitment: &[u8; 32],
    ba_id: &[u8; 16],
    ba_commitment: &[u8; 32],
    epoch: u64,
    kem_algorithm: u16,
    sig_algorithm: u16,
    expires_at: u64,
) -> String {
    let mut h = Sha256::new();
    h.update(anchor_fingerprint);
    h.update(kem_fingerprint);
    h.update(ab_id);
    h.update(ab_commitment);
    h.update(ba_id);
    h.update(ba_commitment);
    h.update(epoch.to_be_bytes());
    h.update(kem_algorithm.to_be_bytes());
    h.update(sig_algorithm.to_be_bytes());
    h.update(expires_at.to_be_bytes());
    let digest: [u8; 32] = h.finalize().into();
    // Eight bytes: a 32-bit code is a collision bound (2^-32 per attempt),
    // but the real attack is offline grinding — a malicious bundle whose
    // short code matches is found in ~2^32 hash evaluations, which is
    // GPU-minutes. 64 bits pushes the grinding cost out of reach, and
    // sixteen characters in four groups are no harder to read aloud than
    // eight.
    let code = hex::encode(&digest[..8]);
    format!(
        "{}-{}-{}-{}",
        &code[..4],
        &code[4..8],
        &code[8..12],
        &code[12..16]
    )
}

/// Prints the identity values both peers must compare out of band.
///
/// This is the human step that closes the MITM window during pad exchange:
/// both operators compare the verification code (and, where it matters, the
/// full block), and **refuse to send on any mismatch**. The values are
/// pinned by the SLH-DSA signature (the signature check makes the software
/// refuse a tampered bundle), but a signature cannot tell you whether you
/// were *handed the attacker's legitimate bundle in the first place* — only
/// comparison with the peer can.
///
/// `counter_mode` is printed as part of the block so an operator always sees
/// which rollback guarantee they are running with, per the roadmap's
/// "emit the mode at startup" policy.
pub fn print_identity(
    dir: &Path,
    bundle: &VerifiedBundle,
    counter_mode: CounterMode,
) -> Result<(), Box<dyn Error>> {
    let anchor = TrustAnchor::<SlhDsaShake256s>::from_bytes(&fs::read(dir.join("anchor.vk"))?)?;
    let anchor_fp = anchor.fingerprint();
    let kem_fp = bundle.kem_public_key().fingerprint();
    let code = identity_code(
        &anchor_fp,
        &kem_fp,
        &bundle.pad_ab().id,
        &bundle.pad_ab().commitment,
        &bundle.pad_ba().id,
        &bundle.pad_ba().commitment,
        bundle.epoch(),
        bundle.kem_algorithm(),
        SlhDsaShake256s::ALGORITHM_ID,
        bundle.expires_at(),
    );
    // The verification state lives in the artifact, not in a log line: an
    // unconfirmed identity anchor is visible to anything downstream, so the
    // non-TTY automation skip cannot quietly degrade into trust-on-first-use.
    let verified = fs::read_to_string(dir.join("identity.state"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unverified".to_string());
    println!("identity (compare with peer, refuse to send on mismatch):");
    println!("  verification code:  {code}  (compare this by voice)");
    if verified == "unverified" {
        println!("  peer comparison:    UNVERIFIED — no human comparison recorded; refuse to send until compared");
    } else {
        println!("  peer comparison:    {verified}");
    }
    println!("  anchor fingerprint:  {}", hex::encode(anchor_fp));
    println!("  KEM key fingerprint: {}", hex::encode(kem_fp));
    println!("  pad A->B id:         {}", hex::encode(bundle.pad_ab().id));
    println!(
        "  pad A->B commitment: {}",
        hex::encode(bundle.pad_ab().commitment)
    );
    println!("  pad B->A id:         {}", hex::encode(bundle.pad_ba().id));
    println!(
        "  pad B->A commitment: {}",
        hex::encode(bundle.pad_ba().commitment)
    );
    println!("  epoch:               {}", bundle.epoch());
    // The suite line is the answer to "is anything classical load-bearing
    // here": there is no classical fallback configuration to refuse, and an
    // operator can verify that claim at runtime instead of trusting the docs.
    // Parameter sets and security-level provenance are stated so the
    // comparison against any mandated suite (e.g. CNSA 2.0) is decidable
    // rather than rhetorical.
    println!("  suite:               KEM=Classic McEliece mceliece6960119f (Cat 5 per round-4 submission table; contested estimates — see KEM status) | sig=SLH-DSA-SHAKE-256s (FIPS 205, Cat 5) | AEAD=AES-256-GCM | KDF=KMAC256 + HKDF-SHA256 | hybrid=no (recorded non-decision) | composite: Cat 5");
    match counter_mode {
        CounterMode::HardwareFloor => {
            println!("  counter:             hardware floor (rollback-resistant)");
        }
        CounterMode::FileBacked => {
            println!(
                "  counter:             file-backed (DEGRADED: no rollback resistance; see README)"
            );
        }
        CounterMode::Unknown => {
            println!("  counter:             unknown implementation (consult it before trusting rollback resistance)");
        }
    }
    Ok(())
}

/// Whether a human peer comparison has been recorded in `identity.state`.
///
/// The state lives in the artifact rather than a log line precisely so an
/// automation run that skips the typed-back ceremony cannot quietly degrade
/// into trust-on-first-use: the initiator can refuse — or at minimum warn
/// loudly — before the first frame, where the substitution would happen.
pub fn identity_verified(dir: &Path) -> bool {
    fs::read_to_string(dir.join("identity.state"))
        .map(|s| s.trim().starts_with("peer-verified"))
        .unwrap_or(false)
}

/// Per-role ledger path. Server and client must not share ledger files: each
/// side independently records what it has burned in each direction.
pub fn ledger_path(dir: &Path, role: &str, direction: Direction) -> PathBuf {
    let suffix = match direction {
        Direction::AtoB => "ab",
        Direction::BtoA => "ba",
    };
    dir.join(format!("{role}_{suffix}.ledger"))
}
