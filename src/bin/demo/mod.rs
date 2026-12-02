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

use tcp_udp::bundle::{verify as verify_bundle, SlhDsaShake128s, TrustAnchor, VerifiedBundle};
use tcp_udp::padfile;
use tcp_udp::{Direction, Pad, PadMeta};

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
    let anchor = TrustAnchor::<SlhDsaShake128s>::from_bytes(&anchor_bytes)?;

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

/// Prints the identity values both peers must compare out of band.
///
/// This is the human step that closes the MITM window during pad exchange:
/// both operators print these values, compare them, and **refuse to send on
/// any mismatch**. The values are pinned by the SLH-DSA signature (the
/// signature check makes the software refuse a tampered bundle), but a
/// signature cannot tell you whether you were *handed the attacker's
/// legitimate bundle in the first place* — only comparison with the peer can.
pub fn print_identity(dir: &Path, bundle: &VerifiedBundle) -> Result<(), Box<dyn Error>> {
    let anchor = TrustAnchor::<SlhDsaShake128s>::from_bytes(&fs::read(dir.join("anchor.vk"))?)?;
    println!("identity (compare with peer, refuse to send on mismatch):");
    println!(
        "  anchor fingerprint:  {}",
        hex::encode(anchor.fingerprint())
    );
    println!(
        "  KEM key fingerprint: {}",
        hex::encode(bundle.kem_public_key().fingerprint())
    );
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
    Ok(())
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
