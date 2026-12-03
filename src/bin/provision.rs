//! Provision a demo directory: anchor key, KEM keypair, pads, signed bundle.
//!
//! Run once before the demo:
//!
//! ```text
//! cargo run --release --bin provision -- demo 65536
//! ```
//!
//! The anchor uses SLH-DSA-SHAKE-128s. Signing takes a couple of seconds in
//! release and minutes in debug, so use `--release` for provisioning. The
//! server and client only verify, which is fast in any profile.

#[path = "demo/mod.rs"]
mod demo;

use std::error::Error;
use std::fs;
use std::io::{IsTerminal, Write};

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tcp_udp::bundle::{sign as sign_bundle, BundleSpec, PadRef, SignatureScheme, SlhDsaShake256s};
use tcp_udp::kem::{ClassicMcEliece6960119f, Kem};
use tcp_udp::padfile;
use tcp_udp::{Direction, Profile};

const DEFAULT_PAD_SIZE: usize = 64 * 1024;
const VALIDITY_SECONDS: u64 = 30 * 24 * 60 * 60;

fn main() -> Result<(), Box<dyn Error>> {
    let dir = demo::data_dir();
    let pad_size = match std::env::args().nth(2) {
        Some(arg) => arg.parse()?,
        None => DEFAULT_PAD_SIZE,
    };
    if pad_size == 0 || pad_size > 64 * 1024 * 1024 {
        return Err("pad size must be between 1 byte and 64 MiB".into());
    }
    // The anchor signing key never persists in the provisioned directory by
    // default: possession of it mints future bundle generations, so leaving
    // it beside the pads makes one exfiltration event yield both the
    // confidentiality asset and the trust asset. Operators who want to keep
    // it must name a path OUTSIDE the runtime directory.
    let args: Vec<String> = std::env::args().collect();
    let signing_key_path = match args
        .iter()
        .position(|a| a == "--keep-signing-key")
        .map(|i| args.get(i + 1))
    {
        Some(Some(path)) => {
            let path = std::path::PathBuf::from(path);
            let canonical_dir = dir.canonicalize().unwrap_or_else(|_| dir.clone());
            let canonical_path = path
                .parent()
                .and_then(|p| p.canonicalize().ok())
                .map(|p| p.join(path.file_name().unwrap_or_default()));
            if let Some(resolved) = canonical_path {
                if resolved.starts_with(&canonical_dir) {
                    return Err(
                        "--keep-signing-key must point outside the provisioned directory".into(),
                    );
                }
            }
            Some(path)
        }
        Some(None) => return Err("--keep-signing-key requires a path".into()),
        None => None,
    };
    fs::create_dir_all(&dir)?;

    // 1. Long-lived KEM keypair (Classic McEliece 6960119f).
    let kem = ClassicMcEliece6960119f;
    let mut rng = OsRng;
    println!("generating KEM keypair (this can take a moment)...");
    let (public, secret) = kem.generate(&mut rng)?;
    tcp_udp::write_atomic_sync(&dir.join("kem.pk"), public.as_bytes())?;
    tcp_udp::write_atomic_sync(&dir.join("kem.sk"), secret.as_bytes())?;

    // 2. Two independent pads, one per direction, badged with the bundle
    //    generation they belong to.
    let epoch = demo::now();
    let mut ab_id = [0u8; 16];
    let mut ba_id = [0u8; 16];
    rng.fill_bytes(&mut ab_id);
    loop {
        rng.fill_bytes(&mut ba_id);
        if ba_id != ab_id {
            break;
        }
    }

    let (_, ab_file, ab_commitment) =
        padfile::create(ab_id, Direction::AtoB, pad_size, epoch, &mut rng);
    let (_, ba_file, ba_commitment) =
        padfile::create(ba_id, Direction::BtoA, pad_size, epoch, &mut rng);
    tcp_udp::write_atomic_sync(&dir.join("pad_ab.otp"), &ab_file)?;
    tcp_udp::write_atomic_sync(&dir.join("pad_ba.otp"), &ba_file)?;

    // 3. The provisioned auth secret: a 32-byte secret shared out of band
    //    alongside the pads, never a slice of pad material. The handshake
    //    mixes it with the KEM secret, so a KEM break alone is not forgery.
    let mut auth_secret = [0u8; 32];
    rng.fill_bytes(&mut auth_secret);
    tcp_udp::write_atomic_sync(&dir.join("auth.secret"), &auth_secret)?;

    // 4. Sign the manifest with the long-lived anchor.
    let spec = BundleSpec {
        profile: Profile::OtpRequired,
        kem_algorithm: ClassicMcEliece6960119f::ALGORITHM_ID,
        kem_public_key: public,
        pad_ab: PadRef {
            id: ab_id,
            direction: Direction::AtoB,
            total_len: pad_size as u64,
            commitment: ab_commitment,
        },
        pad_ba: PadRef {
            id: ba_id,
            direction: Direction::BtoA,
            total_len: pad_size as u64,
            commitment: ba_commitment,
        },
        epoch,
        expires_at: demo::now() + VALIDITY_SECONDS,
    };

    println!("generating anchor keypair and signing bundle...");
    let (anchor_sk, anchor_vk) = SlhDsaShake256s::generate(&mut rng);
    // The signing key goes to the operator's chosen path (outside this
    // directory) or nowhere. Possession of it mints future bundle
    // generations, so persisting it beside the pads would make one
    // exfiltration event yield both the confidentiality asset and the trust
    // asset; the runtime never reads it, and the durable identity of the
    // anchor is its fingerprint, which both peers compare.
    if let Some(path) = &signing_key_path {
        tcp_udp::write_atomic_sync(path, &SlhDsaShake256s::signing_key_to_bytes(&anchor_sk)[..])?;
        println!(
            "  signing key written to {} (move it offline; it signs future generations)",
            path.display()
        );
    } else {
        println!("  signing key: NOT persisted (default). The anchor's fingerprint is the durable identity;");
        println!(
            "               pass --keep-signing-key <path-outside-this-dir> if you must retain it."
        );
    }
    tcp_udp::write_atomic_sync(
        &dir.join("anchor.vk"),
        &SlhDsaShake256s::verifying_key_to_bytes(&anchor_vk),
    )?;

    let bundle = sign_bundle::<SlhDsaShake256s>(&anchor_sk, &spec)?;
    tcp_udp::write_atomic_sync(&dir.join("bundle.otp"), &bundle)?;

    // 4. Start from a clean rollback floor and clean ledgers.
    tcp_udp::write_atomic_sync(&dir.join("epoch"), &epoch.to_be_bytes())?;
    for role in ["server", "client"] {
        for direction in [Direction::AtoB, Direction::BtoA] {
            let path = demo::ledger_path(&dir, role, direction);
            if path.exists() {
                fs::remove_file(&path)?;
            }
            // The demo uses the explicit file-backed counter fallback; reset
            // it so the freshly provisioned pads start at generation zero.
            let counter = tcp_udp::file_counter_path(&path);
            if counter.exists() {
                fs::remove_file(counter)?;
            }
        }
    }

    println!("provisioned {}", dir.display());
    println!("  profile:  {:?}", spec.profile);
    println!("  pad size: {pad_size} bytes per direction");
    println!("  epoch:    {epoch}");
    println!("  bundle:   {} bytes", bundle.len());
    // The out-of-band identity this peer must compare with the other peer.
    let anchor_fp: [u8; 32] =
        Sha256::digest(SlhDsaShake256s::verifying_key_to_bytes(&anchor_vk)).into();
    let kem_fp = spec.kem_public_key.fingerprint();
    let code = demo::identity_code(
        &anchor_fp,
        &kem_fp,
        &ab_id,
        &ab_commitment,
        &ba_id,
        &ba_commitment,
        epoch,
        ClassicMcEliece6960119f::ALGORITHM_ID,
        SlhDsaShake256s::ALGORITHM_ID,
        spec.expires_at,
    );
    println!("  verification code:   {code}  (compare this by voice)");
    println!(
        "  anchor fingerprint:  {}",
        hex::encode::<[u8; 32]>(anchor_fp)
    );
    println!("  KEM key fingerprint: {}", hex::encode(kem_fp));
    println!("  pad A->B commitment: {}", hex::encode(ab_commitment));
    println!("  pad B->A commitment: {}", hex::encode(ba_commitment));

    // The verification state lives in the artifact, not in a log line, so an
    // automation run that skips the comparison cannot quietly degrade into
    // trust-on-first-use: anything downstream can see that no human confirmed
    // the identity anchor.
    tcp_udp::write_atomic_sync(&dir.join("identity.state"), b"unverified")?;

    // Typed-back ceremony. The rule must be specific: the operator types the
    // code from the PEER's screen, not this one — transcribing the local
    // output verifies nothing but copying ability. On a mismatch the typed
    // value differs from the local code, which is exactly the substitution
    // signal the ceremony exists to catch. Copy-paste defeats the ritual;
    // read the peer's screen aloud instead.
    if std::io::stdin().is_terminal() {
        let mut typed = String::new();
        print!("\ntype the verification code shown on the PEER's machine (read it aloud; do not paste): ");
        std::io::stdout().flush()?;
        std::io::stdin().read_line(&mut typed)?;
        let typed = typed.trim().replace(['-'], "").to_lowercase();
        let expected = code.replace(['-', ' '], "").to_lowercase();
        if typed == expected {
            let state = format!("peer-verified {}", demo::now());
            tcp_udp::write_atomic_sync(&dir.join("identity.state"), state.as_bytes())?;
            println!(
                "confirmed against the peer. The identity state is recorded as peer-verified."
            );
            println!(
                "refuse to send on any future mismatch, and re-compare on every re-provision."
            );
        } else {
            eprintln!("code mismatch — the code on the peer's machine is not this machine's code.");
            eprintln!(
                "this is the substitution signal the ceremony exists to catch: refuse to send,"
            );
            eprintln!("re-provision both sides from a trusted source, and compare again.");
            std::process::exit(3);
        }
    } else {
        eprintln!("not a terminal; skipping the typed-back confirmation.");
        eprintln!("you must still compare the verification code with your peer before first use.");
    }
    Ok(())
}
