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
use tcp_udp::bundle::{sign as sign_bundle, BundleSpec, PadRef, SignatureScheme, SlhDsaShake128s};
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
    let (anchor_sk, anchor_vk) = SlhDsaShake128s::generate(&mut rng);
    tcp_udp::write_atomic_sync(
        &dir.join("anchor.sk"),
        &SlhDsaShake128s::signing_key_to_bytes(&anchor_sk)[..],
    )?;
    tcp_udp::write_atomic_sync(
        &dir.join("anchor.vk"),
        &SlhDsaShake128s::verifying_key_to_bytes(&anchor_vk),
    )?;

    let bundle = sign_bundle::<SlhDsaShake128s>(&anchor_sk, &spec)?;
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
        Sha256::digest(SlhDsaShake128s::verifying_key_to_bytes(&anchor_vk)).into();
    let kem_fp = spec.kem_public_key.fingerprint();
    let code = demo::identity_code(
        &anchor_fp,
        &kem_fp,
        &ab_id,
        &ab_commitment,
        &ba_id,
        &ba_commitment,
        epoch,
    );
    println!("  verification code:   {code}  (compare this by voice)");
    println!(
        "  anchor fingerprint:  {}",
        hex::encode::<[u8; 32]>(anchor_fp)
    );
    println!("  KEM key fingerprint: {}", hex::encode(kem_fp));
    println!("  pad A->B commitment: {}", hex::encode(ab_commitment));
    println!("  pad B->A commitment: {}", hex::encode(ba_commitment));

    // Typed-back ceremony: a printed code is trust-on-first-use with an
    // extra step — the comparison gets skipped exactly when it is
    // inconvenient, which is when it matters. Require the operator to type
    // the code back at least once, at the moment it is on screen. This is a
    // forcing function, not an authentication: the real check is comparing
    // with the peer before first use, and refusing to send on mismatch.
    if std::io::stdin().is_terminal() {
        let mut typed = String::new();
        print!("\ntype the verification code back to confirm you recorded it: ");
        std::io::stdout().flush()?;
        std::io::stdin().read_line(&mut typed)?;
        let typed = typed.trim().replace(['-'], "").to_lowercase();
        let expected = code.replace(['-', ' '], "").to_lowercase();
        if typed == expected {
            println!("confirmed. Compare this code with your peer before first use; refuse to send on mismatch.");
        } else {
            eprintln!("code mismatch — the provisioning is complete but unconfirmed.");
            eprintln!("run the peer comparison against the full identity block before first use.");
            std::process::exit(3);
        }
    } else {
        eprintln!("not a terminal; skipping the typed-back confirmation.");
        eprintln!("you must still compare the verification code with your peer before first use.");
    }
    Ok(())
}
