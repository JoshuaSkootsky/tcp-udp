//! Negative test for the director's handoff invariant: the anchor signing
//! seed must be unreachable from the provisioned directory.
//!
//! "Provisioning only" was intent expressed in a doc comment; this test
//! makes it mechanical. By default `provision` does not persist the signing
//! key at all — the anchor's fingerprint is the durable identity — and
//! `--keep-signing-key <path>` refuses to write inside the runtime
//! directory.
//!
//! Ignored by default because one provision run costs a McEliece keygen
//! plus a SHAKE-256s signing (minutes in debug, seconds in release);
//! run with `cargo test --release -- --ignored`.

use std::path::PathBuf;
use std::process::Command;

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "provision_seed_{tag}_{}_{}",
        std::process::id(),
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_provision(dir: &PathBuf, extra: &[&str]) {
    let status = Command::new(env!("CARGO_BIN_EXE_provision"))
        .arg(dir)
        .arg("1024")
        .args(extra)
        .status()
        .expect("provision binary runs");
    assert!(status.success(), "provision failed: {status:?}");
}

#[test]
#[ignore = "runs a full provision (McEliece keygen + SHAKE-256s sign); use --release"]
fn signing_seed_is_unreachable_from_the_provisioned_directory() {
    let dir = temp_root("a");
    run_provision(&dir, &[]);

    // Everything the runtime needs is present...
    for name in [
        "bundle.otp",
        "anchor.vk",
        "auth.secret",
        "kem.pk",
        "kem.sk",
        "pad_ab.otp",
        "pad_ba.otp",
        "epoch",
        "identity.state",
    ] {
        assert!(dir.join(name).exists(), "missing artifact: {name}");
    }
    // ...and the signing seed is not. Unreachable, not merely discouraged.
    assert!(
        !dir.join("anchor.sk").exists(),
        "anchor.sk must not persist in the provisioned directory"
    );

    // The opt-in path must land outside the runtime directory.
    let dir_b = temp_root("b");
    let key_path = temp_root("keyholder").join("anchor.sk");
    run_provision(&dir_b, &["--keep-signing-key", key_path.to_str().unwrap()]);
    assert!(
        key_path.exists(),
        "signing key not written to operator path"
    );
    assert!(
        !dir_b.join("anchor.sk").exists(),
        "signing key must not also land inside the runtime directory"
    );

    // The refusal case: a keep-path inside the runtime directory is
    // rejected rather than silently honored.
    let dir_c = temp_root("c");
    let inside = dir_c.join("anchor.sk");
    let status = Command::new(env!("CARGO_BIN_EXE_provision"))
        .arg(&dir_c)
        .arg("1024")
        .arg("--keep-signing-key")
        .arg(&inside)
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "provision must refuse a signing-key path inside the runtime directory"
    );
    assert!(!inside.exists());

    for d in [dir, dir_b, dir_c] {
        let _ = std::fs::remove_dir_all(&d);
    }
    let _ = std::fs::remove_dir_all(temp_root("keyholder"));
}
