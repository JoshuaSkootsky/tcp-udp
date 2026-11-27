//! Password key derivation with Argon2id.
//!
//! The previous derivation was SHA-256 of the password: fast and unsalted.
//! That is not a password KDF — an attacker who captures one
//! ciphertext/known-plaintext pair can brute-force passwords at raw hash
//! speed, and identical passwords on different installs derive identical
//! keys. Argon2id with a random per-install salt is the replacement.

use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use std::fs;
use std::io;
use std::path::Path;

/// Salt length in bytes.
pub const SALT_LEN: usize = 16;

/// Derived key length in bytes (AES-256).
const KEY_LEN: usize = 32;

// OWASP-recommended Argon2id floor for interactive use: 19 MiB of memory,
// 2 passes, 1 lane (~50–100 ms on a modern CPU).
const M_COST_KIB: u32 = 19_456;
const T_COST: u32 = 2;
const PARALLELISM: u32 = 1;

/// Derives a 32-byte AES-256 key from a password and salt using Argon2id.
pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN], String> {
    if salt.len() != SALT_LEN {
        return Err(format!(
            "Invalid salt length {}, expected {SALT_LEN}",
            salt.len()
        ));
    }

    let params = Params::new(M_COST_KIB, T_COST, PARALLELISM, Some(KEY_LEN))
        .map_err(|e| format!("Invalid Argon2 parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Key derivation failed: {e}"))?;
    Ok(key)
}

/// Loads the per-install salt from `path`, creating and persisting a random
/// one if the file does not exist yet.
///
/// The salt is not secret: it exists so that equal passwords on different
/// installs derive different keys and so an attacker must repeat the work
/// factor per install. Client and server must share the same salt contents
/// to interoperate.
pub fn load_or_create_salt(path: &Path) -> io::Result<[u8; SALT_LEN]> {
    match fs::read(path) {
        Ok(bytes) => {
            let len = bytes.len();
            bytes.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "salt file {} has {} bytes, expected {SALT_LEN}",
                        path.display(),
                        len
                    ),
                )
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut salt = [0u8; SALT_LEN];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            fs::write(path, salt)?;
            Ok(salt)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        env::temp_dir().join(format!("tcp_udp_kdf_{}_{}", tag, std::process::id()))
    }

    #[test]
    fn derive_key_is_deterministic() {
        let salt = [7u8; SALT_LEN];
        let a = derive_key("hunter2", &salt).unwrap();
        let b = derive_key("hunter2", &salt).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn salt_changes_the_key() {
        let a = derive_key("hunter2", &[1u8; SALT_LEN]).unwrap();
        let b = derive_key("hunter2", &[2u8; SALT_LEN]).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn password_changes_the_key() {
        let salt = [3u8; SALT_LEN];
        let a = derive_key("hunter2", &salt).unwrap();
        let b = derive_key("hunter3", &salt).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn derive_key_rejects_wrong_salt_length() {
        assert!(derive_key("hunter2", &[]).is_err());
        assert!(derive_key("hunter2", &[0u8; SALT_LEN + 1]).is_err());
    }

    #[test]
    fn salt_file_persists_across_loads() {
        let path = temp_path("persist");
        let _ = fs::remove_file(&path);

        let first = load_or_create_salt(&path).unwrap();
        let second = load_or_create_salt(&path).unwrap();
        assert_eq!(first, second);

        fs::remove_file(&path).ok();
    }

    #[test]
    fn distinct_salt_files_are_independent() {
        let a_path = temp_path("indep_a");
        let b_path = temp_path("indep_b");
        let _ = fs::remove_file(&a_path);
        let _ = fs::remove_file(&b_path);

        let a = load_or_create_salt(&a_path).unwrap();
        let b = load_or_create_salt(&b_path).unwrap();
        assert_ne!(a, b);

        fs::remove_file(&a_path).ok();
        fs::remove_file(&b_path).ok();
    }

    #[test]
    fn salt_file_rejects_wrong_length() {
        let path = temp_path("badlen");
        fs::write(&path, [0u8; 8]).unwrap();

        let err = load_or_create_salt(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        fs::remove_file(&path).ok();
    }
}
