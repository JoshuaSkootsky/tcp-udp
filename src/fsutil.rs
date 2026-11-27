//! Crash-safe file writes.

use std::fs;
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Writes `bytes` to `path` and fsyncs.
///
/// Use for files whose corruption is detectable on read: pad files carry a
/// commitment, so a torn write fails verification and is refused on load.
pub fn write_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = fs::File::create(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Crash-safe write: temp file -> fsync -> rename -> fsync parent dir.
///
/// Use for state where a torn or reordered write could reuse pad material
/// (the ledger). Rename is atomic on POSIX filesystems; fsyncing the
/// directory makes the rename itself durable.
pub fn write_atomic_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fsutil_{}_{}", tag, std::process::id()))
    }

    #[test]
    fn atomic_write_round_trips() {
        let path = temp_path("atomic");
        let _ = fs::remove_file(&path);
        write_atomic_sync(&path, b"hello").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"hello");
        // No temp file left behind.
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        assert!(!tmp.exists());
        fs::remove_file(&path).ok();
    }

    #[test]
    fn atomic_write_replaces_existing() {
        let path = temp_path("replace");
        let _ = fs::remove_file(&path);
        write_atomic_sync(&path, b"old").unwrap();
        write_atomic_sync(&path, b"new-and-longer").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new-and-longer");
        fs::remove_file(&path).ok();
    }
}
