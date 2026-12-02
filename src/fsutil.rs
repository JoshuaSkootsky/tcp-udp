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
/// directory makes the rename itself durable. A failure to open or fsync the
/// parent directory is returned, not ignored: callers must treat an atomic
/// write as failed if the rename might not survive a crash.
pub fn write_atomic_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_write(path, bytes, sync_parent_dir)
}

fn atomic_write<F>(path: &Path, bytes: &[u8], sync_dir: F) -> io::Result<()>
where
    F: FnOnce(&Path) -> io::Result<()>,
{
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    sync_dir(parent)?;
    Ok(())
}

#[cfg(all(unix, not(miri)))]
fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    let d = fs::File::open(dir)?;
    d.sync_all()
}

/// Directory fsync is not portable to every platform. On non-Unix targets
/// the file data and rename are still durable, but the directory entry may
/// not be; callers that need the stronger guarantee must use a platform with
/// directory fsync. Miri models file I/O but not directory fsync, so the
/// interpreter path skips it; this is test-only and not a production build.
#[cfg(any(not(unix), miri))]
fn sync_parent_dir(_dir: &Path) -> io::Result<()> {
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

    #[test]
    fn directory_sync_failure_is_propagated() {
        let path = temp_path("dirsync");
        let _ = fs::remove_file(&path);
        let err = atomic_write(&path, b"data", |_| {
            Err(io::Error::other("injected sync failure"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        // The rename already happened; the caller must still treat the write
        // as failed because the directory entry may not be durable.
        assert_eq!(fs::read(&path).unwrap(), b"data");
        fs::remove_file(&path).ok();
    }
}
