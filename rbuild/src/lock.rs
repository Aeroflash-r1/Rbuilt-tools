//! Cross-process advisory file locks backed by the OS (`std::fs::File::lock`).
//!
//! Locks are released automatically if the process exits or crashes, so stale lock files
//! never block future builds. The lock file itself is intentionally left in place (it is
//! just an inode used as a mutex) to avoid unlink races between waiters.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub struct FileLock {
    file: File,
    #[allow(dead_code)]
    path: PathBuf,
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    // A bare filename ("build.lock") has parent Some("") and create_dir_all("") fails.
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create lock directory {}: {e}", parent.display()))?;
    }
    Ok(())
}

impl FileLock {
    /// Acquires an exclusive advisory lock, waiting up to `timeout` (`None` waits indefinitely).
    pub fn acquire(path: &Path, label: &str, timeout: Option<Duration>) -> Result<Self, String> {
        ensure_parent_dir(path)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("failed to open {label} lock {}: {e}", path.display()))?;

        let started = Instant::now();
        let mut announced = false;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    let mut lock = Self {
                        file,
                        path: path.to_path_buf(),
                    };
                    lock.write_owner().map_err(|e| {
                        format!(
                            "failed to write owner to {label} lock {}: {e}",
                            path.display()
                        )
                    })?;
                    return Ok(lock);
                }
                Err(TryLockError::WouldBlock) => {
                    if let Some(limit) = timeout {
                        if started.elapsed() >= limit {
                            return Err(format!(
                                "timed out waiting for {label} lock at {}",
                                path.display()
                            ));
                        }
                    }
                    if !announced {
                        eprintln!("  waiting for {label} lock ...");
                        announced = true;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(format!("failed to lock {}: {e}", path.display()));
                }
            }
        }
    }

    /// Attempts to acquire the lock without waiting.
    pub fn try_acquire(path: &Path) -> Result<Option<Self>, String> {
        ensure_parent_dir(path)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("failed to open lock {}: {e}", path.display()))?;
        match file.try_lock() {
            Ok(()) => {
                let mut lock = Self {
                    file,
                    path: path.to_path_buf(),
                };
                lock.write_owner().map_err(|e| {
                    format!("failed to write owner to lock {}: {e}", path.display())
                })?;
                Ok(Some(lock))
            }
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(format!("failed to lock {}: {e}", path.display())),
        }
    }

    fn write_owner(&mut self) -> Result<(), std::io::Error> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        writeln!(self.file, "{}", std::process::id())?;
        self.file.flush()
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_lock_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rbuild_lock_test_{tag}_{}_{nanos}.lock",
            std::process::id()
        ))
    }

    #[test]
    fn second_acquire_times_out_while_first_is_held_and_succeeds_after_drop() {
        let path = temp_lock_path("contended");
        let first = FileLock::acquire(&path, "test", Some(Duration::from_secs(1)))
            .expect("first lock should succeed");
        let blocked = FileLock::acquire(&path, "test", Some(Duration::from_millis(120)));
        assert!(blocked.is_err(), "second lock must wait/fail while held");
        drop(first);
        let second = FileLock::acquire(&path, "test", Some(Duration::from_secs(1)));
        assert!(second.is_ok(), "lock must be reusable after drop");
        drop(second);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ensure_parent_dir_tolerates_bare_filename() {
        assert!(ensure_parent_dir(Path::new("build.lock")).is_ok());
        let nested = std::env::temp_dir()
            .join("rbuild-lock-test")
            .join("build.lock");
        assert!(ensure_parent_dir(&nested).is_ok());
        let _ = fs::remove_dir_all(nested.parent().unwrap());
    }

    #[test]
    fn try_acquire_reports_busy_without_blocking() {
        let path = temp_lock_path("try");
        let first = FileLock::try_acquire(&path).expect("try_acquire ok");
        assert!(first.is_some());
        let busy = FileLock::try_acquire(&path).expect("try_acquire ok");
        assert!(busy.is_none());
        drop(first);
        let free = FileLock::try_acquire(&path).expect("try_acquire ok");
        assert!(free.is_some());
        drop(free);
        let _ = fs::remove_file(&path);
    }
}
