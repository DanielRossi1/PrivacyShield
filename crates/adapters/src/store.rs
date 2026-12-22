//! Policy persistence as a JSON file (atomic replace).

use privacyshield_core::domain::Policy;
use privacyshield_core::ports::{PolicyStore, PortError, PortResult};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// JSON policy file. A damaged file is copied to `policy.json.corrupt-<ms>`
/// before it can be overwritten. If the file cannot be read at all (I/O or
/// permission error) saves are refused so the user's lists are never lost.
pub struct JsonPolicyStore {
    pub path: PathBuf,
    refuse_saves: AtomicBool,
}

impl JsonPolicyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        JsonPolicyStore { path: path.into(), refuse_saves: AtomicBool::new(false) }
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(path: &Path) -> PathBuf {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("policy");
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{base}.tmp.{}.{}", std::process::id(), n))
}

/// Write `data` to `path` atomically (unique temp file + rename).
/// The permissions of an existing `path` are kept.
pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    for _ in 0..16 {
        let tmp = temp_path(path);
        let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let res = (|| -> std::io::Result<()> {
            if let Ok(meta) = std::fs::metadata(path) {
                std::fs::set_permissions(&tmp, meta.permissions())?;
            }
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        return res;
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "could not allocate a temporary file"))
}

/// Keeps a copy of the damaged `bytes` next to `path` as `<name>.corrupt-<ms>`.
/// An existing backup with identical bytes is reused, so a restart loop does
/// not fill the disk. A new backup is created 0600 before its content is
/// written, then given the original file's permissions.
fn backup_corrupt(path: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("policy.json").to_string();
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let prefix = format!("{name}.corrupt-");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) && std::fs::read(e.path()).is_ok_and(|b| b == bytes)
            {
                return Ok(e.path());
            }
        }
    }
    let perms = std::fs::metadata(path)?.permissions();
    let stamp =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or_default();
    for n in 0..100u32 {
        let suffix = if n == 0 { String::new() } else { format!("-{n}") };
        let dst = dir.join(format!("{prefix}{stamp}{suffix}"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut out = match opts.open(&dst) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let res = (|| -> std::io::Result<()> {
            out.write_all(bytes)?;
            out.set_permissions(perms.clone())?;
            out.sync_all()
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_file(&dst);
            return Err(e);
        }
        return Ok(dst);
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no free backup name"))
}

impl PolicyStore for JsonPolicyStore {
    fn load(&self) -> PortResult<Option<Policy>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.refuse_saves.store(false, Ordering::Relaxed);
                return Ok(None);
            }
            Err(e) => {
                // Unknown state: do not back up, and do not overwrite.
                self.refuse_saves.store(true, Ordering::Relaxed);
                return Err(PortError(format!(
                    "cannot read {} ({e}). Not overwriting it. Fix the permissions or remove the file",
                    self.path.display()
                )));
            }
        };
        match serde_json::from_slice::<Policy>(&bytes) {
            Ok(p) => {
                self.refuse_saves.store(false, Ordering::Relaxed);
                Ok(Some(p))
            }
            Err(e) => match backup_corrupt(&self.path, &bytes) {
                Ok(copy) => {
                    // The damaged file is safe in the backup, so saving may replace it.
                    self.refuse_saves.store(false, Ordering::Relaxed);
                    Err(PortError(format!(
                        "{} is damaged ({e}). The damaged file was kept as {}. Defaults are in use",
                        self.path.display(),
                        copy.display()
                    )))
                }
                Err(be) => {
                    self.refuse_saves.store(true, Ordering::Relaxed);
                    Err(PortError(format!(
                        "{} is damaged ({e}) and could not be backed up ({be}). Not overwriting it",
                        self.path.display()
                    )))
                }
            },
        }
    }

    fn save(&self, policy: &Policy) -> PortResult<()> {
        if self.refuse_saves.load(Ordering::Relaxed) {
            return Err(PortError(format!(
                "refusing to overwrite {} because it could not be read at startup",
                self.path.display()
            )));
        }
        let data = serde_json::to_vec_pretty(policy).map_err(|e| PortError(e.to_string()))?;
        atomic_write(&self.path, &data).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use privacyshield_core::domain::BlockLevel;

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = JsonPolicyStore::new(dir.path().join("sub/policy.json"));
        assert_eq!(store.load().unwrap(), None);
        let mut p = Policy { level: BlockLevel::Strict, ..Policy::default() };
        p.allowlist.insert("huggingface.co".into());
        store.save(&p).unwrap();
        assert_eq!(store.load().unwrap(), Some(p));
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("sub"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temporary files must be cleaned up");
    }

    #[test]
    fn damaged_policy_is_backed_up_and_then_replaceable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let damaged = b"{\"level\": 2, \"allowlist\": [\"keep.me\"";
        std::fs::write(&path, damaged).unwrap();
        set_mode(&path, 0o640);
        let store = JsonPolicyStore::new(&path);

        let err = store.load().unwrap_err().0;
        assert!(err.contains("policy.json.corrupt-"), "backup path must be reported: {err}");
        let backups: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("policy.json.corrupt-"))
            .map(|e| e.path())
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(std::fs::read(&backups[0]).unwrap(), damaged, "backup holds the original bytes");
        assert_eq!(mode_of(&backups[0]), 0o640, "backup keeps permissions");

        // A restart loop must not pile up copies of the same damaged file.
        let _ = store.load();
        let count = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .count();
        assert_eq!(count, 1, "identical backups are reused");
        // Saving after a corrupt load is allowed: the damaged file is already preserved.
        store.save(&Policy::default()).unwrap();
        assert_eq!(store.load().unwrap(), Some(Policy::default()));
        assert_eq!(mode_of(&path), 0o640, "replaced policy keeps permissions");
        assert_eq!(std::fs::read(&backups[0]).unwrap(), damaged);
    }

    #[test]
    fn io_error_neither_backs_up_nor_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be: reading fails with an I/O error.
        let path = dir.path().join("policy.json");
        std::fs::create_dir(&path).unwrap();
        let store = JsonPolicyStore::new(&path);
        assert!(store.load().is_err());
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("policy.json")], "no backup on I/O errors");
        let err = store.save(&Policy::default()).unwrap_err().0;
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert!(path.is_dir(), "the unreadable path is left alone");
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(not(unix))]
    fn set_mode(_: &Path, _: u32) {}

    #[cfg(not(unix))]
    fn mode_of(_: &Path) -> u32 {
        0
    }

    #[test]
    fn temp_paths_are_unique() {
        let path = Path::new("/tmp/policy.json");
        assert_ne!(temp_path(path), temp_path(path));
        assert_eq!(temp_path(path).parent(), Some(Path::new("/tmp")));
    }
}
