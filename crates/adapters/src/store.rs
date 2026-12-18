//! Policy persistence as a JSON file (atomic replace).

use privacyshield_core::domain::Policy;
use privacyshield_core::ports::{PolicyStore, PortError, PortResult};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct JsonPolicyStore {
    pub path: PathBuf,
}

impl JsonPolicyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        JsonPolicyStore { path: path.into() }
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

impl PolicyStore for JsonPolicyStore {
    fn load(&self) -> PortResult<Option<Policy>> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => {
                serde_json::from_str(&text).map(Some).map_err(|e| PortError(format!("{}: {e}", self.path.display())))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, policy: &Policy) -> PortResult<()> {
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
    fn temp_paths_are_unique() {
        let path = Path::new("/tmp/policy.json");
        assert_ne!(temp_path(path), temp_path(path));
        assert_eq!(temp_path(path).parent(), Some(Path::new("/tmp")));
    }
}
