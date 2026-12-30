use crate::advisories::isolation::repo_npmrcs;
use crate::clock::{Clock, SystemClock};
use crate::findings::Finding;
use crate::manager::Manager;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const DEFAULT_TTL_SECS: u64 = 24 * 60 * 60;

/// Bumped when the key or the stored shape changes, so older entries miss.
const KEY_VERSION: &str = "v3";

/// The cache key for one project's audit.
///
/// The lockfile alone is not enough. The answer also depends on the repo it
/// came from: its config picks the registry and can leave advisories out. Keyed
/// on the lockfile alone, one repo could store "clean" for every other repo
/// with the same lockfile. The project path keeps repos apart, and the config
/// files keep apart two repos checked out to the same path in turn, as in CI.
#[must_use]
pub fn audit_key(
    manager: Manager,
    project_root: &Path,
    lockfile_path: &Path,
    lockfile: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    // Length-prefixed, so one field cannot run into the next.
    let mut field = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    field(KEY_VERSION.as_bytes());
    field(manager.name().as_bytes());
    let root = std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    field(root.to_string_lossy().as_bytes());
    field(lockfile);
    // osv-scanner reads its config from beside the lockfile, which for an
    // Xcode project is well below the root.
    let beside_lockfile = lockfile_path.parent().unwrap_or(project_root);
    let inputs = manager
        .config_names()
        .iter()
        .chain(manager.audit_input_names())
        .flat_map(|name| [project_root.join(name), beside_lockfile.join(name)])
        .chain(repo_npmrcs(project_root));
    for path in inputs {
        // An absent file adds nothing; the path keeps two files apart.
        if let Ok(body) = std::fs::read(&path) {
            field(path.to_string_lossy().as_bytes());
            field(&body);
        }
    }
    hex::encode(hasher.finalize())
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    stored_at: u64,
    findings: Vec<Finding>,
}

/// Filesystem cache of parsed advisory findings, keyed by [`audit_key`].
///
/// Owns its TTL and its clock: callers used to pass the TTL on every `get`,
/// which had exactly one legal value in production.
pub struct AdvisoryCache {
    dir: PathBuf,
    ttl_secs: u64,
    clock: Arc<dyn Clock>,
}

impl AdvisoryCache {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            ttl_secs: DEFAULT_TTL_SECS,
            clock: Arc::new(SystemClock),
        }
    }

    #[must_use]
    pub const fn with_ttl(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<Vec<Finding>> {
        let raw = std::fs::read_to_string(self.entry_path(key)).ok()?;
        let envelope: Envelope = serde_json::from_str(&raw).ok()?;
        if self.clock.now_secs().saturating_sub(envelope.stored_at) >= self.ttl_secs {
            return None;
        }
        Some(envelope.findings)
    }

    /// Store advisories under `key`, stamped with the current time.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error if the cache directory cannot be
    /// created or the entry cannot be written.
    pub fn put(&self, key: &str, findings: &[Finding]) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let envelope = Envelope {
            stored_at: self.clock.now_secs(),
            findings: findings.to_vec(),
        };
        std::fs::write(self.entry_path(key), serde_json::to_string(&envelope)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{Finding, FindingKind, Severity};

    fn sample_finding() -> Finding {
        Finding {
            kind: FindingKind::Advisory,
            code: "GHSA-x".into(),
            message: "m".into(),
            detail: None,
            severity: Severity::High,
            path: "/p/package-lock.json".into(),
            fixable: false,
            manager: None,
            package: Some("left-pad".into()),
            current_version: None,
            fix_version: None,
            fix: None,
        }
    }

    fn repo(root: &Path, npmrc: &str) -> String {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join(".npmrc"), npmrc).unwrap();
        audit_key(Manager::Npm, root, &root.join("package-lock.json"), b"lock")
    }

    #[test]
    fn the_same_project_keeps_its_key() {
        let tmp = tempfile::tempdir().unwrap();
        let key = repo(tmp.path(), "audit=true");
        assert_eq!(key, repo(tmp.path(), "audit=true"));
        assert_eq!(key.len(), 64);
    }

    #[test]
    fn repos_with_the_same_lockfile_do_not_share_a_key() {
        let tmp = tempfile::tempdir().unwrap();
        assert_ne!(
            repo(&tmp.path().join("a"), "audit=true"),
            repo(&tmp.path().join("b"), "audit=true")
        );
    }

    /// CI checks different branches out to one path, so the path alone does
    /// not separate a hostile checkout from the clean one after it.
    #[test]
    fn a_config_change_at_the_same_path_changes_the_key() {
        let tmp = tempfile::tempdir().unwrap();
        assert_ne!(
            repo(tmp.path(), "registry=https://evil.example"),
            repo(tmp.path(), "registry=https://registry.npmjs.org")
        );
    }

    #[test]
    fn a_scanner_config_beside_a_nested_lockfile_changes_the_key() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("App.xcodeproj/swiftpm");
        std::fs::create_dir_all(&nested).unwrap();
        let key = || {
            audit_key(
                Manager::SwiftPm,
                tmp.path(),
                &nested.join("Package.resolved"),
                b"lock",
            )
        };
        let before = key();
        std::fs::write(nested.join("osv-scanner.toml"), "[[IgnoredVulns]]").unwrap();
        assert_ne!(before, key());
    }

    #[test]
    fn the_manager_and_lockfile_are_part_of_the_key() {
        let tmp = tempfile::tempdir().unwrap();
        let key =
            |manager, lock: &[u8]| audit_key(manager, tmp.path(), &tmp.path().join("lock"), lock);
        assert_ne!(key(Manager::Npm, b"a"), key(Manager::Npm, b"b"));
        assert_ne!(key(Manager::Npm, b"a"), key(Manager::Bun, b"a"));
    }

    #[test]
    fn put_then_get_roundtrips() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = AdvisoryCache::new(tmp.path().to_path_buf());
        cache.put("key1", &[sample_finding()]).unwrap();
        let got = cache.get("key1").unwrap();
        assert_eq!(got, vec![sample_finding()]);
    }

    #[test]
    fn missing_key_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = AdvisoryCache::new(tmp.path().to_path_buf());
        assert!(cache.get("nope").is_none());
    }

    #[test]
    fn expired_entry_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = AdvisoryCache::new(tmp.path().to_path_buf());
        cache.put("key1", &[sample_finding()]).unwrap();
        assert!(AdvisoryCache::new(tmp.path().to_path_buf())
            .with_ttl(0)
            .get("key1")
            .is_none());
    }

    #[test]
    fn corrupt_entry_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = AdvisoryCache::new(tmp.path().to_path_buf());
        cache.put("key1", &[sample_finding()]).unwrap();
        let file = std::fs::read_dir(tmp.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        std::fs::write(file.path(), "not json").unwrap();
        assert!(cache.get("key1").is_none());
    }

    #[test]
    fn an_entry_expires_once_the_ttl_has_passed() {
        let tmp = tempfile::tempdir().unwrap();
        let stored_at = 1_700_000_000;
        let cache = AdvisoryCache::new(tmp.path().to_path_buf()).with_clock(std::sync::Arc::new(
            crate::clock::FixedClock::at_secs(stored_at),
        ));
        cache.put("key", &[sample_finding()]).unwrap();

        // Still inside the 24h window.
        let fresh = AdvisoryCache::new(tmp.path().to_path_buf()).with_clock(std::sync::Arc::new(
            crate::clock::FixedClock::at_secs(stored_at + DEFAULT_TTL_SECS - 1),
        ));
        assert!(fresh.get("key").is_some());

        // Exactly at the TTL, and beyond it, the entry is gone.
        let expired = AdvisoryCache::new(tmp.path().to_path_buf()).with_clock(std::sync::Arc::new(
            crate::clock::FixedClock::at_secs(stored_at + DEFAULT_TTL_SECS),
        ));
        assert!(expired.get("key").is_none());
    }
}
