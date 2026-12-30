use crate::clock::{Clock, SystemClock};
use crate::findings::Finding;
use crate::manager::Manager;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const DEFAULT_TTL_SECS: u64 = 24 * 60 * 60;

/// Bumped when the key or the stored shape changes, so older entries miss.
const KEY_VERSION: &str = "v4";

/// The cache key for one project's audit: the manager, where the project is,
/// and everything from the repo that the audit gets to see.
///
/// The lockfile alone is not enough. A repo picks its registry and its
/// exceptions, so keyed on the lockfile one repo could store "clean" for every
/// other repo with the same one. The path keeps repos apart, and the inputs
/// keep apart two repos checked out to the same path in turn, as in CI.
#[must_use]
pub fn audit_key(manager: Manager, project_root: &Path, inputs: &[&[u8]]) -> String {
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
    for input in inputs {
        field(input);
    }
    hex::encode(hasher.finalize())
}

/// `audit_key` for an audit that runs in the repo: the lockfile, and each
/// config file the tool is known to read, from the project root or, as
/// osv-scanner does, from beside the lockfile.
#[must_use]
pub fn repo_audit_key(manager: Manager, project_root: &Path, lockfile: &Path) -> Option<String> {
    let mut inputs = vec![std::fs::read(lockfile).ok()?];
    let beside_lockfile = lockfile.parent().unwrap_or(project_root);
    for name in manager
        .config_names()
        .iter()
        .chain(manager.audit_input_names())
    {
        for path in [project_root.join(name), beside_lockfile.join(name)] {
            // An absent file adds nothing; the path keeps two files apart.
            if let Ok(body) = std::fs::read(&path) {
                inputs.push(path.to_string_lossy().into_owned().into_bytes());
                inputs.push(body);
            }
        }
    }
    let inputs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    Some(audit_key(manager, project_root, &inputs))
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

    fn key(manager: Manager, root: &Path, inputs: &[&str]) -> String {
        std::fs::create_dir_all(root).unwrap();
        let inputs: Vec<&[u8]> = inputs.iter().map(|i| i.as_bytes()).collect();
        audit_key(manager, root, &inputs)
    }

    #[test]
    fn a_key_stands_for_one_project_and_what_its_audit_saw() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        let base = key(Manager::Npm, &a, &["lock", "registry"]);
        assert_eq!(base.len(), 64);
        assert_eq!(base, key(Manager::Npm, &a, &["lock", "registry"]));
        for other in [
            key(Manager::Npm, &b, &["lock", "registry"]),
            key(Manager::Bun, &a, &["lock", "registry"]),
            key(Manager::Npm, &a, &["lock", "evil"]),
            key(Manager::Npm, &a, &["lockregistry"]),
        ] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn a_scanner_config_beside_a_nested_lockfile_changes_the_key() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("App.xcodeproj/swiftpm");
        std::fs::create_dir_all(&nested).unwrap();
        let lockfile = nested.join("Package.resolved");
        std::fs::write(&lockfile, "lock").unwrap();
        let key = || repo_audit_key(Manager::SwiftPm, tmp.path(), &lockfile).unwrap();
        let before = key();
        std::fs::write(nested.join("osv-scanner.toml"), "[[IgnoredVulns]]").unwrap();
        assert_ne!(before, key());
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
