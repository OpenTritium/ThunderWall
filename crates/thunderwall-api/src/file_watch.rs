//! Pure-Rust polling snapshot watcher for `/etc/thunderwall/{rules, datasets}` directories.
//!
//! Avoids external watcher crates (`notify`) and skips hidden/temp files (`.*`, `*.tmp`) so
//! atomic `write tmp -> rename` updates never trigger partial reads.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use thunderwall_common::hash::{FNV1A_64_OFFSET, fnv1a_64_update};

const READ_BUF_LEN: usize = 8192;

/// Configuration for polling one or more flat control-plane config directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileWatchConfig {
    /// Directories to scan (non-recursive).
    pub dirs: Vec<PathBuf>,
    /// Intended polling cadence for the caller's reload loop.
    pub poll_interval: Duration,
}

impl FileWatchConfig {
    /// Creates a config watching `dirs` with a default 1-second poll interval.
    pub fn new(dirs: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            dirs: dirs.into_iter().collect(),
            poll_interval: Duration::from_secs(1),
        }
    }
}

/// Metadata and content fingerprint recorded for each watched regular file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub modified_unix_ns: u128,
    pub content_fnv1a64: u64,
}

/// Deterministic snapshot of tracked files keyed by full path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirSnapshot {
    entries: BTreeMap<PathBuf, FileStamp>,
}

impl DirSnapshot {
    /// Captures a snapshot across all directories in `config`.
    ///
    /// Hidden files (`.*`), temporary files (`*.tmp`), non-regular entries (directories,
    /// FIFOs, sockets), and files that vanish concurrently (`ErrorKind::NotFound`) during
    /// scanning are skipped so atomic `rename()` updates never yield partial reads.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if a configured directory cannot be read or a tracked
    /// file fails to stat/open/read for a reason other than [`io::ErrorKind::NotFound`].
    pub fn capture(config: &FileWatchConfig) -> io::Result<Self> {
        Self::capture_matching(config, |_| true)
    }

    /// Captures only matching regular files. Filtering happens before opening
    /// files so unrelated data does not add hashing work to each poll.
    ///
    /// # Errors
    /// Returns an I/O error if a directory or selected file cannot be read.
    pub fn capture_matching(
        config: &FileWatchConfig,
        include: impl Fn(&OsStr) -> bool,
    ) -> io::Result<Self> {
        let mut entries = BTreeMap::new();
        for dir in &config.dirs {
            for entry_res in fs::read_dir(dir)? {
                let entry = entry_res?;
                let file_name = entry.file_name();
                if is_ignored_file_name(&file_name) || !include(&file_name) {
                    continue;
                }
                let path = entry.path();
                if let Some(stamp) = capture_file_stamp(&path)? {
                    entries.insert(path, stamp);
                }
            }
        }
        Ok(Self { entries })
    }

    /// Computes the deterministic [`FileChangeSet`] transitioning from `self` to `next`.
    pub fn diff(&self, next: &Self) -> FileChangeSet {
        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut removed = Vec::new();

        for (path, next_stamp) in &next.entries {
            match self.entries.get(path) {
                None => added.push(path.clone()),
                Some(prev_stamp) if prev_stamp != next_stamp => modified.push(path.clone()),
                Some(_) => {}
            }
        }

        for path in self.entries.keys() {
            if !next.entries.contains_key(path) {
                removed.push(path.clone());
            }
        }

        FileChangeSet {
            added,
            modified,
            removed,
        }
    }

    /// Returns the tracked file entries in deterministic sorted path order.
    pub fn entries(&self) -> &BTreeMap<PathBuf, FileStamp> {
        &self.entries
    }

    /// Returns the number of tracked files in this snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when this snapshot tracks no files.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Deterministic set of added, modified, and removed file paths between two snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileChangeSet {
    pub added: Vec<PathBuf>,
    pub modified: Vec<PathBuf>,
    pub removed: Vec<PathBuf>,
}

impl FileChangeSet {
    /// Returns `true` when no files were added, modified, or removed.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.modified.is_empty() && self.removed.is_empty()
    }
}

fn is_ignored_file_name(name: &OsStr) -> bool {
    let text = name.to_string_lossy();
    text.starts_with('.') || text.ends_with(".tmp")
}

fn capture_file_stamp(path: &Path) -> io::Result<Option<FileStamp>> {
    // Check `is_file()` before `File::open` so FIFOs or device nodes cannot block.
    let pre_meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !pre_meta.is_file() {
        return Ok(None);
    }

    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }

    let modified_unix_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());

    let content_fnv1a64 = hash_reader_fnv1a64(&mut file)?;
    Ok(Some(FileStamp {
        len: meta.len(),
        modified_unix_ns,
        content_fnv1a64,
    }))
}

fn hash_reader_fnv1a64(reader: &mut impl Read) -> io::Result<u64> {
    let mut hash = FNV1A_64_OFFSET;
    let mut buf = [0u8; READ_BUF_LEN];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hash = fnv1a_64_update(hash, &buf[..read]);
    }
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "thunderwall-api-watch-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn fnv1a64_matches_standard_test_vectors() {
        assert_eq!(fnv1a_64_update(FNV1A_64_OFFSET, b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(
            fnv1a_64_update(FNV1A_64_OFFSET, b"a"),
            0xaf63_dc4c_8601_ec8c
        );
        assert_eq!(
            fnv1a_64_update(FNV1A_64_OFFSET, b"foobar"),
            0x8594_4171_f739_67e8
        );
    }

    #[test]
    fn watcher_ignores_temp_and_hidden_files_and_tracks_add_modify_delete() {
        let root = TempDir::new("lifecycle");
        let rules_dir = root.path().join("rules");
        let datasets_dir = root.path().join("datasets");
        fs::create_dir_all(&rules_dir).unwrap();
        fs::create_dir_all(&datasets_dir).unwrap();
        // Subdirectory must be ignored.
        fs::create_dir_all(rules_dir.join("nested")).unwrap();

        let cfg = FileWatchConfig::new([rules_dir.clone(), datasets_dir.clone()]);

        let snap0 = DirSnapshot::capture(&cfg).unwrap();
        assert!(snap0.is_empty());

        // Hidden and *.tmp files must be ignored across polls.
        fs::write(rules_dir.join(".rules.swp"), b"draft").unwrap();
        fs::write(rules_dir.join("base.yaml.tmp"), b"partial").unwrap();
        fs::write(datasets_dir.join(".DS_Store"), b"noise").unwrap();
        let snap_ignored = DirSnapshot::capture(&cfg).unwrap();
        assert!(snap0.diff(&snap_ignored).is_empty());

        // Simulate atomic write tmp -> rename into watched rules file, plus a dataset file.
        let rule_path = rules_dir.join("base.yaml");
        let ds_path = datasets_dir.join("deny.txt");
        fs::rename(rules_dir.join("base.yaml.tmp"), &rule_path).unwrap();
        fs::write(&ds_path, b"10.0.0.1\n").unwrap();

        let snap1 = DirSnapshot::capture(&cfg).unwrap();
        assert_eq!(snap1.len(), 2);
        let add_diff = snap_ignored.diff(&snap1);
        let mut expected_added = vec![ds_path.clone(), rule_path.clone()];
        expected_added.sort();
        assert_eq!(
            add_diff,
            FileChangeSet {
                added: expected_added,
                ..FileChangeSet::default()
            }
        );

        // Unchanged poll tick produces an empty diff.
        let snap1_again = DirSnapshot::capture(&cfg).unwrap();
        assert!(snap1.diff(&snap1_again).is_empty());

        // Same-length modification must still be detected via content_fnv1a64.
        let prev_hash = snap1.entries()[&rule_path].content_fnv1a64;
        fs::write(&rule_path, b"PARTIAL").unwrap();
        let snap2 = DirSnapshot::capture(&cfg).unwrap();
        assert_ne!(snap2.entries()[&rule_path].content_fnv1a64, prev_hash);
        assert_eq!(
            snap2.entries()[&rule_path].len,
            snap1.entries()[&rule_path].len
        );
        let mod_diff = snap1.diff(&snap2);
        assert_eq!(
            mod_diff,
            FileChangeSet {
                modified: vec![rule_path.clone()],
                ..FileChangeSet::default()
            }
        );

        // Deletion must be reported in `removed`.
        fs::remove_file(&ds_path).unwrap();
        let snap3 = DirSnapshot::capture(&cfg).unwrap();
        assert_eq!(snap3.len(), 1);
        let del_diff = snap2.diff(&snap3);
        assert_eq!(
            del_diff,
            FileChangeSet {
                removed: vec![ds_path],
                ..FileChangeSet::default()
            }
        );
    }

    #[test]
    fn capture_returns_error_when_configured_directory_is_missing() {
        let root = TempDir::new("missing");
        let missing = root.path().join("does-not-exist");
        let cfg = FileWatchConfig::new([missing]);
        assert!(DirSnapshot::capture(&cfg).is_err());
    }
}
