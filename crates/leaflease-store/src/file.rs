//! Local ledger: exclusive lock, write temp, fsync, rename, fsync the directory.
//!
//! A byte-for-byte copy of a hot directory is a second authority. This backend
//! is the single-host ledger. Mark backups with `leaflease backup` (cold) and
//! import them only through `restore`.
//!
//! The tmpfs/ramfs/overlay refusal reads `/proc/self/mountinfo`. That file
//! exists on Linux. Other operating systems skip the check.

use crate::engine::{Backend, Loaded};
use crate::error::{io, Result, StoreError};
use crate::snapshot::{self, Disposition, Snapshot};
use fs4::fs_std::FileExt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct FileBackend {
    dir: PathBuf,
    allow_volatile: bool,
}

impl FileBackend {
    pub fn create(dir: &Path, allow_volatile: bool) -> Result<Self> {
        fs::create_dir_all(dir).map_err(io)?;
        let backend = Self {
            dir: dir.to_path_buf(),
            allow_volatile,
        };
        backend.reject_if_volatile()?;
        durability_probe(&backend.dir)?;
        if allow_volatile {
            atomic_write(&backend.dir, "VOLATILE_OK", b"lab\n")?;
        }
        if backend.snapshot_path().exists() {
            return Err(StoreError::Invalid(format!(
                "{} already holds a ledger",
                dir.display()
            )));
        }
        Ok(backend)
    }

    pub fn open(dir: &Path, allow_volatile: bool) -> Result<Self> {
        if !dir.is_dir() {
            return Err(StoreError::Invalid(format!(
                "ledger directory does not exist: {}",
                dir.display()
            )));
        }
        let marked = dir.join("VOLATILE_OK").is_file();
        let backend = Self {
            dir: dir.to_path_buf(),
            allow_volatile: allow_volatile || marked,
        };
        backend.reject_if_volatile()?;
        durability_probe(&backend.dir)?;
        Ok(backend)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn snapshot_path(&self) -> PathBuf {
        self.dir.join("snapshot.cbor")
    }

    fn secret_path(&self) -> PathBuf {
        self.dir.join("ledger-key.secret")
    }

    fn reject_if_volatile(&self) -> Result<()> {
        if self.allow_volatile {
            return Ok(());
        }
        if let Some(fstype) = detect_fstype(&self.dir) {
            if is_volatile(&fstype) {
                return Err(StoreError::Volatile {
                    fstype,
                    path: self.dir.display().to_string(),
                });
            }
        }
        Ok(())
    }

    fn lock(&self) -> Result<File> {
        let path = self.dir.join("LOCK");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io)?;
        file.lock_exclusive().map_err(io)?;
        Ok(file)
    }
}

impl Backend for FileBackend {
    fn load(&self) -> Result<Loaded> {
        let _guard = self.lock()?;
        load_unlocked(self)
    }

    fn store(&self, expected: Option<&str>, snapshot: &Snapshot) -> Result<String> {
        let _guard = self.lock()?;
        if snapshot.disposition != Disposition::Hot && expected.is_some() {
            return Err(StoreError::Cold);
        }
        let path = self.snapshot_path();
        match expected {
            None => {
                if path.exists() {
                    return Err(StoreError::Conflict);
                }
            }
            Some(token) => {
                let current = load_unlocked(self)?;
                if current.token != token || current.snapshot.disposition == Disposition::Cold {
                    return Err(if current.snapshot.disposition == Disposition::Cold {
                        StoreError::Cold
                    } else {
                        StoreError::Conflict
                    });
                }
            }
        }
        let bytes = snapshot::encode(snapshot)?;
        atomic_write(&self.dir, "snapshot.cbor", &bytes)?;
        Ok(snapshot.generation.to_string())
    }

    fn write_secret(&self, secret: &[u8; 32]) -> Result<()> {
        let _guard = self.lock()?;
        if self.secret_path().exists() {
            return Err(StoreError::Invalid(
                "ledger signing key already exists; refusing to overwrite it".into(),
            ));
        }
        atomic_write(&self.dir, "ledger-key.secret", secret)?;
        let public = snapshot::public_from_seed(secret);
        atomic_write(&self.dir, "ledger-key.pub", &public)?;
        Ok(())
    }
}

fn load_unlocked(backend: &FileBackend) -> Result<Loaded> {
    let bytes = fs::read(backend.snapshot_path()).map_err(io)?;
    let snapshot = snapshot::decode(&bytes)?;
    let secret_bytes = fs::read(backend.secret_path()).map_err(io)?;
    if secret_bytes.len() != 32 {
        return Err(StoreError::Invalid(
            "ledger-key.secret must be 32 bytes".into(),
        ));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&secret_bytes);
    let token = snapshot.generation.to_string();
    Ok(Loaded {
        snapshot,
        token,
        secret,
    })
}

pub fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(".{name}.{}.{n}.tmp", std::process::id());
    let tmp = dir.join(&tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(io)?;
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
    }
    fs::rename(&tmp, dir.join(name)).map_err(io)?;
    sync_dir(dir)?;
    Ok(())
}

fn durability_probe(dir: &Path) -> Result<()> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|e| StoreError::Durability(e.to_string()))?;
    atomic_write(dir, "PROBE", &buf).map_err(|e| StoreError::Durability(e.to_string()))?;
    let got = fs::read(dir.join("PROBE")).map_err(|e| StoreError::Durability(e.to_string()))?;
    if got != buf {
        return Err(StoreError::Durability(
            "probe bytes did not survive a reopen".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir).map_err(io)?.sync_all().map_err(io)?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

pub fn is_volatile(fstype: &str) -> bool {
    matches!(
        fstype,
        "tmpfs" | "ramfs" | "devtmpfs" | "overlay" | "overlayfs"
    )
}

/// Longest mountpoint in `/proc/self/mountinfo` that prefixes `path`.
pub fn detect_fstype(path: &Path) -> Option<String> {
    let text = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    fstype_from_mountinfo(&text, &canon)
}

pub fn fstype_from_mountinfo(mountinfo: &str, path: &Path) -> Option<String> {
    let path = path.to_string_lossy();
    let mut best: Option<(usize, String)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let mount_point = left_fields.nth(4)?;
        let fstype = right.split_whitespace().next()?;
        let mount_point = mount_point.replace("\\040", " ");
        let under = mount_point == "/"
            || path == mount_point
            || path.starts_with(&(mount_point.clone() + "/"));
        if under
            && best
                .as_ref()
                .map(|(n, _)| mount_point.len() > *n)
                .unwrap_or(true)
        {
            best = Some((mount_point.len(), fstype.to_string()));
        }
    }
    best.map(|(_, t)| t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Ledger;
    use crate::snapshot::{fresh_snapshot, random_seed};
    use leaflease_core::*;
    use std::sync::Arc;

    #[test]
    fn mountinfo_parser_picks_the_longest_prefix() {
        let text = "\
36 1 8:1 / / rw - ext4 /dev/sda1 rw
37 36 0:1 / /tmp rw - tmpfs tmpfs rw
";
        let kind = fstype_from_mountinfo(text, Path::new("/tmp/leaflease")).unwrap();
        assert_eq!(kind, "tmpfs");
        assert!(is_volatile(&kind));
        let root = fstype_from_mountinfo(text, Path::new("/var/lib")).unwrap();
        assert_eq!(root, "ext4");
    }

    #[test]
    fn volatile_types_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let err = FileBackend::create(dir.path(), false);
        // This VM is ext4, so create succeeds. The refusal itself is unit-tested
        // by feeding the parser a tmpfs line and checking is_volatile.
        if let Some(kind) = detect_fstype(dir.path()) {
            if is_volatile(&kind) {
                assert!(err.is_err());
                return;
            }
        }
        assert!(err.is_ok());
        let overlay = StoreError::Volatile {
            fstype: "overlay".into(),
            path: "/x".into(),
        };
        assert_eq!(overlay.exit_code(), 12);
    }

    #[test]
    fn file_ledger_leases_are_disjoint_and_a_cold_copy_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FileBackend::create(dir.path(), false).unwrap();
        let seed = random_seed().unwrap();
        let snap = fresh_snapshot("test".into(), &seed);
        backend.write_secret(&seed).unwrap();
        backend.store(None, &snap).unwrap();
        let ledger = Ledger::new(Arc::new(backend), Some(snap.ledger_public));
        let key_id = KeyId::from_hex("ab".repeat(32)).unwrap();
        let created = propose_create_key(
            &ledger.derived().unwrap(),
            CreateKey {
                key_id: key_id.clone(),
                scheme: "test".into(),
                total_leaves: 32,
                sectors: vec![],
                now_ms: 1,
            },
        )
        .unwrap();
        ledger.apply("test", "create", 1, created).unwrap();
        let mut ranges = Vec::new();
        for i in 0..3 {
            let d = ledger.derived().unwrap();
            let id = LeaseId::new(format!("L{i}")).unwrap();
            let bodies = propose_acquire(
                &d,
                Acquire {
                    key_id: key_id.clone(),
                    sector: None,
                    count: 2,
                    holder: format!("h{i}"),
                    lease_id: id,
                    nonce: [i as u8; 32],
                    now_ms: 10 + i as u64,
                    ttl_ms: 10_000,
                },
            )
            .unwrap();
            let d = ledger
                .apply("test", &format!("acq{i}"), 10, bodies)
                .unwrap();
            let lease = d
                .leases
                .values()
                .find(|l| l.holder == format!("h{i}"))
                .unwrap();
            ranges.push((lease.range.start, lease.range.end));
        }
        assert_eq!(ranges, vec![(0, 2), (2, 4), (4, 6)]);

        let bytes = ledger.backup(None).unwrap();
        let env = crate::snapshot::decode_backup(&bytes).unwrap();
        assert!(env.cold);
        let cold_dir = tempfile::tempdir().unwrap();
        let cold = FileBackend::create(cold_dir.path(), false).unwrap();
        cold.write_secret(&env.ledger_secret).unwrap();
        cold.store(None, &env.snapshot).unwrap();
        let opened = Ledger::new(
            Arc::new(FileBackend::open(cold_dir.path(), false).unwrap()),
            None,
        );
        let err = match opened.load() {
            Err(e) => e,
            Ok(_) => panic!("a cold snapshot opened as a live ledger"),
        };
        assert!(matches!(err, StoreError::Cold));
        assert_eq!(err.exit_code(), 11);

        let again = ledger.apply("test", "create", 2, vec![]).unwrap();
        assert_eq!(again.keys[&key_id].sectors["default"].high_water, 6);
    }
}
