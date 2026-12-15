use crate::core::privilege::PrivilegeManager;
use anyhow::{Context, Result};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, mpsc, oneshot};

pub const DEFAULT_MAX_ENTRIES: usize = 200;
pub const SAFE_REVERT_SECS: u64 = 15;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NmConnectionDiff {
    pub uuid: String,
    pub name: String,
    pub before: BTreeMap<String, Option<String>>,
    pub after: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlDiff {
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDiff {
    pub nm_connections: Vec<NmConnectionDiff>,
    pub sysctl: Vec<SysctlDiff>,
    pub files: Vec<FileDiff>,
}

impl StateDiff {
    pub fn is_empty(&self) -> bool {
        self.nm_connections.is_empty() && self.sysctl.is_empty() && self.files.is_empty()
    }

    pub fn summary_counts(&self) -> (usize, usize, usize) {
        (
            self.nm_connections.len(),
            self.sysctl.len(),
            self.files.len(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub id: u64,
    pub timestamp_unix: u64,
    pub description: String,
    pub risk: RiskLevel,
    pub diff: StateDiff,
}

pub trait SnapshotApplier: Send + Sync {
    fn apply_before<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>>;
    fn apply_after<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>>;
}

pub struct SystemSnapshotApplier {
    privilege: Arc<PrivilegeManager>,
}

impl SystemSnapshotApplier {
    pub fn new(privilege: Arc<PrivilegeManager>) -> Self {
        Self { privilege }
    }

    async fn apply_direction(&self, diff: &StateDiff, forward: bool) -> Result<()> {
        let mut kv_args: Vec<String> = Vec::new();
        for sc in &diff.sysctl {
            let target = if forward { &sc.after } else { &sc.before };
            if let Some(val) = target {
                kv_args.push(format!("{}={val}", sc.key));
            }
        }
        if !kv_args.is_empty() {
            let mut arg_refs: Vec<&str> = Vec::with_capacity(kv_args.len() + 1);
            arg_refs.push("-w");
            arg_refs.extend(kv_args.iter().map(String::as_str));
            self.privilege
                .execute("sysctl", &arg_refs)
                .await
                .map_err(anyhow::Error::new)?;
        }

        for f in &diff.files {
            let target = if forward { &f.after } else { &f.before };
            match target {
                Some(content) => {
                    self.privilege
                        .write_root_file_atomic(Path::new(&f.path), content)
                        .await
                        .map_err(anyhow::Error::new)?;
                }
                None => {
                    self.privilege
                        .execute("rm", &["-f", &f.path])
                        .await
                        .map_err(anyhow::Error::new)?;
                }
            }
        }

        // shortcut: NM connection diff replay wired in Phase 3 profile/NM settings module
        let _ = &diff.nm_connections;
        Ok(())
    }
}

impl SnapshotApplier for SystemSnapshotApplier {
    fn apply_before<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.apply_direction(diff, false))
    }

    fn apply_after<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>> {
        Box::pin(self.apply_direction(diff, true))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSnapshots {
    next_id: u64,
    max_entries: usize,
    cursor: usize,
    entries: Vec<SnapshotEntry>,
}

pub struct SnapshotStore {
    path: Option<PathBuf>,
    next_id: u64,
    max_entries: usize,
    cursor: usize,
    entries: Vec<SnapshotEntry>,
}

pub fn default_db_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("yanm/snapshots.db");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/yanm/snapshots.db")
}

impl SnapshotStore {
    pub fn in_memory(max_entries: usize) -> Self {
        Self {
            path: None,
            next_id: 1,
            max_entries: max_entries.max(1),
            cursor: 0,
            entries: Vec::new(),
        }
    }

    pub fn open(path: PathBuf, max_entries: usize) -> Result<Self> {
        let cap = max_entries.max(1);
        if !path.exists() {
            return Ok(Self {
                path: Some(path),
                next_id: 1,
                max_entries: cap,
                cursor: 0,
                entries: Vec::new(),
            });
        }

        let file = File::open(&path)
            .with_context(|| format!("failed to open snapshot db {}", path.display()))?;
        let mut decoder = GzDecoder::new(file);
        let mut json = String::new();
        decoder
            .read_to_string(&mut json)
            .with_context(|| format!("failed to decompress snapshot db {}", path.display()))?;
        let mut data: PersistedSnapshots =
            serde_json::from_str(&json).context("failed to deserialize snapshot db")?;

        if data.entries.len() > cap {
            let excess = data.entries.len() - cap;
            data.entries.drain(0..excess);
            data.cursor = data.cursor.saturating_sub(excess);
        }
        let cursor = data.cursor.min(data.entries.len());

        Ok(Self {
            path: Some(path),
            next_id: data.next_id.max(1),
            max_entries: cap,
            cursor,
            entries: data.entries,
        })
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create snapshot directory {}", parent.display())
            })?;
        }

        let payload = PersistedSnapshots {
            next_id: self.next_id,
            max_entries: self.max_entries,
            cursor: self.cursor,
            entries: self.entries.clone(),
        };
        let json = serde_json::to_vec(&payload).context("failed to serialize snapshots")?;

        let tmp_name = format!(
            ".{}.yanm-{}.tmp",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("snapshots.db"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let file = File::create(&tmp_path)
                .with_context(|| format!("failed to create temp db {}", tmp_path.display()))?;
            let mut encoder = GzEncoder::new(file, Compression::default());
            encoder.write_all(&json)?;
            let file = encoder.finish()?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to atomically replace {}", path.display()))?;
        Ok(())
    }

    pub fn record(
        &mut self,
        description: impl Into<String>,
        risk: RiskLevel,
        diff: StateDiff,
    ) -> Result<SnapshotEntry> {
        if self.cursor < self.entries.len() {
            self.entries.truncate(self.cursor);
        }

        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let entry = SnapshotEntry {
            id: self.next_id,
            timestamp_unix,
            description: description.into(),
            risk,
            diff,
        };
        self.next_id += 1;
        self.entries.push(entry.clone());

        if self.entries.len() > self.max_entries {
            let excess = self.entries.len() - self.max_entries;
            self.entries.drain(0..excess);
        }
        self.cursor = self.entries.len();
        self.save()?;
        Ok(entry)
    }

    pub async fn undo(&mut self, applier: &dyn SnapshotApplier) -> Result<Option<SnapshotEntry>> {
        if self.cursor == 0 {
            return Ok(None);
        }
        let target_idx = self.cursor - 1;
        let entry = self.entries[target_idx].clone();
        applier.apply_before(&entry.diff).await?;
        self.cursor = target_idx;
        self.save()?;
        Ok(Some(entry))
    }

    pub async fn redo(&mut self, applier: &dyn SnapshotApplier) -> Result<Option<SnapshotEntry>> {
        if self.cursor >= self.entries.len() {
            return Ok(None);
        }
        let entry = self.entries[self.cursor].clone();
        applier.apply_after(&entry.diff).await?;
        self.cursor += 1;
        self.save()?;
        Ok(Some(entry))
    }

    pub fn entries(&self) -> &[SnapshotEntry] {
        &self.entries
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn can_undo(&self) -> bool {
        self.cursor > 0
    }

    pub fn can_redo(&self) -> bool {
        self.cursor < self.entries.len()
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

pub enum SafeRevertOutcome {
    Confirmed,
    Reverted(Result<Option<SnapshotEntry>>),
}

pub struct SafeRevertGuard {
    pub snapshot_id: u64,
    pub description: String,
    deadline: Instant,
    confirm_tx: Option<oneshot::Sender<bool>>,
}

impl SafeRevertGuard {
    pub fn start(
        snapshot_id: u64,
        description: String,
        timeout: Duration,
        store: Arc<Mutex<SnapshotStore>>,
        applier: Arc<dyn SnapshotApplier>,
        notify: Option<mpsc::UnboundedSender<SafeRevertOutcome>>,
    ) -> Self {
        let (tx, rx) = oneshot::channel::<bool>();
        let deadline = Instant::now() + timeout;

        tokio::spawn(async move {
            let should_confirm = tokio::select! {
                res = rx => matches!(res, Ok(true)),
                _ = tokio::time::sleep(timeout) => false,
            };

            let outcome = if should_confirm {
                SafeRevertOutcome::Confirmed
            } else {
                let mut guard = store.lock().await;
                let res = guard.undo(&*applier).await;
                SafeRevertOutcome::Reverted(res)
            };

            if let Some(ch) = notify {
                let _ = ch.send(outcome);
            }
        });

        Self {
            snapshot_id,
            description,
            deadline,
            confirm_tx: Some(tx),
        }
    }

    pub fn remaining_secs(&self) -> u64 {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            0
        } else {
            rem.as_secs() + u64::from(rem.subsec_nanos() > 0)
        }
    }

    pub fn confirm(&mut self) -> bool {
        self.confirm_tx
            .take()
            .is_some_and(|tx| tx.send(true).is_ok())
    }

    pub fn revert_now(&mut self) -> bool {
        self.confirm_tx
            .take()
            .is_some_and(|tx| tx.send(false).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct MockApplier {
        applied: StdMutex<Vec<(String, String)>>,
    }

    impl SnapshotApplier for MockApplier {
        fn apply_before<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>> {
            let mut log = self.applied.lock().unwrap();
            for s in &diff.sysctl {
                log.push((
                    s.key.clone(),
                    s.before.clone().unwrap_or_else(|| "<none>".into()),
                ));
            }
            Box::pin(async { Ok(()) })
        }

        fn apply_after<'a>(&'a self, diff: &'a StateDiff) -> BoxFuture<'a, Result<()>> {
            let mut log = self.applied.lock().unwrap();
            for s in &diff.sysctl {
                log.push((
                    s.key.clone(),
                    s.after.clone().unwrap_or_else(|| "<none>".into()),
                ));
            }
            Box::pin(async { Ok(()) })
        }
    }

    fn temp_db_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "yanm-test-{label}-{}-{nanos}.db",
            std::process::id()
        ))
    }

    fn sample_sysctl_diff(key: &str, before: &str, after: &str) -> StateDiff {
        StateDiff {
            sysctl: vec![SysctlDiff {
                key: key.into(),
                before: Some(before.into()),
                after: Some(after.into()),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn persistence_compression_under_1mb_and_ring_cap_200() {
        let path = temp_db_path("ring200");
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());

        let mut store = SnapshotStore::open(path.clone(), DEFAULT_MAX_ENTRIES).unwrap();
        for i in 1..=205 {
            store
                .record(
                    format!("Tweak #{i}"),
                    RiskLevel::Low,
                    sample_sysctl_diff("net.ipv4.tcp_congestion_control", "cubic", "bbr"),
                )
                .unwrap();
        }
        assert_eq!(store.entries().len(), 200);
        assert_eq!(store.entries().first().unwrap().id, 6);
        assert_eq!(store.entries().last().unwrap().id, 205);

        let size_bytes = fs::metadata(&path).unwrap().len();
        assert!(
            size_bytes < 1_000_000,
            "compressed db too large: {size_bytes}"
        );

        let reloaded = SnapshotStore::open(path, DEFAULT_MAX_ENTRIES).unwrap();
        assert_eq!(reloaded.entries(), store.entries());
        assert_eq!(reloaded.cursor(), store.cursor());
    }

    #[tokio::test]
    async fn undo_redo_and_branch_truncation_work() {
        let mut store = SnapshotStore::in_memory(10);
        let applier = MockApplier::default();

        store
            .record("step1", RiskLevel::Low, sample_sysctl_diff("k1", "0", "1"))
            .unwrap();
        store
            .record("step2", RiskLevel::Low, sample_sysctl_diff("k2", "a", "b"))
            .unwrap();

        assert!(store.can_undo());
        assert!(!store.can_redo());

        let undone = store.undo(&applier).await.unwrap().unwrap();
        assert_eq!(undone.description, "step2");
        assert!(store.can_redo());

        let redone = store.redo(&applier).await.unwrap().unwrap();
        assert_eq!(redone.description, "step2");
        assert!(!store.can_redo());

        // Branch after undo discards redo tail
        store.undo(&applier).await.unwrap();
        store
            .record(
                "branch",
                RiskLevel::High,
                sample_sysctl_diff("k3", "x", "y"),
            )
            .unwrap();
        assert!(!store.can_redo());
        assert_eq!(store.entries().len(), 2);
        assert_eq!(store.entries()[1].description, "branch");

        let log = applier.applied.lock().unwrap();
        assert_eq!(
            *log,
            vec![
                ("k2".into(), "a".into()),
                ("k2".into(), "b".into()),
                ("k2".into(), "a".into()),
            ]
        );
    }

    #[tokio::test]
    async fn safe_revert_auto_reverts_when_unconfirmed() {
        let store = Arc::new(Mutex::new(SnapshotStore::in_memory(10)));
        let applier = Arc::new(MockApplier::default());
        let entry = {
            let mut s = store.lock().await;
            s.record(
                "disconnect wlan0",
                RiskLevel::High,
                sample_sysctl_diff("net.test", "up", "down"),
            )
            .unwrap()
        };

        let (tx, mut rx) = mpsc::unbounded_channel();
        let _guard = SafeRevertGuard::start(
            entry.id,
            entry.description,
            Duration::from_millis(60),
            Arc::clone(&store),
            applier.clone(),
            Some(tx),
        );

        let outcome = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, SafeRevertOutcome::Reverted(Ok(Some(_)))));
        assert_eq!(store.lock().await.cursor(), 0);
        assert_eq!(
            *applier.applied.lock().unwrap(),
            vec![("net.test".into(), "up".into())]
        );
    }

    #[tokio::test]
    async fn safe_revert_confirm_and_revert_now_work() {
        let store = Arc::new(Mutex::new(SnapshotStore::in_memory(10)));
        let applier = Arc::new(MockApplier::default());
        let entry = {
            let mut s = store.lock().await;
            s.record(
                "ip route edit",
                RiskLevel::High,
                sample_sysctl_diff("net.route", "old", "new"),
            )
            .unwrap()
        };

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut guard = SafeRevertGuard::start(
            entry.id,
            entry.description.clone(),
            Duration::from_secs(5),
            Arc::clone(&store),
            applier.clone(),
            Some(tx),
        );
        assert!(guard.confirm());

        let outcome = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, SafeRevertOutcome::Confirmed));
        assert_eq!(store.lock().await.cursor(), 1);

        // Now test revert_now()
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let mut guard2 = SafeRevertGuard::start(
            entry.id,
            entry.description,
            Duration::from_secs(5),
            Arc::clone(&store),
            applier.clone(),
            Some(tx2),
        );
        assert!(guard2.revert_now());
        let outcome2 = tokio::time::timeout(Duration::from_secs(1), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(outcome2, SafeRevertOutcome::Reverted(Ok(Some(_)))));
        assert_eq!(store.lock().await.cursor(), 0);
    }
}
