//! Quota-bound store of exact raw command output, for deliberate retrieval.
//!
//! Layout under the storage root (`~/.infinity/outputs` by default):
//!
//! ```text
//! <root>/                 0700
//!   store.lock            serializes reservations, eviction and settings
//!   store.json            the root's host quota and retention (operator-only)
//!   <capture id>/         0700, one per command (32 hex characters)
//!     meta.json           0600, CaptureMeta
//!     stdout, stderr      0600, exact raw prefixes of each stream
//!     writer.lock         held exclusively by the live writer
//!     reader.lock         held shared while a page is read
//! ```
//!
//! Every writer process takes `store.lock` to reserve quota, so concurrent
//! commands, even in different processes, never exceed the host quota. A
//! capture keeps only an exact prefix of each stream: once the per-command
//! limit or the host quota is reached, retention stops for that capture and
//! the caller keeps draining; the capture then reports `partial` with its
//! observed and retained byte counts rather than claiming completeness.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::bytes::{json_len, json_prefix, utf8_prefix};
use crate::policy::{CapturePolicy, PAGE_METADATA_BYTES};

/// Environment variable naming the capture storage root, set by the daemon
/// for the command tool servers it starts.
pub const CAPTURE_DIR_ENV: &str = "INFINITY_TOOL_OUTPUT_DIR";

/// Quota charged for each capture's metadata and lock files.
pub const CAPTURE_METADATA_BYTES: u64 = 4096;

/// Quota reserved at a time by a writer, so most writes take no lock.
const RESERVE_CHUNK: u64 = 256 * 1024;
const NOTE_MAX_BYTES: usize = 256;
const STORE_LOCK: &str = "store.lock";
const STORE_SETTINGS: &str = "store.json";
const META: &str = "meta.json";
const WRITER_LOCK: &str = "writer.lock";
const READER_LOCK: &str = "reader.lock";

/// The default storage root, `$HOME/.infinity/outputs`.
pub fn default_capture_root() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(|home| PathBuf::from(home).join(".infinity").join("outputs"))
}

/// One output stream of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "stdout" => Some(Stream::Stdout),
            "stderr" => Some(Stream::Stderr),
            _ => None,
        }
    }

    fn index(self) -> usize {
        match self {
            Stream::Stdout => 0,
            Stream::Stderr => 1,
        }
    }
}

/// Retention state of a capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureState {
    /// The command is still running and its writer is live.
    Active,
    /// Every observed byte of both streams is retained.
    Complete,
    /// Only a prefix is retained (limit, quota or an interrupted writer).
    Partial,
    /// A write failed; whatever prefix was written before is retained.
    Failed,
    /// The raw data was removed by retention or quota eviction.
    Expired,
    /// Nothing is retained (disabled by policy or no room to start).
    Disabled,
}

impl CaptureState {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureState::Active => "active",
            CaptureState::Complete => "complete",
            CaptureState::Partial => "partial",
            CaptureState::Failed => "failed",
            CaptureState::Expired => "expired",
            CaptureState::Disabled => "disabled",
        }
    }
}

/// Bytes of one stream the command produced and the store kept. The kept
/// bytes are always the exact prefix `0..retained`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StreamCounts {
    pub observed: u64,
    pub retained: u64,
}

/// Who a capture belongs to, recorded from the runtime's invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureOwner {
    /// The invoking thread's stack: root session first, invoking thread
    /// last.
    pub thread_stack: Vec<String>,
    /// The tool call that produced the output.
    pub invocation: String,
}

impl CaptureOwner {
    /// Whether a caller with `caller_stack` (root first, caller last) may
    /// read this capture: the capture must belong to the caller's own thread
    /// or one of its descendants, within the same root session.
    pub fn readable_by(&self, caller_stack: &[String]) -> bool {
        let (Some(caller), Some(caller_root)) = (caller_stack.last(), caller_stack.first()) else {
            return false;
        };
        self.thread_stack.first() == Some(caller_root) && self.thread_stack.contains(caller)
    }
}

/// The persisted record of one capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureMeta {
    pub id: String,
    pub owner: CaptureOwner,
    pub state: CaptureState,
    /// Unix seconds.
    pub created_at: u64,
    /// Unix seconds; set once the capture stops changing.
    pub completed_at: Option<u64>,
    /// The per-command retention limit (`capture.command_bytes`).
    pub limit: u64,
    /// Quota currently reserved for the raw data.
    pub reserved: u64,
    pub stdout: StreamCounts,
    pub stderr: StreamCounts,
    /// Why the capture is partial, failed, expired or disabled.
    pub note: Option<String>,
}

impl CaptureMeta {
    pub fn stream(&self, stream: Stream) -> StreamCounts {
        match stream {
            Stream::Stdout => self.stdout,
            Stream::Stderr => self.stderr,
        }
    }

    fn retained_total(&self) -> u64 {
        self.stdout.retained + self.stderr.retained
    }

    fn charge(&self) -> u64 {
        CAPTURE_METADATA_BYTES
            + match self.state {
                CaptureState::Active => self.reserved.max(self.retained_total()),
                CaptureState::Expired | CaptureState::Disabled => 0,
                CaptureState::Complete | CaptureState::Partial | CaptureState::Failed => {
                    self.retained_total()
                }
            }
    }
}

/// The host quota and retention a storage root is run with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSettings {
    pub host_bytes: u64,
    pub retention_seconds: u64,
}

impl std::fmt::Display for StoreSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "host_bytes={} retention_seconds={}",
            self.host_bytes, self.retention_seconds
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("invalid capture id {0:?}")]
    InvalidId(String),
    #[error("capture {0} was not found")]
    NotFound(String),
    #[error("capture {0} has expired")]
    Expired(String),
    #[error("cursor {cursor} is past the retained end {end} of {stream}")]
    InvalidCursor {
        stream: &'static str,
        cursor: u64,
        end: u64,
    },
    #[error(
        "capture store {}: active writers use {existing}; refusing {requested} until they finish",
        root.display()
    )]
    Incompatible {
        root: PathBuf,
        existing: StoreSettings,
        requested: StoreSettings,
    },
    #[error("capture store {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("capture store {}: {message}", path.display())]
    Corrupt { path: PathBuf, message: String },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> CaptureError + '_ {
    move |source| CaptureError::Io {
        path: path.to_owned(),
        source,
    }
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn bounded_note(note: impl Into<String>) -> String {
    let mut note = note.into();
    if note.len() > NOTE_MAX_BYTES {
        let mut end = NOTE_MAX_BYTES;
        while !note.is_char_boundary(end) {
            end -= 1;
        }
        note.truncate(end);
    }
    note.replace('"', "'")
}

// ── Private files ────────────────────────────────────────────────────────────

#[cfg(unix)]
fn private_options(options: &mut OpenOptions, mode: u32) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(mode).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn private_options(_options: &mut OpenOptions, _mode: u32) {}

/// Create a new owner-only file; never follows or replaces an existing path.
fn create_private(path: &Path) -> Result<File, CaptureError> {
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    private_options(&mut options, 0o600);
    options.open(path).map_err(io_err(path))
}

/// Open an existing regular file without following a symlink in its place.
fn open_regular(path: &Path, write: bool) -> Result<File, CaptureError> {
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    private_options(&mut options, 0o600);
    let file = options.open(path).map_err(io_err(path))?;
    let is_file = file.metadata().map_err(io_err(path))?.is_file();
    if !is_file {
        return Err(CaptureError::Corrupt {
            path: path.to_owned(),
            message: "not a regular file".to_owned(),
        });
    }
    Ok(file)
}

/// Open or create a lock file.
fn open_lock(path: &Path) -> Result<File, CaptureError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    private_options(&mut options, 0o600);
    options.open(path).map_err(io_err(path))
}

fn create_private_dir(path: &Path, recursive: bool) -> Result<(), CaptureError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path).map_err(io_err(path))
}

fn write_json_atomically<T: Serialize>(path: &Path, value: &T) -> Result<(), CaptureError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().expect("bug: store files live in a directory");
    let tmp = dir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let json = serde_json::to_vec(value).expect("bug: store records serialize");
    let result = (|| {
        let mut file = create_private(&tmp)?;
        file.write_all(&json).map_err(io_err(&tmp))?;
        std::fs::rename(&tmp, path).map_err(io_err(path))
    })();
    if result.is_err()
        && let Err(e) = std::fs::remove_file(&tmp)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        report_cleanup_failure(&tmp, &e);
    }
    result
}

/// This crate has no logger; a leftover temporary file is removed by the
/// next reconciliation, so the error is only reported to stderr.
fn report_cleanup_failure(path: &Path, e: &std::io::Error) {
    eprintln!("capture store: could not remove {}: {e}", path.display());
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, CaptureError> {
    let mut file = match open_regular(path, false) {
        Ok(file) => file,
        Err(CaptureError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(io_err(path))?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|e| CaptureError::Corrupt {
            path: path.to_owned(),
            message: e.to_string(),
        })
}

/// Whether a capture's writer still holds its lock.
fn writer_alive(dir: &Path) -> bool {
    let Ok(lock) = open_lock(&dir.join(WRITER_LOCK)) else {
        return true;
    };
    match lock.try_lock() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => true,
    }
}

/// Take a capture's reader lock exclusively if no page read holds it.
fn try_exclusive_reader_lock(dir: &Path) -> Option<File> {
    let lock = open_lock(&dir.join(READER_LOCK)).ok()?;
    lock.try_lock().ok()?;
    Some(lock)
}

// ── Store ────────────────────────────────────────────────────────────────────

/// What [`CaptureStore::reconcile`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReconcileReport {
    /// Captures whose writer stopped without finishing; now `partial`.
    pub interrupted: usize,
    /// Completed captures past retention; data removed.
    pub expired: usize,
    /// Expired tombstones and unusable directories removed.
    pub removed: usize,
}

/// A writable capture store bound to one storage root and its settings.
#[derive(Debug, Clone)]
pub struct CaptureStore {
    root: PathBuf,
    settings: StoreSettings,
}

impl CaptureStore {
    /// Open (creating if needed) the storage root with `policy`'s host
    /// quota and retention. The root keeps one settings generation: if it
    /// was initialized with other settings, they are replaced only while no
    /// writer is active; otherwise opening fails with
    /// [`CaptureError::Incompatible`] and the caller must run without
    /// retention.
    pub fn open(root: &Path, policy: &CapturePolicy) -> Result<Self, CaptureError> {
        create_private_dir(root, true)?;
        let meta = std::fs::symlink_metadata(root).map_err(io_err(root))?;
        if !meta.is_dir() {
            return Err(CaptureError::Corrupt {
                path: root.to_owned(),
                message: "storage root is not a directory".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
                .map_err(io_err(root))?;
        }
        let store = Self {
            root: root.to_owned(),
            settings: StoreSettings {
                host_bytes: policy.host_bytes,
                retention_seconds: policy.retention_seconds,
            },
        };
        let _lock = store.lock()?;
        let settings_path = root.join(STORE_SETTINGS);
        match read_json::<StoreSettings>(&settings_path)? {
            Some(existing) if existing == store.settings => {}
            Some(existing) => {
                let active = store
                    .capture_dirs()?
                    .into_iter()
                    .any(|(_, dir)| writer_alive(&dir));
                if active {
                    return Err(CaptureError::Incompatible {
                        root: root.to_owned(),
                        existing,
                        requested: store.settings,
                    });
                }
                write_json_atomically(&settings_path, &store.settings)?;
            }
            None => write_json_atomically(&settings_path, &store.settings)?,
        }
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn settings(&self) -> StoreSettings {
        self.settings
    }

    /// A reader for this store's root.
    pub fn reader(&self) -> CaptureReader {
        CaptureReader::new(&self.root)
    }

    fn lock(&self) -> Result<File, CaptureError> {
        let path = self.root.join(STORE_LOCK);
        let lock = open_lock(&path)?;
        lock.lock().map_err(io_err(&path))?;
        Ok(lock)
    }

    fn capture_dirs(&self) -> Result<Vec<(String, PathBuf)>, CaptureError> {
        let mut dirs = Vec::new();
        for entry in std::fs::read_dir(&self.root).map_err(io_err(&self.root))? {
            let entry = entry.map_err(io_err(&self.root))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let is_dir = entry.file_type().map_err(io_err(&entry.path()))?.is_dir();
            if is_dir && valid_id(&name) {
                dirs.push((name, entry.path()));
            }
        }
        Ok(dirs)
    }

    /// Bytes charged against the host quota: raw data and reservations plus
    /// [`CAPTURE_METADATA_BYTES`] per capture.
    pub fn usage(&self) -> Result<u64, CaptureError> {
        let _lock = self.lock()?;
        Ok(self.scan_locked()?.0)
    }

    fn scan_locked(&self) -> Result<(u64, Vec<(PathBuf, CaptureMeta)>), CaptureError> {
        let mut usage = 0;
        let mut metas = Vec::new();
        for (_, dir) in self.capture_dirs()? {
            match read_json::<CaptureMeta>(&dir.join(META)) {
                Ok(Some(meta)) => {
                    usage += meta.charge();
                    metas.push((dir, meta));
                }
                // Charge unreadable captures conservatively.
                Ok(None) | Err(_) => usage += CAPTURE_METADATA_BYTES,
            }
        }
        Ok((usage, metas))
    }

    /// Evict the oldest completed captures nobody is reading until `need`
    /// more bytes fit. Returns the usage afterwards.
    fn evict_locked(
        &self,
        need: u64,
        mut usage: u64,
        mut metas: Vec<(PathBuf, CaptureMeta)>,
    ) -> Result<u64, CaptureError> {
        metas.retain(|(_, m)| {
            matches!(
                m.state,
                CaptureState::Complete | CaptureState::Partial | CaptureState::Failed
            )
        });
        metas.sort_by_key(|(_, m)| (m.completed_at.unwrap_or(m.created_at), m.created_at));
        for (dir, meta) in metas {
            if usage.saturating_add(need) <= self.settings.host_bytes {
                break;
            }
            let freed = meta.retained_total();
            if self.expire_locked(&dir, meta, "evicted to stay within the host quota")? {
                usage -= freed;
            }
        }
        Ok(usage)
    }

    /// Remove a completed capture's raw data, keeping a tombstone so its id
    /// reports `expired`. Skips captures with an open page read.
    fn expire_locked(
        &self,
        dir: &Path,
        mut meta: CaptureMeta,
        note: &str,
    ) -> Result<bool, CaptureError> {
        let Some(_reader) = try_exclusive_reader_lock(dir) else {
            return Ok(false);
        };
        for stream in [Stream::Stdout, Stream::Stderr] {
            let path = dir.join(stream.as_str());
            if let Err(e) = std::fs::remove_file(&path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(io_err(&path)(e));
            }
        }
        meta.state = CaptureState::Expired;
        meta.reserved = 0;
        meta.note = Some(note.to_owned());
        write_json_atomically(&dir.join(META), &meta)?;
        Ok(true)
    }

    /// Reserve up to `want` more bytes for capture `id`; returns the bytes
    /// granted (possibly zero once the quota is exhausted).
    fn reserve(&self, dir: &Path, want: u64) -> Result<u64, CaptureError> {
        let _lock = self.lock()?;
        let (usage, metas) = self.scan_locked()?;
        let usage = if usage.saturating_add(want) > self.settings.host_bytes {
            self.evict_locked(want, usage, metas)?
        } else {
            usage
        };
        let granted = want.min(self.settings.host_bytes.saturating_sub(usage));
        if granted > 0 {
            let path = dir.join(META);
            let mut meta =
                read_json::<CaptureMeta>(&path)?.ok_or_else(|| CaptureError::Corrupt {
                    path: path.clone(),
                    message: "capture metadata disappeared".to_owned(),
                })?;
            meta.reserved += granted;
            write_json_atomically(&path, &meta)?;
        }
        Ok(granted)
    }

    /// Start capturing the output of one command for `owner`. Never fails:
    /// when retention is disabled or cannot start, the writer counts the
    /// output it is given and reports `disabled` or `failed`.
    pub fn begin(&self, owner: CaptureOwner, policy: &CapturePolicy) -> CaptureWriter {
        let mut writer = CaptureWriter::detached(policy.command_bytes);
        if !policy.enabled {
            writer.note = Some("retention is disabled by policy".to_owned());
            return writer;
        }
        match self.begin_locked(owner, policy.command_bytes) {
            Ok(Some(live)) => {
                writer.id = Some(live.meta.id.clone());
                writer.state = CaptureState::Active;
                writer.stopped = false;
                writer.live = Some(live);
            }
            Ok(None) => writer.note = Some("no room in the host quota".to_owned()),
            Err(e) => {
                writer.state = CaptureState::Failed;
                writer.note = Some(bounded_note(e.to_string()));
            }
        }
        writer
    }

    fn begin_locked(
        &self,
        owner: CaptureOwner,
        limit: u64,
    ) -> Result<Option<LiveCapture>, CaptureError> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let meta = CaptureMeta {
            id: id.clone(),
            owner,
            state: CaptureState::Active,
            created_at: now_seconds(),
            completed_at: None,
            limit,
            reserved: 0,
            stdout: StreamCounts::default(),
            stderr: StreamCounts::default(),
            note: Some(bounded_note("x".repeat(NOTE_MAX_BYTES))),
        };
        // The metadata must stay within its fixed charge even with the
        // longest note it can carry.
        if serde_json::to_vec(&meta)
            .expect("bug: capture metadata serializes")
            .len() as u64
            > CAPTURE_METADATA_BYTES / 2
        {
            return Ok(None);
        }
        let meta = CaptureMeta { note: None, ..meta };

        let _lock = self.lock()?;
        let (usage, metas) = self.scan_locked()?;
        let usage = if usage + CAPTURE_METADATA_BYTES > self.settings.host_bytes {
            self.evict_locked(CAPTURE_METADATA_BYTES, usage, metas)?
        } else {
            usage
        };
        if usage + CAPTURE_METADATA_BYTES > self.settings.host_bytes {
            return Ok(None);
        }

        let dir = self.root.join(&id);
        create_private_dir(&dir, false)?;
        let created = (|| {
            let writer_lock = create_private(&dir.join(WRITER_LOCK))?;
            writer_lock.try_lock().map_err(|e| CaptureError::Corrupt {
                path: dir.join(WRITER_LOCK),
                message: format!("a new writer lock is already held: {e}"),
            })?;
            create_private(&dir.join(READER_LOCK))?;
            let files = [
                create_private(&dir.join(Stream::Stdout.as_str()))?,
                create_private(&dir.join(Stream::Stderr.as_str()))?,
            ];
            write_json_atomically(&dir.join(META), &meta)?;
            Ok(LiveCapture {
                store: self.clone(),
                dir: dir.clone(),
                files,
                _writer_lock: writer_lock,
                meta: meta.clone(),
            })
        })();
        if created.is_err()
            && let Err(e) = std::fs::remove_dir_all(&dir)
        {
            report_cleanup_failure(&dir, &e);
        }
        created.map(Some)
    }

    /// Reconcile the root at startup: captures whose writer died become
    /// `partial`, completed captures past retention expire, and expired
    /// tombstones and unusable directories are removed.
    pub fn reconcile(&self) -> Result<ReconcileReport, CaptureError> {
        self.reconcile_at(now_seconds())
    }

    /// [`reconcile`](Self::reconcile) as of `now` (Unix seconds).
    pub fn reconcile_at(&self, now: u64) -> Result<ReconcileReport, CaptureError> {
        let _lock = self.lock()?;
        let retention = self.settings.retention_seconds;
        let mut report = ReconcileReport::default();
        for (_, dir) in self.capture_dirs()? {
            if writer_alive(&dir) {
                continue;
            }
            let meta_path = dir.join(META);
            let Ok(Some(meta)) = read_json::<CaptureMeta>(&meta_path) else {
                std::fs::remove_dir_all(&dir).map_err(io_err(&dir))?;
                report.removed += 1;
                continue;
            };
            remove_temporary_files(&dir)?;
            match meta.state {
                CaptureState::Active => {
                    let mut meta = meta;
                    let size = |stream: Stream| {
                        std::fs::symlink_metadata(dir.join(stream.as_str()))
                            .map(|m| m.len())
                            .unwrap_or(0)
                    };
                    // Writes never exceed reservations, so the file sizes
                    // are the retained prefixes.
                    meta.stdout.retained = size(Stream::Stdout);
                    meta.stderr.retained = size(Stream::Stderr);
                    meta.stdout.observed = meta.stdout.observed.max(meta.stdout.retained);
                    meta.stderr.observed = meta.stderr.observed.max(meta.stderr.retained);
                    meta.reserved = meta.retained_total();
                    meta.state = CaptureState::Partial;
                    meta.completed_at = Some(now);
                    meta.note = Some(
                        "the writer stopped before the command finished; only a prefix is retained"
                            .to_owned(),
                    );
                    write_json_atomically(&meta_path, &meta)?;
                    report.interrupted += 1;
                }
                CaptureState::Complete | CaptureState::Partial | CaptureState::Failed => {
                    let completed = meta.completed_at.unwrap_or(meta.created_at);
                    if completed.saturating_add(retention) <= now
                        && self.expire_locked(&dir, meta, "retention period ended")?
                    {
                        report.expired += 1;
                    }
                }
                CaptureState::Expired | CaptureState::Disabled => {
                    let completed = meta.completed_at.unwrap_or(meta.created_at);
                    if completed.saturating_add(retention.saturating_mul(2)) <= now
                        && try_exclusive_reader_lock(&dir).is_some()
                    {
                        std::fs::remove_dir_all(&dir).map_err(io_err(&dir))?;
                        report.removed += 1;
                    }
                }
            }
        }
        Ok(report)
    }
}

fn remove_temporary_files(dir: &Path) -> Result<(), CaptureError> {
    for entry in std::fs::read_dir(dir).map_err(io_err(dir))? {
        let entry = entry.map_err(io_err(dir))?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(".tmp-"))
        {
            std::fs::remove_file(entry.path()).map_err(io_err(&entry.path()))?;
        }
    }
    Ok(())
}

// ── Writer ───────────────────────────────────────────────────────────────────

struct LiveCapture {
    store: CaptureStore,
    dir: PathBuf,
    files: [File; 2],
    _writer_lock: File,
    meta: CaptureMeta,
}

/// Writes one command's raw output into the store. Writing never fails:
/// errors stop retention and are reported by [`finish`](Self::finish).
pub struct CaptureWriter {
    live: Option<LiveCapture>,
    id: Option<String>,
    state: CaptureState,
    limit: u64,
    counts: [StreamCounts; 2],
    /// Retention has stopped (limit, quota or error); output is still
    /// counted.
    stopped: bool,
    failed: bool,
    note: Option<String>,
    finished: bool,
}

/// The outcome of a capture, for the command's final status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureSummary {
    pub id: Option<String>,
    pub state: CaptureState,
    pub stdout: StreamCounts,
    pub stderr: StreamCounts,
    pub note: Option<String>,
}

impl CaptureSummary {
    /// One line for the command's final result naming the capture and what
    /// it holds. Never claims a capture that was not retained.
    pub fn reference(&self) -> String {
        match &self.id {
            Some(id) => {
                let mut line = format!(
                    "[output capture {id}: {}; stdout {}/{} bytes, stderr {}/{} bytes retained",
                    self.state.as_str(),
                    self.stdout.retained,
                    self.stdout.observed,
                    self.stderr.retained,
                    self.stderr.observed,
                );
                if let Some(note) = &self.note {
                    line.push_str("; ");
                    line.push_str(note);
                }
                line.push_str(". Read it with read_tool_output.]");
                line
            }
            None => format!(
                "[output capture {}: {}]",
                self.state.as_str(),
                self.note.as_deref().unwrap_or("nothing retained")
            ),
        }
    }
}

impl CaptureWriter {
    fn detached(limit: u64) -> Self {
        Self {
            live: None,
            id: None,
            state: CaptureState::Disabled,
            limit,
            counts: [StreamCounts::default(); 2],
            stopped: true,
            failed: false,
            note: None,
            finished: false,
        }
    }

    /// The capture's id, when retention started.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    fn stop(&mut self, note: impl Into<String>) {
        self.stopped = true;
        if self.note.is_none() {
            self.note = Some(bounded_note(note));
        }
    }

    fn fail(&mut self, error: &CaptureError) {
        self.failed = true;
        self.stop(error.to_string());
    }

    /// Record `bytes` of `stream`, retaining what fits.
    pub fn write(&mut self, stream: Stream, bytes: &[u8]) {
        let i = stream.index();
        self.counts[i].observed += bytes.len() as u64;
        if self.stopped || bytes.is_empty() {
            return;
        }
        let retained = self.counts[0].retained + self.counts[1].retained;
        let wanted = bytes.len() as u64;
        let mut take = wanted.min(self.limit - retained);
        let mut stop_note =
            (take < wanted).then_some("the per-command limit capture.command_bytes was reached");
        let Some(live) = self.live.as_mut() else {
            return;
        };
        let mut error = None;
        if retained + take > live.meta.reserved {
            let missing = retained + take - live.meta.reserved;
            let want = missing
                .max(RESERVE_CHUNK)
                .min(self.limit - live.meta.reserved);
            match live.store.reserve(&live.dir, want) {
                Ok(granted) => live.meta.reserved += granted,
                Err(e) => error = Some(e),
            }
            if error.is_none() && retained + take > live.meta.reserved {
                take = live.meta.reserved - retained;
                stop_note.get_or_insert("the host quota capture.host_bytes was reached");
            }
        }
        if take > 0 && error.is_none() {
            let n = usize::try_from(take).expect("bug: take is bounded by bytes.len()");
            match live.files[i].write_all(&bytes[..n]) {
                Ok(()) => self.counts[i].retained += take,
                Err(e) => error = Some(io_err(&live.dir.join(stream.as_str()))(e)),
            }
        }
        if let Some(e) = error {
            self.fail(&e);
        } else if let Some(note) = stop_note {
            self.stop(note);
        }
    }

    /// Finish the capture: flush its data, release unused quota and record
    /// its final state.
    pub fn finish(mut self) -> CaptureSummary {
        self.finish_inner(None)
    }

    fn finish_inner(&mut self, interrupted: Option<&str>) -> CaptureSummary {
        self.finished = true;
        if let Some(mut live) = self.live.take() {
            for (i, file) in live.files.iter_mut().enumerate() {
                if let Err(e) = file.sync_data() {
                    let stream = [Stream::Stdout, Stream::Stderr][i];
                    self.fail(&io_err(&live.dir.join(stream.as_str()))(e));
                }
            }
            let observed_more = self.counts.iter().any(|c| c.observed > c.retained);
            self.state = if self.failed {
                CaptureState::Failed
            } else if interrupted.is_some() || observed_more {
                CaptureState::Partial
            } else {
                CaptureState::Complete
            };
            if let Some(reason) = interrupted {
                self.note = Some(reason.to_owned());
            }
            live.meta.state = self.state;
            live.meta.stdout = self.counts[0];
            live.meta.stderr = self.counts[1];
            live.meta.reserved = live.meta.retained_total();
            live.meta.completed_at = Some(now_seconds());
            live.meta.note = self.note.clone();
            let recorded = live
                .store
                .lock()
                .and_then(|_lock| write_json_atomically(&live.dir.join(META), &live.meta));
            if let Err(e) = recorded {
                // The metadata still says `active`; reconciliation marks it
                // partial once this writer's lock is released.
                self.state = CaptureState::Failed;
                self.note = Some(bounded_note(e.to_string()));
            }
        }
        CaptureSummary {
            id: self.id.clone(),
            state: self.state,
            stdout: self.counts[0],
            stderr: self.counts[1],
            note: self.note.clone(),
        }
    }
}

impl Drop for CaptureWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.finish_inner(Some("the capture ended before the command finished"));
        }
    }
}

// ── Reader ───────────────────────────────────────────────────────────────────

/// Reads captures under a storage root. Holds no quota and needs no
/// settings, so the daemon can read what tool servers wrote.
#[derive(Debug, Clone)]
pub struct CaptureReader {
    root: PathBuf,
}

/// Raw bytes of one stream starting at a byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPage {
    pub meta: CaptureMeta,
    pub stream: Stream,
    pub offset: u64,
    pub data: Vec<u8>,
    /// The end of the retained prefix available now.
    pub end: u64,
}

impl CaptureReader {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
        }
    }

    fn dir(&self, id: &str) -> Result<PathBuf, CaptureError> {
        if !valid_id(id) {
            return Err(CaptureError::InvalidId(id.chars().take(64).collect()));
        }
        Ok(self.root.join(id))
    }

    /// A capture's metadata.
    pub fn meta(&self, id: &str) -> Result<CaptureMeta, CaptureError> {
        let dir = self.dir(id)?;
        read_json::<CaptureMeta>(&dir.join(META))?
            .ok_or_else(|| CaptureError::NotFound(id.to_owned()))
    }

    /// Read at most `max_bytes` of `stream` from byte `offset`.
    pub fn read(
        &self,
        id: &str,
        stream: Stream,
        offset: u64,
        max_bytes: u64,
    ) -> Result<RawPage, CaptureError> {
        let dir = self.dir(id)?;
        let reader_lock = match open_regular(&dir.join(READER_LOCK), true) {
            Ok(lock) => lock,
            Err(CaptureError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Err(CaptureError::NotFound(id.to_owned()));
            }
            Err(e) => return Err(e),
        };
        reader_lock
            .lock_shared()
            .map_err(io_err(&dir.join(READER_LOCK)))?;
        let meta = self.meta(id)?;
        if matches!(meta.state, CaptureState::Expired | CaptureState::Disabled) {
            return Err(CaptureError::Expired(id.to_owned()));
        }
        let path = dir.join(stream.as_str());
        let mut file = open_regular(&path, false)?;
        let end = match meta.state {
            CaptureState::Active => file.metadata().map_err(io_err(&path))?.len(),
            _ => meta.stream(stream).retained,
        };
        if offset > end {
            return Err(CaptureError::InvalidCursor {
                stream: stream.as_str(),
                cursor: offset,
                end,
            });
        }
        let len = max_bytes.min(end - offset);
        file.seek(SeekFrom::Start(offset)).map_err(io_err(&path))?;
        let mut data = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        file.take(len)
            .read_to_end(&mut data)
            .map_err(io_err(&path))?;
        Ok(RawPage {
            meta,
            stream,
            offset,
            data,
            end,
        })
    }
}

/// One rendered retrieval page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPage {
    /// The model-facing text; its JSON length is at most the page budget.
    pub text: String,
    /// Raw bytes of the stream this page covers.
    pub consumed: u64,
    /// Where the next page starts, when more retained bytes follow.
    pub next_cursor: Option<u64>,
}

/// Render a raw page as model-facing text whose complete JSON-serialized
/// length is at most `page_bytes`. Valid UTF-8 is shown as text, cut on a
/// character boundary; bytes that are not UTF-8 are shown as base64 with
/// `encoding="base64"` rather than as raw control bytes.
pub fn render_page(page: &RawPage, page_bytes: u64) -> RenderedPage {
    let budget = page_bytes.saturating_sub(PAGE_METADATA_BYTES);
    let at_end = page.offset + page.data.len() as u64 == page.end;
    let (text, invalid) = utf8_prefix(&page.data);
    let (encoding, content, consumed) = if !text.is_empty() {
        let (n, _) = json_prefix(text, budget);
        ("utf-8", text[..n].to_owned(), n as u64)
    } else if invalid || (at_end && !page.data.is_empty()) {
        // Not UTF-8 here (or a sequence the stream ends inside of).
        let raw = usize::try_from(budget / 4 * 3)
            .unwrap_or(usize::MAX)
            .min(page.data.len());
        let encoded = base64::engine::general_purpose::STANDARD.encode(&page.data[..raw]);
        ("base64", encoded, raw as u64)
    } else {
        ("utf-8", String::new(), 0)
    };

    let start = page.offset;
    let stop = start + consumed;
    let meta = &page.meta;
    let counts = meta.stream(page.stream);
    let mut header = format!(
        "<tool_output capture=\"{}\" stream=\"{}\" state=\"{}\" range=\"{start}-{stop}\" \
         retained=\"0-{}\" observed=\"{}\" encoding=\"{encoding}\"",
        meta.id,
        page.stream.as_str(),
        meta.state.as_str(),
        page.end,
        counts.observed.max(page.end),
    );
    let next_cursor = (stop < page.end).then_some(stop);
    match next_cursor {
        Some(next) => header.push_str(&format!(" next_cursor=\"{next}\"")),
        None if meta.state == CaptureState::Active => header.push_str(" pending=\"true\""),
        None => header.push_str(" end=\"true\""),
    }
    if let Some(note) = &meta.note {
        header.push_str(&format!(" note=\"{note}\""));
    }
    header.push('>');
    let text = format!("{header}\n{content}\n</tool_output>");
    debug_assert!(json_len(&text) <= page_bytes.max(PAGE_METADATA_BYTES));
    RenderedPage {
        text,
        consumed,
        next_cursor,
    }
}
