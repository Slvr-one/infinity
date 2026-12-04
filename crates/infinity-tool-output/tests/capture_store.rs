use std::path::Path;

use infinity_tool_output::CapturePolicy;
use infinity_tool_output::bytes::json_len;
use infinity_tool_output::capture::{
    CAPTURE_METADATA_BYTES, CaptureError, CaptureMeta, CaptureOwner, CaptureReader, CaptureState,
    CaptureStore, Stream, StreamCounts, render_page,
};

fn policy(command_bytes: u64, host_bytes: u64) -> CapturePolicy {
    CapturePolicy {
        enabled: true,
        command_bytes,
        host_bytes,
        retention_seconds: 3600,
        page_bytes: 16384,
    }
}

fn owner(stack: &[&str], invocation: &str) -> CaptureOwner {
    CaptureOwner {
        thread_stack: stack.iter().map(|s| (*s).to_owned()).collect(),
        invocation: invocation.to_owned(),
    }
}

fn read_all(reader: &CaptureReader, id: &str, stream: Stream, page: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cursor = 0;
    loop {
        let raw = reader.read(id, stream, cursor, page).expect("read page");
        if raw.data.is_empty() {
            break;
        }
        cursor += raw.data.len() as u64;
        out.extend_from_slice(&raw.data);
    }
    out
}

#[test]
fn pages_reconstruct_both_streams_exactly() {
    let root = tempfile::tempdir().expect("tempdir");
    let store = CaptureStore::open(root.path(), &policy(1 << 20, 1 << 24)).expect("open");
    let mut writer = store.begin(owner(&["root"], "call-1"), &policy(1 << 20, 1 << 24));
    let id = writer.id().expect("retention started").to_owned();

    let stdout: Vec<u8> = (0..5000u32)
        .flat_map(|i| format!("line {i} \"quoted\" ✓ 🦀\n").into_bytes())
        .collect();
    let stderr = b"warning: one\nwarning: two\n".to_vec();
    for (i, chunk) in stdout.chunks(777).enumerate() {
        writer.write(Stream::Stdout, chunk);
        if i == 3 {
            writer.write(Stream::Stderr, &stderr);
        }
    }
    let summary = writer.finish();
    assert_eq!(summary.state, CaptureState::Complete);
    assert_eq!(
        summary.stdout,
        StreamCounts {
            observed: stdout.len() as u64,
            retained: stdout.len() as u64
        }
    );
    assert!(summary.reference().contains(&id));

    let reader = store.reader();
    assert_eq!(read_all(&reader, &id, Stream::Stdout, 1000), stdout);
    assert_eq!(read_all(&reader, &id, Stream::Stderr, 7), stderr);

    // Rendered pages stay within the page budget (JSON escaping included)
    // and, followed by their cursors, reproduce the stream.
    let page_bytes = 2048;
    let mut cursor = 0;
    let mut text = String::new();
    loop {
        let raw = reader
            .read(&id, Stream::Stdout, cursor, page_bytes)
            .expect("read");
        let page = render_page(&raw, page_bytes);
        assert!(json_len(&page.text) <= page_bytes, "{}", page.text);
        let body = page
            .text
            .split_once('\n')
            .and_then(|(_, rest)| rest.rsplit_once("\n</tool_output>"))
            .expect("page body")
            .0;
        text.push_str(body);
        match page.next_cursor {
            Some(next) => cursor = next,
            None => {
                assert!(page.text.contains("end=\"true\""), "{}", page.text);
                break;
            }
        }
    }
    assert_eq!(text.as_bytes(), stdout);
}

#[test]
fn command_limit_covers_both_streams() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(1000, 1 << 24);
    let store = CaptureStore::open(root.path(), &policy).expect("open");
    let mut writer = store.begin(owner(&["root"], "call-1"), &policy);
    writer.write(Stream::Stdout, &[b'o'; 800]);
    writer.write(Stream::Stderr, &[b'e'; 800]);
    writer.write(Stream::Stdout, &[b'o'; 10]);
    let summary = writer.finish();
    assert_eq!(summary.state, CaptureState::Partial);
    assert_eq!(summary.stdout.observed, 810);
    assert_eq!(summary.stderr.observed, 800);
    assert_eq!(summary.stdout.retained + summary.stderr.retained, 1000);
    assert!(
        summary.reference().contains("partial"),
        "{}",
        summary.reference()
    );
    // Once the limit stops retention it stays stopped: stdout keeps its
    // exact prefix rather than gaining bytes from after the gap.
    assert_eq!(summary.stdout.retained, 800);
}

#[test]
fn concurrent_writers_share_the_host_quota() {
    let root = tempfile::tempdir().expect("tempdir");
    let data_room = 300_000;
    let policy = policy(1 << 20, 2 * CAPTURE_METADATA_BYTES + data_room);
    let store = CaptureStore::open(root.path(), &policy).expect("open");

    // Both writers stay active until both are done writing, so neither can
    // make room by evicting the other's completed capture.
    let barrier = std::sync::Barrier::new(2);
    let summaries: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|n| {
                let store = store.clone();
                let policy = policy.clone();
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut writer = store.begin(owner(&["root"], &format!("call-{n}")), &policy);
                    for _ in 0..64 {
                        writer.write(Stream::Stdout, &[b'x'; 4096]);
                    }
                    barrier.wait();
                    writer.finish()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("writer thread"))
            .collect()
    });

    let retained: u64 = summaries.iter().map(|s| s.stdout.retained).sum();
    assert!(retained <= data_room, "retained {retained}");
    assert!(
        summaries.iter().any(|s| s.state == CaptureState::Partial
            && s.note.as_deref().is_some_and(|n| n.contains("host quota"))),
        "{summaries:?}"
    );
    assert!(store.usage().expect("usage") <= policy.host_bytes);
    // Every retained prefix reads back whole.
    for summary in &summaries {
        let id = summary.id.as_deref().expect("retention started");
        let data = read_all(&store.reader(), id, Stream::Stdout, 65536);
        assert_eq!(data.len() as u64, summary.stdout.retained);
    }
}

#[test]
fn quota_pressure_evicts_the_oldest_completed_capture() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(100_000, 2 * CAPTURE_METADATA_BYTES + 150_000);
    let store = CaptureStore::open(root.path(), &policy).expect("open");

    let mut first = store.begin(owner(&["root"], "call-1"), &policy);
    first.write(Stream::Stdout, &[b'a'; 100_000]);
    let first = first.finish();
    assert_eq!(first.state, CaptureState::Complete);

    let mut second = store.begin(owner(&["root"], "call-2"), &policy);
    second.write(Stream::Stdout, &[b'b'; 100_000]);
    let second = second.finish();
    assert_eq!(second.state, CaptureState::Complete, "{second:?}");

    let first_id = first.id.as_deref().expect("first id");
    match store.reader().read(first_id, Stream::Stdout, 0, 10) {
        Err(CaptureError::Expired(_)) => {}
        other => panic!("expected the first capture to be evicted, got {other:?}"),
    }
    assert!(store.usage().expect("usage") <= policy.host_bytes);
}

#[test]
fn a_page_read_in_progress_blocks_eviction() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(100_000, 2 * CAPTURE_METADATA_BYTES + 150_000);
    let store = CaptureStore::open(root.path(), &policy).expect("open");
    let mut first = store.begin(owner(&["root"], "call-1"), &policy);
    first.write(Stream::Stdout, &[b'a'; 100_000]);
    let first_id = first.finish().id.expect("first id");

    // Hold the first capture's reader lock as a page read would.
    let lock =
        std::fs::File::open(root.path().join(&first_id).join("reader.lock")).expect("reader lock");
    lock.lock_shared().expect("shared lock");
    let mut second = store.begin(owner(&["root"], "call-2"), &policy);
    second.write(Stream::Stdout, &[b'b'; 100_000]);
    let second = second.finish();
    drop(lock);

    assert_eq!(second.state, CaptureState::Partial, "{second:?}");
    assert_eq!(
        store
            .reader()
            .read(&first_id, Stream::Stdout, 0, 10)
            .expect("first capture is still readable")
            .data,
        b"aaaaaaaaaa"
    );
}

#[test]
fn reconciliation_recovers_interrupted_writers() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(1 << 20, 1 << 24);
    let store = CaptureStore::open(root.path(), &policy).expect("open");

    // A writer process that died mid-command leaves `active` metadata, a
    // reservation, part of its data and no live writer lock.
    let id = "0123456789abcdef0123456789abcdef";
    let dir = root.path().join(id);
    std::fs::create_dir(&dir).expect("capture dir");
    std::fs::write(dir.join("stdout"), b"partial output").expect("stdout");
    std::fs::write(dir.join("stderr"), b"").expect("stderr");
    std::fs::write(dir.join("writer.lock"), b"").expect("writer lock");
    std::fs::write(dir.join("reader.lock"), b"").expect("reader lock");
    std::fs::write(dir.join(".tmp-1-1"), b"{").expect("leftover temporary file");
    let meta = CaptureMeta {
        id: id.to_owned(),
        owner: owner(&["root"], "call-1"),
        state: CaptureState::Active,
        created_at: 1,
        completed_at: None,
        limit: 1 << 20,
        reserved: 262_144,
        stdout: StreamCounts::default(),
        stderr: StreamCounts::default(),
        note: None,
    };
    std::fs::write(
        dir.join("meta.json"),
        serde_json::to_vec(&meta).expect("serialize meta"),
    )
    .expect("meta");
    // A directory that never got metadata.
    std::fs::create_dir(root.path().join("fedcba9876543210fedcba9876543210")).expect("orphan");

    let report = store.reconcile_at(100).expect("reconcile");
    assert_eq!((report.interrupted, report.removed), (1, 1));
    assert!(!dir.join(".tmp-1-1").exists());

    let meta = store.reader().meta(id).expect("meta");
    assert_eq!(meta.state, CaptureState::Partial);
    assert_eq!(meta.stdout.retained, 14);
    assert_eq!(meta.reserved, 14, "the reservation is released");
    assert_eq!(
        store
            .reader()
            .read(id, Stream::Stdout, 0, 100)
            .expect("read")
            .data,
        b"partial output"
    );
}

#[test]
fn retention_expires_then_removes_captures() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(1 << 20, 1 << 24);
    let store = CaptureStore::open(root.path(), &policy).expect("open");
    let mut writer = store.begin(owner(&["root"], "call-1"), &policy);
    writer.write(Stream::Stdout, b"hello");
    let id = writer.finish().id.expect("id");
    let completed = store
        .reader()
        .meta(&id)
        .expect("meta")
        .completed_at
        .expect("completed");

    let report = store
        .reconcile_at(completed + policy.retention_seconds - 1)
        .expect("reconcile");
    assert_eq!(report.expired, 0);

    let report = store
        .reconcile_at(completed + policy.retention_seconds)
        .expect("reconcile");
    assert_eq!(report.expired, 1);
    assert!(matches!(
        store.reader().read(&id, Stream::Stdout, 0, 5),
        Err(CaptureError::Expired(_))
    ));

    let report = store
        .reconcile_at(completed + 2 * policy.retention_seconds)
        .expect("reconcile");
    assert_eq!(report.removed, 1);
    assert!(matches!(
        store.reader().read(&id, Stream::Stdout, 0, 5),
        Err(CaptureError::NotFound(_))
    ));
}

#[test]
fn invalid_absent_and_out_of_range_locators_are_errors() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(1 << 20, 1 << 24);
    let store = CaptureStore::open(root.path(), &policy).expect("open");
    let reader = store.reader();
    for id in [
        "../store.json",
        "",
        "0123456789ABCDEF0123456789ABCDEF",
        "abc",
    ] {
        assert!(
            matches!(
                reader.read(id, Stream::Stdout, 0, 1),
                Err(CaptureError::InvalidId(_))
            ),
            "{id:?}"
        );
    }
    assert!(matches!(
        reader.read("0123456789abcdef0123456789abcdef", Stream::Stdout, 0, 1),
        Err(CaptureError::NotFound(_))
    ));

    let mut writer = store.begin(owner(&["root"], "call-1"), &policy);
    writer.write(Stream::Stdout, b"12345");
    let id = writer.finish().id.expect("id");
    assert!(matches!(
        reader.read(&id, Stream::Stdout, 6, 1),
        Err(CaptureError::InvalidCursor { end: 5, .. })
    ));
    assert!(
        reader
            .read(&id, Stream::Stdout, 5, 1)
            .expect("cursor at the end")
            .data
            .is_empty()
    );
}

#[test]
fn only_the_owner_thread_and_its_ancestors_may_read() {
    let capture = owner(&["root", "child", "grandchild"], "call-1");
    assert!(capture.readable_by(&[
        "root".to_owned(),
        "child".to_owned(),
        "grandchild".to_owned()
    ]));
    assert!(capture.readable_by(&["root".to_owned(), "child".to_owned()]));
    assert!(capture.readable_by(&["root".to_owned()]));
    assert!(!capture.readable_by(&["root".to_owned(), "sibling".to_owned()]));
    assert!(!capture.readable_by(&["other-root".to_owned(), "child".to_owned()]));
    assert!(!capture.readable_by(&[]));
}

#[test]
fn host_settings_change_only_without_active_writers() {
    let root = tempfile::tempdir().expect("tempdir");
    let first = policy(1 << 20, 1 << 24);
    let store = CaptureStore::open(root.path(), &first).expect("open");
    let writer = store.begin(owner(&["root"], "call-1"), &first);

    let second = policy(1 << 20, 1 << 25);
    let err = CaptureStore::open(root.path(), &second).expect_err("active writer");
    assert!(matches!(err, CaptureError::Incompatible { .. }), "{err}");
    // The same settings are always accepted.
    CaptureStore::open(root.path(), &first).expect("same settings");

    writer.finish();
    let store = CaptureStore::open(root.path(), &second).expect("no active writers");
    assert_eq!(store.settings().host_bytes, 1 << 25);
}

#[test]
fn disabled_retention_counts_output_without_claiming_a_capture() {
    let root = tempfile::tempdir().expect("tempdir");
    let mut disabled = policy(1 << 20, 1 << 24);
    disabled.enabled = false;
    let store = CaptureStore::open(root.path(), &disabled).expect("open");
    let mut writer = store.begin(owner(&["root"], "call-1"), &disabled);
    writer.write(Stream::Stdout, b"output");
    let summary = writer.finish();
    assert_eq!(summary.id, None);
    assert_eq!(summary.state, CaptureState::Disabled);
    assert_eq!(summary.stdout.observed, 6);
    assert_eq!(summary.stdout.retained, 0);
    assert_eq!(
        summary.reference(),
        "[output capture disabled: retention is disabled by policy]"
    );
}

#[test]
fn running_captures_are_pending_and_non_utf8_is_base64() {
    let root = tempfile::tempdir().expect("tempdir");
    let policy = policy(1 << 20, 1 << 24);
    let store = CaptureStore::open(root.path(), &policy).expect("open");
    let mut writer = store.begin(owner(&["root"], "call-1"), &policy);
    let id = writer.id().expect("id").to_owned();
    writer.write(Stream::Stdout, b"\xff\xfebinary\x1b[0m");

    let raw = store
        .reader()
        .read(&id, Stream::Stdout, 0, 4096)
        .expect("read");
    assert_eq!(raw.meta.state, CaptureState::Active);
    let page = render_page(&raw, 4096);
    assert!(page.text.contains("encoding=\"base64\""), "{}", page.text);
    assert!(page.text.contains("pending=\"true\""), "{}", page.text);
    assert!(page.text.contains("//5iaW5hcnkbWzBt"), "{}", page.text);
    writer.finish();
}

#[cfg(unix)]
#[test]
fn capture_files_are_private() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("tempdir");
    let store_root = root.path().join("outputs");
    let policy = policy(1 << 20, 1 << 24);
    let store = CaptureStore::open(&store_root, &policy).expect("open");
    let mut writer = store.begin(owner(&["root"], "call-1"), &policy);
    writer.write(Stream::Stdout, b"secret");
    let id = writer.finish().id.expect("id");
    let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode(&store_root), 0o700);
    assert_eq!(mode(&store_root.join(&id)), 0o700);
    assert_eq!(mode(&store_root.join(&id).join("stdout")), 0o600);
    assert_eq!(mode(&store_root.join(&id).join("meta.json")), 0o600);

    // A symlink planted in place of a data file is not followed.
    let planted = store_root.join(&id).join("stderr");
    std::fs::remove_file(&planted).expect("remove stderr");
    std::os::unix::fs::symlink("/etc/hosts", &planted).expect("plant symlink");
    assert!(store.reader().read(&id, Stream::Stderr, 0, 10).is_err());
}
