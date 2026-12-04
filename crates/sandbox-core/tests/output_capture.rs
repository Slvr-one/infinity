//! `execute_command` retains its exact raw output in the capture store
//! without changing what the command returns.

mod common;

use infinity_tool_output::ToolPolicy;
use infinity_tool_output::capture::{CaptureReader, CaptureState, CaptureStore, Stream};
use rap_protocol::RapCallback;
use sandbox_core::server::OutputSettings;
use serde_json::json;

fn settings(store_root: &std::path::Path, command_bytes: u64) -> OutputSettings {
    let mut policy = ToolPolicy::default();
    policy.capture.command_bytes = command_bytes;
    let store = CaptureStore::open(store_root, &policy.capture).expect("open capture store");
    OutputSettings {
        policy,
        capture: Some(store),
    }
}

/// The capture id named in a command's result.
fn capture_id(text: &str) -> &str {
    text.split("[output capture ")
        .nth(1)
        .and_then(|rest| rest.split(':').next())
        .unwrap_or_else(|| panic!("no capture reference in {text}"))
}

fn read_all(reader: &CaptureReader, id: &str, stream: Stream) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let page = reader
            .read(id, stream, out.len() as u64, 65536)
            .expect("read capture");
        if page.data.is_empty() {
            return out;
        }
        out.extend_from_slice(&page.data);
    }
}

#[tokio::test]
async fn commands_retain_exact_raw_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store_root = dir.path().join("outputs");
    let work = dir.path().join("work");
    std::fs::create_dir(&work).expect("work dir");
    let mut server = common::start(&work, settings(&store_root, 1 << 20)).await;

    let command = "head -c 200000 /dev/zero | tr '\\0' 'x'; printf 'warn\\n' >&2; exit 3";
    let result = server
        .call("execute_command", json!({ "command": command }))
        .await;
    let text = result.text.expect("text result");

    // The command's own result is unchanged: output, stderr, exit code.
    assert!(text.starts_with(&"x".repeat(1000)), "{}", &text[..100]);
    assert!(
        text.contains("\n[stderr]\nwarn\n"),
        "{}",
        &text[text.len() - 300..]
    );
    assert!(text.contains("[exit code: 3]"));
    let reference = text.lines().last().expect("reference line");
    assert!(
        reference.contains(": complete; stdout 200000/200000 bytes, stderr 5/5 bytes retained"),
        "{reference}"
    );

    let id = capture_id(&text);
    let reader = CaptureReader::new(&store_root);
    assert_eq!(read_all(&reader, id, Stream::Stdout), vec![b'x'; 200_000]);
    assert_eq!(read_all(&reader, id, Stream::Stderr), b"warn\n");
    let meta = reader.meta(id).expect("meta");
    assert_eq!(meta.state, CaptureState::Complete);
    assert_eq!(meta.owner.thread_stack, [common::GROUP]);
    assert_eq!(meta.owner.invocation, result.id.as_str());
}

#[tokio::test]
async fn retention_stops_at_the_command_limit_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store_root = dir.path().join("outputs");
    let work = dir.path().join("work");
    std::fs::create_dir(&work).expect("work dir");
    let mut server = common::start(&work, settings(&store_root, 1000)).await;

    let text = server
        .text(
            "execute_command",
            json!({ "command": "seq 1 2000; seq 1 100 >&2" }),
        )
        .await;
    let expected: String = (1..=2000).map(|i| format!("{i}\n")).collect();
    // The model-facing output is not cut by retention.
    assert!(text.starts_with(&expected), "output changed");
    let reference = text.lines().last().expect("reference line");
    assert!(reference.contains(": partial;"), "{reference}");

    let id = capture_id(&text);
    let reader = CaptureReader::new(&store_root);
    let stdout = read_all(&reader, id, Stream::Stdout);
    let stderr = read_all(&reader, id, Stream::Stderr);
    assert_eq!(stdout.len() + stderr.len(), 1000);
    assert!(
        expected.as_bytes().starts_with(&stdout),
        "retained bytes are an exact prefix"
    );
    let meta = reader.meta(id).expect("meta");
    assert_eq!(meta.stdout.observed, expected.len() as u64);
    assert_eq!(meta.state, CaptureState::Partial);
}

#[tokio::test]
async fn long_running_commands_name_their_capture_in_the_final_event() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store_root = dir.path().join("outputs");
    let work = dir.path().join("work");
    std::fs::create_dir(&work).expect("work dir");
    let mut server = common::start(&work, settings(&store_root, 1 << 20)).await;

    let result = server
        .call(
            "execute_command",
            json!({ "command": "echo started; sleep 6; echo finished" }),
        )
        .await;
    assert!(
        result
            .text
            .as_deref()
            .is_some_and(|t| t.starts_with("Command is still running")),
        "{result:?}"
    );
    let final_text = loop {
        let callback =
            tokio::time::timeout(std::time::Duration::from_secs(30), server.callbacks.recv())
                .await
                .expect("final event within 30s")
                .expect("callback channel open");
        if let RapCallback::SubscriptionEvent(event) = callback
            && event.r#final == Some(true)
        {
            break event.text;
        }
    };
    assert!(final_text.contains("[exit code: 0]"), "{final_text}");
    let id = capture_id(&final_text);
    assert_eq!(
        read_all(&CaptureReader::new(&store_root), id, Stream::Stdout),
        b"started\nfinished\n"
    );
}

#[tokio::test]
async fn without_a_store_results_carry_no_capture_reference() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut server = common::start(dir.path(), OutputSettings::default()).await;
    let text = server
        .text("execute_command", json!({ "command": "echo hi" }))
        .await;
    assert_eq!(text, "hi\n\n[exit code: 0]");
}
