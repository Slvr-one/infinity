//! `read_file` reads a bounded slice per call, honours every range argument
//! and refuses images it cannot return whole.

mod common;

use infinity_tool_output::ToolPolicy;
use infinity_tool_output::bytes::json_len;
use rap_protocol::RapToolResultContent;
use sandbox_core::server::OutputSettings;
use serde_json::json;

const RESULT_BYTES: u64 = 8192;

fn settings(read_bytes: u64, image_bytes: u64) -> OutputSettings {
    let mut policy = ToolPolicy::default();
    policy.output.result_bytes = RESULT_BYTES;
    policy.output.delivery_bytes = 4096;
    policy.read_file.read_bytes = read_bytes;
    policy.read_file.image_bytes = image_bytes;
    OutputSettings {
        policy,
        capture: None,
    }
}

fn numbered(lines: usize) -> String {
    (1..=lines).map(|i| format!("line {i}\n")).collect()
}

fn attr<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let head = text.split_once('>')?.0;
    head.split(&format!(" {name}=\""))
        .nth(1)
        .and_then(|rest| rest.split('"').next())
}

/// The lines (without their number prefix) of a response.
fn body_lines(text: &str) -> Vec<String> {
    let body = text
        .split_once(">\n")
        .and_then(|(_, rest)| rest.split_once("</file>"))
        .expect("file body")
        .0;
    body.lines()
        .map(|l| {
            l.trim_start()
                .split_once("  ")
                .expect("numbered line")
                .1
                .to_owned()
        })
        .collect()
}

#[tokio::test]
async fn offset_and_limit_are_honoured() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("f.txt"), numbered(100)).expect("write");
    let mut server = common::start(dir.path(), settings(65536, 1 << 20)).await;

    // At ade70fe these names were silently ignored and the whole file came
    // back.
    let text = server
        .text(
            "read_file",
            json!({ "path": "f.txt", "offset": 10, "limit": 5 }),
        )
        .await;
    assert_eq!(attr(&text, "lines"), Some("10-14"), "{text}");
    assert_eq!(
        body_lines(&text),
        ["line 10", "line 11", "line 12", "line 13", "line 14"]
    );
    assert_eq!(attr(&text, "more"), Some("true"));
    assert_eq!(attr(&text, "next_start_line"), Some("15"));

    let text = server
        .text(
            "read_file",
            json!({ "path": "f.txt", "start_line": 99, "end_line": 100 }),
        )
        .await;
    assert_eq!(body_lines(&text), ["line 99", "line 100"]);
    assert_eq!(attr(&text, "more"), Some("false"), "{text}");

    // offset alone starts there and reads on within the budget.
    let text = server
        .text("read_file", json!({ "path": "f.txt", "offset": 98 }))
        .await;
    assert_eq!(body_lines(&text), ["line 98", "line 99", "line 100"]);
}

#[tokio::test]
async fn conflicting_or_unknown_range_arguments_are_errors() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("f.txt"), numbered(10)).expect("write");
    let mut server = common::start(dir.path(), settings(65536, 1 << 20)).await;

    for (args, expected) in [
        (
            json!({ "path": "f.txt", "start_line": 3, "offset": 4 }),
            "aliases",
        ),
        (
            json!({ "path": "f.txt", "end_line": 3, "limit": 4 }),
            "not both",
        ),
        (json!({ "path": "f.txt", "limit": 0 }), "at least 1"),
        (
            json!({ "path": "f.txt", "start_line": 5, "end_line": 4 }),
            "before the start line",
        ),
        (
            json!({ "path": "f.txt", "lines": 4 }),
            "unknown field `lines`",
        ),
    ] {
        let text = server.text("read_file", args.clone()).await;
        assert!(
            text.starts_with("Error: invalid arguments") && text.contains(expected),
            "{args}: {text}"
        );
    }
    // The same line given under both names is not a conflict.
    let text = server
        .text(
            "read_file",
            json!({ "path": "f.txt", "start_line": 3, "offset": 3, "limit": 1 }),
        )
        .await;
    assert_eq!(body_lines(&text), ["line 3"]);

    let text = server
        .text("read_file", json!({ "path": "f.txt", "start_line": 20 }))
        .await;
    assert_eq!(text, "File has 10 lines, but start_line is 20");
}

#[tokio::test]
async fn large_files_are_read_in_bounded_slices() {
    let dir = tempfile::tempdir().expect("tempdir");
    let content = numbered(5000);
    std::fs::write(dir.path().join("big.txt"), &content).expect("write");
    let mut server = common::start(dir.path(), settings(65536, 1 << 20)).await;

    let mut start = 1;
    let mut lines = Vec::new();
    let mut calls = 0;
    loop {
        let text = server
            .text(
                "read_file",
                json!({ "path": "big.txt", "start_line": start }),
            )
            .await;
        assert!(json_len(&text) <= RESULT_BYTES, "{} bytes", json_len(&text));
        calls += 1;
        lines.extend(body_lines(&text));
        match attr(&text, "next_start_line") {
            Some(next) => {
                assert!(text.contains(&format!("call read_file with start_line={next}")));
                start = next.parse().expect("next start line");
            }
            None => {
                assert_eq!(attr(&text, "more"), Some("false"));
                break;
            }
        }
    }
    assert!(calls > 1);
    assert_eq!(lines.join("\n") + "\n", content);
}

#[tokio::test]
async fn reads_stop_at_the_disk_budget_without_touching_the_rest() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Valid text, then bytes that are not UTF-8. A whole-file read would
    // fail on them; a bounded read never reaches them.
    let mut content = numbered(500).into_bytes();
    content.extend(std::iter::repeat_n(0xFFu8, 1 << 20));
    std::fs::write(dir.path().join("mixed.bin"), &content).expect("write");
    let mut server = common::start(dir.path(), settings(1000, 1 << 20)).await;

    let text = server
        .text("read_file", json!({ "path": "mixed.bin" }))
        .await;
    assert!(!text.starts_with("Error"), "{text}");
    let lines = body_lines(&text);
    assert!(
        !lines.is_empty() && lines.len() < 500,
        "{} lines",
        lines.len()
    );
    let read: usize = lines.iter().map(|l| l.len() + 1).sum();
    assert!(read <= 1000, "read {read} bytes from disk");
    assert_eq!(attr(&text, "more"), Some("true"));

    // Reaching the invalid bytes is an explicit error, not a silent cut.
    let text = server
        .text(
            "read_file",
            json!({ "path": "mixed.bin", "start_line": 501 }),
        )
        .await;
    assert_eq!(text, "Error: file is not valid UTF-8 at line 501");
}

#[tokio::test]
async fn long_lines_and_escaping_stay_within_the_result() {
    let dir = tempfile::tempdir().expect("tempdir");
    let long = "é".repeat(20_000);
    std::fs::write(dir.path().join("long.txt"), format!("{long}\nnext\n")).expect("write");
    let quotes = format!("{}\n", "\"\\".repeat(100)).repeat(100);
    std::fs::write(dir.path().join("quotes.txt"), &quotes).expect("write");
    let mut server = common::start(dir.path(), settings(65536, 1 << 20)).await;

    let text = server
        .text("read_file", json!({ "path": "long.txt" }))
        .await;
    assert!(json_len(&text) <= RESULT_BYTES);
    assert_eq!(attr(&text, "truncated_line"), Some("1"), "{text}");
    assert_eq!(attr(&text, "next_start_line"), Some("2"));
    assert!(text.contains("only its first"));
    let shown = &body_lines(&text)[0];
    assert!(!shown.is_empty() && shown.chars().all(|c| c == 'é'));

    let text = server
        .text("read_file", json!({ "path": "quotes.txt" }))
        .await;
    assert!(
        json_len(&text) <= RESULT_BYTES,
        "{} JSON bytes",
        json_len(&text)
    );
    assert_eq!(attr(&text, "more"), Some("true"));
}

fn png(len: usize) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.resize(len, 7);
    bytes
}

#[tokio::test]
async fn images_are_attached_whole_or_refused_whole() {
    use base64::Engine as _;

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("small.png"), png(1500)).expect("write");
    std::fs::write(dir.path().join("big.png"), png(3000)).expect("write");
    let mut server = common::start(dir.path(), settings(65536, 2000)).await;

    let result = server
        .call("read_file", json!({ "path": "small.png" }))
        .await;
    let content = result.content.expect("structured content");
    let data = content
        .iter()
        .find_map(|c| match c {
            RapToolResultContent::Image { data, .. } => Some(data.clone()),
            RapToolResultContent::Text { .. } => None,
        })
        .expect("image attached");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .expect("base64"),
        png(1500)
    );

    let text = server.text("read_file", json!({ "path": "big.png" })).await;
    assert_eq!(
        text,
        "Image file \"big.png\" (image/png, 3000 bytes) was not read: it is larger than \
         read_file.image_bytes (2000 bytes)."
    );

    // Within the image limit but too large for one result once encoded.
    let mut server = common::start(dir.path(), settings(65536, 1 << 20)).await;
    std::fs::write(dir.path().join("wide.png"), png(7000)).expect("write");
    let text = server
        .text("read_file", json!({ "path": "wide.png" }))
        .await;
    assert!(
        text.contains("its base64 form (9336 bytes) does not fit output.result_bytes (8192 bytes)"),
        "{text}"
    );
}
