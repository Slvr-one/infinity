//! `read_tool_output`: page through raw command output retained by the
//! capture store, without rerunning the command.

use async_trait::async_trait;
use infinity_provider_protocol::message::{Text, ToolResult, ToolResultContent};
use infinity_tool_output::PAGE_METADATA_BYTES;
use infinity_tool_output::capture::{CaptureError, CaptureReader, Stream, render_page};

use super::{Tool, ToolContext};
use crate::traits::InputSender;

/// Built-in synchronous tool that reads one page of a retained capture.
///
/// A capture is readable from the thread that produced it and from that
/// thread's ancestors in the same root session, never from a sibling or
/// another session. Ownership comes from the invocation the runtime sent the
/// tool server, recorded with the capture, and the caller's stack comes from
/// the runtime, never from the model's arguments.
pub struct ReadToolOutputTool {
    pub reader: CaptureReader,
    /// The session's `capture.page_bytes`: the largest serialized page.
    pub page_bytes: u64,
}

impl ReadToolOutputTool {
    /// Render the page `args` asks for, or a bounded error, as seen from
    /// `caller_stack` (root first, caller last).
    pub fn page(&self, args: &serde_json::Value, caller_stack: &[String]) -> String {
        match self.try_page(args, caller_stack) {
            Ok(text) => text,
            Err(e) => format!("Error: {e}"),
        }
    }

    fn try_page(
        &self,
        args: &serde_json::Value,
        caller_stack: &[String],
    ) -> Result<String, String> {
        let id = args
            .get("capture_id")
            .and_then(|v| v.as_str())
            .ok_or("capture_id is required")?;
        let stream = match args.get("stream") {
            None | Some(serde_json::Value::Null) => Stream::Stdout,
            Some(v) => v
                .as_str()
                .and_then(Stream::parse)
                .ok_or("stream must be \"stdout\" or \"stderr\"")?,
        };
        let cursor = match args.get("cursor") {
            None | Some(serde_json::Value::Null) => 0,
            Some(v) => v
                .as_u64()
                .ok_or("cursor must be a non-negative integer byte offset")?,
        };
        let requested = match args.get("limit_bytes") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or("limit_bytes must be a positive integer")?),
        };
        let limit = infinity_tool_output::requested_limit(requested, self.page_bytes)?.value;
        if limit <= PAGE_METADATA_BYTES {
            return Err(format!(
                "limit_bytes must be larger than {PAGE_METADATA_BYTES}, the bytes each page \
                 reserves for its header"
            ));
        }

        let not_readable = || format!("no capture {id} is readable from this thread");
        let meta = self.reader.meta(id).map_err(|e| match e {
            CaptureError::InvalidId(_) => format!("{id:?} is not a capture id"),
            CaptureError::NotFound(_) => not_readable(),
            other => other.to_string(),
        })?;
        if !meta.owner.readable_by(caller_stack) {
            return Err(not_readable());
        }
        let raw = self
            .reader
            .read(id, stream, cursor, limit)
            .map_err(|e| match e {
                CaptureError::Expired(_) => {
                    format!("capture {id} has expired; its raw output is no longer retained")
                }
                CaptureError::NotFound(_) => not_readable(),
                other => other.to_string(),
            })?;
        Ok(render_page(&raw, limit).text)
    }
}

#[async_trait]
impl<M: InputSender + 'static> Tool<M> for ReadToolOutputTool {
    fn name(&self) -> &str {
        "read_tool_output"
    }

    fn description(&self) -> &str {
        "Read raw output that a command produced, from the capture named in its result (\"[output capture <id>: ...]\"). Returns one page of one stream starting at a byte cursor, with the next cursor while more retained bytes follow. A partial capture holds only a prefix of the output. This never reruns the command."
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "capture_id": {
                    "type": "string",
                    "description": "The capture id from the command's result"
                },
                "stream": {
                    "type": "string",
                    "enum": ["stdout", "stderr"],
                    "description": "Which stream to read (default stdout)"
                },
                "cursor": {
                    "type": "integer",
                    "description": "Byte offset to start at: 0, or the next_cursor of the previous page"
                },
                "limit_bytes": {
                    "type": "integer",
                    "description": "Largest page to return, in bytes (optional; capped by policy)"
                }
            },
            "required": ["capture_id"]
        })
    }

    fn display_script(&self) -> Option<&str> {
        Some(r#""Read output " + args.capture_id"#)
    }

    async fn execute(
        &self,
        _args: serde_json::Value,
        _id: rap_protocol::ToolCallId,
        _call_id: Option<rap_protocol::ProviderCallId>,
        _context: &ToolContext<M>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Synchronous-only tool; execute is a no-op.
        Ok(())
    }

    fn supports_sync(&self) -> bool {
        true
    }

    async fn execute_synchronous(
        &self,
        args: &serde_json::Value,
        id: &rap_protocol::ToolCallId<str>,
        call_id: Option<&rap_protocol::ProviderCallId<str>>,
        context: &ToolContext<M>,
    ) -> Option<ToolResult> {
        let caller_stack: Vec<String> = context
            .thread_stack
            .iter()
            .map(ToString::to_string)
            .collect();
        Some(ToolResult {
            id: id.as_str().to_owned(),
            call_id: call_id.map(|c| c.as_str().to_owned()),
            content: vec![ToolResultContent::Text(Text {
                text: self.page(args, &caller_stack),
            })],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use infinity_tool_output::CapturePolicy;
    use infinity_tool_output::bytes::json_len;
    use infinity_tool_output::capture::{CaptureOwner, CaptureStore};

    fn policy() -> CapturePolicy {
        CapturePolicy {
            enabled: true,
            command_bytes: 1 << 20,
            host_bytes: 1 << 24,
            retention_seconds: 3600,
            page_bytes: 4096,
        }
    }

    fn stack(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| (*s).to_owned()).collect()
    }

    fn capture(root: &std::path::Path, owner_stack: &[&str], stdout: &[u8]) -> String {
        let store = CaptureStore::open(root, &policy()).expect("open store");
        let mut writer = store.begin(
            CaptureOwner {
                thread_stack: stack(owner_stack),
                invocation: "call-1".to_owned(),
            },
            &policy(),
        );
        writer.write(Stream::Stdout, stdout);
        writer.finish().id.expect("capture id")
    }

    #[test]
    fn read_tool_output_pages_follow_cursors_within_the_policy() {
        let root = tempfile_dir();
        let data: String = (0..2000).map(|i| format!("row {i} \"q\"\n")).collect();
        let id = capture(&root, &["root", "child"], data.as_bytes());
        let tool = ReadToolOutputTool {
            reader: CaptureReader::new(&root),
            page_bytes: 4096,
        };

        let mut cursor = 0;
        let mut pages = 0;
        loop {
            let text = tool.page(
                &serde_json::json!({ "capture_id": id, "cursor": cursor }),
                &stack(&["root"]),
            );
            assert!(json_len(&text) <= 4096, "{text}");
            pages += 1;
            let Some(next) = text
                .split("next_cursor=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
            else {
                assert!(text.contains("end=\"true\""), "{text}");
                break;
            };
            cursor = next.parse().expect("cursor");
        }
        assert!(pages > 1);

        // A larger request than the policy allows is capped, not honoured.
        let text = tool.page(
            &serde_json::json!({ "capture_id": id, "limit_bytes": 1_000_000 }),
            &stack(&["root", "child"]),
        );
        assert!(json_len(&text) <= 4096);
        std::fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn read_tool_output_refuses_siblings_other_sessions_and_bad_arguments() {
        let root = tempfile_dir();
        let id = capture(&root, &["root", "child"], b"secret");
        let tool = ReadToolOutputTool {
            reader: CaptureReader::new(&root),
            page_bytes: 4096,
        };
        let not_readable = format!("Error: no capture {id} is readable from this thread");
        let args = serde_json::json!({ "capture_id": id });
        assert_eq!(tool.page(&args, &stack(&["root", "sibling"])), not_readable);
        assert_eq!(tool.page(&args, &stack(&["other", "child"])), not_readable);
        assert_eq!(
            tool.page(
                &serde_json::json!({ "capture_id": "0123456789abcdef0123456789abcdef" }),
                &stack(&["root"])
            ),
            "Error: no capture 0123456789abcdef0123456789abcdef is readable from this thread"
        );
        assert!(
            tool.page(
                &serde_json::json!({ "capture_id": "../x" }),
                &stack(&["root"])
            )
            .starts_with("Error: \"../x\" is not a capture id")
        );
        assert!(
            tool.page(
                &serde_json::json!({ "capture_id": id, "limit_bytes": 0 }),
                &stack(&["root"])
            )
            .starts_with("Error: requested limit must be at least 1")
        );
        assert!(
            tool.page(
                &serde_json::json!({ "capture_id": id, "cursor": 99 }),
                &stack(&["root"])
            )
            .starts_with("Error: cursor 99 is past the retained end 6")
        );
        assert!(
            tool.page(&args, &stack(&["root", "child"]))
                .contains("\nsecret\n")
        );
        std::fs::remove_dir_all(&root).expect("cleanup");
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("read-tool-output-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }
}
