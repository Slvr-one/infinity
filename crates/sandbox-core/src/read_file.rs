//! Bounded `read_file`: reads at most `read_file.read_bytes` from disk per
//! call, from the requested line, and returns a response that fits one tool
//! result. The response states the lines it covers, whether the file goes
//! on and where the next read starts; it never claims to have read a whole
//! file it did not read.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::Path;

use base64::Engine as _;
use infinity_tool_output::bytes::{json_len, json_prefix, utf8_prefix};
use infinity_tool_output::{PAGE_METADATA_BYTES, ToolPolicy};
use rap_protocol::{DisplaySegment, RapToolResultContent};

use crate::error::SandboxError;
use crate::types::ReadFileArgs;

/// The line range a `read_file` call asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineRange {
    /// First line, 1-indexed.
    pub start: usize,
    /// Most lines to return, if the caller bounded them.
    pub max_lines: Option<usize>,
}

impl LineRange {
    /// Resolve `start_line`/`offset` and `end_line`/`limit`. Conflicting or
    /// empty ranges are errors, never silently ignored.
    pub fn from_args(args: &ReadFileArgs) -> Result<Self, SandboxError> {
        let invalid =
            |message: &str| Err(SandboxError::Other(format!("invalid arguments: {message}")));
        let start = match (args.start_line, args.offset) {
            (Some(a), Some(b)) if a.max(1) != b.max(1) => {
                return invalid("start_line and offset are aliases; give one of them");
            }
            (a, b) => a.or(b).unwrap_or(1).max(1),
        };
        let max_lines = match (args.end_line, args.limit) {
            (Some(_), Some(_)) => return invalid("give end_line or limit, not both"),
            (Some(end), None) if end < start => {
                return invalid(&format!("end_line {end} is before the start line {start}"));
            }
            (Some(end), None) => Some(end - start + 1),
            (None, Some(0)) => return invalid("limit must be at least 1"),
            (None, limit) => limit,
        };
        Ok(Self { start, max_lines })
    }
}

/// The policy limits `read_file` applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// Bytes read from disk per text read, counted from the start line.
    pub read_bytes: u64,
    /// JSON-escaped bytes of returned lines, leaving
    /// [`PAGE_METADATA_BYTES`] of the result for the header and notice.
    pub content_bytes: u64,
    /// Largest image accepted, before base64.
    pub image_bytes: u64,
    /// The whole response's ceiling.
    pub result_bytes: u64,
}

impl ReadLimits {
    /// Validation guarantees `result_bytes > PAGE_METADATA_BYTES` (every
    /// page field exceeds the reserve and fits the result).
    pub fn new(policy: &ToolPolicy) -> Self {
        let result_bytes = policy.output.result_bytes;
        Self {
            read_bytes: policy.read_file.read_bytes,
            content_bytes: policy
                .read_file
                .read_bytes
                .min(result_bytes.saturating_sub(PAGE_METADATA_BYTES)),
            image_bytes: policy.read_file.image_bytes,
            result_bytes,
        }
    }
}

/// `(text for the model, (display segments, structured content))`.
pub type ReadOutput = (
    String,
    (
        Option<Vec<DisplaySegment>>,
        Option<Vec<RapToolResultContent>>,
    ),
);

fn text_output(text: String, display: String) -> ReadOutput {
    (text, (Some(vec![DisplaySegment::Text(display)]), None))
}

/// Detect an image's MIME type from its leading magic bytes. Only formats
/// commonly accepted by multimodal models are recognized. Content-based
/// detection (rather than by file extension) means a mislabeled or
/// extension-less file is still classified correctly.
pub fn detect_image_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && bytes[0..4] == *b"RIFF" && bytes[8..12] == *b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Read `path` (shown to the model as `name`) within `limits`.
pub fn read_file_bounded(
    path: &Path,
    name: &str,
    range: LineRange,
    limits: ReadLimits,
) -> Result<ReadOutput, SandboxError> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(SandboxError::Other(format!("{name} is not a regular file")));
    }
    let mut file = File::open(path)?;
    let mut head = Vec::with_capacity(12);
    (&mut file).take(12).read_to_end(&mut head)?;
    if let Some(media_type) = detect_image_media_type(&head) {
        return read_image(file, head, name, media_type, metadata.len(), limits);
    }
    let mut reader = BufReader::new(std::io::Cursor::new(head).chain(file));

    let skipped = skip_lines(&mut reader, range.start - 1)?;
    if skipped < range.start - 1 {
        let msg = format!(
            "File has {skipped} lines, but start_line is {}",
            range.start
        );
        return Ok(text_output(msg.clone(), msg));
    }

    // The header names the file, so a long path takes its room from the
    // lines rather than from the metadata reserve.
    let content_budget = limits.content_bytes.saturating_sub(json_len(name));
    let mut body = String::new();
    let mut body_bytes = 0u64;
    let mut disk_bytes = 0u64;
    let mut line_no = range.start;
    let mut lines = 0usize;
    let mut truncated_line = None;
    let mut stopped_early = false;
    loop {
        if range.max_lines.is_some_and(|max| lines >= max) {
            stopped_early = true;
            break;
        }
        let disk_room = limits.read_bytes - disk_bytes;
        let (raw, cut) = read_line_bounded(&mut reader, disk_room)?;
        if raw.is_empty() && !cut {
            break; // end of file
        }
        let (line, invalid) = utf8_prefix(trim_line_end(&raw));
        if invalid {
            return Err(SandboxError::Other(format!(
                "file is not valid UTF-8 at line {line_no}"
            )));
        }
        let prefix = format!("{line_no:>4}  ");
        let cost = json_len(&prefix) + json_len(line) + json_len("\n");
        if cut || body_bytes + cost > content_budget {
            if lines == 0 {
                // A line longer than one read: show the prefix that fits.
                let room = content_budget.saturating_sub(json_len(&prefix) + json_len("\n"));
                let (n, _) = json_prefix(line, room);
                body.push_str(&prefix);
                body.push_str(&line[..n]);
                body.push('\n');
                truncated_line = Some((line_no, n));
                lines = 1;
                line_no += 1;
                if cut {
                    // The rest of the line is still unread; skip it.
                    skip_lines(&mut reader, 1)?;
                }
            }
            stopped_early = true;
            break;
        }
        body.push_str(&prefix);
        body.push_str(line);
        body.push('\n');
        body_bytes += cost;
        disk_bytes += raw.len() as u64;
        lines += 1;
        line_no += 1;
    }

    if lines == 0 {
        let msg = format!(
            "File has {} lines, but start_line is {}",
            range.start - 1,
            range.start
        );
        return Ok(text_output(msg.clone(), msg));
    }
    let more = stopped_early && !reader.fill_buf()?.is_empty();
    let end = line_no - 1;
    let mut header = format!(
        "<file name=\"{name}\" lines=\"{}-{end}\" more=\"{more}\"",
        range.start
    );
    if more {
        header.push_str(&format!(" next_start_line=\"{line_no}\""));
    }
    let mut notice = String::new();
    if let Some((line, shown)) = truncated_line {
        header.push_str(&format!(" truncated_line=\"{line}\""));
        notice.push_str(&format!(
            "\nLine {line} is longer than one read allows; only its first {shown} bytes are shown."
        ));
    }
    if more {
        notice.push_str(&format!(
            "\nThe file continues after line {end}; call read_file with start_line={line_no} to read on."
        ));
    }
    let text = format!("{header}>\n{body}</file>{notice}");
    Ok(text_output(text, format!("Read {lines} lines;")))
}

fn read_image(
    file: File,
    head: Vec<u8>,
    name: &str,
    media_type: &str,
    size: u64,
    limits: ReadLimits,
) -> Result<ReadOutput, SandboxError> {
    let refuse = |reason: String| {
        let msg =
            format!("Image file \"{name}\" ({media_type}, {size} bytes) was not read: {reason}.");
        Ok(text_output(
            msg,
            format!("Image not read ({media_type}, {size} bytes);"),
        ))
    };
    if size > limits.image_bytes {
        return refuse(format!(
            "it is larger than read_file.image_bytes ({} bytes)",
            limits.image_bytes
        ));
    }
    let encoded_len = size.div_ceil(3) * 4;
    if encoded_len + PAGE_METADATA_BYTES > limits.result_bytes {
        return refuse(format!(
            "its base64 form ({encoded_len} bytes) does not fit output.result_bytes ({} bytes)",
            limits.result_bytes
        ));
    }
    let mut bytes = head;
    file.take(limits.image_bytes + 1 - bytes.len() as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size {
        return refuse("it changed while being read".to_owned());
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
    let text =
        format!("Read image file \"{name}\" ({media_type}, {size} bytes). The image is attached.");
    // Image segment first for clients that can render it, with a text
    // summary fallback for those that can't.
    let display = vec![
        DisplaySegment::Image(rap_protocol::ImageContent {
            data: encoded.clone(),
            media_type: media_type.to_owned(),
        }),
        DisplaySegment::Text(format!("Read image ({media_type}, {size} bytes);")),
    ];
    let content = vec![
        RapToolResultContent::Text { text: text.clone() },
        RapToolResultContent::Image {
            data: encoded,
            media_type: media_type.to_owned(),
        },
    ];
    Ok((text, (Some(display), Some(content))))
}

fn trim_line_end(raw: &[u8]) -> &[u8] {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    raw.strip_suffix(b"\r").unwrap_or(raw)
}

/// Read one line of at most `cap` bytes (including its newline). Returns
/// the bytes and whether the line was cut at `cap` before its end.
fn read_line_bounded(
    reader: &mut impl std::io::BufRead,
    cap: u64,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok((line, false));
        }
        let room = usize::try_from(cap - line.len() as u64).unwrap_or(usize::MAX);
        if room == 0 {
            return Ok((line, true));
        }
        let window = &buf[..buf.len().min(room)];
        if let Some(pos) = window.iter().position(|&b| b == b'\n') {
            line.extend_from_slice(&window[..=pos]);
            reader.consume(pos + 1);
            return Ok((line, false));
        }
        let n = window.len();
        line.extend_from_slice(window);
        reader.consume(n);
    }
}

/// Skip `n` lines without holding them in memory; returns how many lines
/// there were to skip (fewer at the end of the file).
fn skip_lines(reader: &mut impl std::io::BufRead, n: usize) -> std::io::Result<usize> {
    let mut skipped = 0;
    let mut in_line = false;
    while skipped < n {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            // A last line without a newline still counts.
            return Ok(skipped + usize::from(in_line));
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                reader.consume(pos + 1);
                skipped += 1;
                in_line = false;
            }
            None => {
                let len = buf.len();
                reader.consume(len);
                in_line = true;
            }
        }
    }
    Ok(skipped)
}
