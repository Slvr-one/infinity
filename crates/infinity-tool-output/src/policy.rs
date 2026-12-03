//! The effective tool-output policy and its built-in defaults.
//!
//! Every default here is a proposal: a starting point chosen to keep tool
//! results small enough for model context, not a measured optimum or a
//! guarantee copied from another agent. Operators can choose other values
//! within the validation bounds in [`crate::fields`].

use serde::{Deserialize, Serialize};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

/// Upper bound for any model-facing page, result or line/entry count.
pub const MAX_MODEL_FACING: u64 = 16 * MIB;
/// Upper bound for raw bytes retained for one command.
pub const MAX_CAPTURE_BYTES: u64 = GIB;
/// Upper bound for the shared raw-capture storage root.
pub const MAX_HOST_BYTES: u64 = 64 * GIB;
/// Upper bound for completed-capture retention: 30 days.
pub const MAX_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;
/// Upper bound for one search's wall-clock allowance: one hour.
pub const MAX_SEARCH_DEADLINE_MS: u64 = 60 * 60 * 1000;
/// Upper bound for rule-directory traversal depth.
pub const MAX_TRAVERSAL_DEPTH: u64 = 256;
/// Bytes of each retrieval/read page reserved for fixed metadata and the
/// continuation cursor. A page field must leave content room above it.
pub const PAGE_METADATA_BYTES: u64 = KIB;

/// The complete, effective tool-output policy. Every field is present;
/// partial configuration is expressed as a [`crate::ToolPolicyLayer`].
///
/// All byte limits count UTF-8 bytes of serialized content, never characters
/// or estimated tokens.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub output: OutputPolicy,
    pub capture: CapturePolicy,
    pub search: SearchPolicy,
    pub steering: SteeringPolicy,
    pub read_file: ReadFilePolicy,
}

/// Limits on model-facing command output and tool results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputPolicy {
    /// Bytes: combined initial result and streaming deliveries of one
    /// command-output invocation. Not applied to other subscriptions.
    pub invocation_bytes: u64,
    /// Bytes: one periodic streaming delivery, including its notices.
    pub delivery_bytes: u64,
    /// Lines: additional bound on one periodic streaming delivery.
    pub delivery_lines: u64,
    /// Bytes: one shell preview line. Raw retention is unaffected.
    pub line_bytes: u64,
    /// Bytes reserved inside the invocation allowance for the final stderr
    /// tail.
    pub final_stderr_bytes: u64,
    /// Bytes reserved inside the invocation allowance for the final status,
    /// omission notice and capture reference.
    pub final_status_bytes: u64,
    /// Bytes: common model-facing result and history-admission ceiling.
    pub result_bytes: u64,
}

impl Default for OutputPolicy {
    /// Proposed defaults.
    fn default() -> Self {
        Self {
            invocation_bytes: 64 * KIB,
            delivery_bytes: 16 * KIB,
            delivery_lines: 200,
            line_bytes: 2 * KIB,
            final_stderr_bytes: 4 * KIB,
            final_status_bytes: KIB,
            result_bytes: 64 * KIB,
        }
    }
}

/// Raw output retention for deliberate retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturePolicy {
    /// Whether raw output is retained at all. `false` disables retention
    /// only; preview and admission limits stay active.
    pub enabled: bool,
    /// Bytes: combined exact raw payload retained per command.
    pub command_bytes: u64,
    /// Bytes: shared storage-root quota, including capture metadata.
    /// Operator-only.
    pub host_bytes: u64,
    /// Seconds: completed-capture retention ceiling. Operator-only.
    pub retention_seconds: u64,
    /// Bytes: one complete serialized retrieval response.
    pub page_bytes: u64,
}

impl Default for CapturePolicy {
    /// Proposed defaults.
    fn default() -> Self {
        Self {
            enabled: true,
            command_bytes: 16 * MIB,
            host_bytes: GIB,
            retention_seconds: 24 * 60 * 60,
            page_bytes: 16 * KIB,
        }
    }
}

/// Structured search scope and response limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchPolicy {
    /// Whether repository ignore files and `.ignore` exclude files.
    pub respect_ignore: bool,
    /// Additional excluded globs, beyond ignore and VCS policy.
    pub exclude_globs: Vec<String>,
    /// Bytes: one complete response across all roots and files.
    pub result_bytes: u64,
    /// Lines: matching lines in one response, counted globally.
    pub match_lines: u64,
    /// Lines of context before and after each match. Zero means none.
    pub context_lines: u64,
    /// Columns: preview width of one line.
    pub line_columns: u64,
    /// Milliseconds: one wall-clock allowance shared by all roots.
    pub deadline_ms: u64,
    /// Bytes: encoded search events collected before rendering.
    pub collection_bytes: u64,
    /// Bytes: one encoded search event.
    pub event_bytes: u64,
}

impl Default for SearchPolicy {
    /// Proposed defaults.
    fn default() -> Self {
        Self {
            respect_ignore: true,
            exclude_globs: Vec::new(),
            result_bytes: 32 * KIB,
            match_lines: 100,
            context_lines: 2,
            line_columns: 200,
            deadline_ms: 10_000,
            collection_bytes: 256 * KIB,
            event_bytes: 64 * KIB,
        }
    }
}

/// Steering (instruction file) discovery scope and page limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteeringPolicy {
    /// Ordered exact instruction file names looked up in each scope.
    pub instruction_names: Vec<String>,
    /// Exact legacy instruction paths, relative to a scope root.
    pub instruction_paths: Vec<String>,
    /// Global scope roots (`~`, `~/...` or absolute). Only exact instruction
    /// names/paths and rule directories below them are considered; a root is
    /// never walked recursively.
    pub global_roots: Vec<String>,
    /// Directories, relative to a scope root, whose `.md`/`.mdc` files are
    /// discovered recursively.
    pub rule_directories: Vec<String>,
    /// Whether directory symlinks are traversed inside rule directories.
    pub follow_directory_links: bool,
    /// Entries: one listing page.
    pub page_entries: u64,
    /// Bytes: one complete serialized listing page.
    pub page_bytes: u64,
    /// Bytes: one complete serialized instruction-read page.
    pub read_bytes: u64,
    /// Lines: one instruction-read page.
    pub read_lines: u64,
    /// Bytes: work/read ceiling per instruction file.
    pub max_file_bytes: u64,
    /// Directories: rule-directory traversal depth.
    pub max_depth: u64,
    /// Entries: work ceiling for one catalog scan.
    pub max_entries: u64,
}

impl Default for SteeringPolicy {
    /// Proposed defaults.
    fn default() -> Self {
        Self {
            instruction_names: ["INFINITY.md", "AGENTS.md", "CLAUDE.md", "CONVENTIONS.md"]
                .map(str::to_owned)
                .to_vec(),
            instruction_paths: [
                ".cursorrules",
                ".windsurfrules",
                ".github/copilot-instructions.md",
            ]
            .map(str::to_owned)
            .to_vec(),
            global_roots: vec!["~".to_owned()],
            rule_directories: [".kiro/steering", ".cursor/rules", ".ai/rules"]
                .map(str::to_owned)
                .to_vec(),
            follow_directory_links: false,
            page_entries: 50,
            page_bytes: 16 * KIB,
            read_bytes: 32 * KIB,
            read_lines: 200,
            max_file_bytes: 256 * KIB,
            max_depth: 8,
            max_entries: 10_000,
        }
    }
}

/// Limits on one `read_file` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadFilePolicy {
    /// Bytes one text read takes from disk, before line indexing.
    pub read_bytes: u64,
    /// Bytes: raw size of an image accepted before base64 encoding. Larger
    /// images are refused whole.
    pub image_bytes: u64,
}

impl Default for ReadFilePolicy {
    /// Proposed defaults.
    fn default() -> Self {
        Self {
            read_bytes: 64 * KIB,
            image_bytes: 5 * MIB,
        }
    }
}
