//! The field table: unit, accepted range and layering rule of every
//! [`ToolPolicy`](crate::ToolPolicy) field.
//!
//! Layers, validation and readback are all driven by this one table, so a
//! field cannot be parsed under one rule and narrowed under another.

use serde::Serialize;

use crate::policy::{
    MAX_CAPTURE_BYTES, MAX_HOST_BYTES, MAX_MODEL_FACING, MAX_RETENTION_SECONDS,
    MAX_SEARCH_DEADLINE_MS, MAX_TRAVERSAL_DEPTH,
};

/// The unit of a policy field, reported exactly (never "KB" or tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Bytes,
    Lines,
    Columns,
    Entries,
    Directories,
    Milliseconds,
    Seconds,
    Flag,
    /// Plain file names (no path separators).
    FileNames,
    /// Paths relative to a scope root, without `..` components.
    RelativePaths,
    /// `~`, `~/...` or absolute directories.
    Roots,
    Globs,
}

/// How a field is validated and how a narrowing layer may change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// An integer limit in `min..=max`. Narrowing layers may only lower it.
    Limit { min: u64, max: u64 },
    /// A boolean. Narrowing layers may only set the `narrower` value.
    Flag { narrower: bool },
    /// An exclusion list. Narrowing layers add entries to it.
    Exclusions,
    /// An enabled-scope list. Narrowing layers select a subset of it.
    Scope,
}

/// One policy field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    pub section: &'static str,
    pub name: &'static str,
    pub unit: Unit,
    pub rule: Rule,
    /// Operator-only fields belong to a shared storage root; project and
    /// policy-file layers may restate them but never change them.
    pub operator_only: bool,
}

impl FieldSpec {
    /// Dotted path, e.g. `output.result_bytes`.
    pub fn path(&self) -> String {
        format!("{}.{}", self.section, self.name)
    }
}

const fn limit(section: &'static str, name: &'static str, unit: Unit, max: u64) -> FieldSpec {
    FieldSpec {
        section,
        name,
        unit,
        rule: Rule::Limit { min: 1, max },
        operator_only: false,
    }
}

const fn list(section: &'static str, name: &'static str, unit: Unit, rule: Rule) -> FieldSpec {
    FieldSpec {
        section,
        name,
        unit,
        rule,
        operator_only: false,
    }
}

const fn flag(section: &'static str, name: &'static str, narrower: bool) -> FieldSpec {
    FieldSpec {
        section,
        name,
        unit: Unit::Flag,
        rule: Rule::Flag { narrower },
        operator_only: false,
    }
}

const fn operator_only(spec: FieldSpec) -> FieldSpec {
    FieldSpec {
        operator_only: true,
        ..spec
    }
}

/// Every policy field, in [`ToolPolicy`](crate::ToolPolicy) order.
pub const FIELDS: &[FieldSpec] = &[
    limit("output", "invocation_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit("output", "delivery_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit("output", "delivery_lines", Unit::Lines, MAX_MODEL_FACING),
    limit("output", "line_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit(
        "output",
        "final_stderr_bytes",
        Unit::Bytes,
        MAX_MODEL_FACING,
    ),
    limit(
        "output",
        "final_status_bytes",
        Unit::Bytes,
        MAX_MODEL_FACING,
    ),
    limit("output", "result_bytes", Unit::Bytes, MAX_MODEL_FACING),
    flag("capture", "enabled", false),
    limit("capture", "command_bytes", Unit::Bytes, MAX_CAPTURE_BYTES),
    operator_only(limit("capture", "host_bytes", Unit::Bytes, MAX_HOST_BYTES)),
    operator_only(limit(
        "capture",
        "retention_seconds",
        Unit::Seconds,
        MAX_RETENTION_SECONDS,
    )),
    limit("capture", "page_bytes", Unit::Bytes, MAX_MODEL_FACING),
    flag("search", "respect_ignore", true),
    list("search", "exclude_globs", Unit::Globs, Rule::Exclusions),
    limit("search", "result_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit("search", "match_lines", Unit::Lines, MAX_MODEL_FACING),
    FieldSpec {
        rule: Rule::Limit {
            min: 0,
            max: MAX_MODEL_FACING,
        },
        ..limit("search", "context_lines", Unit::Lines, MAX_MODEL_FACING)
    },
    limit("search", "line_columns", Unit::Columns, MAX_MODEL_FACING),
    limit(
        "search",
        "deadline_ms",
        Unit::Milliseconds,
        MAX_SEARCH_DEADLINE_MS,
    ),
    limit("search", "collection_bytes", Unit::Bytes, MAX_CAPTURE_BYTES),
    limit("search", "event_bytes", Unit::Bytes, MAX_MODEL_FACING),
    list(
        "steering",
        "instruction_names",
        Unit::FileNames,
        Rule::Scope,
    ),
    list(
        "steering",
        "instruction_paths",
        Unit::RelativePaths,
        Rule::Scope,
    ),
    list("steering", "global_roots", Unit::Roots, Rule::Scope),
    list(
        "steering",
        "rule_directories",
        Unit::RelativePaths,
        Rule::Scope,
    ),
    flag("steering", "follow_directory_links", false),
    limit("steering", "page_entries", Unit::Entries, MAX_MODEL_FACING),
    limit("steering", "page_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit("steering", "read_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit("steering", "read_lines", Unit::Lines, MAX_MODEL_FACING),
    limit("steering", "max_file_bytes", Unit::Bytes, MAX_CAPTURE_BYTES),
    limit(
        "steering",
        "max_depth",
        Unit::Directories,
        MAX_TRAVERSAL_DEPTH,
    ),
    limit("steering", "max_entries", Unit::Entries, MAX_MODEL_FACING),
    limit("read_file", "read_bytes", Unit::Bytes, MAX_MODEL_FACING),
    limit("read_file", "image_bytes", Unit::Bytes, MAX_MODEL_FACING),
];

/// Look up a field by section and name.
pub fn find(section: &str, name: &str) -> Option<&'static FieldSpec> {
    FIELDS
        .iter()
        .find(|f| f.section == section && f.name == name)
}

/// Check one list entry against the list's unit.
pub(crate) fn check_list_entry(unit: Unit, entry: &str) -> Result<(), String> {
    if entry.is_empty() {
        return Err("entries must not be empty".to_owned());
    }
    if entry.contains('\0') {
        return Err(format!("entry {entry:?} contains a NUL byte"));
    }
    let has_parent = || entry.split(['/', '\\']).any(|c| c == "..");
    match unit {
        Unit::FileNames => {
            if entry.contains(['/', '\\']) || entry == "." || entry == ".." {
                return Err(format!(
                    "entry {entry:?} must be a plain file name without path separators"
                ));
            }
        }
        Unit::RelativePaths => {
            if entry.starts_with(['/', '\\', '~']) || has_parent() {
                return Err(format!(
                    "entry {entry:?} must be a relative path without `..` components"
                ));
            }
        }
        Unit::Roots => {
            let rooted = entry == "~" || entry.starts_with("~/") || entry.starts_with('/');
            if !rooted || has_parent() {
                return Err(format!(
                    "entry {entry:?} must be `~`, `~/...` or an absolute path without `..` \
                     components"
                ));
            }
        }
        Unit::Globs => {}
        Unit::Bytes
        | Unit::Lines
        | Unit::Columns
        | Unit::Entries
        | Unit::Directories
        | Unit::Milliseconds
        | Unit::Seconds
        | Unit::Flag => unreachable!("bug: {unit:?} is not a list unit"),
    }
    Ok(())
}
