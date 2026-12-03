//! Policy layers and their precedence.
//!
//! Resolution starts from the built-in defaults, applies operator layers
//! (user/operator configuration, or a standalone server's `--policy-file`),
//! records the result as the ceilings, then applies narrowing layers
//! (project configuration, or a `--policy-file` under an inherited daemon
//! snapshot). A narrowing layer may only lower limits, add exclusions, select
//! a subset of enabled scopes, and set flags to their narrower value. The
//! policy is validated after each phase.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::fields::{self, FIELDS, FieldSpec, Rule, Unit};
use crate::policy::{PAGE_METADATA_BYTES, ToolPolicy};

/// Where a field's effective value came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicySource {
    /// A built-in default. Defaults are proposals, not measured optima.
    Default,
    /// The `tool_policy` of the user/operator RAP config
    /// (`~/.infinity/rap.json`).
    User { path: PathBuf },
    /// The `tool_policy` of a project RAP config (`.infinity/rap.json`).
    Project { path: PathBuf },
    /// An effective-policy snapshot inherited from the daemon.
    Snapshot { path: PathBuf },
    /// A tool server's `--policy-file`.
    PolicyFile { path: PathBuf },
}

impl PolicySource {
    /// Prefix that turns a field path into its path inside the source file.
    fn field_prefix(&self) -> &'static str {
        match self {
            PolicySource::User { .. } | PolicySource::Project { .. } => "tool_policy.",
            PolicySource::Default
            | PolicySource::Snapshot { .. }
            | PolicySource::PolicyFile { .. } => "",
        }
    }
}

impl fmt::Display for PolicySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicySource::Default => write!(f, "proposed default"),
            PolicySource::User { path } => write!(f, "user config {}", path.display()),
            PolicySource::Project { path } => write!(f, "project config {}", path.display()),
            PolicySource::Snapshot { path } => write!(f, "policy snapshot {}", path.display()),
            PolicySource::PolicyFile { path } => write!(f, "policy file {}", path.display()),
        }
    }
}

/// A tool policy that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// A field value is out of range or not allowed by its layer.
    #[error("{origin}: {path}: {message}")]
    Field {
        /// The source that set the offending value.
        origin: String,
        /// The field's path inside that source.
        path: String,
        message: String,
    },
    /// Individually valid fields that do not fit together.
    #[error("inconsistent tool policy: {0}")]
    Inconsistent(String),
    /// A policy file that cannot be read or parsed.
    #[error("tool policy file {}: {message}", path.display())]
    File { path: PathBuf, message: String },
}

impl PolicyError {
    fn field(source: &PolicySource, spec: &FieldSpec, message: String) -> Self {
        PolicyError::Field {
            origin: source.to_string(),
            path: format!("{}{}", source.field_prefix(), spec.path()),
            message,
        }
    }
}

// ── Layers ───────────────────────────────────────────────────────────────────

/// A partial policy: the `tool_policy` object of a RAP config or the content
/// of a policy file. Absent fields leave the inherited value unchanged.
///
/// Parsing checks every key against the field table and every value against
/// its field's JSON type, so unknown fields, unit suffixes (`"64KB"`),
/// negative and fractional numbers are rejected with the field's path. Ranges
/// are checked when the layer is applied, so the error names the layer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ToolPolicyLayer(Map<String, Value>);

impl ToolPolicyLayer {
    /// Parse and type-check a layer.
    pub fn from_value(value: Value) -> Result<Self, String> {
        let Value::Object(sections) = value else {
            return Err("expected an object of policy sections".to_owned());
        };
        for (section, fields) in &sections {
            if !FIELDS.iter().any(|f| f.section == section) {
                return Err(format!("unknown policy section `{section}`"));
            }
            let Value::Object(fields) = fields else {
                return Err(format!("{section}: expected an object of policy fields"));
            };
            for (name, value) in fields {
                let spec = fields::find(section, name)
                    .ok_or_else(|| format!("{section}: unknown policy field `{name}`"))?;
                check_type(spec, value).map_err(|e| format!("{}: {e}", spec.path()))?;
            }
        }
        Ok(Self(sections))
    }

    /// Parse a layer from JSON text.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        Self::from_value(value)
    }

    fn entries(&self) -> impl Iterator<Item = (&'static FieldSpec, &Value)> {
        self.0.iter().flat_map(|(section, fields)| {
            fields
                .as_object()
                .expect("bug: layer sections are type-checked objects")
                .iter()
                .map(move |(name, value)| {
                    let spec = fields::find(section, name)
                        .expect("bug: layer fields are checked against the field table");
                    (spec, value)
                })
        })
    }

    /// Whether the layer sets no field.
    pub fn is_empty(&self) -> bool {
        self.entries().next().is_none()
    }
}

impl Serialize for ToolPolicyLayer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ToolPolicyLayer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Self::from_value(value).map_err(serde::de::Error::custom)
    }
}

fn check_type(spec: &FieldSpec, value: &Value) -> Result<(), String> {
    match spec.rule {
        Rule::Limit { .. } => match value {
            Value::Number(n) if n.as_u64().is_some() => Ok(()),
            Value::Number(n) => Err(format!(
                "expected a non-negative integer count of {}, got {n}",
                unit_name(spec.unit)
            )),
            Value::String(s) => Err(format!(
                "expected an integer count of {} without a unit suffix, got string {s:?}",
                unit_name(spec.unit)
            )),
            other => Err(format!(
                "expected an integer count of {}, got {other}",
                unit_name(spec.unit)
            )),
        },
        Rule::Flag { .. } => match value {
            Value::Bool(_) => Ok(()),
            other => Err(format!("expected true or false, got {other}")),
        },
        Rule::Exclusions | Rule::Scope => {
            let Value::Array(items) = value else {
                return Err(format!("expected an array of strings, got {value}"));
            };
            for item in items {
                let Value::String(item) = item else {
                    return Err(format!("expected an array of strings, got entry {item}"));
                };
                fields::check_list_entry(spec.unit, item)?;
            }
            Ok(())
        }
    }
}

fn unit_name(unit: Unit) -> &'static str {
    match unit {
        Unit::Bytes => "bytes",
        Unit::Lines => "lines",
        Unit::Columns => "columns",
        Unit::Entries => "entries",
        Unit::Directories => "directory levels",
        Unit::Milliseconds => "milliseconds",
        Unit::Seconds => "seconds",
        Unit::Flag | Unit::FileNames | Unit::RelativePaths | Unit::Roots | Unit::Globs => "items",
    }
}

// ── Resolution ───────────────────────────────────────────────────────────────

/// A validated effective policy with its ceilings and the source of every
/// field.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedToolPolicy {
    policy: ToolPolicy,
    ceilings: ToolPolicy,
    sources: BTreeMap<String, PolicySource>,
}

/// One field of a resolved policy, for readback.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldReport {
    /// Dotted field path, e.g. `output.result_bytes`.
    pub path: String,
    pub unit: Unit,
    pub value: Value,
    /// The operator value; narrowing layers cannot exceed it.
    pub ceiling: Value,
    pub source: PolicySource,
}

impl ResolvedToolPolicy {
    /// Resolve defaults, then `operator` layers in order, then `narrowing`
    /// layers in order.
    pub fn resolve(
        operator: &[(PolicySource, &ToolPolicyLayer)],
        narrowing: &[(PolicySource, &ToolPolicyLayer)],
    ) -> Result<Self, PolicyError> {
        let mut state = State::new(&ToolPolicy::default(), PolicySource::Default);
        for (source, layer) in operator {
            state.apply(layer, source, Mode::Operator)?;
        }
        state.seal(narrowing)
    }

    /// Resolve an inherited effective policy (a daemon snapshot), then
    /// `narrowing` layers in order. The inherited values are the ceilings.
    pub fn inherit(
        inherited: &ToolPolicy,
        source: PolicySource,
        narrowing: &[(PolicySource, &ToolPolicyLayer)],
    ) -> Result<Self, PolicyError> {
        State::new(inherited, source).seal(narrowing)
    }

    /// The effective policy.
    pub fn policy(&self) -> &ToolPolicy {
        &self.policy
    }

    /// The operator values that narrowing layers could not exceed.
    pub fn ceilings(&self) -> &ToolPolicy {
        &self.ceilings
    }

    /// The source of the field at `path` (e.g. `output.result_bytes`).
    pub fn source(&self, path: &str) -> Option<&PolicySource> {
        self.sources.get(path)
    }

    /// Every field with its value, unit, ceiling and source, in table order.
    pub fn fields(&self) -> Vec<FieldReport> {
        let values = policy_value(&self.policy);
        let ceilings = policy_value(&self.ceilings);
        FIELDS
            .iter()
            .map(|spec| {
                let path = spec.path();
                FieldReport {
                    unit: spec.unit,
                    value: field_value(&values, spec).clone(),
                    ceiling: field_value(&ceilings, spec).clone(),
                    source: self.sources[&path].clone(),
                    path,
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Operator,
    Narrowing,
}

struct State {
    values: Value,
    sources: BTreeMap<String, PolicySource>,
}

impl State {
    fn new(base: &ToolPolicy, source: PolicySource) -> Self {
        Self {
            values: policy_value(base),
            sources: FIELDS
                .iter()
                .map(|spec| (spec.path(), source.clone()))
                .collect(),
        }
    }

    /// Validate the operator policy, record it as the ceilings, and apply
    /// the narrowing layers.
    fn seal(
        mut self,
        narrowing: &[(PolicySource, &ToolPolicyLayer)],
    ) -> Result<ResolvedToolPolicy, PolicyError> {
        let ceilings = self.validate()?;
        for (source, layer) in narrowing {
            self.apply(layer, source, Mode::Narrowing)?;
        }
        let policy = self.validate()?;
        Ok(ResolvedToolPolicy {
            policy,
            ceilings,
            sources: self.sources,
        })
    }

    fn apply(
        &mut self,
        layer: &ToolPolicyLayer,
        source: &PolicySource,
        mode: Mode,
    ) -> Result<(), PolicyError> {
        for (spec, new) in layer.entries() {
            let slot = self
                .values
                .get_mut(spec.section)
                .and_then(|s| s.get_mut(spec.name))
                .expect("bug: field table matches ToolPolicy");
            let next = match mode {
                Mode::Operator => new.clone(),
                Mode::Narrowing => narrow(spec, slot, new)
                    .map_err(|message| PolicyError::field(source, spec, message))?,
            };
            if *slot != next {
                *slot = next;
                self.sources.insert(spec.path(), source.clone());
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<ToolPolicy, PolicyError> {
        for spec in FIELDS {
            if let Rule::Limit { min, max } = spec.rule {
                let value = field_value(&self.values, spec)
                    .as_u64()
                    .expect("bug: limits are type-checked integers");
                let message = if value < min {
                    Some(format!(
                        "must be at least {min} {}; zero never means unlimited",
                        unit_name(spec.unit)
                    ))
                } else if value > max {
                    Some(format!(
                        "must be at most {max} {}, got {value}",
                        unit_name(spec.unit)
                    ))
                } else {
                    None
                };
                if let Some(message) = message {
                    return Err(PolicyError::field(
                        &self.sources[&spec.path()],
                        spec,
                        message,
                    ));
                }
            }
        }
        let policy: ToolPolicy = serde_json::from_value(self.values.clone())
            .expect("bug: type-checked layers deserialize into ToolPolicy");
        check_consistency(&policy, &self.sources)?;
        Ok(policy)
    }
}

/// Apply one narrowing value to the inherited `base`.
fn narrow(spec: &FieldSpec, base: &Value, new: &Value) -> Result<Value, String> {
    if spec.operator_only && new != base {
        return Err(format!(
            "operator-only: project and policy-file layers may not change the inherited \
             value {base}"
        ));
    }
    match spec.rule {
        Rule::Limit { .. } => {
            let (Some(base_n), Some(new_n)) = (base.as_u64(), new.as_u64()) else {
                unreachable!("bug: limits are type-checked integers");
            };
            if new_n > base_n {
                return Err(format!(
                    "may only lower the inherited ceiling {base_n}, got {new_n}"
                ));
            }
            Ok(new.clone())
        }
        Rule::Flag { narrower } => {
            if new != base && *new != Value::Bool(narrower) {
                return Err(format!(
                    "may only be set to {narrower}; the inherited value is {base}"
                ));
            }
            Ok(new.clone())
        }
        Rule::Exclusions => {
            let mut merged = strings(base);
            for entry in strings(new) {
                if !merged.contains(&entry) {
                    merged.push(entry);
                }
            }
            Ok(Value::from(merged))
        }
        Rule::Scope => {
            let inherited = strings(base);
            let selected = strings(new);
            if let Some(extra) = selected.iter().find(|e| !inherited.contains(e)) {
                return Err(format!(
                    "may only select inherited entries {inherited:?}; {extra:?} is not one of them"
                ));
            }
            Ok(Value::from(
                inherited
                    .into_iter()
                    .filter(|e| selected.contains(e))
                    .collect::<Vec<_>>(),
            ))
        }
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("bug: lists are type-checked arrays")
        .iter()
        .map(|v| {
            v.as_str()
                .expect("bug: list entries are type-checked strings")
                .to_owned()
        })
        .collect()
}

/// Cross-field rules. Each message names both fields and their sources.
fn check_consistency(
    policy: &ToolPolicy,
    sources: &BTreeMap<String, PolicySource>,
) -> Result<(), PolicyError> {
    let describe = |path: &str, value: u64| format!("{path} ({value}, from {})", sources[path]);
    let at_most = |small: (&str, u64), large: (&str, u64)| {
        if small.1 > large.1 {
            Err(PolicyError::Inconsistent(format!(
                "{} must not exceed {}",
                describe(small.0, small.1),
                describe(large.0, large.1)
            )))
        } else {
            Ok(())
        }
    };

    let output = &policy.output;
    let result = ("output.result_bytes", output.result_bytes);
    at_most(("output.delivery_bytes", output.delivery_bytes), result)?;
    at_most(result, ("output.invocation_bytes", output.invocation_bytes))?;

    // Every page and read field fits one result, so admission never cuts a
    // valid page and loses its continuation.
    let pages = [
        ("capture.page_bytes", policy.capture.page_bytes),
        ("search.result_bytes", policy.search.result_bytes),
        ("steering.page_bytes", policy.steering.page_bytes),
        ("steering.read_bytes", policy.steering.read_bytes),
        ("read_file.read_bytes", policy.read_file.read_bytes),
    ];
    for page in pages {
        at_most(page, result)?;
    }
    // Retrieval and listing pages keep room for content after their fixed
    // metadata and continuation.
    for page in &pages[..4] {
        if page.1 <= PAGE_METADATA_BYTES {
            return Err(PolicyError::Inconsistent(format!(
                "{} leaves no content room after the {PAGE_METADATA_BYTES} bytes reserved for \
                 page metadata",
                describe(page.0, page.1)
            )));
        }
    }

    // The final reserves live inside the allowance; ordinary output needs
    // room beside them.
    let reserves = output
        .final_stderr_bytes
        .checked_add(output.final_status_bytes)
        .expect("bug: reserves are bounded far below u64::MAX");
    for bound in [result, ("output.invocation_bytes", output.invocation_bytes)] {
        if reserves >= bound.1 {
            return Err(PolicyError::Inconsistent(format!(
                "{} plus {} must stay below {}",
                describe("output.final_stderr_bytes", output.final_stderr_bytes),
                describe("output.final_status_bytes", output.final_status_bytes),
                describe(bound.0, bound.1)
            )));
        }
    }

    let capture = &policy.capture;
    if capture.command_bytes >= capture.host_bytes {
        return Err(PolicyError::Inconsistent(format!(
            "{} must stay below {}",
            describe("capture.command_bytes", capture.command_bytes),
            describe("capture.host_bytes", capture.host_bytes)
        )));
    }

    let search = &policy.search;
    at_most(
        ("search.event_bytes", search.event_bytes),
        ("search.collection_bytes", search.collection_bytes),
    )?;
    Ok(())
}

fn policy_value(policy: &ToolPolicy) -> Value {
    serde_json::to_value(policy).expect("bug: ToolPolicy serializes to JSON")
}

fn field_value<'a>(values: &'a Value, spec: &FieldSpec) -> &'a Value {
    values
        .get(spec.section)
        .and_then(|s| s.get(spec.name))
        .expect("bug: field table matches ToolPolicy")
}

// ── Per-call requests ────────────────────────────────────────────────────────

/// A per-call requested limit resolved within its policy ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestedLimit {
    pub value: u64,
    /// Whether the request exceeded the ceiling and was lowered to it.
    pub clamped: bool,
}

/// Resolve a per-call requested limit (e.g. a tool's `limit_bytes`
/// argument) within `ceiling`. A request is never authority to exceed the
/// policy; zero is rejected rather than read as unlimited.
pub fn requested_limit(requested: Option<u64>, ceiling: u64) -> Result<RequestedLimit, String> {
    match requested {
        None => Ok(RequestedLimit {
            value: ceiling,
            clamped: false,
        }),
        Some(0) => Err("requested limit must be at least 1; zero never means unlimited".to_owned()),
        Some(n) => Ok(RequestedLimit {
            value: n.min(ceiling),
            clamped: n > ceiling,
        }),
    }
}
