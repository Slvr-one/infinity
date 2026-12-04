//! Tool-output policy for Infinity.
//!
//! One policy bounds what tools contribute to model context: command output,
//! raw-output retention, search responses, steering pages and `read_file`
//! reads. This crate defines the policy types ([`ToolPolicy`]), their
//! proposed defaults, validation, and precedence:
//!
//! 1. built-in defaults ([`PolicySource::Default`]; proposals, not measured
//!    optima);
//! 2. operator layers: the user's `~/.infinity/rap.json` `tool_policy`, or a
//!    standalone tool server's `--policy-file`;
//! 3. narrowing layers: a project's `.infinity/rap.json` `tool_policy`, or a
//!    `--policy-file` under an inherited daemon snapshot, which may only
//!    lower limits, add exclusions, narrow enabled scopes and set flags to
//!    their narrower value;
//! 4. per-call requests, resolved within the result by [`requested_limit`].
//!
//! The daemon passes the resolved policy to command tool servers as a
//! snapshot file named by [`POLICY_FILE_ENV`]; servers load it with
//! [`load_server_policy_from_env`].

pub mod bytes;
pub mod capture;
pub mod fields;
mod policy;
mod resolve;
mod snapshot;

pub use policy::{
    CapturePolicy, MAX_CAPTURE_BYTES, MAX_HOST_BYTES, MAX_MODEL_FACING, MAX_RETENTION_SECONDS,
    MAX_SEARCH_DEADLINE_MS, MAX_TRAVERSAL_DEPTH, OutputPolicy, PAGE_METADATA_BYTES, ReadFilePolicy,
    SearchPolicy, SteeringPolicy, ToolPolicy,
};
pub use resolve::{
    FieldReport, PolicyError, PolicySource, RequestedLimit, ResolvedToolPolicy, ToolPolicyLayer,
    requested_limit,
};
pub use snapshot::{
    POLICY_FILE_ENV, load_server_policy, load_server_policy_from_env, read_policy_file,
    read_snapshot, write_snapshot,
};
