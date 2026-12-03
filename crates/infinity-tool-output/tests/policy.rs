use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use infinity_tool_output::fields::FIELDS;
use infinity_tool_output::{
    PolicyError, PolicySource, ResolvedToolPolicy, ToolPolicy, ToolPolicyLayer, load_server_policy,
    read_snapshot, requested_limit, write_snapshot,
};
use serde_json::{Value, json};

fn layer(value: Value) -> ToolPolicyLayer {
    ToolPolicyLayer::from_value(value).expect("valid layer")
}

fn user() -> PolicySource {
    PolicySource::User {
        path: PathBuf::from("/home/u/.infinity/rap.json"),
    }
}

fn project() -> PolicySource {
    PolicySource::Project {
        path: PathBuf::from("/work/p/.infinity/rap.json"),
    }
}

fn operator(value: Value) -> Result<ResolvedToolPolicy, PolicyError> {
    ResolvedToolPolicy::resolve(&[(user(), &layer(value))], &[])
}

fn narrowed(operator: Value, narrowing: Value) -> Result<ResolvedToolPolicy, PolicyError> {
    ResolvedToolPolicy::resolve(
        &[(user(), &layer(operator))],
        &[(project(), &layer(narrowing))],
    )
}

fn leaf_paths(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                leaf_paths(v, &path, out);
            }
        }
        _ => {
            out.insert(prefix.to_owned());
        }
    }
}

#[test]
fn field_table_covers_every_policy_field() {
    let mut paths = BTreeSet::new();
    leaf_paths(
        &serde_json::to_value(ToolPolicy::default()).expect("serialize defaults"),
        "",
        &mut paths,
    );
    let table: BTreeSet<String> = FIELDS.iter().map(|f| f.path()).collect();
    assert_eq!(paths, table);
}

#[test]
fn defaults_are_valid_and_reported_as_proposals() {
    let resolved = ResolvedToolPolicy::resolve(&[], &[]).expect("defaults validate");
    assert_eq!(resolved.policy(), &ToolPolicy::default());
    let fields = resolved.fields();
    assert_eq!(fields.len(), FIELDS.len());
    assert!(fields.iter().all(|f| f.source == PolicySource::Default));
    assert_eq!(PolicySource::Default.to_string(), "proposed default");
}

#[test]
fn operator_values_set_policy_and_ceilings() {
    let resolved = operator(json!({
        "output": { "result_bytes": 32768, "delivery_bytes": 8192 },
        "search": { "result_bytes": 16384 },
        "read_file": { "read_bytes": 32768 },
    }))
    .expect("valid operator policy");
    assert_eq!(resolved.policy().output.result_bytes, 32768);
    assert_eq!(resolved.ceilings().output.result_bytes, 32768);
    assert_eq!(resolved.source("output.result_bytes"), Some(&user()));
    assert_eq!(
        resolved.source("output.invocation_bytes"),
        Some(&PolicySource::Default)
    );
}

#[test]
fn page_and_read_fields_must_fit_result_bytes() {
    for (section, name) in [
        ("capture", "page_bytes"),
        ("search", "result_bytes"),
        ("steering", "page_bytes"),
        ("steering", "read_bytes"),
        ("read_file", "read_bytes"),
    ] {
        // Exactly at the result ceiling is accepted.
        let at = operator(json!({
            "output": { "result_bytes": 40000, "delivery_bytes": 16384 },
            "search": { "result_bytes": 16384 },
            "read_file": { "read_bytes": 16384 },
            section: { name: 40000 },
        }));
        assert!(at.is_ok(), "{section}.{name} at the ceiling: {at:?}");

        // One byte over is rejected at load, naming both fields.
        let over = operator(json!({
            "output": { "result_bytes": 40000, "delivery_bytes": 16384 },
            "search": { "result_bytes": 16384 },
            "read_file": { "read_bytes": 16384 },
            section: { name: 40001 },
        }))
        .expect_err("page above result_bytes");
        let message = over.to_string();
        assert!(
            message.contains(&format!("{section}.{name} (40001"))
                && message.contains("output.result_bytes (40000"),
            "{message}"
        );
    }
}

#[test]
fn output_limits_must_be_ordered() {
    let err = operator(json!({ "output": { "delivery_bytes": 70000 } }))
        .expect_err("delivery above result");
    assert!(err.to_string().contains("output.delivery_bytes"), "{err}");

    let err = operator(json!({ "output": { "invocation_bytes": 32768 } }))
        .expect_err("result above invocation");
    assert!(err.to_string().contains("output.invocation_bytes"), "{err}");

    let err = operator(json!({
        "output": { "final_stderr_bytes": 60000, "final_status_bytes": 5536 }
    }))
    .expect_err("reserves fill the allowance");
    assert!(err.to_string().contains("final_stderr_bytes"), "{err}");
}

#[test]
fn capture_quota_and_page_room_are_checked() {
    let err = operator(json!({ "capture": { "command_bytes": 1073741824 } }))
        .expect_err("command quota equal to host quota");
    assert!(err.to_string().contains("capture.host_bytes"), "{err}");

    let err = operator(json!({ "capture": { "page_bytes": 1024 } }))
        .expect_err("page with no content room");
    assert!(err.to_string().contains("no content room"), "{err}");
    operator(json!({ "capture": { "page_bytes": 1025 } })).expect("one byte of content room");
}

#[test]
fn zero_and_out_of_range_values_are_rejected_with_their_source() {
    let err = operator(json!({ "output": { "line_bytes": 0 } })).expect_err("zero limit");
    assert_eq!(
        err,
        PolicyError::Field {
            origin: user().to_string(),
            path: "tool_policy.output.line_bytes".to_owned(),
            message: "must be at least 1 bytes; zero never means unlimited".to_owned(),
        }
    );

    let err = operator(json!({ "capture": { "retention_seconds": 2592001 } }))
        .expect_err("retention above 30 days");
    assert!(err.to_string().contains("at most 2592000"), "{err}");

    let err = operator(json!({ "output": { "invocation_bytes": 16777217 } }))
        .expect_err("result above 16 MiB");
    assert!(err.to_string().contains("at most 16777216"), "{err}");

    // Zero context is meaningful (no context), not unlimited.
    operator(json!({ "search": { "context_lines": 0 } })).expect("zero context lines");
}

#[test]
fn layers_reject_bad_types_and_unknown_fields_with_paths() {
    let cases = [
        (
            json!({ "output": { "result_bytes": "64KB" } }),
            "output.result_bytes: expected an integer count of bytes without a unit suffix",
        ),
        (
            json!({ "output": { "result_bytes": -1 } }),
            "output.result_bytes: expected a non-negative integer",
        ),
        (
            json!({ "output": { "result_bytes": 1.5 } }),
            "output.result_bytes: expected a non-negative integer",
        ),
        (
            json!({ "output": { "result_bytes": 1e30 } }),
            "output.result_bytes: expected a non-negative integer",
        ),
        (
            json!({ "output": { "result_kb": 64 } }),
            "output: unknown policy field `result_kb`",
        ),
        (json!({ "outputs": {} }), "unknown policy section `outputs`"),
        (
            json!({ "steering": { "instruction_names": ["docs/AGENTS.md"] } }),
            "plain file name",
        ),
        (
            json!({ "steering": { "rule_directories": ["../rules"] } }),
            "relative path",
        ),
        (
            json!({ "steering": { "global_roots": ["relative"] } }),
            "absolute path",
        ),
        (
            json!({ "capture": { "enabled": "no" } }),
            "capture.enabled: expected true or false",
        ),
    ];
    for (value, expected) in cases {
        let err = ToolPolicyLayer::from_value(value.clone()).expect_err("invalid layer");
        assert!(err.contains(expected), "{value}: {err}");
    }
}

#[test]
fn project_may_lower_but_not_raise_limits() {
    let resolved = narrowed(
        json!({ "output": { "line_bytes": 4096 } }),
        json!({ "output": { "line_bytes": 1024, "delivery_lines": 200 } }),
    )
    .expect("lowering and restating are narrowing");
    assert_eq!(resolved.policy().output.line_bytes, 1024);
    assert_eq!(resolved.ceilings().output.line_bytes, 4096);
    assert_eq!(resolved.source("output.line_bytes"), Some(&project()));
    // Restating the inherited value keeps the inherited source.
    assert_eq!(
        resolved.source("output.delivery_lines"),
        Some(&PolicySource::Default)
    );

    let err = narrowed(json!({}), json!({ "output": { "result_bytes": 65537 } }))
        .expect_err("raising is broadening");
    assert_eq!(
        err,
        PolicyError::Field {
            origin: project().to_string(),
            path: "tool_policy.output.result_bytes".to_owned(),
            message: "may only lower the inherited ceiling 65536, got 65537".to_owned(),
        }
    );

    let err = narrowed(json!({}), json!({ "search": { "match_lines": 0 } }))
        .expect_err("zero is not narrowing to unlimited");
    assert!(
        err.to_string()
            .starts_with(&format!("{}: tool_policy.search.match_lines", project())),
        "{err}"
    );
}

#[test]
fn project_narrowing_that_breaks_consistency_fails() {
    let err = narrowed(
        json!({}),
        json!({ "output": { "result_bytes": 8192, "delivery_bytes": 8192 } }),
    )
    .expect_err("page fields now exceed result_bytes");
    let message = err.to_string();
    assert!(
        message.contains("capture.page_bytes (16384, from proposed default)")
            && message.contains(&format!("output.result_bytes (8192, from {})", project())),
        "{message}"
    );
}

#[test]
fn project_lists_and_flags_only_narrow() {
    let resolved = narrowed(
        json!({ "search": { "exclude_globs": ["target/**"] } }),
        json!({
            "search": { "exclude_globs": ["node_modules/**", "target/**"] },
            "steering": {
                "instruction_names": ["CLAUDE.md", "AGENTS.md"],
                "global_roots": [],
                "follow_directory_links": false,
            },
            "capture": { "enabled": false },
        }),
    )
    .expect("narrowing lists and flags");
    let policy = resolved.policy();
    assert_eq!(
        policy.search.exclude_globs,
        ["target/**", "node_modules/**"]
    );
    // Inherited order is kept; a project cannot reorder instruction names.
    assert_eq!(
        policy.steering.instruction_names,
        ["AGENTS.md", "CLAUDE.md"]
    );
    assert!(policy.steering.global_roots.is_empty());
    assert!(!policy.capture.enabled);

    let broadening = [
        json!({ "steering": { "global_roots": ["~", "/srv"] } }),
        json!({ "steering": { "instruction_names": ["README.md"] } }),
        json!({ "steering": { "rule_directories": [".claude/skills"] } }),
        json!({ "steering": { "follow_directory_links": true } }),
        json!({ "search": { "respect_ignore": false } }),
    ];
    for value in broadening {
        let err = narrowed(json!({}), value.clone()).expect_err("broadening");
        assert!(
            err.to_string().contains(&project().to_string()),
            "{value}: {err}"
        );
    }

    let err = narrowed(
        json!({ "capture": { "enabled": false } }),
        json!({ "capture": { "enabled": true } }),
    )
    .expect_err("re-enabling retention is broadening");
    assert!(err.to_string().contains("capture.enabled"), "{err}");
}

#[test]
fn operator_only_fields_cannot_change_in_narrowing_layers() {
    let err = narrowed(json!({}), json!({ "capture": { "host_bytes": 536870912 } }))
        .expect_err("project lowering the shared quota");
    assert!(err.to_string().contains("operator-only"), "{err}");
    let err = narrowed(json!({}), json!({ "capture": { "retention_seconds": 60 } }))
        .expect_err("project changing retention");
    assert!(err.to_string().contains("operator-only"), "{err}");

    narrowed(
        json!({}),
        json!({ "capture": { "host_bytes": 1073741824 } }),
    )
    .expect("restating the operator value");
}

fn write_json(dir: &Path, name: &str, value: &Value) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, value.to_string()).expect("write policy file");
    path
}

#[test]
fn server_policy_precedence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let operator_policy = operator(json!({ "output": { "line_bytes": 4096 } }))
        .expect("operator policy")
        .policy()
        .clone();
    let snapshot = write_snapshot(dir.path(), "session-1", &operator_policy).expect("snapshot");

    // Neither: defaults.
    let neither = load_server_policy(None, None).expect("defaults");
    assert_eq!(neither.policy(), &ToolPolicy::default());

    // Inherited snapshot alone.
    let inherited = load_server_policy(Some(&snapshot), None).expect("snapshot");
    assert_eq!(inherited.policy(), &operator_policy);
    assert_eq!(
        inherited.source("output.line_bytes"),
        Some(&PolicySource::Snapshot {
            path: snapshot.clone()
        })
    );

    // A policy file under a snapshot only narrows it.
    let narrower = write_json(
        dir.path(),
        "narrow.json",
        &json!({ "output": { "line_bytes": 512 } }),
    );
    let resolved = load_server_policy(Some(&snapshot), Some(&narrower)).expect("narrowing");
    assert_eq!(resolved.policy().output.line_bytes, 512);
    assert_eq!(resolved.ceilings().output.line_bytes, 4096);

    let broader = write_json(
        dir.path(),
        "broad.json",
        &json!({ "output": { "line_bytes": 8192 } }),
    );
    let err = load_server_policy(Some(&snapshot), Some(&broader)).expect_err("broadening");
    assert!(
        err.to_string().contains(&format!(
            "policy file {}: output.line_bytes: may only lower",
            broader.display()
        )),
        "{err}"
    );

    // Standalone, the same file is operator policy.
    let standalone = load_server_policy(None, Some(&broader)).expect("standalone");
    assert_eq!(standalone.policy().output.line_bytes, 8192);

    // Configured but unreadable or invalid policy is an error, not defaults.
    let missing = dir.path().join("missing.json");
    assert!(load_server_policy(Some(&missing), None).is_err());
    assert!(load_server_policy(None, Some(&missing)).is_err());
    let partial = write_json(dir.path(), "partial.json", &json!({ "output": {} }));
    let err = load_server_policy(Some(&partial), None).expect_err("incomplete snapshot");
    assert!(
        err.to_string()
            .contains("not a complete tool policy snapshot"),
        "{err}"
    );
    let mut invalid = serde_json::to_value(ToolPolicy::default()).expect("serialize");
    invalid["output"]["result_bytes"] = json!(0);
    let invalid = write_json(dir.path(), "invalid.json", &invalid);
    assert!(load_server_policy(Some(&invalid), None).is_err());
}

#[cfg(unix)]
#[test]
fn snapshots_are_private_and_replaced_atomically() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("policy");
    let first = ToolPolicy::default();
    let path = write_snapshot(&dir, "abc-123", &first).expect("write");
    assert_eq!(path, dir.join("abc-123.json"));
    let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o400);
    assert_eq!(read_snapshot(&path).expect("read"), first);

    let mut second = ToolPolicy::default();
    second.output.line_bytes = 100;
    write_snapshot(&dir, "abc-123", &second).expect("rewrite");
    assert_eq!(read_snapshot(&path).expect("read"), second);
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(leftovers, ["abc-123.json"]);

    for key in ["", "../escape", ".hidden", "a/b"] {
        assert!(write_snapshot(&dir, key, &first).is_err(), "{key:?}");
    }
}

#[test]
fn per_call_requests_stay_within_the_ceiling() {
    let ceiling = 16384;
    let none = requested_limit(None, ceiling).expect("default");
    assert_eq!((none.value, none.clamped), (ceiling, false));
    let lower = requested_limit(Some(100), ceiling).expect("lower");
    assert_eq!((lower.value, lower.clamped), (100, false));
    let higher = requested_limit(Some(1 << 30), ceiling).expect("higher");
    assert_eq!((higher.value, higher.clamped), (ceiling, true));
    assert!(requested_limit(Some(0), ceiling).is_err());
}
