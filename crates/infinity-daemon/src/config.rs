use infinity_agent_core::tools::config::{ToolSetConfig, ToolsConfig};
use infinity_tool_output::{FieldReport, PolicySource, ResolvedToolPolicy, ToolPolicyLayer};
use serde::Serialize;
use std::path::{Path, PathBuf};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub fn user_config_path() -> Result<PathBuf, BoxError> {
    let home = dirs::home_dir().ok_or("could not determine home directory")?;
    Ok(home.join(".infinity").join("rap.json"))
}

/// Path to the model providers config: `~/.infinity/providers.json`.
pub fn providers_config_path() -> Result<PathBuf, BoxError> {
    let home = dirs::home_dir().ok_or("could not determine home directory")?;
    Ok(home.join(".infinity").join("providers.json"))
}

/// Directory of per-session effective tool-policy snapshots:
/// `~/.infinity/policy`. Never under a session's cwd, so project files
/// cannot replace a snapshot.
pub fn policy_snapshot_dir() -> Result<PathBuf, BoxError> {
    let home = dirs::home_dir().ok_or("could not determine home directory")?;
    Ok(home.join(".infinity").join("policy"))
}

/// The storage root for raw tool output retained for retrieval:
/// `~/.infinity/outputs`. Never under a session's cwd.
pub fn capture_root_dir() -> Result<PathBuf, BoxError> {
    let home = dirs::home_dir().ok_or("could not determine home directory")?;
    Ok(home.join(".infinity").join("outputs"))
}

pub fn load_config(path: &Path) -> Result<ToolsConfig, BoxError> {
    ToolsConfig::from_file(path)
}

/// The RAP config files that apply to a cwd, each read once: the project
/// config `<cwd>/.infinity/rap.json` and the optional user-level config.
pub struct RapConfigFiles {
    pub local: Option<(PathBuf, ToolsConfig)>,
    pub user: Option<(PathBuf, ToolsConfig)>,
}

/// Read the project and user RAP configs for `cwd`. Missing files are
/// skipped; unreadable or invalid files are errors.
pub fn read_rap_config_files(
    cwd: &Path,
    user_config_path: Option<&Path>,
) -> Result<RapConfigFiles, BoxError> {
    let read = |path: PathBuf| -> Result<Option<(PathBuf, ToolsConfig)>, BoxError> {
        if !path.exists() {
            return Ok(None);
        }
        let config = load_config(&path)?;
        Ok(Some((path, config)))
    };
    Ok(RapConfigFiles {
        local: read(cwd.join(".infinity").join("rap.json"))?,
        user: user_config_path
            .map(Path::to_path_buf)
            .map(read)
            .transpose()?
            .flatten(),
    })
}

impl RapConfigFiles {
    /// Resolve the effective tool policy: built-in defaults, then the user
    /// config's `tool_policy` (operator values), then the project config's
    /// `tool_policy`, which may only narrow them.
    pub fn tool_policy(&self) -> Result<ResolvedToolPolicy, infinity_tool_output::PolicyError> {
        fn layer(
            file: &Option<(PathBuf, ToolsConfig)>,
            source: fn(PathBuf) -> PolicySource,
        ) -> Option<(PolicySource, &ToolPolicyLayer)> {
            let (path, config) = file.as_ref()?;
            Some((source(path.clone()), config.tool_policy.as_ref()?))
        }
        let user = layer(&self.user, |path| PolicySource::User { path });
        let project = layer(&self.local, |path| PolicySource::Project { path });
        ResolvedToolPolicy::resolve(user.as_slice(), project.as_slice())
    }

    /// Merge the toolsets: the project config's entries first, then the
    /// user config's entries whose ids are not already present. Returns a
    /// human-readable line describing which config source(s) were used (for
    /// display to clients) and the merged config — `None` when neither
    /// source exists. The merged config carries no `tool_policy`; resolve it
    /// with [`tool_policy`](Self::tool_policy).
    pub fn into_merged(self) -> (String, Option<ToolsConfig>) {
        let (info, merged) = match (self.local, self.user) {
            (None, None) => (
                "Neither local nor user RAP configs exist, using empty config",
                None,
            ),
            (None, Some((_, c))) => ("Using user config", Some(c)),
            (Some((_, c)), None) => ("Using local config", Some(c)),
            (Some((_, mut l)), Some((_, u))) => {
                l.merge(u);
                ("Both local and user RAP configs exist, merging", Some(l))
            }
        };
        let merged = merged.map(|mut c| {
            c.tool_policy = None;
            c
        });
        (info.to_owned(), merged)
    }
}

/// Load the merged RAP config for `cwd`: the cwd-local `.infinity/rap.json`
/// merged with the optional user-level config. Returns a human-readable line
/// describing which config source(s) were used (for display to clients) and
/// the merged config — `None` when neither source exists.
///
/// This is the single place the local/user merge semantics live; both the
/// lazily managed per-session servers and the migration flows go through it.
pub fn load_merged_rap_config(
    cwd: &Path,
    user_config_path: Option<&Path>,
) -> Result<(String, Option<ToolsConfig>), BoxError> {
    Ok(read_rap_config_files(cwd, user_config_path)?.into_merged())
}

// ── Tool policy readback ─────────────────────────────────────────────────────

/// The effective tool policy for a cwd, with its sources, ceilings and the
/// configured tool servers it reaches — what `infinity tools policy`
/// prints. Built from the same reads and resolution the daemon uses when it
/// starts a session's tool servers.
#[derive(Debug, Serialize)]
pub struct ToolPolicyReport {
    pub cwd: PathBuf,
    pub valid: bool,
    /// The config files consulted, in precedence order.
    pub sources: Vec<PolicySourceReport>,
    /// Every field with its value, unit, ceiling and source. Empty when the
    /// policy is invalid.
    pub fields: Vec<FieldReport>,
    /// Where the daemon writes this policy's session snapshots.
    pub snapshot_dir: Option<PathBuf>,
    /// How each configured tool server receives the policy.
    pub consumers: Vec<PolicyConsumerReport>,
    /// Configuration errors; a non-empty list means tools would not start.
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PolicySourceReport {
    /// `user` (operator values) or `project` (may only narrow).
    pub kind: &'static str,
    pub path: PathBuf,
    pub exists: bool,
    pub has_tool_policy: bool,
}

#[derive(Debug, Serialize)]
pub struct PolicyConsumerReport {
    pub id: Option<String>,
    /// The `tool_sets` entry type, e.g. `toolset_command`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub delivery: PolicyDelivery,
}

/// How a tool server receives the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDelivery {
    /// A command server started by the daemon: the snapshot path is passed
    /// in `INFINITY_TOOL_POLICY_FILE`, so the server can bound its own
    /// output.
    Snapshot,
    /// An external or MCP server the daemon cannot pass the policy to; only
    /// the daemon's own history admission applies.
    AdmissionOnly,
}

impl PolicyDelivery {
    pub fn for_tool_set(tool_set: &ToolSetConfig) -> Self {
        match tool_set {
            ToolSetConfig::ToolsetCommand { .. } => PolicyDelivery::Snapshot,
            ToolSetConfig::ToolsetServer { .. }
            | ToolSetConfig::McpServer { .. }
            | ToolSetConfig::HttpMcpServer { .. } => PolicyDelivery::AdmissionOnly,
        }
    }
}

/// Build the [`ToolPolicyReport`] for `cwd`. Starts no tools and makes no
/// network or model calls.
pub fn tool_policy_report(
    cwd: &Path,
    user_config_path: Option<&Path>,
    snapshot_dir: Option<&Path>,
) -> ToolPolicyReport {
    let source = |kind, path: PathBuf, file: Option<&(PathBuf, ToolsConfig)>| PolicySourceReport {
        kind,
        exists: file.is_some(),
        has_tool_policy: file.is_some_and(|(_, c)| c.tool_policy.is_some()),
        path,
    };
    let mut report = ToolPolicyReport {
        cwd: cwd.to_owned(),
        valid: false,
        sources: Vec::new(),
        fields: Vec::new(),
        snapshot_dir: snapshot_dir.map(Path::to_path_buf),
        consumers: Vec::new(),
        diagnostics: Vec::new(),
    };

    let files = match read_rap_config_files(cwd, user_config_path) {
        Ok(files) => files,
        Err(e) => {
            report.diagnostics.push(e.to_string());
            return report;
        }
    };
    if let Some(path) = user_config_path {
        report
            .sources
            .push(source("user", path.to_owned(), files.user.as_ref()));
    }
    report.sources.push(source(
        "project",
        cwd.join(".infinity").join("rap.json"),
        files.local.as_ref(),
    ));

    match files.tool_policy() {
        Ok(policy) => {
            report.valid = true;
            report.fields = policy.fields();
        }
        Err(e) => report.diagnostics.push(e.to_string()),
    }
    let (_, merged) = files.into_merged();
    report.consumers = merged
        .map(|c| c.tool_sets)
        .unwrap_or_default()
        .iter()
        .map(|tool_set| PolicyConsumerReport {
            id: tool_set.id().map(str::to_owned),
            kind: match tool_set {
                ToolSetConfig::ToolsetServer { .. } => "toolset_server",
                ToolSetConfig::ToolsetCommand { .. } => "toolset_command",
                ToolSetConfig::McpServer { .. } => "mcp_server",
                ToolSetConfig::HttpMcpServer { .. } => "http_mcp_server",
            },
            delivery: PolicyDelivery::for_tool_set(tool_set),
        })
        .collect();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Dirs {
        _root: tempfile::TempDir,
        cwd: PathBuf,
        user: PathBuf,
    }

    fn dirs(user: Option<serde_json::Value>, project: Option<serde_json::Value>) -> Dirs {
        let root = tempfile::tempdir().expect("tempdir");
        let cwd = root.path().join("project");
        let user_path = root.path().join("home").join(".infinity").join("rap.json");
        for (path, value) in [
            (user_path.clone(), user),
            (cwd.join(".infinity").join("rap.json"), project),
        ] {
            std::fs::create_dir_all(path.parent().expect("config has a parent"))
                .expect("create config dir");
            if let Some(value) = value {
                std::fs::write(&path, value.to_string()).expect("write config");
            }
        }
        Dirs {
            _root: root,
            cwd,
            user: user_path,
        }
    }

    fn resolve(d: &Dirs) -> Result<ResolvedToolPolicy, String> {
        read_rap_config_files(&d.cwd, Some(&d.user))
            .map_err(|e| e.to_string())?
            .tool_policy()
            .map_err(|e| e.to_string())
    }

    #[test]
    fn tool_policy_user_sets_and_project_narrows() {
        let d = dirs(
            Some(json!({
                "tool_sets": [],
                "tool_policy": {
                    "output": { "line_bytes": 4096 },
                    "steering": { "global_roots": ["~", "/srv/shared"] },
                },
            })),
            Some(json!({
                "tool_sets": [],
                "tool_policy": {
                    "output": { "line_bytes": 1000 },
                    "steering": { "global_roots": ["/srv/shared"] },
                    "search": { "exclude_globs": ["generated/**"] },
                },
            })),
        );
        let resolved = resolve(&d).expect("valid policy");
        let policy = resolved.policy();
        assert_eq!(policy.output.line_bytes, 1000);
        assert_eq!(resolved.ceilings().output.line_bytes, 4096);
        assert_eq!(policy.steering.global_roots, ["/srv/shared"]);
        assert_eq!(policy.search.exclude_globs, ["generated/**"]);
        assert_eq!(
            resolved.source("output.line_bytes"),
            Some(&PolicySource::Project {
                path: d.cwd.join(".infinity").join("rap.json")
            })
        );
        assert_eq!(
            resolved.source("output.result_bytes"),
            Some(&PolicySource::Default)
        );
    }

    #[test]
    fn tool_policy_project_cannot_broaden_or_zero() {
        let user = json!({ "tool_sets": [], "tool_policy": { "output": { "line_bytes": 1024 } } });
        let project_path = |d: &Dirs| d.cwd.join(".infinity").join("rap.json");
        for project_policy in [
            json!({ "output": { "line_bytes": 1025 } }),
            json!({ "output": { "line_bytes": 0 } }),
            json!({ "steering": { "global_roots": ["~", "/"] } }),
            json!({ "steering": { "follow_directory_links": true } }),
            json!({ "capture": { "host_bytes": 1024 } }),
        ] {
            let d = dirs(
                Some(user.clone()),
                Some(json!({ "tool_sets": [], "tool_policy": project_policy })),
            );
            let err = resolve(&d).expect_err("broadening project policy");
            assert!(
                err.starts_with(&format!(
                    "project config {}: tool_policy.",
                    project_path(&d).display()
                )),
                "{project_policy}: {err}"
            );
        }
    }

    #[test]
    fn tool_policy_invalid_user_value_fails_with_field_path() {
        let d = dirs(
            Some(json!({ "tool_sets": [], "tool_policy": { "output": { "result_bytes": -1 } } })),
            None,
        );
        let err = resolve(&d).expect_err("negative byte count");
        assert!(
            err.starts_with(&format!(
                "{}: tool_policy: output.result_bytes: expected a non-negative integer",
                d.user.display()
            )),
            "{err}"
        );
    }

    #[test]
    fn tool_policy_report_matches_resolution_and_consumers() {
        let d = dirs(
            Some(json!({
                "tool_sets": [
                    { "type": "toolset_command", "command": "sandbox-local", "id": "sandbox-local" },
                    { "type": "mcp_server", "name": "docs", "command": ["docs-mcp"], "id": "docs" },
                ],
                "tool_policy": { "search": { "match_lines": 40 } },
            })),
            Some(json!({
                "tool_sets": [{ "type": "toolset_server", "server_url": "http://127.0.0.1:1" }],
                "tool_policy": { "search": { "match_lines": 20 } },
            })),
        );
        let report = tool_policy_report(&d.cwd, Some(&d.user), None);
        assert!(report.valid, "{:?}", report.diagnostics);
        assert_eq!(
            report.fields,
            resolve(&d).expect("valid policy").fields(),
            "readback is the resolution the daemon uses"
        );
        let match_lines = report
            .fields
            .iter()
            .find(|f| f.path == "search.match_lines")
            .expect("match_lines reported");
        assert_eq!(
            (match_lines.value.clone(), match_lines.ceiling.clone()),
            (json!(20), json!(40))
        );
        assert_eq!(
            report
                .sources
                .iter()
                .map(|s| (s.kind, s.exists, s.has_tool_policy))
                .collect::<Vec<_>>(),
            [("user", true, true), ("project", true, true)]
        );
        assert_eq!(
            report
                .consumers
                .iter()
                .map(|c| (c.kind, c.delivery))
                .collect::<Vec<_>>(),
            [
                ("toolset_server", PolicyDelivery::AdmissionOnly),
                ("toolset_command", PolicyDelivery::Snapshot),
                ("mcp_server", PolicyDelivery::AdmissionOnly),
            ]
        );

        let broken = dirs(
            None,
            Some(json!({ "tool_sets": [], "tool_policy": { "output": { "result_bytes": 0 } } })),
        );
        let report = tool_policy_report(&broken.cwd, Some(&broken.user), None);
        assert!(!report.valid);
        assert!(report.fields.is_empty());
        assert_eq!(report.diagnostics.len(), 1, "{:?}", report.diagnostics);
    }

    #[test]
    fn tool_policy_is_not_part_of_the_merged_toolsets() {
        let d = dirs(
            Some(json!({ "tool_sets": [], "tool_policy": { "output": { "line_bytes": 100 } } })),
            Some(json!({ "tool_sets": [], "tool_policy": { "output": { "line_bytes": 100 } } })),
        );
        let (info, merged) = load_merged_rap_config(&d.cwd, Some(&d.user)).expect("load");
        assert_eq!(info, "Both local and user RAP configs exist, merging");
        assert!(merged.expect("merged config").tool_policy.is_none());
    }
}
