use infinity_tool_output::ToolPolicyLayer;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Configuration for a single toolset server entry.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolSetConfig {
    /// RAP toolset server — tools are loaded via `.well-known/rap-toolset`.
    ToolsetServer {
        server_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// RAP toolset server launched via a CLI command.
    /// The command is spawned with `RAP_EMBEDDED=1` and must emit a JSON
    /// object on stdout containing `{ "port": <u16> }` once it is ready.
    ToolsetCommand {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        crate_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        git: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// MCP server proxied behind RAP. The CLI spawns the command as a stdio
    /// subprocess and runs an in-process RAP server that translates between
    /// the two protocols.
    McpServer {
        name: String,
        command: Vec<String>,
        #[serde(default)]
        env: HashMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
    /// Remote MCP server over HTTP, proxied behind RAP.
    HttpMcpServer {
        name: String,
        url: String,
        #[serde(default)]
        headers: HashMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<String>,
    },
}

impl ToolSetConfig {
    /// Optional identifier used for deduplication during config merging.
    pub fn id(&self) -> Option<&str> {
        match self {
            ToolSetConfig::ToolsetServer { id, .. }
            | ToolSetConfig::ToolsetCommand { id, .. }
            | ToolSetConfig::McpServer { id, .. }
            | ToolSetConfig::HttpMcpServer { id, .. } => id.as_deref(),
        }
    }
}

/// JSON object emitted on stdout by a command-based RAP server at startup.
#[derive(Debug, Deserialize)]
pub struct CommandServerReady {
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ToolsConfig {
    pub tool_sets: Vec<ToolSetConfig>,
    /// Tool-output policy layer. In the user config it sets operator values;
    /// in a project config it may only narrow them. Resolved separately from
    /// [`merge`](Self::merge) (see `infinity_tool_output::ResolvedToolPolicy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_policy: Option<ToolPolicyLayer>,
}

impl ToolsConfig {
    pub fn empty() -> Self {
        Self {
            tool_sets: Vec::new(),
            tool_policy: None,
        }
    }

    /// Append `other`'s toolsets whose ids are not already present. Only
    /// toolsets are merged: `self.tool_policy` is kept as is, because tool
    /// policy layers have their own precedence (a project layer may only
    /// narrow the user layer) and are resolved from each file separately.
    pub fn merge(&mut self, other: ToolsConfig) {
        let existing_ids: std::collections::HashSet<String> = self
            .tool_sets
            .iter()
            .filter_map(|ts| ts.id().map(|s| s.to_owned()))
            .collect();
        for ts in other.tool_sets {
            if let Some(id) = ts.id()
                && existing_ids.contains(id)
            {
                continue;
            }
            self.tool_sets.push(ts);
        }
    }

    pub fn add_installed_command(
        &mut self,
        command: String,
        crate_name: String,
        git: Option<String>,
        path: Option<String>,
    ) {
        self.tool_sets.push(ToolSetConfig::ToolsetCommand {
            id: Some(crate_name.clone()),
            command,
            crate_name: Some(crate_name),
            git,
            path,
        });
    }

    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let config_str = std::env::var("TOOLS_CONFIG")?;
        let config = serde_json::from_str(&config_str)?;
        Ok(config)
    }

    /// Read a config file. Errors name the file and the path of the
    /// offending field (e.g. `tool_policy: output.result_bytes: ...`).
    pub fn from_file(
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let mut de = serde_json::Deserializer::from_str(&content);
        let config = serde_path_to_error::deserialize(&mut de).map_err(|e| {
            let field = e.path().to_string();
            if field == "." {
                format!("{}: {}", path.display(), e.inner())
            } else {
                format!("{}: {field}: {}", path.display(), e.inner())
            }
        })?;
        de.end().map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(config)
    }

    /// Extract server URLs from entries that already have a URL: (url, id).
    pub fn toolset_server_urls(&self) -> Vec<(String, Option<String>)> {
        self.tool_sets
            .iter()
            .filter_map(|ts| match ts {
                ToolSetConfig::ToolsetServer { server_url, id, .. } => {
                    Some((server_url.clone(), id.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Return toolset commands that have installation source info (for `rap update`).
    pub fn installable_commands(&self) -> Vec<(String, String, Option<String>, Option<String>)> {
        self.tool_sets
            .iter()
            .filter_map(|ts| match ts {
                ToolSetConfig::ToolsetCommand {
                    command,
                    crate_name: Some(cn),
                    git,
                    path,
                    ..
                } => Some((command.clone(), cn.clone(), git.clone(), path.clone())),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_config(dir: &std::path::Path, json: serde_json::Value) -> std::path::PathBuf {
        let path = dir.join("rap.json");
        std::fs::write(&path, json.to_string()).expect("write config");
        path
    }

    #[test]
    fn tool_policy_round_trips_through_tools_config() {
        let json = serde_json::json!({
            "tool_sets": [],
            "tool_policy": { "output": { "result_bytes": 32768 } },
        });
        let config: ToolsConfig = serde_json::from_value(json.clone()).expect("parse config");
        assert!(config.tool_policy.is_some());
        // Rewriting a config (as `infinity rap install` does) keeps the policy.
        assert_eq!(serde_json::to_value(&config).expect("serialize"), json);

        // A config without a policy is written back without one.
        let plain = serde_json::json!({ "tool_sets": [] });
        let config: ToolsConfig = serde_json::from_value(plain.clone()).expect("parse config");
        assert_eq!(serde_json::to_value(&config).expect("serialize"), plain);
    }

    #[test]
    fn tool_policy_errors_name_file_and_field() {
        let dir = std::env::temp_dir().join(format!("tool-policy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let cases = [
            (
                serde_json::json!({ "tool_sets": [], "tool_policy": { "output": { "result_bytes": "64KB" } } }),
                "tool_policy: output.result_bytes: expected an integer count of bytes without a unit suffix",
            ),
            (
                serde_json::json!({ "tool_sets": [], "tool_policy": { "output": { "results": 1 } } }),
                "tool_policy: output: unknown policy field `results`",
            ),
        ];
        for (json, expected) in cases {
            let path = write_config(&dir, json);
            let err = ToolsConfig::from_file(&path)
                .expect_err("invalid tool policy")
                .to_string();
            assert!(
                err.starts_with(&format!("{}: {expected}", path.display())),
                "{err}"
            );
        }
        std::fs::remove_dir_all(&dir).expect("remove dir");
    }

    #[test]
    fn tool_policy_is_not_merged_with_toolsets() {
        let mut project: ToolsConfig = serde_json::from_value(serde_json::json!({
            "tool_sets": [{ "type": "toolset_server", "server_url": "http://a", "id": "a" }],
            "tool_policy": { "output": { "line_bytes": 1024 } },
        }))
        .expect("parse project config");
        let user: ToolsConfig = serde_json::from_value(serde_json::json!({
            "tool_sets": [
                { "type": "toolset_server", "server_url": "http://other", "id": "a" },
                { "type": "toolset_server", "server_url": "http://b", "id": "b" },
            ],
            "tool_policy": { "output": { "line_bytes": 4096 } },
        }))
        .expect("parse user config");
        let project_policy = project.tool_policy.clone();
        project.merge(user);
        assert_eq!(
            project.toolset_server_urls(),
            [
                ("http://a".to_owned(), Some("a".to_owned())),
                ("http://b".to_owned(), Some("b".to_owned())),
            ]
        );
        assert_eq!(project.tool_policy, project_policy);
    }
}
