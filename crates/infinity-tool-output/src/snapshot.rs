//! Effective-policy snapshots and how tool servers load their policy.
//!
//! The daemon resolves a session's policy, writes it once as an owner-only
//! snapshot, and passes the snapshot's path to command tool servers in
//! [`POLICY_FILE_ENV`]. A server started with `--policy-file` under a daemon
//! may only narrow the inherited snapshot; a standalone server uses its
//! `--policy-file` as operator policy. Defaults apply only when neither
//! exists. A configured policy that cannot be read or validated is an error,
//! never a fallback to defaults.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::policy::ToolPolicy;
use crate::resolve::{PolicyError, PolicySource, ResolvedToolPolicy, ToolPolicyLayer};

/// Environment variable carrying the path of the daemon's effective-policy
/// snapshot to command tool servers.
pub const POLICY_FILE_ENV: &str = "INFINITY_TOOL_POLICY_FILE";

/// Write `policy` as the immutable snapshot `<dir>/<key>.json` and return
/// its path.
///
/// `dir` is created owner-only (`0700`); the snapshot is written to a new
/// owner-read-only (`0400`) file and renamed into place, so a reader never
/// sees a partial snapshot and a file a server already read is never
/// modified. `key` (a session id) must be a plain file-name stem.
pub fn write_snapshot(dir: &Path, key: &str, policy: &ToolPolicy) -> Result<PathBuf, PolicyError> {
    let valid_key = !key.is_empty()
        && !key.starts_with('.')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid_key {
        return Err(PolicyError::File {
            path: dir.to_owned(),
            message: format!("invalid snapshot key {key:?}"),
        });
    }
    let io_error = |path: &Path, e: std::io::Error| PolicyError::File {
        path: path.to_owned(),
        message: e.to_string(),
    };

    create_private_dir(dir).map_err(|e| io_error(dir, e))?;
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".{key}.{}.{}.tmp",
        std::process::id(),
        NEXT_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let json = serde_json::to_vec_pretty(policy).expect("bug: ToolPolicy serializes to JSON");

    let path = dir.join(format!("{key}.json"));
    let written = (|| {
        let mut file = new_private_file(&tmp)?;
        file.write_all(&json)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = written {
        if let Err(cleanup) = std::fs::remove_file(&tmp)
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            return Err(io_error(
                &tmp,
                std::io::Error::other(format!("{e}; removing the partial snapshot: {cleanup}")),
            ));
        }
        return Err(io_error(&path, e));
    }
    Ok(path)
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // An existing directory keeps its mode under `create`; tighten it.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
}

#[cfg(not(unix))]
fn new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn read(path: &Path) -> Result<String, PolicyError> {
    std::fs::read_to_string(path).map_err(|e| PolicyError::File {
        path: path.to_owned(),
        message: e.to_string(),
    })
}

/// Read a complete effective-policy snapshot. Every field must be present.
pub fn read_snapshot(path: &Path) -> Result<ToolPolicy, PolicyError> {
    serde_json::from_str(&read(path)?).map_err(|e| PolicyError::File {
        path: path.to_owned(),
        message: format!("not a complete tool policy snapshot: {e}"),
    })
}

/// Read a partial policy file (the same shape as a RAP config's
/// `tool_policy` object).
pub fn read_policy_file(path: &Path) -> Result<ToolPolicyLayer, PolicyError> {
    ToolPolicyLayer::from_json(&read(path)?).map_err(|message| PolicyError::File {
        path: path.to_owned(),
        message,
    })
}

/// Load a tool server's effective policy from an inherited snapshot path
/// (the value of [`POLICY_FILE_ENV`]) and its optional `--policy-file`.
pub fn load_server_policy(
    inherited: Option<&Path>,
    policy_file: Option<&Path>,
) -> Result<ResolvedToolPolicy, PolicyError> {
    let file_layer = policy_file
        .map(|path| Ok::<_, PolicyError>((path, read_policy_file(path)?)))
        .transpose()?;
    let file_layer = file_layer.as_ref().map(|(path, layer)| {
        (
            PolicySource::PolicyFile {
                path: path.to_path_buf(),
            },
            layer,
        )
    });
    match inherited {
        Some(snapshot_path) => {
            let snapshot = read_snapshot(snapshot_path)?;
            ResolvedToolPolicy::inherit(
                &snapshot,
                PolicySource::Snapshot {
                    path: snapshot_path.to_owned(),
                },
                file_layer.as_slice(),
            )
        }
        None => ResolvedToolPolicy::resolve(file_layer.as_slice(), &[]),
    }
}

/// [`load_server_policy`] with the inherited snapshot taken from the
/// process environment. An empty [`POLICY_FILE_ENV`] is an error.
pub fn load_server_policy_from_env(
    policy_file: Option<&Path>,
) -> Result<ResolvedToolPolicy, PolicyError> {
    let inherited = inherited_snapshot_path(std::env::var_os(POLICY_FILE_ENV))?;
    load_server_policy(inherited.as_deref(), policy_file)
}

fn inherited_snapshot_path(value: Option<OsString>) -> Result<Option<PathBuf>, PolicyError> {
    match value {
        Some(v) if v.is_empty() => Err(PolicyError::File {
            path: PathBuf::new(),
            message: format!("{POLICY_FILE_ENV} is set but empty"),
        }),
        v => Ok(v.map(PathBuf::from)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_inherited_variable_is_an_error() {
        assert!(inherited_snapshot_path(Some(OsString::new())).is_err());
        assert_eq!(
            inherited_snapshot_path(None).expect("unset is allowed"),
            None
        );
    }
}
