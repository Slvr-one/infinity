use clap::Parser;
use tracing_subscriber::EnvFilter;

use sandbox_local::backend::LocalBackend;
use sandbox_local::metadata::FileMetadataStore;
use sandbox_local::server::run_server;

use infinity_tool_output::capture::{CAPTURE_DIR_ENV, CaptureStore, default_capture_root};
use sandbox_core::server::OutputSettings;

#[derive(Parser)]
#[command(about = "Local sandbox RAP server")]
struct Args {
    /// Port to listen on
    #[arg(short, long, default_value_t = 3001)]
    port: u16,

    /// Enable sandbox filesystem write restrictions (macOS sandbox-exec / Linux bwrap).
    /// Enabled by default; use --no-enable-sandbox to disable.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    enable_sandbox: bool,

    /// Directory for sandbox metadata files (group_id.json).
    /// Defaults to `./sandbox` (relative to the working directory).
    #[arg(long)]
    metadata_dir: Option<std::path::PathBuf>,

    /// Tool-output policy file (JSON, the shape of a RAP config's
    /// `tool_policy`). Standalone, it sets the policy; under a daemon (which
    /// passes its snapshot in `INFINITY_TOOL_POLICY_FILE`) it may only
    /// narrow the inherited policy.
    #[arg(long)]
    policy_file: Option<std::path::PathBuf>,

    /// Storage root for retained raw command output. Defaults to
    /// `$INFINITY_TOOL_OUTPUT_DIR` (set by the daemon), then
    /// `~/.infinity/outputs`.
    #[arg(long)]
    capture_dir: Option<std::path::PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Args::parse();

    let metadata_dir = args.metadata_dir.unwrap_or_else(|| {
        std::env::current_dir()
            .expect("failed to get current directory")
            .join("sandbox")
    });

    // When RAP_EMBEDDED is set, log to the metadata dir; otherwise use CWD.
    let embedded = std::env::var("RAP_EMBEDDED").is_ok();
    let log_path = if embedded {
        std::fs::create_dir_all(&metadata_dir).ok();
        metadata_dir.join("rap-sandbox.log")
    } else {
        std::path::PathBuf::from("./rap-sandbox.log")
    };

    let log_file = std::fs::File::create(&log_path).expect("failed to create rap-sandbox.log");

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::sync::Mutex::new(log_file))
        .with_ansi(false)
        .init();

    // A configured policy that cannot be loaded stops startup (before the
    // port is reported); it never falls back to defaults.
    let tool_policy =
        infinity_tool_output::load_server_policy_from_env(args.policy_file.as_deref())
            .inspect_err(|e| tracing::error!("{e}"))?;
    tracing::info!(
        "effective tool policy: {}",
        serde_json::to_string(tool_policy.policy()).expect("bug: ToolPolicy serializes to JSON")
    );

    let output = OutputSettings {
        capture: open_capture_store(args.capture_dir, tool_policy.policy()),
        policy: tool_policy.policy().clone(),
    };

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let backend = LocalBackend::new(args.enable_sandbox);
            let metadata = FileMetadataStore::new(metadata_dir);
            run_server(backend, metadata, args.port, output).await
        })
}

/// Open the raw-output capture store, or run without retention (with a
/// logged diagnostic) when it is disabled or cannot be opened.
fn open_capture_store(
    flag: Option<std::path::PathBuf>,
    policy: &infinity_tool_output::ToolPolicy,
) -> Option<CaptureStore> {
    if !policy.capture.enabled {
        tracing::info!("raw output retention is disabled by policy");
        return None;
    }
    let root = flag
        .or_else(|| std::env::var_os(CAPTURE_DIR_ENV).map(std::path::PathBuf::from))
        .or_else(default_capture_root);
    let Some(root) = root else {
        tracing::error!("raw output retention is off: no capture directory and no HOME");
        return None;
    };
    let store = match CaptureStore::open(&root, &policy.capture) {
        Ok(store) => store,
        Err(e) => {
            tracing::error!("raw output retention is off: {e}");
            return None;
        }
    };
    match store.reconcile() {
        Ok(report) => tracing::info!("capture store {}: {report:?}", root.display()),
        Err(e) => tracing::error!(
            "capture store {}: reconciliation failed: {e}",
            root.display()
        ),
    }
    Some(store)
}
