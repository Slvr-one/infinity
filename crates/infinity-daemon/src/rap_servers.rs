//! Lazy, daemon-managed RAP tool servers.
//!
//! The daemon runs one agent system for its whole lifetime; sessions are just
//! groups of threads sharing a working directory. What *does* start and stop
//! with session activity are the session's RAP tool servers. This module
//! makes that lifecycle lazy:
//!
//! - A session's toolset is resolved the first time one of its threads runs a
//!   step (via [`SessionRapManager`]'s [`ThreadConfigSource`] impl): the
//!   configured servers are booted, their manifests fetched, and one
//!   [`ManagedRapTool`] built per remote tool definition.
//! - When the session goes idle (no live thread drivers, no keep-alive
//!   client), the daemon calls [`SessionRapManager::shutdown_session`], which
//!   stops the server processes but keeps the cached tool definitions.
//! - The next tool invocation boots the server back up transparently
//!   ([`ManagedRapServer::invoke_endpoint`]), so shutting servers down is
//!   always safe — there is no teardown/wakeup race to coordinate.
//!
//! Migration flows boot the same configured servers eagerly (outside any
//! session) via [`boot_migration_servers`], pairing source and destination
//! servers by config id and consulting each manifest's `needsMigration`
//! flag.

use infinity_agent_core::ThreadId;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use async_trait::async_trait;
use infinity_agent_core::system::local::ChannelSender;
use infinity_agent_core::system::{ThreadConfig, ThreadConfigSource};
use infinity_agent_core::tools::Tool;
use infinity_agent_core::tools::config::ToolSetConfig;
use infinity_agent_core::tools::rap_tool::{
    RapInvocationParams, RapToolDescriptor, invoke_rap_tool,
};
use infinity_agent_core::tools::read_tool_output::ReadToolOutputTool;
use infinity_protocol::DaemonMessage;
use infinity_tool_output::ToolPolicy;
use infinity_tool_output::capture::{CAPTURE_DIR_ENV, CaptureReader};
use rap_client::http::{HttpClient, SimpleHttpClient};
use rap_client::notifier::RapNotifier;
use rap_protocol::ToolsetManifest;

use crate::memory_store::PersistentConversationStore;
use crate::session::SessionStoreHandle;
use crate::session::observer::SubscriberMap;
use crate::{config, mcp_proxy, set_title_tool};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

// ── ManagedRapServer ─────────────────────────────────────────────────────────

/// How to bring a configured RAP server up.
enum ServerSpec {
    /// A command spawned as a child process (`RAP_EMBEDDED=1`), given the
    /// session's effective tool-policy snapshot in `INFINITY_TOOL_POLICY_FILE`
    /// and the raw-output storage root in `INFINITY_TOOL_OUTPUT_DIR`.
    Command {
        command: String,
        cwd: PathBuf,
        policy_file: PathBuf,
        capture_dir: PathBuf,
    },
    /// A stdio MCP server proxied behind an in-process RAP server. The proxy
    /// owns the child process; it is booted once and kept for the daemon's
    /// lifetime.
    Mcp {
        name: String,
        command: Vec<String>,
        env: HashMap<String, String>,
    },
    /// A remote MCP server proxied behind an in-process RAP server.
    HttpMcp {
        name: String,
        url: String,
        headers: HashMap<String, String>,
    },
    /// A pre-existing external server URL; never started or stopped by us.
    External { url: String },
}

#[expect(
    clippy::large_enum_variant,
    reason = "at most a handful of servers exist per session"
)]
enum ServerState {
    Down,
    Up {
        base_url: String,
        /// The server's manifest, fetched once per boot. (The invocation
        /// endpoint changes across reboots since command servers get a
        /// fresh port.)
        manifest: ToolsetManifest,
        /// The child process for command-based servers (killed on shutdown).
        child: Option<tokio::process::Child>,
        /// The accept-loop task of an in-process MCP proxy. Stored for
        /// ownership: unlike command servers, MCP servers may hold state
        /// that lives only as long as their process (RAP servers persist
        /// state via the thread ID, but MCP has no such contract), so
        /// [`shutdown`](ManagedRapServer::shutdown) leaves proxies running
        /// rather than restarting them across session idles. The task is
        /// only ever aborted to tear down a half-booted proxy (manifest
        /// fetch failure) before it is stored here.
        #[expect(dead_code, reason = "held for ownership; never polled")]
        task: Option<tokio::task::JoinHandle<()>>,
    },
}

/// A handle to one configured RAP server that the daemon can boot lazily and
/// shut down at will. Tools hold an `Arc` to it and call
/// [`invoke_endpoint`](Self::invoke_endpoint) per invocation, so a server
/// stopped while its session idled reboots transparently on the next call.
pub struct ManagedRapServer {
    /// Config id (for migration bookkeeping), when present.
    pub config_id: Option<String>,
    session_id: ThreadId,
    spec: ServerSpec,
    state: tokio::sync::Mutex<ServerState>,
}

impl ManagedRapServer {
    fn new(session_id: ThreadId, config_id: Option<String>, spec: ServerSpec) -> Self {
        Self {
            config_id,
            session_id,
            spec,
            state: tokio::sync::Mutex::new(ServerState::Down),
        }
    }

    /// The server's base URL if it is currently up.
    pub async fn current_base_url(&self) -> Option<String> {
        match &*self.state.lock().await {
            ServerState::Up { base_url, .. } => Some(base_url.clone()),
            ServerState::Down => None,
        }
    }

    /// Boot the server if it is down and return its manifest (cached for the
    /// lifetime of the boot). If the server boots but its manifest cannot be
    /// fetched, the boot is torn down and the server stays down, so `Up`
    /// always has a usable manifest.
    pub async fn ensure_up(&self) -> Result<ToolsetManifest, BoxError> {
        let mut state = self.state.lock().await;
        if let ServerState::Up { manifest, .. } = &*state {
            return Ok(manifest.clone());
        }

        let (base_url, mut child, task) = match &self.spec {
            ServerSpec::Command {
                command,
                cwd,
                policy_file,
                capture_dir,
            } => {
                tracing::info!(
                    "Booting RAP server for session {}: {command}",
                    self.session_id
                );
                let (child, port) =
                    spawn_rap_server(command, cwd, policy_file, capture_dir).await?;
                (format!("http://127.0.0.1:{port}"), Some(child), None)
            }
            ServerSpec::Mcp { name, command, env } => {
                let (port, task) =
                    mcp_proxy::start_mcp_proxy(name.clone(), command.clone(), env.clone()).await?;
                (format!("http://127.0.0.1:{port}"), None, Some(task))
            }
            ServerSpec::HttpMcp { name, url, headers } => {
                let (port, task) =
                    mcp_proxy::start_http_mcp_proxy(name.clone(), url.clone(), headers.clone())
                        .await?;
                (format!("http://127.0.0.1:{port}"), None, Some(task))
            }
            ServerSpec::External { url } => (url.clone(), None, None),
        };

        match fetch_manifest(&base_url).await {
            Ok(manifest) => {
                *state = ServerState::Up {
                    base_url,
                    manifest: manifest.clone(),
                    child,
                    task,
                };
                Ok(manifest)
            }
            Err(e) => {
                // Tear the boot down; the next call retries from scratch.
                if let Some(child) = &mut child {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
                if let Some(task) = task {
                    task.abort();
                }
                Err(e)
            }
        }
    }

    /// The invocation endpoint, booting the server first if necessary.
    pub async fn invoke_endpoint(&self) -> Result<String, BoxError> {
        Ok(self.ensure_up().await?.endpoint)
    }

    /// Stop the server. Safe to call at any time: the next invocation (or
    /// manifest fetch) boots it back up. Only command-based child processes
    /// are stopped — RAP servers persist their state keyed by thread ID, so
    /// a restart is transparent. MCP servers have no such contract (one may
    /// hold state that lives only as long as its process), so MCP proxies
    /// are left running; external servers are not ours to stop.
    pub async fn shutdown(&self) {
        let mut state = self.state.lock().await;
        match &self.spec {
            ServerSpec::Command { .. } => {
                if let ServerState::Up { child, .. } = &mut *state
                    && let Some(mut child) = child.take()
                {
                    #[cfg(unix)]
                    {
                        use nix::sys::signal::{self, Signal};
                        use nix::unistd::Pid;
                        if let Some(id) = child.id() {
                            // Negative ID signals the entire process group.
                            let _ = signal::kill(Pid::from_raw(-(id as i32)), Signal::SIGINT);
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = child.start_kill();
                    }
                    let _ = child.wait().await;
                    tracing::info!("Stopped RAP server for session {}", self.session_id);
                }
                *state = ServerState::Down;
            }
            // In-process proxies and external servers are not ours to stop.
            ServerSpec::Mcp { .. } | ServerSpec::HttpMcp { .. } | ServerSpec::External { .. } => {}
        }
    }
}

async fn fetch_manifest(base_url: &str) -> Result<ToolsetManifest, BoxError> {
    let http = SimpleHttpClient::new();
    let url = format!("{}/.well-known/rap-toolset", base_url.trim_end_matches('/'));
    let (status, body) = http
        .get(&url)
        .await
        .map_err(|e| format!("failed to fetch toolset manifest from {url}: {e}"))?;
    if !(200..300).contains(&status) {
        return Err(format!("toolset manifest fetch from {url} returned status {status}").into());
    }
    let manifest: ToolsetManifest = serde_json::from_slice(&body)
        .map_err(|e| format!("invalid toolset manifest from {url}: {e}"))?;
    Ok(manifest)
}

// ── Migration boots ──────────────────────────────────────────────────────────

/// A RAP server booted eagerly for a migration flow. Migration servers are
/// ordinary configured RAP servers — the same specs the session runtime
/// boots lazily — brought up outside any session so the migration protocol
/// can be spoken to the ones whose manifest declares `needsMigration`.
///
/// Owns the underlying server: dropping this kills a command server's child
/// process (`kill_on_drop`), which bounds the servers' lifetime to the
/// migration flow. MCP proxies detach and keep running, as everywhere else.
pub struct MigrationServer {
    /// The server's config id, when its config entry has one (migration
    /// pairing between source and destination is keyed by these ids).
    pub config_id: Option<String>,
    /// The server's reachable base URL.
    pub url: String,
    /// The local port, for servers we booted ourselves (`None` for external
    /// `toolset_server` URLs).
    pub port: Option<u16>,
    /// Whether the server's manifest declared `needsMigration: true`.
    pub needs_migration: bool,
    _server: ManagedRapServer,
}

/// Boot every server in `cwd`'s merged RAP config and fetch its manifest.
/// Servers that fail to boot are skipped with a warning, matching the
/// session runtime's tolerance for individual server failures.
pub async fn boot_migration_servers(
    cwd: &Path,
    user_config_path: Option<&Path>,
) -> Result<Vec<MigrationServer>, BoxError> {
    // Migration servers are booted once and never rebooted, and a server
    // reads its policy snapshot at startup, so the snapshot is removed once
    // the boots are done.
    let specs = collect_server_specs(
        &ThreadId::from("migration"),
        &format!("migration-{}", uuid::Uuid::new_v4()),
        cwd,
        user_config_path,
        &ToolOutputDirs {
            policy: config::policy_snapshot_dir()?,
            captures: config::capture_root_dir()?,
        },
    )?;
    let mut servers = Vec::new();
    for server in specs.servers {
        let manifest = match server.ensure_up().await {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!("failed to boot RAP server for migration: {e}");
                continue;
            }
        };
        let url = server
            .current_base_url()
            .await
            .expect("bug: server is up right after ensure_up");
        // Only servers we booted ourselves have a meaningful local port
        // (external toolset_server URLs are excluded from port maps, since
        // migration tunnels forward local ports).
        let port = if matches!(server.spec, ServerSpec::External { .. }) {
            None
        } else {
            url.rsplit_once(':')
                .and_then(|(_, p)| p.trim_end_matches('/').parse().ok())
        };
        servers.push(MigrationServer {
            config_id: server.config_id.clone(),
            url,
            port,
            needs_migration: manifest.needs_migration,
            _server: server,
        });
    }
    if let Some(snapshot) = specs.snapshot
        && let Err(e) = std::fs::remove_file(&snapshot)
    {
        tracing::warn!(
            "failed to remove migration policy snapshot {}: {e}",
            snapshot.display()
        );
    }
    Ok(servers)
}

/// The `config_id → port` map for the servers that need migration — the
/// payload of [`DaemonMessage::RapServersBooted`].
pub fn migration_server_ports(servers: &[MigrationServer]) -> HashMap<String, u16> {
    servers
        .iter()
        .filter(|s| s.needs_migration)
        .filter_map(|s| Some((s.config_id.clone()?, s.port?)))
        .collect()
}

/// Spawn a command-based RAP server (`RAP_EMBEDDED=1`) and wait for it to
/// report its port on stdout. Used both by the lazy per-session server
/// management and by the eager migration boots above. The server receives
/// the effective tool-policy snapshot's path in
/// [`infinity_tool_output::POLICY_FILE_ENV`] and the raw-output storage root
/// in [`CAPTURE_DIR_ENV`].
async fn spawn_rap_server(
    command: &str,
    cwd: &Path,
    policy_file: &Path,
    capture_dir: &Path,
) -> Result<(tokio::process::Child, u16), BoxError> {
    use infinity_agent_core::tools::config::CommandServerReady;
    use std::process::Stdio;
    use tokio::io::AsyncBufReadExt;

    let working_dir = cwd.join(".infinity");
    std::fs::create_dir_all(&working_dir).ok();

    let mut child = tokio::process::Command::new("sh")
        .args(["-c", command])
        .env("RAP_EMBEDDED", "1")
        .env(infinity_tool_output::POLICY_FILE_ENV, policy_file)
        .env(CAPTURE_DIR_ENV, capture_dir)
        .current_dir(&working_dir)
        // Ensure all children are in the the same process group. We will send SIGINT to the entire
        // group during shutdown.
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to spawn '{command}': {e}"))?;

    let stdout = child.stdout.take().ok_or("no stdout")?;
    let mut reader = tokio::io::BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| format!("failed to read startup line: {e}"))?;

    if line.is_empty() {
        let _ = child.kill().await;
        return Err("server exited before emitting port".into());
    }

    let ready: CommandServerReady = serde_json::from_str(line.trim())
        .map_err(|e| format!("invalid startup JSON: {e} (got: {line})"))?;
    Ok((child, ready.port))
}

// ── ManagedRapTool ───────────────────────────────────────────────────────────

/// A RAP tool bound to a [`ManagedRapServer`]: each invocation resolves the
/// server's current endpoint, booting it first if it was shut down.
pub struct ManagedRapTool {
    pub descriptor: RapToolDescriptor,
    pub server: Arc<ManagedRapServer>,
    pub http_client: SimpleHttpClient,
}

#[async_trait]
impl Tool<ChannelSender> for ManagedRapTool {
    fn name(&self) -> &str {
        &self.descriptor.name
    }

    fn description(&self) -> &str {
        &self.descriptor.description
    }

    fn parameters(&self) -> serde_json::Value {
        self.descriptor.parameters.clone()
    }

    fn display_script(&self) -> Option<&str> {
        self.descriptor.display_script.as_deref()
    }

    async fn execute(
        &self,
        args: serde_json::Value,
        id: rap_protocol::ToolCallId,
        call_id: Option<rap_protocol::ProviderCallId>,
        context: &infinity_agent_core::tools::ToolContext<ChannelSender>,
    ) -> Result<(), BoxError> {
        let endpoint = self.server.invoke_endpoint().await?;
        invoke_rap_tool(
            &self.http_client,
            RapInvocationParams {
                endpoint: &endpoint,
                operation: &self.descriptor.name,
                arguments: args,
                id,
                call_id,
                callback_url: None,
            },
            context,
        )
        .await
    }
}

// ── SessionRapManager ────────────────────────────────────────────────────────

/// A session's resolved toolset: the tool instances shared by all of the
/// session's threads plus the managed servers behind them.
struct SessionToolset {
    tools: Vec<Rc<dyn Tool<ChannelSender>>>,
    servers: Vec<Arc<ManagedRapServer>>,
    extra_system_prompt: String,
}

/// Daemon-wide manager of per-session toolsets and their RAP servers. Also
/// the agent system's [`ThreadConfigSource`]: each thread resolves to its
/// session's toolset.
#[derive(Clone)]
pub struct SessionRapManager {
    toolsets: Rc<tokio::sync::Mutex<HashMap<ThreadId, Rc<SessionToolset>>>>,
    conversation_store: PersistentConversationStore,
    session_store: SessionStoreHandle,
    user_rap_config: Option<PathBuf>,
    /// Where session policy snapshots and raw-output captures live.
    tool_output_dirs: ToolOutputDirs,
    /// Used to surface boot progress to the session's subscribers.
    subscriber_map: SubscriberMap,
    /// Sessions whose servers have been shut down at least once (observable
    /// for tests and diagnostics).
    shutdown_log: Rc<std::cell::RefCell<Vec<ThreadId>>>,
}

impl SessionRapManager {
    pub fn new(
        conversation_store: PersistentConversationStore,
        session_store: SessionStoreHandle,
        user_rap_config: Option<PathBuf>,
        tool_policy_dir: PathBuf,
        tool_output_dir: PathBuf,
        subscriber_map: SubscriberMap,
    ) -> Self {
        Self {
            toolsets: Rc::new(tokio::sync::Mutex::new(HashMap::new())),
            conversation_store,
            session_store,
            user_rap_config,
            tool_output_dirs: ToolOutputDirs {
                policy: tool_policy_dir,
                captures: tool_output_dir,
            },
            subscriber_map,
            shutdown_log: Rc::new(std::cell::RefCell::new(Vec::new())),
        }
    }

    /// Send an informational message to the session's subscribers.
    fn info(&self, session_id: &ThreadId<str>, text: String) {
        let msg = DaemonMessage::Info {
            thread_id: Some(infinity_protocol::ThreadRef::local(session_id.to_owned())),
            text,
        };
        crate::session::observer::broadcast_to_thread(&self.subscriber_map, session_id, &msg, None);
    }

    /// Get (or lazily build) the toolset for a session: read the RAP config
    /// for the session's cwd, boot the servers, fetch their manifests, and
    /// build the tool instances.
    async fn get_or_init(
        &self,
        session_id: &ThreadId<str>,
    ) -> Result<Rc<SessionToolset>, BoxError> {
        let mut toolsets = self.toolsets.lock().await;
        if let Some(ts) = toolsets.get(session_id) {
            return Ok(ts.clone());
        }

        let cwd = {
            let store = self.session_store.lock().await;
            store.get_cwd(session_id).clone()
        };

        let mut servers: Vec<Arc<ManagedRapServer>> = Vec::new();
        let mut capture_page_bytes = None;
        match collect_server_specs(
            session_id,
            session_id.as_ref(),
            &cwd,
            self.user_rap_config.as_deref(),
            &self.tool_output_dirs,
        ) {
            Ok(specs) => {
                self.info(session_id, specs.source_info);
                capture_page_bytes = Some(specs.policy.capture.page_bytes);
                for server in specs.servers {
                    servers.push(Arc::new(server));
                }
            }
            Err(e) => {
                self.info(
                    session_id,
                    format!("Warning: failed to read RAP config: {e}"),
                );
            }
        }

        // Boot each server once to discover its tools.
        let http_client = SimpleHttpClient::new();
        let mut tools: Vec<Rc<dyn Tool<ChannelSender>>> = Vec::new();
        let mut tool_count = 0usize;
        for server in &servers {
            match server.ensure_up().await {
                Ok(manifest) => {
                    for def in manifest.tools {
                        tool_count += 1;
                        tools.push(Rc::new(ManagedRapTool {
                            descriptor: def.into(),
                            server: server.clone(),
                            http_client: http_client.clone(),
                        }));
                    }
                }
                Err(e) => {
                    self.info(
                        session_id,
                        format!("Warning: failed to start RAP server: {e}"),
                    );
                }
            }
        }
        if tool_count > 0 {
            self.info(session_id, format!("Loaded {tool_count} RAP tool(s)"));
        }

        tools.push(Rc::new(set_title_tool::SetTitleTool {
            conversation_store: self.conversation_store.clone(),
        }));
        // Raw output retained by any of the session's tool servers is
        // readable whether or not a sandbox toolset is configured. Without a
        // valid policy there is no page ceiling, so the tool is withheld.
        if let Some(page_bytes) = capture_page_bytes {
            tools.push(Rc::new(ReadToolOutputTool {
                reader: CaptureReader::new(&self.tool_output_dirs.captures),
                page_bytes,
            }));
        }

        let extra_system_prompt = format!(
            "The user's current working directory is: {cwd:?}\n\n\
             Use the `set_title` tool to give the current thread a short, descriptive title. \
             Set it once at the start when the user's intent becomes clear, and update it only \
             when the overall scope of work changes significantly. Do not call it repeatedly \
             for minor follow-ups within the same task."
        );

        let toolset = Rc::new(SessionToolset {
            tools,
            servers,
            extra_system_prompt,
        });
        toolsets.insert(session_id.to_owned(), toolset.clone());
        Ok(toolset)
    }

    /// Stop the session's RAP servers (keeping the cached toolset, so a later
    /// tool invocation reboots them transparently). Safe to call at any time.
    pub async fn shutdown_session(&self, session_id: &ThreadId<str>) {
        let toolset = {
            let toolsets = self.toolsets.lock().await;
            toolsets.get(session_id).cloned()
        };
        if let Some(toolset) = toolset {
            for server in &toolset.servers {
                server.shutdown().await;
            }
        }
        self.shutdown_log.borrow_mut().push(session_id.to_owned());
    }

    /// Stop the session's servers and drop its cached toolset entirely, so
    /// the next use re-reads the RAP config and re-fetches manifests. Used
    /// when a session is explicitly shut down.
    pub async fn evict_session(&self, session_id: &ThreadId<str>) {
        self.shutdown_session(session_id).await;
        self.toolsets.lock().await.remove(session_id);
    }

    /// Stop every managed server (daemon exit).
    pub async fn shutdown_all(&self) {
        let session_ids: Vec<ThreadId> = self.toolsets.lock().await.keys().cloned().collect();
        for session_id in session_ids {
            self.shutdown_session(&session_id).await;
        }
    }

    /// How many times [`shutdown_session`](Self::shutdown_session) has been
    /// invoked for `session_id` (diagnostics / tests).
    pub fn times_shut_down(&self, session_id: &ThreadId<str>) -> usize {
        self.shutdown_log
            .borrow()
            .iter()
            .filter(|s| *s == session_id)
            .count()
    }
}

#[async_trait(?Send)]
impl ThreadConfigSource<ChannelSender, SimpleHttpClient> for SessionRapManager {
    async fn resolve(
        &self,
        thread_id: &ThreadId<str>,
    ) -> Result<ThreadConfig<ChannelSender, SimpleHttpClient>, BoxError> {
        let session_id = self.conversation_store.get_root_thread_id(thread_id);
        let toolset = self.get_or_init(&session_id).await?;

        // Best-effort lifecycle notifications go to the servers that are
        // currently up (a server that is down has nothing in flight).
        let mut urls = Vec::new();
        for server in &toolset.servers {
            if let Some(url) = server.current_base_url().await {
                urls.push(url);
            }
        }
        Ok(ThreadConfig {
            tools: toolset.tools.clone(),
            extra_system_prompt: Some(toolset.extra_system_prompt.clone()),
            rap_notifier: Some(RapNotifier::new(urls, SimpleHttpClient::new())),
        })
    }
}

/// Where the daemon keeps tool-output state, outside any session's cwd.
#[derive(Clone)]
struct ToolOutputDirs {
    /// Effective-policy snapshots (`~/.infinity/policy`).
    policy: PathBuf,
    /// The raw-output capture storage root (`~/.infinity/outputs`).
    captures: PathBuf,
}

/// A session's configured servers, before booting.
struct ServerSpecs {
    /// Which config source(s) were used, for display to subscribers.
    source_info: String,
    servers: Vec<ManagedRapServer>,
    /// The session's effective tool policy.
    policy: ToolPolicy,
    /// The effective tool-policy snapshot passed to command servers, when
    /// any are configured.
    snapshot: Option<PathBuf>,
}

/// Read the RAP configs for `cwd`, resolve the effective tool policy, and
/// build the (un-booted) server handles. When command servers are
/// configured, the policy is written as the snapshot
/// `<dirs.policy>/<snapshot_key>.json` they receive. An invalid tool policy
/// is an error: no servers start without a valid policy.
fn collect_server_specs(
    session_id: &ThreadId<str>,
    snapshot_key: &str,
    cwd: &Path,
    user_config_path: Option<&Path>,
    dirs: &ToolOutputDirs,
) -> Result<ServerSpecs, BoxError> {
    let files = config::read_rap_config_files(cwd, user_config_path)?;
    let policy = files.tool_policy()?.policy().clone();
    let (source_info, merged) = files.into_merged();
    let tool_sets = merged.map(|c| c.tool_sets).unwrap_or_default();

    let snapshot = tool_sets
        .iter()
        .any(|ts| matches!(ts, ToolSetConfig::ToolsetCommand { .. }))
        .then(|| infinity_tool_output::write_snapshot(&dirs.policy, snapshot_key, &policy))
        .transpose()?;

    let mut servers = Vec::new();
    for entry in tool_sets {
        let (id, spec) = match entry {
            ToolSetConfig::ToolsetServer { server_url, id } => {
                (id, ServerSpec::External { url: server_url })
            }
            ToolSetConfig::ToolsetCommand { command, id, .. } => (
                id,
                ServerSpec::Command {
                    command,
                    cwd: cwd.to_path_buf(),
                    policy_file: snapshot
                        .clone()
                        .expect("bug: a snapshot is written when command servers exist"),
                    capture_dir: dirs.captures.clone(),
                },
            ),
            ToolSetConfig::McpServer {
                name,
                command,
                env,
                id,
            } => (id, ServerSpec::Mcp { name, command, env }),
            ToolSetConfig::HttpMcpServer {
                name,
                url,
                headers,
                id,
            } => (id, ServerSpec::HttpMcp { name, url, headers }),
        };
        servers.push(ManagedRapServer::new(session_id.to_owned(), id, spec));
    }
    Ok(ServerSpecs {
        source_info,
        servers,
        policy,
        snapshot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn project(root: &Path, rap: serde_json::Value) -> PathBuf {
        let cwd = root.join("project");
        std::fs::create_dir_all(cwd.join(".infinity")).expect("create project config dir");
        std::fs::write(cwd.join(".infinity").join("rap.json"), rap.to_string())
            .expect("write project config");
        cwd
    }

    #[tokio::test]
    async fn tool_policy_snapshot_reaches_command_servers() {
        let root = tempfile::tempdir().expect("tempdir");
        let dirs = ToolOutputDirs {
            policy: root.path().join("home").join(".infinity").join("policy"),
            captures: root.path().join("home").join(".infinity").join("outputs"),
        };
        let policy_dir = dirs.policy.clone();
        let seen = root.path().join("seen.json");
        let seen_dir = root.path().join("seen-dir");
        // A command server that records the policy and capture root it was
        // given, then reports a port nothing listens on.
        let command = format!(
            "cat \"${}\" > '{}'; printf '%s' \"${}\" > '{}'; echo '{{\"port\": 1}}'",
            infinity_tool_output::POLICY_FILE_ENV,
            seen.display(),
            CAPTURE_DIR_ENV,
            seen_dir.display()
        );
        let cwd = project(
            root.path(),
            json!({
                "tool_sets": [{ "type": "toolset_command", "command": command, "id": "probe" }],
                "tool_policy": { "output": { "line_bytes": 512 }, "search": { "match_lines": 7 } },
            }),
        );

        let specs =
            collect_server_specs(&ThreadId::from("session-1"), "session-1", &cwd, None, &dirs)
                .expect("collect server specs");
        assert_eq!(specs.snapshot, Some(policy_dir.join("session-1.json")));
        assert_eq!(specs.policy.output.line_bytes, 512);
        specs.servers[0]
            .ensure_up()
            .await
            .expect_err("no manifest is served on port 1");
        assert_eq!(
            std::fs::read_to_string(&seen_dir).expect("capture dir recorded"),
            dirs.captures.display().to_string()
        );

        // The server's policy, loaded the way sandbox-local and the steering
        // server load it, equals `infinity tools policy` readback.
        let consumer = infinity_tool_output::load_server_policy(Some(&seen), None)
            .expect("command server loads the snapshot");
        assert_eq!(consumer.policy().output.line_bytes, 512);
        let report = config::tool_policy_report(&cwd, None, Some(&policy_dir));
        let values = |fields: Vec<infinity_tool_output::FieldReport>| {
            fields
                .into_iter()
                .map(|f| (f.path, f.value))
                .collect::<Vec<_>>()
        };
        assert_eq!(values(consumer.fields()), values(report.fields));
    }

    #[test]
    fn tool_policy_invalid_project_refuses_tool_initialization() {
        let root = tempfile::tempdir().expect("tempdir");
        let policy_dir = root.path().join("policy");
        let dirs = ToolOutputDirs {
            policy: policy_dir.clone(),
            captures: root.path().join("outputs"),
        };
        let cwd = project(
            root.path(),
            json!({
                "tool_sets": [{ "type": "toolset_command", "command": "true", "id": "probe" }],
                "tool_policy": { "output": { "result_bytes": 131072 } },
            }),
        );
        let err =
            collect_server_specs(&ThreadId::from("session-1"), "session-1", &cwd, None, &dirs)
                .err()
                .expect("broadening project policy");
        assert!(
            err.to_string()
                .contains("tool_policy.output.result_bytes: may only lower"),
            "{err}"
        );
        assert!(!policy_dir.exists(), "no snapshot for a refused policy");
    }
}
