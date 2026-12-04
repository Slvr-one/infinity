//! A sandbox server over a plain directory, for driving sandbox-core's HTTP
//! API without a version-control backend.
#![allow(dead_code, reason = "not all test binaries use every helper")]
#![allow(
    clippy::allow_attributes,
    reason = "need allow(dead_code) for shared test helpers"
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rap_protocol::{CallbackClient, RapCallback, RapInvocation, RapToolResult};
use sandbox_core::ThreadId;
use sandbox_core::error::SandboxError;
use sandbox_core::metadata::MetadataStore;
use sandbox_core::sandbox::{CloneContext, ModeInit, SandboxBackend, SpawnedCommand};
use sandbox_core::server::{OutputSettings, build_router};
use sandbox_core::types::{RepoState, SandboxMode};

/// Runs every operation directly in one directory.
pub struct DirBackend {
    pub dir: PathBuf,
}

#[async_trait]
impl SandboxBackend for DirBackend {
    async fn create_sandbox(&self, _state: &RepoState) -> Result<PathBuf, SandboxError> {
        Ok(self.dir.clone())
    }

    async fn spawn_command(
        &self,
        sandbox_dir: &Path,
        argv: &[&str],
        _extra_writable: &[&Path],
        _sandbox_writable: bool,
    ) -> Result<SpawnedCommand, SandboxError> {
        let child = tokio::process::Command::new(argv[0])
            .args(&argv[1..])
            .current_dir(sandbox_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        Ok(SpawnedCommand { child })
    }

    async fn push_sandbox(
        &self,
        _sandbox_dir: &Path,
        _group_id: &ThreadId<str>,
        _description: Option<&str>,
    ) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn cleanup_sandbox(&self, _sandbox_dir: &Path) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn detect_mode(&self, _ctx: &CloneContext<'_>) -> Result<Option<ModeInit>, SandboxError> {
        Ok(None)
    }
}

/// In-memory repo metadata.
#[derive(Default)]
pub struct MemoryMetadata(Mutex<HashMap<String, RepoState>>);

#[async_trait]
impl MetadataStore for MemoryMetadata {
    async fn get(&self, group_id: &ThreadId<str>) -> Result<Option<RepoState>, SandboxError> {
        Ok(self
            .0
            .lock()
            .expect("metadata lock")
            .get(group_id.as_str())
            .cloned())
    }

    async fn put(&self, state: &RepoState) -> Result<(), SandboxError> {
        self.0
            .lock()
            .expect("metadata lock")
            .insert(state.group_id.as_str().to_owned(), state.clone());
        Ok(())
    }

    async fn delete(&self, group_id: &ThreadId<str>) -> Result<(), SandboxError> {
        self.0
            .lock()
            .expect("metadata lock")
            .remove(group_id.as_str());
        Ok(())
    }
}

/// Delivers callbacks to the test instead of over HTTP.
pub struct ChannelCallback(pub tokio::sync::mpsc::UnboundedSender<RapCallback>);

#[async_trait]
impl CallbackClient for ChannelCallback {
    async fn post_json(
        &self,
        _url: &str,
        body: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let callback: RapCallback = serde_json::from_str(body)?;
        self.0.send(callback)?;
        Ok(())
    }
}

pub struct TestServer {
    pub url: String,
    pub callbacks: tokio::sync::mpsc::UnboundedReceiver<RapCallback>,
    pub http: reqwest::Client,
}

pub const GROUP: &str = "root-thread";

/// Start a sandbox server whose sandbox is `dir`, with one registered
/// thread ([`GROUP`]).
pub async fn start(dir: &Path, output: OutputSettings) -> TestServer {
    let metadata = MemoryMetadata::default();
    metadata
        .put(&RepoState {
            group_id: ThreadId::from(GROUP),
            remote_uri: "/nonexistent-original-repo".to_owned(),
            bookmark: "test".to_owned(),
            mode: SandboxMode::Direct,
            sandbox_path: None,
            write_orig_granted: false,
            write_path_grants: Default::default(),
            root_thread_id: None,
        })
        .await
        .expect("register thread");
    let (tx, callbacks) = tokio::sync::mpsc::unbounded_channel();
    let (app, _tracker) = build_router(
        DirBackend {
            dir: dir.to_owned(),
        },
        metadata,
        ChannelCallback(tx),
        false,
        None,
        output,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    TestServer {
        url: format!("http://127.0.0.1:{port}"),
        callbacks,
        http: reqwest::Client::new(),
    }
}

static NEXT_CALL: AtomicU64 = AtomicU64::new(0);

impl TestServer {
    /// Invoke `operation` and return its tool result.
    pub async fn call(&mut self, operation: &str, arguments: serde_json::Value) -> RapToolResult {
        let id = format!("call-{}", NEXT_CALL.fetch_add(1, Ordering::Relaxed));
        let invocation = RapInvocation {
            operation: operation.to_owned(),
            arguments,
            id: id.clone().into(),
            call_id: None,
            callback_url: "http://callback.invalid".to_owned(),
            group_id: ThreadId::from(GROUP),
            user_id: None,
            thread_ancestors: None,
        };
        let status = self
            .http
            .post(format!("{}/invoke", self.url))
            .json(&invocation)
            .send()
            .await
            .expect("invoke")
            .status();
        assert!(status.is_success(), "invoke status {status}");
        loop {
            let callback =
                tokio::time::timeout(std::time::Duration::from_secs(30), self.callbacks.recv())
                    .await
                    .expect("tool result within 30s")
                    .expect("callback channel open");
            if let RapCallback::ToolResult(result) = callback
                && result.id.as_str() == id
            {
                return result;
            }
        }
    }

    /// The model-facing text of a call.
    pub async fn text(&mut self, operation: &str, arguments: serde_json::Value) -> String {
        let result = self.call(operation, arguments).await;
        result.text.expect("text result")
    }
}
