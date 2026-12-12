//! Shared JSON request/response types for CLI-to-daemon UDS RPC and HTTP UI endpoints.

use std::fmt;
#[cfg(unix)]
use std::path::PathBuf;

use ael_engine::schema::RenderedContext;
use ael_engine::{
    CheckOptions, CheckReport, ContextOptions, DEFAULT_GIT_WINDOW, DEFAULT_RECONCILE_LIMIT,
    DiffReport, DiffTarget, EditContractBatch, Engine, EngineResult, GitRev, HistoryBatch,
    LockReport, MapReport, ReconcileOptions, ReconcileReport, RepoScan, ScanOptions, ShowQuery,
    ShowReport, SnippetOptions, TokenBudget,
};
use ael_model::EntityKind;
use clap::Args;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// A CLI request: the daemon answers it at `PATH`, and the CLI evaluates it in process when no
/// daemon is available. Both run [`CliRpc::evaluate`].
pub(crate) trait CliRpc: Serialize + DeserializeOwned + Send + 'static {
    #[cfg_attr(windows, allow(dead_code))]
    const PATH: &'static str;
    type Response: Serialize + DeserializeOwned + Send + 'static;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<Self::Response>;
}

/// Persisted metadata for an active per-worktree daemon (`daemon.json` in the runtime dir)
/// and health payload returned by `GET /_daemon/health`.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DaemonInfo {
    pub(crate) pid: u32,
    pub(crate) binary_id: String,
    pub(crate) root: PathBuf,
    pub(crate) socket: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http_url: Option<String>,
}

/// Closed set of machine-readable error codes returned by daemon HTTP endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApiErrorCode {
    InvalidRepoRoot,
    MissingCorpus,
    InvalidInput,
    FileNotFound,
    EntityNotFound,
    EntityAmbiguous,
    CompileError,
    GitError,
    IoError,
    BadRequest,
    MethodNotAllowed,
    NotFound,
    UnknownWorkspace,
    EngineError,
    SerializationError,
}

impl From<ael_engine::ErrorCode> for ApiErrorCode {
    fn from(code: ael_engine::ErrorCode) -> Self {
        match code {
            ael_engine::ErrorCode::InvalidRepoRoot => Self::InvalidRepoRoot,
            ael_engine::ErrorCode::MissingCorpus => Self::MissingCorpus,
            ael_engine::ErrorCode::InvalidInput => Self::InvalidInput,
            ael_engine::ErrorCode::FileNotFound => Self::FileNotFound,
            ael_engine::ErrorCode::EntityNotFound => Self::EntityNotFound,
            ael_engine::ErrorCode::EntityAmbiguous => Self::EntityAmbiguous,
            ael_engine::ErrorCode::CompileError => Self::CompileError,
            ael_engine::ErrorCode::GitError => Self::GitError,
            ael_engine::ErrorCode::IoError => Self::IoError,
        }
    }
}

/// Structured JSON error envelope returned by all daemon HTTP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApiErrorEnvelope {
    pub(crate) error: ApiErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApiErrorDetail {
    pub(crate) code: ApiErrorCode,
    pub(crate) message: String,
}

impl fmt::Display for ApiErrorDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiErrorDetail {}

impl ApiErrorEnvelope {
    pub(crate) fn new(code: impl Into<ApiErrorCode>, message: impl Into<String>) -> Self {
        Self {
            error: ApiErrorDetail {
                code: code.into(),
                message: message.into(),
            },
        }
    }
}

/// Request body for `POST /_cli/check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliCheckRequest {
    #[serde(flatten)]
    pub(crate) strict: CheckFlags,
    #[serde(default)]
    pub(crate) base: Option<GitRev>,
    #[serde(default)]
    pub(crate) yes: bool,
    #[serde(default)]
    pub(crate) only_new: bool,
}

#[derive(Debug, Clone, Default, Args, Serialize, Deserialize)]
pub(crate) struct CheckFlags {
    /// Fail on warnings as well as errors.
    #[arg(long)]
    strict: bool,
    /// Also report the non-blocking `depth/*` advisories (see `ael doc rules`).
    #[arg(long)]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    depth: bool,
}

impl CliRpc for CliCheckRequest {
    const PATH: &'static str = "/_cli/check";
    type Response = CheckReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<CheckReport> {
        engine.check(&CheckOptions {
            strict: self.strict.strict,
            base: self.base.clone(),
            yes: self.yes,
            only_new: self.only_new,
            depth: self.strict.depth,
        })
    }
}

/// Request body for `POST /_cli/lock`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliLockRequest {}

impl CliRpc for CliLockRequest {
    const PATH: &'static str = "/_cli/lock";
    type Response = LockReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<LockReport> {
        engine.lock()
    }
}

/// Request body for `POST /_cli/map`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliMapRequest {}

impl CliRpc for CliMapRequest {
    const PATH: &'static str = "/_cli/map";
    type Response = MapReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<MapReport> {
        engine.map()
    }
}

/// Request body for `POST /_cli/diff`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliDiffRequest {
    pub(crate) base: GitRev,
    pub(crate) head: Option<GitRev>,
}

impl CliRpc for CliDiffRequest {
    const PATH: &'static str = "/_cli/diff";
    type Response = DiffReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<DiffReport> {
        let head = self
            .head
            .clone()
            .map_or(DiffTarget::Worktree, DiffTarget::Revision);
        engine.diff(&self.base, &head)
    }
}

/// Request body for `POST /_cli/show`: `ael inspect --kind`, or `ael inspect --all` when `kind`
/// is absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliShowRequest {
    pub(crate) kind: Option<EntityKind>,
}

impl CliRpc for CliShowRequest {
    const PATH: &'static str = "/_cli/show";
    type Response = ShowReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<ShowReport> {
        let query = match self.kind {
            Some(kind) => ShowQuery::ByKind(kind),
            None => ShowQuery::All,
        };
        engine.show(&query)
    }
}

/// Request body for `POST /_cli/contracts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliContractsRequest {
    pub(crate) paths: Vec<String>,
}

impl CliRpc for CliContractsRequest {
    const PATH: &'static str = "/_cli/contracts";
    type Response = EditContractBatch;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<EditContractBatch> {
        engine.edit_contracts(&self.paths)
    }
}

/// Request body for `POST /_cli/history`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliHistoryRequest {
    pub(crate) targets: Vec<String>,
    pub(crate) commits: usize,
}

impl CliRpc for CliHistoryRequest {
    const PATH: &'static str = "/_cli/history";
    type Response = HistoryBatch;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<HistoryBatch> {
        engine.history_batch(&self.targets, self.commits)
    }
}

/// Request body for `POST /_cli/context`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliContextRequest {
    pub(crate) targets: Vec<String>,
    pub(crate) snippets: bool,
    pub(crate) max_tokens: usize,
}

impl CliRpc for CliContextRequest {
    const PATH: &'static str = "/_cli/context";
    type Response = RenderedContext;

    /// Render here, where the engine ran: the envelope's rendering inputs do not serialize.
    fn evaluate(&self, engine: &mut Engine) -> EngineResult<RenderedContext> {
        let opts = ContextOptions {
            snippets: self.snippets.then(SnippetOptions::default),
            budget: TokenBudget::from_max(self.max_tokens),
        };
        let envelope = engine.context(&self.targets, &opts)?;
        Ok(RenderedContext {
            markdown: envelope.render_markdown(),
            envelope,
        })
    }
}

/// Request body for `POST /_cli/reconcile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliReconcileRequest {
    #[serde(default)]
    pub(crate) components: Vec<String>,
    #[serde(default)]
    pub(crate) section: Option<String>,
    #[serde(default)]
    pub(crate) offset: usize,
    #[serde(default = "default_reconcile_limit")]
    pub(crate) limit: usize,
    #[serde(default = "default_git_window")]
    pub(crate) git_window: usize,
}

const fn default_reconcile_limit() -> usize {
    DEFAULT_RECONCILE_LIMIT
}

const fn default_git_window() -> usize {
    DEFAULT_GIT_WINDOW
}

impl CliRpc for CliReconcileRequest {
    const PATH: &'static str = "/_cli/reconcile";
    type Response = ReconcileReport;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<ReconcileReport> {
        engine.reconcile(&ReconcileOptions {
            components: self.components.clone(),
            section: self.section.clone(),
            offset: self.offset,
            limit: self.limit,
            git_window: self.git_window,
        })
    }
}

/// Request body for `POST /_cli/scan`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliScanRequest {
    #[serde(flatten)]
    pub(crate) options: ScanOptions,
}

impl CliRpc for CliScanRequest {
    const PATH: &'static str = "/_cli/scan";
    type Response = RepoScan;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<RepoScan> {
        engine.scan_report(&self.options)
    }
}

/// Request body for `POST /_cli/scan_jsonl`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct CliScanJsonlRequest {
    #[serde(flatten)]
    pub(crate) options: ScanOptions,
}

impl CliRpc for CliScanJsonlRequest {
    const PATH: &'static str = "/_cli/scan_jsonl";
    type Response = String;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<String> {
        engine.scan_jsonl(&self.options)
    }
}

#[derive(Debug, Clone, Default, Args, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct ScanPath {
    /// Scope to files under this repo-relative prefix.
    #[arg(long, value_name = "PREFIX")]
    path: Option<String>,
    /// Print exact paste-ready bindings for `--path` (file or small directory prefix).
    #[arg(long, requires = "path", conflicts_with_all = ["symbols", "tests", "json", "jsonl"])]
    #[serde(skip)]
    anchors: bool,
    /// With `--anchors`, filter declarations/tests containing NAME.
    #[arg(long = "match", requires = "anchors", value_name = "NAME")]
    #[serde(skip)]
    anchor_match: Option<String>,
}

impl ScanPath {
    pub(crate) fn as_deref(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub(crate) fn anchor_request(
        &self,
        internal: bool,
        git_window: usize,
    ) -> Option<CliAnchorScanRequest> {
        self.anchors.then(|| CliAnchorScanRequest {
            file: self.path.clone().expect("--anchors requires --path"),
            name: self.anchor_match.clone(),
            internal,
            git_window,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CliAnchorScanRequest {
    pub(crate) file: String,
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) internal: bool,
    #[serde(default = "default_git_window")]
    pub(crate) git_window: usize,
}

impl CliRpc for CliAnchorScanRequest {
    const PATH: &'static str = "/_cli/anchors";
    type Response = String;

    fn evaluate(&self, engine: &mut Engine) -> EngineResult<String> {
        engine.scan_anchors(
            &self.file,
            self.name.as_deref(),
            self.internal,
            self.git_window,
        )
    }
}
