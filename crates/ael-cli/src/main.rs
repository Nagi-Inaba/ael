//! Thin CLI wrapper around the per-worktree AEL daemon and [`ael_engine::Engine`].

mod commands_doc;
mod daemon;
mod doctor;
mod hook;
mod setup;
mod watch;
#[cfg(windows)]
mod windows_fs;

use std::collections::HashSet;
use std::io::{self, IsTerminal as _, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use ael_engine::history::HistoryBatchItem;
use ael_engine::mermaid::{MermaidOptions, render_architecture_mermaid};
use ael_engine::sarif::render_check_sarif_string;
use ael_engine::schema::{RenderedContext, SchemaIndex, schema_by_name, schema_registry};
use ael_engine::{
    CheckOptions, DEFAULT_GIT_WINDOW, DEFAULT_HISTORY_COMMIT_LIMIT, DEFAULT_MAX_TOKENS,
    DEFAULT_RECONCILE_LIMIT, DEFAULT_SCAN_LIMIT, EditContractItem, Engine, EngineConfig,
    EngineError, GitRepo, GitRev, HistoryBatch, KclError, MapReport, ScanGroupBy, ScanOptions,
    init_workspace_with_auto_ignores,
};
use ael_model::diff::render_change_rules_help;
use ael_model::{EntityKey, EntityKind, PackId, Rule};
use anyhow::{Context, Result};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::Value;

#[cfg(unix)]
use crate::daemon::client::{ClientError, ensure_daemon, read_daemon_info, stop_existing_daemon};
#[cfg(unix)]
use crate::daemon::protocol::DaemonInfo;
use crate::daemon::protocol::{
    ApiErrorCode, ApiErrorDetail, CheckFlags, CliCheckRequest, CliContextRequest,
    CliContractsRequest, CliDiffRequest, CliHistoryRequest, CliLockRequest, CliMapRequest,
    CliReconcileRequest, CliRpc, CliScanJsonlRequest, CliScanRequest, CliShowRequest,
    ScanPath,
};
use crate::daemon::{
    DEFAULT_IDLE_SECS, DaemonRunConfig, ExposeMode, NamedWorkspace, ServerMode, UiMode, block_on,
    run_daemon_blocking,
};

const USAGE_OR_LOOKUP_EXIT_CODE: u8 = 2;
const SPEC_CHANGE_EXIT_CODE: u8 = 3;
const PARTIAL_BATCH_EXIT_CODE: u8 = 4;
const INTERNAL_ERROR_EXIT_CODE: u8 = 70;
const DEFAULT_SERVE_PORT: u16 = 5273;

/// Every exit code the binary returns. `ael --help` prints this table.
const EXIT_CODES: &[(u8, &str)] = &[
    (0, "pass"),
    (
        1,
        "check or breaking-diff failure; `lock` refused (spec does not compile or anchors are unresolved); failed `doctor`; or `serve --status` when stopped",
    ),
    (
        USAGE_OR_LOOKUP_EXIT_CODE,
        "usage error, unknown `doc` topic or entity, or `map`, `contract`, `inspect` or `history` with no `.ael/`",
    ),
    (
        SPEC_CHANGE_EXIT_CODE,
        "`.ael/` differs from the base and the change was not accepted (`model/readonly-spec`)",
    ),
    (
        PARTIAL_BATCH_EXIT_CODE,
        "`contract` or `history` batch contains item errors",
    ),
    (
        INTERNAL_ERROR_EXIT_CODE,
        "internal tool, I/O, or engine failure",
    ),
];

fn exit_codes_help() -> String {
    let mut help = String::from("Exit codes:");
    for (code, meaning) in EXIT_CODES {
        help.push_str(&format!("\n {code:>2}  {meaning}"));
    }
    help
}

#[derive(Parser)]
#[command(
    name = "ael",
    version,
    about = "AEL (Agentic Engineering Language): keep code inside its declared architecture, checked offline.",
    after_help = exit_codes_help()
)]
struct Cli {
    /// Repository root.
    #[arg(long, global = true, default_value = ".")]
    root: PathBuf,

    /// Run in-process without the worktree daemon (also `AEL_NO_DAEMON=1`).
    #[arg(long, global = true, overrides_with = "no_daemon")]
    no_daemon: bool,

    #[command(subcommand)]
    command: Commands,
}

/// Shared output flags.
#[derive(Args)]
struct OutputArgs {
    /// Print JSON instead of Markdown.
    #[arg(long)]
    json: bool,
    /// Pretty-print JSON output.
    #[arg(long, requires = "json")]
    pretty: bool,
}

/// How to read a list given as `-` on stdin.
#[derive(Args)]
struct StdinArgs {
    /// Format of the list read from stdin when an argument is `-`. `lines` takes one item per
    /// line and also accepts JSON strings or objects on a line; `json` takes one JSON array.
    #[arg(long, value_enum, default_value_t = StdinFormat::Lines)]
    stdin_format: StdinFormat,
}

#[derive(Args)]
struct ContractArgs {
    /// Repository files or directories, existing or not yet created. `-` reads a list from stdin,
    /// such as the output of `ael check --ndjson`. A JSON object names its file in `file`,
    /// `path` or `loc.file`.
    #[arg(required = true, value_name = "FILE")]
    files: Vec<String>,
    #[command(flatten)]
    stdin: StdinArgs,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("inspect_query")
        .required(true)
        .multiple(true)
        .args(["targets", "kind", "all", "mermaid"])
))]
struct InspectArgs {
    /// Entity keys (`component.storage`), ids, aliases, or search text. `-` reads a list from
    /// stdin. A JSON object names its entity in `entity`, or is an entity key itself.
    #[arg(value_name = "ID")]
    targets: Vec<String>,
    #[command(flatten)]
    stdin: StdinArgs,
    /// List every entity of one kind, such as `invariant` or `component`.
    #[arg(long, conflicts_with_all = ["targets", "all", "snippets", "mermaid"])]
    kind: Option<EntityKind>,
    /// Print every entity with its bindings and edges. Large; prefer `--json` in scripts.
    #[arg(long, conflicts_with_all = ["targets", "kind", "snippets", "mermaid"])]
    all: bool,
    /// Include the source of each matched entity's own anchors.
    #[arg(long)]
    snippets: bool,
    /// Estimated token budget; a footer lists what was left out (0 = unlimited).
    #[arg(long, default_value_t = DEFAULT_MAX_TOKENS, value_name = "N")]
    max_tokens: usize,
    #[command(flatten)]
    output: OutputArgs,
    /// Draw a Mermaid flowchart of the workspace, or of one component's neighborhood.
    #[arg(long, conflicts_with_all = ["json"])]
    mermaid: bool,
    /// Overlay architecture violations found by the current workspace check.
    #[arg(long, requires = "mermaid")]
    with_check: bool,
}

#[derive(Args)]
struct HistoryArgs {
    /// Entity keys, ids, or aliases. `-` reads a list from stdin. A JSON object names its entity
    /// in `entity`, or is an entity key itself.
    #[arg(required = true, value_name = "ID")]
    targets: Vec<String>,
    #[command(flatten)]
    stdin: StdinArgs,
    /// Most commits to read per entity.
    #[arg(long, default_value_t = DEFAULT_HISTORY_COMMIT_LIMIT, value_name = "N")]
    commits: usize,
    /// Include whole commit messages.
    #[arg(long)]
    full: bool,
    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Clone, Copy, ValueEnum)]
enum StdinFormat {
    Lines,
    Json,
}

#[derive(Subcommand)]
enum HookClient {
    /// Handle a Claude Code lifecycle event.
    ClaudeCode {
        #[arg(value_enum)]
        event: ClaudeEvent,
        /// Base revision for checks [default: HEAD].
        #[arg(long, env = "AEL_BASE", value_name = "REV")]
        base: Option<GitRev>,
    },
    #[command(flatten)]
    Manage(hook::Manage),
}

#[derive(Clone, Copy, ValueEnum)]
enum ClaudeEvent {
    SessionStart,
    PostToolUse,
    Stop,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliScanGroupBy {
    Unit,
    Dir,
    File,
}

impl From<CliScanGroupBy> for ScanGroupBy {
    fn from(value: CliScanGroupBy) -> Self {
        match value {
            CliScanGroupBy::Unit => Self::Unit,
            CliScanGroupBy::Dir => Self::Dir,
            CliScanGroupBy::File => Self::File,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan the repository and wire up an agent to author its architecture.
    ///
    /// With existing source, creates a clean `.ael/kcl.mod` with auto-detected ignores, installs
    /// the `ael` agent skill, and ends with a summary of the repository and a prompt for the agent
    /// to author `.ael/` via the reflexion workflow. Setup installs no hooks: see `ael hook
    /// install`. Use `--yes` for non-interactive setup.
    Setup(setup::SetupArgs),
    /// Print the system map: each component's ownership, forbids and statement, then the rules
    /// that apply across the system.
    ///
    /// The header says whether `.ael/ael.lock` is present; the map does not check it. The map
    /// ends with the commands to run next. It reads the spec only, never the code.
    Map {
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Print the edit contract of each file: what to obey before you edit it.
    ///
    /// A contract names the owning components, the imports and effects they forbid, the locked
    /// code in the file, the invariants and constraints in scope, and the verifiers to run after
    /// editing.
    /// When no verifier covers the file, it lists the verifiers of its component. "Also in
    /// scope" lists the ids of other operations, rules and decisions in scope; expand them with
    /// `ael inspect`. Files that do not exist yet get the contract of their future owner. Exit
    /// code 4 means some items in the batch failed; the others still print.
    Contract(ContractArgs),
    /// Look up entities by id, alias or search text, or list them with `--kind` or `--all`.
    ///
    /// For ids, prints each matched entity with its neighborhood: boundaries, invariants,
    /// verifiers, anchors and rationale, within a token budget. Exit code 2 means nothing
    /// matched.
    Inspect(InspectArgs),
    /// Explain entities: their decisions, rejected alternatives, active changes, and the commits
    /// that touched their spec.
    ///
    /// Exit code 4 means some items in the batch failed; the others still print.
    History(HistoryArgs),
    /// Check the code against `.ael/`: boundaries, anchors, verifiers, and lock.
    ///
    /// When the base contains `.ael/`, a change under `.ael/` exits 3 (`model/readonly-spec`) until it is accepted with `--yes` or at the `[y/N]` prompt.
    #[command(group(ArgGroup::new("check_format").args(["json", "sarif"])))]
    Check {
        /// Print the check report as JSON.
        #[arg(long)]
        json: bool,
        /// Print one compact JSON object per diagnostic.
        #[arg(long, conflicts_with = "check_format")]
        ndjson: bool,
        /// Print a SARIF 2.1.0 report for code scanning.
        #[arg(long)]
        sarif: bool,
        /// Indent the machine-readable report.
        #[arg(long, requires = "check_format")]
        pretty: bool,
        /// Accept a `.ael/` change against the base. Without it, a terminal asks [y/N]; without a terminal, the check exits 3.
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show only diagnostics absent from the base. Exit status still reflects the full check.
        #[arg(long)]
        only_new: bool,
        #[command(flatten)]
        strict: CheckFlags,
        /// Base revision. `.ael/` is read-only when the base contains it [default: HEAD].
        #[arg(long, env = "AEL_BASE", value_name = "REV")]
        base: Option<GitRev>,
    },
    /// Compare two snapshots: structural breaks, drift, and review-required deltas.
    ///
    /// Signatures, verifiers, and labels re-locked in `.ael/ael.lock`, and removed or repointed
    /// base verifiers, are also `review required`; they come from the lock comparison, not the rules
    /// below. Protect `/.ael/` with `CODEOWNERS`.
    #[command(after_long_help = render_change_rules_help())]
    Diff {
        /// Base revision.
        #[arg(long, env = "AEL_BASE", value_name = "REV", default_value = "HEAD")]
        base: GitRev,
        /// Target revision [default: working tree].
        head: Option<GitRev>,
        /// Exit 1 on structural breaks or unwaived blocking drift; `review required` items pass. Use it as the PR review and CI gate.
        #[arg(long)]
        fail_on_breaking: bool,
        /// Print JSON instead of Markdown.
        #[arg(long)]
        json: bool,
        /// Print the review as a collapsible Markdown comment for a GitHub pull request.
        #[arg(long, conflicts_with = "json")]
        pr_comment: bool,
    },
    /// Stream live architecture check results as the workspace changes.
    Watch(watch::WatchArgs),
    /// Refresh `.ael/ael.lock`: signatures, verifiers, and labels.
    ///
    /// The lockfile holds BLAKE3 hashes of the signatures of anchored code, of bound tests and proofs, and of `@ael-label` sections. It holds no code bodies.
    ///
    /// The output lists each signature, verifier, and label that changed since the last lock. Review each one before you commit.
    ///
    /// `ael lock` refuses to write, and exits 1, while `.ael/` fails to compile or has `bind/broken-anchor` or `bind/missing-verifier` errors.
    ///
    /// The new lock is a `.ael/` change, so `ael check` asks to accept it when the base contains `.ael/`.
    Lock {
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Bounded, neutral repository fact queries (works with or without `.ael/`).
    Scan {
        /// Grouping level (`unit`, `dir`, or `file`; default: `unit` if multi-unit manifest exists, else `dir`).
        #[arg(long = "group-by", value_enum)]
        group_by: Option<CliScanGroupBy>,
        #[command(flatten)]
        path: ScanPath,
        /// Restrict output to one section for paging (`units`, `groups`, `one-way`, `external`, `hotspots`, `cochange`, `symbols`, `tests`).
        #[arg(long, value_name = "NAME")]
        section: Option<String>,
        /// Starting row offset within `--section`.
        #[arg(long, default_value_t = 0, requires = "section", value_name = "N")]
        offset: usize,
        /// Max rows per ranked table (`0` = unlimited).
        #[arg(long, default_value_t = DEFAULT_SCAN_LIMIT, value_name = "N")]
        limit: usize,
        /// Include ranked/paged public declarations (respects `--limit` / `--offset`).
        #[arg(long)]
        symbols: bool,
        /// With `--symbols` or `--anchors`, include visibility-labeled internal declarations.
        #[arg(long)]
        internal: bool,
        /// Include detected tests and AST test-to-prod import links.
        #[arg(long)]
        tests: bool,
        /// Max recent first-parent commits for churn/co-change (`0` = off).
        #[arg(long, default_value_t = DEFAULT_GIT_WINDOW, value_name = "N")]
        git_window: usize,
        /// Print structured JSON report.
        #[arg(long, conflicts_with = "jsonl")]
        json: bool,
        /// Stream normalized relational rows as NDJSON (one JSON object per line).
        #[arg(long, conflicts_with = "json")]
        jsonl: bool,
    },
    /// Compare a compiling `.ael/` draft against live AST imports and Git co-change.
    ///
    /// Works on empty workspaces (zero `.k` files) and partial, ownership-only drafts without
    /// aborting on `bind/unowned-file` or `arch/forbidden-dep`.
    Reconcile {
        /// Focus edges, cohesion, and co-change on the named component(s) and immediate neighbors (repeatable).
        #[arg(long = "component", value_name = "ID")]
        components: Vec<String>,
        /// Page into one truncated section (`coverage`, `multi-owned`, `agreements`, `divergences`, `absences`, `failing-forbids`, `one-way`, `cochange`, `cohesion`).
        #[arg(long, value_name = "NAME")]
        section: Option<String>,
        /// Starting row offset within `--section`.
        #[arg(long, default_value_t = 0, requires = "section", value_name = "N")]
        offset: usize,
        /// Max rows per ranked section (`0` = unlimited).
        #[arg(long, default_value_t = DEFAULT_RECONCILE_LIMIT, value_name = "N")]
        limit: usize,
        /// Max recent first-parent commits for cross-boundary co-change (`0` disables Git signals).
        #[arg(long, default_value_t = DEFAULT_GIT_WINDOW, value_name = "N")]
        git_window: usize,
        #[command(flatten)]
        output: OutputArgs,
    },
    /// Create `.ael/` (`kcl.mod`, `.gitignore`, `.gen/`) with auto-detected ignores.
    Init {
        /// KCL package name [default: from project manifest or directory name].
        #[arg(long)]
        name: Option<String>,
        /// Enable a built-in pack such as `security` (repeatable).
        #[arg(long = "pack")]
        packs: Vec<PackId>,
        /// Add a repo-relative production ignore glob to `[ael] ignore` (repeatable).
        #[arg(long = "ignore", value_name = "GLOB")]
        ignores: Vec<String>,
    },
    /// Read guides, compact KCL templates, rules, and command reference offline.
    Doc {
        /// Guides (`overview`, `onboarding`, `authoring`, `workflow`, `kcl.mod`), `schema`, `rules`, `languages`, schema/rule names, or `commands`. Omit for index.
        topics: Vec<String>,
        /// Show full schema tables, examples, and unabridged rule guidance.
        #[arg(long)]
        full: bool,
        /// Print JSON instead of Markdown.
        #[arg(long)]
        json: bool,
    },
    /// Print JSON schemas for agent-facing output.
    Schema {
        /// Registered schema name.
        #[arg(required_unless_present_any = ["list", "all"], conflicts_with_all = ["list", "all"])]
        name: Option<String>,
        /// List registered schemas.
        #[arg(long, conflicts_with = "all")]
        list: bool,
        /// Print every registered schema keyed by name.
        #[arg(long)]
        all: bool,
        /// Print the index as JSON.
        #[arg(long)]
        json: bool,
        /// Pretty-print JSON output.
        #[arg(long)]
        pretty: bool,
    },
    /// Run or manage AEL hooks.
    ///
    /// Hooks start or reuse this worktree's daemon. Set `AEL_NO_DAEMON=1` in the hook environment, or pass `--no-daemon`, to run in process.
    Hook {
        #[command(subcommand)]
        client: HookClient,
    },
    /// Run or manage this worktree's background server and local workbench UI.
    Serve {
        /// HTTP bind address.
        #[arg(long, default_value = "127.0.0.1", conflicts_with_all = ["uds_only", "stop", "status"])]
        host: IpAddr,
        /// HTTP port (0 = pick a free port).
        #[arg(long, default_value_t = DEFAULT_SERVE_PORT, conflicts_with_all = ["uds_only", "stop", "status"])]
        port: u16,
        /// Listen on the worktree's Unix socket only; exit when idle.
        #[arg(long, conflicts_with_all = ["api_only", "tailscale", "stop", "status"])]
        uds_only: bool,
        /// Serve `/api/*` without static UI assets.
        #[arg(long, conflicts_with_all = ["uds_only", "stop", "status"])]
        api_only: bool,
        /// Serve built UI assets from this directory instead of the embedded Workbench.
        #[arg(long, conflicts_with_all = ["uds_only", "api_only", "stop", "status"])]
        ui_dir: Option<PathBuf>,
        /// Also serve the workspace in DIR as NAME (repeatable). `--root` is always `self`.
        #[arg(
            long = "workspace",
            value_name = "NAME=DIR",
            conflicts_with_all = ["uds_only", "stop", "status"]
        )]
        workspaces: Vec<NamedWorkspace>,
        /// Auto-exit after this many idle seconds [default: 900 with --uds-only, 0 for HTTP].
        #[arg(long, conflicts_with_all = ["stop", "status"])]
        idle_secs: Option<u64>,
        /// Expose the local HTTP server over Tailscale HTTPS.
        #[arg(long, conflicts_with_all = ["host", "uds_only", "stop", "status"])]
        tailscale: bool,
        /// Stop this worktree's server.
        #[arg(long, conflicts_with = "status")]
        stop: bool,
        /// Report this worktree's server status; exit 1 when stopped.
        #[arg(long, conflicts_with = "stop")]
        status: bool,
        /// With --status, print JSON whether the server is running or stopped.
        #[arg(long, requires = "status")]
        json: bool,
    },
    /// Diagnose workspace readiness without starting the daemon.
    Doctor {
        /// Print a machine-readable report.
        #[arg(long)]
        json: bool,
        /// Print indented JSON.
        #[arg(long)]
        pretty: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let use_daemon = !cli.no_daemon && !daemon_disabled_by_env();

    match cli.command {
        Commands::Setup(args) => match setup::run(&cli.root, args) {
            Ok(code) => code,
            Err(err) => {
                setup::print_error(format_args!("{err:#}"));
                command_error_exit(&err, CommandFailurePolicy::Default)
            }
        },
        Commands::Watch(args) => match watch::run(&cli.root, args) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err:#}");
                command_error_exit(&err, CommandFailurePolicy::Default)
            }
        },
        Commands::Serve {
            host,
            port,
            uds_only,
            api_only,
            ui_dir,
            workspaces,
            idle_secs,
            tailscale,
            stop: false,
            status: false,
            ..
        } => {
            if uds_only && tailscale {
                eprintln!(
                    "error: --tailscale requires an HTTP listener (cannot be combined with --uds-only)"
                );
                return ExitCode::from(INTERNAL_ERROR_EXIT_CODE);
            }
            let mode = if uds_only {
                ServerMode::UdsOnly
            } else {
                let ui = if api_only {
                    UiMode::ApiOnly
                } else if let Some(dir) = ui_dir {
                    UiMode::Dir(dir)
                } else {
                    UiMode::Embedded
                };
                ServerMode::Http {
                    addr: SocketAddr::new(host, port),
                    ui,
                    expose: if tailscale {
                        ExposeMode::Tailscale
                    } else {
                        ExposeMode::Local
                    },
                }
            };
            let effective_idle = idle_secs.unwrap_or(if uds_only { DEFAULT_IDLE_SECS } else { 0 });
            match run_daemon_blocking(DaemonRunConfig {
                root: cli.root,
                workspaces,
                mode,
                idle_secs: effective_idle,
                #[cfg(unix)]
                foreground: !uds_only,
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    ExitCode::from(INTERNAL_ERROR_EXIT_CODE)
                }
            }
        }
        other => {
            let policy = match &other {
                Commands::Hook { .. } => CommandFailurePolicy::Hook,
                Commands::Lock { .. } => CommandFailurePolicy::Lock,
                Commands::Reconcile { .. } => CommandFailurePolicy::Reconcile,
                Commands::Map { .. }
                | Commands::Contract(_)
                | Commands::Inspect(_)
                | Commands::History(_) => CommandFailurePolicy::ReadLookup,
                _ => CommandFailurePolicy::Default,
            };
            let mut output = Vec::new();
            let result = dispatch(&cli.root, other, use_daemon, &mut output).and_then(|code| {
                let mut stdout = io::stdout().lock();
                match stdout.write_all(&output).and_then(|()| stdout.flush()) {
                    Ok(()) => Ok(code),
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(code),
                    Err(err) => Err(err).context("writing to stdout"),
                }
            });

            match result {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    command_error_exit(&err, policy)
                }
            }
        }
    }
}

fn dispatch(
    root: &Path,
    command: Commands,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    match command {
        Commands::Doctor { json, pretty } => doctor::run(root, json, pretty, use_daemon, out),
        Commands::Init {
            name,
            packs,
            ignores,
        } => {
            let report = init_workspace_with_auto_ignores(root, name.as_deref(), &packs, &ignores)
                .map_err(|err| match err.downcast_ref::<KclError>() {
                    Some(KclError::InitConflict(_)) => {
                        EngineError::InvalidInput(err.to_string()).into()
                    }
                    _ => err,
                })?;
            writeln!(
                out,
                "Initialized AEL workspace `{}` in {}",
                report.package_name,
                report.ael_dir.display()
            )?;
            for file in &report.created_files {
                writeln!(out, "  created {}", file.display())?;
            }
            if !report.packs.is_empty() {
                let names: Vec<&str> = report.packs.iter().map(AsRef::as_ref).collect();
                writeln!(out, "  packs: {}", names.join(", "))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        Commands::Serve { stop: true, .. } => {
            let canon = root
                .canonicalize()
                .with_context(|| format!("resolving root {}", root.display()))?;
            let stopped = block_on(stop_existing_daemon(&canon));
            if stopped {
                writeln!(out, "Stopped ael server for {}", canon.display())?;
            } else {
                writeln!(out, "No running ael server for {}", canon.display())?;
            }
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        Commands::Serve {
            status: true, json, ..
        } => {
            let canon = root
                .canonicalize()
                .with_context(|| format!("resolving root {}", root.display()))?;
            if let Some(info) = read_daemon_info(&canon) {
                let alive = block_on(
                    crate::daemon::client::DaemonClient::new(info.socket.clone()).health(),
                )
                .is_ok();
                if alive {
                    if json {
                        let status = ServeStatus::Running {
                            running: true,
                            info,
                        };
                        writeln!(out, "{}", serde_json::to_string_pretty(&status)?)?;
                    } else {
                        writeln!(out, "ael server running (pid {})", info.pid)?;
                        writeln!(out, "  root:   {}", info.root.display())?;
                        writeln!(out, "  socket: {}", info.socket.display())?;
                        if let Some(url) = info.http_url {
                            writeln!(out, "  http:   {url}")?;
                        }
                    }
                    return Ok(ExitCode::SUCCESS);
                }
            }
            if json {
                let stopped = ServeStatus::Stopped {
                    running: false,
                    root: canon,
                    socket: None,
                    pid: None,
                };
                writeln!(out, "{}", serde_json::to_string_pretty(&stopped)?)?;
            } else {
                writeln!(out, "No running ael server for {}", canon.display())?;
            }
            Ok(ExitCode::FAILURE)
        }
        #[cfg(windows)]
        Commands::Serve { stop: true, .. } | Commands::Serve { status: true, .. } => {
            Err(EngineError::InvalidInput(
                "`ael serve --status` and `--stop` are unavailable on Windows. Use Ctrl+C in the server console to stop it.".into(),
            ).into())
        }
        Commands::Serve { .. } | Commands::Watch(_) | Commands::Setup(_) => {
            unreachable!("main runs serve, watch and setup directly")
        }
        Commands::Doc { topics, full, json } => match commands_doc::doc_report(&topics, full) {
            Ok(report) => {
                write_report(out, json, true, &report, || report.render_markdown())?;
                Ok(ExitCode::SUCCESS)
            }
            Err(err @ EngineError::UnknownTopic(_)) => {
                eprintln!("error: {err}");
                Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE))
            }
            Err(err) => Err(err.into()),
        },
        Commands::Check {
            json,
            ndjson,
            sarif,
            pretty,
            yes,
            only_new,
            strict,
            base,
        } => {
            let format = CheckOutputFormat::from_flags(json, ndjson, sarif, pretty);
            let mut request = CliCheckRequest {
                strict,
                base,
                yes,
                only_new,
            };
            let mut report = call_or_local(root, use_daemon, &request)?;
            if matches!(format, CheckOutputFormat::Text)
                && report.is_readonly_spec_violation()
                && io::stdin().is_terminal()
                && io::stderr().is_terminal()
                && accept_spec_change(&report)?
            {
                // Answering "y" continues exactly as `--yes` would.
                request.yes = true;
                report = call_or_local(root, use_daemon, &request)?;
            }
            let exit = if report.is_readonly_spec_violation() {
                ExitCode::from(SPEC_CHANGE_EXIT_CODE)
            } else {
                exit_from_bool(report.passed())
            };
            match format {
                CheckOutputFormat::Ndjson => {
                    for diagnostic in report.diagnostics() {
                        serde_json::to_writer(&mut *out, diagnostic)?;
                        writeln!(out)?;
                    }
                }
                CheckOutputFormat::Sarif { pretty } => {
                    writeln!(out, "{}", render_check_sarif_string(&report, pretty)?)?;
                }
                CheckOutputFormat::Json => {
                    write_json(out, &report, true)?;
                }
                CheckOutputFormat::Text => {
                    write!(out, "{}", report.render_text())?;
                }
            }
            Ok(exit)
        }
        Commands::Lock { json } => {
            let report = call_or_local(root, use_daemon, &CliLockRequest {})?;
            write_report(out, json, true, &report, || report.render_text())?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            base,
            head,
            fail_on_breaking,
            json,
            pr_comment,
        } => {
            let report = call_or_local(root, use_daemon, &CliDiffRequest { base, head })?;
            write_report(out, json, true, &report, || {
                if pr_comment {
                    report.render_pr_comment()
                } else {
                    report.render_markdown_with_gate(fail_on_breaking)
                }
            })?;
            Ok(exit_from_bool(
                !(fail_on_breaking && report.has_breaking_changes()),
            ))
        }
        Commands::Map { output } => {
            let report = system_map(root, use_daemon)?;
            write_report(out, output.json, output.pretty, &report, || {
                report.render_markdown()
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Contract(args) => contract(root, args, use_daemon, out),
        Commands::Inspect(args) => inspect(root, args, use_daemon, out),
        Commands::History(args) => history(root, args, use_daemon, out),
        Commands::Schema {
            name,
            list,
            all,
            json,
            pretty,
        } => {
            if list {
                let index = SchemaIndex::from_registry();
                if json || pretty {
                    write_json(out, &index, pretty)?;
                } else {
                    for schema in index.schemas {
                        writeln!(out, "- `{}` (`{}`)", schema.name, schema.cli_command)?;
                    }
                }
            } else if all {
                let schemas = schema_registry()
                    .iter()
                    .map(|entry| (entry.name.to_owned(), (entry.generate)()))
                    .collect::<serde_json::Map<_, _>>();
                write_json(out, &schemas, pretty)?;
            } else {
                let name = name.expect("clap requires a schema selector");
                let Some(schema) = schema_by_name(&name) else {
                    eprintln!("error: unknown schema `{name}`; run 'ael schema --list'");
                    return Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE));
                };
                write_json(out, &schema, pretty)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Hook {
            client: HookClient::ClaudeCode { event, base },
        } => match run_claude_hook(root, event, base, use_daemon, out) {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(err) if command_error_code(&err) == Some(ApiErrorCode::MissingCorpus) => {
                Ok(ExitCode::SUCCESS)
            }
            Err(err) => Err(err),
        },
        Commands::Hook {
            client: HookClient::Manage(command),
        } => {
            command.run(root, out)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Reconcile {
            components,
            section,
            offset,
            limit,
            git_window,
            output,
        } => {
            let request = CliReconcileRequest {
                components,
                section,
                offset,
                limit,
                git_window,
            };
            let report = call_or_local(root, use_daemon, &request)?;
            write_report(out, output.json, output.pretty, &report, || {
                report.render_markdown()
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scan {
            group_by,
            path,
            section,
            offset,
            limit,
            symbols,
            internal,
            tests,
            git_window,
            json,
            jsonl,
        } => {
            if let Some(request) = path.anchor_request(internal, git_window) {
                write!(out, "{}", call_or_local(root, use_daemon, &request)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            let options = ScanOptions {
                group_by: group_by.map_or(ScanGroupBy::Auto, Into::into),
                path: path.as_deref().map(str::to_owned),
                section,
                offset,
                limit,
                symbols,
                internal,
                tests,
                git_window,
            };
            if jsonl {
                let request = CliScanJsonlRequest { options };
                write!(out, "{}", call_or_local(root, use_daemon, &request)?)?;
                return Ok(ExitCode::SUCCESS);
            }
            let request = CliScanRequest { options };
            let scan = call_or_local(root, use_daemon, &request)?;
            write_report(out, json, false, &scan, || scan.render_markdown())?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn contract(
    root: &Path,
    args: ContractArgs,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let ContractArgs {
        files,
        stdin,
        output,
    } = args;
    let mut paths = expand_stdin(files, stdin.stdin_format, true)?;
    let canonical_root = root.canonicalize().ok();
    let mut seen = HashSet::new();
    paths.retain(|path| {
        seen.insert(contract_path_key(canonical_root.as_deref(), path).ok_or_else(|| path.clone()))
    });
    let request = CliContractsRequest { paths };
    let batch = call_or_local(root, use_daemon, &request)?;
    write_report(out, output.json, output.pretty, &batch, || {
        batch.render_markdown()
    })?;
    let errors = batch.items.iter().filter_map(|item| match item {
        EditContractItem::Error { file, .. } => Some(file.as_str()),
        EditContractItem::Ok { .. } => None,
    });
    Ok(batch_exit_code(
        "ael contract",
        errors,
        batch.items.len(),
        "edit contracts",
    ))
}

fn inspect(
    root: &Path,
    args: InspectArgs,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let InspectArgs {
        targets,
        stdin,
        kind,
        all,
        snippets,
        max_tokens,
        output,
        mermaid,
        with_check,
    } = args;
    let targets = expand_stdin(targets, stdin.stdin_format, false)?;
    if mermaid {
        write_mermaid(root, &targets, with_check, out)?;
        return Ok(ExitCode::SUCCESS);
    }
    if kind.is_some() || all {
        let request = CliShowRequest { kind };
        let report = call_or_local(root, use_daemon, &request)?;
        write_report(out, output.json, output.pretty, &report, || {
            report.render_markdown()
        })?;
        return Ok(ExitCode::SUCCESS);
    }
    let request = CliContextRequest {
        targets,
        snippets,
        max_tokens,
    };
    let RenderedContext { envelope, markdown } = call_or_local(root, use_daemon, &request)?;
    if envelope.roots.is_empty() {
        eprintln!(
            "hint: run 'ael scan --symbols' to locate code symbols, or 'ael contract FILE' for a file's edit contract"
        );
        return Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE));
    }
    write_report(out, output.json, output.pretty, &envelope, || markdown)?;
    Ok(ExitCode::SUCCESS)
}

fn history(
    root: &Path,
    args: HistoryArgs,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let HistoryArgs {
        targets,
        stdin,
        commits,
        full,
        output,
    } = args;
    let request = CliHistoryRequest {
        targets: expand_stdin(targets, stdin.stdin_format, false)?,
        commits,
    };
    let batch: HistoryBatch = if request.targets.is_empty() {
        HistoryBatch { items: Vec::new() }
    } else {
        call_or_local(root, use_daemon, &request)?
    };
    write_report(out, output.json, output.pretty, &batch, || {
        batch.render_markdown(full)
    })?;
    let errors = batch.items.iter().filter_map(|item| match item {
        HistoryBatchItem::Error { target, .. } => Some(target.as_str()),
        HistoryBatchItem::Ok { .. } => None,
    });
    Ok(batch_exit_code(
        "ael history",
        errors,
        batch.items.len(),
        "history lookups",
    ))
}

// Keep the first spelling for item errors. The engine resolves filesystem aliases and validates
// confinement, while this key collapses lexical aliases before serializing the request.
fn contract_path_key(root: Option<&Path>, input: &str) -> Option<String> {
    if input.trim().is_empty() || input.contains('\0') {
        return None;
    }
    #[cfg(unix)]
    let normalized = input.replace('\\', "/");
    #[cfg(unix)]
    let input = normalized.as_str();
    let path = Path::new(input);
    #[cfg(windows)]
    let canonical;
    let relative = if path.is_absolute() {
        #[cfg(windows)]
        let path = {
            canonical = path.canonicalize().ok();
            canonical.as_deref().unwrap_or(path)
        };
        path.strip_prefix(root?).ok()?
    } else {
        path
    };
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str().expect("UTF-8 input")),
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

/// Replace each `-` in `values` with the list read from stdin.
fn expand_stdin(values: Vec<String>, format: StdinFormat, paths: bool) -> Result<Vec<String>> {
    if !values.iter().any(|value| value == "-") {
        return Ok(values);
    }
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("reading stdin")?;
    let mut entries = match format {
        StdinFormat::Json if !input.trim().is_empty() => {
            let records: Vec<Value> = serde_json::from_str(&input).map_err(|err| {
                EngineError::InvalidInput(format!(
                    "stdin expects a JSON array of strings or objects: {err}"
                ))
            })?;
            records
                .iter()
                .enumerate()
                .map(|(index, record)| {
                    stdin_entry(record, paths).ok_or_else(|| {
                        let expected = if paths {
                            "a file path"
                        } else {
                            "an entity target"
                        };
                        EngineError::InvalidInput(format!(
                            "stdin JSON item {} must describe {expected}",
                            index + 1
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        StdinFormat::Json => Vec::new(),
        StdinFormat::Lines => {
            let mut entries = Vec::new();
            for (index, line) in input.lines().map(str::trim).enumerate() {
                if line.is_empty() {
                    continue;
                }
                if line.starts_with(['{', '"']) {
                    let record: Value = serde_json::from_str(line).map_err(|err| {
                        EngineError::InvalidInput(format!(
                            "invalid JSON on stdin line {}: {err}",
                            index + 1
                        ))
                    })?;
                    entries.extend(
                        stdin_entry(&record, paths).filter(|value| !value.trim().is_empty()),
                    );
                } else {
                    entries.push(line.to_owned());
                }
            }
            entries
        }
    };
    let mut expanded = Vec::new();
    for value in values {
        if value == "-" {
            expanded.append(&mut entries);
        } else {
            expanded.push(value);
        }
    }
    Ok(expanded)
}

fn stdin_entry(record: &Value, paths: bool) -> Option<String> {
    if let Some(text) = record.as_str() {
        return Some(text.to_owned());
    }
    if paths {
        return record["file"]
            .as_str()
            .or_else(|| record["path"].as_str())
            .or_else(|| record["loc"]["file"].as_str())
            .map(str::to_owned);
    }
    let entity = record.get("entity").unwrap_or(record);
    entity.as_str().map(str::to_owned).or_else(|| {
        EntityKey::deserialize(entity)
            .ok()
            .map(|key| key.to_string())
    })
}

fn batch_exit_code<'a>(
    command: &str,
    mut failures: impl Iterator<Item = &'a str>,
    total: usize,
    items: &str,
) -> ExitCode {
    let mut names: Vec<_> = failures
        .by_ref()
        .take(3)
        .map(|name| name.escape_debug().to_string())
        .collect();
    if names.is_empty() {
        ExitCode::SUCCESS
    } else {
        let remaining = failures.count();
        let errors = names.len() + remaining;
        if remaining > 0 {
            names.push("...".into());
        }
        eprintln!(
            "{command}: {errors} of {total} {items} failed ({})",
            names.join(", ")
        );
        ExitCode::from(PARTIAL_BATCH_EXIT_CODE)
    }
}

fn write_mermaid(
    root: &Path,
    targets: &[String],
    with_check: bool,
    out: &mut impl Write,
) -> Result<()> {
    let target = match targets {
        [] => None,
        [target] => Some(target),
        _ => {
            return Err(EngineError::InvalidInput(
                "`ael inspect --mermaid` accepts at most one component id".into(),
            )
            .into());
        }
    };
    let mut engine = open_engine(root)?;
    let violations = if with_check {
        engine
            .check(&CheckOptions::default())?
            .diagnostics()
            .to_vec()
    } else {
        Vec::new()
    };
    if engine.cached_workspace().is_none() {
        engine.refresh_if_stale()?;
    }
    let workspace = engine
        .cached_workspace()
        .ok_or(EngineError::MissingCorpus)?;
    let focus = target
        .map(|target| {
            let entity = workspace.graph.resolve_unique(target)?;
            if entity.key.kind != EntityKind::Component {
                return Err(EngineError::InvalidInput(format!(
                    "`{}` is not a component",
                    entity.key
                )));
            }
            Ok(entity.key.clone())
        })
        .transpose()?;
    let diagram =
        render_architecture_mermaid(&workspace.graph, &MermaidOptions { focus, violations });
    write!(out, "{diagram}")?;
    Ok(())
}

fn nearest_committed_spec_root(anchor: &Path, base: Option<&GitRev>) -> Result<Option<PathBuf>> {
    let git_top = GitRepo::discover_worktree_root(anchor);
    for dir in anchor.ancestors() {
        if GitRepo::new(dir).base_has_spec_k_files(base)? {
            return Ok(Some(dir.to_path_buf()));
        }
        if git_top.as_deref() == Some(dir) {
            break;
        }
    }
    Ok(None)
}

fn resolve_claude_hook_root(
    cli_root: &Path,
    input: &hook::ClaudeHookInput,
    base: Option<&GitRev>,
) -> Result<Option<PathBuf>> {
    let cwd = input
        .cwd
        .as_deref()
        .and_then(|cwd| Path::new(cwd).canonicalize().ok());
    // Anchor on `CLAUDE_PROJECT_DIR` first so moving `cwd` into a nested `git init` subdir
    // cannot escape or silence the session's repository hooks.
    if let Some(project_dir) = std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|v| !v.is_empty())
        .and_then(|v| PathBuf::from(v).canonicalize().ok())
    {
        if let Some(found) = nearest_committed_spec_root(&project_dir, base)? {
            return Ok(Some(found));
        }
        if let Some(cwd) = cwd.as_deref().filter(|c| c.starts_with(&project_dir)) {
            return nearest_committed_spec_root(cwd, base);
        }
        return Ok(None);
    }
    if let Some(cwd) = cwd.as_deref() {
        return nearest_committed_spec_root(cwd, base);
    }
    let fallback = cli_root
        .canonicalize()
        .unwrap_or_else(|_| cli_root.to_path_buf());
    nearest_committed_spec_root(&fallback, base)
}

fn run_claude_hook(
    root: &Path,
    event: ClaudeEvent,
    base: Option<GitRev>,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<()> {
    let input = hook::ClaudeHookInput::read(io::stdin().lock())?;
    // Gate all Claude Code hooks on whether the committed Git base has `.ael/**/*.k`,
    // preferring the nearest committed spec root between the anchored dir and Git top-level.
    let Some(resolved_root) = resolve_claude_hook_root(root, &input, base.as_ref())? else {
        return Ok(());
    };
    let root = resolved_root.as_path();
    let architect = architect_session_enabled();
    if matches!(event, ClaudeEvent::SessionStart) {
        match system_map(root, use_daemon) {
            Ok(map) => {
                return hook::write_output(
                    out,
                    Some(hook::handle_session_start(&map.render_markdown())),
                );
            }
            Err(err) => {
                if !architect {
                    let rev = base.unwrap_or_else(GitRev::head);
                    if let Ok(diags) = GitRepo::new(root).check_readonly_spec(&rev)
                        && !diags.is_empty()
                    {
                        let notice = format!(
                            "AEL: `model/readonly-spec` — `.ael/` differs from `{rev}` ({} file(s)). Revert `.ael/` changes or restart the session with `AEL_ARCHITECT=1`.",
                            diags.len()
                        );
                        return hook::write_output(out, Some(hook::handle_session_start(&notice)));
                    }
                }
                return Err(err);
            }
        }
    }
    let request = CliCheckRequest {
        strict: CheckFlags::default(),
        base,
        yes: architect,
        only_new: true,
    };
    let state_path = hook::session_state_path(root, &input.session_id)?;
    let response = hook::with_session_state(&state_path, |state| {
        let check = hook::HookCheck::new(call_or_local(root, use_daemon, &request)?);
        Ok(match event {
            ClaudeEvent::SessionStart => unreachable!("session start handled above"),
            ClaudeEvent::PostToolUse => hook::handle_post_tool_use(&check, state),
            ClaudeEvent::Stop => hook::handle_stop(&input, &check, state),
        })
    })?;
    hook::write_output(out, response)
}

fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

fn architect_session_enabled() -> bool {
    env_flag("AEL_ARCHITECT")
}

/// Dispatch a CLI request through the worktree's warm daemon over its per-worktree Unix domain
/// socket when enabled and `.ael/` exists. Fall back to in-process execution if the daemon is
/// unavailable or transport fails, and propagate structured server errors directly.
fn call_or_local<R: CliRpc>(root: &Path, use_daemon: bool, request: &R) -> Result<R::Response> {
    #[cfg(windows)]
    let _ = use_daemon;
    #[cfg(unix)]
    if use_daemon
        && let Ok(canon) = root.canonicalize()
        && canon.join(".ael").is_dir()
    {
        let res = block_on(async {
            let client = ensure_daemon(&canon).await.ok()?;
            Some(client.post_json_rpc(R::PATH, request).await)
        });
        match res {
            Some(Ok(value)) => return Ok(value),
            Some(Err(ClientError::Server(err))) => return Err(err),
            Some(Err(ClientError::Transport(_))) | None => {}
        }
    }
    Ok(request.evaluate(&mut open_engine(root)?)?)
}

fn daemon_disabled_by_env() -> bool {
    cfg!(windows) || env_flag("AEL_NO_DAEMON")
}

fn open_engine(root: &Path) -> Result<Engine> {
    Ok(Engine::new(EngineConfig::new(root))?)
}

fn system_map(root: &Path, use_daemon: bool) -> Result<MapReport> {
    call_or_local(root, use_daemon, &CliMapRequest {})
}

/// List the `.ael/` files that differ from the base and ask on the terminal whether to accept them.
fn accept_spec_change(report: &ael_engine::CheckReport) -> Result<bool> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "`.ael/` differs from the base:")?;
    for diag in report.diagnostics() {
        if diag.rule == Rule::ModelReadonlySpec
            && let Some(loc) = &diag.loc
        {
            writeln!(stderr, "  {}", loc.file.display())?;
        }
    }
    write!(stderr, "Accept as architect? [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .context("reading the answer")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn write_json(out: &mut impl Write, value: &impl serde::Serialize, pretty: bool) -> Result<()> {
    if pretty {
        serde_json::to_writer_pretty(&mut *out, value)?;
    } else {
        serde_json::to_writer(&mut *out, value)?;
    }
    writeln!(out)?;
    Ok(())
}

/// Print `report` as JSON when `json` is set, otherwise the text `render` returns.
fn write_report(
    out: &mut impl Write,
    json: bool,
    pretty: bool,
    report: &impl serde::Serialize,
    render: impl FnOnce() -> String,
) -> Result<()> {
    if json {
        write_json(out, report, pretty)
    } else {
        write!(out, "{}", render())?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum CheckOutputFormat {
    Text,
    Json,
    Ndjson,
    Sarif { pretty: bool },
}

impl CheckOutputFormat {
    const fn from_flags(json: bool, ndjson: bool, sarif: bool, pretty: bool) -> Self {
        if ndjson {
            Self::Ndjson
        } else if sarif {
            Self::Sarif { pretty }
        } else if json {
            Self::Json
        } else {
            Self::Text
        }
    }
}

#[cfg(unix)]
#[derive(serde::Serialize)]
#[serde(untagged)]
enum ServeStatus {
    Running {
        running: bool,
        #[serde(flatten)]
        info: DaemonInfo,
    },
    Stopped {
        running: bool,
        root: PathBuf,
        socket: Option<PathBuf>,
        pid: Option<u32>,
    },
}

#[derive(Clone, Copy)]
enum CommandFailurePolicy {
    Default,
    ReadLookup,
    Lock,
    Reconcile,
    Hook,
}

fn command_error_code(err: &anyhow::Error) -> Option<ApiErrorCode> {
    err.downcast_ref::<EngineError>()
        .map(|e| ApiErrorCode::from(e.code()))
        .or_else(|| {
            err.downcast_ref::<ApiErrorDetail>()
                .map(|detail| detail.code)
        })
}

/// Map a structured command error to its CLI exit code according to the failing command's policy:
/// a missing corpus is a lookup error only for read/reconcile commands, and a spec that `ael lock`
/// or `ael reconcile` refuses is a failure the user fixes.
fn command_error_exit(err: &anyhow::Error, policy: CommandFailurePolicy) -> ExitCode {
    if matches!(policy, CommandFailurePolicy::Hook) {
        return ExitCode::from(INTERNAL_ERROR_EXIT_CODE);
    }
    let inspecting = matches!(
        policy,
        CommandFailurePolicy::ReadLookup | CommandFailurePolicy::Reconcile
    );
    let locking = matches!(
        policy,
        CommandFailurePolicy::Lock | CommandFailurePolicy::Reconcile
    );
    match command_error_code(err) {
        Some(ApiErrorCode::MissingCorpus) if !inspecting => ExitCode::FAILURE,
        Some(ApiErrorCode::CompileError) if locking => ExitCode::FAILURE,
        Some(
            ApiErrorCode::InvalidInput
            | ApiErrorCode::FileNotFound
            | ApiErrorCode::EntityNotFound
            | ApiErrorCode::EntityAmbiguous
            | ApiErrorCode::MissingCorpus,
        ) => ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE),
        _ => ExitCode::from(INTERNAL_ERROR_EXIT_CODE),
    }
}

fn exit_from_bool(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use ael_model::diff::CHANGE_RULES;

    use super::{Cli, EXIT_CODES};

    #[test]
    fn clap_definition_passes_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn diff_long_help_prints_every_change_rule_and_short_help_does_not() {
        let mut cmd = Cli::command();
        let diff = cmd.find_subcommand_mut("diff").expect("diff subcommand");
        let long = diff.render_long_help().to_string();
        let flat = long.split_whitespace().collect::<Vec<_>>().join(" ");
        for row in CHANGE_RULES {
            assert!(flat.contains(row.statement), "missing `{}`", row.statement);
        }
        let short = diff.render_help().to_string();
        assert!(
            !short.contains("Breaking-change rules"),
            "`ael diff -h` should stay short:\n{short}"
        );
    }

    #[test]
    fn exit_code_table_is_the_help_text() {
        let help = Cli::command().render_help().to_string();
        assert!(
            help.contains("Exit codes:"),
            "missing legend in help:\n{help}"
        );
        for (code, meaning) in EXIT_CODES {
            assert!(
                help.contains(meaning),
                "exit code {code} meaning `{meaning}` missing from help:\n{help}"
            );
        }
    }
}
