//! Per-worktree AEL server lifecycle: binds a Unix domain socket + metadata under a unified
//! runtime directory (`$XDG_RUNTIME_DIR/ael/<hash>/`), optional HTTP listener for the UI, and
//! optional foreground `tailscale serve` HTTPS proxy (`--tailscale`).

#[cfg(unix)]
pub(crate) mod client;
pub(crate) mod protocol;
pub(crate) mod router;

#[cfg(unix)]
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::Mutex;
#[cfg(unix)]
use tokio::sync::Notify;

#[cfg(unix)]
use self::client::{
    DaemonClient, current_binary_id, ensure_runtime_dir, info_path_for, read_daemon_info,
    runtime_dir_for, socket_path_for, stop_existing_daemon,
};
#[cfg(unix)]
use self::protocol::DaemonInfo;
pub(crate) use self::router::NamedWorkspace;
use self::router::{DaemonState, build_http_router, resolve_named_workspaces};
#[cfg(unix)]
use self::router::build_uds_router;

/// Default idle shutdown timeout for background `--uds-only` servers (15 minutes).
pub(crate) const DEFAULT_IDLE_SECS: u64 = 900;

const DEFAULT_WATCHDOG_MS: u64 = 30_000;
const TAILSCALE_STARTUP_BUF_MAX: usize = 8 * 1024;

/// How the HTTP listener serves Workbench UI assets.
#[derive(Debug, Clone)]
pub(crate) enum UiMode {
    /// Serve `/api/*` only; disable static Workbench UI assets.
    ApiOnly,
    /// Serve the embedded Workbench UI bundle.
    Embedded,
    /// Serve Workbench UI assets from a directory on disk (e.g. `ui/dist`).
    Dir(PathBuf),
}

/// Network exposure mode for the HTTP listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExposeMode {
    Local,
    Tailscale,
}

/// Listener mode for `ael serve` — makes invalid flag combinations (`uds_only + tailscale`,
/// `api_only + ui_dir`) unrepresentable.
#[derive(Debug, Clone)]
pub(crate) enum ServerMode {
    UdsOnly,
    Http {
        addr: SocketAddr,
        ui: UiMode,
        expose: ExposeMode,
    },
}

/// Configuration for running a per-worktree server (`ael serve`).
#[derive(Debug, Clone)]
pub(crate) struct DaemonRunConfig {
    pub(crate) root: PathBuf,
    /// Workspaces served beside `self` (`ael serve --workspace NAME=DIR`).
    pub(crate) workspaces: Vec<NamedWorkspace>,
    /// UDS-only background mode vs HTTP Workbench/API mode.
    pub(crate) mode: ServerMode,
    /// Auto-exit after this many idle seconds (`0` disables idle shutdown).
    pub(crate) idle_secs: u64,
    /// Foreground interactive mode: stop any existing server for this worktree before binding,
    /// and handle `SIGHUP` gracefully in addition to `SIGINT`/`SIGTERM`.
    #[cfg(unix)]
    pub(crate) foreground: bool,
}

/// Run the per-worktree server until signaled, shut down via `/_daemon/shutdown`, worktree/PID
/// ownership is lost, or idle timeout expires.
///
/// # Errors
/// Returns an error if the workspace root cannot be resolved, runtime directory cannot be
/// prepared, Tailscale setup fails, or binding the Unix/TCP listeners fails.
pub(crate) fn run_daemon_blocking(cfg: DaemonRunConfig) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building Tokio runtime for ael serve")?;
    rt.block_on(run_daemon(cfg))
}

/// Run a short async client operation on a current-thread Tokio runtime.
pub(crate) fn block_on<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building Tokio client runtime");
    rt.block_on(fut)
}

#[cfg(unix)]
async fn run_daemon(cfg: DaemonRunConfig) -> Result<()> {
    let canonical_root = cfg
        .root
        .canonicalize()
        .with_context(|| format!("resolving root {}", cfg.root.display()))?;
    let named_workspaces = resolve_named_workspaces(&cfg.workspaces)?;
    let (http_addr, ui_dir, api_only, expose) = match &cfg.mode {
        ServerMode::UdsOnly => (None, None, false, ExposeMode::Local),
        ServerMode::Http { addr, ui, expose } => {
            let (ui_dir, api_only) = resolve_ui(ui)?;
            (Some(*addr), ui_dir, api_only, *expose)
        }
    };

    if cfg.foreground {
        let _ = stop_existing_daemon(&canonical_root).await;
    } else {
        if let Some(existing) = read_daemon_info(&canonical_root)
            && DaemonClient::new(existing.socket).health().await.is_ok()
        {
            bail!(
                "an ael server (pid {}) is already running for {}",
                existing.pid,
                canonical_root.display()
            );
        }
        let existing_sock = socket_path_for(&canonical_root);
        if let Ok(health) = DaemonClient::new(existing_sock).health().await {
            bail!(
                "an ael server (pid {}) is already running for {}",
                health.pid,
                canonical_root.display()
            );
        }
    }

    let run_dir = runtime_dir_for(&canonical_root);
    ensure_runtime_dir(&run_dir)?;

    let socket_path = socket_path_for(&canonical_root);
    let _ = fs::remove_file(&socket_path);
    let uds_listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("binding Unix socket {}", socket_path.display()))?;

    let (tcp_listener, local_http_url, bound_port) = if let Some(addr) = http_addr {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding HTTP listener on {addr}"))?;
        let bound = listener.local_addr()?;
        let url = format!("http://{bound}");
        (Some(listener), Some(url), Some(bound))
    } else {
        (None, None, None)
    };

    let (tailscale_child, advertised_url) = match (expose, bound_port) {
        (ExposeMode::Tailscale, Some(bound)) => {
            let (child, ts_url) = start_tailscale_serve(bound).await?;
            (Some(child), Some(ts_url))
        }
        _ => (None, local_http_url.clone()),
    };

    let binary_id = current_binary_id();
    let shutdown = Arc::new(Notify::new());
    let state = Arc::new(
        DaemonState::new(
            canonical_root.clone(),
            binary_id.clone(),
            socket_path.clone(),
            advertised_url.clone(),
            ui_dir,
            api_only,
            Arc::clone(&shutdown),
        )
        .with_named_workspaces(named_workspaces),
    );

    let info = DaemonInfo {
        pid: std::process::id(),
        binary_id,
        root: canonical_root.clone(),
        socket: socket_path.clone(),
        http_url: advertised_url.clone(),
    };
    let info_path = info_path_for(&canonical_root);
    let mut pending = tempfile::NamedTempFile::new_in(&run_dir)?;
    serde_json::to_writer_pretty(&mut pending, &info)?;
    pending.persist(&info_path)?;

    if let Some(local_url) = &local_http_url {
        eprintln!("ael serve listening on {local_url}");
        if expose == ExposeMode::Tailscale
            && let Some(ts_url) = &advertised_url
        {
            eprintln!("  tailscale: {ts_url}");
        }
        eprintln!("  socket:    {}", socket_path.display());
        match &cfg.mode {
            ServerMode::Http {
                ui: UiMode::Dir(dir),
                ..
            } => {
                eprintln!("  assets:    {}", dir.display());
            }
            ServerMode::Http {
                ui: UiMode::ApiOnly,
                ..
            } => {
                eprintln!("  mode:      api-only (point Vite dev proxy at {local_url})");
            }
            ServerMode::Http {
                ui: UiMode::Embedded,
                ..
            } if !router::has_embedded_ui() => {
                eprintln!("  mode:      api-only (point Vite dev proxy at {local_url})");
            }
            ServerMode::Http {
                ui: UiMode::Embedded,
                ..
            } => {
                eprintln!("  assets:    embedded Workbench");
            }
            ServerMode::UdsOnly => {}
        }
    }

    // Monitor `tailscale serve` so unexpected exit triggers a clean shutdown, and normal shutdown
    // terminates it cleanly.
    let tailscale_task = tailscale_child.map(|mut child| {
        let ts_shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            tokio::select! {
                status = child.wait() => {
                    match status {
                        Ok(code) => eprintln!(
                            "warning: `tailscale serve` exited unexpectedly ({code}); shutting down"
                        ),
                        Err(err) => eprintln!(
                            "warning: failed waiting on `tailscale serve` ({err}); shutting down"
                        ),
                    }
                    ts_shutdown.notify_waiters();
                }
                () = ts_shutdown.notified() => {
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                }
            }
        })
    });

    // Unconditional watchdog: self-exit if the worktree/`.ael/` is deleted, another server
    // takes over `daemon.json`, or the idle timeout expires (when enabled).
    {
        let watchdog_state = Arc::clone(&state);
        let root_check = canonical_root.clone();
        let my_pid = std::process::id();
        let limit = cfg.idle_secs;
        let check_idle = limit > 0 && tcp_listener.is_none();
        let tick_ms = watchdog_interval_ms();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(tick_ms));
            interval.tick().await;
            loop {
                interval.tick().await;
                let worktree_alive = root_check.join(".ael").is_dir();
                let owns_info = read_daemon_info(&root_check).is_some_and(|cur| cur.pid == my_pid);
                let idle_expired = check_idle && watchdog_state.idle_secs() >= limit;
                if !worktree_alive || !owns_info || idle_expired {
                    watchdog_state.request_shutdown();
                    break;
                }
            }
        });
    }

    // Signal watcher (Ctrl-C / SIGTERM, plus SIGHUP in foreground mode).
    {
        let sig_shutdown = Arc::clone(&shutdown);
        let foreground = cfg.foreground;
        tokio::spawn(async move {
            let _ = wait_for_signal(foreground).await;
            sig_shutdown.notify_waiters();
        });
    }

    let uds_app = build_uds_router(Arc::clone(&state));
    let uds_shutdown = Arc::clone(&shutdown);
    let uds_task = tokio::spawn(async move {
        let _ = axum::serve(uds_listener, uds_app)
            .with_graceful_shutdown(async move {
                uds_shutdown.notified().await;
            })
            .await;
    });

    let http_result = if let Some(tcp) = tcp_listener {
        let http_app = build_http_router(Arc::clone(&state));
        let http_shutdown = Arc::clone(&shutdown);
        let res = axum::serve(tcp, http_app)
            .with_graceful_shutdown(async move {
                http_shutdown.notified().await;
            })
            .await
            .context("serving HTTP UI");
        if res.is_err() {
            shutdown.notify_waiters();
        }
        res
    } else {
        Ok(())
    };

    let _ = uds_task.await;
    if let Some(task) = tailscale_task {
        let _ = task.await;
    }

    // Metadata removal marks the end of socket cleanup. Leave the startup lock at its
    // original inode so processes waiting for it still share the same lock.
    if read_daemon_info(&canonical_root).is_some_and(|cur| cur.pid == std::process::id()) {
        let _ = fs::remove_file(&socket_path);
        let _ = fs::remove_file(&info_path);
    }

    http_result
}

fn resolve_ui(ui: &UiMode) -> Result<(Option<PathBuf>, bool)> {
    match ui {
        UiMode::ApiOnly => Ok((None, true)),
        UiMode::Embedded => Ok((None, false)),
        UiMode::Dir(dir) => {
            let canonical = dir
                .canonicalize()
                .with_context(|| format!("resolving UI directory {}", dir.display()))?;
            anyhow::ensure!(canonical.is_dir(), "{} is not a UI directory", canonical.display());
            Ok((Some(canonical), false))
        }
    }
}

#[cfg(windows)]
async fn run_daemon(cfg: DaemonRunConfig) -> Result<()> {
    let ServerMode::Http { addr, ui, expose } = cfg.mode else {
        bail!(
            "`ael serve --uds-only` is unavailable on Windows. Run `ael serve` for the HTTP server."
        );
    };
    let root = cfg
        .root
        .canonicalize()
        .with_context(|| format!("resolving root {}", cfg.root.display()))?;
    let workspaces = resolve_named_workspaces(&cfg.workspaces)?;
    let (ui_dir, api_only) = resolve_ui(&ui)?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding HTTP listener on {addr}"))?;
    let bound = listener.local_addr()?;
    let local_url = format!("http://{bound}");
    let (tailscale, url) = if expose == ExposeMode::Tailscale {
        let (child, url) = start_tailscale_serve(bound).await?;
        (Some(child), url)
    } else {
        (None, local_url.clone())
    };
    let state = Arc::new(
        DaemonState::new(root, Some(url.clone()), ui_dir, api_only).with_named_workspaces(workspaces),
    );
    let app = build_http_router(Arc::clone(&state));
    let idle_timeout = async move {
        if cfg.idle_secs == 0 {
            std::future::pending().await
        } else {
            let interval = watchdog_interval_ms().min(cfg.idle_secs.saturating_mul(1_000));
            loop {
                tokio::time::sleep(Duration::from_millis(interval)).await;
                if state.idle_secs() >= cfg.idle_secs {
                    break;
                }
            }
        }
    };
    let tailscale_exit = async {
        if let Some(mut child) = tailscale {
            match child.wait().await {
                Ok(status) => eprintln!("warning: `tailscale serve` exited unexpectedly ({status})"),
                Err(error) => {
                    eprintln!("warning: waiting for `tailscale serve` failed ({error})");
                }
            }
        } else {
            std::future::pending().await
        }
    };
    let mut ctrl_c = tokio::signal::windows::ctrl_c().context("registering Ctrl+C handler")?;
    eprintln!("ael serve listening on {local_url}");
    if expose == ExposeMode::Tailscale {
        eprintln!("  tailscale: {url}");
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = ctrl_c.recv() => {},
                () = idle_timeout => {},
                () = tailscale_exit => {},
            }
        })
        .await
        .context("serving HTTP UI")
}

async fn start_tailscale_serve(bound: SocketAddr) -> Result<(Child, String)> {
    let status_out = TokioCommand::new("tailscale")
        .args(["status", "--json"])
        .output()
        .await
        .context("running `tailscale status --json` (is Tailscale installed?)")?;
    if !status_out.status.success() {
        bail!(
            "`tailscale status --json` failed: {}",
            String::from_utf8_lossy(&status_out.stderr).trim()
        );
    }
    let status: serde_json::Value =
        serde_json::from_slice(&status_out.stdout).context("parsing `tailscale status --json`")?;
    let backend = status["BackendState"].as_str().unwrap_or("");
    if backend != "Running" {
        bail!("Tailscale backend is not running (state: `{backend}`)");
    }
    let dns = status["Self"]["DNSName"]
        .as_str()
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .context("`tailscale status --json` did not report Self.DNSName")?;

    let port = bound.port();
    let target = format!("http://{bound}");
    let mut child = TokioCommand::new("tailscale")
        .args(["serve", &format!("--https={port}"), &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("spawning foreground `tailscale serve`")?;

    let started = Arc::new(AtomicBool::new(false));
    let startup_buf = Arc::new(Mutex::new(String::new()));
    let stderr_task = child.stderr.take().map(|stderr| {
        let started_flag = Arc::clone(&started);
        let buf = Arc::clone(&startup_buf);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if started_flag.load(Ordering::Acquire) {
                    eprintln!("tailscale serve: {line}");
                } else {
                    let mut guard = buf.lock().await;
                    if guard.len() < TAILSCALE_STARTUP_BUF_MAX {
                        if !guard.is_empty() {
                            guard.push('\n');
                        }
                        let remaining = TAILSCALE_STARTUP_BUF_MAX - guard.len();
                        let clipped = line.chars().take(remaining).collect::<String>();
                        guard.push_str(&clipped);
                    }
                }
            }
        })
    });

    // Give `tailscale serve` a short window to fail fast if operator permissions are missing.
    tokio::time::sleep(Duration::from_millis(250)).await;
    if let Some(exit) = child.try_wait()? {
        let _ = child.wait().await;
        if let Some(task) = stderr_task {
            let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
        }
        let msg = startup_buf.lock().await.trim().to_string();
        bail!("`tailscale serve --https={port} {target}` exited immediately ({exit}): {msg}");
    }

    started.store(true, Ordering::Release);
    {
        let mut guard = startup_buf.lock().await;
        if !guard.is_empty() {
            for line in guard.lines() {
                eprintln!("tailscale serve: {line}");
            }
            guard.clear();
        }
    }

    let url = format!("https://{dns}:{port}");
    Ok((child, url))
}

fn watchdog_interval_ms() -> u64 {
    std::env::var("AEL_DAEMON_WATCHDOG_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&ms| ms >= 50)
        .unwrap_or(DEFAULT_WATCHDOG_MS)
}

#[cfg(unix)]
async fn wait_for_signal(foreground: bool) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate())?;
    if foreground {
        let mut sighup = signal(SignalKind::hangup())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
            _ = sighup.recv() => Ok(()),
        }
    } else {
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
}
