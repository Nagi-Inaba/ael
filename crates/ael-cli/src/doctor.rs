use std::fs;
#[cfg(unix)]
use std::fs::Permissions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode};

use ael_engine::{Engine, SpecDir};
use anyhow::{Context, Result};
#[cfg(unix)]
use rustix::{
    fs::{Access, access},
    io::Errno,
    process::{Pid, test_kill_process},
};
use serde::Serialize;
use serde_json::Value;

#[cfg(unix)]
use crate::daemon::client::{read_daemon_info, socket_path_for};
use crate::hook::{self, HookStatus, State as HookState};
use crate::{exit_from_bool, open_engine, write_json};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Id {
    Kcl,
    Git,
    Corpus,
    SpecChanges,
    Lock,
    ClaudeCode,
    Skill,
    GitPreCommit,
    HookPath,
    Daemon,
}

impl Id {
    fn label(self) -> &'static str {
        match self {
            Self::Kcl => "KCL toolchain",
            Self::Git => "Git",
            Self::Corpus => "AEL corpus",
            Self::SpecChanges => "Git status",
            Self::Lock => "Lock",
            Self::ClaudeCode => "Claude Code",
            Self::Skill => "Claude skill",
            Self::GitPreCommit => "Git pre-commit",
            Self::HookPath => "Hook PATH",
            Self::Daemon => "Daemon",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    fn badge(self) -> &'static str {
        match self {
            Self::Ok => "[OK]",
            Self::Warn => "[WARN]",
            Self::Fail => "[FAIL]",
        }
    }
}

#[derive(Serialize)]
struct Check {
    id: Id,
    label: &'static str,
    status: Status,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<&'static str>,
}

impl Check {
    fn new(id: Id, status: Status, detail: impl Into<String>, fix: Option<&'static str>) -> Self {
        Self {
            id,
            label: id.label(),
            status,
            detail: detail.into(),
            fix,
        }
    }

    fn ok(id: Id, detail: impl Into<String>) -> Self {
        Self::new(id, Status::Ok, detail, None)
    }
}

#[derive(Serialize)]
struct Report {
    ok: bool,
    checks: Vec<Check>,
}

pub(crate) fn run(
    root: &Path,
    json: bool,
    pretty: bool,
    use_daemon: bool,
    out: &mut impl Write,
) -> Result<ExitCode> {
    let root = root
        .canonicalize()
        .with_context(|| format!("resolving {}", root.display()))?;
    let mut builder = tempfile::Builder::new();
    builder.prefix("ael-doctor-");
    #[cfg(unix)]
    builder.permissions(Permissions::from_mode(0o700));
    let scratch = builder
        .tempdir()
        .context("creating KCL scratch directory")?;
    // SAFETY: CLI dispatch reaches this command on the main thread before any threads
    // start. Isolate the embedded compiler's vendor/cache paths so `ael doctor` stays
    // strictly read-only against the user's home directory.
    unsafe {
        std::env::set_var("KCL_PKG_PATH", scratch.path());
        std::env::set_var("AEL_NO_CACHE", "1");
    }
    let kcl = kcl_check();
    let git = git_check(&root);
    let mut corpus = inspect_corpus(&root);
    let lock = lock_check(&root, corpus.as_mut().ok().map(|(engine, _)| engine));
    let corpus = match corpus {
        Ok((_, entities)) => {
            let noun = if entities == 1 { "entity" } else { "entities" };
            Check::ok(Id::Corpus, format!("{entities} {noun} compiled"))
        }
        Err(check) => check,
    };
    let mut results = vec![kcl, git, corpus, lock];
    results.extend(spec_changes_check(&root));
    results.extend(integration_checks(&root));
    results.push(daemon_check(&root, use_daemon));
    let report = Report {
        ok: results.iter().all(|check| check.status != Status::Fail),
        checks: results,
    };
    scratch.close().context("removing KCL scratch directory")?;
    if json || pretty {
        write_json(out, &report, pretty)?;
    } else {
        for check in &report.checks {
            let detail = check.detail.replace(char::is_control, " ");
            write!(
                out,
                "{:<6}  {:<14}  {detail}",
                check.status.badge(),
                check.label
            )?;
            if let Some(fix) = check.fix {
                write!(out, "  Next: `{fix}`")?;
            }
            writeln!(out)?;
        }
    }
    Ok(exit_from_bool(report.ok))
}

/// AEL links the KCL compiler in-process, so there is never an external `kcl` binary to probe and
/// a missing `kcl` on `PATH` is not a doctor failure.
fn kcl_check() -> Check {
    Check::ok(Id::Kcl, "embedded in ael (no external kcl binary required)")
}

/// True when a bare `ael` executable resolves on `PATH` (what installed hooks invoke).
pub(crate) fn ael_on_path() -> bool {
    on_path("ael")
}

/// Whether an executable named `name` is on `PATH`.
pub(crate) fn on_path(name: &str) -> bool {
    #[cfg(windows)]
    let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            #[cfg(unix)]
            {
                let bin = dir.join(name);
                bin.is_file() && access(&bin, Access::EXEC_OK).is_ok()
            }
            #[cfg(windows)]
            {
                extensions
                    .split(';')
                    .filter(|extension| extension.starts_with('.'))
                    .any(|extension| dir.join(format!("{name}{extension}")).is_file())
            }
        })
    })
}

fn git_check(root: &Path) -> Check {
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(root)
            .env("LC_ALL", "C")
            .args(args)
            .output()
    };
    let top = match git(&["rev-parse", "--show-toplevel"]) {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout)
            .trim_end_matches('\n')
            .to_owned(),
        Ok(output) => {
            let detail = String::from_utf8_lossy(&output.stderr);
            if detail.starts_with("fatal: not a git repository") {
                return Check::new(
                    Id::Git,
                    Status::Warn,
                    "outside a Git repository",
                    Some("git init"),
                );
            }
            return Check::new(Id::Git, Status::Warn, detail.trim(), None);
        }
        Err(err) => {
            return Check::new(
                Id::Git,
                Status::Warn,
                format!("cannot run git ({err})"),
                None,
            );
        }
    };
    let branch = git(&["symbolic-ref", "--quiet", "--short", "HEAD"])
        .ok()
        .filter(|output| output.status.success())
        .map_or_else(
            || "detached HEAD".to_owned(),
            |output| {
                String::from_utf8_lossy(&output.stdout)
                    .trim_end()
                    .to_owned()
            },
        );
    match git(&["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]) {
        Ok(output) if output.status.success() => {
            let head = String::from_utf8_lossy(&output.stdout);
            Check::ok(
                Id::Git,
                format!("{top} ({branch}, HEAD {})", head.trim_end()),
            )
        }
        _ => Check::new(
            Id::Git,
            Status::Warn,
            format!("{top} ({branch}, no HEAD commit)"),
            Some("git commit --allow-empty -m 'Initial commit'"),
        ),
    }
}

fn spec_changes_check(root: &Path) -> Option<Check> {
    if !root.join(".ael").is_dir() {
        return None;
    }
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--",
            ".ael",
        ])
        .output()
        .ok()?;
    (output.status.success() && !output.stdout.is_empty()).then(|| {
        Check::new(
            Id::SpecChanges,
            Status::Warn,
            "uncommitted .ael/ changes (`ael check` asks to accept them)",
            Some(r#"git add .ael && git commit -m "chore: add AEL architecture spec""#),
        )
    })
}

fn inspect_corpus(root: &Path) -> std::result::Result<(Engine, usize), Check> {
    let compile_failure = |detail| Check::new(Id::Corpus, Status::Fail, detail, Some("ael check"));
    match root.join(".ael").try_exists() {
        Ok(true) => {}
        Ok(false) => {
            return Err(Check::new(
                Id::Corpus,
                Status::Fail,
                ".ael/ missing",
                Some("ael init"),
            ));
        }
        Err(err) => return Err(compile_failure(format!("cannot inspect .ael/ ({err})"))),
    }

    // The local compiler may regenerate .ael/.gen, which read-only checks ignore.
    let mut engine = open_engine(root).map_err(|err| compile_failure(format!("{err:#}")))?;
    let map = engine
        .map()
        .map_err(|err| compile_failure(format!("compile failed ({err})")))?;
    let workspace = engine.cached_workspace().expect("map loads the workspace");
    if let Some(error) = workspace.compile_error_messages().first() {
        return Err(compile_failure(format!("compile failed ({error})")));
    }
    Ok((engine, map.total_entities))
}

fn lock_check(root: &Path, engine: Option<&mut Engine>) -> Check {
    let warn = |detail| Check::new(Id::Lock, Status::Warn, detail, Some("ael lock"));
    match SpecDir::new(root).read_lock() {
        Ok(None) => return warn(".ael/ael.lock missing".to_owned()),
        Err(err) => return warn(format!("{err:#}")),
        Ok(Some(_)) => {}
    }
    let Some(engine) = engine else {
        return Check::new(Id::Lock, Status::Warn, "waiting for a healthy corpus", None);
    };
    match engine.lock_is_current() {
        Ok(true) => Check::ok(Id::Lock, "in sync"),
        Ok(false) => warn("out of date; run `ael check` to see what changed".to_owned()),
        Err(err) => warn(format!("cannot check the lock ({err})")),
    }
}

impl HookStatus {
    fn check(&self, id: Id, scope: &str, fix: &'static str) -> Check {
        match self.state {
            HookState::Installed => Check::ok(id, format!("installed{scope}")),
            state => {
                let detail = match (state, self.error.as_deref()) {
                    (_, Some(error)) => format!("invalid configuration{scope} ({error})"),
                    (HookState::Partial | HookState::Stale, _) => format!("partial{scope}"),
                    _ => "missing".to_owned(),
                };
                Check::new(id, Status::Warn, detail, Some(fix))
            }
        }
    }

    fn contents(&self) -> Option<String> {
        fs::read_to_string(self.path.as_ref()?).ok()
    }

    fn claude_uses_bare_ael(&self) -> bool {
        let Some(settings) = self
            .contents()
            .and_then(|contents| serde_json::from_str::<Value>(&contents).ok())
        else {
            return false;
        };
        settings["hooks"]
            .as_object()
            .into_iter()
            .flat_map(|events| events.values())
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|group| group["hooks"].as_array())
            .flatten()
            .any(|action| {
                action["type"] == "command"
                    && action["command"].as_str().is_some_and(|command| {
                        command.trim_start().starts_with("ael hook claude-code ")
                    })
            })
    }

    fn git_uses_bare_ael(&self) -> bool {
        self.state == HookState::Installed
            && self.contents().is_some_and(|script| {
                script.lines().any(|line| {
                    let trimmed = line.trim_start();
                    trimmed.starts_with("ael --no-daemon --root ")
                })
            })
    }
}

fn integration_checks(root: &Path) -> Vec<Check> {
    const CLAUDE_FIX: &str = "ael hook install claude-code";
    const GIT_FIX: &str = "ael hook install git-pre-commit";

    // Share the hook status command's checks for AEL ownership and stale configuration.
    let local = hook::statuses(root, false);
    let ael_missing = !ael_on_path();
    let global = (ael_missing || local.claude_code.state != HookState::Installed)
        .then(|| hook::statuses(root, true));
    // The skill is installed beside the Claude Code settings, so both are read from one scope.
    let (claude, scope) = if local.claude_code.state != HookState::Installed
        && let Some(global) = &global
        && (global.claude_code.state == HookState::Installed
            || (local.claude_code.state == HookState::Missing
                && global.claude_code.state != HookState::Missing))
    {
        (global, " (global)")
    } else {
        (&local, " (project)")
    };
    let mut skill = claude.skill.check(Id::Skill, scope, CLAUDE_FIX);
    if claude.skill.error.is_some() {
        // Install refuses to replace an edited skill; the detail says what to do instead.
        skill.fix = None;
    }
    let mut results = vec![
        claude.claude_code.check(Id::ClaudeCode, scope, CLAUDE_FIX),
        skill,
        local.git_pre_commit.check(Id::GitPreCommit, "", GIT_FIX),
    ];
    if ael_missing
        && (local.claude_code.claude_uses_bare_ael()
            || local.git_pre_commit.git_uses_bare_ael()
            || global.is_some_and(|hooks| hooks.claude_code.claude_uses_bare_ael()))
    {
        results.push(Check::new(
            Id::HookPath,
            Status::Warn,
            "ael is not on PATH, but an installed hook invokes it by name",
            None,
        ));
    }
    results
}

#[cfg(unix)]
fn daemon_check(root: &Path, use_daemon: bool) -> Check {
    if !use_daemon {
        return Check::ok(Id::Daemon, "disabled (AEL_NO_DAEMON / --no-daemon)");
    }
    if let Some(info) = read_daemon_info(root)
        && info.root == root
        && info.socket == socket_path_for(root)
        && info
            .socket
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_socket())
        && let Some(pid) = i32::try_from(info.pid).ok().and_then(Pid::from_raw)
        && matches!(test_kill_process(pid), Ok(()) | Err(Errno::PERM))
    {
        return Check::ok(Id::Daemon, format!("running (pid {})", info.pid));
    }
    Check::ok(
        Id::Daemon,
        "idle/on-demand (auto-starts on first hook or CLI call)",
    )
}

#[cfg(windows)]
fn daemon_check(_root: &Path, _use_daemon: bool) -> Check {
    Check::ok(Id::Daemon, "direct execution on Windows")
}
