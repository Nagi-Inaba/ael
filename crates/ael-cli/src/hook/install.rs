//! Hook installation, uninstallation, preview, and status inspection for Claude Code and Git.

use std::collections::BTreeMap;
use std::env;
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::Command;

use ael_engine::GitRev;
use anyhow::{Context, Result, ensure};
#[cfg(unix)]
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, RawMode, fchmod, flock, mkdirat, open, openat,
    readlinkat, renameat, statat, symlinkat, unlinkat,
};
#[cfg(unix)]
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{resolve_state_path, write_output};

const CLAUDE_SETTINGS: &str = ".claude/settings.json";
pub(super) const CLAUDE_SKILL: &str = ".claude/skills/ael/SKILL.md";
const AGENT_SKILL: &str = ".agents/skills/ael/SKILL.md";
const MANAGED_COMMAND: &str = " # ael-managed-hook:";
const GIT_BEGIN: &[u8] = b"# >>> ael-pre-commit >>>";
const GIT_END: &[u8] = b"# <<< ael-pre-commit <<<";
const GIT_SHEBANG: &[u8] = b"#!/usr/bin/env sh\n";
const GIT_SCOPE: &str = "git-pre-commit-index";
const GIT_ORIGINAL: &str = "# ael-original-hook: ";
const GIT_SCRIPT: &str = "# ael-original-script: ";

#[derive(clap::Subcommand)]
pub enum Manage {
    /// Install AEL hooks without replacing unrelated configuration.
    ///
    /// `claude-code` also writes the `ael` skill to `.claude/skills/ael/SKILL.md`. It refuses to replace or remove a copy someone has edited.
    ///
    /// The `git-pre-commit` hook runs `ael check` on the staged snapshot. A commit that changes `.ael/` against a base that has it asks `[y/N]` at a terminal, or needs `git -c ael.architect=true commit`; an accepted spec commit then runs `ael check --yes --strict`.
    Install {
        #[command(flatten)]
        selection: Selection,
        /// AEL executable path for Claude Code and Git hooks.
        #[arg(long, value_name = "PATH")]
        bin: Option<PathBuf>,
        /// Base revision for Claude Code checks.
        #[arg(long, value_name = "REV")]
        base: Option<GitRev>,
    },
    /// Remove AEL-managed hooks.
    Uninstall(Selection),
    /// Show which AEL hooks are installed.
    Status {
        /// Check Claude Code settings under HOME.
        #[arg(long)]
        global: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
pub struct Selection {
    #[arg(value_enum)]
    target: Target,
    /// Use Claude Code settings under HOME.
    #[arg(long)]
    global: bool,
    /// Print the plan without writing files.
    #[arg(long)]
    dry_run: bool,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Target {
    ClaudeCode,
    GitPreCommit,
    All,
}

pub(super) enum Edit {
    Install {
        bin: String,
        base: Option<GitRev>,
        preserve_configured: bool,
    },
    Uninstall,
}

impl Edit {
    fn preserves_configured(&self) -> bool {
        matches!(
            self,
            Self::Install {
                preserve_configured: true,
                ..
            }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Integration {
    /// The universal skill at `.agents/skills/ael/SKILL.md`.
    Skill,
    /// The Claude Code copy of the skill, without hooks.
    ClaudeSkill,
    /// Claude Code hooks and skill.
    Claude,
    Git,
}

pub(crate) struct IntegrationPreview {
    pub path: PathBuf,
    pub action: &'static str,
}

pub(crate) fn preview_integrations(
    root: &Path,
    integrations: &[Integration],
) -> Result<Vec<IntegrationPreview>> {
    let edit = Edit::Install {
        bin: "ael".into(),
        base: None,
        preserve_configured: true,
    };
    let changes = plan_integrations(root, integrations, false, &edit)?;
    let mut previews = Vec::with_capacity(changes.len());
    for change in changes {
        let action = change.action();
        let rel = change
            .file
            .path
            .strip_prefix(root)
            .unwrap_or(&change.file.path)
            .to_path_buf();
        previews.push(IntegrationPreview { path: rel, action });
    }
    Ok(previews)
}

pub(crate) fn install_integrations(
    root: &Path,
    integrations: &[Integration],
    mut report: impl FnMut(&Path, &str) -> io::Result<()>,
) -> Result<()> {
    let edit = Edit::Install {
        bin: "ael".into(),
        base: None,
        preserve_configured: true,
    };
    let changes = plan_integrations(root, integrations, false, &edit)?;
    apply_changes(&changes)?;
    for change in changes {
        let path = &change.file.path;
        report(path.strip_prefix(root).unwrap_or(path), change.action())?;
    }
    if integrations
        .iter()
        .any(|choice| matches!(choice, Integration::Claude | Integration::Git))
    {
        warn_if_ael_missing();
    }
    Ok(())
}

fn warn_if_ael_missing() {
    if !crate::doctor::ael_on_path() {
        eprintln!(
            "warning: AEL hooks invoke `ael` from PATH, but no `ael` executable was \
             found there. Install it globally (`npm install -g @0xff-ai/ael` or \
             `cargo install --path crates/ael-cli`) or re-run with `--bin <path-to-ael>`."
        );
    }
}

impl Manage {
    pub fn run(self, root: &Path, out: &mut impl Write) -> Result<()> {
        let root = root
            .canonicalize()
            .with_context(|| format!("resolving {}", root.display()))?;
        match self {
            Self::Install {
                selection,
                bin,
                base,
            } => {
                let bare = bin.is_none();
                let dry_run = selection.dry_run;
                let bin = match bin {
                    Some(path) => {
                        ensure!(!path.as_os_str().is_empty(), "--bin must be nonempty");
                        let path = std::path::absolute(path)?;
                        let path = path.to_str().context("--bin must be valid UTF-8")?;
                        ensure!(!path.contains('\n'), "--bin must fit on one line");
                        #[cfg(unix)]
                        let path = shell_word(path);
                        #[cfg(windows)]
                        let path = path.to_owned();
                        path
                    }
                    None => "ael".to_owned(),
                };
                selection.run(
                    &root,
                    &Edit::Install {
                        bin,
                        base,
                        preserve_configured: false,
                    },
                    out,
                )?;
                // Hooks invoke bare `ael` unless `--bin` pinned an absolute path, so a global
                // install on PATH is required. Warn (never fail) instead of leaving the user with
                // hooks that silently never run.
                if bare && !dry_run {
                    warn_if_ael_missing();
                }
                Ok(())
            }
            Self::Uninstall(selection) => selection.run(&root, &Edit::Uninstall, out),
            Self::Status { global, json } => status(&root, global, json, out),
        }
    }
}

impl Selection {
    fn run(self, root: &Path, edit: &Edit, out: &mut impl Write) -> Result<()> {
        let mut integrations = Vec::new();
        if !matches!(self.target, Target::GitPreCommit) {
            integrations.push(Integration::Claude);
        }
        if !matches!(self.target, Target::ClaudeCode) {
            integrations.push(Integration::Git);
        }
        #[cfg(windows)]
        if !self.global && matches!(self.target, Target::All) {
            integrations.push(Integration::Skill);
        }
        let changes = plan_integrations(root, &integrations, self.global, edit)?;
        if !self.dry_run {
            apply_changes(&changes)?;
        }
        let operation = if matches!(edit, Edit::Install { .. }) {
            "install"
        } else {
            "uninstall"
        };
        if self.json {
            return write_output(
                out,
                Some(json!({
                    "operation": operation,
                    "dry_run": self.dry_run,
                    "changes": changes.iter().map(|plan| json!({
                        "path": plan.file.path.to_string_lossy(),
                        "action": plan.action(),
                    })).collect::<Vec<_>>(),
                })),
            );
        }
        for change in changes {
            let action = match (self.dry_run, change.action()) {
                (true, "created") => "would create",
                (true, "updated") => "would update",
                (true, "removed") => "would remove",
                (_, action) => action,
            };
            writeln!(out, "{action} {}", change.file.path.display())?;
        }
        Ok(())
    }
}

fn plan_integrations(
    root: &Path,
    integrations: &[Integration],
    global: bool,
    edit: &Edit,
) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    let claude_file = |name, follow_final| {
        let path = claude_path(root, global, name)?;
        if !global {
            ConfigFile::read_project(root, path, follow_final)
        } else if follow_final {
            ConfigFile::read(path)
        } else {
            ConfigFile::read_local(path)
        }
    };
    for integration in integrations {
        match integration {
            Integration::Skill => changes.push(plan_skill(
                ConfigFile::read_project(root, root.join(AGENT_SKILL), false)?,
                edit,
            )?),
            Integration::Claude => {
                changes.push(plan_json(claude_file(CLAUDE_SETTINGS, true)?, |doc| {
                    claude_events(doc, Some(edit))?;
                    Ok(())
                })?);
                changes.push(plan_skill(claude_file(CLAUDE_SKILL, false)?, edit)?);
            }
            Integration::ClaudeSkill => {
                changes.push(plan_skill(claude_file(CLAUDE_SKILL, false)?, edit)?);
            }
            Integration::Git => match git_hook_path(root)? {
                Some(path) => changes.push(plan_git(path, edit)?),
                None => ensure!(
                    !matches!(edit, Edit::Install { .. }),
                    "{} is outside a Git repository",
                    root.display()
                ),
            },
        }
    }
    Ok(changes)
}

fn apply_changes(changes: &[Change]) -> Result<()> {
    for change in changes {
        change.apply()?;
    }
    Ok(())
}

fn claude_path(root: &Path, global: bool, file: &str) -> Result<PathBuf> {
    if global {
        #[cfg(unix)]
        let home = env::var_os("HOME").filter(|value| !value.is_empty()).context("HOME is unset")?;
        #[cfg(windows)]
        let home = ["USERPROFILE", "HOME"]
            .into_iter()
            .filter_map(env::var_os)
            .find(|value| !value.is_empty())
            .context("USERPROFILE and HOME are unset")?;
        Ok(PathBuf::from(home).join(file))
    } else {
        Ok(root.join(file))
    }
}

pub(super) fn git_hook_path(root: &Path) -> Result<Option<PathBuf>> {
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(root)
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .context("resolving the Git pre-commit hook path")
    };
    let path_from = |output: std::process::Output| {
        ensure!(
            output.status.success(),
            "resolving the Git pre-commit hook path: {}",
            String::from_utf8_lossy(&output.stderr).trim_end()
        );
        let line = output
            .stdout
            .strip_suffix(b"\n")
            .context("missing Git path")?;
        #[cfg(unix)]
        let path = PathBuf::from(OsStr::from_bytes(line));
        #[cfg(windows)]
        let path = PathBuf::from(std::str::from_utf8(line.strip_suffix(b"\r").unwrap_or(line))?);
        Ok(path)
    };
    let output = git(&["rev-parse", "--path-format=absolute", "--git-path", "hooks"])?;
    if output.stderr.starts_with(b"fatal: not a git repository") {
        return Ok(None);
    }
    let dir = resolve_hook_directory(&path_from(output)?)?;
    let configured = git(&["config", "--get", "core.hooksPath"])?;
    let allowed = match configured.status.code() {
        Some(0) => path_from(git(&["rev-parse", "--show-toplevel"])?)?,
        Some(1) => path_from(git(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ])?)?,
        _ => anyhow::bail!(
            "reading core.hooksPath: {}",
            String::from_utf8_lossy(&configured.stderr).trim_end()
        ),
    };
    // A custom hooks directory can be shared by unrelated repositories.
    ensure!(
        dir.starts_with(allowed.canonicalize()?),
        "Git hooks directory {} is outside the repository; choose a repository-local core.hooksPath",
        dir.display()
    );
    Ok(Some(dir.join("pre-commit")))
}

fn resolve_hook_directory(path: &Path) -> Result<PathBuf> {
    match path.canonicalize() {
        Ok(dir) => {
            ensure!(dir.is_dir(), "{} is not a directory", dir.display());
            Ok(dir)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound && !path.is_symlink() => {
            let parent = path.parent().context("missing Git hook directory parent")?;
            let name = path.file_name().context("invalid Git hook directory")?;
            Ok(resolve_hook_directory(parent)?.join(name))
        }
        Err(err) => Err(err).with_context(|| format!("resolving {}", path.display())),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Installed,
    Partial,
    Missing,
    Stale,
}

impl State {
    fn label(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::Stale => "stale",
        }
    }
}

#[derive(Serialize)]
pub(crate) struct HookStatus {
    pub(crate) path: Option<camino::Utf8PathBuf>,
    pub(crate) state: State,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    events: EventStates,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

impl HookStatus {
    fn read(
        path: Result<Option<PathBuf>>,
        inspect: impl FnOnce(PathBuf, &mut Self) -> Result<State>,
    ) -> Self {
        let mut status = Self {
            path: None,
            state: State::Missing,
            events: BTreeMap::new(),
            error: None,
        };
        match path.and_then(|path| {
            let Some(path) = path else {
                return Ok(State::Missing);
            };
            status.path = Some(
                camino::Utf8PathBuf::from_path_buf(path.clone()).unwrap_or_else(|p| {
                    camino::Utf8PathBuf::from(p.to_string_lossy().into_owned())
                }),
            );
            inspect(path, &mut status)
        }) {
            Ok(state) => status.state = state,
            Err(err) => {
                status.state = State::Stale;
                status.error = Some(format!("{err:#}"));
            }
        }
        status
    }

    fn print(&self, out: &mut impl Write, name: &str) -> Result<()> {
        write!(out, "{name}: {}", self.state.label())?;
        if let Some(path) = &self.path {
            write!(out, " ({path})")?;
        }
        writeln!(out)?;
        if let Some(error) = &self.error {
            writeln!(out, "  {error}")?;
        }
        for (event, state) in &self.events {
            writeln!(out, "  {event}: {}", state.label())?;
        }
        Ok(())
    }
}

/// The state of each AEL integration, as `ael hook status` reports it.
#[derive(Serialize)]
pub(crate) struct HookStatuses {
    pub(crate) claude_code: HookStatus,
    pub(crate) skill: HookStatus,
    pub(crate) git_pre_commit: HookStatus,
}

fn status(root: &Path, global: bool, json: bool, out: &mut impl Write) -> Result<()> {
    let statuses = statuses(root, global);
    if json {
        write_output(out, Some(serde_json::to_value(&statuses)?))
    } else {
        statuses.claude_code.print(out, "Claude Code")?;
        statuses.skill.print(out, "Claude Code skill")?;
        statuses.git_pre_commit.print(out, "Git pre-commit")
    }
}

/// Read every integration's state under the canonical `root`.
pub(crate) fn statuses(root: &Path, global: bool) -> HookStatuses {
    let claude_code = HookStatus::read(
        claude_path(root, global, CLAUDE_SETTINGS).map(Some),
        |path, status| {
            let file = ConfigFile::read(path)?;
            status.events = claude_events(&mut file.json()?, None)?;
            Ok(
                if status
                    .events
                    .values()
                    .all(|state| *state == State::Installed)
                {
                    State::Installed
                } else if status.events.values().all(|state| *state == State::Missing) {
                    State::Missing
                } else if status.events.values().any(|state| *state == State::Stale) {
                    State::Stale
                } else {
                    State::Partial
                },
            )
        },
    );
    let skill = HookStatus::read(
        claude_path(root, global, CLAUDE_SKILL).map(Some),
        |path, _| skill_state(&ConfigFile::read_local(path)?),
    );
    let git_pre_commit = HookStatus::read(git_hook_path(root), |path, _| {
        git_state(&ConfigFile::read_verified_hook(path)?)
    });
    HookStatuses {
        claude_code,
        skill,
        git_pre_commit,
    }
}

type Object = serde_json::Map<String, Value>;
type EventStates = BTreeMap<&'static str, State>;

fn shell_word(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

#[cfg(windows)]
fn powershell_word(word: &str) -> String {
    let mut quoted = String::from("'");
    for ch in word.chars() {
        if matches!(ch, '\'' | '‘' | '’' | '‚' | '‛') {
            quoted.push(ch);
        }
        quoted.push(ch);
    }
    quoted.push('\'');
    quoted
}

fn mark_command(body: &str, scope: &str) -> String {
    // A shell comment identifies ownership even when the command is edited. The digest lets
    // status detect drift without resolving the user's binary or guessing their base revision.
    format!("{body}{MANAGED_COMMAND}{}", managed_digest(scope, body))
}

fn managed_digest(scope: &str, body: &str) -> String {
    let digest = blake3::Hasher::new()
        .update(scope.as_bytes())
        .update(body.as_bytes())
        .finalize()
        .to_hex();
    digest[..16].to_owned()
}

fn valid_command(command: &str, scope: &str) -> bool {
    command
        .rsplit_once(MANAGED_COMMAND)
        .is_some_and(|(body, _)| mark_command(body, scope) == command)
}

fn owned_command(action: &Value) -> Option<&str> {
    let command = action.get("command")?.as_str()?;
    let (_, digest) = command.rsplit_once(MANAGED_COMMAND)?;
    (digest.len() == 16 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(command)
}

struct Event {
    name: &'static str,
    arg: &'static str,
    matcher: Option<&'static str>,
}

const EVENTS: [Event; 3] = [
    Event {
        name: "SessionStart",
        arg: "session-start",
        matcher: None,
    },
    Event {
        name: "PostToolUse",
        arg: "post-tool-use",
        matcher: Some("Edit|Write|MultiEdit"),
    },
    Event {
        name: "Stop",
        arg: "stop",
        matcher: None,
    },
];

impl Event {
    fn registration(&self, bin: &str, base: Option<&GitRev>) -> Value {
        #[cfg(unix)]
        let mut command = format!("{bin} hook claude-code {}", self.arg);
        #[cfg(windows)]
        let mut command = format!(
            "$ErrorActionPreference = 'Stop'; $utf8 = [Text.UTF8Encoding]::new($false); \
             [Console]::InputEncoding = $utf8; [Console]::OutputEncoding = $utf8; \
             $OutputEncoding = $utf8; [Console]::In.ReadToEnd() | & {} hook claude-code {}",
            powershell_word(bin), self.arg
        );
        if let Some(base) = base {
            command.push_str(" --base ");
            #[cfg(unix)]
            command.push_str(&shell_word(base.as_str()));
            #[cfg(windows)]
            command.push_str(&powershell_word(base.as_str()));
        }
        #[cfg(windows)]
        command.push_str("; exit $LASTEXITCODE");
        let command = mark_command(&command, self.name);
        #[cfg(unix)]
        let action = json!({"type": "command", "command": command});
        #[cfg(windows)]
        let action = json!({"type": "command", "shell": "powershell", "command": command});
        let mut group = json!({"hooks": [action]});
        if let Some(matcher) = self.matcher {
            group["matcher"] = json!(matcher);
        }
        group
    }

    fn state(&self, groups: &[Value]) -> Result<State> {
        let mut state = State::Missing;
        for group in groups {
            let actions = group
                .get("hooks")
                .and_then(Value::as_array)
                .with_context(|| {
                    format!("hooks.{} entries must contain a hooks array", self.name)
                })?;
            let matcher = self.matcher.map(Value::from);
            for (action, command) in actions
                .iter()
                .filter_map(|action| Some((action, owned_command(action)?)))
            {
                #[cfg(unix)]
                let valid_shell = action.as_object().is_some_and(|fields| fields.len() == 2);
                #[cfg(windows)]
                let valid_shell = action["shell"] == "powershell"
                    && action.as_object().is_some_and(|fields| fields.len() == 3);
                state = if state == State::Missing
                    && group.get("matcher") == matcher.as_ref()
                    && valid_shell
                    && action["type"] == "command"
                    && valid_command(command, self.name)
                {
                    State::Installed
                } else {
                    State::Stale
                };
            }
        }
        Ok(state)
    }
}

fn object_field<'a>(
    doc: &'a mut Object,
    name: &str,
    create: bool,
) -> Result<Option<&'a mut Object>> {
    if create {
        doc.entry(name)
            .or_insert_with(|| Value::Object(Object::new()));
    }
    doc.get_mut(name)
        .map(|field| {
            field
                .as_object_mut()
                .with_context(|| format!("{name} must be an object"))
        })
        .transpose()
}

fn claude_events(doc: &mut Object, edit: Option<&Edit>) -> Result<EventStates> {
    let install = matches!(edit, Some(Edit::Install { .. }));
    let mut empty = Object::new();
    let hooks = object_field(doc, "hooks", install)?.unwrap_or(&mut empty);
    let had_hooks = !hooks.is_empty();
    let mut states = BTreeMap::new();
    for event in EVENTS {
        if install {
            hooks
                .entry(event.name)
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        let Some(groups) = hooks.get_mut(event.name) else {
            states.insert(event.name, State::Missing);
            continue;
        };
        let groups = groups
            .as_array_mut()
            .with_context(|| format!("hooks.{} must be an array", event.name))?;
        let state = event.state(groups)?;
        states.insert(event.name, state);
        if let Some(edit) = edit {
            if edit.preserves_configured() && state != State::Missing {
                continue;
            }
            let registration = match edit {
                Edit::Install { bin, base, .. } => Some(event.registration(bin, base.as_ref())),
                Edit::Uninstall => None,
            };
            if state == State::Installed
                && registration
                    .as_ref()
                    .is_some_and(|value| groups.contains(value))
            {
                continue;
            }
            groups.retain_mut(|group| {
                let fields = group
                    .as_object_mut()
                    .expect("group validated by Event::state");
                let contains_other_fields =
                    fields.keys().any(|key| key != "hooks" && key != "matcher");
                let actions = fields
                    .get_mut("hooks")
                    .and_then(Value::as_array_mut)
                    .expect("group has a hooks array");
                let was_empty = actions.is_empty();
                actions.retain(|action| owned_command(action).is_none());
                was_empty || !actions.is_empty() || contains_other_fields
            });
            if let Some(registration) = registration {
                groups.push(registration);
            } else if state != State::Missing && groups.is_empty() {
                hooks.remove(event.name);
            }
        }
    }
    if had_hooks && hooks.is_empty() {
        doc.remove("hooks");
    }
    Ok(states)
}

pub(super) const SKILL: &str = include_str!("../../../../skills/ael/SKILL.md");
const SKILL_SCOPE: &str = "claude-code-skill";
const SKILL_MARK: &str = "\n<!-- ael-managed-skill: ";

/// The skill as installed: the embedded text plus a digest line, so a later install can
/// replace a copy an older `ael` wrote and still recognize one someone has edited.
pub(super) fn mark_skill(body: &str) -> String {
    format!(
        "{body}{SKILL_MARK}{} -->\n",
        managed_digest(SKILL_SCOPE, body)
    )
}

pub(super) fn skill_state(file: &ConfigFile) -> Result<State> {
    let installed = mark_skill(SKILL);
    let ours = |bytes: &[u8]| {
        std::str::from_utf8(bytes).is_ok_and(|text| {
            text.rsplit_once(SKILL_MARK)
                .is_some_and(|(body, _)| mark_skill(body) == text)
        })
    };
    match &file.entry {
        None => Ok(State::Missing),
        Some(ConfigEntry::Regular(contents)) if contents.bytes == installed.as_bytes() => {
            Ok(State::Installed)
        }
        Some(ConfigEntry::Regular(contents)) if ours(&contents.bytes) => Ok(State::Stale),
        Some(_) => anyhow::bail!(
            "{} is not the skill AEL wrote; leaving it intact. Delete it to let AEL manage it.",
            file.path.display()
        ),
    }
}

pub(super) fn plan_skill(file: ConfigFile, edit: &Edit) -> Result<Change> {
    skill_state(&file)?;
    let next = match edit {
        Edit::Install { .. } => Some(ConfigEntry::Regular(FileContents {
            bytes: mark_skill(SKILL).into_bytes(),
            mode: file.mode(0o644),
        })),
        Edit::Uninstall => None,
    };
    Ok(Change { file, next })
}

struct GitBlock<'a> {
    offset: usize,
    body: &'a [u8],
}

impl GitBlock<'_> {
    fn metadata(&self, prefix: &str) -> Option<&[u8]> {
        self.body
            .split(|byte| *byte == b'\n')
            .next()?
            .strip_prefix(prefix.as_bytes())
    }

    fn command(&self) -> Option<&str> {
        std::str::from_utf8(self.body.strip_suffix(b"\n")?).ok()
    }

    fn valid(&self) -> bool {
        self.command()
            .is_some_and(|command| valid_command(command, GIT_SCOPE))
    }
}

fn strip_git_blocks(script: &[u8]) -> Result<(Vec<u8>, Vec<GitBlock<'_>>)> {
    let mut plain = Vec::new();
    let mut blocks = Vec::new();
    let mut start = None;
    let mut offset = 0;
    for line in script.split_inclusive(|byte| *byte == b'\n') {
        match line.strip_suffix(b"\n").unwrap_or(line) {
            GIT_BEGIN => {
                ensure!(start.is_none(), "nested AEL pre-commit block");
                start = Some(offset + line.len());
            }
            GIT_END => {
                let start = start
                    .take()
                    .context("unmatched AEL pre-commit end marker")?;
                blocks.push(GitBlock {
                    offset: plain.len(),
                    body: &script[start..offset],
                });
            }
            _ if start.is_none() => plain.extend_from_slice(line),
            _ => {}
        }
        offset += line.len();
    }
    ensure!(start.is_none(), "unclosed AEL pre-commit block");
    Ok((plain, blocks))
}

fn git_state(file: &ConfigFile) -> Result<State> {
    let Some(contents) = file.contents() else {
        return Ok(State::Missing);
    };
    let (script, blocks) = strip_git_blocks(&contents.bytes)?;
    Ok(match blocks.as_slice() {
        [] => State::Missing,
        [block]
            if contents.mode & 0o100 != 0
                && block.offset == script.len()
                && block.valid()
                && (script == GIT_SHEBANG || original_git_script(&script, &blocks)?.is_some()) =>
        {
            State::Installed
        }
        _ => State::Stale,
    })
}

pub(super) fn plan_git(path: PathBuf, edit: &Edit) -> Result<Change> {
    let file = ConfigFile::read_verified_hook(path)?;
    let next = (|| -> Result<Option<ConfigEntry>> {
        let (script, blocks) = match file.contents() {
            Some(contents) => strip_git_blocks(&contents.bytes)?,
            None => (GIT_SHEBANG.to_vec(), Vec::new()),
        };
        if edit.preserves_configured() && !blocks.is_empty() {
            return Ok(file.entry.clone());
        }
        let original = match &file.entry {
            Some(ConfigEntry::Link(target)) => Some(target.clone()),
            _ => original_git_link(&script, &blocks)?,
        };
        let script = original_git_script(&script, &blocks)?.unwrap_or(&script);
        match edit {
            Edit::Install { bin, .. } => {
                let mut bytes = GIT_SHEBANG.to_vec();
                let mut metadata = String::new();
                if original.is_none() && script != GIT_SHEBANG {
                    let mut delimiter = String::from("AEL_ORIGINAL_HOOK");
                    while script
                        .split(|byte| *byte == b'\n')
                        .any(|line| line == delimiter.as_bytes())
                    {
                        delimiter.push('_');
                    }
                    let (prefix, suffix) = git_script_wrapper(script.len(), &delimiter);
                    bytes.extend_from_slice(prefix.as_bytes());
                    bytes.extend_from_slice(script);
                    bytes.extend_from_slice(suffix.as_bytes());
                    metadata = format!("{GIT_SCRIPT}{} {delimiter}\n", script.len());
                }
                let body = git_hook_command(bin, &file.path, original.as_deref(), metadata)?;
                bytes.extend_from_slice(GIT_BEGIN);
                writeln!(bytes, "\n{body}")?;
                bytes.extend_from_slice(GIT_END);
                bytes.push(b'\n');
                Ok(Some(ConfigEntry::Regular(FileContents {
                    bytes,
                    mode: file.mode(0o644) | 0o111,
                })))
            }
            Edit::Uninstall if blocks.is_empty() => Ok(file.entry.clone()),
            Edit::Uninstall => Ok(Some(original.map_or_else(
                || {
                    ConfigEntry::Regular(FileContents {
                        bytes: script.to_vec(),
                        mode: file.mode(0o644),
                    })
                },
                ConfigEntry::Link,
            ))),
        }
    })()
    .with_context(|| format!("planning {}", file.path.display()))?;
    Ok(Change { file, next })
}

fn original_git_link(script: &[u8], blocks: &[GitBlock<'_>]) -> Result<Option<PathBuf>> {
    for block in blocks {
        let Some(target) = block.metadata(GIT_ORIGINAL) else {
            continue;
        };
        ensure!(
            script == GIT_SHEBANG
                && blocks.len() == 1
                && block.offset == script.len()
                && block.valid(),
            "managed pre-commit wrapper has been edited"
        );
        let target: Vec<u8> = serde_json::from_slice(target)?;
        #[cfg(unix)]
        let path = PathBuf::from(OsStr::from_bytes(&target));
        #[cfg(windows)]
        let path = PathBuf::from(String::from_utf8(target)?);
        return Ok(Some(path));
    }
    Ok(None)
}

fn original_git_script<'a>(script: &'a [u8], blocks: &[GitBlock<'_>]) -> Result<Option<&'a [u8]>> {
    for block in blocks {
        let Some(metadata) = block.metadata(GIT_SCRIPT) else {
            continue;
        };
        ensure!(
            blocks.len() == 1 && block.offset == script.len() && block.valid(),
            "managed pre-commit wrapper has been edited"
        );
        let (size, delimiter) = std::str::from_utf8(metadata)?
            .split_once(' ')
            .context("invalid original pre-commit script metadata")?;
        let size = size.parse()?;
        let (prefix, suffix) = git_script_wrapper(size, delimiter);
        let original = script
            .strip_prefix(GIT_SHEBANG)
            .and_then(|script| script.strip_prefix(prefix.as_bytes()))
            .and_then(|script| script.strip_suffix(suffix.as_bytes()))
            .filter(|script| script.len() == size)
            .context("managed pre-commit wrapper has been edited")?;
        return Ok(Some(original));
    }
    Ok(None)
}

fn git_script_wrapper(size: usize, delimiter: &str) -> (String, String) {
    // Execute the user hook with its own interpreter, options, and original hook basename.
    let prefix = format!(
        r#"(
    set -e
    user_dir=$(mktemp -d "$(dirname "$0")/.ael-pre-commit.XXXXXXXX")
    trap 'rm -rf "$user_dir"' EXIT
    trap 'exit 1' HUP INT TERM
    user_hook="$user_dir/$(basename "$0")"
    head -c {size} > "$user_hook" <<'{delimiter}'
"#
    );
    let suffix = format!(
        r#"
{delimiter}
    chmod u+x "$user_hook"
    "$user_hook" "$@"
)
ael_user_status=$?
[ "$ael_user_status" -eq 0 ] || exit "$ael_user_status"
"#
    );
    (prefix, suffix)
}

fn git_hook_command(
    bin: &str,
    hook: &Path,
    original: Option<&Path>,
    mut body: String,
) -> Result<String> {
    use std::fmt::Write as _;

    #[cfg(windows)]
    let quoted_bin;
    #[cfg(windows)]
    let bin = if bin == "ael" {
        bin
    } else {
        quoted_bin = shell_word(bin);
        &quoted_bin
    };
    #[cfg(unix)]
    let snapshot_path = r#"snapshot=$(cd "$tmp" && pwd -P)/worktree"#;
    #[cfg(unix)]
    let private_index = "$tmp/index";
    #[cfg(windows)]
    let snapshot_path = r#"native_tmp=$(cd "$tmp" && pwd -W 2>/dev/null) || native_tmp=$(cygpath -am "$tmp")
    snapshot="$native_tmp/worktree""#;
    #[cfg(windows)]
    let private_index = "$native_tmp/index";

    if let Some(target) = original {
        let saved = serde_json::to_string(target.as_os_str().as_encoded_bytes())?;
        writeln!(body, "{GIT_ORIGINAL}{saved}")?;
        let resolved = hook.parent().expect("hook has a parent").join(target);
        // Shell octal escapes preserve non-UTF-8 paths, and the sentinel preserves trailing newlines.
        body.push_str("orig=$(printf '%b' '");
        for byte in resolved.as_os_str().as_encoded_bytes() {
            write!(body, "\\0{byte:03o}")?;
        }
        body.push_str("x') || exit $?\norig=${orig%?}\n\"$orig\" \"$@\" || exit $?\n");
    }
    // The engine discovers Git metadata on disk. Give it a private index and HEAD while
    // keeping the source repository's objects and refs available for baseline comparisons.
    write!(
        body,
        r#"(
    set -e
    git_env=$(git rev-parse --local-env-vars)
    # `git -c ael.architect=true commit` accepts a `.ael/` change; read it before `unset`.
    architect=$(git config --type=bool --get ael.architect || true)
    checkout=$(git rev-parse --show-toplevel)
    common=$(git rev-parse --path-format=absolute --git-common-dir)
    objects=$(git rev-parse --path-format=absolute --git-path objects)
    index=$(git rev-parse --path-format=absolute --git-path index)
    format=$(git rev-parse --show-object-format)
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    {snapshot_path}
    if [ -f "$index" ]; then
        cp "$index" "$tmp/index"
    fi
    tree=$(GIT_INDEX_FILE="{private_index}" git write-tree)
    if ! head=$(git rev-parse --verify --quiet HEAD); then
        head="ref: $(git symbolic-ref HEAD)"
    fi
    unset $git_env
    git init --quiet --template= --object-format="$format" "$snapshot"
    mkdir -p "$snapshot/.git/info"
    printf '%s\n' '* -text -eol -filter -ident -working-tree-encoding -crlf' > "$snapshot/.git/info/attributes"
    GIT_OBJECT_DIRECTORY="$objects" git -C "$snapshot" read-tree "$tree"
    GIT_OBJECT_DIRECTORY="$objects" git -C "$snapshot" -c core.symlinks=true \
        checkout-index --all --prefix="$snapshot/"
    printf '%s\n' "$common" > "$snapshot/.git/commondir"
    printf '%s\n' "$head" > "$snapshot/.git/HEAD"
    set --
    base_has_spec=false
    if GIT_OBJECT_DIRECTORY="$objects" git -C "$snapshot" ls-tree -r --name-only HEAD -- .ael 2>/dev/null \
        | grep -v '^\.ael/\.gen/' | grep -q '\.k$'; then
        base_has_spec=true
    fi
    staged_has_spec=false
    if GIT_OBJECT_DIRECTORY="$objects" git -C "$snapshot" ls-tree -r --name-only "$tree" -- .ael 2>/dev/null \
        | grep -v '^\.ael/\.gen/' | grep -q '\.k$'; then
        staged_has_spec=true
    fi
    if [ "$base_has_spec" = false ]; then
        [ "$staged_has_spec" = true ] || exit 0
        set -- --strict
    fi
    export AEL_WORKSPACE_ROOT="$checkout"
    status=0
    {bin} --no-daemon --root "$snapshot" check "$@" </dev/null >"$tmp/check.out" 2>&1 || status=$?
    # Exit 3 means the commit changes `.ael/` against a base that has it.
    if [ "$status" -ne 3 ]; then
        cat "$tmp/check.out"
        exit "$status"
    fi
    if [ "$architect" != true ]; then
        cat "$tmp/check.out"
        if [ -t 2 ] && ( : </dev/tty ) 2>/dev/null; then
            printf 'This commit changes .ael/. Accept as architect? [y/N] ' >&2
            read -r answer </dev/tty || answer=
            case $answer in
                [yY] | [yY][eE][sS]) ;;
                *) exit 3 ;;
            esac
        else
            echo 'ael: this commit changes .ael/. To accept it, commit with `git -c ael.architect=true commit`.' >&2
            exit 3
        fi
    fi
    {bin} --no-daemon --root "$snapshot" check --yes --strict
)
ael_status=$?
[ "$ael_status" -eq 0 ] || exit "$ael_status""#
    )?;
    Ok(mark_command(&body, GIT_SCOPE))
}

#[derive(Clone, PartialEq, Eq)]
struct FileContents {
    bytes: Vec<u8>,
    mode: u32,
}

#[derive(Clone, PartialEq, Eq)]
enum ConfigEntry {
    Regular(FileContents),
    Link(PathBuf),
}

pub(super) struct ConfigFile {
    path: PathBuf,
    destination: PathBuf,
    entry: Option<ConfigEntry>,
}

impl ConfigFile {
    fn read(path: PathBuf) -> Result<Self> {
        let destination = resolve_state_path(&std::path::absolute(&path)?)
            .with_context(|| format!("resolving {}", path.display()))?;
        Self::at_destination(path, destination)
    }

    pub(super) fn read_local(path: PathBuf) -> Result<Self> {
        let parent = path.parent().expect("configuration files have a parent");
        let parent = resolve_state_path(&std::path::absolute(parent)?)
            .with_context(|| format!("resolving {}", parent.display()))?;
        let destination = parent.join(path.file_name().unwrap());
        Self::at_destination(path, destination)
    }

    fn read_verified_hook(path: PathBuf) -> Result<Self> {
        // git_hook_path already resolved and checked the directory. Reopen it without following
        // links, and preserve the final hook entry so installation can wrap and restore symlinks.
        Self::at_destination(path.clone(), path)
    }

    fn read_project(root: &Path, path: PathBuf, follow_final: bool) -> Result<Self> {
        let relative = path
            .strip_prefix(root)
            .expect("configuration is under its project");
        let mut destination = root.to_path_buf();
        let mut components = relative.components().peekable();
        while let Some(component) = components.next() {
            destination.push(component);
            let resolved = resolve_state_path(&destination)
                .with_context(|| format!("resolving {}", path.display()))?;
            ensure!(
                resolved.starts_with(root),
                "{} resolves outside the repository",
                destination.display()
            );
            if follow_final || components.peek().is_some() {
                destination = resolved;
            }
        }
        Self::at_destination(path, destination)
    }

    fn at_destination(path: PathBuf, destination: PathBuf) -> Result<Self> {
        let parent = destination
            .parent()
            .expect("configuration files have a parent");
        #[cfg(unix)]
        let entry = match open_config_dir(parent, false) {
            Ok(dir) => read_config_at(&dir, destination.file_name().unwrap()),
            Err(Errno::NOENT) => Ok(None),
            Err(err) => Err(err.into()),
        }
        .with_context(|| format!("reading {}", path.display()))?;
        #[cfg(windows)]
        let entry = match crate::windows_fs::hold_directory_chain(parent, false) {
            Ok(_directories) => read_windows_config(&destination),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }.with_context(|| format!("reading {}", path.display()))?;
        Ok(Self {
            path,
            destination,
            entry,
        })
    }

    fn contents(&self) -> Option<&FileContents> {
        match &self.entry {
            Some(ConfigEntry::Regular(contents)) => Some(contents),
            _ => None,
        }
    }

    fn mode(&self, default: u32) -> u32 {
        self.contents().map_or(default, |file| file.mode)
    }

    fn json(&self) -> Result<Object> {
        let Some(contents) = self.contents() else {
            return Ok(Object::new());
        };
        let parse = || -> Result<Object> {
            let StrictJson(Value::Object(doc)) = serde_json::from_slice(&contents.bytes)? else {
                anyhow::bail!("expected a JSON object");
            };
            Ok(doc)
        };
        parse().with_context(|| format!("parsing {}", self.path.display()))
    }
}

#[cfg(unix)]
fn open_config_dir(path: &Path, create: bool) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut components = path.components();
    let root = components.next().expect("absolute configuration directory");
    debug_assert_eq!(root, Component::RootDir);
    let mut dir = open(root.as_os_str(), flags, Mode::empty())?;
    // Walk the resolved destination by descriptor so a swapped parent cannot redirect the write.
    for name in components.map(|component| component.as_os_str()) {
        dir = match openat(&dir, name, flags, Mode::empty()) {
            Err(Errno::NOENT) if create => {
                match mkdirat(&dir, name, Mode::from_raw_mode(0o777)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => return Err(err),
                }
                openat(&dir, name, flags, Mode::empty())?
            }
            result => result?,
        };
    }
    Ok(dir)
}

#[cfg(unix)]
fn read_config_at(dir: impl AsFd, name: &OsStr) -> Result<Option<ConfigEntry>> {
    let stat = match statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Symlink => {
            let target = readlinkat(dir, name, Vec::new())?;
            Ok(Some(ConfigEntry::Link(
                OsStr::from_bytes(target.to_bytes()).into(),
            )))
        }
        FileType::RegularFile => {
            let mut file = File::from(openat(
                dir,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let metadata = file.metadata()?;
            ensure!(metadata.is_file(), "expected a regular file");
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(Some(ConfigEntry::Regular(FileContents {
                bytes,
                mode: metadata.permissions().mode() & 0o7777,
            })))
        }
        _ => anyhow::bail!("expected a regular file"),
    }
}

#[cfg(windows)]
fn read_windows_config(path: &Path) -> Result<Option<ConfigEntry>> {
    let mut file = match crate::windows_fs::open_regular(path, false) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(ConfigEntry::Regular(FileContents { bytes, mode: 0o755 })))
}

pub(super) struct Change {
    file: ConfigFile,
    /// The entry the file should hold afterwards; `None` removes it.
    next: Option<ConfigEntry>,
}

impl Change {
    pub(super) fn action(&self) -> &'static str {
        match (&self.file.entry, &self.next) {
            (current, next) if current == next => "unchanged",
            (None, Some(_)) => "created",
            (Some(_), None) => "removed",
            _ => "updated",
        }
    }

    pub(super) fn apply(&self) -> Result<()> {
        if self.file.entry == self.next {
            return Ok(());
        }
        self.replace(self.next.as_ref())
            .with_context(|| format!("updating {}", self.file.path.display()))
    }

    #[cfg(unix)]
    fn replace(&self, next: Option<&ConfigEntry>) -> Result<()> {
        let path = &self.file.destination;
        let parent = path.parent().expect("configuration files have a parent");
        let name = path.file_name().unwrap();
        let dir = open_config_dir(parent, true)?;
        // Lock the directory so replacements serialize without a sidecar in the project.
        flock(&dir, FlockOperation::LockExclusive)?;
        let current = read_config_at(&dir, name)?;
        if current.as_ref() == next {
            return Ok(());
        }
        ensure!(
            current == self.file.entry,
            "configuration changed during planning; rerun the command"
        );
        let Some(next) = next else {
            unlinkat(&dir, name, AtFlags::empty()).context("removing file")?;
            // Only the skill is ever removed; drop its directory once it is empty.
            if let Some((grandparent, parent_name)) = parent.parent().zip(parent.file_name())
                && let Ok(grandparent) = open_config_dir(grandparent, false)
            {
                let _ = unlinkat(grandparent, parent_name, AtFlags::REMOVEDIR);
            }
            return Ok(());
        };
        let mut pending = name.to_os_string();
        pending.push(format!(".ael-{}.tmp", std::process::id()));
        let written = match next {
            ConfigEntry::Regular(next) => {
                let mut file = File::from(openat(
                    &dir,
                    &pending,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )?);
                file.write_all(&next.bytes).and_then(|()| {
                    let mode = RawMode::try_from(next.mode & 0o7777)
                        .expect("file permission bits fit in RawMode");
                    fchmod(&file, Mode::from_raw_mode(mode)).map_err(Into::into)
                })
            }
            ConfigEntry::Link(target) => {
                symlinkat(target, &dir, &pending)?;
                Ok(())
            }
        };
        let result =
            written.and_then(|()| renameat(&dir, &pending, &dir, name).map_err(Into::into));
        if result.is_err() {
            let _ = unlinkat(&dir, &pending, AtFlags::empty());
        }
        result.context("publishing replacement")
    }

    #[cfg(windows)]
    fn replace(&self, next: Option<&ConfigEntry>) -> Result<()> {
        let path = &self.file.destination;
        let parent = path.parent().expect("configuration files have a parent");
        let directories = crate::windows_fs::hold_directory_chain(parent, true)?;
        let _lock = crate::windows_fs::WorkspaceLock::acquire(parent)?;
        let current = read_windows_config(path)?;
        if current.as_ref() == next {
            return Ok(());
        }
        ensure!(current == self.file.entry, "configuration changed during planning; rerun the command");
        match next {
            None => {
                std::fs::remove_file(path)?;
                drop(directories);
                let _ = std::fs::remove_dir(parent);
            }
            Some(ConfigEntry::Regular(next)) => {
                let mut staged = tempfile::NamedTempFile::new_in(parent)?;
                staged.write_all(&next.bytes)?;
                staged.persist(path)?;
            }
            Some(ConfigEntry::Link(_)) => anyhow::bail!("restoring symlinked hooks is unavailable on Windows"),
        }
        Ok(())
    }
}

fn plan_json(file: ConfigFile, edit: impl FnOnce(&mut Object) -> Result<()>) -> Result<Change> {
    let original = file.json()?;
    let mut doc = original.clone();
    edit(&mut doc).with_context(|| format!("planning {}", file.path.display()))?;
    let next = if doc == original {
        file.entry.clone()
    } else {
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        Some(ConfigEntry::Regular(FileContents {
            bytes,
            mode: file.mode(0o600),
        }))
    };
    Ok(Change { file, next })
}

// serde_json::Value normally accepts duplicate keys and silently discards earlier values.
struct StrictJson(Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON without duplicate keys")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut object = Object::new();
                while let Some((key, StrictJson(value))) = map.next_entry::<String, StrictJson>()? {
                    if object.insert(key.clone(), value).is_some() {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate JSON key {key:?}"
                        )));
                    }
                }
                Ok(StrictJson(Value::Object(object)))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictJson(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(StrictJson(Value::Array(values)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }
            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictJson(value.into()))
            }
            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictJson(value.into()))
            }
            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictJson(value.into()))
            }
            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> {
                Ok(StrictJson(value.into()))
            }
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictJson(value.into()))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
