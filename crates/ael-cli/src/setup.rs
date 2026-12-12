use std::fmt;
use std::io::{self, IsTerminal as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ael_engine::{
    CheckOptions, KclError, ScanSummary, SpecDir, SpecPath, init_workspace_with_auto_ignores,
    scan_summary,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use fs_err as fs;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use inquire::ui::{Attributes, Color, RenderConfig, StyleSheet, Styled};
use inquire::{Confirm, InquireError, Select};
use itertools::Itertools as _;
use owo_colors::{OwoColorize, Stream, Style};
#[cfg(unix)]
use rustix::fs::{FlockOperation, flock};

#[cfg(unix)]
use crate::daemon::client::{DaemonClient, read_daemon_info};
#[cfg(unix)]
use crate::daemon::block_on;
use crate::daemon::{
    DaemonRunConfig, ExposeMode, ServerMode, UiMode, router::has_embedded_ui,
    run_daemon_blocking,
};
use crate::hook::{Integration, State, install_integrations, preview_integrations, statuses};
use crate::{DEFAULT_SERVE_PORT, USAGE_OR_LOOKUP_EXIT_CODE, open_engine};

const STARTER_SYSTEM_K: &str = "import ael\n\nael.Component(\"core\") {\n    title = \"Core\"\n    statement = \"Starter root component.\"\n}\n";

/// 54x6 flush solid vertical-bar rendition of the AEL wordmark (`web/src/wordmark.json`).
const WORDMARK_ROWS: [&str; 6] = [
    "           ▖▌▌▌▖    ▖▖▌▌▌▌▌▌▌▌▌▌▌▌▌▌  ▌▌▌▌▌           ",
    "         ▌▌▌▌▌▌▌▌▖ ▌▌▌▌▌▌▌▘▘▘▘▘▘▘▘▘▘  ▌▌▌▌▌           ",
    "       ▖▌▌▌▌▌▌▌▌▌▌▖▌▌▌▌▌▌▖▖▖▖▖▖▖▖▖▖▖  ▌▌▌▌▌           ",
    "     ▖▌▌▌▌▌▘▘▘▘▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌  ▌▌▌▌▌           ",
    "    ▖▌▌▌▘       ▘▌▌▌▌▌▌▌▌▖▖▖▖▖▖▖▖▖▖▖▖ ▌▌▌▌▌▌▖▖▖▖▖▖▖▖▖▖",
    "▖▖▌▌▌▌▘           ▘▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌ ▘▌▌▌▌▌▌▌▌▌▌▌▌▌▌▌",
];
const SECTION_RULE: &str = "──────────────────────────────────────────────────────";

#[derive(Args)]
pub(crate) struct SetupArgs {
    /// Use the detected or explicitly requested defaults without prompting.
    #[arg(short, long)]
    yes: bool,
    /// Choose how to initialize the architecture.
    #[arg(long, value_enum, default_value = "auto")]
    mode: InitMode,
    /// Install the agent skill for detected harnesses, for all supported harnesses, or not at all.
    ///
    /// Hooks are separate: see `ael hook install`.
    #[arg(long, value_enum, default_value = "auto")]
    skills: SkillMode,
    /// Skip the Workbench prompt. Implied by --yes.
    #[arg(long)]
    no_serve: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum InitMode {
    #[default]
    Auto,
    Agent,
    Greenfield,
    Skip,
}

impl InitMode {
    fn choices(file_count: usize) -> &'static [Self] {
        if file_count == 0 {
            &[Self::Greenfield, Self::Skip]
        } else {
            &[Self::Agent, Self::Skip]
        }
    }

    fn resolve(self, file_count: usize) -> Self {
        match self {
            Self::Auto => Self::choices(file_count)[0],
            explicit => explicit,
        }
    }
}

impl fmt::Display for InitMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auto => "Detect from source",
            Self::Agent => "Author with your agent (recommended)",
            Self::Greenfield => "New project (spec-first)",
            Self::Skip => "Skip spec initialization",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum SkillMode {
    None,
    #[default]
    Auto,
    All,
}

impl SkillMode {
    fn select(self, agents: &[Agent]) -> Vec<Integration> {
        let claude = agents.iter().any(|agent| agent.kind == AgentKind::ClaudeCode);
        match self {
            Self::None => Vec::new(),
            Self::All => vec![Integration::Skill, Integration::ClaudeSkill],
            Self::Auto if claude => vec![Integration::Skill, Integration::ClaudeSkill],
            Self::Auto => vec![Integration::Skill],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AgentKind {
    ClaudeCode,
    Codex,
    Cursor,
    OpenCode,
    GeminiCli,
    GitHubCopilot,
    AgentsMd,
}

impl AgentKind {
    const ALL: [Self; 7] = [
        Self::ClaudeCode,
        Self::Codex,
        Self::Cursor,
        Self::OpenCode,
        Self::GeminiCli,
        Self::GitHubCopilot,
        Self::AgentsMd,
    ];

    const fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::OpenCode => "OpenCode",
            Self::GeminiCli => "Gemini CLI",
            Self::GitHubCopilot => "GitHub Copilot",
            Self::AgentsMd => "AGENTS.md",
        }
    }

    const fn cues(self) -> &'static [&'static str] {
        match self {
            Self::ClaudeCode => &["CLAUDE.md", ".claude"],
            Self::Codex => &[".codex"],
            Self::Cursor => &[".cursor", ".cursorrules"],
            Self::OpenCode => &["opencode.json", ".opencode"],
            Self::GeminiCli => &["GEMINI.md", ".gemini"],
            Self::GitHubCopilot => &[".github/copilot-instructions.md"],
            Self::AgentsMd => &["AGENTS.md"],
        }
    }
}

/// A coding agent detected in the repository, with the file that revealed it.
struct Agent {
    kind: AgentKind,
    cue: &'static str,
}

impl Agent {
    const fn name(&self) -> &'static str {
        self.kind.display_name()
    }

    fn detect(root: &Path) -> Vec<Self> {
        AgentKind::ALL
            .into_iter()
            .filter_map(|kind| {
                let cue = kind
                    .cues()
                    .iter()
                    .copied()
                    .find(|cue| metadata(&root.join(cue)).is_ok_and(|entry| entry.is_some()))?;
                Some(Self { kind, cue })
            })
            .collect()
    }
}

enum Workspace {
    Existing { has_spec: bool },
    Fresh,
}

impl Workspace {
    fn inspect(root: &Path) -> Result<(Self, ScanSummary)> {
        let workspace = existing_workspace(&root.join(".ael"))?;
        let summary = with_progress("Scanning repository AST...", || scan_summary(root));
        Ok((workspace, summary))
    }
}

enum SetupPlan {
    Existing { has_spec: bool },
    Agent,
    Greenfield { starter: bool },
    Skip,
}

impl SetupPlan {
    fn has_spec(&self) -> bool {
        matches!(
            self,
            Self::Existing { has_spec: true } | Self::Greenfield { starter: true }
        )
    }

    /// What `.ael/` will hold once this plan has run.
    fn spec_status(&self, root: &Path) -> SpecStatus {
        match self {
            Self::Existing { .. } => SpecStatus::Existing(count_spec_files(&root.join(".ael"))),
            Self::Agent | Self::Greenfield { starter: false } => SpecStatus::Initialized,
            Self::Greenfield { starter: true } => SpecStatus::Starter,
            Self::Skip => SpecStatus::Skipped,
        }
    }

    fn agent_prompt(&self) -> &'static str {
        match self {
            Self::Existing { has_spec: true } => {
                "Read ael doc onboarding and ael doc authoring, inspect the existing .ael/ spec with ael reconcile, and refine the highest-risk boundaries and invariants with evidence from code and tests."
            }
            Self::Existing { has_spec: false } | Self::Agent => {
                "Read ael doc onboarding and follow its meet-in-the-middle reflexion loop: gather bounded facts with ael scan, write an ownership-only .ael/system.k draft, iterate with ael reconcile, add intent-backed forbids and deepen by risk (R0-R4), then verify with ael check --strict --depth and ael lock."
            }
            Self::Greenfield { .. } => {
                "Read ael doc authoring. Declare components, forbids, invariants, and decisions in .ael/ before writing code. Run ael check, then use impl.Bind to attach code and verifiers as they land."
            }
            Self::Skip => {
                "Read ael doc onboarding, run ael scan, and propose conceptual components and boundaries for .ael/system.k."
            }
        }
    }
}

pub(crate) fn run(root: &Path, args: SetupArgs) -> Result<ExitCode> {
    if !args.yes && !io::stdin().is_terminal() {
        print_error("ael setup needs a terminal. Run `ael setup --yes`, or use `ael init`.");
        return Ok(ExitCode::from(USAGE_OR_LOOKUP_EXIT_CODE));
    }

    match run_wizard(root, args) {
        Err(err)
            if matches!(
                err.downcast_ref::<InquireError>(),
                Some(InquireError::OperationCanceled | InquireError::OperationInterrupted)
            ) =>
        {
            eprintln!("Setup stopped.");
            Ok(ExitCode::SUCCESS)
        }
        result => result,
    }
}

fn run_wizard(root: &Path, args: SetupArgs) -> Result<ExitCode> {
    let root = root
        .canonicalize()
        .with_context(|| format!("resolving {}", root.display()))?;
    let render = setup_render_config(styled_terminal(Stream::Stderr));
    print_splash(!args.yes)?;
    if !args.yes {
        print_step_heading(1, "Workspace")?;
    }
    let started = Instant::now();
    let (workspace, summary) = Workspace::inspect(&root)?;
    print_xray(&summary, started.elapsed().as_millis());
    let agents = Agent::detect(&root);
    let plan = choose_spec(workspace, &summary, &args, render)?;
    let has_spec = plan.has_spec();
    let skills = args.skills.select(&agents);
    if !args.yes && !confirm_planned_changes(&root, &plan, &skills, render)? {
        eprintln!("\nSetup stopped. No files were written.");
        return Ok(ExitCode::SUCCESS);
    }
    let spec = plan.spec_status(&root);
    let prompt = plan.agent_prompt();
    if !execute_setup(&root, plan)? {
        return Ok(ExitCode::from(1));
    }

    {
        let mut out = io::stdout().lock();
        let mut skill_paths = Vec::new();
        install_integrations(&root, &skills, |path, action| {
            skill_paths.push(path.display().to_string());
            write_ok(&mut out, path.display(), action)
        })?;
        let report = Report {
            summary: &summary,
            spec,
            agents: &agents,
            skills: &skill_paths,
            prompt,
        };
        report.write(&mut out, &root)?;
    }

    if args.yes || args.no_serve || !has_spec {
        return Ok(ExitCode::SUCCESS);
    }
    let serve = choose_serve(render)?;
    if serve != Serve::No {
        #[cfg(unix)]
        if let Some(server) = running_http_server(&root) {
            if server.serves_ui {
                println!("Workbench is already running at {}", server.url);
            } else {
                println!(
                    "AEL is serving its API at {}. The Workbench page is unavailable.",
                    server.url
                );
            }
            return Ok(ExitCode::SUCCESS);
        }
        run_daemon_blocking(DaemonRunConfig {
            root,
            workspaces: Vec::new(),
            mode: ServerMode::Http {
                addr: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_SERVE_PORT)),
                ui: UiMode::Embedded,
                expose: if serve == Serve::Tailscale {
                    ExposeMode::Tailscale
                } else {
                    ExposeMode::Local
                },
            },
            idle_secs: 0,
            #[cfg(unix)]
            foreground: true,
        })?;
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Serve {
    Local,
    Tailscale,
    No,
}

impl fmt::Display for Serve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Local => "On this machine (localhost)",
            Self::Tailscale => "Over Tailscale (HTTPS on your tailnet)",
            Self::No => "Not now",
        })
    }
}

/// Ask whether to open the Workbench, offering Tailscale only when its CLI is installed.
fn choose_serve(render: RenderConfig<'_>) -> Result<Serve> {
    let mut options = vec![Serve::Local];
    if crate::doctor::on_path("tailscale") {
        options.push(Serve::Tailscale);
    }
    options.push(Serve::No);
    let start = if has_embedded_ui() {
        0
    } else {
        options.len() - 1
    };
    Ok(Select::new("Open in Workbench (ael serve)?", options)
        .with_starting_cursor(start)
        .with_help_message("Arrow keys to choose, Enter to continue")
        .with_render_config(render)
        .prompt()?)
}

enum SpecStatus {
    Initialized,
    Starter,
    Existing(usize),
    Skipped,
}

impl fmt::Display for SpecStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Initialized => f.write_str(".ael/ initialized; your agent writes the first spec"),
            Self::Starter => f.write_str("starter .ael/system.k, passing `ael check`"),
            Self::Existing(0) => f.write_str(".ael/ present, with no spec files yet"),
            Self::Existing(1) => f.write_str("1 spec file in .ael/"),
            Self::Existing(count) => write!(f, "{count} spec files in .ael/"),
            Self::Skipped => f.write_str("not initialized; run `ael init` when ready"),
        }
    }
}

fn count_spec_files(dir: &Path) -> usize {
    let Ok(entries) = dir.read_dir() else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_file() => {
                    usize::from(path.extension().is_some_and(|ext| ext == "k"))
                }
                Ok(kind)
                    if kind.is_dir()
                        && !matches!(entry.file_name().to_str(), Some(".gen" | ".git")) =>
                {
                    count_spec_files(&path)
                }
                _ => 0,
            }
        })
        .sum()
}

/// The closing summary: what setup found and wrote, and what to do next.
struct Report<'a> {
    summary: &'a ScanSummary,
    spec: SpecStatus,
    agents: &'a [Agent],
    skills: &'a [String],
    prompt: &'static str,
}

impl Report<'_> {
    fn write(&self, out: &mut impl io::Write, root: &Path) -> io::Result<()> {
        let bold = |text: &str| styled(text, Style::new().bold(), Stream::Stdout);
        let dim = |text: &str| styled(text, Style::new().dimmed(), Stream::Stdout);
        let rule = dim(SECTION_RULE);
        let row = |out: &mut dyn io::Write, label: &str, value: &str| {
            writeln!(out, "  {}  {value}", dim(&format!("{label:<6}")))
        };

        writeln!(out, "\n{rule}\n\n{}\n", bold("Findings"))?;
        let summary = self.summary;
        let mut code = format!(
            "{}, {}, {}",
            quantity(summary.file_count, "file", "files"),
            quantity(summary.language_count, "language", "languages"),
            quantity(summary.directory_count, "directory", "directories"),
        );
        if summary.edge_count > 0 {
            code.push_str(", ");
            code.push_str(&quantity(
                summary.edge_count,
                "cross-directory import",
                "cross-directory imports",
            ));
        }
        row(out, "Code", &code)?;
        row(out, "Spec", &self.spec.to_string())?;
        let agents = if self.agents.is_empty() {
            "none detected".to_owned()
        } else {
            self.agents
                .iter()
                .map(|agent| {
                    let name = agent.name();
                    if name == agent.cue {
                        name.to_owned()
                    } else {
                        format!("{name} ({})", agent.cue)
                    }
                })
                .join(", ")
        };
        row(out, "Agents", &agents)?;
        let skills = if self.skills.is_empty() {
            "not installed (--skills none)".to_owned()
        } else {
            self.skills.join(", ")
        };
        row(out, "Skills", &skills)?;

        let hooks = statuses(root, false);
        let git = &hooks.git_pre_commit;
        let claude = self
            .agents
            .iter()
            .any(|agent| agent.kind == AgentKind::ClaudeCode)
            || hooks.claude_code.state != State::Missing;
        let git_repo = git.path.is_some() || git.error.is_some();
        let mut hook_states = Vec::new();
        if claude {
            hook_states.push(format!(
                "Claude Code {}",
                hook_label(hooks.claude_code.state)
            ));
        }
        if git.error.is_some() {
            hook_states.push("Git pre-commit unavailable (see below)".to_owned());
        } else if git_repo {
            hook_states.push(format!("Git pre-commit {}", hook_label(git.state)));
        }
        if !hook_states.is_empty() {
            row(out, "Hooks", &hook_states.join(", "))?;
        }

        let mut commands = Vec::new();
        if claude && hooks.claude_code.state != State::Installed {
            commands.push((
                "ael hook install claude-code",
                "Check edits during Claude Code sessions",
            ));
        }
        if git_repo && git.error.is_none() && git.state != State::Installed {
            commands.push((
                "ael hook install git-pre-commit",
                "Check staged changes before each commit",
            ));
        }
        if !commands.is_empty() || git.error.is_some() {
            writeln!(
                out,
                "\n{rule}\n\n{}  {}\n",
                bold("Run checks automatically"),
                dim("(optional)")
            )?;
            for (command, purpose) in &commands {
                writeln!(
                    out,
                    "  {}  {}",
                    bold(&format!("{command:<31}")),
                    dim(purpose)
                )?;
            }
            if let Some(error) = &git.error {
                if !commands.is_empty() {
                    writeln!(out)?;
                }
                writeln!(out, "  {}", dim("Git pre-commit can't be installed here:"))?;
                for line in wrap(error, 68) {
                    writeln!(out, "  {}", dim(&line))?;
                }
            }
        }
        write_handoff(out, self.prompt)
    }
}

/// The last thing setup prints: a celebratory hand-off with the prompt in color.
fn write_handoff(out: &mut impl io::Write, prompt: &str) -> io::Result<()> {
    writeln!(out)?;
    write_facet_bar(out, styled_terminal(Stream::Stdout))?;
    let done = styled(
        "✓ AEL is set up.",
        Style::new().green().bold(),
        Stream::Stdout,
    );
    let next = styled(
        "Your coding agent takes it from here.",
        Style::new().bold(),
        Stream::Stdout,
    );
    writeln!(out, "\n{done} {next}\n")?;
    let how = styled(
        "Start your coding agent at the repository root and paste this prompt:",
        Style::new().dimmed(),
        Stream::Stdout,
    );
    writeln!(out, "{how}\n")?;
    // One line: the terminal soft-wraps it, so a copy pastes without stray line breaks.
    let (_, (r, g, b)) = FACETS[0];
    let prompt = styled(
        prompt,
        Style::new().truecolor(r, g, b).bold(),
        Stream::Stdout,
    );
    writeln!(out, "{prompt}\n")
}

/// The four facets and their brand colors, as the splash and the hand-off draw them.
const FACETS: [(&str, (u8, u8, u8)); 4] = [
    ("Intent", (155, 114, 224)),
    ("Architecture", (77, 144, 232)),
    ("Behavior", (45, 179, 134)),
    ("Reasoning", (214, 152, 46)),
];

fn write_facet_bar(out: &mut impl io::Write, color: bool) -> io::Result<()> {
    for (idx, (_, (r, g, b))) in FACETS.iter().enumerate() {
        if idx > 0 {
            write!(out, "  ")?;
        }
        let bar = "▌".repeat(12);
        if color {
            write!(out, "{}", bar.truecolor(*r, *g, *b))?;
        } else {
            write!(out, "{bar}")?;
        }
    }
    writeln!(out)
}

fn hook_label(state: State) -> &'static str {
    match state {
        State::Installed => "installed",
        State::Partial => "partly installed",
        State::Missing => "not installed",
        State::Stale => "out of date",
    }
}

fn quantity(count: usize, singular: &str, plural: &str) -> String {
    let unit = if count == 1 { singular } else { plural };
    format!("{} {unit}", thousands(count))
}

/// `15505` as `15,505`.
fn thousands(count: usize) -> String {
    let digits = count.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Wrap `text` at word boundaries so no line exceeds `width` characters, unless one word does.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(unix)]
struct RunningServer {
    url: String,
    serves_ui: bool,
}

#[cfg(unix)]
fn running_http_server(root: &Path) -> Option<RunningServer> {
    let info = read_daemon_info(root)?;
    block_on(async {
        let live = DaemonClient::new(info.socket).health().await.ok()?;
        if live.root != root {
            return None;
        }
        let url = live.http_url?;
        let serves_ui = workbench_page_is_available(&url).await;
        Some(RunningServer { url, serves_ui })
    })
}

#[cfg(unix)]
async fn workbench_page_is_available(url: &str) -> bool {
    let page = async {
        let url = reqwest::Url::parse(url)?.join("/")?;
        let response = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(1))
            .build()?
            .get(url)
            .send()
            .await?;
        Ok::<_, anyhow::Error>(response.status())
    };
    page.await
        .is_ok_and(|status| status == reqwest::StatusCode::OK)
}

fn styled_terminal(stream: Stream) -> bool {
    let is_terminal = match stream {
        Stream::Stdout => io::stdout().is_terminal(),
        Stream::Stderr => io::stderr().is_terminal(),
    };
    is_terminal
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
}

fn styled(text: &str, style: Style, stream: Stream) -> String {
    let style = if styled_terminal(stream) {
        style
    } else {
        Style::new()
    };
    text.if_supports_color(stream, |label| label.style(style))
        .to_string()
}

pub(crate) fn print_error(error: impl fmt::Display) {
    let prefix = styled("error:", Style::new().red(), Stream::Stderr);
    eprintln!("{prefix} {error}");
}

fn setup_render_config(use_color: bool) -> RenderConfig<'static> {
    let mut render = RenderConfig::empty();
    if !use_color {
        return render;
    }
    render.prompt = StyleSheet::new().with_attr(Attributes::BOLD);
    render
        .with_prompt_prefix(Styled::new("?").with_fg(Color::LightBlue))
        .with_answered_prompt_prefix(Styled::new(">").with_fg(Color::DarkGreen))
        .with_highlighted_option_prefix(Styled::new(">").with_fg(Color::LightBlue))
        .with_selected_checkbox(Styled::new("[x]").with_fg(Color::DarkGreen))
        .with_unselected_checkbox(Styled::new("[ ]").with_fg(Color::DarkGrey))
        .with_help_message(StyleSheet::new().with_fg(Color::DarkGrey))
}

fn with_progress<T>(message: &'static str, work: impl FnOnce() -> T) -> T {
    let visible = styled_terminal(Stream::Stderr);
    let target = if visible {
        ProgressDrawTarget::stderr()
    } else {
        ProgressDrawTarget::hidden()
    };
    let bar = ProgressBar::with_draw_target(None, target);
    if visible {
        let style = ProgressStyle::with_template("{spinner:.blue} {msg:.dim}")
            .expect("valid setup spinner template")
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", " "]);
        bar.set_style(style);
        bar.set_message(message);
        bar.enable_steady_tick(Duration::from_millis(80));
    }
    let result = work();
    bar.finish_and_clear();
    result
}

fn write_ok(
    out: &mut impl io::Write,
    subject: impl fmt::Display,
    detail: impl fmt::Display,
) -> io::Result<()> {
    let ok = styled("ok", Style::new().green(), Stream::Stdout);
    let detail = format!("({detail})");
    let metadata = styled(&detail, Style::new().dimmed(), Stream::Stdout);
    writeln!(out, "{ok} {subject} {metadata}")
}

fn print_step_heading(step: u8, title: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let rule = styled(SECTION_RULE, Style::new().dimmed(), Stream::Stdout);
    let label = styled(
        &format!("Step {step}: {title}"),
        Style::new().bold(),
        Stream::Stdout,
    );
    writeln!(out, "\n{rule}\n\n{label}\n")
}

fn print_splash(interactive: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let color = styled_terminal(Stream::Stdout);
    writeln!(out)?;
    for row in WORDMARK_ROWS {
        if color {
            writeln!(out, "{}", row.bold())?;
        } else {
            writeln!(out, "{row}")?;
        }
    }
    writeln!(out)?;
    write_facet_bar(&mut out, color)?;
    for (idx, (label, (r, g, b))) in FACETS.iter().enumerate() {
        let padded = if idx + 1 < FACETS.len() {
            format!("{label:<14}")
        } else {
            (*label).to_owned()
        };
        if color {
            write!(out, "{}", padded.truecolor(*r, *g, *b).bold())?;
        } else {
            write!(out, "{padded}")?;
        }
    }
    writeln!(out, "\n")?;

    let title = styled(
        "Agentic Engineering Language (AEL)",
        Style::new().bold(),
        Stream::Stdout,
    );
    let version = styled(
        concat!("v", env!("CARGO_PKG_VERSION")),
        Style::new().dimmed(),
        Stream::Stdout,
    );
    let body = |line: &str| styled(line, Style::new().dimmed(), Stream::Stdout);
    writeln!(out, "{title}  {version}\n")?;
    writeln!(
        out,
        "{}",
        body("Coding agents write code faster than people can understand it.")
    )?;
    writeln!(
        out,
        "{}",
        body("AEL is an open, machine-checked representation of a codebase's")
    )?;
    writeln!(
        out,
        "{}",
        body("intent, architecture, behavior, and reasoning, bound to source")
    )?;
    writeln!(
        out,
        "{}",
        body("code so it stays readable and true as agents change the code.")
    )?;

    if interactive {
        let rule = styled(SECTION_RULE, Style::new().dimmed(), Stream::Stdout);
        let heading = styled("What setup will do", Style::new().bold(), Stream::Stdout);
        let note = styled(
            "(nothing is written until you confirm)",
            Style::new().dimmed(),
            Stream::Stdout,
        );
        writeln!(out, "\n{rule}\n")?;
        writeln!(out, "{heading}  {note}\n")?;
        writeln!(
            out,
            "  1. Inspect this repository and initialize `.ael/` if needed"
        )?;
        writeln!(
            out,
            "  2. Preview every file change, including the agent skill"
        )?;
        writeln!(
            out,
            "  3. Summarize what it found and hand off to your coding agent"
        )?;
    } else {
        writeln!(out)?;
    }
    Ok(())
}

fn confirm_planned_changes(
    root: &Path,
    plan: &SetupPlan,
    integrations: &[Integration],
    render: RenderConfig<'_>,
) -> Result<bool> {
    let workspace: &[&str] = match plan {
        SetupPlan::Agent | SetupPlan::Greenfield { starter: false } => {
            &[".ael/kcl.mod", ".ael/.gitignore", ".ael/.gen/"]
        }
        SetupPlan::Greenfield { starter: true } => &[
            ".ael/kcl.mod",
            ".ael/.gitignore",
            ".ael/.gen/",
            ".ael/system.k",
        ],
        SetupPlan::Existing { .. } | SetupPlan::Skip => &[],
    };
    let skills: Vec<(String, &'static str)> = preview_integrations(root, integrations)?
        .into_iter()
        .filter(|preview| preview.action != "unchanged")
        .map(|preview| {
            let action = if preview.action == "created" {
                "create"
            } else {
                "update"
            };
            (preview.path.display().to_string(), action)
        })
        .collect();
    if workspace.is_empty() && skills.is_empty() {
        return Ok(true);
    }

    print_step_heading(2, "Planned changes")?;
    {
        let mut out = io::stdout().lock();
        let width = workspace
            .iter()
            .map(|path| path.len())
            .chain(skills.iter().map(|(path, _)| path.chars().count()))
            .max()
            .unwrap_or(0);
        if !workspace.is_empty() {
            write_change_group(
                &mut out,
                "AEL workspace",
                "Where the spec of this repository's intent, architecture, behavior, and reasoning lives.",
            )?;
            for path in workspace {
                write_planned_change(&mut out, path, "create", width, planned_note(path))?;
                if *path == ".ael/system.k" {
                    write_preview_block(&mut out, STARTER_SYSTEM_K)?;
                }
            }
        }
        if !skills.is_empty() {
            if !workspace.is_empty() {
                writeln!(out)?;
            }
            write_change_group(
                &mut out,
                "Agent skill",
                "Teaches your coding agent to read `ael contract <file>` before editing and run `ael check` after.",
            )?;
            for (path, action) in &skills {
                write_planned_change(&mut out, path, action, width, planned_note(path))?;
            }
        }
        let note = styled(
            "No hooks are installed. Nothing is written until you confirm.",
            Style::new().dimmed(),
            Stream::Stdout,
        );
        writeln!(out, "\n  {note}\n")?;
    }

    Ok(Confirm::new("Apply these changes?")
        .with_default(true)
        .with_help_message("Press Enter to apply, or n / Esc to cancel without writing")
        .with_render_config(render)
        .prompt()?)
}

/// What a file setup writes is for, in a few words.
fn planned_note(path: &str) -> &'static str {
    match path {
        ".ael/kcl.mod" => "package manifest, with ignores detected in this repository",
        ".ael/.gitignore" => "keeps generated files out of Git",
        ".ael/.gen/" => "generated files that AEL rebuilds",
        ".ael/system.k" => "starter spec with one component",
        path if path.starts_with(".claude/") => "the same skill, for Claude Code",
        _ => "read by Codex, Cursor, OpenCode, Pi, and other agents",
    }
}

fn write_change_group(out: &mut impl io::Write, title: &str, purpose: &str) -> io::Result<()> {
    let title = styled(title, Style::new().bold(), Stream::Stdout);
    let purpose = styled(purpose, Style::new().dimmed(), Stream::Stdout);
    writeln!(out, "  {title}\n  {purpose}\n")
}

fn write_planned_change(
    out: &mut impl io::Write,
    path: &str,
    action: &str,
    width: usize,
    note: &str,
) -> io::Result<()> {
    let badge = match action {
        "create" => styled("create", Style::new().green(), Stream::Stdout),
        other => styled(other, Style::new().yellow(), Stream::Stdout),
    };
    let subject = styled(
        &format!("{path:<width$}"),
        Style::new().truecolor(77, 144, 232),
        Stream::Stdout,
    );
    let note = styled(note, Style::new().dimmed(), Stream::Stdout);
    writeln!(out, "    [{badge}] {subject}  {note}")
}

fn write_preview_block(out: &mut impl io::Write, body: &str) -> io::Result<()> {
    let border = styled("│", Style::new().dimmed(), Stream::Stdout);
    for line in body.lines() {
        let text = styled(line, Style::new().dimmed(), Stream::Stdout);
        writeln!(out, "             {border} {text}")?;
    }
    Ok(())
}

fn print_xray(summary: &ScanSummary, elapsed_ms: u128) {
    let dim = |text: &str| styled(text, Style::new().dimmed(), Stream::Stdout);
    let heading = styled("X-ray", Style::new().bold(), Stream::Stdout);
    let elapsed = if elapsed_ms < 1000 {
        format!("{elapsed_ms} ms")
    } else {
        format!("{:.1} s", elapsed_ms as f64 / 1000.0)
    };
    println!("{heading}  {}\n", dim(&format!("scanned in {elapsed}")));
    println!(
        "  {} in {}, {}",
        quantity(summary.file_count, "file", "files"),
        quantity(summary.directory_count, "directory", "directories"),
        quantity(summary.language_count, "language", "languages"),
    );
    println!(
        "  {}, {}",
        quantity(summary.symbol_count, "symbol", "symbols"),
        quantity(
            summary.edge_count,
            "cross-directory import",
            "cross-directory imports"
        ),
    );
    let remaining = summary.directory_count - summary.top_directories.len();
    if remaining > 0 {
        println!("\n  {}", dim("Largest directories"));
        let names: Vec<String> = summary
            .top_directories
            .iter()
            .map(|(dir, _)| {
                let mut display = dir.chars().flat_map(char::escape_default);
                let name: String = display.by_ref().take(48).collect();
                let suffix = if display.next().is_some() { "..." } else { "" };
                format!("{name}{suffix}")
            })
            .collect();
        let width = names
            .iter()
            .map(|name| name.chars().count())
            .max()
            .unwrap_or(0);
        for (name, (_, count)) in names.iter().zip(&summary.top_directories) {
            println!(
                "    {name:<width$}  {}",
                dim(&quantity(*count, "file", "files"))
            );
        }
        println!(
            "    {}",
            dim(&format!(
                "and {} (run `ael scan` to see them)",
                quantity(remaining, "more directory", "more directories")
            ))
        );
    }
    println!();
}

fn choose_spec(
    workspace: Workspace,
    summary: &ScanSummary,
    args: &SetupArgs,
    render: RenderConfig<'_>,
) -> Result<SetupPlan> {
    if let Workspace::Existing { has_spec } = workspace {
        println!(".ael/ already present, skipping init.");
        return Ok(SetupPlan::Existing { has_spec });
    }
    let mode = if args.yes || args.mode != InitMode::Auto {
        args.mode.resolve(summary.file_count)
    } else {
        Select::new(
            "How should AEL start?",
            InitMode::choices(summary.file_count).to_vec(),
        )
        .with_help_message("Arrow keys to choose, Enter to continue")
        .with_render_config(render)
        .prompt()?
    };
    Ok(match mode {
        InitMode::Agent => SetupPlan::Agent,
        InitMode::Greenfield => SetupPlan::Greenfield {
            starter: args.yes
                || Confirm::new("Create a starter .ael/system.k?")
                    .with_default(true)
                    .with_render_config(render)
                    .prompt()?,
        },
        InitMode::Skip => SetupPlan::Skip,
        InitMode::Auto => unreachable!("setup mode has been resolved"),
    })
}

fn metadata(path: &Path) -> io::Result<Option<std::fs::Metadata>> {
    match path.symlink_metadata() {
        #[cfg(windows)]
        Ok(entry) if crate::windows_fs::is_link(&entry) => {
            Err(io::Error::other(format!("refusing reparse point {}", path.display())))
        }
        Ok(entry) => Ok(Some(entry)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn existing_workspace(dir: &Path) -> Result<Workspace> {
    let Some(entry) = metadata(dir)? else {
        return Ok(Workspace::Fresh);
    };
    ensure!(
        entry.is_dir(),
        "{} must be a local directory",
        dir.display()
    );
    let has_spec = contains_spec(dir).with_context(|| format!("reading {}", dir.display()))?;
    if has_spec || metadata(&dir.join("kcl.mod"))?.is_some() {
        Ok(Workspace::Existing { has_spec })
    } else {
        Ok(Workspace::Fresh)
    }
}

fn contains_spec(dir: &Path) -> io::Result<bool> {
    for entry in dir.read_dir()? {
        let entry = entry?;
        let path = entry.path();
        #[cfg(windows)]
        metadata(&path)?;
        let kind = entry.file_type()?;
        if kind.is_file() && path.extension().is_some_and(|ext| ext == "k") {
            return Ok(true);
        }
        if kind.is_dir()
            && !matches!(entry.file_name().to_str(), Some(".gen" | ".git"))
            && contains_spec(&path)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn execute_setup(root: &Path, plan: SetupPlan) -> Result<bool> {
    if matches!(plan, SetupPlan::Existing { .. } | SetupPlan::Skip) {
        return Ok(true);
    }
    with_setup_workspace(root, |out| initialize_setup(root, plan, out))
}

fn with_setup_workspace(
    root: &Path,
    initialize: impl FnOnce(&mut Vec<u8>) -> Result<bool>,
) -> Result<bool> {
    // Serialize setup invocations even when the user has already created an empty .ael directory.
    #[cfg(unix)]
    let repo_dir = fs::File::open(root)?;
    #[cfg(unix)]
    flock(&repo_dir, FlockOperation::LockExclusive)?;
    #[cfg(windows)]
    let _lock = crate::windows_fs::WorkspaceLock::acquire(root)?;
    let dir = root.join(".ael");
    ensure!(
        matches!(existing_workspace(&dir)?, Workspace::Fresh),
        ".ael/ appeared during setup; rerun the command"
    );
    let mut new_paths = Vec::new();
    for name in ["kcl.mod", ".gitignore", ".gen", "system.k", "ael.lock"] {
        let path = dir.join(name);
        match metadata(&path)? {
            None => new_paths.push(path),
            Some(entry) => ensure!(
                !entry.file_type().is_symlink(),
                "{} is a symlink",
                path.display()
            ),
        }
    }
    let created_dir = metadata(&dir)?.is_none();
    if created_dir {
        fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut output = Vec::new();
    let result = initialize(&mut output);
    if matches!(result, Ok(true)) {
        io::stdout().lock().write_all(&output)?;
        return result;
    }
    // Both initializers report conflicts before writing. Files that appeared meanwhile belong
    // to the initializer that won the race.
    if let Err(err) = &result
        && matches!(
            err.downcast_ref::<KclError>(),
            Some(KclError::InitConflict(_))
        )
    {
        return result;
    }
    let cleanup = (|| -> Result<()> {
        for path in new_paths {
            if let Some(entry) = metadata(&path)? {
                if entry.is_dir() {
                    fs::remove_dir_all(&path)?;
                } else {
                    fs::remove_file(&path)?;
                }
            }
        }
        if created_dir {
            fs::remove_dir(&dir)?;
        }
        Ok(())
    })();
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Err(err), Err(cleanup)) => {
            Err(err.context(format!("rolling back .ael/ also failed: {cleanup:#}")))
        }
        (_, Err(err)) => Err(err).context("rolling back .ael/"),
    }
}

fn initialize_setup(root: &Path, plan: SetupPlan, out: &mut impl io::Write) -> Result<bool> {
    let mut report = init_workspace_with_auto_ignores(root, None, &[], &[])?;
    let greenfield_starter = matches!(plan, SetupPlan::Greenfield { starter: true });
    if greenfield_starter {
        let path = SpecPath::parse("system.k")?;
        SpecDir::new(root).write_k(&path, STARTER_SYSTEM_K)?;
        report.created_files.push(root.join(path.display_path()));
    }

    for file in report.created_files {
        write_ok(
            out,
            file.strip_prefix(root).unwrap_or(&file).display(),
            "created",
        )?;
    }
    if !greenfield_starter {
        return Ok(true);
    }
    let mut engine = open_engine(root)?;
    let report = with_progress("Checking architecture...", || {
        engine.check(&CheckOptions::default())
    })?;
    if !report.passed() {
        print!("{}", report.render_text());
        return Ok(false);
    }
    write_ok(
        out,
        "ael check",
        format_args!("0 errors, {} warnings", report.warning_count()),
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ael_testkit::TestRepo;

    #[test]
    fn setup_leaves_a_concurrently_created_manifest_intact() {
        let repo = TestRepo::non_git();
        let manifest = "[package]\nname = \"another_initializer\"\n";
        let err = with_setup_workspace(repo.root(), |_| {
            repo.write(".ael/kcl.mod", manifest);
            init_workspace_with_auto_ignores(repo.root(), None, &[], &[])?;
            Ok(true)
        })
        .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<ael_engine::KclError>(),
            Some(ael_engine::KclError::InitConflict(_))
        ));
        assert_eq!(
            fs::read_to_string(repo.path(".ael/kcl.mod")).unwrap(),
            manifest
        );
    }

    #[test]
    fn auto_mode_uses_source_count() {
        assert_eq!(InitMode::Auto.resolve(0), InitMode::Greenfield);
        assert_eq!(InitMode::Auto.resolve(2), InitMode::Agent);
        assert_eq!(InitMode::Skip.resolve(2), InitMode::Skip);
        assert_eq!(InitMode::Greenfield.resolve(2), InitMode::Greenfield);
        assert_eq!(InitMode::choices(0), [InitMode::Greenfield, InitMode::Skip]);
        assert_eq!(InitMode::choices(2), [InitMode::Agent, InitMode::Skip]);
    }

    #[test]
    fn skills_follow_detected_agents() {
        use Integration::*;
        let repo = TestRepo::non_git();
        let agents = Agent::detect(repo.root());
        assert!(agents.is_empty());
        assert_eq!(SkillMode::Auto.select(&agents), [Skill]);
        assert_eq!(SkillMode::All.select(&agents), [Skill, ClaudeSkill]);
        assert!(SkillMode::None.select(&agents).is_empty());

        repo.write("CLAUDE.md", "Project instructions\n");
        repo.write("AGENTS.md", "Agent instructions\n");
        let agents = Agent::detect(repo.root());
        let found: Vec<_> = agents
            .iter()
            .map(|agent| (agent.name(), agent.cue))
            .collect();
        assert_eq!(
            found,
            [("Claude Code", "CLAUDE.md"), ("AGENTS.md", "AGENTS.md")]
        );
        assert_eq!(SkillMode::Auto.select(&agents), [Skill, ClaudeSkill]);
    }

    #[test]
    fn thousands_groups_digits() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(15505), "15,505");
        assert_eq!(thousands(1234567), "1,234,567");
    }

    #[test]
    fn wrap_breaks_at_words() {
        assert_eq!(wrap("aa bb cc", 5), ["aa bb", "cc"]);
        assert_eq!(wrap("toolongword x", 4), ["toolongword", "x"]);
        assert!(wrap("", 10).is_empty());
    }

    #[test]
    fn existing_ael_wins_over_explicit_modes() {
        let repo = TestRepo::non_git();
        repo.write(".ael/system.k", "An existing spec\n");
        assert!(matches!(
            Workspace::inspect(repo.root()).unwrap().0,
            Workspace::Existing { has_spec: true }
        ));
    }
}
