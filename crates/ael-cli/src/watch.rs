use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::num::{NonZeroU64, NonZeroUsize};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ael_engine::{
    CheckOptions, CheckOutcome, CheckReport, EXCLUDED_DIRS, Engine, EngineError, GitRepo, GitRev,
};
use ael_model::{AgentDiagnostic, Diagnostic, Rule, Severity};
use anyhow::{Context, Result};
use clap::Args;
use fs_err as fs;
use itertools::Itertools as _;
use serde::Serialize;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

#[derive(Args)]
pub(crate) struct WatchArgs {
    /// Fail the check on warnings as well as errors.
    #[arg(long)]
    strict: bool,
    /// Base revision. `.ael/` is read-only when the base contains it [default: HEAD].
    #[arg(long, env = "AEL_BASE", value_name = "REV")]
    base: Option<GitRev>,
    /// Milliseconds between workspace polls.
    #[arg(long, default_value = "150", value_name = "N")]
    interval_ms: NonZeroU64,
    /// Emit one JSON object per check.
    #[arg(long)]
    ndjson: bool,
    /// Exit after emitting this many events, including the initial check.
    #[arg(long, hide = true, value_name = "N")]
    max_events: Option<NonZeroUsize>,
}

pub(crate) fn run(root: &Path, args: WatchArgs) -> Result<ExitCode> {
    let mut engine = super::open_engine(root)?;
    let result = super::block_on(stream(&mut engine, args));
    match result {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => Err(err),
    }
}

async fn stream(engine: &mut Engine, args: WatchArgs) -> Result<()> {
    #[cfg(unix)]
    let mut interrupt = signal(SignalKind::interrupt())?;
    #[cfg(windows)]
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    #[cfg(unix)]
    let mut terminate = signal(SignalKind::terminate())?;
    #[cfg(windows)]
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    let mut polls = tokio::time::interval(Duration::from_millis(args.interval_ms.get()));
    let options = CheckOptions {
        strict: args.strict,
        base: args.base,
        ..CheckOptions::default()
    };
    let head = GitRev::head();
    let mut baseline = None;
    let mut previous: Option<Evaluation> = None;
    let mut events = 0;
    let mut stdout = io::stdout().lock();

    loop {
        tokio::select! {
            biased;
            _ = interrupt.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = polls.tick() => {}
        }

        // Snapshot before evaluating so an edit during a check can trigger the next poll.
        let state = WorkspaceState::read(engine.repo_root(), &head, options.base.as_ref())?;
        polls.reset();
        if baseline.as_ref() == Some(&state) {
            continue;
        }
        baseline = Some(state);
        let started = Instant::now();
        let evaluation = match engine.check(&options) {
            Ok(report) => Evaluation::Checked(report),
            Err(err @ (EngineError::Compile(_) | EngineError::MissingCorpus)) => {
                let mut diagnostic =
                    Diagnostic::new(Rule::ModelSchema, format!("{err:#}")).enrich(Vec::new());
                if matches!(err, EngineError::MissingCorpus) {
                    diagnostic.fix_in_code = "Restore the workspace's `.ael/` directory.".into();
                }
                Evaluation::SpecFailed(diagnostic)
            }
            Err(err) => return Err(err.into()),
        };
        let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
        let diagnostics = evaluation.diagnostics();
        let status = if evaluation.passed() {
            Status::Clean
        } else {
            Status::Blocked
        };
        let resolved_rules = previous
            .as_ref()
            .filter(|_| matches!(&evaluation, Evaluation::Checked(report) if report.evaluated().is_some()))
            .filter(|old| old.diagnostics().iter().any(|diag| args.strict || diag.severity == Severity::Error))
            .map(|old| {
                old.new_findings(Some(&evaluation))
                    .into_iter()
                    .filter(|diag| args.strict || diag.severity == Severity::Error)
                    .map(|diag| diag.rule)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default();
        let event = Event {
            event: if events == 0 {
                EventKind::Initial
            } else {
                EventKind::Change
            },
            elapsed_ms,
            status,
            error_count: diagnostics
                .iter()
                .filter(|diag| diag.severity == Severity::Error)
                .count(),
            warning_count: diagnostics
                .iter()
                .filter(|diag| diag.severity == Severity::Warning)
                .count(),
            resolved_rules,
            diagnostics,
        };

        // Flush each complete event so readers can react before the next poll.
        let mut output = Vec::new();
        if args.ndjson {
            serde_json::to_writer(&mut output, &event)?;
            writeln!(output)?;
        } else {
            event.render(&mut output, &evaluation, previous.as_ref())?;
        }
        stdout
            .write_all(&output)
            .and_then(|()| stdout.flush())
            .context("writing watch event")?;
        previous = Some(evaluation);
        events += 1;
        if args.max_events.is_some_and(|max| events >= max.get()) {
            return Ok(());
        }
    }
}

#[derive(PartialEq, Eq)]
struct WorkspaceState {
    head: Option<String>,
    base: Option<String>,
    files: BTreeMap<PathBuf, FileStamp>,
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    size: u64,
    #[cfg(unix)]
    modified: (i64, i64),
    #[cfg(unix)]
    changed: (i64, i64),
    #[cfg(windows)]
    modified: u64,
}

impl WorkspaceState {
    fn read(root: &Path, head: &GitRev, base: Option<&GitRev>) -> io::Result<Self> {
        let git = GitRepo::new(root);
        let head_oid = git.resolve_rev(head).ok();
        let base_oid = base
            .filter(|rev| *rev != head)
            .and_then(|rev| git.resolve_rev(rev).ok());
        let mut files = BTreeMap::new();
        collect_files(root, &root.join(".ael"), &mut files)?;
        Ok(Self {
            head: head_oid,
            base: base_oid,
            files,
        })
    }
}

fn collect_files(
    dir: &Path,
    spec: &Path,
    files: &mut BTreeMap<PathBuf, FileStamp>,
) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let in_spec = path.starts_with(spec);
        let name = entry.file_name();
        // Generated KCL and dependency/build trees change independently of check inputs.
        if (dir == spec && name == ".gen")
            || (!in_spec
                && name
                    .to_str()
                    .is_some_and(|name| EXCLUDED_DIRS.contains(&name)))
        {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        #[cfg(windows)]
        if crate::windows_fs::is_link(&metadata) {
            continue;
        }
        if metadata.is_dir() {
            collect_files(&path, spec, files)?;
        } else {
            files.insert(
                path,
                FileStamp {
                    #[cfg(unix)]
                    device: metadata.dev(),
                    #[cfg(unix)]
                    inode: metadata.ino(),
                    size: metadata.len(),
                    #[cfg(unix)]
                    modified: (metadata.mtime(), metadata.mtime_nsec()),
                    #[cfg(unix)]
                    changed: (metadata.ctime(), metadata.ctime_nsec()),
                    #[cfg(windows)]
                    modified: metadata.last_write_time(),
                },
            );
        }
    }
    Ok(())
}

enum Evaluation {
    Checked(CheckReport),
    SpecFailed(AgentDiagnostic),
}

impl Evaluation {
    fn diagnostics(&self) -> &[AgentDiagnostic] {
        match self {
            Self::Checked(report) => report.diagnostics(),
            Self::SpecFailed(diag) => std::slice::from_ref(diag),
        }
    }

    fn new_findings(&self, previous: Option<&Self>) -> Vec<AgentDiagnostic> {
        let Some(previous) = previous else {
            return self.diagnostics().to_vec();
        };
        match self {
            Self::Checked(report) => {
                let mut report = report.clone();
                report.retain_new_diagnostics(previous.diagnostics());
                match report.outcome {
                    CheckOutcome::Evaluated(eval) => eval.diagnostics,
                    CheckOutcome::ReadonlySpecBlocked { diagnostics } => diagnostics,
                }
            }
            Self::SpecFailed(diag) if previous.diagnostics().contains(diag) => Vec::new(),
            Self::SpecFailed(diag) => vec![diag.clone()],
        }
    }

    fn passed(&self) -> bool {
        matches!(self, Self::Checked(report) if report.passed())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Clean,
    Blocked,
}

#[derive(PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum EventKind {
    Initial,
    Change,
}

#[derive(Serialize)]
struct Event<'a> {
    event: EventKind,
    elapsed_ms: f64,
    status: Status,
    error_count: usize,
    warning_count: usize,
    resolved_rules: Vec<Rule>,
    diagnostics: &'a [AgentDiagnostic],
}

impl Event<'_> {
    fn render(
        &self,
        out: &mut impl Write,
        evaluation: &Evaluation,
        previous: Option<&Evaluation>,
    ) -> io::Result<()> {
        let elapsed = format!("{:.1} ms", self.elapsed_ms);
        let status = match self.status {
            Status::Clean => "CLEAN",
            Status::Blocked => "BLOCKED",
        };
        let open = format!(
            "{} errors, {} warnings",
            self.error_count, self.warning_count
        );
        if self.event == EventKind::Initial {
            let entities = match evaluation {
                Evaluation::Checked(report) => report.evaluated().map_or(0, |eval| eval.entities),
                Evaluation::SpecFailed(_) => 0,
            };
            let detail = if self.status == Status::Blocked {
                format!("{open}, {elapsed}")
            } else {
                elapsed
            };
            writeln!(out, "ael watch | {entities} entities | {status} ({detail})")?;
            render_findings(out, self.diagnostics)?;
        } else {
            let seconds = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            write!(
                out,
                "[{:02}:{:02}:{:02}] ",
                seconds / 3600 % 24,
                seconds / 60 % 60,
                seconds % 60
            )?;
            let findings =
                (self.status == Status::Blocked).then(|| evaluation.new_findings(previous));
            let findings = findings.as_deref().unwrap_or_default();
            let cleared = self
                .resolved_rules
                .iter()
                .map(ToString::to_string)
                .join(", ");
            if !cleared.is_empty() && findings.is_empty() {
                let remaining = if self.status == Status::Clean {
                    "CLEAN".into()
                } else {
                    format!("{open} open")
                };
                writeln!(
                    out,
                    "RESOLVED ({elapsed}) | cleared {cleared} | {remaining}"
                )?;
            } else {
                write!(out, "{status} ({elapsed})")?;
                let errors = findings
                    .iter()
                    .filter(|diag| diag.severity == Severity::Error)
                    .count();
                let warnings = findings.len() - errors;
                if errors > 0 {
                    write!(out, " | +{errors} new error(s)")?;
                }
                if warnings > 0 {
                    write!(out, " | +{warnings} new warning(s)")?;
                }
                if !cleared.is_empty() {
                    write!(out, " | cleared {cleared}")?;
                }
                if self.status == Status::Blocked && findings.is_empty() {
                    write!(out, " | {open} open")?;
                }
                writeln!(out)?;
                render_findings(out, findings)?;
            }
        }
        Ok(())
    }
}

fn render_findings(out: &mut impl Write, findings: &[AgentDiagnostic]) -> io::Result<()> {
    let mut grouped = BTreeMap::<Rule, Vec<&AgentDiagnostic>>::new();
    for diagnostic in findings {
        grouped.entry(diagnostic.rule).or_default().push(diagnostic);
    }
    for (rule, findings) in grouped {
        writeln!(out, "  {rule}")?;
        for diagnostic in findings {
            write!(out, "    ")?;
            if let Some(loc) = &diagnostic.loc {
                write!(out, "{}:{} | ", loc.file.display(), loc.line)?;
            }
            writeln!(out, "{}", diagnostic.message)?;
            for line in diagnostic.fix_in_code.lines() {
                writeln!(out, "      {line}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watched_files_skip_excluded_dirs_outside_the_spec() {
        let dir = tempfile::TempDir::new().unwrap();
        for file in [
            ".ael/system.k",
            ".ael/.gen/ael.k",
            "src/lib.rs",
            "fixtures/.ael/system.k",
            "node_modules/dep.js",
        ] {
            let path = dir.path().join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        let mut files = BTreeMap::new();
        collect_files(dir.path(), &dir.path().join(".ael"), &mut files).unwrap();
        let watched: Vec<_> = files
            .keys()
            .map(|path| path.strip_prefix(dir.path()).unwrap().to_owned())
            .collect();
        assert_eq!(
            watched,
            [PathBuf::from(".ael/system.k"), PathBuf::from("src/lib.rs")]
        );
    }
}
