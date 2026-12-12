//! Stateful, synchronous, in-process AEL session engine with split cache invalidation.
//!
//! [`Engine`] lazily loads and caches the compiled `.ael/` [`Workspace`], the Tree-sitter
//! [`SymbolIndex`], and Git base-revision snapshots, invalidating each layer independently:
//! - Editing source files rebuilds only [`SymbolIndex`] (no KCL recompile).
//! - Editing `.ael/` specs recompiles only [`Workspace`] (no Tree-sitter reparse unless
//!   `[ael] ignore` in `kcl.mod` changed).
//! - Git revision snapshots are keyed by resolved immutable Git object IDs (so moved branches
//!   or tags immediately resolve to their new commits without clearing unrelated snapshots).

mod cache;
mod reports;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
#[cfg(windows)]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ael_ast::{IgnoreFilter, SymbolIndex};
use ael_model::{AgentDiagnostic, Diagnostic, EntityKey, Lockfile, Rule, Severity, Workspace};
use anyhow::{Context as _, anyhow, ensure};
use gix::objs::tree::EntryKind;
use tempfile::TempDir;

use crate::bound::BoundWorkspace;
use crate::change;
use crate::context::{ContextBuilder, ContextEnvelope, ContextOptions};
use crate::diff::DiffReport;
use crate::drift::{self, CodeDriftComparer, DriftBase, PrecedentCache, effective_ignore_filter};
use crate::error::{EngineError, EngineResult};
use crate::git::{DiffTarget, GitBehaviorReport, GitRepo, GitRev, resolve_commit_tree};
use crate::history::HistoryReport;
use crate::ignore::{collect_git_behavior_files, is_cochanged_test_candidate};
use crate::manifests::ManifestFacts;
use crate::reconcile::{ReconcileOptions, ReconcileReport};
use crate::scan::{
    RepoScan, ScanOptions, render_scan_jsonl, sibling_test_files, test_to_prod_import_links,
};
use crate::session::cache::{CheckInputs, GitRevCache, LiveCache};
use crate::spec_fs::SpecDir;

pub use self::reports::{
    CheckOptions, CheckOutcome, CheckReport, DepthAdvisory, EngineConfig, EvaluatedCheck,
    FindingId, KnownFindings, LockDelta, LockReport, RefreshStatus, ShowEntityDetail, ShowQuery,
    ShowReport, SourceSlice,
};

const MAX_CHECK_BASELINES: usize = 8;
type ChangeBaseResolutions = BTreeMap<GitRev, Result<String, String>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckBaselineKey {
    base: GitRev,
    strict: bool,
    yes: bool,
}

#[derive(Debug, Clone)]
struct CheckBaseline {
    key: CheckBaselineKey,
    change_bases: ChangeBaseResolutions,
    git_metadata: Option<Arc<TempDir>>,
    diagnostics: Vec<AgentDiagnostic>,
}

impl CheckBaseline {
    fn is_current(&self) -> bool {
        self.git_metadata.as_ref().is_none_or(|metadata| {
            let git = GitRepo::new(metadata.path());
            self.change_bases
                .iter()
                .all(|(rev, oid)| git.resolve_rev(rev).ok().as_ref() == oid.as_ref().ok())
        })
    }
}

#[derive(Debug, Clone)]
struct GitBehaviorCache {
    head_oid: String,
    window: usize,
    files_hash: [u8; 32],
    report: GitBehaviorReport,
}

/// Stateful, synchronous, in-process AEL session engine.
#[derive(Debug, Clone)]
pub struct Engine {
    config: EngineConfig,
    ael_dir: PathBuf,
    live: LiveCache,
    git_cache: GitRevCache,
    git_behavior: Option<GitBehaviorCache>,
    check_baselines: VecDeque<CheckBaseline>,
}

impl Engine {
    /// Construct a new lazily-loaded [`Engine`] for `config`.
    ///
    /// # Errors
    /// Returns an error if `config.repo_root` cannot be canonicalized.
    pub fn new(mut config: EngineConfig) -> EngineResult<Self> {
        let raw_root = config.repo_root.clone();
        config.repo_root =
            config
                .repo_root
                .canonicalize()
                .map_err(|source| EngineError::InvalidRepoRoot {
                    path: raw_root,
                    source,
                })?;
        let ael_dir = config.repo_root.join(".ael");
        Ok(Self {
            config,
            ael_dir,
            live: LiveCache::default(),
            git_cache: GitRevCache::default(),
            git_behavior: None,
            check_baselines: VecDeque::new(),
        })
    }

    /// Return the engine's configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Return the canonicalized repository root directory.
    #[must_use]
    pub fn repo_root(&self) -> &Path {
        &self.config.repo_root
    }

    /// Return the currently cached [`Workspace`], if loaded.
    #[must_use]
    pub fn cached_workspace(&self) -> Option<&Workspace> {
        self.live.workspace()
    }

    /// Return the currently cached [`SymbolIndex`], if loaded.
    #[must_use]
    pub fn cached_index(&self) -> Option<&SymbolIndex> {
        self.live.index()
    }

    /// Return the number of cached Git revision snapshots (workspaces + symbol indices).
    #[must_use]
    pub fn cached_git_entries(&self) -> usize {
        self.git_cache.entry_count()
    }

    /// Incrementally refresh only the stale live cache layers:
    /// - `.ael/` changes recompile the KCL [`Workspace`] (without reparsing source unless
    ///   `[ael] ignore` in `kcl.mod` changed).
    /// - Source file changes rebuild [`SymbolIndex`] (without recompiling KCL).
    ///
    /// # Errors
    /// Returns an error if `.ael/` compilation fails.
    pub fn refresh_if_stale(&mut self) -> EngineResult<RefreshStatus> {
        let spec_reloaded = match self
            .live
            .refresh_spec(&self.config.repo_root, &self.ael_dir)
        {
            Ok(reloaded) => reloaded,
            Err(EngineError::MissingCorpus) => false,
            Err(err) => return Err(err),
        };
        let ignore = effective_ignore_filter(
            self.live
                .workspace()
                .map_or(&[][..], |ws| ws.ignore.as_slice()),
        );
        let source_reloaded = self.live.refresh_index(&self.config.repo_root, &ignore);
        Ok(RefreshStatus {
            spec_reloaded,
            source_reloaded,
        })
    }

    /// Run full workspace verification, code drift checks, active change/waiver evaluation,
    /// and read-only `.ael/` enforcement against the base.
    ///
    /// `.ael/` is read-only when the base contains `.ael/`, unless [`CheckOptions::yes`] accepts
    /// the change. With no explicit base, a repository without commits (or a directory outside
    /// Git) has no base, so the read-only and base comparisons are skipped.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing (outside read-only `.ael/` error reporting), an
    /// explicit base cannot be resolved, Git verification fails, or KCL compilation fails without
    /// a read-only `.ael/` violation.
    pub fn check(&mut self, opts: &CheckOptions) -> EngineResult<CheckReport> {
        let git = GitRepo::new(&self.config.repo_root);
        let explicit_base = opts.base.clone().or_else(|| self.config.base.clone());
        let base = explicit_base.clone().unwrap_or_else(GitRev::head);

        // Resolve the base to an immutable OID once so read-only enforcement, drift checks, and
        // baseline evaluation inspect the same commit. Only an implicit `HEAD` may be absent.
        let pinned_base =
            if explicit_base.is_some() || git.has_drift_head().map_err(EngineError::Git)? {
                let oid = git.resolve_rev(&base).map_err(revision_lookup_error)?;
                Some(GitRev::from_resolved_oid(oid))
            } else {
                None
            };
        let mut report =
            self.evaluate_check(opts.strict, opts.yes, &base, pinned_base.as_ref(), None)?;
        if opts.depth
            && let CheckOutcome::Evaluated(eval) = &mut report.outcome
        {
            let workspace = self.live.workspace().expect("evaluated workspace");
            eval.depth = Some(DepthAdvisory::collect(&workspace.graph));
        }
        if opts.only_new {
            let baseline = self.check_baseline(opts, pinned_base.as_ref(), &report)?;
            report.retain_new_diagnostics(&baseline);
        }
        Ok(report)
    }

    /// Diagnostics the pinned base has, evaluated with the same options and cached per base.
    fn check_baseline(
        &mut self,
        opts: &CheckOptions,
        pinned: Option<&GitRev>,
        report: &CheckReport,
    ) -> EngineResult<Vec<AgentDiagnostic>> {
        let Some(pinned) = pinned else {
            return Ok(Vec::new());
        };
        if report.diagnostics().is_empty() {
            return Ok(Vec::new());
        }

        let key = CheckBaselineKey {
            base: pinned.clone(),
            strict: opts.strict,
            yes: opts.yes,
        };
        if let Some(cached) = self.check_baselines.iter().find(|cached| cached.key == key)
            && cached.is_current()
        {
            return Ok(cached.diagnostics.clone());
        }
        let (snapshot, subdirectory) =
            snapshot_check_base(self.repo_root(), pinned).map_err(EngineError::Git)?;
        let baseline_root = snapshot.path().join(subdirectory);
        let mut change_bases = BTreeMap::new();
        let diagnostics = if baseline_root.is_dir() {
            let mut baseline = Self::new(EngineConfig::new(baseline_root))?;
            match baseline.evaluate_check(
                opts.strict,
                opts.yes,
                pinned,
                Some(pinned),
                Some(&mut change_bases),
            ) {
                Ok(base_report) => base_report.into_diagnostics(),
                Err(EngineError::MissingCorpus) => Vec::new(),
                Err(err) => return Err(err),
            }
        } else {
            Vec::new()
        };

        // Preserve the pinned HEAD and shared refs for revalidation, releasing the exported tree.
        let git_metadata = if change_bases.is_empty() {
            None
        } else {
            let metadata = TempDir::new()
                .context("creating base Git metadata directory")
                .map_err(EngineError::Io)?;
            fs::rename(snapshot.path().join(".git"), metadata.path().join(".git"))
                .context("retaining base Git metadata")
                .map_err(EngineError::Io)?;
            Some(Arc::new(metadata))
        };
        self.check_baselines.retain(|cached| cached.key != key);
        if self.check_baselines.len() == MAX_CHECK_BASELINES {
            self.check_baselines.pop_back();
        }
        self.check_baselines.push_front(CheckBaseline {
            key,
            change_bases,
            git_metadata,
            diagnostics: diagnostics.clone(),
        });
        Ok(diagnostics)
    }

    fn evaluate_check(
        &mut self,
        strict: bool,
        yes: bool,
        base: &GitRev,
        pinned_base: Option<&GitRev>,
        mut change_bases: Option<&mut ChangeBaseResolutions>,
    ) -> EngineResult<CheckReport> {
        let git = GitRepo::new(&self.config.repo_root);
        let make_readonly_blocked = |diags: &[Diagnostic]| CheckReport {
            strict,
            outcome: CheckOutcome::ReadonlySpecBlocked {
                diagnostics: Diagnostic::enrich_standalone(diags),
            },
            known: None,
        };

        // `--yes` accepts a `.ael/` change against the base and nothing else.
        let (prv_diags, sources) = match pinned_base.filter(|_| !yes) {
            Some(pinned) => {
                let verify = || {
                    git.check_readonly_spec_at(pinned, base)
                        .map_err(EngineError::Git)
                };
                if self.live.index().is_some_and(SymbolIndex::has_source) {
                    // Both operations only read the worktree. Apply the source snapshot after
                    // frozen-spec verification and compilation decide its scope.
                    std::thread::scope(|scope| {
                        let read = scope.spawn(|| self.live.read_source_inputs(git.root()));
                        Ok::<_, EngineError>((
                            verify()?,
                            Some(read.join().expect("reading worktree sources")),
                        ))
                    })?
                } else {
                    (verify()?, None)
                }
            }
            None => (Vec::new(), None),
        };

        // Borrow live caches immutably while mutably accessing `git_cache` — zero full clones.
        let CheckInputs {
            workspace: ws,
            index,
            ignore: effective_ignore,
            ownership,
            clean_sources,
        } = match self
            .live
            .ensure_check_inputs(&self.config.repo_root, &self.ael_dir, sources)
        {
            Ok(loaded) => loaded,
            Err(err) => {
                if matches!(err, EngineError::Io(_)) || prv_diags.is_empty() {
                    return Err(err);
                }
                return Ok(make_readonly_blocked(&prv_diags));
            }
        };

        let repo_root = &self.config.repo_root;
        let bound = BoundWorkspace::for_check(repo_root, &ws.graph, index, ownership);
        let coverage = bound.coverage();
        let (resolved_verifiers, total_verifiers) = bound.verifier_counts();

        let mut diags = ws.graph.diagnostics.clone();
        let git_cache = &mut self.git_cache;

        let mut change_report = change::evaluate_changes_with_base_loader(ws, &mut diags, |rev| {
            let workspace = if let Some(bases) = change_bases.as_deref_mut()
                && gix::ObjectId::from_hex(rev.as_str().as_bytes()).is_err()
            {
                let oid = bases
                    .entry(rev.clone())
                    .or_insert_with(|| git.resolve_rev(rev).map_err(|err| format!("{err:#}")));
                oid.as_ref().map_err(Clone::clone).and_then(|oid| {
                    git_cache
                        .ensure_workspace(repo_root, oid)
                        .map_err(|err| format!("{err:#}"))?;
                    Ok(git_cache.workspace(oid).expect("workspace just populated"))
                })
            } else {
                git_cache
                    .get_or_load_workspace(repo_root, rev)
                    .map_err(|err| format!("{err:#}"))
            };
            workspace.and_then(|rev_ws| {
                if let Some(summary) = rev_ws.compile_error_summary() {
                    Err(format!("`.ael/` compile error(s):\n{summary}"))
                } else {
                    Ok(rev_ws.graph.clone())
                }
            })
        });

        let mut code_verified = false;
        let mut forbidden_imports = None;
        if !diags.iter().any(|d| d.severity == Severity::Error) {
            code_verified = true;
            let cached_base = if let Some(pinned) = pinned_base {
                git_cache
                    .ensure_index(repo_root, pinned.as_str(), effective_ignore)
                    .map_err(EngineError::Git)?;
                git_cache.index(pinned.as_str(), effective_ignore)
            } else {
                None
            };
            let base = DriftBase {
                rev: pinned_base.unwrap_or(base),
                display_rev: base,
                cached_index: cached_base,
            };
            let code_outcome = bound.verify_code_detailed(
                &base,
                effective_ignore,
                resolved_verifiers == total_verifiers,
                Some(clean_sources),
            );
            let mut code_diags = code_outcome.diagnostics;
            let code_waivers = ws.apply_waivers(&mut code_diags);
            change_report.waived.extend(code_waivers.waived);
            // A waiver is truly unused only if it matched neither static nor code diagnostics.
            change_report
                .unused_waivers
                .retain(|u| code_waivers.unused_waivers.contains(u));

            bound.dedup_signature_diagnostics(&mut code_diags);
            code_outcome
                .forbidden_imports
                .dedup(bound.graph(), &mut code_diags);
            forbidden_imports = Some(code_outcome.forbidden_imports);

            diags.extend(code_diags);
        }
        if !code_verified {
            // Do not flag waivers as unused when code verification was skipped due to earlier errors.
            change_report.unused_waivers.clear();
        }

        diags.extend(prv_diags);
        let violating_files = forbidden_imports
            .as_ref()
            .map(|imports| imports.files())
            .unwrap_or_default();
        let mut precedent_cache = PrecedentCache::default();
        let agent_diags: Vec<ael_model::AgentDiagnostic> = diags
            .iter()
            .map(|raw| {
                let boundary = forbidden_imports
                    .as_ref()
                    .and_then(|imports| imports.boundary(raw));
                let decisions = if raw.rule == Rule::ArchForbiddenDep {
                    boundary
                        .map(|boundary| boundary.governing_decisions(bound.graph()))
                        .unwrap_or_default()
                } else {
                    raw.entity
                        .as_ref()
                        .map(|entity| {
                            if matches!(
                                raw.rule,
                                Rule::DriftNeedsLock | Rule::DriftSignatureChanged
                            ) {
                                bound.anchor_governing_decisions(entity)
                            } else {
                                bound.scoped_governing_decisions(entity)
                            }
                        })
                        .unwrap_or_default()
                };
                let mut agent = raw.enrich(decisions);
                if boundary.is_some()
                    && let Some(precedent) = bound.forbidden_dep_precedent_excluding(
                        raw,
                        &violating_files,
                        &mut precedent_cache,
                    )
                {
                    agent.fix_in_code.push('\n');
                    agent.fix_in_code.push_str(&precedent);
                }
                agent
            })
            .collect();
        let coverage_label = bound.coverage_label();

        Ok(CheckReport {
            strict,
            outcome: CheckOutcome::Evaluated(Box::new(EvaluatedCheck {
                entities: ws.graph.entities.len(),
                active_changes: ws.active_changes.clone(),
                change_report,
                diagnostics: agent_diags,
                coverage,
                coverage_label,
                resolved_verifiers,
                total_verifiers,
                depth: None,
            })),
            known: None,
        })
    }

    /// List every entity, or the entities of one kind.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn show(&mut self, query: &ShowQuery) -> EngineResult<ShowReport> {
        match query {
            ShowQuery::ByKind(kind) => {
                let ws = self
                    .live
                    .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
                let entities = ws
                    .graph
                    .entities
                    .values()
                    .filter(|e| e.key.kind == *kind)
                    .cloned()
                    .collect();
                Ok(ShowReport::ByKind {
                    kind: *kind,
                    entities,
                    compile_errors: ws.compile_error_messages(),
                })
            }
            ShowQuery::All => {
                let ws = self
                    .live
                    .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
                let matches = ws
                    .graph
                    .entities
                    .values()
                    .map(|entity| ShowEntityDetail {
                        entity: entity.clone(),
                        impl_binding: ws.graph.impl_bindings.get(&entity.key).cloned(),
                        security_binding: ws.graph.security_bindings.get(&entity.key).cloned(),
                        bounds: ws.graph.bounds_for(&entity.key),
                        tradeoffs: ws.graph.tradeoffs_for(&entity.key),
                        outgoing: ws.graph.outgoing(&entity.key).to_vec(),
                        incoming: ws.graph.incoming(&entity.key).to_vec(),
                    })
                    .collect();
                Ok(ShowReport::Query {
                    query: String::new(),
                    matches,
                    compile_errors: ws.compile_error_messages(),
                })
            }
        }
    }

    /// Build the [`crate::map::MapReport`] from the compiled spec without scanning source files.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn map(&mut self) -> EngineResult<crate::map::MapReport> {
        let ws = self
            .live
            .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
        let lock_status = match SpecDir::new(&self.config.repo_root).read_lock() {
            Ok(Some(_)) => crate::map::MapLockStatus::Present,
            Ok(None) => crate::map::MapLockStatus::Missing,
            Err(_) => crate::map::MapLockStatus::Unreadable,
        };
        Ok(crate::map::MapReport::from_workspace(ws, lock_status))
    }

    /// Build [`crate::contract::EditContractBatch`] edit contracts for one or more paths in a
    /// single workspace bind (works for existing, prospective, and test files).
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn edit_contracts(
        &mut self,
        paths: &[String],
    ) -> EngineResult<crate::contract::EditContractBatch> {
        let (ws, index, _) = self
            .live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let bound = BoundWorkspace::new(&self.config.repo_root, &ws.graph, index);
        let lock = SpecDir::new(&self.config.repo_root)
            .read_lock()
            .ok()
            .flatten();
        let corpus_status = if ws.compile_error_messages().is_empty() {
            crate::map::CorpusStatus::Complete
        } else {
            crate::map::CorpusStatus::Partial
        };
        Ok(crate::contract::EditContractBatch::for_paths_with_status(
            &bound,
            lock.as_ref(),
            paths,
            corpus_status,
        ))
    }

    /// Build a batched [`crate::history::HistoryBatch`] for one or more entity targets.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn history_batch(
        &mut self,
        targets: &[String],
        commit_limit: usize,
    ) -> EngineResult<crate::history::HistoryBatch> {
        let mut seen = std::collections::BTreeSet::new();
        let mut items = Vec::with_capacity(targets.len());
        for raw in targets {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !seen.insert(trimmed.to_owned()) {
                continue;
            }
            match self.history(trimmed, commit_limit) {
                Ok(report) => items.push(crate::history::HistoryBatchItem::Ok {
                    target: trimmed.to_owned(),
                    history: Box::new(report),
                }),
                Err(err @ (EngineError::EntityResolution(_) | EngineError::InvalidInput(_))) => {
                    items.push(crate::history::HistoryBatchItem::Error {
                        target: trimmed.to_owned(),
                        error: crate::contract::ItemError {
                            code: crate::contract::ItemErrorCode::UnknownTarget,
                            message: err.to_string(),
                        },
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(crate::history::HistoryBatch { items })
    }

    /// Build a deterministic, self-renderable token-budgeted [`ContextEnvelope`] for `queries`.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile.
    pub fn context(
        &mut self,
        queries: &[String],
        opts: &ContextOptions,
    ) -> EngineResult<ContextEnvelope> {
        let (ws, index, ignore) = self
            .live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let bound =
            BoundWorkspace::new(&self.config.repo_root, &ws.graph, index).with_path_ignore(ignore);
        let lock = SpecDir::new(&self.config.repo_root)
            .read_lock()
            .ok()
            .flatten();
        Ok(ContextBuilder::new(&bound, *opts)
            .with_lockfile(lock.as_ref())
            .with_compile_errors(ws.compile_error_messages())
            .build(queries))
    }

    /// Compute an alias-aware semantic diff and code-drift report between `base` and `head`.
    ///
    /// # Errors
    /// Returns an error if Git export, KCL compilation, or drift analysis fails.
    pub fn diff(&mut self, base: &GitRev, head: &DiffTarget) -> EngineResult<DiffReport> {
        let live_ignore = if matches!(head, DiffTarget::Worktree) {
            let (_, _, ignore) = self
                .live
                .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
            Some(ignore.clone())
        } else {
            None
        };

        let git = GitRepo::new(&self.config.repo_root);
        let base_oid = git.resolve_rev(base).map_err(revision_lookup_error)?;
        let head_oid = match head {
            DiffTarget::Revision(rev) => Some(git.resolve_rev(rev).map_err(revision_lookup_error)?),
            DiffTarget::Worktree => None,
        };

        self.git_cache
            .ensure_workspace(&self.config.repo_root, &base_oid)
            .map_err(EngineError::Git)?;
        if let Some(msg) = self
            .git_cache
            .workspace(&base_oid)
            .expect("base workspace loaded")
            .compile_error_summary()
        {
            return Err(EngineError::Compile(anyhow!(
                "refusing to diff: base revision `{base}` has `.ael/` compile error(s):\n{msg}"
            )));
        }
        let effective_ignore = match head_oid.as_deref() {
            Some(oid) => {
                self.git_cache
                    .ensure_workspace(&self.config.repo_root, oid)
                    .map_err(EngineError::Git)?;
                let ws_b = self
                    .git_cache
                    .workspace(oid)
                    .expect("head workspace loaded");
                if let Some(msg) = ws_b.compile_error_summary() {
                    return Err(EngineError::Compile(anyhow!(
                        "refusing to diff: head target `{head}` has `.ael/` compile error(s):\n{msg}"
                    )));
                }
                let ignore = effective_ignore_filter(&ws_b.ignore);
                self.git_cache
                    .ensure_index(&self.config.repo_root, oid, &ignore)
                    .map_err(EngineError::Git)?;
                ignore
            }
            None => {
                if let Some(msg) = self
                    .live
                    .workspace()
                    .expect("live workspace loaded")
                    .compile_error_summary()
                {
                    return Err(EngineError::Compile(anyhow!(
                        "refusing to diff: head target `{head}` has `.ael/` compile error(s):\n{msg}"
                    )));
                }
                live_ignore.expect("worktree live ignore loaded")
            }
        };

        self.git_cache
            .ensure_index(&self.config.repo_root, &base_oid, &effective_ignore)
            .map_err(EngineError::Git)?;

        let ws_a = self
            .git_cache
            .workspace(&base_oid)
            .expect("base workspace loaded");
        let ws_b = match head_oid.as_deref() {
            Some(oid) => self
                .git_cache
                .workspace(oid)
                .expect("head workspace loaded"),
            None => self.live.workspace().expect("live workspace loaded"),
        };
        let before_index = self
            .git_cache
            .index(&base_oid, &effective_ignore)
            .expect("base index loaded");
        let after_index = match head_oid.as_deref() {
            Some(oid) => self
                .git_cache
                .index(oid, &effective_ignore)
                .expect("head index loaded"),
            None => self.live.index().expect("live index loaded"),
        };

        let pinned_base = GitRev::from_resolved_oid(base_oid);
        let pinned_head = match head_oid {
            Some(oid) => DiffTarget::Revision(GitRev::from_resolved_oid(oid)),
            None => DiffTarget::Worktree,
        };

        let before_bound = git
            .bind_revision(&ws_b.graph, before_index, &pinned_base)
            .map_err(EngineError::Git)?;
        let after_bound = git
            .bind_diff_target(&ws_b.graph, after_index, &pinned_head)
            .map_err(EngineError::Git)?;
        let drift_res = CodeDriftComparer::for_revisions(
            &self.config.repo_root,
            &pinned_base,
            &before_bound,
            &after_bound,
        )
        .diff_revisions_detailed(&ws_a.graph, &effective_ignore, &pinned_head)
        .map_err(EngineError::Git)?;

        Ok(DiffReport::from_workspaces(
            base.clone(),
            head.clone(),
            ws_a,
            ws_b,
            drift_res.findings,
            drift_res.locked_changes,
            |findings| {
                after_bound.dedup_signature_diagnostics(findings);
                drift_res
                    .forbidden_imports
                    .dedup(after_bound.graph(), findings);
            },
        ))
    }

    /// Walk live governing `Decision`s, assumptions, changes, notes, and Git provenance for `target`.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing/invalid or `target` matches zero or multiple entities.
    pub fn history(&mut self, target: &str, commit_limit: usize) -> EngineResult<HistoryReport> {
        let ws = self
            .live
            .ensure_workspace(&self.config.repo_root, &self.ael_dir)?;
        HistoryReport::build(&self.config.repo_root, ws, target, commit_limit)
    }

    /// Produce a read-only structural repository scan (works even before `.ael/` exists).
    ///
    /// Enriches cluster ownership from `.ael/` on a best-effort basis when a compiling workspace is
    /// present, without ever failing `scan` if `.ael/` is absent or broken.
    ///
    /// # Errors
    /// Returns an error if `.ael/kcl.mod` exists and cannot be parsed.
    pub fn scan(&mut self) -> EngineResult<RepoScan> {
        self.scan_report(&ScanOptions::default())
    }

    /// Cached Git behavioral analysis (per-file commits + co-change pairs) keyed by `HEAD` OID,
    /// window, and BLAKE3 hash of the sorted indexed file set.
    pub(crate) fn cached_git_behavior(
        &mut self,
        indexed_files: &BTreeSet<String>,
        window: usize,
    ) -> GitBehaviorReport {
        if window == 0 {
            return GitBehaviorReport::disabled();
        }
        let git = GitRepo::new(&self.config.repo_root);
        let Some(head_oid) = git.head_oid() else {
            return GitBehaviorReport::default();
        };
        let mut hasher = blake3::Hasher::new();
        for file in indexed_files {
            hasher.update(file.as_bytes());
            hasher.update(b"\0");
        }
        let files_hash = *hasher.finalize().as_bytes();
        if let Some(cached) = &self.git_behavior
            && cached.head_oid == head_oid
            && cached.window == window
            && cached.files_hash == files_hash
        {
            return cached.report.clone();
        }
        let report = git.analyze_behavior(indexed_files, window);
        self.git_behavior = Some(GitBehaviorCache {
            head_oid,
            window,
            files_hash,
            report: report.clone(),
        });
        report
    }

    /// Reconcile the live `.ael/` draft against live AST imports and Git co-change.
    ///
    /// Works on any compiling `.ael/` draft, including empty workspaces (zero `.k` files) or
    /// partial ownership-only drafts. Never aborts on `bind/unowned-file` or `arch/forbidden-dep`.
    ///
    /// # Errors
    /// Returns [`EngineError::MissingCorpus`] when `.ael/` is absent, [`EngineError::Compile`]
    /// when `.ael/` fails to compile, or [`EngineError::InvalidInput`] on unknown `--component`
    /// or `--section`.
    pub fn reconcile(&mut self, opts: &ReconcileOptions) -> EngineResult<ReconcileReport> {
        if !self.ael_dir.is_dir() {
            return Err(EngineError::MissingCorpus);
        }
        let has_k_files = ael_dir_has_k_files(&self.ael_dir);
        let custom_ignore =
            ael_kcl::load_ignore_patterns(&self.ael_dir).map_err(EngineError::Compile)?;
        let custom_ignore_filter = IgnoreFilter::new(custom_ignore.clone());
        let ignore = effective_ignore_filter(&custom_ignore);
        let ignored_files = ael_ast::repo_source_files(&self.config.repo_root)
            .into_iter()
            .filter(|file| ignore.is_ignored(file))
            .count();

        if !has_k_files {
            let all_files = {
                let index = self.live.ensure_index(&self.config.repo_root, &ignore);
                collect_git_behavior_files(&self.config.repo_root, index, &custom_ignore_filter)
            };
            let git = self.cached_git_behavior(&all_files, opts.git_window);
            let index = self.live.ensure_index(&self.config.repo_root, &ignore);
            return ReconcileReport::build_empty(index, ignored_files, &git, opts);
        }

        let all_files = {
            let (ws, index, _) = self
                .live
                .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
            if let Some(summary) = ws.compile_error_summary() {
                return Err(EngineError::Compile(anyhow!(summary)));
            }
            collect_git_behavior_files(&self.config.repo_root, index, &custom_ignore_filter)
        };
        let git = self.cached_git_behavior(&all_files, opts.git_window);
        let (ws, index, effective_ignore) = self
            .live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        let bound = BoundWorkspace::new(&self.config.repo_root, &ws.graph, index)
            .with_path_ignore(effective_ignore);
        ReconcileReport::build(
            ws,
            &bound,
            index,
            &custom_ignore_filter,
            ignored_files,
            &git,
            opts,
        )
    }

    /// Build a bounded, neutral repository scan with grouping, paging, Git churn/co-change,
    /// manifest discovery, and opt-in `--symbols` / `--tests`.
    ///
    /// # Errors
    /// Returns an error if `.ael/kcl.mod` exists and cannot be parsed, or `--section` is invalid.
    pub fn scan_report(&mut self, opts: &ScanOptions) -> EngineResult<RepoScan> {
        let custom_ignore =
            ael_kcl::load_ignore_patterns(&self.ael_dir).map_err(EngineError::Compile)?;
        let custom_ignore_filter = IgnoreFilter::new(custom_ignore.clone());
        let ignore = effective_ignore_filter(&custom_ignore);
        let mut manifests = ManifestFacts::discover(&self.config.repo_root);
        let all_files = {
            let index = self.live.ensure_index(&self.config.repo_root, &ignore);
            collect_git_behavior_files(&self.config.repo_root, index, &custom_ignore_filter)
        };
        let git = self.cached_git_behavior(&all_files, opts.git_window);

        if self.ael_dir.is_dir()
            && ael_dir_has_k_files(&self.ael_dir)
            && let Ok((ws, index, _)) = self
                .live
                .ensure_loaded(&self.config.repo_root, &self.ael_dir)
            && ws.compile_error_summary().is_none()
        {
            manifests.add_nested_units(&self.config.repo_root, index);
            let bound = BoundWorkspace::new(&self.config.repo_root, &ws.graph, index);
            return RepoScan::build(index, &manifests, &git, Some(&bound), &custom_ignore, opts);
        }

        let index = self.live.ensure_index(&self.config.repo_root, &ignore);
        manifests.add_nested_units(&self.config.repo_root, index);
        RepoScan::build(index, &manifests, &git, None, &custom_ignore, opts)
    }

    /// Stream normalized relational rows (`--jsonl`) for ad-hoc agent slicing.
    ///
    /// # Errors
    /// Returns an error if `.ael/kcl.mod` exists and cannot be parsed.
    pub fn scan_jsonl(&mut self, opts: &ScanOptions) -> EngineResult<String> {
        let custom_ignore =
            ael_kcl::load_ignore_patterns(&self.ael_dir).map_err(EngineError::Compile)?;
        let custom_ignore_filter = IgnoreFilter::new(custom_ignore.clone());
        let ignore = effective_ignore_filter(&custom_ignore);
        let mut manifests = ManifestFacts::discover(&self.config.repo_root);
        let all_files = {
            let index = self.live.ensure_index(&self.config.repo_root, &ignore);
            collect_git_behavior_files(&self.config.repo_root, index, &custom_ignore_filter)
        };
        let git = self.cached_git_behavior(&all_files, opts.git_window);

        if self.ael_dir.is_dir()
            && ael_dir_has_k_files(&self.ael_dir)
            && let Ok((ws, index, _)) = self
                .live
                .ensure_loaded(&self.config.repo_root, &self.ael_dir)
            && ws.compile_error_summary().is_none()
        {
            manifests.add_nested_units(&self.config.repo_root, index);
            let bound = BoundWorkspace::new(&self.config.repo_root, &ws.graph, index);
            return Ok(render_scan_jsonl(
                index,
                &manifests,
                &git,
                Some(&bound),
                opts,
            ));
        }

        let index = self.live.ensure_index(&self.config.repo_root, &ignore);
        manifests.add_nested_units(&self.config.repo_root, index);
        Ok(render_scan_jsonl(index, &manifests, &git, None, opts))
    }

    /// Render paste-ready anchors for an existing repository file or small directory prefix.
    ///
    /// # Errors
    /// Returns an error if the path is outside the workspace, does not exist, or if the
    /// repository's ignore configuration cannot be read.
    pub fn scan_anchors(
        &mut self,
        path: &str,
        name: Option<&str>,
        include_internal: bool,
        git_window: usize,
    ) -> EngineResult<String> {
        let root = self.config.repo_root.clone();
        let norm = ael_ast::normalize_repo_path(path)
            .trim_end_matches('/')
            .to_owned();
        let disk_path = root.join(&norm);
        let is_dir = disk_path.is_dir();
        if !is_dir {
            SpecDir::new(&root)
                .resolve_local_file_with_canon(&root, &norm)
                .map_err(EngineError::InvalidInput)?;
        }

        let patterns =
            ael_kcl::load_ignore_patterns(&self.ael_dir).map_err(EngineError::Compile)?;
        let custom_ignore_filter = IgnoreFilter::new(patterns.clone());
        let ignore = effective_ignore_filter(&patterns);
        let all_files = {
            let index = self.live.ensure_index(&root, &ignore);
            collect_git_behavior_files(&root, index, &custom_ignore_filter)
        };
        let git = self.cached_git_behavior(&all_files, git_window);

        let has_valid_spec = self.ael_dir.is_dir()
            && ael_dir_has_k_files(&self.ael_dir)
            && self
                .live
                .ensure_loaded(&root, &self.ael_dir)
                .ok()
                .is_some_and(|(ws, _, _)| ws.compile_error_summary().is_none());

        let (index, bound_owners): (&SymbolIndex, BTreeMap<String, Vec<String>>) = if has_valid_spec
        {
            let (ws, index, _) = self.live.ensure_loaded(&root, &self.ael_dir)?;
            let bound = BoundWorkspace::new(&root, &ws.graph, index);
            let mut owners_map = BTreeMap::new();
            for f in index.files().chain(index.verification_files()) {
                let owners: Vec<String> = bound
                    .file_components(f)
                    .into_iter()
                    .map(ToString::to_string)
                    .collect();
                if !owners.is_empty() {
                    owners_map.insert(f.to_owned(), owners);
                }
            }
            (index, owners_map)
        } else {
            (self.live.ensure_index(&root, &ignore), BTreeMap::new())
        };

        let target_files: Vec<String> = if is_dir {
            let mut matched: Vec<String> = index
                .files()
                .filter(|f| {
                    *f == norm.as_str()
                        || f.strip_prefix(norm.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
                .map(str::to_owned)
                .collect();
            matched.sort();
            matched.truncate(20);
            matched
        } else {
            vec![norm.clone()]
        };

        let test_imports = test_to_prod_import_links(index);
        let mut prod_to_importing_tests: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (test_file, prods) in test_imports {
            for prod in prods {
                prod_to_importing_tests
                    .entry(prod)
                    .or_default()
                    .push(test_file.clone());
            }
        }

        let mut rendered = String::new();
        for (i, file) in target_files.iter().enumerate() {
            if is_dir {
                if i > 0 {
                    rendered.push('\n');
                }
                rendered.push_str(&format!("# {file}\n"));
            }
            let owners = bound_owners.get(file).map_or(&[][..], Vec::as_slice);
            let importing_tests = prod_to_importing_tests
                .get(file)
                .cloned()
                .unwrap_or_default();
            let sibling_tests = sibling_test_files(index, file);
            let mut cochanged_tests = Vec::new();
            if git.status.has_usable_history() {
                for pair in &git.cochanges {
                    if &pair.file_a == file
                        && !index.contains_file(&pair.file_b)
                        && is_cochanged_test_candidate(&pair.file_b, &custom_ignore_filter)
                    {
                        cochanged_tests.push(pair.file_b.clone());
                    } else if &pair.file_b == file
                        && !index.contains_file(&pair.file_a)
                        && is_cochanged_test_candidate(&pair.file_a, &custom_ignore_filter)
                    {
                        cochanged_tests.push(pair.file_a.clone());
                    }
                }
            }
            let links = crate::anchor_recipe::AnchorTestLinks {
                importing_tests,
                cochanged_tests,
                sibling_tests,
            };
            rendered.push_str(&crate::anchor_recipe::render_scan(
                index,
                file,
                name,
                include_internal,
                owners,
                &links,
            ));
        }
        Ok(rendered)
    }

    /// Recompute and atomically write `.ael/ael.lock` for all currently bound `code` symbol
    /// signatures, verifiers, and `@ael-label` anchors.
    ///
    /// The new lock is a `.ael/` change, so the next check against a base that contains `.ael/`
    /// needs it accepted.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile, or atomic lockfile I/O fails.
    pub fn lock(&mut self) -> EngineResult<LockReport> {
        let (ws, index, _) = self
            .live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        if let Some(msg) = ws.compile_error_summary() {
            return Err(EngineError::Compile(anyhow!(
                "refusing to update `.ael/ael.lock` with incomplete spec:\n{msg}"
            )));
        }
        let bound = BoundWorkspace::new(&self.config.repo_root, &ws.graph, index);
        // Narrow preflight: verify candidate workspace soundness (`bind/broken-anchor` and
        // `bind/missing-verifier`) without reading the prior lockfile so corrupt lockfiles recover
        // cleanly.
        let anchor_errors: Vec<String> = bound
            .verify_anchors()
            .into_iter()
            .filter(|d| {
                d.severity == Severity::Error
                    && matches!(d.rule, Rule::BindBrokenAnchor | Rule::BindMissingVerifier)
            })
            .map(|d| format!("  - {}: {}", d.rule, d.message))
            .collect();
        if !anchor_errors.is_empty() {
            let shown: Vec<&str> = anchor_errors.iter().take(5).map(String::as_str).collect();
            let extra = anchor_errors
                .len()
                .checked_sub(5)
                .filter(|&n| n > 0)
                .map(|n| format!("\n  - ... and {n} more anchor/verifier error(s)"))
                .unwrap_or_default();
            return Err(EngineError::Compile(anyhow!(
                "refusing to update `.ael/ael.lock` with unresolved anchors or verifiers:\n{}{extra}",
                shown.join("\n")
            )));
        }
        let spec_dir = SpecDir::new(&self.config.repo_root);
        let prior_lock = spec_dir.read_lock().ok().flatten();
        let lock = bound.compute_lock();
        let delta = compute_lock_delta(prior_lock.as_ref(), &lock);
        spec_dir.write_lock(&lock).map_err(EngineError::Io)?;
        Ok(LockReport {
            path: drift::LOCK_REL_PATH.to_string(),
            entities: lock.entities.len(),
            signatures: lock.total_signatures(),
            verifiers: lock.total_verifiers(),
            labels: lock.total_labels(),
            delta: Some(delta),
        })
    }

    /// True when `.ael/ael.lock` exists and equals what `ael lock` would write now.
    ///
    /// # Errors
    /// Returns an error if `.ael/` is missing or fails to compile, or if `.ael/ael.lock` cannot
    /// be read or parsed.
    pub fn lock_is_current(&mut self) -> EngineResult<bool> {
        let (ws, index, _) = self
            .live
            .ensure_loaded(&self.config.repo_root, &self.ael_dir)?;
        if let Some(msg) = ws.compile_error_summary() {
            return Err(EngineError::Compile(anyhow!(
                "cannot compare `.ael/ael.lock` with an incomplete spec:\n{msg}"
            )));
        }
        let Some(lock) = SpecDir::new(&self.config.repo_root)
            .read_lock()
            .map_err(EngineError::Io)?
        else {
            return Ok(false);
        };
        let bound = BoundWorkspace::new(&self.config.repo_root, &ws.graph, index);
        Ok(bound.compute_lock() == lock)
    }

    /// Return compact Git branch, HEAD OID, and dirty state for this workspace.
    #[must_use]
    pub fn git_state(&self) -> crate::git::GitState {
        GitRepo::new(&self.config.repo_root).status_summary()
    }

    /// Local branches, tags, and recent HEAD commits for revision pickers (see
    /// [`GitRepo::revisions`]).
    #[must_use]
    pub fn git_revisions(&self, ref_limit: usize, commit_limit: usize) -> crate::git::GitRevisions {
        GitRepo::new(&self.config.repo_root).revisions(ref_limit, commit_limit)
    }

    /// Resolve and confine `file` to a regular, non-hidden file inside this workspace root
    /// (allowing `.ael/`).
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidInput`] for empty/NUL paths, escapes (including symlinks),
    /// hidden paths outside `.ael/`, or non-regular files; [`EngineError::FileNotFound`] if missing.
    pub fn confine_workspace_file(&self, file: &str) -> EngineResult<ael_ast::RepoPath> {
        if file.is_empty() || file.contains('\0') {
            return Err(EngineError::InvalidInput("file required".to_string()));
        }
        let candidate = self.config.repo_root.join(file);
        if std::fs::symlink_metadata(&candidate).is_err() {
            return Err(EngineError::FileNotFound(file.to_string()));
        }
        let real = candidate
            .canonicalize()
            .map_err(|_| EngineError::FileNotFound(file.to_string()))?;
        let rel_path = real
            .strip_prefix(&self.config.repo_root)
            .map_err(|_| EngineError::InvalidInput("file escapes the workspace".to_string()))?;
        if rel_path.as_os_str().is_empty() {
            return Err(EngineError::InvalidInput(
                "file escapes the workspace".to_string(),
            ));
        }
        for comp in rel_path.components() {
            if let std::path::Component::Normal(part) = comp {
                let s = part.to_string_lossy();
                if s.starts_with('.') && s != ".ael" {
                    return Err(EngineError::InvalidInput(
                        "file is under a hidden path".to_string(),
                    ));
                }
            }
        }
        let meta = std::fs::metadata(&real)
            .map_err(|err| EngineError::Io(anyhow!("reading metadata for `{file}`: {err}")))?;
        if !meta.is_file() {
            return Err(EngineError::InvalidInput(
                "file is not a regular file".to_string(),
            ));
        }
        Ok(ael_ast::RepoPath::new(&rel_path.to_string_lossy()))
    }

    /// Read a confined, bounded 1-based inclusive line slice (`max 400 lines`, `max 2 MiB` file)
    /// from a regular, non-hidden workspace file (allowing `.ael/`).
    ///
    /// # Errors
    /// Returns [`EngineError::InvalidInput`] for invalid paths, escapes, hidden paths, non-regular
    /// files, oversized files, or invalid line ranges; [`EngineError::FileNotFound`] if missing.
    pub fn read_source_slice(
        &self,
        file: &str,
        start: usize,
        end: usize,
    ) -> EngineResult<SourceSlice> {
        const MAX_SOURCE_LINES: usize = 400;
        const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024;

        let rel = self.confine_workspace_file(file)?;
        if start == 0 || end == 0 {
            return Err(EngineError::InvalidInput(
                "start and end must be 1-based line numbers".to_string(),
            ));
        }
        if end < start {
            return Err(EngineError::InvalidInput("end precedes start".to_string()));
        }

        let real = self.config.repo_root.join(rel.as_str());
        let meta = std::fs::metadata(&real)
            .map_err(|err| EngineError::Io(anyhow!("reading metadata for `{file}`: {err}")))?;
        if meta.len() > MAX_SOURCE_BYTES {
            return Err(EngineError::InvalidInput(format!(
                "file exceeds maximum source slice size ({MAX_SOURCE_BYTES} bytes)"
            )));
        }

        let bytes = std::fs::read(&real)
            .map_err(|err| EngineError::Io(anyhow!("reading `{file}`: {err}")))?;
        let text = String::from_utf8_lossy(&bytes);
        let all: Vec<&str> = text.split('\n').collect();
        let total = all.len();
        let last = end
            .min(start.saturating_add(MAX_SOURCE_LINES - 1))
            .min(total);
        let lines = if start > total {
            Vec::new()
        } else {
            all[start - 1..last]
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        };
        Ok(SourceSlice {
            file: rel.as_str().to_string(),
            start,
            end: last,
            total,
            lines,
        })
    }
}

fn revision_lookup_error(err: anyhow::Error) -> EngineError {
    if gix::error::classify(err.as_ref())
        .any(|cause| cause.error().is::<gix::revision::spec::parse::Error>())
    {
        EngineError::InvalidInput(format!("{err:#}"))
    } else {
        EngineError::Git(err)
    }
}

fn snapshot_check_base(root: &Path, pinned: &GitRev) -> anyhow::Result<(TempDir, String)> {
    let git = GitRepo::new(root);
    let repo = git.open_repo()?;
    let tree = resolve_commit_tree(&repo, pinned.as_str())?;
    let snapshot = TempDir::new().context("creating trusted-base check directory")?;
    let worktree = snapshot.path().canonicalize()?;
    let checkout = gix::init(&worktree)?;
    let git_dir = checkout.git_dir();
    // Keep HEAD and the worktree private while allowing change declarations to resolve
    // the original repository's other refs. Evaluation only reads Git metadata.
    #[cfg(unix)]
    let common_dir = repo.common_dir().as_os_str().as_bytes();
    #[cfg(windows)]
    let common_dir = repo
        .common_dir()
        .to_str()
        .context("Git common directory is not UTF-8")?
        .as_bytes();
    fs::write(git_dir.join("commondir"), common_dir)?;
    fs::write(git_dir.join("HEAD"), format!("{pinned}\n"))?;
    let mut index = repo.index_from_tree(&tree.id)?;
    index.set_path(git_dir.join("index"));
    index.write(Default::default(), Default::default())?;

    #[cfg(unix)]
    let mut links = Vec::new();
    for entry in tree.traverse().breadthfirst.files()? {
        let kind = entry.mode.kind();
        if !matches!(
            kind,
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link
        ) {
            continue;
        }
        let path = entry.filepath.as_slice();
        ensure!(
            path.split(|byte| *byte == b'/').all(|part| {
                !part.is_empty()
                    && part != b"."
                    && part != b".."
                    && !part.eq_ignore_ascii_case(b".git")
            }),
            "unsafe path in trusted-base Git tree: {}",
            entry.filepath
        );
        #[cfg(unix)]
        let dest = worktree.join(OsStr::from_bytes(path));
        #[cfg(windows)]
        let dest = {
            let path = std::str::from_utf8(path).context("trusted-base Git path is not UTF-8")?;
            for part in path.split('/') {
                crate::spec_fs::validate_windows_component(part)?;
            }
            if kind == EntryKind::Link {
                // A native checkout can run without the privilege to create symbolic links.
                // Omit source links and reject spec links before evaluating the snapshot.
                ensure!(
                    !path.split('/').any(|part| part.eq_ignore_ascii_case(".ael")),
                    "symlink `{path}` is not allowed inside `.ael/`"
                );
                continue;
            }
            worktree.join(path.replace('/', "\\"))
        };
        fs::create_dir_all(dest.parent().expect("Git tree entry has a parent"))?;
        let blob = repo.find_blob(entry.oid)?;
        #[cfg(unix)]
        if kind == EntryKind::Link {
            links.push((dest, blob.detach().data));
        } else {
            fs::write(&dest, &blob.data)?;
            if kind == EntryKind::BlobExecutable {
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
            }
        }
        #[cfg(windows)]
        fs::File::create_new(&dest)?.write_all(&blob.data)?;
    }

    #[cfg(unix)]
    for (link, target) in &links {
        symlink(OsStr::from_bytes(target), link)?;
    }
    #[cfg(unix)]
    for (link, _) in links {
        // Keep external or dangling tracked links observable without exposing their targets.
        if !link
            .canonicalize()
            .is_ok_and(|target| target.starts_with(&worktree) && !target.starts_with(git_dir))
        {
            fs::remove_file(&link)?;
            symlink(git_dir.join("unavailable-snapshot-target"), link)?;
        }
    }
    Ok((snapshot, git.repo_prefix(&repo).unwrap_or_default()))
}

fn compute_lock_delta(prior: Option<&Lockfile>, next: &Lockfile) -> LockDelta {
    let mut delta = LockDelta::default();
    let mut all_entities: BTreeSet<&EntityKey> = BTreeSet::new();
    if let Some(p) = prior {
        all_entities.extend(p.entities.keys());
    }
    all_entities.extend(next.entities.keys());

    for entity in all_entities {
        let old = prior.and_then(|p| p.entities.get(entity));
        let new = next.entities.get(entity);

        record_lock_map_changes(
            "signature",
            entity,
            old.map(|e| &e.signatures),
            new.map(|e| &e.signatures),
            &mut delta,
        );
        record_lock_map_changes(
            "verifier",
            entity,
            old.map(|e| &e.verifier_symbols),
            new.map(|e| &e.verifier_symbols),
            &mut delta,
        );
        record_lock_map_changes(
            "verifier file",
            entity,
            old.map(|e| &e.verifier_files),
            new.map(|e| &e.verifier_files),
            &mut delta,
        );
        record_lock_map_changes(
            "label",
            entity,
            old.map(|e| &e.labels),
            new.map(|e| &e.labels),
            &mut delta,
        );
    }

    delta
}

fn record_lock_map_changes<V: PartialEq>(
    kind: &str,
    entity: &EntityKey,
    old: Option<&BTreeMap<String, V>>,
    new: Option<&BTreeMap<String, V>>,
    delta: &mut LockDelta,
) {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    if let Some(m) = old {
        keys.extend(m.keys());
    }
    if let Some(m) = new {
        keys.extend(m.keys());
    }
    for k in keys {
        match (old.and_then(|m| m.get(k)), new.and_then(|m| m.get(k))) {
            (None, Some(_)) => {
                delta
                    .items
                    .push(format!("{kind} `{k}` on `{entity}` (added)"));
            }
            (Some(_), None) => {
                delta
                    .items
                    .push(format!("{kind} `{k}` on `{entity}` (removed)"));
            }
            (Some(a), Some(b)) if a != b => {
                delta
                    .items
                    .push(format!("{kind} `{k}` on `{entity}` (updated)"));
            }
            _ => {}
        }
    }
}

fn ael_dir_has_k_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_file() && path.extension().is_some_and(|ext| ext == "k") {
            return true;
        }
        if kind.is_dir()
            && !matches!(entry.file_name().to_str(), Some(".gen" | ".git"))
            && ael_dir_has_k_files(&path)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::process::Command;

    use tempfile::TempDir;

    use super::{Engine, EngineConfig};

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn cached_git_behavior_invalidates_when_file_paths_change_with_same_count() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        git(root, &["init", "-b", "main"]);
        fs::create_dir_all(root.join("src")).expect("src");
        for i in 0..6 {
            fs::write(
                root.join("src/a.rs"),
                format!("pub fn a() -> i32 {{ {i} }}\n"),
            )
            .expect("a");
            fs::write(
                root.join("src/b.rs"),
                format!("pub fn b() -> i32 {{ {i} }}\n"),
            )
            .expect("b");
            git(root, &["add", "."]);
            git(root, &["commit", "-m", &format!("c{i}")]);
        }

        let mut engine = Engine::new(EngineConfig::new(root.to_path_buf())).expect("engine");
        let set1: BTreeSet<String> = ["src/a.rs".to_string(), "src/b.rs".to_string()].into();
        let r1 = engine.cached_git_behavior(&set1, 300);
        assert!(r1.status.git_available);
        assert_eq!(r1.file_commits.get("src/a.rs").copied(), Some(6));
        assert_eq!(r1.file_commits.get("src/b.rs").copied(), Some(6));

        // Same HEAD OID and same file_count (2), but different file paths.
        let set2: BTreeSet<String> = ["src/a.rs".to_string(), "src/c.rs".to_string()].into();
        let r2 = engine.cached_git_behavior(&set2, 300);
        assert!(r2.status.git_available);
        assert_eq!(r2.file_commits.get("src/a.rs").copied(), Some(6));
        assert!(
            !r2.file_commits.contains_key("src/b.rs"),
            "cache must invalidate when indexed file paths change even if count is unchanged"
        );
    }
}
