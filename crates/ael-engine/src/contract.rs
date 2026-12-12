//! File-local edit obligations projected from the live workspace bindings.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ael_ast::{
    IgnoreFilter, LanguageId, SymbolSpan, dir_of, extract_symbols, glob_matches, glob_specificity,
    normalize_rel_path, normalize_repo_path, supported_source,
};
pub use ael_model::views::{
    AlsoInScopeDto, AnchoredSymbolDto, BoundVerifierDto, ContractNoteCode, ContractNoteDto,
    DecisionRefDto, EffectForbidDto, FileKind, ForbidRuleDto, ItemError, ItemErrorCode, LockState,
    OperationContractDto, OwnerRef, ScopeLevel, ScopedRuleDto,
};
use ael_model::{EdgeRel, EntityKey, EntityKind, ForbiddenOrigin, Graph, Lockfile, VerifierRef};
use askama::Template;
use fs_err as fs;
use itertools::Itertools as _;
use serde::{Deserialize, Serialize};

use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::drift::effective_ignore_filter;
use crate::git::GitRepo;
use crate::map::CorpusStatus;

/// Edit contracts and per-file errors in request order.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct EditContractBatch {
    pub corpus_status: CorpusStatus,
    pub items: Vec<EditContractItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EditContractItem {
    Ok {
        file: String,
        contract: Box<EditContract>,
    },
    Error {
        file: String,
        error: ItemError,
    },
}

/// Local obligations for a repository file or directory.
///
/// Wraps [`ael_model::views::EditContract`] transparently on the wire while adding workspace
/// projection and Askama Markdown rendering.
#[derive(
    Debug,
    Clone,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
    derive_more::Deref,
    derive_more::DerefMut,
)]
pub struct EditContract {
    #[serde(flatten)]
    #[deref]
    #[deref_mut]
    pub inner: ael_model::views::EditContract,
}

// Language extractors can tag test symbols in files that still enter the production index.
fn file_kind_for_path(file: &str, excluded_from_production: bool) -> FileKind {
    let path = Path::new(file);
    if LanguageId::from_path(path).is_none() {
        FileKind::Other
    } else if excluded_from_production
        && (ael_ast::query::path_is_test_or_bench(path)
            || path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem.ends_with(".test") || stem.ends_with(".spec")))
    {
        FileKind::Test
    } else {
        FileKind::Source
    }
}

/// Join rendered batch items with `---` rules, ending in one newline.
pub(crate) fn join_items(items: impl Iterator<Item = String>) -> String {
    let mut body = items
        .map(|mut markdown| {
            markdown.truncate(markdown.trim_end_matches('\n').len());
            markdown
        })
        .join("\n\n---\n\n");
    body.push('\n');
    body
}

impl EditContract {
    /// Every entity a section of this contract already names.
    fn listed_entities(&self) -> BTreeSet<&str> {
        let mut listed: BTreeSet<&str> = BTreeSet::new();
        listed.extend(self.owners.iter().map(|owner| owner.entity.as_str()));
        listed.extend(
            self.anchors
                .iter()
                .flat_map(|anchor| &anchor.entities)
                .map(String::as_str),
        );
        listed.extend(self.invariants.iter().map(|rule| rule.entity.as_str()));
        listed.extend(self.constraints.iter().map(|rule| rule.entity.as_str()));
        listed.extend(
            self.decisions
                .iter()
                .map(|decision| decision.entity.as_str()),
        );
        listed.extend(
            self.forbidden_effects
                .iter()
                .map(|rule| rule.entity.as_str()),
        );
        listed.extend(
            self.verifiers
                .iter()
                .chain(&self.component_verifiers)
                .map(|verifier| verifier.entity.as_str()),
        );
        listed
    }

    /// Resolve local editing obligations, including glob ownership for directories and future files.
    ///
    /// # Errors
    /// The path must identify a file or directory location within the workspace.
    pub fn for_path(
        bound: &BoundWorkspace<'_>,
        lock: Option<&Lockfile>,
        path: &str,
    ) -> Result<Self, ItemError> {
        let workspace = ContractWorkspace::new(bound, lock)?;
        let (file, state) = workspace.resolve_path(path)?;
        Ok(workspace.project(&file, state))
    }

    #[must_use]
    pub fn render_markdown(&self, file: &str) -> String {
        let owners = self
            .owners
            .iter()
            .filter(|owner| owner.primary)
            .map(|owner| {
                let location = if owner.glob.is_empty() {
                    "anchor binding".to_owned()
                } else {
                    format!("`{}`", owner.glob)
                };
                let mut description = format!("owner `{}` ({location})", owner.entity);
                if let Some(parent) = &owner.parent {
                    description.push_str(&format!(", child of `{parent}`"));
                }
                description
            })
            .join(" | ");
        let history = self
            .anchors
            .iter()
            .find(|anchor| anchor.operation.is_some())
            .and_then(|anchor| {
                anchor
                    .entities
                    .iter()
                    .find(|key| key.starts_with("operation."))
            })
            .or_else(|| {
                self.owners
                    .iter()
                    .find(|owner| owner.primary)
                    .map(|owner| &owner.entity)
            })
            .or_else(|| {
                self.anchors
                    .first()
                    .and_then(|anchor| anchor.entities.first())
            });
        ContractTemplate {
            file,
            contract: self,
            owners: if owners.is_empty() {
                "unowned"
            } else {
                &owners
            },
            history: history.map(String::as_str),
            also_in_scope: self.also_in_scope.groups(),
            has_operations: self.anchors.iter().any(|anchor| anchor.operation.is_some()),
        }
        .render()
        .expect("rendering edit contract to String is infallible")
    }
}

impl EditContractBatch {
    /// Resolve distinct paths in first-seen order, keeping errors alongside successful items.
    #[must_use]
    pub fn for_paths(
        bound: &BoundWorkspace<'_>,
        lock: Option<&Lockfile>,
        paths: &[String],
    ) -> Self {
        Self::for_paths_with_status(bound, lock, paths, CorpusStatus::Complete)
    }

    /// Resolve distinct paths in first-seen order with the caller's spec compilation status.
    #[must_use]
    pub fn for_paths_with_status(
        bound: &BoundWorkspace<'_>,
        lock: Option<&Lockfile>,
        paths: &[String],
        corpus_status: CorpusStatus,
    ) -> Self {
        let workspace = ContractWorkspace::new(bound, lock);
        let mut seen = BTreeSet::new();
        let items = paths
            .iter()
            .filter_map(|path| {
                let resolved = workspace
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|workspace| workspace.resolve_path(path));
                match resolved {
                    Ok((file, state)) => {
                        if !seen.insert(file.clone()) {
                            return None;
                        }
                        let workspace = workspace.as_ref().expect("path resolved in workspace");
                        Some(EditContractItem::Ok {
                            contract: Box::new(workspace.project(&file, state)),
                            file,
                        })
                    }
                    Err(error) => seen.insert(path.clone()).then(|| EditContractItem::Error {
                        file: path.clone(),
                        error,
                    }),
                }
            })
            .collect();
        Self {
            corpus_status,
            items,
        }
    }

    #[must_use]
    pub fn render_markdown(&self) -> String {
        let body = join_items(self.items.iter().map(|item| match item {
            EditContractItem::Ok { file, contract } => contract.render_markdown(file),
            EditContractItem::Error { file, error } => {
                format!("# Edit contract: {file}\n\n> {}", error.message)
            }
        }));
        if self.corpus_status == CorpusStatus::Partial {
            format!(
                "> Warning: partial spec compilation; rules from unhealthy directories may be missing.\n\n{body}"
            )
        } else {
            body
        }
    }
}

#[derive(Template)]
#[template(path = "contract.md", escape = "none")]
struct ContractTemplate<'a> {
    file: &'a str,
    contract: &'a EditContract,
    owners: &'a str,
    history: Option<&'a str>,
    also_in_scope: [(&'static str, &'a [String]); 4],
    has_operations: bool,
}

struct ContractWorkspace<'b, 'a> {
    bound: &'b BoundWorkspace<'a>,
    lock: Option<&'b Lockfile>,
    root: Option<PathBuf>,
    ignore: IgnoreFilter,
    forbidden: BTreeMap<EntityKey, BTreeMap<EntityKey, ForbiddenOrigin>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathState {
    File,
    Directory,
    Prospective,
}

impl<'b, 'a> ContractWorkspace<'b, 'a> {
    fn new(bound: &'b BoundWorkspace<'a>, lock: Option<&'b Lockfile>) -> Result<Self, ItemError> {
        let root = bound
            .repo_root()
            .map(Path::canonicalize)
            .transpose()
            .map_err(ItemError::workspace)?;
        let custom = root
            .as_ref()
            .map(|root| ael_kcl::load_ignore_patterns(&root.join(".ael")))
            .transpose()
            .map_err(ItemError::workspace)?
            .unwrap_or_default();
        Ok(Self {
            bound,
            lock,
            root,
            ignore: effective_ignore_filter(&custom),
            forbidden: bound.graph().forbidden_component_origins(),
        })
    }

    fn resolve_path(&self, input: &str) -> Result<(String, PathState), ItemError> {
        let outside = || {
            ItemError::new(
                ItemErrorCode::OutsideRepo,
                "Path escapes the repository root.",
            )
        };
        let invalid = || {
            ItemError::new(
                ItemErrorCode::InvalidPath,
                "Expected a repository file or directory path.",
            )
        };
        if input.trim().is_empty() || input.contains('\0') {
            return Err(invalid());
        }
        #[cfg(unix)]
        let normalized = input.replace('\\', "/");
        #[cfg(unix)]
        let input = normalized.as_str();
        let path = Path::new(input);
        #[cfg(windows)]
        if matches!(path.components().next(), Some(std::path::Component::Prefix(prefix)) if prefix.kind().is_verbatim())
            && path.components().any(|part| part == std::path::Component::ParentDir)
        {
            // Verbatim paths leave parent segments intact, even while resolving an existing ancestor.
            return Err(outside());
        }
        #[cfg(windows)]
        if path.components().any(|component| match component {
            std::path::Component::Normal(part) => part
                .to_str()
                .is_none_or(|name| crate::spec_fs::validate_windows_component(name).is_err()),
            std::path::Component::Prefix(_) | std::path::Component::RootDir => !path.is_absolute(),
            _ => false,
        }) {
            return Err(invalid());
        }
        #[cfg(unix)]
        let relative = if path.is_absolute() {
            let root = self.root.as_deref().ok_or_else(outside)?;
            path.strip_prefix(root)
                .or_else(|_| path.strip_prefix(self.bound.repo_root().expect("backing root")))
                .map_err(|_| outside())?
                .to_str()
                .ok_or_else(invalid)?
        } else {
            input
        };
        #[cfg(windows)]
        let relative = input;
        let file = if cfg!(windows) && path.is_absolute() {
            if self.root.is_none() {
                return Err(outside());
            }
            String::new()
        } else {
            normalize_rel_path(".", &normalize_repo_path(relative)).ok_or_else(outside)?
        };
        let Some(root) = &self.root else {
            if file.is_empty() {
                return Err(invalid());
            }
            let exists = self.bound.index().contains_file(&file)
                || self
                    .bound
                    .index()
                    .verification_spans()
                    .iter()
                    .any(|span| span.file == file);
            let state = if exists {
                PathState::File
            } else {
                PathState::Prospective
            };
            return Ok((file, state));
        };

        // Resolve the closest existing ancestor so prospective paths cannot escape via symlinks.
        let candidate = if cfg!(windows) && path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(file)
        };
        let mut prefix = candidate.as_path();
        loop {
            match prefix.canonicalize() {
                Ok(resolved) => {
                    let rel = resolved.strip_prefix(root).map_err(|_| outside())?;
                    let metadata = fs::metadata(&resolved).map_err(ItemError::workspace)?;
                    let (path, state) = match (prefix == candidate, metadata.file_type()) {
                        (true, kind) if kind.is_dir() => (rel.to_path_buf(), PathState::Directory),
                        (true, kind) if kind.is_file() => (rel.to_path_buf(), PathState::File),
                        (false, kind) if kind.is_dir() => (
                            rel.join(candidate.strip_prefix(prefix).expect("ancestor prefix")),
                            PathState::Prospective,
                        ),
                        _ => return Err(invalid()),
                    };
                    let relative = normalize_repo_path(path.to_str().ok_or_else(invalid)?);
                    #[cfg(windows)]
                    let file = normalize_rel_path(".", &relative).ok_or_else(outside)?;
                    #[cfg(unix)]
                    let file = relative.into_owned();
                    return Ok((if file.is_empty() { ".".into() } else { file }, state));
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    match prefix.symlink_metadata() {
                        Ok(_) => return Err(invalid()),
                        Err(error) if error.kind() == ErrorKind::NotFound => {}
                        Err(error) => return Err(ItemError::workspace(error)),
                    }
                    if prefix == root {
                        return Err(ItemError::workspace(error));
                    }
                    prefix = prefix.parent().ok_or_else(outside)?;
                }
                Err(error) if error.kind() == ErrorKind::NotADirectory => return Err(invalid()),
                Err(error) => return Err(ItemError::workspace(error)),
            }
        }
    }

    fn project(&self, file: &str, state: PathState) -> EditContract {
        let bound = self.bound;
        let graph = bound.graph();
        let owner_globs = if state == PathState::Directory {
            self.directory_owner_globs(file)
        } else {
            bound
                .file_components(file)
                .into_iter()
                .map(|key| (key, self.matching_glob(key, file)))
                .collect()
        };
        let file_owners: BTreeSet<_> = owner_globs.keys().copied().collect();
        let ancestors: BTreeSet<_> = file_owners
            .iter()
            .flat_map(|key| graph.component_ancestors(key).into_iter().skip(1))
            .collect();
        let primary: BTreeSet<_> = file_owners
            .iter()
            .copied()
            .filter(|key| !ancestors.contains(*key))
            .collect();
        let indexed = bound.index().contains_file(file);
        let excluded_from_production = self.ignore.is_ignored(file);
        let kind = match state {
            PathState::Directory => FileKind::Directory,
            PathState::File if indexed => FileKind::Source,
            _ => file_kind_for_path(file, excluded_from_production),
        };
        let supported = supported_source(file);
        let ignored = state != PathState::Directory
            && !indexed
            && (excluded_from_production
                || (kind != FileKind::Other && !supported)
                || (kind == FileKind::Source
                    && supported
                    && self.git_excludes(file).unwrap_or_default()));
        let boundaries_enforced = !file_owners.is_empty()
            && match state {
                PathState::File => indexed,
                PathState::Directory => true,
                PathState::Prospective => kind == FileKind::Source && supported && !ignored,
            };
        let owners: BTreeMap<_, _> = owner_globs
            .into_iter()
            .map(|(key, glob)| {
                (
                    key,
                    OwnerRef {
                        entity: key.to_string(),
                        purpose: glob
                            .and_then(|pattern| graph.owned_glob_purpose(key, pattern))
                            .map(str::to_owned),
                        glob: glob.unwrap_or_default().to_owned(),
                        primary: primary.contains(key),
                        parent: graph.entities[key]
                            .as_component()
                            .expect("component owner")
                            .parent
                            .as_ref()
                            .map(|parent| parent.key().to_string()),
                        extra: graph.entities[key].extra.clone(),
                    },
                )
            })
            .collect();
        let uses = primary
            .iter()
            .flat_map(|key| {
                &graph.entities[*key]
                    .as_component()
                    .expect("component owner")
                    .uses
            })
            .map(|dep| dep.key().to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let (anchors, local_entities) = self.anchors(file);
        let scopes = scoped_rules(graph, &local_entities, &primary, &ancestors);
        let direct_invariants = scopes.iter().filter_map(|(&key, &(scope, _))| {
            (key.kind == EntityKind::Invariant && scope == ScopeLevel::Symbol).then_some(key)
        });
        let (invariants, constraints) = scopes
            .iter()
            .map(|(&key, &(scope, via))| {
                let entity = &graph.entities[key];
                let category = match &entity.body {
                    ael_model::EntityBody::Invariant(inv) => inv.category.to_string(),
                    ael_model::EntityBody::Constraint(constraint) => {
                        constraint.category.to_string()
                    }
                    _ => unreachable!("scoped rule must be an invariant or constraint"),
                };
                (
                    key.kind,
                    ScopedRuleDto {
                        entity: key.to_string(),
                        title: entity.title.clone(),
                        category,
                        statement: entity.statement.clone(),
                        scope,
                        via: via.to_string(),
                    },
                )
            })
            .partition::<Vec<_>, _>(|(kind, _)| *kind == EntityKind::Invariant);
        let operations = local_entities
            .iter()
            .copied()
            .filter(|key| key.kind == EntityKind::Operation);
        let mut verifiers = if kind == FileKind::Test {
            Vec::new()
        } else {
            bound_verifiers(bound, operations.chain(direct_invariants), None)
        };
        // A test file, or a non-code file such as a proof, can itself be a bound verifier.
        if matches!(kind, FileKind::Test | FileKind::Other) {
            let entities = bound.entities_for_verifier_path(file, bound.index());
            for verifier in bound_verifiers(
                bound,
                entities.into_iter().map(|entity| &entity.key),
                Some(file),
            ) {
                let seen = verifiers.iter().any(|known| {
                    (&known.entity, &known.target, &known.file, known.line)
                        == (
                            &verifier.entity,
                            &verifier.target,
                            &verifier.file,
                            verifier.line,
                        )
                });
                if !seen {
                    verifiers.push(verifier);
                }
            }
        }
        let component_verifiers = if verifiers.is_empty() {
            let component_rules = scopes
                .iter()
                .filter(|(_, (scope, _))| *scope == ScopeLevel::Component)
                .map(|(&key, _)| key);
            bound_verifiers(bound, primary.iter().copied().chain(component_rules), None)
        } else {
            Vec::new()
        };
        let tests = if state == PathState::Directory {
            Vec::new()
        } else {
            self.colocated_tests(file)
        };
        let under_test = if kind == FileKind::Test && state == PathState::File {
            self.under_test(file)
        } else {
            Vec::new()
        };

        let mut contract = EditContract {
            inner: ael_model::views::EditContract {
                kind,
                exists: state != PathState::Prospective,
                notes: contract_notes(graph, &owners, kind, ignored),
                owners: owners.into_values().collect(),
                boundaries_enforced,
                forbids: if boundaries_enforced {
                    self.forbids(&file_owners)
                } else {
                    Vec::new()
                },
                forbidden_effects: forbidden_effects(graph, &local_entities),
                uses,
                anchors,
                decisions: relevant_decisions(
                    graph,
                    &primary,
                    scopes
                        .keys()
                        .copied()
                        .filter(|key| key.kind == EntityKind::Invariant),
                ),
                invariants: invariants.into_iter().map(|(_, rule)| rule).collect(),
                constraints: constraints.into_iter().map(|(_, rule)| rule).collect(),
                verifiers,
                component_verifiers,
                tests,
                under_test,
                also_in_scope: AlsoInScopeDto::default(),
            },
        };
        contract.also_in_scope = also_in_scope(
            graph,
            &primary,
            &ancestors,
            &local_entities,
            &contract.listed_entities(),
        );
        contract
    }

    fn git_excludes(&self, file: &str) -> Option<bool> {
        let git = GitRepo::new(self.root.as_deref()?);
        let repo = git.open_repo().ok()?;
        repo.workdir()?;
        let path = git.repo_prefix(&repo).map_or_else(
            || std::borrow::Cow::Borrowed(file),
            |prefix| std::borrow::Cow::Owned(format!("{prefix}/{file}")),
        );
        let index = repo.index_or_empty().ok()?;
        // A missing tracked file will still be discovered when recreated under an ignore rule.
        if index.entry_by_path(path.as_bytes().into()).is_some() {
            return Some(false);
        }
        let mut excludes = repo.excludes(&index, None, Default::default()).ok()?;
        let entry = excludes
            .at_path(path.as_ref(), Some(gix::index::entry::Mode::FILE))
            .ok()?;
        Some(entry.is_excluded())
    }

    fn matching_glob(&self, owner: &EntityKey, file: &str) -> Option<&'a str> {
        self.bound
            .graph()
            .owned_globs(owner)
            .iter()
            .filter(|glob| glob_matches(glob, file))
            .max_by_key(|glob| glob_specificity(glob))
            .map(String::as_str)
    }

    fn directory_owner_globs(&self, directory: &str) -> BTreeMap<&'a EntityKey, Option<&'a str>> {
        let prefix = if directory == "." {
            String::new()
        } else {
            format!("{directory}/")
        };
        let mut paths: BTreeSet<_> = self
            .bound
            .index()
            .files()
            .filter(|file| file.starts_with(&prefix))
            .map(str::to_owned)
            .collect();
        if let Some(root) = &self.root {
            paths.extend(
                walkdir::WalkDir::new(root.join(directory))
                    .into_iter()
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_type().is_file())
                    .filter_map(|entry| {
                        entry
                            .path()
                            .strip_prefix(root)
                            .expect("path below root")
                            .to_str()
                            .map(str::to_owned)
                    }),
            );
        }

        let mut owners = BTreeMap::new();
        for path in paths {
            for owner in self.bound.file_components(&path) {
                let found = self.matching_glob(owner, &path);
                let best = owners.entry(owner).or_insert(None);
                if found.map(glob_specificity) > best.map(glob_specificity) {
                    *best = found;
                }
            }
        }
        if owners.is_empty() {
            let probe = format!("{prefix}__probe__");
            owners.extend(
                self.bound
                    .owners_for_any_path(&probe)
                    .into_iter()
                    .map(|owner| (owner, self.matching_glob(owner, &probe))),
            );
        }
        owners
    }

    fn forbids(&self, owners: &BTreeSet<&EntityKey>) -> Vec<ForbidRuleDto> {
        let mut rules = BTreeMap::new();
        for owner in owners {
            for (target, origin) in &self.forbidden[*owner] {
                // Apply the self-edge exemption before grouping by the declaration.
                if target != *owner {
                    rules
                        .entry((origin.entry.key(), &origin.declared_by))
                        .or_insert(&origin.entry);
                }
            }
        }
        rules
            .into_iter()
            .map(|((target, declared_by), entry)| ForbidRuleDto {
                target: target.to_string(),
                declared_by: declared_by.to_string(),
                reason: entry.reason.clone(),
                per: entry
                    .per
                    .iter()
                    .map(|rule| rule.key().to_string())
                    .collect(),
            })
            .collect()
    }

    fn anchors(&self, file: &str) -> (Vec<AnchoredSymbolDto>, BTreeSet<&'a EntityKey>) {
        let mut symbols = BTreeMap::new();
        let mut local = BTreeSet::new();
        for span in self
            .bound
            .index()
            .file(file)
            .iter()
            .filter(|span| !span.is_import())
        {
            let owners: BTreeSet<_> = self.bound.concrete_owners(span).collect();
            if owners.is_empty() {
                continue;
            }
            local.extend(owners.iter().copied());
            let (_, entities) = symbols
                .entry(span.canonical_name())
                .or_insert_with(|| (span, BTreeSet::new()));
            entities.extend(owners);
        }
        let mut anchors: Vec<_> = symbols
            .into_iter()
            .map(|(symbol, (span, owners))| {
                let operation = owners.iter().find_map(|key| {
                    let entity = &self.bound.graph().entities[key];
                    let operation = entity.as_operation()?;
                    Some(OperationContractDto {
                        title: entity.title.clone(),
                        statement: entity.statement.clone(),
                        pre: operation.pre.clone(),
                        post: operation.post.clone(),
                        errors: operation.errors.clone(),
                        extra: entity.extra.clone(),
                    })
                });
                let purpose = owners.iter().find_map(|key| {
                    self.bound.graph().symbol_refs(key).iter().find_map(|sym| {
                        let purpose = sym.purpose.as_deref()?;
                        let (resolution, _) = self.bound.resolve_symbol_for(key, sym);
                        matches!(resolution, crate::bound::AnchorResolution::Unique(matched) if matched.file == span.file && matched.span == span.span)
                            .then(|| purpose.to_owned())
                    })
                });
                AnchoredSymbolDto {
                    lock_state: lock_state(self.lock, &owners, &symbol, span),
                    symbol: symbol.into_owned(),
                    lines: [span.start_line(), span.end_line()],
                    entities: owners.into_iter().map(ToString::to_string).collect(),
                    signature: span.signature().map(str::to_owned),
                    purpose,
                    operation,
                }
            })
            .collect();
        anchors.sort_by(|a, b| a.lines.cmp(&b.lines).then_with(|| a.symbol.cmp(&b.symbol)));
        (anchors, local)
    }

    fn colocated_tests(&self, file: &str) -> Vec<String> {
        let directory = dir_of(file);
        let index = self.bound.index();
        let mut nearby: BTreeSet<_> = index
            .files()
            .chain(
                index
                    .verification_spans()
                    .iter()
                    .map(|span| span.file.as_str()),
            )
            .filter(|path| dir_of(path) == directory)
            .map(str::to_owned)
            .collect();
        if let Some(root) = &self.root
            && let Ok(entries) = fs::read_dir(root.join(directory))
        {
            nearby.extend(
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                    .filter_map(|entry| entry.file_name().into_string().ok())
                    .map(|name| {
                        if directory == "." {
                            name
                        } else {
                            format!("{directory}/{name}")
                        }
                    }),
            );
        }
        nearby
            .into_iter()
            .filter(|path| {
                path != file
                    && file_kind_for_path(path, self.ignore.is_ignored(path)) == FileKind::Test
                    && self
                        .bound
                        .entities_for_verifier_path(path, index)
                        .is_empty()
            })
            .collect()
    }

    fn under_test(&self, file: &str) -> Vec<String> {
        let index = self.bound.index();
        let collect_imports = |spans: &[SymbolSpan]| {
            spans
                .iter()
                .filter(|span| span.is_import())
                .flat_map(|span| index.resolve_import_targets(span))
                .filter(|path| {
                    index.contains_file(path)
                        && file_kind_for_path(path, self.ignore.is_ignored(path))
                            == FileKind::Source
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        if index.contains_file(file) {
            return collect_imports(index.file(file));
        }
        self.root
            .as_ref()
            .and_then(|root| fs::read_to_string(root.join(file)).ok())
            .map(|source| collect_imports(&extract_symbols(Path::new(file), &source)))
            .unwrap_or_default()
    }
}

fn lock_state(
    lock: Option<&Lockfile>,
    owners: &BTreeSet<&EntityKey>,
    symbol: &str,
    span: &SymbolSpan,
) -> LockState {
    let Some(lock) = lock else {
        return LockState::Unavailable;
    };
    let signature = span
        .signature()
        .map(|sig| blake3::hash(sig.as_bytes()).to_hex());
    owners
        .iter()
        .map(|key| {
            let Some(entry) = lock
                .entities
                .get(*key)
                .and_then(|entity| entity.signatures.get(symbol))
            else {
                return LockState::Unlocked;
            };
            if entry
                .signature_hash
                .as_deref()
                .is_some_and(|hash| signature.as_ref().is_none_or(|live| live.as_str() != hash))
            {
                LockState::SignatureChanged
            } else if entry.file != span.file.as_str() {
                LockState::Unlocked
            } else {
                LockState::Match
            }
        })
        .max()
        .expect("anchored symbol has owners")
}

fn scoped_rules<'a>(
    graph: &'a Graph,
    local: &BTreeSet<&'a EntityKey>,
    primary: &BTreeSet<&'a EntityKey>,
    ancestors: &'a BTreeSet<EntityKey>,
) -> BTreeMap<&'a EntityKey, (ScopeLevel, &'a EntityKey)> {
    let mut scoped = BTreeMap::new();
    let scopes = local
        .iter()
        .filter(|key| key.kind != EntityKind::Component)
        .map(|&key| (key, ScopeLevel::Symbol))
        .chain(primary.iter().map(|&key| (key, ScopeLevel::Component)))
        .chain(ancestors.iter().map(|key| (key, ScopeLevel::Ancestor)));
    for (via, scope) in scopes {
        let rules = graph
            .incoming(via)
            .iter()
            .filter(|edge| {
                edge.rel == EdgeRel::Scope
                    && (scope != ScopeLevel::Symbol || edge.src.kind != EntityKind::Invariant)
            })
            .map(|edge| &edge.src)
            .chain(
                graph
                    .outgoing(via)
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Preserves
                            && (scope != ScopeLevel::Symbol
                                || edge.dst.kind != EntityKind::Invariant
                                || via.kind == EntityKind::Operation)
                    })
                    .map(|edge| &edge.dst),
            );
        for key in rules {
            if let Some((key, _)) = graph.entities.get_key_value(key)
                && matches!(key.kind, EntityKind::Invariant | EntityKind::Constraint)
            {
                scoped.entry(key).or_insert((scope, via));
            }
        }
    }

    scoped
}

/// Operations, rules and decisions reachable from the file's owners and anchors that no other
/// section lists.
fn also_in_scope(
    graph: &Graph,
    primary: &BTreeSet<&EntityKey>,
    ancestors: &BTreeSet<EntityKey>,
    local: &BTreeSet<&EntityKey>,
    listed: &BTreeSet<&str>,
) -> AlsoInScopeDto {
    let mut operations: BTreeSet<&EntityKey> = primary
        .iter()
        .flat_map(|owner| graph.incoming(owner))
        .filter(|edge| edge.rel == EdgeRel::Component && edge.src.kind == EntityKind::Operation)
        .map(|edge| &edge.src)
        .collect();
    let mut pending: Vec<&EntityKey> = local
        .iter()
        .copied()
        .filter(|key| key.kind == EntityKind::Operation)
        .collect();
    let mut visited = BTreeSet::new();
    while let Some(operation) = pending.pop() {
        if !visited.insert(operation) {
            continue;
        }
        for edge in graph.outgoing(operation) {
            if edge.rel == EdgeRel::Calls && edge.dst.kind == EntityKind::Operation {
                operations.insert(&edge.dst);
                pending.push(&edge.dst);
            }
        }
    }

    let in_scope: BTreeSet<&EntityKey> = primary
        .iter()
        .copied()
        .chain(ancestors)
        .chain(local.iter().copied())
        .chain(operations.iter().copied())
        .collect();
    let is_rule =
        |key: &EntityKey| matches!(key.kind, EntityKind::Invariant | EntityKind::Constraint);
    let mut rules: BTreeSet<&EntityKey> = BTreeSet::new();
    for key in &in_scope {
        rules.extend(
            graph
                .incoming(key)
                .iter()
                .filter(|edge| edge.rel == EdgeRel::Scope && is_rule(&edge.src))
                .map(|edge| &edge.src),
        );
        rules.extend(
            graph
                .outgoing(key)
                .iter()
                .filter(|edge| edge.rel == EdgeRel::Preserves && is_rule(&edge.dst))
                .map(|edge| &edge.dst),
        );
    }
    let decisions: BTreeSet<&EntityKey> = in_scope
        .iter()
        .chain(&rules)
        .flat_map(|key| graph.incoming(key))
        .filter(|edge| {
            matches!(edge.rel, EdgeRel::Governs | EdgeRel::MotivatedBy)
                && edge.src.kind == EntityKind::Decision
        })
        .map(|edge| &edge.src)
        .collect();

    let ids = |keys: &mut dyn Iterator<Item = &EntityKey>| -> Vec<String> {
        keys.filter(|key| graph.entities.contains_key(*key))
            .map(ToString::to_string)
            .filter(|key| !listed.contains(key.as_str()))
            .collect()
    };
    AlsoInScopeDto {
        operations: ids(&mut operations.iter().copied()),
        invariants: ids(&mut rules
            .iter()
            .copied()
            .filter(|key| key.kind == EntityKind::Invariant)),
        constraints: ids(&mut rules
            .iter()
            .copied()
            .filter(|key| key.kind == EntityKind::Constraint)),
        decisions: ids(&mut decisions.iter().copied()),
    }
}

fn forbidden_effects(graph: &Graph, local_entities: &BTreeSet<&EntityKey>) -> Vec<EffectForbidDto> {
    // Flow step edges include on-error handlers. Walking incoming edges also finds callers
    // whose transitive effect restrictions apply to a local operation.
    let mut reachable = BTreeSet::new();
    let mut pending: Vec<_> = local_entities
        .iter()
        .copied()
        .filter(|key| matches!(key.kind, EntityKind::Operation | EntityKind::Flow))
        .collect();
    while let Some(key) = pending.pop() {
        if reachable.insert(key) {
            pending.extend(
                graph
                    .incoming(key)
                    .iter()
                    .filter(|edge| {
                        matches!(
                            (&edge.rel, edge.src.kind),
                            (EdgeRel::Steps, EntityKind::Flow)
                                | (EdgeRel::Calls, EntityKind::Operation)
                        )
                    })
                    .map(|edge| &edge.src),
            );
        }
    }

    reachable
        .into_iter()
        .filter_map(|key| {
            let entity = graph.entities.get(key)?;
            let effects = if let Some(op) = entity.as_operation() {
                &op.effects
            } else {
                &entity.as_flow()?.effects
            };
            (!effects.forbids.is_empty()).then(|| EffectForbidDto {
                entity: key.to_string(),
                title: entity.title.clone(),
                effects: effects.forbids.iter().copied().collect(),
            })
        })
        .collect()
}

fn bound_verifiers<'a>(
    bound: &BoundWorkspace<'_>,
    entities: impl Iterator<Item = &'a EntityKey>,
    only_file: Option<&str>,
) -> Vec<BoundVerifierDto> {
    let mut verifiers = Vec::new();
    for key in entities {
        for verifier in bound.graph().verifier_refs(key) {
            let mut locations = Vec::new();
            match verifier {
                VerifierRef::File(file) => {
                    locations.push((Some(normalize_repo_path(&file.path).into_owned()), None));
                }
                VerifierRef::Symbol(symbol) => {
                    let (resolution, matches) = bound.resolve_verification_symbol(symbol);
                    let location = |span: &SymbolSpan| {
                        (Some(span.file.as_str().to_owned()), Some(span.start_line()))
                    };
                    match resolution {
                        AnchorResolution::Unique(span) => locations.push(location(span)),
                        AnchorResolution::Ambiguous if only_file.is_some() => {
                            locations.extend(matches.into_iter().map(location));
                        }
                        _ => locations.push((
                            symbol
                                .file
                                .as_deref()
                                .map(|file| normalize_repo_path(file).into_owned()),
                            None,
                        )),
                    }
                }
                VerifierRef::Label(label) => {
                    let files = bound.verifier_scoped_files(key);
                    locations.extend(
                        bound
                            .index()
                            .resolve_label(&files, label.as_str())
                            .into_iter()
                            .map(|span| (Some(span.file.as_str().to_owned()), Some(span.line))),
                    );
                    if locations.is_empty() {
                        locations.push((None, None));
                    }
                }
            }
            verifiers.extend(
                locations
                    .into_iter()
                    .filter(|(file, _)| only_file.is_none_or(|path| file.as_deref() == Some(path)))
                    .map(|(file, line)| BoundVerifierDto {
                        entity: key.to_string(),
                        kind: verifier.kind().to_string(),
                        target: verifier.display_target(),
                        file,
                        line,
                        purpose: verifier.purpose().map(str::to_owned),
                    }),
            );
        }
    }
    verifiers
}

fn relevant_decisions<'a>(
    graph: &Graph,
    primary: &BTreeSet<&EntityKey>,
    invariants: impl Iterator<Item = &'a EntityKey>,
) -> Vec<DecisionRefDto> {
    let governs = primary
        .iter()
        .flat_map(|key| graph.incoming(key))
        .filter(|edge| edge.rel == EdgeRel::Governs);
    let motivated = invariants
        .flat_map(|key| graph.incoming(key))
        .filter(|edge| edge.rel == EdgeRel::MotivatedBy);
    let mut decisions = BTreeMap::new();
    for edge in governs
        .chain(motivated)
        .filter(|edge| edge.src.kind == EntityKind::Decision)
    {
        decisions.entry(&edge.src).or_insert(&edge.dst);
    }
    decisions
        .into_iter()
        .map(|(decision, via)| DecisionRefDto {
            entity: decision.to_string(),
            via: via.to_string(),
        })
        .collect()
}

fn contract_notes(
    graph: &Graph,
    owners: &BTreeMap<&EntityKey, OwnerRef>,
    kind: FileKind,
    ignored: bool,
) -> Vec<ContractNoteDto> {
    let mut notes = Vec::new();
    if owners.is_empty() {
        notes.push(ContractNoteDto {
            code: ContractNoteCode::Unowned,
            message: format!(
                "No component owns this {}.",
                if kind == FileKind::Directory {
                    "directory"
                } else {
                    "file"
                }
            ),
        });
    }
    if kind == FileKind::Test {
        notes.push(ContractNoteDto {
            code: ContractNoteCode::TestsNotBoundaryChecked,
            message: "Tests are exempt from import boundary checks.".to_owned(),
        });
    } else if ignored {
        notes.push(ContractNoteDto {
            code: ContractNoteCode::IgnoredFile,
            message: "This file is excluded from production indexing.".to_owned(),
        });
    }
    for (key, owner) in owners
        .iter()
        .filter(|(_, owner)| owner.primary && kind != FileKind::Directory)
    {
        if owner.glob.is_empty() {
            continue;
        }
        let directory = glob_directory(&owner.glob);
        let children: Vec<_> = graph
            .incoming(key)
            .iter()
            .filter(|edge| edge.rel == EdgeRel::Parent && edge.src.kind == EntityKind::Component)
            .filter(|edge| {
                graph.owned_globs(&edge.src).iter().any(|glob| {
                    let child_dir = glob_directory(glob);
                    child_dir != directory && Path::new(child_dir).starts_with(directory)
                })
            })
            .map(|edge| format!("`{}`", edge.src))
            .collect();
        if !children.is_empty() {
            notes.push(ContractNoteDto {
                code: ContractNoteCode::SiblingComponentNotMatched,
                message: format!(
                    "No child component of `{key}` matches this file. The child directory globs belong to {}.",
                    children.join(", ")
                ),
            });
        }
    }
    notes
}

fn glob_directory(glob: &str) -> &str {
    let index = glob.find(['*', '?', '[', '{', '\\']).unwrap_or(glob.len());
    glob[..index].rsplit_once('/').map_or("", |(dir, _)| dir)
}
#[cfg(test)]
mod tests;
