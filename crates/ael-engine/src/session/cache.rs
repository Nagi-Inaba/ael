//! Split spec, source, and OID-keyed Git revision caches with BLAKE3 fingerprinting.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ael_ast::{IgnoreFilter, SymbolIndex};
use ael_model::Workspace;
use anyhow::{Context, Result};
use walkdir::WalkDir;

use crate::bound::{CleanSources, ComponentOwnership};
use crate::drift::{LOCK_FILENAME, effective_ignore_filter};
use crate::error::{EngineError, EngineResult};
use crate::git::{GitRepo, GitRev};

const MAX_CACHED_GIT_ENTRIES: usize = 32;

/// Deterministic BLAKE3 fingerprint of a set of filesystem entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint(blake3::Hash);

impl Fingerprint {
    pub(crate) fn for_spec(repo_root: &Path, ael_dir: &Path) -> Self {
        let mut entries = Vec::new();
        #[cfg(windows)]
        if is_reparse_point(ael_dir) {
            return Self::finalize(vec![(PathBuf::from(".ael"), Self::symlink_digest(ael_dir))]);
        }
        if ael_dir.exists() {
            let mut walker = WalkDir::new(ael_dir)
                .follow_root_links(false)
                .into_iter();
            while let Some(entry) = walker.next() {
                let Ok(entry) = entry else { continue };
                let kind = entry.file_type();
                let link = kind.is_symlink();
                #[cfg(windows)]
                let link = link || is_reparse_point(entry.path());
                if link || matches!(entry.file_name().to_str(), Some(".gen" | LOCK_FILENAME)) {
                    if kind.is_dir() {
                        walker.skip_current_dir();
                    }
                    if !link {
                        continue;
                    }
                }
                if let Ok(rel) = entry.path().strip_prefix(repo_root) {
                    // An empty package directory can shadow its sibling .k module.
                    let digest = if link {
                        Self::symlink_digest(entry.path())
                    } else if kind.is_dir() {
                        blake3::hash(b"dir\0")
                    } else if kind.is_file() {
                        Self::file_digest(entry.path())
                    } else {
                        continue;
                    };
                    entries.push((rel.to_path_buf(), digest));
                }
            }
        }
        Self::finalize(entries)
    }

    fn symlink_digest(path: &Path) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"symlink\0");
        if let Ok(target) = fs::read_link(path) {
            hasher.update(target.as_os_str().as_encoded_bytes());
        }
        hasher.finalize()
    }

    fn finalize(mut entries: Vec<(PathBuf, blake3::Hash)>) -> Self {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut hasher = blake3::Hasher::new();
        for (path, digest) in entries {
            let path = path.as_os_str().as_encoded_bytes();
            hasher.update(&(path.len() as u64).to_le_bytes());
            hasher.update(path);
            hasher.update(digest.as_bytes());
        }
        Self(hasher.finalize())
    }

    fn file_digest(path: &Path) -> blake3::Hash {
        // Even ctime can be identical across same-tick rewrites on Unix filesystems.
        match fs::read(path) {
            Ok(bytes) => blake3::Hasher::new()
                .update(b"file\0")
                .update(&bytes)
                .finalize(),
            Err(_) => blake3::hash(b"unreadable\0"),
        }
    }
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|meta| crate::spec_fs::is_link(&meta))
}

#[derive(Debug, Clone)]
struct CompiledWorkspace {
    workspace: Workspace,
    ignore: IgnoreFilter,
    fingerprint: Fingerprint,
}

pub(super) struct SourceInput {
    path: String,
    digest: blake3::Hash,
    replacement: Option<Vec<u8>>,
}

impl SourceInput {
    fn read(path: String, root: &Path, previous: Option<&blake3::Hash>) -> Option<Self> {
        // Unix timestamps can collide on same-tick rewrites. Read all discovered bytes,
        // but retain parse input only when the file's contents changed.
        let bytes = fs::read(root.join(&path)).ok()?;
        let digest = blake3::hash(&bytes);
        let replacement = (previous != Some(&digest)).then_some(bytes);
        Some(Self {
            path,
            digest,
            replacement,
        })
    }
}

#[derive(Debug, Clone)]
struct LiveIndex {
    index: SymbolIndex,
    ignore: IgnoreFilter,
    digests: BTreeMap<String, blake3::Hash>,
}

impl LiveIndex {
    fn new(repo_root: &Path, ignore: IgnoreFilter) -> Self {
        let mut index = SymbolIndex::default();
        let workspace_root = std::env::var_os("AEL_WORKSPACE_ROOT")
            .map(std::path::PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| path.canonicalize().unwrap_or(path))
            .unwrap_or_else(|| repo_root.to_path_buf());
        index.set_workspace_root(workspace_root);
        Self {
            index,
            ignore,
            digests: BTreeMap::new(),
        }
    }

    fn refresh(&mut self, root: &Path, sources: Vec<SourceInput>) -> (bool, bool) {
        // With unique input paths, equal cardinality and zero replacements prove that the
        // live path set and every digest match, even when timestamps have been restored.
        if sources.len() == self.digests.len()
            && sources.iter().all(|input| input.replacement.is_none())
        {
            return (false, false);
        }
        let mut previous = std::mem::take(&mut self.digests);
        let mut changed = false;
        let mut paths_changed = false;
        let mut pending = Vec::new();
        for SourceInput {
            path,
            mut digest,
            replacement,
        } in sources
        {
            let old = previous.remove(&path);
            if old != Some(digest) {
                changed = true;
                let bytes = match replacement {
                    Some(bytes) => bytes,
                    // A change to the ignore rules rebuilds the index in its new scope.
                    None => {
                        let Ok(bytes) = fs::read(root.join(&path)) else {
                            continue;
                        };
                        digest = blake3::hash(&bytes);
                        bytes
                    }
                };
                let mode = if old.is_some() {
                    ael_ast::FileUpdateMode::Replace
                } else if !self.ignore.is_ignored(&path) {
                    ael_ast::FileUpdateMode::InsertProduction
                } else {
                    ael_ast::FileUpdateMode::InsertVerificationOnly
                };
                pending.push(ael_ast::FileUpdate {
                    path: path.clone(),
                    bytes,
                    mode,
                });
            }
            self.digests.insert(path, digest);
        }
        if !pending.is_empty() {
            self.index.apply_batch(&pending);
            for update in &pending {
                if update.mode == ael_ast::FileUpdateMode::InsertProduction {
                    paths_changed |= self.index.contains_file(&update.path);
                }
            }
        }
        changed |= !previous.is_empty();
        for path in previous.into_keys() {
            paths_changed |= self.index.contains_file(&path);
            self.index.remove_file(&path);
        }
        (changed, paths_changed)
    }
}

pub(super) struct CheckInputs<'a> {
    pub workspace: &'a Workspace,
    pub index: &'a SymbolIndex,
    pub ignore: &'a IgnoreFilter,
    pub ownership: &'a ComponentOwnership,
    pub clean_sources: &'a mut CleanSources,
}

/// Live working-tree caches for the compiled `.ael/` [`Workspace`] and [`SymbolIndex`].
#[derive(Debug, Clone, Default)]
pub(crate) struct LiveCache {
    workspace: Option<CompiledWorkspace>,
    index: Option<LiveIndex>,
    ownership: Option<ComponentOwnership>,
    clean_sources: CleanSources,
}

impl LiveCache {
    pub(crate) fn workspace(&self) -> Option<&Workspace> {
        self.workspace.as_ref().map(|c| &c.workspace)
    }

    pub(crate) fn index(&self) -> Option<&SymbolIndex> {
        self.index.as_ref().map(|c| &c.index)
    }

    pub(crate) fn invalidate_workspace(&mut self) {
        self.workspace = None;
        self.ownership = None;
        self.clean_sources = CleanSources::default();
    }

    pub(crate) fn refresh_spec(&mut self, repo_root: &Path, ael_dir: &Path) -> EngineResult<bool> {
        let exists = ael_dir
            .try_exists()
            .with_context(|| format!("checking {}", ael_dir.display()))
            .map_err(EngineError::Io)?;
        if !exists {
            self.invalidate_workspace();
            return Err(EngineError::MissingCorpus);
        }
        let latest_spec = Fingerprint::for_spec(repo_root, ael_dir);
        if self
            .workspace
            .as_ref()
            .is_some_and(|c| c.fingerprint == latest_spec)
        {
            return Ok(false);
        }

        let workspace =
            ael_kcl::load_workspace_from_ael_dir(ael_dir).map_err(EngineError::Compile)?;
        let ignore = effective_ignore_filter(&workspace.ignore);
        self.workspace = Some(CompiledWorkspace {
            workspace,
            ignore,
            fingerprint: latest_spec,
        });
        self.ownership = None;
        self.clean_sources = CleanSources::default();
        Ok(true)
    }

    pub(crate) fn refresh_index(&mut self, repo_root: &Path, ignore: &IgnoreFilter) -> bool {
        let sources = self.read_source_inputs(repo_root);
        self.apply_source_inputs(repo_root, ignore, sources)
    }

    pub(super) fn read_source_inputs(&self, root: &Path) -> Vec<SourceInput> {
        // Routing manifests such as go.mod share source digests so their lifecycle invalidates
        // cached checks without reparsing unchanged source files.
        let mut paths = SymbolIndex::source_inputs(root);
        let index = self.index.as_ref();
        let read = |paths: Vec<String>| {
            paths
                .into_iter()
                .filter_map(|path| {
                    let previous = index.and_then(|index| index.digests.get(&path));
                    SourceInput::read(path, root, previous)
                })
                .collect::<Vec<_>>()
        };
        if paths.len() < 128 {
            return read(paths);
        }

        let right = paths.split_off(paths.len() / 2);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| read(right));
            let mut sources = read(paths);
            sources.extend(worker.join().expect("reading source inputs"));
            sources
        })
    }

    fn apply_source_inputs(
        &mut self,
        repo_root: &Path,
        ignore: &IgnoreFilter,
        sources: Vec<SourceInput>,
    ) -> bool {
        let rebuild = self
            .index
            .as_ref()
            .is_none_or(|current| &current.ignore != ignore);
        if rebuild {
            self.index = Some(LiveIndex::new(repo_root, ignore.clone()));
            self.ownership = None;
        }
        let (changed, paths_changed) = self
            .index
            .as_mut()
            .expect("index initialized")
            .refresh(repo_root, sources);
        if paths_changed {
            self.ownership = None;
        }
        if changed || rebuild {
            self.clean_sources = CleanSources::default();
        }
        changed || rebuild
    }

    pub(crate) fn ensure_workspace(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
    ) -> EngineResult<&Workspace> {
        self.refresh_spec(repo_root, ael_dir)?;
        Ok(self.workspace().expect("refresh_spec populates workspace"))
    }

    pub(crate) fn ensure_index(&mut self, repo_root: &Path, ignore: &IgnoreFilter) -> &SymbolIndex {
        self.refresh_index(repo_root, ignore);
        &self
            .index
            .as_ref()
            .expect("refresh_index populates index")
            .index
    }

    pub(crate) fn ensure_loaded(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
    ) -> EngineResult<(&Workspace, &SymbolIndex, &IgnoreFilter)> {
        self.refresh_loaded(repo_root, ael_dir, None)?;
        let ws = self.workspace().expect("workspace loaded");
        let index = self.index.as_ref().expect("index loaded");
        Ok((ws, &index.index, &index.ignore))
    }

    pub(crate) fn ensure_check_inputs(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
        sources: Option<Vec<SourceInput>>,
    ) -> EngineResult<CheckInputs<'_>> {
        self.refresh_loaded(repo_root, ael_dir, sources)?;
        let workspace = &self.workspace.as_ref().expect("workspace loaded").workspace;
        let index = self.index.as_ref().expect("index loaded");
        let ownership = self
            .ownership
            .get_or_insert_with(|| ComponentOwnership::new(&workspace.graph, &index.index));
        Ok(CheckInputs {
            workspace,
            index: &index.index,
            ignore: &index.ignore,
            ownership,
            clean_sources: &mut self.clean_sources,
        })
    }

    fn refresh_loaded(
        &mut self,
        repo_root: &Path,
        ael_dir: &Path,
        sources: Option<Vec<SourceInput>>,
    ) -> EngineResult<()> {
        self.refresh_spec(repo_root, ael_dir)?;
        let ignore = self
            .workspace
            .as_ref()
            .expect("workspace loaded")
            .ignore
            .clone();
        let sources = sources.unwrap_or_else(|| self.read_source_inputs(repo_root));
        self.apply_source_inputs(repo_root, &ignore, sources);
        Ok(())
    }
}

/// Bounded LRU cache of Git revision snapshots keyed by resolved immutable Git object IDs.
#[derive(Debug, Clone, Default)]
pub(crate) struct GitRevCache {
    next_tick: u64,
    workspaces: BTreeMap<String, (u64, Workspace)>,
    indices: BTreeMap<(String, Vec<String>), (u64, SymbolIndex)>,
}

impl GitRevCache {
    pub(crate) fn entry_count(&self) -> usize {
        self.workspaces.len() + self.indices.len()
    }

    fn touch_tick(&mut self) -> u64 {
        self.next_tick = self.next_tick.saturating_add(1);
        self.next_tick
    }

    fn evict_if_needed(&mut self) {
        while self.entry_count() >= MAX_CACHED_GIT_ENTRIES {
            let oldest_ws = self
                .workspaces
                .iter()
                .min_by_key(|(_, (tick, _))| *tick)
                .map(|(k, (tick, _))| (k.clone(), *tick));
            let oldest_idx = self
                .indices
                .iter()
                .min_by_key(|(_, (tick, _))| *tick)
                .map(|(k, (tick, _))| (k.clone(), *tick));
            match (oldest_ws, oldest_idx) {
                (Some((ws_k, ws_t)), Some((idx_k, idx_t))) => {
                    if ws_t <= idx_t {
                        self.workspaces.remove(&ws_k);
                    } else {
                        self.indices.remove(&idx_k);
                    }
                }
                (Some((ws_k, _)), None) => {
                    self.workspaces.remove(&ws_k);
                }
                (None, Some((idx_k, _))) => {
                    self.indices.remove(&idx_k);
                }
                (None, None) => break,
            }
        }
    }

    pub(crate) fn ensure_workspace(&mut self, repo_root: &Path, oid: &str) -> Result<()> {
        let tick = self.touch_tick();
        if let Some((entry_tick, _)) = self.workspaces.get_mut(oid) {
            *entry_tick = tick;
            return Ok(());
        }
        let ws = GitRepo::new(repo_root).compile_revision_str(oid)?;
        self.evict_if_needed();
        self.workspaces.insert(oid.to_owned(), (tick, ws));
        Ok(())
    }

    pub(crate) fn workspace(&self, oid: &str) -> Option<&Workspace> {
        self.workspaces.get(oid).map(|(_, ws)| ws)
    }

    pub(crate) fn ensure_index(
        &mut self,
        repo_root: &Path,
        oid: &str,
        ignore: &IgnoreFilter,
    ) -> Result<()> {
        let tick = self.touch_tick();
        let key = (oid.to_owned(), ignore.patterns().to_vec());
        if let Some((entry_tick, _)) = self.indices.get_mut(&key) {
            *entry_tick = tick;
            return Ok(());
        }
        let idx = SymbolIndex::at_revision(repo_root, ignore.patterns(), oid)?;
        self.evict_if_needed();
        self.indices.insert(key, (tick, idx));
        Ok(())
    }

    pub(crate) fn index(&self, oid: &str, ignore: &IgnoreFilter) -> Option<&SymbolIndex> {
        let key = (oid.to_owned(), ignore.patterns().to_vec());
        self.indices.get(&key).map(|(_, idx)| idx)
    }

    pub(crate) fn get_or_load_workspace(
        &mut self,
        repo_root: &Path,
        rev: &GitRev,
    ) -> Result<&Workspace> {
        let oid = GitRepo::new(repo_root).resolve_rev(rev)?;
        self.ensure_workspace(repo_root, &oid)?;
        Ok(self.workspace(&oid).expect("workspace just populated"))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn for_spec_hashes_symlinks_and_detects_add_retarget_and_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_root = tmp.path();
        let ael_dir = repo_root.join(".ael");
        fs::create_dir_all(&ael_dir).unwrap();
        fs::write(ael_dir.join("system.k"), "# baseline\n").unwrap();

        let outside_a = repo_root.join("outside_a.k");
        let outside_b = repo_root.join("outside_b.k");
        fs::write(&outside_a, "# a\n").unwrap();
        fs::write(&outside_b, "# b\n").unwrap();

        let fp_clean = Fingerprint::for_spec(repo_root, &ael_dir);

        let link_path = ael_dir.join("escape.k");
        symlink(&outside_a, &link_path).unwrap();
        let fp_link_a = Fingerprint::for_spec(repo_root, &ael_dir);
        assert_ne!(fp_clean, fp_link_a, "a planted symlink must invalidate");

        fs::remove_file(&link_path).unwrap();
        symlink(&outside_b, &link_path).unwrap();
        let fp_link_b = Fingerprint::for_spec(repo_root, &ael_dir);
        assert_ne!(fp_link_a, fp_link_b, "retargeting must invalidate");

        fs::remove_file(&link_path).unwrap();
        let fp_after_remove = Fingerprint::for_spec(repo_root, &ael_dir);
        assert_eq!(
            fp_clean, fp_after_remove,
            "removal restores the fingerprint"
        );
    }

    #[test]
    fn git_rev_cache_evicts_least_recently_used_entry_at_capacity() {
        let mut cache = GitRevCache::default();
        for i in 0..MAX_CACHED_GIT_ENTRIES {
            let tick = cache.touch_tick();
            cache
                .workspaces
                .insert(format!("oid_{i:02}"), (tick, Workspace::default()));
        }
        assert_eq!(cache.entry_count(), MAX_CACHED_GIT_ENTRIES);

        // Touch `oid_00` so `oid_01` becomes the oldest entry, then insert one more.
        let refresh = cache.touch_tick();
        cache.workspaces.get_mut("oid_00").unwrap().0 = refresh;
        cache.evict_if_needed();
        let next = cache.touch_tick();
        cache
            .workspaces
            .insert("oid_new".to_owned(), (next, Workspace::default()));

        assert_eq!(cache.entry_count(), MAX_CACHED_GIT_ENTRIES);
        assert!(cache.workspace("oid_00").is_some(), "recent entry retained");
        assert!(cache.workspace("oid_01").is_none(), "oldest entry evicted");
        assert!(cache.workspace("oid_new").is_some());
    }
}
