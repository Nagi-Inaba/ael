//! Read-only `.ael/` directory verification (`model/readonly-spec`) on [`GitRepo`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use ael_ast::normalize_repo_path;
use ael_model::{Diagnostic, Rule, SourceLoc};
use anyhow::{Context, Result, bail};
use gix::bstr::ByteSlice as _;
use walkdir::WalkDir;

use crate::git::{GitRepo, GitRev, join_repo_prefix, lookup_subtree, resolve_commit_tree};
use crate::spec_fs::is_link;

impl GitRepo<'_> {
    /// Return `true` iff the resolved Git `base` (default `HEAD`, matching `model/readonly-spec`)
    /// contains at least one `.ael/**/*.k` file outside `.ael/.gen/`.
    ///
    /// When `base` is `None` and the directory is outside Git or has an unborn `HEAD`, returns
    /// `Ok(false)`.
    ///
    /// # Errors
    /// Returns an error if an explicit `base` cannot be resolved or Git inspection fails.
    pub fn base_has_spec_k_files(&self, base: Option<&GitRev>) -> Result<bool> {
        let rev = match base {
            Some(rev) => rev.clone(),
            None => {
                if !self.has_drift_head()? {
                    return Ok(false);
                }
                GitRev::head()
            }
        };
        let oid = self.resolve_rev(&rev)?;
        let repo = self.open_repo()?;
        let prefix = self.repo_prefix(&repo);
        let base_tree = resolve_commit_tree(&repo, &oid)?;
        let ael_repo_path = join_repo_prefix(prefix.as_deref(), ".ael");
        let Some(base_ael_tree) = lookup_subtree(&base_tree, &ael_repo_path)? else {
            return Ok(false);
        };
        let entries = base_ael_tree
            .traverse()
            .breadthfirst
            .files()
            .context("traversing base `.ael/` tree")?;
        for entry in entries {
            let rel_lossy = entry.filepath.to_str_lossy();
            let rel = normalize_repo_path(&rel_lossy);
            if entry.mode.is_blob() && !is_gen_rel(&rel) && rel.ends_with(".k") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Verify that `.ael/**` (excluding `.ael/.gen/**`) has no tracked diff vs `base` and no
    /// untracked files, emitting [`Rule::ModelReadonlySpec`] on violations. `.ael/` is read-only
    /// only when `base` contains `.ael/`.
    ///
    /// # Errors
    /// Returns an error if `base` is invalid or Git repository inspection fails.
    pub fn check_readonly_spec(&self, base: &GitRev) -> Result<Vec<Diagnostic>> {
        let oid = self.resolve_rev(base)?;
        let pinned = GitRev::from_resolved_oid(oid);
        self.check_readonly_spec_at(&pinned, base)
    }

    /// Like [`Self::check_readonly_spec`], comparing against an already-resolved `pinned_rev` OID
    /// while reporting `display_rev` in diagnostics.
    ///
    /// Compares the pinned commit's `.ael/` tree directly against the filesystem without relying
    /// on `repo.status()`, so Git index flags (`--assume-unchanged`, `--skip-worktree`),
    /// `status.showUntrackedFiles=no`, symlinks, and non-UTF-8 filenames cannot bypass enforcement.
    pub(crate) fn check_readonly_spec_at(
        &self,
        pinned_rev: &GitRev,
        display_rev: &GitRev,
    ) -> Result<Vec<Diagnostic>> {
        let repo_root = self.root();
        let repo = self.open_repo()?;
        if repo.workdir().is_none() {
            bail!(
                "repository at `{}` has no working tree",
                repo_root.display()
            );
        }

        let prefix = self.repo_prefix(&repo);
        let base_tree = resolve_commit_tree(&repo, pinned_rev.as_str())?;
        let ael_repo_path = join_repo_prefix(prefix.as_deref(), ".ael");
        let Some(base_ael_tree) = lookup_subtree(&base_tree, &ael_repo_path)? else {
            return Ok(Vec::new());
        };

        let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut offending: BTreeSet<String> = BTreeSet::new();

        let entries = base_ael_tree
            .traverse()
            .breadthfirst
            .files()
            .context("traversing base `.ael/` tree")?;
        for entry in entries {
            let rel_lossy = entry.filepath.to_str_lossy();
            let rel = normalize_repo_path(&rel_lossy).into_owned();
            if entry.mode.is_tree() || is_gen_rel(&rel) {
                continue;
            }
            if !entry.mode.is_blob() {
                offending.insert(format!(".ael/{rel}"));
                continue;
            }
            let obj = repo
                .find_object(entry.oid)
                .with_context(|| format!("reading base blob `.ael/{rel}`"))?;
            expected.insert(rel, obj.detach().data);
        }

        let ael_dir = repo_root.join(".ael");
        let ael_dir_ok = match fs::symlink_metadata(&ael_dir) {
            Ok(meta) => {
                if is_link(&meta) || !meta.is_dir() {
                    offending.insert(".ael".to_string());
                    false
                } else {
                    true
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(err).with_context(|| format!("inspecting `{}`", ael_dir.display()));
            }
        };

        for (rel, expected_bytes) in &expected {
            if !ael_dir_ok {
                offending.insert(format!(".ael/{rel}"));
                continue;
            }
            #[cfg(unix)]
            let actual = {
                let disk_path = ael_dir.join(rel);
                if fs::symlink_metadata(&disk_path)
                    .is_ok_and(|meta| !is_link(&meta) && meta.is_file())
                {
                    fs::read(&disk_path).ok()
                } else {
                    None
                }
            };
            #[cfg(windows)]
            let actual = crate::spec_fs::read_spec_bytes(repo_root, rel).ok().flatten();
            if actual.as_deref() != Some(expected_bytes.as_slice()) {
                offending.insert(format!(".ael/{rel}"));
            }
        }

        if ael_dir_ok {
            let mut walk = WalkDir::new(&ael_dir).follow_links(false).into_iter();
            while let Some(entry) = walk.next() {
                let entry = entry.with_context(|| format!("walking `{}`", ael_dir.display()))?;
                if entry.depth() == 0 {
                    continue;
                }
                let kind = entry.file_type();
                let link = kind.is_symlink();
                #[cfg(windows)]
                let link = link || is_link(&fs::symlink_metadata(entry.path())?);
                let name = entry.file_name();
                let excluded = (name == ".gen" && entry.depth() == 1) || name == ".git";
                if kind.is_dir() && (link || excluded) {
                    walk.skip_current_dir();
                }
                if excluded && !link {
                    continue;
                }
                let rel_path = entry.path().strip_prefix(&ael_dir).unwrap_or(entry.path());
                let rel_lossy = rel_path.to_string_lossy();
                let rel_norm = normalize_repo_path(&rel_lossy).into_owned();
                if link {
                    offending.insert(format!(".ael/{rel_norm}"));
                    continue;
                }
                if kind.is_dir() {
                    continue;
                }
                let is_expected_utf8 = rel_path
                    .to_str()
                    .map(normalize_repo_path)
                    .is_some_and(|s| expected.contains_key(s.as_ref()));
                if !is_expected_utf8 {
                    offending.insert(format!(".ael/{rel_norm}"));
                }
            }
        }

        Ok(offending
            .into_iter()
            .map(|path| {
                Diagnostic::new(
                    Rule::ModelReadonlySpec,
                    format!(
                        "read-only `.ael/` specification violated by `{path}` (relative to `{display_rev}`)"
                    ),
                )
                .with_loc(Some(SourceLoc {
                    file: std::path::PathBuf::from(&path),
                    line: 1,
                }))
            })
            .collect())
    }
}

fn is_gen_rel(path: &str) -> bool {
    let norm = path.trim_end_matches('/');
    norm == ".gen" || norm.starts_with(".gen/")
}
