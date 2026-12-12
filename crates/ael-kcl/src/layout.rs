//! Workspace directory layout discovery, `.ael/` file partitioning, typed `kcl.mod` manifest
//! loading, and `.gen/` management.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(any(unix, windows))]
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use ael_model::PackId;
use anyhow::{Context, Result, bail};
use fs_err as fs;
use kcl_ast::ast::Module;
use serde::Deserialize;
use walkdir::WalkDir;

/// A single `.k` file parsed once by `kcl-parser` during Pass 1.
#[derive(Debug, Clone)]
pub struct ParsedModule {
    pub path: PathBuf,
    pub module: Module,
}

/// Result of Pass-1 KCL syntax parsing for a partition of workspace files.
#[derive(Debug, Default)]
pub(crate) struct ParsedBatch {
    pub(crate) modules: Vec<ParsedModule>,
    pub(crate) failed_files: BTreeSet<PathBuf>,
}

/// Materialized `.ael/` workspace with `.gen/` packages and resolved dependency paths,
/// ready for Pass-2 live evaluation and Pass-3 change evaluation.
#[derive(Debug, Clone)]
pub(crate) struct PreparedWorkspace {
    pub(crate) layout: WorkspaceLayout,
    pub(crate) gen_dir: PathBuf,
    pub(crate) enabled_packs: BTreeSet<PackId>,
    pub(crate) deps: BTreeMap<String, PathBuf>,
    pub(crate) portable: bool,
}

/// Optional `[ael]` configuration section inside `<ael_dir>/kcl.mod`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct AelManifestConfig {
    /// Additional repo-relative glob patterns excluded from production drift indexing
    /// (tests, benches, docs, and examples are excluded by default).
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Built-in opt-in packs enabled for this workspace (e.g. `["security"]`).
    #[serde(default)]
    pub packs: Vec<String>,
}

/// Typed representation of `<ael_dir>/kcl.mod` (`[dependencies]` and optional `[ael]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct KclManifest {
    #[serde(default)]
    pub dependencies: BTreeMap<String, KclDepSpec>,
    #[serde(default)]
    pub ael: AelManifestConfig,
}

/// Single dependency entry inside `[dependencies]` of `kcl.mod`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum KclDepSpec {
    Detailed {
        #[serde(default)]
        path: Option<PathBuf>,
    },
    Version(String),
}

impl KclDepSpec {
    /// Local path dependency target if this entry specifies `path = "..."`.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Detailed { path } => path.as_deref(),
            Self::Version(_) => None,
        }
    }
}

impl KclManifest {
    /// Load and parse `<ael_dir>/kcl.mod`, returning [`KclManifest::default`] when absent.
    ///
    /// # Errors
    /// Returns an error if `kcl.mod` is a symlink, or exists but cannot be read or parsed as TOML.
    pub fn load(ael_dir: &Path) -> Result<Self> {
        let manifest = ael_dir.join("kcl.mod");
        match fs::symlink_metadata(&manifest) {
            Ok(meta) if is_link(&meta) => {
                bail!("refusing symlinked manifest {}", manifest.display());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err.into()),
        }
        let text = fs::read_to_string(&manifest)?;
        toml::from_str(&text).with_context(|| format!("parsing {}", manifest.display()))
    }

    /// Declared external package names (always including built-in `ael`, plus `packs`
    /// when configured or when `[ael] packs` is non-empty).
    #[must_use]
    pub fn declared_dep_names(&self) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = ["ael"].into_iter().map(str::to_owned).collect();
        if !self.ael.packs.is_empty() {
            names.insert("packs".to_owned());
        }
        names.extend(self.dependencies.keys().cloned());
        names
    }

    /// Parse and validate `[ael] packs = [...]` into canonical [`PackId`] values.
    ///
    /// # Errors
    /// Returns an error if any configured pack name is unknown.
    pub fn enabled_packs(&self) -> Result<BTreeSet<PackId>> {
        let mut out = BTreeSet::new();
        for raw in &self.ael.packs {
            match PackId::from_str(raw) {
                Ok(pack) => {
                    out.insert(pack);
                }
                Err(_) => {
                    let valid: Vec<&str> = ael_model::VariantArray::VARIANTS
                        .iter()
                        .map(|p: &PackId| p.as_ref())
                        .collect();
                    bail!(
                        "unknown pack `{raw}` in `[ael] packs` of `.ael/kcl.mod` (available packs: {})",
                        valid.join(", ")
                    );
                }
            }
        }
        Ok(out)
    }

    /// Path-based dependency targets from `[dependencies]`.
    #[must_use]
    pub fn dep_paths(&self) -> BTreeMap<String, &Path> {
        self.dependencies
            .iter()
            .filter_map(|(name, spec)| Some((name.clone(), spec.path()?)))
            .collect()
    }
}

/// Partitioned KCL files and parsed `kcl.mod` manifest discovered inside a canonicalized `.ael/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceLayout {
    pub(crate) ael_dir: PathBuf,
    pub(crate) manifest: KclManifest,
    pub(crate) change_files: Vec<PathBuf>,
    pub(crate) ext_files: Vec<PathBuf>,
    pub(crate) live_files: Vec<PathBuf>,
}

impl WorkspaceLayout {
    /// Canonicalize `ael_dir`, load `kcl.mod`, and partition all authored `.k` files (excluding
    /// `.gen/` and `.git/`, and rejecting symlinks) into `ext_files`, `change_files`, and
    /// `live_files`.
    ///
    /// # Errors
    /// Returns an error if `ael_dir` is a symlink, cannot be resolved/walked, contains a symlink
    /// outside `.gen/` and `.git/`, or `kcl.mod` is invalid TOML.
    pub(crate) fn discover(ael_dir: &Path) -> Result<Self> {
        let ael_meta = fs::symlink_metadata(ael_dir)?;
        if is_link(&ael_meta) {
            bail!(
                "symlinked `.ael/` directory is not allowed: {}",
                ael_dir.display()
            );
        }

        let ael_dir = canonicalize_path(ael_dir)
            .with_context(|| format!("resolving AEL directory {}", ael_dir.display()))?;
        let manifest = KclManifest::load(&ael_dir)?;

        let mut change_files = Vec::new();
        let mut ext_files = Vec::new();
        let mut live_files = Vec::new();

        for entry in WalkDir::new(&ael_dir)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0 || !matches!(e.file_name().to_str(), Some(".gen" | ".git"))
            })
        {
            let entry = entry.with_context(|| format!("walking {}", ael_dir.display()))?;
            if entry.depth() == 0 {
                continue;
            }
            let path = entry.path();
            let rel = path.strip_prefix(&ael_dir).unwrap_or(path);

            let symlink_meta = fs::symlink_metadata(path)?;
            if entry.file_type().is_symlink() || is_link(&symlink_meta) {
                bail!(
                    "symlink `{}` is not allowed inside `.ael/` ({})",
                    rel.display(),
                    ael_dir.display()
                );
            }
            if entry.file_type().is_dir() {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("k") {
                continue;
            }

            let canonical_file = canonicalize_path(path)
                .with_context(|| format!("resolving KCL file {}", path.display()))?;
            if !canonical_file.starts_with(&ael_dir) {
                bail!(
                    "KCL file `{}` resolves outside `.ael/` ({})",
                    rel.display(),
                    ael_dir.display()
                );
            }

            let comps: Vec<&str> = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect();

            match comps.as_slice() {
                ["ext", ..] => ext_files.push(path.to_path_buf()),
                ["changes", ..] => change_files.push(path.to_path_buf()),
                _ => live_files.push(path.to_path_buf()),
            }
        }

        Ok(Self {
            ael_dir,
            manifest,
            change_files,
            ext_files,
            live_files,
        })
    }

    /// Return `true` when no authored `.k` files were discovered in the workspace.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.live_files.is_empty() && self.change_files.is_empty() && self.ext_files.is_empty()
    }
}

/// Reject `path` if `lstat` reports it is a symlink.
///
/// Missing paths are allowed so callers can safely check before creating files or directories.
///
/// # Errors
/// Returns an error if `path` is a symlink or inspecting its metadata fails for reasons other than
/// `NotFound`.
pub(crate) fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_link(&meta) => {
            bail!("refusing to write through symlink {}", path.display());
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Inspect `root` and every existing descendant via `lstat` (`follow_links(false)`), bailing
/// immediately if `root` or any entry inside it is a symlink.
///
/// # Errors
/// Returns an error if `root` or any descendant is a symlink, or if walking/inspecting fails.
pub(crate) fn reject_symlinks_under(root: &Path) -> Result<()> {
    match fs::symlink_metadata(root) {
        Ok(meta) if is_link(&meta) => {
            bail!("refusing to write through symlink {}", root.display());
        }
        Ok(meta) if !meta.is_dir() => return Ok(()),
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }

    for entry in WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let entry = match entry {
            Ok(e) => e,
            Err(err)
                if err
                    .io_error()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err).with_context(|| format!("walking {}", root.display())),
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if entry.file_type().is_symlink() || is_link(&meta) {
            bail!("refusing to write through symlink {}", path.display());
        }
    }
    Ok(())
}

/// Ensure `dir` exists as a real (non-symlink) directory, creating it if absent.
///
/// # Errors
/// Returns an error if `dir` (or its immediate parent) is a symlink, if `dir` exists as a
/// non-directory, or if creating the directory fails.
pub(crate) fn ensure_real_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if is_link(&meta) => {
            bail!("refusing to write through symlink {}", dir.display());
        }
        Ok(meta) if !meta.is_dir() => {
            bail!(
                "expected directory at {}, found non-directory",
                dir.display()
            );
        }
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        reject_if_symlink(parent)?;
    }

    match fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if is_link(&meta) {
                bail!("refusing to write through symlink {}", dir.display());
            }
            if !meta.is_dir() {
                bail!(
                    "expected directory at {}, found non-directory",
                    dir.display()
                );
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if is_link(&meta) {
                bail!("refusing to write through symlink {}", dir.display());
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Create each directory component of `rel` below `base`, rejecting any symlink or non-directory
/// component along the way.
///
/// # Errors
/// Returns an error if any component along `base/rel` is a symlink, non-directory, or cannot be
/// created.
pub(crate) fn ensure_real_dir_chain(base: &Path, rel: &Path) -> Result<PathBuf> {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            ensure_real_dir(&cur)?;
        }
    }
    Ok(cur)
}

/// Ensure `.ael/.gen` exists as a real (non-symlink) directory containing no symlinks and with a
/// `*` `.gitignore`.
///
/// # Errors
/// Returns an error if `.ael/`, `.ael/.gen`, or any existing entry under `.ael/.gen/` is a
/// symlink, or if creating the directory or writing `.gitignore` fails.
pub fn ensure_gen_dir(ael_dir: &Path) -> Result<PathBuf> {
    reject_if_symlink(ael_dir)?;
    let gen_dir = ael_dir.join(".gen");
    ensure_real_dir(&gen_dir)?;
    reject_symlinks_under(&gen_dir)?;
    write_if_changed(&gen_dir.join(".gitignore"), "*\n")?;
    Ok(gen_dir)
}

/// Return `true` when `file_name` matches [`write_if_changed`]'s staging pattern
/// (`.<name>.tmp.<pid>.<random alphanumerics>`), so concurrent `prune_gen_dir` passes do not delete in-flight
/// staging files created by sibling processes.
pub(crate) fn is_staging_tmp_name(file_name: &str) -> bool {
    let Some(rest) = file_name.strip_prefix('.') else {
        return false;
    };
    let Some((_, suffix)) = rest.rsplit_once(".tmp.") else {
        return false;
    };
    let Some((pid, seq)) = suffix.split_once('.') else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Atomically write `content` to `path` only when the file does not already hold identical UTF-8
/// contents, using an exclusively created same-directory staging file so concurrent processes
/// compiling the same `.ael/` directory cannot collide or observe partial writes.
///
/// Refuses to read or write through a symlinked target or parent directory.
pub(crate) fn write_if_changed(path: &Path, content: &str) -> Result<()> {
    reject_if_symlink(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    reject_if_symlink(parent)?;

    if fs::read_to_string(path).ok().as_deref() == Some(content) {
        return Ok(());
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::write(path, content)?;
        Ok(())
    }
    #[cfg(any(unix, windows))]
    {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("generated");

        let prefix = format!(".{file_name}.tmp.{}.", std::process::id());
        let mut builder = tempfile::Builder::new();
        builder.prefix(&prefix);
        #[cfg(unix)]
        builder.permissions(std::fs::Permissions::from_mode(0o666));
        let mut staged = builder
            .tempfile_in(parent)
            .with_context(|| format!("creating a staging file in {}", parent.display()))?;
        staged
            .write_all(content.as_bytes())
            .with_context(|| format!("writing {}", staged.path().display()))?;
        staged
            .persist(path)
            .with_context(|| format!("renaming into {}", path.display()))?;
        Ok(())
    }
}

/// Resolve a path to a canonical form; WASI preview1 has no `realpath`, so on `wasm32`
/// verify existence via `metadata` and lexically normalize `.`/`..` components.
pub(crate) fn canonicalize_path(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        path.canonicalize()
    }
    #[cfg(target_arch = "wasm32")]
    {
        fs::metadata(path)?;
        let mut out = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                other => out.push(other),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn workspace_layout_partitions_files_and_includes_main_k_and_target_dir() {
        let tmp = TempDir::new().unwrap();
        let ael_dir = tmp.path().join(".ael");
        fs::create_dir_all(ael_dir.join("ext")).unwrap();
        fs::create_dir_all(ael_dir.join("changes")).unwrap();
        fs::create_dir_all(ael_dir.join("target")).unwrap();
        fs::create_dir_all(ael_dir.join(".gen/ael")).unwrap();
        fs::create_dir_all(ael_dir.join(".git")).unwrap();

        fs::write(ael_dir.join("ext/domain.k"), "import ael\n").unwrap();
        fs::write(ael_dir.join("system.k"), "import ael\n").unwrap();
        fs::write(ael_dir.join("main.k"), "import ael\n").unwrap();
        fs::write(ael_dir.join("target/mod.k"), "import ael\n").unwrap();
        fs::write(ael_dir.join("changes/c1.k"), "import ael.change\n").unwrap();
        fs::write(ael_dir.join(".gen/ael/base.k"), "# generated\n").unwrap();
        fs::write(ael_dir.join(".git/ignored.k"), "# git metadata\n").unwrap();

        let layout = WorkspaceLayout::discover(&ael_dir).expect("discover layout");
        assert_eq!(layout.ext_files.len(), 1);
        assert_eq!(layout.change_files.len(), 1);
        assert_eq!(layout.live_files.len(), 3);
        let live_rels: Vec<&Path> = layout
            .live_files
            .iter()
            .map(|p| {
                p.strip_prefix(&layout.ael_dir)
                    .unwrap()
            })
            .collect();
        assert_eq!(live_rels, ["main.k", "system.k", "target/mod.k"].map(Path::new));
    }

    /// A symlinked subdirectory inside `.ael/` and a symlinked `.ael/` itself are both rejected;
    /// a symlinked `.k` file is covered end-to-end by the locked compiler-pipeline test.
    #[cfg(unix)]
    #[test]
    fn workspace_layout_rejects_symlinked_ael_dirs() {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().unwrap();
        for link_dir in [false, true] {
            let tmp = TempDir::new().unwrap();
            let ael_dir = tmp.path().join(".ael");
            if link_dir {
                symlink(outside.path(), &ael_dir).unwrap();
            } else {
                fs::create_dir_all(&ael_dir).unwrap();
                symlink(outside.path(), ael_dir.join("linked_dir")).unwrap();
            }
            let err = WorkspaceLayout::discover(&ael_dir).unwrap_err();
            assert!(
                format!("{err:#}").contains("symlink"),
                "link_dir={link_dir}: {err:#}"
            );
        }
    }
}
