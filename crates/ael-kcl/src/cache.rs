//! Persistent cache for portable KCL inputs. A miss evaluates a private copy of exactly the
//! bytes used for its key, so edits during compilation cannot poison an entry.

use crate::layout::WorkspaceLayout;

pub(crate) struct Snapshot<'a> {
    pub(crate) live: &'a WorkspaceLayout,
    pub(crate) vendor_empty: bool,
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn load(ael_dir: &std::path::Path) -> anyhow::Result<ael_model::Workspace> {
    WorkspaceLayout::discover(ael_dir)?.compile(None)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::load;

#[cfg(not(target_arch = "wasm32"))]
mod native {
use super::Snapshot;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};

use ael_model::{Change, Graph, PackId, Workspace};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use walkdir::WalkDir;

use crate::codegen::{
    ONTOLOGY_FILES, PACK_FILES, is_gen_subpath, materialized_gen_dirs, prune_gen_dir,
    resolve_contained_dep_path,
};
use crate::layout::{KclManifest, WorkspaceLayout, is_link, reject_symlinks_under};

// Bump whenever evaluation semantics or the private wire representation change.
const FORMAT: &[u8] = b"ael-kcl-workspace-v2";

pub(crate) fn load(ael_dir: &Path) -> anyhow::Result<Workspace> {
    if let Some(workspace) = load_portable(ael_dir) {
        return Ok(workspace);
    }
    WorkspaceLayout::discover(ael_dir)?.compile(None)
}

fn load_portable(ael_dir: &Path) -> Option<Workspace> {
    if env::var_os("AEL_NO_CACHE").as_deref() == Some("1".as_ref())
        || env::var_os("KCL_DEBUG_ERROR").is_some()
        || !fs::symlink_metadata(ael_dir).is_ok_and(|meta| meta.is_dir() && !is_link(&meta))
    {
        return None;
    }
    let root = ael_dir.canonicalize().ok()?;
    if root.file_name()? != ".ael" || root.to_str().is_none() {
        return None;
    }
    let gen_dir = root.join(".gen");
    if fs::symlink_metadata(&gen_dir).is_ok_and(|meta| !meta.is_dir()) {
        return None;
    }
    reject_symlinks_under(&gen_dir).ok()?;

    #[cfg(unix)]
    let dir = cache_dir(root.parent()?)?;
    #[cfg(windows)]
    let (dir, _directory_guards) = windows_cache_dir(root.parent()?)?;
    dir.to_str()?;
    let (inputs, manifest) = Inputs::read(&root).ok()?;
    let vendor_empty = vendor_is_empty();
    let key = inputs.key(vendor_empty);
    let path = dir.join(format!("{key}.json"));
    if let Some(workspace) = read_entry(&path, &key) {
        sync_live_gen_dir(&root, &gen_dir, &manifest)?;
        return Some(workspace);
    }

    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(&dir).ok()?;
    let meta = fs::symlink_metadata(&dir).ok()?;
    if !meta.is_dir() || !private_metadata(&meta) || meta.permissions().readonly() {
        return None;
    }
    let layout = WorkspaceLayout::discover(&root).ok()?;
    let snapshot = tempfile::Builder::new()
        .prefix(".inputs-")
        .tempdir_in(dir)
        .ok()?;
    let staged = inputs.stage(&snapshot).ok()?;
    let workspace = WorkspaceLayout::discover(&staged)
        .ok()?
        .compile(Some(Snapshot {
            live: &layout,
            vendor_empty,
        }))
        .ok()?;
    // KCL can embed absolute filenames in its rendered error text. Let the live compile
    // report those errors with their original filenames.
    if workspace.graph.diagnostics.iter().any(|diag| {
        diag.message
            .contains(snapshot.path().to_str().unwrap_or_default())
            || diag.loc.as_ref().is_some_and(|loc| loc.file.is_absolute())
    }) {
        return None;
    }
    let _ = write_entry(&path, &key, &workspace);
    sync_live_gen_dir(&root, &gen_dir, &manifest)?;
    Some(workspace)
}

fn sync_live_gen_dir(root: &Path, gen_dir: &Path, manifest: &KclManifest) -> Option<()> {
    let enabled_packs = manifest.enabled_packs().ok()?;
    if !enabled_packs.is_empty() && !gen_dir.join("packs/kcl.mod").is_file() {
        WorkspaceLayout::discover(root).ok()?.prepare().ok()?;
        return Some(());
    }
    if gen_dir.exists() {
        let (include_ael, include_packs) = materialized_gen_dirs(manifest, &enabled_packs);
        prune_gen_dir(gen_dir, &enabled_packs, include_ael, include_packs).ok()?;
    }
    Some(())
}

enum InputEntry {
    Dir(PathBuf),
    File { path: PathBuf, bytes: Vec<u8> },
}

impl InputEntry {
    fn path(&self) -> &Path {
        match self {
            Self::Dir(path) | Self::File { path, .. } => path,
        }
    }
}

struct Inputs(Vec<InputEntry>);

impl Inputs {
    fn read(root: &Path) -> anyhow::Result<(Self, KclManifest)> {
        let manifest_path = root.join("kcl.mod");
        let metadata = fs::symlink_metadata(&manifest_path)?;
        anyhow::ensure!(metadata.is_file() && !is_link(&metadata));
        let manifest_bytes = fs::read(manifest_path)?;
        let manifest: KclManifest = toml::from_str(std::str::from_utf8(&manifest_bytes)?)?;
        let mut deps = Vec::new();
        for (name, path) in manifest.dep_paths() {
            if (name == "ael" && is_gen_subpath(path, "ael"))
                || (name == "packs"
                    && (is_gen_subpath(path, "packs") || !manifest.ael.packs.is_empty()))
            {
                continue;
            }
            // Keep path resolution inside the copied tree, using the same containment check
            // as preparation. Absolute paths would still point at the live tree after copying.
            anyhow::ensure!(path.components().all(|part| match part {
                Component::CurDir => true,
                Component::Normal(name) => name != ".gen" && name != ".git",
                _ => false,
            }));
            let resolved = resolve_contained_dep_path(root, &name, path)?;
            deps.push(resolved.strip_prefix(root)?.to_path_buf());
        }

        let mut files = Vec::new();
        for entry in WalkDir::new(root)
            .min_depth(1)
            .into_iter()
            .filter_entry(|entry| !matches!(entry.file_name().to_str(), Some(".gen" | ".git")))
        {
            let entry = entry?;
            let relative = entry.path().strip_prefix(root)?;
            anyhow::ensure!(relative.to_str().is_some());
            let kind = entry.file_type();
            #[cfg(windows)]
            anyhow::ensure!(!is_link(&fs::symlink_metadata(entry.path())?));
            // Directory structure participates in KCL's file-versus-package resolution.
            let entry_item = if kind.is_dir() {
                InputEntry::Dir(relative.to_path_buf())
            } else {
                anyhow::ensure!(kind.is_file());
                let bytes = if relative == Path::new("kcl.mod") {
                    manifest_bytes.clone()
                } else if relative.extension().is_some_and(|ext| ext == "k")
                    || matches!(entry.file_name().to_str(), Some("kcl.mod" | "kcl.mod.lock"))
                    || deps.iter().any(|dep| relative.starts_with(dep))
                {
                    fs::read(entry.path())?
                } else {
                    Vec::new()
                };
                InputEntry::File {
                    path: relative.to_path_buf(),
                    bytes,
                }
            };
            files.push(entry_item);
        }
        files.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        anyhow::ensure!(files.iter().any(|entry| matches!(
            entry,
            InputEntry::File { path, .. } if path == Path::new("kcl.mod")
        )));
        Ok((Self(files), manifest))
    }

    fn key(&self, vendor_empty: bool) -> String {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, FORMAT);
        hash_field(&mut hasher, env!("CARGO_PKG_VERSION").as_bytes());
        hash_field(&mut hasher, env::consts::ARCH.as_bytes());
        hash_field(&mut hasher, env::consts::OS.as_bytes());
        // Entries with unmapped imports are reusable only without ambient packages.
        hasher.update(&[u8::from(vendor_empty)]);
        hasher.update(&(ONTOLOGY_FILES.len() as u64).to_le_bytes());
        for (path, content) in ONTOLOGY_FILES {
            hash_field(&mut hasher, path.as_bytes());
            hash_field(&mut hasher, content.as_bytes());
        }
        hasher.update(&(PACK_FILES.len() as u64).to_le_bytes());
        for (pack, path, content) in PACK_FILES {
            hash_field(&mut hasher, pack.as_ref().as_bytes());
            hash_field(&mut hasher, path.as_bytes());
            hash_field(&mut hasher, content.as_bytes());
        }
        for entry in &self.0 {
            hash_field(&mut hasher, entry.path().as_os_str().as_encoded_bytes());
            match entry {
                InputEntry::Dir(_) => {
                    hasher.update(&[0]);
                }
                InputEntry::File { bytes, .. } => {
                    hasher.update(&[1]);
                    hash_field(&mut hasher, bytes);
                }
            }
        }
        hasher.finalize().to_hex().to_string()
    }

    fn stage(self, temp: &TempDir) -> io::Result<PathBuf> {
        let root = temp.path().join(".ael");
        fs::create_dir(&root)?;
        for entry in self.0 {
            match entry {
                InputEntry::Dir(path) => fs::create_dir(root.join(path))?,
                InputEntry::File { path, bytes } => fs::write(root.join(path), bytes)?,
            }
        }
        Ok(root)
    }
}

fn hash_field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn vendor_is_empty() -> bool {
    // KCL checks both the explicit package map and the ambient vendor directory for
    // internal imports. A vendor package can shadow an otherwise identical workspace.
    #[cfg(unix)]
    let home = absolute_env("HOME");
    #[cfg(windows)]
    let home = absolute_env("USERPROFILE").or_else(|| absolute_env("HOME"));
    let vendor = if env::var_os("KCL_PKG_PATH").is_some() {
        absolute_env("KCL_PKG_PATH")
    } else {
        home.map(|home| home.join(".kcl/kpm"))
    };
    vendor.is_some_and(|path| match fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_none(),
        Err(err) => err.kind() == io::ErrorKind::NotFound,
    })
}

#[cfg(unix)]
fn cache_dir(repo_root: &Path) -> Option<PathBuf> {
    let path = absolute_env("XDG_CACHE_HOME")
        .or_else(|| absolute_env("HOME").map(|home| home.join(".cache")))
        .map_or_else(
            || {
                env::temp_dir()
                    .join(format!("ael-{}", rustix::process::getuid().as_raw()))
                    .join("kcl")
            },
            |root| root.join("ael/kcl"),
        );
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    // Resolve existing ancestors before any mkdir, including symlinked cache homes.
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(real) => {
                let dir = real.join(path.strip_prefix(ancestor).unwrap());
                return (!dir.starts_with(repo_root)).then_some(dir);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

#[cfg(unix)]
fn private_metadata(meta: &fs::Metadata) -> bool {
    meta.uid() == rustix::process::getuid().as_raw() && meta.mode() & 0o022 == 0
}

#[cfg(windows)]
fn windows_cache_dir(repo_root: &Path) -> Option<(PathBuf, Vec<File>)> {
    let root = absolute_env("LOCALAPPDATA").or_else(|| absolute_env("TEMP"))?;
    if root.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    let ancestors: Vec<_> = root.ancestors().filter(|path| path.has_root()).collect();
    let mut guards: Vec<File> = ancestors.into_iter().rev().map(open_cache_directory).collect::<Option<_>>()?;
    let mut dir = root.canonicalize().ok()?;
    for name in ["ael", "kcl"] {
        dir.push(name);
        if dir.starts_with(repo_root) {
            return None;
        }
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
        guards.push(open_cache_directory(&dir)?);
        dir = dir.canonicalize().ok()?;
        if dir.starts_with(repo_root) {
            return None;
        }
    }
    Some((dir, guards))
}

#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(windows)]
fn open_cache_directory(path: &Path) -> Option<File> {
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const SHARE_READ_WRITE: u32 = 3;
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
        .open(path).ok()?;
    let metadata = file.metadata().ok()?;
    (metadata.is_dir() && private_metadata(&metadata)).then_some(file)
}

#[cfg(windows)]
fn private_metadata(meta: &fs::Metadata) -> bool {
    !is_link(meta)
}

#[derive(Serialize, Deserialize)]
struct CachedWorkspace<'a> {
    graph: Cow<'a, Graph>,
    changes: Vec<CachedChange<'a>>,
    packs: Cow<'a, BTreeSet<PackId>>,
    ignore: Cow<'a, [String]>,
}

#[derive(Serialize, Deserialize)]
struct CachedChange<'a> {
    change: Cow<'a, Change>,
    // The public Change wire format omits this compiler-owned provenance.
    source_file: Option<Cow<'a, Path>>,
}

fn read_entry(path: &Path, key: &str) -> Option<Workspace> {
    let directory = fs::symlink_metadata(path.parent()?).ok()?;
    if !directory.is_dir() || !private_metadata(&directory) {
        return None;
    }
    let mut file = open_cache_entry(path)?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || !private_metadata(&meta) {
        return None;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    // The writer uses the fixed JSON envelope ["<64 hex digits>",<workspace>].
    // Check the raw payload before decoding it, without a second JSON parse.
    let (digest, rest) = bytes.strip_prefix(b"[\"")?.split_at_checked(64)?;
    let payload = rest.strip_prefix(b"\",")?.strip_suffix(b"]")?;
    if digest != entry_digest(key, payload).to_hex().as_bytes() {
        return None;
    }
    let wire: CachedWorkspace<'_> = serde_json::from_slice(payload).ok()?;
    Some(Workspace {
        graph: wire.graph.into_owned(),
        active_changes: wire
            .changes
            .into_iter()
            .map(|cached| {
                let mut change = cached.change.into_owned();
                change.source_file = cached.source_file.map(Cow::into_owned);
                change
            })
            .collect(),
        packs: wire.packs.into_owned(),
        ignore: wire.ignore.into_owned(),
    })
}

#[cfg(unix)]
fn open_cache_entry(path: &Path) -> Option<File> {
    rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .ok().map(File::from)
}

#[cfg(windows)]
fn open_cache_entry(path: &Path) -> Option<File> {
    fs::OpenOptions::new().read(true).custom_flags(OPEN_REPARSE_POINT).open(path).ok()
}

fn write_entry(path: &Path, key: &str, workspace: &Workspace) -> anyhow::Result<()> {
    #[cfg(windows)]
    crate::layout::reject_if_symlink(path)?;
    let wire = CachedWorkspace {
        graph: Cow::Borrowed(&workspace.graph),
        changes: workspace
            .active_changes
            .iter()
            .map(|change| CachedChange {
                change: Cow::Borrowed(change),
                source_file: change.source_file.as_deref().map(Cow::Borrowed),
            })
            .collect::<Vec<_>>(),
        packs: Cow::Borrowed(&workspace.packs),
        ignore: Cow::Borrowed(&workspace.ignore),
    };
    let payload = serde_json::to_vec(&wire)?;
    let digest = entry_digest(key, &payload);
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!("{key}.{}.", std::process::id()))
        .suffix(".tmp")
        .tempfile_in(path.parent().unwrap())?;
    write!(tmp, "[\"{digest}\",")?;
    tmp.write_all(&payload)?;
    tmp.write_all(b"]")?;
    tmp.persist(path)?;
    Ok(())
}

fn entry_digest(key: &str, payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(key.as_bytes());
    hasher.update(payload);
    hasher.finalize()
}
}
