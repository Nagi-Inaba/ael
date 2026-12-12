//! Virtual-filesystem-backed TypeScript/JavaScript workspace & `tsconfig` resolver powered by
//! [`oxc_resolver`].
//!
//! Resolves workspace package names (from `pnpm-workspace.yaml` and root `package.json#workspaces`),
//! `package.json` `exports`/`imports`/`main`/`module`, and `tsconfig.json`/`jsconfig.json` `paths`
//! entirely in memory against [`crate::index::SymbolIndex`]—so live checkouts and `gix` historical
//! revisions behave identically without requiring `node_modules`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use oxc_resolver::{
    FileMetadata, FileSystem, ResolveError, ResolveOptions, ResolverGeneric, TsconfigDiscovery,
};
use serde_json::Value;

use crate::langs::typescript::package_declares_esm;

#[cfg(not(windows))]
const VIRTUAL_ROOT: &str = "/ael-root";
#[cfg(windows)]
const VIRTUAL_ROOT: &str = "C:/ael-root";

/// Parsed metadata and raw JSON from an indexed `package.json` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TsPackageManifest {
    pub(crate) raw_json: String,
    pub(crate) is_esm: bool,
    pub(crate) name: Option<String>,
    pub(crate) workspaces: Vec<String>,
}

impl TsPackageManifest {
    pub(crate) fn parse(source: &str) -> Self {
        let trimmed = source.trim_start_matches('\u{feff}');
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            let is_esm = map.get("type").and_then(Value::as_str) == Some("module");
            let name = map
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let workspaces = extract_workspaces(&map);
            return Self {
                raw_json: source.to_owned(),
                is_esm,
                name,
                workspaces,
            };
        }
        Self {
            raw_json: source.to_owned(),
            is_esm: package_declares_esm(source),
            name: None,
            workspaces: Vec::new(),
        }
    }
}

fn extract_workspaces(map: &serde_json::Map<String, Value>) -> Vec<String> {
    let Some(ws) = map.get("workspaces") else {
        return Vec::new();
    };
    let arr = match ws {
        Value::Array(items) => Some(items),
        Value::Object(obj) => obj.get("packages").and_then(Value::as_array),
        _ => None,
    };
    arr.map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

/// Extract the `packages` glob list from a `pnpm-workspace.yaml` document.
///
/// Supports both block sequences (`packages:\n  - 'packages/*'`) and inline flow sequences
/// (`packages: [packages/*, apps/*]`).
pub(crate) fn parse_pnpm_workspace_packages(yaml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_packages = false;

    for raw_line in yaml.lines() {
        let line = strip_yaml_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if !in_packages {
            if indent == 0
                && let Some(rest) = trimmed.strip_prefix("packages:")
            {
                let rest = rest.trim();
                if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    for item in inner.split(',') {
                        if let Some(cleaned) = clean_yaml_scalar(item) {
                            out.push(cleaned);
                        }
                    }
                    break;
                }
                in_packages = true;
            }
            continue;
        }

        if let Some(item) = trimmed.strip_prefix('-')
            && (item.is_empty() || item.starts_with(char::is_whitespace))
        {
            if let Some(cleaned) = clean_yaml_scalar(item) {
                out.push(cleaned);
            }
            continue;
        }

        if indent == 0 {
            break;
        }
    }

    out
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double && prev_space => return &line[..idx],
            _ => {}
        }
        prev_space = ch.is_whitespace();
    }
    line
}

fn clean_yaml_scalar(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let unquoted = if (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
        || (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
    {
        &s[1..s.len() - 1]
    } else {
        s
    };
    let trimmed = unquoted.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn compile_workspace_globs(patterns: &[String]) -> (Option<GlobSet>, Option<GlobSet>) {
    let mut pos = GlobSetBuilder::new();
    let mut neg = GlobSetBuilder::new();
    let mut has_pos = false;
    let mut has_neg = false;

    for raw in patterns {
        let trimmed = raw.trim();
        let (is_neg, body) = match trimmed.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };
        let norm = body.trim_start_matches("./").trim_end_matches('/');
        if norm.is_empty() {
            continue;
        }
        if let Ok(glob) = GlobBuilder::new(norm).literal_separator(true).build() {
            if is_neg {
                neg.add(glob);
                has_neg = true;
            } else {
                pos.add(glob);
                has_pos = true;
            }
        }
    }

    (
        has_pos.then(|| pos.build().ok()).flatten(),
        has_neg.then(|| neg.build().ok()).flatten(),
    )
}

#[derive(Debug, Default)]
struct AelVirtualFs {
    /// Repo-relative file path -> optional raw text (present for manifests & tsconfigs).
    files: BTreeMap<String, Option<Arc<str>>>,
    /// Repo-relative directory paths ("" represents VIRTUAL_ROOT).
    dirs: BTreeSet<String>,
    /// Virtual symlink path (`node_modules/<pkg>`) -> target repo-relative package dir.
    workspace_links: BTreeMap<String, String>,
    /// Virtual directories synthesized for `node_modules` and `@scope` folders.
    virtual_dirs: BTreeSet<String>,
}

impl AelVirtualFs {
    fn build<'a>(
        indexed_files: impl Iterator<Item = &'a str>,
        packages: &BTreeMap<String, TsPackageManifest>,
        ts_configs: &BTreeMap<String, String>,
        pnpm_workspace_globs: Option<&[String]>,
    ) -> Self {
        let mut fs = Self::default();
        fs.dirs.insert(String::new());

        for file in indexed_files {
            fs.insert_file(file, None);
        }
        for (dir, manifest) in packages {
            let path = if dir.is_empty() {
                "package.json".to_owned()
            } else {
                format!("{dir}/package.json")
            };
            fs.insert_file(&path, Some(Arc::from(manifest.raw_json.as_str())));
        }
        for (path, content) in ts_configs {
            fs.insert_file(path, Some(Arc::from(content.as_str())));
        }

        let mut workspace_globs = Vec::new();
        if let Some(globs) = pnpm_workspace_globs {
            workspace_globs.extend(globs.iter().cloned());
        }
        if let Some(root_pkg) = packages.get("") {
            workspace_globs.extend(root_pkg.workspaces.iter().cloned());
        }
        let (pos_set, neg_set) = compile_workspace_globs(&workspace_globs);

        if let Some(pos) = pos_set {
            for (dir, manifest) in packages {
                if dir.is_empty() {
                    continue;
                }
                let Some(pkg_name) = manifest.name.as_deref() else {
                    continue;
                };
                if !pos.is_match(dir) || neg_set.as_ref().is_some_and(|n| n.is_match(dir)) {
                    continue;
                }
                let link_rel = format!("node_modules/{pkg_name}");
                fs.virtual_dirs.insert("node_modules".to_owned());
                if let Some((scope, _)) = pkg_name.split_once('/') {
                    fs.virtual_dirs.insert(format!("node_modules/{scope}"));
                }
                fs.workspace_links
                    .entry(link_rel)
                    .or_insert_with(|| dir.clone());
            }
        }

        fs
    }

    fn insert_file(&mut self, rel: &str, content: Option<Arc<str>>) {
        self.files.insert(rel.to_owned(), content);
        let mut cur = rel;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !self.dirs.insert(parent.to_owned()) {
                break;
            }
            cur = parent;
        }
    }

    fn strip_root(path: &Path) -> Option<String> {
        let rel = path.strip_prefix(VIRTUAL_ROOT).ok()?;
        let mut parts = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(s) => parts.push(s.to_str()?),
                Component::CurDir => {}
                Component::ParentDir => {
                    parts.pop()?;
                }
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        Some(parts.join("/"))
    }

    fn resolve_symlink_rel(&self, rel: &str) -> String {
        let Some(pkg_rest) = rel.strip_prefix("node_modules/") else {
            return rel.to_owned();
        };
        let (pkg, tail) = split_npm_package_path(pkg_rest);
        let link_key = format!("node_modules/{pkg}");
        let Some(target) = self.workspace_links.get(&link_key) else {
            return rel.to_owned();
        };
        match tail {
            Some(rest) if !target.is_empty() => format!("{target}/{rest}"),
            Some(rest) => rest.to_owned(),
            None => target.clone(),
        }
    }
}

#[derive(Clone, Default)]
struct SharedVirtualFs(Arc<AelVirtualFs>);

impl FileSystem for SharedVirtualFs {
    fn new() -> Self {
        Self::default()
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.read_to_string(path).map(String::into_bytes)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        let rel = AelVirtualFs::strip_root(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let resolved = self.0.resolve_symlink_rel(&rel);
        match self.0.files.get(&resolved) {
            Some(Some(content)) => Ok(content.to_string()),
            Some(None) => Ok(String::new()),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn metadata(&self, path: &Path) -> io::Result<FileMetadata> {
        let rel = AelVirtualFs::strip_root(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let resolved = self.0.resolve_symlink_rel(&rel);
        if self.0.files.contains_key(&resolved) {
            Ok(FileMetadata::new(true, false, false))
        } else if self.0.dirs.contains(&resolved) || self.0.virtual_dirs.contains(&resolved) {
            Ok(FileMetadata::new(false, true, false))
        } else {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<FileMetadata> {
        let rel = AelVirtualFs::strip_root(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if self.0.workspace_links.contains_key(&rel) {
            return Ok(FileMetadata::new(false, false, true));
        }
        if self.0.virtual_dirs.contains(&rel) {
            return Ok(FileMetadata::new(false, true, false));
        }
        self.metadata(path)
    }

    fn read_link(&self, path: &Path) -> Result<PathBuf, ResolveError> {
        let rel = AelVirtualFs::strip_root(path)
            .ok_or_else(|| ResolveError::from(io::Error::from(io::ErrorKind::NotFound)))?;
        if let Some(target) = self.0.workspace_links.get(&rel) {
            let abs = if target.is_empty() {
                PathBuf::from(VIRTUAL_ROOT)
            } else {
                PathBuf::from(format!("{VIRTUAL_ROOT}/{target}"))
            };
            Ok(abs)
        } else {
            Err(ResolveError::from(io::Error::from(
                io::ErrorKind::InvalidInput,
            )))
        }
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        let rel = AelVirtualFs::strip_root(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let resolved = self.0.resolve_symlink_rel(&rel);
        if !self.0.files.contains_key(&resolved)
            && !self.0.dirs.contains(&resolved)
            && !self.0.virtual_dirs.contains(&resolved)
        {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        Ok(if resolved.is_empty() {
            PathBuf::from(VIRTUAL_ROOT)
        } else {
            PathBuf::from(format!("{VIRTUAL_ROOT}/{resolved}"))
        })
    }
}

/// Cached `oxc_resolver` pair (value vs type-only) over the current [`crate::index::SymbolIndex`].
pub(crate) struct TsWorkspaceResolver {
    value: ResolverGeneric<SharedVirtualFs>,
    type_only: ResolverGeneric<SharedVirtualFs>,
}

impl std::fmt::Debug for TsWorkspaceResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsWorkspaceResolver")
            .finish_non_exhaustive()
    }
}

impl TsWorkspaceResolver {
    pub(crate) fn new<'a>(
        indexed_files: impl Iterator<Item = &'a str>,
        packages: &BTreeMap<String, TsPackageManifest>,
        ts_configs: &BTreeMap<String, String>,
        pnpm_workspace_globs: Option<&[String]>,
    ) -> Self {
        let vfs = SharedVirtualFs(Arc::new(AelVirtualFs::build(
            indexed_files,
            packages,
            ts_configs,
            pnpm_workspace_globs,
        )));
        let value = ResolverGeneric::new_with_file_system(vfs.clone(), resolve_options(false));
        let type_only = ResolverGeneric::new_with_file_system(vfs, resolve_options(true));
        Self { value, type_only }
    }

    pub(crate) fn resolve(
        &self,
        from_file: &str,
        specifier: &str,
        type_only: bool,
    ) -> Option<String> {
        let from_abs = PathBuf::from(format!("{VIRTUAL_ROOT}/{from_file}"));
        let resolver = if type_only {
            &self.type_only
        } else {
            &self.value
        };
        let resolution = resolver.resolve_file(&from_abs, specifier).ok()?;
        let rel = AelVirtualFs::strip_root(resolution.path())?;
        (rel != from_file).then_some(rel)
    }
}

fn split_npm_package_path(pkg_rest: &str) -> (&str, Option<&str>) {
    if pkg_rest.starts_with('@') {
        if let Some(first_slash) = pkg_rest.find('/') {
            let after_scope = &pkg_rest[first_slash + 1..];
            if let Some(second_slash) = after_scope.find('/') {
                let split = first_slash + 1 + second_slash;
                return (&pkg_rest[..split], Some(&pkg_rest[split + 1..]));
            }
        }
        return (pkg_rest, None);
    }
    match pkg_rest.split_once('/') {
        Some((pkg, rest)) => (pkg, Some(rest)),
        None => (pkg_rest, None),
    }
}

fn to_strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn resolve_options(type_only: bool) -> ResolveOptions {
    let extensions = if type_only {
        to_strings(&[
            ".ts", ".tsx", ".mts", ".cts", ".d.ts", ".d.mts", ".d.cts", ".js", ".jsx", ".mjs",
            ".cjs",
        ])
    } else {
        to_strings(&[
            ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", ".d.mts",
            ".d.cts",
        ])
    };
    let extension_alias = if type_only {
        vec![
            (
                ".js".into(),
                to_strings(&[".ts", ".tsx", ".d.ts", ".js", ".jsx"]),
            ),
            (
                ".jsx".into(),
                to_strings(&[".tsx", ".ts", ".d.ts", ".jsx", ".js"]),
            ),
            (".mjs".into(), to_strings(&[".mts", ".d.mts", ".mjs"])),
            (".cjs".into(), to_strings(&[".cts", ".d.cts", ".cjs"])),
        ]
    } else {
        vec![
            (
                ".js".into(),
                to_strings(&[".ts", ".tsx", ".js", ".jsx", ".d.ts"]),
            ),
            (
                ".jsx".into(),
                to_strings(&[".tsx", ".ts", ".jsx", ".js", ".d.ts"]),
            ),
            (".mjs".into(), to_strings(&[".mts", ".mjs", ".d.mts"])),
            (".cjs".into(), to_strings(&[".cts", ".cjs", ".d.cts"])),
        ]
    };
    let condition_names = if type_only {
        to_strings(&[
            "types",
            "source",
            "development",
            "import",
            "require",
            "node",
            "browser",
            "default",
        ])
    } else {
        to_strings(&[
            "source",
            "development",
            "import",
            "require",
            "node",
            "browser",
            "default",
            "types",
        ])
    };
    let main_fields = if type_only {
        to_strings(&["types", "typings", "source", "module", "main"])
    } else {
        to_strings(&["source", "module", "main", "types"])
    };

    ResolveOptions {
        tsconfig: Some(TsconfigDiscovery::Auto),
        extensions,
        extension_alias,
        condition_names,
        main_fields,
        node_path: false,
        symlinks: true,
        ..ResolveOptions::default()
    }
}
