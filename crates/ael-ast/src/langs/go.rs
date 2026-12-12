//! Go (`*.go`) Tree-sitter query adapter and package import resolver.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use tree_sitter::{Language, Node, Query, QueryCursor, StreamingIterator, Tree};

use crate::index::{ImportResolveCtx, SymbolIndex};
use crate::langs::LanguageSpec;
use crate::model::{DeclKind, ImportRef, LabelSpan, LanguageId, ResolvedImportTarget, SymbolSpan};
use crate::paths::normalize_rel_path;
use crate::query::{
    DeclSpec, SpanBuilder, compile_query, extract_comment_labels_from_tree,
    find_first_descendant_text, node_header_before, normalize_whitespace, parse_tree,
    path_is_test_or_bench, path_module_parts,
};

const SYMBOLS_SCM: &str = include_str!("../../queries/go/symbols.scm");
static QUERY: OnceLock<Query> = OnceLock::new();

/// Tree-sitter language adapter for Go (`*.go`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GoLang;

impl GoLang {
    fn query(&self) -> &'static Query {
        QUERY.get_or_init(|| compile_query(&tree_sitter_go::LANGUAGE.into(), SYMBOLS_SCM))
    }

    /// Extract spans, comment labels for production files, and the names the file reads
    /// through its imports, from one parse.
    pub(crate) fn extract_indexed(
        path: &Path,
        source: &str,
        production: bool,
    ) -> (Vec<SymbolSpan>, Vec<LabelSpan>, GoFile) {
        let lang = Self;
        let Some(tree) = parse_tree(&lang.ts_language(path), source) else {
            return Default::default();
        };
        let spans = lang.extract_symbols_from_tree(path, source, &tree);
        let labels = if production {
            extract_comment_labels_from_tree(
                tree.root_node(),
                path,
                source,
                lang.comment_node_kinds(),
            )
        } else {
            Vec::new()
        };
        (
            spans,
            labels,
            GoFile::collect(tree.root_node(), source.as_bytes()),
        )
    }
}

/// The names a Go file reads from the packages it imports.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct GoFile {
    package: Option<String>,
    /// The file carries Go's `// Code generated ... DO NOT EDIT.` header.
    pub(crate) generated: bool,
    /// The name an import binds when the import writes one: an alias, `.` or `_`.
    aliases: BTreeMap<String, String>,
    /// The exported names read through each package name, as `pkg.Name` or the type `pkg.T`.
    selectors: BTreeMap<String, BTreeSet<String>>,
}

impl GoFile {
    fn collect(root: Node<'_>, src: &[u8]) -> Self {
        let clause = package_clause(root);
        let header_end = clause.map_or(src.len(), |clause| clause.start_byte());
        let mut file = Self {
            package: clause
                .and_then(|clause| go_package_name(clause, src))
                .map(str::to_owned),
            generated: is_generated_header(&src[..header_end]),
            ..Self::default()
        };
        let text = |node: Option<Node<'_>>| node.and_then(|node| node.utf8_text(src).ok());
        let mut cursor = root.walk();
        let mut descend = true;
        loop {
            let node = cursor.node();
            if descend {
                let read = match node.kind() {
                    "import_spec" => {
                        if let Some(name) = text(node.child_by_field_name("name"))
                            && let Some(path) =
                                text(node.child_by_field_name("path")).and_then(unquote_go_path)
                        {
                            file.aliases.insert(path.into_owned(), name.to_owned());
                        }
                        None
                    }
                    "selector_expression" => node
                        .child_by_field_name("operand")
                        .filter(|operand| operand.kind() == "identifier")
                        .zip(node.child_by_field_name("field")),
                    "qualified_type" => node
                        .child_by_field_name("package")
                        .zip(node.child_by_field_name("name")),
                    _ => None,
                };
                if let Some((package, name)) = read
                    && let (Some(package), Some(name)) = (text(Some(package)), text(Some(name)))
                    && go_is_exported(name)
                {
                    file.read(package, name);
                }
            }
            if descend && cursor.goto_first_child() {
                continue;
            }
            if cursor.goto_next_sibling() {
                descend = true;
                continue;
            }
            if !cursor.goto_parent() {
                break;
            }
            descend = false;
        }
        file
    }

    fn read(&mut self, package: &str, name: &str) {
        match self.selectors.get_mut(package) {
            Some(names) if names.contains(name) => {}
            Some(names) => {
                names.insert(name.to_owned());
            }
            None => {
                self.selectors
                    .insert(package.to_owned(), BTreeSet::from([name.to_owned()]));
            }
        }
    }
}

/// Whether a line before the package clause matches Go's generated-code convention,
/// `^// Code generated .* DO NOT EDIT\.$` (<https://go.dev/s/generatedcode>).
fn is_generated_header(header: &[u8]) -> bool {
    String::from_utf8_lossy(header).lines().any(|line| {
        line.trim_end_matches('\r')
            .strip_prefix("// Code generated ")
            .and_then(|rest| rest.strip_suffix(" DO NOT EDIT."))
            .is_some()
    })
}

/// The exported names `from` reads through its import of `path`, or `None` when a dot import
/// makes every exported name available unqualified. Without an alias, the import binds the
/// package clause of the files it reaches, which can differ from the path's last element
/// (`go.etcd.io/etcd/client/v3` is `clientv3`).
pub(crate) fn import_names(
    index: &SymbolIndex,
    from: &str,
    path: &str,
    targets: &[ResolvedImportTarget],
) -> Option<BTreeSet<String>> {
    let file = index.go_files.get(from)?;
    let locals: BTreeSet<&str> = match file.aliases.get(path).map(String::as_str) {
        Some(".") => return None,
        Some("_") => return Some(BTreeSet::new()),
        Some(alias) => BTreeSet::from([alias]),
        // A build-ignored generator can declare `package main` beside the package itself.
        None => {
            let packages: BTreeSet<&str> = targets
                .iter()
                .filter_map(|target| index.go_files.get(&target.file)?.package.as_deref())
                .collect();
            if packages.is_empty() {
                BTreeSet::from([path.rsplit('/').next().unwrap_or(path)])
            } else {
                packages
            }
        }
    };
    Some(
        locals
            .into_iter()
            .filter_map(|local| file.selectors.get(local))
            .flatten()
            .cloned()
            .collect(),
    )
}

impl LanguageSpec for GoLang {
    fn language_id(&self) -> LanguageId {
        LanguageId::Go
    }

    fn ts_language(&self, _path: &Path) -> Language {
        tree_sitter_go::LANGUAGE.into()
    }

    fn extract_symbols_from_tree(&self, path: &Path, source: &str, tree: &Tree) -> Vec<SymbolSpan> {
        let mut parts = path_module_parts(path, &["go"]);
        let module = parts.join("::");
        let mut out = SpanBuilder::new(path, module, source);
        // A Go package is every file in its directory, so a declaration is also named through
        // the directory (`binding::Binding`) and the package clause (`gin::Context`).
        parts.pop();
        let mut package_paths = Vec::new();
        if !parts.is_empty() {
            package_paths.push(parts.join("::"));
        }
        if let Some(package) = package_clause(tree.root_node())
            .and_then(|clause| go_package_name(clause, source.as_bytes()))
            && parts.last() != Some(&package)
        {
            package_paths.push(package.to_owned());
        }
        out.set_package_paths(package_paths);

        let is_test_file = path_is_test_or_bench(path);
        let query = self.query();
        let src = source.as_bytes();
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(query, tree.root_node(), src);

        while let Some(m) = matches.next() {
            let mut item_node: Option<(&str, Node<'_>)> = None;
            let mut name_node: Option<Node<'_>> = None;
            let mut path_node: Option<Node<'_>> = None;

            for cap in m.captures {
                let cap_name = query.capture_names()[cap.index as usize];
                match cap_name {
                    "name" => name_node = Some(cap.node),
                    "path" => path_node = Some(cap.node),
                    other => item_node = Some((other, cap.node)),
                }
            }

            let Some((tag, node)) = item_node else {
                continue;
            };
            if !is_go_top_level(node) {
                continue;
            }

            match tag {
                "function" => {
                    if let Some(name) = name_node.and_then(|n| n.utf8_text(src).ok()) {
                        let is_test = is_test_file
                            && (name.starts_with("Test")
                                || name.starts_with("Benchmark")
                                || name.starts_with("Fuzz"));
                        let sig = node_header_before(node, src, node.child_by_field_name("body"));
                        out.push_decl(
                            DeclSpec::new(node, DeclKind::Function, name)
                                .public(go_is_exported(name) && !is_test_file)
                                .test(is_test)
                                .signature(sig),
                        );
                        if is_test && let Some(body) = node.child_by_field_name("body") {
                            push_go_subtests(body, name, &mut out);
                        }
                    }
                }
                "method" => {
                    if let Some(name) = name_node.and_then(|n| n.utf8_text(src).ok()) {
                        let recv = node
                            .child_by_field_name("receiver")
                            .and_then(|r| find_first_descendant_text(r, "type_identifier", src));
                        let qualified =
                            recv.map_or_else(|| name.to_string(), |r| format!("{r}::{name}"));
                        let sig = node_header_before(node, src, node.child_by_field_name("body"));
                        out.push_decl(
                            DeclSpec::new(node, DeclKind::Method, name)
                                .qualified(qualified)
                                .public(go_is_exported(name) && !is_test_file)
                                .signature(sig),
                        );
                    }
                }
                "type_spec" | "type_alias" => {
                    if let Some(name) = name_node.and_then(|n| n.utf8_text(src).ok()) {
                        let kind = if tag == "type_alias" {
                            DeclKind::TypeAlias
                        } else {
                            go_type_spec_kind(node)
                        };
                        let sig = go_type_spec_signature(node, src);
                        out.push_decl(
                            DeclSpec::new(node, kind, name)
                                .public(go_is_exported(name) && !is_test_file)
                                .signature(sig),
                        );
                    }
                }
                "const_spec" | "var_spec" => {
                    let kind = if tag == "const_spec" {
                        DeclKind::Const
                    } else {
                        DeclKind::Static
                    };
                    let keyword = if tag == "const_spec" { "const" } else { "var" };
                    let sig = node
                        .utf8_text(src)
                        .ok()
                        .map(|t| format!("{keyword} {}", normalize_whitespace(t)));
                    let mut ncur = node.walk();
                    for ident in node.children_by_field_name("name", &mut ncur) {
                        if let Ok(name) = ident.utf8_text(src)
                            && name != "_"
                        {
                            out.push_decl(
                                DeclSpec::new(node, kind, name)
                                    .public(go_is_exported(name) && !is_test_file)
                                    .signature(sig.clone()),
                            );
                        }
                    }
                }
                "import" => {
                    if let Some(pkg) = path_node
                        .and_then(|path| path.utf8_text(src).ok())
                        .and_then(unquote_go_path)
                    {
                        let pkg = pkg.into_owned();
                        out.push_import(node, pkg.clone(), ImportRef::GoPackage(pkg));
                    }
                }
                _ => {}
            }
        }

        out.finish()
    }

    fn resolve_import(&self, ctx: &ImportResolveCtx<'_>, import: &ImportRef) -> Vec<String> {
        let ImportRef::GoPackage(go_pkg) = import else {
            return Vec::new();
        };
        let Some((root, manifest)) = ctx.index.go_module_for(ctx.from_file) else {
            return Vec::new();
        };
        if let Some(package) = manifest
            .module
            .as_deref()
            .and_then(|module| package_suffix(go_pkg, module))
        {
            let files = package_files(ctx, root, package);
            if !files.is_empty() {
                return files;
            }
        }
        let files = workspace_files(ctx, root, go_pkg);
        if !files.is_empty() {
            return files;
        }
        let Some((replacement, package)) = manifest.replacement_for(go_pkg) else {
            return Vec::new();
        };
        let Some(replacement_root) =
            replacement.local_root(root, ctx.index.workspace_root.as_deref())
        else {
            return Vec::new();
        };
        package_files(ctx, &replacement_root, package)
    }
}

/// Files of `go_pkg` in another module of the importer's `go.work`, when the workspace uses the
/// importing module. The longest module path that prefixes the import wins, as in Go.
fn workspace_files(ctx: &ImportResolveCtx<'_>, module_root: &str, go_pkg: &str) -> Vec<String> {
    let Some((work_dir, work)) = ctx.index.go_workspace_for(ctx.from_file) else {
        return Vec::new();
    };
    let used: Vec<String> = work
        .uses
        .iter()
        .filter_map(|dir| normalize_rel_path(work_dir, dir))
        .collect();
    if !used.iter().any(|dir| dir == module_root) {
        return Vec::new();
    }
    used.iter()
        .filter_map(|root| {
            let module = ctx.index.go_module_at(root)?.module.as_deref()?;
            Some((module.len(), root.as_str(), package_suffix(go_pkg, module)?))
        })
        .max_by_key(|(len, ..)| *len)
        .map(|(_, root, package)| package_files(ctx, root, package))
        .unwrap_or_default()
}

fn package_files(ctx: &ImportResolveCtx<'_>, root: &str, package: &str) -> Vec<String> {
    let dir = normalize_rel_path(root, package).expect("validated Go package path");
    ctx.index
        .go_package_files(&dir)
        .filter(|file| {
            *file != ctx.from_file
                && ctx.index.go_module_for(file).is_none_or(|(module, _)| {
                    module == root || !Path::new(module).starts_with(root)
                })
        })
        .map(str::to_owned)
        .collect()
}

/// A `go.work` file: the module directories its `use` directives name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct GoWork {
    uses: Vec<String>,
}

impl GoWork {
    pub(crate) fn parse(source: &str) -> Self {
        let mut work = Self::default();
        for_each_directive(source, |directive, args, _| {
            if let ("use", [dir]) = (directive, args)
                && let Some(dir) = unquote_go_string(dir)
            {
                work.uses.push(dir.into_owned());
            }
        });
        work
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct GoManifest {
    module: Option<String>,
    requires: BTreeMap<String, String>,
    replacements: BTreeMap<String, BTreeMap<String, Replacement>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Replacement {
    Local(String),
    External,
}

impl Replacement {
    fn local_root(&self, module_root: &str, workspace_root: Option<&Path>) -> Option<String> {
        let Self::Local(path) = self else {
            return None;
        };
        let target = Path::new(path);
        if target.is_absolute() {
            let target = normalize_absolute_path(target);
            let checkout = normalize_absolute_path(workspace_root?);
            let relative = target.strip_prefix(checkout).ok()?;
            return relative
                .to_str()
                .map(|path| crate::paths::normalize_repo_path(path).into_owned());
        }
        normalize_rel_path(module_root, path)
    }
}

fn normalize_absolute_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    let path = dunce::simplified(path);
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

impl GoManifest {
    pub(crate) fn module_path(&self) -> Option<&str> {
        self.module.as_deref()
    }

    pub(crate) fn parse(source: &str) -> Self {
        let mut manifest = Self::default();
        for_each_directive(source, |directive, args, in_block| {
            match (directive, args) {
                ("module", [path]) if !in_block => {
                    manifest.module = unquote_go_path(path).map(Cow::into_owned);
                }
                ("require", [path, version]) => {
                    if let Some(path) = unquote_go_path(path) {
                        manifest
                            .requires
                            .insert(path.into_owned(), (*version).to_owned());
                    }
                }
                ("replace", args) => manifest.insert_replace(args),
                _ => {}
            }
        });
        manifest
    }

    fn insert_replace(&mut self, words: &[&str]) {
        let Some(arrow) = words.iter().position(|word| *word == "=>") else {
            return;
        };
        let (old, new) = words.split_at(arrow);
        let ([path, versions @ ..], [_, target, target_versions @ ..]) = (old, new) else {
            return;
        };
        let Some(path) = unquote_go_path(path) else {
            return;
        };
        if versions.len() > 1 || target_versions.len() > 1 {
            return;
        }
        let Some(target) = unquote_go_string(target) else {
            return;
        };
        #[cfg(windows)]
        let target = if target.starts_with(".\\") || target.starts_with("..\\") {
            Cow::Owned(target.replace('\\', "/"))
        } else {
            target
        };
        let replacement = if target_versions.is_empty()
            && (Path::new(target.as_ref()).is_absolute()
                || matches!(target.as_ref(), "." | "..")
                || target.starts_with("./")
                || target.starts_with("../"))
        {
            Replacement::Local(target.into_owned())
        } else {
            Replacement::External
        };
        self.replacements
            .entry(path.into_owned())
            .or_default()
            .insert(
                versions.first().copied().unwrap_or_default().to_owned(),
                replacement,
            );
    }

    fn replacement_for<'a>(&self, import: &'a str) -> Option<(&Replacement, &'a str)> {
        std::iter::once(import)
            .chain(import.rmatch_indices('/').map(|(end, _)| &import[..end]))
            .find_map(|module| {
                let replacements = self.replacements.get(module)?;
                let replacement = self
                    .requires
                    .get(module)
                    .and_then(|version| replacements.get(version))
                    .or_else(|| replacements.get(""))?;
                Some((replacement, package_suffix(import, module)?))
            })
    }
}

fn package_suffix<'a>(import: &'a str, module: &str) -> Option<&'a str> {
    let suffix = import.strip_prefix(module)?;
    if suffix.is_empty() {
        Some(suffix)
    } else {
        suffix.strip_prefix('/').filter(|path| valid_go_path(path))
    }
}

/// Call `each` with every directive of a `go.mod` or `go.work` file: the directive, its arguments,
/// and whether it sits inside a `directive ( ... )` block, which names the directive once for
/// every line.
fn for_each_directive(source: &str, mut each: impl FnMut(&str, &[&str], bool)) {
    let mut block = None;
    for line in source.trim_start_matches('\u{feff}').lines() {
        let words = manifest_words(line);
        let (directive, args) = match words.as_slice() {
            [")"] => {
                block = None;
                continue;
            }
            [directive, "("] if block.is_none() => {
                block = Some(*directive);
                continue;
            }
            [] => continue,
            [directive, args @ ..] => {
                block.map_or((*directive, args), |block| (block, words.as_slice()))
            }
        };
        each(directive, args, block.is_some());
    }
}

/// Split manifest words while keeping quoted paths intact and recognizing only unquoted comments.
fn manifest_words(mut line: &str) -> Vec<&str> {
    let mut words = Vec::new();
    loop {
        line = line.trim_start();
        if line.is_empty() || line.starts_with("//") {
            return words;
        }
        let end = if line.starts_with(['(', ')']) {
            1
        } else if let Some(quoted) = line.strip_prefix('"') {
            let mut escaped = false;
            let Some(end) = quoted.char_indices().find_map(|(i, ch)| {
                let closes = ch == '"' && !escaped;
                escaped = ch == '\\' && !escaped;
                closes.then_some(i + 2)
            }) else {
                return Vec::new();
            };
            end
        } else {
            let code = line.split_once("//").map_or(line, |(code, _)| code);
            code.find(|ch: char| ch.is_whitespace() || matches!(ch, '(' | ')'))
                .unwrap_or(code.len())
        };
        let (word, rest) = line.split_at(end);
        words.push(word);
        line = rest;
    }
}

fn valid_go_path(path: &str) -> bool {
    path.split('/').all(|segment| {
        !matches!(segment, "" | "." | "..")
            && segment
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~' | '+'))
    })
}

fn unquote_go_path(raw: &str) -> Option<Cow<'_, str>> {
    let path = unquote_go_string(raw)?;
    valid_go_path(&path).then_some(path)
}

fn unquote_go_string(raw: &str) -> Option<Cow<'_, str>> {
    Some(if let Some(raw) = raw.strip_prefix('"') {
        let raw = raw.strip_suffix('"')?;
        if raw.contains('\\') {
            let mut chars = raw.chars();
            let mut decoded = String::new();
            while let Some(ch) = chars.next() {
                if ch != '\\' {
                    decoded.push(ch);
                    continue;
                }
                let escaped = chars.next()?;
                if matches!(escaped, '\\' | '"') {
                    decoded.push(escaped);
                    continue;
                }
                let (radix, digits, initial) = match escaped {
                    'x' => (16, 2, 0),
                    'u' => (16, 4, 0),
                    'U' => (16, 8, 0),
                    digit => (8, 2, digit.to_digit(8)?),
                };
                let value = (0..digits).try_fold(initial, |value, _| {
                    Some(value * radix + chars.next()?.to_digit(radix)?)
                })?;
                let ch = char::from_u32(value)?;
                if radix == 8 && value > u8::MAX.into() {
                    return None;
                }
                decoded.push(ch);
            }
            Cow::Owned(decoded)
        } else {
            Cow::Borrowed(raw)
        }
    } else if let Some(raw) = raw.strip_prefix('`') {
        Cow::Borrowed(raw.strip_suffix('`')?)
    } else {
        Cow::Borrowed(raw)
    })
}

fn go_is_exported(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase)
}

/// Index each `t.Run("name", func(...) {...})` under `body` as a test named the way `go test -run`
/// names it, whitespace becoming `_`: `TestContextFile::serve_existing_file`. Subtests nest.
/// Subtests named by a variable, as in table-driven tests, have no static name and are skipped.
fn push_go_subtests(body: Node<'_>, parent: &str, out: &mut SpanBuilder<'_>) {
    let src = out.source();
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if let Some((name, func)) = go_subtest(node, src) {
            let qualified = format!("{parent}::{name}");
            out.push_decl(
                DeclSpec::new(node, DeclKind::Function, &name)
                    .qualified(qualified.clone())
                    .test(true),
            );
            if let Some(inner) = func.child_by_field_name("body") {
                push_go_subtests(inner, &qualified, out);
            }
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
}

/// The subtest name and function of a `x.Run("name", func(...) {...})` call.
fn go_subtest<'a>(call: Node<'a>, src: &[u8]) -> Option<(String, Node<'a>)> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "selector_expression"
        || function
            .child_by_field_name("field")
            .and_then(|field| field.utf8_text(src).ok())
            != Some("Run")
    {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut args = arguments.named_children(&mut cursor);
    let literal = args.next()?;
    let func = args.next().filter(|func| func.kind() == "func_literal")?;
    if !matches!(
        literal.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    let name: String = unquote_go_string(literal.utf8_text(src).ok()?)?
        .chars()
        .map(|ch| if ch.is_whitespace() { '_' } else { ch })
        .collect();
    (!name.is_empty() && !name.contains("::")).then_some((name, func))
}

/// The file's `package` clause.
fn package_clause(root: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .find(|child| child.kind() == "package_clause")
}

/// The name a `package` clause declares.
fn go_package_name<'a>(clause: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    find_first_descendant_text(clause, "package_identifier", src)
}

fn is_go_top_level(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(parent) = cur {
        match parent.kind() {
            "source_file" => return true,
            "type_declaration" | "const_declaration" | "var_declaration" | "var_spec_list"
            | "import_declaration" | "import_spec_list" => cur = parent.parent(),
            _ => return false,
        }
    }
    false
}

fn go_type_spec_kind(spec: Node<'_>) -> DeclKind {
    match spec.child_by_field_name("type").map(|t| t.kind()) {
        Some("struct_type") => DeclKind::Struct,
        Some("interface_type") => DeclKind::Interface,
        _ => DeclKind::TypeAlias,
    }
}

fn go_type_spec_signature(spec: Node<'_>, src: &[u8]) -> Option<String> {
    let end = spec
        .child_by_field_name("type")
        .and_then(|t| {
            let mut cursor = t.walk();
            t.children(&mut cursor)
                .find(|c| c.kind() == "field_declaration_list" || c.kind() == "{")
                .map(|c| c.start_byte())
        })
        .unwrap_or_else(|| spec.end_byte());
    let header = std::str::from_utf8(&src[spec.start_byte()..end]).ok()?;
    Some(format!("type {}", normalize_whitespace(header)))
}
