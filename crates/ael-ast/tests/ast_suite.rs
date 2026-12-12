use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ael_ast::langs::typescript::ts_external_specifier;
use ael_ast::{
    AnchorTarget, CHeader, CLang, ImportRef, ImportResolveCtx, LanguageId, LanguageSpec,
    PythonImport, PythonLang, RepoPath, ResolvedImportTarget, RustLang, SymbolIndex,
    SymbolKind as K, SymbolSpan, TypeScriptLang, extract_labels, extract_symbols,
};
use ael_testkit::TestRepo;
use rstest::rstest;

/// Verify declarations via compact whitespace-separated specs:
/// `+Kind:Qual` (public), `-Kind:Qual` (private), `Kind:Qual` (any visibility), `!name` (absent).
fn assert_decls(syms: &[SymbolSpan], spec: &str) {
    for token in spec.split_whitespace() {
        if let Some(absent) = token.strip_prefix('!') {
            assert!(
                !syms.iter().any(|s| s.name == absent),
                "unexpected symbol `{absent}` in {syms:?}"
            );
            continue;
        }
        let (is_pub, rest) = if let Some(r) = token.strip_prefix('+') {
            (Some(true), r)
        } else if let Some(r) = token.strip_prefix('-') {
            (Some(false), r)
        } else {
            (None, token)
        };
        let (kind_str, qualified) = rest
            .split_once(':')
            .unwrap_or_else(|| panic!("invalid decl spec `{token}`"));
        assert!(
            syms.iter().any(|s| {
                format!("{:?}", s.kind()) == kind_str
                    && s.qualified == qualified
                    && is_pub.is_none_or(|p| s.is_public() == p)
            }),
            "missing decl `{token}` in {syms:?}"
        );
    }
}

fn find_sym<'a>(syms: &'a [SymbolSpan], kind: K, name: &str) -> &'a SymbolSpan {
    syms.iter()
        .find(|s| s.kind() == kind && s.name == name)
        .unwrap_or_else(|| panic!("missing ({kind:?}, {name}) in {syms:?}"))
}

fn index_with(files: &[(&str, &str)]) -> SymbolIndex {
    let mut index = SymbolIndex::default();
    for &(path, src) in files {
        index.insert(path, src);
    }
    index
}

/// Same as [`index_with`], but materialized in a temp repo so `SymbolIndex::build` sees real
/// mtimes/git state and can apply `ignored` barrel patterns.
fn repo_index(files: &[(&str, &str)], ignored: &[&str]) -> SymbolIndex {
    let repo = TestRepo::non_git();
    for (path, src) in files {
        repo.write(path, src);
    }
    let ignored: Vec<String> = ignored.iter().map(|path| (*path).to_string()).collect();
    SymbolIndex::build(repo.root(), &ignored)
}

fn resolved_imports(index: &SymbolIndex, file: &str) -> Vec<Vec<String>> {
    index
        .file_imports(file)
        .map(|imp| index.resolve_import_targets(imp))
        .collect()
}

fn assert_blake3_hex(hash: Option<&str>) {
    let h = hash.expect("expected BLAKE3 hash");
    assert_eq!(h.len(), 64, "expected 64-char hex digest, got {h}");
    assert!(h.bytes().all(|b| b.is_ascii_hexdigit()), "non-hex: {h}");
}

fn canonicals(spans: &[&SymbolSpan]) -> Vec<String> {
    let mut out: Vec<String> = spans
        .iter()
        .map(|s| s.canonical_name().into_owned())
        .collect();
    out.sort();
    out
}

fn words(spec: &str) -> Vec<String> {
    spec.split_whitespace().map(str::to_string).collect()
}

/// `|` separates imports, whitespace the resolved target files of one import.
fn import_spec(spec: &str) -> Vec<Vec<String>> {
    spec.split('|').map(words).collect()
}

/// Compare the resolved target files of every import in `file` against an [`import_spec`].
fn assert_imports(index: &SymbolIndex, file: &str, spec: &str) {
    assert_eq!(resolved_imports(index, file), import_spec(spec), "{file}");
}

/// One resolved import target: file plus the first re-export hop it crossed.
type DetailedTarget = (String, Option<(String, usize)>);

/// Compact expectation spec for `resolve_import_targets_detailed`: `|` imports, `file@barrel:line` hops.
fn parse_target_spec(spec: &str) -> Vec<Vec<DetailedTarget>> {
    spec.split('|')
        .map(|import| {
            import
                .split_whitespace()
                .map(|target| match target.split_once('@') {
                    Some((file, hop)) => {
                        let (barrel, line) = hop.rsplit_once(':').expect("barrel:line hop");
                        (
                            file.to_string(),
                            Some((barrel.to_string(), line.parse().expect("hop line"))),
                        )
                    }
                    None => (target.to_string(), None),
                })
                .collect()
        })
        .collect()
}

/// Every `resolve_import_targets_detailed` result of `file`, one inner vec per import.
fn detailed_targets(index: &SymbolIndex, file: &str) -> Vec<Vec<DetailedTarget>> {
    index
        .file_imports(file)
        .map(|import| {
            index
                .resolve_import_targets_detailed(import)
                .into_iter()
                .map(|target| (target.file, target.via_reexport))
                .collect()
        })
        .collect()
}

/// Compare the detailed resolution of every import in `file`; targets of one import are unordered.
fn assert_detailed_imports(index: &SymbolIndex, file: &str, spec: &str) {
    let mut got = detailed_targets(index, file);
    let mut want = parse_target_spec(spec);
    for targets in got.iter_mut().chain(want.iter_mut()) {
        targets.sort();
    }
    assert_eq!(got, want, "{file}");
}

/// Expands `HOLE(<expr>)` into an ignored facade's default re-export of `./private/handler`.
const DEFAULT_HOLE: &str = "import { h } from './private/handler';\nexport default";

/// Index one consumer file plus `files`, treating `ignored` files as verification-only barrels.
fn consumer_index(
    consumer: (&str, &str),
    files: &[(&str, &str)],
    ignored: &[(&str, &str)],
) -> SymbolIndex {
    let mut all = vec![consumer];
    all.extend_from_slice(files);
    let mut index = index_with(&all);
    for &(file, source) in ignored {
        index.insert_verification_only(file, source);
    }
    index
}

/// A git-backed repo with `files` written, so `go.mod` parsing sees real module boundaries.
fn go_mod_repo(files: &[(&str, &str)]) -> TestRepo {
    let repo = TestRepo::new();
    for (path, source) in files {
        repo.write(path, source);
    }
    repo
}

/// Rust `module_path` derivation and declaration headers collapsed to their one-line form.
#[test]
fn derives_rust_module_paths_and_normalizes_declaration_headers() {
    for (file, module) in [
        ("src/lib.rs", "crate"),
        ("src/main.rs", "crate"),
        ("src/graph.rs", "crate::graph"),
        ("src/graph/mod.rs", "crate::graph"),
        ("src/a/b.rs", "crate::a::b"),
        ("tests/integration.rs", "tests::integration"),
    ] {
        let index = index_with(&[(file, "mod nested { fn local() {} }\n")]);
        let root = index.resolve(module).next().unwrap();
        let span = (root.kind(), root.start_line(), root.end_line());
        assert_eq!(span, (K::Module, 1, 1));
        let nested = format!("{module}::nested::local");
        let hit = index.resolve(&nested).next().unwrap();
        assert_eq!(hit.canonical_name(), nested);
        assert_eq!(index.resolve("local").count(), 1);
    }
    let normalized = extract_symbols(Path::new("./src/lib.rs"), "pub fn init() {}\n");
    assert_eq!(normalized[0].module_path, "crate");
    assert_eq!(normalized[0].file.as_str(), "src/lib.rs");
    let source = "use crate::x;\npub struct Api<T> { value: T }\nimpl<T> Api<T> {\n    pub fn run(\n        &self, n: [u8; 2]\n    ) -> u8 { n[0] }\n}";
    let syms = extract_symbols(Path::new("api.rs"), source);
    let headers: Vec<_> = syms.iter().map(SymbolSpan::signature).collect();
    let expected = [
        None,
        None,
        Some("pub struct Api<T>"),
        Some("pub fn run(&self, n: [u8; 2]) -> u8"),
    ];
    assert_eq!(headers, expected);
}

#[test]
fn extracts_rust_enriched_kinds_and_skips_function_locals() {
    let src = r#"
use crate::error::LockResultExt;
use crate::tree_store::page_store::{header, page_manager};
pub const MAX_PAGES: usize = 1024;
pub static ENGINE_STATE: u64 = 0;
pub struct Database<B> { backend: B }
pub enum Mode { Read, Write }
pub trait Storage { fn sync(&self); }
pub type PageId = u64;
impl<B> Database<B> {
    pub const VERSION: u32 = 1;
    pub fn open() {
        const LOCAL_ONLY: usize = 9;
        fn inner_local() {}
        let _ = LOCAL_ONLY;
        inner_local();
    }
    pub fn compact(&mut self) {}
}
impl Drop for Database<()> { fn drop(&mut self) {} }
#[test]
fn test_smoke() {}
pub fn helper() {}
"#;
    let syms = extract_symbols(Path::new("src/db.rs"), src);
    assert_decls(
        &syms,
        "+Struct:Database +Enum:Mode +Trait:Storage Method:Storage::sync +TypeAlias:PageId \
         +Const:MAX_PAGES +Const:Database::VERSION +Static:ENGINE_STATE \
         Method:Database::open Method:Database::compact Method:Database::drop \
         +Function:helper Function:test_smoke !LOCAL_ONLY !inner_local",
    );
    assert!(!find_sym(&syms, K::Function, "helper").is_test());
    assert!(find_sym(&syms, K::Function, "test_smoke").is_test());

    // `use ...::{a, b}` keeps one import span per name, and the plain path keeps the full path.
    let imports: Vec<_> = syms.iter().filter(|s| s.kind() == K::Import).collect();
    for expected in [
        "crate::error::LockResultExt",
        "crate::tree_store::page_store::header",
    ] {
        assert!(imports.iter().any(|s| {
            s.import_ref() == Some(&ImportRef::RustPath(expected.to_string()))
                && (expected != "crate::error::LockResultExt" || s.qualified == expected)
        }));
    }
}

#[test]
fn extracts_c_modules_functions_types_values_and_includes() {
    let header = r#"
#ifndef AOF_H
#define AOF_H
#include <stdint.h>
#include "storage/wal.h"
#define AOF_MAX_BATCH 128
typedef struct AofEntry { uint64_t seq; } AofEntry;
typedef struct { int fd; } AofHandle;
enum AofMode { AOF_SYNC, AOF_ASYNC };
union AofValue { int i; double d; };
extern const int AOF_VERSION;
extern int aof_global_fd;
int aof_open(const char *path);
static inline int aof_is_open(int fd) { return fd >= 0; }
int *(*aof_callback(int kind))[4];
#endif
"#;
    let h_syms = extract_symbols(Path::new("include/aof.h"), header);
    assert_eq!(
        (h_syms[0].kind(), h_syms[0].module_path.as_str()),
        (K::Module, "include::aof")
    );

    let types: Vec<_> = h_syms.iter().filter(|s| s.kind().is_type()).collect();
    assert_eq!(
        types.iter().filter(|t| t.name == "AofEntry").count(),
        1,
        "typedef struct AofEntry must be deduplicated: {types:?}"
    );
    assert!(types.iter().all(|t| t.is_public()));
    assert_decls(
        &h_syms,
        // Include guard `#define AOF_H` has no value and is excluded; `#define AOF_MAX_BATCH 128` is Const.
        "+Struct:AofEntry +TypeAlias:AofHandle +Enum:AofMode +Struct:AofValue \
         Const:AOF_MAX_BATCH Const:AOF_VERSION Static:aof_global_fd \
         +Function:aof_open -Function:aof_is_open Function:aof_callback !AOF_H",
    );
    assert_eq!(
        find_sym(&h_syms, K::Function, "aof_open").signature(),
        Some("int aof_open(const char *path)")
    );

    let imports: Vec<_> = h_syms
        .iter()
        .filter(|s| s.kind() == K::Import)
        .map(|s| (s.qualified.as_str(), s.import_ref().cloned()))
        .collect();
    assert_eq!(
        imports,
        vec![
            (
                "<stdint.h>",
                Some(ImportRef::CHeader(CHeader::System {
                    path: "stdint.h".into()
                }))
            ),
            (
                "storage/wal.h",
                Some(ImportRef::CHeader(CHeader::Local {
                    path: "storage/wal.h".into()
                }))
            ),
        ]
    );

    let c_src = r#"
#include "include/aof.h"
struct InternalState { int x; };
static void helper(void) {}
int aof_append(
    int fd,
    const void *buf
) {
    int local_var = 42;
    return local_var;
}
void test_aof_roundtrip(void) {}
"#;
    let c_syms = extract_symbols(Path::new("src/aof.c"), c_src);
    assert_eq!(c_syms[0].module_path, "src::aof");
    assert_decls(
        &c_syms,
        "-Struct:InternalState -Function:helper +Function:aof_append Function:test_aof_roundtrip !local_var",
    );

    let append = find_sym(&c_syms, K::Function, "aof_append");
    assert!(!append.is_test());
    assert_eq!(
        append.signature(),
        Some("int aof_append(int fd, const void *buf)")
    );
    assert!(find_sym(&c_syms, K::Function, "test_aof_roundtrip").is_test());
    assert_eq!(
        extract_symbols(Path::new("kv.c"), "int main(void) { return 0; }")[0].module_path,
        "kv"
    );
}

#[test]
fn extracts_typescript_go_and_python_enriched_kinds() {
    let cases = [
        (
            "src/engine.ts",
            r#"
import { dep } from './dep';
export const DEFAULT_PORT = 8080;
export let activeCount = 0;
export const runArrow = (x: number): number => x + 1;
export interface Store { get(k: string): string; }
export type Key = string;
export enum Status { Ready, Closed }
export class Engine {
    constructor() {}
    public start(): void {}
    private stop(): void {}
    #secret(): void {}
}
"#,
            "+Const:DEFAULT_PORT +Static:activeCount +Function:runArrow +Interface:Store \
             +TypeAlias:Key +Enum:Status +Class:Engine +Method:Engine::start \
             -Method:Engine::stop -Method:Engine::#secret !constructor",
        ),
        (
            "pkg/store/engine.go",
            r#"
package store
import (
    "fmt"
    "github.com/acme/app/pkg/wal"
)
const MaxBatch = 64
var GlobalRegistry = map[string]int{}
var _ Reader = (*Engine)(nil)
type Reader interface { Read() error }
type Engine struct { id int }
type EngineID = string
func NewEngine() *Engine { return &Engine{} }
func (e *Engine) Close() error { return nil }
"#,
            "+Const:MaxBatch +Static:GlobalRegistry +Interface:Reader +Struct:Engine \
             +TypeAlias:EngineID +Function:NewEngine +Method:Engine::Close !_",
        ),
        (
            "app/service.py",
            r#"
from pkg import util
MAX_RETRIES = 3
cache_state = {}
type UserId = int
class Service:
    def serve(self):
        inner_const = 1
        return inner_const
    def _internal(self):
        pass
def entrypoint():
    pass
"#,
            "+Const:MAX_RETRIES +Static:cache_state +TypeAlias:UserId +Class:Service \
             +Method:Service::serve -Method:Service::_internal +Function:entrypoint !inner_const",
        ),
    ];

    for (path, src, spec) in cases {
        let syms = extract_symbols(Path::new(path), src);
        assert_decls(&syms, spec);
        if path.ends_with(".go") {
            let wal = ImportRef::GoPackage("github.com/acme/app/pkg/wal".into());
            assert!(
                syms.iter()
                    .any(|s| s.kind() == K::Import && s.import_ref() == Some(&wal))
            );
        }
    }
}

#[test]
fn extracts_labels_across_languages_and_ignores_strings() {
    type LabelCase<'a> = (&'a str, &'a str, &'a [(&'a str, usize)]);
    let cases: &[LabelCase<'_>] = &[
        (
            "src/demo.rs",
            "\n// @ael-label top.rust:1\npub fn demo() {\n    let s = \"// @ael-label not-a-comment\";\n    /* multi-line\n     * @ael-label inner_rust-label\n     */\n    let _ = s;\n}\n",
            &[("top.rust:1", 2), ("inner_rust-label", 6)],
        ),
        (
            "src/demo.c",
            "\n// @ael-label c.top\nint f(void) {\n    const char *s = \"/* @ael-label fake */\";\n    /* @ael-label c.inner:2 */\n    return s != 0;\n}\n",
            &[("c.top", 2), ("c.inner:2", 5)],
        ),
        (
            "app/auth.py",
            "# @ael-label py.auth\ns = '# @ael-label fake'\n",
            &[("py.auth", 1)],
        ),
        (
            "src/app.ts",
            "// @ael-label ts.boundary\nconst s = '// @ael-label fake';\n",
            &[("ts.boundary", 1)],
        ),
        (
            "pkg/p.go",
            "package p\n// @ael-label go.lock\nvar s = \"// @ael-label fake\"\n",
            &[("go.lock", 2)],
        ),
    ];

    for &(path, src, expected) in cases {
        let got: Vec<_> = extract_labels(Path::new(path), src)
            .into_iter()
            .map(|l| {
                assert!(l.scope_hash.is_some(), "missing scope_hash for `{}`", l.tag);
                (l.file, l.tag, l.line)
            })
            .collect();
        let want: Vec<_> = expected
            .iter()
            .map(|&(tag, line)| (RepoPath::new(path), tag.to_string(), line))
            .collect();
        assert_eq!(got, want);
    }

    // AST scope_hash across all 5 languages ignores comments/whitespace and unrelated functions,
    // but detects wrapping labeled statements in a conditional bypass.
    let scope_cases = [
        (
            "src/batch.rs",
            "pub fn commit(skip: bool) {\n    // @ael-label guard\n    write_wal();\n}\npub fn other() -> i32 { 1 }\n",
            "pub fn commit(skip: bool) {\n    // @ael-label guard\n    // harmless comment\n    write_wal() ;\n}\npub fn other() -> i32 { 2 }\n",
            "pub fn commit(skip: bool) {\n    if !skip {\n        // @ael-label guard\n        write_wal();\n    }\n}\npub fn other() -> i32 { 1 }\n",
        ),
        (
            "src/batch.c",
            "void commit(int skip) {\n    // @ael-label guard\n    write_wal();\n}\nint other(void) { return 1; }\n",
            "void commit(int skip) {\n    // @ael-label guard\n    /* comment */\n    write_wal() ;\n}\nint other(void) { return 2; }\n",
            "void commit(int skip) {\n    if (!skip) {\n        // @ael-label guard\n        write_wal();\n    }\n}\nint other(void) { return 1; }\n",
        ),
        (
            "src/batch.ts",
            "export function commit(skip: boolean) {\n  // @ael-label guard\n  writeWal();\n}\nexport function other() { return 1; }\n",
            "export function commit(skip: boolean) {\n  // @ael-label guard\n  /* note */\n  writeWal() ;\n}\nexport function other() { return 2; }\n",
            "export function commit(skip: boolean) {\n  if (!skip) {\n    // @ael-label guard\n    writeWal();\n  }\n}\nexport function other() { return 1; }\n",
        ),
        (
            "pkg/batch.go",
            "package p\nfunc commit(skip bool) {\n\t// @ael-label guard\n\twriteWal()\n}\nfunc other() int { return 1 }\n",
            "package p\nfunc commit(skip bool) {\n\t// @ael-label guard\n\t// harmless\n\twriteWal()\n}\nfunc other() int { return 2 }\n",
            "package p\nfunc commit(skip bool) {\n\tif !skip {\n\t\t// @ael-label guard\n\t\twriteWal()\n\t}\n}\nfunc other() int { return 1 }\n",
        ),
        (
            "app/batch.py",
            "def commit(skip):\n    # @ael-label guard\n    write_wal()\ndef other():\n    return 1\n",
            "def commit(skip):\n    # @ael-label guard\n    # harmless\n    write_wal()\ndef other():\n    return 2\n",
            "def commit(skip):\n    if not skip:\n        # @ael-label guard\n        write_wal()\ndef other():\n    return 1\n",
        ),
    ];
    for (file, base, reformatted, bypassed) in scope_cases {
        let hash_of = |src| extract_labels(Path::new(file), src)[0].scope_hash.clone();
        let (h_base, h_fmt, h_bypass) = (hash_of(base), hash_of(reformatted), hash_of(bypassed));
        assert_blake3_hex(h_base.as_deref());
        assert_eq!(
            h_base, h_fmt,
            "{file}: comments/whitespace must not change scope_hash"
        );
        assert_ne!(
            h_base, h_bypass,
            "{file}: conditional bypass must change scope_hash"
        );
    }
}

#[test]
fn verification_index_and_scoped_labels_work_across_ignored_paths() {
    let dir = TestRepo::non_git();
    dir.write(
        "src/engine.c",
        "// @ael-label engine_bounds\nint engine_run(void) { return 0; }\n",
    )
    .write(
        "src/other.rs",
        "// @ael-label engine_bounds\npub fn other() {}\n",
    )
    .write("tests/test_engine.c", "void test_smoke(void) {}\n")
    .write("tests/spec.rs", "#[test]\nfn rust_smoke() {}\n");

    let index = SymbolIndex::build(dir.root(), &["tests/**".to_string()]);
    for (file, name) in [
        (Some("tests/test_engine.c"), "test_smoke"),
        (None, "tests::spec::rust_smoke"),
    ] {
        assert_eq!(index.resolve_verification_target_in(file, name).len(), 1);
    }
    assert!(index.has_source() && index.labels().len() == 2);

    let scoped = BTreeSet::from(["src/engine.c".to_string()]);
    let matches = index.resolve_label(&scoped, "engine_bounds");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].file.as_str(), "src/engine.c");

    // `resolve_label` matches tags literally without splitting on `#`, and `@ael-label` allows `#`.
    assert!(
        index
            .resolve_label(&scoped, "src/other.rs#engine_bounds")
            .is_empty()
    );

    let issue_index = index_with(&[(
        "src/issue.rs",
        "// @ael-label issue#123\npub fn handle_issue() {}\n",
    )]);
    let issue_scoped = BTreeSet::from(["src/issue.rs".to_string()]);
    let issue_matches = issue_index.resolve_label(&issue_scoped, "issue#123");
    assert_eq!(issue_matches.len(), 1);
    assert_eq!(
        (
            issue_matches[0].tag.as_str(),
            issue_matches[0].file.as_str()
        ),
        ("issue#123", "src/issue.rs")
    );
    assert_eq!(
        issue_index
            .resolve_label(&BTreeSet::new(), "issue#123")
            .len(),
        1
    );
}

#[test]
fn rejects_out_of_repo_relative_imports_and_resolves_repo_root_ts_index() {
    let index = index_with(&[
        ("index.ts", "export function rootFn() {}\n"),
        ("shared/index.ts", "export function sharedTs() {}\n"),
        ("shared/__init__.py", "def shared_py(): pass\n"),
        ("shared.h", "void shared_c(void);\n"),
        (
            "src/client.ts",
            "import { sharedTs } from '../../shared';\nimport { rootFn } from '..';\nexport function c() { return [sharedTs, rootFn]; }\n",
        ),
        (
            "src/client.py",
            "from ...shared import shared_py\nfrom ..shared import shared_py as ok_py\ndef c(): return ok_py\n",
        ),
        (
            "src/client.c",
            "#include \"../../shared.h\"\n#include \"../shared.h\"\nvoid cc(void) {}\n",
        ),
    ]);

    assert_eq!(
        resolved_imports(&index, "src/client.ts"),
        vec![Vec::<String>::new(), vec!["index.ts".to_string()]]
    );
    assert_eq!(
        resolved_imports(&index, "src/client.c"),
        vec![Vec::<String>::new(), vec!["shared.h".to_string()]]
    );
    let py_targets = |pred: fn(&str) -> bool| -> BTreeSet<String> {
        index
            .file_imports("src/client.py")
            .filter(|s| pred(&s.name))
            .flat_map(|s| index.resolve_import_targets(s))
            .collect()
    };
    assert!(py_targets(|n| n.starts_with("...")).is_empty());
    assert_eq!(
        py_targets(|n| n.starts_with("..") && !n.starts_with("...")),
        BTreeSet::from(["shared/__init__.py".to_string()])
    );
}

#[test]
fn language_import_resolution_precedence_and_disambiguation() {
    let mut index = SymbolIndex::default();
    let files = "src/api.ts src/api/index.ts src/api2/index.tsx src/client/app.ts pkg.py \
                 pkg/__init__.py app/call.py r1/shared/__init__.py r2/shared/__init__.py \
                 consumer/main.py src/lib.rs src/a/mod.rs src/a/sub.rs src/b.rs a/helper.h \
                 z/helper.h z/work.c x/work.c include/unique.h";
    for file in files.split_whitespace() {
        index.insert(file, "");
    }
    let check = |lang: &dyn LanguageSpec, cases: &[(&str, ImportRef, &str)]| {
        for (from_file, import, expected) in cases {
            let ctx = ImportResolveCtx {
                from_file,
                module_path: &index.file(from_file)[0].module_path,
                index: &index,
            };
            let got = lang.resolve_import(&ctx, import);
            assert_eq!(got, words(expected), "{from_file} {import:?}");
        }
    };
    let ts_rel = |raw: &str, norm: &str| ImportRef::RelativePath {
        raw: raw.into(),
        normalized: Some(RepoPath::new(norm)),
    };
    let c_loc = |p: &str| ImportRef::CHeader(CHeader::Local { path: p.into() });
    let c_sys = |p: &str| ImportRef::CHeader(CHeader::System { path: p.into() });
    let py_abs = |p: &str| ImportRef::PythonModule(PythonImport::Absolute { path: p.into() });
    let rs_path = |p: &str| ImportRef::RustPath(p.into());

    // TypeScript: an exact file wins, then a `.tsx` directory index.
    check(
        &TypeScriptLang,
        &[
            (
                "src/client/app.ts",
                ts_rel("../api", "src/api"),
                "src/api.ts",
            ),
            (
                "src/client/app.ts",
                ts_rel("../api2", "src/api2"),
                "src/api2/index.tsx",
            ),
        ],
    );
    // C: local-relative includes beat workspace include roots; system headers stay external.
    check(
        &CLang,
        &[
            ("z/work.c", c_loc("helper.h"), "z/helper.h"),
            ("x/work.c", c_loc("helper.h"), ""),
            ("x/work.c", c_loc("unique.h"), "include/unique.h"),
            ("x/work.c", c_sys("stdint.h"), ""),
        ],
    );
    // Python: `pkg/__init__.py` over `pkg.py`; multi-root ambiguity resolves to nothing.
    check(
        &PythonLang,
        &[("app/call.py", py_abs("pkg"), "pkg/__init__.py")],
    );
    check(&PythonLang, &[("consumer/main.py", py_abs("shared"), "")]);
    // Rust: `crate::`, `self::` and `super::` resolve; stdlib paths stay external.
    check(
        &RustLang,
        &[
            ("src/a/sub.rs", rs_path("crate::b::Item"), "src/b.rs"),
            ("src/a/mod.rs", rs_path("self::sub::Thing"), "src/a/sub.rs"),
            ("src/a/sub.rs", rs_path("super::super::b::Item"), "src/b.rs"),
            ("src/a/sub.rs", rs_path("std::collections::BTreeMap"), ""),
        ],
    );

    // `use crate::ROOT_LIMIT` resolves to the defining file and to scoped Const anchors.
    let rs_index = index_with(&[
        ("src/lib.rs", "pub const ROOT_LIMIT: usize = 10;\n"),
        ("src/worker.rs", "use crate::ROOT_LIMIT;\npub fn run() {}\n"),
    ]);
    assert_imports(&rs_index, "src/worker.rs", "src/lib.rs");
    let owned = BTreeSet::from(["src/lib.rs".to_string()]);
    assert_eq!(rs_index.resolve_scoped(&owned, "ROOT_LIMIT").len(), 1);
    assert_eq!(
        rs_index
            .resolve_scoped(&owned, "src/lib.rs#ROOT_LIMIT")
            .len(),
        1
    );
}

#[test]
fn handles_barrel_reexports_go_blocks_py_relative_and_rust_inline_mod_imports() {
    let index = index_with(&[
        ("src/index.ts", "export { helper } from './helper';\n"),
        ("src/helper.ts", "export function helper() {}\n"),
        (
            "src/user.ts",
            "import { helper } from '.';\nexport const X = helper;\n",
        ),
        (
            "pkg/cfg/cfg.go",
            "package cfg\nconst (\n    A = 1\n    B = 2\n)\nvar (\n    State int\n    _ = 0\n)\n",
        ),
        (
            "pkg/cfg/cfg_test.go",
            "package cfg\nfunc TestCfg(t *int) {}\n",
        ),
        ("pkg/__init__.py", "def init_fn(): pass\n"),
        ("pkg/sibling.py", "def sib(): pass\n"),
        (
            "pkg/mod.py",
            "from . import sibling\nclass C:\n    @staticmethod\n    def make(): pass\n",
        ),
        ("src/other.rs", "pub struct Thing;\n"),
        (
            "src/host.rs",
            "use crate::other::{self, Thing as T};\nmod nested {\n    use super::super::other::Thing;\n}\n",
        ),
    ]);

    for (file, want) in [
        ("src/index.ts", vec![vec!["src/helper.ts"]]),
        ("src/user.ts", vec![vec!["src/helper.ts"]]),
        ("src/host.rs", vec![vec!["src/other.rs"]; 3]),
    ] {
        assert_eq!(resolved_imports(&index, file), want, "{file}");
    }

    assert_decls(
        index.file("pkg/cfg/cfg.go"),
        "Const:A Const:B Static:State !_",
    );
    let test_cfg = find_sym(index.file("pkg/cfg/cfg_test.go"), K::Function, "TestCfg");
    assert!(test_cfg.is_test() && !test_cfg.is_public());

    let py_rel_targets: BTreeSet<String> = resolved_imports(&index, "pkg/mod.py")
        .into_iter()
        .flatten()
        .collect();
    assert!(
        py_rel_targets.contains("pkg/sibling.py") && py_rel_targets.contains("pkg/__init__.py")
    );
    assert_decls(index.file("pkg/mod.py"), "Method:C::make");
}

#[test]
fn rust_skips_cfg_test_imports_while_preserving_test_functions() {
    let index = index_with(&[
        ("src/tx.rs", "pub struct Tx;\n"),
        ("src/store.rs", "pub struct Store;\n"),
        (
            "src/db.rs",
            "use crate::store::Store;\npub fn open() {}\n#[cfg(test)]\nuse crate::tx::Tx as DirectTestImport;\n#[cfg(test)]\nmod tests {\n    use crate::tx::Tx;\n    #[test]\n    fn opens_with_tx() {}\n}\n",
        ),
    ]);

    let targets: Vec<String> = resolved_imports(&index, "src/db.rs")
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(targets, vec!["src/store.rs"]);
    assert!(
        index
            .file("src/db.rs")
            .iter()
            .any(|s| s.is_test() && s.canonical_name() == "crate::db::tests::opens_with_tx")
    );
}

#[test]
fn ts_class_fields_getters_and_vitest_case_names() {
    let source = "export class Context {\n    bodyCache: Record<string, unknown> = {}\n    json = (data: unknown) => data\n    get res(): string { return \"\" }\n    set res(v: string) {}\n}\n";
    let syms = extract_symbols(Path::new("src/context.ts"), source);
    for qualified in ["Context::bodyCache", "Context::json"] {
        assert!(
            syms.iter()
                .any(|s| s.qualified == qualified && s.is_public())
        );
    }
    for qualified in ["Context::res", "Context::set_res"] {
        let count = syms.iter().filter(|s| s.qualified == qualified).count();
        assert_eq!(count, 1, "{qualified}");
    }
    let source = "describe('JWT middleware', () => {\n    it('rejects alg mismatch', () => {})\n    test('accepts valid HS256 token', () => {})\n})\n";
    let syms = extract_symbols(Path::new("src/middleware/jwt/index.test.ts"), source);
    let names = [
        "jwt_middleware::rejects_alg_mismatch",
        "jwt_middleware::accepts_valid_hs256_token",
    ];
    for qualified in names {
        assert!(syms.iter().any(|s| s.is_test() && s.qualified == qualified));
    }
}

#[test]
fn c_distinguishes_prototypes_externs_and_forward_decls_from_definitions() {
    let header = "typedef struct redisServer redisServer;\nextern struct redisServer server;\nvoid setKey(int db, const char *key);\n";
    let source = "struct redisServer { int port; };\nstruct redisServer server;\nstatic void helper(void);\nstatic void helper(void) {}\nvoid setKey(int db, const char *key) { (void)db; (void)key; }\n";
    let header_syms = extract_symbols(Path::new("src/server.h"), header);
    let source_syms = extract_symbols(Path::new("src/db.c"), source);
    let defines = |syms: &[SymbolSpan], name: &str, expected: bool| {
        syms.iter()
            .any(|s| s.name == name && s.is_definition() == expected)
    };
    for name in ["redisServer", "server", "setKey"] {
        assert!(defines(&header_syms, name, false), "{name}");
        assert!(defines(&source_syms, name, true), "{name}");
    }
    let helper_syms: Vec<_> = source_syms.iter().filter(|s| s.name == "helper").collect();
    let helpers: Vec<_> = helper_syms.iter().map(|s| s.is_definition()).collect();
    assert_eq!(helpers, [false, true], "prototype then definition");
}

#[test]
fn symbol_span_body_hash_ignores_comments_and_whitespace_but_detects_token_changes() {
    let cases = [
        (
            "src/lib.rs",
            "compute",
            "pub fn compute(x: i32) -> i32 {\n    let y = x + 1;\n    y * 2\n}\n",
            "pub fn compute(x: i32) -> i32 {\n    // leading\n    let   y   =   x + 1 ;\n    /* block */\n    y * 2\n}\n",
            "pub fn compute(x: i32) -> i32 {\n    let y = x + 2;\n    y * 2\n}\n",
        ),
        (
            "src/lib.c",
            "compute",
            "int compute(int x) {\n    int y = x + 1;\n    return y * 2;\n}\n",
            "int compute(int x) {\n    // note\n    int   y = x + 1 ;\n    /* block */\n    return y * 2;\n}\n",
            "int compute(int x) {\n    int y = x + 2;\n    return y * 2;\n}\n",
        ),
        (
            "src/lib.ts",
            "compute",
            "export function compute(x: number): number {\n  const y = x + 1;\n  return y * 2;\n}\n",
            "export function compute(x: number): number {\n  // note\n  const   y = x + 1 ;\n  /* block */\n  return y * 2;\n}\n",
            "export function compute(x: number): number {\n  const y = x + 2;\n  return y * 2;\n}\n",
        ),
        (
            "pkg/lib.go",
            "compute",
            "package p\nfunc compute(x int) int {\n\ty := x + 1\n\treturn y * 2\n}\n",
            "package p\nfunc compute(x int) int {\n\t// note\n\ty := x + 1\n\t/* block */\n\treturn y * 2\n}\n",
            "package p\nfunc compute(x int) int {\n\ty := x + 2\n\treturn y * 2\n}\n",
        ),
        (
            "app/lib.py",
            "compute",
            "def compute(x):\n    y = x + 1\n    return y * 2\n",
            "def compute(x):\n    # note\n    y  =  x + 1\n    return y * 2\n",
            "def compute(x):\n    y = x + 2\n    return y * 2\n",
        ),
    ];

    for (file, name, base, ws, edited) in cases {
        let find = |src: &str| {
            extract_symbols(Path::new(file), src)
                .into_iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("{file}: missing symbol {name}"))
        };
        let (b, w, e) = (find(base), find(ws), find(edited));
        assert_blake3_hex(b.body_hash());
        assert_eq!(
            b.body_hash(),
            w.body_hash(),
            "{file}: comment/ws invariance"
        );
        assert_ne!(
            b.body_hash(),
            e.body_hash(),
            "{file}: token change detection"
        );
    }
}

#[test]
fn cargo_workspace_crate_imports_stay_isolated_per_member() {
    let mut index = SymbolIndex::default();
    for (member, val) in [("a", 1), ("b", 2)] {
        index.insert(
            &format!("crates/{member}/src/lib.rs"),
            &format!("pub mod util;\npub mod worker;\npub const ROOT_ITEM: u32 = {val};\nuse crate::util;\n"),
        );
        index.insert(
            &format!("crates/{member}/src/util.rs"),
            "pub fn helper() {}\n",
        );
        index.insert(
            &format!("crates/{member}/src/worker.rs"),
            "use crate::util::helper;\nuse crate::ROOT_ITEM;\npub fn run() { helper(); let _ = ROOT_ITEM; }\n",
        );
    }

    for member in ["a", "b"] {
        assert_eq!(
            index.file(&format!("crates/{member}/src/util.rs"))[0].module_path,
            format!("crates::{member}::src::util")
        );
        assert_eq!(
            resolved_imports(&index, &format!("crates/{member}/src/lib.rs")),
            vec![vec![format!("crates/{member}/src/util.rs")]]
        );
        assert_eq!(
            resolved_imports(&index, &format!("crates/{member}/src/worker.rs")),
            vec![
                vec![format!("crates/{member}/src/util.rs")],
                vec![format!("crates/{member}/src/lib.rs")],
            ]
        );
    }
}

#[test]
fn cargo_workspace_cross_crate_imports_resolve_and_ignore_external_crates() {
    let index = index_with(&[
        (
            "crates/ael-mcp/src/lib.rs",
            "pub mod server;\npub use server::McpServer;\npub struct Config;\n",
        ),
        ("crates/ael-mcp/src/server.rs", "pub struct McpServer;\n"),
        (
            "crates/ael-model/src/lib.rs",
            "pub mod graph;\npub use graph::Graph;\n",
        ),
        ("crates/ael-model/src/graph.rs", "pub struct Graph;\n"),
        ("crates/ael_engine/src/lib.rs", "pub struct Engine;\n"),
        ("packages/foo-bar/src/lib.rs", "pub mod util;\n"),
        ("packages/foo-bar/src/util.rs", "pub fn helper() {}\n"),
        (
            "crates/ael-cli/src/main.rs",
            "use ael_mcp::server::McpServer;\n\
             use ael_mcp::McpServer as ReexportedServer;\n\
             use ael_mcp;\n\
             use ::ael_model::Graph;\n\
             use ::ael_model::graph::Graph as DirectGraph;\n\
             use ::ael_engine::Engine;\n\
             use ::ael_mcp::{server::McpServer as GroupedServer, Config};\n\
             use foo_bar::util::helper;\n\
             use serde::Serialize;\n\
             use std::collections::BTreeMap;\n\
             fn main() {}\n",
        ),
    ]);

    // `ael-mcp` is reached as `ael_mcp`; third-party crates stay external.
    assert_imports(
        &index,
        "crates/ael-cli/src/main.rs",
        "crates/ael-mcp/src/server.rs \
         | crates/ael-mcp/src/lib.rs crates/ael-mcp/src/server.rs \
         | crates/ael-mcp/src/lib.rs \
         | crates/ael-model/src/graph.rs crates/ael-model/src/lib.rs \
         | crates/ael-model/src/graph.rs | crates/ael_engine/src/lib.rs \
         | crates/ael-mcp/src/server.rs | crates/ael-mcp/src/lib.rs \
         | packages/foo-bar/src/util.rs | |",
    );
    for prefix in ["crates/app/src", "src"] {
        let lib = format!("{prefix}/lib.rs");
        let main = format!("{prefix}/main.rs");
        let index = index_with(&[
            (&lib, "pub mod api { pub fn run() -> i32 { 1 } }\n"),
            (
                &main,
                "mod api { pub fn run() -> i32 { 2 } }\nuse crate::api::run;\nfn main() { let _ = run(); }\n",
            ),
        ]);
        assert_imports(&index, &main, "");
    }
}

#[test]
fn cfg_test_visibility_ts_test_literals_multi_declarators_and_go_signatures() {
    // Rust items under `#[cfg(test)]` are non-public so test helpers cannot inflate coverage.
    let source = "pub fn real_api() {}\n#[cfg(test)]\npub fn direct_test_helper() {}\n#[cfg(test)]\npub mod test_helpers {\n    pub struct FakeClock;\n    impl FakeClock { pub fn now() -> u64 { 0 } }\n    pub fn make_fixture() {}\n}\n";
    let syms = extract_symbols(Path::new("src/lib.rs"), source);
    for (name, public) in [
        ("real_api", true),
        ("direct_test_helper", false),
        ("test_helpers", false),
        ("FakeClock", false),
        ("now", false),
        ("make_fixture", false),
    ] {
        let sym = syms.iter().find(|s| s.name == name).expect(name);
        let state = (sym.is_public(), sym.is_public_declaration());
        assert_eq!(state, (public, public), "{name}");
    }

    // TypeScript test calls only count when the first argument is a string literal.
    let source = "const target = 42;\ntest(target, \"trailing string is not a test name\");\nit(123, \"also not a test name\");\nit(\"actual test case\", () => {});\n";
    let syms = extract_symbols(Path::new("tests/check.test.ts"), source);
    let names: Vec<_> = syms
        .into_iter()
        .filter(|s| s.is_test())
        .map(|s| s.qualified)
        .collect();
    assert_eq!(names, ["actual_test_case"]);

    // Multi-declarator statements get one span and hash per declarator.
    let source =
        "export const alpha = () => 1,\n    beta = () => 2;\nexport const ONE = 1,\n    TWO = 2;\n";
    let syms = extract_symbols(Path::new("src/multi.ts"), source);
    for (first, second, line) in [("alpha", "beta", 1), ("ONE", "TWO", 3)] {
        let find = |name: &str| syms.iter().find(|s| s.name == name).unwrap();
        let (a, b) = (find(first), find(second));
        let spans = (a.start_line(), a.end_line(), b.start_line(), b.end_line());
        assert_eq!(spans, (line, line, line + 1, line + 1), "{first}/{second}");
        assert_ne!(a.body_hash(), b.body_hash(), "{first}/{second}");
    }

    // Go type signatures consistently exclude the `{`.
    let source = "package p\ntype Reader interface {\n    Read() error\n}\ntype EmptyIface interface{}\ntype Engine struct {\n    id int\n}\ntype EmptyStruct struct{}\ntype Alias = string\n";
    let syms = extract_symbols(Path::new("pkg/p.go"), source);
    let expected = [
        ("Reader", "type Reader interface"),
        ("EmptyIface", "type EmptyIface interface"),
        ("Engine", "type Engine struct"),
        ("EmptyStruct", "type EmptyStruct struct"),
        ("Alias", "type Alias = string"),
    ];
    for (name, signature) in expected {
        let sym = syms.iter().find(|s| s.name == name).unwrap();
        assert_eq!(sym.signature(), Some(signature), "{name}");
    }
}

#[test]
fn anchor_suffix_and_dot_alias_matrix() {
    // `AnchorTarget::parse` splits on `#` first and preserves dots in file paths.
    for (anchor, file, name) in [
        ("a/api.ts#R.dispatch", "a/api.ts", "R.dispatch"),
        ("./a/t.py#test_login", "a/t.py", "test_login"),
    ] {
        let expected = AnchorTarget::FileScoped { file, name };
        assert_eq!(AnchorTarget::parse(anchor), expected, "{anchor}");
    }
    let files = [
        (
            "app/auth.py",
            "class Service:\n    def verify(self): pass\n    def handle(self): pass\n",
        ),
        (
            "internal/pkg.go",
            "package pkg\ntype Server struct{}\nfunc Handle() {}\nfunc (s *Server) Handle() {}\nfunc (s *Server) Serve() {}\n",
        ),
        (
            "src/api.ts",
            "export class Router { dispatch(): void {} }\n",
        ),
        ("src/c_mod.c", "int c_func(void) { return 0; }\n"),
        (
            "src/crate_mod.rs",
            "pub fn foo() {}\npub struct Service;\nimpl Service { pub fn handle(&self) {} }\n",
        ),
        (
            "src/storage/pager.rs",
            "pub fn flush() {}\npub struct Pager;\nimpl Pager { pub fn flush_page(&self) {} }\n",
        ),
        (
            "src/storage/wal.rs",
            "pub fn flush() {}\npub struct Wal;\nimpl Wal { pub fn append(&mut self) {} }\n",
        ),
        ("tests/test_auth.py", "def test_helper(): pass\n"),
    ];
    let index = index_with(&files);
    let all_owned: BTreeSet<String> = files.iter().map(|(file, _)| (*file).to_string()).collect();
    let empty_owned = BTreeSet::new();

    // (candidate, canonical matches shared by scoped and unscoped lookups)
    let matrix: &[(&str, &str)] = &[
        // Bare function and `::`-aligned suffix disambiguation (Rust).
        (
            "flush",
            "crate::storage::pager::flush crate::storage::wal::flush",
        ),
        ("pager::flush", "crate::storage::pager::flush"),
        ("wal::flush", "crate::storage::wal::flush"),
        ("Wal::append", "crate::storage::wal::Wal::append"),
        ("wal::Wal::append", "crate::storage::wal::Wal::append"),
        // Bare method names are rejected (Rust & Go).
        ("append", ""),
        ("flush_page", ""),
        ("Server.Serve", "internal::pkg::Server::Serve"),
        // Go / Python / TypeScript accept `.` and `::`; `#` scopes the lookup to one file.
        ("pkg.Handle", "internal::pkg::Handle"),
        ("pkg::Handle", "internal::pkg::Handle"),
        ("Server.Handle", "internal::pkg::Server::Handle"),
        (
            "internal/pkg.go#Server.Handle",
            "internal::pkg::Server::Handle",
        ),
        ("auth.Service.verify", "app::auth::Service::verify"),
        ("auth::Service::verify", "app::auth::Service::verify"),
        ("app/auth.py#Service.verify", "app::auth::Service::verify"),
        ("tests.test_auth", "tests::test_auth"),
        ("api.Router.dispatch", "src::api::Router::dispatch"),
        ("api::Router::dispatch", "src::api::Router::dispatch"),
        ("./src/api.ts#Router.dispatch", "src::api::Router::dispatch"),
        // Rust & C: `::` accepted, `.` rejected (scoped, unscoped, and file-scoped).
        ("crate_mod::foo", "crate::crate_mod::foo"),
        ("c_mod::c_func", "src::c_mod::c_func"),
        ("crate_mod.foo", ""),
        ("src/crate_mod.rs#crate_mod.foo", ""),
        ("c_mod.c_func", ""),
        // Polyglot isolation: `Service::handle` is Rust + Python, `Service.handle` Python only.
        (
            "Service::handle",
            "app::auth::Service::handle crate::crate_mod::Service::handle",
        ),
        ("Service.handle", "app::auth::Service::handle"),
        // Partial-segment and malformed dot runs are rejected.
        ("al::flush", ""),
        ("kg.Handle", ""),
        ("pkg..Handle", ""),
        ("pkg.Handle.", ""),
    ];
    for &(candidate, expected) in matrix {
        let want = words(expected);
        let scoped = canonicals(&index.resolve_scoped(&all_owned, candidate));
        assert_eq!(scoped, want, "resolve_scoped({candidate})");
        if !candidate.contains('#') {
            let unscoped: Vec<_> = index.resolve(candidate).collect();
            let got = canonicals(&unscoped);
            assert_eq!(got, want, "resolve({candidate})");
            let empty = canonicals(&index.resolve_scoped(&empty_owned, candidate));
            assert_eq!(empty, want, "empty({candidate})");
        }
    }

    // `resolve_scoped_in` accepts `.`/`::` inside one file and rejects Rust `.`.
    for (file, candidate, expected) in [
        (
            "src/api.ts",
            "Router.dispatch",
            "src::api::Router::dispatch",
        ),
        ("src/crate_mod.rs", "Service.handle", ""),
    ] {
        let got = canonicals(&index.resolve_scoped_in(&all_owned, Some(file), candidate));
        assert_eq!(got, words(expected), "{candidate}");
    }

    // `anchor_suffixes()` returns shortest-to-longest `::`-separated canonical suffixes.
    for (anchor, expected) in [
        (
            "pager::flush",
            "flush pager::flush storage::pager::flush crate::storage::pager::flush",
        ),
        (
            "wal::Wal::append",
            "Wal::append wal::Wal::append storage::wal::Wal::append crate::storage::wal::Wal::append",
        ),
        (
            "api.Router.dispatch",
            "Router::dispatch api::Router::dispatch src::api::Router::dispatch",
        ),
    ] {
        let got = index.resolve(anchor).next().unwrap().anchor_suffixes();
        assert_eq!(got, words(expected), "{anchor}");
    }
}

#[test]
fn verification_target_anchor_matrix() {
    let mut index = SymbolIndex::default();
    for (file, src) in [
        (
            "tests/test_auth.py",
            "def test_login():\n    pass\nclass AuthTestCase:\n    def test_token_expiry(self):\n        pass\n",
        ),
        (
            "tests/auth.test.ts",
            "export class AuthSuite {\n    test_rejects_expired(): void {}\n}\n",
        ),
        (
            "pkg/server_test.go",
            "package pkg\nfunc TestServerHandle() {}\n",
        ),
        ("tests/test_mod.rs", "#[test]\nfn test_rs() {}\n"),
        ("tests/wal.rs", "#[test]\nfn test_wal() {}\n"),
    ] {
        index.insert_verification_only(file, src);
    }

    // `hits` renders each match as `file canonical`, so `[want]` is one expected hit.
    let hits = |file: Option<&str>, candidate: &str| -> Vec<String> {
        index
            .resolve_verification_target_in(file, candidate)
            .into_iter()
            .map(|s| format!("{} {}", s.file.as_str(), s.canonical_name()))
            .collect()
    };
    let hit = |candidate: &str, want: &str| assert_eq!(hits(None, candidate), [want]);
    let hit_in =
        |file: &str, candidate: &str, want: &str| assert_eq!(hits(Some(file), candidate), [want]);
    let miss = |file: Option<&str>, candidate: &str| assert!(hits(file, candidate).is_empty());
    const LOGIN: &str = "tests/test_auth.py tests::test_auth::test_login";
    const EXPIRY: &str = "tests/test_auth.py tests::test_auth::AuthTestCase::test_token_expiry";
    const EXPIRED: &str = "tests/auth.test.ts tests::auth.test::AuthSuite::test_rejects_expired";
    const SERVER: &str = "pkg/server_test.go pkg::server_test::TestServerHandle";
    const MOD_RS: &str = "tests/test_mod.rs tests::test_mod::test_rs";
    const WAL_RS: &str = "tests/wal.rs tests::wal::test_wal";

    // Python: file-scoped and unscoped dot + `::` parity.
    hit_in("tests/test_auth.py", "test_login", LOGIN);
    hit("test_auth.test_login", LOGIN);
    hit("test_auth::test_login", LOGIN);
    hit_in(
        "tests/test_auth.py",
        "AuthTestCase.test_token_expiry",
        EXPIRY,
    );
    hit("test_auth.AuthTestCase.test_token_expiry", EXPIRY);
    // TypeScript: dotted filename (`auth.test.ts`) and partial-segment rejection.
    hit("auth.test.AuthSuite.test_rejects_expired", EXPIRED);
    hit("auth.test::AuthSuite::test_rejects_expired", EXPIRED);
    hit_in(
        "tests/auth.test.ts",
        "AuthSuite.test_rejects_expired",
        EXPIRED,
    );
    miss(None, "test.AuthSuite.test_rejects_expired");
    // Go: dotted verification target.
    hit("pkg.server_test.TestServerHandle", SERVER);
    // Rust: `::` suffix matching works; `.` and partial segments are rejected.
    hit("test_mod::test_rs", MOD_RS);
    miss(None, "test_mod.test_rs");
    miss(Some("tests/test_mod.rs"), "test_mod.test_rs");
    hit("wal::test_wal", WAL_RS);
    miss(None, "al::test_wal");
}

#[test]
fn rust_signature_strips_by_value_mut_bindings_but_preserves_ref_and_pointer_mut() {
    let sig_of = |src: &str, kind: K, qualified: &str| {
        let syms = extract_symbols(Path::new("src/batch.rs"), src);
        syms.iter()
            .find(|s| s.kind() == kind && s.qualified == qualified)
            .unwrap_or_else(|| panic!("missing ({kind:?}, {qualified}) in {syms:?}"))
            .signature()
            .expect("declaration signature")
            .to_string()
    };

    // By-value `mut self` vs `self` are API-identical.
    let mut_self = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn commit(mut self) -> u8 { 0 } }",
        K::Method,
        "WriteBatch::commit",
    );
    let plain_self = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn commit(self) -> u8 { 0 } }",
        K::Method,
        "WriteBatch::commit",
    );
    assert_eq!(mut_self, plain_self);
    assert_eq!(mut_self, "pub fn commit(self) -> u8");

    // Boxed receiver `mut self: Box<Self>` vs `self: Box<Self>` are API-identical.
    let mut_boxed = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn commit(mut self: Box<Self>) {} }",
        K::Method,
        "WriteBatch::commit",
    );
    let plain_boxed = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn commit(self: Box<Self>) {} }",
        K::Method,
        "WriteBatch::commit",
    );
    assert_eq!(mut_boxed, plain_boxed);

    // By-value `mut` parameter bindings (simple, tuple, struct, ref mut, and mixed with `&mut` type).
    let with_mut_bindings = sig_of(
        "pub fn apply(mut count: usize, (mut a, mut b): (i32, i32), mut buf: &mut [u8], ref mut tag: String) {}",
        K::Function,
        "apply",
    );
    let without_mut_bindings = sig_of(
        "pub fn apply(count: usize, (a, b): (i32, i32), buf: &mut [u8], ref tag: String) {}",
        K::Function,
        "apply",
    );
    assert_eq!(with_mut_bindings, without_mut_bindings);
    assert_eq!(
        with_mut_bindings,
        "pub fn apply(count: usize, (a, b): (i32, i32), buf: &mut [u8], ref tag: String)"
    );

    // Trait method signature item (`function_signature_item`) also strips by-value `mut`.
    let trait_mut = sig_of(
        "pub trait Batch { fn commit(mut self, mut n: usize) -> u8; }",
        K::Method,
        "Batch::commit",
    );
    let trait_plain = sig_of(
        "pub trait Batch { fn commit(self, n: usize) -> u8; }",
        K::Method,
        "Batch::commit",
    );
    assert_eq!(trait_mut, trait_plain);

    // Reference & pointer mutability ARE part of the public API and must stay distinct.
    let ref_mut_self = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn flush(&mut self) {} }",
        K::Method,
        "WriteBatch::flush",
    );
    let ref_self = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn flush(&self) {} }",
        K::Method,
        "WriteBatch::flush",
    );
    assert_ne!(ref_mut_self, ref_self);
    assert_eq!(ref_mut_self, "pub fn flush(&mut self)");

    let lt_ref_mut = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn view<'a>(&'a mut self) {} }",
        K::Method,
        "WriteBatch::view",
    );
    let lt_ref = sig_of(
        "pub struct WriteBatch;\nimpl WriteBatch { pub fn view<'a>(&'a self) {} }",
        K::Method,
        "WriteBatch::view",
    );
    assert_ne!(lt_ref_mut, lt_ref);
    assert_eq!(lt_ref_mut, "pub fn view<'a>(&'a mut self)");

    let param_ref_mut = sig_of("pub fn touch(buf: &mut [u8]) {}", K::Function, "touch");
    let param_ref = sig_of("pub fn touch(buf: &[u8]) {}", K::Function, "touch");
    assert_ne!(param_ref_mut, param_ref);

    let param_ptr_mut = sig_of("pub fn raw(ptr: *mut u8) {}", K::Function, "raw");
    let param_ptr_const = sig_of("pub fn raw(ptr: *const u8) {}", K::Function, "raw");
    assert_ne!(param_ptr_mut, param_ptr_const);
}

/// Named/default/namespace imports resolve to the real origin files behind facades and `export *`
/// barrels, reporting the first ignored barrel crossed; cycles and empty branches terminate.
#[rstest]
#[case::star_barrels_and_chains_keep_the_first_hop(
    "app.ts",
    "import { getConnInfo } from './adapter';\nimport { value } from './a';",
    &[
        ("adapter/conninfo.ts", "export function getConnInfo() {}"),
        ("b/impl.ts", "export const value = 1;"),
    ],
    &[
        ("adapter/index.ts", "\nexport * from './conninfo';"),
        ("a/index.ts", "\nexport * from '../b';"),
        ("b/index.ts", "export * from '../a';\nexport * from './impl';"),
    ],
    "adapter/conninfo.ts@adapter/index.ts:2 | b/impl.ts@a/index.ts:2"
)]
#[case::directory_facades_route_to_implementation_and_keep_local_exports(
    "src/consumer/app.ts",
    "import { host } from '../gateway';\nimport { local } from '../gateway';",
    &[("src/adapter/index.ts", "export const host = 1;")],
    &[(
        "src/gateway/index.ts",
        "export const local = 1;\nexport { host } from '../adapter';"
    )],
    "src/adapter/index.ts@src/gateway/index.ts:2 | src/gateway/index.ts"
)]
#[case::ignored_facade_forwards_local_imports_to_ignored_implementation(
    "app.ts",
    "import { publicHost } from './gateway';\nimport host from './gateway';\nimport namedDefault from './other';",
    &[],
    &[
        (
            "gateway/index.ts",
            "import { host as h } from '../adapter/impl';\nexport { h as publicHost };\nexport default h;"
        ),
        ("other.ts", "import x from './adapter/impl';\nexport default x;"),
        ("adapter/impl.ts", "export const host = 1; export default 2;"),
    ],
    "adapter/impl.ts@gateway/index.ts:2 | adapter/impl.ts@gateway/index.ts:3 \
     | adapter/impl.ts@other.ts:2"
)]
#[case::indexed_facade_is_also_a_direct_dependency(
    "consumer/app.ts",
    "import '../private/facade';\nimport('../private/facade');\n\
     require('../private/facade');\nimport * as facade from '../private/facade';",
    &[
        (
            "private/facade.ts",
            "import { allowed } from '../permitted/lib';\nexport { allowed };"
        ),
        ("permitted/lib.ts", "export const allowed = 1;"),
    ],
    &[],
    "permitted/lib.ts@private/facade.ts:2 private/facade.ts \
     | permitted/lib.ts@private/facade.ts:2 private/facade.ts \
     | permitted/lib.ts@private/facade.ts:2 private/facade.ts \
     | permitted/lib.ts@private/facade.ts:2 private/facade.ts"
)]
#[case::bun_barrel_routes_every_import_spelling(
    "src/middleware/bearer-auth/index.ts",
    "import { getConnInfo } from '../../adapter/bun';\n\
     import { getConnInfo as explicit } from '../../adapter/bun/index';\n\
     import { getConnInfo as withExtension } from '../../adapter/bun/index.ts';",
    &[
        (
            "src/adapter/bun/conninfo.ts",
            "export function getConnInfo() {}"
        ),
        (
            "src/adapter/bun/serve-static.ts",
            "export function serveStatic() {}"
        ),
    ],
    &[(
        "src/adapter/bun/index.ts",
        "// Bun adapter\nexport { serveStatic } from './serve-static';\nexport { getConnInfo } from './conninfo';"
    )],
    "src/adapter/bun/conninfo.ts@src/adapter/bun/index.ts:3 \
     | src/adapter/bun/conninfo.ts@src/adapter/bun/index.ts:3 \
     | src/adapter/bun/conninfo.ts@src/adapter/bun/index.ts:3"
)]
#[case::type_default_namespace_and_request_modes_route_through_barrels(
    "app.ts",
    "import { PublicType } from './types.mts';\n\
     import { foo } from './facade.mjs';\n\
     import { ns } from './facade.mjs';\n\
     import type { Foo } from './permitted/gateway.js';\n\
     import { Foo as Value } from './permitted/gateway.js';",
    &[
        ("impl.cts", "export type T = number;"),
        ("default.cjs", "export default 1;"),
        ("ns.jsx", "export const item = <div />;"),
        ("pkg/lib.js", "export class Foo {}\n"),
        ("pkg/lib.d.ts", "export declare class Foo {}\n"),
    ],
    &[
        ("types.mts", "export type { T as PublicType } from './impl.cts';"),
        (
            "facade.mjs",
            "export { default as foo } from './default.cjs';\nexport * as ns from './ns.jsx';"
        ),
        ("permitted/gateway.js", "export { Foo } from '../pkg/lib.js';\n"),
    ],
    "impl.cts@types.mts:1 | default.cjs@facade.mjs:1 | ns.jsx@facade.mjs:2 \
     | pkg/lib.d.ts@permitted/gateway.js:1 | pkg/lib.js@permitted/gateway.js:1"
)]
#[case::default_export_forwards_through_transparent_expressions(
    "app.ts",
    "import a from './parenthesized';\n\
     import b from './cast';\n\
     import c from './satisfies';\n\
     import d from './non-null';\n\
     import e from './assertion';",
    &[("private/handler.ts", "export const h = 1;")],
    &[
        ("parenthesized.ts", "HOLE(h)"),
        ("cast.ts", "HOLE(h as Foo)"),
        ("satisfies.ts", "HOLE(h satisfies Foo)"),
        ("non-null.ts", "HOLE(h!)"),
        ("assertion.ts", "HOLE(<Foo>h)"),
    ],
    "private/handler.ts@parenthesized.ts:2 | private/handler.ts@cast.ts:2 \
     | private/handler.ts@satisfies.ts:2 | private/handler.ts@non-null.ts:2 \
     | private/handler.ts@assertion.ts:2"
)]
fn barrel_and_facade_resolution_reports_real_targets_and_first_hops(
    #[case] consumer_file: &str,
    #[case] consumer_src: &str,
    #[case] files: &[(&str, &str)],
    #[case] ignored: &[(&str, &str)],
    #[case] expected: &str,
) {
    let expanded: Vec<(&str, String)> = ignored
        .iter()
        .map(|(f, s)| (*f, s.replace("HOLE", DEFAULT_HOLE)))
        .collect();
    let ignored: Vec<(&str, &str)> = expanded.iter().map(|(f, s)| (*f, s.as_str())).collect();
    let index = consumer_index((consumer_file, consumer_src), files, &ignored);
    assert_detailed_imports(&index, consumer_file, expected);
}

/// Promoting an ignored facade to a live file adds it as a direct dependency target.
#[test]
fn live_facade_becomes_a_direct_dependency_of_direct_reexports() {
    let consumer = "consumer/app.mjs";
    let facade = "private/facade.mjs";
    let leaf = "permitted/lib.mjs";
    let source = "globalThis.loaded = true;\nexport { api } from '../permitted/lib.mjs';";
    let mut index = index_with(&[
        (
            consumer,
            "export * from '../private/facade.mjs';\nexport { api } from '../private/facade.mjs';",
        ),
        (leaf, "export const api = 1;"),
    ]);
    index.insert_verification_only(facade, source);
    assert_eq!(resolved_imports(&index, consumer), vec![vec![leaf]; 2]);
    index.insert(facade, source);
    let hop = format!("{leaf}@{facade}:2 {facade}");
    let expected = parse_target_spec(&format!("{hop} | {hop}"));
    assert_eq!(detailed_targets(&index, consumer), expected);
}

#[test]
fn ts_package_type_controls_empty_javascript_star_branches() {
    let mut repo = TestRepo::new();
    repo.write("package.json", r#"{"type":"module"}"#)
        .write("nested/package.json", r#"{"type":"commonjs"}"#)
        .write("p/origin.mjs", "export const hidden = 1;")
        .write("p/empty.js", "void 0;")
        .write("nested/empty.js", "void 0;")
        .write(
            "p/barrel.js",
            "export * from '../p/origin.mjs'; export * from './empty.js';",
        )
        .write(
            "nested/barrel.js",
            "export * from '../p/origin.mjs'; export * from './empty.js';",
        )
        .write(
            "consumer.ts",
            "import { hidden } from './p/barrel.js';\n\
             import { hidden as nested } from './nested/barrel.js';",
        );
    let revision = repo.commit("package scopes");
    let ignore = ["**/barrel.js".to_owned(), "**/package.json".to_owned()];
    let live = SymbolIndex::build(repo.root(), &ignore);
    repo.write("package.json", r#"{"type":"commonjs"}"#)
        .write("nested/package.json", r#"{"type":"module"}"#);
    let historical = SymbolIndex::at_revision(repo.root(), &ignore, &revision).unwrap();
    // Module scope hides the star branch in `p`, commonjs scope hides it in `nested`.
    for index in [live, historical] {
        assert_imports(&index, "consumer.ts", "p/origin.mjs |");
    }
}

/// Named imports resolve to the real origins behind ignored `export *` facades; ambiguous aliases
/// resolve to nothing.
#[rstest]
#[case::ambiguous_star_branches_drop_the_name(
    "import { host, safe } from './gateway';",
    &[
        ("private/host.ts", "export const host = 1;"),
        ("public/host.ts", "export const host = 2;"),
        ("public/safe.ts", "export const safe = 3;"),
    ],
    &[
        ("left.ts", "export * from './private/host';"),
        ("right.ts", "export * from './public/host';"),
        (
            "gateway.ts",
            "export * from './left'; export * from './right'; export * from './public/safe';",
        ),
    ],
    "public/safe.ts"
)]
#[case::empty_explicit_star_branches_do_not_hide_the_name(
    "import { hidden } from './gateway';",
    &[
        ("private/mod.mjs", "export const hidden = 1;"),
        ("empty.mjs", "void 0;"),
        ("empty.mts", "void 0;"),
    ],
    &[(
        "gateway.ts",
        "export * from './empty.mjs'; export * from './empty.mts'; \
         export * from './private/mod.mjs';",
    )],
    "private/mod.mjs"
)]
#[case::terminal_exports_are_selected_per_import_form(
    "import { safe } from './gateway';\n\
     import { host } from './gateway';\n\
     import * as gateway from './gateway';",
    &[
        ("safe.ts", "export const safe = 1;"),
        ("adapter.ts", "const impl = 1; export { impl as host };"),
        ("default.ts", "export default function onlyDefault() {}"),
    ],
    &[(
        "gateway.ts",
        "export * from './safe'; export * from './adapter'; export * from './default';",
    )],
    "safe.ts | adapter.ts | adapter.ts safe.ts"
)]
#[case::different_aliases_from_one_file_are_ambiguous(
    "import { x } from './gateway';",
    &[("private/mod.mjs", "export const a = 1, b = 2;")],
    &[
        ("left.ts", "export { a as x } from './private/mod.mjs';"),
        ("right.ts", "export { b as x } from './private/mod.mjs';"),
        ("gateway.ts", "export * from './left';\nexport * from './right';"),
    ],
    ""
)]
#[case::aliases_sharing_one_binding(
    "import { x } from './gateway';",
    &[("private/mod.mjs", "export const a = 1;\nexport { a as alias };")],
    &[
        ("left.ts", "export { a as x } from './private/mod.mjs';"),
        ("right.ts", "export { alias as x } from './private/mod.mjs';"),
        ("gateway.ts", "export * from './left';\nexport * from './right';"),
    ],
    "private/mod.mjs"
)]
#[case::diamond_collapses_to_one_origin(
    "import { host } from './gateway';",
    &[("private/host.ts", "export const host = 1;")],
    &[
        ("left.ts", "export { host } from './private/host';"),
        ("right.ts", "export * from './private/host';"),
        ("gateway.ts", "export * from './left';\nexport * from './right';"),
    ],
    "private/host.ts"
)]
fn star_barrel_resolution_stops_at_real_origins(
    #[case] consumer_src: &str,
    #[case] files: &[(&str, &str)],
    #[case] ignored: &[(&str, &str)],
    #[case] expected: &str,
) {
    let index = consumer_index(("app.ts", consumer_src), files, ignored);
    assert_imports(&index, "app.ts", expected);
}

#[test]
fn ts_external_imports_keep_specifiers_and_request_modes_without_local_targets() {
    let index = index_with(&[
        (
            "app.ts",
            "import fs from 'node:fs';\n\
             import { readFile } from 'node:fs/promises';\n\
             import('node:child_process');\n\
             import(`node:fs`);\n\
             export * from 'node:crypto';\n\
             import secret from '@scope/secret/sub';\n\
             require('fs');\n\
             import type { Stats } from 'node:fs';\n\
             import { type ReadStream } from 'fs';\n\
             type Crypto = typeof import('node:crypto');\n\
             export type { Stats } from 'node:fs';\n\
             import { type Stats as Info, readFileSync } from 'fs';\n\
             function f(require: (s: string) => void) { require('fs'); }\n\
             import(`node:${name}`);\n\
             import '/fs';\n\
             import './fs';",
        ),
        ("fs.ts", "export const local = true;"),
        ("node:fs.ts", "export const local = true;"),
        ("@scope/secret/sub.ts", "export default 1;"),
    ]);
    let mut imports = index.file_imports("app.ts");
    let expected = [
        ("node:fs", false),
        ("node:fs/promises", false),
        ("node:child_process", false),
        ("node:fs", false),
        ("node:crypto", false),
        ("@scope/secret/sub", false),
        ("fs", false),
        ("node:fs", true),
        ("fs", true),
        ("node:crypto", true),
        ("node:fs", true),
        ("fs", false),
    ];
    for (spec, type_only) in expected {
        let span = imports.next().unwrap();
        let specifier = span.import_ref().and_then(ts_external_specifier);
        assert_eq!(specifier, Some(spec));
        let is_type = matches!(
            span.import_ref(),
            Some(ImportRef::TypeScriptPath { type_only: mode, .. }) if *mode == type_only
        );
        assert!(is_type, "{span:?}");
        assert!(index.resolve_import_targets(span).is_empty(), "{span:?}");
    }
    // Only the trailing relative `./fs` reaches a local file; the `node:fs.ts` decoy stays inert.
    let local = imports.next().unwrap();
    assert_eq!(local.start_line(), 16);
    assert_eq!(index.resolve_import_targets(local), ["fs.ts"]);
    assert!(imports.next().is_none());
}

#[test]
fn ts_module_specifiers_decode_escapes_in_calls_and_declarations() {
    let index = index_with(&[
        (
            "consumer/app.ts",
            r#"import type { api } from '../private/\u0061pi';
export { api } from '../private/\u{61}pi';
import('..\/private\/api');
import('\x2e\x2e/private/api');
require(`../private/\x61pi`);
type T = typeof import('../private/a\
pi');
import('../private/quote\'');
import("../private/quote\"");
import(`../private/tick\``);
import('../private\\api');
import('../private/\uD83D\uDE80');"#,
        ),
        ("private/api.ts", "export const api = 1;"),
        ("private/quote'.ts", "export {};"),
        ("private/quote\".ts", "export {};"),
        ("private/tick`.ts", "export {};"),
        ("private/🚀.ts", "export {};"),
    ]);
    let mut expected = vec![vec!["private/api.ts"]; 6];
    expected.extend([
        vec!["private/quote'.ts"],
        vec!["private/quote\".ts"],
        vec!["private/tick`.ts"],
        vec!["private/api.ts"],
        vec!["private/🚀.ts"],
    ]);
    assert_eq!(resolved_imports(&index, "consumer/app.ts"), expected);

    // Escaped specifiers inside an ignored facade forward to the same decoded origin.
    let mut facade = index_with(&[
        ("app.ts", "import { named, forwarded } from './gateway';"),
        ("private/api.ts", "export const api = 1;"),
        ("private/quote'.ts", "export {};"),
    ]);
    facade.insert_verification_only(
        "gateway.ts",
        r#"import { api } from './private/\x61pi';
export { api as named };
export { api as forwarded } from './private/\u0061pi';"#,
    );
    assert_imports(&facade, "app.ts", "private/api.ts");
}

/// `require('...')` is a module call only where `require` is not shadowed — by parameters, block
/// declarations, functions, `catch` bindings, methods, arrow params, type imports or `declare var`.
#[test]
fn ts_require_ignores_shadowed_bindings_and_keeps_unshadowed_calls() {
    let index = index_with(&[
        (
            "consumer/app.ts",
            "function call(require: (s: string) => string) { return require('../private/api'); }\n\
             function normal() { return require('../private/api'); }\n\
             { require('../private/api'); const { loader: require } = loaders; }\n\
             { let require = loader; (() => require('../private/api'))(); }\n\
             function hoisted() { require('../private/api'); if (flag) { var require = loader; } }\n\
             function nested() { require('../private/api'); function require() {} }\n\
             try {} catch ({ require }) { require('../private/api'); }\n\
             const fn = function require() { require('../private/api'); };\n\
             const gen = function* require() { require('../private/api'); };\n\
             const methods = { require() { require('../private/api'); },\n\
                 call(require: Loader) { require('../private/api'); } };\n\
             require => require('../private/api');\n\
             { const { require: other } = loaders; require('../private/api'); }",
        ),
        (
            "consumer/hidden.ts",
            "import type { require } from 'loader';\n\
             declare var require: NodeRequire;\n\
             function load(x = require('../private/api')) {\n\
                 require('../private/api');\n\
                 var require = loader;\n\
             }",
        ),
        (
            "consumer/imported.ts",
            "import { load as require } from 'loader'; require('../private/api');",
        ),
        ("private/api.ts", "export const api = 1;"),
    ]);
    let api = vec![vec!["private/api.ts"]; 3];
    assert_eq!(resolved_imports(&index, "consumer/app.ts"), api);
    let spans = index.file_imports("consumer/app.ts");
    let lines: Vec<_> = spans.map(SymbolSpan::start_line).collect();
    assert_eq!(lines, [2, 10, 13]);
    let mut hidden = index.file_imports("consumer/hidden.ts");
    let loader = hidden.next().unwrap();
    let is_type_loader = matches!(
        loader.import_ref(),
        Some(ImportRef::TypeScriptPath { type_only: true, .. })
            if ts_external_specifier(loader.import_ref().unwrap()) == Some("loader")
    );
    assert!(is_type_loader && index.resolve_import_targets(loader).is_empty());
    let call = hidden.next().unwrap();
    assert_eq!(call.start_line(), 3);
    assert_eq!(index.resolve_import_targets(call), ["private/api.ts"]);
    assert!(hidden.next().is_none());
    let mut imported = index.file_imports("consumer/imported.ts");
    let import = imported.next().unwrap();
    let spec = import.import_ref().and_then(ts_external_specifier);
    assert_eq!(spec, Some("loader"));
    assert!(imported.next().is_none());
}

/// An explicit specifier resolves to the companion TypeScript source or declaration `tsc` would
/// pick, then falls back to JS/JSX; companions (`x.mjs` vs `x.d.mts`) follow the request mode.
#[rstest]
#[case::type_and_value_imports_prefer_the_typescript_source(
    "import type { Foo } from '../pkg/lib.js';\n\
     import { Foo as Value } from '../pkg/lib.js';",
    &[
        ("pkg/lib.js", "export class Foo {}"),
        ("pkg/lib.ts", "export interface Foo {}"),
        ("pkg/lib.d.ts", "export declare class Foo {}"),
    ],
    "pkg/lib.ts | pkg/lib.ts",
    1
)]
#[case::type_import_prefers_declaration_over_javascript(
    "import type { Foo } from '../pkg/lib.js';",
    &[
        ("pkg/lib.js", "export class Foo {}"),
        ("pkg/lib.d.ts", "export declare class Foo {}"),
    ],
    "pkg/lib.d.ts",
    1
)]
#[case::value_import_falls_back_to_jsx(
    "import { View } from '../pkg/lib.js';",
    &[("pkg/lib.jsx", "export const View = <div />;")],
    "pkg/lib.jsx",
    1
)]
#[case::extensionless_type_import_falls_back_to_declaration(
    "import type { Foo } from '../pkg/lib';",
    &[("pkg/lib.d.ts", "export declare class Foo {}")],
    "pkg/lib.d.ts",
    1
)]
#[case::explicit_module_extension_skips_directory_index_and_renamed_extension(
    "import '../private/pkg.mjs';\n\
     import '../private/pkg';\n\
     import '../private/source.mjs';\n\
     import '../private/view.jsx';\n\
     import '../private/legacy.cjs';",
    &[
        ("private/pkg/index.ts", "export const pkg = 1;"),
        ("private/source.mts", "export const source = 1;"),
        ("private/view.ts", "export const view = 1;"),
        ("private/view.tsx", "export const view = <div />;"),
        ("private/legacy.cts", "export const legacy = 1;"),
    ],
    " | private/pkg/index.ts | private/source.mts | private/view.tsx | private/legacy.cts",
    1
)]
#[case::runtime_requests_take_the_executable_facade(
    "export { api } from '../pkg/facade.mjs';\n\
     export * from '../pkg/facade.mjs';\n\
     import '../pkg/facade.mjs';\n\
     import { api } from '../pkg/facade.mjs';\n\
     import { type Foo, api as mixed } from '../pkg/facade.mjs';\n\
     void import('../pkg/facade.mjs');\n\
     void require('../pkg/facade.mjs');",
    &[],
    "pkg/facade.mjs",
    7
)]
#[case::type_only_requests_take_the_declaration_companion(
    "import type { api } from '../pkg/facade.mjs';\n\
     export type { api } from '../pkg/facade.mjs';\n\
     import { type Foo, type Bar } from '../pkg/facade.mjs';\n\
     type T = typeof import('../pkg/facade.mjs');\n\
     type U = import('../pkg/facade.mjs').Foo;",
    &[],
    "pkg/facade.d.mts",
    5
)]
fn ts_extension_and_companion_precedence(
    #[case] consumer: &str,
    #[case] files: &[(&str, &str)],
    #[case] expected: &str,
    #[case] count: usize,
) {
    let mut index = consumer_index(("consumer/app.ts", consumer), files, &[]);
    // Mutually exclusive companions: the executable facade and its declaration sibling.
    index.insert("pkg/facade.mjs", "export const api = 1;");
    index.insert("pkg/facade.d.mts", "export declare const api: number;");
    let want: Vec<_> = (0..count).flat_map(|_| import_spec(expected)).collect();
    assert_eq!(resolved_imports(&index, "consumer/app.ts"), want);
}

#[test]
fn ts_module_calls_extract_only_static_specifiers() {
    let index = index_with(&[
        (
            "app.ts",
            "async function load() { await import(/* lazy */ './adapter/conninfo'); }\n\
             const required = require('./adapter/conninfo');\n\
             type T = typeof import('./adapter/conninfo');\n\
             type U = import('./adapter/conninfo').ConnInfo;\n\
             const ignored = [require(variable, './unrelated'), loader.require('./unrelated')];",
        ),
        ("adapter/conninfo.ts", "export interface ConnInfo {}"),
    ]);
    let conninfo = vec![vec!["adapter/conninfo.ts"]; 4];
    assert_eq!(resolved_imports(&index, "app.ts"), conninfo);
    let mode = |import: &SymbolSpan| match import.import_ref().unwrap() {
        ImportRef::RelativePath { .. } => false,
        ImportRef::TypeScriptPath { type_only, .. } => *type_only,
        other => panic!("unexpected import {other:?}"),
    };
    let type_only: Vec<_> = index.file_imports("app.ts").map(mode).collect();
    assert_eq!(type_only, [false, false, true, true]);

    // Only static string/template-literal specifiers resolve; interpolated templates stay inert.
    let templated = index_with(&[
        (
            "src/app/feature/main.ts",
            "import(`../../adapter/bun`);\n\
             require(`../private/api`);\n\
             type T = typeof import(`../private/api`);\n\
             import(`../../adapter/${x}`);\n\
             require(`../private/${x}`);",
        ),
        ("src/adapter/bun/index.ts", "export const bun = 1;"),
        ("src/app/private/api.ts", "export const api = 1;"),
    ]);
    assert_imports(
        &templated,
        "src/app/feature/main.ts",
        "src/adapter/bun/index.ts | src/app/private/api.ts | src/app/private/api.ts",
    );
}

/// Rust re-exports resolve aliases, prefix-less `pub use { … }` groups, chains, globs with local
/// precedence and inline-mod re-exports; self-origin, external and cyclic ones stay empty.
#[test]
fn rust_reexports_resolve_aliases_transitive_chains_globs_ignored_barrels_and_multiline_pub_use() {
    let mut index = index_with(&[
        (
            "src/journal/writer.rs",
            "pub enum PersistMode { SyncAll }\n\
             use crate::SingleWriterTxDatabase;\n\
             use crate::OwnedBatch;\n\
             use crate::DeepSecret;\n\
             use crate::GlobItem;\n\
             use crate::Shadowed;\n\
             use crate::PrivHopSecret;\n\
             use crate::PersistMode as SelfMode;\n\
             use crate::ExtSlice;\n\
             use crate::cfg_mod::InlineExt;\n\
             use crate::CycleA;\n",
        ),
        (
            "src/tx/single_writer/mod.rs",
            "pub struct SingleWriterTxDatabase;\n",
        ),
        ("src/batch/mod.rs", "pub struct WriteBatch;\n"),
        ("src/deep/leaf.rs", "pub struct DeepSecret;\n"),
        (
            "src/deep/mid.rs",
            "pub\n// comment between pub and use\nuse super::leaf::DeepSecret;\n",
        ),
        (
            "src/glob_src.rs",
            "pub struct GlobItem;\npub struct Shadowed;\n",
        ),
        ("src/priv_origin.rs", "pub struct PrivHopSecret;\n"),
        (
            "src/priv_facade.rs",
            "use crate::priv_origin as po;\npub use po::PrivHopSecret;\n",
        ),
        (
            "src/cycle_a.rs",
            "pub use crate::cycle_b::CycleB as CycleA;\n",
        ),
        (
            "src/cycle_b.rs",
            "pub use crate::cycle_a::CycleA as CycleB;\n",
        ),
    ]);
    // Ignored barrels simulate generated `kcl.mod` ignores of `src/lib.rs` / `src/tx/mod.rs`.
    index.insert_verification_only(
        "src/tx/mod.rs",
        "pub mod single_writer;\npub use single_writer::SingleWriterTxDatabase;\n",
    );
    index.insert_verification_only(
        "src/lib.rs",
        "pub struct Shadowed;\n\
         pub use {\n\
         batch::WriteBatch as OwnedBatch,\n\
         journal::writer::PersistMode,\n\
         tx::SingleWriterTxDatabase,\n\
         };\n\
         pub use deep::mid::DeepSecret;\n\
         pub use glob_src::*;\n\
         pub use priv_facade::PrivHopSecret;\n\
         pub use external_crate::Slice as ExtSlice;\n\
         pub use cycle_a::CycleA;\n\
         pub mod cfg_mod { pub use external_crate::InlineExt; }\n",
    );

    // Order: 0 SingleWriter, 1 OwnedBatch, 2 DeepSecret, 3 GlobItem, 4 Shadowed, 5 PrivHop,
    // 6 PersistMode, 7 ExtSlice, 8 InlineExt, 9 CycleA.
    let detailed = detailed_targets(&index, "src/journal/writer.rs");
    for (import, expected) in [
        (0, "src/tx/single_writer/mod.rs@src/lib.rs:5"),
        (1, "src/batch/mod.rs@src/lib.rs:3"),
        (3, "src/glob_src.rs@src/lib.rs:8"),
    ] {
        assert_eq!(detailed[import], parse_target_spec(expected)[0]);
    }
    // `DeepSecret` crosses a multi-line `pub\n// comment\nuse`; a local declaration shadows the
    // glob, a private alias still hops, and self-origin/external/cyclic imports stay empty.
    let files: Vec<&str> = detailed[2].iter().map(|(file, _)| file.as_str()).collect();
    assert!(files.contains(&"src/deep/leaf.rs") && files.contains(&"src/deep/mid.rs"));
    assert!(
        detailed[4]
            .iter()
            .all(|(file, _)| file != "src/glob_src.rs")
    );
    assert!(
        detailed[5]
            .iter()
            .any(|(file, _)| file == "src/priv_origin.rs")
    );
    for (import, targets) in detailed.iter().enumerate().skip(6) {
        assert!(targets.is_empty(), "import {import}");
    }

    // A cross-crate facade re-export stops at `ael-engine/src/lib.rs`.
    let workspace = index_with(&[
        ("crates/ael-ast/src/lib.rs", "pub struct RepoPath;\n"),
        (
            "crates/ael-engine/src/lib.rs",
            "pub use ael_ast::RepoPath;\npub use ext_dep::ExtThing;\n",
        ),
        (
            "crates/ael-cli/src/main.rs",
            "use ael_engine::RepoPath;\nuse ael_engine::ExtThing;\nfn main() {}\n",
        ),
    ]);
    let engine = "crates/ael-engine/src/lib.rs";
    assert_imports(
        &workspace,
        "crates/ael-cli/src/main.rs",
        &format!("{engine} | {engine}"),
    );
    // A wildcard resolves only referenced names; a local `struct Secret;` shadows the glob.
    let mut glob_index = index_with(&[
        ("src/tx/secret.rs", "pub struct Secret;\n"),
        ("src/other/unused.rs", "pub struct Unused;\n"),
        (
            "src/journal/consumer.rs",
            "use crate::facade::*;\npub fn f() -> usize { std::mem::size_of::<Secret>() }\n",
        ),
        (
            "src/journal/shadowed.rs",
            "use crate::facade::*;\nstruct Secret;\npub fn g() -> usize { std::mem::size_of::<Secret>() }\n",
        ),
    ]);
    glob_index.insert_verification_only(
        "src/facade/mod.rs",
        "pub use crate::tx::secret::Secret;\npub use crate::other::unused::Unused;\n",
    );
    assert_imports(&glob_index, "src/journal/consumer.rs", "src/tx/secret.rs");
    assert_imports(&glob_index, "src/journal/shadowed.rs", "");
}

#[test]
fn rust_target_scope_isolates_lib_and_main_reexports_and_preserves_extern_prelude() {
    // `src/lib.rs` and `src/main.rs` stay isolated, including a binary-only submodule.
    let index = index_with(&[
        ("crates/app/src/a.rs", "pub struct Api;\n"),
        ("crates/app/src/b.rs", "pub struct Api;\n"),
        ("crates/app/src/lib.rs", "pub mod a;\npub use a::Api;\n"),
        (
            "crates/app/src/main.rs",
            "mod b;\nmod worker;\npub use b::Api;\nfn main() { let _ = crate::Api; worker::run(); }\n",
        ),
        (
            "crates/app/src/worker.rs",
            "use crate::Api;\npub fn run() { let _ = std::mem::size_of::<Api>(); }\n",
        ),
        ("crates/other/src/app.rs", "pub struct LocalApp;\n"),
        (
            "crates/other/src/lib.rs",
            "mod app;\nuse ::app::Api;\nuse app::LocalApp;\n",
        ),
    ]);
    let main_targets = resolved_imports(&index, "crates/app/src/main.rs");
    let resolves = |leaf: &str| main_targets.iter().any(|t| t.iter().any(|f| f == leaf));
    assert!(resolves("crates/app/src/b.rs"), "main.rs own origin");
    assert!(
        !resolves("crates/app/src/a.rs"),
        "main.rs must not use lib.rs"
    );
    assert_imports(&index, "crates/app/src/worker.rs", "crates/app/src/b.rs");
    // Leading `::app::Api` resolves in the extern prelude, bare `app::LocalApp` to the local module.
    let a = "crates/app/src/a.rs crates/app/src/lib.rs";
    assert_imports(
        &index,
        "crates/other/src/lib.rs",
        &format!("{a} | crates/other/src/app.rs"),
    );
}

#[test]
fn rust_inline_paths_fn_local_use_generic_args_macros_and_exclusions() {
    let index = index_with(&[
        (
            "src/tx/mod.rs",
            "pub struct Secret;\npub trait TxTrait { fn f(); }\npub enum Mode { A }\n",
        ),
        (
            "src/allowed.rs",
            "pub struct Allowed<T>(std::marker::PhantomData<T>);\nimpl<T> Allowed<T> { pub fn new() {} }\n",
        ),
        (
            "src/journal/writer.rs",
            "#[cfg(all(unix, any(test, feature = \"runtime\")))]\n\
         use crate::tx::Secret as RuntimeSecret;\n\
         pub(in crate::tx) fn vis_only() {}\n\
         macro_rules! mk { () => { $crate::tx::Secret }; }\n\
         pub fn prod(x: crate::tx::Mode) {\n\
             use crate::tx::Secret;\n\
             let _ = crate::allowed::Allowed::<crate::tx::Secret>::new();\n\
             let _ = <() as crate::tx::TxTrait>::f;\n\
             let _ = matches!(x, crate::tx::Mode::A);\n\
             let _ = stringify!(crate::tx::Secret);\n\
             assert_eq!(stringify!(crate::tx::Secret), \"crate::tx::Secret\");\n\
             let _ = u8::MAX;\n\
         }\n\
         #[cfg(any(test, all(test, unix)))]\n\
         use crate::tx::Secret as DeadTestOnly;\n\
         #[test]\n\
         fn test_only() { let _ = std::mem::size_of::<crate::tx::Secret>(); }\n\
         #[cfg(test)]\n\
         mod tests { fn helper() { let _ = std::mem::size_of::<crate::tx::Secret>(); } }\n",
        ),
    ]);
    let imports: Vec<(usize, String, Vec<String>)> = index
        .file_imports("src/journal/writer.rs")
        .map(|span| {
            let references = index.resolve_import_targets(span);
            (span.start_line(), span.qualified.clone(), references)
        })
        .collect();

    // Only production dependencies survive: nested cfg use (2), fn-local `use` (5), generic arg
    // (6), `<T as Trait>` (7) and macro arg (8); `pub(in ...)`, `macro_rules!`, `stringify!`,
    // primitives and every test-only cfg after them stay invisible.
    let lines: Vec<_> = imports.iter().map(|(line, ..)| *line).collect();
    assert_eq!(lines, [2, 5, 6, 7, 7, 8, 9], "{imports:?}");
    assert_eq!(imports[0].1, "crate::tx::Secret");
    let resolved = |file: &str| imports.iter().any(|(_, _, t)| t.iter().any(|f| f == file));
    assert!(resolved("src/tx/mod.rs") && resolved("src/allowed.rs"));
}

#[test]
fn go_imports_use_the_nearest_module_and_production_package_files() {
    let caller = "nested/cmd/main.go";
    let imports = r#"package cmd
import (
    s "example.com/nested/internal/secret"
    . "example.com/nested/internal/secret"
    _ `example.com/nested/internal/secret`
    "fmt"
    "net/http"
    "third.example/internal/secret"
    "example.com/nested-extra/internal/secret"
    "example.com/root/nested/internal/secret"
    "example.com/nested"
)
"#;
    let mut repo = go_mod_repo(&[
        ("go.mod", "module example.com/root\n"),
        ("nested/go.mod", "module \"example.com/nested\"\n"),
        (caller, imports),
        ("nested/internal/secret/secret.go", "package secret\n"),
        ("nested/internal/secret/helper.go", "package secret\n"),
        ("nested/root.go", "package nested\n"),
        (
            "cmd/outer.go",
            "package cmd\nimport \"example.com/root/nested/internal/secret\"\n",
        ),
        ("nested/internal/secret/secret_test.go", "package secret\n"),
        ("nested/internal/secret/sub/file.go", "package sub\n"),
        ("nested/fmt/fmt.go", "package fmt\n"),
        ("internal/secret/secret.go", "package secret\n"),
    ]);
    let revision = repo.commit("Go modules");
    let secret = "nested/internal/secret/helper.go nested/internal/secret/secret.go";
    // Aliased, dot and blank imports share one package; stdlib and lookalike paths stay external.
    let spec = format!("{secret} | {secret} | {secret} | | | | | | nested/root.go");
    let expected = import_spec(&spec);
    let ignore = ["**/go.mod".into(), "go.mod".into()];
    let live = SymbolIndex::build(repo.root(), &ignore);
    assert_eq!(resolved_imports(&live, caller), expected);
    assert_imports(&live, "cmd/outer.go", "");
    let at_revision = SymbolIndex::at_revision(repo.root(), &ignore, &revision).unwrap();
    assert_eq!(resolved_imports(&at_revision, caller), expected);

    // A renamed module loses every target except the prefix-matching `example.com/root/...` form.
    repo.write("nested/go.mod", "module example.com/renamed\n");
    let renamed = SymbolIndex::build(repo.root(), &ignore);
    assert_imports(&renamed, caller, "| | | | | | | |");
    // Without the nested module, only `example.com/root/nested/...` still resolves.
    std::fs::remove_file(repo.path("nested/go.mod")).unwrap();
    let without_nested = SymbolIndex::build(repo.root(), &ignore);
    let mut expected = import_spec("| | | | | | | |");
    expected[7] = words(secret);
    assert_eq!(resolved_imports(&without_nested, caller), expected);
}

#[test]
fn python_named_imports_route_through_ignored_src_package_barrels() {
    let caller = "app.py";
    let barrel = "src/pkg/__init__.py";
    let nested = "src/pkg/inner/__init__.py";
    let index = repo_index(
        &[
            (
                caller,
                "from pkg import secret as chosen\nfrom pkg import inner\nfrom pkg.sub import secret\nimport pkg as api\napi.secret()\nfrom pathlib import Path\n",
            ),
            (
                barrel,
                "from .sub import secret\nfrom . import inner\nfrom .noise import unused\n__all__ = ['secret', 'inner']\n",
            ),
            (
                nested,
                "from ..other.mod import walk\nfrom .. import inner\n",
            ),
            ("src/pkg/sub.py", "def secret(): pass\n"),
            ("src/pkg/other/mod.py", "def walk(): pass\n"),
            ("src/pkg/noise.py", "def unused(): pass\n"),
            ("src/pkg/pathlib.py", "class Path: pass\n"),
        ],
        &[barrel, nested],
    );
    assert!(index.file(barrel).is_empty() && index.file(nested).is_empty());
    assert_detailed_imports(
        &index,
        caller,
        "src/pkg/sub.py@src/pkg/__init__.py:1 \
         | src/pkg/other/mod.py@src/pkg/__init__.py:2 \
         | src/pkg/sub.py \
         | src/pkg/__init__.py src/pkg/noise.py@src/pkg/__init__.py:3 \
         src/pkg/other/mod.py@src/pkg/__init__.py:2 \
         src/pkg/sub.py@src/pkg/__init__.py:1 \
         | ",
    );
}

/// `from pkg import *` routes through an ignored `__init__.py`, honours `__all__` and ends on cycles.
#[rstest]
#[case::literal_all_and_cycles(
    "from pkg import exposed\nfrom pkg import hidden\nfrom pkg import *\nfrom pkg import missing\n",
    &[
        (
            "pkg/impl.py",
            "def _private(): pass\ndef hidden(): pass\nfrom . import missing\n__all__ = ['_private']\n",
        ),
        ("pkg/noise.py", "def hidden(): pass\n"),
    ],
    &[(
        "pkg/__init__.py",
        "from .impl import *\nfrom .impl import _private as exposed\n__all__ = ('exposed',)\n",
    )],
    "pkg/impl.py@pkg/__init__.py:2 | | pkg/impl.py@pkg/__init__.py:2 | "
)]
#[case::unbound_children_are_not_loaded(
    "from facade import noise\nfrom facade import present\nfrom facade import *\nfrom backend import noise\n",
    &[
        ("backend/__init__.py", "def present(): pass\n"),
        ("backend/noise.py", "def loud(): pass\n"),
    ],
    &[("facade/__init__.py", "from backend import *\n")],
    " | backend/__init__.py@facade/__init__.py:1 | backend/__init__.py@facade/__init__.py:1 \
     | backend/__init__.py backend/noise.py"
)]
fn python_star_imports_route_through_init_barrels(
    #[case] consumer_src: &str,
    #[case] files: &[(&str, &str)],
    #[case] ignored: &[(&str, &str)],
    #[case] expected: &str,
) {
    let index = consumer_index(("app.py", consumer_src), files, ignored);
    assert_detailed_imports(&index, "app.py", expected);
}

#[test]
fn c_ignored_umbrella_headers_forward_with_first_hops_and_cycle_protection() {
    let caller = "app/caller.c";
    let umbrella = "include/public.h";
    let index = repo_index(
        &[
            (
                caller,
                "#include \"public.h\"\n#include <stdio.h>\n#include \"local.h\"\n",
            ),
            (
                umbrella,
                "#include \"../internal/secret.h\"\n#include \"secondary.h\"\n",
            ),
            ("internal/secret.h", "#include \"public.h\"\n"),
            ("src/secondary.h", "#include \"../internal/secret.h\"\n"),
            ("app/local.h", "void local(void);\n"),
            ("include/local.h", "void fallback(void);\n"),
            ("stdio.h", "void system_decoy(void);\n"),
            ("public.h", "void root_decoy(void);\n"),
        ],
        &[umbrella],
    );
    assert!(index.file(umbrella).is_empty());

    // The umbrella forwards with first hops and terminates instead of cycling; the root-level
    // `public.h` decoy is never reached, and the local header wins over the `include/` root.
    assert_detailed_imports(
        &index,
        caller,
        "internal/secret.h@include/public.h:1 src/secondary.h@include/public.h:2 | | app/local.h",
    );
    let system = index.file_imports(caller).nth(1).unwrap();
    let expected = ImportRef::CHeader(CHeader::System {
        path: "stdio.h".into(),
    });
    assert_eq!(system.import_ref(), Some(&expected));
}

fn assert_same_index(live: &SymbolIndex, cold: &SymbolIndex) {
    let live_files: Vec<_> = live.files().collect();
    let cold_files: Vec<_> = cold.files().collect();
    assert_eq!(live_files, cold_files);
    assert_eq!(live.indexed_languages(), cold.indexed_languages());
    assert_eq!(live.spans(), cold.spans());
    assert_eq!(live.verification_spans(), cold.verification_spans());
    assert_eq!(live.labels(), cold.labels());
    assert!(live.has_same_ts_package_types(cold));
    for file in cold.files() {
        assert_eq!(live.file(file), cold.file(file));
        assert_eq!(live.file_labels(file), cold.file_labels(file));
        let got = resolved_imports(live, file);
        assert_eq!(got, resolved_imports(cold, file), "{file}");
    }
    for span in cold.spans().iter().filter(|span| !span.is_import()) {
        let live_names = live.resolve(&span.name).collect::<Vec<_>>();
        let cold_names = cold.resolve(&span.name).collect::<Vec<_>>();
        assert_eq!(live_names, cold_names);
    }
    for span in cold.verification_spans() {
        let live_hits = live.resolve_verification_target_in(None, &span.name);
        let cold_hits = cold.resolve_verification_target_in(None, &span.name);
        assert_eq!(live_hits, cold_hits);
    }
}

#[test]
fn replacing_and_removing_sources_preserves_cold_index_and_barrel_routing() {
    let repo = TestRepo::non_git();
    let ignore = ["web/gateway.mjs".to_string()];
    let gateway = "web/gateway.mjs";
    let rust_root = "src/lib.rs";
    repo.write("web/gateway.mjs", "export * from './private.mjs';")
        .write("web/caller.mjs", "import { secret } from './gateway.mjs';")
        .write("web/private.mjs", "export function secret() { return 1 }")
        .write("web/empty.js", "void 0;")
        .write("web/package.json", r#"{"type":"commonjs"}"#)
        .write("go.mod", "module example.com/b")
        .write("go/main.go", "package main\nimport \"example.com/b/p\"")
        .write("p/api.go", "package p\nfunc Open() {}")
        .write(
            rust_root,
            "pub mod caller; pub mod private; pub use private::S;",
        )
        .write("src/caller.rs", "use crate::S;")
        .write(
            "src/private.rs",
            "pub struct S;\n// @ael-label payload\npub fn foo() {}",
        );
    let mut live = SymbolIndex::build(repo.root(), &ignore);
    let cold = || SymbolIndex::build(repo.root(), &ignore);
    assert_same_index(&live, &cold());
    for (path, replacement) in [
        ("web/package.json", r#"{"type":"module"}"#),
        ("go.mod", "module example.com/renamed"),
        (
            gateway,
            "export const secret = 0;\nexport function gatewayCheck() {}",
        ),
        (
            rust_root,
            "pub mod caller; pub mod private; pub use private::Other;",
        ),
        ("src/private.rs", "pub struct Other;\npub fn bar() {}"),
        ("src/a.rs", "pub fn bar() {}"),
    ] {
        repo.write(path, replacement);
        live.replace_file(path, replacement);
        assert_same_index(&live, &cold());
    }
    for path in [
        "src/a.rs",
        "src/private.rs",
        "web/private.mjs",
        gateway,
        "web/package.json",
        "go.mod",
        "go/main.go",
        "p/api.go",
        rust_root,
        "src/caller.rs",
    ] {
        repo.remove(path);
        live.remove_file(path);
        assert_same_index(&live, &cold());
    }
}

/// `go.mod` `replace` targets only resolve inside the workspace, relatively or absolutely.
#[test]
fn go_module_replacements_resolve_only_inside_the_workspace() {
    let caller = "nested/cmd/main.go";
    let manifest = "nested/go.mod";
    let source = r#"module example.com/old

require example.com/new v1.2.3
replace example.com/new v1.2.4 => ../incorrect
replace example.com/new v1.2.3 => "../provider" // workspace replacement
"#;
    let repo = go_mod_repo(&[
        (
            caller,
            "package main\nimport \"example.com/new/private\"\nimport \"example.com/new-extra/private\"",
        ),
        (manifest, source),
        ("provider/go.mod", "module example.com/new\n"),
        ("provider/private/main.go", "package private"),
        ("provider/private/main_test.go", "package private"),
        ("incorrect/private/main.go", "package private"),
    ]);
    let mut index = SymbolIndex::build(repo.root(), &[]);
    let local = "provider/private/main.go |";
    let external = "|";
    assert_imports(&index, caller, local);
    index.replace_file(manifest, &source.replace("../provider", "../../outside"));
    assert_imports(&index, caller, external);
    index.replace_file(manifest, source);
    assert_imports(&index, caller, local);
    index.remove_file(manifest);
    assert_imports(&index, caller, external);

    // Absolute replacements are normalized (`./` and `..`) and stay confined to the workspace.
    let repo = go_mod_repo(&[
        (
            caller,
            "package main\nimport _ \"example.com/new/private\"\n",
        ),
        ("deps/provider/go.mod", "module example.com/new\n"),
        ("deps/provider/private/provider.go", "package private\n"),
    ]);
    let root = repo.root().canonicalize().unwrap();
    let absolute = |target: &str| {
        let target = serde_json::to_string(target).unwrap();
        format!("module example.com/old\nreplace example.com/new => {target}\n")
    };
    let raw_root = std::path::absolute(repo.root()).unwrap();
    let deps = format!("{}/deps/./other/../provider", raw_root.display());
    repo.write(manifest, &absolute(&deps));
    let mut index = SymbolIndex::build(&root, &[]);
    let package = "deps/provider/private/provider.go";
    assert_imports(&index, caller, package);
    index.replace_file(manifest, &absolute("../deps/provider"));
    assert_imports(&index, caller, package);
    let outside = format!("{}-other/deps/provider", raw_root.display());
    index.replace_file(manifest, &absolute(&outside));
    assert_imports(&index, caller, "");
}

fn on_small_stack(name: &str, body: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(512 * 1024)
        .spawn(body)
        .expect("spawn the deep-AST worker")
        .join()
        .expect("deeply nested ASTs must not overflow the stack");
}

fn deep_parens_source() -> String {
    const DEPTH: usize = 50_000;
    format!("{}1{}", "(".repeat(DEPTH), ")".repeat(DEPTH))
}

fn deep_chain_source() -> String {
    const TERMS: usize = 20_000;
    format!("fn deep() -> i32 {{ {} }}\n", vec!["1"; TERMS].join(" + "))
}

/// `((((1))))` and a left-associative `a + b + ...` chain build unbounded AST depth, so a recursive
/// walker would abort the process; each case runs on a small worker stack to fail loudly instead.
#[rstest]
#[case::nested_parentheses("ael-deep-parens", "deep/nested.py", deep_parens_source, None)]
#[case::binary_expression_chain("ael-deep-chain", "deep/chain.rs", deep_chain_source, Some("deep"))]
fn hostile_ast_depth_is_walked_iteratively(
    #[case] name: &'static str,
    #[case] path: &'static str,
    #[case] source_of: fn() -> String,
    #[case] expected_symbol: Option<&'static str>,
) {
    let source = source_of();
    on_small_stack(name, move || {
        let path = Path::new(path);
        let symbols = extract_symbols(path, &source);
        if let Some(name) = expected_symbol {
            assert!(symbols.iter().any(|span| span.name == name), "{symbols:?}");
        } else {
            assert!(symbols.iter().all(|span| !span.is_import()));
        }
        assert!(extract_labels(path, &source).is_empty());
        let mut index = SymbolIndex::default();
        index.insert("deep/nested.py", &source);
        assert_eq!(index.file_imports("deep/nested.py").count(), 0);
    });
}

#[test]
fn every_documented_label_comment_form_is_scanned() {
    for &lang in LanguageId::ALL {
        let path = format!("probe.{}", lang.extensions()[0]);
        for form in lang.label_comment_forms() {
            let source = format!("{}\n", form.replace("<tag>", "probe_tag"));
            let labels = extract_labels(Path::new(&path), &source);
            let tags: Vec<_> = labels.into_iter().map(|label| label.tag).collect();
            assert_eq!(tags, vec!["probe_tag".to_owned()], "{lang}: `{form}`");
        }
    }
}

/// External specifiers an import reaches, each with its first forwarding hop.
type ExternalRoutes = Vec<(String, Option<(String, usize)>)>;

/// Each import's workspace files and external specifiers, with the first forwarding hop.
fn python_import_routes(
    index: &SymbolIndex,
    file: &str,
) -> Vec<(Vec<ResolvedImportTarget>, ExternalRoutes)> {
    index
        .file_imports(file)
        .map(|span| {
            let resolution = index.resolve_import(span);
            let external = resolution
                .external
                .iter()
                .map(|hit| (hit.import.specifier().to_owned(), hit.via_reexport.clone()))
                .collect();
            (resolution.files, external)
        })
        .collect()
}

#[test]
fn python_module_imports_reach_only_the_attributes_read_from_indexed_modules() {
    let repo = TestRepo::non_git();
    let caller = "pkg/app.py";
    repo.write("pkg/__init__.py", "")
        .write(
            "pkg/cli.py",
            "import platform\nfrom .helpers import shout\nfrom .noise import unused\ndef run(): pass\n",
        )
        .write("pkg/helpers.py", "def shout(): pass\n")
        .write("pkg/noise.py", "def unused(): pass\n")
        .write(
            caller,
            "from . import cli\nimport pkg.cli as tool\nimport pkg.cli\ncli.run()\ntool.shout()\npkg.cli.platform.system()\n",
        );
    let index = SymbolIndex::build(repo.root(), &[]);
    let direct = |file: &str| ResolvedImportTarget {
        file: file.into(),
        via_reexport: None,
    };
    let routes = python_import_routes(&index, caller);
    assert_eq!(routes.len(), 3);
    // `cli.run` is defined in `cli.py`, so `cli.py`'s own imports stay out of the importer's.
    assert_eq!(
        routes[0],
        (
            vec![direct("pkg/__init__.py"), direct("pkg/cli.py")],
            vec![]
        )
    );
    assert_eq!(
        routes[1],
        (
            vec![
                direct("pkg/cli.py"),
                ResolvedImportTarget {
                    file: "pkg/helpers.py".into(),
                    via_reexport: Some(("pkg/cli.py".into(), 2)),
                },
            ],
            vec![]
        )
    );
    assert_eq!(
        routes[2],
        (
            vec![direct("pkg/cli.py")],
            vec![("platform".into(), Some(("pkg/cli.py".into(), 1)))]
        )
    );
}

#[test]
fn python_monorepo_projects_resolve_their_own_packages_first() {
    let mut repo = TestRepo::new();
    let caller = "libs/a/src/alpha/cli.py";
    let manifest = "libs/a/pyproject.toml";
    repo.write(manifest, "[project]\nname = \"a\"\n")
        .write("libs/a/src/alpha/__init__.py", "def run(): pass\n")
        .write("libs/a/common/__init__.py", "def make(): pass\n")
        .write("libs/b/pyproject.toml", "[project]\nname = \"b\"\n")
        .write("libs/b/beta/__init__.py", "def go(): pass\n")
        .write("libs/b/ns/tool.py", "def use(): pass\n")
        .write("libs/b/common/__init__.py", "def make(): pass\n")
        .write("libs/c/pyproject.toml", "[project]\nname = \"c\"\n")
        .write("libs/c/common/__init__.py", "def make(): pass\n")
        .write(
            caller,
            "from alpha import run\nfrom common import make\nfrom beta import go\nfrom ns.tool import use\n",
        )
        .write("scripts/check.py", "from common import make\nfrom beta import go\n");
    let revision = repo.commit("Python projects");
    let ignore: [String; 0] = [];
    let live = SymbolIndex::build(repo.root(), &ignore);
    let expected = vec![
        vec!["libs/a/src/alpha/__init__.py".to_owned()],
        vec!["libs/a/common/__init__.py".to_owned()],
        vec!["libs/b/beta/__init__.py".to_owned()],
        vec!["libs/b/ns/tool.py".to_owned()],
    ];
    assert_eq!(resolved_imports(&live, caller), expected);
    // Three projects provide `common`, so a file outside all of them resolves to none.
    assert_eq!(
        resolved_imports(&live, "scripts/check.py"),
        vec![vec![], vec!["libs/b/beta/__init__.py".to_owned()]]
    );
    let at_revision = SymbolIndex::at_revision(repo.root(), &ignore, &revision).unwrap();
    assert_eq!(resolved_imports(&at_revision, caller), expected);

    // Without its manifest, `libs/a` is not a project: `alpha` is no longer found, and
    // `common` comes from neither of the two projects that still provide it.
    let mut incremental = live.clone();
    incremental.remove_file(manifest);
    std::fs::remove_file(repo.path(manifest)).unwrap();
    let rebuilt = SymbolIndex::build(repo.root(), &ignore);
    let without = vec![
        vec![],
        vec![],
        vec!["libs/b/beta/__init__.py".to_owned()],
        vec!["libs/b/ns/tool.py".to_owned()],
    ];
    assert_eq!(resolved_imports(&rebuilt, caller), without);
    assert_eq!(resolved_imports(&incremental, caller), without);
    assert!(!live.has_same_python_projects(&rebuilt));
    assert!(incremental.has_same_python_projects(&rebuilt));
}

#[test]
fn python_overloads_accessors_and_branch_definitions_are_one_symbol() {
    let source = |setter_body: &str| {
        format!(
            "import sys\nfrom typing import overload\n\n\
             class App:\n    @overload\n    def template_filter(self, name: int) -> int: ...\n    \
             @overload\n    def template_filter(self, name: str) -> str: ...\n    \
             def template_filter(self, name=None):\n        return name\n\n    \
             @property\n    def size(self) -> int:\n        return 1\n\n    \
             @size.setter\n    def size(self, value: int) -> None:\n        {setter_body}\n\n\
             if sys.version_info >= (3, 11):\n    def now():\n        return 1\nelse:\n    \
             def now():\n        return 2\n\n\
             try:\n    from fast import parse\nexcept ImportError:\n    def parse(text):\n        \
             return text\n\n\
             def later():\n    pass\n\ndef later():\n    return 1\n"
        )
    };
    let path = Path::new("pkg/app.py");
    let spans = PythonLang.extract_symbols(path, &source("pass"));
    let decls = |qualified: &str| -> Vec<&SymbolSpan> {
        spans
            .iter()
            .filter(|span| span.qualified == qualified && !span.is_import())
            .collect()
    };
    let [filter] = decls("App::template_filter")[..] else {
        panic!("{spans:?}")
    };
    assert_eq!((filter.start_line(), filter.end_line()), (6, 10));
    assert_eq!(
        filter.signature(),
        Some("def template_filter(self, name=None)")
    );
    let [size] = decls("App::size")[..] else {
        panic!("{spans:?}")
    };
    assert_eq!((size.start_line(), size.end_line()), (13, 18));
    assert_eq!(size.signature(), Some("def size(self) -> int"));
    let [now] = decls("now")[..] else {
        panic!("{spans:?}")
    };
    assert_eq!((now.start_line(), now.end_line()), (21, 25));
    assert_eq!(decls("parse").len(), 1);
    // Two plain definitions of one name are not variants of each other.
    assert_eq!(decls("later").len(), 2);

    let edited = PythonLang.extract_symbols(path, &source("return None"));
    let edited_size = edited
        .iter()
        .find(|span| span.qualified == "App::size")
        .unwrap();
    assert_ne!(edited_size.body_hash(), size.body_hash());
}

#[test]
fn python_nested_classes_qualify_through_their_enclosing_classes() {
    let spans = PythonLang.extract_symbols(
        Path::new("pkg/models.py"),
        "class Model:\n    class Meta:\n        ordering = ['id']\n\n        def label(self):\n            \
         return 'x'\n\n    class _Private:\n        def run(self):\n            pass\n\n\
         def factory():\n    class Local:\n        pass\n    return Local\n",
    );
    assert_decls(
        &spans,
        "+Class:Model +Class:Model::Meta +Method:Model::Meta::label \
         -Class:Model::_Private -Method:Model::_Private::run +Function:factory !Local",
    );
}

#[test]
fn python_tests_are_test_functions_and_methods_of_test_classes() {
    let is_test = |spans: &[SymbolSpan], qualified: &str| {
        spans
            .iter()
            .find(|span| span.qualified == qualified)
            .unwrap_or_else(|| panic!("missing {qualified} in {spans:?}"))
            .is_test()
    };
    let production = PythonLang.extract_symbols(
        Path::new("pkg/app.py"),
        "import unittest\n\nclass Flask:\n    def test_client(self):\n        pass\n\n\
         class VectorStoreIntegrationTests:\n    def test_add(self):\n        pass\n\n\
         class Checks(unittest.TestCase):\n    def test_parse(self):\n        pass\n\n\
         def test_override():\n    pass\n",
    );
    assert!(!is_test(&production, "Flask::test_client"));
    assert!(is_test(
        &production,
        "VectorStoreIntegrationTests::test_add"
    ));
    assert!(is_test(&production, "Checks::test_parse"));
    assert!(is_test(&production, "test_override"));
    assert_decls(&production, "+Method:Flask::test_client");

    let fixtures = PythonLang.extract_symbols(
        Path::new("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef app():\n    return 1\n\ndef test_ok(app):\n    pass\n",
    );
    assert!(!is_test(&fixtures, "app"));
    assert!(is_test(&fixtures, "test_ok"));
}

#[test]
fn python_enum_and_protocol_classes_declare_enums_and_interfaces() {
    let spans = PythonLang.extract_symbols(
        Path::new("pkg/kinds.py"),
        "import enum\nimport typing as t\nfrom dataclasses import dataclass\n\n\
         class Color(enum.Enum):\n    RED = 1\n\n\
         class Level(int, enum.IntEnum):\n    LOW = 1\n\n\
         class Reader(t.Protocol[T]):\n    def read(self) -> bytes: ...\n\n\
         class Plain(metaclass=Meta):\n    pass\n\n\
         @dataclass\nclass Point:\n    x: int\n",
    );
    assert_decls(
        &spans,
        "+Enum:Color +Enum:Level +Interface:Reader +Method:Reader::read +Class:Plain +Class:Point",
    );
}

#[test]
fn go_declarations_are_named_through_their_package_after_their_file() {
    let index = index_with(&[
        (
            "context.go",
            "package gin\n\ntype Context struct{}\n\nfunc (c *Context) JSON() {}\n",
        ),
        ("render/json.go", "package render\n\ntype JSON struct{}\n"),
        (
            "binding/binding.go",
            "//go:build !nomsgpack\n\npackage binding\n\ntype Binding interface{}\n",
        ),
        (
            "binding/binding_nomsgpack.go",
            "//go:build nomsgpack\n\npackage binding\n\ntype Binding interface{}\n",
        ),
        ("api/v2/client.go", "package api\n\ntype Client struct{}\n"),
    ]);
    let files = |index: &SymbolIndex, anchor: &str| -> Vec<String> {
        index
            .resolve(anchor)
            .map(|span| span.file.as_str().to_owned())
            .collect()
    };
    assert_eq!(files(&index, "gin.Context"), ["context.go"]);
    assert_eq!(files(&index, "gin::Context::JSON"), ["context.go"]);
    assert_eq!(files(&index, "render.JSON"), ["render/json.go"]);
    assert_eq!(files(&index, "api.Client"), ["api/v2/client.go"]);
    assert_eq!(files(&index, "v2::Client"), ["api/v2/client.go"]);
    // `binding.go` is also `binding::Binding` through its file name, which wins.
    assert_eq!(files(&index, "binding.Binding"), ["binding/binding.go"]);
    assert_eq!(
        files(&index, "binding_nomsgpack::Binding"),
        ["binding/binding_nomsgpack.go"]
    );
    // Lock keys stay the file names.
    let context = index.resolve("gin.Context").next().unwrap();
    assert_eq!(context.canonical_name(), "context::Context");

    // A name through a file wins over the same name through another package.
    let shadowed = index_with(&[
        ("render/json.go", "package render\n\ntype JSON struct{}\n"),
        ("api/render.go", "package api\n\ntype JSON struct{}\n"),
    ]);
    assert_eq!(files(&shadowed, "render::JSON"), ["api/render.go"]);
    assert_eq!(files(&shadowed, "render::json::JSON"), ["render/json.go"]);
}

#[test]
fn go_workspace_modules_resolve_each_others_packages() {
    let repo = TestRepo::non_git();
    let caller = "app/main.go";
    let caller_source = "package main\nimport \"example.com/lib/util\"\n";
    repo.write(
        "go.work",
        "go 1.22\n\nuse (\n\t./app\n\t\"./lib\" // shared code\n)\n",
    )
    .write(
        "app/go.mod",
        "module example.com/app\n\nrequire example.com/lib v1.0.0\n",
    )
    .write(caller, caller_source)
    .write("lib/go.mod", "module example.com/lib\n")
    .write("lib/util/util.go", "package util\n")
    .write("tool/go.mod", "module example.com/tool\n")
    .write("tool/main.go", caller_source);
    let index = SymbolIndex::build(repo.root(), &[]);
    assert_eq!(
        resolved_imports(&index, caller),
        vec![vec!["lib/util/util.go".to_owned()]]
    );
    // `tool` is not in the workspace, so the import stays external there.
    assert_eq!(
        resolved_imports(&index, "tool/main.go"),
        vec![Vec::<String>::new()]
    );

    let mut incremental = index.clone();
    incremental.remove_file("go.work");
    std::fs::remove_file(repo.path("go.work")).unwrap();
    let rebuilt = SymbolIndex::build(repo.root(), &[]);
    for index in [&incremental, &rebuilt] {
        assert_eq!(resolved_imports(index, caller), vec![Vec::<String>::new()]);
    }
    assert!(incremental.has_same_go_modules(&rebuilt));
    assert!(!index.has_same_go_modules(&rebuilt));
}

#[test]
fn go_subtests_with_literal_names_are_nested_test_symbols() {
    let spans = extract_symbols(
        Path::new("context_test.go"),
        "package gin\n\nimport \"testing\"\n\nfunc TestContextFile(t *testing.T) {\n\
         \tt.Run(\"serve existing file\", func(t *testing.T) {\n\
         \t\tt.Run(`HEAD  request`, func(t *testing.T) {})\n\t})\n\
         \tfor _, tc := range cases {\n\t\tt.Run(tc.name, func(t *testing.T) {})\n\t}\n}\n\n\
         func helper(t *testing.T) {\n\tt.Run(\"not a test\", func(t *testing.T) {})\n}\n",
    );
    let tests: Vec<&str> = spans
        .iter()
        .filter(|span| span.is_test())
        .map(|span| span.qualified.as_str())
        .collect();
    assert_eq!(
        tests,
        [
            "TestContextFile",
            "TestContextFile::serve_existing_file",
            "TestContextFile::serve_existing_file::HEAD__request",
        ]
    );
}

/// Each import's workspace files with the names it reads from each, in import order. A file
/// without names can supply any name.
fn import_names(index: &SymbolIndex, file: &str) -> Vec<BTreeMap<String, Option<Vec<String>>>> {
    index
        .file_imports(file)
        .map(|span| {
            let resolution = index.resolve_import(span);
            resolution
                .files
                .iter()
                .map(|target| {
                    let names = resolution
                        .names
                        .get(&target.file)
                        .map(|names| names.iter().cloned().collect());
                    (target.file.clone(), names)
                })
                .collect()
        })
        .collect()
}

fn names(list: &[&str]) -> Option<Vec<String>> {
    Some(list.iter().map(|name| (*name).to_owned()).collect())
}

#[test]
fn go_imports_read_the_exported_names_selected_through_their_package_name() {
    let repo = TestRepo::non_git();
    repo.write("go.mod", "module example.com/app\n")
        .write(
            "store/store.go",
            "package store\n\nfunc Get() {}\n\ntype Client struct{}\n\nfunc (c *Client) Get() {}\n\nfunc unexported() {}\n",
        )
        .write("client/v3/client.go", "package clientv3\n\nfunc New() {}\n")
        .write(
            "client/v3/build.go",
            "//go:build ignore\n\npackage main\n\nfunc main() {}\n",
        )
        .write(
            "api/api.go",
            "package api\n\nimport (\n\t\"example.com/app/client/v3\"\n\t\"example.com/app/store\"\n)\n\nvar shared store.Client\n\nfunc Serve(c *store.Client) {\n\tstore.Get()\n\tclientv3.New()\n\t_ = store.Client{}\n}\n",
        )
        .write(
            "api/alias.go",
            "package api\n\nimport s \"example.com/app/store\"\n\nfunc Alias() { s.Get() }\n",
        )
        .write(
            "api/dot.go",
            "package api\n\nimport . \"example.com/app/store\"\n\nfunc Dot() { Get() }\n",
        )
        .write(
            "api/blank.go",
            "package api\n\nimport _ \"example.com/app/store\"\n",
        );
    let index = SymbolIndex::build(repo.root(), &[]);
    let store = "store/store.go".to_owned();

    // A package used only as a type is read, and the package clause, not the path's last
    // element, names an unaliased import, even beside a build-ignored `package main` file.
    assert_eq!(
        import_names(&index, "api/api.go"),
        vec![
            BTreeMap::from([
                ("client/v3/build.go".to_owned(), names(&["New"])),
                ("client/v3/client.go".to_owned(), names(&["New"])),
            ]),
            BTreeMap::from([(store.clone(), names(&["Client", "Get"]))]),
        ]
    );
    assert_eq!(
        import_names(&index, "api/alias.go"),
        vec![BTreeMap::from([(store.clone(), names(&["Get"]))])]
    );
    assert_eq!(
        import_names(&index, "api/dot.go"),
        vec![BTreeMap::from([(store.clone(), None)])],
        "a dot import can read any exported name"
    );
    assert_eq!(
        import_names(&index, "api/blank.go"),
        vec![BTreeMap::from([(store, names(&[]))])],
        "a blank import reads no name"
    );
}

#[test]
fn python_imports_read_the_names_they_reach_through_reexports_and_submodules() {
    let repo = TestRepo::non_git();
    repo.write("pkg/__init__.py", "from ._impl import Widget as Gadget\n")
        .write("pkg/_impl.py", "class Widget:\n    pass\n")
        .write("pkg/sub.py", "class Foo:\n    pass\n\ndef helper():\n    pass\n")
        .write(
            "pkg/conf.py",
            "class Config:\n    def load(self):\n        pass\n\ndef load():\n    pass\n",
        )
        .write("pkg/whole.py", "def anything():\n    pass\n")
        .write(
            "app.py",
            "from pkg import Gadget\nfrom pkg import sub\nfrom pkg.conf import Config\nimport pkg.whole as whole\n\ndef run():\n    sub.Foo()\n    Config.load()\n    print(whole)\n    return Gadget()\n",
        );
    let index = SymbolIndex::build(repo.root(), &[]);
    let routes = import_names(&index, "app.py");
    // A renamed re-export reads the definition's own name where it is defined.
    assert_eq!(routes[0].get("pkg/_impl.py"), Some(&names(&["Widget"])));
    assert_eq!(routes[0].get("pkg/__init__.py"), Some(&names(&["Gadget"])));
    // A submodule bound by `from pkg import sub` reads the attributes taken from it.
    assert_eq!(routes[1].get("pkg/sub.py"), Some(&names(&["Foo"])));
    // An attribute of an imported class is not a module-level name.
    assert_eq!(
        routes[2],
        BTreeMap::from([("pkg/conf.py".to_owned(), names(&["Config"]))])
    );
    // A module object used whole can supply any name.
    assert_eq!(routes[3].get("pkg/whole.py"), Some(&None));
}

#[test]
fn pnpm_workspace_package_resolves_to_workspace_file_in_checkout_and_git_revision() {
    let mut repo = TestRepo::new();
    repo.write(
        "pnpm-workspace.yaml",
        "packages: [packages/*, apps/*, models/*]\n",
    )
    .write(
        "packages/engine/package.json",
        r#"{ "name": "@scf99/engine", "exports": { ".": "./src/index.ts", "./math": "./src/math.ts" } }"#,
    )
    .write(
        "packages/engine/src/index.ts",
        "export { simulate } from './sim';\n",
    )
    .write(
        "packages/engine/src/sim.ts",
        "export function simulate() { return 1; }\n",
    )
    .write(
        "packages/engine/src/math.ts",
        "export function add(a: number, b: number) { return a + b; }\n",
    )
    .write(
        "apps/game/src/view-state.ts",
        "import { simulate } from '@scf99/engine';\nimport { add } from '@scf99/engine/math';\nimport React from 'react';\n",
    );
    repo.commit("initial workspace");

    for index in [
        SymbolIndex::build(repo.root(), &[]),
        SymbolIndex::at_revision(repo.root(), &[], "HEAD").unwrap(),
    ] {
        let imports: Vec<_> = index.file_imports("apps/game/src/view-state.ts").collect();
        assert_eq!(imports.len(), 3);

        let root_res = index.resolve_import(imports[0]);
        assert_eq!(
            root_res
                .files
                .iter()
                .map(|t| t.file.as_str())
                .collect::<Vec<_>>(),
            vec!["packages/engine/src/sim.ts"]
        );
        assert!(root_res.external.is_empty(), "{:?}", root_res.external);

        let subpath_res = index.resolve_import(imports[1]);
        assert_eq!(
            subpath_res
                .files
                .iter()
                .map(|t| t.file.as_str())
                .collect::<Vec<_>>(),
            vec!["packages/engine/src/math.ts"]
        );
        assert!(
            subpath_res.external.is_empty(),
            "{:?}",
            subpath_res.external
        );

        let ext_res = index.resolve_import(imports[2]);
        assert!(ext_res.files.is_empty());
        assert_eq!(ext_res.external.len(), 1);
    }
}

#[test]
fn npm_workspaces_tsconfig_paths_and_non_workspace_fixtures() {
    let repo = TestRepo::non_git();
    repo.write(
        "package.json",
        r#"{ "private": true, "workspaces": ["packages/*", "!packages/legacy"] }"#,
    )
    .write(
        "tsconfig.json",
        r#"{ "compilerOptions": { "baseUrl": ".", "paths": { "@shared/*": ["packages/shared/src/*"] } } }"#,
    )
    .write(
        "packages/shared/package.json",
        r#"{ "name": "@acme/shared", "main": "./src/index.ts" }"#,
    )
    .write(
        "packages/shared/src/index.ts",
        "export const shared = 1;\n",
    )
    .write(
        "packages/shared/src/util.ts",
        "export const util = 2;\n",
    )
    .write(
        "packages/legacy/package.json",
        r#"{ "name": "lodash", "main": "./index.ts" }"#,
    )
    .write("packages/legacy/index.ts", "export const fake = true;\n")
    .write(
        "apps/web/main.ts",
        "import { shared } from '@acme/shared';\nimport { util } from '@shared/util';\nimport _ from 'lodash';\n",
    );

    let index = SymbolIndex::build(repo.root(), &[]);
    let imports: Vec<_> = index.file_imports("apps/web/main.ts").collect();
    assert_eq!(imports.len(), 3);

    // npm workspace package resolves locally
    let shared_res = index.resolve_import(imports[0]);
    assert_eq!(
        shared_res
            .files
            .iter()
            .map(|t| t.file.as_str())
            .collect::<Vec<_>>(),
        vec!["packages/shared/src/index.ts"]
    );
    assert!(shared_res.external.is_empty());
    // tsconfig paths alias resolves locally
    let util_res = index.resolve_import(imports[1]);
    assert_eq!(
        util_res
            .files
            .iter()
            .map(|t| t.file.as_str())
            .collect::<Vec<_>>(),
        vec!["packages/shared/src/util.ts"]
    );
    assert!(util_res.external.is_empty());
    // Excluded workspace package does NOT shadow real external npm package `lodash`
    let lodash_res = index.resolve_import(imports[2]);
    assert!(lodash_res.files.is_empty(), "{:?}", lodash_res.files);
    assert_eq!(lodash_res.external.len(), 1);
}
