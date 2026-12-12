use super::*;
use crate::history::{HistoryBatch, HistoryBatchItem, HistoryReport};
use ael_ast::SymbolIndex;
use ael_testkit::TestRepo;

/// Prefix a spec body with the `ael`, `ael.impl`, and `ael.ref` imports every fixture needs.
fn kcl(body: &str) -> String {
    format!("import ael\nimport ael.impl\nimport ael.ref\n\n{body}")
}

/// Prefix a spec body with only the `ael` import.
fn kcl_core(body: &str) -> String {
    format!("import ael\n\n{body}")
}

const AUTH: &str = "src/middleware/bearer-auth/index.ts";
const AUTH_TEST: &str = "src/middleware/bearer-auth/index.test.ts";
#[cfg(unix)]
const HMAC: &str = "src/middleware/hmac-auth/index.ts";

fn middleware_repo() -> TestRepo {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("contract_fixture", &[])
        .write(
            AUTH,
            "export function authorize(token: string): boolean { return !!token; }\n",
        )
        .write(
            AUTH_TEST,
            "import { authorize } from './index';\nauthorize('token');\n",
        )
        .write(
            "src/middleware/bearer-auth/extra.test.ts",
            "import './index';\n",
        )
        .write(
            "src/middleware/bearer-auth/invariant.test.ts",
            "import './index';\n",
        )
        .write("src/middleware/jwt/jwt.test.ts", "export {};\n")
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("adapter") { title = "Fixture", statement = "Adapter." }
ael.Component("client") { title = "Fixture", statement = "Client." }
ael.Component("tooling") { title = "Fixture", statement = "Tooling." }
ael.Component("jsx") { title = "Fixture", statement = "JSX." }
ael.Component("jsx_runtime") {
parent = ref.component("jsx")
title = "Fixture", statement = "JSX runtime."
}
ael.Component("audit") { title = "Fixture", statement = "Audit hooks." }
impl.Bind(ref.component("audit")) { owns = [impl.glob("src/middleware/bearer-auth/index.ts")] }
ael.Component("crypto") { title = "Fixture", statement = "Crypto." }
ael.Component("middleware") {
title = "Fixture", statement = "Middleware."
preserves = [ref.invariant("all_middleware")]
uses = [ref.component("jsx")]
forbids = [
    ael.Forbid(ref.component("adapter")) { reason = "Middleware does not load adapters." }
    ref.component("client")
    ref.component("tooling")
]
}
impl.Bind(ref.component("middleware")) { owns = [impl.glob("src/middleware/**")] }
ael.Component("auth_middleware") {
parent = ref.component("middleware")
title = "Fixture", statement = "Authentication middleware."
uses = [ref.component("crypto")]
forbids = [ref.component("jsx"), ref.component("client")]
}
impl.Bind(ref.component("auth_middleware")) {
owns = [impl.glob("src/middleware/bearer-auth/**")]
code = [impl.symbol("authorize")]
}
ael.Operation(ref.component("auth_middleware"), "authorize") {
title = "Fixture", statement = "Validate the token."
pre = ["A token was supplied."]
post = ["Only valid tokens are accepted."]
errors = { invalid = "Invalid token." }
preserves = [ref.invariant("valid_token")]
}
impl.Bind(ref.component("auth_middleware").operation("authorize")) {
code = [impl.symbol("authorize")]
verified_by = [impl.file("src/middleware/bearer-auth/index.test.ts")]
}
ael.Invariant("valid_token") {
title = "Fixture", statement = "Reject invalid tokens."
scope = [ref.component("auth_middleware").operation("authorize")]
}
impl.Bind(ref.invariant("valid_token")) {
verified_by = [impl.file("src/middleware/bearer-auth/invariant.test.ts")]
}
ael.Invariant("jwt_algorithm_pinned_by_caller") {
title = "Fixture", statement = "The JWT caller pins an algorithm."
scope = [ref.component("auth_middleware")]
}
impl.Bind(ref.invariant("jwt_algorithm_pinned_by_caller")) {
verified_by = [impl.file("src/middleware/jwt/jwt.test.ts")]
}
ael.Invariant("all_middleware") {
title = "Fixture", statement = "Middleware honors ordering."
scope = [ref.component("middleware")]
}
impl.Bind(ref.invariant("all_middleware")) {
verified_by = [impl.file("src/middleware/compress/index.test.ts")]
}
ael.Decision("auth_tokens") {
title = "Token validation"
statement = "Use token validation."
rationale = "Authentication needs an explicit validation step."
governs = [ref.component("auth_middleware").operation("authorize")]
motivated_by = [ref.invariant("valid_token")]
}
ael.Decision("parent_only") {
title = "Fixture", statement = "Share the parent transport."
rationale = "Middleware shares the parent transport."
governs = [ref.component("middleware")]
}
ael.Flow("validate") {
mode = "pipeline"
title = "Fixture", statement = "Validate."
steps = [ref.component("auth_middleware").operation("authorize")]
}
ael.Flow("request") {
mode = "pipeline"
title = "Fixture", statement = "Handle a request."
steps = [ref.flow("validate")]
effects = { forbids = ["io"] }
}
"#),
        );
    for id in ["compress", "csrf", "cache"] {
        repo.write(
            &format!("src/middleware/{id}/index.ts"),
            &format!("export function {id}(): void {{}}\n"),
        )
        .write(
            &format!("src/middleware/{id}/index.test.ts"),
            "export function test_middleware(): void {}\n",
        )
        .spec(
            &format!("{id}.k"),
            &format!(
                r#"
import ael
import ael.impl
import ael.ref

ael.Component("{id}") {{
parent = ref.component("middleware")
title = "Fixture", statement = "Sibling middleware."
}}
impl.Bind(ref.component("{id}")) {{ owns = [impl.glob("src/middleware/{id}/**")] }}
ael.Operation(ref.component("{id}"), "{id}") {{ title = "Fixture", statement = "Run middleware." }}
impl.Bind(ref.component("{id}").operation("{id}")) {{
code = [impl.symbol("{id}")]
verified_by = [impl.file("src/middleware/{id}/index.test.ts")]
}}
"#,
            ),
        );
    }
    repo
}

#[test]
fn contract_partial_batch_warns_and_keeps_available_items() {
    let repo = middleware_repo();
    repo.spec(
        "broken/bad.k",
        &kcl_core(
            r#"
ael.Component("broken") { unknown_field = true }
"#,
        ),
    );
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let index = SymbolIndex::build(repo.root(), &[]);
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let paths = [AUTH.to_owned()];
    assert_eq!(
        EditContractBatch::for_paths(&bound, None, &paths).corpus_status,
        CorpusStatus::Complete
    );
    assert!(!workspace.compile_error_messages().is_empty());
    let batch =
        EditContractBatch::for_paths_with_status(&bound, None, &paths, CorpusStatus::Partial);
    assert_eq!(batch.corpus_status, CorpusStatus::Partial);
    assert_eq!(
        serde_json::to_value(&batch).unwrap()["corpus_status"],
        "partial"
    );
    assert!(matches!(
        batch.items.as_slice(),
        [EditContractItem::Ok { .. }]
    ));
    let markdown = batch.render_markdown();
    assert!(markdown.starts_with(
        "> Warning: partial spec compilation; rules from unhealthy directories may be missing."
    ));
    assert!(markdown.contains("component.auth_middleware"));
}

#[test]
fn contract_component_anchor_keeps_sibling_invariant_at_component_scope() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let index = SymbolIndex::build(repo.root(), &[]);
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let contract = EditContract::for_path(&bound, None, AUTH).unwrap();
    assert!(
        contract.anchors[0]
            .entities
            .iter()
            .any(|key| key == "component.auth_middleware")
    );
    let jwt = contract
        .invariants
        .iter()
        .find(|rule| rule.entity == "invariant.jwt_algorithm_pinned_by_caller")
        .unwrap();
    assert_eq!(jwt.scope, ScopeLevel::Component);
    assert!(
        !contract
            .verifiers
            .iter()
            .any(|verifier| verifier.entity == jwt.entity)
    );
}

#[test]
fn contract_test_file_lists_only_verifiers_in_that_file() {
    let repo = middleware_repo();
    let file = "src/utils/buffer.test.ts";
    repo.write(file, "export function checksBuffer() {}\n")
        .spec(
            "buffer.k",
            &kcl(r#"
ael.Invariant("buffer_size") {
title = "Fixture", statement = "Buffer sizes are stable."
scope = [ref.component("middleware")]
}
impl.Bind(ref.invariant("buffer_size")) {
verified_by = [
    impl.symbol("checksBuffer"),
    impl.file("src/middleware/jwt/jwt.test.ts")
]
}
"#),
        );
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    assert!(
        workspace.compile_errors().is_empty(),
        "{:?}",
        workspace.compile_error_summary()
    );
    let index = SymbolIndex::build(repo.root(), effective_ignore_filter(&[]).patterns());
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let contract = EditContract::for_path(&bound, None, file).unwrap();
    let [verifier] = contract.verifiers.as_slice() else {
        panic!("expected one bound verifier, got {:?}", contract.verifiers);
    };
    assert_eq!(verifier.entity, "invariant.buffer_size");
    assert_eq!(verifier.kind, "symbol");
    assert_eq!(verifier.file.as_deref(), Some(file));
    assert_eq!(verifier.line, Some(1));
}

#[test]
fn contract_directory_uses_glob_ownership() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let index = SymbolIndex::build(repo.root(), &[]);
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let paths = ["src/middleware/bearer-auth/", "src/middleware/bearer-auth"].map(str::to_owned);
    let batch = EditContractBatch::for_paths(&bound, None, &paths);
    let [EditContractItem::Ok { contract, .. }] = batch.items.as_slice() else {
        panic!("expected one directory contract, got {:?}", batch.items);
    };
    assert_eq!(serde_json::to_value(contract.kind).unwrap(), "directory");
    assert!(contract.exists);
    assert!(contract.boundaries_enforced);
    assert_eq!(
        contract
            .forbids
            .iter()
            .map(|rule| rule.target.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "component.adapter",
            "component.client",
            "component.jsx",
            "component.tooling"
        ])
    );
    assert!(contract.owners.iter().any(|owner| {
        owner.primary
            && owner.entity == "component.auth_middleware"
            && owner.glob == "src/middleware/bearer-auth/**"
    }));
}

#[test]
fn contract_directory_matches_extension_globs_even_before_children_are_indexed() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("directory_contract", &[])
        .write("src/caller.ts", "export function caller() {}")
        .write("src/nested/other.ts", "export function other() {}")
        .spec(
            "system.k",
            &kcl(r#"ael.Component("caller") {
title = "Fixture", statement = "Call application services."
forbids = [ref.component("callee")]
}
ael.Component("callee") { title = "Fixture", statement = "Provide an isolated service." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("src/*.ts")] }
"#),
        );
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    assert!(
        workspace.compile_errors().is_empty(),
        "{:?}",
        workspace.compile_errors()
    );
    let index = SymbolIndex::default();
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let contract = EditContract::for_path(&bound, None, "src").unwrap();

    assert_eq!(serde_json::to_value(contract.kind).unwrap(), "directory");
    assert!(contract.boundaries_enforced);
    assert_eq!(contract.owners[0].glob, "src/*.ts");
    assert_eq!(contract.forbids[0].target, "component.callee");
    assert!(
        !EditContract::for_path(&bound, None, "src/nested")
            .unwrap()
            .boundaries_enforced
    );
}

#[test]
fn contract_predicts_indexed_kind_for_a_bench_prefixed_source_file() {
    let repo = middleware_repo();
    let file = "src/middleware/bearer-auth/bench_parser.ts";
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let filter = effective_ignore_filter(&[]);
    let before = SymbolIndex::build(repo.root(), filter.patterns());
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &before);
    let prospective = EditContract::for_path(&bound, None, file).unwrap();
    assert!(!prospective.exists);
    assert_eq!(prospective.kind, FileKind::Source);
    assert!(prospective.boundaries_enforced);

    repo.write(file, "export function parse() {}");
    let after = SymbolIndex::build(repo.root(), filter.patterns());
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &after);
    let existing = EditContract::for_path(&bound, None, file).unwrap();
    assert!(after.contains_file(file));
    assert!(existing.exists);
    assert_eq!(existing.kind, prospective.kind);
    assert_eq!(
        existing.boundaries_enforced,
        prospective.boundaries_enforced
    );
}

fn scope_repo() -> TestRepo {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("scope_fixture", &[])
        .write("src/lib.rs", "pub fn run() {}\n")
        .write("src/helper.rs", "pub fn help() {}\n")
        .write("tests/core_rule.rs", "#[test]\nfn core_rule() {}\n")
        .write("tests/run.rs", "#[test]\nfn run() {}\n")
        .write("loose/free.rs", "pub fn free() {}\n")
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("core") { title = "Fixture", statement = "Core." }
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")] }
ael.Operation(ref.component("core"), "run") {
title = "Fixture", statement = "Run."
preserves = [ref.invariant("run_rule")]
}
impl.Bind(ref.component("core").operation("run")) {
code = [impl.symbol("run")]
verified_by = [impl.file("tests/run.rs")]
}
ael.Invariant("core_rule") {
title = "Fixture", statement = "Core stays consistent."
scope = [ref.component("core")]
}
impl.Bind(ref.invariant("core_rule")) { verified_by = [impl.file("tests/core_rule.rs")] }
ael.Invariant("run_rule") {
title = "Fixture", statement = "Run is idempotent."
scope = [ref.component("core").operation("run")]
}
ael.Constraint("run_limit") {
category = "resource"
title = "Fixture", statement = "Run stays under a second."
scope = [ref.component("core").operation("run")]
}
ael.Decision("run_design") {
title = "Fixture", statement = "Run in one pass."
rationale = "Simpler."
governs = [ref.component("core").operation("run")]
}
"#),
        );
    repo
}

fn scope_contract(repo: &TestRepo, path: &str) -> (EditContract, String) {
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    assert_eq!(workspace.compile_error_messages(), Vec::<String>::new());
    let index = SymbolIndex::build(repo.root(), &[]);
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let batch = EditContractBatch::for_paths(&bound, None, &[path.to_owned()]);
    let markdown = batch.render_markdown();
    let [EditContractItem::Ok { contract, .. }] = batch.items.as_slice() else {
        panic!("expected one contract: {batch:?}");
    };
    (contract.as_ref().clone(), markdown)
}

#[test]
fn contract_verify_section_covers_file_component_and_unowned_scopes() {
    let repo = scope_repo();

    // A file with its own verifier keeps it and skips the component fallback.
    let (contract, markdown) = scope_contract(&repo, "src/lib.rs");
    assert!(!contract.verifiers.is_empty(), "{contract:?}");
    assert!(contract.component_verifiers.is_empty(), "{contract:?}");
    assert!(
        !markdown.contains("Run the verifiers of its component"),
        "{markdown}"
    );

    // A file without one falls back to the component's verifiers.
    let (contract, markdown) = scope_contract(&repo, "src/helper.rs");
    assert!(contract.verifiers.is_empty(), "{contract:?}");
    let targets: Vec<_> = contract
        .component_verifiers
        .iter()
        .map(|verifier| (verifier.entity.as_str(), verifier.target.as_str()))
        .collect();
    assert_eq!(targets, [("invariant.core_rule", "tests/core_rule.rs")]);
    assert!(
        markdown.contains("Run the verifiers of its component:\n- `tests/core_rule.rs`"),
        "{markdown}"
    );

    // An unowned file still gets a verify section and no scope list.
    let (contract, markdown) = scope_contract(&repo, "loose/free.rs");
    assert!(contract.owners.is_empty(), "{contract:?}");
    assert!(
        markdown.contains("## Verify after editing\nNo verifier covers this file.\n"),
        "{markdown}"
    );
    assert!(!markdown.contains("## Also in scope"), "{markdown}");
}

#[test]
fn contract_lists_unlisted_entities_in_scope_by_id() {
    let repo = scope_repo();
    let (contract, markdown) = scope_contract(&repo, "src/helper.rs");
    let scope = &contract.also_in_scope;
    assert_eq!(scope.operations, ["operation.core::run"]);
    assert_eq!(scope.invariants, ["invariant.run_rule"]);
    assert_eq!(scope.constraints, ["constraint.run_limit"]);
    assert_eq!(scope.decisions, ["decision.run_design"]);
    for listed in [
        "`operation.core::run`",
        "`invariant.run_rule`",
        "`constraint.run_limit`",
        "`decision.run_design`",
    ] {
        assert!(markdown.contains(listed), "missing {listed}:\n{markdown}");
    }
}

#[test]
fn contract_of_a_non_code_check_file_lists_its_own_check() {
    let repo = TestRepo::non_git();
    repo.with_kcl_mod("other_fixture", &[])
        .write("src/lib.rs", "pub fn serve() {}\n")
        .write("proofs/api.tla", "---- MODULE api ----\n====\n")
        .spec(
            "system.k",
            &kcl(r#"
ael.Component("api") { title = "Fixture", statement = "API." }
impl.Bind(ref.component("api")) { owns = [impl.glob("src/**")] }
ael.Operation(ref.component("api"), "serve") { title = "Fixture", statement = "Serve." }
impl.Bind(ref.component("api").operation("serve")) {
code = [impl.symbol("serve")]
verified_by = [impl.file("proofs/api.tla")]
}
"#),
        );
    let (proof, markdown) = scope_contract(&repo, "proofs/api.tla");
    assert_eq!(proof.kind, FileKind::Other);
    let verifiers: Vec<_> = proof
        .verifiers
        .iter()
        .map(|c| (c.entity.as_str(), c.target.as_str()))
        .collect();
    assert_eq!(verifiers, [("operation.api::serve", "proofs/api.tla")]);
    assert!(
        markdown.contains("## Verify after editing\n- `proofs/api.tla` — operation.api::serve"),
        "{markdown}"
    );
}

#[test]
fn contract_does_not_repeat_listed_entities_in_scope() {
    let repo = scope_repo();
    let (contract, _) = scope_contract(&repo, "src/lib.rs");
    let listed = contract.listed_entities();
    assert!(listed.contains("invariant.run_rule"), "{listed:?}");
    for (_, ids) in contract.also_in_scope.groups() {
        assert!(
            ids.iter().all(|id| !listed.contains(id.as_str())),
            "{ids:?}"
        );
    }
    assert!(contract.also_in_scope.operations.is_empty(), "{contract:?}");
}

#[test]
fn contract_batch_markdown_separates_success_and_error_items() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let index = SymbolIndex::default();
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let batch =
        EditContractBatch::for_paths(&bound, None, &[AUTH.to_owned(), "../outside".to_owned()]);
    let markdown = batch.render_markdown();
    assert!(
        markdown.contains("\n\n---\n\n# Edit contract: ../outside\n"),
        "{markdown}"
    );
    assert!(markdown.ends_with('\n'));
}

#[test]
fn history_batch_renders_each_item_with_the_history_template() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let report = HistoryReport::build(repo.root(), &workspace, "invariant.valid_token", 0).unwrap();
    let batch = HistoryBatch {
        items: vec![
            HistoryBatchItem::Ok {
                target: "invariant.valid_token".to_owned(),
                history: Box::new(report.clone()),
            },
            HistoryBatchItem::Error {
                target: "nope".to_owned(),
                error: ItemError::new(ItemErrorCode::UnknownTarget, "No entity matches."),
            },
        ],
    };
    let markdown = batch.render_markdown(false);
    assert!(
        markdown.starts_with(report.render_markdown().trim_end()),
        "{markdown}"
    );
    assert!(markdown.contains("decision.auth_tokens"), "{markdown}");
    assert!(
        markdown.ends_with("\n\n---\n\n# History: `nope`\n\n> No entity matches.\n"),
        "{markdown}"
    );
    let wire = serde_json::to_value(&batch).unwrap();
    assert_eq!(wire["items"][0]["history"]["entity"]["id"], "valid_token");
    assert_eq!(wire["items"][1]["error"]["code"], "unknown_target");
}

#[test]
fn contract_forbid_reports_the_declared_subtree_once() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let index = SymbolIndex::build(repo.root(), &[]);
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let contract = EditContract::for_path(&bound, None, AUTH).unwrap();
    let jsx_targets: Vec<_> = contract
        .forbids
        .iter()
        .filter(|rule| rule.target.starts_with("component.jsx"))
        .map(|rule| rule.target.as_str())
        .collect();
    assert_eq!(jsx_targets, ["component.jsx"]);
}

#[test]
fn contract_keeps_only_file_local_operations_and_verifiers() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    if let Some(errors) = workspace.compile_error_summary() {
        panic!("invalid middleware fixture:\n{errors}");
    }
    let index = SymbolIndex::build(
        repo.root(),
        crate::drift::effective_ignore_filter(&[]).patterns(),
    );
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let contract = EditContract::for_path(&bound, None, AUTH).unwrap();
    let markdown = contract.render_markdown(AUTH);
    for sibling in ["compress", "csrf", "cache"] {
        assert!(!markdown.contains(sibling), "{markdown}");
    }
    assert_eq!(contract.uses, ["component.crypto"]);
    assert_eq!(
        contract
            .owners
            .iter()
            .filter(|owner| owner.primary)
            .map(|owner| owner.entity.as_str())
            .collect::<Vec<_>>(),
        ["component.audit", "component.auth_middleware"]
    );
    assert_eq!(contract.anchors.len(), 1);
    assert!(
        contract.anchors[0]
            .signature
            .as_deref()
            .unwrap()
            .contains("token: string")
    );
    assert_eq!(
        contract
            .verifiers
            .iter()
            .map(|verifier| verifier.file.as_deref().unwrap())
            .collect::<Vec<_>>(),
        [AUTH_TEST, "src/middleware/bearer-auth/invariant.test.ts"]
    );
    assert_eq!(contract.tests, ["src/middleware/bearer-auth/extra.test.ts"]);
    assert_eq!(contract.decisions.len(), 1);
    assert_eq!(contract.decisions[0].entity, "decision.auth_tokens");
    assert_eq!(contract.forbidden_effects.len(), 1);
    assert_eq!(contract.forbidden_effects[0].entity, "flow.request");
    assert!(
        markdown.contains("child of `component.middleware`"),
        "{markdown}"
    );
    assert!(markdown.contains("Reject invalid tokens."), "{markdown}");
    assert!(
        !markdown.contains("Middleware honors ordering."),
        "{markdown}"
    );

    assert_eq!(markdown.matches("`component.adapter`").count(), 1);

    let test = EditContract::for_path(&bound, None, AUTH_TEST).unwrap();
    assert!(matches!(test.kind, FileKind::Test));
    assert!(!test.boundaries_enforced);
    assert_eq!(test.verifiers.len(), 1);
    assert_eq!(test.verifiers[0].file.as_deref(), Some(AUTH_TEST));
    assert_eq!(test.under_test, [AUTH]);
}

#[test]
fn contract_projects_live_signature_and_lock_state() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let graph = &workspace.graph;
    let index = SymbolIndex::build(repo.root(), &[]);
    let bound = BoundWorkspace::new(repo.root(), graph, &index);
    let lock = bound.compute_lock();
    let contract = EditContract::for_path(&bound, Some(&lock), AUTH).unwrap();
    assert_eq!(contract.anchors[0].lock_state, LockState::Match);
    let unlocked = EditContract::for_path(&bound, Some(&Lockfile::new()), AUTH).unwrap();
    assert_eq!(unlocked.anchors[0].lock_state, LockState::Unlocked);

    for (source, expected) in [
        (
            "export function authorize(token: string): boolean { return false; }",
            LockState::Match,
        ),
        (
            "export function authorize(token: number): boolean { return false; }",
            LockState::SignatureChanged,
        ),
    ] {
        repo.write(AUTH, source);
        let index = SymbolIndex::build(repo.root(), &[]);
        let bound = BoundWorkspace::new(repo.root(), graph, &index);
        let edited = EditContract::for_path(&bound, Some(&lock), AUTH).unwrap();
        assert_eq!(edited.anchors[0].lock_state, expected);
    }
}

#[test]
#[cfg(unix)]
fn contract_batch_keeps_prospective_files_and_isolates_escapes() {
    let repo = middleware_repo();
    let workspace = ael_kcl::load_workspace(repo.root()).unwrap();
    let index = SymbolIndex::default();
    let bound = BoundWorkspace::new(repo.root(), &workspace.graph, &index);
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), repo.path("escape")).unwrap();
    let paths = [HMAC, "/tmp/escape.ts", HMAC, "escape/future.ts", AUTH].map(str::to_owned);
    let batch = EditContractBatch::for_paths(&bound, None, &paths);
    let [
        EditContractItem::Ok { file, contract },
        EditContractItem::Error { error, .. },
        EditContractItem::Error {
            error: symlink_error,
            ..
        },
        EditContractItem::Ok { .. },
    ] = batch.items.as_slice()
    else {
        panic!("unexpected batch: {batch:?}");
    };
    assert_eq!(file, HMAC);
    assert!(!contract.exists);
    assert_eq!(contract.owners.len(), 1);
    assert_eq!(contract.owners[0].entity, "component.middleware");
    assert!(contract.owners[0].primary);
    assert_eq!(
        contract
            .forbids
            .iter()
            .map(|rule| rule.target.as_str())
            .collect::<Vec<_>>(),
        ["component.adapter", "component.client", "component.tooling"]
    );
    assert!(contract.notes.iter().any(|note| {
        matches!(note.code, ContractNoteCode::SiblingComponentNotMatched)
            && note.message.contains("auth_middleware")
    }));
    assert!(matches!(error.code, ItemErrorCode::OutsideRepo));
    assert!(matches!(symlink_error.code, ItemErrorCode::OutsideRepo));
    assert!(batch.render_markdown().contains("(does not exist yet)"));
}
