use std::path::Path;
use std::process::{Command, Output};

use ael_engine::{
    BreakingChange, CheckReport, DiffReport, EditContractBatch, EditContractItem, EntityChange,
    MapReport,
};
use ael_model::{
    CorpusStatus, EntityKey, EntityKind, FileKind, ItemErrorCode, LockState, MapLockStatus, Rule,
};
use ael_testkit::TestRepo;
use rstest::rstest;

const TWO_COMPONENT_SPEC: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("api") {
    title = "API"
    statement = "Handles incoming requests."
    forbids = [ref.component("storage")]
}

ael.Component("storage") {
    title = "Storage"
    statement = "Persists durable records."
}

ael.Invariant("isolated_storage") {
    title = "Isolated storage"
    statement = "API never imports storage directly."
    scope = [ref.component("api")]
}

ael.Operation(ref.component("api"), "handle") {
    title = "Handle"
    statement = "Serve one API request."
    preserves = [ref.invariant("isolated_storage")]
}

impl.Bind(ref.component("api")) {
    owns = [impl.glob("src/api*.rs")]
}

impl.Bind(ref.component("storage")) {
    owns = [impl.glob("src/storage*.rs")]
}

impl.Bind(ref.component("api").operation("handle")) {
    code = [impl.symbol("handle", file = "src/api.rs")]
}

impl.Bind(ref.invariant("isolated_storage")) {
    verified_by = [impl.file("src/api.rs")]
}
"#;

fn ael_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ael")
}

fn run_ael(root: &Path, args: &[&str]) -> Output {
    Command::new(ael_bin())
        .current_dir(root)
        .env("AEL_NO_DAEMON", "1")
        .env("GIT_CONFIG_GLOBAL", root.join(".git/ael-test-global-config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("AEL_BASE")
        .args(args)
        .output()
        .expect("spawn ael")
}

fn fixture_repo() -> TestRepo {
    let mut repo = TestRepo::new();
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"contract_fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .write("src/lib.rs", "pub mod api;\npub mod storage;\n")
    .write("src/api.rs", "pub fn handle() -> usize { 1 }\n")
    .write("src/storage.rs", "pub fn persist() -> usize { 2 }\n")
    .with_kcl_mod("contract_fixture", &[])
    .spec("system.k", TWO_COMPONENT_SPEC);

    // Let src/lib.rs be owned by api so the baseline workspace is completely clean.
    repo.spec(
        "system.k",
        &TWO_COMPONENT_SPEC.replace(
            r#"owns = [impl.glob("src/api*.rs")]"#,
            r#"owns = [impl.glob("src/api*.rs"), impl.glob("src/lib.rs")]"#,
        ),
    );

    let lock = run_ael(repo.root(), &["lock"]);
    assert_eq!(lock.status.code(), Some(0), "initial lock failed: {lock:?}");
    repo.commit("feat: baseline fixture");
    repo
}

// ---------------------------------------------------------------------------
// `ael check --json` typed DTO contract matrix
// ---------------------------------------------------------------------------

enum CheckScenario {
    Clean,
    UnownedFile,
    ForbiddenImport,
    ReadonlySpecBlocked,
    ReadonlySpecAccepted,
}

#[rstest]
#[case::clean_workspace(CheckScenario::Clean, &["check", "--json"], 0, None, false)]
#[case::unowned_file(CheckScenario::UnownedFile, &["check", "--json"], 1, Some(Rule::BindUnownedFile), false)]
#[case::forbidden_import(CheckScenario::ForbiddenImport, &["check", "--json"], 1, Some(Rule::ArchForbiddenDep), false)]
#[case::readonly_spec_blocked(CheckScenario::ReadonlySpecBlocked, &["check", "--json"], 3, Some(Rule::ModelReadonlySpec), true)]
#[case::readonly_spec_accepted(CheckScenario::ReadonlySpecAccepted, &["check", "--yes", "--json"], 0, None, false)]
fn check_json_contract(
    #[case] scenario: CheckScenario,
    #[case] args: &[&str],
    #[case] expected_exit: i32,
    #[case] expected_rule: Option<Rule>,
    #[case] expect_readonly_violation: bool,
) {
    let repo = fixture_repo();

    match scenario {
        CheckScenario::Clean => {}
        CheckScenario::UnownedFile => {
            repo.write("loose/orphan.rs", "pub fn orphan() {}\n");
        }
        CheckScenario::ForbiddenImport => {
            repo.write(
                "src/api.rs",
                "use crate::storage::persist;\npub fn handle() -> usize { persist() }\n",
            );
        }
        CheckScenario::ReadonlySpecBlocked | CheckScenario::ReadonlySpecAccepted => {
            let current = std::fs::read_to_string(repo.path(".ael/system.k")).unwrap();
            repo.spec(
                "system.k",
                &current.replace("Handles incoming requests.", "Handles HTTP requests."),
            );
        }
    }

    let output = run_ael(repo.root(), args);
    assert_eq!(
        output.status.code(),
        Some(expected_exit),
        "unexpected exit code for {args:?}: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: CheckReport = serde_json::from_slice(&output.stdout).expect("valid CheckReport");
    assert_eq!(
        report.is_readonly_spec_violation(),
        expect_readonly_violation
    );

    match expected_rule {
        None => {
            let eval = report
                .evaluated()
                .expect("passing check must be evaluated");
            assert!(report.passed());
            assert_eq!(report.error_count(), 0);
            assert!(eval.diagnostics.is_empty());
        }
        Some(rule) => {
            assert!(
                report.diagnostics().iter().any(|d| d.rule == rule),
                "expected diagnostic rule {rule:?}, got {:?}",
                report
                    .diagnostics()
                    .iter()
                    .map(|d| d.rule)
                    .collect::<Vec<_>>()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// `ael map --json` typed DTO contract matrix
// ---------------------------------------------------------------------------

enum MapScenario {
    Locked,
    Unlocked,
    MissingSpecDir,
}

#[rstest]
#[case::locked_workspace(MapScenario::Locked, 0, Some(MapLockStatus::Present))]
#[case::unlocked_workspace(MapScenario::Unlocked, 0, Some(MapLockStatus::Missing))]
#[case::missing_ael_dir(MapScenario::MissingSpecDir, 2, None)]
fn map_json_contract(
    #[case] scenario: MapScenario,
    #[case] expected_exit: i32,
    #[case] expected_lock_status: Option<MapLockStatus>,
) {
    let repo = match scenario {
        MapScenario::Locked => fixture_repo(),
        MapScenario::Unlocked => {
            let repo = fixture_repo();
            repo.remove(".ael/ael.lock");
            repo
        }
        MapScenario::MissingSpecDir => TestRepo::new(),
    };

    let output = run_ael(repo.root(), &["map", "--json"]);
    assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");

    if let Some(lock_status) = expected_lock_status {
        let report: MapReport = serde_json::from_slice(&output.stdout).expect("valid MapReport");
        assert_eq!(report.corpus_status, CorpusStatus::Complete);
        assert_eq!(report.lock_status, lock_status);

        let ids: Vec<&str> = report.components.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["api", "storage"]);

        let api = report
            .components
            .iter()
            .find(|c| c.id == "api")
            .expect("api component present");
        assert_eq!(api.forbids, vec!["storage"]);
        assert_eq!(report.total_entities, 4);
    }
}

// ---------------------------------------------------------------------------
// `ael diff --json` typed DTO contract matrix
// ---------------------------------------------------------------------------

enum DiffScenario {
    Unchanged,
    NonBreakingAddition,
    BreakingRemoval,
    StatementReword,
}

#[rstest]
#[case::unchanged(DiffScenario::Unchanged, 0, false)]
#[case::non_breaking_addition(DiffScenario::NonBreakingAddition, 0, false)]
#[case::breaking_entity_removal(DiffScenario::BreakingRemoval, 1, true)]
#[case::statement_reword_review_required(DiffScenario::StatementReword, 0, false)]
fn diff_json_contract(
    #[case] scenario: DiffScenario,
    #[case] expected_exit: i32,
    #[case] expect_breaking: bool,
) {
    let mut repo = fixture_repo();
    let base_rev = repo.commit("chore: base marker");

    match scenario {
        DiffScenario::Unchanged => {}
        DiffScenario::NonBreakingAddition => {
            let mut current = std::fs::read_to_string(repo.path(".ael/system.k")).unwrap();
            current.push_str(
                "\nael.Component(\"metrics\") {\n    title = \"Metrics\"\n    statement = \"Collects counters.\"\n}\n",
            );
            repo.spec("system.k", &current);
            repo.commit("feat: add metrics component");
        }
        DiffScenario::BreakingRemoval => {
            repo.spec(
                "system.k",
                r#"import ael
import ael.impl
import ael.ref

ael.Component("api") {
    title = "API"
    statement = "Handles incoming requests."
}

ael.Invariant("isolated_storage") {
    title = "Isolated storage"
    statement = "API never imports storage directly."
    scope = [ref.component("api")]
}

ael.Operation(ref.component("api"), "handle") {
    title = "Handle"
    statement = "Serve one API request."
    preserves = [ref.invariant("isolated_storage")]
}

impl.Bind(ref.component("api")) {
    owns = [impl.glob("src/api*.rs"), impl.glob("src/lib.rs")]
}

impl.Bind(ref.component("api").operation("handle")) {
    code = [impl.symbol("handle", file = "src/api.rs")]
}

impl.Bind(ref.invariant("isolated_storage")) {
    verified_by = [impl.file("src/api.rs")]
}
"#,
            );
            repo.commit("refactor: remove storage component");
        }
        DiffScenario::StatementReword => {
            let current = std::fs::read_to_string(repo.path(".ael/system.k")).unwrap();
            repo.spec(
                "system.k",
                &current.replace(
                    "API never imports storage directly.",
                    "API must never import the storage module directly.",
                ),
            );
            repo.commit("docs: tighten invariant wording");
        }
    }

    let output = run_ael(
        repo.root(),
        &[
            "diff",
            "--base",
            &base_rev,
            "HEAD",
            "--fail-on-breaking",
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");

    let report: DiffReport = serde_json::from_slice(&output.stdout).expect("valid DiffReport");
    assert_eq!(report.has_breaking_changes(), expect_breaking);

    match scenario {
        DiffScenario::Unchanged => {
            assert!(report.diff.changes.is_empty());
            assert!(report.diff.breaking_changes.is_empty());
            assert!(report.diff.contract_text_changes.is_empty());
        }
        DiffScenario::NonBreakingAddition => {
            let metrics_key = EntityKey::new(EntityKind::Component, "metrics");
            assert!(report.diff.changes.iter().any(|change| {
                matches!(change, EntityChange::Added { key, .. } if *key == metrics_key)
            }));
        }
        DiffScenario::BreakingRemoval => {
            let storage_key = EntityKey::new(EntityKind::Component, "storage");
            assert!(report.diff.changes.iter().any(|change| {
                matches!(change, EntityChange::Removed { key, .. } if *key == storage_key)
            }));
            assert!(report.diff.breaking_changes.iter().any(|bc| {
                matches!(bc, BreakingChange::EntityRemoved { key } if *key == storage_key)
            }));
        }
        DiffScenario::StatementReword => {
            let inv_key = EntityKey::new(EntityKind::Invariant, "isolated_storage");
            assert!(
                report
                    .diff
                    .contract_text_changes
                    .iter()
                    .any(|c| c.key == inv_key)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// `ael contract --json` typed DTO contract matrix
// ---------------------------------------------------------------------------

#[rstest]
#[case::existing_anchored_file(&["src/api.rs"], 0, true, false)]
#[case::prospective_owned_file(&["src/api_v2.rs"], 0, false, false)]
#[case::partial_batch_outside_repo(&["src/api.rs", "../outside.rs"], 4, true, true)]
fn edit_contract_json_contract(
    #[case] targets: &[&str],
    #[case] expected_exit: i32,
    #[case] expect_first_exists: bool,
    #[case] expect_outside_error: bool,
) {
    let repo = fixture_repo();
    let mut args = vec!["contract", "--json"];
    args.extend_from_slice(targets);

    let output = run_ael(repo.root(), &args);
    assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");

    let batch: EditContractBatch =
        serde_json::from_slice(&output.stdout).expect("valid EditContractBatch");
    assert_eq!(batch.corpus_status, CorpusStatus::Complete);
    assert_eq!(batch.items.len(), targets.len());

    match &batch.items[0] {
        EditContractItem::Ok { file, contract } => {
            assert_eq!(file, targets[0]);
            assert_eq!(contract.kind, FileKind::Source);
            assert_eq!(contract.exists, expect_first_exists);
            assert!(contract.owners.iter().any(|o| o.entity == "component.api"));
            assert!(
                contract
                    .forbids
                    .iter()
                    .any(|f| f.target == "component.storage")
            );
            if expect_first_exists {
                assert!(
                    contract.anchors.iter().any(|a| {
                        a.symbol == "crate::api::handle"
                            && a.lock_state == LockState::Match
                            && a.entities.iter().any(|e| e == "operation.api::handle")
                    }),
                    "expected locked anchor for operation.api::handle, got {:?}",
                    contract.anchors
                );
            }
        }
        EditContractItem::Error { error, .. } => {
            panic!("expected Ok edit contract for {}, got {error:?}", targets[0]);
        }
    }

    if expect_outside_error {
        match &batch.items[1] {
            EditContractItem::Error { error, .. } => {
                assert_eq!(error.code, ItemErrorCode::OutsideRepo);
            }
            EditContractItem::Ok { file, .. } => {
                panic!("expected OutsideRepo error for {file}");
            }
        }
    }
}
