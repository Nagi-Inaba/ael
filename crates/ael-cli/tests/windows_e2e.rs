#![cfg(windows)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use ael_engine::{EditContractBatch, EditContractItem, SpecDir, SpecPath};
use ael_model::ItemErrorCode;
use ael_testkit::TestRepo;
use serde_json::Value;

const SYSTEM: &str = r#"import ael
import ael.impl
import ael.ref

ael.Component("fixture") { title = "Fixture", statement = "Fixture." }
ael.Operation(ref.component("fixture"), "tick") { title = "Fixture", statement = "Tick." }
impl.Bind(ref.component("fixture")) { owns = [impl.glob("src/**")] }
impl.Bind(ref.component("fixture").operation("tick")) { code = [impl.symbol("tick", file = "src/lib.rs")] }
"#;

fn ael(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ael"));
    command
        .current_dir(root)
        .env("AEL_NO_DAEMON", "1")
        .env("AEL_NO_CACHE", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            root.join(".git/ael-test-global-config"),
        )
        .env("KCL_PKG_PATH", root.join("vendor-test"));
    command
}

fn run(root: &Path, args: &[&str]) -> Vec<u8> {
    let output = ael(root).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?} returned {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn run_json(root: &Path, args: &[&str]) -> Value {
    serde_json::from_slice(&run(root, args)).unwrap()
}

#[test]
fn native_commands_read_and_lock_repo_with_windows_paths() {
    let mut repo = TestRepo::new();
    run(repo.root(), &["init", "--name", "fixture"]);
    repo.spec("system.k", SYSTEM)
        .write("src/lib.rs", "pub fn tick() {}\n");
    assert!(run_json(repo.root(), &["scan", "--json"]).is_object());
    assert!(run_json(repo.root(), &["map", "--json"]).is_object());
    assert!(run_json(repo.root(), &["reconcile", "--json"]).is_object());
    let posix = run_json(repo.root(), &["contract", "src/lib.rs", "--json"]);
    let windows = run_json(repo.root(), &["contract", r"src\lib.rs", "--json"]);
    assert_eq!(posix, windows);
    let source_path = repo.path("src/lib.rs");
    for absolute in [&source_path, &source_path.canonicalize().unwrap()] {
        let contract = run_json(
            repo.root(),
            &["contract", absolute.to_str().unwrap(), "--json"],
        );
        assert_eq!(posix, contract);
    }
    run(repo.root(), &["lock"]);
    run(repo.root(), &["lock"]);
    assert!(SpecDir::new(repo.root()).read_lock().unwrap().is_some());
    repo.commit("fixture with lock");
    assert!(
        run_json(
            repo.root(),
            &["check", "--base", "HEAD", "--strict", "--json"]
        )
        .is_object()
    );
}

#[test]
fn contract_rejects_parent_traversal_in_verbatim_prospective_paths() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[])
        .spec("system.k", SYSTEM)
        .write("src/lib.rs", "pub fn tick() {}\n");
    let root = repo.root().canonicalize().unwrap();
    let outside = format!(r"{}\missing\..\..\outside\future.rs", root.display());
    let prospective = root.join(r"src\future.rs");
    let output = ael(repo.root())
        .args([
            "contract",
            &outside,
            prospective.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(4));
    let batch: EditContractBatch = serde_json::from_slice(&output.stdout).unwrap();
    let [
        EditContractItem::Error { error, .. },
        EditContractItem::Ok { file, contract },
    ] = batch.items.as_slice()
    else {
        panic!(
            "expected an outside-repo error and an in-repo contract: {:?}",
            batch.items
        );
    };
    assert_eq!(error.code, ItemErrorCode::OutsideRepo);
    assert_eq!(file, "src/future.rs");
    assert!(!contract.exists);
}

fn executable_with_spaces(dir: &Path) -> PathBuf {
    let path = dir.join("AEL tool's folder").join("ael.exe");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_ael"), &path).unwrap();
    path
}

fn git(root: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            root.join(".git/ael-test-global-config"),
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("MSYS_NO_PATHCONV", "1")
        .env("MSYS2_ARG_CONV_EXCL", "*")
        .env("AEL_NO_DAEMON", "1")
        .env("AEL_NO_CACHE", "1")
        .env("KCL_PKG_PATH", root.join("vendor-test"))
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(root: &Path, args: &[&str]) -> Vec<u8> {
    let output = git(root, args);
    assert!(output.status.success(), "git {args:?}: {output:?}");
    output.stdout
}

#[test]
fn git_pre_commit_checks_staged_changes_with_native_paths() {
    let repo = TestRepo::new();
    let root = repo.root();
    repo.with_kcl_mod("fixture", &[])
        .spec("system.k", SYSTEM)
        .write("src/lib.rs", "pub fn tick() {}\n");
    git_ok(root, &["config", "user.name", "AEL Test"]);
    git_ok(
        root,
        &["config", "user.email", "ael-test@users.noreply.github.com"],
    );
    git_ok(root, &["config", "core.autocrlf", "false"]);
    let hook_path = repo.path(".git/hooks/pre-commit");
    let original = "#!/usr/bin/env sh\nprintf '%s\\n' ran > 'existing hook ran'\n";
    repo.write(".git/hooks/pre-commit", original);
    let binaries = tempfile::tempdir().unwrap();
    let binary = executable_with_spaces(binaries.path());
    run(root, &["lock"]);
    run(
        root,
        &[
            "hook",
            "install",
            "git-pre-commit",
            "--bin",
            binary.to_str().unwrap(),
        ],
    );
    git_ok(
        root,
        &[
            "add",
            "--",
            ".ael/kcl.mod",
            ".ael/system.k",
            ".ael/ael.lock",
            "src/lib.rs",
        ],
    );
    git_ok(root, &["commit", "-m", "test: initial policy"]);
    assert!(repo.path("existing hook ran").is_file());

    repo.write("src/lib.rs", "pub fn tick() { let _ = 1; }\n");
    git_ok(root, &["add", "--", "src/lib.rs"]);
    git_ok(root, &["commit", "-m", "test: source change"]);
    let head = git_ok(root, &["rev-parse", "HEAD"]);

    repo.spec("system.k", &SYSTEM.replace("Fixture.", "Updated fixture."));
    git_ok(root, &["add", "--", ".ael/system.k"]);
    let hook = git(root, &["hook", "run", "pre-commit"]);
    assert_eq!(hook.status.code(), Some(3), "{hook:?}");
    let commit = git(root, &["commit", "-m", "test: reject policy change"]);
    assert_eq!(commit.status.code(), Some(1), "{commit:?}");
    assert_eq!(git_ok(root, &["rev-parse", "HEAD"]), head);
    git_ok(
        root,
        &[
            "-c",
            "ael.architect=true",
            "commit",
            "-m",
            "test: accept policy change",
        ],
    );

    run(root, &["hook", "uninstall", "git-pre-commit"]);
    assert_eq!(fs::read_to_string(hook_path).unwrap(), original);
    assert_eq!(
        run_json(root, &["hook", "status", "--json"])["git_pre_commit"]["state"],
        "missing"
    );
}

fn hook_settings(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn run_claude_registration(command: &str, root: &Path) -> Value {
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .current_dir(root)
        .env("CLAUDE_PROJECT_DIR", root)
        .env("AEL_NO_DAEMON", "1")
        .env("AEL_NO_CACHE", "1")
        .env("KCL_PKG_PATH", root.join("vendor-test"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(
        child.stdin.take().unwrap(),
        &serde_json::json!({
            "session_id": "win-session",
            "cwd": root,
        }),
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "Claude Code hook: {output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn agent_skills_and_powershell_hooks_install_and_uninstall_cleanly() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[])
        .spec("system.k", SYSTEM)
        .write("src/lib.rs", "pub fn tick() {}\n");
    repo.commit("fixture policy");
    let root = repo.root();
    let settings = repo.path(".claude/settings.json");
    let shared = repo.path(".agents/skills/ael/SKILL.md");
    let claude = repo.path(".claude/skills/ael/SKILL.md");
    let user = r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo user hook"}]}]},"permissions":{"allow":["Read"]}}"#;
    repo.write(".claude/settings.json", user);
    run(
        root,
        &["setup", "--yes", "--mode", "skip", "--skills", "all"],
    );
    assert_eq!(fs::read(&shared).unwrap(), fs::read(&claude).unwrap());

    let binaries = tempfile::tempdir().unwrap();
    let binary = executable_with_spaces(binaries.path());
    let pin = binary.to_str().unwrap();
    run(
        root,
        &["hook", "install", "all", "--bin", pin, "--base", "HEAD"],
    );
    let status = run_json(root, &["hook", "status", "--json"]);
    for integration in ["claude_code", "skill", "git_pre_commit"] {
        assert_eq!(status[integration]["state"], "installed");
    }
    let installed = hook_settings(&settings);
    let action = &installed["hooks"]["SessionStart"][0]["hooks"][0];
    assert_eq!(action["shell"], "powershell");
    let response = run_claude_registration(action["command"].as_str().unwrap(), root);
    assert_eq!(
        response["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );

    let profile = tempfile::tempdir().unwrap();
    let global = |args: &[&str]| {
        let output = ael(root)
            .env_remove("HOME")
            .env("USERPROFILE", profile.path())
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    global(&[
        "hook",
        "install",
        "claude-code",
        "--global",
        "--bin",
        pin,
        "--json",
    ]);
    let global_status = global(&["hook", "status", "--global", "--json"]);
    assert_eq!(global_status["claude_code"]["state"], "installed");
    assert!(profile.path().join(".claude/settings.json").is_file());
    let global_skill = profile.path().join(".claude/skills/ael/SKILL.md");
    assert_eq!(fs::read(&global_skill).unwrap(), fs::read(&claude).unwrap());
    global(&["hook", "uninstall", "claude-code", "--global", "--json"]);
    assert_eq!(
        global(&["hook", "status", "--global", "--json"])["claude_code"]["state"],
        "missing"
    );
    assert!(!global_skill.exists());

    run(root, &["hook", "uninstall", "all"]);
    assert_eq!(
        hook_settings(&settings),
        serde_json::from_str::<Value>(user).unwrap()
    );
    assert!(!shared.exists());
    assert!(!claude.exists());
}

fn junction(path: &Path, target: &Path) {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "New-Item -ItemType Junction -Path $env:AEL_TEST_JUNCTION -Target $env:AEL_TEST_TARGET -ErrorAction Stop | Out-Null"])
        .env("AEL_TEST_JUNCTION", path)
        .env("AEL_TEST_TARGET", target)
        .output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn root_and_nested_junctions_cannot_redirect_spec_io() {
    let repo = TestRepo::new();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("target.k"), "outside").unwrap();
    let root = repo.path(".ael");
    junction(&root, outside.path());
    let spec = SpecDir::new(repo.root());
    let target = SpecPath::parse("target.k").unwrap();
    assert!(SpecPath::parse(".GIT/target.k").is_err());
    assert!(SpecPath::parse(".GEN/target.k").is_err());
    assert!(spec.read_lock().is_err());
    assert!(spec.write_k(&target, "update").is_err());
    assert!(
        !ael(repo.root())
            .args(["map", "--json"])
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::remove_dir(&root).unwrap();
    fs::create_dir(&root).unwrap();
    let nested = root.join("nested");
    junction(&nested, outside.path());
    let target = SpecPath::parse("nested/target.k").unwrap();
    assert!(spec.write_k(&target, "update").is_err());
    assert!(spec.delete_k(&target).is_err());
    assert_eq!(
        fs::read_to_string(outside.path().join("target.k")).unwrap(),
        "outside"
    );
    fs::remove_dir(nested).unwrap();
}

#[test]
fn kcl_cache_uses_local_app_data_without_following_junctions() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[]).spec("system.k", SYSTEM);
    let app_data = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let cache = app_data.path().join("ael/kcl");
    fs::create_dir_all(cache.parent().unwrap()).unwrap();
    junction(&cache, outside.path());
    let map = || {
        let output = ael(repo.root())
            .env_remove("AEL_NO_CACHE")
            .env("LOCALAPPDATA", app_data.path())
            .args(["map", "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let uncached = map();
    assert!(outside.path().read_dir().unwrap().next().is_none());
    fs::remove_dir(&cache).unwrap();
    assert_eq!(map(), uncached);
    assert!(cache.read_dir().unwrap().any(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|ext| ext == "json")
    }));
    assert_eq!(map(), uncached);
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_get(address: &str, target: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let response = String::from_utf8(bytes).unwrap();
    assert_eq!(
        response.split_whitespace().nth(1),
        Some("200"),
        "GET {target}"
    );
    response.split_once("\r\n\r\n").unwrap().1.to_owned()
}

#[test]
fn foreground_server_serves_workspaces_and_embedded_assets() {
    let repo = TestRepo::new();
    repo.with_kcl_mod("fixture", &[])
        .spec("system.k", SYSTEM)
        .write("src/lib.rs", "pub fn tick() {}\n");
    let mut command = ael(repo.root());
    command.args(["serve", "--port", "0"]);
    if !cfg!(ael_embedded_ui) {
        command.arg("--api-only");
    }
    let mut server = Server(command.stderr(Stdio::piped()).spawn().unwrap());
    let mut logs = BufReader::new(server.0.stderr.take().unwrap());
    let mut line = String::new();
    logs.read_line(&mut line).unwrap();
    let address = line
        .trim()
        .strip_prefix("ael serve listening on http://")
        .expect(&line);
    let workspace: Value = serde_json::from_str(&http_get(address, "/api/workspaces")).unwrap();
    assert!(workspace.is_array() || workspace.is_object());
    let map: Value = serde_json::from_str(&http_get(address, "/api/w/self/map")).unwrap();
    assert!(map.is_object());
    if cfg!(ael_embedded_ui) {
        let index = http_get(address, "/");
        let asset = index
            .split('"')
            .find(|path| path.starts_with("/assets/") && path.ends_with(".js"))
            .unwrap();
        assert!(!http_get(address, asset).is_empty());
    }
}
