#![cfg(windows)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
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
