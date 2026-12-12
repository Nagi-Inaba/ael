use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=src/build.rs");
    println!("cargo:rustc-check-cfg=cfg(ael_embedded_ui)");
    #[cfg(feature = "embed-ui")]
    let arms = asset_match_arms()?;
    #[cfg(not(feature = "embed-ui"))]
    let arms = String::new();
    let lookup = if arms.is_empty() {
        "fn embedded_asset(_: &str) -> Option<&'static [u8]> { None }".to_owned()
    } else {
        format!(
            "fn embedded_asset(path: &str) -> Option<&'static [u8]> {{ match path {{ {arms}_ => None }} }}"
        )
    };
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    fs::write(output.join("embedded_ui.rs"), lookup)?;
    Ok(())
}

#[cfg(feature = "embed-ui")]
fn asset_match_arms() -> Result<String, Box<dyn std::error::Error>> {
    use std::fmt::Write as _;

    let dist = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets manifest dir"))
        .join("../../ui/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    // A static GitHub Pages build copies the exported demo workspaces into `demo-data/`, which is
    // far too heavy (and stale) for the binary's embedded Workbench. Refuse loudly instead of
    // silently shipping a Pages snapshot.
    let pages_marker = dist.join("demo-data");
    if pages_marker.exists() {
        return Err(std::io::Error::other(format!(
            "ui/dist contains a static GitHub Pages build ({} exists), but `ael` embeds ui/dist as the regular Workbench. Delete ui/dist and rebuild it with `pnpm --dir ui build` (not `pnpm --dir ui run build:pages`, which writes ui/dist-pages).",
            pages_marker.display()
        ))
        .into());
    }
    if !dist.join("index.html").is_file() {
        println!(
            "cargo:warning=ui/dist is absent. Build it with pnpm --dir ui --config.pm-on-fail=ignore build to embed the Workbench."
        );
        return Ok(String::new());
    }
    println!("cargo:rustc-cfg=ael_embedded_ui");

    let mut arms = String::new();
    for entry in walkdir::WalkDir::new(&dist).sort_by_file_name() {
        let entry = entry?;
        if entry.file_type().is_file() {
            let path = entry.path();
            let name = path
                .strip_prefix(&dist)?
                .to_str()
                .ok_or("non-UTF-8 asset path")?;
            #[cfg(windows)]
            let name = name.replace('\\', "/");
            let source = path.to_str().ok_or("non-UTF-8 UI source path")?;
            writeln!(arms, "{name:?} => Some(include_bytes!({source:?})),")?;
        }
    }
    Ok(arms)
}
