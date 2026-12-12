use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};

use super::{is_link, validate_windows_component};

const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;

struct SpecParent {
    path: PathBuf,
    // A directory opened without FILE_SHARE_DELETE cannot be renamed or replaced while in use.
    _directories: Vec<File>,
}

impl SpecParent {
    fn open(repo_root: &Path, segments: &[String], create: bool) -> Result<Option<Self>> {
        let root = repo_root
            .canonicalize()
            .context("resolving repository root")?;
        let mut directories = vec![open_directory(&root)?];
        let mut path = root.join(".ael");
        match open_directory(&path) {
            Ok(directory) => directories.push(directory),
            Err(error) if is_missing(&error) => return Ok(None),
            Err(error) => return Err(error),
        }
        let ael_root = path.canonicalize()?;
        ensure!(ael_root == path, "unexpected `.ael/` location");
        for segment in segments {
            validate_windows_component(segment)?;
            path.push(segment);
            let directory = match open_directory(&path) {
                Err(error) if create && is_missing(&error) => {
                    match fs::create_dir(&path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error.into()),
                    }
                    open_directory(&path)?
                }
                result => result?,
            };
            let resolved = path.canonicalize()?;
            ensure!(resolved.starts_with(&ael_root), "target escapes `.ael/`");
            ensure!(
                !resolved
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.eq_ignore_ascii_case(".gen") || name.eq_ignore_ascii_case(".git")
                    }),
                "cannot modify generated or metadata directory {}",
                path.display()
            );
            directories.push(directory);
            path = resolved;
        }
        Ok(Some(Self {
            path,
            _directories: directories,
        }))
    }
}

fn open_directory(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .with_context(|| format!("opening directory {}", path.display()))?;
    let metadata = file.metadata()?;
    reject_reparse_point(&metadata, path)?;
    ensure!(
        metadata.is_dir(),
        "expected directory at {}",
        path.display()
    );
    Ok(file)
}

fn reject_reparse_point(metadata: &Metadata, path: &Path) -> Result<()> {
    ensure!(
        !is_link(metadata),
        "refusing symlink or reparse point at {}",
        path.display()
    );
    Ok(())
}

fn is_missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn require_regular_file(metadata: &Metadata, path: &Path) -> Result<()> {
    reject_reparse_point(metadata, path)?;
    ensure!(
        metadata.is_file(),
        "expected a regular file at {}",
        path.display()
    );
    Ok(())
}

pub(super) fn read_spec_file(repo_root: &Path, filename: &str) -> Result<Option<String>> {
    read_spec_bytes(repo_root, &[filename.to_owned()])?
        .map(String::from_utf8)
        .transpose()
        .with_context(|| format!("reading `.ael/{filename}`"))
}

pub(super) fn read_spec_bytes(repo_root: &Path, segments: &[String]) -> Result<Option<Vec<u8>>> {
    let (name, directories) = segments.split_last().context("missing specification filename")?;
    validate_windows_component(name)?;
    let Some(parent) = SpecParent::open(repo_root, directories, false)? else {
        return Ok(None);
    };
    let path = parent.path.join(name);
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {}", path.display())),
    };
    require_regular_file(&file.metadata()?, &path)?;
    let mut content = Vec::new();
    file.read_to_end(&mut content)?;
    Ok(Some(content))
}

pub(super) fn write_spec_file(
    repo_root: &Path,
    segments: &[String],
    rel_path: &str,
    content: &str,
) -> Result<()> {
    let (name, directories) = segments
        .split_last()
        .context("missing specification filename")?;
    validate_windows_component(name)?;
    let parent =
        SpecParent::open(repo_root, directories, true)?.context("missing `.ael/` directory")?;
    let path = parent.path.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => require_regular_file(&metadata, &path)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut staged = tempfile::NamedTempFile::new_in(&parent.path)?;
    staged.write_all(content.as_bytes())?;
    staged.as_file().sync_all()?;
    staged
        .persist(&path)
        .with_context(|| format!("replacing `.ael/{rel_path}`"))?;
    Ok(())
}

pub(super) fn delete_spec_file(
    repo_root: &Path,
    segments: &[String],
    rel_path: &str,
) -> Result<()> {
    let (name, directories) = segments
        .split_last()
        .context("missing specification filename")?;
    validate_windows_component(name)?;
    let parent =
        SpecParent::open(repo_root, directories, false)?.context("missing `.ael/` directory")?;
    let path = parent.path.join(name);
    let metadata =
        fs::symlink_metadata(&path).with_context(|| format!("inspecting `.ael/{rel_path}`"))?;
    require_regular_file(&metadata, &path)?;
    fs::remove_file(&path).with_context(|| format!("removing `.ael/{rel_path}`"))?;
    Ok(())
}
