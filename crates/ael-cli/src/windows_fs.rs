use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
};

const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub(crate) fn is_link(metadata: &Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

pub(crate) fn open_directory(path: &Path) -> io::Result<File> {
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_SHARE_READ_WRITE: u32 = 3;
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_link(&metadata) {
        return Err(io::Error::other(format!(
            "expected a local directory at {}",
            path.display()
        )));
    }
    Ok(file)
}

pub(crate) fn hold_directory_chain(path: &Path, create: bool) -> io::Result<Vec<File>> {
    let ancestors: Vec<_> = path.ancestors().filter(|p| p.has_root()).collect();
    ancestors
        .into_iter()
        .rev()
        .map(|dir| match open_directory(dir) {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                match std::fs::create_dir(dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                open_directory(dir)
            }
            result => result,
        })
        .collect()
}

pub(crate) fn open_regular(path: &Path, lock: bool) -> io::Result<File> {
    const FILE_SHARE_READ_WRITE: u32 = 3;
    let file = OpenOptions::new()
        .read(true)
        .write(lock)
        .create(lock)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(io::Error::other(format!(
            "expected a local regular file at {}",
            path.display()
        )));
    }
    Ok(file)
}

/// Acquired and released on the same thread. The handle is closed on every exit path.
pub(crate) struct WorkspaceLock(HANDLE);

impl WorkspaceLock {
    pub(crate) fn acquire(path: &Path) -> io::Result<Self> {
        let path = path.canonicalize()?;
        let digest = blake3::hash(path.as_os_str().as_encoded_bytes());
        let name: Vec<u16> = format!("Local\\ael-setup-{digest}")
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: name is NUL-terminated and the default security descriptor is used.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: handle references a mutex opened by this thread.
        match unsafe { WaitForSingleObject(handle, INFINITE) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(handle)),
            _ => {
                let error = io::Error::last_os_error();
                // SAFETY: the valid handle has not been closed yet.
                unsafe { CloseHandle(handle) };
                Err(error)
            }
        }
    }
}

impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        // SAFETY: this thread holds the mutex and owns the valid handle.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}
