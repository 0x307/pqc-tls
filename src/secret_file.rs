//! Single-handle OS secret-file permission check and bounded secret reader (Unix `0400`/`0600` +
//! Windows Win32 DACL owner/`SYSTEM`/`Administrators` audit).

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Deployment strictness profile governing secret file permission enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Strict fail-closed production semantics (default): Unix `0400`/`0600`
    /// and Windows owner/`SYSTEM`/`Administrators`-only DACL strictly enforced.
    #[default]
    Production,
    /// Development profile: Windows shared-temp-dir DACL emits a once-per-path
    /// stderr warning instead of failing (Unix `0400`/`0600` remains enforced in every profile).
    Dev,
}

impl Profile {
    /// Returns `true` when running under strict production rules.
    #[cfg_attr(unix, allow(dead_code))]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// Errors produced when opening or auditing a secret file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinFileError {
    /// File or parent directory failed permission / DACL audit.
    Permissions { path: PathBuf, reason: String },
    /// Bounded read or stat failed.
    Read { path: PathBuf, reason: String },
}

/// Audits `path` and reads at most `max_len` bytes **from the same open file handle** into
/// `Zeroizing` memory, preventing TOCTOU path-swap attacks.
pub fn read_secret_file_checked(
    path: impl AsRef<Path>,
    profile: Profile,
    max_len: u64,
) -> Result<Zeroizing<Vec<u8>>, PinFileError> {
    let path = path.as_ref();
    let file = open_secret_file_checked(path, profile)?;
    let meta = file.metadata().map_err(|e| PinFileError::Read {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    if meta.len() > max_len {
        return Err(PinFileError::Read {
            path: path.to_path_buf(),
            reason: "file exceeds the size bound".into(),
        });
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| PinFileError::Read {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
    if buf.len() as u64 > max_len {
        return Err(PinFileError::Read {
            path: path.to_path_buf(),
            reason: "file exceeds the size bound".into(),
        });
    }
    Ok(buf)
}

/// Opens `path` once and runs the platform permission / DACL audit on that handle (and its parent directory).
pub fn open_secret_file_checked(path: &Path, profile: Profile) -> Result<File, PinFileError> {
    platform_open_checked(path, profile)
}

/// Returns how many once-per-path `Profile::Dev` warnings have been recorded for `path` (`0` or `1`).
pub fn warned_count_for_path(path: &Path) -> usize {
    #[cfg(not(unix))]
    {
        WARNED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|p| p.as_path() == path)
            .count()
    }
    #[cfg(unix)]
    {
        let _ = path;
        0
    }
}

#[cfg(unix)]
fn platform_open_checked(path: &Path, _profile: Profile) -> Result<File, PinFileError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let refuse = |reason: String| PinFileError::Permissions {
        path: path.to_path_buf(),
        reason,
    };
    let euid = rustix::process::geteuid().as_raw();
    let owned_by_us_or_root = |uid: u32| uid == euid || uid == 0;

    // O_NOFOLLOW refuses a symlink as the final component at open time (no check-then-open
    // window); O_NONBLOCK keeps a FIFO from hanging the open and is a no-op for regular files.
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| refuse(format!("cannot open (symbolic links are refused): {e}")))?;
    // Every check below runs on the opened descriptor (fstat), not on the path.
    let meta = file
        .metadata()
        .map_err(|e| refuse(format!("cannot stat: {e}")))?;
    if !meta.is_file() {
        return Err(refuse("not a regular file".into()));
    }
    if !owned_by_us_or_root(meta.uid()) {
        return Err(refuse(format!(
            "owned by uid {}; must be the effective uid ({euid}) or root",
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(refuse(format!(
            "mode {mode:04o} grants group/other access; must be 0400 or 0600"
        )));
    }
    let real =
        std::fs::canonicalize(path).map_err(|e| refuse(format!("cannot resolve path: {e}")))?;
    // The resolved path must still be the file we opened (closes a swap between open and resolve).
    let real_meta = std::fs::symlink_metadata(&real)
        .map_err(|e| refuse(format!("cannot stat resolved path: {e}")))?;
    if real_meta.dev() != meta.dev() || real_meta.ino() != meta.ino() {
        return Err(refuse("path changed while it was being checked".into()));
    }
    let parent = real
        .parent()
        .ok_or_else(|| refuse("secret file has no parent directory".into()))?;
    let pmeta = std::fs::metadata(parent).map_err(|e| {
        refuse(format!(
            "cannot stat parent directory {}: {e}",
            parent.display()
        ))
    })?;
    if !owned_by_us_or_root(pmeta.uid()) {
        return Err(refuse(format!(
            "parent directory {} is owned by uid {}; must be the effective uid ({euid}) or root",
            parent.display(),
            pmeta.uid()
        )));
    }
    let pmode = pmeta.permissions().mode() & 0o7777;
    if pmode & 0o022 != 0 && pmode & 0o1000 == 0 {
        return Err(refuse(format!(
            "parent directory {} (mode {pmode:04o}) is writable by group/other without sticky bit",
            parent.display()
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn platform_open_checked(path: &Path, profile: Profile) -> Result<File, PinFileError> {
    let refuse = |reason: String| PinFileError::Permissions {
        path: path.to_path_buf(),
        reason,
    };
    let file =
        crate::winacl::open_no_follow(path).map_err(|e| refuse(format!("cannot open: {e}")))?;
    match crate::winacl::is_reparse_point(&file) {
        Ok(false) => {}
        Ok(true) => {
            return Err(refuse(
                "is a symbolic link or reparse point; secret files must be regular files".into(),
            ))
        }
        Err(e) => return Err(refuse(format!("cannot stat: {e}"))),
    }
    let meta = file
        .metadata()
        .map_err(|e| refuse(format!("cannot stat: {e}")))?;
    if !meta.is_file() {
        return Err(refuse("not a regular file".into()));
    }
    match crate::winacl::audit_opened_key(&file, path) {
        Ok(()) => Ok(file),
        Err(reason) => unenforced(path, profile, &reason).map(|()| file),
    }
}

#[cfg(not(any(unix, windows)))]
fn platform_open_checked(path: &Path, profile: Profile) -> Result<File, PinFileError> {
    let file = File::open(path).map_err(|e| PinFileError::Permissions {
        path: path.to_path_buf(),
        reason: format!("cannot open: {e}"),
    })?;
    unenforced(
        path,
        profile,
        "this platform has no secret-file permission model that can be checked",
    )
    .map(|()| file)
}

#[cfg(not(unix))]
fn unenforced(path: &Path, profile: Profile, reason: &str) -> Result<(), PinFileError> {
    if profile.is_production() {
        return Err(PinFileError::Permissions {
            path: path.to_path_buf(),
            reason: format!(
                "{reason}. Secret/key-permission enforcement is unavailable on this platform for \
                 anything but an owner-only ACL; production targets Linux (0400/0600 files)"
            ),
        });
    }
    warn_once(path, reason);
    Ok(())
}

#[cfg(not(unix))]
static WARNED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
#[cfg(not(unix))]
const MAX_WARNED_PATHS: usize = 256;

#[cfg(not(unix))]
fn warn_once(path: &Path, reason: &str) {
    let mut seen = WARNED.lock().unwrap_or_else(|p| p.into_inner());
    if seen.iter().any(|p| p == path) {
        return;
    }
    if seen.len() >= MAX_WARNED_PATHS {
        seen.clear();
    }
    seen.push(path.to_path_buf());
    drop(seen);
    eprintln!(
        "warning: secret file {} is not owner-only ({reason}); accepted only under profile = \"dev\" (production refuses it)",
        path.display()
    );
}

#[cfg(all(test, unix))]
mod unix_tests {

    use super::{read_secret_file_checked, PinFileError, Profile};
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn secret(dir: &std::path::Path, name: &str, mode: u32) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, b"1234").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn private_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn accepts_owner_only_file() {
        let d = private_dir();
        let p = secret(d.path(), "pin", 0o600);
        let got = read_secret_file_checked(&p, Profile::Production, 64).unwrap();
        assert_eq!(&got[..], b"1234");
    }

    #[test]
    fn refuses_symlink_even_to_a_good_file() {
        let d = private_dir();
        let target = secret(d.path(), "real", 0o600);
        let link = d.path().join("link");
        symlink(&target, &link).unwrap();
        let err = read_secret_file_checked(&link, Profile::Production, 64).unwrap_err();
        assert!(matches!(err, PinFileError::Permissions { .. }), "{err:?}");
    }

    #[test]
    fn refuses_group_readable_file() {
        let d = private_dir();
        let p = secret(d.path(), "pin", 0o640);
        assert!(read_secret_file_checked(&p, Profile::Production, 64).is_err());
    }

    #[test]
    fn refuses_world_writable_parent_without_sticky() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let p = secret(d.path(), "pin", 0o600);
        assert!(read_secret_file_checked(&p, Profile::Production, 64).is_err());
    }

    #[test]
    fn refuses_file_owned_by_another_user() {
        // /etc/shadow-like cases need root; use a root-owned file instead when not running as root:
        // root-owned is accepted by design, so this test only runs where a third-party owner exists.
        let me = rustix::process::geteuid().as_raw();
        if me != 0 {
            return; // cannot chown without privileges; covered by CI running as root below
        }
        let d = private_dir();
        let p = secret(d.path(), "pin", 0o600);
        std::os::unix::fs::chown(&p, Some(12345), None).unwrap();
        assert!(read_secret_file_checked(&p, Profile::Production, 64).is_err());
    }

    #[test]
    fn refuses_parent_owned_by_another_user() {
        let me = rustix::process::geteuid().as_raw();
        if me != 0 {
            return;
        }
        let d = private_dir();
        let p = secret(d.path(), "pin", 0o600);
        std::os::unix::fs::chown(d.path(), Some(12345), None).unwrap();
        assert!(read_secret_file_checked(&p, Profile::Production, 64).is_err());
    }
}
