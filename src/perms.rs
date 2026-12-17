//! Private-key file permission check.
//!
//! # One handle, check and read (RT-V1-015)
//! The file is opened **once**; the permission audit runs on that open handle (`fstat` on Unix,
//! `GetSecurityInfo` on Windows) and [`read_private_key_checked`] reads the secret from the very
//! same handle. A swap of the path between "check" and "read" can therefore not substitute a
//! different file. The parent directory is audited as well: whoever may create, delete or rename
//! entries in it could replace the key, so it must not be writable by anybody but the owner.
//!
//! # Links
//! * **Unix:** a symlink as the final path component is **refused** (the file is opened with
//!   `O_NOFOLLOW`, so there is no window between check and open); the owner must be the effective
//!   uid or root, and the parent directory is audited too. Point the configuration at the real
//!   file, not at a link such as a Kubernetes Secret volume's `key -> ..data/key`.
//! * **Windows:** symlinks, junction-style file links and every other reparse point are
//!   **refused** (the file is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and the attribute is
//!   inspected); there is no Windows production target that needs them.

use std::fs::File;
use std::path::Path;

use crate::secret_file::{
    open_secret_file_checked, read_secret_file_checked, warned_count_for_path, PinFileError,
    Profile as HsmProfile,
};
use zeroize::Zeroizing;

use crate::error::{TlsError, TlsFile};
use crate::policy::Profile;

fn to_hsm_profile(profile: Profile) -> HsmProfile {
    match profile {
        Profile::Production => HsmProfile::Production,
        Profile::Dev => HsmProfile::Dev,
    }
}

fn map_pin_err(err: PinFileError) -> TlsError {
    match err {
        PinFileError::Permissions { path, reason } => TlsError::KeyPermissions { path, reason },
        PinFileError::Read { path, reason } => TlsError::read(TlsFile::Key, &path, reason),
    }
}

/// Refuses a private-key file that other users could read or modify. Strict on every platform:
/// equivalent to [`check_private_key_permissions_for`] with [`Profile::Production`] (there is no
/// profile-less, lenient variant).
pub fn check_private_key_permissions(path: impl AsRef<Path>) -> Result<(), TlsError> {
    check_private_key_permissions_for(path, Profile::Production)
}

/// As [`check_private_key_permissions`], with the deployment [`Profile`] of the caller.
///
/// Delegates single-handle Unix `0400`/`0600` and Windows Win32 DACL auditing directly to
/// the built-in `secret_file` module, eliminating duplicated platform ACL code.
pub fn check_private_key_permissions_for(
    path: impl AsRef<Path>,
    profile: Profile,
) -> Result<(), TlsError> {
    open_private_key_checked(path.as_ref(), profile).map(|_| ())
}

/// Audits `path` (see [`check_private_key_permissions_for`]) and reads at most `max_len` bytes of
/// it **from the same open handle** that was audited (RT-V1-015), returning the content in
/// zeroizing memory.
pub fn read_private_key_checked(
    path: impl AsRef<Path>,
    profile: Profile,
    max_len: u64,
) -> Result<Zeroizing<Vec<u8>>, TlsError> {
    let path = path.as_ref();
    let before = if matches!(profile, Profile::Dev) {
        warned_count_for_path(path)
    } else {
        0
    };
    let out =
        read_secret_file_checked(path, to_hsm_profile(profile), max_len).map_err(map_pin_err)?;
    if matches!(profile, Profile::Dev) && before == 0 && warned_count_for_path(path) > 0 {
        tracing::warn!(
            key_file = %path.display(),
            "private-key file is NOT owner-only; accepted only because profile = \"dev\" — \
             the production profile refuses this, and production targets Linux"
        );
    }
    Ok(out)
}

/// Opens `path` once and runs the platform audit on that handle (and on its parent directory)
/// via the built-in `secret_file` module.
pub(crate) fn open_private_key_checked(path: &Path, profile: Profile) -> Result<File, TlsError> {
    let before = if matches!(profile, Profile::Dev) {
        warned_count_for_path(path)
    } else {
        0
    };
    let file = open_secret_file_checked(path, to_hsm_profile(profile)).map_err(map_pin_err)?;
    if matches!(profile, Profile::Dev) && before == 0 && warned_count_for_path(path) > 0 {
        tracing::warn!(
            key_file = %path.display(),
            "private-key file is NOT owner-only; accepted only because profile = \"dev\" — \
             the production profile refuses this, and production targets Linux"
        );
    }
    Ok(file)
}

/// Decision logic of the Unix parent-directory audit (tested on Unix).
#[cfg(all(test, unix))]
fn parent_dir_mode_is_unsafe(mode: u32) -> bool {
    mode & 0o022 != 0 && mode & 0o1000 == 0
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn refuses_group_other_bits() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("k.pem");
        std::fs::write(&f, b"x").unwrap();
        for (mode, ok) in [
            (0o400, true),
            (0o600, true),
            (0o640, false),
            (0o604, false),
            (0o666, false),
        ] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(check_private_key_permissions(&f).is_ok(), ok, "{mode:o}");
            // the profile never weakens the Unix check
            assert_eq!(
                check_private_key_permissions_for(&f, Profile::Dev).is_ok(),
                ok,
                "dev {mode:o}"
            );
        }
        // symlink to a world-writable target
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let l = d.path().join("link.pem");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(check_private_key_permissions(&l).is_err());
    }

    #[test]
    fn a_symlink_is_refused_even_to_a_good_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("k.pem");
        std::fs::write(&f, b"secret").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let l = d.path().join("link.pem");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(check_private_key_permissions(&l).is_err());
        assert!(read_private_key_checked(&l, Profile::Production, 64).is_err());
    }

    #[test]
    fn the_parent_directory_must_not_be_writable_by_others() {
        assert!(!parent_dir_mode_is_unsafe(0o700));
        assert!(!parent_dir_mode_is_unsafe(0o755));
        assert!(parent_dir_mode_is_unsafe(0o775));
        assert!(parent_dir_mode_is_unsafe(0o757));
        assert!(parent_dir_mode_is_unsafe(0o777));
        assert!(!parent_dir_mode_is_unsafe(0o1777), "sticky bit");
        assert!(!parent_dir_mode_is_unsafe(0o1755));

        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("keys");
        std::fs::create_dir(&sub).unwrap();
        let f = sub.join("k.pem");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_private_key_permissions(&f).is_ok());
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = check_private_key_permissions(&f).unwrap_err().to_string();
        assert!(e.contains("parent directory"), "{e}");
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(check_private_key_permissions(&f).is_ok(), "sticky bit");
    }

    #[test]
    fn the_read_uses_the_audited_handle_and_is_bounded() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("k.pem");
        std::fs::write(&f, b"0123456789").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_private_key_checked(&f, Profile::Production, 10)
                .unwrap()
                .as_slice(),
            b"0123456789"
        );
        assert!(read_private_key_checked(&f, Profile::Production, 9).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_key_checked(&f, Profile::Dev, 64).is_err());
    }
}

/// R-TLS-6 (V1-20): the Windows DACL audit, with real ACLs set through `icacls` and well-known
/// SIDs (`*S-1-1-0` = Everyone, `*S-1-5-11` = Authenticated Users, `*S-1-5-32-545` = Users), so
/// the tests do not depend on the display language.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    /// Shadows the `tempfile` crate inside this module: `tempdir()` returns a directory that is
    /// itself owner-only. `%TEMP%` may be a shared location (`C:\Windows\Temp` grants Users the
    /// right to create entries) and the audit — correctly — refuses a key whose parent directory
    /// others can write to, so the tests need a private parent.
    mod tempfile {
        pub fn tempdir() -> std::io::Result<::tempfile::TempDir> {
            let d = ::tempfile::tempdir()?;
            super::restrict_dir_to_owner(d.path());
            Ok(d)
        }
    }

    /// Replaces the DACL of a directory by one naming only the current user (inherited by
    /// everything created below it).
    fn restrict_dir_to_owner(dir: &Path) {
        icacls(
            dir,
            &[
                "/inheritance:r",
                "/grant:r",
                &format!("{}:(OI)(CI)F", current_user_sid()),
            ],
        );
    }

    fn icacls_status(path: &Path, args: &[&str]) -> bool {
        Command::new("icacls")
            .arg(path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("icacls must be runnable on Windows")
            .success()
    }

    fn icacls(path: &Path, args: &[&str]) {
        assert!(icacls_status(path, args), "icacls {args:?} failed");
    }

    /// The current user's SID (`*S-1-5-21-…`) from `whoami /user`.
    fn current_user_sid() -> String {
        let out = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .expect("whoami");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let sid = text
            .trim()
            .rsplit(',')
            .next()
            .unwrap()
            .trim_matches('"')
            .to_string();
        assert!(sid.starts_with("S-1-5-"), "unexpected whoami output");
        format!("*{sid}")
    }

    /// A key file whose DACL names only the current user (inheritance removed).
    fn owner_only_file(dir: &Path, name: &str) -> PathBuf {
        let f = dir.join(name);
        std::fs::write(&f, b"x").unwrap();
        icacls(
            &f,
            &[
                "/inheritance:r",
                "/grant:r",
                &format!("{}:F", current_user_sid()),
            ],
        );
        f
    }

    fn is_refused(r: &Result<(), TlsError>) -> bool {
        matches!(r, Err(TlsError::KeyPermissions { .. }))
    }

    #[test]
    fn owner_only_acl_is_accepted_in_both_profiles() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "owner.key");
        assert!(check_private_key_permissions(&f).is_ok());
        assert!(check_private_key_permissions_for(&f, Profile::Production).is_ok());
        assert!(check_private_key_permissions_for(&f, Profile::Dev).is_ok());
    }

    #[test]
    fn the_checked_read_returns_the_audited_files_content_and_is_bounded() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "read.key");
        assert_eq!(
            read_private_key_checked(&f, Profile::Production, 16)
                .unwrap()
                .as_slice(),
            b"x"
        );
        assert!(read_private_key_checked(&f, Profile::Production, 0).is_err());
        icacls(&f, &["/grant", "*S-1-1-0:R"]);
        assert!(read_private_key_checked(&f, Profile::Production, 16).is_err());
    }

    #[test]
    fn system_and_administrators_may_also_hold_access() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "admin.key");
        icacls(&f, &["/grant", "*S-1-5-18:F", "/grant", "*S-1-5-32-544:F"]);
        assert!(check_private_key_permissions_for(&f, Profile::Production).is_ok());
    }

    #[test]
    fn production_refuses_every_non_owner_grant() {
        let d = tempfile::tempdir().unwrap();
        for (sid, right) in [
            ("*S-1-1-0", "R"),      // Everyone: read
            ("*S-1-1-0", "W"),      // Everyone: write
            ("*S-1-5-11", "R"),     // Authenticated Users
            ("*S-1-5-32-545", "R"), // Users
            ("*S-1-5-32-545", "M"), // Users: modify
            ("*S-1-5-32-546", "R"), // Guests
        ] {
            let f = owner_only_file(
                d.path(),
                &format!("k-{}-{right}.key", sid.trim_start_matches('*')),
            );
            assert!(check_private_key_permissions(&f).is_ok(), "baseline {sid}");
            icacls(&f, &["/grant", &format!("{sid}:{right}")]);
            let r = check_private_key_permissions_for(&f, Profile::Production);
            assert!(is_refused(&r), "{sid}:{right} must be refused, got {r:?}");
            let msg = r.unwrap_err().to_string();
            assert!(msg.contains("production targets Linux"), "{msg}");
            assert!(
                msg.contains(sid.trim_start_matches('*')),
                "names the SID: {msg}"
            );
            // the profile-less entry point is strict as well
            assert!(
                is_refused(&check_private_key_permissions(&f)),
                "{sid}:{right}"
            );
        }
    }

    #[test]
    fn a_deny_ace_does_not_count_as_a_grant_but_an_inherited_everyone_ace_does() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "deny.key");
        // (WD) = write data only; the generic `W` would also deny READ_CONTROL to the owner
        icacls(&f, &["/deny", "*S-1-1-0:(WD)"]);
        let r = check_private_key_permissions_for(&f, Profile::Production);
        assert!(r.is_ok(), "{r:?}");
        // re-enable inheritance from a directory that grants Everyone:R to its children
        let sub = d.path().join("open");
        std::fs::create_dir(&sub).unwrap();
        icacls(&sub, &["/grant", "*S-1-1-0:(OI)(CI)R"]);
        let g = sub.join("inherited.key");
        std::fs::write(&g, b"x").unwrap();
        assert!(is_refused(&check_private_key_permissions_for(
            &g,
            Profile::Production
        )));
    }

    #[test]
    fn dev_warns_once_per_path_and_continues() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "dev.key");
        icacls(&f, &["/grant", "*S-1-1-0:R"]);
        assert_eq!(warned_count_for_path(&f), 0);
        assert!(check_private_key_permissions_for(&f, Profile::Dev).is_ok());
        assert_eq!(warned_count_for_path(&f), 1, "warned for the path");
        assert!(check_private_key_permissions_for(&f, Profile::Dev).is_ok());
        assert_eq!(
            warned_count_for_path(&f),
            1,
            "second check does not warn again"
        );
        // dev does not silence the profile-less strict entry point
        assert!(is_refused(&check_private_key_permissions(&f)));
    }

    #[test]
    fn missing_and_non_regular_files_are_refused_in_every_profile() {
        let d = tempfile::tempdir().unwrap();
        for p in [Profile::Dev, Profile::Production] {
            assert!(is_refused(&check_private_key_permissions_for(
                d.path().join("absent.key"),
                p
            )));
            assert!(is_refused(&check_private_key_permissions_for(d.path(), p)));
        }
    }

    /// RT-V1-015: a directory that lets Users create / replace files is refused as a parent even
    /// when the file's own ACL is owner-only.
    #[test]
    fn a_parent_directory_that_others_can_write_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("shared");
        std::fs::create_dir(&dir).unwrap();
        let f = owner_only_file(&dir, "k.key");
        assert!(
            check_private_key_permissions_for(&f, Profile::Production).is_ok(),
            "baseline"
        );
        // `:M` without (OI)/(CI): applies to the directory itself
        icacls(&dir, &["/grant", "*S-1-5-32-545:M"]);
        let r = check_private_key_permissions_for(&f, Profile::Production);
        assert!(is_refused(&r), "{r:?}");
        assert!(r.unwrap_err().to_string().contains("parent directory"));
        // read-only access to the directory is harmless
        icacls(&dir, &["/remove:g", "*S-1-5-32-545"]);
        icacls(&dir, &["/grant", "*S-1-5-32-545:R"]);
        assert!(check_private_key_permissions_for(&f, Profile::Production).is_ok());
    }

    /// RT-V1-015: a symbolic link is refused (needs the symlink privilege; skipped without it).
    #[test]
    fn a_symbolic_link_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "real.key");
        let l = d.path().join("link.key");
        if std::os::windows::fs::symlink_file(&f, &l).is_err() {
            eprintln!("skipped: creating a symlink needs a privilege this account lacks");
            return;
        }
        let r = check_private_key_permissions_for(&l, Profile::Production);
        assert!(is_refused(&r), "{r:?}");
        assert!(r.unwrap_err().to_string().contains("reparse point"));
        assert!(
            is_refused(&check_private_key_permissions_for(&l, Profile::Dev)),
            "no dev leniency"
        );
    }

    /// RT-V1-014: a file owned by a principal that is neither the current user, SYSTEM nor
    /// Administrators is refused, even if its DACL only names that owner. Changing the owner needs
    /// a privilege; the decision logic is covered by `winacl`'s synthetic-SID unit tests.
    #[test]
    fn a_foreign_owner_is_refused_when_the_owner_can_be_changed() {
        let d = tempfile::tempdir().unwrap();
        let f = owner_only_file(d.path(), "foreign.key");
        if !icacls_status(&f, &["/setowner", "*S-1-5-32-545"]) {
            eprintln!("skipped: this account cannot assign another owner");
            return;
        }
        icacls(&f, &["/grant", "*S-1-5-32-545:F"]);
        let r = check_private_key_permissions_for(&f, Profile::Production);
        assert!(is_refused(&r), "{r:?}");
        assert!(r.unwrap_err().to_string().contains("owned by"));
    }
}
