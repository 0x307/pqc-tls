//! Windows DACL audit of a private-key file and of its parent directory (R-TLS-6 / V1-20).
//!
//! This is the **only** module of the crate that contains `unsafe` code (the crate root is
//! `#![deny(unsafe_code)]` on Windows, this module is the single `#[allow]`): it reads the owner and the
//! DACL of an **already opened** handle through `GetSecurityInfo`, and walks the ACEs with
//! `GetAce`. Everything that decides is safe, pure code over byte slices (`parse_sid`,
//! `check_owner`, `check_ace`) and is unit-tested with synthetic SIDs.
//!
//! # Trusted principals (RT-V1-014)
//! The audited object must be **owned** by, and every access-allowed ACE that applies to the
//! object itself and grants relevant rights may name only,
//!
//! * the **current process user** (`TokenUser` of the process token),
//! * `NT AUTHORITY\SYSTEM` (`S-1-5-18`),
//! * `BUILTIN\Administrators` (`S-1-5-32-544`).
//!
//! The owner is **not** trusted merely for being the owner: a file owned by another user (or by
//! a group such as `BUILTIN\Users`) is refused, because its owner holds implicit `READ_CONTROL` /
//! `WRITE_DAC` whatever the DACL says.
//!
//! # What is audited
//! * **The key file** ([`Target::KeyFile`]): any right beyond "read attributes / read the ACL /
//!   synchronise" granted to an untrusted principal is refused.
//! * **Its parent directory** ([`Target::ParentDir`], RT-V1-015): a principal that may create,
//!   delete, rename or re-ACL entries of the directory could replace the key, so any such right
//!   granted to an untrusted principal is refused. Plain read / list access is harmless.
//!
//! Also refused (fail closed): a NULL DACL (full access for everyone), an ACE type this audit
//! does not understand (it could be a grant), a malformed ACE, an ACE whose SID does not fit the
//! ACE's `AceSize` (RT-V1-016), an ACE outside the ACL's declared size, and any failure of the
//! Win32 calls themselves. Access-denied ACEs and inherit-only ACEs (they do not apply to the
//! object) are ignored, since they cannot grant anything.
//!
//! # One handle (RT-V1-015)
//! The functions here take an open [`File`]; the caller reads the secret from **that** handle,
//! so the audited object is the object that is read. The key file is opened with
//! `FILE_FLAG_OPEN_REPARSE_POINT` and a reparse point (symbolic link, …) is **refused** rather
//! than resolved.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fmt::Write as _;
use std::fs::File;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, GetAce, GetLengthSid, GetTokenInformation, IsValidSid, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `ACCESS_ALLOWED_ACE_TYPE`.
const ACE_ALLOWED: u8 = 0;
/// `ACCESS_DENIED_ACE_TYPE`.
const ACE_DENIED: u8 = 1;
/// `ACCESS_ALLOWED_CALLBACK_ACE_TYPE` (same prefix layout as the plain allowed ACE).
const ACE_ALLOWED_CALLBACK: u8 = 9;
/// `ACCESS_DENIED_CALLBACK_ACE_TYPE`.
const ACE_DENIED_CALLBACK: u8 = 10;
/// `INHERIT_ONLY_ACE`: the ACE does not apply to the object itself.
const INHERIT_ONLY_ACE: u8 = 0x08;

/// Rights that do not expose the key: `FILE_READ_ATTRIBUTES`, `READ_CONTROL`, `SYNCHRONIZE`.
const BENIGN_RIGHTS: u32 = 0x0000_0080 | 0x0002_0000 | 0x0010_0000;

/// Directory rights that let a principal replace entries: `FILE_ADD_FILE`,
/// `FILE_ADD_SUBDIRECTORY`, `FILE_DELETE_CHILD`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, and the
/// generic `GENERIC_WRITE` / `GENERIC_ALL` (which a well-formed on-disk ACL has already mapped).
const DIR_REPLACE_RIGHTS: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0040
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x4000_0000
    | 0x1000_0000;

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself instead of following it.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `FILE_FLAG_BACKUP_SEMANTICS`: required to open a directory handle.
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Largest SID (`SECURITY_MAX_SID_SIZE`).
const MAX_SID_BYTES: usize = 68;
/// Largest `TOKEN_USER` buffer accepted.
const MAX_TOKEN_USER_BYTES: u32 = 4096;
/// Size of the fixed `ACL` header (`ACL_REVISION` … `Sbz2`).
const ACL_HEADER_BYTES: usize = 8;

/// What is being audited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The private-key file itself.
    KeyFile,
    /// The directory that contains it.
    ParentDir,
}

// ------------------------------------------------------------------------------------------
// Pure decision logic (safe code, unit-tested with synthetic SIDs)
// ------------------------------------------------------------------------------------------

/// The exact binary SID at the start of `bytes`: revision 1, at most 15 sub-authorities, and the
/// declared length (`8 + 4 × SubAuthorityCount`) must fit in `bytes` (RT-V1-016).
fn parse_sid(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 8 || bytes[0] != 1 {
        return None;
    }
    let sub_authorities = usize::from(bytes[1]);
    if sub_authorities > 15 {
        return None;
    }
    bytes.get(..8 + 4 * sub_authorities)
}

/// `S-1-5-21-…` text of a parsed SID, for error messages (never secret).
fn sid_to_string(sid: &[u8]) -> String {
    let authority = u64::from_be_bytes([0, 0, sid[2], sid[3], sid[4], sid[5], sid[6], sid[7]]);
    let mut s = format!("S-{}-{authority}", sid[0]);
    for c in sid[8..].chunks_exact(4) {
        let _ = write!(s, "-{}", u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    }
    s
}

fn is_trusted(sid: &[u8], trusted: &[Vec<u8>]) -> bool {
    trusted.iter().any(|t| t.as_slice() == sid)
}

/// The owner must be one of the trusted principals (RT-V1-014).
fn check_owner(owner: &[u8], trusted: &[Vec<u8>]) -> Result<(), String> {
    let Some(owner) = parse_sid(owner) else {
        return Err("the file has no valid owner SID".into());
    };
    if is_trusted(owner, trusted) {
        return Ok(());
    }
    Err(format!(
        "the object is owned by {}, which is neither the current user, SYSTEM nor \
         Administrators; an owner can always change the ACL",
        sid_to_string(owner)
    ))
}

/// Judges one ACE. `ace` starts at the ACE header and may extend past the ACE (up to the end of
/// the ACL); only the first `AceSize` bytes are used (RT-V1-016: the SID must fit inside them).
fn check_ace(index: u16, ace: &[u8], trusted: &[Vec<u8>], target: Target) -> Result<(), String> {
    if ace.len() < 4 {
        return Err(format!("ACE #{index} is malformed (truncated header)"));
    }
    let (ace_type, flags) = (ace[0], ace[1]);
    let size = usize::from(u16::from_le_bytes([ace[2], ace[3]]));
    if size < 4 || size > ace.len() {
        return Err(format!(
            "ACE #{index} is malformed (AceSize {size} is out of bounds)"
        ));
    }
    let ace = &ace[..size];
    if flags & INHERIT_ONLY_ACE != 0 {
        return Ok(()); // does not apply to this object
    }
    match ace_type {
        ACE_DENIED | ACE_DENIED_CALLBACK => return Ok(()), // cannot grant anything
        ACE_ALLOWED | ACE_ALLOWED_CALLBACK => {}
        other => {
            return Err(format!(
                "ACE #{index} has type {other}, which this audit cannot interpret"
            ))
        }
    }
    // header (4) + mask (4) + the smallest SID (8)
    if size < 16 {
        return Err(format!("ACE #{index} is malformed (too short)"));
    }
    let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
    // `parse_sid` is bounded by the ACE's own size: a SID that would run past `AceSize` is refused.
    let Some(sid) = parse_sid(&ace[8..]) else {
        return Err(format!(
            "ACE #{index} holds a SID that is malformed or does not fit in the ACE (AceSize {size})"
        ));
    };
    let relevant = match target {
        Target::KeyFile => mask & !BENIGN_RIGHTS != 0,
        Target::ParentDir => mask & DIR_REPLACE_RIGHTS != 0,
    };
    if !relevant || is_trusted(sid, trusted) {
        return Ok(());
    }
    let text = sid_to_string(sid);
    Err(match target {
        Target::KeyFile => format!(
            "the ACL grants access (mask 0x{mask:08x}) to {text}, which is neither the current \
             user, SYSTEM nor Administrators; the key must be owner-only"
        ),
        Target::ParentDir => format!(
            "the parent directory's ACL lets {text} create, delete or replace entries (mask \
             0x{mask:08x}); it must be writable only by the current user, SYSTEM and Administrators"
        ),
    })
}

// ------------------------------------------------------------------------------------------
// Win32 plumbing
// ------------------------------------------------------------------------------------------

/// Owns a security descriptor allocated by the system (`LocalFree` on drop).
struct SdGuard(*mut c_void);

impl Drop for SdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was returned by `GetSecurityInfo` (allocated with `LocalAlloc`)
            // and is freed exactly once, here.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Closes a process-token handle on drop.
struct TokenGuard(HANDLE);

impl Drop for TokenGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by `OpenProcessToken` and is closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Copies the SID at `p` into owned bytes after `IsValidSid` and a length bound.
///
/// # Safety
/// `p` must be null or point to readable memory holding a SID.
unsafe fn copy_sid(p: *mut c_void) -> Result<Vec<u8>, String> {
    if p.is_null() || IsValidSid(p) == 0 {
        return Err("invalid SID".into());
    }
    let len = GetLengthSid(p) as usize;
    if len == 0 || len > MAX_SID_BYTES {
        return Err("SID length out of bounds".into());
    }
    // SAFETY (caller contract + `IsValidSid`): `len` bytes starting at `p` belong to the SID.
    let v = std::slice::from_raw_parts(p.cast::<u8>(), len).to_vec();
    match parse_sid(&v) {
        Some(s) if s.len() == len => Ok(v),
        _ => Err("SID is malformed".into()),
    }
}

fn well_known(kind: i32) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; MAX_SID_BYTES];
    let mut len = MAX_SID_BYTES as u32;
    // SAFETY: `buf` is `len` bytes long and writable; a null domain SID is valid for the
    // domain-independent well-known SIDs requested here.
    let ok =
        unsafe { CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) };
    if ok == 0 {
        return Err("CreateWellKnownSid failed".into());
    }
    let len = len as usize;
    match buf.get(..len).and_then(parse_sid) {
        Some(s) if s.len() == len => Ok(s.to_vec()),
        _ => Err("CreateWellKnownSid returned a malformed SID".into()),
    }
}

/// The SID of the user of the current process token.
fn current_user_sid() -> Result<Vec<u8>, String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `token` is a live out-pointer; the pseudo-handle of the current process needs no
    // cleanup.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err("OpenProcessToken failed".into());
    }
    let _guard = TokenGuard(token);
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer; `needed` is a live out-pointer.
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 || needed > MAX_TOKEN_USER_BYTES {
        return Err("GetTokenInformation(TokenUser) reported an unusable size".into());
    }
    // 8-byte aligned storage for the TOKEN_USER structure the call writes.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    let capacity = (buf.len() * 8) as u32;
    // SAFETY: `buf` is `capacity` bytes long and writable.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            capacity,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err("GetTokenInformation(TokenUser) failed".into());
    }
    // SAFETY: the call succeeded, so `buf` starts with a TOKEN_USER (8-aligned) whose SID points
    // into the same buffer, which is still alive.
    unsafe {
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        copy_sid(user.User.Sid)
    }
}

/// Current user, SYSTEM, Administrators.
fn trusted_principals() -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![
        current_user_sid()?,
        well_known(WinLocalSystemSid)?,
        well_known(WinBuiltinAdministratorsSid)?,
    ])
}

/// Reads the owner and DACL of `handle` and judges them for `target`.
fn audit_handle(handle: HANDLE, target: Target) -> Result<(), String> {
    let trusted = trusted_principals()?;

    let mut owner: *mut c_void = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: *mut c_void = ptr::null_mut();
    // SAFETY: `handle` belongs to a `File` that the caller keeps alive for the call; the
    // out-pointers point to live locals; the SD allocated by the call is owned by `_guard`.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _guard = SdGuard(sd);
    if rc != ERROR_SUCCESS {
        return Err(format!("GetSecurityInfo failed (Win32 error {rc})"));
    }
    // SAFETY: `owner` points into the SD that `_guard` keeps alive (checked for null by
    // `copy_sid`).
    let owner = unsafe { copy_sid(owner) }.map_err(|_| "the file has no valid owner SID")?;
    check_owner(&owner, &trusted)?;
    if dacl.is_null() {
        return Err("the object has a NULL DACL, which grants full access to everyone".into());
    }

    // SAFETY: `dacl` points to the ACL inside the SD (at least the 8-byte header).
    let header = unsafe { ptr::read_unaligned(dacl) };
    let acl_size = usize::from(header.AclSize);
    if acl_size < ACL_HEADER_BYTES {
        return Err("the DACL is malformed (AclSize below the header size)".into());
    }
    let base = dacl as usize;
    for index in 0..header.AceCount {
        let mut ace: *mut c_void = ptr::null_mut();
        // SAFETY: `index < AceCount`; `ace` receives a pointer into the ACL.
        if unsafe { GetAce(dacl, u32::from(index), &mut ace) } == 0 || ace.is_null() {
            return Err(format!("GetAce({index}) failed"));
        }
        let offset = (ace as usize).wrapping_sub(base);
        if offset < ACL_HEADER_BYTES || offset >= acl_size {
            return Err(format!("ACE #{index} lies outside the ACL"));
        }
        // SAFETY: `[ace, ace + (acl_size - offset))` lies inside the ACL, whose declared size
        // `AclSize` is kernel-validated and covered by the SD allocation kept alive by `_guard`.
        let bytes = unsafe { std::slice::from_raw_parts(ace.cast::<u8>(), acl_size - offset) };
        check_ace(index, bytes, &trusted, target)?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// Entry points used by `perms`
// ------------------------------------------------------------------------------------------

/// Opens a key file as the link itself (a reparse point is not followed; the caller refuses it).
pub(crate) fn open_no_follow(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// `true` when the opened object is a symbolic link, junction or any other reparse point.
pub(crate) fn is_reparse_point(file: &File) -> std::io::Result<bool> {
    Ok(file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Audits the already opened key `file` and the directory that contains `path`. `Ok(())` = only
/// the current user, SYSTEM and Administrators can read, change or replace the key;
/// `Err(reason)` = refuse (violation **or** inability to determine).
pub(crate) fn audit_opened_key(file: &File, path: &Path) -> Result<(), String> {
    audit_handle(file.as_raw_handle(), Target::KeyFile)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(parent)
        .map_err(|e| format!("cannot open the parent directory to read its ACL: {e}"))?;
    audit_handle(dir.as_raw_handle(), Target::ParentDir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic SID `S-1-<authority>-<subs…>`.
    fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
        let mut v = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
        for s in subs {
            v.extend_from_slice(&s.to_le_bytes());
        }
        v
    }

    fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = (8 + sid.len()) as u16;
        let mut v = vec![ace_type, flags];
        v.extend_from_slice(&size.to_le_bytes());
        v.extend_from_slice(&mask.to_le_bytes());
        v.extend_from_slice(sid);
        v
    }

    fn me() -> Vec<u8> {
        sid(5, &[21, 1, 2, 3, 1001])
    }
    fn system() -> Vec<u8> {
        sid(5, &[18])
    }
    fn admins() -> Vec<u8> {
        sid(5, &[32, 544])
    }
    fn everyone() -> Vec<u8> {
        sid(1, &[0])
    }
    fn trusted() -> Vec<Vec<u8>> {
        vec![me(), system(), admins()]
    }

    const FULL: u32 = 0x001F_01FF;
    const READ: u32 = 0x0012_0089;

    #[test]
    fn sid_parsing_is_bounded_by_the_buffer() {
        let s = me();
        assert_eq!(parse_sid(&s), Some(s.as_slice()));
        let mut longer = s.clone();
        longer.extend_from_slice(&[9, 9, 9]);
        assert_eq!(
            parse_sid(&longer),
            Some(s.as_slice()),
            "trailing bytes are not part of it"
        );
        assert!(
            parse_sid(&s[..s.len() - 1]).is_none(),
            "truncated sub-authority"
        );
        let mut lying = s.clone();
        lying[1] = 15; // claims 15 sub-authorities, has 5
        assert!(parse_sid(&lying).is_none());
        lying[1] = 16;
        assert!(parse_sid(&lying).is_none(), "more than 15 sub-authorities");
        let mut bad_rev = s;
        bad_rev[0] = 2;
        assert!(parse_sid(&bad_rev).is_none());
        assert!(parse_sid(&[]).is_none());
        assert_eq!(sid_to_string(&everyone()), "S-1-1-0");
        assert_eq!(sid_to_string(&admins()), "S-1-5-32-544");
    }

    /// RT-V1-014
    #[test]
    fn the_owner_must_be_the_current_user_system_or_administrators() {
        let t = trusted();
        assert!(check_owner(&me(), &t).is_ok());
        assert!(check_owner(&system(), &t).is_ok());
        assert!(check_owner(&admins(), &t).is_ok());
        let other_user = sid(5, &[21, 1, 2, 3, 1002]);
        let e = check_owner(&other_user, &t).unwrap_err();
        assert!(e.contains("owned by S-1-5-21-1-2-3-1002"), "{e}");
        let users = sid(5, &[32, 545]);
        assert!(
            check_owner(&users, &t).is_err(),
            "a group owner is not trusted"
        );
        assert!(check_owner(&everyone(), &t).is_err());
        assert!(check_owner(&[], &t).is_err());
        // a malformed SID can never equal a trusted one
        assert!(check_owner(&me()[..10], &t).is_err());
    }

    #[test]
    fn the_key_file_acl_admits_only_trusted_principals() {
        let t = trusted();
        for s in [me(), system(), admins()] {
            assert!(check_ace(0, &ace(ACE_ALLOWED, 0, FULL, &s), &t, Target::KeyFile).is_ok());
        }
        let e = check_ace(
            0,
            &ace(ACE_ALLOWED, 0, READ | 1, &everyone()),
            &t,
            Target::KeyFile,
        )
        .unwrap_err();
        assert!(e.contains("S-1-1-0"), "{e}");
        // a callback ACE is a grant as well
        assert!(check_ace(
            0,
            &ace(ACE_ALLOWED_CALLBACK, 0, FULL, &everyone()),
            &t,
            Target::KeyFile
        )
        .is_err());
        // denied and inherit-only ACEs cannot grant
        assert!(check_ace(
            0,
            &ace(ACE_DENIED, 0, FULL, &everyone()),
            &t,
            Target::KeyFile
        )
        .is_ok());
        assert!(check_ace(
            0,
            &ace(ACE_ALLOWED, INHERIT_ONLY_ACE, FULL, &everyone()),
            &t,
            Target::KeyFile
        )
        .is_ok());
        // benign rights only
        assert!(check_ace(
            0,
            &ace(ACE_ALLOWED, 0, BENIGN_RIGHTS, &everyone()),
            &t,
            Target::KeyFile
        )
        .is_ok());
        // an unknown type could be a grant
        assert!(check_ace(0, &ace(5, 0, FULL, &me()), &t, Target::KeyFile).is_err());
    }

    #[test]
    fn the_parent_directory_acl_forbids_replacing_entries_for_others() {
        let t = trusted();
        let add_file = 0x2;
        let delete_child = 0x40;
        for m in [
            add_file,
            0x4,
            delete_child,
            0x1_0000,
            0x4_0000,
            0x8_0000,
            0x4000_0000,
            0x1000_0000,
        ] {
            assert!(
                check_ace(
                    0,
                    &ace(ACE_ALLOWED, 0, m, &everyone()),
                    &t,
                    Target::ParentDir
                )
                .is_err(),
                "mask {m:#x}"
            );
            assert!(check_ace(0, &ace(ACE_ALLOWED, 0, m, &me()), &t, Target::ParentDir).is_ok());
        }
        // list / traverse / read are harmless on a directory
        assert!(check_ace(
            0,
            &ace(ACE_ALLOWED, 0, 0x0012_00A9, &everyone()),
            &t,
            Target::ParentDir
        )
        .is_ok());
        // inherit-only: applies to children, not to the directory
        assert!(check_ace(
            0,
            &ace(ACE_ALLOWED, INHERIT_ONLY_ACE, FULL, &everyone()),
            &t,
            Target::ParentDir
        )
        .is_ok());
        let e = check_ace(
            0,
            &ace(ACE_ALLOWED, 0, FULL, &everyone()),
            &t,
            Target::ParentDir,
        )
        .unwrap_err();
        assert!(e.contains("parent directory"), "{e}");
    }

    /// RT-V1-016
    #[test]
    fn a_sid_that_does_not_fit_the_ace_is_refused() {
        let t = trusted();
        // SubAuthorityCount says 5 but AceSize only covers 2 sub-authorities
        let mut a = ace(ACE_ALLOWED, 0, FULL, &me());
        let short_size = (8 + 8 + 8) as u16;
        a[2..4].copy_from_slice(&short_size.to_le_bytes());
        // the bytes after AceSize are still present in the buffer (the rest of the ACL)
        let e = check_ace(3, &a, &t, Target::KeyFile).unwrap_err();
        assert!(e.contains("does not fit"), "{e}");
        // an AceSize that exceeds the ACL bytes is out of bounds
        let mut b = ace(ACE_ALLOWED, 0, FULL, &me());
        b[2..4].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(check_ace(0, &b, &t, Target::KeyFile)
            .unwrap_err()
            .contains("out of bounds"));
        // too short for header + mask + minimal SID
        let mut c = ace(ACE_ALLOWED, 0, FULL, &me());
        c[2..4].copy_from_slice(&12u16.to_le_bytes());
        assert!(check_ace(0, &c, &t, Target::KeyFile).is_err());
        assert!(check_ace(0, &[0, 0], &t, Target::KeyFile).is_err());
    }
}
