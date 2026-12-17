//! `DEV-ONLY` markers (doc 10 §7.4): `aethel-provision dev init` writes a file named
//! [`DEV_ONLY_MARKER`] into every directory of development material. Production-profile
//! binaries refuse any referenced file whose directory carries the marker.

use std::io::ErrorKind;
use std::path::Path;

use crate::error::TlsError;

/// File name of the development marker.
pub const DEV_ONLY_MARKER: &str = "DEV-ONLY";

fn probe(dir: &Path) -> Result<(), TlsError> {
    let marker = dir.join(DEV_ONLY_MARKER);
    // symlink_metadata: a marker that is itself a (dangling) symlink still counts
    match std::fs::symlink_metadata(&marker) {
        Ok(_) => Err(TlsError::DevMarker(marker)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        // cannot tell (permissions, …): fail closed
        Err(e) => Err(TlsError::MarkerCheck {
            path: marker,
            reason: e.to_string(),
        }),
    }
}

/// Refuses if a `DEV-ONLY` marker exists in the parent directory of any given path, or inside
/// the path itself when it is a directory. Paths that do not exist are checked by their parent
/// only (the consumer's own file checks report the missing file).
pub fn check_no_dev_marker(paths: &[&Path]) -> Result<(), TlsError> {
    for p in paths {
        if p.is_dir() {
            probe(p)?;
        }
        match p.parent() {
            Some(parent) if parent.as_os_str().is_empty() => probe(Path::new("."))?,
            Some(parent) => probe(parent)?,
            None => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_marker_next_to_file_and_in_dir() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("tls.key");
        std::fs::write(&f, b"x").unwrap();
        check_no_dev_marker(&[&f, d.path()]).unwrap();
        std::fs::write(d.path().join(DEV_ONLY_MARKER), b"").unwrap();
        assert!(matches!(
            check_no_dev_marker(&[&f]),
            Err(TlsError::DevMarker(_))
        ));
        assert!(matches!(
            check_no_dev_marker(&[d.path()]),
            Err(TlsError::DevMarker(_))
        ));
    }

    #[test]
    fn marker_in_subdir_of_dir_argument() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("store");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join(DEV_ONLY_MARKER), b"").unwrap();
        assert!(check_no_dev_marker(&[&sub]).is_err());
        // a sibling file in the parent is not affected
        let f = d.path().join("other.pem");
        std::fs::write(&f, b"x").unwrap();
        check_no_dev_marker(&[&f]).unwrap();
    }
}
