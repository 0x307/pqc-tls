//! `--check-config --path-root <dir>` (doc 10 §4.4, WP-P1 C-10): maps the canonical absolute
//! layout prefixes to a local directory so rendered configs can be validated offline.

use std::path::{Component, Path, PathBuf};

use crate::error::TlsError;

/// The canonical layout prefixes (doc 10 §4.4) that a [`PathRoot`] remaps.
pub const CANONICAL_PREFIXES: [&str; 4] = [
    "/etc/aethel",
    "/run/secrets/aethel",
    "/var/lib/aethel",
    "/opt/aethel",
];

/// An optional local root for the canonical layout. `PathRoot(None)` is the identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathRoot(pub Option<PathBuf>);

fn has_parent_dir(p: &Path) -> bool {
    p.components().any(|c| matches!(c, Component::ParentDir))
}

impl PathRoot {
    /// No remapping.
    pub fn none() -> Self {
        PathRoot(None)
    }

    /// Remap under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        PathRoot(Some(root.into()))
    }

    /// `/etc/aethel/x` → `<root>/etc/aethel/x` (likewise for every [`CANONICAL_PREFIXES`] entry,
    /// matched component-wise: `/etc/aethelx` is not a match). Relative paths and absolute paths
    /// outside the prefixes are returned unchanged; `None` is the identity.
    ///
    /// A path with a `..` component is **never** rewritten under the root (it could escape it);
    /// it is returned unchanged so that the consumer's validation refuses it (e.g.
    /// [`crate::TlsClientConfig::validate`]). Use [`PathRoot::try_map`] to get the error directly.
    pub fn map(&self, p: &Path) -> PathBuf {
        self.try_map(p).unwrap_or_else(|_| p.to_path_buf())
    }

    /// As [`PathRoot::map`], but a path with a `..` component is an error (with or without a
    /// root).
    pub fn try_map(&self, p: &Path) -> Result<PathBuf, TlsError> {
        if has_parent_dir(p) {
            return Err(TlsError::PathRoot {
                path: p.to_path_buf(),
                reason: "`..` components are not allowed",
            });
        }
        let Some(root) = &self.0 else {
            return Ok(p.to_path_buf());
        };
        for prefix in CANONICAL_PREFIXES {
            if let Ok(rest) = p.strip_prefix(prefix) {
                // Only plain names may be appended below the root. `PathBuf::push` **replaces** the
                // whole path when its argument is absolute or (Windows) carries a drive / UNC
                // prefix — `/etc/aethel/C:x` would otherwise escape `root` (found by fuzz_tls_config).
                if rest
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
                {
                    return Err(TlsError::PathRoot {
                        path: p.to_path_buf(),
                        reason: "a root, drive or UNC prefix below a canonical prefix",
                    });
                }
                let mut out = root.clone();
                out.push(prefix.trim_start_matches('/'));
                if !rest.as_os_str().is_empty() {
                    out.push(rest);
                }
                return Ok(out);
            }
        }
        Ok(p.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_prefix() {
        let r = PathRoot::new("/tmp/root");
        for (i, o) in [
            (
                "/etc/aethel/public/ca.pem",
                "/tmp/root/etc/aethel/public/ca.pem",
            ),
            (
                "/run/secrets/aethel/node/tls.key",
                "/tmp/root/run/secrets/aethel/node/tls.key",
            ),
            ("/var/lib/aethel/node", "/tmp/root/var/lib/aethel/node"),
            (
                "/opt/aethel/components/witan.wasm",
                "/tmp/root/opt/aethel/components/witan.wasm",
            ),
            ("/etc/aethel", "/tmp/root/etc/aethel"),
        ] {
            assert_eq!(
                r.map(Path::new(i)),
                PathBuf::from("/tmp/root").join(&o["/tmp/root/".len()..])
            );
        }
    }

    #[test]
    fn leaves_other_paths() {
        let r = PathRoot::new("/tmp/root");
        for p in [
            "/etc/aethelx/a",
            "/etc/other",
            "relative/etc/aethel/x",
            "etc/aethel/x",
        ] {
            assert_eq!(r.map(Path::new(p)), PathBuf::from(p));
        }
        assert_eq!(
            PathRoot::none().map(Path::new("/etc/aethel/a")),
            PathBuf::from("/etc/aethel/a")
        );
    }

    /// Found by `fuzz_tls_config`: on Windows `PathBuf::push("a:x")` replaces the whole path, so a
    /// drive-prefixed tail below a canonical prefix used to escape the root.
    #[cfg(windows)]
    #[test]
    fn a_drive_prefixed_tail_never_escapes_the_root() {
        let r = PathRoot::new("/tmp/root");
        for p in [
            "/run/secrets/aethel/a:pata//\\/00.0.//t8\\/",
            "/etc/aethel/C:/Windows/system32",
            "/etc/aethel/C:x",
        ] {
            let p = Path::new(p);
            assert!(r.try_map(p).is_err(), "{p:?}");
            assert_eq!(r.map(p), p.to_path_buf(), "refused paths stay unchanged");
        }
    }

    /// Backslashes after the canonical prefix are plain separators (a UNC prefix only exists at the
    /// start of a path), so such a tail is mapped below the root, not refused.
    #[cfg(windows)]
    #[test]
    fn separators_after_the_prefix_stay_below_the_root() {
        let r = PathRoot::new("/tmp/root");
        let m = r.map(Path::new("/var/lib/aethel/\\\\server\\share\\x"));
        assert!(m.starts_with("/tmp/root"), "{m:?}");
    }

    #[test]
    fn parent_dir_is_never_remapped() {
        let r = PathRoot::new("/tmp/root");
        let p = Path::new("/etc/aethel/../../etc/shadow");
        assert!(r.try_map(p).is_err());
        assert!(PathRoot::none().try_map(p).is_err());
        assert_eq!(r.map(p), p.to_path_buf());
    }
}
