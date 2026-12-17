//! Shared "skip or fail" policy for tests that need external prerequisites (built components,
//! `nats-server`, a PKCS#11 module).
//!
//! Included with `#[path = "../../../test-support/require.rs"] mod require;`.
//!
//! * Local default: a missing prerequisite prints `SKIPPED: <reason>` and the test returns.
//! * `WP1_REQUIRE_COMPONENTS=1` (set by `scripts/test-all.*`, `scripts/build-report.*` and CI) or
//!   `CI=true` (set by GitHub Actions): a missing prerequisite **fails the test** instead, so a
//!   green CI run can never hide skipped coverage.
//!
//! `WP1_REQUIRE_COMPONENTS=0` / `false` / empty and `CI=0` / `false` / empty count as "not set".
#![allow(dead_code)]

fn truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => {
            let v = v.trim().to_ascii_lowercase();
            !(v.is_empty() || v == "0" || v == "false" || v == "no")
        }
        Err(_) => false,
    }
}

/// `true` when missing prerequisites must fail the test.
pub fn required() -> bool {
    truthy("WP1_REQUIRE_COMPONENTS") || truthy("CI")
}

/// Report a missing prerequisite: panics when [`required`], otherwise prints a `SKIPPED:` line.
/// Callers `return` afterwards (the return is only reached in the non-required case).
pub fn skip(reason: &str) {
    if required() {
        panic!(
            "required prerequisite missing (WP1_REQUIRE_COMPONENTS / CI is set, a skip is a failure): {reason}"
        );
    }
    eprintln!("SKIPPED: {reason}");
}
