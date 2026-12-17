//! Per-test hard deadline shared by the integration tests of the workspace crates.
//!
//! Included with `#[path = "../../../test-support/watchdog.rs"] mod watchdog;` and armed as the
//! first statement of every test:
//!
//! ```ignore
//! let _watchdog = watchdog::arm(watchdog::UNIT);
//! ```
//!
//! Why not only `tokio::time::timeout`: a timeout future can fire only if the runtime thread is
//! still being polled. A test that blocks that thread synchronously (`Command::output()` on a
//! daemon, a std `Mutex` deadlock, a blocking `recv()`) never yields, so the timeout never fires.
//! The watchdog is an OS thread: if the guard is not dropped within the limit, it names the test
//! and terminates the whole test binary (exit code 124), so `cargo test` can never hang forever.
//! Child processes owned by kill-on-drop guards are not reaped on that path; the
//! `scripts/test-all.*` runners kill strays afterwards.
//!
//! `AETHEL_TEST_TIMEOUT_SECS` overrides the limit (e.g. for a slow CI machine or a debugger).

#![allow(dead_code)]

use std::sync::mpsc;
use std::time::Duration;

/// Default for in-process tests (loopback transports, in-memory JetStream, spawned binaries).
pub const UNIT: Duration = Duration::from_secs(60);
/// Default for `#[ignore]`d live tests against a real nats-server.
pub const LIVE: Duration = Duration::from_secs(300);

/// Disarms when dropped (test finished, passed or panicked).
#[must_use = "bind the watchdog to a named variable (`let _watchdog = …`); `_` drops it immediately"]
pub struct Watchdog(Option<mpsc::Sender<()>>);

impl Drop for Watchdog {
    fn drop(&mut self) {
        // dropping the sender disconnects the channel and ends the watchdog thread
        self.0.take();
    }
}

/// Start a watchdog for the current test.
pub fn arm(limit: Duration) -> Watchdog {
    let name = std::thread::current()
        .name()
        .unwrap_or("<unnamed test>")
        .to_string();
    let limit = std::env::var("AETHEL_TEST_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|s| *s > 0)
        .map(Duration::from_secs)
        .unwrap_or(limit);
    let (tx, rx) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name(format!("watchdog:{name}"))
        .spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(limit) {
                // Not `eprintln!`: the test harness's output capture is inherited by threads
                // spawned from a test, and captured output is lost on `process::exit`.
                use std::io::Write;
                let mut e = std::io::stderr().lock();
                let _ = writeln!(
                    e,
                    "\nWATCHDOG: test `{name}` did not finish within {limit:?}; \
                     terminating the test binary so it cannot hang (exit 124)"
                );
                let _ = e.flush();
                std::process::exit(124);
            }
        })
        .expect("spawn test watchdog");
    Watchdog(Some(tx))
}
