//! SoftHSM2 discovery and token fixtures.
//!
//! A test that needs SoftHSM2 calls [`module`]. When the library is missing the
//! test is skipped with a message, unless `ANODIZE_REQUIRE_SOFTHSM=1` is set, in
//! which case it fails. CI sets that variable: a green run must mean the HSM
//! tests ran, not that they were quietly skipped.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Set to `1` to turn "SoftHSM2 not found" from a skip into a failure.
pub const REQUIRE_VAR: &str = "ANODIZE_REQUIRE_SOFTHSM";

/// User PIN of every token made by [`init_test_token`].
pub const TEST_PIN: &str = "1234";

const WELL_KNOWN: &[&str] = &[
    "/run/current-system/sw/lib/softhsm/libsofthsm2.so",
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
    "/opt/homebrew/lib/softhsm/libsofthsm2.so",
    "/usr/local/lib/softhsm/libsofthsm2.so",
];

/// Locate `libsofthsm2.so`: `SOFTHSM2_MODULE` first, then well-known paths.
///
/// Returns `None` (after printing `SKIP`) when it is not installed, or panics
/// if [`REQUIRE_VAR`] is `1`.
pub fn module() -> Option<PathBuf> {
    match find(env::var_os("SOFTHSM2_MODULE").map(PathBuf::from)) {
        Some(p) => {
            // So code under test that does its own lookup finds the same copy.
            env::set_var("SOFTHSM2_MODULE", &p);
            Some(p)
        }
        None => {
            missing(env::var(REQUIRE_VAR).as_deref() == Ok("1"));
            None
        }
    }
}

fn find(explicit: Option<PathBuf>) -> Option<PathBuf> {
    match explicit {
        // An explicit path that does not exist is a configuration mistake;
        // falling back to another copy would hide it.
        Some(p) => p.exists().then_some(p),
        None => WELL_KNOWN.iter().map(PathBuf::from).find(|p| p.exists()),
    }
}

fn missing(required: bool) {
    let msg = "SoftHSM2 not found (install softhsm2 or set SOFTHSM2_MODULE)";
    assert!(!required, "{msg}, and {REQUIRE_VAR}=1");
    eprintln!("SKIP: {msg}");
}

/// Point this process at an empty token store in `dir` and return the config
/// path. Must run before the first PKCS#11 call in the process, because
/// SoftHSM2 reads its configuration once, in `C_Initialize`. Pointing at the
/// same `dir` again is fine and yields a clean store.
pub fn fresh_store(dir: &Path) -> PathBuf {
    let tokens = dir.join("tokens");
    let _ = fs::remove_dir_all(&tokens);
    fs::create_dir_all(&tokens).expect("create token dir");
    let conf = dir.join("softhsm2.conf");
    fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n",
            tokens.display()
        ),
    )
    .expect("write softhsm2.conf");
    env::set_var("SOFTHSM2_CONF", &conf);
    conf
}

/// Reset this crate's token store and initialise one token in it, with user PIN
/// [`TEST_PIN`]. Callers within one test binary must run with
/// `--test-threads=1`, since they share the store.
pub fn init_test_token(label: &str) -> PathBuf {
    // Per-package directory, so different crates' tests can run side by side.
    let package = env::var("CARGO_PKG_NAME").unwrap_or_else(|_| "unknown".into());
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root");
    let conf = fresh_store(&workspace.join("target/test-softhsm").join(package));

    let status = Command::new("softhsm2-util")
        .args(["--init-token", "--free", "--label", label])
        .args(["--pin", TEST_PIN, "--so-pin", "12345678"])
        .env("SOFTHSM2_CONF", &conf)
        .status()
        .expect("softhsm2-util not found — install softhsm2");
    assert!(status.success(), "softhsm2-util --init-token failed");
    conf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_path_that_does_not_exist_is_not_replaced_by_a_fallback() {
        assert_eq!(find(Some("/nonexistent/libsofthsm2.so".into())), None);
    }

    #[test]
    fn missing_module_only_skips_when_not_required() {
        missing(false);
    }

    #[test]
    #[should_panic(expected = "ANODIZE_REQUIRE_SOFTHSM=1")]
    fn missing_module_fails_when_required() {
        missing(true);
    }
}
