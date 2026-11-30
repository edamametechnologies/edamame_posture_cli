//! The `PATH` posture runs with as root on Linux and macOS.
//!
//! Posture as root runs system tools by name: the threat checks and their
//! remediations, the package managers, the kernel and network tools. A root
//! process started with `sudo -E` or `sudo --preserve-env=PATH`, or by a sudo
//! that sets no `secure_path`, keeps the caller's `PATH`, and a directory in
//! it that another account may write to could answer for any of those names.
//! So posture replaces it, first thing and before any thread starts, with the
//! system directories: `/usr/sbin:/usr/bin:/sbin:/bin`, after
//! `/usr/local/sbin` and `/usr/local/bin` where root owns them and nobody else
//! may write to them (on some machines an account owns `/usr/local`).
//!
//! The one program posture runs on its caller's behalf, the CI's own
//! cancellation hook (`daemon::halt_ci_pipeline`: the CI's script, or `gh` or
//! `curl`), keeps the caller's `PATH`: it is the CI's code, run because the
//! CI asked, by an account that already started posture as root, and `gh`
//! lives outside the system directories on some runners (Homebrew). The
//! launcher hands that `PATH` to the daemon it starts in [`CALLER_PATH_ENV`].
//!
//! Not root, nothing changes. Windows has no such `PATH` rule here.

use std::ffi::OsString;
use std::sync::OnceLock;

/// The system directories, in `PATH` order. Each counts only where root alone
/// owns it ([`root_only`]).
const SYSTEM_DIRS: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// The caller's `PATH`, from the launcher to the supervisor and the daemon
/// it starts. Read only as root, and only for the cancellation hook.
pub const CALLER_PATH_ENV: &str = "EDAMAME_POSTURE_CALLER_PATH";

static CALLER_PATH: OnceLock<Option<OsString>> = OnceLock::new();

/// Whether a directory with this owner and mode is root's alone: owned by
/// root, writable by neither its group nor anyone else.
fn root_only(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// The system directories `keep` accepts, joined in `PATH` order.
fn system_path_where(keep: impl Fn(&str) -> bool) -> String {
    SYSTEM_DIRS
        .into_iter()
        .filter(|dir| keep(dir))
        .collect::<Vec<_>>()
        .join(":")
}

/// The system directories of this machine that are root's alone.
fn system_path() -> String {
    use std::os::unix::fs::MetadataExt;
    system_path_where(|dir| {
        std::fs::metadata(dir).is_ok_and(|meta| meta.is_dir() && root_only(meta.uid(), meta.mode()))
    })
}

/// As root: keep the caller's `PATH` for the cancellation hook, then run with
/// the system one. Called first in `run`, before any thread starts
/// (`set_var` is not thread-safe).
pub fn use_system_path_when_root() {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let caller = std::env::var_os(CALLER_PATH_ENV).or_else(|| std::env::var_os("PATH"));
    std::env::remove_var(CALLER_PATH_ENV);
    let _ = CALLER_PATH.set(caller);
    std::env::set_var("PATH", system_path());
}

/// The caller's `PATH` when posture runs as root; `None` otherwise.
pub fn caller_path() -> Option<&'static OsString> {
    CALLER_PATH.get().and_then(|path| path.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_counts_only_where_root_alone_owns_it() {
        assert!(root_only(0, 0o040755));
        // An account's /usr/local/bin.
        assert!(!root_only(501, 0o040755));
        assert!(!root_only(1000, 0o040755));
        // Root's, but writable by its group or by anyone.
        assert!(!root_only(0, 0o040775));
        assert!(!root_only(0, 0o041777));
        assert_eq!(
            system_path_where(|_| true),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        );
        assert_eq!(
            system_path_where(|dir| !dir.starts_with("/usr/local/")),
            "/usr/sbin:/usr/bin:/sbin:/bin"
        );
    }

    #[test]
    fn this_machines_system_path_holds_the_base_directories_only() {
        let path = system_path();
        assert!(path.split(':').any(|dir| dir == "/usr/bin"), "{path}");
        assert!(
            path.split(':').all(|dir| SYSTEM_DIRS.contains(&dir)),
            "{path}"
        );
    }
}
