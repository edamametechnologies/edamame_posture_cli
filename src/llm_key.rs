//! The LLM API key a start is given: `EDAMAME_LLM_API_KEY` (or
//! `--llm-api-key`), or the file that `EDAMAME_LLM_API_KEY_FILE` (or
//! `--llm-api-key-file`) names.
//!
//! The daemon reads the file itself, so the key is not in its environment:
//! only the path is. That is also how a systemd credential reaches it
//! (`LoadCredential=` with `Environment=EDAMAME_LLM_API_KEY_FILE=%d/<name>`).
//!
//! The file must be one that only the daemon's account can read, and one that
//! is not is refused, never read with a warning. A message names the file and
//! why it was refused, never what it holds.

use crate::cli::LLM_API_KEY_FILE_ENV;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// The variable that carries the key itself, for every provider.
const LLM_API_KEY_ENV: &str = "EDAMAME_LLM_API_KEY";

/// A longer file is no key: it is refused before it is read whole.
const KEY_FILE_MAX_BYTES: u64 = 16 * 1024;

/// The key of a start command. A file that is named is what is read, also
/// when the variable of the key is set; its path is handed to the daemon
/// (absolute: a daemon does not keep the directory it was started from).
/// `None` when no key was given.
pub fn of_start(matches: &clap::ArgMatches) -> Result<Option<String>, String> {
    let named = matches
        .get_one::<OsString>("llm_api_key_file")
        .filter(|path| !path.is_empty());
    let Some(path) = named else {
        return Ok(matches.get_one::<String>("llm_api_key").cloned());
    };
    let path = std::path::absolute(path)
        .map_err(|e| format!("The LLM API key file {}: {e}", Path::new(path).display()))?;
    let key = read_key_file(&path)?;
    std::env::set_var(LLM_API_KEY_FILE_ENV, &path);
    Ok(Some(key))
}

/// The key this process was started with, read again by the daemon: from the
/// file named in its environment, else from the variable of the key. `None`
/// when neither is set.
pub fn of_this_process() -> Result<Option<String>, String> {
    of_environment(
        std::env::var_os(LLM_API_KEY_FILE_ENV).as_deref(),
        std::env::var(LLM_API_KEY_ENV).ok(),
    )
}

fn of_environment(file: Option<&OsStr>, key: Option<String>) -> Result<Option<String>, String> {
    match file.filter(|path| !path.is_empty()) {
        Some(path) => read_key_file(Path::new(path)).map(Some),
        None => Ok(key),
    }
}

/// The first line of a key file, trimmed.
fn read_key_file(path: &Path) -> Result<String, String> {
    let refused = |why: String| format!("The LLM API key file {} {why}", path.display());
    let file = open_for_this_account_only(path)?;
    let mut text = String::new();
    file.take(KEY_FILE_MAX_BYTES + 1)
        .read_to_string(&mut text)
        // The error of a file that is not text says nothing of its content.
        .map_err(|e| refused(format!("cannot be read: {e}")))?;
    if text.len() as u64 > KEY_FILE_MAX_BYTES {
        return Err(refused(format!(
            "is larger than {KEY_FILE_MAX_BYTES} bytes: it holds no key"
        )));
    }
    let key = text.lines().next().unwrap_or("").trim();
    if key.is_empty() {
        return Err(refused("has no key on its first line".to_string()));
    }
    Ok(key.to_string())
}

/// Open a file that this account owns and that no other can read or write.
/// Both are read on the opened file, never on its path, and a link is refused.
#[cfg(unix)]
fn open_for_this_account_only(path: &Path) -> Result<File, String> {
    use std::os::unix::fs::PermissionsExt;
    let refused = |why: String| format!("The LLM API key file {} {why}", path.display());
    let file = edamame_foundation::owner_only_fs::open_own_file_for_read(path)
        .map_err(|e| refused(format!("cannot be used: {e}")))?;
    let mode = file
        .metadata()
        .map_err(|e| refused(format!("cannot be used: {e}")))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(refused(format!(
            "is open to other accounts (mode {mode:o}): run chmod 600 on it"
        )));
    }
    Ok(file)
}

/// Open a file that only SYSTEM and the Administrators can read or change
/// (posture runs elevated, so its account is one of them). Read on the opened
/// file, never on its path, and a link is refused.
#[cfg(windows)]
fn open_for_this_account_only(path: &Path) -> Result<File, String> {
    use edamame_foundation::machine_scope::{
        open_admin_only_file, others_can_read, repair_commands,
    };
    let refused = |why: String| {
        format!(
            "The LLM API key file {} {why}. As an administrator: {}",
            path.display(),
            repair_commands(path, false)
        )
    };
    let file = open_admin_only_file(path).map_err(|e| refused(format!("cannot be used: {e}")))?;
    match others_can_read(&file, path) {
        Ok(false) => Ok(file),
        Ok(true) => Err(refused(
            "can be read by another account than SYSTEM or the Administrators".to_string(),
        )),
        Err(e) => Err(refused(format!("cannot be used: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "edm_live_made_up_for_a_test";

    /// A folder of one test, removed with what is in it.
    struct Folder(std::path::PathBuf);

    impl Folder {
        fn of(test: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("posture-llm-key-{test}-{}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A file at the path that only this account can read.
    #[cfg(unix)]
    fn key_file(dir: &Path, name: &str, content: &str, mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn the_key_itself_is_used_as_before_when_no_file_is_named() {
        let key = Some(KEY.to_string());
        assert_eq!(of_environment(None, key.clone()), Ok(key.clone()));
        assert_eq!(of_environment(Some(OsStr::new("")), key.clone()), Ok(key));
        assert_eq!(of_environment(None, None), Ok(None));
    }

    #[test]
    fn a_file_that_is_named_and_missing_is_an_error_and_not_the_other_key() {
        let dir = Folder::of("missing");
        let missing = dir.0.join("none.key");
        let said = of_environment(Some(missing.as_os_str()), Some(KEY.to_string())).unwrap_err();
        assert!(said.contains("none.key"), "{said}");
        assert!(!said.contains(KEY), "{said}");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_of_this_account_alone_is_read() {
        let dir = Folder::of("own");
        for (name, mode) in [("own.key", 0o600), ("credential", 0o400)] {
            let path = key_file(&dir.0, name, &format!(" {KEY} \r\nsecond line\n"), mode);
            assert_eq!(
                of_environment(Some(path.as_os_str()), Some("another".to_string())),
                Ok(Some(KEY.to_string())),
                "{name}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_read_or_write_is_refused() {
        let dir = Folder::of("open");
        for mode in [0o640, 0o604, 0o644, 0o620, 0o602, 0o610] {
            let path = key_file(&dir.0, "open.key", KEY, mode);
            let said = read_key_file(&path).unwrap_err();
            assert!(said.contains(&format!("mode {mode:o}")), "{said}");
            assert!(said.contains("chmod 600"), "{said}");
            assert!(!said.contains(KEY), "{said}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_a_folder_and_a_file_without_a_key_are_refused() {
        let dir = Folder::of("wrong");
        let own = key_file(&dir.0, "own.key", KEY, 0o600);
        let link = dir.0.join("link.key");
        std::os::unix::fs::symlink(&own, &link).unwrap();
        assert!(read_key_file(&link).is_err(), "a link");
        assert!(read_key_file(&dir.0).is_err(), "a folder");
        for (what, content) in [
            ("empty", String::new()),
            ("an empty first line", format!("\n{KEY}\n")),
            ("too long", KEY.repeat(1024)),
        ] {
            let path = key_file(&dir.0, "wrong.key", &content, 0o600);
            let said = read_key_file(&path).unwrap_err();
            assert!(!said.contains(KEY), "{what}: {said}");
        }
    }

    /// The start commands take the file, hand its absolute path to the daemon
    /// and stop on a file that is refused, also when the key is given too.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial(process_env)]
    fn the_start_commands_read_the_file_and_hand_its_path_over() {
        let dir = Folder::of("start");
        let own = key_file(&dir.0, "own.key", KEY, 0o600);
        let open = key_file(&dir.0, "open.key", KEY, 0o644);
        let before = std::env::var_os(LLM_API_KEY_FILE_ENV);
        std::env::remove_var(LLM_API_KEY_FILE_ENV);
        for command in [
            "background-start",
            "background-start-disconnected",
            "foreground-start",
        ] {
            let start = |file: &Path| {
                let matches = crate::cli::build_cli()
                    .try_get_matches_from([
                        OsStr::new("edamame_posture"),
                        OsStr::new(command),
                        OsStr::new("--llm-api-key"),
                        OsStr::new("another"),
                        OsStr::new("--llm-api-key-file"),
                        file.as_os_str(),
                    ])
                    .expect("the start takes the file");
                of_start(matches.subcommand().unwrap().1)
            };
            let said = start(&open).unwrap_err();
            assert!(said.contains("open.key"), "{command}: {said}");
            assert_eq!(std::env::var_os(LLM_API_KEY_FILE_ENV), None, "{command}");
            assert_eq!(start(&own), Ok(Some(KEY.to_string())), "{command}");
            assert_eq!(
                std::env::var_os(LLM_API_KEY_FILE_ENV).as_deref(),
                Some(own.as_os_str()),
                "{command}"
            );
            // What the daemon it starts reads.
            assert_eq!(of_this_process(), Ok(Some(KEY.to_string())), "{command}");
            std::env::remove_var(LLM_API_KEY_FILE_ENV);
        }
        if let Some(before) = before {
            std::env::set_var(LLM_API_KEY_FILE_ENV, before);
        }
    }

    /// Only SYSTEM and the Administrators own what this check accepts: a file
    /// of the test's own account is refused, with the commands that repair it.
    #[cfg(windows)]
    #[test]
    fn a_file_another_account_can_read_is_refused_on_windows() {
        let dir = Folder::of("windows");
        let path = dir.0.join("open.key");
        std::fs::write(&path, KEY).unwrap();
        let everyone = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-1-0:R"])
            .status()
            .unwrap();
        assert!(everyone.success());
        let said = read_key_file(&path).unwrap_err();
        assert!(said.contains("icacls"), "{said}");
        assert!(!said.contains(KEY), "{said}");
    }
}
