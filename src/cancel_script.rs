//! The CI's cancellation script, run by `daemon::halt_ci_pipeline` when a
//! live violation stops the pipeline.
//!
//! The script is the file `EDAMAME_CANCEL_PIPELINE_SCRIPT` names, else
//! `cancel_pipeline.sh` in `HOME`. With neither there is no script: no
//! shared directory is a default, since any account may create a file there.
//!
//! Posture runs the script only when it is a regular file with a single
//! name, owned by root (SYSTEM or Administrators on Windows) or by the
//! account that started posture, and no other account may write to it (its
//! mode, and on macOS and Windows its access list). The checks are made on the
//! file posture opened, without following a link at the path, and the script
//! run is that open file: on Linux and macOS bash reads it through
//! `/dev/fd/<n>`; on Windows posture holds it open against writes, deletion
//! and renaming until the script exits. Any other file is refused, and why
//! is logged.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::process::Command;

/// The path of the cancellation script, when the CI names one.
pub const CANCEL_SCRIPT_ENV: &str = "EDAMAME_CANCEL_PIPELINE_SCRIPT";

/// The script's name in `HOME`, where the CI action writes it.
pub const CANCEL_SCRIPT_NAME: &str = "cancel_pipeline.sh";

/// What posture found where the cancellation script would be.
pub enum CancelScript {
    /// Neither `EDAMAME_CANCEL_PIPELINE_SCRIPT` nor `HOME` is set.
    NoPath,
    /// No file at the path.
    Absent(PathBuf),
    /// A file posture does not run, and why.
    Refused(PathBuf, String),
    /// A script posture may run.
    Trusted(TrustedScript),
}

/// A cancellation script that passed the checks, held open.
pub struct TrustedScript {
    path: PathBuf,
    file: File,
}

impl TrustedScript {
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// The command that runs this script with bash, `reason` as `$1`. The
    /// script must stay alive until the command has exited.
    pub fn command(&self, reason: &str) -> Command {
        platform::command(&self.file, &self.path, reason)
    }
}

/// Where the cancellation script is: the path the CI names, else the one in
/// `HOME`; `None` without either.
pub fn cancel_script_path_from(named: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    if let Some(named) = named.filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(named));
    }
    home.filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(CANCEL_SCRIPT_NAME))
}

/// The cancellation script of this process's environment.
pub fn find() -> CancelScript {
    match cancel_script_path_from(
        std::env::var_os(CANCEL_SCRIPT_ENV),
        std::env::var_os("HOME"),
    ) {
        Some(path) => check(path),
        None => CancelScript::NoPath,
    }
}

/// Opens the file at `path` and decides on the opened file.
pub fn check(path: PathBuf) -> CancelScript {
    let file = match platform::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return CancelScript::Absent(path),
        Err(e) => return CancelScript::Refused(path, format!("cannot be opened: {e}")),
    };
    match platform::trusted(&file) {
        Ok(()) => CancelScript::Trusted(TrustedScript { path, file }),
        Err(why) => CancelScript::Refused(path, why),
    }
}

/// Whether a file with this owner and mode may be run: a regular file with a
/// single name, owned by one of `owners`, writable by neither its group nor
/// anyone else. A second name (a hard link) lets whoever made it choose
/// which of the owner's files runs.
#[cfg(unix)]
fn unix_verdict(
    is_file: bool,
    links: u64,
    uid: u32,
    mode: u32,
    owners: &[u32],
) -> Result<(), String> {
    if !is_file {
        return Err("not a regular file".to_string());
    }
    if links != 1 {
        return Err(format!("{links} names (hard links), not one"));
    }
    if !owners.contains(&uid) {
        return Err(format!(
            "owned by uid {uid}, neither root nor the account that started posture"
        ));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "writable by its group or by other accounts (mode {:o})",
            mode & 0o7777
        ));
    }
    Ok(())
}

/// The accounts whose script posture runs: root, the account posture runs
/// as and, as root, the account that started it through sudo
/// (`SUDO_UID`) or doas (`DOAS_USER`).
#[cfg(unix)]
fn unix_owners(euid: u32, sudo_uid: Option<u32>, doas_uid: Option<u32>) -> Vec<u32> {
    let mut owners = vec![0, euid];
    if euid == 0 {
        owners.extend(sudo_uid);
        owners.extend(doas_uid);
    }
    owners.sort_unstable();
    owners.dedup();
    owners
}

#[cfg(unix)]
mod platform {
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    /// Opened without following a link at the path, and without waiting on
    /// a FIFO.
    pub fn open(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }

    pub fn trusted(file: &File) -> Result<(), String> {
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot be read: {e}"))?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let sudo_uid = std::env::var("SUDO_UID").ok().and_then(|v| v.parse().ok());
        let doas_uid = std::env::var("DOAS_USER")
            .ok()
            .and_then(|name| uid_of(&name));
        super::unix_verdict(
            meta.file_type().is_file(),
            meta.nlink(),
            meta.uid(),
            meta.mode(),
            &super::unix_owners(euid, sudo_uid, doas_uid),
        )?;
        #[cfg(target_os = "macos")]
        if acl::grants_write(file.as_raw_fd())? {
            return Err("its access list lets an account write to it".to_string());
        }
        Ok(())
    }

    /// The uid of an account name, from the user database.
    fn uid_of(name: &str) -> Option<u32> {
        let name = CString::new(name).ok()?;
        // SAFETY: passwd is plain data; getpwnam_r fills it.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; buf outlives it.
        let rc = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        (rc == 0 && !result.is_null()).then_some(pwd.pw_uid)
    }

    /// The extended access list of a macOS file, read on its descriptor.
    #[cfg(target_os = "macos")]
    mod acl {
        use std::ffi::{c_int, c_void};
        use std::io;

        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        const ACL_FIRST_ENTRY: c_int = 0;
        const ACL_NEXT_ENTRY: c_int = -1;
        const ACL_EXTENDED_ALLOW: c_int = 1;
        /// ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_WRITE_SECURITY and
        /// ACL_CHANGE_OWNER (sys/acl.h).
        const WRITE_RIGHTS: [c_int; 4] = [1 << 2, 1 << 5, 1 << 12, 1 << 13];

        extern "C" {
            fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
            fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
            fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
            fn acl_get_permset(entry: *mut c_void, permset: *mut *mut c_void) -> c_int;
            fn acl_get_perm_np(permset: *mut c_void, perm: c_int) -> c_int;
            fn acl_free(object: *mut c_void) -> c_int;
        }

        /// Whether an allow entry of the file's access list gives a write,
        /// append, access-list or owner right. The mode bits already give
        /// the owner its rights, so any such entry is refused. A file system
        /// without access lists has none.
        pub fn grants_write(fd: c_int) -> Result<bool, String> {
            // SAFETY: fd is the open file's descriptor.
            let list = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
            if list.is_null() {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(libc::ENOENT) | Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) => Ok(false),
                    _ => Err(format!("access list cannot be read: {error}")),
                };
            }
            let mut verdict = Ok(false);
            let mut entry: *mut c_void = std::ptr::null_mut();
            let mut entry_id = ACL_FIRST_ENTRY;
            // SAFETY: list is a valid access list until acl_free below; entry
            // and permset point into it.
            unsafe {
                while acl_get_entry(list, entry_id, &mut entry) == 0 {
                    entry_id = ACL_NEXT_ENTRY;
                    let mut tag: c_int = 0;
                    let mut permset: *mut c_void = std::ptr::null_mut();
                    if acl_get_tag_type(entry, &mut tag) != 0
                        || acl_get_permset(entry, &mut permset) != 0
                    {
                        verdict = Err("access list entry cannot be read".to_string());
                        break;
                    }
                    if tag == ACL_EXTENDED_ALLOW
                        && WRITE_RIGHTS
                            .iter()
                            .any(|right| acl_get_perm_np(permset, *right) == 1)
                    {
                        verdict = Ok(true);
                        break;
                    }
                }
                acl_free(list);
            }
            verdict
        }
    }

    /// bash reads the script through the descriptor posture checked, which
    /// the child inherits: the path is not looked up again.
    pub fn command(file: &File, _path: &Path, reason: &str) -> Command {
        let fd = file.as_raw_fd();
        let mut command = Command::new("bash");
        command.arg(format!("/dev/fd/{fd}")).arg(reason);
        // SAFETY: fcntl is async-signal-safe, and the closure touches
        // nothing else between fork and exec.
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }
}

#[cfg(windows)]
mod platform {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::process::Command;
    use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE};
    use windows::Win32::Security::{
        AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetKernelObjectSecurity,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, IsWellKnownSid,
        TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACE_HEADER,
        ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    /// FILE_WRITE_DATA, FILE_APPEND_DATA, WRITE_DAC, WRITE_OWNER,
    /// GENERIC_ALL, GENERIC_WRITE.
    const WRITE_RIGHTS: u32 = 0x2 | 0x4 | 0x0004_0000 | 0x0008_0000 | 0x1000_0000 | 0x4000_0000;

    /// Opened without following a link at the path, shared for reading
    /// only: until posture closes it, nobody writes, deletes or renames it.
    pub fn open(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    pub fn trusted(file: &File) -> Result<(), String> {
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot be read: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("not a regular file".to_string());
        }
        let links = link_count(file)?;
        if links != 1 {
            return Err(format!("{links} names (hard links), not one"));
        }
        let handle = HANDLE(file.as_raw_handle());
        let descriptor = security_descriptor(handle)?;
        let sd = PSECURITY_DESCRIPTOR(descriptor.as_ptr() as *mut _);
        let me = token_user()?;
        // SAFETY: `me` holds a TOKEN_USER whose SID points into it, and it
        // lives until the end of this function.
        let me_sid: PSID = unsafe { (*(me.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: every SID passed points into `descriptor`, and `me_sid`
        // into `me`; both live until the end of this function.
        let trusted = |sid: PSID| unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
                || EqualSid(sid, me_sid).is_ok()
        };

        let mut owner = PSID::default();
        let mut defaulted = BOOL::default();
        // SAFETY: sd is a valid self-relative descriptor in `descriptor`.
        unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) }
            .map_err(|e| format!("owner cannot be read: {e}"))?;
        if owner.is_invalid() || !trusted(owner) {
            return Err(
                "owned by neither SYSTEM, Administrators nor the account that started posture"
                    .to_string(),
            );
        }

        let mut present = BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: as above.
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
            .map_err(|e| format!("access list cannot be read: {e}"))?;
        if !present.as_bool() || dacl.is_null() {
            return Err("no access list: every account may write to it".to_string());
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: dacl points into `descriptor`.
        unsafe {
            GetAclInformation(
                dacl,
                &mut info as *mut _ as *mut _,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        }
        .map_err(|e| format!("access list cannot be read: {e}"))?;
        for index in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: index < AceCount.
            unsafe { GetAce(dacl, index, &mut ace) }
                .map_err(|e| format!("access list cannot be read: {e}"))?;
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { *(ace as *const ACE_HEADER) };
            if header.AceFlags & INHERIT_ONLY_ACE != 0 || header.AceType == ACCESS_DENIED_ACE_TYPE {
                continue;
            }
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                return Err(format!(
                    "access list entry of type {} not read",
                    header.AceType
                ));
            }
            let allowed = ace as *const ACCESS_ALLOWED_ACE;
            // SAFETY: an ACCESS_ALLOWED_ACE, its SID starts at SidStart.
            let (mask, sid) = unsafe {
                (
                    (*allowed).Mask,
                    PSID(std::ptr::addr_of!((*allowed).SidStart) as *mut _),
                )
            };
            if mask & WRITE_RIGHTS != 0 && !trusted(sid) {
                return Err("another account may write to it".to_string());
            }
        }
        Ok(())
    }

    /// BY_HANDLE_FILE_INFORMATION (fileapi.h).
    #[repr(C)]
    #[derive(Default)]
    struct FileInformation {
        attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        volume_serial_number: u32,
        size_high: u32,
        size_low: u32,
        number_of_links: u32,
        index_high: u32,
        index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            file: *mut core::ffi::c_void,
            information: *mut FileInformation,
        ) -> i32;
    }

    /// The number of names of the open file.
    fn link_count(file: &File) -> Result<u32, String> {
        let mut information = FileInformation::default();
        // SAFETY: the handle is the open file's; information is written.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
            return Err(format!(
                "names cannot be counted: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(information.number_of_links)
    }

    /// The owner and access list of the open file, self-relative.
    fn security_descriptor(handle: HANDLE) -> Result<Vec<u64>, String> {
        let wanted = (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0;
        let mut needed = 0u32;
        // SAFETY: a size query with no buffer.
        let _ = unsafe {
            GetKernelObjectSecurity(
                handle,
                wanted,
                PSECURITY_DESCRIPTOR::default(),
                0,
                &mut needed,
            )
        };
        if needed == 0 {
            return Err("security descriptor cannot be read".to_string());
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: buffer holds `needed` bytes, 8-byte aligned.
        unsafe {
            GetKernelObjectSecurity(
                handle,
                wanted,
                PSECURITY_DESCRIPTOR(buffer.as_mut_ptr() as *mut _),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| format!("security descriptor cannot be read: {e}"))?;
        Ok(buffer)
    }

    /// This process's account, as a TOKEN_USER in an aligned buffer.
    fn token_user() -> Result<Vec<u64>, String> {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo handle of this process; token is closed below.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|e| format!("own account cannot be read: {e}"))?;
        let mut needed = 0u32;
        // SAFETY: a size query with no buffer.
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        // SAFETY: buffer holds `needed` bytes, 8-byte aligned.
        let read = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr() as *mut _),
                needed,
                &mut needed,
            )
        };
        // SAFETY: token was opened above.
        let _ = unsafe { CloseHandle(token) };
        read.map_err(|e| format!("own account cannot be read: {e}"))?;
        Ok(buffer)
    }

    /// bash reads the script by its path; the handle posture holds keeps
    /// it from being written, deleted or renamed until then.
    pub fn command(_file: &File, path: &Path, reason: &str) -> Command {
        let mut command = Command::new("bash");
        command.arg(path).arg(reason);
        command
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_the_named_one_else_the_one_in_home_and_never_a_shared_default() {
        assert_eq!(
            cancel_script_path_from(Some("/ci/cancel.sh".into()), Some("/home/runner".into())),
            Some(PathBuf::from("/ci/cancel.sh"))
        );
        assert_eq!(
            cancel_script_path_from(None, Some("/home/runner".into())),
            Some(PathBuf::from("/home/runner").join(CANCEL_SCRIPT_NAME))
        );
        assert_eq!(
            cancel_script_path_from(Some("".into()), Some("/home/runner".into())),
            Some(PathBuf::from("/home/runner").join(CANCEL_SCRIPT_NAME))
        );
        assert_eq!(cancel_script_path_from(None, None), None);
        assert_eq!(cancel_script_path_from(None, Some("".into())), None);
    }

    #[cfg(unix)]
    #[test]
    fn only_root_or_the_starting_account_owns_a_script_posture_runs() {
        let owners = unix_owners(0, Some(1001), None);
        assert_eq!(owners, vec![0, 1001]);
        assert!(unix_verdict(true, 1, 0, 0o100700, &owners).is_ok());
        assert!(unix_verdict(true, 1, 1001, 0o100700, &owners).is_ok());
        assert!(unix_verdict(true, 1, 1001, 0o100755, &owners).is_ok());
        // Another account's file.
        assert!(unix_verdict(true, 1, 1002, 0o100700, &owners).is_err());
        // Writable by the group or by everyone.
        assert!(unix_verdict(true, 1, 0, 0o100720, &owners).is_err());
        assert!(unix_verdict(true, 1, 1001, 0o100702, &owners).is_err());
        assert!(unix_verdict(true, 1, 0, 0o100777, &owners).is_err());
        // Not a regular file.
        assert!(unix_verdict(false, 1, 0, 0o040700, &owners).is_err());
        // A second name for root's own script.
        assert!(unix_verdict(true, 2, 0, 0o100700, &owners).is_err());
        // Not root: the sudo and doas callers do not count.
        assert_eq!(unix_owners(1001, Some(1002), Some(1003)), vec![0, 1001]);
        assert_eq!(unix_owners(0, None, Some(1003)), vec![0, 1003]);
        assert_eq!(unix_owners(0, None, None), vec![0]);
    }

    #[cfg(unix)]
    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "posture-cancel-script-{}-{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    fn write_script(path: &std::path::Path, body: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_directories_fifos_and_writable_files_are_refused() {
        let dir = scratch_dir("refused");
        let script = dir.join("real.sh");
        write_script(&script, "exit 0\n", 0o700);
        assert!(matches!(check(script.clone()), CancelScript::Trusted(_)));

        let link = dir.join(CANCEL_SCRIPT_NAME);
        std::os::unix::fs::symlink(&script, &link).unwrap();
        assert!(matches!(check(link), CancelScript::Refused(..)));

        assert!(matches!(check(dir.clone()), CancelScript::Refused(..)));

        let fifo = dir.join("fifo.sh");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(matches!(check(fifo), CancelScript::Refused(..)));

        let writable = dir.join("writable.sh");
        write_script(&writable, "exit 0\n", 0o722);
        assert!(matches!(check(writable), CancelScript::Refused(..)));

        assert!(matches!(
            check(dir.join("none.sh")),
            CancelScript::Absent(_)
        ));

        // A second name for an own script: both names are refused.
        let named = dir.join("named.sh");
        write_script(&named, "exit 0\n", 0o700);
        let second = dir.join("second.sh");
        std::fs::hard_link(&named, &second).unwrap();
        assert!(matches!(check(second.clone()), CancelScript::Refused(..)));
        assert!(matches!(check(named.clone()), CancelScript::Refused(..)));
        std::fs::remove_file(&second).unwrap();
        assert!(matches!(check(named), CancelScript::Trusted(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// macOS: an access list entry that lets another account write refuses
    /// a script whose mode alone would pass.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macos_access_list_that_lets_an_account_write_is_refused() {
        let dir = scratch_dir("acl");
        let script = dir.join(CANCEL_SCRIPT_NAME);
        write_script(&script, "exit 0\n", 0o700);
        assert!(matches!(check(script.clone()), CancelScript::Trusted(_)));
        let chmod = |args: &[&str]| {
            Command::new("/bin/chmod")
                .args(args)
                .arg(&script)
                .status()
                .unwrap()
                .success()
        };
        // Each right that lets an account change the file, alone.
        for entry in [
            "everyone allow write",
            "group:staff allow append",
            "user:nobody allow writesecurity",
            "user:nobody allow chown",
        ] {
            assert!(chmod(&["-N"]));
            assert!(chmod(&["+a", entry]), "{entry}");
            assert!(
                matches!(check(script.clone()), CancelScript::Refused(..)),
                "{entry}"
            );
        }
        // An entry without such a right, or one that denies it, is no
        // reason to refuse.
        for entry in ["everyone allow read", "everyone deny write"] {
            assert!(chmod(&["-N"]));
            assert!(chmod(&["+a", entry]), "{entry}");
            assert!(
                matches!(check(script.clone()), CancelScript::Trusted(_)),
                "{entry}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn the_script_run_is_the_file_checked_not_what_the_path_names_later() {
        let dir = scratch_dir("swap");
        let path = dir.join(CANCEL_SCRIPT_NAME);
        let out = dir.join("out.txt");
        write_script(
            &path,
            &format!("printf 'checked:%s' \"$1\" > '{}'\n", out.display()),
            0o700,
        );
        let CancelScript::Trusted(script) = check(path.clone()) else {
            panic!("own script refused");
        };
        // The path now names another file.
        let other = dir.join("other.sh");
        write_script(
            &other,
            &format!("printf 'swapped' > '{}'\n", out.display()),
            0o700,
        );
        std::fs::rename(&other, &path).unwrap();
        let status = script.command("the reason").status().unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "checked:the reason");
        drop(script);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_script_is_held_while_it_runs_and_refused_when_another_account_may_write_to_it() {
        let dir =
            std::env::temp_dir().join(format!("posture-cancel-script-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CANCEL_SCRIPT_NAME);
        std::fs::write(&path, "exit 0\n").unwrap();
        let CancelScript::Trusted(script) = check(path.clone()) else {
            panic!("own script refused");
        };
        // Neither written nor replaced while posture holds it.
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        let other = dir.join("other.sh");
        std::fs::write(&other, "exit 1\n").unwrap();
        assert!(std::fs::rename(&other, &path).is_err());
        drop(script);

        // The Users group may write to it.
        let granted = Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-5-32-545:(W)"])
            .output()
            .unwrap();
        assert!(granted.status.success());
        assert!(matches!(check(path.clone()), CancelScript::Refused(..)));
        assert!(matches!(
            check(dir.join("none.sh")),
            CancelScript::Absent(_)
        ));

        // Owned by the Users group, no write granted to it: refused.
        let owned = dir.join("owned.sh");
        std::fs::write(&owned, "exit 0\n").unwrap();
        assert!(matches!(check(owned.clone()), CancelScript::Trusted(_)));
        let set_owner = Command::new("icacls")
            .arg(&owned)
            .args(["/setowner", "*S-1-5-32-545"])
            .output()
            .unwrap();
        assert!(set_owner.status.success(), "{set_owner:?}");
        assert!(matches!(check(owned), CancelScript::Refused(..)));

        // A second name for an own script.
        let named = dir.join("named.sh");
        std::fs::write(&named, "exit 0\n").unwrap();
        let second = dir.join("second.sh");
        std::fs::hard_link(&named, &second).unwrap();
        assert!(matches!(check(second.clone()), CancelScript::Refused(..)));
        std::fs::remove_file(&second).unwrap();
        assert!(matches!(check(named), CancelScript::Trusted(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
