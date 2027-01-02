//! The program itself, started with the usage statistics or the crash reports
//! turned off: it opens no connection for what is off. None of its requests
//! leaves this computer: every one goes to a proxy that writes down the host
//! asked for and refuses.
//!
//! Each run ends in a crash: its output is closed, and a Rust program panics
//! when it prints to a closed pipe. So each run has a crash to report, and the
//! one that turns nothing off shows that both hosts are asked for otherwise.
//! Sending the report also gives the usage statistics the time to leave: a
//! run without crash reports can end before they do, so only what it must not
//! send is checked there.
//!
//! Linux only: there the saved state is files below the home given.
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const USAGE: &str = "EDAMAME_USAGE_STATISTICS";
const CRASH: &str = "EDAMAME_CRASH_REPORTS";

/// The exit code of a panic.
const PANICKED: i32 = 101;

/// A command that answers and ends.
const ONE_SHOT: &[&str] = &["get-core-info"];
/// The daemon in the foreground: as root it gets past its start, to the first
/// line it prints.
const START: &[&str] = &[
    "foreground-start",
    "--user",
    "test",
    "--domain",
    "example.com",
    "--pin",
    "123456",
];

/// A directory of its own, removed at the end.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("posture-{}-{}", name, std::process::id()));
        std::fs::create_dir(&path).expect("a new directory");
        Self(path)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A proxy that refuses every connection and keeps the names of the hosts.
fn proxy() -> (String, Arc<Mutex<BTreeSet<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a local port");
    let address = format!("http://{}", listener.local_addr().unwrap());
    let hosts = Arc::new(Mutex::new(BTreeSet::new()));
    let seen = hosts.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            // CONNECT host:port HTTP/1.1
            if let Some(host) = line.strip_prefix("CONNECT ") {
                let host = host.split([':', ' ']).next().unwrap_or_default();
                seen.lock().unwrap().insert(host.to_string());
            }
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        }
    });
    (address, hosts)
}

/// Where this build sends its crash reports: the host, never the address,
/// which holds the key.
fn crash_reports_host() -> String {
    let address = edamame_core::api::api_core::EDAMAME_APP_SENTRY
        .trim_matches('"')
        .to_string();
    let host = address.rsplit('@').next().unwrap_or_default();
    let host = host.split(['/', ':']).next().unwrap_or_default();
    assert!(
        !host.is_empty(),
        "this build has no address for its reports"
    );
    host.to_string()
}

/// The program logs to one place, whatever its home: remove the log and the
/// note of the crash that this process, and no other, left there.
fn remove_what_it_wrote(pid: u32) {
    for entry in std::fs::read_dir("/var/log/edamame")
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        let its_log = name.contains(&format!("_{pid}."));
        let its_crash = name.starts_with("posture_panic_")
            && std::fs::read_to_string(entry.path())
                .is_ok_and(|text| text.lines().any(|line| line == format!("PID: {pid}")));
        if its_log || its_crash {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Which of the two (usage statistics, crash reports) one run of the program,
/// whose output is closed, asked to send.
fn sent(home: &Path, line: &[&str], environment: &[(&str, &str)]) -> (bool, bool) {
    let (proxy, hosts) = proxy();
    let mut child = Command::new(env!("CARGO_BIN_EXE_edamame_posture"))
        .args(line)
        // None of the variables of a CI job: a debug build reports no crash
        // there, whatever is chosen.
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_STATE_HOME", home.join("state"))
        .env("HTTPS_PROXY", &proxy)
        .env("https_proxy", &proxy)
        .envs(environment.iter().copied())
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the program starts");
    drop(child.stdout.take());
    let deadline = Instant::now() + Duration::from_secs(120);
    let ended = loop {
        match child.try_wait().expect("the program can be waited for") {
            Some(status) => break status,
            None if Instant::now() > deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{line:?} {environment:?}: still running after two minutes");
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    remove_what_it_wrote(child.id());
    assert_eq!(ended.code(), Some(PANICKED), "{line:?} {environment:?}");
    let hosts = hosts.lock().unwrap();
    (
        hosts.contains("api-eu.mixpanel.com"),
        hosts.contains(&crash_reports_host()),
    )
}

/// The environment, for a command that starts no daemon.
#[test]
fn a_command_sends_neither_what_its_environment_turns_off() {
    let home = Home::new("one-shot");
    let run = |environment: &[(&str, &str)]| sent(&home.0, ONE_SHOT, environment);
    assert_eq!(run(&[]), (true, true));
    assert_eq!(run(&[(USAGE, "off")]), (false, true));
    assert!(!run(&[(CRASH, "off")]).1);
    assert_eq!(run(&[(USAGE, "Off"), (CRASH, "no")]), (false, false));
    // None of it is kept for the next run.
    assert_eq!(run(&[]), (true, true));
}

/// The two flags of a start command, and the two keys of a service: they reach
/// the daemon before its first event and its first report.
#[test]
#[ignore = "starts the daemon: as root, on a computer that runs none"]
fn a_daemon_sends_neither_what_its_start_turns_off() {
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    assert_eq!(uid, 0, "the start command needs root");
    let home = Home::new("start-flags");
    let start = |flags: &[&str]| sent(&home.0, &[START, flags].concat(), &[]);
    assert_eq!(start(&[]), (true, true));
    assert_eq!(start(&["--no-usage-statistics"]), (false, true));
    assert!(!start(&["--no-crash-reports"]).1);
    assert_eq!(
        start(&["--no-crash-reports", "--no-usage-statistics"]),
        (false, false)
    );

    // The same in the configuration of a service.
    let conf = home.0.join("edamame_posture.conf");
    let service = |keys: &str| {
        std::fs::write(&conf, keys).unwrap();
        let conf = conf.to_str().unwrap();
        sent(&home.0, &["service-run", "--conf", conf], &[])
    };
    assert_eq!(service(""), (true, true));
    assert_eq!(service("usage_statistics: \"off\"\n"), (false, true));
    assert!(!service("crash_reports: \"off\"\n").1);
    assert_eq!(
        service("usage_statistics: \"off\"\ncrash_reports: \"off\"\n"),
        (false, false)
    );
}
