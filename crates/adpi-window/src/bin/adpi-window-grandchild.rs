//! Test-only native helper for the job-object containment regression.
//!
//! Its first action is to spawn a long-lived grandchild before doing any
//! other work, so a runner that assigns a running child to the job lets the
//! grandchild escape. The parent writes the grandchild pid to the given file
//! and exits; the grandchild writes the same pid and sleeps.

use std::ffi::OsStr;
use std::process::{Command, Stdio};
use std::time::Duration;

const CHILD_FLAG: &str = "--child";
const GRANDCHILD_SLEEP_SECS: u64 = 30;

// The grandchild must outlive this process; reaping it here would hide the
// containment race this helper exists to reproduce.
#[allow(clippy::zombie_processes)]
fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let mode = arguments.next();
    if mode.as_deref() == Some(OsStr::new(CHILD_FLAG)) {
        let pid_file = arguments.next().expect("grandchild needs a pid file");
        std::fs::write(&pid_file, std::process::id().to_string()).expect("grandchild pid file");
        std::thread::sleep(Duration::from_secs(GRANDCHILD_SLEEP_SECS));
        return;
    }

    let pid_file = mode.expect("parent needs a pid file");
    let executable = std::env::current_exe().expect("own executable");
    // First action: create the grandchild before any filesystem or sleep work.
    let grandchild = Command::new(executable)
        .arg(CHILD_FLAG)
        .arg(&pid_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn grandchild");
    std::fs::write(&pid_file, grandchild.id().to_string()).expect("parent pid file");
    // Negative-control runs keep the parent alive long enough to assign it
    // to a job after the grandchild has already escaped.
    if std::env::var_os("ADPI_WINDOW_TEST_HOLD").is_some() {
        std::thread::sleep(Duration::from_secs(GRANDCHILD_SLEEP_SECS));
    }
}
