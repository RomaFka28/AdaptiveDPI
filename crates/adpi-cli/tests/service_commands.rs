//! Local service-command routing and output contracts.

use std::cell::RefCell;
use std::path::PathBuf;

use adpi_cli::{
    parse, run_service_command, CliCommand, ExitCode, InstallOptions, InstallReport, RunResult,
    ScmState, ServiceCommandRunner, ServiceControlError, UninstallReport,
};

#[derive(Default)]
struct FakeRunner {
    calls: RefCell<Vec<&'static str>>,
    options: RefCell<Vec<InstallOptions>>,
    install: RefCell<Option<Result<InstallReport, ServiceControlError>>>,
    start: RefCell<Option<Result<ScmState, ServiceControlError>>>,
    stop: RefCell<Option<Result<ScmState, ServiceControlError>>>,
    uninstall: RefCell<Option<Result<UninstallReport, ServiceControlError>>>,
}

impl ServiceCommandRunner for FakeRunner {
    fn install(&self, options: InstallOptions) -> Result<InstallReport, ServiceControlError> {
        self.calls.borrow_mut().push("install");
        self.options.borrow_mut().push(options);
        self.install
            .borrow_mut()
            .take()
            .expect("install response is scripted")
    }

    fn start(&self) -> Result<ScmState, ServiceControlError> {
        self.calls.borrow_mut().push("start");
        self.start
            .borrow_mut()
            .take()
            .expect("start response is scripted")
    }

    fn stop(&self) -> Result<ScmState, ServiceControlError> {
        self.calls.borrow_mut().push("stop");
        self.stop
            .borrow_mut()
            .take()
            .expect("stop response is scripted")
    }

    fn uninstall(&self, options: InstallOptions) -> Result<UninstallReport, ServiceControlError> {
        self.calls.borrow_mut().push("uninstall");
        self.options.borrow_mut().push(options);
        self.uninstall
            .borrow_mut()
            .take()
            .expect("uninstall response is scripted")
    }
}

fn install_report() -> InstallReport {
    InstallReport {
        install_root: PathBuf::from("C:/Program Files/AdaptiveDPI"),
        data_root: PathBuf::from("C:/ProgramData/AdaptiveDPI"),
        service_state: ScmState::Stopped,
    }
}

fn uninstall_report() -> UninstallReport {
    UninstallReport {
        install_root: PathBuf::from("C:/Program Files/AdaptiveDPI"),
        data_root: PathBuf::from("C:/ProgramData/AdaptiveDPI"),
        preserved_files: Vec::new(),
    }
}

fn assert_ok(result: RunResult, expected_stdout: &str) {
    assert_eq!(result.code, ExitCode::Ok, "{result:?}");
    assert_eq!(result.stdout, expected_stdout);
    assert!(result.stderr.is_empty(), "{}", result.stderr);
}

#[test]
fn install_uses_package_paths_and_renders_the_report() {
    let text_runner = FakeRunner::default();
    text_runner
        .install
        .borrow_mut()
        .replace(Ok(install_report()));
    let text = run_service_command(&parse(["adpi", "install"]).unwrap(), &text_runner);
    assert_ok(
        text,
        "service installed\ninstall_root: C:/Program Files/AdaptiveDPI\ndata_root: C:/ProgramData/AdaptiveDPI\nstate: stopped\n",
    );
    assert_eq!(*text_runner.calls.borrow(), ["install"]);

    let options = text_runner.options.borrow()[0].clone();
    assert_eq!(
        options.source_dir,
        std::env::current_exe()
            .expect("test executable path")
            .parent()
            .expect("test executable has a parent")
            .to_path_buf()
    );
    assert_eq!(
        options.program_files_dir,
        PathBuf::from(std::env::var_os("ProgramFiles").expect("ProgramFiles is set on Windows"))
    );
    assert_eq!(
        options.program_data_dir,
        PathBuf::from(std::env::var_os("ProgramData").expect("ProgramData is set on Windows"))
    );

    let json_runner = FakeRunner::default();
    json_runner
        .install
        .borrow_mut()
        .replace(Ok(install_report()));
    let json = run_service_command(&parse(["adpi", "install", "--json"]).unwrap(), &json_runner);
    assert_ok(
        json,
        &serde_json::json!({
            "status": "installed",
            "install_root": "C:/Program Files/AdaptiveDPI",
            "data_root": "C:/ProgramData/AdaptiveDPI",
            "state": "stopped",
        })
        .to_string(),
    );
    assert_eq!(*json_runner.calls.borrow(), ["install"]);
}

#[test]
fn start_routes_locally_and_renders_the_running_state() {
    let text_runner = FakeRunner::default();
    text_runner
        .start
        .borrow_mut()
        .replace(Ok(ScmState::Running));
    let text = run_service_command(&parse(["adpi", "start"]).unwrap(), &text_runner);
    assert_ok(text, "service state: running\n");
    assert_eq!(*text_runner.calls.borrow(), ["start"]);
    assert!(text_runner.options.borrow().is_empty());

    let json_runner = FakeRunner::default();
    json_runner
        .start
        .borrow_mut()
        .replace(Ok(ScmState::Running));
    let json = run_service_command(&parse(["adpi", "start", "--json"]).unwrap(), &json_runner);
    assert_ok(
        json,
        &serde_json::json!({"status": "ok", "state": "running"}).to_string(),
    );
    assert_eq!(*json_runner.calls.borrow(), ["start"]);
}

#[test]
fn stop_routes_locally_and_renders_the_stopped_state() {
    let text_runner = FakeRunner::default();
    text_runner.stop.borrow_mut().replace(Ok(ScmState::Stopped));
    let text = run_service_command(&parse(["adpi", "stop"]).unwrap(), &text_runner);
    assert_ok(text, "service state: stopped\n");
    assert_eq!(*text_runner.calls.borrow(), ["stop"]);
    assert!(text_runner.options.borrow().is_empty());

    let json_runner = FakeRunner::default();
    json_runner.stop.borrow_mut().replace(Ok(ScmState::Stopped));
    let json = run_service_command(&parse(["adpi", "stop", "--json"]).unwrap(), &json_runner);
    assert_ok(
        json,
        &serde_json::json!({"status": "ok", "state": "stopped"}).to_string(),
    );
    assert_eq!(*json_runner.calls.borrow(), ["stop"]);
}

#[test]
fn uninstall_uses_package_paths_and_renders_the_report() {
    let text_runner = FakeRunner::default();
    text_runner
        .uninstall
        .borrow_mut()
        .replace(Ok(uninstall_report()));
    let text = run_service_command(&parse(["adpi", "uninstall"]).unwrap(), &text_runner);
    assert_ok(
        text,
        "service uninstalled\ninstall_root: C:/Program Files/AdaptiveDPI\ndata_root: C:/ProgramData/AdaptiveDPI\n",
    );
    assert_eq!(*text_runner.calls.borrow(), ["uninstall"]);
    let options = text_runner.options.borrow()[0].clone();
    assert_eq!(
        options.source_dir,
        std::env::current_exe()
            .expect("test executable path")
            .parent()
            .expect("test executable has a parent")
            .to_path_buf()
    );

    let json_runner = FakeRunner::default();
    json_runner
        .uninstall
        .borrow_mut()
        .replace(Ok(uninstall_report()));
    let json = run_service_command(
        &parse(["adpi", "uninstall", "--json"]).unwrap(),
        &json_runner,
    );
    assert_ok(
        json,
        &serde_json::json!({
            "status": "uninstalled",
            "install_root": "C:/Program Files/AdaptiveDPI",
            "data_root": "C:/ProgramData/AdaptiveDPI",
        })
        .to_string(),
    );
    assert_eq!(*json_runner.calls.borrow(), ["uninstall"]);
}

#[test]
fn uninstall_renders_preserved_foreign_files() {
    let report = || UninstallReport {
        install_root: PathBuf::from("C:/Program Files/AdaptiveDPI"),
        data_root: PathBuf::from("C:/ProgramData/AdaptiveDPI"),
        preserved_files: vec!["Foreign.dll".to_owned()],
    };

    let text_runner = FakeRunner::default();
    text_runner.uninstall.borrow_mut().replace(Ok(report()));
    let text = run_service_command(&parse(["adpi", "uninstall"]).unwrap(), &text_runner);
    assert_ok(
        text,
        "service uninstalled\ninstall_root: C:/Program Files/AdaptiveDPI\ndata_root: C:/ProgramData/AdaptiveDPI\npreserved (foreign or modified): Foreign.dll\n",
    );

    let json_runner = FakeRunner::default();
    json_runner.uninstall.borrow_mut().replace(Ok(report()));
    let json = run_service_command(
        &parse(["adpi", "uninstall", "--json"]).unwrap(),
        &json_runner,
    );
    assert_ok(
        json,
        &serde_json::json!({
            "status": "uninstalled",
            "install_root": "C:/Program Files/AdaptiveDPI",
            "data_root": "C:/ProgramData/AdaptiveDPI",
            "preserved_files": ["Foreign.dll"],
        })
        .to_string(),
    );
}

fn runner_with_error(command: &CliCommand, error: ServiceControlError) -> FakeRunner {
    let runner = FakeRunner::default();
    match command {
        CliCommand::Install => {
            runner.install.borrow_mut().replace(Err(error));
        }
        CliCommand::Start => {
            runner.start.borrow_mut().replace(Err(error));
        }
        CliCommand::Stop => {
            runner.stop.borrow_mut().replace(Err(error));
        }
        CliCommand::Uninstall => {
            runner.uninstall.borrow_mut().replace(Err(error));
        }
        other => panic!("not a service command: {other:?}"),
    }
    runner
}

#[test]
fn json_errors_preserve_service_control_codes() {
    let cases = [
        (
            "install",
            ServiceControlError::AdminRequired,
            "admin_required",
        ),
        (
            "install",
            ServiceControlError::AlreadyInstalled,
            "already_installed",
        ),
        (
            "start",
            ServiceControlError::StartTimeout(ScmState::StartPending),
            "start_timeout",
        ),
        (
            "stop",
            ServiceControlError::StopTimeout(ScmState::StopPending),
            "stop_timeout",
        ),
        ("start", ServiceControlError::NotFound, "not_installed"),
        (
            "install",
            ServiceControlError::InvalidConfig("bad bundle".to_owned()),
            "invalid_config",
        ),
        (
            "start",
            ServiceControlError::InvalidState {
                expected: ScmState::Stopped,
                actual: ScmState::ContinuePending,
            },
            "invalid_state",
        ),
        (
            "install",
            ServiceControlError::Io("source is missing".to_owned()),
            "io",
        ),
        (
            "stop",
            ServiceControlError::Scm("SCM is unavailable".to_owned()),
            "scm",
        ),
        (
            "uninstall",
            ServiceControlError::InstallRecord("install.json is missing".to_owned()),
            "install_record",
        ),
    ];

    for (command, error, expected_code) in cases {
        let cli = parse(["adpi", command, "--json"]).unwrap();
        let runner = runner_with_error(&cli.command, error.clone());
        let result = run_service_command(&cli, &runner);
        assert_eq!(result.code, ExitCode::Runtime, "{command}: {result:?}");
        assert!(result.stdout.is_empty(), "{command}: {}", result.stdout);
        let value: serde_json::Value =
            serde_json::from_str(result.stderr.trim_end()).expect("stderr is one JSON error");
        assert_eq!(value["status"], "error", "{command}: {value}");
        assert_eq!(value["code"], expected_code, "{command}: {value}");
        assert_eq!(value["message"], error.to_string(), "{command}: {value}");
    }
}

#[test]
fn text_errors_stay_on_stderr_without_a_json_document() {
    let cli = parse(["adpi", "install"]).unwrap();
    let error = ServiceControlError::Io("adpi-service.exe is missing".to_owned());
    let runner = runner_with_error(&cli.command, error.clone());
    let result = run_service_command(&cli, &runner);
    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert_eq!(result.stderr, error.to_string());
    assert!(!result.stderr.starts_with('{'), "{}", result.stderr);
}

#[test]
fn start_from_paused_explains_how_to_resume() {
    let error = ServiceControlError::InvalidState {
        expected: ScmState::Stopped,
        actual: ScmState::Paused,
    };
    let cli = parse(["adpi", "start", "--json"]).unwrap();
    let runner = runner_with_error(&cli.command, error);
    let result = run_service_command(&cli, &runner);
    assert_eq!(result.code, ExitCode::Runtime);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    let value: serde_json::Value =
        serde_json::from_str(result.stderr.trim_end()).expect("stderr is one JSON error");
    assert_eq!(value["code"], "invalid_state");
    assert!(
        value["message"]
            .as_str()
            .expect("error message is text")
            .contains("adpi resume"),
        "{value}"
    );

    let cli = parse(["adpi", "start"]).unwrap();
    let runner = runner_with_error(
        &cli.command,
        ServiceControlError::InvalidState {
            expected: ScmState::Stopped,
            actual: ScmState::Paused,
        },
    );
    let result = run_service_command(&cli, &runner);
    assert!(result.stderr.contains("adpi resume"), "{}", result.stderr);
}

#[test]
fn a_non_service_command_does_not_call_the_runner() {
    let runner = FakeRunner::default();
    let result = run_service_command(&parse(["adpi", "status"]).unwrap(), &runner);
    assert_eq!(result.code, ExitCode::Usage);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
    assert!(
        result.stderr.contains("service command"),
        "{}",
        result.stderr
    );
    assert!(runner.calls.borrow().is_empty());
}

#[cfg(windows)]
mod windivert_verifier_location {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use adpi_cli::resolve_windivert_verifier_script_for_test;
    use adpi_win::installer_windows::{set_dacl_sddl, set_dacl_sddl_no_follow, INSTALL_ROOT_SDDL};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// Test-only DACL that grants delete/write back to the object owner only.
    /// PROTECTED stops inheritance from re-opening the tree, and OW gives the
    /// non-elevated test process (the owner of these temp objects) full access
    /// without granting every local user write access to a leaked tree.
    const CLEANUP_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            // The clock nonce keeps the name unique even when Windows recycles
            // a pid and a protected directory leaked from an earlier run.
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "adpi-verifier-location-{tag}-{}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
                nonce
            ));
            std::fs::create_dir_all(&path).expect("temp root");
            Self(path)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            // A protected DACL denies DELETE to a non-elevated test process,
            // so plain remove_dir_all silently leaks the directory. Restore a
            // writable DACL on every synthetic node before removing it.
            relax_dacl(&self.0);
            if let Err(error) = std::fs::remove_dir_all(&self.0) {
                eprintln!("test cleanup failed for {}: {error}", self.0.display());
            }
        }
    }

    fn relax_dacl(path: &Path) {
        if let Err(error) = set_dacl_sddl(path, CLEANUP_SDDL) {
            eprintln!(
                "test cleanup: relax DACL failed for {}: {error}",
                path.display()
            );
        }
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            // Junctions are test fixtures: relax the link itself through a
            // no-follow handle so the target keeps its own DACL.
            let Ok(metadata) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                if let Err(error) = set_dacl_sddl_no_follow(&child, CLEANUP_SDDL) {
                    eprintln!(
                        "test cleanup: relax junction DACL failed for {}: {error}",
                        child.display()
                    );
                }
                continue;
            }
            if metadata.is_dir() {
                relax_dacl(&child);
            } else if let Err(error) = set_dacl_sddl(&child, CLEANUP_SDDL) {
                eprintln!(
                    "test cleanup: relax DACL failed for {}: {error}",
                    child.display()
                );
            }
        }
    }

    fn protected_root(root: &Path) -> PathBuf {
        let directory = root.join("protected");
        std::fs::create_dir_all(&directory).expect("protected root");
        directory
    }

    fn script_in(directory: &Path) -> PathBuf {
        std::fs::create_dir_all(directory).expect("script directory");
        let script = directory.join("verify-windivert-package.ps1");
        std::fs::write(&script, b"# synthetic verifier").expect("synthetic verifier");
        set_dacl_sddl(&script, INSTALL_ROOT_SDDL).expect("script DACL");
        script
    }

    fn protect_root(directory: &Path) {
        set_dacl_sddl(directory, INSTALL_ROOT_SDDL).expect("protected root DACL");
    }

    #[test]
    fn a_unc_verifier_path_is_rejected_before_access() {
        let root = TempRoot::new("unc");
        let protected = protected_root(&root.0);
        protect_root(&protected);
        let error = resolve_windivert_verifier_script_for_test(
            Some(Path::new(r"\\server\share\verify-windivert-package.ps1")),
            &protected,
        )
        .expect_err("a UNC verifier path must be rejected");
        assert!(error.to_string().contains("UNC"), "{error}");
    }

    #[test]
    fn a_scripts_junction_is_rejected_before_candidate_is_file() {
        let root = TempRoot::new("scripts-junction");
        let protected = protected_root(&root.0);
        let target = root.0.join("target");
        std::fs::create_dir_all(&target).expect("junction target");
        std::fs::create_dir(target.join("verify-windivert-package.ps1"))
            .expect("directory with the candidate name");
        std::fs::write(target.join("sentinel.txt"), b"not accessed").expect("sentinel");
        let scripts = protected.join("scripts");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&scripts)
            .arg(&target)
            .status()
            .expect("junction command");
        if !status.success() {
            eprintln!("SKIP: junction creation is unavailable");
            return;
        }

        let error = resolve_windivert_verifier_script_for_test(None, &protected)
            .expect_err("the scripts junction must be rejected before is_file");

        assert!(error.to_string().contains("reparse"), "{error}");
        // The resolver rejects the reparse point without following it, so
        // the target content is untouched.
        assert_eq!(
            std::fs::read(target.join("sentinel.txt")).expect("sentinel survives"),
            b"not accessed"
        );
    }

    #[test]
    fn a_junction_inside_a_protected_parent_is_removed_on_drop() {
        // The junction target lives outside the temp root: drop must remove
        // the link itself without following it into the target.
        let outer = TempRoot::new("protected-junction-outer");
        let target = outer.0.join("target");
        std::fs::create_dir_all(&target).expect("junction target");
        std::fs::write(target.join("sentinel.txt"), b"not accessed").expect("sentinel");

        let root_path = {
            let root = TempRoot::new("protected-junction");
            let protected = protected_root(&root.0);
            let scripts = protected.join("scripts");
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&scripts)
                .arg(&target)
                .status()
                .expect("junction command");
            if !status.success() {
                eprintln!("SKIP: junction creation is unavailable");
                return;
            }
            protect_root(&protected);
            // Simulate the DACL a junction inherits when it is created inside
            // an already protected install root. The DACL lands on the link
            // itself so the outside target keeps its own DACL.
            set_dacl_sddl_no_follow(&scripts, INSTALL_ROOT_SDDL).expect("junction DACL");
            root.0.clone()
        };
        assert!(
            !root_path.exists(),
            "a protected temp root with a junction must be gone after drop"
        );
        assert_eq!(
            std::fs::read(target.join("sentinel.txt")).expect("sentinel survives"),
            b"not accessed"
        );
    }

    #[test]
    fn a_relative_verifier_path_is_rejected() {
        let root = TempRoot::new("relative");
        let protected = protected_root(&root.0);
        let error = resolve_windivert_verifier_script_for_test(
            Some(Path::new("scripts/verify-windivert-package.ps1")),
            &protected,
        )
        .expect_err("a relative path must be rejected");
        assert!(error.to_string().contains("absolute"), "{error}");
    }

    #[test]
    fn a_script_under_the_working_directory_is_rejected() {
        let root = TempRoot::new("cwd");
        let protected = protected_root(&root.0);
        let cwd = root.0.join("writable-cwd");
        let script = script_in(&cwd);
        let error = resolve_windivert_verifier_script_for_test(Some(&script), &protected)
            .expect_err("a script outside the protected root must be rejected");
        assert!(
            error.to_string().contains("outside the protected root")
                || error.to_string().contains("protected"),
            "{error}"
        );
    }

    #[test]
    fn a_package_parent_script_is_not_a_fallback() {
        let root = TempRoot::new("package-parent");
        let protected = protected_root(&root.0);
        let package = root.0.join("package");
        script_in(&package);
        let error = resolve_windivert_verifier_script_for_test(None, &protected)
            .expect_err("the package parent must never supply the verifier");
        assert!(error.to_string().contains("not found"), "{error}");
    }

    #[test]
    fn a_script_outside_the_protected_root_is_rejected() {
        let root = TempRoot::new("outside");
        let protected = protected_root(&root.0);
        let outside = root.0.join("outside");
        let script = script_in(&outside);
        let error = resolve_windivert_verifier_script_for_test(Some(&script), &protected)
            .expect_err("a script outside the protected root must be rejected");
        assert!(error.to_string().contains("protected root"), "{error}");
    }

    #[test]
    fn an_unprotected_script_is_rejected() {
        let root = TempRoot::new("unprotected");
        let protected = protected_root(&root.0);
        let script = protected.join("verify-windivert-package.ps1");
        std::fs::write(&script, b"# unprotected verifier").expect("synthetic verifier");
        set_dacl_sddl(&script, "D:(A;;FA;;;BU)").expect("unprotected script DACL");
        protect_root(&protected);
        let error = resolve_windivert_verifier_script_for_test(Some(&script), &protected)
            .expect_err("a script without a protected DACL must be rejected");
        assert!(
            error.to_string().contains("ACL") || error.to_string().contains("protected"),
            "{error}"
        );
    }

    #[test]
    fn a_protected_absolute_script_is_accepted() {
        let root = TempRoot::new("accepted");
        let protected = protected_root(&root.0);
        let script = script_in(&protected);
        protect_root(&protected);
        let resolved = resolve_windivert_verifier_script_for_test(Some(&script), &protected)
            .expect("a protected absolute script is accepted");
        assert_eq!(resolved, std::fs::canonicalize(&script).expect("canonical"));
    }
}

#[cfg(windows)]
mod windivert_package_path {
    use std::path::Path;

    use adpi_cli::resolve_windivert_package_path;

    #[test]
    fn unc_device_and_verbatim_package_paths_are_rejected_before_access() {
        for configured in [
            Path::new(r"\\server\share\WinDivert.zip"),
            Path::new(r"\\.\PhysicalDrive0"),
            Path::new(r"\\?\UNC\server\share\WinDivert.zip"),
        ] {
            let error = resolve_windivert_package_path(configured)
                .expect_err("non-local namespace paths must be rejected");
            let text = error.to_string();
            assert!(
                text.contains("UNC")
                    || text.contains("device")
                    || text.contains("verbatim")
                    || text.contains("local"),
                "{configured:?}: {text}"
            );
        }
    }

    #[test]
    fn a_missing_parent_then_junction_path_is_rejected_before_access() {
        let base = std::env::temp_dir().join(format!(
            "adpi-package-dotdot-junction-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let target = base.join("target");
        std::fs::create_dir_all(&target).expect("junction target");
        std::fs::write(target.join("sentinel.txt"), b"not accessed").expect("sentinel");
        let link = base.join("junction");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .expect("junction command");
        if !status.success() {
            eprintln!("SKIP: junction creation is unavailable");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }

        let disguised = base
            .join("missing")
            .join("..")
            .join("junction")
            .join("WinDivert.zip");
        let error = resolve_windivert_package_path(&disguised)
            .expect_err("a lexical parent component must not hide a junction");

        assert!(
            error.to_string().contains("relative path component"),
            "{error}"
        );
        assert_eq!(
            std::fs::read(target.join("sentinel.txt")).expect("sentinel survives"),
            b"not accessed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_junction_ancestor_package_path_is_rejected_before_resolution() {
        let base = std::env::temp_dir().join(format!(
            "adpi-package-junction-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let target = base.join("target");
        std::fs::create_dir_all(&target).expect("junction target");
        let link = base.join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .expect("junction command");
        if !status.success() {
            eprintln!("SKIP: junction creation is unavailable");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }

        let error = resolve_windivert_package_path(&link.join("WinDivert.zip"))
            .expect_err("a reparse ancestor must be rejected");

        assert!(error.to_string().contains("reparse"), "{error}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_relative_package_path_is_rejected() {
        let error = resolve_windivert_package_path(Path::new("WinDivert-2.2.2-A.zip"))
            .expect_err("a relative package path must be rejected");
        assert!(error.to_string().contains("absolute"), "{error}");
        let absolute = Path::new(r"C:\packages\WinDivert-2.2.2-A.zip");
        assert_eq!(
            resolve_windivert_package_path(absolute).expect("absolute package"),
            absolute
        );
    }
}
