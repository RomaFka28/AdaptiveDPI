//! AdaptiveDPI setup installer.
//!
//! This task scope: argument dispatch, --help and --extract-only
//! against the embedded payload. Full installation orchestration
//! arrives in a later task.

mod payload;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use payload::{embedded_payload, extract_and_verify};

const NOT_YET_MESSAGE: &str = "Установка доступна в следующей сборке";
const HELP_TEXT: &str = "AdaptiveDPI setup\n\nИспользование:\n  adpi-setup --help\n  adpi-setup --extract-only <каталог> [--no-pause]\n\n--extract-only извлекает встроенный payload, проверяет контрольные суммы по SHA256SUMS.txt и копирует файлы в указанный каталог. Без каталога печатается список файлов payload.\n--no-pause отключает паузу (в extract-only паузы нет никогда).\n";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();

    if args.iter().any(|arg| arg == "--help") {
        print!("{HELP_TEXT}");
        return ExitCode::SUCCESS;
    }

    // Accepted for compatibility; no mode pauses in this task, and
    // extract-only never pauses.
    let _no_pause = args.iter().any(|arg| arg == "--no-pause");

    if let Some(position) = args.iter().position(|arg| arg == "--extract-only") {
        let target = args
            .get(position + 1)
            .filter(|arg| !arg.starts_with("--"))
            .map(PathBuf::from);
        return run_extract_only(target.as_deref());
    }

    println!("{NOT_YET_MESSAGE}");
    ExitCode::SUCCESS
}

fn run_extract_only(target: Option<&Path>) -> ExitCode {
    let payload = match extract_and_verify(embedded_payload()) {
        Ok(payload) => payload,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(1);
        }
    };
    match target {
        Some(dir) => match copy_tree(payload.dir(), dir) {
            Ok(()) => {
                println!("Payload извлечён и проверен успешно.");
                println!("Файлы скопированы в: {}", dir.display());
                print_file_list(payload.dir());
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!(
                    "Не удалось скопировать payload в {}: {error}",
                    dir.display()
                );
                print_file_list(payload.dir());
                ExitCode::from(1)
            }
        },
        None => {
            println!("Payload извлечён и проверен успешно.");
            print_file_list(payload.dir());
            ExitCode::SUCCESS
        }
    }
}

fn copy_tree(source: &Path, target: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let destination = target.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &destination)?;
        } else {
            std::fs::copy(entry.path(), destination)?;
        }
    }
    Ok(())
}

fn print_file_list(root: &Path) {
    fn walk(root: &Path, current: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(current) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if let Ok(relative) = path.strip_prefix(root) {
                out.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort();
    println!("Файлы payload:");
    for file in files {
        println!("  {file}");
    }
}
