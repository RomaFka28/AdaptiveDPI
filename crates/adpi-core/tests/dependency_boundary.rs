//! Guards the pure crates against resolved Windows-specific dependencies.
//!
//! The check reads Cargo's own resolved dependency graph instead of searching
//! source text, so a transitive windows, winapi or WinDivert dependency fails here.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn workspace_metadata() -> Value {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest_dir
        .ancestors()
        .nth(2)
        .expect("crate lives two levels below the workspace root");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    let output = Command::new(cargo)
        .current_dir(workspace)
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .output()
        .expect("cargo metadata should run");

    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    serde_json::from_slice(&output.stdout).expect("cargo metadata returns JSON")
}

fn resolved_dependencies(metadata: &Value, crate_name: &str) -> BTreeSet<String> {
    let packages = metadata["packages"].as_array().expect("packages array");
    let members = metadata["workspace_members"]
        .as_array()
        .expect("workspace_members array");

    let root = packages
        .iter()
        .find(|package| package["name"] == crate_name && members.contains(&package["id"]))
        .unwrap_or_else(|| panic!("{crate_name} is a workspace member"));

    let nodes: BTreeMap<&str, &Value> = metadata["resolve"]["nodes"]
        .as_array()
        .expect("resolve nodes")
        .iter()
        .map(|node| (node["id"].as_str().expect("node id"), node))
        .collect();

    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    queue.push_back(root["id"].as_str().expect("root id").to_owned());

    while let Some(id) = queue.pop_front() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let node = nodes
            .get(id.as_str())
            .unwrap_or_else(|| panic!("resolve node for {id}"));
        for dep in node["deps"].as_array().expect("node deps") {
            let dep_id = dep["pkg"].as_str().expect("dep package id");
            if !visited.contains(dep_id) {
                queue.push_back(dep_id.to_owned());
            }
        }
    }

    let mut names = BTreeSet::new();
    for id in visited {
        if id == root["id"].as_str().expect("root id") {
            continue;
        }
        let package = packages
            .iter()
            .find(|package| package["id"] == id.as_str())
            .unwrap_or_else(|| panic!("package for {id}"));
        names.insert(package["name"].as_str().expect("package name").to_owned());
    }

    names
}

fn is_windows_specific(name: &str) -> bool {
    matches!(
        name,
        "winapi" | "winreg" | "ntapi" | "schannel" | "windivert" | "windivert-sys"
    ) || name == "windows"
        || name.starts_with("windows-")
        || name.starts_with("windows_")
        || name.starts_with("winapi-")
}

#[test]
fn dependency_scan_sees_resolved_serde() {
    let dependencies = resolved_dependencies(&workspace_metadata(), "adpi-model");

    assert!(
        dependencies.contains("serde"),
        "expected serde in the resolved graph, got: {dependencies:?}"
    );
}

#[test]
fn pure_crates_resolve_no_windows_dependencies() {
    let metadata = workspace_metadata();

    for crate_name in [
        "adpi-model",
        "adpi-core",
        "adpi-packet",
        "adpi-strategies",
        "adpi-config",
        "adpi-ipc",
    ] {
        let dependencies = resolved_dependencies(&metadata, crate_name);
        let offenders: Vec<&str> = dependencies
            .iter()
            .map(String::as_str)
            .filter(|name| is_windows_specific(name))
            .collect();

        assert!(
            offenders.is_empty(),
            "{crate_name} resolves Windows-specific dependencies: {offenders:?}"
        );
    }
}

#[test]
fn pure_model_does_not_depend_on_core() {
    let dependencies = resolved_dependencies(&workspace_metadata(), "adpi-model");

    assert!(!dependencies.contains("adpi-core"));
}
