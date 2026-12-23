//! Repository licensing checks.
//!
//! These run on every platform and fail when a license file, the workspace
//! declaration or a member's inheritance is missing.

use std::path::{Path, PathBuf};

const EXPECTED: &str = "MIT OR Apache-2.0";

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(relative: &str) -> String {
    let path = repository_root().join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[test]
fn project_declares_the_dual_license() {
    let mit = read("LICENSE-MIT");
    assert!(mit.contains("MIT License"));
    assert!(mit.contains("Permission is hereby granted"));

    let apache = read("LICENSE-APACHE");
    assert!(apache.contains("Apache License"));
    assert!(apache.contains("Version 2.0"));

    let notice = read("NOTICE");
    assert!(notice.contains(EXPECTED));
    assert!(notice.contains("Third-party"));

    let workspace = read("Cargo.toml");
    assert!(
        workspace.contains(&format!("license = \"{EXPECTED}\"")),
        "workspace license declaration is missing"
    );
    assert!(
        !workspace.contains("license = \"MIT\"") && !workspace.contains("license = \"Apache-2.0\""),
        "workspace must declare the dual expression, not one license"
    );

    let readme = read("README.md");
    assert!(
        readme.contains(EXPECTED),
        "README does not state the license"
    );

    // Third-party notices must remain a separate record.
    let inventory = read("docs/release/dependency-licenses.md");
    assert!(!inventory.trim().is_empty());
}

#[test]
fn every_workspace_member_inherits_the_license() {
    let root = repository_root();
    let mut manifests = Vec::new();
    for group in ["crates", "examples"] {
        let directory = root.join(group);
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let manifest = entry.expect("entry").path().join("Cargo.toml");
            if manifest.exists() {
                manifests.push(manifest);
            }
        }
    }
    assert!(manifests.len() >= 10, "{}", manifests.len());
    for manifest in manifests {
        let text = std::fs::read_to_string(&manifest).expect("manifest");
        assert!(
            text.contains("license.workspace = true"),
            "{} does not inherit the workspace license",
            manifest.display()
        );
        for line in text.lines() {
            let line = line.trim();
            assert!(
                !line.starts_with("license ="),
                "{} overrides the workspace license: {line}",
                manifest.display()
            );
        }
    }
}
