//! Direct-only guard.
//!
//! Fails if a relay, TURN or third-party P2P stack enters the dependency graph.
//! VecSpear's Direct-only promise must be enforced by the build, not only by
//! documentation. This is a name-based tripwire, not a proof that hand-written
//! forwarding code can never exist; identity and data-path tests cover that.

use std::path::{Path, PathBuf};

/// Packages that would introduce a relay data path or an unvetted P2P stack.
const FORBIDDEN: &[&str] = &[
    "iroh",
    "iroh-relay",
    "iroh-net",
    "iroh-gossip",
    "noq",
    "noq-proto",
    "turn",
    "turn-server",
    "coturn",
    "webrtc",
    "webrtc-ice",
    "str0m",
    "libp2p-relay",
    "libp2p-dcutr",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn member_manifests(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for sub in ["crates", "examples"] {
        let dir = root.join(sub);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let manifest = entry.path().join("Cargo.toml");
            if manifest.is_file() {
                out.push(manifest);
            }
        }
    }
    out
}

#[test]
fn dependency_graph_has_no_relay_or_foreign_p2p_stack() {
    let lock = std::fs::read_to_string(workspace_root().join("Cargo.lock"))
        .expect("workspace Cargo.lock must exist");
    let packages: Vec<&str> = lock
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("name = \"")
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .collect();

    for forbidden in FORBIDDEN {
        assert!(
            !packages.contains(forbidden),
            "forbidden relay/P2P package {forbidden:?} is in Cargo.lock"
        );
    }
    assert!(packages.contains(&"quinn"), "expected quinn transport");
}

#[test]
fn workspace_manifest_contains_no_relay_crate() {
    let manifest = std::fs::read_to_string(workspace_root().join("Cargo.toml"))
        .expect("workspace manifest must exist");
    for line in manifest.lines() {
        let lower = line.to_ascii_lowercase();
        assert!(
            !lower.contains("relay") && !lower.contains("iroh") && !lower.contains("turn"),
            "workspace manifest references a relay stack: {line}"
        );
    }
}

#[test]
fn member_manifests_have_no_relay_dependencies() {
    let manifests = member_manifests(&workspace_root());
    assert!(!manifests.is_empty(), "expected workspace member manifests");
    for path in manifests {
        let text = std::fs::read_to_string(&path).expect("read member manifest");
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let name = line.split([' ', '=', '.']).next().unwrap_or_default();
            assert!(
                !FORBIDDEN.contains(&name),
                "{} declares forbidden dependency {name}",
                path.display()
            );
        }
    }
}
