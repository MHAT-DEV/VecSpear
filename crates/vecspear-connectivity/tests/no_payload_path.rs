//! Structural proof that the connectivity layer cannot carry application
//! payloads: it has no dependency on the protocol, transport or runtime
//! crates, and its sources reference no frame or QUIC types.

use std::path::Path;

fn rust_sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn connectivity_has_no_protocol_transport_or_runtime_dependency() {
    let manifest = include_str!("../Cargo.toml");
    for forbidden in [
        "vecspear-protocol",
        "vecspear-transport",
        "vecspear-runtime",
        "quinn",
    ] {
        assert!(
            !manifest.contains(forbidden),
            "connectivity must not depend on {forbidden}"
        );
    }
}

#[test]
fn connectivity_sources_reference_no_frames_or_quic_types() {
    let mut sources = Vec::new();
    rust_sources(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src").as_path(),
        &mut sources,
    );
    assert!(!sources.is_empty());
    for path in sources {
        let text = std::fs::read_to_string(&path).expect("read source");
        for forbidden in ["vecspear_protocol", "quinn::", "Frame::", "PeerSession"] {
            assert!(
                !text.contains(forbidden),
                "{} references {forbidden}",
                path.display()
            );
        }
    }
}
