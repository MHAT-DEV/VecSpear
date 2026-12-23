//! Portable checks for the Linux network-simulation plan.
//!
//! These tests run on every platform. They validate the scenario manifest
//! shared with `scripts/net-sim/run.sh`; they do not create network
//! namespaces and cannot prove that a simulated NAT behaves like real
//! equipment.

use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug)]
struct Scenario {
    name: String,
    family: String,
    nat: String,
    loss_percent: u32,
    delay_ms: u32,
    jitter_ms: u32,
    reorder_percent: u32,
    action: String,
    description: String,
}

fn repository_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn scenarios() -> Vec<Scenario> {
    let path = repository_path("scripts/net-sim/scenarios.tsv");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let mut lines = text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'));
    let header = lines.next().expect("manifest header");
    assert_eq!(
        header,
        "name\tfamily\tnat\tloss_percent\tdelay_ms\tjitter_ms\treorder_percent\taction\tdescription"
    );
    let mut parsed = Vec::new();
    for (index, line) in lines.enumerate() {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 9, "line {}: {line}", index + 2);
        parsed.push(Scenario {
            name: fields[0].to_string(),
            family: fields[1].to_string(),
            nat: fields[2].to_string(),
            loss_percent: fields[3].parse().expect("loss percent"),
            delay_ms: fields[4].parse().expect("delay ms"),
            jitter_ms: fields[5].parse().expect("jitter ms"),
            reorder_percent: fields[6].parse().expect("reorder percent"),
            action: fields[7].to_string(),
            description: fields[8].to_string(),
        });
    }
    parsed
}

#[test]
fn manifest_is_unique_and_bounded() {
    let scenarios = scenarios();
    assert!(scenarios.len() >= 9, "{}", scenarios.len());
    let mut names = BTreeSet::new();
    for scenario in &scenarios {
        assert!(names.insert(scenario.name.clone()), "{}", scenario.name);
        assert!(
            scenario
                .name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit()),
            "{}",
            scenario.name
        );
        assert!(
            matches!(scenario.family.as_str(), "ipv4" | "ipv6"),
            "{}",
            scenario.family
        );
        assert!(
            matches!(
                scenario.nat.as_str(),
                "none" | "restricted" | "symmetric" | "cgnat" | "filter" | "block"
            ),
            "{}",
            scenario.nat
        );
        assert!(
            matches!(
                scenario.action.as_str(),
                "none"
                    | "renumber_client"
                    | "renumber_server"
                    | "renumber_both"
                    | "renumber_client_repeated"
                    | "filter_temporary"
                    | "filter_temporary_long"
                    | "filter_temporary_repeated"
            ),
            "{}",
            scenario.action
        );
        assert!(scenario.loss_percent <= 100);
        assert!(scenario.delay_ms <= 1000);
        assert!(scenario.jitter_ms <= 1000);
        assert!(scenario.reorder_percent <= 100);
        if scenario.reorder_percent > 0 {
            assert!(scenario.delay_ms > 0, "reordering needs delay");
        }
        assert!(!scenario.description.is_empty());
    }
}

#[test]
fn manifest_covers_the_required_matrix() {
    let scenarios = scenarios();
    let names: BTreeSet<&str> = scenarios.iter().map(|s| s.name.as_str()).collect();
    for required in [
        "public_ipv4",
        "public_ipv6",
        "lan",
        "restricted_nat",
        "symmetric_nat",
        "cgnat_nested",
        "udp_filter",
        "udp_block",
        "lossy_path",
        "reordered_path",
        "address_change",
        "address_change_both",
        "temporary_filter",
        "recovery_renumber_both",
        "recovery_temporary_filter",
    ] {
        assert!(names.contains(required), "missing {required}");
    }
    assert!(scenarios.iter().any(|s| s.family == "ipv4"));
    assert!(scenarios.iter().any(|s| s.family == "ipv6"));
    assert!(scenarios.iter().any(|s| s.loss_percent > 0));
    assert!(scenarios.iter().any(|s| s.delay_ms > 0));
    assert!(scenarios.iter().any(|s| s.reorder_percent > 0));
    assert!(scenarios.iter().any(|s| s.action == "renumber_client"));
    assert!(scenarios.iter().any(|s| s.action == "renumber_both"));
    assert!(scenarios
        .iter()
        .any(|s| s.action == "renumber_client_repeated"));
    assert!(scenarios.iter().any(|s| s.action == "filter_temporary"));
    assert!(scenarios
        .iter()
        .any(|s| s.action == "filter_temporary_long"));
    for nat in [
        "none",
        "restricted",
        "symmetric",
        "cgnat",
        "filter",
        "block",
    ] {
        assert!(scenarios.iter().any(|s| s.nat == nat), "missing nat {nat}");
    }
}

#[test]
fn documentation_does_not_claim_carrier_equivalence() {
    for scenario in scenarios() {
        if scenario.description.contains("CGNAT") {
            assert!(
                scenario.description.contains("NOT"),
                "{} must not claim carrier CGNAT equivalence",
                scenario.name
            );
        }
    }
    let readme = std::fs::read_to_string(repository_path("scripts/net-sim/README.md"))
        .expect("simulation README");
    assert!(readme.contains("Executed on Linux through WSL2"));
    assert!(readme.contains("scenarios.tsv"));
    let runner = std::fs::read_to_string(repository_path("scripts/net-sim/run.sh"))
        .expect("simulation runner");
    assert!(runner.contains("scenarios.tsv"));
    assert!(runner.contains("netns"));
}
