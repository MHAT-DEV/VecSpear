use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use vecspear_connectivity::{
    classify_io_error, same_address_family, Candidate, CandidateError, CandidateKind,
    CandidatePolicy, CheckList, PairError, PairFailure, PairPolicy, PairPriority, PairState,
    MAX_PAIRS,
};

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(a, b, c, d), port))
}

fn v6(segment: u16, port: u16) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, segment), port))
}

fn local_hosts(count: u8, subnet: u8, port: u16) -> Vec<Candidate> {
    (1..=count)
        .map(|i| Candidate::host(v4(10, 0, subnet, i, port)))
        .collect()
}

#[test]
fn priority_order_is_deterministic() {
    let local = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote = vec![
        Candidate::server_reflexive(v4(198, 51, 100, 1, 5000)),
        Candidate::host(v4(198, 51, 100, 2, 5001)),
        Candidate::server_reflexive(v4(198, 51, 100, 3, 5002)),
    ];
    let policy = PairPolicy::default();
    let first = CheckList::build(&local, &remote, &policy).unwrap();
    let second = CheckList::build(&local, &remote, &policy).unwrap();
    assert_eq!(first.pairs(), second.pairs());
    assert_eq!(first.pairs()[0].remote.kind, CandidateKind::Host);
    assert!(first
        .pairs()
        .windows(2)
        .all(|w| w[0].priority >= w[1].priority));
}

#[test]
fn equal_priorities_have_a_total_order() {
    let local = vec![
        Candidate::host(v4(10, 0, 0, 2, 4000)),
        Candidate::host(v4(10, 0, 0, 1, 4000)),
    ];
    let remote = vec![
        Candidate::host(v4(10, 0, 1, 2, 5000)),
        Candidate::host(v4(10, 0, 1, 1, 5000)),
    ];
    let list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    assert!(list.pairs().windows(2).all(|w| {
        (
            std::cmp::Reverse(w[0].priority),
            w[0].local.addr,
            w[0].target,
        ) <= (
            std::cmp::Reverse(w[1].priority),
            w[1].local.addr,
            w[1].target,
        )
    }));
}

#[test]
fn same_family_pairs_rank_higher() {
    let local = vec![Candidate::host(v6(1, 4000))];
    let remote = vec![
        Candidate::host(v4(192, 0, 2, 5, 5000)),
        Candidate::host(v6(2, 5001)),
    ];
    let list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    assert_eq!(list.pairs().len(), 2);
    let same = PairPriority::compute(&local[0], &remote[1]);
    let mixed = PairPriority::compute(&local[0], &remote[0]);
    assert!(same > mixed);
    assert_eq!(list.pairs()[0].remote.addr, remote[1].addr);
    assert!(same_address_family(local[0].addr, remote[1].addr));
    assert!(!same_address_family(local[0].addr, remote[0].addr));
    let mapped: SocketAddr = "[::ffff:192.0.2.5]:5000".parse().unwrap();
    assert!(same_address_family(v4(192, 0, 2, 1, 1), mapped));
}

#[test]
fn targets_follow_the_local_socket_family() {
    let local4 = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote_mapped: SocketAddr = "[::ffff:198.51.100.5]:7000".parse().unwrap();
    let remote = vec![Candidate::host(remote_mapped), Candidate::host(v6(9, 7001))];
    let list = CheckList::build(&local4, &remote, &PairPolicy::default()).unwrap();
    assert_eq!(list.pairs().len(), 1);
    assert_eq!(list.pairs()[0].target, v4(198, 51, 100, 5, 7000));

    let local6 = vec![Candidate::host(v6(1, 4000))];
    let remote4 = vec![Candidate::host(v4(198, 51, 100, 6, 7002))];
    let list = CheckList::build(&local6, &remote4, &PairPolicy::default()).unwrap();
    assert_eq!(list.pairs().len(), 1);
    assert_eq!(
        list.pairs()[0].target,
        "[::ffff:198.51.100.6]:7002".parse().unwrap()
    );
}

#[test]
fn duplicate_addresses_collapse() {
    let local = vec![
        Candidate::host(v4(192, 0, 2, 10, 4000)),
        Candidate::server_reflexive(v4(192, 0, 2, 10, 4000)),
    ];
    let remote = vec![
        Candidate::server_reflexive(v4(198, 51, 100, 1, 5000)),
        Candidate::host(v4(198, 51, 100, 1, 5000)),
    ];
    let list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    assert_eq!(list.pairs().len(), 1);
    assert_eq!(list.pairs()[0].local.kind, CandidateKind::Host);
    assert_eq!(list.pairs()[0].remote.kind, CandidateKind::Host);
}

#[test]
fn max_pairs_truncates_deterministically() {
    let local = local_hosts(8, 0, 4000);
    let remote = local_hosts(8, 1, 5000);
    let policy = PairPolicy {
        max_pairs: 5,
        max_in_progress: 2,
        ..PairPolicy::default()
    };
    let list = CheckList::build(&local, &remote, &policy).unwrap();
    assert_eq!(list.pairs().len(), 5);
    assert_eq!(list.diagnostics().pairs, 5);
    let again = CheckList::build(&local, &remote, &policy).unwrap();
    assert_eq!(list.pairs(), again.pairs());
}

#[test]
fn max_in_progress_is_enforced() {
    let local = local_hosts(4, 0, 4000);
    let remote = local_hosts(4, 1, 5000);
    let policy = PairPolicy {
        max_pairs: 8,
        max_in_progress: 1,
        ..PairPolicy::default()
    };
    let mut list = CheckList::build(&local, &remote, &policy).unwrap();
    list.mark_in_progress(0).unwrap();
    assert_eq!(list.mark_in_progress(1), Err(PairError::InProgressLimit));
    list.mark_succeeded(0).unwrap();
    list.mark_in_progress(1).unwrap();
    assert_eq!(list.in_progress(), 1);
}

#[test]
fn state_transitions_are_explicit() {
    assert_eq!(
        PairState::Frozen.transition(PairState::Waiting),
        Ok(PairState::Waiting)
    );
    assert_eq!(
        PairState::Waiting.transition(PairState::InProgress),
        Ok(PairState::InProgress)
    );
    assert_eq!(
        PairState::InProgress.transition(PairState::Succeeded),
        Ok(PairState::Succeeded)
    );
    assert_eq!(
        PairState::InProgress.transition(PairState::Failed),
        Ok(PairState::Failed)
    );
    assert_eq!(
        PairState::InProgress.transition(PairState::Waiting),
        Ok(PairState::Waiting)
    );
    assert_eq!(
        PairState::InProgress.transition(PairState::Cancelled),
        Ok(PairState::Cancelled)
    );
    assert_eq!(
        PairState::Succeeded.transition(PairState::InProgress),
        Err(PairError::IllegalTransition {
            from: PairState::Succeeded,
            to: PairState::InProgress,
        })
    );
    assert_eq!(
        PairState::Cancelled.transition(PairState::Waiting),
        Err(PairError::IllegalTransition {
            from: PairState::Cancelled,
            to: PairState::Waiting,
        })
    );
    assert!(!PairState::Waiting.can_transition_to(PairState::Succeeded));
}

#[test]
fn relay_is_rejected_by_default_and_allowed_by_policy() {
    let relay = Candidate::relay(v4(192, 0, 2, 30, 7000));
    assert_eq!(
        relay.validate(&CandidatePolicy::default()),
        Err(CandidateError::RelayDisabled)
    );
    let allowed = CandidatePolicy {
        allow_relay: true,
        ..CandidatePolicy::default()
    };
    relay.validate(&allowed).unwrap();
    assert_eq!(CandidateKind::from_u8(3).unwrap(), CandidateKind::Relay);
    assert_eq!(CandidateKind::Relay.as_u8(), 3);

    let local = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote = vec![relay];
    let list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    assert!(list.pairs().is_empty());

    let policy = PairPolicy {
        allow_relay: true,
        ..PairPolicy::default()
    };
    let list = CheckList::build(&local, &remote, &policy).unwrap();
    assert_eq!(list.pairs().len(), 1);
    assert_eq!(list.pairs()[0].remote.kind, CandidateKind::Relay);
}

#[test]
fn io_errors_classify() {
    let cases = [
        (ErrorKind::TimedOut, PairFailure::Timeout),
        (ErrorKind::WouldBlock, PairFailure::Timeout),
        (ErrorKind::ConnectionRefused, PairFailure::Refused),
        (
            ErrorKind::NetworkUnreachable,
            PairFailure::NetworkUnreachable,
        ),
        (ErrorKind::HostUnreachable, PairFailure::HostUnreachable),
        (ErrorKind::PermissionDenied, PairFailure::PermissionDenied),
        (
            ErrorKind::AddrNotAvailable,
            PairFailure::AddressNotAvailable,
        ),
        (ErrorKind::Unsupported, PairFailure::AddressFamilyMismatch),
    ];
    for (kind, expected) in cases {
        let err = std::io::Error::new(kind, "test");
        assert_eq!(classify_io_error(&err), expected, "kind {kind:?}");
    }
    assert_eq!(
        classify_io_error(&std::io::Error::other("odd")),
        PairFailure::Other(ErrorKind::Other)
    );
}

#[test]
fn failures_retry_until_attempts_are_exhausted() {
    let local = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote = vec![Candidate::host(v4(198, 51, 100, 1, 5000))];
    let policy = PairPolicy {
        max_attempts_per_pair: 2,
        ..PairPolicy::default()
    };
    let mut list = CheckList::build(&local, &remote, &policy).unwrap();
    list.mark_in_progress(0).unwrap();
    list.mark_failed(0, PairFailure::Timeout).unwrap();
    assert_eq!(list.pairs()[0].state, PairState::Waiting);
    list.mark_in_progress(0).unwrap();
    list.mark_failed(0, PairFailure::Timeout).unwrap();
    assert_eq!(list.pairs()[0].state, PairState::Failed);
    assert_eq!(
        list.mark_in_progress(0),
        Err(PairError::AttemptsExhausted(0))
    );
}

#[test]
fn non_retryable_failure_fails_immediately() {
    let local = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote = vec![Candidate::host(v4(198, 51, 100, 1, 5000))];
    let mut list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    list.mark_in_progress(0).unwrap();
    list.mark_failed(0, PairFailure::RelayDisabled).unwrap();
    assert_eq!(list.pairs()[0].state, PairState::Failed);
}

#[test]
fn cancel_is_terminal() {
    let local = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote = vec![Candidate::host(v4(198, 51, 100, 1, 5000))];
    let mut list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    list.mark_in_progress(0).unwrap();
    list.cancel(0).unwrap();
    assert_eq!(list.pairs()[0].state, PairState::Cancelled);
    assert_eq!(list.in_progress(), 0);
    assert_eq!(
        list.cancel(0),
        Err(PairError::IllegalTransition {
            from: PairState::Cancelled,
            to: PairState::Cancelled,
        })
    );
}

#[test]
fn invalid_policies_and_indices_are_rejected() {
    assert_eq!(
        PairPolicy {
            max_pairs: 0,
            ..PairPolicy::default()
        }
        .validate(),
        Err(PairError::BadPairLimit(0))
    );
    assert_eq!(
        PairPolicy {
            max_pairs: 2,
            max_in_progress: 3,
            ..PairPolicy::default()
        }
        .validate(),
        Err(PairError::BadInProgressLimit(3))
    );
    assert_eq!(
        PairPolicy {
            max_attempts_per_pair: 0,
            ..PairPolicy::default()
        }
        .validate(),
        Err(PairError::BadAttemptsLimit(0))
    );
    assert_eq!(
        PairPolicy {
            max_pairs: MAX_PAIRS + 1,
            ..PairPolicy::default()
        }
        .validate(),
        Err(PairError::BadPairLimit(MAX_PAIRS + 1))
    );

    let local = vec![Candidate::host(v4(192, 0, 2, 10, 4000))];
    let remote = vec![Candidate::host(v4(198, 51, 100, 1, 5000))];
    let mut list = CheckList::build(&local, &remote, &PairPolicy::default()).unwrap();
    assert_eq!(list.mark_in_progress(9), Err(PairError::PairIndex(9)));
}

#[test]
fn full_check_list_stays_bounded() {
    let local = local_hosts(20, 0, 4000);
    let remote = local_hosts(20, 1, 5000);
    let policy = PairPolicy {
        max_pairs: 10,
        max_in_progress: 3,
        max_attempts_per_pair: 2,
        allow_relay: false,
    };
    let mut list = CheckList::build(&local, &remote, &policy).unwrap();
    assert!(list.pairs().len() <= 10);

    let mut steps = 0;
    while let Some(index) = list.next_check() {
        list.mark_in_progress(index).unwrap();
        if steps % 2 == 0 {
            list.mark_succeeded(index).unwrap();
        } else {
            list.mark_failed(index, PairFailure::Timeout).unwrap();
        }
        steps += 1;
        assert!(steps <= 100, "check list did not converge");
        assert!(list.in_progress() <= 3);
        assert!(list.pairs().iter().all(|pair| pair.attempts <= 2));
    }

    let diagnostics = list.diagnostics();
    assert_eq!(diagnostics.pairs, list.pairs().len());
    let states = diagnostics.frozen
        + diagnostics.waiting
        + diagnostics.in_progress
        + diagnostics.succeeded
        + diagnostics.failed
        + diagnostics.cancelled;
    assert_eq!(states, diagnostics.pairs);
    assert!(diagnostics.checks_started as usize <= 10 * 2);

    let snapshot = list.snapshot();
    assert_eq!(snapshot.diagnostics, diagnostics);
    assert_eq!(snapshot.pairs.len(), diagnostics.pairs);
}
