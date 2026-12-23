# ADR 0032: Bounded pair scheduling from observed evidence

Status: accepted (Round 16)
Date: 2026-12-23

## Context

Candidate order was deterministic but static. The manager already observes lane
successes and failures, while a punch result names only the winning peer
address. Adaptive ordering must be bounded, reversible and private, and it must
never add a target or bypass ticket validation.

## Decision

1. `vecspear-connectivity::schedule::PairScheduler` keeps at most 32 target
   entries with a 10-minute TTL and a 30-second failure cooldown.
2. Entries store attempt/success/failure counts, the last failure time and the
   last seen time. They are internal; snapshots expose only tracked, promoted
   and demoted counts.
3. Ordering is a stable sort by score: successes promote (clamped 600-1000),
   two or more recent failures demote to 100, older failures are neutral (400)
   and unknown targets stay at 500. Equal scores keep the pair order.
4. `NodeConfig::pair_scheduler` is optional. `Node::punch_targets` orders the
   already validated targets after the check list. It cannot add an address.
5. A successful punch records the winning peer address. A failed punch records
   a failure for every target it probed. That attribution is coarse and is why
   entries expire and recover.
6. Capacity eviction removes the oldest entry. Nothing is permanently
   blacklisted.
7. The scheduler never authorizes a peer or a candidate. Authentication and the
   punch completion handshake remain the authority.

## Rejected alternatives

- **Permanent blacklist of failing targets.** A transient loss would hide a
  working path forever.
- **Unbounded history.** Memory and stale data would grow without limit.
- **Recording addresses in snapshots.** They are identifying metadata; counts
  are enough.
- **Using the NAT profile as proof that a pair works.** It is point-in-time
  evidence, not a reachability test.
- **Reordering before ticket validation.** The scheduler only sees validated
  targets.

## Consequences

- Ordering reflects observed success and recent failure within one process.
- Failure attribution can demote a target that merely shared a failed lane;
  the cooldown and TTL bound the damage.
- The model test shows a reduced probe count in a deterministic one-probe
  model. No network improvement is claimed yet: the punch still probes every
  target in a round, so ordering mainly changes send order.
- The manager feeds real lane successes into the scheduler and exposes only
  aggregate evidence in its snapshot.
