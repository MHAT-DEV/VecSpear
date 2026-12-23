# Punch availability round 5: ack/done redirection, probe-source record, reflection

- Status: complete for the punch-owned scope. One hardening change implemented and
  tested; the redirection residuals are documented, not fixed.
- Date: 2026-12-23
- Scope owner: Agent A, punch availability hardening
- Touched files: `crates/vecspear-connectivity/src/punch.rs`,
  `crates/vecspear-connectivity/tests/punch_adversarial.rs`,
  `crates/vecspear-connectivity/tests/punch_security_v2.rs`, this document
- Related: ADR 0007, ADR 0014, `docs/proposals/punch-protocol-v2.md`,
  `docs/proposals/punch-adversarial.md`,
  `docs/proposals/security-hardening-round3.md`, `docs/security-model.md`

This round keeps the direct-only transport, the pre-bound shared UDP socket and
the V2 datagram format. No relay, no V1 fallback, no new dependency and no
transport change were introduced.

## 1. Method and limits

Read: `punch.rs` in full, ADR 0014, `docs/proposals/punch-protocol-v2.md`,
`docs/proposals/security-hardening-round3.md`, the two owned test files, and the
prior punch-adversarial record.

Executed (exact results in section 10):

```text
cargo fmt --all
cargo clippy -p vecspear-connectivity --all-targets -- -D warnings
cargo test -p vecspear-connectivity --tests
```

Not executed and therefore not claimed: NAT or router experiments, two-device
runs, packet captures, coverage-guided fuzzing, CI. All tests here are loopback
UDP; they prove local state-machine behavior only.

The serial-accept denial of service in `QuicTransport::accept` is owned by
another round-5 agent. Transport was not edited or evaluated here; no claim is
made about it.

## 2. Severity scale

| Severity | Meaning here |
| --- | --- |
| Critical | Identity bypass, plaintext/key disclosure, or a relay path. |
| High | Practical authentication bypass, memory corruption, or unbounded remote resource use. |
| Medium | Bounded remote denial of service, or a security control that fails without a clear workaround. |
| Low | Residual availability/metadata exposure under a strong attacker position, or a hardening gap. |
| Info | Verified behavior, design decision, or diagnostic limitation. |

No Critical or High finding was identified. Nothing in this round weakens the
identity gate: the VecSpear exchange still authenticates the peer, and QUIC
remains the identity boundary.

## 3. Summary

| ID | Boundary | Finding | Severity | Status |
| --- | --- | --- | --- | --- |
| A1 | Punch completion | A cookie holder that probes can win the ack and redirect the dial | Medium (availability) | ACCEPTED RESIDUAL; no format-preserving fix |
| A2 | Punch completion | A cookie holder that probes can complete this side with `DONE` alone and redirect the dial | Medium (availability) | ACCEPTED RESIDUAL; no format-preserving fix |
| E1 | Punch state | The 8-entry probe-source set is evictable by a probe flood | Low | ACCEPTED RESIDUAL; bounded state is required |
| E2 | Punch state | A `DONE` could borrow a sequence answered to a different source | Low | **FIXED**: per-source answered sequence |
| R1 | Punch reflection | One probe is answered exactly once (1x) | Info | Verified; unchanged |
| R2 | Punch reflection | `DONE`/`DONE_ACK` bursts stay 2x | Low | ACCEPTED; not increased |

No existing test assertion was weakened. All pre-existing tests in the touched
files pass unchanged.

## 4. A1: ack redirection by a cookie-aware attacker

### Capability

The attacker knows the shared punch cookie (it holds both ticket texts, or is
on-path) and can send UDP datagrams to the punch socket and receive replies at
its own source address. The cookie is a filter, not a secret against this
attacker.

### Sequence

1. The attacker sends a valid probe from its source `S_a`.
2. The punch answers with an ack whose `sender_inv` is the punch invocation
   `I`. This discloses `I` (the round-3 P2 residual).
3. The punch sends probes every round. Any sequence `1 <= seq <= probes_sent`
   is valid for an ack, and every sequence up to that count was sent. `seq = 1`
   is therefore valid after the first round, without guessing anything.
4. The attacker sends `ACK { peer_inv: I, sender_inv: I_a, seq: 1 }`.
5. The first accepted ack selects the winner and sets `peer_addr = S_a`. The
   punch sends `DONE` to `S_a` and the runtime dials it.

### Candidate mitigations evaluated

| Idea | Why it does not fix A1 |
| --- | --- |
| Require the ack source to have sent a valid probe | The attacker already probes; this set is exactly what it can join. |
| Bind the ack to a probed target | Partial at best. A NAT can legitimately rewrite the peer's source, so a hard allowlist is a product decision with a real availability cost. The attacker can also spoof a target source or be on-path. It does not authenticate the sender. |
| Delay the winner until `DONE_ACK` | The attacker receives `DONE` and can answer the matching `DONE_ACK`; it knows every field. |
| Require `DONE` from the winner before returning | The `DONE` path is forgeable in the same position (A2). |
| Rate-limit or retry | The attempt is still consumed; the attacker can repeat. |
| Authenticate punch datagrams (MAC/signature) | The only real fix. It needs a key the attacker does not share and a field on the wire; ADR 0014 deferred it. |

### Conclusion

No fix is possible within the 45-byte V2 format that also keeps legitimate
one-way-loss completion: the evidence the punch can check is all data the
attacker can obtain by probing. Source-set checks alone do not stop it. A1 is
an accepted availability residual.

Threat boundary: the attacker is rejected by the VecSpear authentication that
follows, so there is no impersonation, no payload exposure and no relay. The
cost is one consumed pairing attempt and the failed dial. QUIC authenticates
the identity of the endpoint that actually connects; it does not undo the
consumed attempt or restore the lost punch. A future ADR should decide whether
authenticated punch datagrams are worth a wire-format change.

## 5. A2: `DONE`-path redirection

`DONE` is accepted when `peer_inv == own inv`, the source is in the bounded
probe-source record, and the echoed sequence is at most what that source was
answered. For an active attacker:

- `peer_inv` is learnable from the punch's own probe or ack.
- `seq` is the attacker's own probe sequence. The attacker chose it and knows
  it without receiving the ack.
- The source is the attacker's own, recorded when its probe was processed.

So `DONE` proves that the sender's probe reached us (again) and that `DONE`
arrived; both are forward-direction evidence. It does not prove the sender
received our ack. ADR 0014's statement that `DONE` proves ack receipt holds for
an honest peer, which sends `DONE` only after receiving the ack, not against an
attacker that already knows its own sequence.

Consequence: an attacker that probes can send `DONE { peer_inv: I,
sender_inv: I_a, seq: its-probe-seq }` and the punch returns success with
`peer_addr = S_a`, exactly as in A1. The per-source record added in this round
does not change this, because the attacker uses its own sequence.

No format-preserving fix exists: requiring a prior ack would break the
one-way-ack-loss recovery that `DONE` exists for, and authenticating `DONE`
needs a MAC. A2 is an accepted availability residual with the same boundary as
A1. Recommendation: clarify the ADR's proof wording and treat both paths as
unauthenticated redirects.

## 6. E1/E2: probe-source ring, bounded memory and reflection

### Bounded memory versus flood resistance

`probe_sources` holds `MAX_PROBE_SOURCES = 8` entries, oldest evicted first.
Any source with the cookie can send valid probes, and nothing distinguishes it
from the peer without authentication. A flood therefore evicts the legitimate
source and can force a `DONE`-path timeout (pinned by
`probe_flood_evicts_the_legitimate_done_source`). A larger ring only raises the
attacker's linear cost; an unbounded ring violates the bounded-state invariant;
a target allowlist has the NAT-rewrite problem above. E1 is accepted.

### E2: implemented hardening

Each entry now records `(source, answered_seq)`, the highest probe sequence this
side answered to that source. `DONE` must match the same source that was
answered up to its sequence:

```text
peer_inv == own inv && exists entry: entry.source == source && seq <= entry.answered_seq
```

Before, the sequence bound was a single global maximum, so a source could
complete with a sequence answered to a different source. The record is still
bounded at 8 and still evicts oldest-first.

Tradeoff and boundary: if the peer's source changes between its probe and its
`DONE` (for example a NAT rebinding mid-punch), the `DONE` is now rejected.
That is an availability loss in a rare case; the peer can retry with a new
invocation. It does not create a false completion.

This does not stop a prober (its own sequence is valid), eviction, or A1/A2.

### Reflection

A probe is answered exactly once by `send_once`: 45 bytes in, 45 bytes out,
1x. `DONE` and `DONE_ACK` still use a two-copy burst, but only after the sender
supplies a valid invocation and an answered sequence; that is 2x and was not
increased. No payload is ever forwarded. New test `each_probe_is_answered_once`
pins the 1x probe answer by requiring the second probe's ack to be the next
datagram, not a duplicate of the first.

## 7. What was fixed

| File | Change |
| --- | --- |
| `crates/vecspear-connectivity/src/punch.rs` | `probe_sources` entries now carry the highest sequence answered to that source; `DONE` validates against the same source instead of a global maximum. The global `last_ack_seq_sent` field was removed. |

No wire-format change, no new dependency, no transport change, no runtime
change. The 45-byte packet layout is untouched.

## 8. Accepted residuals and threat boundaries

1. **A1 ack redirect.** Needs the cookie (both tickets) or an on-path position.
   Consumes one pairing attempt and redirects the dial. The impostor fails
   VecSpear authentication. No confidentiality or integrity loss. QUIC does not
   prevent this.
2. **A2 `DONE` redirect.** Same capability and impact, through the `DONE` path.
3. **E1 source eviction.** A cookie holder flooding probes can force the
   legitimate `DONE` path to time out. The ack path may still complete. Bounded
   memory is a requirement, so this is not removed by a larger set.
4. **R2 completion reflection.** 2x for `DONE`/`DONE_ACK`, only with a valid
   invocation and sequence, no payload. Not attractive amplification.
5. **NAT rebinding between probe and `DONE`.** Now rejected by the per-source
   record. Availability only.
6. **Unilateral completion (round-3 P4).** A side can return success after the
   drain without `DONE_ACK`; the peer can still time out under one-way loss.
   Unchanged by this round.

Not claimed: any NAT, real-device, fuzzing or CI evidence. The serial-accept
DoS is out of scope for this document.

## 9. Tests

New tests in this round:

| File | Test | Pins |
| --- | --- | --- |
| `punch.rs` | `probe_source_record_binds_a_sequence_to_its_source` | A source's sequence does not widen another source |
| `punch.rs` | `probe_source_record_is_bounded_and_evicts_oldest` | 8-entry bound and oldest-first eviction |
| `punch.rs` | `done_sequence_is_bound_to_the_probing_source` | `DONE` handler uses the per-source record |
| `punch_adversarial.rs` | `ack_with_wrong_invocation_or_sequence_is_ignored` | Spoofed ack invocation and impossible sequence |
| `punch_adversarial.rs` | `duplicated_acks_after_the_winner_do_not_complete_the_drain` | Duplicated acks after the winner |
| `punch_adversarial.rs` | `stale_done_from_a_previous_invocation_is_ignored` | Stale `DONE` with seeded source and sequence |
| `punch_adversarial.rs` | `stale_done_ack_from_a_previous_invocation_is_ignored` | Stale `DONE_ACK` with current winner fields |
| `punch_adversarial.rs` | `done_before_its_probe_is_rejected_and_a_later_done_completes` | Reordered `DONE`/probe |
| `punch_security_v2.rs` | `probe_then_done_can_redirect_the_punch` | A2 residual |
| `punch_security_v2.rs` | `each_probe_is_answered_once` | 1x probe reflection |

Relevant pre-existing tests, all still passing and unchanged:
`duplicated_acks_do_not_end_the_drain`, `reordered_acks_still_complete_both_sides`,
`reordered_probes_still_complete_both_sides`,
`stale_acks_from_a_previous_invocation_are_ignored`,
`acks_from_a_stranger_do_not_replace_the_winner`,
`reflected_ack_with_our_own_invocation_is_rejected`,
`done_from_a_source_that_never_probed_is_rejected`,
`done_with_a_sequence_this_side_never_answered_is_rejected`,
`done_ack_must_match_the_winner_exactly`,
`unlisted_source_can_learn_the_invocation_and_win`,
`probe_flood_evicts_the_legitimate_done_source`,
`stale_ack_from_a_previous_invocation_cannot_win_the_next`.

Every scenario is ordered by datagram order or a task handshake; no test decides
an outcome by racing a wall clock. Timeouts appear only as failure bounds.

## 10. Verification

Exact commands and results from this session (Windows, debug profile):

```text
cargo fmt --all
exit 0, no diff

cargo clippy -p vecspear-connectivity --all-targets -- -D warnings
exit 0, no warning

cargo test -p vecspear-connectivity --tests
exit 0
```

Per test binary:

| Binary | Result |
| --- | --- |
| lib unit tests | 65 run: 64 passed, 0 failed, 1 ignored (punch benchmark) |
| `punch_adversarial` | 18 passed, 0 failed |
| `punch_security_v2` | 10 passed, 0 failed |
| `punch_packet_malformed` | 8 passed |
| `punch_paths` | 9 passed |
| `punch_reliability` | 8 passed |
| `platform_udp` | 7 passed |
| `no_payload_path` | 2 passed |
| `parser_malformed` | 36 passed |
| `replay_and_spoof` | 15 passed |
| `replay_lifecycle` | 18 passed |

Baseline before this round's edits: lib 61 passed + 1 ignored,
`punch_adversarial` 13 passed, `punch_security_v2` 8 passed.

## 11. Recommendations

1. **Future ADR: authenticated punch datagrams.** If attempt-consumption
   redirection matters, add a MAC (or a QUIC-adjacent key) to probes/acks/done.
   That is a wire-format change and needs a decision on the V2 format, not a
   local patch. No V1 fallback should be added.
2. **ADR 0014 clarification.** State that `DONE`'s bidirectional proof depends
   on the peer honestly waiting for the ack, and record the per-source answered
   sequence (or a superseding design).
3. **Do not add a hard target allowlist** without evidence: it breaks
   NAT-rewritten sources and does not authenticate the sender.
4. **Keep the probe-source record bounded.** Capacity changes should be driven
   by measurement, not by flood resistance alone, which a larger set cannot
   provide.
