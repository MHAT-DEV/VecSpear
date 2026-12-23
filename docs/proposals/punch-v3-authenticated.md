# Punch V3: authenticated punch datagrams

- Status: proposal only. Not implemented. Requires an ADR before any code.
- Date: 2026-12-23
- Scope owner: Agent D, authentication and punch security (round 6)
- Related: ADR 0014, ADR 0007, `docs/protocol.md` section 6,
  `docs/proposals/punch-protocol-v2.md`,
  `docs/proposals/punch-availability-round5.md`, `docs/security-model.md`
  section 5 item 12, `docs/punch-v2-migration.md`
- Constraints: no network, no new dependencies, no code changes in this round.

## 0. Summary and recommendation

V2 proves *which invocation* a datagram belongs to, not *who sent it*. The
cookie is derived from public ticket fields, and the invocation id is disclosed
to anyone who can probe. An active attacker who holds the two ticket texts (or
is on-path) can therefore answer a probe or send `DONE`, consume the attempt and
make this side dial the attacker. QUIC authentication rejects the impostor, so
this is an availability loss, not an identity compromise.

Recommendation: **option (a), a per-packet Ed25519 signature by the device
identity key, in a new fixed 109-byte V3 datagram.** It uses the cryptography
already in the workspace (`ed25519-dalek` through `vecspear-identity`; the
connectivity crate already depends on `vecspear-identity`), needs no key
agreement preamble or new dependency, and closes the ack/done redirect against
everyone who does not hold the peer's device key. Keep V2 as the default until
both peers explicitly opt in, and do not implement V3 without an accepted ADR.

If the owner decides the availability residual is acceptable, option (c) is the
zero-cost alternative: document it and ship nothing. Option (b) is not
recommended now: it adds a new crypto dependency and a preamble state machine
for a saving that only matters if per-packet Ed25519 cost is measured to be a
real problem.

## 1. Threat model and what V2 already prevents

### 1.1 Adversaries relevant to punching

| Position | Capability | Holds tickets? |
| --- | --- | --- |
| Passive observer (A1) | Reads cookie, invocation ids, sequences and signatures. | Possibly (tickets are text exchanged out of band) |
| Active on-path (A2) | Drop, delay, replay, inject, spoof source where the network allows. | Yes, sees everything |
| Off-path active (A3) | Send datagrams to known addresses; spoof source if no ingress filtering. | Only if the ticket texts leaked |
| Malicious peer (A4) | Has its own valid device key and ticket, but is not the expected peer. | Its own ticket |

The out-of-band ticket channel is explicitly "not necessarily confidential"
(`docs/security-model.md` assumption 3). The security model already says the
cookie "prevents accidental cross-talk, not a determined off-path attacker"
(section 5 item 5) and records ack/done redirect as an accepted DoS (item 12).

### 1.2 What V2 prevents (verified by code and tests)

| Property | Mechanism | Evidence |
| --- | --- | --- |
| Cross-talk between peer pairs | 128-bit cookie derived from both tickets | `punch_cookie`, `mismatched_cookie_times_out` |
| Stale completion from an earlier invocation | Fresh 64-bit invocation id, echoed as `peer_inv` | `stale_ack_from_previous_invocation_is_rejected`, `stale_done_from_a_previous_invocation_is_ignored`, `stale_done_ack_from_a_previous_invocation_is_ignored` |
| Duplicate/reordered completion | Explicit `DONE`/`DONE_ACK`; duplicates idempotent | `duplicated_acks_do_not_end_the_drain`, `reordered_acks_still_complete_both_sides` |
| Cross-source sequence borrowing | Per-source `answered_seq` in `probe_sources` | `done_sequence_is_bound_to_the_probing_source` |
| Reflected own ack | `sender_inv != own inv` on ACK | `reflected_ack_with_our_own_invocation_is_rejected` |
| `DONE` from a source that never probed | `probe_sources` membership | `done_from_a_source_that_never_probed_is_rejected` |
| Blind ack without cookie/invocation/sequence | Cookie + invocation + sent-sequence checks | `blind_ack_from_unlisted_source_cannot_redirect_punch` |
| False early exit from an ack count | Removed in V2 | ADR 0014 |

### 1.3 What V2 does not prevent

- **Ack redirect (A1).** A cookie holder sends a valid probe; the ack discloses
  this side's invocation; it then sends an ack with `seq = 1`. The first ack
  wins and this side dials the attacker. Pinned by
  `unlisted_source_can_learn_the_invocation_and_win`.
- **`DONE` redirect (A2).** A source that probed can send `DONE` with its own
  sequence; no ack is needed. Pinned by `probe_then_done_can_redirect_the_punch`.
- **Probe-source eviction (E1).** Eight valid probes evict the legitimate
  source. Pinned by `probe_flood_evicts_the_legitimate_done_source`.
- **On-path drop/delay.** No punch format fixes this; QUIC retries and the typed
  timeout are the boundary.

V2's residual is therefore: *an active attacker who knows the cookie can
consume one punch attempt and choose the endpoint this side dials.* The
identity gate is QUIC's Ed25519 transcript authentication; the impostor is
rejected there. What is lost is availability and one pairing attempt (and the
ticket replay policy may count the attempt).

### 1.4 What authentication would change

A datagram authenticator would make the attacker's ack/done/probe unacceptable
before any state changes. The attacker could still drop or delay (on-path), but
could no longer *redirect* or *consume* the attempt with a forged completion.
That is the security gain to weigh against bytes and CPU.

## 2. Why a cookie-bound MAC is not possible from V2 ticket data

A MAC needs a key `K` that both peers know and the attacker does not. V2 has no
such value.

Every per-peer value in V2 is public:

```text
Ticket body: device_public_key (32), nonce (16), issued_at, expires_at,
             candidates, version
Ticket:      signature (64) over "VecSpear ticket v1" || 0x00 || CBOR(body)
Cookie:      SHA-256("VecSpear punch cookie v1" ||
                 sorted pairs of device_id (32) || nonce (16))[..16]
Invocation:  8 bytes, sent in clear in every probe and echoed in every ack
```

- The ticket signatures are transferable. Anyone holding the ticket text can
  replay them, and anyone who can verify the ticket can also read them.
- The cookie is a hash of public fields. An on-path observer sees it in every
  datagram even without the tickets.
- The invocation id is not a secret: it is in the probe, and an ack returns it
  to any prober.

So any key of the form `K(cookie, nonce, signature, device_id, ...)` is
computable by the attacker. A "cookie-bound MAC" would only prove that the
sender knows public data, which the attacker also knows.

The only per-device secrets are the two Ed25519 private keys. They are *not
shared*: A holds only A's private key, B holds only B's private key. A MAC keyed
by A's private key cannot be checked by B, which has only A's public key. The
asymmetric primitive for that direction is a signature, not a MAC.

The other potential shared secret is the TLS exporter, which VecSpear already
uses for identity channel binding. But the exporter exists only after the QUIC
handshake, and punching is what makes the QUIC path possible. Using it would be
circular.

Shared-secret gap, precisely:

1. No pre-shared secret exists in the tickets (they are bearer metadata with
   "no secrets", `docs/protocol.md` section 5).
2. No key agreement has happened before the first punch datagram.
3. A MAC without (1) or (2) is verifiable by the attacker.

The only ways out are: (a) asymmetric authentication with the existing device
keys, (b) add an ephemeral key-agreement preamble (new crypto and dependency),
or (c) accept the residual.

## 3. Options evaluated

### (a) Per-packet Ed25519 signature by the device identity key

Each datagram is signed over a domain-separated transcript with the sender's
`DeviceKey`; the receiver verifies with the peer's `DevicePublicKey` from the
verified peer ticket. Layout in section 4.

- Security gain: high. A forged probe gets no ack; a forged ack cannot win; a
  forged `DONE`/`DONE_ACK` cannot complete. A1/A2 close for any attacker
  without the peer's key. On-path replay within the invocation remains.
- Packet size: 109 bytes (+64), fixed.
- CPU: one Ed25519 sign per sent datagram and one verify per plausible received
  datagram. Estimate, not measured here: tens of microseconds each on a modern
  CPU; with 16 candidates and the default 50 probes per candidate, at most
  ~800 sends plus ~800 verifies per attempt, roughly 10^2 ms of CPU in total.
  Must be measured before the ADR is accepted.
- Amplification: ratios unchanged (section 5); the set of parties who can
  trigger a response shrinks.
- Replay: invocation binding already handles cross-run replay; identical
  duplicates are idempotent; Ed25519 is deterministic.
- Complexity: medium. New codec, key plumbing into `punch`, verify ordering,
  counters, tests.
- Migration: new magic and length; config gate; V2 stays default.

### (b) Ephemeral key agreement preamble, then short MACs

Each side sends a signed ephemeral public key (for example X25519), both derive
a shared key, and subsequent datagrams carry a short keyed MAC.

- Security gain: equivalent to (a) only if both ephemeral keys are signed and
  bound to the cookie, invocations and device ids. An unsigned DH is MITM-able.
- Packet size: preamble ~100-140 bytes per direction (ephemeral key + signature
  + fields); steady state ~61 bytes (45 + 16-byte MAC).
- CPU: two signatures and one DH once; one MAC per packet afterwards (cheap).
- Amplification: a preamble exchange could add responses; it must be designed
  so an unauthenticated hello is never answered. Not specified here.
- Replay: ephemeral key per invocation separates runs; within-run duplicates
  are idempotent.
- Complexity: high. New dependency (X25519/HKDF or equivalent), a new preamble
  state machine with retransmission, transcript binding, failure modes, tests.
  `ed25519-dalek` does not expose X25519; a conversion or a new key type is a
  new crypto design, not a local patch.
- Migration: same version break, plus a preamble that must survive loss before
  any punch progress.

### (c) Accept the residual and document it

- Security gain: none.
- Packet size: 45 bytes unchanged.
- CPU: unchanged.
- Amplification: unchanged.
- Replay: unchanged.
- Complexity: none.
- Migration: none. Update `docs/security-model.md` and clarify ADR 0014's
  `DONE` proof wording (see `punch-availability-round5.md` recommendation 2).

### Comparison

| Criterion | (a) Ed25519 per packet | (b) DH preamble + MAC | (c) Accept |
| --- | --- | --- | --- |
| Stops ack/done redirect | Yes, without the peer key | Yes, if preamble is signed | No |
| Stops probe-source poisoning | Yes (probes verified) | Yes | No |
| Stops on-path drop/delay | No | No | No |
| Wire size | 109 fixed | ~100-140 preamble, 61 steady | 45 |
| CPU per attempt | Highest (per packet) | Low steady, setup cost | None |
| Amplification ratios | Unchanged | Unchanged if designed well | Unchanged |
| Replay within run | Idempotent | Idempotent | Idempotent |
| New dependency | No | Yes (ADR) | No |
| Implementation complexity | Medium | High | None |
| Migration complexity | Medium | Medium-high | None |
| Residual | On-path replay/DoS | On-path replay/DoS | A1/A2 remain |

## 4. Recommended V3 wire format (option (a))

If wire authentication is approved, this is the concrete layout.

### 4.1 Fixed layout, 109 bytes

```text
offset  size  field
0       8     magic "VSPUNCH3"
8       16    cookie (unchanged V2 derivation)
24      1     kind: 1 probe, 2 ack, 3 done, 4 done-ack
25      8     sender_inv
33      8     peer_inv
41      4     seq (u32 big-endian)
45      64    signature (Ed25519 over the transcript below)
total   109
```

All kinds share the same length. The first 45 bytes keep the V2 body offsets
(only the magic changes), so the existing field logic carries over.

### 4.2 Signature transcript

```text
signed_input = "VecSpear punch v3 packet" || 0x00 || datagram[0..45]
```

- Domain string length: 24 bytes. The `0x00` separator matches the ticket style
  (`"VecSpear ticket v1" || 0x00 || CBOR(body)`) and prevents domain-extension
  ambiguity.
- Sign: `DeviceKey::sign(&signed_input)`; verify:
  `DevicePublicKey::verify(&signed_input, &signature)`.
- The verifier uses the peer's public key from the same verified ticket that
  was mixed into the cookie. A caller that passes a different peer key fails
  closed (every datagram is rejected).

### 4.3 Which fields are signed

| Field | Signed? | Why |
| --- | --- | --- |
| magic/version | Yes (part of body) | Prevents cross-protocol confusion |
| cookie | Yes | Binds the packet to this ticket pair |
| kind | Yes | Prevents kind substitution (probe vs done) |
| sender_inv | Yes | Binds the claimed sender invocation |
| peer_inv | Yes | Binds the targeted invocation |
| seq | Yes | Prevents sequence rewriting |
| sender device id | No, not on the wire | Implicit in the signing key |
| recipient device id | No, not on the wire | Implicit in the cookie (both device ids and nonces) |
| source/destination address | No | NAT rewrites it; it is not an identity |
| signature | No | It is the authenticator |

Rationale for omitting device ids: the receiver knows exactly one expected peer
key per punch, so an id field would add 32 bytes to every datagram only to
enable a prefilter. Byte savings matter more; a wrong key fails verification.

### 4.4 Validation order

Cheap checks first, then state, then the signature, then state changes.

```text
1.  length == 109
2.  magic == "VSPUNCH3"
3.  cookie == local cookie
4.  kind in 1..=4
5.  sender_inv != 0
6.  kind == probe || peer_inv != 0
7.  seq != 0
8.  sender_inv != own_inv                  (reflection, all kinds)
9.  kind-specific state checks:
      ack:      peer_inv == own_inv && seq <= probes_sent
      done:     peer_inv == own_inv && source_answered(source, seq)
      done-ack: winner.is_some() && peer_inv == own_inv
                && sender_inv == winner.inv && seq == winner.ack_seq
                && source == winner.source
      probe:    none
10. Ed25519 verify(peer_public_key, signed_input)
11. only now update state / counters and respond:
      probe:    remember_source(source, seq); send one ack
      ack:      count; if no winner, set winner, send done burst, schedule
      done:     count; send done-ack burst; peer_addr.get_or_insert(source)
      done-ack: count; peer_addr.get_or_insert(source); complete
```

Notes:

- Step 8 is new and universal. V2 checks `sender_inv != own` only for acks; a
  reflected probe is answered. In V3 a reflected packet also fails step 10
  (signed by us, verified with the peer key), so step 8 is a cheap prefilter,
  not the only defense.
- State checks before verification mean garbage that cannot match the current
  invocation costs no verify. For probes there is no such check, so a
  cookie-aware flood can still force verifies (section 6).
- No counter is incremented and no source is remembered before step 10.

## 5. Amplification

Derived from the constants in `punch.rs` (`BURST = 2`, three-interval drain,
one ack per probe, one done burst on win plus retransmission each interval).
These are byte counts from the code, not network measurements.

| Trigger | Response | Copies | V2 bytes | V3 bytes | Ratio |
| --- | --- | --- | --- | --- | --- |
| probe | ack | 1 | 45 | 109 | 1.0 |
| first accepted ack | done (burst + retransmits over 3 intervals) | at most 6 | 270 | 654 | at most 6.0 |
| done | done-ack | 2 | 90 | 218 | 2.0 |
| done-ack | none | 0 | 0 | 0 | 0 |

No new amplification: every ratio is identical because every V2 datagram grows
by the same 64 bytes. Absolute bytes per triggered response grow 109/45 = 2.42x,
but so does the trigger, and an attacker who cannot produce a valid signature
cannot trigger any response in V3. The 6x ack-to-done path is pre-existing and
only runs for the first accepted ack; V3 removes the attacker's ability to make
that ack.

## 6. DoS analysis

- **Verify cost.** Ed25519 verification is the expensive operation: estimate
  tens of microseconds per datagram on a modern CPU (estimate, not measured in
  this round). A full punch is bounded by the deadline and the per-round drain
  cap (`MAX_DATAGRAMS_PER_ROUND = 64`), so CPU per invocation is bounded.
- **Garbage-signature flood.** Without the cookie, a datagram is rejected at
  step 3 for the cost of a length check and a 16-byte compare. With the cookie
  (leaked tickets or on-path), a probe-shaped datagram passes steps 1-8 and
  forces one verify. That is the new cost V3 introduces.
- **Why state checks first help.** For ack/done/done-ack, an attacker must
  already know the current invocation and a sent/answered sequence, and for
  done-ack match the winner exactly. Random garbage is rejected before the
  verify. For probes there is nothing to check beyond the reflection guard, so
  probes are the remaining verify sink.
- **What remains.** A cookie-aware attacker can burn CPU with probe-shaped
  datagrams. Mitigations to decide in the ADR: a verify budget per round (for
  example at most 16 verifies per round, dropping the rest), per-source pacing,
  and counters for signature rejections. A budget bounds work but can also
  starve the legitimate peer under flood; that is a DoS tradeoff, not a fix.
  Kernel queue exhaustion by raw packet volume is unavoidable and unchanged.
- **Signing cost under flood.** Each accepted probe costs one signature and one
  109-byte ack. A replaying attacker with a captured signed probe can force
  that at 1x. Bounded by the drain cap and deadline.
- **No secret-dependent crypto.** Verification uses public data; no new side
  channel.

## 7. Backward compatibility and migration

### 7.1 Incompatibility

V2 and V3 cannot silently interop:

| Peer A | Peer B | Result |
| --- | --- | --- |
| V2 | V2 | works as today |
| V3 | V3 | works if both opt in and both hold each other's verified tickets |
| V2 | V3 | no path: exact-length check rejects the other format (45 vs 109); typed timeout with counters |

The magic also differs, so even a length coincidence could not confuse them.
As with V1 to V2, a mixed pair fails closed with a typed timeout and no relay
fallback.

### 7.2 Negotiation options

**A. Config-based (recommended for the first V3 rollout).**

- `PunchConfig` gains an explicit wire choice (for example
  `PunchWire::V2` default, `PunchWire::V3`), and the runtime config exposes the
  same key.
- Both peers must set V3. No in-band signal, no downgrade path: if one side is
  V2, the attempt times out.
- Pros: no ticket change, no signed-format migration, rollback is one setting,
  no downgrade attack surface.
- Cons: operator coordination; no automatic negotiation.

**B. Ticket capability negotiation.**

- Add a capability field to `TicketBody` (for example `punch_versions: u8`)
  and bump the ticket version. The ticket is signed, so a network attacker
  cannot strip or alter the capability.
- Punch uses V3 only when both verified tickets declare V3 and local config
  allows it.
- Pros: automatic per pair.
- Cons: the ticket format is a signed wire format. `deny_unknown_fields` and
  the version check mean old peers reject new tickets entirely, before any
  punch: pairing itself breaks until both sides upgrade. Cached tickets go
  stale. It couples pairing to punch versioning. It needs its own ADR and a
  ticket migration document.
- This is a wire change even though the punch datagram is unchanged.

### 7.3 Safe rollout

1. ADR accepted (required before implementation). It must decide: option (a)
   vs (c), all-kinds signing vs completion-only, verify budget, negotiation A
   vs B, and the API shape.
2. Implement V3 behind a disabled-by-default config. V2 remains the default
   and is untouched.
3. Both peers opt in (`V3` on both) for tests: loopback, then two-device LAN.
   Mixed V2/V3 must be a typed timeout, never a fallback.
4. Only after measurements and two-device evidence, consider changing the
   default. Until then V2 is the release default.
5. No silent downgrade: once an invocation has sent or accepted a V3 datagram,
   it never switches to V2. With config-only negotiation there is no downgrade
   path at all. With ticket capability, a policy `RequireV3` must reject V2
   datagrams rather than fall back; an explicit, logged operator retry in V2 is
   the only allowed downgrade.
6. Rollback: set the config back to V2 on both peers. In-flight invocations
   time out; queued V3 datagrams are rejected by the V2 parser (length and
   magic); no persistent state exists. If ticket capability was shipped, local
   config must override a V3-capable ticket so rollback is immediate.

### 7.4 API and lifecycle notes

- `punch()` currently takes only the cookie. V3 also needs the local
  `DeviceKey` (to sign) and the peer `DevicePublicKey` (to verify). The runtime
  already has both: `self.config.identity` and the verified peer ticket.
- Prefer a separate entry point (for example `punch_authenticated`) over an
  optional key parameter, so the V2 path cannot accidentally run without
  authentication and the V2 API stays unchanged.
- Counters should gain signature rejections so a failed V3 attempt is
  diagnosable (a Rust API change; pre-1.0).
- No new dependency: `vecspear-connectivity` already depends on
  `vecspear-identity`, which wraps `ed25519-dalek`.

## 8. Open questions

1. Is the availability residual worth 64 extra bytes and per-packet crypto?
   The owner must decide; option (c) remains defensible.
2. Sign every kind, or only the completion-bearing kinds (ack, done,
   done-ack)? Probes unsigned would save verifies but let anyone get an ack and
   poison the source ring; probes signed is simpler and stronger.
3. Verify budget: how many verifies per round, and should excess datagrams be
   dropped or queued? What counter is exposed?
4. API shape: `&DeviceKey` plus `DevicePublicKey`, or a small `PunchAuth`
   struct? How does this interact with the identity keystore work in flight
   (ADR 0015)?
5. Negotiation: config-only first, or ticket capability? This proposal
   recommends config-only.
6. Should a per-invocation ephemeral signing key, certified once by the device
   key, reduce per-packet signing cost and long-term key exposure? It still
   needs per-packet verification, so the gain is limited to signing.
7. Do the existing residual tests (`unlisted_source_can_learn_the_invocation_and_win`,
   `probe_then_done_can_redirect_the_punch`) become "must fail" tests in V3, and
   how is an on-path replay variant tested deterministically?
8. Should the ADR also clarify ADR 0014's `DONE` proof wording, independent of
   V3?

## 9. Implementation checklist (no code in this round)

- [ ] ADR accepted for the chosen option and negotiation model.
- [ ] Measure Ed25519 sign/verify on target hardware; record numbers.
- [ ] Define the V3 codec (109 bytes, magic, offsets) with malformed-input and
      property tests mirroring `punch_packet_malformed.rs`.
- [ ] Add auth material to the punch API; wire it from the runtime; no optional
      key on the V2 path.
- [ ] Implement the validation order from section 4.4; tests for wrong key,
      wrong cookie, wrong length/magic, reflected probe/ack/done, stale
      invocation, duplicate and reordered datagrams, state-before-verify.
- [ ] Add signature-rejection counters and a bounded verify budget.
- [ ] Integration tests: V3/V3 success, V2/V2 unchanged, V2/V3 typed timeout,
      forged ack/done cannot redirect, on-path replay idempotence.
- [ ] Config gate, disabled by default; mixed-version and rollback tests.
- [ ] Update `docs/protocol.md`, `docs/security-model.md`,
      `docs/punch-v2-migration.md` (or a V3 migration document) only after the
      implementation is approved.
- [ ] Re-run the loopback benchmark and compare with the V2 baseline.

## 10. Evidence and limits

Read in full for this proposal: `crates/vecspear-connectivity/src/punch.rs`,
`ticket.rs` (ticket format and verification), `docs/protocol.md`,
`docs/proposals/punch-protocol-v2.md`, ADR 0014,
`docs/security-model.md`, `docs/punch-v2-migration.md`,
`docs/proposals/punch-availability-round5.md`,
and the punch test files `punch_security_v2.rs`, `punch_adversarial.rs`,
`punch_packet_malformed.rs`, `punch_paths.rs`, `punch_reliability.rs`,
`platform_udp.rs`, plus the punch sections of `replay_and_spoof.rs`.

No code was changed. No benchmark was run in this round. Ed25519 timing figures
are labeled estimates and must be measured before an ADR is accepted. All
arithmetic on packet sizes and amplification is derived from code constants,
not from network measurements.

## 11. Implementation round 7 (V3 alongside V2)

Status: implemented in `crates/vecspear-connectivity/src/punch.rs` and covered by
unit tests plus `tests/punch_security_v3.rs`. The round-6 design above is kept
unchanged. No runtime wiring, no config gate and no protocol/ADR edit was made in
this round (see residuals).

### 11.1 Exact API

```rust
pub async fn punch_v3(
    socket: &UdpSocket,
    peer_candidates: &[SocketAddr],
    cookie: [u8; COOKIE_LEN],
    signer: &dyn DeviceSigner,
    peer_public: DevicePublicKey,
    config: &PunchConfig,
) -> Result<PunchResult, PunchError>;
```

`punch(...)` keeps its exact V2 signature and behavior. The codec is public:

```rust
pub const PUNCH_V3_MAGIC: &[u8; 8] = b"VSPUNCH3";
pub const PACKET_V3_LEN: usize = PACKET_LEN + SIGNATURE_LEN; // 109

impl PunchV3Packet {
    pub fn sign(kind, sender_inv, peer_inv, seq, cookie, signer)
        -> Result<[u8; PACKET_V3_LEN], PunchError>;
    pub fn encode(&self, cookie: &[u8; COOKIE_LEN]) -> [u8; PACKET_V3_LEN];
    pub fn parse(datagram: &[u8], cookie: &[u8; COOKIE_LEN]) -> Option<Self>;
    pub fn verify(&self, cookie: &[u8; COOKIE_LEN], peer_public: DevicePublicKey) -> bool;
}
```

The signature transcript is exactly the proposal's:
`"VecSpear punch v3 packet" || 0x00 || datagram[0..45]`.

Counters: `PunchResult` gained `verifies`, `signature_rejections` and
`verify_budget_drops` (all zero for V2). `PunchError` gained `Signer(SignerError)`
and `V3TimedOut { ...same seven V2 counters..., verifies, signature_rejections,
verify_budget_drops }`. `TimedOut` was deliberately left unchanged because
`examples/two-peers` destructures it exhaustively; adding fields there would
break a crate this round does not own.

### 11.2 Validation order as implemented

```text
parse (no crypto):
  1. length == 109
  2. magic == "VSPUNCH3"
  3. cookie == local cookie
  4. kind in 1..=4
  5. sender_inv != 0
  6. kind == probe || peer_inv != 0
  7. seq != 0
state (read-only):
  8. sender_inv != own inv                    (reflection, all kinds)
  9. ack:      peer_inv == own_inv && seq <= probes_sent
     done:     peer_inv == own_inv && source_answered(source, seq)
     done-ack: winner.is_some() && peer_inv == own_inv
               && sender_inv == winner.inv && seq == winner.ack_seq
               && source == winner.source
     probe:    none
budget:
 10. take one slot from the per-interval verify budget, else drop
crypto:
 11. Ed25519 verify(peer_public, transcript)
apply (only after 11):
 12. probe:    count; remember_source(source, seq); send one signed ack
     ack:      count; if no winner, set winner, send signed done burst,
               schedule retransmission
     done:     count; send signed done-ack burst; peer_addr.get_or_insert
     done-ack: count; peer_addr.get_or_insert; complete
```

No counter and no probe source changes before step 12. Tests
`done_from_a_source_that_never_probed_is_rejected` and
`cross_invocation_replay_is_rejected` assert `verifies == 0` for packets rejected
by state, proving state-before-verify.

### 11.3 Verify budget

`MAX_VERIFIES_PER_ROUND = 32`, time-anchored: the budget refills to 32 once per
`probe_interval` window, not once per receive-loop iteration. Rationale: half the
64-datagram drain cap and twice `MAX_CANDIDATES` (16), enough for one probe from
every candidate plus one ack per probe in a window. Total verifications for one
invocation are therefore bounded by
`32 * ceil(timeout / probe_interval) + 1`, even when a flood keeps the loop
spinning. Exhausted budget increments `verify_budget_drops` and drops the
datagram; it adds no wait and cannot extend the deadline.

### 11.4 Tests

`tests/punch_security_v3.rs` (15 tests):
`signed_v3_exchange_completes_both_sides`,
`duplicate_and_reordered_v3_packets_are_idempotent`,
`one_sided_done_loss_completes_via_retransmission`, `forged_signature_cannot_win`,
`wrong_peer_identity_is_rejected`, `cross_invocation_replay_is_rejected`,
`done_from_a_source_that_never_probed_is_rejected`,
`forged_probe_does_not_become_a_done_source`,
`reflected_v3_probe_is_not_answered`, `v3_without_a_peer_times_out`,
`dropping_the_punch_future_is_cancellation_safe`,
`v2_still_works_and_a_v2_socket_cannot_satisfy_v3`,
`v3_packets_are_109_bytes_and_never_v2`, `malformed_lengths_are_rejected`
(45/108/110), `modified_body_fields_are_rejected` (cookie, kind, sender_inv,
peer_inv, seq, foreign key).

Unit tests in `punch.rs`: `v3_packet_roundtrip_and_signature_checks`,
`v3_parse_rejects_malformed_lengths_and_fields`,
`v3_signature_covers_every_body_byte`, `v2_and_v3_never_parse_each_other`,
`verify_budget_refills_once_per_interval`,
`v3_garbage_signature_flood_stays_within_budget` (the flood test asserts the
verify count is within the budget, that the budget was exhausted, and that the
deadline was not extended).

### 11.5 Measured numbers (actual, one loopback run)

Release mode, `cargo test --release -p vecspear-connectivity --lib -- --ignored
--nocapture`, Windows 11, loopback relay, 20 samples per row. Each cell is p50 /
p95 of that side's own future while both sides run concurrently. All rows
completed on both sides, 20/20.

| Version | Interval | Scenario | Side A p50/p95 | Side B p50/p95 |
| --- | --- | --- | --- | --- |
| V2 | 20 ms | clean | 583.3 / 659.7 us | 605.7 / 678.7 us |
| V2 | 20 ms | one-sided ack loss | 614.0 / 642.1 us | 554.5 / 585.9 us |
| V2 | 20 ms | first done burst lost | 560.6 / 597.4 us | 611.5 / 663.6 us |
| V2 | 100 ms | clean | 581.1 / 598.8 us | 600.1 / 616.5 us |
| V2 | 100 ms | one-sided ack loss | 606.6 / 650.5 us | 548.3 / 595.5 us |
| V2 | 100 ms | first done burst lost | 557.2 / 581.3 us | 606.0 / 646.9 us |
| V3 | 20 ms | clean | 1.2939 / 1.3760 ms | 1.3707 / 1.4522 ms |
| V3 | 20 ms | one-sided ack loss | 1.4658 / 1.5553 ms | 1.3194 / 1.4003 ms |
| V3 | 20 ms | first done burst lost | 1.2829 / 1.3617 ms | 1.4307 / 1.5195 ms |
| V3 | 100 ms | clean | 1.3274 / 1.3603 ms | 1.4053 / 1.4374 ms |
| V3 | 100 ms | one-sided ack loss | 1.4915 / 1.5892 ms | 1.3495 / 1.4329 ms |
| V3 | 100 ms | first done burst lost | 1.2815 / 1.4079 ms | 1.4212 / 1.5737 ms |

Ed25519 per packet, 1000 samples each, same run: sign 24.141 us, verify
51.527 us. Completion latency is dominated by the loopback exchange, not by
crypto; V3 adds roughly 0.7-0.9 ms per side in this setup.

Packet size 45 (V2) vs 109 (V3), +64 bytes. Structural amplification with equal
packet sizes in both directions: probe->ack 1.0, done->done-ack 2.0, first
ack->done at most 6 copies (2 initial + 2 retransmissions of 2 over the
three-interval drain). These ratios are derived from the code constants, not
network measurements.

### 11.6 V2 compatibility result

V2 code path, wire format and `punch(...)` API are unchanged; all pre-existing
connectivity tests pass unchanged (`cargo test -p vecspear-connectivity
--locked`), including the V2 security, adversarial, malformed and reliability
suites. V2 and V3 never parse each other (length and magic both differ). A mixed
pair times out with `V3TimedOut` on the V3 side and `TimedOut` on the V2 side;
there is no fallback or downgrade. `cargo clippy -p vecspear-connectivity
--all-targets -- -D warnings` is clean.

### 11.7 Residuals

- **Verify-cost flood.** A cookie-aware attacker can still force up to the
  budget of verifies per interval (and can replay one captured signed probe at
  1x). The budget bounds CPU but can starve the legitimate peer under flood;
  that is a DoS tradeoff, not a fix. Kernel queue exhaustion is unchanged.
- **On-path replay/DoS.** Replay within an invocation is idempotent and stale
  invocations are rejected, but an on-path attacker can still drop or delay
  datagrams. That is a timeout, not a false completion.
- **Mixed configuration.** V2/V3 pairs fail closed with a bounded timeout. No
  negotiation or typed `VersionMismatch` was added; detecting the other magic
  was optional and no in-band negotiation exists.
- **No runtime wiring yet.** The runtime still calls `punch(...)`; `punch_v3`
  has no config gate or caller. Counters are only exposed through the punch API
  (and `V3TimedOut`), so runtime/example reporting will need a follow-up in the
  crates that own it.
- **Per-packet verification.** Every accepted V3 datagram costs one Ed25519
  verify (51.5 us measured); there is no batching or ephemeral-key optimization
  (proposal open question 6 remains open).

