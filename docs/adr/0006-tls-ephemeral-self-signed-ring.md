# ADR 0006: Ephemeral self-signed TLS certificates with the ring provider

- Status: accepted
- Date: 2026-12-22

## Context

QUIC requires TLS 1.3. VecSpear has no PKI, no domain names and no certificate
authority. Peer identity is authenticated by ADR 0004 after the QUIC handshake.

## Decision

- Each process generates an ephemeral self-signed certificate with `rcgen`
  0.14.12 (MIT OR Apache-2.0) at transport creation.
- The QUIC client uses a custom `ServerCertVerifier` that accepts any
  structurally valid certificate, and verifies TLS 1.3 handshake signatures with
  rustls' standard helpers. Peer authentication is done by the VecSpear auth
  exchange.
- The QUIC server does not request client certificates.
- Use rustls 0.23 with the **ring** crypto provider because ring builds on
  Windows MSVC without cmake/nasm in this environment. rustls marks the ring
  provider deprecated in favor of post-quantum capable providers; that is
  accepted for the MVP and tracked as an open risk.
- ALPN `vecspear/1`.

## Alternatives considered

- **Real CA / web PKI**: not applicable to serverless P2P; would add trust
  anchors and names.
- **Certificate pinning on device keys**: possible, but couples identity to
  X.509 details; channel binding is simpler.
- **Pre-shared keys**: no scalable pairing model.
- **aws-lc-rs provider**: preferred by rustls for PQ support, but requires a C
  toolchain (cmake/nasm) that is not present. Revisit when the build
  environment supports it.

## Consequences

- The TLS layer provides encryption and integrity but not peer identity.
- A certificate-verifier bug would not by itself break identity, but an auth
  bug could. External review is required.
- Certificates are ephemeral; no storage or rotation problem.
- Post-quantum TLS is deferred.
