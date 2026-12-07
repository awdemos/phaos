# Phaos (φῶς) — Design

Status: approved 2026-12-06
Date: 2026-12-06
Repo: /var/home/a/code/phaos (new project, standalone; sibling to awdemos/telegnosis, not a folder inside it)

## Intent

Phaos is a performance-first, connection-oriented replacement for TCP/IP for
agent-to-agent machine communication across the internet. It is a wire
protocol plus a Rust reference implementation, built from first principles with
the speed of light / wire-speed floor as the bounding argument: every packet
byte and every state-machine transition is justified or removed.

Telegnosis (awdemos/telegnosis) covers offline-first, delay-tolerant,
seed-centric transport. Phaos is the internet-scale, low-latency counterpart.
The two can interoperate but are independent projects.

## Goals

- Connection-oriented, ordered, reliable message transport (stream semantics,
  no per-datagram reliability confusion).
- Wire-speed-oriented framing: minimal header, zero-copy paths, batching of
  small frames, no head-of-line blocking beyond the connection itself, no
  per-packet TLS-style overhead.
- Post-quantum security by default: hybrid X25519 + ML-KEM-768 key exchange
  (the recent OpenSSL/OpenSSH/OpenBSD direction for internet-scale key
  exchange); ML-KEM-768 as the single PQ primitive (FIPS 203). AEAD for data
  (ChaCha20-Poly1305 or AES-256-GCM), ML-DSA-87 (FIPS 204) for identity (ECDSA P-384 as classical fallback).
- One PQ algorithm, plainly named, as default and required: ML-KEM-768.
- Measure first, then build: microbenchmarks compute the speed-of-light floor
  and compare against TCP baseline (and a QUIC-ish reference if feasible) to
  quantify headroom.

## Non-goals / anti-goals

- Not a kernel-level TCP/IP replacement. Phaos runs over the existing internet
  (UDP underneath); it replaces transport semantics, not routing.
- Not a content-delivery or web-serving stack.
- No DNS, no routing, no NAT traversal beyond a documented case (UDP-based,
  so any NAT traversal inherited from QUIC is out of scope for v1).
- No fantasy physics: c is the floor, not the target; we kill protocol
  overhead, not light.

## Constraints

- Greenfield. Rust, workspace with crates:
  - `phaos-core` — wire format, framing, parsers (no_std-friendly where easy)
  - `phaos-proto` — transport state machine, connection lifecycle
  - `phaos-crypto` — hybrid X25519+ML-KEM-768, AEAD, identity
  - `phaos-cli` — operator CLI (listen/send/bench)
  - `benches/` — latency/throughput benchmarks vs TCP baseline
- Performance over cleverness. Boring, inspectable, tested.
- Dependencies: prefer well-maintained crates (rustls? No—we define our own
  wire format on UDP; crypto via `ml-kem` + `x25519-dalek` + `chacha20poly1305`,
  checksumming via `blake3`).
- Assets: large stylized PNG logo of the Greek word φῶς in README, appropriate
  to the project (light/wire-speed theme). Generated locally, no external asset
  fetches.

## Approaches (considered)

1. **Wrap QUIC/HTTP3** (adopt as-is) — rejected: we are testing from-first-
   principles overhead removal, not wrapping someone else's stack.
2. **TCP-with-PQ-handshake** (minimal change) — rejected: keeps TCP's
   head-of-line blocking and per-connection state bloat; misses the point.
3. **New datagram transport (UDP) with own connection state** — chosen. No
   handshake beyond one 0-RTT-ish resumption path; connection-oriented
   semantics kept, state machine lean, PQ-first.

## Core design

Wire frame (16-byte base header, fixed size):

```
magic(2) | ver(1) | flags(1) | conn_id(8) | seq(2) | payload_len(2) | payload..
```

- Fixed 16-byte header + optional auth tag (16 bytes ChaCha20-Poly1305 tag)
  → 32-byte overhead per frame; amortized over batching.
- One connection = one UDP 4-tuple + conn_id. State: send window, recv window,
  retransmit queue (bounded).
- 0-RTT resumption path: previously-negotiated hybrid keys stored as ticket;
  first frame carries a single encrypted payload.
- Connection setup: one 1-RTT hybrid handshake (X25519+ML-KEM-768), AEAD
  thereafter. Identity via ML-DSA-87 (FIPS 204) self-signed certificates;
  ECDSA P-384 as classical fallback. Self-signed in v1.
- Reliability: selective-ack + bounded retransmit, not full TCP complexity.

Performance plan:

- Fixed-size frames; no varint header parsing.
- Zero-copy send/recv paths where achievable.
- Batch small frames into a single datagram.
- Benchmark harness: TCP baseline vs Phaos local loopback, plus simulated
  distance for speed-of-light floor computation (report both, clearly labeled).

## Deployment assumption (2026-12-06)

Phaos v1 targets overlay networks (WireGuard / Tailscale / mesh) as the primary transport mode, not the raw public internet. UDP semantics and header/MTU assumptions remain unchanged; the overlay provides the connectivity. Public-internet validation is deferred.

## Settled decisions (2026-12-06, builder calls)

- 0-RTT resumption: opt-in only; single-use ticket with bounded replay window;
  replay drop. No state-mutating operations from 0-RTT frames.
- Reliability: mandatory reliable stream in v1 (no unreliable mode).
- Benchmark: p50/p99 RTT + throughput on loopback vs TCP loopback + labeled
  simulated-distance speed-of-light floor (c = 299,792,458 m/s; simulated floor
  = distance / c + 1 ms fixed-costs, reported separately).
- License: MIT.
- Batching: coalesce small frames up to 1400 bytes payload per datagram;
  flush on idle/flush point; one batch = single datagram.
- Max frame: 1400 bytes payload; no fragmentation in v1; Frame 32-byte
  header (16 base + 16 ChaCha20-Poly1305 tag).
- Identity: ML-DSA-87 (FIPS 204) + ECDSA P-384 (classical fallback) — matches the OpenSSH support for ML-DSA and ECDSA-P384. Self-signed in v1.
- Lifecycle: 1-RTT handshake -> data frames; single-use ticket for 0-RTT;
  teardown via explicit FIN; timeouts 2s / 5 retries.
- CLI: `phaos listen`, `phaos send`, `phaos bench`; plain-text output; no config
  file in v1.
- Testing: round-trip + frame encode/decode + header-parser fuzz.

## Deliverable (v1)

- Rust workspace (`phaos-core`, `phaos-proto`, `phaos-crypto`, `phaos-cli`)
- Wire format documented; round-trip tests; benchmarks reporting real numbers
- Large stylized PNG logo of φῶς (README), no external assets
- README explaining design, wire format, security, and the speed-of-light
  framing of the experiment

## What's left to the builder

Crate layout details, error types, API names, exact handshake message flow,
and the benchmark harness structure.
