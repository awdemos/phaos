# phaos

Phaos (φῶς, Greek for 'light') — performance-first, post-quantum-secure connection-oriented TCP/IP replacement for agent-to-agent machine communication.

<img src="assets/logo.png" alt="phaos logo" width="512">

## Project intent

Agent-to-agent machine traffic deserves a wire protocol that is both fast and
post-quantum secure: a connection-oriented, QUIC-like datagram transport that
defaults to FIPS-grade cryptography, designed for overlay networks (service
meshes, agent fleets) where every hop is machine-to-machine.

## Design summary

- **Wire protocol**: headered datagrams over UDP, with selective-ack + bounded
  retransmit and replay detection (see `phaos-proto`).
- **Handshake**: hybrid X25519 + ML-KEM-768 key exchange; HKDF traffic-key
  derivation; ChaCha20-Poly1305 AEAD on the payload.
- **Identity**: ML-DSA-87 (FIPS 204) + ECDSA P-384 signatures.
- **CLI**: `phaos listen` / `phaos send` / `phaos bench`.

## Wire format

16-byte fixed header (all multi-byte integers big-endian):

| Offset | Size | Field |
|--------|------|-------|
| 0      | 2    | magic = `"PH"` (0x50 0x48) |
| 2      | 1    | version (= 1) |
| 3      | 1    | flags |
| 4      | 8    | conn_id |
| 12     | 2    | seq |
| 14     | 2    | payload_len (max 1400) |

Payload layout (encrypted section): `kem_ct (1088) || client_x25519_pub (32) || nonce (12) || ciphertext||tag`.

## Security posture

- **Key exchange (1 PQ algorithm)**: ML-KEM-768 (FIPS 203), hybridized with
  X25519 for defense in depth. No other PQ primitives are used.
- **Identity signatures**: ML-DSA-87 (FIPS 204) + ECDSA P-384 (hybrid).
- **AEAD**: ChaCha20-Poly1305.
- **Not used**: Ed25519 — identity uses ML-DSA-87 + ECDSA P-384 instead.

## CLI

```
# terminal 1 — listener; prints the ephemeral receiver public material:
phaos listen --port 8080
# x25519_pub_hex=... kem_ek_hex=...

# terminal 2 — sender; pass the printed public material:
phaos send --to 127.0.0.1:8080 --message "hello" \
  --receiver-x-pub <x25519_pub_hex> --receiver-kem-ek <kem_ek_hex>

# bench (loopback + TCP baseline + labeled simulated speed-of-light floor):
phaos bench --mode loopback --iters 1000 --distance-m 100000
```

All keys are ephemeral, generated per invocation, and never persisted.
`listen` prints the ephemeral public material to stdout; the key material is
never written to disk or transmitted. The sender must be given that public
material explicitly — there is no static or embedded identity.

## Deployment target

Overlay networks: agent fleets, service meshes, and machine-to-machine control
planes where a shared overlay fabric is assumed (not the public internet).

## How benchmarks were measured

Reproduce with:

```
phaos bench --mode loopback --iters 1000
```

Real output (this machine, 1000 iterations):

```
mode=loopback iters=1000
phaos p50=501.6us p99=786.7us mean=470.6us throughput=2125.1 msg/s
tcp   p50=8.0us p99=20.8us mean=8.7us throughput=114346.9 msg/s
distance_m=100000  simulated speed-of-light floor (simulated, NOT a measured result)
one-way floor = 333.6 µs   round-trip floor = 667.1 µs (c = 299,792,458 m/s)
```

The phaos numbers come from an in-process `listen`/`client_roundtrip` loop over
UDP loopback with the real handshake + AEAD path; the TCP baseline uses
`std::net::TcpStream` with the same iteration count. The speed-of-light floor is
a **simulated** number derived from `distance_m / c` — it assumes a real
distance and a real propagation delay that do not exist on a loopback, and is
labeled as such in every output. It is not a measured result.

## What v1 does

- Connection-oriented, header-framed datagrams with selective-ack, bounded
  retransmit, and replay detection.
- Hybrid X25519 + ML-KEM-768 key exchange; ChaCha20-Poly1305 traffic.
- Identity signatures (ML-DSA-87 + ECDSA P-384) verified at the crypto layer.
- Working CLI: `listen`, `send`, `bench` (loopback + simulated floor).

## What v1 does NOT do

- **No 0-RTT resumption** — no session resumption/0-RTT path in v1.
- **No identity provisioning** — each invocation generates ephemeral key
  material at startup and prints its public material; there is no real
  provisioning flow, no static receiver identity, and no session resumption.
- **No public-internet validation** — targeting overlay networks; the public
  internet is not validated or supported.
- **No fragmentation/reassembly across MTU** — payloads capped at 1400 bytes;
  no fragmentation.

## License

MIT. See LICENSE.
