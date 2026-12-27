# phaos

<!-- product-intro-video -->
<a href="https://github.com/awdemos/phaos/releases/download/intro-video/awdemos-phaos-intro.mp4?v=3"><img src="https://github.com/awdemos/phaos/releases/download/intro-video/awdemos-phaos-preview.gif?v=3" alt="phaos intro video preview (click for full video with sound)" width="100%"></a>

<p align="center"><a href="https://github.com/awdemos/phaos/releases/download/intro-video/awdemos-phaos-intro.mp4?v=3">Watch or download the intro video with sound (MP4)</a> | <a href="https://github.com/awdemos/phaos/releases/download/intro-video/awdemos-phaos-poster.jpg?v=3">Poster image</a></p>
<!-- /product-intro-video -->


Phaos is an experimental connection-oriented transport for machine-to-machine traffic, written in Rust. It sends headered datagrams over UDP with replay detection and bounded retransmit, and its handshake combines classical and post-quantum key agreement so that payload confidentiality does not depend on a single hard problem.

## What it is for

Agent fleets, service meshes, and other machine-to-machine control planes where a shared overlay fabric is assumed. Phaos is not aimed at the public internet, and that environment is not validated or supported.

The name comes from φῶς, Greek for "light".

## Repository layout

The workspace root `Cargo.toml` declares four crates:

| Crate | Contents |
|-------|----------|
| `phaos-core` | Frame encoding and the 16-byte header (`phaos-core/src/frame.rs`) |
| `phaos-proto` | Connection state, reassembly, replay detection |
| `phaos-crypto` | Key exchange, identity, AEAD, transcript hashing |
| `phaos-cli` | The `phaos` command-line tool |

## Build

Phaos needs a Rust toolchain (edition 2021 workspace, resolver 2). From the repository root:

```
cargo build --release
cargo test
```

The command-line binary is built from the `phaos-cli` crate and lands in `target/release/`. The examples below use the name `phaos`; substitute the full path to `target/release/phaos` if it is not on your `PATH`.

Tests are per-crate integration tests: `phaos-core/tests/frame.rs`, `phaos-proto/tests/connection.rs`, `phaos-crypto/tests/handshake.rs`, and `phaos-cli/tests/loopback.rs`.

## Usage

Keys are ephemeral. Each invocation generates fresh key material at startup and never writes it to disk. `listen` prints its public material to stdout, and the sender has to be given that material explicitly, so there is no static or embedded identity.

Terminal 1, the listener:

```
phaos listen --port 8080
# x25519_pub_hex=... kem_ek_hex=...
```

Terminal 2, the sender, using the values printed above:

```
phaos send --to 127.0.0.1:8080 --message "hello" \
  --receiver-x-pub <x25519_pub_hex> --receiver-kem-ek <kem_ek_hex>
```

Benchmark run:

```
phaos bench --mode loopback --iters 1000 --distance-m 100000
```

## Wire format

16-byte fixed header, all multi-byte integers big-endian. The offsets below are defined in `phaos-core/src/frame.rs`.

| Offset | Size | Field |
|--------|------|-------|
| 0      | 2    | magic = `"PH"` (0x50 0x48) |
| 2      | 1    | version (= 1) |
| 3      | 1    | flags |
| 4      | 8    | conn_id |
| 12     | 2    | seq |
| 14     | 2    | payload_len (max 1400) |

Encrypted payload layout: `kem_ct (1088) || client_x25519_pub (32) || nonce (12) || ciphertext||tag`. The transcript that the AEAD key is derived over is built in `phaos-crypto/src/transcript.rs`.

## Cryptography

One list, since these primitives are the whole security story:

- **Key agreement**: ML-KEM-768 (Module-Lattice Key Encapsulation Mechanism, FIPS 203), hybridized with X25519 elliptic-curve Diffie-Hellman so that a break in either one alone does not expose traffic.
- **Traffic keys**: HKDF (HMAC-based key derivation function).
- **Payload encryption**: ChaCha20-Poly1305, an AEAD (authenticated encryption with associated data) cipher.
- **Identity signatures**: ML-DSA-87 (Module-Lattice Digital Signature Algorithm, FIPS 204) together with ECDSA P-384. Ed25519 is not used.

## Benchmarks

Reproduce with:

```
phaos bench --mode loopback --iters 1000
```

The phaos figures come from an in-process `listen`/`client_roundtrip` loop over UDP loopback that runs the real handshake and AEAD path. The TCP baseline uses `std::net::TcpStream` with the same iteration count.

One sample run, on a single unspecified machine, is kept in `reports/adversarial-phaos-2026-12-06.md` along with the surrounding analysis. Treat the numbers as one unreplicated data point rather than a property of the protocol: on loopback the TCP baseline is far ahead, which is expected, since phaos pays for a handshake, framing, and encryption that a loopback TCP test does not.

The `--distance-m` figure is a **simulated** speed-of-light floor computed as `distance_m / c` with c = 299,792,458 m/s. It assumes a real distance and real propagation delay that do not exist on a loopback, and every output labels it as simulated. It is not a measured result.

## Scope of v1

Implemented:

- Connection-oriented, header-framed datagrams with selective acknowledgement (retransmitting only the sequences the peer reports missing), bounded retransmit, and replay detection.
- The hybrid X25519 + ML-KEM-768 handshake and ChaCha20-Poly1305 traffic protection described above.
- Identity signatures verified at the crypto layer.
- `listen`, `send`, and `bench` subcommands.

Not implemented:

- **No 0-RTT resumption.** 0-RTT (zero round-trip resumption) lets a returning client send data with its first flight; there is no session resumption path of any kind in v1.
- **No identity provisioning.** Keys are generated per invocation and printed. There is no provisioning flow, no static receiver identity, and no way to pin a peer.
- **No public-internet validation.** The target is a shared overlay, not the open internet.
- **No fragmentation across MTU.** Payloads are capped at 1400 bytes, which fits inside a typical Ethernet MTU (maximum transmission unit) without fragmenting; there is no fragmentation logic.

## Further reading

- [Design spec](docs/superpowers/specs/2026-12-06-phaos-design.md)
- [Implementation plan](docs/superpowers/plans/2026-12-06-phaos.md)
- [Follow-up plan](docs/superpowers/plans/2026-12-06-phaos-followups.md)
- [Adversarial review and benchmark notes](reports/adversarial-phaos-2026-12-06.md)

## License

MIT. See LICENSE.

---

## Related book

**[The Plan 9 and 9front Book](https://leanpub.com/the-plan-9-and-9front-book)** by Andrew White: using the system and developing native applications on Plan 9 and 9front, from install and namespaces to rio, acme, and building native apps.

Read the free sample and details on [Leanpub](https://leanpub.com/the-plan-9-and-9front-book). Launch coupon link ($15): https://leanpub.com/the-plan-9-and-9front-book/c/P915
