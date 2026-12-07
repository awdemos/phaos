# Adversarial Security Review — phaos

Date: 2026-12-06 · Scope: /var/home/a/code/phaos (NOT the full workspace) · Reviewer: Hermes adversarial-security-review

Reviewed: phaos-core/src/frame.rs (+lib.rs), phaos-crypto/src/{keys,aead,transcript,identity,lib}.rs, phaos-proto/src/{connection,reassembly,replay,lib}.rs, phaos-cli/src/{main,lib,commands}.rs, all tests (frame.rs, handshake.rs, connection.rs, loopback.rs), all Cargo.toml manifests.
NOT read: docs/superpowers/* (only the followups plan and the first 60 lines of the design spec), assets/logo.png, .superpowers/sdd/*, README.md, LICENSE, .gitignore, Cargo.lock (not security-relevant beyond dep presence).
Note: phaos-crypto/src/handshake.rs and phaos-core/src/lib.rs exist but contains no logic; `phaos-crypto/src/handshake.rs` does NOT exist (task brief listed it; it is absent). Identity module is dead code — nothing in the CLI uses it.

---

## HIGH

### H1. Malformed KEM ciphertext panics the server (untrusted network input)
- File: phaos-crypto/src/keys.rs:77
- Evidence:
  ```rust
  let kem_ss = self.kem_dk.decapsulate_slice(&enc.kem_ct).expect("valid KEM ciphertext");
  ```
- Impact: Any unauthenticated UDP sender that reaches `handle_once` / `handle_once_unwrapped` / `cmd_listen` with a syntactically plausible frame containing a wrong-length/malformed `kem_ct` causes an `expect()` panic → crash of the listener process (and the whole CLI). This is the follow-up F1 item, confirmed still open.
- Note the same file also does `enc.kem_ct` slice arithmetic in callers (see H2).
- Remediation: return `Result<HybridKeyExchange, CryptoError>`; add a `DecapsulationFailed` variant; map to `InvalidFrame`/ignore in CLI handlers. (F1.)
- Test: send `handle_once` a datagram whose payload is exactly the minimum length (1088+32+12+16) but with a garbage 1088-byte KEM ct; assert the handler returns Ok(()) and the process survives.

### H2. Reply decode panics on untrusted/short replies
- File: phaos-cli/src/commands.rs:135 (`let r_nonce: [u8; 12] = reply_payload[..12].try_into().unwrap();`)
- Evidence: `client_roundtrip` only checks `header.payload_len + FRAME_HEADER_LEN != len` (line 131). `reply_payload = &reply[FRAME_HEADER_LEN..]`. `try_into()` on `reply_payload[..12]` panics if `payload_len < 12`. A peer can reply with a 16-byte header + 5-byte payload, passing the length check (5 + 16 == 21 == len), then slice `reply_payload[..12]` → panic (index out of range), crashing the `bench`/client path.
- Impact: remote DoS / panic in `client_roundtrip` (and via `cmd_bench`).
- Remediation: length-check `reply_payload.len() >= 12` before the slice; return CommandError otherwise. (F3.)
- Test: send a reply whose payload_len is 1..11; assert Err, not panic.

### H3. Static receiver secret embedded in the repo
- File: phaos-cli/src/commands.rs:20-23
- Evidence:
  ```rust
  pub const RECEIVER_X_SK_HEX: &str = "4f6e4ebd1ab855377459a4f9ad240d2f8b4d94d48dcc61eee9b902c8023e6a50";
  pub const RECEIVER_X_PUB_HEX: &str = "6abe902c...";
  pub const RECEIVER_KEM_EK_HEX: &str = "12067564b067...";
  pub const RECEIVER_KEM_DK_HEX: &str = "7fae693b0ea10c415d1b642018bd18b0a254f2e739d87fd924b8e79d123740bfd8312a1b44e0a161fce2ffecec1c9193c3a5c54ea3e6e13784cce7f20bbf96b3";
  ```
- Impact: `X_SK_HEX` and the KEM decapsulation-key seed `RECEIVER_KEM_DK_HEX` are committed to the repository. Anyone with the repo can decapsulate the hybrid component of any datagram the CLI ever produces — i.e., read all traffic encrypted with the embedded identity. This is a static-key-in-repo secret leak, exactly the class the follow-ups plan (F3) calls out. It is also the only mechanism `listen`/`bench` use to decrypt.
- Remediation: remove the constants from source; generate ephemeral or dev-only keys at startup; or read from an env var/file with a hard failure if absent. Never ship a real identity in the binary (note in source + docs).
- Test: `cargo test` with the constants removed — the listen path must fail closed.

## MEDIUM

### M1. No frame-shape validation before `server.decrypt` (downstream parse ambiguity)
- File: phaos-cli/src/commands.rs:149-159, 195-206
- Evidence: `decode_header` only bounds-checks the header (`MAX_PAYLOAD`); it does NOT check that `datagram` is long enough for `header.payload_len` bytes. The handlers then do `let payload = &datagram[FRAME_HEADER_LEN..];` without verifying `payload.len() >= kem_ct_len() + 32 + 12 + 16` against the header's declared `payload_len`. Although the `payload.len() < kem_ct_len() + 32 + 12 + 16` guard caps the absolute minimum, a datagram with a large declared `payload_len` and short actual bytes still slices off the end of `datagram` and passes garbage to `server.decrypt` (and in H1, panics). Also `payload` is not length-checked against `header.payload_len` — so decoding a fake header whose declared payload_len disagrees with actual bytes risks both memory-unsafe slicing and inconsistent AAD.
- Impact: unauthenticated input reaches the decapsulate path (H1) and the AEAD path; `handle_once_unwrapped` then prints `String::from_utf8_lossy` of whatever decrypts.
- Remediation: reject datagrams where `datagram.len() - FRAME_HEADER_LEN != header.payload_len as usize` before any slice; validate `header.flags`.
- Test: craft a datagram with `payload_len = 2000` but only 100 real payload bytes; assert `Ok(())`/skip and no panic.

### M2. wrapping_seq arithmetic is reachable across a full wrap
- File: phaos-proto/src/connection.rs:117-127, 137-140 (recv path); replay.rs:17-27
- Evidence:
  ```rust
  let forward = seq.wrapping_sub(self.rx_next);
  let backward = self.rx_next.wrapping_sub(seq);
  if backward > 0 && backward < (1 << 15) { return Err(ProtoError::Replay); }
  if (forward as usize) >= self.config.replay_window { return Err(ProtoError::OutOfWindow); }
  ```
- Impact: wrapping arithmetic is deliberate, but the half-window (1<<15) cutoff is only correct while the true distance in seq space is < 32768. Once `rx_next` and `tx_seq` wrap past a full 2^16 cycle, replay detection can be defeated (an attacker that replays a frame whose distance is now ≥ 32768 is treated as a valid new frame). No explicit assertion or config-time bound prevents this; `Connection` is never re-keyed or closed on wrap. `ack_range` returns `0` as a sentinel when the rx state is fresh (line 160), which silently aliases with a legitimate acked seq of 0.
- Also the retransmit queue is capped at 8 frames (`retransmit_window`), silently dropping the oldest entry — that's a documented design choice, but it means a seq can be lost before being acknowledged; the ack has no per-seq semantics.
- `out_of_order` map is bounded only by `replay_window` (16) on the recv side in the happy path, but — wait — the `forward` check caps `out_of_order` size implicitly (forward < 16), so it is bounded. `received` set is also bounded by retain() to ≤ replay_window+1 entries. Good.
- However `rx_buffer` is never drained by any caller, so buffered frames accumulate forever — the F2 follow-up covers this; do not treat as a new finding, but note it as a memory-leak-by-design.
- Remediation: cap `Connection` lifetime at < 2^15 frames (or force an explicit re-handshake at wrap); document the wrap assumption; return a distinct ack sentinel (e.g., Option<u16>) instead of 0.
- Test: drive ≥ 32768 in-order frames, then replay a pre-wrap seq; assert it is still rejected.

### M3. Unbounded `Vec::with_capacity` / `Vec::new` on attacker-controlled sizes
- File: phaos-cli/src/commands.rs:84, phaos-proto (via payload_len), phaos-core/src/frame.rs:89
- Evidence: `encode_frame` does `Vec::with_capacity(FRAME_HEADER_LEN + f.payload.len() + TAG_LEN)`; `build_datagram` does `Vec::with_capacity(payload_len)`. All bounded by MAX_PAYLOAD on the send path (frame.payload.len() ≤ 1400), so not directly attacker-controlled via `recv`. But `decode_header` doesn't verify the actual bytes are long enough; `decode_frame` does the length check (line 103) — good — but `handle_once` bypasses `decode_frame` entirely and goes header→slice. (M1.)
- Test: fuzz `decode_frame` with arbitrary 100–2000-byte inputs; assert no panic and bounded allocation.

### M4. Reply length check is weaker than what it claims
- File: phaos-cli/src/commands.rs:131
- Evidence: `if header.payload_len as usize + FRAME_HEADER_LEN != len {`
- Same concern as M1; does not sanity-check `header.payload_len <= MAX_PAYLOAD` independently of `decode_header` (which does) but does not also verify `reply_payload.len()`.
- Remediation: also bound `header.payload_len` against MAX_PAYLOAD.

## LOW

### L1. p99 index under `iters < 100` is clamped but the clamp is wrong for `iters == 0`
- File: phaos-cli/src/main.rs:91 and tcp_loopback (line 156)
- Evidence: `lat[(lat.len() as f64 * 0.99).min(lat.len() as f64 - 1.0) as usize]`
- `iters = 0` → lat is empty → `lat.len() / 2` panics. Also with iters == 1, `lat.len() as f64 - 1.0` = 0.0, so p99 index clamps to 0 — fine. `lat.sort_by(|a,b| a.partial_cmp(b).unwrap())` panics on NaN (not expected, but `unpack`). Reported by F3 as cosmetic; still a panic path.
- Remediation: early-return or skip printing when lat is empty; assert iters >= 1 in clap.

### L2. `hex_bytes` panics on non-hex input
- File: phaos-cli/src/commands.rs:26
- Evidence: `u8::from_str_radix(&s[i..i + 2], 16).unwrap()`
- With the constants fixed in-source this is safe, but it's a panic on a public helper. Not network-reachable today.
- Remediation: return Result.

### L3. `transcript()` is static
- File: phaos-cli/src/commands.rs:50-53
- Evidence: `let h = Sha256::digest(b"phaos-v1-transcript"); h.into()`
- The same transcript is used for every handshake and every conversation. This means all sessions share identical traffic keys if the X25519/KEM exchange were ever broken or reused across peers. It is a v1 "static-key simulation" per the module docs (F3). Not new, but record it: the transcript provides no binding to actual peers, so the hybrid exchange does not give any key separation between sessions. Combined with H3 (static keys) this collapses the entire handshake to a constant.

### L4. Plain-text `eprintln!` of peer payload
- File: phaos-cli/src/main.rs:58-60
- Evidence: `println!("{}", text)` on attacker-controlled plaintext. `String::from_utf8_lossy` + `println!` prints attacker-controlled bytes; terminal escape-sequence injection is possible (e.g., ANSI ESC). Not a vuln per se, but a real terminal-safety issue for an operator running `phaos listen`.
- Remediation: sanitize/print as hex, or document that output is untrusted.

### L5. `is_replay` returns true for closed connection
- File: phaos-proto/src/connection.rs:168
- Evidence: `if self.closed { return true; }`
- Acceptable, note only.

## NOTE

- Nonce reuse: `random_nonce()` uses OsRng 12-byte nonce; called per-send. Fine today.
- Transcript: blake3, proper order; no length-prefix ambiguity concern for fixed-size handshakes.
- AEAD misuse: ChaCha20-Poly1305 with AAD = header bytes; encrypt/decrypt both return errors; `encrypt` panics only on length-invalid (impossible with 32-byte keys). DecryptionFailed maps cleanly.
- Identity: ML-DSA-87 + ECDSA P-384; signatures verify with expected sizes (4627 bytes ML-DSA-87 sig, 96 bytes P-384). No classical-fallback split (fine). `Identity` is never used outside tests.
- Static constants KEM_CT_LEN/SENDER_X_PUB_LEN/NONCE_LEN are dead per F3; not a bug.
- `new_incoming == new_outgoing` (F2): connection recv/send state is shared; not a security issue on its own.
- All tests pass (verified by cargo test 2026-12-06); coverage is thin on the adversarial paths (no malformed KEM-ct, no short-reply, no wrap-around tests).

## Verdict

**No critical RCE found.** No shell-out, no untrusted-path execution, no deserialization of attacker-controlled code. The exploitable surface is: (1) remote-reachable panic in `listen` (H1/H2 → DoS), (2) committed secret key material (H3). These are a pre-release-blocking DoS + secret leak, not RCE. None of the findings is remote code execution.

**Per follow-up F1–F5:** F1 (decapsulation panic) is real and unfixed; F3 (malformed-reply panic, static key material) is real and unfixed; F2 (dead paths) and F4 (bench harness) are out of scope here.

## Exact files/lines reviewed

phaos-core/src/frame.rs:1-111 (decode_header:52-79, encode_frame:87-94, decode_frame:96-111)
phaos-core/src/lib.rs (re-exports)
phaos-crypto/src/keys.rs:1-158 (decrypt:74-80, from_parts:65-70, encapsulate_to:113-133, derive_traffic_keys:139-146)
phaos-crypto/src/aead.rs:1-68 (encrypt:34-44, decrypt:47-59, random_nonce:63-68)
phaos-crypto/src/transcript.rs:1-27
phaos-crypto/src/identity.rs:1-65
phaos-crypto/src/lib.rs
phaos-proto/src/connection.rs:1-204 (send:80-108, recv:110-156, ack_range:158-165, is_replay:167-176, validate:183-197)
phaos-proto/src/replay.rs:1-46
phaos-proto/src/reassembly.rs:1-55
phaos-proto/src/lib.rs
phaos-cli/src/main.rs:1-160 (cmd_listen:53-62, cmd_send:64-69, cmd_bench:71-115, tcp_loopback:117-160)
phaos-cli/src/commands.rs:1-217 (all)
phaos-cli/src/lib.rs
Tests: phaos-core/tests/frame.rs:1-81, phaos-crypto/tests/handshake.rs:1-130, phaos-proto/tests/connection.rs:1-82, phaos-cli/tests/loopback.rs:1-24
Manifests: root + 4 crates Cargo.toml

## Not read

- docs/superpowers/specs/2026-12-06-phaos-design.md (only first 60 lines)
- .superpowers/sdd/*, README.md, LICENSE, .gitignore, assets/logo.png, Cargo.lock (dep versions not audited via cargo-deny/audit)
- phaos-crypto/src/handshake.rs (does not exist)
- No cargo audit / cargo deny run (network-dependent; not executed)
