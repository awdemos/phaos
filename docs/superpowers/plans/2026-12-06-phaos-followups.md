# Phaos v1.1 follow-ups (debt from v1)

Each item is a small, reviewable slice. Ordered by risk.

## F1. crypto hardening — remove `expect()` on decapsulation
`phaos-crypto/src/keys.rs` (~line 1456): `kem.decapsulate(&ct).expect(...)` panics on a malformed peer ciphertext. Replace with a `CryptoError` variant; map to `InvalidFrame`-style handling in any caller.

- [ ] Add `DecapsulationFailed` to `CryptoError`; replace `.expect()` with `?`.
- [ ] Add a test: invalid decapsulate must return an error, not panic.
- [ ] Commit: `fix(crypto): no panic on malformed KEM ciphertext`

## F2. proto debt — expose reassembly buffer + selective-ack gaps
`phaos-proto`: rx_buffer is never read by any caller; `ack_range()` only returns the high-water mark — gaps are unobservable; no ack-based drop of the retransmit queue; `replay.rs` and `reassembly.rs` are dead helpers; `new_incoming == new_outgoing`.

- [ ] Expose `rx_buffer`/`take_reassembled()` (public API) or delete the dead paths.
- [ ] Return (first_contiguous, gap_set) from ack_range; callers decide what to do with gaps.
- [ ] Drop retransmit-queue entries acked by a range ack.
- [ ] Wire `replay.rs`/`reassembly.rs` into `Connection` or remove them.
- [ ] Tests for all new behavior.
- [ ] Commit: `feat(proto): expose reassembly + selective-ack gaps + retransmit cleanup`

## F3. cli polish — split encrypt path, hardcoded constants, malformed-reply panic
`phaos-cli/src/commands.rs` + `main.rs`:
- Single `encrypt_and_wrap(...)` helper; remove `MEK_CT_LEN` / `KEM_CT_LEN` / `SENDER_X_PUB_LEN` / `NONCE_LEN` dead constants; derive lengths from actual ciphertext/nonce sizes.
- Reply decode: length-check payload before `r_nonce[..12]` slice; return `CommandError` instead of panicking.
- `p99` index for iters < 100: clamp to at least len-1 (cosmetic).
- Note in source: embedded static receiver key must never ship as a real identity.
- [ ] Commit: `refactor(cli): split encrypt path, drop dead constants, safe reply decode`

## F4. benchmarks — criterion harness + real TCP baseline stability
- Add criterion dep + `benches/criterion.rs` (or kei-style harness).
- Harness should run phaos vs TCP with identical iteration counts and report min/p50/p99/throughput.
- [ ] Commit: `chore(bench): criterion harness`

## F5. packaging — license file, .gitignore, crate metadata, README logo check
- `.gitignore` for `/target`.
- Cargo.toml metadata: authors, license = "MIT", repository, description.
- Manually open `assets/logo.png` once and confirm by eye (vision unavailable in CI).
- [ ] Commit: `docs: crate metadata + gitignore`

## F6. not v1.1: 0-RTT resumption (opt-in), identity provisioning, public internet, CI
Out of scope for this follow-up list. Document as future-work in README.
