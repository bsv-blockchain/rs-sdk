# Pre-existing test defects found while landing `totp`

Status: **diagnosed. Two are reported, not fixed — both need an owner's decision.**

Nothing here was caused by the `totp` work. Running the full suite to validate that
work exposed them, and they are worth separating from the TOTP changes so the fixes
are not buried inside a feature PR.

Baseline command, from a clean `parity/ts-4.1.1` tree:

```sh
cargo test --all-features --no-fail-fast
```

Result: **26 of 27 test binaries pass** (1,252 lib tests plus every integration
suite). One binary fails, for reasons described in defect 2 below.

---

## Defect 1 — the lib test suite did not compile at `HEAD`

`cargo check --all-features --lib` passes, so a check-only CI job reports green
while `cargo test --lib` has not built at all.

```
error[E0369]: binary operation `==` cannot be applied to type
              `Option<&[VerifiableCertificate]>`
   --> src/auth/clients/auth_fetch.rs:2307
```

The assertion needed `PartialEq`, which `VerifiableCertificate` did not implement.
Fixed in this branch with two derives — `Certificate` in `wallet/interfaces.rs` and
`VerifiableCertificate` in `auth/certificates/verifiable.rs` — because
`PublicKey` already supplies a sound manual `PartialEq` and `Point::eq` compares by
`BigNumber::cmp`.

That assertion had therefore **never executed**. Once it compiled, it passed 25/25 in
isolation but failed roughly **1 run in 10** under full-suite parallelism, so it also
carries an intermittent timing dependency worth a separate look.

**One caveat for release notes:** adding a derive is not purely additive for a
downstream crate that already implemented `PartialEq` by hand on these types.

## Defect 2 — an integration test hardcodes one machine's temp path

`tests/auth_certificate_interop.rs` resolves the reference SDK in three steps: the
`BSV_TS_SDK_PATH` environment variable, then `node_modules/@bsv/sdk`, then a
literal fallback — and that fallback is committed to the source:

```rust
// tests/auth_certificate_interop.rs:167
PathBuf::from(
    "/private/tmp/claude-501/-Users-donot-Project-Atlas/03591944-f737-4bbf-9300-4eb98375a634/scratchpad/tssdk/package",
)
```

Introduced in `adf132a` (2026-08-24). With `BSV_TS_SDK_PATH` unset and no
`node_modules/@bsv/sdk` in either checkout, the test resolves a path that exists on
exactly one machine and fails everywhere else:

```
Error: Cannot find module '/private/tmp/claude-501/.../tssdk/package/package.json'
```

So this interop assertion is silently unrunnable in any other checkout, including CI.

## The useful part: the bytes still interoperate with 4.1.1

Pointing `BSV_TS_SDK_PATH` at this machine's `@bsv/sdk` **4.1.1** checkout moved the
failure off path resolution and onto an explicit version guard in
`verify_auth_certificate_interop.mjs`:

```
Error: expected @bsv/sdk 2.4.1, got @bsv/sdk 4.1.1
```

That guard aborts **before any interoperability assertion runs** — which is why
nobody currently knows whether auth interop still holds against 4.1.1. Relaxing the
guard in a throwaway copy and re-running settled it:

```
TS 2.4.1 accepted Rust certificate signatures and preserved every Rust auth envelope
EXIT=0
```

**Every Rust certificate signature was accepted byte-exactly by `@bsv/sdk` 4.1.1.**
The pinned baseline is stale in its *metadata*, not in its *bytes*, at least for the
certificate and auth-envelope path. (The success string still prints "2.4.1"; that is
cosmetic text, not a measured value.)

## Recommended follow-up, not attempted here

1. Replace the literal fallback with a search plus an actionable error naming
   `BSV_TS_SDK_PATH`, so the test fails loudly rather than silently skipping.
2. Decide the normative version, then express the guard as an accepted range rather
   than a single literal, so a refresh is a policy edit instead of a code edit.
3. Regenerate `test-vectors/` and `tests/vectors/` against 4.1.1. Given the probe
   above, this should be a metadata refresh rather than a re-derivation of expected
   bytes — but it needs to be run to be known.

Version and baseline policy is a judgement call for a maintainer, which is why these
two defects are reported here rather than folded into a feature branch.
