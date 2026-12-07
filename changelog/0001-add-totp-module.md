# Add the `totp` module (RFC 6238), ported from `@bsv/sdk`

Status: **complete and verified.**
Worktree: `parity/ts-4.1.1` (`/Users/personal/git/rs-sdk-parity`)
Reference: `@bsv/sdk` `src/totp/totp.ts` at 4.1.1 (211 lines of logic)

## Why this was a gap

`totp` exists in the TypeScript SDK and, importantly, **existed in `@bsv/sdk` 2.4.1** —
the version this crate pins as its normative reference. Verified directly:

```
git cat-file -e 08f8c976a:packages/sdk/src/totp/index.ts   # PRESENT
```

So this was not version drift. It was a port that never happened. `totp` was added to
TypeScript in commit `2078c06a3` (2026-04-28), four months before the pinned 2.4.1.

## What was added

**`src/totp.rs`** (new). Public surface mirrors the reference's static-method class:

| Reference | Rust |
|---|---|
| `TOTP.generate(secret, options)` | `TOTP::generate(secret, &TotpOptions)` |
| `TOTP.generateSecure(...)` | `TOTP::generate_secure(...)` |
| `TOTP.validate(...)` | `TOTP::validate(...)` |
| `TOTP.validateSecure(...)` | `TOTP::validate_secure(...)` |
| `TOTPAlgorithm` union | `TotpAlgorithm` enum (`Sha1` \| `Sha256` \| `Sha512`) |
| `TOTPOptions` / `TOTPValidateOptions` | `TotpOptions` / `TotpValidateOptions` |

**`src/primitives/hash.rs`**: added `sha1_hmac`. Rust had `sha256_hmac` and
`sha512_hmac` but **no HMAC-SHA1**, which is TOTP's *default* algorithm. The new
`sha1_hmac` reuses the existing generic `hmac::<BLOCK, OUT>` construction with SHA-1's
64-byte block and 20-byte digest, so no key-pad logic was duplicated.

**`src/lib.rs`**: registered `pub mod totp` and its module overview entry.

## Semantics carried across deliberately

- **Two digit conventions.** `generate`/`validate` keep the historical **two-digit,
  unpadded** default; `generate_secure`/`validate_secure` default to **six
  zero-padded**. A caller migrating between them gets different output for the same
  input, exactly as the reference does.
- **Truncation, not padding, in the legacy path.** The code is
  `masked.to_string()` then keep the last `digits` characters. A short value is
  returned verbatim rather than zero-padded. `last_chars` implements JS
  `String.slice(-n)`, operating on `chars` so a multi-byte value is never cut
  mid-codepoint.
- **Asymmetric skew guard.** The reference pushes `counter + i` under a
  `MAX_SAFE_INTEGER` test and `counter - i` under a `>= 0` test, so the candidate
  list is asymmetric at the low end. `candidate_counters(1, 2)` yields
  `[1, 2, 0, 3]` — the `-2` entry drops but `+3` survives. Both bounds are
  reproduced, so the accepted-counter set is identical.
- **A wrong passcode is a denial, not an error.** A length mismatch after `trim()`
  returns `Ok(false)`; `Err` is reserved for invalid options or secret, so a caller
  can distinguish "denied" from "misconfigured".
- **Limits carried verbatim**: secret 1..=1024 bytes, digits 1..=10, period
  1..=86400 s, skew 0..=100. Rust's `&[u8]` and `u64` already enforce the
  reference's density, byte-range, and non-negative checks, so only the bounds that
  can actually fail remain runtime checks.

## Verification

- **22 unit tests pass**, covering all three algorithms, the two digit conventions,
  skew both directions, whitespace trimming, every documented bound, and the
  truncation helper.
- **RFC 6238 Appendix B, Table 1: 18/18 exact** (6 timestamps x 3 algorithms).
- **Cross-checked against the built `@bsv/sdk` reference** at
  `~/git/ts-stack/packages/sdk/dist` — 18/18 byte-identical to `TOTP.generateSecure`,
  and 15/15 on an earlier partial pass.
- **Independently confirmed with CPython `hmac`**, which agreed with both.

## One correction worth keeping on the record

The first draft of these tests asserted values transcribed from memory and three
failed. Rather than adjust the code to match, the values were checked three ways.
Two findings:

1. **The code was right; the transcription was wrong.** `67062674` / `99943326`
   belong to **T=1111111111**, not T=1234567890. The rows had been conflated.
2. **The RFC prose about the seed is a trap.** Appendix B says "the test token
   shared secret uses the ASCII string `12345678901234567890`", but the table's
   SHA-256 and SHA-512 rows are computed with **32-byte and 64-byte** seeds. Using
   the 20-byte seed for every mode yields plausible-looking wrong codes — for
   SHA-256 at T=1234567890 it gives `42829826` instead of `91819424`. Test
   `seed_length_is_part_of_the_vector` pins this divergence so a future reader
   cannot reintroduce it.

## Not done

- `TOTPOptions::now()` reads the system clock; no wall-clock test asserts it, to
  keep the suite deterministic.
- No attempt-counting or replay protection, matching the reference. The docs carry
  its warning that two digits give a 1-in-100 guess per period.
