# Add TS-differential parity harness for the `totp` module

Status: **complete and verified.**
Depends on: `0001-add-totp-module.md`

## Why a differential harness, not just unit tests

The 22 unit tests in `src/totp.rs` are self-consistent, which is exactly the weak
point: a test that compares Rust against values Rust itself produced proves only
arithmetic, never interoperability. This harness compares Rust against bytes the
**TypeScript reference emitted**.

## What was added

**`tests/vectors/gen_totp_parity.mjs`** — generator that `require`s the real built
reference dist, matching the existing `gen_auth_certificate_interop.mjs`
convention. Emits `tests/vectors/totp_ts_parity.json`: 55 generation cases,
28 validation cases, 7 rejection cases. Deterministic — no `Date.now()`, no
randomness — and it records its own provenance (`package`, `version`, `module`,
`deterministic`) so a refresh cannot silently change the oracle.

Generated against **`@bsv/sdk@4.1.1`**.

**`tests/totp_ts_parity.rs`** — 6 tests consuming the corpus:

| Test | Pins |
|---|---|
| `corpus_is_attributed_to_the_reference` | oracle identity and determinism |
| `generation_matches_the_reference` | all 55 cases, both digit conventions |
| `legacy_path_truncates_where_secure_path_pads` | the unpadded/zero-padded split |
| `validation_verdicts_match_the_reference` | all 28 verdicts |
| `rejection_messages_state_the_same_bounds_as_the_reference` | error text, byte-exact |
| `algorithm_set_is_closed_in_rust_and_rejected_at_parse` | closed-set behaviour |

## The probe case had to be *found*, not chosen

The legacy path truncates without padding; the secure path pads to width. Those
two conventions produce **identical output for almost every input** — they differ
only when the truncated counter's decimal form is shorter than the requested
width. A hand-picked vector would therefore have proven nothing.

The generator searches the timestamp space for such a case and emits it with a
`note` field explaining what it proves. Found at `timestamp: 17400000`:

- legacy: `"591651"` — 6 characters, unpadded
- secure: `"00591651"` — zero-padded to 8

`legacy_path_truncates_where_secure_path_pads` asserts the length relation, that
both derive from the same value (`secure.ends_with(legacy)`), and that the two
conventions genuinely diverge.

## Error text is byte-identical

The corpus records the reference's exact messages, so the Rust `Display`
impls were checked against them rather than merely checked for failure:

```
TOTP digits must be an integer between 1 and 10.
TOTP period must be an integer between 1 and 86400 seconds.
TOTP skew must be an integer between 0 and 100.
TOTP secret must contain between 1 and 1024 bytes.
TOTP algorithm must be SHA-1, SHA-256, or SHA-512.
```

The Rust messages match character for character, so an operator sees the same
wording whichever implementation failed. One deliberate asymmetry: the reference
throws `TypeError` for an unknown algorithm at runtime, while Rust models the
algorithm as a closed enum, so the bad state is unrepresentable and only
`TotpAlgorithm::parse` can reject — tested as such.

## Validation cases carry their own context

Each validate case embeds its `secret`, `algorithm`, `timestamp` and `digits`,
so the Rust side never assumes them. A future edit to the generator cannot
quietly shift the semantics underneath the test.

## Result

**6/6 pass on the first run**, alongside the 22 unit and 2 doc tests from
`0001`. Combined with the RFC 6238 cross-check, the TOTP port is now verified
against three independent oracles: the published RFC, CPython `hmac`, and the
TypeScript reference implementation.

## Reproducing

```sh
node tests/vectors/gen_totp_parity.mjs ~/git/ts-stack/packages/sdk
cargo test --all-features --test totp_ts_parity
```
