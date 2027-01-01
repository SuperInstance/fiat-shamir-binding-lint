# PRE-REGISTRATION ERRATUM 1 — fiat-shamir-binding-lint 0.1.0

Issued 2027-01-01 (UTC) by root, BEFORE the final gate run. The original
`PRE-REGISTRATION.md` (sha256
`2b8e8b055b7aab1bb32cb1bb8a3e90dc77c6534fce0ee10c984ba980591f0250`) and
`SPEC-FSB1.md` (sha256
`a75b9ae86656d6dd74bd7dc7f66787dd213e06ce0f88d5527fd81f7da81330ff`) are
untouched. No frozen kill was re-tuned.

## What changed after the freeze

The building lane was interrupted by an upstream provider quota failure after
the source was written but before the kill battery, the README, the RESULTS
file and the license files existed. Root completed those. Two changes to the
tree therefore post-date the freeze:

1. **`tests/kill.rs` was written by root** (the frozen kill battery itself).
   Its expectations are exactly the frozen kills: K-A 4/4, K-B 1 named + 32
   mutants, K-C 24/24, the 8-mutant prover-message battery, the 24-fixture
   conformance corpus, the byte-for-byte Builder reproduction, and the
   anti-vacuity meta-lint (`Clean` with every witness present; D1
   `NoConstructibleFailureMode` with one witness removed). No denominator was
   changed to make a test pass.
2. **`cargo fmt` normalization of the source tree.** The lane was interrupted
   before `cargo fmt --check` was run, so `src/chain.rs`, `src/codec.rs` and
   others were not rustfmt-clean. The normalization is formatting-only: it
   changes no token, no value, no byte of behaviour.

A first gate run showed one clippy error in the root-written test file
(`this assertion is always true`, in a mapping check that asserted nothing).
Root rewrote that test so that it actually asserts the finding-kind to
verdict mapping over all 24 fixtures. The rewrite strengthens the check; it
does not weaken any frozen kill.

## Why this is an erratum and not a re-tune

No frozen expectation changed. The kill thresholds, denominators, fixture
table, verdict table and spec bytes are identical to the freeze. The post-freeze
edits are (a) the test battery implementing the frozen kills and (b)
formatting. Both are re-verified by the full gate below.

## Verification after this erratum

- `cargo test --locked` (stable): 10/10 kill tests, 0/0 library unit tests.
- `cargo +1.75.0 test --locked`: the same 10/10.
- README + library doctests: 2/2.
- `cargo build --locked --no-default-features` (no_std leg): ok.
- `cargo +1.75.0 test --locked --no-default-features`: ok.
- `cargo +1.101.0 clippy --all-targets --locked -- -D warnings`: clean.
- `cargo fmt --check`: clean.
- `PRE-REGISTRATION.sha256` and `SPEC-FSB1.sha256` re-checked unchanged.