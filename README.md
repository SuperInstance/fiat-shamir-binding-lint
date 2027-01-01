# fiat-shamir-binding-lint

**A transcript-binding hygiene lint for Fiat-Shamir transcripts.**

In March 2026, OtterSec published "Unfaithful claims: breaking 6 zkVMs": in
Jolt, Nexus, Cairo-M, Ceno, Expander and Binius64, public-claim data was not
always bound into the Fiat-Shamir transcript *before* the challenges that
depended on it were derived. That turns a statement value into an
attacker-controlled variable, and lets an attacker "prove" things that are
mathematically impossible.

This crate is the estate's answer to that failure mode: it re-derives the
transcript's domain-separated SHA-256 hash chain from a canonical encoding and
refuses any transcript where a public value is absorbed after the challenge
that depends on it.

## What it certifies — and what it does not

It certifies transcript **binding hygiene** on one named, house-authored,
frozen spec: `fsb1/house/toy-v1`.

It does **not** certify proof-system soundness, prover honesty, or real-zkVM
security. A `Bound` verdict on a toy transcript does not transfer to Jolt,
SP1, RISC Zero or any other real zkVM. The six-system break is OtterSec's
disclosure, labeled as such, and was not re-verified here.

## Example

```rust
use fiat_shamir_binding_lint::{lint_bytes, Builder, LintVerdict};

// An honest toy transcript: every public claim is absorbed before r1 and r2.
let mut b = Builder::new();
b.absorb("program-digest", &[0u8; 32]);
b.absorb("public-inputs", b"toy-inputs");
b.absorb("public-outputs", &47u64.to_le_bytes());
b.absorb("verifier-key", &[0u8; 32]);
b.absorb("g1", &[13u64.to_le_bytes(), 21u64.to_le_bytes()].concat());
b.squeeze("r1");
b.absorb("g2", &[0u8; 16]);
b.squeeze("r2");
let report = lint_bytes(&b.to_bytes());
assert_eq!(report.verdict, LintVerdict::Bound);

// The OtterSec pattern: public-outputs absorbed AFTER r1 -> refused.
let mut late = Builder::new();
late.absorb("program-digest", &[0u8; 32]);
late.absorb("public-inputs", b"toy-inputs");
late.absorb("verifier-key", &[0u8; 32]);
late.absorb("g1", &[0u8; 16]);
late.squeeze("r1");
late.absorb("public-outputs", &48u64.to_le_bytes());
late.absorb("g2", &[0u8; 16]);
late.squeeze("r2");
let report = lint_bytes(&late.to_bytes());
assert_eq!(report.verdict, LintVerdict::UnboundPublicClaim);
assert!(report.render().contains("NOT proof-system soundness"));
```

## Verdicts

The vocabulary is sealed at four. No wire code asserts soundness.

| verdict | meaning | honest-core |
|---|---|---|
| `Bound` | every public claim bound before every dependent challenge; order fixed; chain consistent | `Accept` |
| `UnboundPublicClaim` | a public claim is missing, empty or late, or a stored challenge does not match re-derivation | `Refuse(Inconsistent)` |
| `OrderAmbiguous` | the binding order cannot be uniquely determined | `Inconclusive` |
| `CouldNotLook` | malformed bytes or an unknown spec id | `CouldNotLook` |

## Composition

- `honest-core` =0.1.2 — the closed `Verdict`/`Refusal` vocabulary, the typed
  `Cert`, the domain-separated SHA-256.
- `manifest-audit-verifier` =0.1.1 — MAV2 pins of the frozen spec, the fixture
  corpus and the organ registry snapshot.
- `receipt-ledger` =0.2.3 — one hash-chained receipt per lint decision.
- `determinism-cert` =0.2.0 — a bitwise cert-envelope proving two lint runs
  are byte-identical; the stored verdict is re-derived, never trusted.
- `constraint-vacuity-lint` =0.1.0 (dev) — the lint's own rules are checked
  non-vacuous: every rule ships a fixture that fires it.

Zero third-party dependencies.

## Honest limits

- The corpus is 24 house-built toy transcripts, not real zkVM transcripts.
- The spec is a frozen house spec, not a published standard. Academic papers
  under-specify Fiat-Shamir, which is exactly why the spec here is written
  down and pinned.
- A correctly-ordered transcript with a false claim reads `Bound`: hygiene is
  not truth. The frozen fixture `f05-t1-consistent-false` is that case, kept
  on purpose.

## License

MIT OR Apache-2.0 — see `LICENSE-MIT` and `LICENSE-APACHE`.