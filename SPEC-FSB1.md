# SPEC-FSB1 — house-authored Fiat-Shamir transcript binding spec v1

Status: FROZEN before first test (see PRE-REGISTRATION.md sha256 sidecar).
Author: house (SuperInstance research line). This spec is NOT inferred from any
paper. OtterSec's diagnosis of the six-zkVM break is "Academic papers don't
specify Fiat-Shamir" ("Unfaithful claims: breaking 6 zkVMs", Himanshu Sheoran,
Valter Wik, 2026-03-03, https://osec.io/blog/zkvms-unfaithful-claims/ —
[search-extract] in the frontier note; the six-system claim is OtterSec's own
and is NOT re-verified here). This spec exists so the lint has a NAMED, frozen
notion of binding hygiene to check against.

Spec id: `fsb1/house/toy-v1`. This id is a HOUSE TOY namespace, globally unique
by house authorship. It is not a production transcript spec. A real zkVM MUST
NOT reuse this id; the lint's verdicts on this spec do not transfer to Jolt,
SP1, RISC Zero, Nexus, Cairo-M, Ceno, Expander, Binius64, or any real system.

## 1. Canonical encoding (FSB1)

Binary, little-endian, length-prefixed, no floats, no padding.

```
magic        : 4 bytes, exactly "FSB1"
spec_id      : u16 LE length (1..=128) + UTF-8 bytes
event_count  : u16 LE, 1..=64
events       : event_count events, in order
```

Each event:

```
tag          : u8, 0x01 = Absorb, 0x02 = Squeeze (any other tag is malformed)
label        : u16 LE length (1..=64) + bytes; every byte in 0x20..=0x7E
               (printable ASCII; zero-length labels are malformed)
Absorb value : u32 LE length (0..=4096) + bytes
Squeeze      : exactly 32 bytes (the stored challenge)
```

Strict reader: any length violation, unknown tag, non-ASCII label byte,
event_count outside 1..=64, or trailing bytes after the last event is
MALFORMED. Malformed input is `CouldNotLook`, never a binding verdict.

## 2. Domain-separated hash chain (SHA-256, FIPS 180-4)

All hashes are SHA-256. `lp16(x)` = u16 LE length + bytes; `lp32(x)` = u32 LE
length + bytes. `H(...)` = SHA-256 of the concatenation. Domains are distinct
byte strings; no domain is a prefix of another's usage.

```
state_0              = H("fsb1/v1/state"     || spec_id_bytes)
Absorb(label,value)  : state' = H("fsb1/v1/absorb"    || state || lp16(label) || lp32(value))
Squeeze(label)       : challenge = H("fsb1/v1/challenge" || lp16(label) || state)
                       state' = H("fsb1/v1/squeeze"   || state || lp16(label) || challenge)
```

Re-derivation runs from state_0 over ALL events in order. A Squeeze event's
stored 32 bytes MUST equal the re-derived challenge at that position.

## 3. Statement declarations (the named public surface)

Required public claim labels, each absorbed EXACTLY ONCE with a NON-EMPTY
value:

```
program-digest   public-inputs   public-outputs   verifier-key
```

Challenge labels, fixed order, each squeezed EXACTLY ONCE:

```
r1   r2
```

UNIVERSAL DEPENDENCY (the conservative OtterSec rule): every challenge depends
on every public claim. Therefore every required public claim MUST be absorbed
strictly BEFORE every challenge squeeze. Other Absorb labels are prover
messages; they may appear anywhere but MUST NOT collide with a public claim
label or a challenge label (one namespace per role).

## 4. Checks and verdicts (closed vocabulary)

Checks (each names its findings):

```
Decode            strict FSB1 decode (malformed -> CouldNotLook)
SpecKnown         spec_id == fsb1/house/toy-v1 (unknown -> CouldNotLook)
PublicPresence    each required public label absorbed >= 1 (missing -> Unbound)
PublicValueNonEmpty  required public value non-empty (empty -> Unbound)
PublicUnique      each required public label absorbed exactly once (dup -> Ambiguous)
ChallengeUnique   each challenge label squeezed exactly once (missing/dup -> Ambiguous)
ChallengeOrder    challenge squeezes appear in declared order [r1, r2] (else -> Ambiguous)
BindingOrder      every public absorb index < every challenge squeeze index (else -> Unbound)
LabelNamespace    no absorb label is a challenge label and vice versa (else -> Ambiguous)
ChainReDerivation stored challenge == re-derived challenge (mismatch -> Unbound)
```

Verdicts and their honest-core mapping (sealed enum, exactly four):

```
Bound               -> Verdict::Accept
UnboundPublicClaim  -> Verdict::Refuse { why: Refusal::Inconsistent, cert }
OrderAmbiguous      -> Verdict::Inconclusive   (never an acceptance)
CouldNotLook        -> Verdict::CouldNotLook
```

`UnboundPublicClaim` covers, explicitly: a required public claim that is
missing, empty, or absorbed at/after a challenge that depends on it, OR a
stored challenge that does not match re-derivation (`ChainReDerivation`
finding). The latter means the challenge does not bind the PRESENTED
transcript data — which may be a public claim OR a prover message OR corrupted
challenge storage. The finding names the exact check and challenge label, so a
downstream reader never has to guess which. This semantic breadth is disclosed
here because the verdict vocabulary is fixed at four by the task brief.

`OrderAmbiguous` means the binding order cannot be uniquely determined
(duplicate public absorb — regardless of whether the duplicate values differ,
missing/duplicate/out-of-order challenge, label-namespace collision). It is
never an acceptance.

Frozen precedence: CouldNotLook > UnboundPublicClaim > OrderAmbiguous > Bound.
ALL findings are listed regardless of which verdict wins.

## 5. Mandatory boundary (every rendered report)

Every report ends with this exact boundary line:

```
Certifies transcript binding hygiene on spec fsb1/house/toy-v1 only. NOT proof-system soundness. NOT zkVM security. Toy fixtures do not transfer to Jolt/SP1/RISC Zero or any real zkVM.
```

The lint NEVER asserts proof-system soundness, prover honesty, or real-zkVM
security. A `Bound` verdict on a toy transcript says the transcript binds its
public claims in the spec's order with a consistent hash chain — nothing more.
A consistent transcript for a FALSE statement can be `Bound` (hygiene) while a
 toy verifier rejects the statement; that separation is a named negative in
the kill corpus, not a defect.

## 6. Toy fixture parameters (house-built, frozen)

Toy sumcheck over the Mersenne-31 field p = 2^31 - 1 = 2147483647 (toy; NOT a
security parameter). Public multilinear f(x1,x2) = a + b*x1 + c*x2 + d*x1*x2
with house coefficients a=3, b=5, c=7, d=11. True sum T = 4a+2b+2c+d = 47.
Forged impossible claim S' = 48.

```
program-digest value : SHA-256(b"toy-sumcheck-program/v1")   (32 bytes)
public-inputs value  : b"a=3,b=5,c=7,d=11"                  (ASCII)
public-outputs value : u64 LE of the claimed sum S
verifier-key value   : SHA-256(b"toy-verifier-key/v1")       (32 bytes)
g1 value             : two u64 LE coeffs [2a+c, 2b+d] = [13, 21]
g2 value             : two u64 LE coeffs [a+b*r1 mod p, c+d*r1 mod p]
challenge reduction  : r = u64::from_le_bytes(digest[0..8]) mod p  (toy)
```

Toy FRI-style fixtures reuse the same encoding/labels with commitment/fold
prover messages and an evaluation claim as public-outputs.

The buggy toy verifier V_late checks the sumcheck chain and stored challenges
but NEVER checks g1(0)+g1(1) == S and absorbs public-outputs AFTER r1; it
accepts a forged impossible claim. The correct V_bound absorbs S before r1 and
checks g1(0)+g1(1) == S; it rejects the forgery. Both are house-built toys in
the test harness, disclosed as toys; they are NOT real zkVM verifiers.
