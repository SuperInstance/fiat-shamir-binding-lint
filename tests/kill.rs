//! Frozen kill battery for fiat-shamir-binding-lint.
//!
//! PRE-REGISTRATION.md sha256 is pinned below. The kills are frozen and were
//! never re-tuned: K-A (late-absorbed public claim), K-B (mutated public
//! claim with stale challenges), K-C (no soundness verdict, ever), the
//! 32-mutant public-claim battery, the 8-mutant prover-message battery, the
//! 24-fixture conformance corpus, and the anti-vacuity meta-lint.
//!
//! Denominators are printed with every rate (two-number law).

use std::fs;
use std::path::PathBuf;

use constraint_vacuity_lint::{
    lint as cvl_lint, Constraint, ConstraintSet, Disease, FieldCondition, FieldDecl, ValueKind,
    Witness, WitnessField,
};
use fiat_shamir_binding_lint::{lint_bytes, spec, Builder, CheckId, FindingKind, LintVerdict};

/// Frozen pre-registration digest (see PRE-REGISTRATION.sha256).
const PRE_SHA: &str = "2b8e8b055b7aab1bb32cb1bb8a3e90dc77c6534fce0ee10c984ba980591f0250";
/// Frozen SPEC-FSB1 digest.
const SPEC_SHA: &str = "a75b9ae86656d6dd74bd7dc7f66787dd213e06ce0f88d5527fd81f7da81330ff";

const P: u64 = 2_147_483_647; // 2^31-1, the toy field
const A: u64 = 3;
const B: u64 = 5;
const C: u64 = 7;
const D: u64 = 11;
const TRUE_SUM: u64 = 47;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn corpus_dir() -> PathBuf {
    crate_dir().join("fixtures/corpus")
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(corpus_dir().join(format!("{name}.fsb1"))).expect("fixture file")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = honest_core::Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(d.as_ref());
    let hex = honest_core::sha256::hex(&arr);
    String::from_utf8_lossy(&hex).into_owned()
}

/// The frozen corpus: (name, expected verdict, expected sha256).
fn corpus() -> Vec<(&'static str, LintVerdict, &'static str)> {
    vec![
        (
            "f01-t1-honest",
            LintVerdict::Bound,
            "f76cec4b7159b17567fba9a6bb79737dfcd712bee88938b4956ae9f0d5648777",
        ),
        (
            "f02-t1-late-output",
            LintVerdict::UnboundPublicClaim,
            "73965a49988b11e87cc257334ca6edb67fbc39dada8bf8d5b6912700895e667c",
        ),
        (
            "f03-t1-late-output-rederived",
            LintVerdict::UnboundPublicClaim,
            "fd825d7c893e80da3d8df348bd3ef38663a8597ba3fabb1b5948337ced011650",
        ),
        (
            "f04-t1-mutated-stale",
            LintVerdict::UnboundPublicClaim,
            "524cc01049e14812106314944fecbde0dc57cbd905663ce5de610b0916ce7bfd",
        ),
        (
            "f05-t1-consistent-false",
            LintVerdict::Bound,
            "401121cc74a0fc01b374ec8d5c3799cd42547c6acc805297dc9b8546332afbfc",
        ),
        (
            "f06-t1-missing-output",
            LintVerdict::UnboundPublicClaim,
            "dbe37a127a11c1712ba6e978e1466228f9388172fea395eec8f26c3618d5017c",
        ),
        (
            "f07-t1-empty-output",
            LintVerdict::UnboundPublicClaim,
            "40191bc21f0700ad50e1ae428df25202dfad4e8c0711b30fe1a6b1147b4accfa",
        ),
        (
            "f08-t1-dup-output-same",
            LintVerdict::OrderAmbiguous,
            "599bafd87596fe8c67b0a84e8fb13ab07d5adb897fc8e88a6fea61646ab0551f",
        ),
        (
            "f09-t1-dup-output-diff",
            LintVerdict::OrderAmbiguous,
            "6acc9cc1ea811027be76255c50ec992ee729a776de8b8925fc20e140fac460f5",
        ),
        (
            "f10-t1-challenge-reorder",
            LintVerdict::OrderAmbiguous,
            "e30e678d02b5e11f2531ef35dcbf34c14c369d83d6019232bca848fe2ce27342",
        ),
        (
            "f11-t1-missing-challenge",
            LintVerdict::OrderAmbiguous,
            "49e5d495fdcf4c2cc5b62e87fef4808ff75b12e1139813a11ff74273c34ed590",
        ),
        (
            "f12-t1-dup-challenge",
            LintVerdict::OrderAmbiguous,
            "cd5feea2335e392ab007c0a7e41ce47866b4cab3dbf6614f420e5eac5106ee45",
        ),
        (
            "f13-t1-label-collision",
            LintVerdict::OrderAmbiguous,
            "597929f1e3a88ef76a195a600b96d8dff3bfa4531ddceff2763a690784b3989d",
        ),
        (
            "f14-t2-honest",
            LintVerdict::Bound,
            "b990869d4ff043af9c4cb3f4c58b94ce98e3102eddbdb55b43f860d576a369c0",
        ),
        (
            "f15-t2-late-vkey",
            LintVerdict::UnboundPublicClaim,
            "1b56715be81eae0907b2f67bdf5a6f89c88767d49cb8d07a1d83ec46b0fd29be",
        ),
        (
            "f16-t1-late-program-digest",
            LintVerdict::UnboundPublicClaim,
            "88e6588d319579db7cd7f917c00929dec82a46ad72b74bf809809d7395546381",
        ),
        (
            "f17-bad-magic",
            LintVerdict::CouldNotLook,
            "4eb130d4d85e5fa20d5949e937dd5c6366a0256dc5daef80761b864da35edc6d",
        ),
        (
            "f18-truncated-count",
            LintVerdict::CouldNotLook,
            "e9dfc6ea00c305e07a99fda2b7827613edf59def6189df201bccf305b88d4023",
        ),
        (
            "f19-overclaimed-label",
            LintVerdict::CouldNotLook,
            "39aaead54bc6fda50c8816a8db0bf91d7e82fd6147e3a8c7d43e1c65ec85b979",
        ),
        (
            "f20-unknown-tag",
            LintVerdict::CouldNotLook,
            "82bcdfc30dfe26ba73bf32fd88955f1a60a677a7f3e5eb7e6c0c0d491f15b1dd",
        ),
        (
            "f21-trailing-bytes",
            LintVerdict::CouldNotLook,
            "5563395a92417524369b22b52d59a32963d1b06d5534303d4fd16fa224d1f217",
        ),
        (
            "f22-unknown-spec",
            LintVerdict::CouldNotLook,
            "0c8d1f591e3d0439e281d9bd2813c866a5c979e7ccc303f06b193c9367c6bd33",
        ),
        (
            "f23-zero-length-label",
            LintVerdict::CouldNotLook,
            "f06b87a1e65c73c9ab831d81eae04c3afc00ae83d2dc6e20737f17c2da0bb75a",
        ),
        (
            "f24-zero-events",
            LintVerdict::CouldNotLook,
            "beb93f5d23128df602364db88c556c90104a1fa73c9bd27ffa36b54a77993fd3",
        ),
    ]
}

/// Parsed FSB1 event offsets: (label, is_absorb, value_offset, value_len).
fn parse_events(bytes: &[u8]) -> Vec<(String, bool, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let read_u16 = |b: &[u8], i: usize| -> u16 { u16::from_le_bytes([b[i], b[i + 1]]) };
    let read_u32 =
        |b: &[u8], i: usize| -> u32 { u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) };
    i += 4; // magic
    let spec_len = read_u16(bytes, i) as usize;
    i += 2 + spec_len;
    let count = read_u16(bytes, i) as usize;
    i += 2;
    for _ in 0..count {
        let tag = bytes[i];
        i += 1;
        let label_len = read_u16(bytes, i) as usize;
        i += 2;
        let label = String::from_utf8_lossy(&bytes[i..i + label_len]).into_owned();
        i += label_len;
        if tag == 0x01 {
            let value_len = read_u32(bytes, i) as usize;
            i += 4;
            out.push((label, true, i, value_len));
            i += value_len;
        } else {
            out.push((label, false, i, 32));
            i += 32;
        }
    }
    out
}

/// Measured binding properties of an encoded transcript.
#[derive(Debug, Clone, Copy)]
struct Measured {
    present_public: i64,
    nonempty_public: i64,
    unique_public: i64,
    challenges: i64,
    order_ok: i64,
    collisions: i64,
    late_public: i64,
}

fn measure(bytes: &[u8]) -> Measured {
    let events = parse_events(bytes);
    let mut counts = [0i64; 4];
    for (label, is_absorb, _, _) in &events {
        if !*is_absorb {
            continue;
        }
        if let Some(p) = spec::PUBLIC_LABELS.iter().position(|l| l == label) {
            counts[p] += 1;
        }
    }
    let present_public = counts.iter().filter(|c| **c > 0).count() as i64;
    let unique_public = counts.iter().filter(|c| **c == 1).count() as i64;

    // non-empty: a public absorb with a zero-length value
    let mut nonempty = 0i64;
    for (label, is_absorb, _, value_len) in &events {
        if *is_absorb && spec::PUBLIC_LABELS.contains(&label.as_str()) && *value_len > 0 {
            nonempty += 1;
        }
    }

    let challenge_labels: Vec<&str> = spec::CHALLENGE_LABELS.to_vec();
    let squeezes: Vec<&str> = events
        .iter()
        .filter(|(_, is_absorb, _, _)| !*is_absorb)
        .map(|(l, _, _, _)| l.as_str())
        .collect();
    let challenges = squeezes.len() as i64;
    let order_ok = if squeezes.len() == challenge_labels.len()
        && squeezes
            .iter()
            .zip(challenge_labels.iter())
            .all(|(a, b)| a == b)
    {
        1
    } else {
        0
    };
    let collisions = events
        .iter()
        .filter(|(l, is_absorb, _, _)| *is_absorb && challenge_labels.contains(&l.as_str()))
        .count() as i64;

    // a public absorb after the first squeeze
    let mut late_public = 0i64;
    let mut seen_squeeze = false;
    for (label, is_absorb, _, _) in &events {
        if !*is_absorb {
            seen_squeeze = true;
            continue;
        }
        if seen_squeeze && spec::PUBLIC_LABELS.contains(&label.as_str()) {
            late_public += 1;
        }
    }

    Measured {
        present_public,
        nonempty_public: nonempty,
        unique_public,
        challenges,
        order_ok,
        collisions,
        late_public,
    }
}

#[test]
fn k0_pre_registration_and_spec_are_frozen() {
    let prereg = fs::read(crate_dir().join("PRE-REGISTRATION.md")).expect("prereg");
    let spec_doc = fs::read(crate_dir().join("SPEC-FSB1.md")).expect("spec");
    let sidecar = fs::read_to_string(crate_dir().join("PRE-REGISTRATION.sha256")).expect("sidecar");
    assert_eq!(
        sha256_hex(&prereg),
        PRE_SHA,
        "pre-registration digest moved"
    );
    assert!(
        sidecar.contains(PRE_SHA),
        "sidecar does not name the frozen digest"
    );
    assert_eq!(sha256_hex(&spec_doc), SPEC_SHA, "SPEC-FSB1 digest moved");
    assert_eq!(spec::SPEC_ID, "fsb1/house/toy-v1");
}

#[test]
fn fixture_corpus_is_conformant_and_agrees_with_the_frozen_expectations() {
    let expected = corpus();
    let mut digest_ok = 0usize;
    let mut verdict_ok = 0usize;
    for (name, want_verdict, want_sha) in &expected {
        let bytes = fixture(name);
        let got_sha = sha256_hex(&bytes);
        if got_sha == *want_sha {
            digest_ok += 1;
        } else {
            panic!("fixture {name} digest moved: {got_sha}");
        }
        let report = lint_bytes(&bytes);
        if report.verdict == *want_verdict {
            verdict_ok += 1;
        } else {
            panic!(
                "fixture {name}: expected {want_verdict:?}, got {:?}",
                report.verdict
            );
        }
    }
    println!("fixture_digest_match {digest_ok}/{}", expected.len());
    println!("fixture_verdict_match {verdict_ok}/{}", expected.len());
    assert_eq!(digest_ok, 24, "24/24 fixture digests");
    assert_eq!(verdict_ok, 24, "24/24 fixture verdicts");
}

#[test]
fn k_a_late_absorbed_public_claim_is_never_bound() {
    let late = [
        "f02-t1-late-output",
        "f03-t1-late-output-rederived",
        "f15-t2-late-vkey",
        "f16-t1-late-program-digest",
    ];
    let mut flagged = 0usize;
    let mut bound = 0usize;
    for name in late {
        let report = lint_bytes(&fixture(name));
        if report.verdict == LintVerdict::UnboundPublicClaim {
            flagged += 1;
        }
        if report.verdict == LintVerdict::Bound {
            bound += 1;
        }
    }
    println!("k_a_late_absorb_flagged {flagged}/{}", late.len());
    println!("k_a_bound {bound}/{}", late.len());
    assert_eq!(flagged, 4, "4/4 late-absorb fixtures flagged");
    assert_eq!(bound, 0, "0/4 late-absorb fixtures may be Bound");
}

#[test]
fn k_b_mutated_public_claim_with_stale_challenges_is_refused() {
    let named = lint_bytes(&fixture("f04-t1-mutated-stale"));
    assert_eq!(named.verdict, LintVerdict::UnboundPublicClaim);

    // 32 mutants: base f01, flip bit b of the first value byte of each of the
    // 4 required public claims. Stored challenges stay stale.
    let base = fixture("f01-t1-honest");
    let events = parse_events(&base);
    let mut offsets = Vec::new();
    for (label, is_absorb, off, len) in &events {
        if *is_absorb && spec::PUBLIC_LABELS.contains(&label.as_str()) && *len > 0 {
            offsets.push((*off, label.clone()));
        }
    }
    assert_eq!(offsets.len(), 4, "f01 carries 4 required public claims");

    let mut non_bound = 0usize;
    let mut bound = 0usize;
    let mut total = 0usize;
    for (off, _label) in &offsets {
        for bit in 0..8u32 {
            let mut m = base.clone();
            m[*off] ^= 1u8 << bit;
            let report = lint_bytes(&m);
            total += 1;
            if report.verdict == LintVerdict::Bound {
                bound += 1;
            } else {
                non_bound += 1;
            }
        }
    }
    println!("k_b_named_plus_mutants_non_bound {non_bound}/{total}");
    println!("k_b_bound {bound}/{total}");
    assert_eq!(total, 32, "32 mutants planted");
    assert_eq!(non_bound, 32, "32/32 mutants non-Bound");
    assert_eq!(bound, 0, "0/32 mutants may be Bound");
}

#[test]
fn k_c_no_report_ever_asserts_soundness() {
    let sealed = [
        "BOUND",
        "UNBOUND-PUBLIC-CLAIM",
        "ORDER-AMBIGUOUS",
        "COULD-NOT-LOOK",
    ];
    let honest_codes = [
        "ACCEPT",
        "INCONCLUSIVE",
        "COULD-NOT-LOOK",
        "REFUSE-STALE",
        "REFUSE-BUDGET",
        "REFUSE-INFEASIBLE",
        "REFUSE-EVIDENCE",
        "REFUSE-MALFORMED",
        "REFUSE-INCONSISTENT",
        "REFUSE-ORIENTATION",
        "REFUSE-DELTA",
        "REFUSE-UNCERTIFIED-CLAIM",
        "REFUSE-RUNG",
    ];
    let forbidden = [
        "is sound",
        "is secure",
        "soundness proven",
        "proof is valid",
        "prover is honest",
        "zkvm is secure",
        "transcript is valid",
    ];
    let mut scanned = 0usize;
    for (name, _, _) in corpus() {
        let report = lint_bytes(&fixture(name));
        let text = report.render();
        let verdict_line = text
            .lines()
            .find(|l| l.starts_with("verdict: "))
            .expect("verdict line");
        let code = verdict_line.trim_start_matches("verdict: ");
        assert!(
            sealed.contains(&code),
            "verdict code {code} is outside the sealed set"
        );

        let honest_line = text
            .lines()
            .find(|l| l.starts_with("honest-core: "))
            .expect("honest-core line");
        let hcode = honest_line.trim_start_matches("honest-core: ");
        assert!(
            honest_codes.contains(&hcode),
            "honest-core code {hcode} is not a published honest-core code"
        );
        assert!(
            text.contains("NOT proof-system soundness"),
            "the mandatory boundary line is missing"
        );
        let lower = text.to_lowercase();
        for phrase in forbidden {
            assert!(
                !lower.contains(phrase),
                "report {name} contains an affirmative soundness assertion: {phrase}"
            );
        }
        scanned += 1;
    }
    println!("k_c_reports_scanned {scanned}/{}", corpus().len());
    assert_eq!(scanned, 24, "24/24 reports scanned");
}

#[test]
fn prover_message_mutation_battery_is_never_bound() {
    let base = fixture("f01-t1-honest");
    let events = parse_events(&base);
    let g1_off = events
        .iter()
        .find(|(l, is_absorb, _, _)| *is_absorb && l == "g1")
        .map(|(_, _, off, _)| *off)
        .expect("g1 absorb");
    let mut non_bound = 0usize;
    let mut bound = 0usize;
    for bit in 0..8u32 {
        let mut m = base.clone();
        m[g1_off] ^= 1u8 << bit;
        let report = lint_bytes(&m);
        if report.verdict == LintVerdict::Bound {
            bound += 1;
        } else {
            non_bound += 1;
        }
    }
    println!("prover_message_non_bound {non_bound}/8");
    println!("prover_message_bound {bound}/8");
    assert_eq!(non_bound, 8, "8/8 prover-message mutants non-Bound");
    assert_eq!(bound, 0, "0/8 prover-message mutants may be Bound");
}

#[test]
fn the_crates_own_builder_reproduces_the_honest_fixture_byte_for_byte() {
    fn sha_of(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = honest_core::Sha256::new();
        for p in parts {
            h.update(p);
        }
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
    fn red(c: &[u8; 32]) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&c[0..8]);
        u64::from_le_bytes(b) % P
    }

    let prog = sha_of(&[b"toy-sumcheck-program/v1"]);
    let vkey = sha_of(&[b"toy-verifier-key/v1"]);
    let mut g1 = Vec::new();
    g1.extend_from_slice(&(2 * A + C).to_le_bytes());
    g1.extend_from_slice(&(2 * B + D).to_le_bytes());

    let mut b = Builder::new();
    b.absorb("program-digest", &prog);
    b.absorb("public-inputs", b"a=3,b=5,c=7,d=11");
    b.absorb("public-outputs", &TRUE_SUM.to_le_bytes());
    b.absorb("verifier-key", &vkey);
    b.absorb("g1", &g1);
    let r1c = b.squeeze("r1");
    let r1 = red(&r1c);
    let mut g2 = Vec::new();
    g2.extend_from_slice(&((A + B * r1 % P) % P).to_le_bytes());
    g2.extend_from_slice(&((C + D * r1 % P) % P).to_le_bytes());
    b.absorb("g2", &g2);
    b.squeeze("r2");

    let built = b.to_bytes();
    let frozen = fixture("f01-t1-honest");
    assert_eq!(
        sha256_hex(&built),
        sha256_hex(&frozen),
        "the crate Builder does not reproduce the independently generated fixture"
    );
    assert_eq!(
        built, frozen,
        "byte-for-byte mismatch against the frozen fixture"
    );
}

#[test]
fn every_binding_check_ships_a_fixture_that_fires_it() {
    // The checks that can fire on a decodable transcript, and the fixture
    // that fires each one. A rule that cannot fire is not a rule.
    let expected: &[(CheckId, &str)] = &[
        (CheckId::PublicPresence, "f06-t1-missing-output"),
        (CheckId::PublicValueNonEmpty, "f07-t1-empty-output"),
        (CheckId::PublicUnique, "f08-t1-dup-output-same"),
        (CheckId::ChallengeOrder, "f10-t1-challenge-reorder"),
        (CheckId::ChallengeUnique, "f11-t1-missing-challenge"),
        (CheckId::LabelNamespace, "f13-t1-label-collision"),
        (CheckId::ChainReDerivation, "f04-t1-mutated-stale"),
        (CheckId::BindingOrder, "f02-t1-late-output"),
    ];
    let mut fired = 0usize;
    for (check, name) in expected {
        let report = lint_bytes(&fixture(name));
        assert!(
            report.findings.iter().any(|f| f.check == *check),
            "check {} has no fixture that fires it (fixture {name})",
            check.name()
        );
        fired += 1;
    }
    println!("checks_with_a_firing_fixture {fired}/{}", expected.len());
    assert_eq!(fired, 8, "8/8 binding checks have a firing fixture");
}

#[test]
fn finding_kinds_map_onto_the_sealed_verdicts() {
    // The verdict vocabulary is closed: exactly four members.
    assert_eq!(
        LintVerdict::ALL.len(),
        4,
        "the verdict vocabulary is sealed at four"
    );

    let mut checked = 0usize;
    for (name, _, _) in corpus() {
        let report = lint_bytes(&fixture(name));
        match report.verdict {
            LintVerdict::Bound => {
                assert!(
                    report.findings.is_empty(),
                    "fixture {name}: a Bound verdict must carry no findings"
                );
            }
            LintVerdict::UnboundPublicClaim => {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|f| f.kind == FindingKind::Unbound),
                    "fixture {name}: an UnboundPublicClaim verdict needs an Unbound finding"
                );
            }
            LintVerdict::OrderAmbiguous => {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|f| f.kind == FindingKind::Ambiguous),
                    "fixture {name}: an OrderAmbiguous verdict needs an Ambiguous finding"
                );
            }
            LintVerdict::CouldNotLook => {
                assert!(
                    report
                        .findings
                        .iter()
                        .all(|f| f.kind == FindingKind::CouldNotLook),
                    "fixture {name}: a CouldNotLook verdict carries only CouldNotLook findings"
                );
            }
        }
        checked += 1;
    }
    println!("verdict_kind_mapping_checked {checked}/{}", corpus().len());
    assert_eq!(checked, 24, "24/24 fixtures checked");
}

#[test]
fn anti_vacuity_our_own_binding_rules_are_non_vacuous() {
    // Encode the lint's own binding rules as a CVL1 constraint set, with each
    // rule's witness measured from the fixture that fires it.
    let mut set = ConstraintSet::new();
    for field in [
        "present_public",
        "nonempty_public",
        "unique_public",
        "challenges",
        "order_ok",
        "collisions",
        "late_public",
        "rederived",
    ] {
        set.fields.push(FieldDecl::new(field, vec![ValueKind::Int]));
    }

    let rules: Vec<(&str, &str, i64, &str)> = vec![
        (
            "C-PUBLIC-PRESENCE",
            "present_public",
            4,
            "f06-t1-missing-output",
        ),
        (
            "C-PUBLIC-NONEMPTY",
            "nonempty_public",
            4,
            "f07-t1-empty-output",
        ),
        (
            "C-PUBLIC-UNIQUE",
            "unique_public",
            4,
            "f08-t1-dup-output-same",
        ),
        (
            "C-CHALLENGE-UNIQUE",
            "challenges",
            2,
            "f11-t1-missing-challenge",
        ),
        (
            "C-CHALLENGE-ORDER",
            "order_ok",
            1,
            "f10-t1-challenge-reorder",
        ),
        (
            "C-LABEL-NAMESPACE",
            "collisions",
            0,
            "f13-t1-label-collision",
        ),
        (
            "C-CHAIN-REDERIVATION",
            "rederived",
            1,
            "f04-t1-mutated-stale",
        ),
        ("C-BINDING-ORDER", "late_public", 0, "f02-t1-late-output"),
    ];

    for (id, field, good, witness_fixture) in &rules {
        let m = measure(&fixture(witness_fixture));
        let observed = match *field {
            "present_public" => m.present_public,
            "nonempty_public" => m.nonempty_public,
            "unique_public" => m.unique_public,
            "challenges" => m.challenges,
            "order_ok" => m.order_ok,
            "collisions" => m.collisions,
            "late_public" => m.late_public,
            // re-derived-chain agreement is a property of the lint verdict,
            // not of the raw encoding: a stale stored challenge makes the
            // re-derivation disagree.
            "rederived" => {
                let r = lint_bytes(&fixture(witness_fixture));
                if r.findings
                    .iter()
                    .any(|f| f.check == CheckId::ChainReDerivation)
                {
                    0
                } else {
                    1
                }
            }
            _ => unreachable!(),
        };
        // The witness must actually break the rule: the measured value differs
        // from the required one.
        assert_ne!(
            observed, *good,
            "rule {id}: fixture {witness_fixture} does not break it (measured {observed})"
        );

        let mut rule = Constraint::prohibition(*id);
        rule.guards.push(FieldCondition::Declared {
            field: (*field).to_string(),
        });
        rule.forbids.push(FieldCondition::OutOfRange {
            field: (*field).to_string(),
            min: *good,
            max: *good,
        });
        rule.failure_mode = Some(format!(
            "a transcript whose {field} is not {good} (fixture {witness_fixture} measures {observed})"
        ));
        rule.witness = Some(Witness::new(vec![WitnessField {
            field: (*field).to_string(),
            kind: ValueKind::Int,
            value: observed,
        }]));
        set.constraints.push(rule);
    }

    let report = cvl_lint(&set);
    assert!(
        report.findings.is_empty(),
        "our own rule set is vacuous: {:?}",
        report.findings
    );

    // Remove one witness: the meta-lint must then flag D1. The meta-check is
    // itself non-vacuous.
    set.constraints[0].witness = None;
    let report = cvl_lint(&set);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].disease,
        Disease::NoConstructibleFailureMode
    );
    assert_eq!(report.findings[0].item, "C-PUBLIC-PRESENCE");
    println!("anti_vacuity_rules_clean {}/{}", rules.len(), rules.len());
}
