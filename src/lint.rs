//! The binding-hygiene lint: checks, verdicts, findings, deterministic report.
//!
//! Verdicts are a sealed four-element vocabulary mapped onto honest-core's
//! closed `Verdict`. The lint certifies transcript binding hygiene on the named
//! frozen spec, NOT proof-system soundness (see [`crate::spec::BOUNDARY`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use honest_core::{Cert, Refusal, Value, Verdict};

use crate::chain;
use crate::codec::{self, Event, Transcript};
use crate::spec;

/// The sealed binding-hygiene verdict vocabulary (exactly four).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LintVerdict {
    /// Every check passes: all public claims bound before every challenge,
    /// order fixed, chain consistent. Hygiene only, never soundness.
    Bound,
    /// A required public claim is missing, empty, or absorbed at/after a
    /// dependent challenge, OR a stored challenge does not match re-derivation
    /// (the challenge does not bind the presented transcript data).
    UnboundPublicClaim,
    /// The binding order cannot be uniquely determined (duplicate public
    /// absorb, missing/duplicate/out-of-order challenge, label collision).
    /// Never an acceptance.
    OrderAmbiguous,
    /// The input could not be read: malformed bytes or unknown spec id.
    CouldNotLook,
}

impl LintVerdict {
    /// Every verdict, in precedence order.
    pub const ALL: [LintVerdict; 4] = [
        LintVerdict::CouldNotLook,
        LintVerdict::UnboundPublicClaim,
        LintVerdict::OrderAmbiguous,
        LintVerdict::Bound,
    ];

    /// The stable wire code. No code asserts soundness.
    pub const fn code(self) -> &'static str {
        match self {
            LintVerdict::Bound => "BOUND",
            LintVerdict::UnboundPublicClaim => "UNBOUND-PUBLIC-CLAIM",
            LintVerdict::OrderAmbiguous => "ORDER-AMBIGUOUS",
            LintVerdict::CouldNotLook => "COULD-NOT-LOOK",
        }
    }

    /// The honest-core verdict this maps to (without the refusal certificate).
    pub const fn honest(self) -> Verdict {
        match self {
            LintVerdict::Bound => Verdict::Accept,
            LintVerdict::UnboundPublicClaim => Verdict::refuse(Refusal::Inconsistent),
            LintVerdict::OrderAmbiguous => Verdict::Inconclusive,
            LintVerdict::CouldNotLook => Verdict::CouldNotLook,
        }
    }
}

/// The named checks. Each ships a fixture that fires it (anti-vacuity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckId {
    /// Strict FSB1 decode.
    Decode,
    /// spec id is the frozen house spec.
    SpecKnown,
    /// Each required public claim absorbed at least once.
    PublicPresence,
    /// Each required public value non-empty.
    PublicValueNonEmpty,
    /// Each required public claim absorbed exactly once.
    PublicUnique,
    /// Each challenge squeezed exactly once.
    ChallengeUnique,
    /// Challenges appear in the declared fixed order.
    ChallengeOrder,
    /// Every public absorb precedes every dependent challenge.
    BindingOrder,
    /// Absorb and challenge label namespaces do not collide.
    LabelNamespace,
    /// Stored challenges equal re-derived challenges.
    ChainReDerivation,
}

impl CheckId {
    /// The stable check name.
    pub const fn name(self) -> &'static str {
        match self {
            CheckId::Decode => "Decode",
            CheckId::SpecKnown => "SpecKnown",
            CheckId::PublicPresence => "PublicPresence",
            CheckId::PublicValueNonEmpty => "PublicValueNonEmpty",
            CheckId::PublicUnique => "PublicUnique",
            CheckId::ChallengeUnique => "ChallengeUnique",
            CheckId::ChallengeOrder => "ChallengeOrder",
            CheckId::BindingOrder => "BindingOrder",
            CheckId::LabelNamespace => "LabelNamespace",
            CheckId::ChainReDerivation => "ChainReDerivation",
        }
    }
}

/// Which verdict class a finding belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// Maps to `UnboundPublicClaim`.
    Unbound,
    /// Maps to `OrderAmbiguous`.
    Ambiguous,
    /// Maps to `CouldNotLook`.
    CouldNotLook,
}

/// One named finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The check that fired.
    pub check: CheckId,
    /// The verdict class.
    pub kind: FindingKind,
    /// Human-readable detail naming the offending labels and indices.
    pub detail: String,
}

/// The lint's deterministic report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The binding-hygiene verdict.
    pub verdict: LintVerdict,
    /// The declared spec id (empty if undecoded).
    pub spec_id: String,
    /// Number of events examined.
    pub events: usize,
    /// Required public declarations examined (always 4).
    pub claims_examined: usize,
    /// Challenge declarations examined (always 2).
    pub challenges_examined: usize,
    /// All findings, in check order.
    pub findings: Vec<Finding>,
    /// Re-derived final head, if the chain could be re-derived.
    pub head: Option<[u8; 32]>,
}

impl Report {
    /// The honest-core verdict, with a typed certificate on refusal.
    pub fn verdict_honest(&self) -> Verdict {
        match self.verdict {
            LintVerdict::Bound => Verdict::Accept,
            LintVerdict::UnboundPublicClaim => Verdict::refuse_with(
                Refusal::Inconsistent,
                Cert::new(
                    "fiat-shamir-binding-lint/findings",
                    "count",
                    Value::int(self.findings.len() as i64),
                ),
            ),
            LintVerdict::OrderAmbiguous => Verdict::Inconclusive,
            LintVerdict::CouldNotLook => Verdict::CouldNotLook,
        }
    }

    /// Render the deterministic report. Always ends with the mandatory boundary.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("FSB1-LINT-REPORT/1\n");
        out.push_str(&format!(
            "spec: {}\n",
            if self.spec_id.is_empty() {
                "(undecoded)"
            } else {
                &self.spec_id
            }
        ));
        out.push_str(&format!("verdict: {}\n", self.verdict.code()));
        out.push_str(&format!("honest-core: {}\n", self.verdict_honest().code()));
        out.push_str(&format!("events: {}\n", self.events));
        out.push_str(&format!(
            "public claims examined: {}/{}\n",
            self.claims_examined,
            spec::PUBLIC_LABELS.len()
        ));
        out.push_str(&format!(
            "challenges examined: {}/{}\n",
            self.challenges_examined,
            spec::CHALLENGE_LABELS.len()
        ));
        out.push_str(&format!("findings: {}\n", self.findings.len()));
        for f in &self.findings {
            out.push_str(&format!("- {}: {}\n", f.check.name(), f.detail));
        }
        match &self.head {
            Some(h) => {
                let hex = honest_core::sha256::hex(h);
                out.push_str("rederived head: ");
                out.push_str(core::str::from_utf8(&hex).unwrap_or("(invalid hex)"));
                out.push('\n');
            }
            None => out.push_str("rederived head: (none)\n"),
        }
        out.push_str("boundary: ");
        out.push_str(spec::BOUNDARY);
        out.push('\n');
        out
    }
}

fn could_not_look(detail: String) -> Report {
    Report {
        verdict: LintVerdict::CouldNotLook,
        spec_id: String::new(),
        events: 0,
        claims_examined: spec::PUBLIC_LABELS.len(),
        challenges_examined: spec::CHALLENGE_LABELS.len(),
        findings: Vec::from([Finding {
            check: CheckId::Decode,
            kind: FindingKind::CouldNotLook,
            detail,
        }]),
        head: None,
    }
}

/// Lint raw FSB1 bytes. Malformed input is `CouldNotLook`, never a binding verdict.
pub fn lint_bytes(bytes: &[u8]) -> Report {
    match codec::decode(bytes) {
        Err(e) => could_not_look(format!("malformed FSB1: {e}")),
        Ok(t) => lint(&t),
    }
}

/// Lint a decoded transcript against the frozen spec.
pub fn lint(t: &Transcript) -> Report {
    let mut findings: Vec<Finding> = Vec::new();
    let mut push = |check: CheckId, kind: FindingKind, detail: String| {
        findings.push(Finding {
            check,
            kind,
            detail,
        });
    };

    if t.spec_id != spec::SPEC_ID {
        push(
            CheckId::SpecKnown,
            FindingKind::CouldNotLook,
            format!(
                "unknown spec id {:?}; the frozen house spec is {:?}",
                t.spec_id,
                spec::SPEC_ID
            ),
        );
    }

    // Collect absorb/squeeze indices per label.
    let mut public_absorbs: Vec<Vec<usize>> =
        spec::PUBLIC_LABELS.iter().map(|_| Vec::new()).collect();
    let mut challenge_squeezes: Vec<Vec<usize>> =
        spec::CHALLENGE_LABELS.iter().map(|_| Vec::new()).collect();
    let mut squeeze_order: Vec<&str> = Vec::new();
    for (i, e) in t.events.iter().enumerate() {
        match e {
            Event::Absorb { label, .. } => {
                if let Some(p) = spec::PUBLIC_LABELS.iter().position(|l| l == label) {
                    public_absorbs[p].push(i);
                }
                if spec::CHALLENGE_LABELS.contains(&label.as_str()) {
                    push(
                        CheckId::LabelNamespace,
                        FindingKind::Ambiguous,
                        format!("absorb event {i} uses challenge label {label:?}"),
                    );
                }
            }
            Event::Squeeze { label, .. } => {
                if let Some(c) = spec::CHALLENGE_LABELS.iter().position(|l| l == label) {
                    challenge_squeezes[c].push(i);
                    squeeze_order.push(label);
                }
                if spec::PUBLIC_LABELS.contains(&label.as_str()) {
                    push(
                        CheckId::LabelNamespace,
                        FindingKind::Ambiguous,
                        format!("squeeze event {i} uses public claim label {label:?}"),
                    );
                }
            }
        }
    }

    // Public presence / non-empty / uniqueness.
    for (p, label) in spec::PUBLIC_LABELS.iter().enumerate() {
        let idxs = &public_absorbs[p];
        if idxs.is_empty() {
            push(
                CheckId::PublicPresence,
                FindingKind::Unbound,
                format!("required public claim {label:?} is never absorbed"),
            );
            continue;
        }
        for &i in idxs {
            if let Event::Absorb { value, .. } = &t.events[i] {
                if value.is_empty() {
                    push(
                        CheckId::PublicValueNonEmpty,
                        FindingKind::Unbound,
                        format!("required public claim {label:?} absorbed empty at event {i}"),
                    );
                }
            }
        }
        if idxs.len() > 1 {
            push(CheckId::PublicUnique, FindingKind::Ambiguous, format!("required public claim {label:?} absorbed {} times at events {:?}; which value binds is ambiguous", idxs.len(), idxs));
        }
    }

    // Challenge uniqueness.
    for (c, label) in spec::CHALLENGE_LABELS.iter().enumerate() {
        let idxs = &challenge_squeezes[c];
        if idxs.is_empty() {
            push(
                CheckId::ChallengeUnique,
                FindingKind::Ambiguous,
                format!("challenge {label:?} is never squeezed"),
            );
        } else if idxs.len() > 1 {
            push(
                CheckId::ChallengeUnique,
                FindingKind::Ambiguous,
                format!(
                    "challenge {label:?} squeezed {} times at events {:?}",
                    idxs.len(),
                    idxs
                ),
            );
        }
    }

    // Challenge order: the squeeze sequence must equal the declared order.
    if squeeze_order != spec::CHALLENGE_LABELS {
        push(
            CheckId::ChallengeOrder,
            FindingKind::Ambiguous,
            format!(
                "challenge squeeze order {:?} != declared fixed order {:?}",
                squeeze_order,
                spec::CHALLENGE_LABELS
            ),
        );
    }

    // Binding order: every public claim (absorbed exactly once) strictly before
    // every challenge squeeze (universal dependency).
    for (p, label) in spec::PUBLIC_LABELS.iter().enumerate() {
        let idxs = &public_absorbs[p];
        if idxs.len() != 1 {
            continue; // presence/uniqueness already named
        }
        let ai = idxs[0];
        for (c, clabel) in spec::CHALLENGE_LABELS.iter().enumerate() {
            for &si in &challenge_squeezes[c] {
                if ai >= si {
                    push(CheckId::BindingOrder, FindingKind::Unbound, format!("public claim {label:?} absorbed at event {ai} is not before challenge {clabel:?} squeezed at event {si}"));
                }
            }
        }
    }

    // Chain re-derivation.
    let rd = chain::rederive(t);
    for dc in &rd.challenges {
        if !dc.matches {
            push(CheckId::ChainReDerivation, FindingKind::Unbound, format!("challenge {:?} at event {} does not bind the presented transcript: stored != re-derived", dc.label, dc.index));
        }
    }

    // Frozen precedence: CouldNotLook > UnboundPublicClaim > OrderAmbiguous > Bound.
    let verdict = if findings.iter().any(|f| f.kind == FindingKind::CouldNotLook) {
        LintVerdict::CouldNotLook
    } else if findings.iter().any(|f| f.kind == FindingKind::Unbound) {
        LintVerdict::UnboundPublicClaim
    } else if findings.iter().any(|f| f.kind == FindingKind::Ambiguous) {
        LintVerdict::OrderAmbiguous
    } else {
        LintVerdict::Bound
    };

    Report {
        verdict,
        spec_id: t.spec_id.clone(),
        events: t.events.len(),
        claims_examined: spec::PUBLIC_LABELS.len(),
        challenges_examined: spec::CHALLENGE_LABELS.len(),
        findings,
        head: Some(chain::to32(&rd.head)),
    }
}
