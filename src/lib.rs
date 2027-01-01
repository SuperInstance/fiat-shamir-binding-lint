//! # fiat-shamir-binding-lint
//!
//! **A transcript-binding hygiene lint for Fiat-Shamir transcripts.**
//!
//! OtterSec's 2026-03-03 disclosure "Unfaithful claims: breaking 6 zkVMs"
//! (Jolt, Nexus, Cairo-M, Ceno, Expander, Binius64) found that public-claim
//! data was not always bound into the Fiat-Shamir transcript before challenge
//! generation, turning statement values into attacker-controlled variables.
//! This crate applies the estate's `constraint-vacuity-lint` discipline to
//! that failure mode: it re-derives the transcript's domain-separated SHA-256
//! hash chain from a canonical encoding and refuses a transcript where a
//! public value is absorbed after the challenge that depends on it.
//!
//! ## What it certifies (and what it does NOT)
//!
//! It certifies transcript BINDING HYGIENE on a named, house-authored, frozen
//! spec ([`spec::SPEC_ID`] = `fsb1/house/toy-v1`). It does NOT certify
//! proof-system soundness, prover honesty, or real-zkVM security. A `Bound`
//! verdict on a toy transcript does not transfer to Jolt/SP1/RISC Zero or any
//! real zkVM. The six-system break is OtterSec's disclosure, labeled as such
//! and not re-verified here; the fixtures are house-built toys.
//!
//! ## Verdicts (sealed vocabulary)
//!
//! | lint verdict | meaning | honest-core |
//! |---|---|---|
//! | [`LintVerdict::Bound`] | all public claims bound before every challenge, order fixed, chain consistent | `Accept` |
//! | [`LintVerdict::UnboundPublicClaim`] | a public claim is missing/empty/late, or a stored challenge does not match re-derivation | `Refuse(Inconsistent)` |
//! | [`LintVerdict::OrderAmbiguous`] | binding order cannot be uniquely determined | `Inconclusive` |
//! | [`LintVerdict::CouldNotLook`] | malformed bytes or unknown spec id | `CouldNotLook` |
//!
//! ## Example
//!
//! ```
//! use fiat_shamir_binding_lint::{lint_bytes, Builder, LintVerdict};
//!
//! // An honest toy transcript: every public claim absorbed before r1/r2.
//! let mut b = Builder::new();
//! b.absorb("program-digest", &[0u8; 32]);
//! b.absorb("public-inputs", b"toy-inputs");
//! b.absorb("public-outputs", &47u64.to_le_bytes());
//! b.absorb("verifier-key", &[0u8; 32]);
//! b.absorb("g1", &[13u64.to_le_bytes(), 21u64.to_le_bytes()].concat());
//! b.squeeze("r1");
//! b.absorb("g2", &[0u8; 16]);
//! b.squeeze("r2");
//! let report = lint_bytes(&b.to_bytes());
//! assert_eq!(report.verdict, LintVerdict::Bound);
//!
//! // The OtterSec pattern: public-outputs absorbed AFTER r1 -> refused.
//! let mut late = Builder::new();
//! late.absorb("program-digest", &[0u8; 32]);
//! late.absorb("public-inputs", b"toy-inputs");
//! late.absorb("verifier-key", &[0u8; 32]);
//! late.absorb("g1", &[0u8; 16]);
//! late.squeeze("r1");
//! late.absorb("public-outputs", &48u64.to_le_bytes());
//! late.absorb("g2", &[0u8; 16]);
//! late.squeeze("r2");
//! let report = lint_bytes(&late.to_bytes());
//! assert_eq!(report.verdict, LintVerdict::UnboundPublicClaim);
//! assert!(report.render().contains("NOT proof-system soundness"));
//! ```
//!
//! ## Composition (estate organs, by registry version)
//!
//! - `honest-core` =0.1.2 (forced by `receipt-ledger` 0.2.3's exact pin;
//!   registry max 0.1.4 is prose/metadata-only, sha256/chain/cert/verdict
//!   sources byte-identical — disclosed in PRE-REGISTRATION.md): the closed
//!   `Verdict`/`Refusal` vocabulary, typed `Cert`, domain-separated SHA-256.
//! - `manifest-audit-verifier` =0.1.1: MAV2 pins of the frozen spec + fixture
//!   corpus + organ registry snapshot ([`pin`]).
//! - `receipt-ledger` =0.2.3 (std feature): one hash-chained receipt per lint
//!   decision ([`certificate`]).
//! - `determinism-cert` =0.2.0 (std feature): a bitwise cert-envelope v2 that
//!   two lint runs are byte-identical; the stored verdict is re-derived, never
//!   trusted ([`certificate`]).
//! - `constraint-vacuity-lint` =0.1.0 (dev): the lint's own rules are checked
//!   non-vacuous, each with a kill fixture as witness.
//! - Zero third-party dependencies.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod chain;
pub mod codec;
pub mod lint;
pub mod pin;
pub mod spec;

#[cfg(feature = "std")]
pub mod certificate;

pub use codec::{Builder, CodecError, Event, Transcript};
pub use lint::{lint, lint_bytes, CheckId, Finding, FindingKind, LintVerdict, Report};
pub use spec::{BOUNDARY, SPEC_ID};

pub use honest_core::{Cert, Refusal, Value, Verdict};

/// The version of this crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
