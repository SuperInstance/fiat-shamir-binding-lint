//! MAV2 pins of the frozen spec, fixture corpus, and organ registry versions.
//!
//! Two manifests, two verification passes (the subject crate is unpublished at
//! freeze time, so local-evidence and registry-evidence are separated):
//!
//! - [`CORPUS_MANIFEST`]: `provides` pins of SPEC-FSB1.md + PRE-REGISTRATION.md
//!   and a `tree` digest of the 24-file fixture corpus. Verified with
//!   `registry = None` (digest + tree checks).
//! - [`ORGANS_MANIFEST`]: `declares` edges for every composed organ version.
//!   Verified against [`REGISTRY_SNAPSHOT`] (a crates.io view fetched
//!   2026-12-31; no network code lives in the verifier).
//!
//! A tampered fixture, spec, or pre-registration produces a finding; the tests
//! refuse `is_ok()` on any mismatch.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use manifest_audit_verifier::verify::ArtifactError;
use manifest_audit_verifier::{
    parse_manifest, verify, ArtifactSource, ManifestEntry, ManifestError, Registry, RegistryError,
    Report, VerifyInput,
};

/// The frozen corpus manifest (spec + pre-registration + fixture tree).
pub const CORPUS_MANIFEST: &str = include_str!("../fixtures/MAV2-CORPUS.mav");
/// The organ-version manifest (declares edges).
pub const ORGANS_MANIFEST: &str = include_str!("../fixtures/MAV2-ORGANS.mav");
/// The crates.io registry snapshot fetched 2026-12-31.
pub const REGISTRY_SNAPSHOT: &str = include_str!("../fixtures/registry-snapshot.txt");

/// An in-memory artifact source (the no_std core never touches a filesystem).
#[derive(Clone, Debug, Default)]
pub struct MemorySource {
    /// (path, bytes) pairs; paths are relative to the manifest root.
    pub files: Vec<(String, Vec<u8>)>,
}

impl MemorySource {
    /// A source serving the given files.
    pub fn new(files: Vec<(String, Vec<u8>)>) -> Self {
        Self { files }
    }

    /// A source serving every pinned file (spec, pre-registration, corpus).
    pub fn with_pinned() -> Self {
        Self::new(pinned_files())
    }
}

impl ArtifactSource for MemorySource {
    fn read(&self, _root: &str, path: &str) -> Result<Vec<u8>, ArtifactError> {
        self.files
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, b)| b.clone())
            .ok_or(ArtifactError::NotFound)
    }

    fn list_dir(&self, _root: &str, path: &str) -> Result<Vec<String>, ArtifactError> {
        let prefix = alloc::format!("{path}/");
        let out: Vec<String> = self
            .files
            .iter()
            .filter(|(p, _)| p.starts_with(&prefix))
            .map(|(p, _)| p[prefix.len()..].to_string())
            .collect();
        if out.is_empty() {
            Err(ArtifactError::NotFound)
        } else {
            Ok(out)
        }
    }
}

/// Every pinned file, embedded at compile time.
pub fn pinned_files() -> Vec<(String, Vec<u8>)> {
    Vec::from([
        (
            "SPEC-FSB1.md".to_string(),
            include_bytes!("../SPEC-FSB1.md").to_vec(),
        ),
        (
            "PRE-REGISTRATION.md".to_string(),
            include_bytes!("../PRE-REGISTRATION.md").to_vec(),
        ),
        (
            "fixtures/corpus/f01-t1-honest.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f01-t1-honest.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f02-t1-late-output.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f02-t1-late-output.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f03-t1-late-output-rederived.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f03-t1-late-output-rederived.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f04-t1-mutated-stale.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f04-t1-mutated-stale.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f05-t1-consistent-false.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f05-t1-consistent-false.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f06-t1-missing-output.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f06-t1-missing-output.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f07-t1-empty-output.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f07-t1-empty-output.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f08-t1-dup-output-same.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f08-t1-dup-output-same.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f09-t1-dup-output-diff.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f09-t1-dup-output-diff.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f10-t1-challenge-reorder.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f10-t1-challenge-reorder.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f11-t1-missing-challenge.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f11-t1-missing-challenge.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f12-t1-dup-challenge.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f12-t1-dup-challenge.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f13-t1-label-collision.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f13-t1-label-collision.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f14-t2-honest.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f14-t2-honest.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f15-t2-late-vkey.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f15-t2-late-vkey.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f16-t1-late-program-digest.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f16-t1-late-program-digest.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f17-bad-magic.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f17-bad-magic.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f18-truncated-count.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f18-truncated-count.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f19-overclaimed-label.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f19-overclaimed-label.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f20-unknown-tag.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f20-unknown-tag.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f21-trailing-bytes.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f21-trailing-bytes.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f22-unknown-spec.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f22-unknown-spec.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f23-zero-length-label.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f23-zero-length-label.fsb1").to_vec(),
        ),
        (
            "fixtures/corpus/f24-zero-events.fsb1".to_string(),
            include_bytes!("../fixtures/corpus/f24-zero-events.fsb1").to_vec(),
        ),
    ])
}

/// Parse the fetched registry snapshot.
pub fn registry() -> Result<Registry, RegistryError> {
    Registry::parse(REGISTRY_SNAPSHOT)
}

/// Verify the corpus pins (local evidence: digests + tree; no registry).
pub fn verify_corpus(source: &dyn ArtifactSource) -> Result<Report, ManifestError> {
    let manifest = parse_manifest(CORPUS_MANIFEST)?;
    let entry = ManifestEntry {
        label: "MAV2-CORPUS.mav".to_string(),
        root: ".".to_string(),
        manifest,
    };
    Ok(verify(&VerifyInput {
        entries: &[entry],
        registry: None,
        source,
    }))
}

/// Verify the organ versions against the registry snapshot.
pub fn verify_organs(registry: &Registry) -> Result<Report, ManifestError> {
    let manifest = parse_manifest(ORGANS_MANIFEST)?;
    let entry = ManifestEntry {
        label: "MAV2-ORGANS.mav".to_string(),
        root: ".".to_string(),
        manifest,
    };
    let source = MemorySource::default();
    Ok(verify(&VerifyInput {
        entries: &[entry],
        registry: Some(registry),
        source: &source,
    }))
}
