//! Std-feature certificate layer: audit receipts and determinism envelopes.
//!
//! - One [`receipt_ledger::Receipt`] per lint decision, on a hash-chained
//!   ledger whose verifier names the first bad record.
//! - A [`determinism_cert`] cert-envelope v2 (in-toto Statement v1 + DSSE)
//!   asserting two lint runs are byte-identical (`bitwise` claim class). The
//!   verifier RE-DERIVES the verdict from the values inside the certificate;
//!   the stored verdict is checked, never trusted.
//!
//! Neither layer asserts proof-system soundness. They record what the lint
//! decided and that the decision is reproducible.

use alloc::format;
use alloc::string::String;

use determinism_cert::{cert, envelope::render_envelope_file, json::parse_json};
use honest_core::Sha256;
use receipt_ledger::{payload_sha256, Hlc, Receipt, WhereMeasured};

use crate::lint::Report;

/// The actor recorded on every lint receipt.
pub const ACTOR: &str = "fiat-shamir-binding-lint";
/// The action kind recorded on every lint receipt.
pub const ACTION: &str = "lint-transcript";

fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest_parts(&[bytes]);
    let hex = honest_core::sha256::hex(&d);
    String::from_utf8(hex.to_vec()).unwrap_or_default()
}

/// Build one receipt for a lint decision. The timestamp is caller-supplied
/// (deterministic in tests); the payload digest binds the exact transcript.
pub fn lint_receipt(transcript_bytes: &[u8], report: &Report, ts_ms: u64, counter: u16) -> Receipt {
    let ts = Hlc::new(ts_ms, counter).expect("valid Hlc").0;
    Receipt::new(
        ACTOR,
        ACTION,
        payload_sha256(transcript_bytes),
        report.verdict_honest(),
        ts,
        Some(WhereMeasured::whole()),
    )
}

/// Issue a bitwise determinism envelope over two lint report renderings.
///
/// The certificate's two "devices" are run-a and run-b; their `output_sha256`
/// values are the SHA-256 of each report's bytes. Returns the rendered
/// envelope JSON (unsigned; authenticity is reported, not trusted).
pub fn issue_report_determinism(run_a: &[u8], run_b: &[u8]) -> Result<String, String> {
    let ha = sha256_hex(run_a);
    let hb = sha256_hex(run_b);
    let body = parse_json(&format!(
        r#"{{"claim":{{"class":"bitwise","bound":null}},"fixture_kind":"synthetic","artefact":{{"name":"fsb1-lint-report","dtype":"u8","count":{},"by_construction":true}},"devices":[{{"id":"run-a","platform":"cpu","output_sha256":"{ha}"}},{{"id":"run-b","platform":"cpu","output_sha256":"{hb}"}}]}}"#,
        run_a.len()
    ))?;
    let (env, _payload) = cert::issue(&body)?;
    Ok(render_envelope_file(&env))
}

/// Verify a determinism envelope, RE-DERIVING the verdict from its values.
///
/// `decision` is `Some("PASS")` when the two report digests match and
/// `Some("FAIL")` when they diverge; a FAIL is a certifiable result, not an
/// error. The stored verdict is checked, never trusted.
pub fn verify_report_determinism(envelope_json: &str) -> Result<cert::VerifyReport, String> {
    let env = parse_json(envelope_json)?;
    Ok(cert::verify(&env))
}
