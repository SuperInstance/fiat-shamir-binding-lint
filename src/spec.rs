//! The frozen house-authored transcript spec FSB1 (`fsb1/house/toy-v1`).
//!
//! Every constant here is frozen by `SPEC-FSB1.md` (sha256 sidecar) before the
//! first test. Changing any of them changes the spec and invalidates the
//! pre-registered kill corpus. This is a HOUSE TOY namespace, not a production
//! transcript spec; see the honest boundary in [`crate::spec::BOUNDARY`].

/// The named spec id every linted transcript must declare.
pub const SPEC_ID: &str = "fsb1/house/toy-v1";

/// Magic at the start of every FSB1 image.
pub const MAGIC: &[u8; 4] = b"FSB1";

/// Maximum number of events in one transcript.
pub const MAX_EVENTS: usize = 64;

/// Maximum label length in bytes.
pub const MAX_LABEL: usize = 64;

/// Maximum absorbed value length in bytes.
pub const MAX_VALUE: usize = 4096;

/// Maximum spec id length in bytes.
pub const MAX_SPEC_ID: usize = 128;

/// Required public claim labels, each absorbed exactly once, non-empty.
pub const PUBLIC_LABELS: [&str; 4] = [
    "program-digest",
    "public-inputs",
    "public-outputs",
    "verifier-key",
];

/// Challenge labels in their fixed order, each squeezed exactly once.
pub const CHALLENGE_LABELS: [&str; 2] = ["r1", "r2"];

/// Domain separator for the initial state.
pub const DS_STATE: &[u8] = b"fsb1/v1/state";
/// Domain separator for an absorb step.
pub const DS_ABSORB: &[u8] = b"fsb1/v1/absorb";
/// Domain separator for challenge derivation.
pub const DS_CHALLENGE: &[u8] = b"fsb1/v1/challenge";
/// Domain separator for the state advance after a squeeze.
pub const DS_SQUEEZE: &[u8] = b"fsb1/v1/squeeze";

/// Event tag: absorb a value into the transcript.
pub const TAG_ABSORB: u8 = 0x01;
/// Event tag: squeeze a challenge from the transcript.
pub const TAG_SQUEEZE: u8 = 0x02;

/// The mandatory boundary line every rendered report carries.
///
/// The lint certifies transcript binding hygiene on the named spec only. It
/// never asserts proof-system soundness, prover honesty, or real-zkVM security.
pub const BOUNDARY: &str = "Certifies transcript binding hygiene on spec fsb1/house/toy-v1 only. NOT proof-system soundness. NOT zkVM security. Toy fixtures do not transfer to Jolt/SP1/RISC Zero or any real zkVM.";
