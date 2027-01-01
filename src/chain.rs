//! Re-derivation of the FSB1 domain-separated SHA-256 hash chain.
//!
//! The chain is recomputed from the canonical encoding of the events, never
//! trusted from stored values. A squeeze event's stored challenge is compared
//! against the re-derived challenge at that position; the state always advances
//! over the transcript's actual (stored) bytes.

use alloc::string::String;
use alloc::vec::Vec;

use honest_core::{Digest, Sha256};

use crate::codec::{Event, Transcript};
use crate::spec;

/// Copy a digest into a fixed 32-byte array.
pub fn to32(d: &Digest) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(d.as_ref());
    a
}

fn lp16(label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + label.len());
    out.extend_from_slice(&(label.len() as u16).to_le_bytes());
    out.extend_from_slice(label.as_bytes());
    out
}

fn lp32(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len());
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
    out
}

/// The initial state: `H(DS_STATE || spec_id)`.
pub fn state0(spec_id: &str) -> Digest {
    Sha256::digest_parts(&[spec::DS_STATE, spec_id.as_bytes()])
}

/// State after absorbing a value: `H(DS_ABSORB || state || lp16(label) || lp32(value))`.
pub fn absorb_state(prev: &Digest, label: &str, value: &[u8]) -> Digest {
    Sha256::digest_parts(&[spec::DS_ABSORB, prev.as_ref(), &lp16(label), &lp32(value)])
}

/// The challenge derived at a squeeze: `H(DS_CHALLENGE || lp16(label) || state)`.
pub fn challenge(state: &Digest, label: &str) -> Digest {
    Sha256::digest_parts(&[spec::DS_CHALLENGE, &lp16(label), state.as_ref()])
}

/// State after a squeeze, advancing over the STORED challenge bytes.
pub fn squeeze_state(prev: &Digest, label: &str, stored: &[u8; 32]) -> Digest {
    Sha256::digest_parts(&[spec::DS_SQUEEZE, prev.as_ref(), &lp16(label), stored])
}

/// One re-derived challenge compared against its stored bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedChallenge {
    /// Event index of the squeeze.
    pub index: usize,
    /// Challenge label.
    pub label: String,
    /// Re-derived challenge bytes.
    pub expected: [u8; 32],
    /// Stored challenge bytes from the transcript.
    pub stored: [u8; 32],
    /// Whether stored equals re-derived.
    pub matches: bool,
}

/// The full re-derivation of a transcript's hash chain.
#[derive(Clone, Debug)]
pub struct ReDerived {
    /// Final state head after all events.
    pub head: Digest,
    /// Every squeeze, compared.
    pub challenges: Vec<DerivedChallenge>,
}

/// Re-derive the whole chain from `state_0` over all events in order.
pub fn rederive(t: &Transcript) -> ReDerived {
    let mut state = state0(&t.spec_id);
    let mut challenges = Vec::new();
    for (index, event) in t.events.iter().enumerate() {
        match event {
            Event::Absorb { label, value } => {
                state = absorb_state(&state, label, value);
            }
            Event::Squeeze { label, stored } => {
                let expected = challenge(&state, label);
                challenges.push(DerivedChallenge {
                    index,
                    label: label.clone(),
                    expected: to32(&expected),
                    stored: *stored,
                    matches: expected.as_ref() == stored,
                });
                state = squeeze_state(&state, label, stored);
            }
        }
    }
    ReDerived {
        head: state,
        challenges,
    }
}
