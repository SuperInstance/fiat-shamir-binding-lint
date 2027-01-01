//! Strict FSB1 canonical codec and a toy transcript builder.
//!
//! The decoder is a strict reader: any length violation, unknown tag,
//! non-ASCII label byte, out-of-range event count, or trailing bytes is
//! malformed. The builder is the honest-prover path (it re-derives every
//! challenge) plus explicit control for building adversarial fixtures.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use honest_core::Digest;

use crate::chain;
use crate::spec;

/// One transcript event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Absorb a value into the transcript state.
    Absorb {
        /// Event label.
        label: String,
        /// Absorbed bytes.
        value: Vec<u8>,
    },
    /// Squeeze a challenge; `stored` is the challenge the transcript claims.
    Squeeze {
        /// Challenge label.
        label: String,
        /// Stored challenge bytes.
        stored: [u8; 32],
    },
}

impl Event {
    /// The event's label.
    pub fn label(&self) -> &str {
        match self {
            Event::Absorb { label, .. } | Event::Squeeze { label, .. } => label,
        }
    }

    /// Whether this is a squeeze.
    pub fn is_squeeze(&self) -> bool {
        matches!(self, Event::Squeeze { .. })
    }
}

/// A decoded FSB1 transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    /// The declared spec id.
    pub spec_id: String,
    /// The events, in order.
    pub events: Vec<Event>,
}

/// A strict-reader failure. Every variant is `CouldNotLook`, never a binding
/// verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError {
    /// Magic is not `FSB1`.
    BadMagic,
    /// Input ended before a field was complete.
    Truncated,
    /// spec id length outside 1..=128 or not UTF-8.
    BadSpecId,
    /// Event count outside 1..=64.
    BadEventCount,
    /// Unknown event tag.
    BadTag,
    /// Zero-length label.
    EmptyLabel,
    /// Label longer than 64 bytes.
    LabelTooLong,
    /// Label byte outside printable ASCII 0x20..=0x7E.
    BadLabelByte,
    /// Absorbed value longer than 4096 bytes.
    ValueTooLong,
    /// Bytes remain after the last event.
    TrailingBytes,
}

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            CodecError::BadMagic => "bad magic",
            CodecError::Truncated => "truncated",
            CodecError::BadSpecId => "bad spec id",
            CodecError::BadEventCount => "bad event count",
            CodecError::BadTag => "unknown event tag",
            CodecError::EmptyLabel => "zero-length label",
            CodecError::LabelTooLong => "label too long",
            CodecError::BadLabelByte => "non-ASCII label byte",
            CodecError::ValueTooLong => "value too long",
            CodecError::TrailingBytes => "trailing bytes",
        };
        f.write_str(s)
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::Truncated)?;
        let slice = self.bytes.get(self.pos..end).ok_or(CodecError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }
    fn u16(&mut self) -> Result<u16, CodecError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, CodecError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn lp16(&mut self) -> Result<&'a [u8], CodecError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn lp32(&mut self) -> Result<&'a [u8], CodecError> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

fn check_label(label: &[u8]) -> Result<String, CodecError> {
    if label.is_empty() {
        return Err(CodecError::EmptyLabel);
    }
    if label.len() > spec::MAX_LABEL {
        return Err(CodecError::LabelTooLong);
    }
    if !label.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(CodecError::BadLabelByte);
    }
    Ok(String::from_utf8_lossy(label).into_owned())
}

/// Strictly decode an FSB1 image.
pub fn decode(bytes: &[u8]) -> Result<Transcript, CodecError> {
    let mut c = Cursor { bytes, pos: 0 };
    if c.take(4)? != spec::MAGIC {
        return Err(CodecError::BadMagic);
    }
    let spec_raw = c.lp16()?;
    if spec_raw.is_empty() || spec_raw.len() > spec::MAX_SPEC_ID {
        return Err(CodecError::BadSpecId);
    }
    let spec_id = core::str::from_utf8(spec_raw)
        .map_err(|_| CodecError::BadSpecId)?
        .to_string();
    let count = c.u16()? as usize;
    if count == 0 || count > spec::MAX_EVENTS {
        return Err(CodecError::BadEventCount);
    }
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = c.take(1)?[0];
        let label = check_label(c.lp16()?)?;
        match tag {
            spec::TAG_ABSORB => {
                let value = c.lp32()?;
                if value.len() > spec::MAX_VALUE {
                    return Err(CodecError::ValueTooLong);
                }
                events.push(Event::Absorb {
                    label,
                    value: value.to_vec(),
                });
            }
            spec::TAG_SQUEEZE => {
                let stored = c.take(32)?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(stored);
                events.push(Event::Squeeze { label, stored: arr });
            }
            _ => return Err(CodecError::BadTag),
        }
    }
    if c.pos != bytes.len() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(Transcript { spec_id, events })
}

/// Canonically encode a transcript (the inverse of [`decode`]).
pub fn encode(t: &Transcript) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(spec::MAGIC);
    out.extend_from_slice(&(t.spec_id.len() as u16).to_le_bytes());
    out.extend_from_slice(t.spec_id.as_bytes());
    out.extend_from_slice(&(t.events.len() as u16).to_le_bytes());
    for e in &t.events {
        match e {
            Event::Absorb { label, value } => {
                out.push(spec::TAG_ABSORB);
                out.extend_from_slice(&(label.len() as u16).to_le_bytes());
                out.extend_from_slice(label.as_bytes());
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(value);
            }
            Event::Squeeze { label, stored } => {
                out.push(spec::TAG_SQUEEZE);
                out.extend_from_slice(&(label.len() as u16).to_le_bytes());
                out.extend_from_slice(label.as_bytes());
                out.extend_from_slice(stored);
            }
        }
    }
    out
}

/// A toy transcript builder for the named spec.
///
/// [`Builder::squeeze`] re-derives the challenge honestly; [`Builder::squeeze_stale`]
/// stores an arbitrary challenge (for adversarial fixtures). The builder is a
/// second implementation of the FSB1 chain, independent of the fixture
/// generator; the conformance tests require byte-equality with the frozen corpus.
#[derive(Clone, Debug)]
pub struct Builder {
    spec_id: String,
    events: Vec<Event>,
    state: Digest,
}

impl Builder {
    /// A builder for the frozen house spec.
    pub fn new() -> Self {
        Self::with_spec(spec::SPEC_ID)
    }

    /// A builder for an explicit spec id (unknown ids are `CouldNotLook`).
    pub fn with_spec(spec_id: &str) -> Self {
        Self {
            spec_id: spec_id.to_string(),
            events: Vec::new(),
            state: chain::state0(spec_id),
        }
    }

    /// Absorb a value, advancing the state.
    pub fn absorb(&mut self, label: &str, value: &[u8]) -> &mut Self {
        self.state = chain::absorb_state(&self.state, label, value);
        self.events.push(Event::Absorb {
            label: label.to_string(),
            value: value.to_vec(),
        });
        self
    }

    /// The challenge that would be derived at the current state.
    pub fn derive_challenge(&self, label: &str) -> [u8; 32] {
        chain::to32(&chain::challenge(&self.state, label))
    }

    /// Squeeze a challenge honestly (stored == re-derived).
    pub fn squeeze(&mut self, label: &str) -> [u8; 32] {
        let c = self.derive_challenge(label);
        self.squeeze_stale(label, c);
        c
    }

    /// Squeeze with an explicit stored challenge (adversarial fixtures).
    pub fn squeeze_stale(&mut self, label: &str, stored: [u8; 32]) -> &mut Self {
        self.state = chain::squeeze_state(&self.state, label, &stored);
        self.events.push(Event::Squeeze {
            label: label.to_string(),
            stored,
        });
        self
    }

    /// The current state head.
    pub fn head(&self) -> Digest {
        self.state
    }

    /// The transcript built so far.
    pub fn finish(&self) -> Transcript {
        Transcript {
            spec_id: self.spec_id.clone(),
            events: self.events.clone(),
        }
    }

    /// The canonical FSB1 bytes of the transcript built so far.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&self.finish())
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}
