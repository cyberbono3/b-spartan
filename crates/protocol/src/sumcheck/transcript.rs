use b_spartan_core::{
    BinaryField128, CodecBudget, TowerBytes, Transcript, TranscriptLabel,
};
use p3_challenger::CanSample;

use super::resources::buffer;
use super::{SpartanError, SpartanLimits};

#[derive(Clone, Copy)]
pub(super) enum Message {
    Tau,
    Outer,
    Triple,
    Rho,
    Inner,
    Witness,
}

impl Message {
    pub(super) const fn label(self) -> &'static [u8] {
        match self {
            Self::Tau => b"outer/tau",
            Self::Outer => b"outer",
            Self::Triple => b"outer/abc",
            Self::Rho => b"inner/rho",
            Self::Inner => b"inner",
            Self::Witness => b"witness/eval",
        }
    }
}

pub(super) fn append(
    message: Message,
    values: &[BinaryField128],
    limits: &SpartanLimits,
    transcript: &mut Transcript,
    budget: &mut CodecBudget,
) -> Result<(), SpartanError> {
    let mut bytes = [0_u8; 48];
    super::resources::limit(values.len(), 3, super::SpartanQuantity::Capacity)?;
    for (value, output) in values.iter().zip(bytes.as_chunks_mut::<16>().0) {
        output.copy_from_slice(&<[u8; 16]>::from(TowerBytes::from(*value)));
    }
    transcript.append_message_budgeted(
        &TranscriptLabel::from(message.label()),
        &bytes[..16 * values.len()],
        &limits.frames,
        budget,
    )?;
    Ok(())
}

pub(super) fn tau(
    rounds: usize,
    transcript: &mut Transcript,
) -> Result<Vec<BinaryField128>, SpartanError> {
    let mut point = buffer(rounds, Vec::new())?;
    for _ in 0..rounds {
        point.push(transcript.sample());
    }
    Ok(point)
}
