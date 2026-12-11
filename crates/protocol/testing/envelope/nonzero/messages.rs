use b_spartan_core::{CodecReader, TowerBytes, TranscriptLabel};
use p3_sumcheck::generic_degree::GenericDegreeProof;

use super::super::*;

type Rounds = GenericDegreeProof<F, F>;

#[derive(Clone, Copy)]
pub(super) struct OuterSample {
    index: usize,
}

impl OuterSample {
    fn new(round: usize, slot: usize) -> Result<Self, EnvelopeError> {
        bound(round, 3, Quantity::Capacity)?;
        bound(slot, 2, Quantity::Capacity)?;
        Ok(Self {
            index: size(1 + 3 * round as u128 + slot as u128)?,
        })
    }

    pub(super) const fn round(self) -> usize {
        (self.index - 1) / 3
    }

    pub(super) const fn slot(self) -> usize {
        (self.index - 1) % 3
    }
}

#[derive(Clone, Copy)]
pub(super) enum MutationTarget {
    Outer(OuterSample),
    Witness,
}

impl MutationTarget {
    pub(super) const fn field_index(self) -> usize {
        match self {
            Self::Outer(sample) => sample.index,
            Self::Witness => 33,
        }
    }
}

pub(super) struct Snapshot {
    pub(super) root: CommitmentRoot,
    pub(super) outer: Rounds,
    pub(super) triple: [F; 3],
    pub(super) inner: Rounds,
    pub(super) witness: F,
    start: usize,
}

pub(super) struct OuterTrace {
    pub(super) tau: [F; 4],
    pub(super) point: [F; 4],
    pub(super) terminal: F,
    pub(super) transcript: Transcript,
    shared: CodecBudget,
}

pub(super) struct Trace {
    pub(super) outer: OuterTrace,
    pub(super) rho: F,
    pub(super) inner: [F; 8],
    pub(super) terminal: F,
}

enum Frame {
    Tau,
    Outer,
    Triple,
    Rho,
    Inner,
    Witness,
}

impl Frame {
    const fn label(&self) -> &'static [u8] {
        match self {
            Self::Tau => b"outer/tau",
            Self::Outer => b"outer",
            Self::Triple => b"outer/abc",
            Self::Rho => b"inner/rho",
            Self::Inner => b"inner",
            Self::Witness => b"witness/eval",
        }
    }

    fn append(
        &self,
        values: &[F],
        request: &EnvelopeRequest<'_>,
        transcript: &mut Transcript,
        shared: &mut CodecBudget,
    ) -> TestResult {
        let mut bytes = [0; 48];
        bound(values.len(), 3, Quantity::Capacity)?;
        for (value, output) in values.iter().zip(bytes.as_chunks_mut::<16>().0)
        {
            output.copy_from_slice(&<[u8; 16]>::from(TowerBytes::from(*value)));
        }
        transcript.append_message_budgeted(
            &TranscriptLabel::from(self.label()),
            &bytes[..16 * values.len()],
            &request.spartan.frames,
            shared,
        )?;
        Ok(())
    }
}

impl Snapshot {
    pub(super) fn read(
        input: &[u8],
        request: &EnvelopeRequest<'_>,
    ) -> TestResult<Self> {
        let mut shared = budget()?;
        let context = Prepared::new(
            request,
            &Transcript::fresh_allocation(),
            input.len(),
            &mut shared,
        )?;
        let start = size(context.header.len() as u128 + 32)?;
        let end = prefix_length(&context, &mut shared)?;
        assert_eq!(end.checked_sub(start), Some(544));
        let prefix = input.get(..end).ok_or(CodecError::Truncated {
            needed: end,
            remaining: input.len(),
        })?;
        let mut reader = CodecReader::new(prefix, &mut shared);
        assert_eq!(reader.read_bytes(context.header.len())?, context.header);
        let root = reader.read_digest()?.into();
        let outer = read_rounds(&mut reader, 4, 3)?;
        let triple = [
            reader.read_field()?,
            reader.read_field()?,
            reader.read_field()?,
        ];
        let inner = read_rounds(&mut reader, 8, 2)?;
        let witness = reader.read_field()?;
        reader.finish()?;
        Ok(Self {
            root,
            outer,
            triple,
            inner,
            witness,
            start,
        })
    }

    pub(super) fn outer_trace(
        &self,
        request: &EnvelopeRequest<'_>,
    ) -> TestResult<OuterTrace> {
        let mut shared = budget()?;
        let context = Prepared::new(
            request,
            &Transcript::fresh_allocation(),
            0,
            &mut shared,
        )?;
        let mut transcript = Transcript::fresh_budgeted(&mut shared)?;
        context.bind(self.root, 0, &mut transcript, &mut shared)?;
        Frame::Tau.append(&[], request, &mut transcript, &mut shared)?;
        let tau = core::array::from_fn(|_| transcript.sample());
        Frame::Outer.append(&[], request, &mut transcript, &mut shared)?;
        let (point, terminal) =
            self.outer
                .verify(&mut transcript.borrow_challenger(), 4, 3, 0)?;
        Frame::Triple.append(
            &self.triple,
            request,
            &mut transcript,
            &mut shared,
        )?;
        Ok(OuterTrace {
            tau,
            point: point.as_slice().try_into()?,
            terminal,
            transcript,
            shared,
        })
    }

    pub(super) fn trace(
        &self,
        request: &EnvelopeRequest<'_>,
    ) -> TestResult<Trace> {
        let mut outer = self.outer_trace(request)?;
        Frame::Rho.append(
            &[],
            request,
            &mut outer.transcript,
            &mut outer.shared,
        )?;
        let rho = outer.transcript.sample();
        Frame::Inner.append(
            &[],
            request,
            &mut outer.transcript,
            &mut outer.shared,
        )?;
        let (inner, terminal) = self.inner.verify(
            &mut outer.transcript.borrow_challenger(),
            8,
            2,
            0,
        )?;
        Frame::Witness.append(
            &[self.witness],
            request,
            &mut outer.transcript,
            &mut outer.shared,
        )?;
        Ok(Trace {
            outer,
            rho,
            inner: inner.as_slice().try_into()?,
            terminal,
        })
    }

    pub(super) fn mutate(
        &self,
        input: &[u8],
        target: MutationTarget,
        value: F,
    ) -> TestResult<Vec<u8>> {
        let index = target.field_index();
        let begin = size(self.start as u128 + 16 * index as u128)?;
        let end = size(begin as u128 + 16)?;
        let count = u64::try_from(input.len())?;
        let mut output = budget()?.allocate::<u8>(count, count)?;
        output.extend_from_slice(input);
        let remaining = output.len();
        let target =
            output.get_mut(begin..end).ok_or(CodecError::Truncated {
                needed: end,
                remaining,
            })?;
        target.copy_from_slice(&<[u8; 16]>::from(TowerBytes::from(value)));
        assert_eq!(&output[..begin], &input[..begin]);
        assert_eq!(&output[end..], &input[end..]);
        Ok(output)
    }

    pub(super) fn nonzero_sample(&self) -> TestResult<(OuterSample, F)> {
        for (round, values) in self.outer.round_polys.iter().enumerate() {
            for (slot, &value) in values.iter().enumerate() {
                if value != F::ZERO {
                    return Ok((OuterSample::new(round, slot)?, value));
                }
            }
        }
        Err(EnvelopeError::Claim.into())
    }
}

fn read_rounds(
    reader: &mut CodecReader<'_, '_>,
    rounds: u64,
    width: u64,
) -> TestResult<Rounds> {
    let claimed_sum = reader.read_field()?;
    let mut round_polys =
        reader.allocate(rounds, 8, usize::try_from(width)? * 16)?;
    for _ in 0..rounds {
        let mut values = reader.allocate(width, 3, 16)?;
        for _ in 0..width {
            values.push(reader.read_field()?);
        }
        round_polys.push(values);
    }
    Ok(Rounds {
        claimed_sum,
        round_polys,
        pow_witnesses: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use p3_field::Field;

    use super::super::case::FixedCase;
    use super::*;

    #[test]
    fn mutation_targets_have_fixed_field_indices() -> TestResult {
        let indices = [[1, 2, 3], [4, 5, 6], [7, 8, 9], [10, 11, 12]];
        for (round, values) in indices.into_iter().enumerate() {
            for (slot, index) in values.into_iter().enumerate() {
                let sample = OuterSample::new(round, slot)?;
                assert_eq!(sample.round(), round);
                assert_eq!(sample.slot(), slot);
                assert_eq!(MutationTarget::Outer(sample).field_index(), index);
            }
        }
        assert_eq!(MutationTarget::Witness.field_index(), 33);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "Repository tests retain a Result-returning signature."
    )]
    fn invalid_outer_sample_coordinates_reject() -> TestResult {
        for (round, slot, actual, limit) in [
            (4, 0, 4, 3),
            (0, 3, 3, 2),
            (usize::MAX, 0, usize::MAX, 3),
            (0, usize::MAX, usize::MAX, 2),
        ] {
            assert!(matches!(
                OuterSample::new(round, slot),
                Err(EnvelopeError::Limit {
                    quantity: Quantity::Capacity,
                    actual: rejected,
                    limit: maximum,
                }) if rejected == actual && maximum == limit
            ));
        }
        Ok(())
    }

    #[test]
    fn mutation_ranges_reject_truncated_input() -> TestResult {
        let mut shared = budget()?;
        let case = FixedCase::new(&mut shared)?;
        let statement = case.statement(&mut shared)?;
        let request = case.request(&statement, 0)?;
        let proven = case.prove(&statement, &mut shared)?;
        let bytes = proven.envelope.encode(&request, &mut budget()?)?;
        drop(proven);
        verify_envelope_bytes(&bytes, &request, &mut budget()?)?;
        let snapshot = Snapshot::read(&bytes, &request)?;
        for (target, relative_end) in [
            (MutationTarget::Outer(OuterSample::new(0, 0)?), 32_u128),
            (MutationTarget::Outer(OuterSample::new(3, 2)?), 208),
            (MutationTarget::Witness, 544),
        ] {
            let end = size(snapshot.start as u128 + relative_end)?;
            let length = end.checked_sub(1).ok_or(EnvelopeError::Overflow)?;
            let input = bytes.get(..length).ok_or(EnvelopeError::Claim)?;
            assert!(matches!(
                snapshot.mutate(input, target, F::ONE),
                Err(error) if matches!(
                    error.downcast_ref::<CodecError>(),
                    Some(CodecError::Truncated { needed, remaining })
                        if *needed == end && *remaining == length
                )
            ));
        }
        Ok(())
    }

    #[test]
    fn sample_selection_requires_a_nonzero_outer_sample() -> TestResult {
        let mut shared = budget()?;
        let case = FixedCase::new(&mut shared)?;
        let statement = case.statement(&mut shared)?;
        let request = case.request(&statement, 0)?;
        let proven = case.prove(&statement, &mut shared)?;
        let bytes = proven.envelope.encode(&request, &mut budget()?)?;
        drop(proven);
        verify_envelope_bytes(&bytes, &request, &mut budget()?)?;
        let mut snapshot = Snapshot::read(&bytes, &request)?;
        for samples in &mut snapshot.outer.round_polys {
            samples.fill(F::ZERO);
        }
        assert!(matches!(
            snapshot.nonzero_sample(),
            Err(error) if matches!(
                error.downcast_ref::<EnvelopeError>(),
                Some(EnvelopeError::Claim)
            )
        ));
        snapshot.outer.round_polys[3][2] = F::ONE;
        let (sample, value) = snapshot.nonzero_sample()?;
        assert_eq!((sample.round(), sample.slot(), value), (3, 2, F::ONE));
        let earlier = F::interpolation_node(7);
        snapshot.outer.round_polys[0][1] = earlier;
        let (sample, value) = snapshot.nonzero_sample()?;
        assert_eq!((sample.round(), sample.slot(), value), (0, 1, earlier));
        Ok(())
    }
}
