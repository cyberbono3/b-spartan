use b_spartan_core::{CodecReader, TowerBytes, TranscriptLabel};
use p3_sumcheck::generic_degree::GenericDegreeProof;

use super::super::*;

type Rounds = GenericDegreeProof<F, F>;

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
            &Transcript::fresh().allocation_snapshot(),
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
        let mut transcript = Transcript::fresh();
        let context = Prepared::new(
            request,
            &transcript.allocation_snapshot(),
            0,
            &mut shared,
        )?;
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
        index: usize,
        value: F,
    ) -> TestResult<Vec<u8>> {
        bound(index, 33, Quantity::Capacity)?;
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

    pub(super) fn nonzero_sample(&self) -> TestResult<(usize, F)> {
        for (round, values) in self.outer.round_polys.iter().enumerate() {
            for (slot, &value) in values.iter().enumerate() {
                if value != F::ZERO {
                    return Ok((1 + 3 * round + slot, value));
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
