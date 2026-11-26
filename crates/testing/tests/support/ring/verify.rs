use super::{
    config,
    error::FixtureError,
    record::{Mutation, Record},
};
use b_spartan::ring_switch::{
    RingClaim, RingCodecError, RingContext, RingError, RingRequest,
    bind_context, decode_and_verify, verify_ring_opening,
};
use b_spartan_core::{BinaryField128, TowerBytes, Transcript};
use b_spartan_pcs::{
    OpeningCodecError, OpeningError, OpeningHeaderField, PcsProfile,
};
use p3_challenger::CanSample;

pub(crate) fn fields(point: &[[u8; 16]]) -> Vec<BinaryField128> {
    point
        .iter()
        .map(|&bytes| BinaryField128::from(TowerBytes::from(bytes)))
        .collect()
}
pub(crate) fn bytes(value: BinaryField128) -> [u8; 16] {
    TowerBytes::from(value).into()
}
pub(crate) fn checkpoints(transcript: &mut Transcript) -> [[u8; 16]; 4] {
    std::array::from_fn(|_| bytes(transcript.borrow_challenger().sample()))
}

pub(crate) fn verify(
    record: &Record,
    proof: &[u8],
) -> Result<(), FixtureError> {
    let shape = config::shape(record.case)?;
    let limits = config::limits(record.case)?;
    let context = RingContext::new(
        &shape,
        PcsProfile::LigeritoNativeGf128ExtensionV2,
        &limits,
    )?;
    let point = fields(&record.point);
    config::check_caller(&[
        point.capacity() * 16,
        proof.len().max(config::FILE_CAP),
        record.point.capacity() * 16,
        record.outgoing.capacity() * 16,
    ])?;
    let request = RingRequest {
        context: &context,
        root: record.root.into(),
        claim: RingClaim::new(
            &point,
            BinaryField128::from(TowerBytes::from(record.value)),
            &context,
        )?,
        limits: &limits,
        caller_memory: config::caller(),
    };
    let mut transcript = Transcript::fresh();
    let mut budget = config::budget()?;
    bind_context(
        &context,
        request.root,
        &limits,
        config::caller(),
        &mut transcript,
        &mut budget,
    )?;
    let result =
        decode_and_verify(proof, &request, &mut transcript, &mut budget);
    if record.mutation != Mutation::Accept {
        return reject(record, result.map(|_| ()));
    }
    let opening = result?;
    if checkpoints(&mut transcript) != record.checkpoints
        || opening
            .outgoing_point()
            .as_slice()
            .iter()
            .copied()
            .map(bytes)
            .ne(record.outgoing.iter().copied())
        || bytes(opening.outgoing_value()) != record.outgoing_value
    {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Claim,
        ));
    }
    typed(&opening, &request, record.checkpoints)?;
    let encoded = encode(&opening, &request, &transcript, &mut budget)?;
    if encoded != proof {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Proof,
        ));
    }
    Ok(())
}

pub(crate) fn encode(
    opening: &b_spartan::ring_switch::RingOpening,
    request: &RingRequest<'_>,
    transcript: &Transcript,
    budget: &mut b_spartan_core::CodecBudget,
) -> Result<Vec<u8>, FixtureError> {
    let length = opening.encoded_len(
        request,
        &transcript.allocation_snapshot(),
        budget,
    )?;
    if length > config::FILE_CAP {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    let count = u64::try_from(length).map_err(|_| FixtureError::Overflow)?;
    let mut output = budget.allocate(count, count).map_err(RingError::from)?;
    output.resize(length, 0);
    config::check_caller(&[
        output.capacity(),
        transcript.allocation_bound(0).map_err(RingError::from)?,
    ])?;
    opening.encode_into(
        request,
        &transcript.allocation_snapshot(),
        &mut output,
        budget,
    )?;
    Ok(output)
}

pub(crate) fn typed(
    opening: &b_spartan::ring_switch::RingOpening,
    request: &RingRequest<'_>,
    expected: [[u8; 16]; 4],
) -> Result<(), FixtureError> {
    let mut transcript = Transcript::fresh();
    let mut budget = config::budget()?;
    // At n_p <=17, tensor, round and outgoing-point capacities total less than8192bytes.
    bind_context(
        request.context,
        request.root,
        request.limits,
        config::retaining(request.limits, 8192)?,
        &mut transcript,
        &mut budget,
    )?;
    verify_ring_opening(opening, request, &mut transcript, &mut budget)?;
    if checkpoints(&mut transcript) != expected {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Transcript,
        ));
    }
    Ok(())
}

fn reject(
    record: &Record,
    result: Result<(), RingCodecError>,
) -> Result<(), FixtureError> {
    let actual = match result {
        Ok(()) => {
            return Err(FixtureError::UnexpectedAcceptance {
                expected: record.mutation,
            });
        }
        Err(actual) => actual,
    };
    let matches = match (record.mutation, &actual) {
        (
            Mutation::WrongValue,
            RingCodecError::Ring(RingError::Reduction(_)),
        )
        | (Mutation::RingVersion, RingCodecError::Revision { actual: 2 })
        | (
            Mutation::PcsVersion,
            RingCodecError::Pcs(OpeningCodecError::Header {
                field: OpeningHeaderField::Revision,
                expected: 1,
                actual: 2,
            }),
        ) => true,
        (
            Mutation::Semantic,
            RingCodecError::Ring(RingError::Opening(OpeningError::DirectRoot)),
        ) => record.case.n <= 8,
        (
            Mutation::Semantic,
            RingCodecError::Ring(RingError::Opening(OpeningError::Sumcheck {
                level: 0,
                round: 0,
            })),
        ) => record.case.n > 8,
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(FixtureError::UnexpectedRejection {
            expected: record.mutation,
            actual,
        })
    }
}
