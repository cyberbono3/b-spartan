use super::{config, error::FixtureError, record::Record, verify};
use b_spartan::ring_switch::{
    RingClaim, RingCodecError, RingContext, RingError, RingRequest,
    bind_context, decode_and_verify,
};
use b_spartan_core::{
    CodecBudget, CodecError, CodecLimits, TowerBytes, Transcript,
};
use b_spartan_pcs::{OpeningCodecError, PcsProfile};

fn attempt(
    record: &Record,
    bytes: &[u8],
    budget: &mut CodecBudget,
) -> Result<Result<(), RingCodecError>, FixtureError> {
    let shape = config::shape(record.case)?;
    let limits = config::limits(record.case)?;
    let context = RingContext::new(
        &shape,
        PcsProfile::LigeritoNativeGf128ExtensionV2,
        &limits,
    )?;
    let point = verify::fields(&record.point);
    let request = RingRequest {
        context: &context,
        root: record.root.into(),
        claim: RingClaim::new(
            &point,
            TowerBytes::from(record.value).into(),
            &context,
        )?,
        limits: &limits,
        caller_memory: config::caller(),
    };
    let mut transcript = Transcript::fresh();
    let bound = bind_context(
        &context,
        request.root,
        &limits,
        config::caller(),
        &mut transcript,
        budget,
    );
    Ok(bound.map_err(RingCodecError::from).and_then(|()| {
        decode_and_verify(bytes, &request, &mut transcript, budget).map(|_| ())
    }))
}

pub(crate) fn check(record: &Record, proof: &[u8]) -> Result<(), FixtureError> {
    verify::verify(record, proof)?;
    for cut in [
        0,
        3,
        4,
        2051,
        2052,
        record.case.boundary() - 1,
        record.case.boundary(),
        proof.len() - 1,
    ] {
        if !matches!(
            attempt(record, &proof[..cut], &mut config::budget()?)?,
            Err(RingCodecError::Codec(CodecError::Truncated { .. })
                | RingCodecError::Pcs(OpeningCodecError::Codec(
                    CodecError::Truncated { .. }
                )))
        ) {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Proof,
            ));
        }
    }
    let mut trailing = Vec::new();
    trailing.try_reserve_exact(proof.len() + 1)?;
    trailing.extend_from_slice(proof);
    trailing.push(0);
    let rejected = match attempt(record, &trailing, &mut config::budget()?)? {
        Err(RingCodecError::Ring(RingError::Limit {
            quantity: b_spartan::ring_switch::RingQuantity::Capacity,
            actual,
            limit,
        })) => {
            record.case.n <= 8
                && actual == proof.len() + 1
                && limit == proof.len()
        }
        Err(RingCodecError::Codec(CodecError::TrailingBytes {
            remaining: 1,
        })) => record.case.n > 8,
        _ => false,
    };
    if !rejected {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Proof,
        ));
    }
    let mut failed = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 0,
    });
    if !matches!(
        attempt(record, proof, &mut failed)?,
        Err(RingCodecError::Ring(RingError::Codec(
            CodecError::ResourceLimit { .. }
        )))
    ) {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    if !matches!(
        attempt(record, proof, &mut failed)?,
        Err(RingCodecError::Ring(RingError::Codec(CodecError::Failed)))
    ) {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    Ok(())
}
