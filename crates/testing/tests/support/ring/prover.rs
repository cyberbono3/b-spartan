use super::{
    config::{self, Case},
    data::{self, SEED},
    digest,
    error::FixtureError,
    record::{Mutation, Record},
    verify::{bytes, checkpoints},
};
use b_spartan::ring_switch::{
    RingClaim, RingCommitRequest, RingContext, RingRequest, bind_context,
    commit_packed, prove_ring_opening,
};
use b_spartan_core::{BinaryField128 as F, Transcript};
use b_spartan_pcs::{CommitmentScratch, PcsProfile};
use p3_binary_field::Ghash128;
use p3_field::PrimeCharacteristicRing;

fn polynomial(value: u128) -> F {
    Ghash128::from_le_bytes(value.to_le_bytes()).into()
}

fn table(case: Case) -> Result<Vec<F>, FixtureError> {
    let factor = |i: u128| {
        polynomial(
            (1 << 127)
                | (SEED
                    ^ u128::from(case.n)
                    ^ (u128::from(case.mode) << 96)
                    ^ i.wrapping_mul(
                        0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03,
                    )),
        )
    };
    let mut table = Vec::new();
    table.try_reserve_exact(case.elements())?;
    if table.capacity() > 2 * case.elements() {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Resources,
        ));
    }
    table.resize(case.elements(), F::ZERO);
    if case.mode == 2 {
        table[case.elements() - 1] = polynomial(0x87 << 112);
    } else {
        table[0] = factor(0);
        for i in 1..case.elements() {
            table[i] =
                table[i & (i - 1)] * factor(u128::from(i.trailing_zeros()) + 1);
        }
    }
    Ok(table)
}

fn fold(mut values: Vec<F>, point: &[F]) -> F {
    for &coordinate in point {
        let half = values.len() / 2;
        for i in 0..half {
            let left = values[i];
            let right = values[i + half];
            values[i] = left + coordinate * (left + right);
        }
        values.truncate(half);
    }
    values[0]
}

fn incoming(table: &[F], point: &[F], n: usize) -> Result<F, FixtureError> {
    let weights: [F; 128] = std::array::from_fn(|index| {
        point[n..]
            .iter()
            .enumerate()
            .fold(F::ONE, |weight, (bit, &value)| {
                weight
                    * if index & (1 << (6 - bit)) == 0 {
                        F::ONE + value
                    } else {
                        value
                    }
            })
    });
    let mut selected = Vec::new();
    selected.try_reserve_exact(table.len())?;
    config::check_caller(&[table.len() * 16, selected.capacity() * 16])?;
    for &word in table {
        let bits = u128::from_le_bytes(bytes(word));
        selected.push(
            weights
                .iter()
                .enumerate()
                .filter(|(bit, _)| bits & (1 << bit) != 0)
                .fold(F::ZERO, |sum, (_, &weight)| sum + weight),
        );
    }
    Ok(fold(selected, &point[..n]))
}

pub(crate) fn prove(
    case: Case,
    index: usize,
) -> Result<(Record, Vec<u8>), FixtureError> {
    let shape = config::shape(case)?;
    let limits = config::limits(case)?;
    let context = RingContext::new(
        &shape,
        PcsProfile::LigeritoNativeGf128ExtensionV2,
        &limits,
    )?;
    let table = table(case)?;
    let mut bits = Vec::new();
    bits.try_reserve_exact(case.elements() * 16)?;
    for &word in &table {
        bits.extend_from_slice(&bytes(word));
    }
    config::check_caller(&[table.capacity() * 16, bits.capacity()])?;
    let mut scratch = CommitmentScratch::default();
    let mut budget = config::budget()?;
    let state = commit_packed(
        &RingCommitRequest {
            context: &context,
            bits: &bits,
            limits: &limits,
            caller_memory: config::caller(),
        },
        &mut scratch,
        &mut budget,
    )?;
    let root = state.root();
    let point: Vec<_> = (0..case.n as usize + 7)
        .map(|i| polynomial(data::point_polynomial(case, i)))
        .collect();
    config::check_caller(&[
        table.capacity() * 16,
        bits.capacity(),
        point.capacity() * 16,
    ])?;
    let value = incoming(&table, &point, case.n as usize)?;
    let request = RingRequest {
        context: &context,
        root,
        claim: RingClaim::new(&point, value, &context)?,
        limits: &limits,
        caller_memory: config::caller(),
    };
    let mut transcript = Transcript::fresh();
    bind_context(
        &context,
        request.root,
        &limits,
        config::retaining(&limits, bits.len())?,
        &mut transcript,
        &mut budget,
    )?;
    let opening =
        prove_ring_opening(state, &request, &mut transcript, &mut budget)?;
    drop(bits);
    drop(scratch);
    if fold(table, opening.outgoing_point().as_slice())
        != opening.outgoing_value()
    {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Claim,
        ));
    }
    let expected = checkpoints(&mut transcript);
    super::verify::typed(&opening, &request, expected)?;
    let proof =
        super::verify::encode(&opening, &request, &transcript, &mut budget)?;
    let record = Record {
        case,
        mutation: Mutation::Accept,
        path: format!("proofs/{index:03}.bin"),
        length: proof.len(),
        hash: digest(&proof),
        root: root.into(),
        point: point.into_iter().map(bytes).collect(),
        value: bytes(value),
        outgoing: opening
            .outgoing_point()
            .as_slice()
            .iter()
            .copied()
            .map(bytes)
            .collect(),
        outgoing_value: bytes(opening.outgoing_value()),
        checkpoints: expected,
    };
    drop(opening);
    drop(transcript);
    super::verify::verify(&record, &proof)?;
    Ok((record, proof))
}
