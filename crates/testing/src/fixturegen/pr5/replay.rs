use b_spartan_core::{
    CryptographicHasher, Keccak256Hash, LayoutLimits, OriginalDimensions,
    PackedShape,
};
use b_spartan_pcs::{CandidateGeometry, GeometryLimits};
use b_spartan_tests::ReferenceChallenger;

use super::super::{
    GeneratorError,
    error::OracleCheckpoint,
    oracle::{Arithmetic, FactoredTable, FieldMap},
    ring,
    ring_trace::{self, Trace, TraceRequest},
};
use super::input::CaptureCase;

pub(super) struct Replayed {
    pub(super) header: Vec<u8>,
    pub(super) outer_seed: Vec<u8>,
    pub(super) inner_seed: Vec<u8>,
    pub(super) trace: Trace,
    pub(super) native_point: Vec<u128>,
    pub(super) native_value: u128,
    pub(super) work: usize,
    pub(super) frames: [ExpectedFrame; 2],
}

pub(super) struct ExpectedFrame {
    pub(super) frame: Vec<u8>,
    pub(super) observed: Vec<u8>,
}

struct ReplayedRounds {
    point: Vec<[u8; 16]>,
    seed: Vec<u8>,
}

pub(super) fn replay(
    capture: &CaptureCase,
    identity: &[u8],
    proof: &[u8],
    map: &FieldMap,
) -> Result<Replayed, GeneratorError> {
    let n = capture.case.variables() as usize;
    let (shape, geometry) = shape(capture)?;
    let header = header(capture.case.elements(), identity)?;
    let span = header.len() + 32 + 16 * (6 + 3 * n + 16);
    let prefix = proof.get(..span).ok_or(GeneratorError::Record {
        line: 0,
        column: span,
    })?;
    if prefix[..header.len()] != header
        || prefix[header.len()..header.len() + 32] != capture.root
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Root,
        });
    }
    let request = TraceRequest {
        case: capture.case,
        shape: &shape,
        geometry: &geometry,
        root: capture.root,
        point: &capture.point,
        value: capture.value,
        proof: &proof[span..],
    };
    let mut arithmetic = Arithmetic::new(4_000_000_000);
    check_model(capture, &geometry, map, &mut arithmetic)?;
    let mut reference = ReferenceChallenger::new(2 << 20)?;
    reference.frame(b"protocol/pr5-component/context", &header)?;
    let ring_context = ring_trace::public_context_payload(&request)?;
    reference.frame(b"ring/component/context", &ring_context)?;
    let spartan = &prefix[header.len() + 32..];
    let [outer_seed, inner_seed] =
        spartan_replay(capture, spartan, &mut reference)?;
    let trace = ring_trace::replay_with_reference(
        &request,
        &mut reference,
        map,
        &mut arithmetic,
    )?;
    if trace.point != capture.outgoing
        || trace.value != capture.outgoing_value
        || trace.checkpoints != capture.checkpoints
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Terminal,
        });
    }
    let mut native_point = polynomial_point(&trace.point, map)?;
    let native_value = map.polynomial(trace.value);
    if FactoredTable::new(capture.case)
        .evaluate(&native_point, &mut arithmetic)?
        != native_value
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    native_point.reverse();
    let frames = [
        expected_frame(b"protocol/pr5-component/context", &header)?,
        expected_frame(b"ring/component/context", &ring_context)?,
    ];
    Ok(Replayed {
        header,
        outer_seed,
        inner_seed,
        trace,
        native_point,
        native_value,
        work: arithmetic.used(),
        frames,
    })
}

fn shape(
    capture: &CaptureCase,
) -> Result<(PackedShape, CandidateGeometry), GeneratorError> {
    let elements = capture.case.elements();
    let shape = PackedShape::new(
        OriginalDimensions {
            batch_size: elements,
            rows: 1,
            public_bits: 1,
            private_bits: 128,
        },
        &LayoutLimits {
            max_batch_size: elements,
            max_rows: 1,
            max_input_wires: 130,
            max_public_bits: elements,
            max_private_bits: 128 * elements,
            max_table_elements: 256 * elements,
            max_table_bytes: 4096 * elements,
        },
    )?;
    let geometry = CandidateGeometry::new(
        elements,
        &GeometryLimits {
            max_packed_elements: elements,
            max_row_width: 256,
            max_encoded_rows: 4 * elements,
            max_tree_depth: 20,
            max_allocation_bytes: 256 << 20,
            max_work_units: usize::try_from(1_000_000_000_000_u64)
                .map_err(|_| GeneratorError::Overflow)?,
        },
    )?;
    Ok((shape, geometry))
}

fn header(elements: usize, identity: &[u8]) -> Result<Vec<u8>, GeneratorError> {
    let mut circuit = Vec::new();
    circuit.try_reserve_exact(60)?;
    circuit.extend_from_slice(&1_u32.to_le_bytes());
    for value in [1_u64, 1, 128, 0, 0, 0] {
        circuit.extend_from_slice(&value.to_le_bytes());
    }
    circuit.extend_from_slice(&1_u32.to_le_bytes());
    circuit.extend_from_slice(&1_u32.to_le_bytes());
    let digest = Keccak256Hash.hash_iter(
        b"binary-spartan/circuit/core-1-s3-v1"
            .iter()
            .chain(&circuit)
            .copied(),
    );
    let mut header = Vec::new();
    header.try_reserve_exact(68 + identity.len() + elements)?;
    header.extend_from_slice(&1_u32.to_le_bytes());
    header.extend_from_slice(&0_u32.to_le_bytes());
    header.extend_from_slice(&digest);
    header.extend_from_slice(&1_u32.to_le_bytes());
    header.extend_from_slice(&(elements as u64).to_le_bytes());
    header.extend_from_slice(&(identity.len() as u64).to_le_bytes());
    header.extend_from_slice(identity);
    header.extend_from_slice(&(elements as u64).to_le_bytes());
    header.resize(header.len() + elements, 0);
    Ok(header)
}

fn check_model(
    capture: &CaptureCase,
    geometry: &CandidateGeometry,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<(), GeneratorError> {
    let model = FactoredTable::new(capture.case);
    if model.root(geometry.levels()[0].row_width, arithmetic)? != capture.root {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Root,
        });
    }
    let point = polynomial_point(&capture.point, map)?;
    let incoming = ring::oracle::incoming(
        model.materialize(arithmetic)?,
        &point,
        map,
        arithmetic,
    )?;
    if map.tower(incoming)? != capture.value {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    Ok(())
}

fn spartan_replay(
    capture: &CaptureCase,
    bytes: &[u8],
    reference: &mut ReferenceChallenger,
) -> Result<[Vec<u8>; 2], GeneratorError> {
    let n = capture.case.variables() as usize;
    if bytes[..bytes.len() - 16].iter().any(|&byte| byte != 0)
        || bytes[bytes.len() - 16..] != capture.value
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Round,
        });
    }
    reference.frame(b"outer/tau", &[])?;
    for _ in 0..n {
        reference.sample()?;
    }
    reference.frame(b"outer", &[])?;
    let outer_end = 16 * (1 + 3 * n);
    let outer = rounds(&bytes[..outer_end], 3, reference)?;
    reference.frame(b"outer/abc", &bytes[outer_end..outer_end + 48])?;
    reference.frame(b"inner/rho", &[])?;
    reference.sample()?;
    reference.frame(b"inner", &[])?;
    let inner = rounds(&bytes[outer_end + 48..bytes.len() - 16], 2, reference)?;
    if outer.point != capture.outer || inner.point != capture.inner {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Round,
        });
    }
    if outer
        .point
        .iter()
        .chain(inner.point.iter().skip(1))
        .ne(&capture.point)
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Evaluation,
        });
    }
    reference.frame(b"witness/eval", &capture.value)?;
    Ok([outer.seed, inner.seed])
}

fn rounds(
    bytes: &[u8],
    degree: usize,
    reference: &mut ReferenceChallenger,
) -> Result<ReplayedRounds, GeneratorError> {
    let count = (bytes.len() - 16) / (degree * 16);
    let seed = ring_trace::generic_seed(count, degree)?;
    ring_trace::observe_seed(reference, &seed)?;
    reference.observe(&bytes[..16])?;
    let mut point = Vec::new();
    point.try_reserve_exact(count)?;
    for round in bytes[16..].chunks_exact(degree * 16) {
        reference.observe(round)?;
        point.push(reference.sample()?);
    }
    Ok(ReplayedRounds { point, seed })
}

fn polynomial_point(
    point: &[[u8; 16]],
    map: &FieldMap,
) -> Result<Vec<u128>, GeneratorError> {
    let mut converted = Vec::new();
    converted.try_reserve_exact(point.len())?;
    converted.extend(point.iter().map(|&field| map.polynomial(field)));
    Ok(converted)
}

fn expected_frame(
    label: &[u8],
    payload: &[u8],
) -> Result<ExpectedFrame, GeneratorError> {
    let length = label
        .len()
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(12))
        .ok_or(GeneratorError::Overflow)?;
    let padded = length
        .checked_next_multiple_of(16)
        .ok_or(GeneratorError::Overflow)?;
    let mut frame = Vec::new();
    frame.try_reserve_exact(length)?;
    frame.extend_from_slice(
        &u32::try_from(label.len())
            .map_err(|_| GeneratorError::Overflow)?
            .to_le_bytes(),
    );
    frame.extend_from_slice(label);
    frame.extend_from_slice(
        &u64::try_from(payload.len())
            .map_err(|_| GeneratorError::Overflow)?
            .to_le_bytes(),
    );
    frame.extend_from_slice(payload);
    let observed_length =
        padded.checked_add(16).ok_or(GeneratorError::Overflow)?;
    let mut observed = Vec::new();
    observed.try_reserve_exact(observed_length)?;
    observed.extend_from_slice(&(length as u128).to_le_bytes());
    observed.extend_from_slice(&frame);
    observed.resize(observed_length, 0);
    Ok(ExpectedFrame { frame, observed })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expected_frames_include_fixed_width_lengths_and_seed_padding()
    -> Result<(), GeneratorError> {
        let frame = expected_frame(b"x", &[0xa7, 0x03])?;
        assert_eq!(
            frame.frame,
            [1, 0, 0, 0, b'x', 2, 0, 0, 0, 0, 0, 0, 0, 0xa7, 0x03]
        );
        assert_eq!(frame.observed.len(), 32);
        assert_eq!(&frame.observed[..16], &15_u128.to_le_bytes());
        assert_eq!(&frame.observed[16..31], frame.frame);
        assert_eq!(frame.observed[31], 0);
        Ok(())
    }
}
