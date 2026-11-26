use std::fmt::Write;

use b_spartan_pcs::PcsBranch;
use b_spartan_tests::ReferenceChallenger;
use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;

use super::{GeneratorError, TraceRequest, view};
use crate::fixturegen::model::hex;

fn field_tag() -> String {
    let basis = Keccak256Hash.hash_slice(b"p3-scalar-basis-v1");
    format!("BinaryTower(128^1;{})", hex(&basis))
}

pub(super) fn ring_seed(variables: usize) -> Result<Vec<u8>, GeneratorError> {
    let tag = field_tag();
    let mut pattern = String::new();
    pattern.try_reserve_exact(1024)?;
    writeln!(pattern, "Plonky3 Fiat-Shamir Transcript (6 interactions)")?;
    writeln!(
        pattern,
        "0 Atomic Message 16 evaluation_point Fixed({variables}) {tag}"
    )?;
    writeln!(pattern, "1 Atomic Message 11 tensor_rows Fixed(128) {tag}")?;
    writeln!(
        pattern,
        "2 Atomic Challenge 14 batching_point Fixed(7) {tag}"
    )?;
    writeln!(pattern, "3 Begin Protocol 16 batched_sumcheck None Marker")?;
    writeln!(pattern, "4 End Protocol 16 batched_sumcheck None Marker")?;
    writeln!(pattern, "5 Atomic Message 15 surviving_claim Scalar {tag}")?;
    seed(b"p3-sumcheck-bit-ring-switch", &pattern, &[])
}

pub(super) fn sumcheck_seed(rounds: usize) -> Result<Vec<u8>, GeneratorError> {
    if rounds > 28 {
        return Err(GeneratorError::Size {
            actual: rounds,
            maximum: 28,
        });
    }
    let tag = field_tag();
    let count = 2 * rounds;
    let width = count.saturating_sub(1).to_string().len();
    let mut pattern = String::new();
    pattern.try_reserve_exact(8192)?;
    writeln!(
        pattern,
        "Plonky3 Fiat-Shamir Transcript ({count} interactions)"
    )?;
    for round in 0..rounds {
        let message = 2 * round;
        let draw = message + 1;
        writeln!(
            pattern,
            "{message:0>width$} Atomic Message 10 round_poly Fixed(2) {tag}"
        )?;
        writeln!(
            pattern,
            "{draw:0>width$} Atomic Challenge 15 round_challenge Scalar {tag}"
        )?;
    }
    seed(b"p3-sumcheck-quadratic", &pattern, &[0, 0, 0, 1, 0])
}

pub(crate) fn generic_seed(
    rounds: usize,
    degree: usize,
) -> Result<Vec<u8>, GeneratorError> {
    if rounds > 28 || ![2, 3].contains(&degree) {
        return Err(GeneratorError::Record { line: 0, column: 0 });
    }
    let tag = field_tag();
    let count = 1 + 2 * rounds;
    let width = (count - 1).to_string().len();
    let mut pattern = String::new();
    pattern.try_reserve_exact(8192)?;
    writeln!(
        pattern,
        "Plonky3 Fiat-Shamir Transcript ({count} interactions)"
    )?;
    writeln!(
        pattern,
        "{:0>width$} Atomic Message 11 claimed_sum Scalar {tag}",
        0
    )?;
    for round in 0..rounds {
        let message = 1 + 2 * round;
        let draw = message + 1;
        writeln!(
            pattern,
            "{message:0>width$} Atomic Message 10 round_poly Fixed({degree}) {tag}"
        )?;
        writeln!(
            pattern,
            "{draw:0>width$} Atomic Challenge 15 round_challenge Scalar {tag}"
        )?;
    }
    seed(b"p3-sumcheck-generic-degree", &pattern, &[])
}

fn seed(
    name: &[u8],
    pattern: &str,
    instance: &[u8],
) -> Result<Vec<u8>, GeneratorError> {
    let mut identifier = [0; 64];
    identifier[0] = 1;
    identifier[1..=name.len()].copy_from_slice(name);
    identifier[63] =
        u8::try_from(name.len()).map_err(|_| GeneratorError::Overflow)?;
    let mut output = Vec::new();
    output.try_reserve_exact(106)?;
    output.extend_from_slice(&identifier);
    output.extend_from_slice(&Keccak256Hash.hash_slice(pattern.as_bytes()));
    output.extend_from_slice(
        &u32::try_from(instance.len())
            .map_err(|_| GeneratorError::Overflow)?
            .to_be_bytes(),
    );
    output.extend_from_slice(instance);
    output.push(0x80);
    Ok(output)
}

pub(crate) fn observe_seed(
    reference: &mut ReferenceChallenger,
    bytes: &[u8],
) -> Result<usize, GeneratorError> {
    reference.observe(&(bytes.len() as u128).to_le_bytes())?;
    for chunk in bytes.chunks(16) {
        let mut padded = [0; 16];
        padded[..chunk.len()].copy_from_slice(chunk);
        reference.observe(&padded)?;
    }
    Ok(1 + bytes.len().div_ceil(16))
}

pub(super) fn bind_context(
    request: &TraceRequest<'_>,
    reference: &mut ReferenceChallenger,
) -> Result<usize, GeneratorError> {
    Ok(bind_public_context(request, reference)?
        + bind_entry(request, reference)?)
}

pub(crate) fn bind_public_context(
    request: &TraceRequest<'_>,
    reference: &mut ReferenceChallenger,
) -> Result<usize, GeneratorError> {
    let payload = public_context_payload(request)?;
    reference.frame(b"ring/component/context", &payload)?;
    view::frame_fields(b"ring/component/context".len(), payload.len())
}

pub(crate) fn public_context_payload(
    request: &TraceRequest<'_>,
) -> Result<Vec<u8>, GeneratorError> {
    let mut payload = Vec::new();
    payload.try_reserve_exact(1024)?;
    for identifier in [
        b"ring-s6-component-v1".as_slice(),
        b"binary-spartan/research-v1",
        b"ligerito-native-gf128-extension-v2",
        b"row-major/point-msb/pack-lsb128-v1",
        b"tower128-ghash-native-v1",
    ] {
        payload.extend_from_slice(
            &u32::try_from(identifier.len())
                .map_err(|_| GeneratorError::Overflow)?
                .to_le_bytes(),
        );
        payload.extend_from_slice(identifier);
    }
    payload.extend_from_slice(&1_u32.to_le_bytes());
    context_numbers(request, &mut payload)?;
    payload.extend_from_slice(&request.root);
    Ok(payload)
}

pub(super) fn bind_entry(
    request: &TraceRequest<'_>,
    reference: &mut ReferenceChallenger,
) -> Result<usize, GeneratorError> {
    let mut entry = [0; 48];
    entry[..32].copy_from_slice(&request.root);
    entry[32..].copy_from_slice(&request.value);
    reference.frame(b"ring/component/entry", &entry)?;
    view::frame_fields(b"ring/component/entry".len(), 48)
}

fn context_numbers(
    request: &TraceRequest<'_>,
    output: &mut Vec<u8>,
) -> Result<(), GeneratorError> {
    let original = request.shape.original();
    let dimensions = request.shape.dimensions();
    let branch = match request.geometry.branch() {
        PcsBranch::Direct => 0,
        PcsBranch::SmallRecursive => 1,
        PcsBranch::LargeRecursive => 2,
    };
    let numbers = [
        original.batch_size,
        original.rows,
        original.public_bits,
        original.private_bits,
        dimensions.batch_size,
        dimensions.rows,
        dimensions.half_width,
        dimensions.columns,
        dimensions.packed_elements,
        dimensions.d_t as usize,
        dimensions.d_x as usize,
        dimensions.d_y as usize,
        dimensions.n_p as usize,
        branch,
        request.geometry.terminal_elements(),
        request.geometry.levels().len(),
    ];
    append_words(output, &numbers)?;
    for level in request.geometry.levels() {
        output.extend_from_slice(&view::level_bytes(level)?);
    }
    Ok(())
}

fn append_words(
    output: &mut Vec<u8>,
    numbers: &[usize],
) -> Result<(), GeneratorError> {
    for &number in numbers {
        output.extend_from_slice(
            &u64::try_from(number)
                .map_err(|_| GeneratorError::Overflow)?
                .to_le_bytes(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_seeds_match_literal_zero_and_one_round_patterns()
    -> Result<(), GeneratorError> {
        let tag = "BinaryTower(128^1;cfa353fe66eeeae7600254a68073d57125abac3820fde7a3e32c84482b826469)";
        let zero_pattern = format!(
            "Plonky3 Fiat-Shamir Transcript (1 interactions)\n0 Atomic Message 11 claimed_sum Scalar {tag}\n"
        );
        let one_pattern = format!(
            "Plonky3 Fiat-Shamir Transcript (3 interactions)\n0 Atomic Message 11 claimed_sum Scalar {tag}\n1 Atomic Message 10 round_poly Fixed(3) {tag}\n2 Atomic Challenge 15 round_challenge Scalar {tag}\n"
        );
        for (rounds, pattern) in [(0, zero_pattern), (1, one_pattern)] {
            let bytes = generic_seed(rounds, 3)?;
            assert_eq!(bytes.len(), 101);
            assert_eq!(&bytes[1..27], b"p3-sumcheck-generic-degree");
            assert_eq!(bytes[63], 26);
            assert_eq!(
                &bytes[64..96],
                &Keccak256Hash.hash_slice(pattern.as_bytes())
            );
            assert_eq!(&bytes[96..], &[0, 0, 0, 0, 0x80]);
        }
        assert!(matches!(
            generic_seed(29, 3),
            Err(GeneratorError::Record { .. })
        ));
        assert!(matches!(
            generic_seed(1, 1),
            Err(GeneratorError::Record { .. })
        ));
        Ok(())
    }

    #[test]
    fn typed_seeds_bind_scalar_basis_dimensions_and_nested_evaluation_label()
    -> Result<(), GeneratorError> {
        assert_eq!(
            field_tag(),
            "BinaryTower(128^1;cfa353fe66eeeae7600254a68073d57125abac3820fde7a3e32c84482b826469)"
        );
        let ring = ring_seed(7)?;
        assert_eq!(ring.len(), 101);
        assert_eq!(ring[0], 1);
        assert_eq!(&ring[1..28], b"p3-sumcheck-bit-ring-switch");
        assert_eq!(ring[63], 27);
        assert_eq!(&ring[96..], &[0, 0, 0, 0, 0x80]);
        assert_ne!(&ring[64..96], &ring_seed(8)?[64..96]);
        let child = sumcheck_seed(1)?;
        assert_eq!(child.len(), 106);
        assert_eq!(&child[96..], &[0, 0, 0, 5, 0, 0, 0, 1, 0, 0x80]);
        assert_ne!(&child[64..96], &sumcheck_seed(6)?[64..96]);
        assert!(matches!(
            sumcheck_seed(29),
            Err(GeneratorError::Size {
                actual: 29,
                maximum: 28
            })
        ));
        Ok(())
    }

    #[test]
    fn seed_observation_uses_length_and_padded_fields()
    -> Result<(), GeneratorError> {
        let bytes = [3; 17];
        let mut actual = ReferenceChallenger::new(1024)?;
        let mut expected = ReferenceChallenger::new(1024)?;
        assert_eq!(observe_seed(&mut actual, &bytes)?, 3);
        expected.observe(&17_u128.to_le_bytes())?;
        expected.observe(&[3; 16])?;
        let mut tail = [0; 16];
        tail[0] = 3;
        expected.observe(&tail)?;
        let checkpoint = actual.sample()?;
        assert_eq!(checkpoint, expected.sample()?);
        let mut raw = ReferenceChallenger::new(1024)?;
        raw.observe(&bytes)?;
        assert_ne!(checkpoint, raw.sample()?);
        Ok(())
    }
}
