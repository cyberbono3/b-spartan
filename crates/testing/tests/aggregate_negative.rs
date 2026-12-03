#[path = "support/aggregate/mod.rs"]
mod aggregate;

use aggregate::{
    Case, Fixture, TestResult, Variant, budget, load, terminal_offset,
};
use b_spartan::component::{EnvelopeError, verify_envelope_bytes};
use b_spartan::ring_switch::{RingCodecError, RingError, RingQuantity};
use b_spartan_core::{CodecBudget, CodecError, CodecLimits, CodecResource};
use b_spartan_pcs::{OpeningCodecError, OpeningError, OpeningPart};

#[test]
fn portable_aggregate_mutations_and_recovery_use_the_dependency() -> TestResult
{
    let fixtures = load()?;
    let mut calls = 0;
    for fixture in &fixtures[..6] {
        assert_eq!(fixture.variant, Variant::Main);
        let case = Case::new(fixture.variables, Variant::Main)?;
        terminal_offset(fixture, &case, &fixture.bytes)?;
        calls += context_mutations(fixture)?;
        calls += framing_mutations(fixture, &case)?;
        calls += terminal_and_budget(fixture, &case)?;
        let statement = case.statement()?;
        verify_envelope_bytes(
            &fixture.bytes,
            &case.request(&statement),
            &mut budget(),
        )?;
        calls += 1;
    }
    let original = Case::new(9, Variant::Main)?;
    for alternative in &fixtures[6..] {
        assert_ne!(alternative.variant, Variant::Main);
        assert!(matches!(
            verify(&original, &alternative.bytes),
            Err(EnvelopeError::Context)
        ));
        calls += 1;
    }
    assert_eq!(calls, 64);
    Ok(())
}

#[test]
fn initialization_and_header_share_the_allocation_budget() -> TestResult {
    let fixtures = load()?;
    let fixture = &fixtures[3];
    assert_eq!(fixture.variables, 9);
    assert_eq!(fixture.variant, Variant::Main);
    let case = Case::new(9, Variant::Main)?;
    let statement = case.statement()?;
    let request = case.request(&statement);
    verify_envelope_bytes(&fixture.bytes, &request, &mut budget())?;
    let header_bytes = 68 + case.identity.len() + case.public.len();
    let mut exhausted = CodecBudget::new(CodecLimits {
        bytes: 256 << 20,
        allocation: 448,
        work: 1_000_000_000_000,
    });
    assert!(matches!(
        verify_envelope_bytes(&fixture.bytes, &request, &mut exhausted),
        Err(EnvelopeError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Allocation,
            requested,
            remaining: 0,
        })) if requested == header_bytes
    ));
    assert!(matches!(
        verify_envelope_bytes(&fixture.bytes, &request, &mut exhausted),
        Err(EnvelopeError::Codec(CodecError::Failed))
    ));
    verify_envelope_bytes(&fixture.bytes, &request, &mut budget())?;
    Ok(())
}

fn verify(case: &Case, bytes: &[u8]) -> Result<(), EnvelopeError> {
    let statement = b_spartan::r1cs::Statement::new(
        &case.circuit,
        b_spartan::r1cs::StatementInput {
            batch_size: case.public.len(),
            public_bits: &case.public,
            batch_identity: b_spartan::r1cs::BatchIdentity::from(
                case.identity.as_slice(),
            ),
        },
        &case.spartan.frontend,
        &mut budget(),
    )?;
    verify_envelope_bytes(bytes, &case.request(&statement), &mut budget())
}

fn context_mutations(fixture: &Fixture) -> TestResult<usize> {
    let alternative = Case::new(fixture.variables, Variant::Circuit)?;
    assert!(matches!(
        verify(&alternative, &fixture.bytes),
        Err(EnvelopeError::Context)
    ));
    let mut public = Case::new(fixture.variables, Variant::Main)?;
    public.public[0] ^= 1;
    assert!(matches!(
        verify(&public, &fixture.bytes),
        Err(EnvelopeError::Context)
    ));
    let mut identity = Case::new(fixture.variables, Variant::Main)?;
    identity.identity.extend_from_slice(b"/different");
    assert!(matches!(
        verify(&identity, &fixture.bytes),
        Err(EnvelopeError::Context)
    ));
    Ok(3)
}

fn framing_mutations(fixture: &Fixture, case: &Case) -> TestResult<usize> {
    for (offset, value) in [(0, 2), (4, 1)] {
        let mut bytes = fixture.bytes.clone();
        bytes[offset] = value;
        assert!(matches!(verify(case, &bytes), Err(EnvelopeError::Context)));
    }
    let last = fixture
        .bytes
        .len()
        .checked_sub(1)
        .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    assert!(matches!(
        verify(case, &fixture.bytes[..last]),
        Err(EnvelopeError::RingCodec(RingCodecError::Pcs(
            OpeningCodecError::Codec(CodecError::Truncated { .. })
        )))
    ));
    let mut bytes = fixture.bytes.clone();
    bytes.push(0);
    let result = verify(case, &bytes);
    if case.variables <= 8 {
        assert!(
            matches!(result, Err(EnvelopeError::RingCodec(RingCodecError::Ring(RingError::Limit {
            quantity: RingQuantity::Capacity, actual, limit,
        }))) if actual == limit + 1)
        );
    } else {
        assert!(matches!(
            result,
            Err(EnvelopeError::RingCodec(RingCodecError::Codec(
                CodecError::TrailingBytes { remaining: 1 }
            )))
        ));
    }
    Ok(4)
}

fn terminal_and_budget(fixture: &Fixture, case: &Case) -> TestResult<usize> {
    let offset = terminal_offset(fixture, case, &fixture.bytes)?;
    let mut bytes = fixture.bytes.clone();
    let last = bytes
        .len()
        .checked_sub(16)
        .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    assert!(last >= offset);
    bytes[last] ^= 1;
    assert_eq!(terminal_offset(fixture, case, &bytes)?, offset);
    let Err(error) = verify(case, &bytes) else {
        return Err(
            std::io::Error::from(std::io::ErrorKind::InvalidData).into()
        );
    };
    terminal_error(fixture.variables, &error);
    let statement = case.statement()?;
    let mut exhausted = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 1024 << 20,
        work: 1_000_000_000_000,
    });
    assert!(matches!(
        verify_envelope_bytes(
            &fixture.bytes,
            &case.request(&statement),
            &mut exhausted
        ),
        Err(EnvelopeError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Bytes,
            ..
        }))
    ));
    Ok(2)
}

fn terminal_error(variables: u32, error: &EnvelopeError) {
    if variables <= 8 {
        assert!(matches!(
            error,
            EnvelopeError::RingCodec(RingCodecError::Ring(RingError::Opening(
                OpeningError::DirectRoot
            )))
        ));
        return;
    }
    assert!(matches!(
        error,
        EnvelopeError::RingCodec(RingCodecError::Ring(RingError::Opening(
            OpeningError::Count {
                part: OpeningPart::Siblings,
                expected,
                actual,
            }
        ))) if [(9, 201, 182), (16, 210, 193), (17, 323, 328)]
            .contains(&(variables, *expected, *actual))
    ));
}
