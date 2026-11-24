use std::{error::Error, mem::size_of};

use b_spartan::params::{
    ContextEcho, ContextField, PolicyError, PolicyLimits, PolicyMemory,
    PolicyQuantity, PolicySettings, ProtocolVersion, SecurityModel,
    SecurityRequirement, VerifierPolicy,
};
use b_spartan::r1cs::{
    BatchIdentity, Circuit, CircuitDimensions, CircuitInput, FrontendError,
    FrontendLimits, Statement, StatementInput,
};
use b_spartan_core::{
    CodecBudget, CodecError, CodecLimits, CodecResource, LayoutDimensions,
    LayoutError, LayoutLimits, LayoutQuantity,
};
use b_spartan_pcs::{
    AdmissionError, CallerMemory, CommitmentLimits, GeometryLimits,
    GeometryQuantity, OpeningLimits, ParameterError, PcsProfile,
    TranscriptLimits,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const PROFILE: PcsProfile = PcsProfile::LigeritoNativeGf128ExtensionV2;
const LEDGER_CASES: [(usize, usize, usize); 29] = [
    (25, 0, 0),
    (31, 0, 0),
    (37, 0, 0),
    (43, 0, 0),
    (49, 0, 0),
    (55, 0, 0),
    (61, 0, 0),
    (67, 0, 0),
    (73, 0, 0),
    (244, 165, 1536),
    (252, 167, 2560),
    (260, 169, 3584),
    (268, 171, 4608),
    (276, 173, 5632),
    (284, 175, 6656),
    (292, 177, 7680),
    (300, 179, 8704),
    (306, 179, 17_408),
    (314, 181, 34_816),
    (322, 183, 68_608),
    (330, 185, 135_168),
    (338, 187, 267_264),
    (346, 189, 530_432),
    (354, 191, 1_055_744),
    (362, 193, 2_105_344),
    (530, 355, 4_211_712),
    (538, 357, 8_423_424),
    (546, 359, 16_845_824),
    (554, 361, 33_689_600),
];

const EVENT_CASES: [[usize; 6]; 29] = [
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0],
    [1, 2, 2, 320, 1, 1],
    [1, 3, 2, 320, 1, 1],
    [1, 4, 2, 320, 1, 1],
    [1, 5, 2, 320, 1, 1],
    [1, 6, 2, 320, 1, 1],
    [1, 7, 2, 320, 1, 1],
    [1, 8, 2, 320, 1, 1],
    [1, 9, 2, 320, 1, 1],
    [1, 9, 2, 320, 1, 1],
    [1, 10, 2, 320, 1, 1],
    [1, 11, 2, 320, 1, 1],
    [1, 12, 2, 320, 1, 1],
    [1, 13, 2, 320, 1, 1],
    [1, 14, 2, 320, 1, 1],
    [1, 15, 2, 320, 1, 1],
    [1, 16, 2, 320, 1, 1],
    [1, 17, 3, 480, 2, 2],
    [1, 18, 3, 480, 2, 2],
    [1, 19, 3, 480, 2, 2],
    [1, 20, 3, 480, 2, 2],
];

fn frontend_limits() -> FrontendLimits {
    FrontendLimits {
        layout: LayoutLimits {
            max_batch_size: usize::MAX,
            max_rows: usize::MAX,
            max_input_wires: usize::MAX,
            max_public_bits: usize::MAX,
            max_private_bits: usize::MAX,
            max_table_elements: usize::MAX,
            max_table_bytes: usize::MAX,
        },
        max_raw_entries: 16,
        max_nonzeros: 16,
        max_circuit_bytes: 4096,
        max_batch_identity_bytes: 64,
        max_live_bytes: usize::MAX,
        max_work_units: usize::MAX,
    }
}

fn limits() -> PolicyLimits {
    PolicyLimits {
        frontend: frontend_limits(),
        pcs: OpeningLimits {
            commitment: CommitmentLimits {
                geometry: GeometryLimits {
                    max_packed_elements: usize::MAX,
                    max_row_width: usize::MAX,
                    max_encoded_rows: usize::MAX,
                    max_tree_depth: usize::MAX,
                    max_allocation_bytes: usize::MAX,
                    max_work_units: usize::MAX,
                },
                max_peak_bytes: usize::MAX,
                max_retained_bytes: usize::MAX,
                max_work_units: usize::MAX,
            },
            transcript: TranscriptLimits {
                max_frame_bytes: usize::MAX,
                max_buffer_bytes: usize::MAX,
                max_draws: 4096,
            },
        },
        max_context_bytes: usize::MAX,
        max_peak_bytes: usize::MAX,
        max_retained_bytes: usize::MAX,
        max_work_units: usize::MAX,
        max_transcript_bytes: usize::MAX,
    }
}

fn settings() -> PolicySettings {
    PolicySettings {
        version: ProtocolVersion::ResearchV1,
        profile: Some(PROFILE),
        security: SecurityRequirement {
            model: SecurityModel::ClassicalRandomOracle,
            minimum_bits: 100,
        },
    }
}

fn memory() -> PolicyMemory {
    PolicyMemory {
        caller: CallerMemory {
            live_bytes: 0,
            retained_bytes: 0,
        },
        transcript_bytes: 0,
    }
}

fn budget() -> CodecBudget {
    CodecBudget::new(CodecLimits {
        bytes: 1_048_576,
        allocation: 1_048_576,
        work: 1_048_576,
    })
}

fn circuit(public_bits: usize) -> TestResult<Circuit> {
    Ok(Circuit::new(
        CircuitInput {
            dimensions: CircuitDimensions {
                rows: 1,
                public_bits,
                private_bits: 0,
            },
            matrices: [&[&[]], &[&[]], &[&[]]],
        },
        &frontend_limits(),
        &mut budget(),
    )?)
}

fn statement<'a>(
    circuit: &'a Circuit,
    batch_size: usize,
    public_bits: &'a [u8],
) -> TestResult<Statement<'a>> {
    Ok(Statement::new(
        circuit,
        StatementInput {
            batch_size,
            public_bits,
            batch_identity: BatchIdentity::from(b"consumer".as_slice()),
        },
        &frontend_limits(),
        &mut budget(),
    )?)
}

fn echo<'a>(statement: &'a Statement<'a>) -> ContextEcho<'a> {
    ContextEcho {
        version: ProtocolVersion::ResearchV1,
        profile: PROFILE,
        security: settings().security,
        circuit: statement.circuit().digest(),
        original: *statement.shape().original(),
        dimensions: statement.shape().dimensions(),
        layout_id: 1,
        basis_id: 1,
        public_bits: statement.public_bits(),
        batch_identity: b"consumer",
    }
}

#[test]
fn pr2_valid_context_does_not_authorize_application_admission() -> TestResult {
    let circuit = circuit(1)?;
    let statement = statement(&circuit, 2, &[0, 1])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    let context = policy.preflight(&statement, memory(), &mut budget())?;
    assert!(std::ptr::eq(
        context.statement().circuit(),
        &raw const circuit
    ));
    policy.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut budget(),
    )?;
    assert!(matches!(
        policy.admit(&statement, &echo(&statement), memory(), &mut budget()),
        Err(PolicyError::Admission(AdmissionError::UnapprovedProfile {
            profile: PROFILE
        }))
    ));
    Ok(())
}

#[test]
fn pr2_public_order_and_batch_identity_are_authoritative() -> TestResult {
    let circuit = circuit(1)?;
    let statement = statement(&circuit, 2, &[0, 1])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    policy.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut budget(),
    )?;
    let mut changed = echo(&statement);
    changed.public_bits = &[1, 0];
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::PublicInputs
        })
    ));
    changed = echo(&statement);
    changed.batch_identity = b"different";
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::BatchIdentity
        })
    ));
    Ok(())
}

#[test]
fn pr2_circuit_and_shapes_cannot_be_substituted() -> TestResult {
    let first = circuit(1)?;
    let second = circuit(0)?;
    let statement = statement(&first, 2, &[0, 1])?;
    let other = Statement::new(
        &second,
        StatementInput {
            batch_size: 1,
            public_bits: &[],
            batch_identity: BatchIdentity::from(b"consumer".as_slice()),
        },
        &frontend_limits(),
        &mut budget(),
    )?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    policy.preflight(&other, memory(), &mut budget())?;
    policy.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut budget(),
    )?;
    let mut changed = echo(&statement);
    changed.circuit = second.digest();
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::Circuit
        })
    ));
    changed = echo(&statement);
    changed.original = *other.shape().original();
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::OriginalDimensions
        })
    ));
    changed = echo(&statement);
    changed.dimensions = other.shape().dimensions();
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::PaddedDimensions
        })
    ));
    Ok(())
}

#[test]
fn pr2_security_request_is_not_a_certified_field_size_bound() -> TestResult {
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    let mut requested = settings();
    requested.security.minimum_bits = u32::MAX;
    let security = requested.security;
    let policy = VerifierPolicy::new(requested, limits())?;
    let mut claim = echo(&statement);
    claim.security = security;
    policy.validate_context(&statement, &claim, memory(), &mut budget())?;
    assert!(matches!(
        policy.admit(&statement, &claim, memory(), &mut budget()),
        Err(PolicyError::Admission(
            AdmissionError::UnapprovedProfile { .. }
        ))
    ));
    claim.security.minimum_bits = 100;
    assert!(matches!(
        policy.validate_context(&statement, &claim, memory(), &mut budget()),
        Err(PolicyError::SecurityDowngrade {
            minimum: u32::MAX,
            actual: 100
        })
    ));
    claim.security = security;
    claim.security.model = SecurityModel::InteractiveAlgebraic;
    assert!(matches!(
        policy.validate_context(&statement, &claim, memory(), &mut budget()),
        Err(PolicyError::SecurityModel {
            expected: SecurityModel::ClassicalRandomOracle,
            actual: SecurityModel::InteractiveAlgebraic
        })
    ));
    Ok(())
}

#[test]
fn pr2_layout_basis_and_exact_security_are_bound() -> TestResult {
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    policy.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut budget(),
    )?;
    let mut changed = echo(&statement);
    changed.layout_id = 2;
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::Layout
        })
    ));
    changed = echo(&statement);
    changed.basis_id = 2;
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::Basis
        })
    ));
    changed = echo(&statement);
    changed.security.minimum_bits = 101;
    assert!(matches!(
        policy.validate_context(&statement, &changed, memory(), &mut budget()),
        Err(PolicyError::Context {
            field: ContextField::SecurityMinimum
        })
    ));
    Ok(())
}

#[test]
fn pr2_missing_and_unknown_configuration_fail_closed() -> TestResult {
    VerifierPolicy::new(settings(), limits())?;
    assert_eq!(
        ProtocolVersion::try_from("binary-spartan/research-v1")?,
        ProtocolVersion::ResearchV1
    );
    assert!(matches!(
        ProtocolVersion::try_from("binary-spartan/research-v2"),
        Err(PolicyError::UnknownProtocol)
    ));
    assert_eq!(
        PcsProfile::try_from("ligerito-native-gf128-extension-v2")?,
        PROFILE
    );
    assert!(matches!(
        PcsProfile::try_from("ligerito-native-gf128-extension-v3"),
        Err(AdmissionError::UnknownProfile)
    ));
    let mut missing = settings();
    missing.profile = None;
    assert!(matches!(
        VerifierPolicy::new(missing, limits()),
        Err(PolicyError::MissingProfile)
    ));
    let mut zero = settings();
    zero.security.minimum_bits = 0;
    assert!(matches!(
        VerifierPolicy::new(zero, limits()),
        Err(PolicyError::EmptySecurityMinimum)
    ));
    Ok(())
}

#[test]
fn pr2_current_frontend_and_geometry_limits_revalidate_statements() -> TestResult
{
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 2, &[])?;
    VerifierPolicy::new(settings(), limits())?.preflight(
        &statement,
        memory(),
        &mut budget(),
    )?;
    let mut frontend = limits();
    frontend.frontend.layout.max_batch_size = 1;
    assert!(matches!(
        VerifierPolicy::new(settings(), frontend)?.preflight(
            &statement,
            memory(),
            &mut budget()
        ),
        Err(PolicyError::Frontend(FrontendError::Layout(
            LayoutError::LimitExceeded {
                quantity: LayoutQuantity::BatchSize,
                actual: 2,
                limit: 1
            }
        )))
    ));
    let mut geometry = limits();
    geometry.pcs.commitment.geometry.max_packed_elements = 1;
    assert!(matches!(
        VerifierPolicy::new(settings(), geometry)?.preflight(
            &statement,
            memory(),
            &mut budget()
        ),
        Err(PolicyError::Parameters(ParameterError::LimitExceeded {
            quantity: GeometryQuantity::PackedElements,
            actual: 2,
            limit: 1
        }))
    ));
    Ok(())
}

#[test]
fn pr2_transcript_capacity_has_an_exact_boundary() -> TestResult {
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    let mut current = limits();
    current.max_transcript_bytes = 8;
    current.pcs.transcript.max_buffer_bytes = 8;
    let policy = VerifierPolicy::new(settings(), current)?;
    let mut capacity = memory();
    capacity.caller.live_bytes = 9;
    capacity.transcript_bytes = 8;
    policy.preflight(&statement, capacity, &mut budget())?;
    capacity.transcript_bytes = 9;
    assert!(matches!(
        policy.preflight(&statement, capacity, &mut budget()),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::TranscriptBytes,
            actual: 9,
            limit: 8
        })
    ));
    Ok(())
}

#[test]
fn pr2_echo_capacity_is_included_in_current_peak() -> TestResult {
    let circuit = circuit(1)?;
    let statement = statement(&circuit, 2, &[0, 1])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    let live = policy
        .preflight(&statement, memory(), &mut budget())?
        .resources()
        .live_bytes;
    let peak = live
        + 10
        + size_of::<ContextEcho<'_>>()
        + size_of::<LayoutDimensions>();
    let mut exact = limits();
    exact.max_peak_bytes = peak;
    exact.pcs.commitment.max_peak_bytes = peak;
    VerifierPolicy::new(settings(), exact)?.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut budget(),
    )?;
    let mut tighter = limits();
    tighter.max_peak_bytes = peak - 1;
    tighter.pcs.commitment.max_peak_bytes = peak - 1;
    let policy = VerifierPolicy::new(settings(), tighter)?;
    assert!(matches!(
        policy.validate_context(&statement, &echo(&statement), memory(), &mut budget()),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::PeakBytes, actual, limit
        }) if actual == peak && limit == peak - 1
    ));
    Ok(())
}

#[test]
fn pr2_shared_work_budget_has_an_exact_boundary() -> TestResult {
    let circuit = circuit(1)?;
    let statement = statement(&circuit, 2, &[0, 1])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    let mut exact = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 1098,
    });
    policy.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut exact,
    )?;
    let mut tighter = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 1097,
    });
    assert!(matches!(
        policy.validate_context(
            &statement,
            &echo(&statement),
            memory(),
            &mut tighter
        ),
        Err(PolicyError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            remaining: 73,
            ..
        }))
    ));
    Ok(())
}

#[test]
fn pr2_current_work_cap_covers_the_complete_context_call() -> TestResult {
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    let mut exact = limits();
    exact.max_work_units = 1096;
    exact.pcs.commitment.max_work_units = 1096;
    VerifierPolicy::new(settings(), exact)?.validate_context(
        &statement,
        &echo(&statement),
        memory(),
        &mut budget(),
    )?;
    let mut tighter = limits();
    tighter.max_work_units = 1095;
    tighter.pcs.commitment.max_work_units = 1095;
    assert!(matches!(
        VerifierPolicy::new(settings(), tighter)?.validate_context(
            &statement,
            &echo(&statement),
            memory(),
            &mut budget(),
        ),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::WorkUnits,
            actual: 1096,
            limit: 1095
        })
    ));
    Ok(())
}

#[test]
fn pr2_context_validation_uses_current_caller_capacity() -> TestResult {
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    let context = policy.preflight(&statement, memory(), &mut budget())?;
    let peak = context.resources().live_bytes
        + 18
        + size_of::<ContextEcho<'_>>()
        + size_of::<LayoutDimensions>();
    let retained = context.resources().retained_bytes + 8;
    let mut current = limits();
    current.max_peak_bytes = peak;
    current.pcs.commitment.max_peak_bytes = peak;
    current.max_retained_bytes = retained;
    current.pcs.commitment.max_retained_bytes = retained;
    current.max_transcript_bytes = 8;
    current.pcs.transcript.max_buffer_bytes = 8;
    let policy = VerifierPolicy::new(settings(), current)?;
    let mut capacity = PolicyMemory {
        caller: CallerMemory {
            live_bytes: 8,
            retained_bytes: 8,
        },
        transcript_bytes: 8,
    };
    policy.validate_context(
        &statement,
        &echo(&statement),
        capacity,
        &mut budget(),
    )?;
    capacity.caller.live_bytes = 11;
    assert!(matches!(
        policy.validate_context(
            &statement,
            &echo(&statement),
            capacity,
            &mut budget()
        ),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::PeakBytes,
            ..
        })
    ));
    capacity.caller.live_bytes = 9;
    capacity.caller.retained_bytes = 9;
    assert!(matches!(
        policy.validate_context(
            &statement,
            &echo(&statement),
            capacity,
            &mut budget()
        ),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::RetainedBytes,
            ..
        })
    ));
    capacity.caller.retained_bytes = 8;
    capacity.transcript_bytes = 9;
    assert!(matches!(
        policy.validate_context(
            &statement,
            &echo(&statement),
            capacity,
            &mut budget()
        ),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::TranscriptBytes,
            actual: 9,
            limit: 8
        })
    ));
    Ok(())
}

#[test]
fn pr2_current_context_cap_has_an_exact_boundary() -> TestResult {
    let circuit = circuit(1)?;
    let statement = statement(&circuit, 2, &[0, 1])?;
    let mut exact = limits();
    exact.max_context_bytes = 70;
    let policy = VerifierPolicy::new(settings(), exact)?;
    assert_eq!(
        policy
            .preflight(&statement, memory(), &mut budget())?
            .resources()
            .context_bytes,
        70
    );
    let mut one_under = limits();
    one_under.max_context_bytes = 69;
    let tighter = VerifierPolicy::new(settings(), one_under)?;
    assert!(matches!(
        tighter.preflight(&statement, memory(), &mut budget()),
        Err(PolicyError::Limit {
            quantity: PolicyQuantity::ContextBytes,
            actual: 70,
            limit: 69
        })
    ));
    Ok(())
}

#[test]
fn pr2_cumulative_budget_failure_survives_another_policy_call() -> TestResult {
    let circuit = circuit(0)?;
    let statement = statement(&circuit, 1, &[])?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    let mut shared = CodecBudget::new(CodecLimits {
        bytes: 0,
        allocation: 0,
        work: 1024,
    });
    assert!(matches!(
        policy.validate_context(
            &statement,
            &echo(&statement),
            memory(),
            &mut shared
        ),
        Err(PolicyError::Codec(CodecError::ResourceLimit {
            resource: CodecResource::Work,
            remaining: 0,
            ..
        }))
    ));
    assert!(matches!(
        policy.preflight(&statement, memory(), &mut shared),
        Err(PolicyError::Codec(CodecError::Failed))
    ));
    policy.preflight(&statement, memory(), &mut budget())?;
    Ok(())
}

#[test]
fn pr2_all_geometry_ledgers_match_independent_literal_values() -> TestResult {
    let circuit = circuit(0)?;
    let policy = VerifierPolicy::new(settings(), limits())?;
    for ((n_p, &(field, pcs, proximity)), expected) in
        LEDGER_CASES.iter().enumerate().zip(EVENT_CASES)
    {
        let statement = statement(&circuit, 1_usize << n_p, &[])?;
        let context = policy.preflight(&statement, memory(), &mut budget())?;
        let ledger = context.ledger();
        assert_eq!(ledger.residual, n_p);
        assert_eq!(ledger.outer, 3 * n_p);
        assert_eq!(ledger.rho, 2);
        assert_eq!(ledger.inner, 16);
        assert_eq!(ledger.ring, 2 * n_p + 7);
        assert_eq!(ledger.pcs, pcs);
        assert_eq!(ledger.field_total, field);
        assert_eq!(ledger.tensor_proximity, proximity);
        let events = context.geometry().events();
        assert_eq!(
            [
                events.initial_coefficients,
                events.product_rounds,
                events.query_events,
                events.queried_rows,
                events.row_batches,
                events.beta_glues
            ],
            expected,
        );
        assert_eq!(ledger.query_events, expected[2]);
    }
    Ok(())
}
