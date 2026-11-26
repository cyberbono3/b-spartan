use b_spartan_core::PackedShape;
use b_spartan_pcs::CandidateGeometry;
use b_spartan_tests::ReferenceChallenger;

use super::{
    GeneratorError,
    error::OracleCheckpoint,
    model::Case,
    oracle::{Arithmetic, FieldMap},
    view::{self, Context, ReplayRequest, View},
};

mod grammar;

#[cfg(test)]
pub(crate) use grammar::bind_public_context;
pub(crate) use grammar::{generic_seed, observe_seed, public_context_payload};

pub(crate) struct TraceRequest<'a> {
    pub(crate) case: Case,
    pub(crate) shape: &'a PackedShape,
    pub(crate) geometry: &'a CandidateGeometry,
    pub(crate) root: [u8; 32],
    pub(crate) point: &'a [[u8; 16]],
    pub(crate) value: [u8; 16],
    pub(crate) proof: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BoundaryStage {
    RingEntry,
    Tensor,
    RingToPcs,
    PcsTerminal,
}

impl BoundaryStage {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::RingEntry => "ring_entry",
            Self::Tensor => "tensor",
            Self::RingToPcs => "ring_to_pcs",
            Self::PcsTerminal => "pcs_terminal",
        }
    }
}

pub(crate) struct Boundary {
    pub(crate) stage: BoundaryStage,
    pub(crate) offset: usize,
    pub(crate) observed_fields: usize,
    pub(crate) draws: usize,
}

pub(crate) struct Trace {
    pub(crate) point: Vec<[u8; 16]>,
    pub(crate) value: [u8; 16],
    pub(crate) checkpoints: [[u8; 16]; 4],
    pub(crate) events: [Boundary; 4],
}

struct Prefix<'a> {
    tensor: &'a [u8],
    rounds: &'a [u8],
    value: [u8; 16],
    suffix: &'a [u8],
    fixed: usize,
    span: usize,
}

impl<'a> Prefix<'a> {
    fn new(request: &TraceRequest<'a>) -> Result<Self, GeneratorError> {
        let variables = request.case.variables() as usize;
        if request.point.len() != variables + 7
            || request.shape.dimensions().n_p as usize != variables
            || request.geometry.packed_elements() != request.case.elements()
        {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Evaluation,
            });
        }
        if request.proof.len() > 1 << 20 {
            return Err(GeneratorError::Size {
                actual: request.proof.len(),
                maximum: 1 << 20,
            });
        }
        let fixed = request.point[..variables]
            .iter()
            .take_while(|value| u128::from_le_bytes(**value) <= 1)
            .count();
        let span = 2068 + 32 * (variables - fixed);
        let prefix =
            request.proof.get(..span).ok_or(GeneratorError::Record {
                line: 0,
                column: span,
            })?;
        if prefix[..4] != 1_u32.to_le_bytes() {
            return Err(GeneratorError::Record { line: 0, column: 0 });
        }
        Ok(Self {
            tensor: &prefix[4..2052],
            rounds: &prefix[2052..span - 16],
            value: prefix[span - 16..]
                .try_into()
                .map_err(|_| GeneratorError::Overflow)?,
            suffix: &request.proof[span..],
            fixed,
            span,
        })
    }
}

struct RingReplay {
    reference: ReferenceChallenger,
    point: Vec<[u8; 16]>,
    events: [Boundary; 3],
}

struct RingBody {
    point: Vec<[u8; 16]>,
    events: [Boundary; 3],
}

fn replay_ring(
    request: &TraceRequest<'_>,
    prefix: &Prefix<'_>,
) -> Result<RingReplay, GeneratorError> {
    let mut reference = ReferenceChallenger::new(65_536)?;
    let fields = 4 + grammar::bind_context(request, &mut reference)?;
    let body = replay_ring_body(request, prefix, &mut reference, fields)?;
    Ok(RingReplay {
        reference,
        point: body.point,
        events: body.events,
    })
}

fn replay_ring_body(
    request: &TraceRequest<'_>,
    prefix: &Prefix<'_>,
    reference: &mut ReferenceChallenger,
    mut fields: usize,
) -> Result<RingBody, GeneratorError> {
    let entry = Boundary {
        stage: BoundaryStage::RingEntry,
        offset: 4,
        observed_fields: fields,
        draws: 0,
    };
    fields += grammar::observe_seed(
        reference,
        &grammar::ring_seed(request.point.len())?,
    )?;
    for coordinate in request.point {
        reference.observe(coordinate)?;
    }
    reference.observe(prefix.tensor)?;
    fields += request.point.len() + 128;
    let tensor = Boundary {
        stage: BoundaryStage::Tensor,
        offset: 2052,
        observed_fields: fields,
        draws: 0,
    };
    for _ in 0..7 {
        reference.sample()?;
    }
    let rounds = prefix.rounds.len() / 32;
    if rounds != 0 {
        fields +=
            grammar::observe_seed(reference, &grammar::sumcheck_seed(rounds)?)?;
    }
    let mut point = Vec::new();
    point.try_reserve_exact(request.case.variables() as usize)?;
    point.extend_from_slice(&request.point[..prefix.fixed]);
    for round in prefix.rounds.as_chunks::<32>().0 {
        reference.observe(round)?;
        point.push(reference.sample()?);
    }
    reference.observe(&prefix.value)?;
    fields += 2 * rounds + 1;
    let handoff = Boundary {
        stage: BoundaryStage::RingToPcs,
        offset: prefix.span,
        observed_fields: fields,
        draws: 7 + rounds,
    };
    Ok(RingBody {
        point,
        events: [entry, tensor, handoff],
    })
}

pub(crate) fn replay(
    request: &TraceRequest<'_>,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<Trace, GeneratorError> {
    let prefix = Prefix::new(request)?;
    let mut ring = replay_ring(request, &prefix)?;
    finish_replay(
        request,
        &prefix,
        RingBody {
            point: ring.point,
            events: ring.events,
        },
        &mut ring.reference,
        map,
        arithmetic,
    )
}

pub(crate) fn replay_with_reference(
    request: &TraceRequest<'_>,
    reference: &mut ReferenceChallenger,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<Trace, GeneratorError> {
    let prefix = Prefix::new(request)?;
    let fields = grammar::bind_entry(request, reference)?;
    let ring = replay_ring_body(request, &prefix, reference, fields)?;
    finish_replay(request, &prefix, ring, reference, map, arithmetic)
}

fn finish_replay(
    request: &TraceRequest<'_>,
    prefix: &Prefix<'_>,
    ring: RingBody,
    reference: &mut ReferenceChallenger,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<Trace, GeneratorError> {
    let context = Context {
        geometry: request.geometry,
        root: request.root,
        point: &ring.point,
        value: prefix.value,
    };
    let view = View::new(prefix.suffix, request.geometry)?;
    let continuation = ReplayRequest {
        case: request.case,
        context: &context,
        view: &view,
        terminal_check: true,
    };
    let result =
        view::replay_with_reference(&continuation, reference, map, arithmetic)?;
    let [entry, tensor, handoff] = ring.events;
    let terminal = Boundary {
        stage: BoundaryStage::PcsTerminal,
        offset: request.proof.len(),
        observed_fields: handoff.observed_fields + result.observed_fields,
        draws: handoff.draws + result.draws,
    };
    let mut checkpoints = [[0; 16]; 4];
    for checkpoint in &mut checkpoints {
        *checkpoint = reference.sample()?;
    }
    Ok(Trace {
        point: ring.point,
        value: prefix.value,
        checkpoints,
        events: [entry, tensor, handoff, terminal],
    })
}

pub(crate) fn first_round_rejects(
    request: &TraceRequest<'_>,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<bool, GeneratorError> {
    let prefix = Prefix::new(request)?;
    let mut ring = replay_ring(request, &prefix)?;
    let context = Context {
        geometry: request.geometry,
        root: request.root,
        point: &ring.point,
        value: prefix.value,
    };
    let view = View::new(prefix.suffix, request.geometry)?;
    view::first_round_rejects_with_reference(
        &context,
        &view,
        &mut ring.reference,
        map,
        arithmetic,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixturegen::{
        fixture_data::FIXTURE_CAPS, limits::CaseLimits, model::Mode,
    };

    #[test]
    fn prefix_uses_trusted_boolean_prefix_and_bounds_before_slicing()
    -> Result<(), GeneratorError> {
        let case = Case::new(1, Mode::FullField)?;
        let shape = CaseLimits::shape(case)?;
        let geometry = CandidateGeometry::new(
            2,
            &FIXTURE_CAPS[1].opening.commitment.geometry,
        )?;
        let mut bytes = [0; 2100];
        bytes[..4].copy_from_slice(&1_u32.to_le_bytes());
        let mut request = TraceRequest {
            case,
            shape: &shape,
            geometry: &geometry,
            root: [0; 32],
            point: &[[2; 16]; 8],
            value: [0; 16],
            proof: &bytes,
        };
        let prefix = Prefix::new(&request)?;
        assert_eq!(
            (prefix.fixed, prefix.span, prefix.rounds.len()),
            (0, 2100, 32)
        );
        request.point = &[[0; 16]; 8];
        let prefix = Prefix::new(&request)?;
        assert_eq!(
            (prefix.fixed, prefix.span, prefix.rounds.len()),
            (1, 2068, 0)
        );
        assert_eq!(prefix.suffix.len(), 32);
        request.proof = &bytes[..2067];
        assert!(matches!(
            Prefix::new(&request),
            Err(GeneratorError::Record { column: 2068, .. })
        ));
        request.proof = &bytes;
        request.point = &[[0; 16]; 7];
        assert!(matches!(
            Prefix::new(&request),
            Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Evaluation
            })
        ));
        request.point = &[[0; 16]; 8];
        let oversized = vec![0; (1 << 20) + 1];
        request.proof = &oversized;
        assert!(matches!(
            Prefix::new(&request),
            Err(GeneratorError::Size {
                actual: 1_048_577,
                maximum: 1_048_576
            })
        ));
        let mut bad_header = bytes;
        bad_header[0] = 2;
        request.proof = &bad_header;
        assert!(matches!(
            Prefix::new(&request),
            Err(GeneratorError::Record { line: 0, column: 0 })
        ));
        Ok(())
    }
}
