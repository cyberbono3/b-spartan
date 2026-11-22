use ligerito::data_structures::RecursiveLigeroWitness;
use ligerito::ligero::ligero_commit;
use ligerito::sumcheck_polys::product_round_coeffs;
use ligerito::utils::partial_eval_multilinear;

use super::{
    BinaryElem128, BinaryFieldElement, CommitmentError, CommitmentRoot,
    DirectOpening, FactoredFunctional, LevelGeometry, LevelOpening,
    OpeningError, OpeningPart, OpeningProof, OpeningRequest, PcsBranch,
    PcsTranscript, RecursiveOpening, ReedSolomon, RoundPosition, RowClaims,
    advance_round, bind_next, check_capacity, count, final_rows,
    glue_with_alpha, tensorized_dot_product, verify_residual,
};

struct ProverRounds {
    messages: Vec<(BinaryElem128, BinaryElem128, BinaryElem128)>,
    challenges: Vec<BinaryElem128>,
}

pub(crate) fn prove(
    input: &mut Vec<BinaryElem128>,
    witness: RecursiveLigeroWitness<BinaryElem128>,
    request: &OpeningRequest<'_>,
    transcript: &mut PcsTranscript<'_>,
) -> Result<OpeningProof, OpeningError> {
    transcript.context(request)?;
    let point = request.point()?;
    if request.geometry.branch() == PcsBranch::Direct {
        if tensorized_dot_product(input, &point) != request.value() {
            return Err(OpeningError::DirectValue);
        }
        transcript.terminal(input)?;
        drop(witness);
        return Ok(OpeningProof::Direct(DirectOpening {
            table: std::mem::take(input),
        }));
    }
    let alpha = transcript.challenge()?;
    let mut functional = FactoredFunctional::equality(&point, alpha)?;
    let mut claim = alpha.mul(&request.value());
    let mut current = witness;
    let mut levels = Vec::new();
    levels.try_reserve_exact(request.geometry.levels().len())?;
    check_capacity(&levels, request.geometry.levels().len())?;
    for (index, level) in request.geometry.levels().iter().enumerate() {
        transcript.level(index, level)?;
        let rounds = prove_rounds(
            input,
            &mut functional,
            &mut claim,
            index,
            level,
            transcript,
        )?;
        let next_level = request.geometry.levels().get(index + 1);
        let next = next_level
            .map(|next| commit_next(input, next))
            .transpose()?;
        let next_root = next
            .as_ref()
            .map(|state| {
                state
                    .tree
                    .get_root()
                    .root
                    .map(CommitmentRoot::from)
                    .ok_or(CommitmentError::MissingRoot)
            })
            .transpose()?;
        bind_next(next_root, input, transcript)?;
        let queries = transcript.queries(level)?;
        let alpha = if next.is_some() {
            Some(transcript.challenge()?)
        } else {
            None
        };
        let proof = reveal_rows(current, &queries, rounds.messages, next_root)?;
        match (next, alpha) {
            (Some(next), Some(alpha)) => {
                glue_with_alpha(
                    &mut functional,
                    &mut claim,
                    RowClaims {
                        rows: &proof.rows,
                        queries: &queries,
                        challenges: &rounds.challenges,
                        variables: level.row_count.ilog2() as usize,
                    },
                    alpha,
                    transcript,
                )?;
                current = next;
            }
            (None, None) => {
                final_rows(&proof.rows, &queries, &rounds.challenges, input)?;
                verify_residual(&functional, input, claim)?;
                levels.push(proof);
                return finish(input, levels);
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(OpeningError::Branch);
            }
        }
        levels.push(proof);
    }
    Err(OpeningError::Branch)
}

fn prove_rounds(
    input: &mut Vec<BinaryElem128>,
    functional: &mut FactoredFunctional,
    claim: &mut BinaryElem128,
    index: usize,
    level: &LevelGeometry,
    transcript: &mut PcsTranscript<'_>,
) -> Result<ProverRounds, OpeningError> {
    let mut basis = functional.materialize()?;
    let mut rounds = Vec::new();
    let mut challenges = Vec::new();
    rounds.try_reserve_exact(level.fold_variables as usize)?;
    check_capacity(&rounds, level.fold_variables as usize)?;
    challenges.try_reserve_exact(level.fold_variables as usize)?;
    check_capacity(&challenges, level.fold_variables as usize)?;
    for round in 0..level.fold_variables as usize {
        let coefficients = product_round_coeffs(input, &basis);
        let challenge = advance_round(
            &RoundPosition {
                level: index,
                round,
            },
            coefficients,
            claim,
            functional,
            transcript,
        )?;
        partial_eval_multilinear(input, std::slice::from_ref(&challenge));
        partial_eval_multilinear(&mut basis, std::slice::from_ref(&challenge));
        rounds.push(coefficients);
        challenges.push(challenge);
    }
    verify_residual(functional, input, *claim)?;
    Ok(ProverRounds {
        messages: rounds,
        challenges,
    })
}

fn commit_next(
    input: &[BinaryElem128],
    level: &LevelGeometry,
) -> Result<RecursiveLigeroWitness<BinaryElem128>, OpeningError> {
    count(OpeningPart::Terminal, input.len(), level.input_elements)?;
    let encoder = ReedSolomon::new(level.row_count, level.encoded_rows);
    Ok(ligero_commit(
        input,
        level.row_count,
        level.row_width,
        &encoder,
    ))
}

fn reveal_rows(
    witness: RecursiveLigeroWitness<BinaryElem128>,
    queries: &[usize],
    rounds: Vec<(BinaryElem128, BinaryElem128, BinaryElem128)>,
    next_root: Option<CommitmentRoot>,
) -> Result<LevelOpening, OpeningError> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(queries.len())?;
    check_capacity(&rows, queries.len())?;
    for &query in queries {
        let row = witness.row(query);
        check_capacity(&row, witness.num_cols())?;
        rows.push(row);
    }
    let authentication = witness.tree.prove(queries);
    check_capacity(
        &authentication.siblings,
        queries.len() * witness.num_rows().ilog2() as usize,
    )?;
    drop(witness);
    Ok(LevelOpening {
        rounds,
        next_root,
        rows,
        authentication,
    })
}

fn finish(
    input: &[BinaryElem128],
    levels: Vec<LevelOpening>,
) -> Result<OpeningProof, OpeningError> {
    let mut terminal = Vec::new();
    terminal.try_reserve_exact(input.len())?;
    check_capacity(&terminal, input.len())?;
    terminal.extend_from_slice(input);
    Ok(OpeningProof::Recursive(RecursiveOpening {
        levels,
        terminal,
    }))
}
