use b_spartan_pcs::{CandidateGeometry, PcsBranch};
use b_spartan_tests::ReferenceChallenger;

use super::{
    GeneratorError,
    error::OracleCheckpoint,
    model::{Case, SEED},
    oracle::{Arithmetic, FactoredTable, FieldMap},
};

pub(crate) struct Level<'a> {
    rounds: &'a [u8],
    pub(crate) root: Option<&'a [u8]>,
    pub(crate) rows: &'a [u8],
    pub(crate) row_offset: usize,
    pub(crate) sibling_offset: usize,
    pub(crate) siblings: usize,
}

pub(crate) struct View<'a> {
    pub(crate) levels: Vec<Level<'a>>,
    terminal: &'a [u8],
    pub(crate) terminal_offset: usize,
    boundaries: Vec<(usize, u8)>,
    length: usize,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
    boundaries: Vec<(usize, u8)>,
}

impl<'a> Cursor<'a> {
    fn block(
        &mut self,
        count: usize,
        width: usize,
    ) -> Result<&'a [u8], GeneratorError> {
        let length =
            count.checked_mul(width).ok_or(GeneratorError::Overflow)?;
        let end = self
            .position
            .checked_add(length)
            .ok_or(GeneratorError::Overflow)?;
        let bytes = self.bytes.get(self.position..end).ok_or(
            GeneratorError::Record {
                line: 0,
                column: self.position,
            },
        )?;
        for index in 1..=count {
            self.boundaries.push((self.position + index * width, 1));
        }
        self.position = end;
        Ok(bytes)
    }

    fn transition(&mut self) {
        self.boundaries.push((self.position, 2));
        if self.position != 0 {
            self.boundaries.push((self.position - 1, 4));
        }
    }
}

impl<'a> View<'a> {
    pub(crate) fn new(
        bytes: &'a [u8],
        geometry: &CandidateGeometry,
    ) -> Result<Self, GeneratorError> {
        if bytes.len() > 1 << 20 {
            return Err(GeneratorError::Size {
                actual: bytes.len(),
                maximum: 1 << 20,
            });
        }
        let mut cursor = Cursor {
            bytes,
            position: 0,
            boundaries: Vec::new(),
        };
        cursor.boundaries.try_reserve_exact(131_072)?;
        cursor.boundaries.push((0, 2));
        cursor.block(4, 4)?;
        let mut levels = Vec::new();
        levels.try_reserve_exact(3)?;
        if geometry.branch() != PcsBranch::Direct {
            for (index, level) in geometry.levels().iter().enumerate() {
                cursor.transition();
                let rounds =
                    cursor.block(level.fold_variables as usize * 3, 16)?;
                cursor.transition();
                let root = if index + 1 < geometry.levels().len() {
                    Some(cursor.block(1, 32)?)
                } else {
                    None
                };
                cursor.transition();
                let row_offset = cursor.position;
                let rows = cursor.block(160 * level.row_width, 16)?;
                cursor.transition();
                let count = cursor.block(1, 8)?;
                let siblings = usize::try_from(u64::from_le_bytes(
                    count.try_into().map_err(|_| GeneratorError::Overflow)?,
                ))
                .map_err(|_| GeneratorError::Overflow)?;
                if siblings > 160 * level.tree_depth as usize {
                    return Err(GeneratorError::Size {
                        actual: siblings,
                        maximum: 160 * level.tree_depth as usize,
                    });
                }
                let sibling_offset = cursor.position;
                cursor.block(siblings, 32)?;
                cursor.transition();
                levels.push(Level {
                    rounds,
                    root,
                    rows,
                    row_offset,
                    sibling_offset,
                    siblings,
                });
            }
        }
        cursor.transition();
        let terminal_offset = cursor.position;
        let terminal = cursor.block(geometry.terminal_elements(), 16)?;
        cursor.transition();
        if cursor.position != bytes.len() {
            return Err(GeneratorError::Record {
                line: 0,
                column: cursor.position,
            });
        }
        Ok(Self {
            levels,
            terminal,
            terminal_offset,
            boundaries: cursor.boundaries,
            length: bytes.len(),
        })
    }

    pub(crate) fn cuts(
        &self,
        case: Case,
    ) -> Result<Vec<(usize, u8)>, GeneratorError> {
        let mut cuts = Vec::new();
        cuts.try_reserve_exact(131_072)?;
        cuts.extend(
            self.boundaries
                .iter()
                .copied()
                .filter(|&(offset, _)| offset < self.length),
        );
        if case.variables() <= 9 && case.mode() == super::model::Mode::FullField
        {
            cuts.extend((0..self.length).map(|offset| (offset, 8)));
        }
        merge_cuts(&mut cuts);
        if case.variables() >= 16 {
            let interior = self.interior_cuts(&cuts, case)?;
            cuts.extend(interior.into_iter().map(|offset| (offset, 16)));
            merge_cuts(&mut cuts);
        }
        if cuts.len() > 131_072 {
            return Err(GeneratorError::Size {
                actual: cuts.len(),
                maximum: 131_072,
            });
        }
        Ok(cuts)
    }

    fn interior_cuts(
        &self,
        cuts: &[(usize, u8)],
        case: Case,
    ) -> Result<Vec<usize>, GeneratorError> {
        let available = self
            .length
            .checked_sub(cuts.len())
            .ok_or(GeneratorError::Overflow)?;
        let count = available.min(256);
        let mut output = Vec::new();
        output.try_reserve_exact(count)?;
        if count == 0 {
            return Ok(output);
        }
        let shift = usize::try_from(
            (SEED
                ^ u128::from(case.variables())
                ^ (u128::from(case.mode().code()) << 32))
                % available as u128,
        )
        .map_err(|_| GeneratorError::Overflow)?;
        let mut ranks = [0; 256];
        for (index, rank) in ranks[..count].iter_mut().enumerate() {
            *rank = (shift
                + index
                    .checked_mul(available)
                    .ok_or(GeneratorError::Overflow)?
                    / count)
                % available;
        }
        ranks[..count].sort_unstable();
        let mut selected = cuts.iter().peekable();
        let mut rank = 0;
        for offset in 0..self.length {
            if selected.peek().is_some_and(|item| item.0 == offset) {
                selected.next();
                continue;
            }
            if rank == ranks[output.len()] {
                output.push(offset);
                if output.len() == count {
                    break;
                }
            }
            rank += 1;
        }
        Ok(output)
    }
}

fn merge_cuts(cuts: &mut Vec<(usize, u8)>) {
    cuts.sort_unstable_by_key(|item| item.0);
    cuts.dedup_by(|right, left| {
        if left.0 == right.0 {
            left.1 |= right.1;
            true
        } else {
            false
        }
    });
}

pub(crate) struct Context<'a> {
    pub(crate) geometry: &'a CandidateGeometry,
    pub(crate) root: [u8; 32],
    pub(crate) point: &'a [[u8; 16]],
    pub(crate) value: [u8; 16],
}

pub(crate) fn start(
    context: &Context<'_>,
    reference: &mut ReferenceChallenger,
) -> Result<usize, GeneratorError> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(1024)?;
    for label in [
        b"pcs-s3-opening-v1".as_slice(),
        b"binary-spartan/research-v1",
        b"ligerito-native-gf128-extension-v2",
        b"row-major/point-msb/pack-lsb128-v1",
        b"tower128-ghash-native-v1",
    ] {
        bytes.extend_from_slice(
            &u32::try_from(label.len())
                .map_err(|_| GeneratorError::Overflow)?
                .to_le_bytes(),
        );
        bytes.extend_from_slice(label);
    }
    let branch = match context.geometry.branch() {
        PcsBranch::Direct => 0,
        PcsBranch::SmallRecursive => 1,
        PcsBranch::LargeRecursive => 2,
    };
    for word in [
        branch,
        context.geometry.packed_elements() as u64,
        context.geometry.terminal_elements() as u64,
        context.geometry.levels().len() as u64,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for level in context.geometry.levels() {
        bytes.extend_from_slice(&level_bytes(level)?);
    }
    bytes.extend_from_slice(&context.root);
    bytes.extend_from_slice(&(context.point.len() as u64).to_le_bytes());
    for point in context.point {
        bytes.extend_from_slice(point);
    }
    bytes.extend_from_slice(&context.value);
    reference.frame(b"pcs/opening/context", &bytes)?;
    frame_fields(b"pcs/opening/context".len(), bytes.len())
}

pub(crate) fn frame_fields(
    label: usize,
    payload: usize,
) -> Result<usize, GeneratorError> {
    label
        .checked_add(payload)
        .and_then(|length| length.checked_add(12))
        .and_then(|length| length.checked_next_multiple_of(16))
        .and_then(|length| length.checked_add(16))
        .map(|length| length / 16)
        .ok_or(GeneratorError::Overflow)
}

pub(crate) fn level_bytes(
    level: &b_spartan_pcs::LevelGeometry,
) -> Result<[u8; 56], GeneratorError> {
    let words = [
        u64::try_from(level.input_elements)
            .map_err(|_| GeneratorError::Overflow)?,
        u64::try_from(level.row_count).map_err(|_| GeneratorError::Overflow)?,
        u64::try_from(level.row_width).map_err(|_| GeneratorError::Overflow)?,
        u64::from(level.fold_variables),
        u64::try_from(level.encoded_rows)
            .map_err(|_| GeneratorError::Overflow)?,
        u64::from(level.tree_depth),
        u64::try_from(level.queries).map_err(|_| GeneratorError::Overflow)?,
    ];
    let mut bytes = [0; 56];
    for (slot, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *slot = value.to_le_bytes();
    }
    Ok(bytes)
}

fn field(bytes: &[u8], map: &FieldMap) -> Result<u128, GeneratorError> {
    Ok(map.polynomial(bytes.try_into().map_err(|_| GeneratorError::Overflow)?))
}

fn sample(
    reference: &mut ReferenceChallenger,
    map: &FieldMap,
) -> Result<u128, GeneratorError> {
    Ok(map.polynomial(reference.sample()?))
}

fn queries(
    reference: &mut ReferenceChallenger,
    domain: usize,
) -> Result<(Vec<usize>, usize), GeneratorError> {
    let mut indices = Vec::new();
    indices.try_reserve_exact(160)?;
    for draws in 1..=4096 {
        let bytes = reference.sample()?;
        let candidate = u32::from_le_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| GeneratorError::Overflow)?,
        ) as usize
            & (domain - 1);
        if !indices.contains(&candidate) {
            indices.push(candidate);
        }
        if indices.len() == 160 {
            indices.sort_unstable();
            return Ok((indices, draws));
        }
    }
    Err(GeneratorError::Oracle {
        checkpoint: OracleCheckpoint::Authentication,
    })
}

pub(crate) fn first_round_rejects(
    context: &Context<'_>,
    view: &View<'_>,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<bool, GeneratorError> {
    let mut reference = ReferenceChallenger::new(65_536)?;
    first_round_rejects_with_reference(
        context,
        view,
        &mut reference,
        map,
        arithmetic,
    )
}

pub(crate) fn first_round_rejects_with_reference(
    context: &Context<'_>,
    view: &View<'_>,
    reference: &mut ReferenceChallenger,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<bool, GeneratorError> {
    start(context, reference)?;
    let alpha = sample(reference, map)?;
    let claim = arithmetic.mul(alpha, map.polynomial(context.value))?;
    let round = view
        .levels
        .first()
        .ok_or(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Round,
        })?
        .rounds;
    Ok(field(&round[..16], map)? ^ field(&round[16..32], map)? != claim)
}

struct Replay<'a> {
    reference: &'a mut ReferenceChallenger,
    model: FactoredTable,
    map: &'a FieldMap,
    arithmetic: &'a mut Arithmetic,
    claim: u128,
    observed_fields: usize,
    draws: usize,
}

impl Replay<'_> {
    fn sample(&mut self) -> Result<u128, GeneratorError> {
        let value = sample(self.reference, self.map)?;
        self.draws += 1;
        Ok(value)
    }

    fn check_terminal(
        &mut self,
        terminal: &[u8],
    ) -> Result<(), GeneratorError> {
        let expected = self.model.materialize(self.arithmetic)?;
        for (chunk, value) in terminal.as_chunks::<16>().0.iter().zip(expected)
        {
            if field(chunk, self.map)? != value {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Terminal,
                });
            }
        }
        Ok(())
    }

    fn rounds(&mut self, bytes: &[u8]) -> Result<Vec<u128>, GeneratorError> {
        let mut folds = Vec::new();
        folds.try_reserve_exact(8)?;
        for round in bytes.as_chunks::<48>().0 {
            let g0 = field(&round[..16], self.map)?;
            let g1 = field(&round[16..32], self.map)?;
            let g2 = field(&round[32..], self.map)?;
            if g0 ^ g1 != self.claim {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Round,
                });
            }
            for chunk in round.as_chunks::<16>().0 {
                self.reference.observe(chunk)?;
                self.observed_fields += 1;
            }
            let r = self.sample()?;
            let square = self.arithmetic.mul(r, r ^ 1)?;
            self.claim = g0
                ^ self.arithmetic.mul(r, g0 ^ g1)?
                ^ self.arithmetic.mul(g2, square)?;
            folds.push(r);
        }
        Ok(folds)
    }

    fn bind_next(
        &mut self,
        root: Option<&[u8]>,
        terminal: &[u8],
    ) -> Result<(), GeneratorError> {
        if let Some(root) = root {
            self.reference.observe(root)?;
            self.observed_fields += 2;
        } else {
            let mut payload = Vec::new();
            payload.try_reserve_exact(8 + terminal.len())?;
            payload
                .extend_from_slice(&(terminal.len() as u64 / 16).to_le_bytes());
            payload.extend_from_slice(terminal);
            self.reference.frame(b"pcs/opening/terminal", &payload)?;
            self.observed_fields +=
                frame_fields(b"pcs/opening/terminal".len(), payload.len())?;
        }
        Ok(())
    }

    fn row_value(
        &mut self,
        row: &[u8],
        query: usize,
        folds: &[u128],
        check: bool,
    ) -> Result<u128, GeneratorError> {
        let width = row.len() / 16;
        let expected = self.model.row(width, query, self.arithmetic)?;
        let mut values = Vec::new();
        values.try_reserve_exact(width)?;
        for (chunk, value) in row.as_chunks::<16>().0.iter().zip(expected) {
            let actual = field(chunk, self.map)?;
            if check && actual != value {
                return Err(GeneratorError::Oracle {
                    checkpoint: OracleCheckpoint::Authentication,
                });
            }
            values.push(actual);
        }
        for &r in folds {
            for j in 0..values.len() / 2 {
                values[j] = values[2 * j]
                    ^ self
                        .arithmetic
                        .mul(r, values[2 * j] ^ values[2 * j + 1])?;
            }
            values.truncate(values.len() / 2);
        }
        values.first().copied().ok_or(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Authentication,
        })
    }

    fn rows(
        &mut self,
        bytes: &[u8],
        width: usize,
        indices: &[usize],
        folds: &[u128],
        check: bool,
    ) -> Result<Vec<u128>, GeneratorError> {
        let mut values = Vec::new();
        values.try_reserve_exact(160)?;
        for (row, &query) in bytes.chunks_exact(width * 16).zip(indices) {
            values.push(self.row_value(row, query, folds, check)?);
        }
        Ok(values)
    }

    fn glue(
        &mut self,
        root: &[u8],
        next_width: usize,
        rows: &[u128],
    ) -> Result<(), GeneratorError> {
        if self.model.root(next_width, self.arithmetic)?.as_slice() != root {
            return Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Root,
            });
        }
        let alpha = self.sample()?;
        let mut power = 1;
        let mut sum = 0;
        for &value in rows {
            sum ^= self.arithmetic.mul(power, value)?;
            power = self.arithmetic.mul(power, alpha)?;
        }
        self.reference.observe(&self.map.tower(sum)?)?;
        self.observed_fields += 1;
        let beta = self.sample()?;
        self.claim ^= self.arithmetic.mul(beta, sum)?;
        Ok(())
    }
}

pub(crate) fn replay(
    case: Case,
    context: &Context<'_>,
    view: &View<'_>,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
    terminal_check: bool,
) -> Result<Vec<usize>, GeneratorError> {
    let mut reference = ReferenceChallenger::new(65_536)?;
    let request = ReplayRequest {
        case,
        context,
        view,
        terminal_check,
    };
    Ok(
        replay_with_reference(&request, &mut reference, map, arithmetic)?
            .queries,
    )
}

pub(crate) struct ReplayRequest<'a> {
    pub(crate) case: Case,
    pub(crate) context: &'a Context<'a>,
    pub(crate) view: &'a View<'a>,
    pub(crate) terminal_check: bool,
}

pub(crate) struct ReplayResult {
    pub(crate) queries: Vec<usize>,
    pub(crate) observed_fields: usize,
    pub(crate) draws: usize,
}

pub(crate) fn replay_with_reference(
    request: &ReplayRequest<'_>,
    reference: &mut ReferenceChallenger,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<ReplayResult, GeneratorError> {
    let context = request.context;
    let view = request.view;
    let mut replay = Replay {
        reference,
        model: FactoredTable::new(request.case),
        map,
        arithmetic,
        claim: 0,
        observed_fields: 0,
        draws: 0,
    };
    replay.observed_fields += start(context, replay.reference)?;
    if view.levels.is_empty() {
        replay.check_terminal(view.terminal)?;
        replay.bind_next(None, view.terminal)?;
        return Ok(ReplayResult {
            queries: Vec::new(),
            observed_fields: replay.observed_fields,
            draws: replay.draws,
        });
    }
    let alpha = replay.sample()?;
    replay.claim = replay
        .arithmetic
        .mul(alpha, map.polynomial(context.value))?;
    let mut final_queries = Vec::new();
    for (index, (level, geometry)) in view
        .levels
        .iter()
        .zip(context.geometry.levels())
        .enumerate()
    {
        let mut level_frame = [0; 64];
        level_frame[..8].copy_from_slice(&(index as u64).to_le_bytes());
        level_frame[8..].copy_from_slice(&level_bytes(geometry)?);
        replay.reference.frame(b"pcs/opening/level", &level_frame)?;
        replay.observed_fields +=
            frame_fields(b"pcs/opening/level".len(), level_frame.len())?;
        let folds = replay.rounds(level.rounds)?;
        replay.bind_next(level.root, view.terminal)?;
        let (indices, draws) =
            queries(replay.reference, geometry.encoded_rows)?;
        replay.draws += draws;
        let rows = replay.rows(
            level.rows,
            geometry.row_width,
            &indices,
            &folds,
            level.root.is_some() || request.terminal_check,
        )?;
        replay.model.fold(&folds, replay.arithmetic)?;
        if let Some(root) = level.root {
            replay.glue(
                root,
                context.geometry.levels()[index + 1].row_width,
                &rows,
            )?;
        } else {
            final_queries = indices;
        }
    }
    if request.terminal_check {
        replay.check_terminal(view.terminal)?;
    }
    Ok(ReplayResult {
        queries: final_queries,
        observed_fields: replay.observed_fields,
        draws: replay.draws,
    })
}

pub(crate) fn initial_queries(
    case: Case,
    context: &Context<'_>,
    view: &View<'_>,
    map: &FieldMap,
    arithmetic: &mut Arithmetic,
) -> Result<Vec<usize>, GeneratorError> {
    let mut reference = ReferenceChallenger::new(65_536)?;
    let mut replay = Replay {
        reference: &mut reference,
        model: FactoredTable::new(case),
        map,
        arithmetic,
        claim: 0,
        observed_fields: 0,
        draws: 0,
    };
    start(context, replay.reference)?;
    replay.claim = replay.arithmetic.mul(
        sample(replay.reference, map)?,
        map.polynomial(context.value),
    )?;
    let level = view.levels.first().ok_or(GeneratorError::Oracle {
        checkpoint: OracleCheckpoint::Authentication,
    })?;
    let geometry = &context.geometry.levels()[0];
    let mut level_frame = [0; 64];
    level_frame[8..].copy_from_slice(&level_bytes(geometry)?);
    replay.reference.frame(b"pcs/opening/level", &level_frame)?;
    replay.rounds(level.rounds)?;
    replay.bind_next(level.root, view.terminal)?;
    Ok(queries(replay.reference, geometry.encoded_rows)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixturegen::model::Mode;
    use b_spartan_pcs::GeometryLimits;

    fn pair_geometry() -> Result<CandidateGeometry, GeneratorError> {
        Ok(CandidateGeometry::new(
            2,
            &GeometryLimits {
                max_packed_elements: 2,
                max_row_width: 1,
                max_encoded_rows: 8,
                max_tree_depth: 3,
                max_allocation_bytes: 704,
                max_work_units: 27,
            },
        )?)
    }

    #[test]
    fn direct_atomic_cuts_follow_the_literal_two_field_layout()
    -> Result<(), GeneratorError> {
        let geometry = pair_geometry()?;
        let bytes = [0; 48];
        let view = View::new(&bytes, &geometry)?;
        let cuts = view.cuts(Case::new(1, Mode::MixedZeroOne)?)?;
        assert_eq!(
            cuts,
            [
                (0, 2),
                (4, 1),
                (8, 1),
                (12, 1),
                (15, 4),
                (16, 3),
                (32, 1),
                (47, 4)
            ]
        );
        let exhaustive = view.cuts(Case::new(1, Mode::FullField)?)?;
        assert_eq!(exhaustive.len(), bytes.len());
        for (offset, &(actual, flags)) in exhaustive.iter().enumerate() {
            assert_eq!(actual, offset);
            assert_ne!(flags & 8, 0);
        }
        Ok(())
    }

    #[test]
    fn independent_view_rejects_every_short_direct_payload_and_trailing_byte()
    -> Result<(), GeneratorError> {
        let geometry = pair_geometry()?;
        let bytes = [0; 49];
        for length in 0..48 {
            assert!(matches!(
                View::new(&bytes[..length], &geometry),
                Err(GeneratorError::Record { .. })
            ));
        }
        assert!(matches!(
            View::new(&bytes, &geometry),
            Err(GeneratorError::Record { column: 48, .. })
        ));
        Ok(())
    }

    #[test]
    fn streamed_interior_selection_matches_the_frozen_rank_formula()
    -> Result<(), GeneratorError> {
        let view = View {
            levels: Vec::new(),
            terminal: &[],
            terminal_offset: 0,
            boundaries: Vec::new(),
            length: 600,
        };
        let cuts: Vec<_> =
            (0..600).step_by(2).map(|offset| (offset, 1)).collect();
        let available: Vec<_> = (1..600).step_by(2).collect();
        for mode in Mode::ALL {
            let case = Case::new(16, mode)?;
            let shift = usize::try_from(
                (SEED ^ 16 ^ (u128::from(mode.code()) << 32)) % 300,
            )
            .map_err(|_| GeneratorError::Overflow)?;
            let mut expected: Vec<_> = (0..256)
                .map(|index| available[(shift + index * 300 / 256) % 300])
                .collect();
            expected.sort_unstable();
            assert_eq!(view.interior_cuts(&cuts, case)?, expected);
        }
        let all: Vec<_> = (0..600).map(|offset| (offset, 1)).collect();
        assert!(
            view.interior_cuts(&all, Case::new(16, Mode::FullField)?)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn direct_continuation_binds_terminal_to_borrowed_history_without_draws()
    -> Result<(), GeneratorError> {
        let geometry = pair_geometry()?;
        let case = Case::new(1, Mode::FullField)?;
        let map = FieldMap::new()?;
        let mut arithmetic = Arithmetic::new(100_000);
        let values = FactoredTable::new(case).materialize(&mut arithmetic)?;
        let mut bytes = [0; 48];
        for (chunk, value) in
            bytes[16..].as_chunks_mut::<16>().0.iter_mut().zip(values)
        {
            *chunk = map.tower(value)?;
        }
        let view = View::new(&bytes, &geometry)?;
        let context = Context {
            geometry: &geometry,
            root: [7; 32],
            point: &[[3; 16]],
            value: [0; 16],
        };
        let request = ReplayRequest {
            case,
            context: &context,
            view: &view,
            terminal_check: true,
        };
        let mut actual = ReferenceChallenger::new(65_536)?;
        let mut expected = ReferenceChallenger::new(65_536)?;
        actual.observe(&[9; 16])?;
        expected.observe(&[9; 16])?;
        let result = replay_with_reference(
            &request,
            &mut actual,
            &map,
            &mut arithmetic,
        )?;
        let context_fields = start(&context, &mut expected)?;
        let mut terminal = [0; 40];
        terminal[..8].copy_from_slice(&2_u64.to_le_bytes());
        terminal[8..].copy_from_slice(&bytes[16..]);
        expected.frame(b"pcs/opening/terminal", &terminal)?;
        assert_eq!(result.observed_fields, context_fields + 6);
        assert_eq!(result.draws, 0);
        assert!(result.queries.is_empty());
        for _ in 0..4 {
            assert_eq!(actual.sample()?, expected.sample()?);
        }
        assert!(
            replay(case, &context, &view, &map, &mut arithmetic, true)?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn frame_count_handles_padding_and_rejects_overflow()
    -> Result<(), GeneratorError> {
        assert_eq!(frame_fields(0, 0)?, 2);
        assert_eq!(frame_fields(4, 0)?, 2);
        assert_eq!(frame_fields(4, 1)?, 3);
        assert!(matches!(
            frame_fields(usize::MAX, 0),
            Err(GeneratorError::Overflow)
        ));
        Ok(())
    }

    #[test]
    fn fresh_replay_preserves_authenticated_queries_for_existing_recursive_fixture()
    -> Result<(), GeneratorError> {
        use crate::fixturegen::{
            authentication, fixture_data::FIXTURE_CAPS, model::parse_hex,
            provenance::digest,
        };

        let bytes = include_bytes!(
            "../../../pcs/tests/fixtures/opening-v1/proofs/009.bin"
        );
        assert_eq!(
            digest(bytes),
            parse_hex(
                "10c8b3aa3ca1d8e7e355f31015ca3bcb1022114cc2961bbe0bc98bc8479a4488"
            )?
        );
        let case = Case::new(9, Mode::FullField)?;
        let geometry = CandidateGeometry::new(
            case.elements(),
            &FIXTURE_CAPS[3].opening.commitment.geometry,
        )?;
        let map = FieldMap::new()?;
        let mut arithmetic = Arithmetic::new(500_000_000);
        let model = FactoredTable::new(case);
        let point = FactoredTable::point(case);
        let value = map.tower(model.evaluate(&point, &mut arithmetic)?)?;
        assert_eq!(value, parse_hex("74b7e3d5de2e88b8d9391e7ea7099f92")?);
        let point = point
            .into_iter()
            .map(|coordinate| map.tower(coordinate))
            .collect::<Result<Vec<_>, _>>()?;
        let root = parse_hex(
            "d37dc09cc492c86a8fdec32f82b8eab87bf06f8e0d0f34db2ac1d6d0664657de",
        )?;
        assert_eq!(model.root(2, &mut arithmetic)?, root);
        let context = Context {
            geometry: &geometry,
            root,
            point: &point,
            value,
        };
        let view = View::new(bytes, &geometry)?;
        assert!(!first_round_rejects(
            &context,
            &view,
            &map,
            &mut arithmetic
        )?);
        let first =
            initial_queries(case, &context, &view, &map, &mut arithmetic)?;
        assert!(!authentication::rejects(
            &context, &view, bytes, 0, &first, &map
        )?);
        let final_queries =
            replay(case, &context, &view, &map, &mut arithmetic, true)?;
        assert!(!authentication::rejects(
            &context,
            &view,
            bytes,
            1,
            &final_queries,
            &map
        )?);
        let mut changed = bytes.to_vec();
        changed[16] ^= 1;
        let view = View::new(&changed, &geometry)?;
        assert!(first_round_rejects(&context, &view, &map, &mut arithmetic)?);
        assert!(matches!(
            replay(case, &context, &view, &map, &mut arithmetic, true),
            Err(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Round
            })
        ));
        Ok(())
    }

    #[test]
    fn rejected_next_commitment_and_terminal_frames_preserve_reference_history()
    -> Result<(), GeneratorError> {
        use b_spartan_tests::ReferenceError;

        let case = Case::new(0, Mode::FullField)?;
        let map = FieldMap::new()?;
        let mut arithmetic = Arithmetic::new(1);
        let mut root_reference = ReferenceChallenger::new(64)?;
        let mut root_control = ReferenceChallenger::new(64)?;
        {
            let mut replay = Replay {
                reference: &mut root_reference,
                model: FactoredTable::new(case),
                map: &map,
                arithmetic: &mut arithmetic,
                claim: 0,
                observed_fields: 0,
                draws: 0,
            };
            assert!(matches!(
                replay.bind_next(Some(&[1; 32]), &[]),
                Err(GeneratorError::Reference(ReferenceError::Capacity {
                    required: 96,
                    limit: 64
                }))
            ));
            assert_eq!(replay.observed_fields, 0);
            assert_eq!(replay.draws, 0);
        }
        for _ in 0..4 {
            assert_eq!(root_reference.sample()?, root_control.sample()?);
        }
        let mut terminal_reference = ReferenceChallenger::new(64)?;
        let mut terminal_control = ReferenceChallenger::new(64)?;
        {
            let mut replay = Replay {
                reference: &mut terminal_reference,
                model: FactoredTable::new(case),
                map: &map,
                arithmetic: &mut arithmetic,
                claim: 0,
                observed_fields: 0,
                draws: 0,
            };
            assert!(matches!(
                replay.bind_next(None, &[2; 16]),
                Err(GeneratorError::Reference(ReferenceError::Capacity {
                    required: 144,
                    limit: 64
                }))
            ));
            assert_eq!(replay.observed_fields, 0);
            assert_eq!(replay.draws, 0);
        }
        for _ in 0..4 {
            assert_eq!(
                terminal_reference.sample()?,
                terminal_control.sample()?
            );
        }
        Ok(())
    }
}
