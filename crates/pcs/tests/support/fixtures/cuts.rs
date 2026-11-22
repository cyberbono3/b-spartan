use super::{
    FixtureError,
    manifest::{Case, Cutset},
};
use b_spartan_pcs::{CandidateGeometry, PcsBranch};
use sha2::{Digest, Sha256};

struct Boundaries {
    position: usize,
    labels: Vec<u8>,
}

impl Boundaries {
    fn new(length: usize) -> Result<Self, FixtureError> {
        let mut labels = Vec::new();
        labels.try_reserve_exact(length + 1)?;
        labels.resize(length + 1, 0);
        labels[0] = 2;
        Ok(Self {
            position: 0,
            labels,
        })
    }

    fn atoms(
        &mut self,
        count: usize,
        width: usize,
    ) -> Result<(), FixtureError> {
        let end = count
            .checked_mul(width)
            .and_then(|size| self.position.checked_add(size))
            .ok_or(FixtureError::Overflow)?;
        if end >= self.labels.len() {
            return Err(FixtureError::Record { line: 0 });
        }
        for _ in 0..count {
            self.position += width;
            self.labels[self.position] |= 1;
        }
        Ok(())
    }

    fn structure(&mut self) {
        self.labels[self.position] |= 2;
        if self.position > 0 {
            self.labels[self.position - 1] |= 4;
        }
    }
}

pub(super) fn validate(
    case: &Case,
    geometry: &CandidateGeometry,
    proof: &[u8],
    cutset: &Cutset,
    bytes: &[u8],
) -> Result<(), FixtureError> {
    let mut boundaries = Boundaries::new(proof.len())?;
    boundaries.atoms(4, 4)?;
    if geometry.branch() != PcsBranch::Direct {
        for (index, level) in geometry.levels().iter().enumerate() {
            boundaries.structure();
            boundaries.atoms(level.fold_variables as usize * 3, 16)?;
            boundaries.structure();
            if index + 1 < geometry.levels().len() {
                boundaries.atoms(1, 32)?;
            }
            boundaries.structure();
            boundaries.atoms(160 * level.row_width, 16)?;
            boundaries.structure();
            let start = boundaries.position;
            boundaries.atoms(1, 8)?;
            let word: [u8; 8] = proof[start..boundaries.position]
                .try_into()
                .map_err(|_| FixtureError::Overflow)?;
            let siblings = usize::try_from(u64::from_le_bytes(word))
                .map_err(|_| FixtureError::Overflow)?;
            if siblings > 160 * level.tree_depth as usize {
                return Err(FixtureError::Record { line: 0 });
            }
            boundaries.atoms(siblings, 32)?;
            boundaries.structure();
        }
    }
    boundaries.structure();
    boundaries.atoms(geometry.terminal_elements(), 16)?;
    boundaries.structure();
    if boundaries.position != proof.len() {
        return Err(FixtureError::Context {
            case: case.id.clone(),
        });
    }
    boundaries.labels.pop();
    extras(case, &mut boundaries.labels)?;
    compare(case, cutset, bytes, &boundaries.labels)
}

fn extras(case: &Case, labels: &mut [u8]) -> Result<(), FixtureError> {
    if case.n <= 9 && case.mode == 0 {
        for label in labels.iter_mut() {
            *label |= 8;
        }
    }
    if case.n < 16 {
        return Ok(());
    }
    let eligible: usize =
        labels.iter().map(|&label| usize::from(label == 0)).sum();
    let count = eligible.min(256);
    if count == 0 {
        return Ok(());
    }
    let seed =
        0x00b1_2026_1117_u128 ^ case.n as u128 ^ ((case.mode as u128) << 32);
    let shift = usize::try_from(seed % eligible as u128)
        .map_err(|_| FixtureError::Overflow)?;
    let mut selected = [usize::MAX; 256];
    for (index, entry) in selected[..count].iter_mut().enumerate() {
        *entry = (shift + index * eligible / count) % eligible;
    }
    selected[..count].sort_unstable();
    let mut rank = 0;
    let mut next = 0;
    for label in labels {
        if *label == 0 {
            if next < count && rank == selected[next] {
                *label = 16;
                next += 1;
            }
            rank += 1;
        }
    }
    Ok(())
}

fn compare(
    case: &Case,
    cutset: &Cutset,
    bytes: &[u8],
    labels: &[u8],
) -> Result<(), FixtureError> {
    let (words, remainder) = bytes.as_chunks::<8>();
    let mut found = words.iter();
    let mut count = 0;
    let mut coverage = Sha256::new();
    for (offset, &label) in
        labels.iter().enumerate().filter(|(_, label)| **label != 0)
    {
        let word = (offset as u64).to_le_bytes();
        if found.next() != Some(&word) {
            return Err(FixtureError::Context {
                case: case.id.clone(),
            });
        }
        coverage.update(word);
        coverage.update([label]);
        count += 1;
    }
    if count != cutset.count
        || found.next().is_some()
        || !remainder.is_empty()
        || <[u8; 32]>::from(coverage.finalize()) != cutset.coverage
    {
        return Err(FixtureError::Context {
            case: case.id.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_atomic_and_structural_offsets_are_independent_of_payload()
    -> Result<(), FixtureError> {
        let mut boundaries = Boundaries::new(32)?;
        boundaries.atoms(4, 4)?;
        boundaries.structure();
        boundaries.atoms(1, 16)?;
        boundaries.structure();
        assert_eq!(boundaries.position, 32);
        let marked: Vec<_> = boundaries
            .labels
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, mask)| *mask != 0)
            .collect();
        assert_eq!(
            marked,
            [
                (0, 2),
                (4, 1),
                (8, 1),
                (12, 1),
                (15, 4),
                (16, 3),
                (31, 4),
                (32, 3)
            ]
        );
        assert!(matches!(
            boundaries.atoms(1, 1),
            Err(FixtureError::Record { .. })
        ));
        assert!(matches!(
            boundaries.atoms(usize::MAX, 2),
            Err(FixtureError::Overflow)
        ));
        Ok(())
    }
}
