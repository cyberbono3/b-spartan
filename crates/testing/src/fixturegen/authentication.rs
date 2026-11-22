use super::{
    GeneratorError,
    error::OracleCheckpoint,
    oracle::FieldMap,
    view::{Context, View},
};
use ligerito_merkle::{BatchedMerkleProof, MerkleRoot};
use sha2::{Digest, Sha256};

pub(crate) fn rejects(
    context: &Context<'_>,
    view: &View<'_>,
    bytes: &[u8],
    level: usize,
    queries: &[usize],
    map: &FieldMap,
) -> Result<bool, GeneratorError> {
    let geometry = &context.geometry.levels()[level];
    let proof = &view.levels[level];
    if queries.len() != 160
        || queries.windows(2).any(|pair| pair[0] >= pair[1])
        || queries.iter().any(|&index| index >= geometry.encoded_rows)
    {
        return Err(GeneratorError::Oracle {
            checkpoint: OracleCheckpoint::Authentication,
        });
    }
    let root = if level == 0 {
        context.root
    } else {
        view.levels[level - 1]
            .root
            .ok_or(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Root,
            })?
            .try_into()
            .map_err(|_| GeneratorError::Overflow)?
    };
    let mut leaves = Vec::<[u8; 32]>::new();
    leaves.try_reserve_exact(160)?;
    if leaves.capacity() > 320 {
        return Err(GeneratorError::OracleMemory);
    }
    for row in proof.rows.chunks_exact(geometry.row_width * 16) {
        let mut prehash = Sha256::new();
        prehash.update(
            u32::try_from(geometry.row_width)
                .map_err(|_| GeneratorError::Overflow)?
                .to_le_bytes(),
        );
        for &tower in row.as_chunks::<16>().0 {
            prehash.update(map.polynomial(tower).to_le_bytes());
        }
        leaves.push(prehash.finalize().into());
    }
    let length = proof
        .siblings
        .checked_mul(32)
        .ok_or(GeneratorError::Overflow)?;
    let end = proof
        .sibling_offset
        .checked_add(length)
        .ok_or(GeneratorError::Overflow)?;
    let siblings =
        bytes
            .get(proof.sibling_offset..end)
            .ok_or(GeneratorError::Oracle {
                checkpoint: OracleCheckpoint::Authentication,
            })?;
    let mut authentication = BatchedMerkleProof {
        siblings: Vec::new(),
    };
    authentication.siblings.try_reserve_exact(proof.siblings)?;
    if authentication.siblings.capacity() > proof.siblings * 2 {
        return Err(GeneratorError::OracleMemory);
    }
    authentication
        .siblings
        .extend_from_slice(siblings.as_chunks::<32>().0);
    Ok(!ligerito_merkle::verify(
        &MerkleRoot { root: Some(root) },
        &authentication,
        geometry.tree_depth as usize,
        &leaves,
        queries,
    ))
}
