use p3_keccak::KeccakF;
use p3_symmetric::Permutation;

pub(crate) fn permute(mut state: [u64; 25]) -> [u64; 25] {
    KeccakF.permute_mut(&mut state);
    state
}
