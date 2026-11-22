/// The original native 32-byte commitment, without profile approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitmentRoot([u8; 32]);

impl From<CommitmentRoot> for [u8; 32] {
    fn from(root: CommitmentRoot) -> Self {
        root.0
    }
}

impl From<[u8; 32]> for CommitmentRoot {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
