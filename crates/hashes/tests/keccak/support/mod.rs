pub(in crate::keccak) mod circuit;
pub(in crate::keccak) mod fixtures;
pub(in crate::keccak) mod oracle;

pub(in crate::keccak) type TestResult<T = ()> =
    Result<T, Box<dyn std::error::Error>>;
