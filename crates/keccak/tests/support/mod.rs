pub(crate) mod circuit;
pub(crate) mod fixtures;
pub(crate) mod oracle;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
