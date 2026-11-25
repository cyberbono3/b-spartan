use super::{GeneratorError, fixture_format};

#[cfg(test)]
#[path = "../../../tests/support/ring/bounded.rs"]
mod bounded;
#[path = "../../../tests/support/ring/config.rs"]
mod config;
#[path = "../../../tests/support/ring/data.rs"]
mod data;
#[path = "../../../tests/support/ring/error.rs"]
pub(super) mod error;
mod generate;
mod input;
mod oracle;
#[path = "../../../tests/support/ring/prover.rs"]
mod prover;
#[path = "../../../tests/support/ring/record.rs"]
mod record;
#[path = "../../../tests/support/ring/verify.rs"]
mod verify;

pub(crate) use generate::generate;

pub(crate) const INPUT_PATH: &str = ".codex/reports/b1-finalization/fixture-inputs/ring-opening-v1/generation.tsv";
pub(crate) const OUTPUT_PATH: &str =
    ".codex/reports/b1-finalization/fixture-candidates/ring-opening-v1";

fn model(case: config::Case) -> Result<super::model::Case, GeneratorError> {
    let mode = match case.mode {
        0 => super::model::Mode::FullField,
        1 => super::model::Mode::MixedZeroOne,
        _ => super::model::Mode::BoundaryUnit,
    };
    super::model::Case::new(case.n, mode)
}

const ORACLE_WORK: usize = 4_000_000_000;
