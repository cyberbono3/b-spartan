use super::{
    GeneratorError,
    input::Input,
    model::{CONTRACT_HASH, Case, hex},
    provenance::{Provenance, digest},
};
use b_spartan_pcs::{OpeningError, OpeningPart};
use std::fmt::Write;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Expected {
    Accept,
    DirectRoot,
    DirectValue,
    Sumcheck,
    Authentication(usize),
    Siblings { expected: usize, actual: usize },
}

impl Expected {
    pub(crate) fn tag(self) -> String {
        match self {
            Self::Accept => "accept".into(),
            Self::DirectRoot => "DirectRoot".into(),
            Self::DirectValue => "DirectValue".into(),
            Self::Sumcheck => "Sumcheck:0:0".into(),
            Self::Authentication(level) => format!("Authentication:{level}"),
            Self::Siblings { expected, actual } => {
                format!("Count:Siblings:{expected}:{actual}")
            }
        }
    }

    pub(crate) const fn checkpoint(self, case: Case) -> &'static str {
        match self {
            Self::Accept if case.variables() <= 8 => "pcs.direct",
            Self::Accept => "pcs.terminal",
            Self::DirectRoot | Self::DirectValue => "pcs.direct",
            Self::Sumcheck => "pcs.round",
            Self::Authentication(_) | Self::Siblings { .. } => "pcs.queries",
        }
    }

    pub(crate) fn check(
        self,
        result: Result<(), OpeningError>,
    ) -> Result<(), GeneratorError> {
        let matches = match (self, &result) {
            (Self::Accept, Ok(()))
            | (Self::DirectRoot, Err(OpeningError::DirectRoot))
            | (Self::DirectValue, Err(OpeningError::DirectValue))
            | (
                Self::Sumcheck,
                Err(OpeningError::Sumcheck { level: 0, round: 0 }),
            ) => true,
            (
                Self::Authentication(expected),
                Err(OpeningError::Authentication { level }),
            ) => expected == *level,
            (
                Self::Siblings { expected, actual },
                Err(OpeningError::Count {
                    part: OpeningPart::Siblings,
                    expected: found_expected,
                    actual: found_actual,
                }),
            ) => expected == *found_expected && actual == *found_actual,
            _ => false,
        };
        if matches {
            Ok(())
        } else {
            match result {
                Ok(()) => {
                    Err(GeneratorError::UnexpectedAcceptance { expected: self })
                }
                Err(actual) => Err(GeneratorError::UnexpectedRejection {
                    expected: self,
                    actual,
                }),
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct Record {
    pub(crate) case: Case,
    pub(crate) suffix: Option<&'static str>,
    pub(crate) expected: Expected,
    pub(crate) path: String,
    pub(crate) length: usize,
    pub(crate) hash: [u8; 32],
    pub(crate) root: [u8; 32],
    pub(crate) point: Vec<[u8; 16]>,
    pub(crate) value: [u8; 16],
}

impl Record {
    pub(crate) fn id(&self) -> String {
        self.suffix.map_or_else(
            || self.case.id(),
            |suffix| format!("{}/{suffix}", self.case.id()),
        )
    }
    pub(crate) fn line(
        &self,
        output: &mut String,
    ) -> Result<(), GeneratorError> {
        let n = self.case.variables();
        let p = self.case.elements();
        let branch = match n {
            0..=8 => "direct",
            9..=16 => "small_recursive",
            _ => "large_recursive",
        };
        let parent = if self.suffix.is_some() {
            self.case.id()
        } else {
            "-".into()
        };
        let point: String = if self.point.is_empty() {
            "-".into()
        } else {
            self.point.iter().map(|bytes| hex(bytes)).collect()
        };
        writeln!(
            output,
            "case\t{}\t{n}\t{}\t{branch}\t{p}\t1\t0\t0\t{p}\t1\t128\t256\t{p}\t{parent}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{point}\t{}",
            self.id(),
            self.case.mode().name(),
            self.suffix.unwrap_or("-"),
            self.expected.tag(),
            self.expected.checkpoint(self.case),
            self.path,
            self.length,
            hex(&self.hash),
            hex(&self.root),
            hex(&self.value)
        )?;
        Ok(())
    }
}

pub(crate) struct Cuts {
    pub(crate) parent: String,
    pub(crate) path: String,
    pub(crate) count: usize,
    pub(crate) hash: [u8; 32],
    pub(crate) coverage: [u8; 32],
}

impl Cuts {
    pub(crate) fn line(
        &self,
        output: &mut String,
    ) -> Result<(), GeneratorError> {
        writeln!(
            output,
            "cuts\t{}\t{}\t{}\t{}\t{}\t{}",
            self.parent,
            self.path,
            self.count,
            self.count.checked_mul(8).ok_or(GeneratorError::Overflow)?,
            hex(&self.hash),
            hex(&self.coverage)
        )?;
        Ok(())
    }
}

pub(crate) fn header(
    input: &Input,
    source: &Provenance,
) -> Result<String, GeneratorError> {
    let mut output = String::new();
    output.try_reserve_exact(4096)?;
    let commit = hex(&input.commit);
    writeln!(
        output,
        "format\tpcs-opening-manifest-v1\ncorpus\tpcs-opening-fixtures-v1\ncontract\tpcs-s5-component-v1\t{CONTRACT_HASH}\nsource\t{commit}\t{commit}\t{commit}\t{}\nlock\t{}\ntarget\taarch64-apple-darwin\t1.98.1\nfeatures\t{}\t{}\nwire\t1\tligerito-native-gf128-extension-v2\nlayout\trow-major/point-msb/pack-lsb128-v1\ttower128-ghash-native-v1\nseed\t0xb120261117\ntranscript\tcore-fresh-v1",
        hex(&digest(&source.source_manifest)),
        hex(&input.lock),
        hex(&digest(&source.generation_graph)),
        hex(&digest(&source.verifier_graph))
    )?;
    for dependency in &source.dependencies {
        writeln!(
            output,
            "dependency\t{}\t{}\t{}",
            dependency.name,
            dependency.version,
            hex(&dependency.checksum)
        )?;
    }
    writeln!(
        output,
        "p3\thttps://github.com/cyberbono3/Plonky3\tf09676cc247dca9ab257314ed89ae9284540a03f"
    )?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_expectations_distinguish_early_count_and_authentication()
    -> Result<(), GeneratorError> {
        Expected::Accept.check(Ok(()))?;
        Expected::DirectRoot.check(Err(OpeningError::DirectRoot))?;
        Expected::DirectValue.check(Err(OpeningError::DirectValue))?;
        Expected::Sumcheck
            .check(Err(OpeningError::Sumcheck { level: 0, round: 0 }))?;
        Expected::Authentication(1)
            .check(Err(OpeningError::Authentication { level: 1 }))?;
        Expected::Siblings {
            expected: 82,
            actual: 81,
        }
        .check(Err(OpeningError::Count {
            part: OpeningPart::Siblings,
            expected: 82,
            actual: 81,
        }))?;
        assert!(matches!(
            Expected::Siblings {
                expected: 82,
                actual: 81
            }
            .check(Err(OpeningError::Authentication { level: 1 })),
            Err(GeneratorError::UnexpectedRejection { .. })
        ));
        assert!(matches!(
            Expected::Authentication(0).check(Ok(())),
            Err(GeneratorError::UnexpectedAcceptance { .. })
        ));
        assert_eq!(
            Expected::Siblings {
                expected: 82,
                actual: 81
            }
            .tag(),
            "Count:Siblings:82:81"
        );
        assert_eq!(
            Expected::Accept.checkpoint(Case::new(
                0,
                super::super::model::Mode::FullField
            )?),
            "pcs.direct"
        );
        assert_eq!(
            Expected::Accept.checkpoint(Case::new(
                9,
                super::super::model::Mode::FullField
            )?),
            "pcs.terminal"
        );
        assert_eq!(
            Expected::Sumcheck.checkpoint(Case::new(
                9,
                super::super::model::Mode::FullField
            )?),
            "pcs.round"
        );
        Ok(())
    }
}
