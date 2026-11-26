use super::{
    GeneratorError,
    input::Input,
    model::{CONTRACT_HASH, Case, hex},
    provenance::{Provenance, digest},
};
use b_spartan_pcs::OpeningError;
use std::fmt::Write;

pub(crate) use super::fixture_outcome::Expected;

impl Expected {
    pub(crate) fn check(
        self,
        result: Result<(), OpeningError>,
    ) -> Result<(), GeneratorError> {
        if self.matches(&result) {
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
            String::from(self.expected),
            self.expected.checkpoint(self.case.variables() <= 8),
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
    dependency_footer(&mut output, source)?;
    Ok(output)
}

pub(crate) fn dependency_footer(
    output: &mut String,
    source: &Provenance,
) -> Result<(), GeneratorError> {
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use b_spartan_pcs::OpeningPart;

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
            String::from(Expected::Siblings {
                expected: 82,
                actual: 81
            }),
            "Count:Siblings:82:81"
        );
        assert_eq!(Expected::Accept.checkpoint(true), "pcs.direct");
        assert_eq!(Expected::Accept.checkpoint(false), "pcs.terminal");
        assert_eq!(Expected::Sumcheck.checkpoint(false), "pcs.round");
        Ok(())
    }

    #[test]
    fn serialized_metadata_preserves_scalar_and_recursive_negative_contracts()
    -> Result<(), GeneratorError> {
        let mut record = Record {
            case: Case::new(0, super::super::model::Mode::FullField)?,
            suffix: None,
            expected: Expected::Accept,
            path: "proofs/000.bin".into(),
            length: 32,
            hash: [0x11; 32],
            root: [0x22; 32],
            point: Vec::new(),
            value: [0x33; 16],
        };
        let mut output = String::new();
        record.line(&mut output)?;
        assert_eq!(
            output,
            concat!(
                "case\tpcs/opening-v1/n0/full_field\t0\tfull_field\tdirect\t1\t1\t0\t0\t1\t1\t128\t256\t1\t-\t-\taccept\tpcs.direct\tproofs/000.bin\t32\t",
                "1111111111111111111111111111111111111111111111111111111111111111\t",
                "2222222222222222222222222222222222222222222222222222222222222222\t",
                "-\t33333333333333333333333333333333\n",
            )
        );
        record.case = Case::new(9, super::super::model::Mode::FullField)?;
        record.suffix = Some("value-plus-one");
        record.expected = Expected::Sumcheck;
        record.path = "proofs/009.bin".into();
        record.length = 29_280;
        record.point = vec![[0x44; 16]; 9];
        output.clear();
        record.line(&mut output)?;
        assert_eq!(
            output,
            concat!(
                "case\tpcs/opening-v1/n9/full_field/value-plus-one\t9\tfull_field\tsmall_recursive\t512\t1\t0\t0\t512\t1\t128\t256\t512\tpcs/opening-v1/n9/full_field\tvalue-plus-one\tSumcheck:0:0\tpcs.round\tproofs/009.bin\t29280\t",
                "1111111111111111111111111111111111111111111111111111111111111111\t",
                "2222222222222222222222222222222222222222222222222222222222222222\t",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "44444444444444444444444444444444",
                "\t33333333333333333333333333333333\n",
            )
        );
        Ok(())
    }
}
