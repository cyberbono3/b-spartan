use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use b_spartan_core::{BinaryField128 as F, TowerBytes};
use thiserror::Error;

use crate::sumcheck::SpartanStage;

const MAX_RECORDS: usize = 64;
const MAX_CELLS: usize = 32;
const MAX_CELL_BYTES: usize = 64;
const MAX_ROW_BYTES: usize = MAX_CELLS * (MAX_CELL_BYTES + 1);
const MAX_FILE_BYTES: usize = 256 << 10;
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Copy)]
pub(super) enum Case {
    Input,
    Control,
    OuterMutation,
    WitnessMutation,
}

impl Case {
    const fn filename(self) -> &'static str {
        match self {
            Self::Input => "input.tsv",
            Self::Control => "control.tsv",
            Self::OuterMutation => "outer-mutation.tsv",
            Self::WitnessMutation => "witness-mutation.tsv",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Record {
    Input,
    Shape,
    Context,
    Root,
    ProofHash,
    Tau,
    OuterPoint,
    Rho,
    InnerPoint,
    OuterRound,
    InnerRound,
    Triple,
    Handoff,
    Continuation,
    Mutation,
    Prediction,
    Rejection,
    Recovery,
    Nonvacuity,
}

impl Record {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Input => b"input",
            Self::Shape => b"shape",
            Self::Context => b"context",
            Self::Root => b"root",
            Self::ProofHash => b"proof-hash",
            Self::Tau => b"tau",
            Self::OuterPoint => b"outer-point",
            Self::Rho => b"rho",
            Self::InnerPoint => b"inner-point",
            Self::OuterRound => b"outer-round",
            Self::InnerRound => b"inner-round",
            Self::Triple => b"triple",
            Self::Handoff => b"handoff",
            Self::Continuation => b"continuation",
            Self::Mutation => b"mutation",
            Self::Prediction => b"prediction",
            Self::Rejection => b"rejection",
            Self::Recovery => b"recovery",
            Self::Nonvacuity => b"nonvacuity",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Resource {
    Records,
    Cells,
    CellBytes,
    Bytes,
}

#[derive(Debug, Error)]
pub(super) enum EvidenceError {
    #[error("diagnostic {resource:?} count {actual} exceeds {maximum}")]
    Limit {
        resource: Resource,
        actual: usize,
        maximum: usize,
    },
    #[error("diagnostic length overflow")]
    Overflow,
    #[error("diagnostic output previously failed")]
    Failed,
    #[error("diagnostic I/O failed: {0}")]
    Io(#[from] io::Error),
}

pub(super) struct Evidence<W = File> {
    output: Option<W>,
    records: usize,
    bytes: usize,
    failed: bool,
}

impl Evidence<File> {
    #[tracing::instrument(skip_all)]
    pub(super) fn new(
        directory: Option<&Path>,
        case: Case,
    ) -> Result<Self, EvidenceError> {
        let output = directory
            .map(|path| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path.join(case.filename()))
            })
            .transpose()?;
        Ok(Self::with_output(output))
    }
}

impl<W: Write> Evidence<W> {
    fn with_output(output: Option<W>) -> Self {
        Self {
            output,
            records: 0,
            bytes: 0,
            failed: false,
        }
    }

    pub(super) fn fields(
        &mut self,
        kind: Record,
        values: &[F],
    ) -> Result<(), EvidenceError> {
        let mut row = Row::new(kind, b"tower-le")?;
        for &value in values {
            row.hex(&<[u8; 16]>::from(TowerBytes::from(value)))?;
        }
        self.emit(row.finish()?)
    }

    pub(super) fn counts(
        &mut self,
        kind: Record,
        values: &[usize],
    ) -> Result<(), EvidenceError> {
        let mut row = Row::new(kind, b"u64-decimal")?;
        for &value in values {
            row.count(value)?;
        }
        self.emit(row.finish()?)
    }

    pub(super) fn digest(
        &mut self,
        kind: Record,
        digest: &[u8; 32],
    ) -> Result<(), EvidenceError> {
        let algorithm = if matches!(kind, Record::Root) {
            b"native-merkle".as_slice()
        } else {
            b"keccak256".as_slice()
        };
        let mut row = Row::new(kind, algorithm)?;
        row.hex(digest)?;
        self.emit(row.finish()?)
    }

    pub(super) fn terminal_rejection(
        &mut self,
        stage: SpartanStage,
    ) -> Result<(), EvidenceError> {
        let label = match stage {
            SpartanStage::Outer => b"outer-terminal".as_slice(),
            SpartanStage::Inner => b"inner-terminal".as_slice(),
        };
        let mut row = Row::new(Record::Rejection, b"spartan-stage")?;
        row.push(label)?;
        self.emit(row.finish()?)
    }

    fn emit(&mut self, row: &[u8]) -> Result<(), EvidenceError> {
        if self.failed {
            return Err(EvidenceError::Failed);
        }
        self.failed = true;
        let records = total(self.records, 1, MAX_RECORDS, Resource::Records)?;
        let bytes =
            total(self.bytes, row.len(), MAX_FILE_BYTES, Resource::Bytes)?;
        if let Some(output) = &mut self.output {
            output.write_all(row)?;
        }
        self.records = records;
        self.bytes = bytes;
        self.failed = false;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<(), EvidenceError> {
        if self.failed {
            return Err(EvidenceError::Failed);
        }
        if let Some(output) = &mut self.output {
            output.flush()?;
        }
        Ok(())
    }
}

struct Row {
    bytes: [u8; MAX_ROW_BYTES],
    length: usize,
    cells: usize,
}

impl Row {
    fn new(kind: Record, encoding: &[u8]) -> Result<Self, EvidenceError> {
        let mut row = Self {
            bytes: [0; MAX_ROW_BYTES],
            length: 0,
            cells: 0,
        };
        row.push(b"spai-001-v1")?;
        row.push(kind.label())?;
        row.push(encoding)?;
        Ok(row)
    }

    fn push(&mut self, cell: &[u8]) -> Result<(), EvidenceError> {
        let cells = total(self.cells, 1, MAX_CELLS, Resource::Cells)?;
        total(0, cell.len(), MAX_CELL_BYTES, Resource::CellBytes)?;
        let separator = usize::from(self.cells != 0);
        let start = self
            .length
            .checked_add(separator)
            .ok_or(EvidenceError::Overflow)?;
        let end = start
            .checked_add(cell.len())
            .ok_or(EvidenceError::Overflow)?;
        let output = self
            .bytes
            .get_mut(start..end)
            .ok_or(EvidenceError::Overflow)?;
        output.copy_from_slice(cell);
        if separator != 0 {
            self.bytes[self.length] = b'\t';
        }
        self.length = end;
        self.cells = cells;
        Ok(())
    }

    fn hex(&mut self, bytes: &[u8]) -> Result<(), EvidenceError> {
        let length =
            bytes.len().checked_mul(2).ok_or(EvidenceError::Overflow)?;
        total(0, length, MAX_CELL_BYTES, Resource::CellBytes)?;
        let mut cell = [0; MAX_CELL_BYTES];
        for (pair, &byte) in cell.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
            pair[0] = HEX[usize::from(byte >> 4)];
            pair[1] = HEX[usize::from(byte & 15)];
        }
        self.push(&cell[..length])
    }

    fn count(&mut self, value: usize) -> Result<(), EvidenceError> {
        let value =
            u64::try_from(value).map_err(|_| EvidenceError::Overflow)?;
        let mut cell = [0; 20];
        write!(cell.as_mut_slice(), "{value:020}")?;
        self.push(&cell)
    }

    fn finish(&mut self) -> Result<&[u8], EvidenceError> {
        let newline = self
            .bytes
            .get_mut(self.length)
            .ok_or(EvidenceError::Overflow)?;
        *newline = b'\n';
        let end = self.length.checked_add(1).ok_or(EvidenceError::Overflow)?;
        Ok(&self.bytes[..end])
    }
}

fn total(
    current: usize,
    additional: usize,
    maximum: usize,
    resource: Resource,
) -> Result<usize, EvidenceError> {
    let actual = current
        .checked_add(additional)
        .ok_or(EvidenceError::Overflow)?;
    if actual > maximum {
        return Err(EvidenceError::Limit {
            resource,
            actual,
            maximum,
        });
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use p3_field::PrimeCharacteristicRing;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn directory() -> Result<PathBuf, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path = std::env::temp_dir().join(format!(
            "b-spartan-spai-diagnostics-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&path)?;
        Ok(path)
    }

    #[test]
    fn disabled_and_encoded_records_are_deterministic() -> TestResult {
        let mut disabled = Evidence::new(None, Case::Input)?;
        disabled.fields(Record::Input, &[F::ONE])?;
        assert_eq!(disabled.records, 1);
        assert!(disabled.output.is_none());
        disabled.finish()?;
        let mut output = Vec::new();
        let mut evidence = Evidence::with_output(Some(&mut output));
        evidence.fields(Record::Input, &[F::ONE])?;
        evidence.counts(Record::Shape, &[3, 128])?;
        evidence.digest(Record::ProofHash, &[0xab; 32])?;
        evidence.terminal_rejection(SpartanStage::Outer)?;
        evidence.terminal_rejection(SpartanStage::Inner)?;
        evidence.finish()?;
        let expected = concat!(
            "spai-001-v1\tinput\ttower-le\t01000000000000000000000000000000\n",
            "spai-001-v1\tshape\tu64-decimal\t00000000000000000003\t00000000000000000128\n",
            "spai-001-v1\tproof-hash\tkeccak256\tabababababababababababababababababababababababababababababababab\n",
            "spai-001-v1\trejection\tspartan-stage\touter-terminal\n",
            "spai-001-v1\trejection\tspartan-stage\tinner-terminal\n"
        );
        assert_eq!(output, expected.as_bytes());
        Ok(())
    }

    #[test]
    fn files_are_exclusive_and_missing_directories_reject() -> TestResult {
        let path = directory()?;
        let mut evidence = Evidence::new(Some(&path), Case::Control)?;
        evidence.counts(Record::Recovery, &[1])?;
        evidence.finish()?;
        let original = std::fs::read(path.join("control.tsv"))?;
        assert!(matches!(
            Evidence::new(Some(&path), Case::Control),
            Err(EvidenceError::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(std::fs::read(path.join("control.tsv"))?, original);
        assert!(matches!(
            Evidence::new(Some(&path.join("missing")), Case::Input),
            Err(EvidenceError::Io(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn limits_reject_before_writing_excess() -> TestResult {
        let mut output = Vec::new();
        let mut evidence = Evidence::with_output(Some(&mut output));
        for _ in 0..MAX_RECORDS {
            evidence.counts(Record::Shape, &[1])?;
        }
        let accepted_bytes = evidence.bytes;
        assert!(matches!(
            evidence.counts(Record::Shape, &[1]),
            Err(EvidenceError::Limit {
                resource: Resource::Records,
                actual: 65,
                maximum: 64
            })
        ));
        assert!(matches!(evidence.finish(), Err(EvidenceError::Failed)));
        assert_eq!(output.len(), accepted_bytes);
        let mut evidence = Evidence::<Vec<u8>>::with_output(None);
        assert!(matches!(
            evidence.fields(Record::Input, &[F::ZERO; 30]),
            Err(EvidenceError::Limit {
                resource: Resource::Cells,
                actual: 33,
                maximum: 32
            })
        ));
        let mut row = Row::new(Record::Input, b"test")?;
        assert!(matches!(
            row.push(&[b'a'; 65]),
            Err(EvidenceError::Limit {
                resource: Resource::CellBytes,
                actual: 65,
                maximum: 64
            })
        ));
        assert!(matches!(
            total(MAX_FILE_BYTES, 1, MAX_FILE_BYTES, Resource::Bytes),
            Err(EvidenceError::Limit {
                resource: Resource::Bytes,
                ..
            })
        ));
        assert!(matches!(
            total(usize::MAX, 1, usize::MAX, Resource::Bytes),
            Err(EvidenceError::Overflow)
        ));
        Ok(())
    }

    enum Fault {
        Write,
        Flush,
    }

    impl Write for Fault {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            match self {
                Self::Write => Err(io::ErrorKind::BrokenPipe.into()),
                Self::Flush => Ok(buffer.len()),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self {
                Self::Write => Ok(()),
                Self::Flush => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    #[test]
    fn output_failures_are_reported_and_poison_partial_records() -> TestResult {
        let mut evidence = Evidence::with_output(Some(Fault::Write));
        assert!(matches!(
            evidence.counts(Record::Shape, &[1]),
            Err(EvidenceError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(
            evidence.counts(Record::Shape, &[1]),
            Err(EvidenceError::Failed)
        ));
        let mut evidence = Evidence::with_output(Some(Fault::Flush));
        evidence.counts(Record::Shape, &[1])?;
        assert!(matches!(
            evidence.finish(),
            Err(EvidenceError::Io(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));
        Ok(())
    }
}
