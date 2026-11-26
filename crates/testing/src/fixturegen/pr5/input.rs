use super::super::{
    GeneratorError,
    error::ProvenanceItem,
    input::{FILE_CAP, Records},
    model::{Case, DIMENSIONS, Mode, decimal, parse_hex},
    provenance::digest,
};

pub(super) struct Capture {
    pub(super) tree: [u8; 20],
    pub(super) source: [[u8; 32]; 2],
    pub(super) identity: Vec<u8>,
    pub(super) cases: Vec<CaptureCase>,
}

pub(super) struct CaptureCase {
    pub(super) case: Case,
    pub(super) length: usize,
    pub(super) hash: [u8; 32],
    pub(super) root: [u8; 32],
    pub(super) point: Vec<[u8; 16]>,
    pub(super) value: [u8; 16],
    pub(super) outer: Vec<[u8; 16]>,
    pub(super) inner: Vec<[u8; 16]>,
    pub(super) outgoing: Vec<[u8; 16]>,
    pub(super) outgoing_value: [u8; 16],
    pub(super) checkpoints: [[u8; 16]; 4],
}

impl TryFrom<&str> for Capture {
    type Error = GeneratorError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let mut records = Records::new(text)?;
        records.fixed(["format", "pr5-component-capture-v1"])?;
        let source = records.next::<5>("source")?;
        if parse_hex::<20>(source[1])?
            != parse_hex::<20>("eb539d408e63e2489cc4ba8019ba7a5c3961735e")?
        {
            return Err(GeneratorError::Provenance {
                item: ProvenanceItem::Source,
            });
        }
        let tree = parse_hex(source[2])?;
        let lock = parse_hex(source[3])?;
        if lock != digest(include_bytes!("../../../../../Cargo.lock")) {
            return Err(GeneratorError::Provenance {
                item: ProvenanceItem::Lock,
            });
        }
        let source = [lock, parse_hex(source[4])?];
        records.fixed([
            "table",
            "factor-table-v1",
            "full_field",
            "0xb120261117",
        ])?;
        records.fixed(["shape", "1", "1", "128"])?;
        let identity = identity(records.next::<2>("batch")?[1])?;
        let mut cases = Vec::new();
        cases.try_reserve_exact(DIMENSIONS.len())?;
        for n in DIMENSIONS {
            cases.push(CaptureCase::parse(records.next::<12>("case")?, n)?);
        }
        records.finish()?;
        Ok(Self {
            tree,
            source,
            identity,
            cases,
        })
    }
}

impl CaptureCase {
    fn parse(fields: [&str; 12], n: u32) -> Result<Self, GeneratorError> {
        if decimal(fields[1], 0)? != n as usize {
            return Err(GeneratorError::Record { line: 0, column: 1 });
        }
        let length = decimal(fields[2], 0)?;
        if length > FILE_CAP {
            return Err(GeneratorError::Size {
                actual: length,
                maximum: FILE_CAP,
            });
        }
        let incoming = point(fields[5], n as usize + 7)?;
        let raw = parse_hex::<64>(fields[11])?;
        let checkpoints = core::array::from_fn(|index| {
            let mut field = [0; 16];
            field.copy_from_slice(&raw[16 * index..16 * (index + 1)]);
            field
        });
        Ok(Self {
            case: Case::new(n, Mode::FullField)?,
            length,
            hash: parse_hex(fields[3])?,
            root: parse_hex(fields[4])?,
            point: incoming,
            value: parse_hex(fields[6])?,
            outer: point(fields[7], n as usize)?,
            inner: point(fields[8], 8)?,
            outgoing: point(fields[9], n as usize)?,
            outgoing_value: parse_hex(fields[10])?,
            checkpoints,
        })
    }
}

fn identity(text: &str) -> Result<Vec<u8>, GeneratorError> {
    if text.len() > 256 || !text.len().is_multiple_of(2) {
        return Err(GeneratorError::Hex);
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(text.len() / 2)?;
    for pair in text.as_bytes().as_chunks::<2>().0 {
        bytes.push(parse_hex::<1>(std::str::from_utf8(pair)?)?[0]);
    }
    Ok(bytes)
}

fn point(text: &str, count: usize) -> Result<Vec<[u8; 16]>, GeneratorError> {
    if count == 0 && text == "-" {
        return Ok(Vec::new());
    }
    if text.len() != 32 * count {
        return Err(GeneratorError::Hex);
    }
    let mut fields = Vec::new();
    fields.try_reserve_exact(count)?;
    for field in text.as_bytes().as_chunks::<32>().0 {
        fields.push(parse_hex(std::str::from_utf8(field)?)?);
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;
    use crate::fixturegen::model::hex;

    fn manifest() -> Result<String, GeneratorError> {
        let mut text = String::new();
        writeln!(text, "format\tpr5-component-capture-v1")?;
        writeln!(
            text,
            "source\teb539d408e63e2489cc4ba8019ba7a5c3961735e\t{}\t{}\t{}",
            hex(&[0; 20]),
            hex(&digest(include_bytes!("../../../../../Cargo.lock"))),
            hex(&[1; 32])
        )?;
        writeln!(text, "table\tfactor-table-v1\tfull_field\t0xb120261117")?;
        writeln!(text, "shape\t1\t1\t128")?;
        writeln!(text, "batch\t707235")?;
        for n in DIMENSIONS {
            let outer = if n == 0 {
                "-".to_owned()
            } else {
                hex(&vec![0; 16 * n as usize])
            };
            writeln!(
                text,
                "case\t{n}\t400\t{}\t{}\t{}\t{}\t{outer}\t{}\t{outer}\t{}\t{}",
                hex(&[0; 32]),
                hex(&[0; 32]),
                hex(&vec![0; 16 * (n as usize + 7)]),
                hex(&[0; 16]),
                hex(&[0; 128]),
                hex(&[0; 16]),
                hex(&[0; 64])
            )?;
        }
        Ok(text)
    }

    #[test]
    fn capture_metadata_has_exact_case_and_stage_counts()
    -> Result<(), GeneratorError> {
        let text = manifest()?;
        let captured = Capture::try_from(text.as_str())?;
        assert_eq!(captured.identity, b"pr5");
        assert_eq!(captured.cases.len(), 6);
        assert!(captured.cases[0].outer.is_empty());
        assert_eq!(captured.cases[5].inner.len(), 8);
        assert_eq!(captured.cases[5].point.len(), 24);
        assert!(matches!(
            Capture::try_from(
                text.replace("case\t17\t", "case\t18\t").as_str()
            ),
            Err(GeneratorError::Record { column: 1, .. })
        ));
        assert!(matches!(
            Capture::try_from(format!("{text}extra\t0\n").as_str()),
            Err(GeneratorError::Record { .. })
        ));
        Ok(())
    }

    #[test]
    fn capture_metadata_rejects_unbounded_or_noncanonical_fields()
    -> Result<(), GeneratorError> {
        let text = manifest()?;
        Capture::try_from(text.as_str())?;
        assert!(matches!(
            Capture::try_from(text.replace("\t400\t", "\t1048577\t").as_str()),
            Err(GeneratorError::Size {
                actual: 1_048_577,
                maximum: FILE_CAP
            })
        ));
        assert!(matches!(
            Capture::try_from(
                text.replace("batch\t707235", "batch\tffFf").as_str()
            ),
            Err(GeneratorError::Hex)
        ));
        assert!(matches!(point("-", 1), Err(GeneratorError::Hex)));
        assert!(matches!(
            identity(&"00".repeat(129)),
            Err(GeneratorError::Hex)
        ));
        assert!(matches!(
            Capture::try_from(
                text.replace(
                    "eb539d408e63e2489cc4ba8019ba7a5c3961735e",
                    &"0".repeat(40)
                )
                .as_str()
            ),
            Err(GeneratorError::Provenance {
                item: ProvenanceItem::Source
            })
        ));
        Ok(())
    }
}
