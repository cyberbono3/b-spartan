use super::{
    DIMENSIONS, FILE_CAP, FixtureError, MODES, assets::digest, decimal, hex,
};
use b_spartan_pcs::{OpeningError, OpeningPart};

pub(super) struct Manifest {
    pub(super) cases: Vec<Case>,
    pub(super) cuts: Vec<Cutset>,
}

pub(super) struct Case {
    pub(super) id: String,
    pub(super) n: usize,
    pub(super) mode: usize,
    pub(super) expected: Expected,
    pub(super) slot: usize,
    pub(super) length: usize,
    pub(super) hash: [u8; 32],
    pub(super) root: [u8; 32],
    pub(super) point: Vec<[u8; 16]>,
    pub(super) value: [u8; 16],
}

pub(super) struct Cutset {
    pub(super) parent: String,
    pub(super) slot: usize,
    pub(super) count: usize,
    pub(super) hash: [u8; 32],
    pub(super) coverage: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Expected {
    Accept,
    DirectRoot,
    DirectValue,
    Sumcheck,
    Authentication(usize),
    Siblings { expected: usize, actual: usize },
}

impl Expected {
    fn new(text: &str) -> Result<Self, FixtureError> {
        match text {
            "accept" => Ok(Self::Accept),
            "DirectRoot" => Ok(Self::DirectRoot),
            "DirectValue" => Ok(Self::DirectValue),
            "Sumcheck:0:0" => Ok(Self::Sumcheck),
            _ => Self::coordinates(text),
        }
    }

    fn coordinates(text: &str) -> Result<Self, FixtureError> {
        if let Some(level) = text.strip_prefix("Authentication:") {
            return Ok(Self::Authentication(decimal(level)?));
        }
        if let Some(counts) = text.strip_prefix("Count:Siblings:") {
            let (expected, actual) = counts
                .split_once(':')
                .ok_or(FixtureError::Record { line: 0 })?;
            return Ok(Self::Siblings {
                expected: decimal(expected)?,
                actual: decimal(actual)?,
            });
        }
        Err(FixtureError::Record { line: 0 })
    }

    fn checkpoint(self, variables: usize) -> &'static str {
        match self {
            Self::Accept if variables <= 8 => "pcs.direct",
            Self::Accept => "pcs.terminal",
            Self::DirectRoot | Self::DirectValue => "pcs.direct",
            Self::Sumcheck => "pcs.round",
            Self::Authentication(_) | Self::Siblings { .. } => "pcs.queries",
        }
    }

    pub(super) fn matches(self, result: Result<(), OpeningError>) -> bool {
        match (self, result) {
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
            ) => expected == level,
            (
                Self::Siblings { expected, actual },
                Err(OpeningError::Count {
                    part: OpeningPart::Siblings,
                    expected: found_expected,
                    actual: found_actual,
                }),
            ) => expected == found_expected && actual == found_actual,
            _ => false,
        }
    }
}

struct Records<'a> {
    lines: std::str::Lines<'a>,
    number: usize,
}

impl<'a> Records<'a> {
    fn new(text: &'a str) -> Result<Self, FixtureError> {
        if text.len() > FILE_CAP
            || !text.ends_with('\n')
            || text.starts_with('\u{feff}')
            || text.contains('\r')
        {
            return Err(FixtureError::Record { line: 0 });
        }
        Ok(Self {
            lines: text.lines(),
            number: 0,
        })
    }

    fn next<const N: usize>(
        &mut self,
        key: &str,
    ) -> Result<[&'a str; N], FixtureError> {
        self.number += 1;
        let invalid = || FixtureError::Record { line: self.number };
        let line = self.lines.next().ok_or_else(invalid)?;
        if line.len() > 4096 {
            return Err(invalid());
        }
        let mut fields = line.split('\t');
        let mut row = [""; N];
        for item in &mut row {
            *item = fields.next().ok_or_else(invalid)?;
            if item.is_empty() {
                return Err(invalid());
            }
        }
        if row.first() != Some(&key) || fields.next().is_some() {
            return Err(invalid());
        }
        Ok(row)
    }

    fn fixed<const N: usize>(
        &mut self,
        expected: [&str; N],
    ) -> Result<(), FixtureError> {
        if self.next::<N>(expected[0])? != expected {
            return Err(FixtureError::Record { line: self.number });
        }
        Ok(())
    }
}

impl Manifest {
    pub(super) fn parse(text: &str) -> Result<Self, FixtureError> {
        let mut records = Records::new(text)?;
        header(&mut records)?;
        let mut cases = Vec::new();
        cases.try_reserve_exact(59)?;
        for _ in 0..59 {
            cases.push(Case::parse(&records.next::<24>("case")?)?);
        }
        if cases.windows(2).any(|pair| pair[0].id >= pair[1].id) {
            return Err(FixtureError::Record {
                line: records.number,
            });
        }
        inventory(&cases)?;
        let mut cuts = Vec::new();
        cuts.try_reserve_exact(18)?;
        for case in cases
            .iter()
            .filter(|case| case.expected == Expected::Accept)
        {
            cuts.push(Cutset::parse(records.next::<7>("cuts")?, case)?);
        }
        if records.lines.next().is_some() {
            return Err(FixtureError::Record {
                line: records.number + 1,
            });
        }
        Ok(Self { cases, cuts })
    }
}

fn header(records: &mut Records<'_>) -> Result<(), FixtureError> {
    records.fixed(["format", "pcs-opening-manifest-v1"])?;
    records.fixed(["corpus", "pcs-opening-fixtures-v1"])?;
    records.fixed([
        "contract",
        "pcs-s5-component-v1",
        "dbe5dd20e898bf600b8f5318331d72ac89362c68cde5a149e5c7ed7a343d6558",
    ])?;
    let source = records.next::<5>("source")?;
    for value in &source[1..4] {
        hex::<20>(value)?;
    }
    hex::<32>(source[4])?;
    let lock = records.next::<2>("lock")?;
    if hex::<32>(lock[1])?
        != digest(include_bytes!("../../../../../Cargo.lock"))
    {
        return Err(FixtureError::Record {
            line: records.number,
        });
    }
    records.fixed(["target", "aarch64-apple-darwin", "1.98.1"])?;
    let features = records.next::<3>("features")?;
    hex::<32>(features[1])?;
    hex::<32>(features[2])?;
    records.fixed(["wire", "1", "ligerito-native-gf128-extension-v2"])?;
    records.fixed([
        "layout",
        "row-major/point-msb/pack-lsb128-v1",
        "tower128-ghash-native-v1",
    ])?;
    records.fixed(["seed", "0xb120261117"])?;
    records.fixed(["transcript", "core-fresh-v1"])?;
    dependencies(records)?;
    records.fixed([
        "p3",
        "https://github.com/cyberbono3/Plonky3",
        "f09676cc247dca9ab257314ed89ae9284540a03f",
    ])
}

fn dependencies(records: &mut Records<'_>) -> Result<(), FixtureError> {
    let lock = include_str!("../../../../../Cargo.lock");
    for (name, version) in [
        ("ligerito", "0.8.0"),
        ("ligerito-binary-fields", "0.7.2"),
        ("ligerito-merkle", "0.7.1"),
        ("ligerito-reed-solomon", "0.7.0"),
    ] {
        let row = records.next::<4>("dependency")?;
        hex::<32>(row[3])?;
        let package = format!(
            "name = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"",
            row[3]
        );
        if row[1] != name || row[2] != version || !lock.contains(&package) {
            return Err(FixtureError::Record {
                line: records.number,
            });
        }
    }
    Ok(())
}

impl Case {
    fn parse(row: &[&str; 24]) -> Result<Self, FixtureError> {
        let n = decimal(row[2])?;
        let dimension = DIMENSIONS
            .iter()
            .position(|&value| n == value)
            .ok_or(FixtureError::Record { line: 0 })?;
        let mode = MODES
            .iter()
            .position(|&value| row[3] == value)
            .ok_or(FixtureError::Record { line: 0 })?;
        let parent = format!("pcs/opening-v1/n{n}/{}", row[3]);
        validate_shape(row, n)?;
        let expected = Expected::new(row[16])?;
        let suffix = row[15];
        let id = if suffix == "-" {
            parent.clone()
        } else {
            format!("{parent}/{suffix}")
        };
        if row[1] != id
            || row[1].len() > 256
            || row[17] != expected.checkpoint(n)
        {
            return Err(FixtureError::Context { case: id });
        }
        let slot = proof_slot(dimension, mode, suffix)?;
        let expected_parent = if suffix == "-" { "-" } else { parent.as_str() };
        if row[14] != expected_parent
            || (suffix == "-") != (expected == Expected::Accept)
            || row[18] != format!("proofs/{slot:03}.bin")
        {
            return Err(FixtureError::Context { case: id });
        }
        let length = decimal(row[19])?;
        if !(16..=FILE_CAP).contains(&length) {
            return Err(FixtureError::Size {
                actual: length as u64,
                maximum: FILE_CAP,
            });
        }
        let point = point(row[22], n)?;
        Ok(Self {
            id,
            n,
            mode,
            expected,
            slot,
            length,
            hash: hex(row[20])?,
            root: hex(row[21])?,
            point,
            value: hex(row[23])?,
        })
    }
}

fn validate_shape(row: &[&str; 24], n: usize) -> Result<(), FixtureError> {
    let branch = match n {
        0..=8 => "direct",
        9..=16 => "small_recursive",
        _ => "large_recursive",
    };
    let p = 1_usize << n;
    for (text, expected) in
        row[5..14].iter().zip([p, 1, 0, 0, p, 1, 128, 256, p])
    {
        if decimal(text)? != expected {
            return Err(FixtureError::Context {
                case: row[1].to_owned(),
            });
        }
    }
    if row[4] != branch {
        return Err(FixtureError::Context {
            case: row[1].to_owned(),
        });
    }
    Ok(())
}

fn point(text: &str, n: usize) -> Result<Vec<[u8; 16]>, FixtureError> {
    if n == 0 {
        return if text == "-" {
            Ok(Vec::new())
        } else {
            Err(FixtureError::Hex)
        };
    }
    if text.len() != n * 32 || !text.is_ascii() {
        return Err(FixtureError::Hex);
    }
    let mut point = Vec::new();
    point.try_reserve_exact(n)?;
    for chunk in text.as_bytes().as_chunks::<32>().0 {
        point.push(hex(std::str::from_utf8(chunk)?)?);
    }
    Ok(point)
}

fn proof_slot(
    dimension: usize,
    mode: usize,
    suffix: &str,
) -> Result<usize, FixtureError> {
    let parent = dimension * 3 + mode;
    match suffix {
        "-" | "value-plus-one" => Ok(parent),
        "root-from-mixed" if mode == 0 => Ok(parent),
        "point-first-plus-one" if mode == 0 && dimension > 0 => Ok(parent),
        "table-first-plus-one" if mode == 0 && dimension < 3 => {
            Ok(18 + dimension)
        }
        "level0-row0-field0-plus-one" if mode == 0 && dimension >= 3 => {
            Ok(21 + (dimension - 3) * 3)
        }
        "level0-sibling0-bit0" if mode == 0 && dimension >= 3 => {
            Ok(22 + (dimension - 3) * 3)
        }
        "terminal-first-plus-one" if mode == 0 && dimension >= 3 => {
            Ok(23 + (dimension - 3) * 3)
        }
        _ => Err(FixtureError::Record { line: 0 }),
    }
}

fn inventory(cases: &[Case]) -> Result<(), FixtureError> {
    let mut expected = Vec::new();
    expected.try_reserve_exact(59)?;
    for n in DIMENSIONS {
        for (mode, name) in MODES.iter().enumerate() {
            let base = format!("pcs/opening-v1/n{n}/{name}");
            expected.push(base.clone());
            expected.push(format!("{base}/value-plus-one"));
            if mode == 0 {
                expected.push(format!("{base}/root-from-mixed"));
                if n > 0 {
                    expected.push(format!("{base}/point-first-plus-one"));
                }
                if n <= 8 {
                    expected.push(format!("{base}/table-first-plus-one"));
                } else {
                    for suffix in [
                        "level0-row0-field0-plus-one",
                        "level0-sibling0-bit0",
                        "terminal-first-plus-one",
                    ] {
                        expected.push(format!("{base}/{suffix}"));
                    }
                }
            }
        }
    }
    expected.sort();
    if !cases.iter().map(|case| &case.id).eq(expected.iter()) {
        return Err(FixtureError::Record { line: 0 });
    }
    for case in cases {
        if case.slot < 18 {
            let parent = cases
                .iter()
                .find(|parent| {
                    parent.expected == Expected::Accept
                        && parent.slot == case.slot
                })
                .ok_or(FixtureError::Record { line: 0 })?;
            if case.length != parent.length || case.hash != parent.hash {
                return Err(FixtureError::Context {
                    case: case.id.clone(),
                });
            }
        }
    }
    Ok(())
}

impl Cutset {
    fn parse(row: [&str; 7], parent: &Case) -> Result<Self, FixtureError> {
        let count = decimal(row[3])?;
        let length = count.checked_mul(8).ok_or(FixtureError::Overflow)?;
        if row[1] != parent.id
            || row[2] != format!("cuts/{:03}.u64le", parent.slot)
            || decimal(row[4])? != length
            || count == 0
            || length > FILE_CAP
        {
            return Err(FixtureError::Context {
                case: parent.id.clone(),
            });
        }
        Ok(Self {
            parent: parent.id.clone(),
            slot: parent.slot,
            count,
            hash: hex(row[5])?,
            coverage: hex(row[6])?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_require_exact_canonical_columns_and_line_endings()
    -> Result<(), FixtureError> {
        let mut valid = Records::new("format\tpcs-opening-manifest-v1\n")?;
        valid.fixed(["format", "pcs-opening-manifest-v1"])?;
        for invalid in [
            "format\tvalue",
            "\u{feff}format\tvalue\n",
            "format\tvalue\r\n",
        ] {
            assert!(matches!(
                Records::new(invalid),
                Err(FixtureError::Record { line: 0 })
            ));
        }
        for invalid in [
            "\n",
            "format\t\n",
            "format\tvalue\textra\n",
            "unknown\tvalue\n",
        ] {
            assert!(matches!(
                Records::new(invalid)?.next::<2>("format"),
                Err(FixtureError::Record { line: 1 })
            ));
        }
        assert!(matches!(
            Manifest::parse("format\tpcs-opening-manifest-v1\n"),
            Err(FixtureError::Record { line: 2 })
        ));
        Ok(())
    }

    #[test]
    fn scalar_context_rejects_wrong_shape_checkpoint_parent_and_asset()
    -> Result<(), FixtureError> {
        let digest = "00".repeat(32);
        let value = "00".repeat(16);
        let row = [
            "case",
            "pcs/opening-v1/n0/full_field",
            "0",
            "full_field",
            "direct",
            "1",
            "1",
            "0",
            "0",
            "1",
            "1",
            "128",
            "256",
            "1",
            "-",
            "-",
            "accept",
            "pcs.direct",
            "proofs/000.bin",
            "32",
            &digest,
            &digest,
            "-",
            &value,
        ];
        let parsed = Case::parse(&row)?;
        assert_eq!(parsed.slot, 0);
        assert_eq!(parsed.expected, Expected::Accept);
        for (column, wrong) in [
            (4, "small_recursive"),
            (5, "2"),
            (14, "parent"),
            (17, "pcs.terminal"),
            (18, "../000.bin"),
        ] {
            let mut altered = row;
            altered[column] = wrong;
            assert!(matches!(
                Case::parse(&altered),
                Err(FixtureError::Context { .. })
            ));
        }
        let mut altered = row;
        altered[22] = "00";
        assert!(matches!(Case::parse(&altered), Err(FixtureError::Hex)));
        Ok(())
    }

    #[test]
    fn expected_errors_preserve_exact_owner_coordinates()
    -> Result<(), FixtureError> {
        assert!(
            Expected::new("Sumcheck:0:0")?
                .matches(Err(OpeningError::Sumcheck { level: 0, round: 0 }))
        );
        assert!(
            !Expected::new("Authentication:1")?
                .matches(Err(OpeningError::Authentication { level: 0 }))
        );
        assert!(Expected::new("Count:Siblings:7:8")?.matches(Err(
            OpeningError::Count {
                part: OpeningPart::Siblings,
                expected: 7,
                actual: 8
            }
        )));
        for invalid in [
            "Sumcheck:0:1",
            "Authentication:01",
            "Count:Siblings:1",
            "unknown",
        ] {
            assert!(matches!(
                Expected::new(invalid),
                Err(FixtureError::Record { .. })
            ));
        }
        Ok(())
    }
}
