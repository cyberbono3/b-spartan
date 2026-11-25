use super::{
    config::{CASES, Case},
    error::FixtureError,
    fixture_format,
};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mutation {
    Accept,
    WrongValue,
    RingVersion,
    PcsVersion,
    Semantic,
}

impl Mutation {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Accept => "-",
            Self::WrongValue => "wrong_value",
            Self::RingVersion => "ring_version",
            Self::PcsVersion => "pcs_version",
            Self::Semantic => "pcs_semantic",
        }
    }
    pub(crate) const fn expected(self, case: Case) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::WrongValue => "Ring:Reduction",
            Self::RingVersion => "RingRevision:2",
            Self::PcsVersion => "PcsRevision:2",
            Self::Semantic if case.n <= 8 => "DirectRoot",
            Self::Semantic => "Sumcheck:0:0",
        }
    }
    pub(crate) const fn layer(self, case: Case) -> &'static str {
        match self {
            Self::WrongValue => "ring.reduction",
            Self::RingVersion => "ring.codec",
            Self::PcsVersion => "pcs.codec",
            Self::Semantic if case.n > 8 => "pcs.round",
            _ if case.n <= 8 => "pcs.direct",
            _ => "pcs.terminal",
        }
    }
}

pub(crate) fn inventory() -> Vec<(Case, Mutation)> {
    let mut result: Vec<_> = CASES
        .into_iter()
        .map(|case| (case, Mutation::Accept))
        .collect();
    for case in CASES.into_iter().filter(|case| case.mode == 0) {
        if case.n <= 9 {
            result.extend(
                [
                    Mutation::WrongValue,
                    Mutation::RingVersion,
                    Mutation::PcsVersion,
                ]
                .map(|mutation| (case, mutation)),
            );
        }
        result.push((case, Mutation::Semantic));
    }
    result
}

#[derive(Clone, Debug)]
pub(crate) struct Record {
    pub(crate) case: Case,
    pub(crate) mutation: Mutation,
    pub(crate) path: String,
    pub(crate) length: usize,
    pub(crate) hash: [u8; 32],
    pub(crate) root: [u8; 32],
    pub(crate) point: Vec<[u8; 16]>,
    pub(crate) value: [u8; 16],
    pub(crate) outgoing: Vec<[u8; 16]>,
    pub(crate) outgoing_value: [u8; 16],
    pub(crate) checkpoints: [[u8; 16]; 4],
}

impl Record {
    pub(crate) fn id(&self) -> String {
        if self.mutation == Mutation::Accept {
            self.case.id()
        } else {
            format!("{}/{}", self.case.id(), self.mutation.name())
        }
    }
    pub(crate) fn line(&self) -> Result<String, FixtureError> {
        let case = self.case;
        let p = case.elements();
        let parent = if self.mutation == Mutation::Accept {
            "-".into()
        } else {
            case.id()
        };
        let mut line = String::new();
        line.try_reserve_exact(4096)?;
        writeln!(
            line,
            "case\t{}\t{}\t{}\t{}\t{p}\t1\t0\t0\t{p}\t1\t128\t256\t{p}\t{parent}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id(),
            case.n,
            case.mode_name(),
            case.branch(),
            self.mutation.name(),
            self.mutation.expected(case),
            self.mutation.layer(case),
            self.path,
            self.length,
            hex(&self.hash),
            hex(&self.root),
            point_text(&self.point),
            hex(&self.value),
            case.prefix(),
            case.rounds(),
            point_text(&self.outgoing),
            hex(&self.outgoing_value),
            point_text(&self.checkpoints)
        )?;
        Ok(line)
    }
    pub(crate) fn parse(
        row: &[&str; 29],
        case: Case,
        mutation: Mutation,
    ) -> Result<Self, FixtureError> {
        let record = Self {
            case,
            mutation,
            path: row[18].into(),
            length: fixture_format::decimal(row[19], 0)?,
            hash: fixture_format::hex(row[20])?,
            root: fixture_format::hex(row[21])?,
            point: parse_point(row[22], case.n as usize + 7)?,
            value: fixture_format::hex(row[23])?,
            outgoing: parse_point(row[26], case.n as usize)?,
            outgoing_value: fixture_format::hex(row[27])?,
            checkpoints: parse_point(row[28], 4)?.try_into().map_err(|_| {
                FixtureError::Integrity(
                    super::error::FixtureCheckpoint::Transcript,
                )
            })?,
        };
        if record.length < case.boundary() {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Proof,
            ));
        }
        if record
            .line()?
            .trim_end()
            .split('\t')
            .ne(row.iter().copied())
        {
            return Err(FixtureError::Integrity(
                super::error::FixtureCheckpoint::Metadata,
            ));
        }
        Ok(record)
    }
}

fn parse_point(
    text: &str,
    count: usize,
) -> Result<Vec<[u8; 16]>, FixtureError> {
    if count == 0 && text == "-" {
        return Ok(Vec::new());
    }
    if text.len() != count.checked_mul(32).ok_or(FixtureError::Overflow)? {
        return Err(FixtureError::Integrity(
            super::error::FixtureCheckpoint::Point,
        ));
    }
    text.as_bytes()
        .as_chunks::<32>()
        .0
        .iter()
        .map(|chunk| Ok(fixture_format::hex(std::str::from_utf8(chunk)?)?))
        .collect()
}

fn point_text(point: &[[u8; 16]]) -> String {
    if point.is_empty() {
        "-".into()
    } else {
        point.iter().map(|field| hex(field)).collect()
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 15])
        .map(|nibble| char::from(b"0123456789abcdef"[usize::from(nibble)]))
        .collect()
}
pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
