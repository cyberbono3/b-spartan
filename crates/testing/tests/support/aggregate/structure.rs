use std::io::ErrorKind;

use super::{Case, Fixture, TestResult, Variant};

pub(super) fn maximum_proof_bytes(
    variables: u32,
    variant: Variant,
) -> TestResult<usize> {
    let elements = 1_usize
        .checked_shl(variables)
        .ok_or(std::io::Error::from(ErrorKind::InvalidInput))?;
    let mut identity = format!("pr49-aggregate-portable-v1/n{variables}").len();
    if variant == Variant::Identity {
        identity += b"/identity-alt".len();
    }
    let n = usize::try_from(variables)?;
    let mut length = 68
        + identity
        + elements
        + 32
        + 16 * (22 + 3 * n)
        + 4
        + 16 * (129 + 2 * n)
        + 16;
    let mut remaining = variables;
    let folds = folds(variables)?;
    for (index, &fold) in folds.iter().enumerate() {
        remaining -= fold;
        length += 48 * usize::try_from(fold)?
            + 160 * (1_usize << fold) * 16
            + 8
            + 32 * 160 * usize::try_from(remaining + 2)?;
        if index + 1 < folds.len() {
            length += 32;
        }
    }
    Ok(length + (1_usize << remaining) * 16)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> TestResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(std::io::Error::from(ErrorKind::InvalidData))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(std::io::Error::from(ErrorKind::UnexpectedEof))?;
        self.offset = end;
        Ok(bytes)
    }

    fn word(&mut self) -> TestResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }

    fn count(&mut self) -> TestResult<usize> {
        Ok(usize::try_from(u64::from_le_bytes(
            self.take(8)?.try_into()?,
        ))?)
    }
}

pub fn terminal_offset(
    fixture: &Fixture,
    case: &Case,
    bytes: &[u8],
) -> TestResult<usize> {
    let mut cursor = Cursor { bytes, offset: 0 };
    context(&mut cursor, fixture, case)?;
    let n = usize::try_from(case.variables)?;
    cursor.take(16 * (6 + 3 * n + 16))?;
    assert_eq!(cursor.word()?, 1);
    cursor.take(16 * (128 + 2 * n + 1))?;
    assert_eq!(cursor.word()?, 1);
    assert_eq!(cursor.word()?, 1);
    assert_eq!(cursor.word()?, branch(case.variables));
    assert_eq!(cursor.word()?, 0);
    let terminal = pcs(&mut cursor, case.variables)?;
    assert_eq!(cursor.offset, bytes.len());
    Ok(terminal)
}

fn context(
    cursor: &mut Cursor<'_>,
    fixture: &Fixture,
    case: &Case,
) -> TestResult {
    assert_eq!(cursor.word()?, 1);
    assert_eq!(cursor.word()?, 0);
    assert_eq!(cursor.take(32)?, case.circuit.digest().as_bytes());
    assert_eq!(cursor.word()?, 1);
    assert_eq!(cursor.count()?, case.public.len());
    assert_eq!(cursor.count()?, case.identity.len());
    assert_eq!(cursor.take(case.identity.len())?, case.identity);
    assert_eq!(cursor.count()?, case.public.len());
    assert_eq!(cursor.take(case.public.len())?, case.public);
    assert_eq!(cursor.take(32)?, fixture.root);
    Ok(())
}

fn branch(variables: u32) -> u32 {
    match variables {
        0..=8 => 0,
        9..=16 => 1,
        _ => 2,
    }
}

fn pcs(cursor: &mut Cursor<'_>, variables: u32) -> TestResult<usize> {
    let mut remaining = variables;
    let folds = folds(variables)?;
    for (index, &fold) in folds.iter().enumerate() {
        let width = 1_usize << fold;
        remaining -= fold;
        cursor.take(48 * usize::try_from(fold)?)?;
        if index + 1 < folds.len() {
            cursor.take(32)?;
        }
        cursor.take(160 * width * 16)?;
        let siblings = cursor.count()?;
        assert!(siblings <= 160 * usize::try_from(remaining + 2)?);
        cursor.take(32 * siblings)?;
    }
    let terminal = cursor.offset;
    cursor.take((1_usize << remaining) * 16)?;
    Ok(terminal)
}

fn folds(variables: u32) -> TestResult<&'static [u32]> {
    Ok(match variables {
        0 | 1 | 8 => &[],
        9 => &[1, 1],
        16 | 17 => &[8, 1],
        _ => return Err(std::io::Error::from(ErrorKind::InvalidInput).into()),
    })
}
