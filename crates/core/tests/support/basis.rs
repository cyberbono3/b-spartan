use std::error::Error;

type TestResult<T> = Result<T, Box<dyn Error>>;

const BASIS_FIXTURE: &str = include_str!("../fixtures/tower-ghash-v1.tsv");

pub(super) struct BasisVector {
    pub(super) index: usize,
    pub(super) tower: [u8; 16],
    pub(super) typed: [u8; 16],
    pub(super) ghash: [u8; 16],
}

impl TryFrom<&str> for BasisVector {
    type Error = Box<dyn Error>;

    fn try_from(line: &str) -> TestResult<Self> {
        assert_eq!(line.split('\t').count(), 4);
        let mut fields = [""; 4];
        for (slot, value) in fields.iter_mut().zip(line.split('\t')) {
            *slot = value;
        }
        for value in &fields[1..] {
            assert_eq!(value.len(), 32);
            for byte in value.bytes() {
                assert!(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            }
        }
        Ok(Self {
            index: fields[0].parse()?,
            tower: u128::from_str_radix(fields[1], 16)?.to_be_bytes(),
            typed: u128::from_str_radix(fields[2], 16)?.to_be_bytes(),
            ghash: u128::from_str_radix(fields[3], 16)?.to_be_bytes(),
        })
    }
}

pub(super) fn basis_vectors() -> TestResult<Vec<BasisVector>> {
    assert!(BASIS_FIXTURE.len() <= 16 * 1024);
    let mut lines = BASIS_FIXTURE.lines();
    assert_eq!(
        lines.next(),
        Some("tower-ghash-v1\tindex,tower_le,p3_typed_be,ghash_le")
    );
    assert_eq!(lines.clone().count(), 128);
    let mut vectors = Vec::new();
    vectors.try_reserve_exact(128)?;
    for (index, line) in lines.enumerate() {
        let vector = BasisVector::try_from(line)?;
        assert_eq!(vector.index, index);
        vectors.push(vector);
    }
    Ok(vectors)
}
