use std::error::Error;

use b_spartan_core::{BinaryField128, TowerBytes};
use p3_binary_field::{Ghash128, TowerLevel};
use p3_challenger::fs::TranscriptField;
use p3_field::{Field, PrimeCharacteristicRing};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BASIS_FIXTURE: &str = include_str!("fixtures/tower-ghash-v1.tsv");
const GENERATOR_IMAGES: [u128; 7] = [
    0x295a_c0b1_f473_1af9_676a_ac9f_a4b2_0b08,
    0x7959_d70c_e1ee_6942_53b8_5b64_02b1_e849,
    0x6cfe_46e8_277b_2e9d_f167_7bc1_710c_5c54,
    0xd748_3fda_e776_3b6f_f501_c92b_7a41_cc34,
    0x681c_6a8c_3679_2c02_92d6_dad7_72f9_2df5,
    0x496c_b27f_a3eb_e728_9596_0776_ef42_f90b,
    0x9cfc_a256_33f9_993f_4e1f_5110_70b2_3e78,
];

struct BasisVector {
    index: usize,
    tower: [u8; 16],
    typed: [u8; 16],
    ghash: [u8; 16],
}

fn parse_basis_vector(line: &str) -> TestResult<BasisVector> {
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
    Ok(BasisVector {
        index: fields[0].parse()?,
        tower: u128::from_str_radix(fields[1], 16)?.to_be_bytes(),
        typed: u128::from_str_radix(fields[2], 16)?.to_be_bytes(),
        ghash: u128::from_str_radix(fields[3], 16)?.to_be_bytes(),
    })
}

fn basis_vectors() -> TestResult<Vec<BasisVector>> {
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
        let vector = parse_basis_vector(line)?;
        assert_eq!(vector.index, index);
        vectors.push(vector);
    }
    Ok(vectors)
}

fn polynomial_product(a: u128, b: u128) -> u128 {
    let mut product = [0_u128; 2];
    for bit in 0..128 {
        if b & (1 << bit) != 0 {
            product[0] ^= a << bit;
            if bit != 0 {
                product[1] ^= a >> (128 - bit);
            }
        }
    }
    for bit in (0..128).rev() {
        if product[1] & (1 << bit) != 0 {
            product[1] ^= 1 << bit;
            product[0] ^= 0x87 << bit;
            if bit > 120 {
                product[1] ^= 0x87 >> (128 - bit);
            }
        }
    }
    product[0]
}

fn basis_image(index: usize) -> u128 {
    let mut image = 1;
    for (bit, generator) in GENERATOR_IMAGES.iter().enumerate() {
        if index & (1 << bit) != 0 {
            image = polynomial_product(image, *generator);
        }
    }
    image
}

fn polynomial_image(tower: u128) -> u128 {
    let mut image = 0;
    for bit in 0..128 {
        if tower & (1 << bit) != 0 {
            image ^= basis_image(bit);
        }
    }
    image
}

#[test]
fn canonical_basis_bytes_match_frozen_vectors() -> TestResult {
    for vector in basis_vectors()? {
        let field = BinaryField128::from(TowerBytes::from(vector.tower));
        assert_eq!(field.to_repr(), 1 << vector.index);
        assert_eq!(<[u8; 16]>::from(TowerBytes::from(field)), vector.tower);
        let ghash = Ghash128::from(field);
        assert_eq!(ghash.to_repr().to_le_bytes(), vector.ghash);
        assert_eq!(ghash.to_repr(), basis_image(vector.index));
        assert_eq!(BinaryField128::from(ghash), field);
        let mut typed = Vec::new();
        typed.try_reserve_exact(16)?;
        BinaryField128::encode(&field, &mut typed);
        assert_eq!(typed, vector.typed);
        assert_eq!(BinaryField128::decode(&vector.typed)?, field);
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn generator_orientation_satisfies_tower_relations() -> TestResult {
    let mut previous = 1;
    for generator in GENERATOR_IMAGES {
        assert_eq!(
            polynomial_product(generator, generator)
                ^ polynomial_product(previous, generator)
                ^ 1,
            0
        );
        previous = generator;
    }
    Ok(())
}

#[test]
fn every_basis_pair_preserves_addition_and_multiplication() -> TestResult {
    let vectors = basis_vectors()?;
    for a in &vectors {
        let tower_a = BinaryField128::from(TowerBytes::from(a.tower));
        let poly_a = u128::from_le_bytes(a.ghash);
        for b in &vectors {
            let tower_b = BinaryField128::from(TowerBytes::from(b.tower));
            let poly_b = u128::from_le_bytes(b.ghash);
            assert_eq!(
                Ghash128::from(tower_a + tower_b).to_repr(),
                poly_a ^ poly_b
            );
            assert_eq!(
                (Ghash128::from(tower_a) + Ghash128::from(tower_b)).to_repr(),
                poly_a ^ poly_b
            );
            assert_eq!(
                Ghash128::from(tower_a * tower_b).to_repr(),
                polynomial_product(poly_a, poly_b)
            );
            assert_eq!(
                (Ghash128::from(tower_a) * Ghash128::from(tower_b)).to_repr(),
                polynomial_product(poly_a, poly_b)
            );
        }
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn edge_patterns_preserve_bytes_and_arithmetic() -> TestResult {
    let patterns = [
        0,
        1,
        0x80,
        0x100,
        1 << 63,
        1 << 64,
        1 << 127,
        u128::MAX,
        0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        0x8001_0203_0405_0607_0809_0a0b_0c0d_0e0f,
    ];
    for a in patterns {
        let tower_a = BinaryField128::from(TowerBytes::from(a.to_le_bytes()));
        assert_eq!(
            <[u8; 16]>::from(TowerBytes::from(tower_a)),
            a.to_le_bytes()
        );
        assert_eq!(Ghash128::from(tower_a).to_repr(), polynomial_image(a));
        assert_eq!(BinaryField128::from(Ghash128::from(tower_a)), tower_a);
        for b in patterns {
            let tower_b = BinaryField128::from_repr(b);
            assert_eq!(
                Ghash128::from(tower_a + tower_b).to_repr(),
                polynomial_image(a) ^ polynomial_image(b)
            );
            assert_eq!(
                Ghash128::from(tower_a * tower_b).to_repr(),
                polynomial_product(polynomial_image(a), polynomial_image(b))
            );
        }
    }
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn polynomial_oracle_matches_fixed_products() -> TestResult {
    assert_eq!(polynomial_product(1 << 127, 2), 0x87);
    assert_eq!(polynomial_product(u128::MAX, 2), u128::MAX ^ 0x86);
    assert_eq!(
        polynomial_product(
            0x1234_5678_9abc_def0_fedc_ba98_7654_3210,
            0xfedc_ba98_7654_3210_0123_4567_89ab_cdef
        ),
        0x3a2c_0e48_9187_a7d2_7da6_f2f7_38e3_b409
    );
    Ok(())
}

#[test]
fn interpolation_nodes_are_selected_in_the_tower() -> TestResult {
    let nodes: [BinaryField128; 4] =
        std::array::from_fn(BinaryField128::interpolation_node);
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(node.to_repr(), u128::try_from(index)?);
        assert_eq!(
            Ghash128::from(*node).to_repr(),
            polynomial_image(u128::try_from(index)?)
        );
        for other in &nodes[index + 1..] {
            assert_ne!(node, other);
        }
    }
    assert_eq!(nodes[0], BinaryField128::ZERO);
    assert_eq!(nodes[1], BinaryField128::ONE);
    assert_ne!(nodes[2], BinaryField128::ONE + BinaryField128::ONE);
    assert_ne!(Ghash128::from(nodes[2]), Ghash128::interpolation_node(2));
    Ok(())
}

#[test]
#[expect(clippy::unnecessary_wraps, reason = "Repository tests return Result.")]
fn incorrect_representation_controls_remain_distinguishable() -> TestResult {
    let bits = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210_u128;
    let field = BinaryField128::from_repr(bits);
    assert_ne!(
        BinaryField128::from(TowerBytes::from(bits.to_be_bytes())),
        field
    );
    assert_ne!(Ghash128::from_repr(bits), Ghash128::from(field));
    Ok(())
}
