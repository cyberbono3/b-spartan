use b_spartan_pcs::{CandidateGeometry, GeometryLimits};

use super::{
    Dimensions, RingCosts, RingResourceError, equality_allocation, memory, mul,
    power, quadratic_rendering, sub, sum, wide, work,
};

fn geometry(n: usize) -> Result<CandidateGeometry, Box<dyn std::error::Error>> {
    let elements = usize::try_from(power(n)?)?;
    Ok(CandidateGeometry::new(
        elements,
        &GeometryLimits {
            max_packed_elements: elements,
            max_row_width: 256,
            max_encoded_rows: usize::MAX,
            max_tree_depth: 32,
            max_allocation_bytes: usize::MAX,
            max_work_units: usize::MAX,
        },
    )?)
}

#[test]
fn scalar_has_tensor_and_seven_draws_without_product_rounds()
-> Result<(), Box<dyn std::error::Error>> {
    let costs = RingCosts::new(0, 0)?;
    assert_eq!(costs.ring_observed, 2304);
    assert_eq!(costs.ring_bytes, 2512);
    assert_eq!(costs.packing_bytes, 16);
    assert_eq!(costs.point_bytes, 112);
    assert_eq!(costs.outgoing_bytes, 0);
    assert_eq!(costs.proof_bytes, 2048);
    assert_eq!(costs.prefix_span(), 2068);
    assert_eq!(costs.envelope_max(&geometry(0)?)?, 2100);
    assert_eq!(
        costs.prove_live - costs.verify_live,
        198_752 + std::mem::size_of::<Vec<b_spartan_core::BinaryField128>>()
    );
    assert_eq!(
        costs.prove_alloc - costs.verify_alloc,
        204_896 + std::mem::size_of::<Vec<b_spartan_core::BinaryField128>>()
    );
    assert_eq!(costs.work_prove - costs.work_verify, 115_216);
    Ok(())
}

#[test]
fn prefixes_preserve_geometry_and_outgoing_point()
-> Result<(), Box<dyn std::error::Error>> {
    let full = RingCosts::new(9, 9)?;
    let partial = RingCosts::new(9, 4)?;
    let boolean = RingCosts::new(9, 0)?;
    let geometry = geometry(9)?;
    assert_eq!(boolean.packing_bytes, 8192);
    assert_eq!(boolean.outgoing_bytes, 288);
    assert_eq!(boolean.prefix_span(), 2068);
    assert_eq!(
        full.envelope_max(&geometry)? - boolean.envelope_max(&geometry)?,
        288
    );
    assert_eq!(
        partial.envelope_max(&geometry)? - boolean.envelope_max(&geometry)?,
        128
    );
    assert!(boolean.envelope_max(&geometry)? > 2100);
    assert!(full.prove_live > partial.prove_live);
    assert!(partial.prove_live > boolean.prove_live);
    Ok(())
}

#[test]
fn branch_boundaries_use_full_selected_query_geometry()
-> Result<(), Box<dyn std::error::Error>> {
    for n in [1, 8, 9, 16, 17] {
        let costs = RingCosts::new(n, n)?;
        let geometry = geometry(n)?;
        assert!(costs.envelope_max(&geometry)? > costs.prefix_span());
        assert_eq!(costs.outgoing_bytes, 16 * (2 * n).max(4));
    }
    let direct = RingCosts::new(8, 8)?;
    assert_eq!(direct.envelope_max(&geometry(8)?)?, 6436);
    Ok(())
}

#[test]
fn compact_thresholds_preserve_selected_depth_and_scratch_counts()
-> Result<(), RingResourceError> {
    for (r, depth, tail) in [
        (21, 0, 21),
        (22, 2, 20),
        (23, 3, 20),
        (24, 4, 20),
        (28, 4, 24),
    ] {
        let dimensions = Dimensions::new(r, r)?;
        assert_eq!(dimensions.depth, depth);
        assert_eq!(dimensions.tail, tail);
        assert_eq!(
            dimensions.free_table,
            mul(dimensions.banks, dimensions.tail_table)?
        );
    }
    assert_eq!(equality_allocation(10)?, 1024);
    assert_eq!(equality_allocation(11)?, 3075);
    assert_eq!(equality_allocation(14)?, 17_425);
    assert_eq!(quadratic_rendering(0)?, 0);
    assert_eq!(quadratic_rendering(28)?, 7189);
    Ok(())
}

#[cfg(target_pointer_width = "64")]
#[test]
fn maximum_candidate_bounds_do_not_allocate_witness_storage()
-> Result<(), Box<dyn std::error::Error>> {
    let costs = RingCosts::new(28, 28)?;
    assert_eq!(costs.packing_bytes, 4_294_967_296);
    assert_eq!(costs.ring_observed, 3776);
    assert_eq!(costs.ring_bytes, 4432);
    assert_eq!(costs.point_bytes, 560);
    assert_eq!(costs.outgoing_bytes, 896);
    assert_eq!(costs.proof_bytes, 3072);
    assert_eq!(costs.prefix_span(), 2964);
    assert_eq!(costs.envelope_max(&geometry(28)?)?, 1_595_324);
    assert!(costs.prove_alloc > 4_294_967_296);
    assert!(costs.prove_live < 1_073_741_824);
    assert!(costs.verify_live < 1_048_576);
    assert!(costs.verify_alloc < 1_048_576);
    Ok(())
}

#[test]
fn rejects_invalid_dimensions_and_mismatched_geometry()
-> Result<(), Box<dyn std::error::Error>> {
    for (n, r) in [(29, 0), (1, 2), (usize::MAX, usize::MAX)] {
        assert!(
            matches!(RingCosts::new(n, r), Err(RingResourceError::Dimensions { n: actual_n, r: actual_r }) if actual_n == n && actual_r == r)
        );
    }
    assert!(matches!(
        RingCosts::new(1, 1)?.envelope_max(&geometry(0)?),
        Err(RingResourceError::Geometry {
            expected: 2,
            actual: 1
        })
    ));
    Ok(())
}

#[test]
fn arithmetic_and_target_limits_reject_before_conversion()
-> Result<(), RingResourceError> {
    assert!(matches!(
        sum(&[u128::MAX, 1]),
        Err(RingResourceError::Overflow)
    ));
    assert!(matches!(
        mul(u128::MAX, 2),
        Err(RingResourceError::Overflow)
    ));
    assert!(matches!(sub(0, 1), Err(RingResourceError::Overflow)));
    assert!(matches!(power(128), Err(RingResourceError::Overflow)));
    let capacity =
        u128::try_from(isize::MAX).map_err(|_| RingResourceError::Overflow)?;
    assert!(
        matches!(memory(sum(&[capacity, 1])?), Err(RingResourceError::Capacity { actual, maximum }) if actual == capacity + 1 && maximum == capacity)
    );
    let counter = wide(usize::MAX)?;
    assert!(
        matches!(work(sum(&[counter, 1])?), Err(RingResourceError::Work { actual, maximum }) if actual == counter + 1 && maximum == counter)
    );
    Ok(())
}
