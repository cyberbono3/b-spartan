use b_spartan_core::{
    BinaryField128, CodecBudget, CodecError, CodecLimits, CodecReader,
    CodecResource, CodecWriter,
};
use p3_binary_field::TowerLevel;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestRunner};

use super::TestResult;

fn runner(seed: u64) -> TestRunner {
    TestRunner::new(Config {
        cases: 256,
        max_local_rejects: 0,
        max_global_rejects: 0,
        max_shrink_iters: 2048,
        max_shrink_time: 0,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..Config::default()
    })
}

#[test]
fn arbitrary_primitives_match_independent_wire_bytes() -> TestResult {
    let strategy =
        (any::<u32>(), any::<u64>(), any::<u128>(), any::<[u8; 32]>());
    runner(0xb5a4_0001).run(&strategy, |(small, large, field, digest)| {
        let mut expected = [0; 60];
        expected[..4].copy_from_slice(&small.to_le_bytes());
        expected[4..12].copy_from_slice(&large.to_le_bytes());
        expected[12..28].copy_from_slice(&field.to_le_bytes());
        expected[28..].copy_from_slice(&digest);

        let mut output = [0xa5; 60];
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 60,
            allocation: 0,
            work: 60,
        });
        let mut writer = CodecWriter::new(&mut output, &mut budget);
        writer.write_u32(small)?;
        writer.write_u64(large)?;
        writer.write_field(BinaryField128::from_repr(field))?;
        writer.write_digest(&digest)?;
        writer.finish()?;
        prop_assert_eq!(output, expected);

        let mut budget = CodecBudget::new(CodecLimits {
            bytes: 60,
            allocation: 0,
            work: 60,
        });
        let mut reader = CodecReader::new(&expected, &mut budget);
        prop_assert_eq!(reader.read_u32()?, small);
        prop_assert_eq!(reader.read_u64()?, large);
        prop_assert_eq!(reader.read_field()?.to_repr(), field);
        prop_assert_eq!(reader.read_digest()?, digest);
        reader.finish()?;
        Ok(())
    })?;
    Ok(())
}

#[test]
fn generated_charge_sequences_match_cumulative_spend() -> TestResult {
    let strategy = (
        proptest::array::uniform3(0_usize..=256),
        proptest::collection::vec((0_usize..3, 0_usize..=128), 0..=32),
    );
    runner(0xb5a4_0002).run(&strategy, |(limits, charges)| {
        let resources = [
            CodecResource::Bytes,
            CodecResource::Allocation,
            CodecResource::Work,
        ];
        let mut budget = CodecBudget::new(CodecLimits {
            bytes: limits[0],
            allocation: limits[1],
            work: limits[2],
        });
        let mut spent = [0_usize; 3];
        let mut failed = false;
        for (index, amount) in charges {
            let resource = resources[index];
            let result = budget.charge(resource, amount);
            if failed {
                prop_assert!(matches!(result, Err(CodecError::Failed)));
            } else if spent[index] + amount > limits[index] {
                prop_assert!(
                    matches!(
                        result,
                        Err(CodecError::ResourceLimit {
                            resource: actual,
                            requested,
                            remaining,
                        }) if actual == resource
                            && requested == amount
                            && remaining == limits[index] - spent[index]
                    ),
                    "resource rejection differs from cumulative spend"
                );
                failed = true;
            } else {
                result?;
                spent[index] += amount;
            }
        }
        if !failed {
            prop_assert!(
                matches!(
                    budget.charge(CodecResource::Work, 257),
                    Err(CodecError::ResourceLimit {
                        resource: CodecResource::Work,
                        requested: 257,
                        remaining,
                    }) if remaining == limits[2] - spent[2]
                ),
                "forced work exhaustion has incorrect remaining allowance"
            );
        }
        for resource in resources {
            prop_assert!(matches!(
                budget.charge(resource, 0),
                Err(CodecError::Failed)
            ));
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn generated_collection_limits_match_preflight_contract() -> TestResult {
    let strategy = (
        0_u64..=32,
        0_u64..=16,
        0_usize..=256,
        0_usize..=256,
        0_usize..=40,
        any::<bool>(),
    );
    runner(0xb5a4_0003).run(
        &strategy,
        |(count, maximum, input_length, allocation, work, probe_work)| {
            let input = [0; 256];
            let mut budget = CodecBudget::new(CodecLimits {
                bytes: 0,
                allocation,
                work,
            });
            let mut reader =
                CodecReader::new(&input[..input_length], &mut budget);
            let result = reader.allocate::<BinaryField128>(count, maximum, 16);
            let count_size = usize::try_from(count)?;
            let bytes = count_size * 16;
            let elements = count_size.max(1);
            if count > maximum {
                prop_assert!(
                    matches!(
                        result,
                        Err(CodecError::CountLimit {
                            count: actual,
                            maximum: cap,
                        }) if actual == count && cap == maximum
                    ),
                    "count cap must reject before input or resource checks"
                );
            } else if bytes > input_length {
                prop_assert!(
                    matches!(
                        result,
                        Err(CodecError::Truncated { needed, remaining })
                            if needed == bytes && remaining == input_length
                    ),
                    "short input must reject before reservation"
                );
            } else if elements > work {
                prop_assert!(
                    matches!(
                        result,
                        Err(CodecError::ResourceLimit {
                            resource: CodecResource::Work,
                            requested,
                            remaining,
                        }) if requested == elements && remaining == work
                    ),
                    "collection work must reject before allocation"
                );
            } else if bytes > allocation {
                prop_assert!(
                    matches!(
                        result,
                        Err(CodecError::ResourceLimit {
                            resource: CodecResource::Allocation,
                            requested,
                            remaining,
                        }) if requested == bytes && remaining == allocation
                    ),
                    "allocation rejection must preserve its exact charge"
                );
            } else {
                let values = result?;
                prop_assert!(values.is_empty());
                prop_assert!(values.capacity() >= count_size);
                budget.charge(CodecResource::Allocation, allocation - bytes)?;
                budget.charge(CodecResource::Work, work - elements)?;
                let resource = if probe_work {
                    CodecResource::Work
                } else {
                    CodecResource::Allocation
                };
                prop_assert!(
                    matches!(
                        budget.charge(resource, 1),
                        Err(CodecError::ResourceLimit {
                            resource: actual,
                            requested: 1,
                            remaining: 0,
                        }) if actual == resource
                    ),
                    "admitted collection must spend the exact allowance"
                );
            }
            prop_assert!(matches!(
                budget.charge(CodecResource::Work, 0),
                Err(CodecError::Failed)
            ));
            Ok(())
        },
    )?;
    Ok(())
}
