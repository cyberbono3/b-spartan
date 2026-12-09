use super::{
    BooleanOperation, Builder, Operation, Recipe, Sigma, WireId, WordWires,
    push,
};
use crate::sha256::error::Sha256Error;

impl Builder<'_> {
    pub(super) fn add(
        &mut self,
        left: &WordWires,
        right: &WordWires,
    ) -> Result<WordWires, Sha256Error> {
        let destination = self.allocate()?;
        let output = WordWires::private(destination)?;
        self.output_add(left, right, &output)?;
        push(
            &mut self.recipes,
            Recipe {
                operation: Operation::Add,
                operands: [*left, *right, WordWires::ZERO],
                destination,
            },
        )?;
        Ok(output)
    }

    pub(super) fn output_add(
        &mut self,
        left: &WordWires,
        right: &WordWires,
        output: &WordWires,
    ) -> Result<(), Sha256Error> {
        self.row([&[left.0[0], right.0[0], output.0[0]], &[WireId::ONE], &[]])?;
        self.row([
            &[left.0[0]],
            &[right.0[0]],
            &[left.0[1], right.0[1], output.0[1]],
        ])?;
        for bit in 2..32 {
            let previous = bit - 1;
            self.row([
                &[left.0[previous], output.0[previous]],
                &[right.0[previous], output.0[previous]],
                &[
                    left.0[bit],
                    right.0[bit],
                    output.0[bit],
                    left.0[previous],
                    right.0[previous],
                    output.0[previous],
                ],
            ])?;
        }
        Ok(())
    }

    pub(super) fn sigma(
        &mut self,
        input: WordWires,
        kind: Sigma,
    ) -> Result<WordWires, Sha256Error> {
        self.boolean(BooleanOperation::Xor, &kind.operands(input))
    }

    pub(super) fn boolean(
        &mut self,
        operation: BooleanOperation,
        operands: &[WordWires; 3],
    ) -> Result<WordWires, Sha256Error> {
        let destination = self.allocate()?;
        let output = WordWires::private(destination)?;
        for bit in 0..32 {
            let [first, second, third] =
                [operands[0].0[bit], operands[1].0[bit], operands[2].0[bit]];
            let sum = output.0[bit];
            match operation {
                BooleanOperation::Xor => {
                    self.row([
                        &[first, second, third, sum],
                        &[WireId::ONE],
                        &[],
                    ])?;
                }
                BooleanOperation::Choose => {
                    self.row([&[first], &[second, third], &[third, sum]])?;
                }
                BooleanOperation::Majority => {
                    self.row([
                        &[first, second],
                        &[first, third],
                        &[first, sum],
                    ])?;
                }
            }
        }
        push(
            &mut self.recipes,
            Recipe {
                operation: operation.into(),
                operands: *operands,
                destination,
            },
        )?;
        Ok(output)
    }
}

#[cfg(test)]
#[path = "../../../../tests/sha256/unit/gadgets.rs"]
mod tests;
