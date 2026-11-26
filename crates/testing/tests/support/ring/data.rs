use super::config::Case;
pub(crate) const SEED: u128 = 0xb1_2026_1117;

pub(crate) fn point_polynomial(case: Case, i: usize) -> u128 {
    let full = (1 << 127)
        | (0x7269_6e67_2d70_6f69_6e74_2d76_3100_0000
            ^ SEED
            ^ (u128::from(case.mode) << 112)
            ^ (u128::from(case.n) << 96)
            ^ i as u128);
    if i >= case.n as usize {
        return match case.mode {
            0 => full,
            1 => ((case.n as usize + i) % 2) as u128,
            _ => (2 + i % 3) as u128,
        };
    }
    match case.mode {
        0 => full,
        1 if i == case.prefix() => full,
        _ => (i % 2) as u128,
    }
}
