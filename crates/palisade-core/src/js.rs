//! JavaScript number formatting the TS output depended on.

/// JavaScript's `Number.prototype.toFixed`. Rust's `{:.N}` agrees except on exact binary ties
/// (`1.25` to one digit), which JS rounds away from zero and Rust rounds to even, and on `-0`,
/// which JS prints unsigned. Use it wherever TS used `toFixed`.
pub fn to_fixed(value: f64, digits: usize) -> String {
    let value = if value == 0.0 { 0.0 } else { value };
    let exp = i32::try_from(digits).unwrap_or(i32::MAX);
    // `value * 10^digits` is exactly `k + 0.5` iff `|value| * 2^(digits + 1)` is an odd integer.
    let scaled = value.abs() * 2f64.powi(exp.saturating_add(1));
    if scaled.fract() == 0.0 && scaled % 2.0 == 1.0 && scaled < 2f64.powi(53) {
        // Exact here: k + 0.5 is representable, so the product does not round.
        let n = (value.abs() * 10f64.powi(exp)).ceil() as u64;
        let unit = 10u64.pow(exp.unsigned_abs());
        let sign = if value < 0.0 { "-" } else { "" };
        return match digits {
            0 => format!("{sign}{n}"),
            _ => format!("{sign}{}.{:0digits$}", n / unit, n % unit),
        };
    }
    format!("{value:.digits$}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_fixed_rounds_exact_ties_away_from_zero_like_javascript() {
        // Expected values are what `Number.prototype.toFixed` returns in Node.
        assert_eq!(to_fixed(1.25, 1), "1.3");
        assert_eq!(to_fixed(-1.25, 1), "-1.3");
        assert_eq!(to_fixed(0.125, 2), "0.13");
        assert_eq!(to_fixed(2.5, 0), "3");
        assert_eq!(to_fixed(0.03125, 4), "0.0313");
        assert_eq!(to_fixed(1.24, 1), "1.2");
        assert_eq!(to_fixed(1.005, 2), "1.00");
        assert_eq!(to_fixed(0.8999999999999999, 4), "0.9000");
        assert_eq!(to_fixed(-0.0, 2), "0.00");
        assert_eq!(to_fixed(-0.001, 2), "-0.00");
        assert_eq!(to_fixed(1.0, 4), "1.0000");
    }
}
