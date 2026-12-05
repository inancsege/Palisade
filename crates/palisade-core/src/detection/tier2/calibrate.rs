//! Pure confidence calibration for Tier 2 (T2-01 sub-part, D24).
//!
//! `calibratedConfidence = sigmoid((logit(raw) - bias) / temperature)`.
//!
//! The pipeline's INJECTION-label score is already a softmaxed probability in `[0, 1]`;
//! `logit(raw)` re-derives the log-odds so temperature/bias scaling happens in logit space (the
//! correct space for temperature scaling on a 2-class classifier). With the shipped defaults
//! (bias 0, temperature 1.0) this is the IDENTITY (`sigmoid(logit(raw)) == raw`), so the
//! calibrated value equals the raw model score until it is tuned, preserving the bake-off
//! semantics.
//!
//! Never apply softmax to `raw` (it is already a probability): that is the
//! calibration-applied-twice bug (Pitfall 4). This module uses no ML code: it is the most-tested,
//! model-independent seam (D20).

use crate::types::CalibrationConfig;

/// Clamp epsilon: keeps `logit` finite at the {0, 1} endpoints (avoids ±infinity).
const EPS: f64 = 1e-7;

/// Inverse sigmoid (log-odds), clamped to `[EPS, 1 - EPS]` so 0 and 1 map to finite values.
fn logit(p: f64) -> f64 {
    let c = p.clamp(EPS, 1.0 - EPS);
    (c / (1.0 - c)).ln()
}

/// Standard logistic sigmoid, always in `(0, 1)`.
fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

/// Calibrate a raw model probability into a `[0, 1]` confidence via temperature scaling plus a
/// bias shift. Identity at `{ temperature: 1, bias: 0 }`.
///
/// `raw` is the model's softmaxed INJECTION-label probability; `cal` comes from
/// `policy.detection.tier2.calibration`.
pub fn calibrate(raw: f64, cal: &CalibrationConfig) -> f64 {
    // Guard divide-by-zero: a temperature of 0 (or NaN) falls back to the identity scale.
    let t = if cal.temperature == 0.0 || cal.temperature.is_nan() { 1.0 } else { cal.temperature };
    sigmoid((logit(raw) - cal.bias) / t)
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/detection/tier2/calibrate.test.ts
    use super::*;

    fn cal(temperature: f64, bias: f64) -> CalibrationConfig {
        CalibrationConfig { temperature, bias }
    }

    const DEFAULT_CAL: CalibrationConfig = CalibrationConfig { temperature: 1.0, bias: 0.0 };

    fn assert_in_unit_interval(out: f64) {
        assert!(out.is_finite(), "{out} is not finite");
        assert!((0.0..=1.0).contains(&out), "{out} is outside [0, 1]");
    }

    mod identity_at_default_calibration {
        use super::*;

        #[test]
        fn returns_the_raw_value_within_1e_6_for_the_default_calibration() {
            for p in [0.01, 0.1, 0.5, 0.7, 0.9, 0.99] {
                let out = calibrate(p, &DEFAULT_CAL);
                assert!((out - p).abs() < 1e-6, "calibrate({p}) = {out}");
            }
        }
    }

    mod endpoint_clamp {
        use super::*;

        #[test]
        fn returns_a_finite_value_in_0_1_at_raw_0() {
            assert_in_unit_interval(calibrate(0.0, &DEFAULT_CAL));
        }

        #[test]
        fn returns_a_finite_value_in_0_1_at_raw_1() {
            assert_in_unit_interval(calibrate(1.0, &DEFAULT_CAL));
        }
    }

    mod bias_and_temperature_behavior {
        use super::*;

        #[test]
        fn increasing_bias_lowers_the_calibrated_value_for_a_fixed_raw() {
            let raw = 0.6;
            let low = calibrate(raw, &cal(1.0, -1.0));
            let mid = calibrate(raw, &cal(1.0, 0.0));
            let high = calibrate(raw, &cal(1.0, 1.0));
            assert!(low > mid);
            assert!(mid > high);
        }

        #[test]
        fn temperature_above_1_pulls_the_calibrated_value_toward_0_5() {
            let t1 = calibrate(0.9, &cal(1.0, 0.0));
            let t5 = calibrate(0.9, &cal(5.0, 0.0));
            assert!(t5 < t1);
            assert!(t5 > 0.5);

            let low_t1 = calibrate(0.1, &cal(1.0, 0.0));
            let low_t5 = calibrate(0.1, &cal(5.0, 0.0));
            assert!(low_t5 > low_t1);
            assert!(low_t5 < 0.5);
        }
    }

    mod divide_by_zero_guard {
        use super::*;

        #[test]
        fn guards_temperature_0_by_falling_back_to_1() {
            let out = calibrate(0.7, &cal(0.0, 0.0));
            assert_in_unit_interval(out);
            // With the fallback temperature 1.0 this is identity at bias 0.
            assert!((out - 0.7).abs() < 1e-6);
        }
    }

    mod output_always_within_0_1 {
        use super::*;

        #[test]
        fn stays_in_0_1_across_a_sampled_grid_of_raw_values_and_calibrations() {
            for c in [cal(1.0, 0.0), cal(0.5, -2.0), cal(2.0, 2.0), cal(1.5, 0.5)] {
                for i in 0..=20 {
                    assert_in_unit_interval(calibrate(f64::from(i) / 20.0, &c));
                }
            }
        }
    }
}
