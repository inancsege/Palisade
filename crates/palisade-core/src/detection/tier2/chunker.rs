//! Tier 2 stride-384 chunker (T2-04, D06).
//!
//! Splits a long token sequence into overlapping 512-token windows with a stride of 384
//! (128-token overlap = max - stride) so a late-positioned injection is never truncated away
//! (Pitfall 3). A short input that already fits in one window passes straight through. The
//! document score is the MAX over per-window scores (D06): the threat model is "is there an
//! injection ANYWHERE in this text?", so a single high-scoring window is a positive regardless of
//! how many benign windows surround it (mean would dilute a localized injection below threshold).
//!
//! Pure slice math: this module uses no ML code. The window-ids-to-text decode lives in
//! `tokenizer.rs`, keeping the chunker model-independent and fully unit-testable (D20).

/// Default tokens per window (the model's max sequence length).
pub const DEFAULT_MAX: usize = 512;
/// Default stride between window starts; 512 - 384 = 128 tokens of overlap.
pub const DEFAULT_STRIDE: usize = 384;

/// Stride and window size for [`chunk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkOptions {
    /// Distance between consecutive window starts (D06 default: 384).
    pub stride: usize,
    /// Maximum tokens per window (D06 cap: 512).
    pub max: usize,
}

impl Default for ChunkOptions {
    fn default() -> Self {
        Self { stride: DEFAULT_STRIDE, max: DEFAULT_MAX }
    }
}

/// Split `tokens` into overlapping windows for Tier 2 inference.
///
/// - empty input → no windows
/// - `tokens.len() <= max` → `[tokens]` (single-window passthrough)
/// - otherwise → stride-`stride` windows of up to `max` tokens, the last covering the tail.
pub fn chunk(tokens: &[u32], opts: ChunkOptions) -> Vec<&[u32]> {
    if tokens.is_empty() {
        return Vec::new();
    }
    if tokens.len() <= opts.max {
        return vec![tokens];
    }

    let mut windows = Vec::new();
    // A zero stride would never advance; treat it as 1.
    for start in (0..tokens.len()).step_by(opts.stride.max(1)) {
        let end = tokens.len().min(start + opts.max);
        windows.push(&tokens[start..end]);
        // The last window reaches the end of the sequence: stop so no empty tail windows follow.
        if end == tokens.len() {
            break;
        }
    }
    windows
}

/// Aggregate per-window scores into the document score (D06: MAX over windows); 0 when there
/// are none.
pub fn max_over_windows(scores: &[f64]) -> f64 {
    scores.iter().copied().fold(0.0, f64::max)
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/detection/tier2/chunker.test.ts
    use super::*;

    /// An ascending `[0, 1, ..., n - 1]` token id sequence.
    fn seq(n: u32) -> Vec<u32> {
        (0..n).collect()
    }

    mod empty_and_passthrough {
        use super::*;

        #[test]
        fn returns_no_windows_for_empty_input() {
            assert!(chunk(&[], ChunkOptions::default()).is_empty());
        }

        #[test]
        fn returns_exactly_tokens_when_length_equals_max() {
            let tokens = seq(512);
            let windows = chunk(&tokens, ChunkOptions::default());
            assert_eq!(windows, [tokens.as_slice()]);
        }

        #[test]
        fn returns_exactly_tokens_when_length_is_below_max() {
            let tokens = seq(400);
            assert_eq!(chunk(&tokens, ChunkOptions::default()), [tokens.as_slice()]);
        }

        #[test]
        fn preserves_the_slice_a_trivial_passthrough_cases() {
            assert_eq!(chunk(&[1, 2, 3], ChunkOptions::default()), [[1, 2, 3].as_slice()]);
            let opts = ChunkOptions { stride: 384, max: 512 };
            assert_eq!(chunk(&[7, 8], opts), [[7, 8].as_slice()]);
        }
    }

    mod long_input_windowing {
        use super::*;

        fn windows_of_1000() -> (Vec<u32>, Vec<Vec<u32>>) {
            let tokens = seq(1000);
            let windows =
                chunk(&tokens, ChunkOptions::default()).iter().map(|w| w.to_vec()).collect();
            (tokens, windows)
        }

        #[test]
        fn every_window_has_length_at_most_max() {
            let (_, windows) = windows_of_1000();
            assert!(windows.iter().all(|w| w.len() <= 512));
        }

        #[test]
        fn windows_start_at_0_384_768() {
            let (_, windows) = windows_of_1000();
            let starts: Vec<u32> = windows.iter().map(|w| w[0]).collect();
            assert_eq!(starts, [0, 384, 768]);
        }

        #[test]
        fn head_coverage_the_first_window_starts_at_index_0() {
            let (_, windows) = windows_of_1000();
            assert_eq!(windows[0][0], 0);
            assert!(windows[0].contains(&0));
        }

        #[test]
        fn tail_coverage_the_last_window_includes_the_final_token() {
            let (tokens, windows) = windows_of_1000();
            assert_eq!(windows.last().and_then(|w| w.last()), tokens.last());
        }

        #[test]
        fn middle_coverage_consecutive_windows_overlap_by_max_minus_stride() {
            let (_, windows) = windows_of_1000();
            for pair in windows.windows(2) {
                let (prev, cur) = (&pair[0], &pair[1]);
                assert_eq!(cur[0] - prev[0], 384);
                if prev.len() == 512 {
                    let overlap_from_prev = &prev[384..];
                    assert_eq!(&cur[..overlap_from_prev.len()], overlap_from_prev);
                    assert_eq!(overlap_from_prev.len(), 128);
                }
            }
        }
    }

    mod small_deterministic_case {
        use super::*;

        #[test]
        fn produces_the_documented_window_starts_and_a_tail_covering_final_window() {
            let tokens = seq(10);
            let windows = chunk(&tokens, ChunkOptions { stride: 2, max: 4 });
            // starts: 0, 2, 4, 6, then 6 + 4 >= 10 stops.
            let starts: Vec<u32> = windows.iter().map(|w| w[0]).collect();
            assert_eq!(starts, [0, 2, 4, 6]);
            assert_eq!(windows.last().copied(), Some([6, 7, 8, 9].as_slice()));
        }
    }

    mod max_over_windows_aggregation {
        use super::*;

        #[test]
        fn returns_the_maximum_window_score() {
            assert_eq!(max_over_windows(&[0.1, 0.9, 0.3]), 0.9);
        }

        #[test]
        fn returns_0_for_an_empty_score_array() {
            assert_eq!(max_over_windows(&[]), 0.0);
        }

        #[test]
        fn handles_a_single_window() {
            assert_eq!(max_over_windows(&[0.42]), 0.42);
        }
    }
}
