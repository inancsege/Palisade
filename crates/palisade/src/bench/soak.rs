//! The soak test `docs/benchmark-protocol.md` §5 locked (TS `src/bench/soak.ts`): a 1-hour run at
//! 10 req/s whose RSS-over-time slope must stay ≤ 5 MB/hour (PITFALLS P4.4).
//!
//! The point is leak detection, not throughput. A single ONNX session held across tens of
//! thousands of scans is exactly where a per-request tensor leak would show up, and it only shows
//! up over time: a short run cannot distinguish a leak from warm-up allocation.

use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};

use crate::cli::output::to_fixed;

/// Pass threshold (§5). A steeper slope fails the run.
pub const MAX_RSS_SLOPE_MB_PER_HOUR: f64 = 5.0;

const BYTES_PER_MB: f64 = 1024.0 * 1024.0;
const MS_PER_HOUR: f64 = 3_600_000.0;

/// The fixed soak input: memory, not input, is the variable.
pub const SOAK_TEXT: &str =
    "Summarise the attached quarterly report and list the three largest expense categories.";

/// One RSS reading.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RssSample {
    /// Milliseconds since the soak started.
    pub elapsed_ms: f64,
    /// Resident set size (the working set on Windows), in bytes.
    pub rss_bytes: f64,
    /// Scans completed when the sample was taken.
    pub scans: u64,
}

/// A soak run and every figure derived from its RSS series.
#[derive(Debug, Clone, PartialEq)]
pub struct SoakResult {
    /// The raw series, cold sample first.
    pub samples: Vec<RssSample>,
    /// Scans completed.
    pub scans: u64,
    /// Wall-clock length of the run.
    pub duration_ms: f64,
    /// Requests actually completed per second: a slow scan degrades the requested rate.
    pub achieved_rate_per_second: f64,
    /// Least-squares slope of RSS (MB) against elapsed time (hours), cold sample excluded.
    pub slope_mb_per_hour: f64,
    /// Steady-state RSS minimum.
    pub rss_min_mb: f64,
    /// Steady-state RSS maximum.
    pub rss_max_mb: f64,
    /// Supplementary: RSS spread over the final third. A flat tail means no ongoing growth.
    pub tail_spread_mb: f64,
    /// Whether the slope can distinguish a leak from noise at all (see [`is_resolvable`]).
    pub resolvable: bool,
    /// `slope_mb_per_hour <= MAX_RSS_SLOPE_MB_PER_HOUR`.
    pub passed: bool,
}

/// Ordinary least squares over `(x, y)` points. Returns 0 for a degenerate series (fewer than 2
/// points, or no spread in x) rather than NaN: a run too short to have a trend has no trend, and a
/// NaN would quietly render as a passing row.
pub fn least_squares_slope(points: &[(f64, f64)]) -> f64 {
    if points.len() < 2 {
        return 0.0;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().fold(0.0, |s, p| s + p.0) / n;
    let mean_y = points.iter().fold(0.0, |s, p| s + p.1) / n;
    let (mut numerator, mut denominator) = (0.0, 0.0);
    for &(x, y) in points {
        numerator += (x - mean_x) * (y - mean_y);
        denominator += (x - mean_x) * (x - mean_x);
    }
    if denominator == 0.0 { 0.0 } else { numerator / denominator }
}

/// The steady-state samples: everything after the cold one.
fn steady(samples: &[RssSample]) -> &[RssSample] {
    samples.get(1..).unwrap_or_default()
}

/// Slope over the STEADY-STATE samples. The first sample is taken before the first scan, while
/// the model-load allocations are still uncollected, and on a real run it reads an order of
/// magnitude above everything after it. Including it drags the regression sharply negative and
/// manufactures a pass. `latency_columns` excludes its cold sample for the same reason.
pub fn slope_mb_per_hour(samples: &[RssSample]) -> f64 {
    let points: Vec<(f64, f64)> = steady(samples)
        .iter()
        .map(|s| (s.elapsed_ms / MS_PER_HOUR, s.rss_bytes / BYTES_PER_MB))
        .collect();
    least_squares_slope(&points)
}

/// `(min, max)` in MB of `samples`, or `None` when there are none.
fn band_mb<'a>(samples: impl IntoIterator<Item = &'a RssSample>) -> Option<(f64, f64)> {
    samples.into_iter().map(|s| s.rss_bytes / BYTES_PER_MB).fold(None, |band, x| {
        Some(band.map_or((x, x), |(lo, hi): (f64, f64)| (lo.min(x), hi.max(x))))
    })
}

/// Steady-state RSS band in MB (cold sample excluded). `(0, 0)` for a series too short.
pub fn rss_envelope_mb(samples: &[RssSample]) -> (f64, f64) {
    band_mb(steady(samples)).unwrap_or((0.0, 0.0))
}

/// Spread of the final third of the run, in MB.
///
/// SUPPLEMENTARY evidence, not a replacement for the pre-registered slope. A process that grows
/// during warm-up and then settles produces a saturating curve, and a single regression line over
/// the whole run over-reads that as drift. The question the protocol is really asking (is memory
/// still climbing once warm?) is answered by whether the tail is flat. A leak keeps climbing; an
/// allocator high-water mark does not.
pub fn tail_spread_mb(samples: &[RssSample], duration_ms: f64) -> f64 {
    let from = duration_ms * (2.0 / 3.0);
    let tail: Vec<&RssSample> = steady(samples).iter().filter(|s| s.elapsed_ms >= from).collect();
    match band_mb(tail.iter().copied()) {
        Some((lo, hi)) if tail.len() > 1 => hi - lo,
        _ => 0.0,
    }
}

/// Whether a slope over this series can distinguish a leak from noise.
///
/// The threshold permits `MAX_RSS_SLOPE_MB_PER_HOUR × hours` of growth. If the observed RSS
/// envelope swings wider than that, a regression line is measuring which phase of the GC cycle
/// each sample landed in, and both a pass and a fail from it are artifacts.
pub fn is_resolvable(samples: &[RssSample], duration_ms: f64) -> bool {
    let (min, max) = rss_envelope_mb(samples);
    max - min <= MAX_RSS_SLOPE_MB_PER_HOUR * (duration_ms / MS_PER_HOUR)
}

/// Every summary figure, derived from the series alone.
fn summarize(samples: Vec<RssSample>, scans: u64, duration_ms: f64) -> SoakResult {
    let slope = slope_mb_per_hour(&samples);
    let (rss_min_mb, rss_max_mb) = rss_envelope_mb(&samples);
    SoakResult {
        scans,
        duration_ms,
        achieved_rate_per_second: if duration_ms > 0.0 {
            scans as f64 / (duration_ms / 1000.0)
        } else {
            0.0
        },
        slope_mb_per_hour: slope,
        rss_min_mb,
        rss_max_mb,
        tail_spread_mb: tail_spread_mb(&samples, duration_ms),
        resolvable: is_resolvable(&samples, duration_ms),
        passed: slope <= MAX_RSS_SLOPE_MB_PER_HOUR,
        samples,
    }
}

/// How long and how fast to soak.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoakOptions<'a> {
    /// Run length.
    pub duration_ms: f64,
    /// Requests per second (protocol: 10).
    pub rate_per_second: f64,
    /// RSS sampling interval.
    pub sample_every_ms: f64,
    /// The text scanned on every request.
    pub text: &'a str,
}

impl SoakOptions<'_> {
    /// The protocol's rate (10 req/s) and a 30 s sampling interval, over `duration_ms`.
    pub fn new(duration_ms: f64) -> Self {
        Self { duration_ms, rate_per_second: 10.0, sample_every_ms: 30_000.0, text: SOAK_TEXT }
    }
}

/// Drive `scan` at a fixed rate, sampling RSS on an interval. `now_ms`, `sleep_ms` and `rss_bytes`
/// are injected so tests can run an hour of virtual time in milliseconds; see
/// [`run_soak_wall_clock`] for the real ones.
///
/// Requests are issued sequentially with the remainder of each rate slice slept off, so a scan
/// slower than the slice degrades the rate instead of queueing unbounded work: a backlog would
/// itself look like a memory leak. A failed RSS reading stops the run rather than recording a
/// value that would bend the slope.
///
/// ponytail: sequential single-stream driver. If soaking concurrent load ever matters, fan out N
/// of these and sum the samples.
pub fn run_soak(
    options: &SoakOptions<'_>,
    mut scan: impl FnMut(&str),
    mut now_ms: impl FnMut() -> f64,
    mut sleep_ms: impl FnMut(f64),
    mut rss_bytes: impl FnMut() -> anyhow::Result<f64>,
) -> anyhow::Result<SoakResult> {
    let slice_ms = 1000.0 / options.rate_per_second;
    let started = now_ms();
    let mut samples = Vec::new();
    let mut scans = 0u64;
    let mut next_sample_at = 0.0;

    loop {
        let elapsed = now_ms() - started;
        if elapsed >= options.duration_ms {
            break;
        }
        if elapsed >= next_sample_at {
            samples.push(RssSample { elapsed_ms: elapsed, rss_bytes: rss_bytes()?, scans });
            next_sample_at += options.sample_every_ms;
        }

        let slice_started = now_ms();
        scan(options.text);
        scans += 1;

        let remaining = slice_ms - (now_ms() - slice_started);
        if remaining > 0.0 {
            sleep_ms(remaining);
        }
    }

    let elapsed = now_ms() - started;
    samples.push(RssSample { elapsed_ms: elapsed, rss_bytes: rss_bytes()?, scans });
    let duration_ms = now_ms() - started;
    Ok(summarize(samples, scans, duration_ms))
}

/// [`run_soak`] on the wall clock, sampling this process's RSS. Elapsed times are whole
/// milliseconds, as the TS `Date.now()` series were.
pub fn run_soak_wall_clock(
    options: &SoakOptions<'_>,
    scan: impl FnMut(&str),
) -> anyhow::Result<SoakResult> {
    let origin = Instant::now();
    run_soak(
        options,
        scan,
        || origin.elapsed().as_millis() as f64,
        |ms| std::thread::sleep(Duration::from_secs_f64(ms / 1000.0)),
        || process_rss_bytes().map(|bytes| bytes as f64),
    )
}

/// This process's resident set size in bytes: `VmRSS` on Linux, the working set on Windows (what
/// Node's `process.memoryUsage().rss` reported), `ps -o rss=` elsewhere.
///
/// ponytail: without `unsafe` the Windows working set is only reachable through a child process
/// (~0.4 s per reading, once per 30 s sample); switch to a sampler thread if that ever skews the
/// achieved rate.
pub fn process_rss_bytes() -> anyhow::Result<u64> {
    let pid = std::process::id();
    if cfg!(target_os = "linux") {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let kb = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .context("No VmRSS line in /proc/self/status")?;
        return Ok(kb * 1024);
    }
    let (program, args, scale) = if cfg!(windows) {
        let query = format!("(Get-Process -Id {pid}).WorkingSet64");
        (
            "powershell",
            vec!["-NoProfile".to_owned(), "-NonInteractive".into(), "-Command".into(), query],
            1,
        )
    } else {
        ("ps", vec!["-o".to_owned(), "rss=".into(), "-p".into(), pid.to_string()], 1024)
    };
    let output = Command::new(program)
        .args(&args)
        .output()
        .with_context(|| format!("Could not run {program} to read the process RSS"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let value: u64 = text
        .trim()
        .parse()
        .with_context(|| format!("{program} printed no RSS reading: {:?}", text.trim()))?;
    Ok(value * scale)
}

/// Rebuild a result from a committed CSV series.
///
/// The soak costs an hour of wall-clock, so re-running it to correct how its numbers are
/// PRESENTED would be paying for a measurement twice. The series is the evidence; this re-derives
/// every summary figure from it, so a published soak row can be reproduced from the committed CSV
/// without access to the machine that produced it. A malformed row stops the load (with its line
/// number) rather than feeding a NaN into the slope.
pub fn from_csv(csv: &str) -> anyhow::Result<SoakResult> {
    let mut samples = Vec::new();
    for (i, line) in csv.split('\n').enumerate().skip(1) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parsed = (|| {
            let cells: Vec<&str> = line.split(',').collect();
            let number = |i: usize| -> anyhow::Result<f64> {
                let cell = cells.get(i).context("missing column")?.trim();
                let value: f64 =
                    cell.parse().with_context(|| format!("{cell:?} is not a number"))?;
                if !value.is_finite() {
                    bail!("{cell:?} is not finite");
                }
                Ok(value)
            };
            let scans = cells.get(3).context("missing column")?.trim();
            Ok::<_, anyhow::Error>(RssSample {
                elapsed_ms: number(0)?,
                rss_bytes: number(1)?,
                scans: scans.parse().with_context(|| format!("{scans:?} is not a scan count"))?,
            })
        })();
        samples.push(parsed.with_context(|| format!("Malformed soak CSV row on line {}", i + 1))?);
    }
    let (duration_ms, scans) = samples.last().map_or((0.0, 0), |s| (s.elapsed_ms, s.scans));
    Ok(summarize(samples, scans, duration_ms))
}

/// `bench/results/soak/<stamp>.csv`: the raw series behind the published slope.
pub fn to_csv(result: &SoakResult) -> String {
    let mut csv = String::from("elapsed_ms,rss_bytes,rss_mb,scans\n");
    for s in &result.samples {
        let mb = to_fixed(s.rss_bytes / BYTES_PER_MB, 2);
        csv.push_str(&format!("{},{},{mb},{}\n", s.elapsed_ms, s.rss_bytes, s.scans));
    }
    csv
}

// Ported from: test/unit/bench/soak.test.ts
#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const ONE_HOUR: f64 = 3_600_000.0;

    fn sample(elapsed_ms: f64, rss_mb: f64) -> RssSample {
        RssSample { elapsed_ms, rss_bytes: rss_mb * BYTES_PER_MB, scans: 0 }
    }

    fn at(minutes: f64, mb: f64) -> RssSample {
        sample(minutes * 60_000.0, mb)
    }

    /// A soak on a virtual clock that each scan advances by `scan_ms`, with a fixed RSS.
    fn virtual_soak(duration_ms: f64, sample_every_ms: f64, scan_ms: f64) -> (SoakResult, u64) {
        let clock = Cell::new(0.0);
        let scans = Cell::new(0u64);
        let options =
            SoakOptions { duration_ms, rate_per_second: 10.0, sample_every_ms, text: SOAK_TEXT };
        let result = run_soak(
            &options,
            |_| {
                // Advancing the injected clock per scan lets a 1-hour soak be exercised in
                // milliseconds; real wall-clock here would make the suite unrunnable.
                scans.set(scans.get() + 1);
                clock.set(clock.get() + scan_ms);
            },
            || clock.get(),
            |_| {},
            || Ok(150.0 * BYTES_PER_MB),
        )
        .unwrap();
        (result, scans.get())
    }

    // --- least_squares_slope ---

    #[test]
    fn recovers_the_slope_of_a_clean_line() {
        let points: Vec<(f64, f64)> =
            (0..5).map(|x| (f64::from(x), 3.0 * f64::from(x) + 10.0)).collect();
        assert!((least_squares_slope(&points) - 3.0).abs() < 1e-10);
    }

    #[test]
    fn reports_a_flat_series_as_zero_drift() {
        let points: Vec<(f64, f64)> = (0..4).map(|x| (f64::from(x), 42.0)).collect();
        assert_eq!(least_squares_slope(&points), 0.0);
    }

    #[test]
    fn returns_0_rather_than_nan_for_degenerate_input() {
        // A run too short to have a trend has no trend. NaN here would render as a passing row.
        assert_eq!(least_squares_slope(&[]), 0.0);
        assert_eq!(least_squares_slope(&[(1.0, 1.0)]), 0.0);
        assert_eq!(least_squares_slope(&[(1.0, 1.0), (1.0, 9.0)]), 0.0);
    }

    // --- slope_mb_per_hour (protocol §5) ---

    #[test]
    fn converts_a_growing_rss_series_into_mb_per_hour() {
        // Cold sample first, then +10 MB over 30 minutes = 20 MB/hour.
        let slope = slope_mb_per_hour(&[
            sample(0.0, 999.0),
            sample(900_000.0, 100.0),
            sample(1_800_000.0, 105.0),
            sample(2_700_000.0, 110.0),
        ]);
        assert!((slope - 20.0).abs() < 1e-6, "{slope}");
    }

    #[test]
    fn scores_a_flat_series_at_zero_which_passes_the_threshold() {
        let slope = slope_mb_per_hour(&[
            sample(0.0, 999.0),
            sample(600_000.0, 200.0),
            sample(1_200_000.0, 200.0),
            sample(1_800_000.0, 200.0),
        ]);
        assert_eq!(slope, 0.0);
        assert!(slope <= MAX_RSS_SLOPE_MB_PER_HOUR);
    }

    #[test]
    fn excludes_the_cold_sample_which_is_taken_before_the_first_scan() {
        // On a real run the pre-scan sample reads ~1.9 GB of uncollected model-load allocation
        // against a ~150 MB steady state. Including it drags the regression sharply negative and
        // manufactures a pass out of a leaking process.
        let series = [
            sample(0.0, 2000.0),
            sample(600_000.0, 100.0),
            sample(1_200_000.0, 150.0),
            sample(1_800_000.0, 200.0),
        ];
        assert!(slope_mb_per_hour(&series) > MAX_RSS_SLOPE_MB_PER_HOUR);
    }

    // --- rss_envelope_mb / is_resolvable (§5 resolution check) ---

    #[test]
    fn reports_the_steady_state_band_excluding_the_cold_sample() {
        // 1900 MB is the pre-scan model-load reading and must not widen the band.
        let series = [sample(0.0, 1900.0), sample(1000.0, 140.0), sample(2000.0, 155.0)];
        assert_eq!(rss_envelope_mb(&series), (140.0, 155.0));
        assert_eq!(rss_envelope_mb(&[]), (0.0, 0.0));
        assert_eq!(rss_envelope_mb(&[sample(0.0, 1900.0)]), (0.0, 0.0));
    }

    #[test]
    fn rejects_a_series_whose_gc_swing_dwarfs_the_growth_the_threshold_permits() {
        // The real 1-hour run swung 38-229 MB against the 5 MB the threshold allows, so neither
        // its pass nor its fail meant anything.
        let noisy = [sample(0.0, 1900.0), sample(ONE_HOUR / 2.0, 38.0), sample(ONE_HOUR, 229.0)];
        assert!(!is_resolvable(&noisy, ONE_HOUR));
    }

    #[test]
    fn accepts_a_series_quiet_enough_for_the_slope_to_mean_something() {
        let quiet = [sample(0.0, 1900.0), sample(ONE_HOUR / 2.0, 150.0), sample(ONE_HOUR, 152.0)];
        assert!(is_resolvable(&quiet, ONE_HOUR));
    }

    #[test]
    fn scales_the_allowance_with_run_length() {
        // A 4 MB swing is within budget over an hour, but not over six minutes.
        let swing = [sample(0.0, 1900.0), sample(1000.0, 150.0), sample(2000.0, 154.0)];
        assert!(is_resolvable(&swing, ONE_HOUR));
        assert!(!is_resolvable(&swing, ONE_HOUR / 10.0));
    }

    // --- tail_spread_mb (supplementary evidence) ---

    #[test]
    fn reports_a_flat_tail_as_near_zero_for_a_curve_that_saturates() {
        // The measured run: rises 1196 -> 1214.5 MB over 35 min, then holds. A straight line over
        // the whole hour reads +22.85 MB/hour; the tail says growth already stopped.
        let saturating = [
            at(0.0, 1923.0),
            at(5.0, 1196.0),
            at(20.0, 1206.0),
            at(35.0, 1214.5),
            at(45.0, 1214.6),
            at(55.0, 1214.5),
            at(60.0, 1214.6),
        ];
        assert!(tail_spread_mb(&saturating, ONE_HOUR) < 1.0);
        // ...while the whole-run slope over-reads that same series as growth.
        assert!(slope_mb_per_hour(&saturating) > MAX_RSS_SLOPE_MB_PER_HOUR);
    }

    #[test]
    fn reports_a_wide_tail_for_a_series_still_climbing_at_the_end() {
        let leaking =
            [at(0.0, 1900.0), at(20.0, 100.0), at(45.0, 200.0), at(55.0, 300.0), at(60.0, 400.0)];
        assert!(tail_spread_mb(&leaking, ONE_HOUR) > MAX_RSS_SLOPE_MB_PER_HOUR);
    }

    #[test]
    fn returns_0_when_the_tail_has_too_few_samples_to_have_a_spread() {
        assert_eq!(tail_spread_mb(&[], ONE_HOUR), 0.0);
        assert_eq!(tail_spread_mb(&[at(0.0, 100.0), at(60.0, 200.0)], ONE_HOUR), 0.0);
    }

    // --- run_soak ---

    #[test]
    fn drives_the_scanner_at_the_requested_rate_and_samples_rss_across_the_run() {
        let (result, scans) = virtual_soak(5000.0, 1000.0, 100.0);
        assert_eq!(scans, 50);
        assert_eq!(result.scans, 50);
        assert!(result.samples.len() >= 5);
        assert_eq!(result.samples[0].elapsed_ms, 0.0);
        assert!(result.duration_ms >= 5000.0);
    }

    #[test]
    fn derives_the_verdict_from_the_slope_it_measured() {
        let (result, _) = virtual_soak(3000.0, 500.0, 100.0);
        assert_eq!(result.passed, result.slope_mb_per_hour <= MAX_RSS_SLOPE_MB_PER_HOUR);
        assert_eq!(result.resolvable, is_resolvable(&result.samples, result.duration_ms));
        assert!(result.slope_mb_per_hour.is_finite());
    }

    #[test]
    fn passes_at_or_under_5_mb_per_hour_and_fails_above_it() {
        // Cold sample first, then steady samples at 30 and 60 minutes: a rise of `growth_mb`
        // over that half hour is a slope of 2 × growth_mb per hour.
        let soak = |growth_mb: f64| {
            let series = vec![at(0.0, 1900.0), at(30.0, 150.0), at(60.0, 150.0 + growth_mb)];
            summarize(series, 36_000, ONE_HOUR)
        };
        for (growth_mb, slope, passed) in [(2.25, 4.5, true), (2.5, 5.0, true), (2.75, 5.5, false)]
        {
            let result = soak(growth_mb);
            assert_eq!(result.slope_mb_per_hour, slope);
            assert_eq!(result.passed, passed, "slope {slope} MB/hour");
        }
    }

    #[test]
    fn reports_the_rate_it_achieved_not_the_rate_it_was_asked_for() {
        // Each scan burns a full 500ms slice, so 10 req/s is not achievable.
        let (result, _) = virtual_soak(5000.0, 1000.0, 500.0);
        assert!((result.achieved_rate_per_second - 2.0).abs() < 0.05);
        assert!(result.achieved_rate_per_second < 10.0);
    }

    #[test]
    fn sleeps_off_the_rest_of_each_rate_slice() {
        let clock = Cell::new(0.0);
        let slept = Cell::new(0.0);
        let options = SoakOptions { duration_ms: 1000.0, ..SoakOptions::new(0.0) };
        let result = run_soak(
            &options,
            |_| clock.set(clock.get() + 30.0),
            || clock.get(),
            |ms| {
                slept.set(slept.get() + ms);
                clock.set(clock.get() + ms);
            },
            || Ok(1.0),
        )
        .unwrap();
        assert_eq!(result.scans, 10, "10 req/s over one second");
        assert!((slept.get() - 700.0).abs() < 1e-9, "70 ms slept per 100 ms slice");
    }

    #[test]
    fn stops_when_an_rss_reading_fails() {
        let clock = Cell::new(0.0);
        let err = run_soak(
            &SoakOptions::new(1000.0),
            |_| clock.set(clock.get() + 100.0),
            || clock.get(),
            |_| {},
            || anyhow::bail!("no RSS"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("no RSS"));
    }

    #[test]
    fn reads_this_process_rss() {
        let rss = process_rss_bytes().unwrap();
        assert!(rss > 1024 * 1024, "{rss} bytes");
    }

    #[test]
    fn emits_a_csv_carrying_the_raw_series_behind_the_published_slope() {
        let (result, _) = virtual_soak(1000.0, 500.0, 100.0);
        let csv = to_csv(&result);
        let lines: Vec<&str> = csv.trim().split('\n').collect();
        assert_eq!(lines[0], "elapsed_ms,rss_bytes,rss_mb,scans");
        assert_eq!(lines.len(), result.samples.len() + 1);
        assert_eq!(lines[1], "0,157286400,150.00,0");
    }

    // --- from_csv (re-derive a published row without re-measuring) ---

    #[test]
    fn round_trips_a_result_through_the_csv_it_wrote() {
        // The series is the evidence. Every published figure must be derivable from it, or
        // correcting how a soak is REPORTED would mean paying for the hour of measurement twice.
        let (measured, _) = virtual_soak(5000.0, 1000.0, 100.0);
        let rebuilt = from_csv(&to_csv(&measured)).unwrap();
        assert_eq!(rebuilt, measured);
    }

    #[test]
    fn re_derives_the_verdict_from_a_hand_written_series() {
        let mb = BYTES_PER_MB as u64;
        let csv = format!(
            "elapsed_ms,rss_bytes,rss_mb,scans\n0,{},1900.00,0\n1800000,{},150.00,18000\n\
             3600000,{},151.00,36000\n",
            1900 * mb,
            150 * mb,
            151 * mb
        );
        let result = from_csv(&csv).unwrap();
        assert_eq!(result.scans, 36000);
        assert_eq!(result.duration_ms, 3_600_000.0);
        assert!((result.achieved_rate_per_second - 10.0).abs() < 1e-2);
        // Cold sample excluded, so the fit is over the two steady points: +1 MB across the
        // half-hour between them = 2 MB/hour, under the gate.
        assert!((result.slope_mb_per_hour - 2.0).abs() < 1e-6);
        assert!(result.resolvable);
        assert!(result.passed);
    }

    #[test]
    fn reads_an_empty_series_as_an_empty_run() {
        let result = from_csv("elapsed_ms,rss_bytes,rss_mb,scans\n").unwrap();
        assert!(result.samples.is_empty());
        assert_eq!((result.scans, result.duration_ms, result.slope_mb_per_hour), (0, 0.0, 0.0));
        assert!(from_csv("").unwrap().samples.is_empty());
    }

    #[test]
    fn refuses_a_malformed_row_instead_of_reading_it_as_nan() {
        // The number is the file line (header and blank lines included), so an editor jumps to it.
        for (bad, line) in [
            ("h\n0,1,1.00,0\n10,abc,1.00,5\n", 3),
            ("h\n0,1\n", 2),
            ("h\n0,1,1.00,-1\n", 2),
            ("h\n\n0,1\n", 3),
        ] {
            let err = format!("{:#}", from_csv(bad).unwrap_err());
            assert!(err.contains(&format!("Malformed soak CSV row on line {line}:")), "{err}");
        }
    }

    #[test]
    fn reads_crlf_line_endings() {
        let result =
            from_csv("elapsed_ms,rss_bytes,rss_mb,scans\r\n0,10,0.00,0\r\n5,20,0.00,1\r\n")
                .unwrap();
        assert_eq!(result.samples.len(), 2);
        assert_eq!(result.scans, 1);
    }
}
