//! Tier 2: the local ML classifier (TS `src/detection/tier2`).
//!
//! [`Tier2Engine`] scores RAW text with a fine-tuned DeBERTa classifier run by ONNX Runtime:
//! tokenize → stride-384 windows (max 512) → decode each window → classify → softmax → the
//! `INJECTION` probability → max over windows → [`calibrate`](calibrate::calibrate).
//!
//! The engine logic (lifecycle, inflight cap, never-fail contract, windowing, calibration) always
//! compiles; loading the real model needs the `tier2` cargo feature (ONNX Runtime, loaded at run
//! time, plus the HF tokenizer). Without it, initializing an enabled engine that has a model
//! configured fails with code `tier2_unavailable`.

pub mod calibrate;
pub mod chunker;
pub mod model_cache;
#[cfg(feature = "tier2")]
pub mod tokenizer;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Instant;

use self::calibrate::calibrate;
use self::chunker::{ChunkOptions, chunk, max_over_windows};
use super::Tier2Scan;
use crate::error::DetectionError;
use crate::types::{Tier2PolicyConfig, Tier2Result};

/// Default cap on concurrent Tier 2 scans (T2-11). When reached, `scan` short-circuits to the
/// zero deferred result rather than queueing, so Tier 2 cannot amplify load under burst
/// concurrency (anti-DoS).
pub const DEFAULT_INFLIGHT_CAP: usize = 16;

/// Overlap stride between consecutive 512-token windows (D06: 384 → 128-token overlap).
pub const WINDOW_STRIDE: usize = 384;
/// Maximum tokens per inference window (the model's max sequence length, D06).
pub const WINDOW_MAX: usize = 512;

/// Token shapes warmed up in `initialize` (T2-02, D08). 512 is the model max (exercises the full
/// graph); the smaller shapes prime the common short-prompt path, so the first real request never
/// pays the cold-start spike.
pub const WARMUP_SHAPES: [usize; 3] = [32, 128, 512];

/// The classifier label whose probability is the Tier 2 score.
pub const INJECTION_LABEL: &str = "INJECTION";

/// Error code: Tier 2 is enabled with a `model_path`, but the model is not installed there.
pub const MODEL_MISSING_CODE: &str = "tier2_model_missing";
/// Error code: the ONNX Runtime library could not be found.
pub const RUNTIME_MISSING_CODE: &str = "tier2_runtime_missing";
/// Error code: this build has no Tier 2 support (the `tier2` cargo feature is off).
pub const UNAVAILABLE_CODE: &str = "tier2_unavailable";

/// One classifier label and its softmaxed probability.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelScore {
    /// Label name from the model's `config.json` `id2label`.
    pub label: String,
    /// Probability in `[0, 1]`.
    pub score: f64,
}

/// A loaded Tier 2 model: its tokenizer and classifier. [`load_model`] loads the real one; tests
/// and alternative runtimes supply their own through [`Tier2Engine::with_loader`].
pub trait Tier2Model: Send + Sync {
    /// Token ids of RAW text, without special tokens (the chunker windows them).
    fn tokenize(&self, text: &str) -> Result<Vec<u32>, DetectionError>;
    /// The text of one window of token ids.
    fn decode_window(&self, ids: &[u32]) -> Result<String, DetectionError>;
    /// Every label with its probability for `text`, in any order.
    fn classify(&self, text: &str) -> Result<Vec<LabelScore>, DetectionError>;
}

/// Loads a [`Tier2Model`] from its model directory.
pub type ModelLoader = dyn Fn(&Path) -> Result<Box<dyn Tier2Model>, DetectionError> + Send + Sync;

/// The Tier 2 (local ML classifier) engine.
///
/// One model is loaded once in `initialize` and shared by every scan; `close` releases it.
/// `scan` never fails: disabled, no model, inflight cap reached and any inference error all give
/// the zero result.
pub struct Tier2Engine {
    config: Tier2PolicyConfig,
    inflight_cap: usize,
    inflight: AtomicUsize,
    loader: Box<ModelLoader>,
    model: RwLock<Option<Arc<dyn Tier2Model>>>,
    /// Whether `initialize` has run; the lock also serializes `initialize` and `close`.
    initialized: Mutex<bool>,
    /// Whether a scan already warned that the model is not loaded (warned once per engine).
    warned_unloaded: AtomicBool,
}

impl Tier2Engine {
    /// An engine for `config` (the policy's `detection.tier2`) that loads the real model.
    pub fn new(config: &Tier2PolicyConfig) -> Self {
        Self {
            config: config.clone(),
            inflight_cap: DEFAULT_INFLIGHT_CAP,
            inflight: AtomicUsize::new(0),
            loader: Box::new(load_model),
            model: RwLock::new(None),
            initialized: Mutex::new(false),
            warned_unloaded: AtomicBool::new(false),
        }
    }

    /// Admit at most `cap` concurrent scans instead of [`DEFAULT_INFLIGHT_CAP`].
    pub fn with_inflight_cap(mut self, cap: usize) -> Self {
        self.inflight_cap = cap;
        self
    }

    /// Load the model with `loader` instead of [`load_model`].
    pub fn with_loader(
        mut self,
        loader: impl Fn(&Path) -> Result<Box<dyn Tier2Model>, DetectionError> + Send + Sync + 'static,
    ) -> Self {
        self.loader = Box::new(loader);
        self
    }

    /// Whether `initialize` has completed (and `close` has not run since).
    pub fn is_initialized(&self) -> bool {
        *self.initialized.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Scans admitted and not yet finished.
    pub fn current_inflight(&self) -> usize {
        self.inflight.load(Ordering::SeqCst)
    }

    /// The configured model dir when Tier 2 is enabled and has one.
    fn model_dir(&self) -> Option<&Path> {
        let path = self.config.model_path.as_deref().filter(|p| !p.is_empty())?;
        self.config.enabled.then_some(Path::new(path))
    }

    /// Run the warmup inferences: one classification per [`WARMUP_SHAPES`] entry, on a filler of
    /// that many words (≈ one token each). Results are discarded.
    fn warmup(model: &dyn Tier2Model) -> Result<(), DetectionError> {
        for n in WARMUP_SHAPES {
            model.classify(&vec!["word"; n].join(" "))?;
        }
        Ok(())
    }

    /// Admit one scan, or `None` when the cap is reached. The slot is released on drop.
    fn try_acquire(&self) -> Option<InflightSlot<'_>> {
        self.inflight
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.inflight_cap).then_some(n + 1)
            })
            .ok()
            .map(|_| InflightSlot(&self.inflight))
    }

    /// The inference body: tokenize RAW text (D05) → stride-384 windows (D06) → per window
    /// decode → classify → the INJECTION probability → max over windows → calibrate (D24).
    /// Returns `(calibrated, raw)`; zero when no model is loaded.
    ///
    /// Never logs the scanned or window text. Never softmaxes the score again: it is already a
    /// probability, and `calibrate` handles the logit re-derivation (Pitfall 4).
    fn run_inference(&self, text: &str) -> Result<(f64, Option<f64>), DetectionError> {
        let model = self.model.read().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(model) = model else { return Ok((0.0, None)) };

        let ids = model.tokenize(text)?;
        let windows = chunk(&ids, ChunkOptions { stride: WINDOW_STRIDE, max: WINDOW_MAX });
        let mut scores = Vec::with_capacity(windows.len());
        for window in windows {
            let labels = model.classify(&model.decode_window(window)?)?;
            // Order-independent: never assume the top label is INJECTION. Missing → 0.
            let score = labels.iter().find(|l| l.label == INJECTION_LABEL).map_or(0.0, |l| l.score);
            scores.push(score);
        }
        let raw = max_over_windows(&scores);
        Ok((calibrate(raw, &self.config.calibration), Some(raw)))
    }
}

impl Tier2Scan for Tier2Engine {
    /// Load the model ONCE and run the 32/128/512-token warmup before returning (T2-02, D08), so
    /// warmup always precedes the first real request. Idempotent once loaded.
    ///
    /// A fast no-op when Tier 2 is disabled or has no `model_path` (the default, offline path).
    /// Fails fast with code `tier2_model_missing`, before loading anything and without network,
    /// when the model is not installed at `model_path`.
    fn initialize(&self) -> Result<(), DetectionError> {
        let mut initialized = self.initialized.lock().unwrap_or_else(PoisonError::into_inner);
        if *initialized {
            return Ok(());
        }
        if let Some(dir) = self.model_dir() {
            let model: Arc<dyn Tier2Model> = Arc::from((self.loader)(dir)?);
            Self::warmup(&*model)?;
            *self.model.write().unwrap_or_else(PoisonError::into_inner) = Some(model);
        }
        *initialized = true;
        Ok(())
    }

    /// Score RAW (un-normalized, D05) text. Honors the never-fail contract (T2-12) and the
    /// inflight cap (T2-11):
    /// - disabled / no model → `{ calibrated_confidence: 0, latency_ms: 0 }` immediately;
    /// - enabled but not loaded (before `initialize`, after `close`) → the same, warned once;
    /// - cap reached → the same zero result immediately (debug-logged), no inference runs;
    /// - inference error or panic → `{ calibrated_confidence: 0, latency_ms }`, warn-logged.
    fn scan(&self, raw_text: &str) -> Tier2Result {
        if self.model_dir().is_none() {
            return Tier2Result::default();
        }
        if self.model.read().unwrap_or_else(PoisonError::into_inner).is_none() {
            if !self.warned_unloaded.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "Tier 2 is enabled but its model is not loaded (initialize() not called, or \
                     close() already ran); continuing with Tier 1 alone"
                );
            }
            return Tier2Result::default();
        }
        let Some(_slot) = self.try_acquire() else {
            tracing::debug!(
                inflight = self.current_inflight(),
                inflight_cap = self.inflight_cap,
                "Tier 2 inflight cap reached; deferring to Tier 1"
            );
            return Tier2Result::default();
        };

        let start = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| self.run_inference(raw_text)));
        let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
        match outcome {
            Ok(Ok((calibrated_confidence, raw))) => {
                Tier2Result { calibrated_confidence, latency_ms, raw }
            }
            Ok(Err(err)) => {
                // The message and its causes (ONNX Runtime's reason); never the scanned text.
                let mut chain = err.to_string();
                let mut cause = std::error::Error::source(&err);
                while let Some(c) = cause {
                    chain = format!("{chain}: {c}");
                    cause = c.source();
                }
                tracing::warn!(err = %chain, "Tier 2 scan failed; continuing with Tier 1 alone");
                Tier2Result { calibrated_confidence: 0.0, latency_ms, raw: None }
            }
            Err(_) => {
                tracing::warn!(
                    err = "inference panicked",
                    "Tier 2 scan failed; continuing with Tier 1 alone"
                );
                Tier2Result { calibrated_confidence: 0.0, latency_ms, raw: None }
            }
        }
    }

    /// Release the model (Pitfall 7). Idempotent and safe before `initialize`; a scan already
    /// running keeps its model until it finishes.
    fn close(&self) {
        let mut initialized = self.initialized.lock().unwrap_or_else(PoisonError::into_inner);
        *self.model.write().unwrap_or_else(PoisonError::into_inner) = None;
        *initialized = false;
    }
}

/// One admitted scan; releases its inflight slot when dropped, even on panic.
struct InflightSlot<'a>(&'a AtomicUsize);

impl Drop for InflightSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The error for an enabled Tier 2 whose model is not installed.
fn model_missing() -> DetectionError {
    DetectionError::with_code(
        "Tier 2 is enabled but no model is installed. Run: palisade tier2 install",
        MODEL_MISSING_CODE,
    )
}

/// Load the real model from `model_dir`. Fails fast with code `tier2_model_missing` (a pure
/// file-existence check: no network, no model load) when the model is not installed there.
pub fn load_model(model_dir: &Path) -> Result<Box<dyn Tier2Model>, DetectionError> {
    if !model_cache::model_files_present(model_dir) {
        return Err(model_missing());
    }
    #[cfg(feature = "tier2")]
    {
        Ok(Box::new(onnx::OnnxModel::load(model_dir)?))
    }
    #[cfg(not(feature = "tier2"))]
    {
        Err(DetectionError::with_code(
            "Tier 2 is enabled but this build has no Tier 2 support (the `tier2` feature is off)",
            UNAVAILABLE_CODE,
        ))
    }
}

/// The real model: the HF tokenizer and a DeBERTa ONNX session.
#[cfg(feature = "tier2")]
mod onnx {
    use std::borrow::Cow;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::{Mutex, PoisonError};

    use ort::environment::Environment;
    use ort::session::{Session, SessionInputValue};
    use ort::value::Tensor;

    use super::model_cache::{ORT_DYLIB_PATH_ENV, ort_dylib_path, resolve_cache_root};
    use super::tokenizer::Tier2Tokenizer;
    use super::{LabelScore, RUNTIME_MISSING_CODE, Tier2Model};
    use crate::error::DetectionError;

    /// ONNX Runtime allows one environment per process; every engine shares it.
    static ENVIRONMENT: Mutex<Option<Environment>> = Mutex::new(None);

    /// What the classifier feeds each model input.
    #[derive(Debug, Clone, Copy)]
    enum Feed {
        InputIds,
        AttentionMask,
        TokenTypeIds,
    }

    pub(super) struct OnnxModel {
        tokenizer: Tier2Tokenizer,
        /// `ort` runs a session through `&mut`; one inference at a time, each using every core.
        session: Mutex<Session>,
        inputs: Vec<(String, Feed)>,
        /// `id2label` from `config.json`.
        labels: BTreeMap<usize, String>,
    }

    fn ort_error(context: &str, err: impl Into<crate::error::Cause>) -> DetectionError {
        DetectionError::new(context).with_cause(err)
    }

    /// Load ONNX Runtime (once per process) and return the shared environment.
    fn environment() -> Result<Environment, DetectionError> {
        let mut env = ENVIRONMENT.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(env) = env.as_ref() {
            return Ok(env.clone());
        }
        let dylib = ort_dylib_path(&resolve_cache_root()).ok_or_else(|| {
            DetectionError::with_code(
                format!(
                    "Tier 2 is enabled but the ONNX Runtime library was not found. Set \
                     {ORT_DYLIB_PATH_ENV} to it, or run: palisade tier2 install"
                ),
                RUNTIME_MISSING_CODE,
            )
        })?;
        let built = ort::init_from(&dylib)
            .map_err(|err| {
                ort_error(&format!("Could not load ONNX Runtime from {}", dylib.display()), err)
            })?
            .with_name("palisade")
            .with_telemetry(false)
            .build()
            .map_err(|err| ort_error("Could not create the ONNX Runtime environment", err))?;
        *env = Some(built.clone());
        Ok(built)
    }

    /// `id2label` from the model's `config.json`; the label index is never assumed.
    fn read_labels(model_dir: &Path) -> Result<BTreeMap<usize, String>, DetectionError> {
        let path = model_dir.join("config.json");
        let invalid = || DetectionError::new(format!("{} has no valid id2label", path.display()));
        let bytes = std::fs::read(&path)
            .map_err(|err| ort_error(&format!("Could not read {}", path.display()), err))?;
        let config: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|err| ort_error(&format!("Could not parse {}", path.display()), err))?;
        let id2label = config.get("id2label").and_then(|v| v.as_object()).ok_or_else(invalid)?;
        id2label
            .iter()
            .map(|(id, label)| Some((id.parse().ok()?, label.as_str()?.to_owned())))
            .collect::<Option<BTreeMap<_, _>>>()
            .filter(|labels| !labels.is_empty())
            .ok_or_else(invalid)
    }

    impl OnnxModel {
        pub(super) fn load(model_dir: &Path) -> Result<Self, DetectionError> {
            let env = environment()?;
            let tokenizer = Tier2Tokenizer::load(model_dir)?;
            let labels = read_labels(model_dir)?;
            let weights = model_dir.join("onnx").join("model.onnx");
            let session = Session::builder(&env)
                .and_then(|mut builder| builder.commit_from_file(&weights))
                .map_err(|err| {
                    ort_error(
                        &format!("Could not load the Tier 2 model {}", weights.display()),
                        err,
                    )
                })?;
            // `classify` reads the first output (the logits).
            if session.outputs().is_empty() {
                return Err(DetectionError::new("The Tier 2 model has no outputs"));
            }
            let inputs = session
                .inputs()
                .iter()
                .map(|input| {
                    let feed = match input.name() {
                        "input_ids" => Feed::InputIds,
                        "attention_mask" => Feed::AttentionMask,
                        "token_type_ids" => Feed::TokenTypeIds,
                        other => {
                            return Err(DetectionError::new(format!(
                                "The Tier 2 model has an unexpected input `{other}`"
                            )));
                        }
                    };
                    Ok((input.name().to_owned(), feed))
                })
                .collect::<Result<_, _>>()?;
            Ok(Self { tokenizer, session: Mutex::new(session), inputs, labels })
        }
    }

    /// Softmax as the transformers.js pipeline computed it: f32 logits, exponentials and
    /// probabilities stored as f32, the sum accumulated in f64.
    fn softmax(logits: &[f32]) -> Vec<f32> {
        let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let exps: Vec<f32> =
            logits.iter().map(|&x| (f64::from(x) - f64::from(max)).exp() as f32).collect();
        let sum: f64 = exps.iter().map(|&e| f64::from(e)).sum();
        exps.iter().map(|&e| (f64::from(e) / sum) as f32).collect()
    }

    impl Tier2Model for OnnxModel {
        fn tokenize(&self, text: &str) -> Result<Vec<u32>, DetectionError> {
            self.tokenizer.tokenize(text)
        }

        fn decode_window(&self, ids: &[u32]) -> Result<String, DetectionError> {
            self.tokenizer.decode_window(ids)
        }

        fn classify(&self, text: &str) -> Result<Vec<LabelScore>, DetectionError> {
            let (ids, type_ids) = self.tokenizer.encode_for_model(text)?;
            let shape = [1, ids.len()];
            let mut feeds: Vec<(Cow<'_, str>, SessionInputValue<'_>)> = Vec::new();
            for (name, feed) in &self.inputs {
                let data: Vec<i64> = match feed {
                    Feed::InputIds => ids.iter().map(|&id| i64::from(id)).collect(),
                    Feed::AttentionMask => vec![1; ids.len()],
                    Feed::TokenTypeIds => type_ids.iter().map(|&t| i64::from(t)).collect(),
                };
                let tensor = Tensor::from_array((shape, data))
                    .map_err(|err| ort_error("Could not build a Tier 2 input tensor", err))?;
                feeds.push((Cow::Borrowed(name.as_str()), tensor.into()));
            }

            let mut session = self.session.lock().unwrap_or_else(PoisonError::into_inner);
            let outputs =
                session.run(feeds).map_err(|err| ort_error("Tier 2 inference failed", err))?;
            let (_, logits) = outputs[0]
                .try_extract_tensor::<f32>()
                .map_err(|err| ort_error("Tier 2 model returned no logits", err))?;
            Ok(softmax(logits)
                .into_iter()
                .enumerate()
                .filter_map(|(i, p)| {
                    let label = self.labels.get(&i)?.clone();
                    Some(LabelScore { label, score: f64::from(p) })
                })
                .collect())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn softmax_matches_the_pipeline_float32_arithmetic() {
            let p = softmax(&[-3.25, 4.5]);
            assert_eq!(p.len(), 2);
            assert!((f64::from(p[0] + p[1]) - 1.0).abs() < 1e-6);
            let expected = 1.0 / (1.0 + (-7.75f64).exp());
            assert!((f64::from(p[1]) - expected).abs() < 1e-7);
            assert_eq!(p[1], expected as f32);
        }

        #[test]
        fn read_labels_takes_the_label_index_from_config_json() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("config.json"),
                r#"{"id2label": {"1": "SAFE", "0": "INJECTION"}}"#,
            )
            .unwrap();
            let labels = read_labels(dir.path()).unwrap();
            assert_eq!(labels.get(&0).map(String::as_str), Some("INJECTION"));
            assert_eq!(labels.get(&1).map(String::as_str), Some("SAFE"));

            std::fs::write(dir.path().join("config.json"), r#"{"id2label": {}}"#).unwrap();
            assert!(read_labels(dir.path()).is_err());
        }
    }
}
