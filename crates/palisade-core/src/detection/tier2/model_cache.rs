//! Tier 2 model cache: pure path / fs / hashing logic, no ML code (D20).
//!
//! Owns the cross-platform cache-root resolution, the install-presence check, the network-free
//! sha256 tamper check, the pinned model identity (commit sha + per-file digests) and the ONNX
//! Runtime pin. `palisade tier2 install` (a thin network shell) and the `serve` fast-fail both
//! build on these, so the verifiable integrity logic stays unit-tested without a 700 MB download.
//!
//! Reproducibility (D21): the model is pinned to a concrete HF commit sha, NOT the mutable `main`
//! branch, and every downloaded file is verified against a recorded sha256 before it is trusted.
//! The same sha and digests are mirrored in `docs/model-provenance.md`.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The chosen Tier 2 model repo (FOUND-03 bake-off winner; Apache-2.0; INJECTION = label 1).
pub const MODEL_REPO: &str = "protectai/deberta-v3-base-prompt-injection-v2";

/// The PINNED HF commit sha the model is installed from, never the mutable `main` ref (D21). The
/// cache subdir name is this constant, never user input, so there is no path-traversal surface.
pub const MODEL_SHA: &str = "e6535ca4ce3ba852083e75ec585d7c8aeb4be4c5";

/// One required model file, pinned to its sha256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelFile {
    /// Path under the installed model dir (what [`is_installed`] sees).
    pub path: &'static str,
    /// Path within the HF repo, fetched from `resolve/<MODEL_SHA>/<source>`.
    pub source: &'static str,
    /// Pinned sha256 (lowercase hex) of the file's bytes.
    pub sha256: &'static str,
}

/// The per-file sha256 pins (the tamper gate). The repo ships a self-contained `onnx/` directory;
/// the install lays the tokenizer/config JSON at the model-dir root and the weights under `onnx/`.
/// `onnx/model.onnx` and `config.json` are the two [`is_installed`] gates. The two LFS files
/// (`onnx/model.onnx`, `onnx/spm.model`) match their HF `lfs.oid` sha256.
pub const MODEL_FILES: &[ModelFile] = &[
    ModelFile {
        path: "config.json",
        source: "onnx/config.json",
        sha256: "3093743035223c46b1497a72e939e56fa0a50afbd7bafbf7eb8aad060b8d23f8",
    },
    ModelFile {
        path: "tokenizer.json",
        source: "onnx/tokenizer.json",
        sha256: "752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f",
    },
    ModelFile {
        path: "tokenizer_config.json",
        source: "onnx/tokenizer_config.json",
        sha256: "77d3dd1a9c30397a06545251ed9274bd92e4a85feb98497eeed50c920f962274",
    },
    ModelFile {
        path: "special_tokens_map.json",
        source: "onnx/special_tokens_map.json",
        sha256: "b2f1b2f15f29a6b6d9d6ea4eca1675d2c231a71477f151d48f79cc83a625ba21",
    },
    ModelFile {
        path: "added_tokens.json",
        source: "onnx/added_tokens.json",
        sha256: "dc046d04c9b0ada7ae6f1dc89c465801799acdf0c9a6aab8c15a1b2d5ca4e91f",
    },
    ModelFile {
        path: "spm.model",
        source: "onnx/spm.model",
        sha256: "c679fbf93643d19aab7ee10c0b99e460bdbc02fedf34b92b05af343b4af586fd",
    },
    ModelFile {
        path: "onnx/model.onnx",
        source: "onnx/model.onnx",
        sha256: "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c",
    },
];

/// A pinned ONNX Runtime release: the version and one archive per supported platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrtRelease {
    /// Release version, e.g. `1.21.0`; the install dir is `<cache-root>/onnxruntime/<version>/`.
    pub version: &'static str,
    /// One archive per platform.
    pub archives: &'static [OrtArchive],
}

/// One platform's ONNX Runtime archive (`.zip` or `.nupkg`, or `.tgz` / `.tar.gz`), pinned to its
/// sha256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrtArchive {
    /// Platform key as [`ort_platform`] names it, e.g. `win-x64`.
    pub platform: &'static str,
    /// Download URL; its suffix selects the archive format.
    pub url: &'static str,
    /// Pinned sha256 (lowercase hex) of the archive, verified before anything is extracted.
    pub sha256: &'static str,
    /// Archive entry paths of the runtime library files to extract. Each is installed flat, by
    /// file name, in the version dir; nothing else in the archive is extracted.
    pub libraries: &'static [&'static str],
    /// File name of the library to load (one of `libraries`).
    pub dylib: &'static str,
}

/// The ONNX Runtime release `palisade tier2 install` fetches: 1.21.0, the runtime that produced
/// `testdata/golden/tier2.jsonl`, from Microsoft's `Microsoft.ML.OnnxRuntime` NuGet package
/// (published 2025-03-07, author-signed by Microsoft Corporation). One package (a zip) carries the
/// CPU library of every supported platform, so all five pins share its URL and sha256. NuGet
/// replaced the `microsoft/onnxruntime` GitHub release assets, which have answered 404 (releases
/// and API included) since 2026-11-17; this version predates that. See `docs/model-provenance.md`.
pub const ORT_RELEASE: Option<OrtRelease> = Some(OrtRelease {
    version: "1.21.0",
    archives: &[
        OrtArchive {
            platform: "win-x64",
            url: ORT_NUPKG_URL,
            sha256: ORT_NUPKG_SHA256,
            libraries: &[
                "runtimes/win-x64/native/onnxruntime.dll",
                "runtimes/win-x64/native/onnxruntime_providers_shared.dll",
            ],
            dylib: "onnxruntime.dll",
        },
        OrtArchive {
            platform: "linux-x64",
            url: ORT_NUPKG_URL,
            sha256: ORT_NUPKG_SHA256,
            libraries: &["runtimes/linux-x64/native/libonnxruntime.so"],
            dylib: "libonnxruntime.so",
        },
        OrtArchive {
            platform: "linux-aarch64",
            url: ORT_NUPKG_URL,
            sha256: ORT_NUPKG_SHA256,
            libraries: &["runtimes/linux-arm64/native/libonnxruntime.so"],
            dylib: "libonnxruntime.so",
        },
        OrtArchive {
            platform: "osx-arm64",
            url: ORT_NUPKG_URL,
            sha256: ORT_NUPKG_SHA256,
            libraries: &["runtimes/osx-arm64/native/libonnxruntime.dylib"],
            dylib: "libonnxruntime.dylib",
        },
        OrtArchive {
            platform: "osx-x86_64",
            url: ORT_NUPKG_URL,
            sha256: ORT_NUPKG_SHA256,
            libraries: &["runtimes/osx-x64/native/libonnxruntime.dylib"],
            dylib: "libonnxruntime.dylib",
        },
    ],
});

/// `Microsoft.ML.OnnxRuntime` 1.21.0 on nuget.org (120110707 bytes; catalog SHA512 packageHash
/// `PddxGk16sCyK0BudOE9OPo/ep9iPjq1RXPP+BSc29joQSyFo+ZzrDk3QrrcOYZw1aubdsdE/WMF7A+Kn/XoaHg==`).
const ORT_NUPKG_URL: &str = "https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/1.21.0/microsoft.ml.onnxruntime.1.21.0.nupkg";

/// sha256 of [`ORT_NUPKG_URL`]'s bytes, computed from a download whose SHA512 matched the catalog.
const ORT_NUPKG_SHA256: &str = "359b4782cfa2e288e6c4bbb9da1c231b085fb8e0d149faf8c3c843f54576559b";

/// The environment variable that points at the ONNX Runtime library to load, overriding the cache.
pub const ORT_DYLIB_PATH_ENV: &str = "ORT_DYLIB_PATH";

/// The ONNX Runtime platform key of the host (`win-x64`, `linux-x64`, `linux-aarch64`,
/// `osx-arm64`, `osx-x86_64`), or `None` for a platform without official builds.
pub fn ort_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("win-x64"),
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-aarch64"),
        ("macos", "aarch64") => Some("osx-arm64"),
        ("macos", "x86_64") => Some("osx-x86_64"),
        _ => None,
    }
}

impl OrtRelease {
    /// The archive for `platform`, if this release pins one.
    pub fn archive_for(&self, platform: &str) -> Option<&'static OrtArchive> {
        self.archives.iter().find(|a| a.platform == platform)
    }

    /// Where this release installs under `cache_root`: `<cache-root>/onnxruntime/<version>`.
    pub fn install_dir(&self, cache_root: &Path) -> PathBuf {
        cache_root.join("onnxruntime").join(self.version)
    }
}

/// The ONNX Runtime library Tier 2 loads: `ORT_DYLIB_PATH` when set and non-empty, else the
/// pinned release installed under `cache_root`, if present. `None` when neither exists.
pub fn ort_dylib_path(cache_root: &Path) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(ORT_DYLIB_PATH_ENV).filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    let release = ORT_RELEASE?;
    let archive = release.archive_for(ort_platform()?)?;
    Some(release.install_dir(cache_root).join(archive.dylib)).filter(|p| p.is_file())
}

/// Resolve the cross-platform cache ROOT for installed models from the environment. Precedence
/// (highest first):
///   1. `PALISADE_MODELS_DIR`, returned verbatim.
///   2. `XDG_CACHE_HOME` → `<xdg>/palisade/models`.
///   3. `<home>/.cache/palisade/models` (on Windows `C:\Users\<u>\.cache\...`).
pub fn resolve_cache_root() -> PathBuf {
    cache_root_from(|key| std::env::var_os(key), std::env::home_dir())
}

/// [`resolve_cache_root`] over an explicit environment lookup and home dir. Empty values count
/// as unset.
pub fn cache_root_from(env: impl Fn(&str) -> Option<OsString>, home: Option<PathBuf>) -> PathBuf {
    let var = |key| env(key).filter(|v| !v.is_empty());
    if let Some(dir) = var("PALISADE_MODELS_DIR") {
        return PathBuf::from(dir);
    }
    let base = var("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.unwrap_or_default().join(".cache"));
    base.join("palisade").join("models")
}

/// The install directory for a commit sha: `<cache-root>/<sha>`.
pub fn model_dir_for(sha: &str) -> PathBuf {
    resolve_cache_root().join(sha)
}

/// True only when the pinned model for `sha` is installed under the cache root (see
/// [`model_files_present`]).
pub fn is_installed(sha: &str) -> bool {
    model_files_present(&model_dir_for(sha))
}

/// True only when `dir` holds BOTH the ONNX weights (`onnx/model.onnx`) AND `config.json`, the
/// minimal set the classifier needs and the `serve` fast-fail keys off. A partial install (only
/// one present) reads as not installed so the operator re-runs `install`.
pub fn model_files_present(dir: &Path) -> bool {
    dir.join("onnx").join("model.onnx").is_file() && dir.join("config.json").is_file()
}

/// Lowercase hex sha256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Lowercase hex sha256 of a file's contents, read in chunks.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The pure, network-free, fs-free sha256 tamper check: true iff `sha256(buf)` equals
/// `expected_sha256` (case-insensitive hex). The integrity gate for every Tier 2 download.
pub fn verify_hash(buf: &[u8], expected_sha256: &str) -> bool {
    sha256_hex(buf) == expected_sha256.to_ascii_lowercase()
}

/// The HF `resolve` URL for a repo-relative source path at the pinned commit.
pub fn resolve_url(source: &str) -> String {
    format!("https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_SHA}/{source}")
}
