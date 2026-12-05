//! `palisade tier2 install`: download, sha256-verify and cache the Tier 2 model and ONNX
//! Runtime (TS `src/cli/commands/tier2.ts`).
//!
//! Every download is streamed to a `.partial` file while it is hashed, checked against its pin,
//! and only then renamed into place (model files) or unpacked (the runtime archive, of which only
//! the pinned library files are extracted). A failure deletes what it left behind.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anstyle::{AnsiColor, Style};
use anyhow::{Context as _, bail};
use palisade_core::detection::tier2::model_cache::{
    self, MODEL_FILES, MODEL_REPO, MODEL_SHA, ModelFile, ORT_DYLIB_PATH_ENV, ORT_RELEASE,
    OrtArchive, ort_platform, resolve_cache_root, sha256_file,
};
use sha2::{Digest, Sha256};

use crate::cli::output::paint;
use crate::config::{LogLevel, init_tracing};

/// Per-file download timeout. The ONNX weights are ~700 MB, so allow a generous window.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);

const BOLD: Style = Style::new().bold();
const GRAY: Style = AnsiColor::BrightBlack.on_default();
const WHITE: Style = AnsiColor::White.on_default();
const GREEN: Style = AnsiColor::Green.on_default();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const RED: Style = AnsiColor::Red.on_default();
const BOLD_CYAN: Style = AnsiColor::Cyan.on_default().bold();

/// `palisade tier2 <command>`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The Tier 2 command.
    #[command(subcommand)]
    pub command: Tier2Command,
}

/// Tier 2 commands.
#[derive(Debug, clap::Subcommand)]
pub enum Tier2Command {
    /// Download + sha256-verify + cache the Tier 2 model into the local cache dir
    Install(InstallArgs),
}

/// Flags of `palisade tier2 install`.
#[derive(Debug, clap::Args)]
pub struct InstallArgs {
    /// Re-download even if the model is already installed
    #[arg(long)]
    pub force: bool,

    /// Override the cache root (sets PALISADE_MODELS_DIR for this run)
    #[arg(long, value_name = "path")]
    pub models_dir: Option<PathBuf>,
}

/// The ONNX Runtime archive to install for this host.
#[derive(Debug, Clone)]
pub struct RuntimeSource {
    /// Release version; the install dir is `<cache-root>/onnxruntime/<version>/`.
    pub version: String,
    /// The pinned archive.
    pub archive: OrtArchive,
}

/// Where `install` downloads from. [`Sources::pinned`] is the real one.
#[derive(Debug, Clone)]
pub struct Sources {
    /// Each model file is fetched from `<model_base_url>/<source>`.
    pub model_base_url: String,
    /// The model files and their pins.
    pub model_files: Vec<ModelFile>,
    /// Sent as a bearer token with model downloads (`HF_TOKEN`).
    pub hf_token: Option<String>,
    /// The runtime archive for this host, when one is pinned.
    pub runtime: Option<RuntimeSource>,
    /// `ORT_DYLIB_PATH`: a runtime the user supplies, used when none is pinned for this host.
    pub dylib_override: Option<PathBuf>,
}

impl Sources {
    /// The pinned model at its pinned HF commit, and the pinned runtime for this host.
    pub fn pinned() -> Self {
        let runtime = ORT_RELEASE.and_then(|release| {
            let archive = *release.archive_for(ort_platform()?)?;
            Some(RuntimeSource { version: release.version.to_owned(), archive })
        });
        Self {
            model_base_url: format!("https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_SHA}"),
            model_files: MODEL_FILES.to_vec(),
            hf_token: std::env::var("HF_TOKEN").ok().filter(|t| !t.is_empty()),
            runtime,
            dylib_override: std::env::var_os(ORT_DYLIB_PATH_ENV)
                .filter(|p| !p.is_empty())
                .map(PathBuf::from),
        }
    }
}

/// Run `palisade tier2 <command>`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let Tier2Command::Install(install_args) = args.command;
    let cache_root = install_args.models_dir.unwrap_or_else(resolve_cache_root);
    let client = reqwest::Client::builder().build().context("Could not create an HTTP client")?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let code = runtime.block_on(install(
        &client,
        &cache_root,
        install_args.force,
        &Sources::pinned(),
        &mut anstream::stdout(),
        &mut anstream::stderr(),
    ))?;
    Ok(ExitCode::from(code))
}

/// Install the model, then the runtime, under `cache_root`, writing progress to `out` and
/// failures to `err`. Returns the exit code: 0 when both are installed, 1 otherwise.
pub async fn install(
    client: &reqwest::Client,
    cache_root: &Path,
    force: bool,
    sources: &Sources,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<u8> {
    if !install_model(client, cache_root, force, sources, out, err).await? {
        return Ok(1);
    }
    let installed = match &sources.runtime {
        Some(runtime) => install_runtime(client, cache_root, force, runtime, out, err).await?,
        None => report_unpinned_runtime(sources.dylib_override.as_deref(), out, err)?,
    };
    Ok(if installed { 0 } else { 1 })
}

/// The model phase, with the TS command's messages. Files already present with the pinned
/// sha256 are kept unless `force`. On failure the whole model dir is removed, as in TS, so a
/// re-run starts clean and `serve` keeps fast-failing.
async fn install_model(
    client: &reqwest::Client,
    cache_root: &Path,
    force: bool,
    sources: &Sources,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<bool> {
    let model_dir = cache_root.join(MODEL_SHA);
    let verified: Vec<bool> = sources
        .model_files
        .iter()
        .map(|f| !force && file_matches(&model_dir.join(f.path), f.sha256))
        .collect();
    if verified.iter().all(|&v| v) {
        writeln!(
            out,
            "{}{}{}",
            paint(GREEN, "  Tier 2 model already installed at "),
            paint(BOLD, model_dir.display()),
            paint(GRAY, "  (use --force to re-download)")
        )?;
        return Ok(true);
    }

    writeln!(
        out,
        "{}{}{}",
        paint(BOLD_CYAN, "\n  Installing Tier 2 model\n"),
        paint(GRAY, format!("  {MODEL_REPO} @ {MODEL_SHA}\n")),
        paint(GRAY, format!("  -> {}\n", model_dir.display()))
    )?;
    fs::create_dir_all(&model_dir)?;

    let total = sources.model_files.len();
    for (index, (file, already)) in sources.model_files.iter().zip(verified).enumerate() {
        write!(
            out,
            "{}{}{}",
            paint(GRAY, format!("  [{}/{total}] ", index + 1)),
            paint(WHITE, file.path),
            paint(GRAY, " ... ")
        )?;
        out.flush()?;
        let result = if already {
            Ok(())
        } else {
            let url = format!("{}/{}", sources.model_base_url, file.source);
            let dest = model_dir.join(file.path);
            download_verified(client, &url, sources.hf_token.as_deref(), &dest, file).await
        };
        match result {
            Ok(()) => writeln!(out, "{}", paint(GREEN, "verified"))?,
            Err(e) => {
                writeln!(out, "{}", paint(RED, "FAILED"))?;
                writeln!(err, "{}", paint(RED, format!("  {e:#}")))?;
                let _ = fs::remove_dir_all(&model_dir);
                writeln!(
                    err,
                    "{}",
                    paint(RED, "  Removed the partial install. Tier 2 model NOT installed.")
                )?;
                return Ok(false);
            }
        }
    }

    writeln!(
        out,
        "{}{}\n",
        paint(GREEN, "\n  Tier 2 model installed at "),
        paint(BOLD, model_dir.display())
    )?;
    Ok(true)
}

/// The runtime phase: download the archive, verify its sha256, then extract only the pinned
/// library files into `<cache-root>/onnxruntime/<version>/`.
async fn install_runtime(
    client: &reqwest::Client,
    cache_root: &Path,
    force: bool,
    runtime: &RuntimeSource,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<bool> {
    let parent = cache_root.join("onnxruntime");
    let dir = parent.join(&runtime.version);
    let archive = &runtime.archive;
    let present = archive.libraries.iter().all(|lib| dir.join(file_name(lib)).is_file());
    if present && !force {
        writeln!(
            out,
            "{}{}",
            paint(GREEN, format!("  ONNX Runtime {} already installed at ", runtime.version)),
            paint(BOLD, dir.display())
        )?;
        return Ok(true);
    }

    writeln!(
        out,
        "{}{}",
        paint(BOLD_CYAN, format!("\n  Installing ONNX Runtime {}\n", runtime.version)),
        paint(GRAY, format!("  {} ({})\n  -> {}\n", archive.url, archive.platform, dir.display()))
    )?;
    write!(out, "  {}{}", paint(WHITE, file_name(archive.url)), paint(GRAY, " ... "))?;
    out.flush()?;

    fs::create_dir_all(&parent)?;
    let download = parent.join(file_name(archive.url));
    let pin =
        ModelFile { path: file_name(archive.url), source: archive.url, sha256: archive.sha256 };
    let result = download_to_partial(client, archive.url, None, &download, &pin)
        .await
        .and_then(|partial| extract_libraries(&partial, archive, &dir));
    // The verified archive is only a source for extraction; never keep it.
    let _ = fs::remove_file(partial_path(&download));

    match result {
        Ok(()) => {
            writeln!(out, "{}", paint(GREEN, "verified"))?;
            writeln!(
                out,
                "{}{}\n",
                paint(GREEN, "\n  ONNX Runtime installed at "),
                paint(BOLD, dir.display())
            )?;
            Ok(true)
        }
        Err(e) => {
            writeln!(out, "{}", paint(RED, "FAILED"))?;
            writeln!(err, "{}", paint(RED, format!("  {e:#}")))?;
            writeln!(
                err,
                "{}",
                paint(RED, "  Removed the partial download. ONNX Runtime NOT installed.")
            )?;
            Ok(false)
        }
    }
}

/// No runtime is pinned for this host: fine when the user supplies one through `ORT_DYLIB_PATH`.
fn report_unpinned_runtime(
    dylib_override: Option<&Path>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<bool> {
    let platform = ort_platform().unwrap_or("this platform");
    if let Some(path) = dylib_override.filter(|p| !p.is_file()) {
        writeln!(
            err,
            "{}",
            paint(
                RED,
                format!(
                    "  No pinned ONNX Runtime download for {platform}, and {ORT_DYLIB_PATH_ENV} \
                     ({}) is not a file.",
                    path.display()
                )
            )
        )?;
        return Ok(false);
    }
    if let Some(path) = dylib_override {
        writeln!(
            out,
            "{}",
            paint(
                YELLOW,
                format!(
                    "  No pinned ONNX Runtime download for {platform}; Tier 2 loads \
                     {ORT_DYLIB_PATH_ENV} ({})",
                    path.display()
                )
            )
        )?;
        return Ok(true);
    }
    writeln!(
        err,
        "{}",
        paint(
            RED,
            format!(
                "  No pinned ONNX Runtime download for {platform}. Set {ORT_DYLIB_PATH_ENV} to an \
                 ONNX Runtime library (1.17 or newer) to use Tier 2."
            )
        )
    )?;
    Ok(false)
}

/// True when `path` exists and its sha256 is `sha256`.
fn file_matches(path: &Path, sha256: &str) -> bool {
    path.is_file() && sha256_file(path).is_ok_and(|actual| actual == sha256.to_ascii_lowercase())
}

/// The last `/`-separated segment of a URL or archive entry path.
fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Where `dest` is written before it is verified: `.<name>.partial` beside it.
fn partial_path(dest: &Path) -> PathBuf {
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    dest.with_file_name(format!(".{name}.partial"))
}

/// Download `url` to `dest`, verifying it against `pin`; `dest` only ever holds verified bytes.
async fn download_verified(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    dest: &Path,
    pin: &ModelFile,
) -> anyhow::Result<()> {
    let partial = download_to_partial(client, url, token, dest, pin).await?;
    fs::rename(&partial, dest).inspect_err(|_| {
        let _ = fs::remove_file(&partial);
    })?;
    Ok(())
}

/// Stream `url` into `dest`'s partial file while hashing it. Returns the partial file when its
/// sha256 matches `pin`; otherwise deletes it and fails. This is the integrity gate: nothing
/// unverified is ever renamed into place or unpacked.
async fn download_to_partial(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    dest: &Path,
    pin: &ModelFile,
) -> anyhow::Result<PathBuf> {
    let partial = partial_path(dest);
    let result = async {
        let mut request = client.get(url).timeout(DOWNLOAD_TIMEOUT);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let mut response = request.send().await?;
        if !response.status().is_success() {
            bail!("HTTP {} fetching {}", response.status().as_u16(), pin.source);
        }
        if let Some(parent) = partial.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = File::create(&partial)?;
        let mut hasher = Sha256::new();
        while let Some(chunk) = response.chunk().await? {
            hasher.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        if model_cache::hex(&hasher.finalize()) != pin.sha256.to_ascii_lowercase() {
            bail!("sha256 mismatch for {} (expected {})", pin.path, pin.sha256);
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => Ok(partial),
        Err(e) => {
            let _ = fs::remove_file(&partial);
            Err(e)
        }
    }
}

/// Extract the pinned library files of a verified archive into `dir`, flat, by file name. Each
/// is written to a partial file first; all are renamed only once every one was found. Entry
/// names come from the pin, never from the archive, so the archive cannot write elsewhere.
fn extract_libraries(archive_path: &Path, archive: &OrtArchive, dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir)?;
    let partials: Vec<PathBuf> =
        archive.libraries.iter().map(|lib| partial_path(&dir.join(file_name(lib)))).collect();
    let result = (|| -> anyhow::Result<()> {
        let mut found = vec![false; archive.libraries.len()];
        // A `.nupkg` (the pinned NuGet package) is a zip.
        if archive.url.ends_with(".zip") || archive.url.ends_with(".nupkg") {
            let mut zip = zip::ZipArchive::new(File::open(archive_path)?)?;
            for (i, lib) in archive.libraries.iter().enumerate() {
                let mut entry =
                    zip.by_name(lib).with_context(|| format!("archive has no {lib}"))?;
                io::copy(&mut entry, &mut File::create(&partials[i])?)?;
                found[i] = true;
            }
        } else if archive.url.ends_with(".tgz") || archive.url.ends_with(".tar.gz") {
            let gz = flate2::read::GzDecoder::new(File::open(archive_path)?);
            let mut tar = tar::Archive::new(gz);
            for entry in tar.entries()? {
                let mut entry = entry?;
                if !entry.header().entry_type().is_file() {
                    continue;
                }
                let path = entry.path_bytes().into_owned();
                let wanted = archive.libraries.iter().position(|lib| lib.as_bytes() == path);
                if let Some(i) = wanted {
                    io::copy(&mut entry, &mut File::create(&partials[i])?)?;
                    found[i] = true;
                }
            }
        } else {
            bail!("unsupported archive format: {}", archive.url);
        }
        if let Some(i) = found.iter().position(|&f| !f) {
            bail!("archive has no {}", archive.libraries[i]);
        }
        for (partial, lib) in partials.iter().zip(archive.libraries) {
            fs::rename(partial, dir.join(file_name(lib)))?;
        }
        Ok(())
    })();
    if result.is_err() {
        for partial in &partials {
            let _ = fs::remove_file(partial);
        }
        // Leave no empty install dir behind (a no-op when it holds an older install).
        let _ = fs::remove_dir(dir);
    }
    result
}
