// Ported from: test/unit/cli/tier2-install.test.ts
//! `palisade tier2 install`: the sha256 tamper gate, the pinned URLs, the command's flags, and
//! the install itself against a local mock server (model files plus a runtime archive): verified
//! files are skipped, a tampered download fails without extracting or leaving a partial file.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, Uri};
use axum::response::IntoResponse;
use clap::CommandFactory;
use palisade::cli::Cli;
use palisade::cli::tier2::{RuntimeSource, Sources, install};
use palisade_core::detection::tier2::model_cache::{
    MODEL_FILES, MODEL_REPO, MODEL_SHA, ModelFile, ORT_RELEASE, OrtArchive, model_files_present,
    ort_platform, resolve_url, sha256_hex, verify_hash,
};

const VERSION: &str = "1.99.0";

/// A local HTTP server serving `files` by path and recording every requested path.
struct MockServer {
    base: String,
    requests: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    async fn start(files: HashMap<String, Vec<u8>>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (files, seen) = (Arc::new(files), requests.clone());
        let app = axum::Router::new().fallback(move |uri: Uri| {
            let (files, seen) = (files.clone(), seen.clone());
            async move {
                seen.lock().unwrap().push(uri.path().to_owned());
                match files.get(uri.path()) {
                    Some(body) => (StatusCode::OK, body.clone()).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
        });
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { base, requests, task }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn leak(s: String) -> &'static str {
    s.leak()
}

fn model_content(file: &ModelFile) -> Vec<u8> {
    format!("fake contents of {}", file.path).into_bytes()
}

/// The real model file layout, pinned to the fake contents the mock server serves.
fn model_files() -> Vec<ModelFile> {
    MODEL_FILES
        .iter()
        .map(|f| ModelFile { sha256: leak(sha256_hex(&model_content(f))), ..*f })
        .collect()
}

/// Runtime archive entries: two libraries to extract and a header that must stay in the archive.
const ZIP_ENTRIES: [(&str, &[u8]); 3] = [
    ("onnxruntime-win-x64-1.99.0/lib/onnxruntime.dll", b"fake onnxruntime.dll"),
    ("onnxruntime-win-x64-1.99.0/lib/onnxruntime_providers_shared.dll", b"fake providers dll"),
    ("onnxruntime-win-x64-1.99.0/include/onnxruntime_c_api.h", b"fake header"),
];

fn zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in entries {
        zip.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn tgz_archive() -> Vec<u8> {
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gz);
    let mut add = |path: &str, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, path, data).unwrap();
    };
    add("onnxruntime-linux-x64-1.99.0/lib/libonnxruntime.so.1.99.0", b"fake shared object");
    add("onnxruntime-linux-x64-1.99.0/include/onnxruntime_c_api.h", b"fake header");
    let mut link = tar::Header::new_gnu();
    link.set_entry_type(tar::EntryType::Symlink);
    link.set_size(0);
    tar.append_link(
        &mut link,
        "onnxruntime-linux-x64-1.99.0/lib/libonnxruntime.so",
        "libonnxruntime.so.1.99.0",
    )
    .unwrap();
    tar.into_inner().unwrap().finish().unwrap()
}

fn zip_runtime(base: &str, archive: &[u8]) -> RuntimeSource {
    RuntimeSource {
        version: VERSION.to_owned(),
        archive: OrtArchive {
            platform: "win-x64",
            url: leak(format!("{base}/ort/onnxruntime-win-x64-{VERSION}.zip")),
            sha256: leak(sha256_hex(archive)),
            libraries: &[
                "onnxruntime-win-x64-1.99.0/lib/onnxruntime.dll",
                "onnxruntime-win-x64-1.99.0/lib/onnxruntime_providers_shared.dll",
            ],
            dylib: "onnxruntime.dll",
        },
    }
}

/// Mock-server files: every model file under `/model/<source>`, plus `extra`.
fn server_files(extra: &[(&str, Vec<u8>)]) -> HashMap<String, Vec<u8>> {
    let mut files: HashMap<String, Vec<u8>> =
        MODEL_FILES.iter().map(|f| (format!("/model/{}", f.source), model_content(f))).collect();
    files.extend(extra.iter().map(|(path, body)| ((*path).to_owned(), body.clone())));
    files
}

fn sources(server: &MockServer, runtime: Option<RuntimeSource>) -> Sources {
    Sources {
        model_base_url: format!("{}/model", server.base),
        model_files: model_files(),
        hf_token: None,
        runtime,
        dylib_override: None,
    }
}

struct Run {
    code: u8,
    out: String,
    err: String,
}

async fn run(root: &Path, force: bool, sources: &Sources) -> Run {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = install(&client, root, force, sources, &mut out, &mut err).await.unwrap();
    Run {
        code,
        out: String::from_utf8_lossy(&out).into_owned(),
        err: String::from_utf8_lossy(&err).into_owned(),
    }
}

/// Every file under `dir`, as `/`-separated paths relative to it.
fn files_under(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.push(rel);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

fn model_dir(root: &Path) -> PathBuf {
    root.join(MODEL_SHA)
}

fn runtime_dir(root: &Path) -> PathBuf {
    root.join("onnxruntime").join(VERSION)
}

mod verify_hash_tamper_gate {
    use super::*;

    /// sha256("palisade").
    const SHA: &str = "31bcf00e541432c9fa66278f0606407d5114079c8ecb5908d9397df51a64438c";

    #[test]
    fn verify_hash_returns_true_when_the_buffer_matches_the_pin() {
        assert!(verify_hash(b"palisade", SHA));
    }

    #[test]
    fn verify_hash_returns_false_when_the_buffer_is_corrupted() {
        assert!(!verify_hash(b"palisadE", SHA));
    }
}

mod pinned_commit_url_build {
    use super::*;

    #[test]
    fn builds_the_resolve_url_against_the_pinned_model_sha_never_main() {
        let url = resolve_url("onnx/model.onnx");
        assert_eq!(
            url,
            format!("https://huggingface.co/{MODEL_REPO}/resolve/{MODEL_SHA}/onnx/model.onnx")
        );
        assert!(!url.contains("/main/"));
        assert!(MODEL_SHA.len() == 40 && MODEL_SHA.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn every_model_files_source_resolves_under_the_pinned_commit() {
        let pinned = Sources::pinned();
        for f in MODEL_FILES {
            assert!(resolve_url(f.source).contains(&format!("/resolve/{MODEL_SHA}/")));
            // The install downloads exactly these URLs.
            assert_eq!(format!("{}/{}", pinned.model_base_url, f.source), resolve_url(f.source));
        }
        assert_eq!(pinned.model_files, MODEL_FILES);
    }

    #[test]
    fn the_install_fetches_the_pinned_runtime_for_this_host() {
        let Some(platform) = ort_platform() else { return };
        let release = ORT_RELEASE.expect("an ONNX Runtime release is pinned");
        let runtime = Sources::pinned().runtime.expect("a runtime archive for this host");
        assert_eq!(runtime.version, release.version);
        assert_eq!(runtime.archive.platform, platform);
        assert_eq!(Some(&runtime.archive), release.archive_for(platform));
    }
}

mod command_registration {
    use super::*;

    #[test]
    fn is_a_tier2_command_exposing_an_install_subcommand() {
        let cli = Cli::command();
        let tier2 = cli.find_subcommand("tier2").expect("tier2 command");
        let subcommands: Vec<&str> = tier2.get_subcommands().map(|c| c.get_name()).collect();
        assert!(subcommands.contains(&"install"), "{subcommands:?}");
    }

    #[test]
    fn install_exposes_force_and_models_dir_options() {
        let cli = Cli::command();
        let install = cli.find_subcommand("tier2").and_then(|t| t.find_subcommand("install"));
        let flags: Vec<&str> =
            install.unwrap().get_arguments().filter_map(|a| a.get_long()).collect();
        assert!(flags.contains(&"force"), "{flags:?}");
        assert!(flags.contains(&"models-dir"), "{flags:?}");
    }
}

mod install_from_a_mock_server {
    use super::*;

    #[tokio::test]
    async fn installs_the_verified_model_and_only_the_runtime_libraries_from_a_zip() {
        let archive = zip_archive(&ZIP_ENTRIES);
        let server = MockServer::start(server_files(&[(
            "/ort/onnxruntime-win-x64-1.99.0.zip",
            archive.clone(),
        )]))
        .await;
        let root = tempfile::tempdir().unwrap();
        let sources = sources(&server, Some(zip_runtime(&server.base, &archive)));

        let run = run(root.path(), false, &sources).await;
        assert_eq!(run.code, 0, "{}{}", run.out, run.err);
        assert!(run.out.contains("Tier 2 model installed at "), "{}", run.out);
        assert!(run.out.contains("ONNX Runtime installed at "), "{}", run.out);

        assert!(model_files_present(&model_dir(root.path())));
        for f in MODEL_FILES {
            let installed = std::fs::read(model_dir(root.path()).join(f.path)).unwrap();
            assert_eq!(installed, model_content(f), "{}", f.path);
        }
        assert_eq!(
            files_under(&root.path().join("onnxruntime")),
            [
                format!("{VERSION}/onnxruntime.dll"),
                format!("{VERSION}/onnxruntime_providers_shared.dll")
            ]
        );
        assert_eq!(
            std::fs::read(runtime_dir(root.path()).join("onnxruntime.dll")).unwrap(),
            b"fake onnxruntime.dll"
        );
        assert!(files_under(root.path()).iter().all(|f| !f.ends_with(".partial")));
    }

    #[tokio::test]
    async fn installs_only_the_regular_library_file_from_a_tar_gz() {
        let archive = tgz_archive();
        let server = MockServer::start(server_files(&[(
            "/ort/onnxruntime-linux-x64-1.99.0.tgz",
            archive.clone(),
        )]))
        .await;
        let runtime = RuntimeSource {
            version: VERSION.to_owned(),
            archive: OrtArchive {
                platform: "linux-x64",
                url: leak(format!("{}/ort/onnxruntime-linux-x64-{VERSION}.tgz", server.base)),
                sha256: leak(sha256_hex(&archive)),
                libraries: &["onnxruntime-linux-x64-1.99.0/lib/libonnxruntime.so.1.99.0"],
                dylib: "libonnxruntime.so.1.99.0",
            },
        };
        let root = tempfile::tempdir().unwrap();

        let run = run(root.path(), false, &sources(&server, Some(runtime))).await;
        assert_eq!(run.code, 0, "{}{}", run.out, run.err);
        assert_eq!(
            files_under(&root.path().join("onnxruntime")),
            [format!("{VERSION}/libonnxruntime.so.1.99.0")]
        );
        let lib = std::fs::read(runtime_dir(root.path()).join("libonnxruntime.so.1.99.0")).unwrap();
        assert_eq!(lib, b"fake shared object");
    }

    /// The pinned runtime is Microsoft's NuGet package, a zip holding every platform's library.
    #[tokio::test]
    async fn installs_only_the_host_libraries_from_a_nupkg() {
        let archive = zip_archive(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("Microsoft.ML.OnnxRuntime.nuspec", b"<package/>"),
            ("runtimes/linux-x64/native/libonnxruntime.so", b"fake linux library"),
            ("runtimes/win-x64/native/onnxruntime.dll", b"fake nuget onnxruntime.dll"),
            ("runtimes/win-x64/native/onnxruntime.lib", b"fake import library"),
            ("runtimes/win-x64/native/onnxruntime_providers_shared.dll", b"fake providers dll"),
            (".signature.p7s", b"fake signature"),
        ]);
        let url_path = format!("/ort/microsoft.ml.onnxruntime.{VERSION}.nupkg");
        let server = MockServer::start(server_files(&[(&url_path, archive.clone())])).await;
        let runtime = RuntimeSource {
            version: VERSION.to_owned(),
            archive: OrtArchive {
                platform: "win-x64",
                url: leak(format!("{}{url_path}", server.base)),
                sha256: leak(sha256_hex(&archive)),
                libraries: &[
                    "runtimes/win-x64/native/onnxruntime.dll",
                    "runtimes/win-x64/native/onnxruntime_providers_shared.dll",
                ],
                dylib: "onnxruntime.dll",
            },
        };
        let root = tempfile::tempdir().unwrap();

        let run = run(root.path(), false, &sources(&server, Some(runtime))).await;
        assert_eq!(run.code, 0, "{}{}", run.out, run.err);
        assert!(run.out.contains("ONNX Runtime installed at "), "{}", run.out);
        assert_eq!(
            files_under(&root.path().join("onnxruntime")),
            [
                format!("{VERSION}/onnxruntime.dll"),
                format!("{VERSION}/onnxruntime_providers_shared.dll")
            ]
        );
        assert_eq!(
            std::fs::read(runtime_dir(root.path()).join("onnxruntime.dll")).unwrap(),
            b"fake nuget onnxruntime.dll"
        );
    }

    #[tokio::test]
    async fn a_second_run_skips_verified_files_without_downloading() {
        let archive = zip_archive(&ZIP_ENTRIES);
        let server = MockServer::start(server_files(&[(
            "/ort/onnxruntime-win-x64-1.99.0.zip",
            archive.clone(),
        )]))
        .await;
        let root = tempfile::tempdir().unwrap();
        let sources = sources(&server, Some(zip_runtime(&server.base, &archive)));
        assert_eq!(run(root.path(), false, &sources).await.code, 0);
        let first = server.requests().len();
        assert_eq!(first, MODEL_FILES.len() + 1);

        let again = run(root.path(), false, &sources).await;
        assert_eq!(again.code, 0, "{}{}", again.out, again.err);
        assert_eq!(server.requests().len(), first, "nothing is downloaded again");
        assert!(again.out.contains("Tier 2 model already installed at "), "{}", again.out);
        assert!(again.out.contains("(use --force to re-download)"), "{}", again.out);
        assert!(
            again.out.contains(&format!("ONNX Runtime {VERSION} already installed at ")),
            "{}",
            again.out
        );
    }

    #[tokio::test]
    async fn force_downloads_everything_again() {
        let archive = zip_archive(&ZIP_ENTRIES);
        let server = MockServer::start(server_files(&[(
            "/ort/onnxruntime-win-x64-1.99.0.zip",
            archive.clone(),
        )]))
        .await;
        let root = tempfile::tempdir().unwrap();
        let sources = sources(&server, Some(zip_runtime(&server.base, &archive)));
        assert_eq!(run(root.path(), false, &sources).await.code, 0);
        assert_eq!(run(root.path(), true, &sources).await.code, 0);
        assert_eq!(server.requests().len(), 2 * (MODEL_FILES.len() + 1));
    }

    #[tokio::test]
    async fn re_downloads_only_a_file_that_fails_verification() {
        let server = MockServer::start(server_files(&[])).await;
        let root = tempfile::tempdir().unwrap();
        let sources = sources(&server, None);
        assert_eq!(run(root.path(), false, &sources).await.code, 1, "no runtime is pinned here");
        std::fs::write(model_dir(root.path()).join("tokenizer.json"), "tampered on disk").unwrap();
        let before = server.requests().len();

        let again = run(root.path(), false, &sources).await;
        assert_eq!(server.requests()[before..], ["/model/onnx/tokenizer.json".to_owned()]);
        assert!(again.out.contains("Installing Tier 2 model"), "{}", again.out);
        let tokenizer = std::fs::read(model_dir(root.path()).join("tokenizer.json")).unwrap();
        assert_eq!(tokenizer, model_content(&MODEL_FILES[1]));
    }

    #[tokio::test]
    async fn a_model_file_with_the_wrong_sha256_fails_and_removes_the_partial_install() {
        let mut files = server_files(&[]);
        files.insert("/model/onnx/model.onnx".to_owned(), b"tampered weights".to_vec());
        let server = MockServer::start(files).await;
        let root = tempfile::tempdir().unwrap();

        let run = run(root.path(), false, &sources(&server, None)).await;
        assert_eq!(run.code, 1);
        assert!(run.out.contains("FAILED"), "{}", run.out);
        assert!(run.err.contains("sha256 mismatch for onnx/model.onnx (expected "), "{}", run.err);
        assert!(
            run.err.contains("Removed the partial install. Tier 2 model NOT installed."),
            "{}",
            run.err
        );
        assert!(!model_dir(root.path()).exists());
        assert_eq!(files_under(root.path()), Vec::<String>::new());
        assert!(server.requests().iter().all(|p| p.starts_with("/model/")), "no runtime download");
    }

    #[tokio::test]
    async fn an_archive_with_the_wrong_sha256_fails_extracts_nothing_and_leaves_no_partial_file() {
        let archive = zip_archive(&ZIP_ENTRIES);
        let tampered = zip_archive(&[("onnxruntime-win-x64-1.99.0/lib/onnxruntime.dll", b"evil")]);
        let server =
            MockServer::start(server_files(&[("/ort/onnxruntime-win-x64-1.99.0.zip", tampered)]))
                .await;
        let root = tempfile::tempdir().unwrap();

        let run =
            run(root.path(), false, &sources(&server, Some(zip_runtime(&server.base, &archive))))
                .await;
        assert_eq!(run.code, 1);
        assert!(
            run.err.contains("sha256 mismatch for onnxruntime-win-x64-1.99.0.zip"),
            "{}",
            run.err
        );
        assert!(run.err.contains("ONNX Runtime NOT installed."), "{}", run.err);
        assert!(!runtime_dir(root.path()).exists(), "nothing is extracted");
        assert_eq!(
            files_under(&root.path().join("onnxruntime")),
            Vec::<String>::new(),
            "no partial file"
        );
        assert!(model_files_present(&model_dir(root.path())), "the verified model stays installed");
    }

    #[tokio::test]
    async fn an_archive_missing_a_pinned_library_fails_and_leaves_nothing() {
        let archive = zip_archive(&ZIP_ENTRIES[..1]);
        let server = MockServer::start(server_files(&[(
            "/ort/onnxruntime-win-x64-1.99.0.zip",
            archive.clone(),
        )]))
        .await;
        let root = tempfile::tempdir().unwrap();

        let run =
            run(root.path(), false, &sources(&server, Some(zip_runtime(&server.base, &archive))))
                .await;
        assert_eq!(run.code, 1);
        assert!(run.err.contains("onnxruntime_providers_shared.dll"), "{}", run.err);
        assert!(!runtime_dir(root.path()).exists());
        assert_eq!(files_under(&root.path().join("onnxruntime")), Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_http_error_fails_with_its_status() {
        let mut files = server_files(&[]);
        files.remove("/model/onnx/config.json");
        let server = MockServer::start(files).await;
        let root = tempfile::tempdir().unwrap();

        let run = run(root.path(), false, &sources(&server, None)).await;
        assert_eq!(run.code, 1);
        assert!(run.err.contains("HTTP 404 fetching onnx/config.json"), "{}", run.err);
        assert!(!model_dir(root.path()).exists());
    }

    #[tokio::test]
    async fn without_a_pinned_runtime_the_install_needs_ort_dylib_path() {
        let server = MockServer::start(server_files(&[])).await;
        let root = tempfile::tempdir().unwrap();

        let missing = run(root.path(), false, &sources(&server, None)).await;
        assert_eq!(missing.code, 1);
        assert!(missing.err.contains("Set ORT_DYLIB_PATH"), "{}", missing.err);

        let absent = Sources {
            dylib_override: Some(root.path().join("no-such-onnxruntime.dll")),
            ..sources(&server, None)
        };
        let dangling = run(root.path(), false, &absent).await;
        assert_eq!(dangling.code, 1, "a path that does not exist is no runtime");
        assert!(dangling.err.contains("ORT_DYLIB_PATH"), "{}", dangling.err);

        let library = root.path().join("onnxruntime.dll");
        std::fs::write(&library, b"a runtime library").unwrap();
        let supplied = Sources { dylib_override: Some(library), ..sources(&server, None) };
        let run = run(root.path(), false, &supplied).await;
        assert_eq!(run.code, 0, "{}{}", run.out, run.err);
        assert!(run.out.contains("Tier 2 loads ORT_DYLIB_PATH"), "{}", run.out);
    }
}
