//! `palisade scan`: scan a directory for prompt injection patterns (TS
//! `src/cli/commands/scan.ts`). Exits 1 when any file is blocked.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use palisade_core::{
    DetectionEngine, DetectionResult, ExtractedText, VerdictAction, default_policy, load_policy,
};
use serde::Serialize;

use super::OutputFormat;
use super::output::{print_banner, print_scan_result, print_scan_summary};
use crate::config::{LogLevel, init_tracing};
use crate::store::to_js_json;

/// File extensions that are scanned (lower-case, with the dot).
pub const SCANNABLE_EXTENSIONS: [&str; 22] = [
    ".txt",
    ".md",
    ".yaml",
    ".yml",
    ".json",
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".html",
    ".xml",
    ".csv",
    ".env",
    ".cfg",
    ".ini",
    ".toml",
    ".sh",
    ".bash",
    ".zsh",
    ".prompt",
    ".template",
];

/// Flags of `palisade scan`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Directory to scan
    #[arg(value_name = "dir")]
    pub dir: PathBuf,

    /// Path to policy.yaml file
    #[arg(long, value_name = "path")]
    pub policy: Option<PathBuf>,

    /// Output format (text|json)
    #[arg(long, value_name = "format", value_enum, default_value_t, hide_possible_values = true)]
    pub format: OutputFormat,
}

/// One file with at least one match.
#[derive(Debug, Serialize)]
struct FileResult {
    file: String,
    result: DetectionResult,
}

/// Run `palisade scan`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    if args.format != OutputFormat::Json {
        print_banner(&mut anstream::stdout())?;
    }
    let policy = match &args.policy {
        Some(path) => load_policy(path)?,
        None => default_policy(),
    };
    let engine = DetectionEngine::new(&policy.detection);
    // Loads Tier 2 when the policy enables it; without this every Tier 2 score is silently 0.
    engine.initialize()?;

    let mut files = Vec::new();
    if let Err(err) = walk_dir(&args.dir, &mut files) {
        anstream::eprintln!("Error reading directory: {err}");
        return Ok(ExitCode::FAILURE);
    }

    let mut results = Vec::new();
    let (mut total_matches, mut blocked, mut warned) = (0, 0, 0);
    for file in &files {
        // Unreadable files are skipped; invalid UTF-8 is replaced, as Node read it.
        let Ok(bytes) = std::fs::read(file) else { continue };
        if bytes.is_empty() {
            continue;
        }
        let file = file.display().to_string();
        let text = ExtractedText {
            source: file.clone(),
            role: "document".into(),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        };
        let result = engine.detect(&[text], None);
        if result.matches.is_empty() {
            continue;
        }
        total_matches += result.matches.len();
        match result.action {
            VerdictAction::Block => blocked += 1,
            VerdictAction::Warn => warned += 1,
            VerdictAction::Allow => {}
        }
        results.push(FileResult { file, result });
    }

    match args.format {
        OutputFormat::Json => {
            let report = serde_json::json!({ "files": files.len(), "results": results });
            writeln!(
                std::io::stdout(),
                "{}",
                serde_json::to_string_pretty(&to_js_json(&report)?)?
            )?;
        }
        OutputFormat::Text => {
            let mut out = anstream::stdout();
            for FileResult { file, result } in &results {
                print_scan_result(&mut out, file, result)?;
            }
            print_scan_summary(&mut out, files.len(), total_matches, blocked, warned)?;
        }
    }
    Ok(if blocked > 0 { ExitCode::FAILURE } else { ExitCode::SUCCESS })
}

/// Every scannable file under `dir`, depth first in name order. Entries starting with `.` and
/// `node_modules` are skipped; symlinks are followed.
fn walk_dir(dir: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || name == "node_modules" {
            continue;
        }
        let path = entry.path();
        if std::fs::metadata(&path)?.is_dir() {
            walk_dir(&path, files)?;
        } else if is_scannable(&name) {
            files.push(path);
        }
    }
    Ok(())
}

/// Whether `name`'s extension (Node `extname`, lower-cased) is in [`SCANNABLE_EXTENSIONS`].
fn is_scannable(name: &str) -> bool {
    name.rfind('.').filter(|&dot| dot > 0).is_some_and(|dot| {
        SCANNABLE_EXTENSIONS.contains(&name[dot..].to_ascii_lowercase().as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_dir_skips_hidden_entries_node_modules_and_other_extensions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for path in
            [".hidden/a.txt", "node_modules/b.txt", "sub/c.md", "sub/.d.txt", "e.exe", "f.TXT"]
        {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        let mut files = Vec::new();
        walk_dir(root, &mut files).unwrap();
        let names: Vec<_> =
            files.iter().map(|f| f.strip_prefix(root).unwrap().to_path_buf()).collect();
        assert_eq!(names, [PathBuf::from("f.TXT"), Path::new("sub").join("c.md")]);
    }

    #[test]
    fn scannable_extensions_match_node_extname() {
        for yes in ["a.txt", "A.TXT", "x.y.md", "prompt.template", "conf.env"] {
            assert!(is_scannable(yes), "{yes}");
        }
        for no in ["README", "a.exe", "file.", ".env", "a.txt.bak"] {
            assert!(!is_scannable(no), "{no}");
        }
    }
}
