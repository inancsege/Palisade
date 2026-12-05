//! `palisade integrate crewai|openclaw`: print the settings that route an agent framework
//! through the proxy (the useful part of TS `src/adapters/{crewai,openclaw}.ts`).
//!
//! Both frameworks get gateway routing: their model provider points at `palisade serve`, which
//! scans, injects the canary and forwards upstream.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use serde_json::{Map, Value, json};

use crate::config::{LogLevel, init_tracing};

/// The config file OpenClaw reads (override with `OPENCLAW_CONFIG_PATH`).
pub const OPENCLAW_CONFIG_PATH: &str = "~/.openclaw/openclaw.json";
/// The provider id Palisade registers itself under in OpenClaw.
pub const OPENCLAW_PROVIDER_ID: &str = "palisade";
/// The API key sent when none is given; the proxy passes keys through untouched.
const DEFAULT_API_KEY: &str = "sk-palisade-proxy";

/// `palisade integrate <framework>`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The framework to integrate.
    #[command(subcommand)]
    pub framework: Framework,
}

/// Supported frameworks.
#[derive(Debug, clap::Subcommand)]
pub enum Framework {
    /// Print the environment and Python LLM(...) snippet that route CrewAI through Palisade
    Crewai(RoutingArgs),
    /// Print (or --write) the OpenClaw provider config that routes OpenClaw through Palisade
    Openclaw(OpenClawArgs),
}

/// Which wire protocol the proxy forwards to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Upstream {
    /// OpenAI-compatible (`/v1` suffix).
    Openai,
    /// Anthropic Messages API (bare origin).
    Anthropic,
}

/// Where the proxy is and what to ask it for.
#[derive(Debug, Clone, clap::Args)]
pub struct RoutingArgs {
    /// Upstream wire protocol behind the proxy (openai|anthropic)
    #[arg(
        long,
        value_name = "protocol",
        value_enum,
        default_value = "anthropic",
        hide_possible_values = true
    )]
    pub upstream: Upstream,

    /// Palisade proxy host
    #[arg(short = 'H', long, value_name = "host", default_value = "127.0.0.1")]
    pub host: String,

    /// Palisade proxy port
    #[arg(short = 'p', long, value_name = "number", default_value_t = 8340)]
    pub port: u16,

    /// Full proxy origin, e.g. http://localhost:8340 (overrides --host/--port)
    #[arg(long, value_name = "url")]
    pub base_url: Option<String>,

    /// Model id to request
    #[arg(long, value_name = "id")]
    pub model: Option<String>,

    /// Pass-through API key for the upstream provider
    #[arg(long, value_name = "key")]
    pub api_key: Option<String>,
}

/// Flags of `palisade integrate openclaw`.
#[derive(Debug, clap::Args)]
pub struct OpenClawArgs {
    /// Proxy location and model.
    #[command(flatten)]
    pub routing: RoutingArgs,

    /// Display name for the model entry (defaults to the model id)
    #[arg(long, value_name = "name")]
    pub model_name: Option<String>,

    /// Write the config to ~/.openclaw/openclaw.json (or $OPENCLAW_CONFIG_PATH) instead of printing it
    #[arg(long)]
    pub write: bool,
}

impl RoutingArgs {
    /// The proxy origin: `--base-url` without trailing slashes, else `http://host:port`.
    pub fn origin(&self) -> String {
        match self.base_url.as_deref().map(|b| b.trim_end_matches('/')) {
            Some(base) if !base.is_empty() => base.to_owned(),
            _ => format!("http://{}:{}", self.host, self.port),
        }
    }

    /// The URL the framework calls: the origin for Anthropic, `<origin>/v1` for OpenAI.
    pub fn routed_url(&self) -> String {
        match self.upstream {
            Upstream::Anthropic => self.origin(),
            Upstream::Openai => format!("{}/v1", self.origin()),
        }
    }

    fn model(&self) -> &str {
        self.model.as_deref().unwrap_or(match self.upstream {
            Upstream::Anthropic => "claude-sonnet-4",
            Upstream::Openai => "gpt-4o",
        })
    }

    fn api_key(&self) -> &str {
        self.api_key.as_deref().unwrap_or(DEFAULT_API_KEY)
    }
}

/// The environment CrewAI (via LiteLLM) reads to reach the proxy, in output order.
///
/// Both `*_BASE_URL` and `*_API_BASE` are set on purpose: CrewAI 1.12.x does not map `base_url`
/// onto LiteLLM's `api_base`, so setting only one silently leaves traffic on the real provider
/// (crewAI#5139).
pub fn crewai_env(routing: &RoutingArgs) -> Vec<(&'static str, String)> {
    let url = routing.routed_url();
    let key = routing.api_key().to_owned();
    match routing.upstream {
        Upstream::Anthropic => vec![
            ("ANTHROPIC_BASE_URL", url.clone()),
            ("ANTHROPIC_API_BASE", url),
            ("ANTHROPIC_API_KEY", key),
        ],
        Upstream::Openai => {
            vec![
                ("OPENAI_BASE_URL", url.clone()),
                ("OPENAI_API_BASE", url),
                ("OPENAI_API_KEY", key),
            ]
        }
    }
}

/// The Python `LLM(...)` construction that routes a CrewAI agent through Palisade.
pub fn crewai_llm_snippet(routing: &RoutingArgs) -> String {
    let url = routing.routed_url();
    [
        "from crewai import LLM".to_owned(),
        String::new(),
        "# Routed through `palisade serve` — every turn is scanned before it reaches the provider."
            .to_owned(),
        "llm = LLM(".to_owned(),
        format!("    model=\"{}\",", routing.model()),
        "    custom_openai=True,".to_owned(),
        format!("    base_url=\"{url}\","),
        format!("    api_base=\"{url}\",  # CrewAI 1.12.x does not map base_url -> api_base (crewAI#5139)"),
        format!("    api_key=\"{}\",", routing.api_key()),
        ")".to_owned(),
    ]
    .join("\n")
}

/// The config fragment to merge into OpenClaw's config: the Palisade provider under
/// `models.providers.palisade` (camelCase keys, `api` discriminator) and the `provider/model`
/// default that routes agents through it.
pub fn openclaw_config(routing: &RoutingArgs, model_name: Option<&str>) -> Value {
    let model = routing.model();
    let api = match routing.upstream {
        Upstream::Anthropic => "anthropic-messages",
        Upstream::Openai => "openai-completions",
    };
    json!({
        "agents": {"defaults": {"model": {"primary": format!("{OPENCLAW_PROVIDER_ID}/{model}")}}},
        "models": {"providers": {OPENCLAW_PROVIDER_ID: {
            "baseUrl": routing.routed_url(),
            "apiKey": routing.api_key(),
            "api": api,
            "models": [{"id": model, "name": model_name.unwrap_or(model)}],
        }}},
    })
}

/// Run `palisade integrate`.
pub fn run(args: Args) -> anyhow::Result<ExitCode> {
    init_tracing(LogLevel::from_env());
    let mut out = std::io::stdout();
    match args.framework {
        Framework::Crewai(routing) => {
            writeln!(out, "# Environment (.env) that routes CrewAI through Palisade")?;
            for (key, value) in crewai_env(&routing) {
                writeln!(out, "{key}={value}")?;
            }
            writeln!(out, "\n# Or configure the model in code:\n{}", crewai_llm_snippet(&routing))?;
        }
        Framework::Openclaw(args) => {
            let fragment = openclaw_config(&args.routing, args.model_name.as_deref());
            if args.write {
                let path = openclaw_config_path()?;
                write_openclaw_config(&path, &fragment)?;
                writeln!(out, "Wrote the Palisade provider to {}", path.display())?;
            } else {
                writeln!(out, "{}", serde_json::to_string_pretty(&fragment)?)?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `$OPENCLAW_CONFIG_PATH`, else `~/.openclaw/openclaw.json`.
fn openclaw_config_path() -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("OPENCLAW_CONFIG_PATH").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let home = std::env::home_dir().context("Cannot find the home directory for ~/.openclaw")?;
    Ok(home.join(".openclaw").join("openclaw.json"))
}

/// Merge `fragment` into the config at `path` (created when missing) and write it back. The
/// user's other settings are kept; a file that is not plain JSON (OpenClaw also reads JSON5) is
/// left untouched and reported, so nothing is lost.
pub fn write_openclaw_config(path: &Path, fragment: &Value) -> anyhow::Result<()> {
    let mut config = match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Value::Object(Map::new()),
        Ok(text) => serde_json::from_str::<Value>(&text)
            .ok()
            .filter(Value::is_object)
            .with_context(|| {
                format!(
                    "{} is not a plain JSON object (JSON5?); merge this into it by hand:\n{}",
                    path.display(),
                    serde_json::to_string_pretty(fragment).unwrap_or_default()
                )
            })?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Value::Object(Map::new()),
        Err(err) => return Err(err).with_context(|| format!("Failed to read {}", path.display())),
    };
    merge(&mut config, fragment);

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create {}", dir.display()))?;
    }
    // Write beside the target, then rename: a crash never leaves a half-written config.
    let tmp = path.with_extension("json.palisade-tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&config)? + "\n")
        .with_context(|| format!("Failed to write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("Failed to write {}", path.display()))?;
    Ok(())
}

/// Deep-merge objects; anything else in `patch` replaces what is in `target`.
fn merge(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(target), Value::Object(patch)) => {
            for (key, value) in patch {
                match target.get_mut(key) {
                    Some(existing) if existing.is_object() && value.is_object() => {
                        merge(existing, value)
                    }
                    _ => {
                        target.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (target, patch) => *target = patch.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routing(upstream: Upstream) -> RoutingArgs {
        RoutingArgs {
            upstream,
            host: "127.0.0.1".into(),
            port: 8340,
            base_url: None,
            model: None,
            api_key: None,
        }
    }

    fn env(routing: &RoutingArgs, key: &str) -> Option<String> {
        crewai_env(routing).into_iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    mod crewai_routing {
        // Ported from: test/unit/adapters/crewai.test.ts (describe `CrewAI proxy routing — the
        // supported Python path`; the kickoff-guard describe is dropped with the JS wrappers).
        use super::*;

        #[test]
        fn sets_the_base_url_crewai_reads_with_the_v1_suffix() {
            assert_eq!(
                env(&routing(Upstream::Openai), "OPENAI_BASE_URL").as_deref(),
                Some("http://127.0.0.1:8340/v1")
            );
        }

        #[test]
        fn also_sets_openai_api_base_which_litellm_falls_back_to() {
            let routing = routing(Upstream::Openai);
            assert_eq!(env(&routing, "OPENAI_API_BASE"), env(&routing, "OPENAI_BASE_URL"));
        }

        #[test]
        fn routes_anthropic_upstreams_via_anthropic_base_url() {
            let routing = routing(Upstream::Anthropic);
            assert_eq!(
                env(&routing, "ANTHROPIC_BASE_URL").as_deref(),
                Some("http://127.0.0.1:8340")
            );
            assert_eq!(env(&routing, "OPENAI_BASE_URL"), None);
        }

        #[test]
        fn also_sets_anthropic_api_base_for_anthropic_upstreams() {
            let routing = routing(Upstream::Anthropic);
            assert_eq!(
                env(&routing, "ANTHROPIC_API_BASE").as_deref(),
                Some("http://127.0.0.1:8340")
            );
            assert_eq!(env(&routing, "ANTHROPIC_API_BASE"), env(&routing, "ANTHROPIC_BASE_URL"));
            assert_eq!(env(&routing, "ANTHROPIC_API_KEY").as_deref(), Some("sk-palisade-proxy"));
        }

        #[test]
        fn honours_an_explicit_base_url_over_host_port() {
            let routing = RoutingArgs {
                base_url: Some("http://palisade.internal:9000/".into()),
                ..routing(Upstream::Openai)
            };
            assert_eq!(
                env(&routing, "OPENAI_BASE_URL").as_deref(),
                Some("http://palisade.internal:9000/v1")
            );
        }

        #[test]
        fn strips_repeated_trailing_slashes_from_an_explicit_base_url() {
            let routing = RoutingArgs {
                base_url: Some("http://palisade.internal:9000///".into()),
                ..routing(Upstream::Openai)
            };
            assert_eq!(
                env(&routing, "OPENAI_BASE_URL").as_deref(),
                Some("http://palisade.internal:9000/v1")
            );
        }

        #[test]
        fn emits_a_python_llm_snippet_passing_both_base_url_and_api_base() {
            let routing = RoutingArgs { model: Some("gpt-4o".into()), ..routing(Upstream::Openai) };
            let snippet = crewai_llm_snippet(&routing);
            assert!(snippet.contains(r#"base_url="http://127.0.0.1:8340/v1""#));
            assert!(snippet.contains(r#"api_base="http://127.0.0.1:8340/v1""#));
            assert!(snippet.contains("custom_openai=True"));
            assert!(snippet.contains("gpt-4o"));
        }

        #[test]
        fn defaults_the_key_and_model_per_upstream() {
            let anthropic = routing(Upstream::Anthropic);
            assert_eq!(env(&anthropic, "ANTHROPIC_API_KEY").as_deref(), Some("sk-palisade-proxy"));
            assert!(crewai_llm_snippet(&anthropic).contains(r#"model="claude-sonnet-4""#));
            let openai =
                RoutingArgs { api_key: Some("sk-real".into()), ..routing(Upstream::Openai) };
            assert_eq!(env(&openai, "OPENAI_API_KEY").as_deref(), Some("sk-real"));
            assert!(crewai_llm_snippet(&openai).contains(r#"model="gpt-4o""#));
        }
    }

    mod openclaw {
        // Ported from: test/unit/adapters/openclaw.test.ts
        use super::*;

        fn provider(config: &Value) -> &Value {
            &config["models"]["providers"][OPENCLAW_PROVIDER_ID]
        }

        #[test]
        fn documents_the_config_path_openclaw_actually_reads() {
            assert_eq!(OPENCLAW_CONFIG_PATH, "~/.openclaw/openclaw.json");
        }

        #[test]
        fn nests_the_provider_under_models_providers_id() {
            assert!(provider(&openclaw_config(&routing(Upstream::Openai), None)).is_object());
        }

        #[test]
        fn uses_the_openai_completions_api_with_a_v1_base_url_for_openai_upstreams() {
            let config = openclaw_config(&routing(Upstream::Openai), None);
            assert_eq!(provider(&config)["api"], "openai-completions");
            assert_eq!(provider(&config)["baseUrl"], "http://127.0.0.1:8340/v1");
        }

        #[test]
        fn uses_the_anthropic_messages_api_with_a_bare_base_url_for_anthropic_upstreams() {
            let config = openclaw_config(&routing(Upstream::Anthropic), None);
            assert_eq!(provider(&config)["api"], "anthropic-messages");
            assert_eq!(provider(&config)["baseUrl"], "http://127.0.0.1:8340");
        }

        #[test]
        fn uses_camel_case_keys_never_the_snake_case_ones_openclaw_ignores() {
            let config = openclaw_config(&routing(Upstream::Openai), None);
            let provider = provider(&config).as_object().unwrap();
            assert!(provider.contains_key("baseUrl") && provider.contains_key("apiKey"));
            for snake in ["base_url", "api_key", "provider_id"] {
                assert!(!provider.contains_key(snake), "{snake}");
            }
        }

        #[test]
        fn declares_the_model_in_a_models_array_of_id_name() {
            let routing = RoutingArgs { model: Some("gpt-4o".into()), ..routing(Upstream::Openai) };
            let config = openclaw_config(&routing, None);
            assert_eq!(provider(&config)["models"], json!([{"id": "gpt-4o", "name": "gpt-4o"}]));
            let named = openclaw_config(&routing, Some("GPT-4o via Palisade"));
            assert_eq!(provider(&named)["models"][0]["name"], "GPT-4o via Palisade");
        }

        #[test]
        fn selects_the_routed_model_as_the_agent_default_using_provider_model_form() {
            let routing = RoutingArgs { model: Some("gpt-4o".into()), ..routing(Upstream::Openai) };
            let config = openclaw_config(&routing, None);
            assert_eq!(config["agents"]["defaults"]["model"]["primary"], "palisade/gpt-4o");
        }

        #[test]
        fn honours_an_explicit_base_url_over_host_port() {
            let routing = RoutingArgs {
                base_url: Some("http://palisade.internal:9000/".into()),
                ..routing(Upstream::Openai)
            };
            let config = openclaw_config(&routing, None);
            assert_eq!(provider(&config)["baseUrl"], "http://palisade.internal:9000/v1");
        }

        #[test]
        fn strips_repeated_trailing_slashes_from_an_explicit_base_url() {
            let routing = RoutingArgs {
                base_url: Some("http://palisade.internal:9000///".into()),
                ..routing(Upstream::Openai)
            };
            let config = openclaw_config(&routing, None);
            assert_eq!(provider(&config)["baseUrl"], "http://palisade.internal:9000/v1");
        }

        #[test]
        fn emits_config_that_parses_as_json_and_round_trips_to_the_same_object() {
            let routing = RoutingArgs {
                model: Some("claude-sonnet-4".into()),
                ..routing(Upstream::Anthropic)
            };
            let config = openclaw_config(&routing, None);
            let text = serde_json::to_string_pretty(&config).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), config);
        }

        #[test]
        fn write_merges_into_an_existing_config_and_keeps_other_settings() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("openclaw.json");
            std::fs::write(
                &path,
                r#"{"theme": "dark", "models": {"providers": {"other": {"api": "x"}}},
                    "agents": {"defaults": {"model": {"primary": "other/m", "fallback": "f"}}}}"#,
            )
            .unwrap();
            let fragment = openclaw_config(&routing(Upstream::Openai), None);
            write_openclaw_config(&path, &fragment).unwrap();
            let written: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(written["theme"], "dark");
            assert_eq!(written["models"]["providers"]["other"]["api"], "x");
            assert_eq!(written["models"]["providers"]["palisade"], *provider(&fragment));
            assert_eq!(written["agents"]["defaults"]["model"]["primary"], "palisade/gpt-4o");
            assert_eq!(written["agents"]["defaults"]["model"]["fallback"], "f");
        }

        #[test]
        fn write_refuses_a_config_it_cannot_parse_and_leaves_it_untouched() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("openclaw.json");
            let json5 = "{\n  // comment\n  theme: 'dark',\n}\n";
            std::fs::write(&path, json5).unwrap();
            let fragment = openclaw_config(&routing(Upstream::Openai), None);
            let err = write_openclaw_config(&path, &fragment).unwrap_err().to_string();
            assert!(err.contains("merge this into it by hand"), "{err}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), json5);
        }

        #[test]
        fn write_creates_the_directory_and_file_when_missing() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(".openclaw").join("openclaw.json");
            let fragment = openclaw_config(&routing(Upstream::Anthropic), None);
            write_openclaw_config(&path, &fragment).unwrap();
            let written: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(written, fragment);
        }
    }
}
