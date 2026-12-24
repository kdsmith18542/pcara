//! Local user configuration for optional AI provider API keys.
//!
//! Keys are stored only in a local JSON file (`credentials.json` under the
//! platform user config directory, or `PCARA_CONFIG_DIR`). Environment
//! variables always take precedence. Keys are never printed by the CLI or the
//! local dashboard, and the dashboard only shows whether each key is set and
//! where it came from.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};

/// `(environment variable, display label, provider id)` for hosted providers.
pub const PROVIDER_KEYS: [(&str, &str, &str); 7] = [
    ("OPENCODE_API_KEY", "OpenCode Go", "opencodego"),
    ("OPENROUTER_API_KEY", "OpenRouter", "openrouter"),
    ("OPENAI_API_KEY", "OpenAI", "openai"),
    ("ANTHROPIC_API_KEY", "Anthropic", "anthropic"),
    ("MODEL_API_KEY", "Meta Muse", "muse"),
    ("MIMO_API_KEY", "Xiaomi MiMo", "mimo"),
    ("GEMINI_API_KEY", "Google Gemini", "gemini"),
];

pub fn provider_env_name(provider_id: &str) -> Option<&'static str> {
    PROVIDER_KEYS
        .iter()
        .find_map(|(env_name, _, id)| (*id == provider_id).then_some(*env_name))
}

fn is_known_env_name(env_name: &str) -> bool {
    PROVIDER_KEYS.iter().any(|(key, _, _)| *key == env_name)
}

fn is_valid_key(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && !value.starts_with("your_")
        && !matches!(value, "changeme" | "change-me" | "placeholder")
}

pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("PCARA_CONFIG_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        if !appdata.is_empty() {
            return PathBuf::from(appdata).join("pcara");
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("pcara");
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if !home.is_empty() {
            return PathBuf::from(home).join(".config").join("pcara");
        }
    }
    PathBuf::from(".pcara")
}

pub fn credentials_path() -> PathBuf {
    config_dir().join("credentials.json")
}

fn injected_keys() -> &'static Mutex<BTreeSet<String>> {
    static INJECTED: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    INJECTED.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// Load saved provider keys. Missing file means no saved keys; malformed files
/// are reported instead of being silently overwritten.
pub fn load_credentials() -> Result<BTreeMap<String, String>, String> {
    let path = credentials_path();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| format!("{} is not valid JSON: {error}", path.display()))?;
    let Some(keys) = value.get("api_keys").and_then(Value::as_object) else {
        return Err(format!("{} has no api_keys object", path.display()));
    };
    let mut loaded = BTreeMap::new();
    for (name, value) in keys {
        if !is_known_env_name(name) {
            continue;
        }
        if let Some(text) = value.as_str().filter(|text| is_valid_key(text)) {
            loaded.insert(name.clone(), text.to_string());
        }
    }
    Ok(loaded)
}

fn write_credentials(keys: &BTreeMap<String, String>) -> Result<(), String> {
    let path = credentials_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    let document = json!({
        "schema_version": "1.0",
        "api_keys": keys,
    });
    let mut text = serde_json::to_string_pretty(&document)
        .map_err(|error| format!("could not serialize credentials: {error}"))?;
    text.push('\n');
    let temporary = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        options.create(true).write(true).truncate(true).mode(0o600);
        let mut file = options
            .open(&temporary)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        file.write_all(text.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&temporary, text.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    }
    fs::rename(&temporary, &path)
        .map_err(|error| format!("cannot update {}: {error}", path.display()))?;
    Ok(())
}

pub fn save_credential(env_name: &str, value: &str) -> Result<(), String> {
    if !is_known_env_name(env_name) {
        return Err(format!("unknown API key setting: {env_name}"));
    }
    let value = value.trim();
    if !is_valid_key(value) {
        return Err("API key must not be empty or a placeholder".to_string());
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("API key must not contain whitespace or control characters".to_string());
    }
    let mut keys = load_credentials()?;
    keys.insert(env_name.to_string(), value.to_string());
    write_credentials(&keys)
}

pub fn clear_credential(env_name: &str) -> Result<bool, String> {
    if !is_known_env_name(env_name) {
        return Err(format!("unknown API key setting: {env_name}"));
    }
    let mut keys = load_credentials()?;
    let removed = keys.remove(env_name).is_some();
    write_credentials(&keys)?;
    if let Ok(mut injected) = injected_keys().lock() {
        if injected.remove(env_name) {
            std::env::remove_var(env_name);
        }
    }
    Ok(removed)
}

/// Apply saved keys to the current process environment before any command
/// runs. Existing non-placeholder environment variables take precedence and
/// are never overwritten. Keys sourced from the local file are tracked so the
/// dashboard can show their true source and reflect edits without restarting.
pub fn apply_stored_credentials_to_env() {
    let stored = match load_credentials() {
        Ok(stored) => stored,
        Err(error) => {
            eprintln!("pcara: note: ignoring stored AI credentials: {error}");
            return;
        }
    };
    let Ok(mut injected) = injected_keys().lock() else {
        return;
    };
    for (env_name, _, _) in PROVIDER_KEYS {
        let env_configured = std::env::var(env_name)
            .ok()
            .is_some_and(|value| is_valid_key(&value));
        if env_configured {
            continue;
        }
        if let Some(value) = stored.get(env_name).filter(|value| is_valid_key(value)) {
            std::env::set_var(env_name, value);
            injected.insert(env_name.to_string());
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyStatus {
    pub configured: bool,
    pub source: &'static str,
    pub saved_locally: bool,
    pub environment: bool,
}

pub fn key_status(env_name: &str) -> KeyStatus {
    let saved = load_credentials()
        .ok()
        .and_then(|keys| keys.get(env_name).cloned());
    let saved_locally = saved.is_some();
    let injected = injected_keys()
        .lock()
        .map(|keys| keys.contains(env_name))
        .unwrap_or(false);
    let env_valid = std::env::var(env_name)
        .ok()
        .is_some_and(|value| is_valid_key(&value));
    let environment = env_valid && !injected;
    if environment {
        KeyStatus {
            configured: true,
            source: "environment",
            saved_locally,
            environment: true,
        }
    } else if saved_locally {
        KeyStatus {
            configured: true,
            source: "saved locally",
            saved_locally: true,
            environment: false,
        }
    } else {
        KeyStatus {
            configured: false,
            source: "none",
            saved_locally: false,
            environment: false,
        }
    }
}

pub fn provider_configured(provider_id: &str) -> bool {
    provider_env_name(provider_id).is_some_and(|env_name| key_status(env_name).configured)
}
