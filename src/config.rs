//! File-backed configuration (`config.json`) and MaaCore auto-discovery
//! inside the unified `--config-dir` (default: `$MAA_MCP_HOME` or `~/.maa-mcp`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::installer::{InstallPaths, find_library};
use crate::launcher::PlayCoverLaunchConfig;
use crate::vdisp::AndroidVdispConfig;

pub const CONFIG_FILE_NAME: &str = "config.json";
pub const AUDIT_LOG_NAME: &str = "audit.jsonl";
pub const INSTANCE_LOCK_NAME: &str = "instance.lock";
pub const USER_DIR_NAME: &str = "user";
pub const VDISP_DIR_NAME: &str = "vdisp";

/// Serializable PlayCover launcher entry stored in `config.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayCoverConfigEntry {
    pub bundle_id: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_timeout_ms: Option<u64>,
}

impl From<&PlayCoverLaunchConfig> for PlayCoverConfigEntry {
    fn from(cfg: &PlayCoverLaunchConfig) -> Self {
        Self {
            bundle_id: cfg.bundle_id.clone(),
            address: cfg.address.clone(),
            launch_timeout_ms: Some(cfg.launch_timeout.as_millis() as u64),
        }
    }
}

impl PlayCoverConfigEntry {
    pub fn to_launch_config(&self) -> PlayCoverLaunchConfig {
        let mut cfg = PlayCoverLaunchConfig::new(&self.bundle_id, &self.address);
        if let Some(ms) = self.launch_timeout_ms {
            cfg.launch_timeout = Duration::from_millis(ms);
        }
        cfg
    }
}

/// Persistent daemon configuration stored at `<config-dir>/config.json`.
///
/// All fields are optional so users only need to specify overrides. CLI flags
/// take precedence over values in this file, and admin hot-reloadable changes
/// are written back into this file without clobbering unrelated fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FileConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readonly_tokens: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_write_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_cidrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_origins: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_wait_job_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wait_job_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforce_no_stone: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_log: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_lock: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maa_core_library: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maa_core_resource: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maa_core_user_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playcover: Option<BTreeMap<String, PlayCoverConfigEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_vdisp: Option<BTreeMap<String, AndroidVdispConfig>>,
}

pub fn config_file_path(config_dir: &Path) -> PathBuf {
    config_dir.join(CONFIG_FILE_NAME)
}

/// Read `config.json` if it exists. Returns `Ok(None)` when missing.
pub fn load_file_config(path: &Path) -> Result<Option<FileConfig>, String> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let cfg: FileConfig = serde_json::from_str(&text)
                .map_err(|err| format!("invalid config file {}: {err}", path.display()))?;
            Ok(Some(cfg))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to read config file {}: {err}",
            path.display()
        )),
    }
}

/// Atomically persist `config` as pretty-printed JSON.
/// On Unix, the file mode is set to `0600` because it may contain bearer tokens.
pub fn save_file_config(path: &Path, config: &FileConfig) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create config directory {}: {err}",
                parent.display()
            )
        })?;
    }
    let json = serde_json::to_vec_pretty(config)
        .map_err(|err| format!("failed to serialize config: {err}"))?;
    let mut payload = json;
    payload.push(b'\n');

    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp_path, &payload)
        .map_err(|err| format!("failed to write temp config {}: {err}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to replace config file {}: {err}", path.display())
    })?;
    Ok(())
}

/// Locate an installed MaaCore library and resource directory inside `root`
/// using `<root>/install.json`.
pub fn discover_installed_core(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let paths = InstallPaths::new(root);
    let record = paths.read_record().ok()?;
    let lib = find_library(&paths.version_lib_dir(&record.version))?;
    let resource = paths.version_resource_dir(&record.version);
    if !resource.is_dir() {
        return None;
    }
    Some((lib, resource))
}
