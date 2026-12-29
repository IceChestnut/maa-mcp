//! `maa-mcp` binary: run the MCP Streamable HTTP daemon on loopback.
//!
//! Until the MaaCore native backend exists, the daemon drives `FakeBackend`.
//! All state and lifecycle rules go through `maa_mcp::tool::Engine`.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use maa_mcp::config::{
    AUDIT_LOG_NAME, INSTANCE_LOCK_NAME, USER_DIR_NAME, VDISP_DIR_NAME, config_file_path,
    discover_installed_core, load_file_config,
};
use maa_mcp::installer::{DEFAULT_CHANNEL, DEFAULT_MANIFEST_BASE, manifest_url, parse_manifest};
use maa_mcp::tool::{
    Engine, EngineConfig, FakeBackend, MaaCoreBackend, MaaCoreConfig, MaaCoreDeviceConfig,
};
use maa_mcp::vdisp::{ensure_adb_proxy_shim, run_adb_proxy_command};
use maa_mcp::{
    AccessToken, AndroidVdispConfig, DEFAULT_BIND, HttpClient, InstallPaths, PlayCoverLaunchConfig,
    Server, ServerConfig, UreqClient, install_manifest, serve, verify_installed,
};

struct Options {
    config_dir: Option<PathBuf>,
    listen: Option<String>,
    devices: Vec<String>,
    tokens: Vec<AccessToken>,
    admin_token: Option<String>,
    admin_write_token: Option<String>,
    allowed_cidrs: Vec<(std::net::Ipv4Addr, u8)>,
    origins: Vec<String>,
    audit_log: Option<PathBuf>,
    instance_lock: Option<PathBuf>,
    delay_ms: Option<u64>,
    playcover: Vec<(String, PlayCoverLaunchConfig)>,
    android_vdisp: Vec<(String, AndroidVdispConfig)>,
    core_library: Option<PathBuf>,
    core_resource: Option<PathBuf>,
    core_user_dir: Option<PathBuf>,
}

fn usage() -> &'static str {
    "usage: maa-mcp [--config-dir PATH] [--listen ADDR] [--device ID]...\n\
                    \x20             [--token TOKEN]... [--readonly-token TOKEN]... [--origin ORIGIN]...\n\
                    \x20             [--admin-token TOKEN] [--admin-write-token TOKEN] [--allow-cidr CIDR]...\n\
                    \x20             [--audit-log PATH] [--instance-lock PATH]\n\
                    \x20             [--playcover DEVICE=BUNDLE_ID@ADDRESS]... [--android-vdisp DEVICE=PACKAGE@ADDRESS]... [--delay-ms N]\n\
                    \x20             [--maa-core-library PATH] [--maa-core-resource PATH] [--maa-core-user-dir PATH]\n\
                    \x20             maa-mcp install|update|verify|status [--config-dir|--root PATH] [--channel CHANNEL] ...\n\
                    \x20             maa-mcp adb-proxy --dir PATH [--real-adb PATH] -- <adb args...>\n\
     Defaults: --config-dir $MAA_MCP_HOME or ~/.maa-mcp (loads config.json, auto-discovers installed MaaCore, writes audit.jsonl & instance.lock).\n\
     CLI flags override config.json. Uses FakeBackend if no MaaCore is configured or installed."
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options {
        config_dir: None,
        listen: None,
        devices: Vec::new(),
        tokens: Vec::new(),
        admin_token: None,
        admin_write_token: None,
        allowed_cidrs: Vec::new(),
        origins: Vec::new(),
        audit_log: None,
        instance_lock: None,
        delay_ms: None,
        playcover: Vec::new(),
        android_vdisp: Vec::new(),
        core_library: None,
        core_resource: None,
        core_user_dir: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match arg.as_str() {
            "--config-dir" => options.config_dir = Some(PathBuf::from(value("--config-dir")?)),
            "--listen" => options.listen = Some(value("--listen")?),
            "--device" => options.devices.push(value("--device")?),
            "--token" => options
                .tokens
                .push(AccessToken::new(value("--token")?, false)),
            "--readonly-token" => options
                .tokens
                .push(AccessToken::new(value("--readonly-token")?, true)),
            "--admin-token" => options.admin_token = Some(value("--admin-token")?),
            "--admin-write-token" => {
                options.admin_write_token = Some(value("--admin-write-token")?)
            }
            "--allow-cidr" => {
                let raw = value("--allow-cidr")?;
                options
                    .allowed_cidrs
                    .push(maa_mcp::server::parse_ipv4_cidr(&raw)?);
            }
            "--origin" => options.origins.push(value("--origin")?),
            "--audit-log" => options.audit_log = Some(PathBuf::from(value("--audit-log")?)),
            "--instance-lock" => {
                options.instance_lock = Some(PathBuf::from(value("--instance-lock")?))
            }
            "--delay-ms" => {
                options.delay_ms = Some(
                    value("--delay-ms")?
                        .parse()
                        .map_err(|_| "--delay-ms must be a number".to_string())?,
                )
            }
            "--playcover" => {
                let raw = value("--playcover")?;
                let Some((device, rest)) = raw.split_once('=') else {
                    return Err("--playcover expects DEVICE=BUNDLE_ID@ADDRESS".into());
                };
                let Some((bundle_id, address)) = rest.split_once('@') else {
                    return Err("--playcover expects DEVICE=BUNDLE_ID@ADDRESS".into());
                };
                options.playcover.push((
                    device.to_string(),
                    PlayCoverLaunchConfig::new(bundle_id, address),
                ));
            }
            "--android-vdisp" => {
                let raw = value("--android-vdisp")?;
                let Some((device, rest)) = raw.split_once('=') else {
                    return Err("--android-vdisp expects DEVICE=PACKAGE@ADDRESS".into());
                };
                let Some((package, address)) = rest.split_once('@') else {
                    return Err("--android-vdisp expects DEVICE=PACKAGE@ADDRESS".into());
                };
                options.android_vdisp.push((
                    device.to_string(),
                    AndroidVdispConfig::new(package, address),
                ));
            }
            "--maa-core-library" => {
                options.core_library = Some(PathBuf::from(value("--maa-core-library")?))
            }
            "--maa-core-resource" => {
                options.core_resource = Some(PathBuf::from(value("--maa-core-resource")?))
            }
            "--maa-core-user-dir" => {
                options.core_user_dir = Some(PathBuf::from(value("--maa-core-user-dir")?))
            }
            "--allow-copilot" => {}
            "--help" | "-h" => return Err(usage().into()),
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
    }
    Ok(options)
}

struct InstanceLock(PathBuf);

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn acquire_instance_lock(path: &Path) -> std::io::Result<InstanceLock> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    Ok(InstanceLock(path.to_path_buf()))
}

fn default_install_root() -> PathBuf {
    if let Some(root) = std::env::var_os("MAA_MCP_HOME") {
        return PathBuf::from(root);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".maa-mcp")
}

fn run_install_command(command: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut root = default_install_root();
    let mut channel = DEFAULT_CHANNEL.to_owned();
    let mut version: Option<String> = None;
    let mut manifest_base = DEFAULT_MANIFEST_BASE.to_owned();
    let mut deep = false;
    let mut include_resource = true;
    let mut check_only = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| -> Result<String, String> {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match arg.as_str() {
            "--root" | "--config-dir" => {
                root = PathBuf::from(value(arg.as_str()).map_err(|e| e.to_string())?)
            }
            "--channel" => channel = value("--channel").map_err(|e| e.to_string())?,
            "--version" => version = Some(value("--version").map_err(|e| e.to_string())?),
            "--manifest-base" => {
                manifest_base = value("--manifest-base").map_err(|e| e.to_string())?
            }
            "--deep" => deep = true,
            "--no-resource" => include_resource = false,
            "--check" => check_only = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let paths = InstallPaths::new(root);
    match command {
        "install" => {
            let client = UreqClient::new();
            let bytes = client.get(&manifest_url(&manifest_base, &channel))?;
            let manifest = parse_manifest(&bytes)?;
            if let Some(wanted) = &version
                && wanted.trim_start_matches('v') != manifest.version.trim_start_matches('v')
            {
                return Err(format!(
                    "version {wanted} is not the current {channel} manifest ({})",
                    manifest.version
                )
                .into());
            }
            let record = install_manifest(&paths, &client, &manifest, &channel, include_resource)?;
            println!("{}", serde_json::to_string_pretty(&record)?);
        }
        "update" => {
            let client = UreqClient::new();
            let bytes = client.get(&manifest_url(&manifest_base, &channel))?;
            let manifest = parse_manifest(&bytes)?;
            let current = paths.read_record().ok();
            if current.as_ref().is_some_and(|record| {
                record.version.trim_start_matches('v') == manifest.version.trim_start_matches('v')
            }) {
                println!("already up to date: {}", manifest.version);
            } else if check_only {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "current": current.as_ref().map(|record| record.version.clone()),
                        "available": manifest.version,
                    }))?
                );
            } else {
                let record =
                    install_manifest(&paths, &client, &manifest, &channel, include_resource)?;
                println!("{}", serde_json::to_string_pretty(&record)?);
            }
        }
        "verify" => {
            let report = verify_installed(&paths, deep)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                std::process::exit(1);
            }
        }
        "status" => match paths.read_record() {
            Ok(record) => println!("{}", serde_json::to_string_pretty(&record)?),
            Err(_) => println!(
                "{}",
                serde_json::json!({"installed": false, "root": paths.root})
            ),
        },
        other => return Err(format!("unknown install command: {other}").into()),
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let all_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(command) = all_args.first()
        && command == "adb-proxy"
    {
        match run_adb_proxy_command(&all_args[1..]) {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
    }
    if let Some(command) = all_args.first()
        && matches!(command.as_str(), "install" | "update" | "verify" | "status")
    {
        return run_install_command(command, &all_args[1..]);
    }
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--help" || arg == "-h")
    {
        print!("{}", usage());
        return Ok(());
    }
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    let config_dir = options.config_dir.unwrap_or_else(default_install_root);
    let config_file = config_file_path(&config_dir);
    let file_cfg = load_file_config(&config_file)?.unwrap_or_default();

    let listen = options
        .listen
        .or(file_cfg.listen)
        .unwrap_or_else(|| DEFAULT_BIND.into());
    let mut tokens = options.tokens;
    if tokens.is_empty() {
        for tok in file_cfg.tokens.unwrap_or_default() {
            tokens.push(AccessToken::new(tok, false));
        }
        for tok in file_cfg.readonly_tokens.unwrap_or_default() {
            tokens.push(AccessToken::new(tok, true));
        }
    }
    let admin_token = options.admin_token.or(file_cfg.admin_token);
    let admin_write_token = options.admin_write_token.or(file_cfg.admin_write_token);
    let mut allowed_cidrs = options.allowed_cidrs;
    if allowed_cidrs.is_empty() {
        for raw in file_cfg.allowed_cidrs.unwrap_or_default() {
            allowed_cidrs.push(maa_mcp::server::parse_ipv4_cidr(&raw)?);
        }
    }
    let allowed_origins = if !options.origins.is_empty() {
        options.origins
    } else {
        file_cfg.allowed_origins.unwrap_or_default()
    };
    let audit_log = options
        .audit_log
        .or(file_cfg.audit_log)
        .unwrap_or_else(|| config_dir.join(AUDIT_LOG_NAME));
    let instance_lock = options
        .instance_lock
        .or(file_cfg.instance_lock)
        .unwrap_or_else(|| config_dir.join(INSTANCE_LOCK_NAME));
    let delay_ms = options.delay_ms.or(file_cfg.delay_ms).unwrap_or(0);

    let mut playcover_map = std::collections::BTreeMap::new();
    if let Some(entries) = file_cfg.playcover {
        for (device, entry) in entries {
            playcover_map.insert(device, entry.to_launch_config());
        }
    }
    for (device, launch) in options.playcover {
        playcover_map.insert(device, launch);
    }

    let mut android_vdisp_map = std::collections::BTreeMap::new();
    if let Some(entries) = file_cfg.android_vdisp {
        for (device, entry) in entries {
            android_vdisp_map.insert(device, entry);
        }
    }
    for (device, vdisp) in options.android_vdisp {
        android_vdisp_map.insert(device, vdisp);
    }

    let mut devices = if !options.devices.is_empty() {
        options.devices
    } else {
        file_cfg.devices.unwrap_or_default()
    };
    for device in playcover_map.keys() {
        if !devices.contains(device) {
            devices.push(device.clone());
        }
    }
    for device in android_vdisp_map.keys() {
        if !devices.contains(device) {
            devices.push(device.clone());
        }
    }
    if devices.is_empty() {
        devices.push("emu-1".into());
    }

    let explicit_lib = options.core_library.or(file_cfg.maa_core_library);
    let explicit_res = options.core_resource.or(file_cfg.maa_core_resource);
    let mut auto_discovered = false;
    let resolved_core = match (explicit_lib, explicit_res) {
        (Some(lib), Some(res)) => Some((lib, res)),
        (Some(_), None) | (None, Some(_)) => {
            return Err("--maa-core-library and --maa-core-resource must be given together".into());
        }
        (None, None) => {
            let found = discover_installed_core(&config_dir);
            auto_discovered = found.is_some();
            found
        }
    };
    let core_user_dir = options
        .core_user_dir
        .or(file_cfg.maa_core_user_dir)
        .or_else(|| {
            resolved_core
                .is_some()
                .then(|| config_dir.join(USER_DIR_NAME))
        });

    if let Some(parent) = instance_lock.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _lock = match acquire_instance_lock(&instance_lock) {
        Ok(lock) => Some(lock),
        Err(error) => {
            eprintln!(
                "maa-mcp: instance lock {} unavailable: {error}",
                instance_lock.display()
            );
            std::process::exit(1);
        }
    };

    let vdisp_state_root = config_dir.join(VDISP_DIR_NAME);
    let mut vdisp_shims = std::collections::BTreeMap::new();
    for (device, vdisp_cfg) in &android_vdisp_map {
        let paths = ensure_adb_proxy_shim(&vdisp_state_root, device, vdisp_cfg)?;
        vdisp_shims.insert(device.clone(), paths.shim);
    }

    let mut pending_core: Option<MaaCoreConfig> = None;
    let engine = if let Some((library, resource)) = &resolved_core {
        let profiles = devices
            .iter()
            .map(|id| {
                if let Some(launch) = playcover_map.get(id) {
                    MaaCoreDeviceConfig::playcover(id.clone(), launch.address.clone())
                } else if let Some(vdisp_cfg) = android_vdisp_map.get(id) {
                    let shim = vdisp_shims
                        .get(id)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|| vdisp_cfg.adb_bin().to_owned());
                    MaaCoreDeviceConfig::android_vdisp(id.clone(), shim, vdisp_cfg.address.clone())
                } else {
                    MaaCoreDeviceConfig::new(id.clone(), "emulator-5554")
                }
            })
            .collect();
        let mut core = MaaCoreConfig::new(library.clone(), resource.clone(), profiles);
        core.user_dir = core_user_dir.clone();
        core.resource_version = maa_mcp::installer::read_resource_version(resource);
        pending_core = Some(core);
        // Answer initialize while the native library and resources load.
        let device_refs: Vec<&str> = devices.iter().map(String::as_str).collect();
        Engine::new(Arc::new(FakeBackend::new(&device_refs)))?
    } else {
        let device_refs: Vec<&str> = devices.iter().map(String::as_str).collect();
        let backend = FakeBackend::new(&device_refs).with_delay(Duration::from_millis(delay_ms));
        Engine::new(Arc::new(backend))?
    };

    let defaults = ServerConfig::default();
    let mut config = ServerConfig {
        tokens,
        admin_token,
        admin_write_token,
        allowed_cidrs,
        allowed_origins,
        max_body_bytes: file_cfg.max_body_bytes.unwrap_or(defaults.max_body_bytes),
        default_wait_job_ms: file_cfg
            .default_wait_job_ms
            .unwrap_or(defaults.default_wait_job_ms),
        max_wait_job_ms: file_cfg.max_wait_job_ms.unwrap_or(defaults.max_wait_job_ms),
        download_proxy: file_cfg.download_proxy,
        update_channel: file_cfg
            .update_channel
            .unwrap_or_else(|| DEFAULT_CHANNEL.into()),
        enforce_no_stone: file_cfg
            .enforce_no_stone
            .unwrap_or(defaults.enforce_no_stone),
        audit_log: Some(audit_log),
        maacore_log: core_user_dir
            .as_ref()
            .map(|dir| dir.join("debug").join("asst.log")),
        install_root: Some(config_dir.clone()),
        config_file: Some(config_file),
        vdisp_state_root: Some(vdisp_state_root),
        ..ServerConfig::default()
    };
    for (device, launch) in playcover_map {
        config.playcover_launchers.insert(device, launch);
    }
    for (device, vdisp) in android_vdisp_map {
        config.android_vdisp_launchers.insert(device, vdisp);
    }
    let server = Server::new(engine, config);
    server.log(
        "info",
        format!(
            "maa-mcp starting on http://{listen}/mcp (config-dir={})",
            config_dir.display()
        ),
    );
    if auto_discovered && let Some((lib, _)) = &resolved_core {
        server.log(
            "info",
            format!("auto-discovered MaaCore from {}", lib.display()),
        );
    }
    if pending_core.is_some() {
        server.set_loading_state("loading");
    }
    let listener = TcpListener::bind(&listen)?;
    if let Some(core) = pending_core {
        let loading_server = server.clone();
        std::thread::spawn(move || match MaaCoreBackend::load(core) {
            Ok(backend) => match Engine::with_config(
                Arc::new(backend),
                EngineConfig {
                    heartbeat_interval: Some(Duration::from_secs(10)),
                    heartbeat_failure_threshold: 3,
                    auto_restart_delay: Some(Duration::from_secs(2)),
                    ..EngineConfig::default()
                },
            ) {
                Ok(engine) => {
                    loading_server.set_engine(engine);
                    loading_server.set_loading_state("ready");
                    loading_server.auto_connect_reachable();
                }
                Err(error) => {
                    eprintln!("maa-mcp: failed to start MaaCore engine: {error}");
                    loading_server.log("error", format!("failed to start MaaCore engine: {error}"));
                    loading_server.set_loading_state(format!("failed: {error}"));
                }
            },
            Err(error) => {
                eprintln!("maa-mcp: failed to load MaaCore: {error}");
                loading_server.log("error", format!("failed to load MaaCore: {error}"));
                loading_server.set_loading_state(format!("failed: {error}"));
            }
        });
    }
    eprintln!("maa-mcp listening on http://{listen}/mcp");
    if server.config().tokens.is_empty() {
        eprintln!("maa-mcp: warning: no bearer token configured; authentication is disabled");
    }
    serve(listener, server)?;
    Ok(())
}
