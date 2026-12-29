//! Headless Android virtual display management (`scrcpy` + `ffmpeg`) and
//! built-in `adb-proxy` subcommand.
//!
//! Creates a 16:9 virtual display (default `1280x720/240`) on an Android 10+
//! device over USB or wireless ADB without touching the physical screen's
//! `wm size`. Frames are decoded from `scrcpy`'s Matroska stream by `ffmpeg`
//! and atomically saved as `latest.png`; MaaCore talks to a generated
//! `adb-proxy` shim that serves `latest.png` for `screencap -p` and rewrites
//! `input` / `am start` commands to target the virtual display id.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const DEFAULT_VDISP_WIDTH: u32 = 1280;
pub const DEFAULT_VDISP_HEIGHT: u32 = 720;
pub const DEFAULT_VDISP_DPI: u32 = 240;
pub const DEFAULT_VDISP_MAX_FPS: u32 = 5;
pub const DEFAULT_VDISP_PACKAGE: &str = "com.hypergryph.arknights";

const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_IEND: &[u8] = b"\x00\x00\x00\x00IEND\xaeB`\x82";

/// Server-side configuration for one Android virtual display device profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidVdispConfig {
    /// Android package name to launch inside the virtual display.
    pub package: String,
    /// ADB device serial or TCP `host:port` (e.g. `192.168.21.151:5555`).
    pub address: String,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    #[serde(default = "default_dpi")]
    pub dpi: u32,
    #[serde(default = "default_max_fps")]
    pub max_fps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrcpy_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffmpeg_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_timeout_ms: Option<u64>,
}

fn default_width() -> u32 {
    DEFAULT_VDISP_WIDTH
}

fn default_height() -> u32 {
    DEFAULT_VDISP_HEIGHT
}

fn default_dpi() -> u32 {
    DEFAULT_VDISP_DPI
}

fn default_max_fps() -> u32 {
    DEFAULT_VDISP_MAX_FPS
}

impl AndroidVdispConfig {
    pub fn new(package: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            package: package.into(),
            address: address.into(),
            width: DEFAULT_VDISP_WIDTH,
            height: DEFAULT_VDISP_HEIGHT,
            dpi: DEFAULT_VDISP_DPI,
            max_fps: DEFAULT_VDISP_MAX_FPS,
            adb_path: None,
            scrcpy_path: None,
            ffmpeg_path: None,
            launch_timeout_ms: None,
        }
    }

    pub fn adb_bin(&self) -> &str {
        self.adb_path.as_deref().unwrap_or("adb")
    }

    pub fn scrcpy_bin(&self) -> &str {
        self.scrcpy_path.as_deref().unwrap_or("scrcpy")
    }

    pub fn ffmpeg_bin(&self) -> &str {
        self.ffmpeg_path.as_deref().unwrap_or("ffmpeg")
    }

    pub fn launch_timeout(&self) -> Duration {
        Duration::from_millis(self.launch_timeout_ms.unwrap_or(30_000))
    }

    /// `scrcpy --new-display` spec string, e.g. `1280x720/240`.
    pub fn display_spec(&self) -> String {
        format!("{}x{}/{}", self.width, self.height, self.dpi)
    }
}

/// Filesystem paths for a single virtual display instance under `<state_root>/<device_id>`.
#[derive(Clone, Debug)]
pub struct VdispPaths {
    pub dir: PathBuf,
    pub fifo: PathBuf,
    pub latest_png: PathBuf,
    pub display_id_file: PathBuf,
    pub size_file: PathBuf,
    pub shim: PathBuf,
}

impl VdispPaths {
    pub fn for_device(state_root: &Path, device_id: &str) -> Self {
        let safe_name: String = device_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dir = state_root.join(if safe_name.is_empty() {
            "device".to_string()
        } else {
            safe_name
        });
        let shim_name = if cfg!(windows) {
            "adb-proxy.cmd"
        } else {
            "adb-proxy"
        };
        Self {
            fifo: dir.join("stream.mkv"),
            latest_png: dir.join("latest.png"),
            display_id_file: dir.join("display_id"),
            size_file: dir.join("size"),
            shim: dir.join(shim_name),
            dir,
        }
    }
}

/// Materialize the executable `adb-proxy` shim that delegates to
/// `<self_exe> adb-proxy --dir <dir> --real-adb <adb> -- "$@"`.
pub fn ensure_adb_proxy_shim(
    state_root: &Path,
    device_id: &str,
    config: &AndroidVdispConfig,
) -> Result<VdispPaths, String> {
    let paths = VdispPaths::for_device(state_root, device_id);
    fs::create_dir_all(&paths.dir).map_err(|e| {
        format!(
            "failed to create vdisp directory {}: {e}",
            paths.dir.display()
        )
    })?;
    fs::write(
        &paths.size_file,
        format!("{}x{}\n", config.width, config.height),
    )
    .map_err(|e| {
        format!(
            "failed to write vdisp size file {}: {e}",
            paths.size_file.display()
        )
    })?;

    let self_exe = std::env::current_exe()
        .map_err(|e| format!("failed to locate current maa-mcp binary: {e}"))?;
    let real_adb = config.adb_bin();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = format!(
            "#!/bin/sh\nexec {} adb-proxy --dir {} --real-adb {} -- \"$@\"\n",
            shell_quote(&self_exe.to_string_lossy()),
            shell_quote(&paths.dir.to_string_lossy()),
            shell_quote(real_adb),
        );
        fs::write(&paths.shim, script).map_err(|e| {
            format!(
                "failed to write adb-proxy shim {}: {e}",
                paths.shim.display()
            )
        })?;
        fs::set_permissions(&paths.shim, fs::Permissions::from_mode(0o755)).map_err(|e| {
            format!(
                "failed to mark adb-proxy shim executable {}: {e}",
                paths.shim.display()
            )
        })?;
    }

    #[cfg(windows)]
    {
        let script = format!(
            "@echo off\r\n\"{}\" adb-proxy --dir \"{}\" --real-adb \"{}\" -- %*\r\n",
            self_exe.display(),
            paths.dir.display(),
            real_adb,
        );
        fs::write(&paths.shim, script).map_err(|e| {
            format!(
                "failed to write adb-proxy shim {}: {e}",
                paths.shim.display()
            )
        })?;
    }

    Ok(paths)
}

#[cfg(unix)]
fn shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Active virtual display session owned by [`AndroidVdispManager`].
struct VdispSession {
    paths: VdispPaths,
    config: AndroidVdispConfig,
    scrcpy: Child,
    ffmpeg: Child,
    display_id: Arc<Mutex<Option<u32>>>,
}

impl VdispSession {
    fn is_alive(&mut self) -> bool {
        matches!(self.scrcpy.try_wait(), Ok(None)) && matches!(self.ffmpeg.try_wait(), Ok(None))
    }

    fn shutdown(&mut self) {
        let _ = self.scrcpy.kill();
        let _ = self.scrcpy.wait();
        let _ = self.ffmpeg.kill();
        let _ = self.ffmpeg.wait();
        let _ = fs::remove_file(&self.paths.display_id_file);
        let _ = fs::remove_file(&self.paths.fifo);
    }
}

impl Drop for VdispSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Snapshot of a managed virtual display's runtime state.
#[derive(Clone, Debug)]
pub struct VdispRuntimeStatus {
    pub running: bool,
    pub display_id: Option<u32>,
    pub has_frame: bool,
}

/// Manages headless `scrcpy` + `ffmpeg` virtual display sessions across devices.
pub struct AndroidVdispManager {
    state_root: PathBuf,
    sessions: Mutex<HashMap<String, VdispSession>>,
}

impl AndroidVdispManager {
    pub fn new(state_root: impl Into<PathBuf>) -> Self {
        Self {
            state_root: state_root.into(),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    pub fn status(&self, device_id: &str) -> VdispRuntimeStatus {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get_mut(device_id) {
            let running = session.is_alive();
            let display_id = *session.display_id.lock().unwrap();
            let has_frame = session.paths.latest_png.is_file();
            if !running {
                sessions.remove(device_id);
                return VdispRuntimeStatus {
                    running: false,
                    display_id: None,
                    has_frame: false,
                };
            }
            return VdispRuntimeStatus {
                running,
                display_id,
                has_frame,
            };
        }
        VdispRuntimeStatus {
            running: false,
            display_id: None,
            has_frame: false,
        }
    }

    pub fn is_running(&self, device_id: &str) -> bool {
        self.status(device_id).running
    }

    /// Ensure the virtual display for `device_id` is running and has produced
    /// at least one frame. Returns `(already_running, display_id)`.
    pub fn start(
        &self,
        device_id: &str,
        config: &AndroidVdispConfig,
    ) -> Result<(bool, u32), String> {
        {
            let mut sessions = self.sessions.lock().unwrap();
            if let Some(session) = sessions.get_mut(device_id) {
                if session.is_alive() {
                    if let Some(id) = *session.display_id.lock().unwrap() {
                        return Ok((true, id));
                    }
                } else {
                    sessions.remove(device_id);
                }
            }
        }

        // Best-effort `adb connect` for wireless TCP addresses (`host:port`).
        if config.address.contains(':') {
            let _ = Command::new(config.adb_bin())
                .arg("connect")
                .arg(&config.address)
                .output();
        }

        let paths = ensure_adb_proxy_shim(&self.state_root, device_id, config)?;
        let _ = fs::remove_file(&paths.fifo);
        let _ = fs::remove_file(&paths.latest_png);
        let _ = fs::remove_file(&paths.display_id_file);

        create_fifo(&paths.fifo)?;

        let mut ffmpeg = Command::new(config.ffmpeg_bin())
            .args([
                "-hide_banner",
                "-loglevel",
                "warning",
                "-fflags",
                "nobuffer",
                "-flags",
                "low_delay",
                "-f",
                "matroska",
                "-i",
            ])
            .arg(&paths.fifo)
            .args(["-f", "image2pipe", "-vcodec", "png", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", config.ffmpeg_bin()))?;

        let ffmpeg_stdout = ffmpeg
            .stdout
            .take()
            .ok_or_else(|| "ffmpeg stdout was not piped".to_string())?;
        let png_target = paths.latest_png.clone();
        std::thread::spawn(move || {
            let _ = pump_png_frames(ffmpeg_stdout, &png_target);
        });

        let mut scrcpy = match Command::new(config.scrcpy_bin())
            .arg("-s")
            .arg(&config.address)
            .arg(format!("--new-display={}", config.display_spec()))
            .arg("--no-window")
            .arg("--no-audio")
            .arg(format!("--max-fps={}", config.max_fps))
            .arg(format!("--record={}", paths.fifo.display()))
            .arg("--record-format=mkv")
            .arg(format!("--start-app={}", config.package))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                let _ = ffmpeg.kill();
                let _ = ffmpeg.wait();
                let _ = fs::remove_file(&paths.fifo);
                return Err(format!("failed to spawn {}: {e}", config.scrcpy_bin()));
            }
        };

        let display_id = Arc::new(Mutex::new(None));
        let last_error = Arc::new(Mutex::new(None));

        if let Some(stdout) = scrcpy.stdout.take() {
            spawn_scrcpy_log_reader(
                stdout,
                Arc::clone(&display_id),
                Arc::clone(&last_error),
                paths.display_id_file.clone(),
            );
        }
        if let Some(stderr) = scrcpy.stderr.take() {
            spawn_scrcpy_log_reader(
                stderr,
                Arc::clone(&display_id),
                Arc::clone(&last_error),
                paths.display_id_file.clone(),
            );
        }

        let mut session = VdispSession {
            paths: paths.clone(),
            config: config.clone(),
            scrcpy,
            ffmpeg,
            display_id: Arc::clone(&display_id),
        };

        let deadline = Instant::now() + config.launch_timeout();
        let ready_id = loop {
            if let Some(id) = *display_id.lock().unwrap()
                && paths.latest_png.is_file()
            {
                break Ok(id);
            }
            if !session.is_alive() {
                let detail = last_error
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "scrcpy exited unexpectedly".into());
                break Err(format!("virtual display failed to start: {detail}"));
            }
            if Instant::now() >= deadline {
                let detail = last_error.lock().unwrap().clone();
                let suffix = detail.map(|msg| format!(" ({msg})")).unwrap_or_default();
                break Err(format!(
                    "timed out waiting for virtual display on {}{suffix}",
                    config.address
                ));
            }
            std::thread::sleep(Duration::from_millis(150));
        };

        match ready_id {
            Ok(id) => {
                self.sessions
                    .lock()
                    .unwrap()
                    .insert(device_id.to_owned(), session);
                Ok((false, id))
            }
            Err(err) => {
                session.shutdown();
                Err(err)
            }
        }
    }

    /// Stop the virtual display session for `device_id`. Returns `true` if a
    /// running session was stopped.
    pub fn stop(&self, device_id: &str) -> bool {
        let removed = self.sessions.lock().unwrap().remove(device_id);
        if let Some(mut session) = removed {
            session.shutdown();
            true
        } else {
            false
        }
    }

    /// Send a normalized tap (`0.0..=1.0`) to the virtual display via
    /// `adb -s <address> shell input -d <display_id> tap <x> <y>`.
    pub fn click_normalized(
        &self,
        device_id: &str,
        nx: f64,
        ny: f64,
    ) -> Result<(u16, u16, u16, u16), String> {
        if !(0.0..=1.0).contains(&nx) || !(0.0..=1.0).contains(&ny) {
            return Err("normalized coordinates must be within 0.0..=1.0".into());
        }
        let (adb_bin, address, display_id, width, height) = {
            let mut sessions = self.sessions.lock().unwrap();
            let Some(session) = sessions.get_mut(device_id) else {
                return Err("virtual display is not running for this device".into());
            };
            if !session.is_alive() {
                sessions.remove(device_id);
                return Err("virtual display is not running for this device".into());
            }
            let Some(display_id) = *session.display_id.lock().unwrap() else {
                return Err("virtual display id is not ready yet".into());
            };
            (
                session.config.adb_bin().to_owned(),
                session.config.address.clone(),
                display_id,
                session.config.width,
                session.config.height,
            )
        };

        let x = ((nx * f64::from(width)).round() as u32).min(width.saturating_sub(1)) as u16;
        let y = ((ny * f64::from(height)).round() as u32).min(height.saturating_sub(1)) as u16;
        let output = Command::new(&adb_bin)
            .args([
                "-s",
                &address,
                "shell",
                "input",
                "-d",
                &display_id.to_string(),
                "tap",
                &x.to_string(),
                &y.to_string(),
            ])
            .output()
            .map_err(|e| format!("failed to run {adb_bin}: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "adb input tap failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok((x, y, width as u16, height as u16))
    }
}

fn spawn_scrcpy_log_reader<R: Read + Send + 'static>(
    reader: R,
    display_id: Arc<Mutex<Option<u32>>>,
    last_error: Arc<Mutex<Option<String>>>,
    display_id_file: PathBuf,
) {
    std::thread::spawn(move || {
        let mut buf = BufReader::new(reader);
        let mut line = String::new();
        while buf.read_line(&mut line).unwrap_or(0) > 0 {
            let trimmed = line.trim();
            if let Some(id) = parse_scrcpy_display_id(trimmed) {
                *display_id.lock().unwrap() = Some(id);
                let _ = fs::write(&display_id_file, format!("{id}\n"));
            } else if trimmed.starts_with("ERROR:") || trimmed.contains("ERROR:") {
                *last_error.lock().unwrap() = Some(trimmed.to_owned());
            }
            line.clear();
        }
    });
}

/// Parse `id=<N>` from a scrcpy log line such as
/// `[server] INFO: New display: 1280x720/240 (id=3)`.
pub fn parse_scrcpy_display_id(line: &str) -> Option<u32> {
    if !line.contains("New display:") {
        return None;
    }
    let (_, after) = line.split_once("(id=")?;
    let (digits, _) = after.split_once(')')?;
    digits.parse::<u32>().ok()
}

/// Read concatenated PNG images from `reader` (e.g. `ffmpeg -f image2pipe -vcodec png -`)
/// and atomically replace `out_path` for each complete frame.
pub fn pump_png_frames<R: Read>(mut reader: R, out_path: &Path) -> io::Result<usize> {
    let tmp_path = out_path.with_extension("png.tmp");
    let mut buf = Vec::with_capacity(256 * 1024);
    let mut chunk = [0u8; 65_536];
    let mut count = 0usize;

    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        while let Some(start) = find_subslice(&buf, PNG_SIG) {
            if start > 0 {
                buf.drain(..start);
            }
            let Some(end_rel) = find_subslice(&buf[PNG_SIG.len()..], PNG_IEND) else {
                break;
            };
            let frame_end = PNG_SIG.len() + end_rel + PNG_IEND.len();
            let frame = &buf[..frame_end];
            let mut file = File::create(&tmp_path)?;
            file.write_all(frame)?;
            file.flush()?;
            drop(file);
            fs::rename(&tmp_path, out_path)?;
            buf.drain(..frame_end);
            count += 1;
        }
        // Prevent unbounded memory growth on corrupt streams without a PNG header.
        if buf.len() > 16 * 1024 * 1024 {
            buf.clear();
        }
    }
    let _ = fs::remove_file(&tmp_path);
    Ok(count)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn create_fifo(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let status = Command::new("mkfifo")
            .arg(path)
            .status()
            .map_err(|e| format!("failed to run mkfifo for {}: {e}", path.display()))?;
        if !status.success() {
            return Err(format!("mkfifo failed for {}", path.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("Android virtual display FIFO streaming is only supported on Unix".into())
    }
}

/// Decision made by the `adb-proxy` subcommand for an incoming ADB invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdbProxyAction {
    /// Serve the cached `latest.png` file directly to stdout.
    ServeLatestPng,
    /// Reject unsupported raw/pull screencap probes so MaaCore selects `screencap -p`.
    RejectScreencap,
    /// Print synthetic `Physical size: WxH` for `wm size`.
    PrintWmSize(String),
    /// Forward modified arguments to the real `adb` binary.
    Forward(Vec<String>),
}

/// Pure routing logic for `maa-mcp adb-proxy`, separated for unit testing.
pub fn plan_adb_proxy_action(
    adb_args: &[String],
    display_id: Option<u32>,
    size_hint: Option<&str>,
) -> AdbProxyAction {
    // Skip leading global adb options like `-s <serial>`, `-H <host>`, `-P <port>`, `-t <id>`.
    let mut idx = 0usize;
    while idx < adb_args.len() {
        let arg = adb_args[idx].as_str();
        if matches!(arg, "-s" | "-H" | "-P" | "-t" | "-L") && idx + 1 < adb_args.len() {
            idx += 2;
        } else if matches!(arg, "-d" | "-e" | "-a") {
            idx += 1;
        } else {
            break;
        }
    }

    let Some(subcmd) = adb_args.get(idx).map(String::as_str) else {
        return AdbProxyAction::Forward(adb_args.to_vec());
    };
    if !matches!(subcmd, "exec-out" | "shell") {
        return AdbProxyAction::Forward(adb_args.to_vec());
    }

    let rest = &adb_args[idx + 1..];
    if rest.is_empty() {
        return AdbProxyAction::Forward(adb_args.to_vec());
    }

    let joined = rest.join(" ");
    let trimmed = joined.trim();

    if trimmed.contains("screencap") {
        let wants_png_stdout = trimmed.contains("-p")
            && !trimmed.contains("/sdcard")
            && !trimmed.contains("/data/")
            && !trimmed.contains(".png")
            && !trimmed.contains('>');
        return if wants_png_stdout {
            AdbProxyAction::ServeLatestPng
        } else {
            AdbProxyAction::RejectScreencap
        };
    }

    if trimmed == "wm size"
        && let Some(size) = size_hint.map(str::trim).filter(|s| !s.is_empty())
    {
        return AdbProxyAction::PrintWmSize(format!("Physical size: {size}\n"));
    }

    if let Some(id) = display_id
        && let Some(rewritten) = rewrite_shell_command_for_display(rest, id)
    {
        let mut forwarded = adb_args[..=idx].to_vec();
        forwarded.extend(rewritten);
        return AdbProxyAction::Forward(forwarded);
    }

    AdbProxyAction::Forward(adb_args.to_vec())
}

fn rewrite_shell_command_for_display(rest: &[String], display_id: u32) -> Option<Vec<String>> {
    // Handle both single-string (`adb shell "input tap 1 2"`) and multi-arg
    // (`adb shell input tap 1 2`) invocations.
    let joined = rest.join(" ");
    let trimmed = joined.trim();
    if trimmed.starts_with("input ") && !trimmed.contains(" -d ") {
        let after = trimmed.strip_prefix("input ").unwrap();
        let rewritten = format!("input -d {display_id} {after}");
        return Some(if rest.len() == 1 {
            vec![rewritten]
        } else {
            let mut out = vec![
                "input".to_string(),
                "-d".to_string(),
                display_id.to_string(),
            ];
            out.extend_from_slice(&rest[1..]);
            out
        });
    }
    if trimmed.starts_with("am start ") && !trimmed.contains("--display") {
        let after = trimmed.strip_prefix("am start ").unwrap();
        let rewritten = format!("am start --display {display_id} {after}");
        return Some(if rest.len() == 1 {
            vec![rewritten]
        } else {
            let mut out = vec![
                "am".to_string(),
                "start".to_string(),
                "--display".to_string(),
                display_id.to_string(),
            ];
            out.extend_from_slice(&rest[2..]);
            out
        });
    }
    None
}

/// Entrypoint for `maa-mcp adb-proxy --dir <DIR> [--real-adb PATH] -- <adb args...>`.
pub fn run_adb_proxy_command(args: &[String]) -> Result<i32, String> {
    let mut dir: Option<PathBuf> = None;
    let mut real_adb = "adb".to_string();
    let mut adb_args: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--dir" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --dir".to_string())?;
                dir = Some(PathBuf::from(value));
            }
            "--real-adb" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or_else(|| "missing value for --real-adb".to_string())?;
                real_adb = value.clone();
            }
            "--" => {
                adb_args.extend_from_slice(&args[idx + 1..]);
                break;
            }
            other => return Err(format!("unknown adb-proxy argument: {other}")),
        }
        idx += 1;
    }

    let dir = dir.ok_or_else(|| "adb-proxy requires --dir <PATH>".to_string())?;
    let display_id = fs::read_to_string(dir.join("display_id"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());
    let size_hint = fs::read_to_string(dir.join("size")).ok();

    match plan_adb_proxy_action(&adb_args, display_id, size_hint.as_deref()) {
        AdbProxyAction::ServeLatestPng => {
            let png_path = dir.join("latest.png");
            let bytes = fs::read(&png_path).map_err(|e| {
                format!(
                    "adb-proxy: virtual display frame {} unavailable: {e}",
                    png_path.display()
                )
            })?;
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&bytes)
                .map_err(|e| format!("adb-proxy: stdout write failed: {e}"))?;
            stdout
                .flush()
                .map_err(|e| format!("adb-proxy: stdout flush failed: {e}"))?;
            Ok(0)
        }
        AdbProxyAction::RejectScreencap => Ok(1),
        AdbProxyAction::PrintWmSize(line) => {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(line.as_bytes())
                .map_err(|e| format!("adb-proxy: stdout write failed: {e}"))?;
            Ok(0)
        }
        AdbProxyAction::Forward(forwarded) => {
            let status = Command::new(&real_adb)
                .args(&forwarded)
                .status()
                .map_err(|e| format!("adb-proxy: failed to exec {real_adb}: {e}"))?;
            Ok(status.code().unwrap_or(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scrcpy_display_id_line() {
        assert_eq!(
            parse_scrcpy_display_id("[server] INFO: New display: 1280x720/240 (id=3)"),
            Some(3)
        );
        assert_eq!(
            parse_scrcpy_display_id("[server] INFO: Device: [Xiaomi] Xiaomi MI 9"),
            None
        );
    }

    #[test]
    fn pumps_multiple_concatenated_png_frames_atomically() {
        let dir = std::env::temp_dir().join(format!("maa_mcp_vdisp_pump_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("latest.png");

        let mut frame1 = Vec::new();
        frame1.extend_from_slice(PNG_SIG);
        frame1.extend_from_slice(b"FRAME_ONE");
        frame1.extend_from_slice(PNG_IEND);

        let mut frame2 = Vec::new();
        frame2.extend_from_slice(PNG_SIG);
        frame2.extend_from_slice(b"FRAME_TWO_LONGER");
        frame2.extend_from_slice(PNG_IEND);

        let mut stream = Vec::new();
        stream.extend_from_slice(b"junk-prefix");
        stream.extend_from_slice(&frame1);
        stream.extend_from_slice(&frame2);

        let count = pump_png_frames(&stream[..], &out).unwrap();
        assert_eq!(count, 2);
        assert_eq!(fs::read(&out).unwrap(), frame2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adb_proxy_routes_screencap_input_am_start_and_wm_size() {
        let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        assert_eq!(
            plan_adb_proxy_action(
                &s(&["-s", "192.168.1.2:5555", "exec-out", "screencap", "-p"]),
                Some(3),
                Some("1280x720")
            ),
            AdbProxyAction::ServeLatestPng
        );
        assert_eq!(
            plan_adb_proxy_action(
                &s(&["-s", "192.168.1.2:5555", "exec-out", "screencap"]),
                Some(3),
                Some("1280x720")
            ),
            AdbProxyAction::RejectScreencap
        );
        assert_eq!(
            plan_adb_proxy_action(
                &s(&["-s", "192.168.1.2:5555", "shell", "wm", "size"]),
                Some(3),
                Some("1280x720")
            ),
            AdbProxyAction::PrintWmSize("Physical size: 1280x720\n".into())
        );
        assert_eq!(
            plan_adb_proxy_action(
                &s(&[
                    "-s",
                    "192.168.1.2:5555",
                    "shell",
                    "input",
                    "tap",
                    "640",
                    "360"
                ]),
                Some(3),
                None
            ),
            AdbProxyAction::Forward(s(&[
                "-s",
                "192.168.1.2:5555",
                "shell",
                "input",
                "-d",
                "3",
                "tap",
                "640",
                "360"
            ]))
        );
        assert_eq!(
            plan_adb_proxy_action(
                &s(&["-s", "192.168.1.2:5555", "shell", "input swipe 1 2 3 4"]),
                Some(3),
                None
            ),
            AdbProxyAction::Forward(s(&[
                "-s",
                "192.168.1.2:5555",
                "shell",
                "input -d 3 swipe 1 2 3 4"
            ]))
        );
        assert_eq!(
            plan_adb_proxy_action(
                &s(&[
                    "-s",
                    "192.168.1.2:5555",
                    "shell",
                    "am",
                    "start",
                    "-n",
                    "pkg/.Act"
                ]),
                Some(3),
                None
            ),
            AdbProxyAction::Forward(s(&[
                "-s",
                "192.168.1.2:5555",
                "shell",
                "am",
                "start",
                "--display",
                "3",
                "-n",
                "pkg/.Act"
            ]))
        );
        assert_eq!(
            plan_adb_proxy_action(&s(&["devices"]), Some(3), None),
            AdbProxyAction::Forward(s(&["devices"]))
        );
    }
}
