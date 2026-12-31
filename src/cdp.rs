//! Cross-platform Chromium/Edge Chrome DevTools Protocol (CDP) driver
//! and local authenticated HTTP/SOCKS5 proxy relay.
//!
//! Zero external WebSocket or TLS crate dependencies: drives locally installed
//! Chrome, Chromium, Brave, or Edge directly over localhost TCP + RFC 6455.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::encode_base64;

const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

static LIVE_PIDS: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();

fn live_pids() -> &'static Mutex<HashSet<u32>> {
    LIVE_PIDS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn track_pid(pid: u32) {
    if let Ok(mut guard) = live_pids().lock() {
        guard.insert(pid);
    }
}

fn untrack_pid(pid: u32) {
    if let Ok(mut guard) = live_pids().lock() {
        guard.remove(&pid);
    }
}

#[cfg(unix)]
fn terminate_pid_tree(pid: u32, wait_grace: bool) {
    // Kill the whole browser process group (launched with process_group(0)).
    unsafe {
        let _ = libc::kill(-(pid as i32), libc::SIGTERM);
    }
    if wait_grace {
        std::thread::sleep(Duration::from_millis(350));
    }
    unsafe {
        if libc::kill(-(pid as i32), 0) == 0 {
            let _ = libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
}

#[cfg(windows)]
fn terminate_pid_tree(pid: u32, _wait_grace: bool) {
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(any(unix, windows)))]
fn terminate_pid_tree(_pid: u32, _wait_grace: bool) {}

/// Best-effort termination of every live Chromium/Edge child tracked by this process.
pub fn shutdown_all_browsers() {
    let pids: Vec<u32> = live_pids()
        .lock()
        .map(|mut g| g.drain().collect())
        .unwrap_or_default();
    for pid in pids {
        terminate_pid_tree(pid, false);
    }
}

/// Detect whether the process runs inside a Linux container (Docker/Podman/LXC).
pub fn is_running_in_docker() -> bool {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/.dockerenv").exists() {
            return true;
        }
        if let Ok(cgroup) = fs::read_to_string("/proc/1/cgroup") {
            return cgroup.contains("docker")
                || cgroup.contains("containerd")
                || cgroup.contains("kubepods");
        }
    }
    false
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Locate a local Chrome, Chromium, Brave, or Microsoft Edge executable.
pub fn detect_browser() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("WIREMUX_CHROMIUM") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        const CANDIDATES: &[&str] = &[
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ];
        for raw in CANDIDATES {
            let p = PathBuf::from(raw);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        const REL_PATHS: &[&str] = &[
            r"Google\Chrome\Application\chrome.exe",
            r"Microsoft\Edge\Application\msedge.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ];
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                for rel in REL_PATHS {
                    let p = PathBuf::from(&base).join(rel);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        const ABS_PATHS: &[&str] = &[
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/snap/bin/chromium",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
        ];
        for raw in ABS_PATHS {
            let p = PathBuf::from(raw);
            if p.is_file() {
                return Some(p);
            }
        }
        for bin in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ] {
            if let Some(p) = find_in_path(bin) {
                return Some(p);
            }
        }
    }

    let _ = find_in_path;
    None
}

/// Reserve a free loopback TCP port for Chrome CDP.
pub fn allocate_ephemeral_port() -> Result<u16, String> {
    let listener = StdTcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("Failed allocating local CDP port: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("Failed reading local CDP port: {e}"))
}

/// Managed browser subprocess handle that cleans up its tracked PID on drop.
pub struct BrowserChild {
    child: Child,
    pid: u32,
}

impl BrowserChild {
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, std::io::Error> {
        let res = self.child.try_wait()?;
        if res.is_some() {
            untrack_pid(self.pid);
        }
        Ok(res)
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.try_wait(), Ok(None))
    }

    pub fn terminate(&mut self) {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            untrack_pid(self.pid);
            return;
        }
        terminate_pid_tree(self.pid, true);
        let _ = self.child.kill();
        let _ = self.child.wait();
        untrack_pid(self.pid);
    }
}

impl Drop for BrowserChild {
    fn drop(&mut self) {
        untrack_pid(self.pid);
    }
}

const CHROMIUM_LOCK_FILES: &[&str] = &[
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    "DevToolsActivePort",
    "Default/LOCK",
];

const PROFILE_PRUNE_TOP: &[&str] = &[
    "GrShaderCache",
    "GraphiteDawnCache",
    "ShaderCache",
    "component_crx_cache",
    "BrowserMetrics",
    "Crashpad",
    "OptGuideOnDeviceModel",
    "OnDeviceHeadSuggestModel",
    "Safe Browsing",
    "WidevineCdm",
];

const PROFILE_PRUNE_DEFAULT: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Media Cache",
    "blob_storage",
    "File System",
    "Service Worker/CacheStorage",
    "Service Worker/ScriptCache",
];

/// Remove Chromium singleton lock files left by crashed or killed instances.
pub fn clear_chromium_locks(profile_dir: &Path) {
    for rel in CHROMIUM_LOCK_FILES {
        let path = profile_dir.join(rel);
        if fs::symlink_metadata(&path).is_ok() {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Remove heavy caches while keeping cookies, Local Storage, IndexedDB, and Network state.
pub fn prune_profile_dir(profile_dir: &Path) {
    if !profile_dir.is_dir() {
        return;
    }
    clear_chromium_locks(profile_dir);
    for rel in PROFILE_PRUNE_TOP {
        let target = profile_dir.join(rel);
        if target.exists() {
            let _ = fs::remove_dir_all(&target);
        }
    }
    let default_dir = profile_dir.join("Default");
    if default_dir.is_dir() {
        for rel in PROFILE_PRUNE_DEFAULT {
            let target = default_dir.join(rel);
            if target.exists() {
                let _ = fs::remove_dir_all(&target);
            }
        }
    }
}

/// Launch Chromium/Edge with CDP debugging enabled on `127.0.0.1:port`.
pub fn launch_browser(
    browser_path: &Path,
    port: u16,
    profile_dir: &Path,
    start_url: &str,
    headless: bool,
    proxy_relay_url: Option<&str>,
) -> Result<BrowserChild, String> {
    fs::create_dir_all(profile_dir)
        .map_err(|e| format!("Failed creating browser profile dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(profile_dir, fs::Permissions::from_mode(0o700));
    }
    clear_chromium_locks(profile_dir);

    let mut cmd = Command::new(browser_path);
    cmd.arg(format!("--remote-debugging-port={port}"))
        .arg("--remote-allow-origins=*")
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("--window-size=1280,820")
        .arg("--window-position=0,0")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-dev-shm-usage");

    if let Some(relay_url) = proxy_relay_url {
        cmd.arg(format!("--proxy-server={relay_url}"))
            .arg("--proxy-bypass-list=<-loopback>");
    }
    if headless {
        cmd.arg("--headless=new").arg("--disable-gpu");
    }
    if is_running_in_docker() || std::env::var("CI").as_deref() == Ok("true") {
        cmd.arg("--no-sandbox");
    }
    cmd.arg(start_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut flags = 0x0000_0200u32; // CREATE_NEW_PROCESS_GROUP
        if headless {
            flags |= 0x0800_0000u32; // CREATE_NO_WINDOW
        }
        cmd.creation_flags(flags);
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed launching browser {}: {e}", browser_path.display()))?;
    let pid = child.id();
    track_pid(pid);
    Ok(BrowserChild { child, pid })
}

async fn read_http_head(
    stream: &mut TcpStream,
    req_timeout: Duration,
) -> Result<(Vec<u8>, usize), String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        let n = timeout(req_timeout, stream.read(&mut tmp))
            .await
            .map_err(|_| "HTTP read timed out".to_string())?
            .map_err(|e| format!("HTTP read failed: {e}"))?;
        if n == 0 {
            return Err("Unexpected EOF reading HTTP headers".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((buf, pos));
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err("HTTP headers exceeded size limit".to_string());
        }
    }
}

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let rel_end = raw[i..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[i..i + rel_end]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        i += rel_end + 2;
        if size == 0 {
            return Some(out);
        }
        if i + size > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[i..i + size]);
        i += size;
        if raw.get(i..i + 2) == Some(b"\r\n") {
            i += 2;
        }
    }
    Some(out)
}

/// Perform a plain HTTP/1.1 GET against Chrome's localhost CDP JSON endpoint.
pub async fn cdp_http_get_json(
    port: u16,
    path: &str,
    req_timeout: Duration,
) -> Result<Value, String> {
    let fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("CDP connect failed: {e}"))?;
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("CDP request write failed: {e}"))?;
        let (mut buf, head_end) = read_http_head(&mut stream, req_timeout).await?;
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let status_line = head.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
            return Err(format!("CDP endpoint returned: {status_line}"));
        }
        let body_start = head_end + 4;
        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "content-length" {
                    content_len = vl.parse::<usize>().ok();
                } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
        }
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(cl) = content_len {
                if buf.len() - body_start >= cl {
                    break;
                }
            }
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > MAX_WS_MESSAGE_BYTES {
                        return Err("CDP JSON response exceeded size limit".to_string());
                    }
                }
                Err(e) => return Err(format!("CDP body read failed: {e}")),
            }
        }
        let raw_body = &buf[body_start..];
        let body = if chunked {
            decode_chunked_body(raw_body)
                .ok_or_else(|| "Invalid chunked CDP response".to_string())?
        } else if let Some(cl) = content_len {
            raw_body[..cl.min(raw_body.len())].to_vec()
        } else {
            raw_body.to_vec()
        };
        serde_json::from_slice(&body).map_err(|e| format!("Invalid CDP JSON: {e}"))
    };
    timeout(req_timeout, fut)
        .await
        .map_err(|_| "CDP HTTP request timed out".to_string())?
}

fn parse_ws_url(ws_url: &str) -> Result<(String, u16, String), String> {
    let rest = ws_url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("Only ws:// CDP URLs are supported: {ws_url}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port_str) = if let Some(v6) = authority.strip_prefix('[') {
        v6.split_once("]:")
            .ok_or_else(|| format!("Invalid IPv6 WebSocket URL: {ws_url}"))?
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => (authority, "80"),
        }
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("Invalid port in WebSocket URL: {ws_url}"))?;
    Ok((host.to_string(), port, path))
}

/// Async RFC 6455 WebSocket client tailored for Chrome DevTools Protocol.
pub struct CdpClient {
    stream: TcpStream,
    buf: Vec<u8>,
    next_id: u64,
}

impl CdpClient {
    pub async fn connect(ws_url: &str, req_timeout: Duration) -> Result<Self, String> {
        let (host, port, path) = parse_ws_url(ws_url)?;
        let fut = async {
            let mut stream = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| format!("CDP WebSocket TCP connect failed: {e}"))?;
            let mut key_bytes = [0u8; 16];
            getrandom::getrandom(&mut key_bytes)
                .map_err(|e| format!("RNG error during WebSocket handshake: {e}"))?;
            let sec_key = encode_base64(&key_bytes);
            let req = format!(
                "GET {path} HTTP/1.1\r\n\
Host: {host}:{port}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {sec_key}\r\n\
Sec-WebSocket-Version: 13\r\n\r\n"
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("CDP handshake write failed: {e}"))?;
            let (raw, head_end) = read_http_head(&mut stream, req_timeout).await?;
            let first_line = std::str::from_utf8(&raw[..head_end])
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            if !first_line.contains(" 101 ") && !first_line.ends_with(" 101") {
                return Err(format!("CDP WebSocket handshake rejected: {first_line}"));
            }
            let leftover = raw[head_end + 4..].to_vec();
            Ok(Self {
                stream,
                buf: leftover,
                next_id: 1,
            })
        };
        timeout(req_timeout, fut)
            .await
            .map_err(|_| "CDP WebSocket connect timed out".to_string())?
    }

    async fn read_exact_buffered(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut tmp = [0u8; 4096];
        while self.buf.len() < n {
            let read = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("CDP WebSocket read failed: {e}"))?;
            if read == 0 {
                return Err("CDP WebSocket closed by browser".to_string());
            }
            self.buf.extend_from_slice(&tmp[..read]);
        }
        let out: Vec<u8> = self.buf.drain(..n).collect();
        Ok(out)
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut mask = [0u8; 4];
        getrandom::getrandom(&mut mask).map_err(|e| format!("RNG error masking WS frame: {e}"))?;
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream
            .write_all(&frame)
            .await
            .map_err(|e| format!("CDP WebSocket write failed: {e}"))
    }

    async fn read_message(&mut self) -> Result<String, String> {
        let mut assembled = Vec::new();
        loop {
            let hdr = self.read_exact_buffered(2).await?;
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7f) as u64;
            if len == 126 {
                let ext = self.read_exact_buffered(2).await?;
                len = u16::from_be_bytes([ext[0], ext[1]]) as u64;
            } else if len == 127 {
                let ext = self.read_exact_buffered(8).await?;
                len = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                ]);
            }
            if len > MAX_WS_MESSAGE_BYTES as u64
                || assembled.len().saturating_add(len as usize) > MAX_WS_MESSAGE_BYTES
            {
                return Err("CDP WebSocket message exceeded 16 MiB limit".to_string());
            }
            let mask_key = if masked {
                self.read_exact_buffered(4).await?
            } else {
                Vec::new()
            };
            let mut payload = self.read_exact_buffered(len as usize).await?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask_key[i & 3];
                }
            }

            match opcode {
                0x8 => return Err("CDP WebSocket closed by browser".to_string()),
                0x9 => {
                    self.write_frame(0xA, &payload).await?;
                }
                0xA => {}
                0x0..=0x2 => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return String::from_utf8(assembled)
                            .map_err(|e| format!("Invalid UTF-8 from CDP: {e}"));
                    }
                }
                _ => {}
            }
        }
    }

    pub async fn call(
        &mut self,
        method: &str,
        params: Value,
        req_timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = serde_json::json!({
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        let fut = async {
            self.write_frame(0x1, payload.as_bytes()).await?;
            loop {
                let raw = self.read_message().await?;
                let val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid JSON from CDP: {e}"))?;
                if val.get("id").and_then(Value::as_u64) != Some(id) {
                    continue;
                }
                if let Some(err) = val.get("error") {
                    return Err(format!("CDP {method} failed: {err}"));
                }
                return Ok(val.get("result").cloned().unwrap_or(Value::Null));
            }
        };
        timeout(req_timeout, fut)
            .await
            .map_err(|_| format!("CDP {method} timed out"))?
    }

    pub async fn eval_js(
        &mut self,
        expression: &str,
        req_timeout: Duration,
    ) -> Result<Value, String> {
        let res = self
            .call(
                "Runtime.evaluate",
                serde_json::json!({
                    "expression": expression,
                    "awaitPromise": true,
                    "returnByValue": true,
                }),
                req_timeout,
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let desc = exc
                .get("exception")
                .and_then(|e| e.get("description"))
                .and_then(Value::as_str)
                .or_else(|| exc.get("text").and_then(Value::as_str))
                .unwrap_or("JS evaluation error");
            return Err(desc.to_string());
        }
        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }
}

/// Ask Chromium to flush cookies and exit cleanly before forcing process termination.
pub async fn graceful_close(mut browser_cdp: Option<CdpClient>, child: &mut BrowserChild) {
    if let Some(ref mut cdp) = browser_cdp {
        let _ = cdp
            .call(
                "Browser.close",
                serde_json::json!({}),
                Duration::from_secs(3),
            )
            .await;
    }
    drop(browser_cdp);
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if !child.is_running() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    child.terminate();
}

/// Upstream HTTP or SOCKS5 proxy configuration (credentials stay out of public APIs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxy {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

fn has_unsafe_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn percent_decode(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("Invalid percent-encoding in proxy credentials".to_string());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "Invalid percent-encoding in proxy credentials".to_string())?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| "Invalid percent-encoding in proxy credentials".to_string())?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Proxy credentials must be valid UTF-8".to_string())
}

impl UpstreamProxy {
    pub fn parse(
        raw_server: &str,
        user_override: Option<&str>,
        pass_override: Option<&str>,
    ) -> Result<Self, String> {
        let trimmed = raw_server.trim();
        if trimmed.is_empty() {
            return Err("Proxy URL cannot be empty".to_string());
        }
        if has_unsafe_chars(trimmed) {
            return Err("Proxy URL contains invalid control characters".to_string());
        }
        let (scheme, after_scheme) = if let Some((s, rest)) = trimmed.split_once("://") {
            let sl = s.to_ascii_lowercase();
            match sl.as_str() {
                "http" | "https" | "socks5" | "socks5h" => (sl, rest),
                _ => {
                    return Err(format!(
                        "Unsupported proxy scheme: {s} (use http or socks5)"
                    ))
                }
            }
        } else {
            ("http".to_string(), trimmed)
        };

        let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
        let (cred_part, host_port) = match authority.rsplit_once('@') {
            Some((c, hp)) => (Some(c), hp),
            None => (None, authority),
        };
        if host_port.is_empty() || host_port.chars().any(char::is_whitespace) {
            return Err("Invalid proxy host".to_string());
        }
        let (host, port_str) = if let Some(v6) = host_port.strip_prefix('[') {
            v6.split_once("]:")
                .ok_or_else(|| "Invalid IPv6 proxy address (expected [host]:port)".to_string())?
        } else {
            host_port
                .rsplit_once(':')
                .ok_or_else(|| "Proxy URL must include a port (host:port)".to_string())?
        };
        if host.is_empty() || host.chars().any(char::is_whitespace) || has_unsafe_chars(host) {
            return Err("Invalid proxy hostname".to_string());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("Invalid proxy port: {port_str}"))?;
        if port == 0 {
            return Err("Proxy port cannot be 0".to_string());
        }

        let (mut username, mut password) = if let Some(cp) = cred_part {
            if let Some((u, p)) = cp.split_once(':') {
                (percent_decode(u)?, percent_decode(p)?)
            } else {
                (percent_decode(cp)?, String::new())
            }
        } else {
            (String::new(), String::new())
        };

        if let Some(u) = user_override {
            if !u.is_empty() {
                username = u.to_string();
            }
        }
        if let Some(p) = pass_override {
            if !p.is_empty() {
                password = p.to_string();
            }
        }

        if has_unsafe_chars(&username) || has_unsafe_chars(&password) {
            return Err("Proxy credentials contain invalid control characters".to_string());
        }
        if matches!(scheme.as_str(), "socks5" | "socks5h")
            && (username.len() > 255 || password.len() > 255)
        {
            return Err("SOCKS5 credentials must not exceed 255 bytes".to_string());
        }

        Ok(Self {
            scheme,
            host: host.to_string(),
            port,
            username,
            password,
        })
    }

    pub fn clean_server(&self) -> String {
        if self.host.contains(':') {
            format!("{}://[{}]:{}", self.scheme, self.host, self.port)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }

    fn is_socks5(&self) -> bool {
        matches!(self.scheme.as_str(), "socks5" | "socks5h")
    }

    fn basic_auth_header(&self) -> Option<String> {
        if self.username.is_empty() && self.password.is_empty() {
            return None;
        }
        let raw = format!("{}:{}", self.username, self.password);
        Some(format!("Basic {}", encode_base64(raw.as_bytes())))
    }
}

/// Replace embedded `scheme://user:pass@` tokens with `scheme://***@`.
pub fn redact_proxy_creds(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("://") {
        let split = idx + 3;
        out.push_str(&rest[..split]);
        let after = &rest[split..];
        let seg_end = after
            .find(|c: char| c == '/' || c.is_whitespace())
            .unwrap_or(after.len());
        let seg = &after[..seg_end];
        if let Some(at) = seg.rfind('@') {
            out.push_str("***@");
            out.push_str(&seg[at + 1..]);
        } else {
            out.push_str(seg);
        }
        rest = &after[seg_end..];
    }
    out.push_str(rest);
    out
}

async fn connect_socks5(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    req_timeout: Duration,
) -> Result<TcpStream, String> {
    let fut = async {
        let mut sock = TcpStream::connect((upstream.host.as_str(), upstream.port))
            .await
            .map_err(|e| {
                format!(
                    "VPN proxy connection failed: {}",
                    redact_proxy_creds(&e.to_string())
                )
            })?;
        let use_auth = !upstream.username.is_empty() || !upstream.password.is_empty();
        let method = if use_auth { 2u8 } else { 0u8 };
        sock.write_all(&[5, 1, method])
            .await
            .map_err(|_| "SOCKS5 greeting failed".to_string())?;
        let mut reply = [0u8; 2];
        sock.read_exact(&mut reply)
            .await
            .map_err(|_| "SOCKS5 proxy closed connection".to_string())?;
        if reply != [5, method] {
            return Err("SOCKS5 authentication method rejected".to_string());
        }
        if use_auth {
            let ub = upstream.username.as_bytes();
            let pb = upstream.password.as_bytes();
            let mut auth_msg = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_msg.push(1);
            auth_msg.push(ub.len() as u8);
            auth_msg.extend_from_slice(ub);
            auth_msg.push(pb.len() as u8);
            auth_msg.extend_from_slice(pb);
            sock.write_all(&auth_msg)
                .await
                .map_err(|_| "SOCKS5 authentication write failed".to_string())?;
            sock.read_exact(&mut reply)
                .await
                .map_err(|_| "SOCKS5 authentication response failed".to_string())?;
            if reply != [1, 0] {
                return Err("VPN proxy authentication failed (SOCKS5)".to_string());
            }
        }

        let mut req = Vec::with_capacity(target_host.len() + 10);
        req.extend_from_slice(&[5, 1, 0]);
        match target_host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            Ok(IpAddr::V6(v6)) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
            Err(_) => {
                let hb = target_host.as_bytes();
                if hb.is_empty() || hb.len() > 255 {
                    return Err("Invalid SOCKS5 target hostname".to_string());
                }
                req.push(3);
                req.push(hb.len() as u8);
                req.extend_from_slice(hb);
            }
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        sock.write_all(&req)
            .await
            .map_err(|_| "SOCKS5 CONNECT write failed".to_string())?;
        let mut resp4 = [0u8; 4];
        sock.read_exact(&mut resp4)
            .await
            .map_err(|_| "SOCKS5 CONNECT response failed".to_string())?;
        if resp4[0] != 5 || resp4[1] != 0 {
            return Err(format!("SOCKS5 proxy rejected target (code {})", resp4[1]));
        }
        let skip = match resp4[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut l = [0u8; 1];
                sock.read_exact(&mut l)
                    .await
                    .map_err(|_| "SOCKS5 domain length read failed".to_string())?;
                l[0] as usize + 2
            }
            _ => return Err("Invalid SOCKS5 address type in reply".to_string()),
        };
        let mut drain = vec![0u8; skip];
        sock.read_exact(&mut drain)
            .await
            .map_err(|_| "SOCKS5 reply drain failed".to_string())?;
        Ok(sock)
    };
    timeout(req_timeout, fut)
        .await
        .map_err(|_| "VPN proxy timed out, change or remove proxy".to_string())?
}

async fn connect_http_tunnel(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    req_timeout: Duration,
) -> Result<(TcpStream, Vec<u8>), String> {
    let fut = async {
        let mut sock = TcpStream::connect((upstream.host.as_str(), upstream.port))
            .await
            .map_err(|e| {
                format!(
                    "VPN proxy connection failed: {}",
                    redact_proxy_creds(&e.to_string())
                )
            })?;
        let target = if target_host.contains(':') {
            format!("[{target_host}]:{target_port}")
        } else {
            format!("{target_host}:{target_port}")
        };
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(auth) = upstream.basic_auth_header() {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        req.push_str("Connection: keep-alive\r\n\r\n");
        sock.write_all(req.as_bytes())
            .await
            .map_err(|_| "VPN proxy write failed".to_string())?;
        let (raw, head_end) = read_http_head(&mut sock, req_timeout).await?;
        let status_line = std::str::from_utf8(&raw[..head_end])
            .ok()
            .and_then(|s| s.lines().next())
            .unwrap_or("");
        if status_line.contains(" 407 ") || status_line.ends_with(" 407") {
            return Err("VPN proxy authentication failed (HTTP 407)".to_string());
        }
        if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
            return Err(format!("VPN proxy rejected CONNECT: {status_line}"));
        }
        let leftover = raw[head_end + 4..].to_vec();
        Ok((sock, leftover))
    };
    timeout(req_timeout, fut)
        .await
        .map_err(|_| "VPN proxy timed out, change or remove proxy".to_string())?
}

/// Verify an upstream proxy can establish a tunnel to `target_host:target_port`.
pub async fn preflight_proxy(
    upstream: &UpstreamProxy,
    target_host: &str,
    target_port: u16,
    req_timeout: Duration,
) -> Result<(), String> {
    if upstream.is_socks5() {
        let _ = connect_socks5(upstream, target_host, target_port, req_timeout).await?;
    } else {
        let _ = connect_http_tunnel(upstream, target_host, target_port, req_timeout).await?;
    }
    Ok(())
}

/// Localhost unauthenticated HTTP proxy relay forwarding Chrome traffic to one upstream proxy.
pub struct LocalProxyRelay {
    pub local_url: String,
    upstream_errors: Arc<AtomicUsize>,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl LocalProxyRelay {
    pub async fn start(upstream: UpstreamProxy) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Failed starting local proxy relay: {e}"))?;
        let addr: SocketAddr = listener
            .local_addr()
            .map_err(|e| format!("Failed reading local proxy relay port: {e}"))?;
        let local_url = format!("http://127.0.0.1:{}", addr.port());
        let upstream_errors = Arc::new(AtomicUsize::new(0));
        let errs_bg = Arc::clone(&upstream_errors);
        let up_arc = Arc::new(upstream);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let up = Arc::clone(&up_arc);
                                let errs = Arc::clone(&errs_bg);
                                tokio::spawn(async move {
                                    if handle_relay_conn(stream, up).await.is_err() {
                                        errs.fetch_add(1, Ordering::Relaxed);
                                    }
                                });
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_url,
            upstream_errors,
            stop_tx: Some(stop_tx),
            task,
        })
    }

    pub fn upstream_errors(&self) -> usize {
        self.upstream_errors.load(Ordering::Relaxed)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        let _ = timeout(Duration::from_secs(2), &mut self.task).await;
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(v6) = authority.strip_prefix('[') {
        if let Some((h, p)) = v6.split_once("]:") {
            let port: u16 = p.parse().map_err(|_| "Invalid target port".to_string())?;
            return Ok((h.to_string(), port));
        }
        let h = v6.trim_end_matches(']');
        return Ok((h.to_string(), default_port));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port: u16 = p.parse().map_err(|_| "Invalid target port".to_string())?;
        return Ok((h.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

async fn handle_relay_conn(
    mut client: TcpStream,
    upstream: Arc<UpstreamProxy>,
) -> Result<(), String> {
    let (raw, head_end) = read_http_head(&mut client, Duration::from_secs(15)).await?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| "Bad HTTP request".to_string())?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| "Empty HTTP request".to_string())?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "Missing HTTP method".to_string())?;
    let target = parts
        .next()
        .ok_or_else(|| "Missing HTTP target".to_string())?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    let leftover = &raw[head_end + 4..];

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443)?;
        let res = if upstream.is_socks5() {
            connect_socks5(&upstream, &host, port, Duration::from_secs(15))
                .await
                .map(|s| (s, Vec::new()))
        } else {
            connect_http_tunnel(&upstream, &host, port, Duration::from_secs(15)).await
        };
        let (mut remote, remote_leftover) = match res {
            Ok(pair) => pair,
            Err(e) => {
                let code = if e.contains("407") { 407 } else { 502 };
                let _ = client
                    .write_all(
                        format!("HTTP/1.1 {code} Bad Gateway\r\nConnection: close\r\n\r\n")
                            .as_bytes(),
                    )
                    .await;
                return Err(e);
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        if !remote_leftover.is_empty() {
            client
                .write_all(&remote_leftover)
                .await
                .map_err(|e| e.to_string())?;
        }
        if !leftover.is_empty() {
            remote
                .write_all(leftover)
                .await
                .map_err(|e| e.to_string())?;
        }
        let _ = copy_bidirectional(&mut client, &mut remote).await;
        return Ok(());
    }

    // Plain HTTP proxy request (for http:// URLs).
    let after_scheme = target
        .strip_prefix("http://")
        .ok_or_else(|| "Unsupported relay target URL".to_string())?;
    let (authority, path) = match after_scheme.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (after_scheme, "/".to_string()),
    };
    let (host, port) = split_host_port(authority, 80)?;

    if upstream.is_socks5() {
        let mut remote = connect_socks5(&upstream, &host, port, Duration::from_secs(15)).await?;
        let mut out_req = format!("{method} {path} {version}\r\n");
        for line in lines {
            let low = line.to_ascii_lowercase();
            if low.starts_with("proxy-connection:") || low.starts_with("proxy-authorization:") {
                continue;
            }
            out_req.push_str(line);
            out_req.push_str("\r\n");
        }
        out_req.push_str("Connection: close\r\n\r\n");
        remote
            .write_all(out_req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if !leftover.is_empty() {
            remote
                .write_all(leftover)
                .await
                .map_err(|e| e.to_string())?;
        }
        let _ = copy_bidirectional(&mut client, &mut remote).await;
        return Ok(());
    }

    let mut remote = timeout(
        Duration::from_secs(15),
        TcpStream::connect((upstream.host.as_str(), upstream.port)),
    )
    .await
    .map_err(|_| "VPN proxy timed out".to_string())?
    .map_err(|e| e.to_string())?;

    let mut out_req = format!("{method} {target} {version}\r\n");
    for line in lines {
        let low = line.to_ascii_lowercase();
        if low.starts_with("proxy-connection:") || low.starts_with("proxy-authorization:") {
            continue;
        }
        out_req.push_str(line);
        out_req.push_str("\r\n");
    }
    if let Some(auth) = upstream.basic_auth_header() {
        out_req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    out_req.push_str("Connection: close\r\n\r\n");
    remote
        .write_all(out_req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !leftover.is_empty() {
        remote
            .write_all(leftover)
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[test]
    fn test_upstream_proxy_parse_and_redaction() {
        let p = UpstreamProxy::parse("socks5://alice:p%40ss@127.0.0.1:1080", None, None).unwrap();
        assert_eq!(p.scheme, "socks5");
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username, "alice");
        assert_eq!(p.password, "p@ss");
        assert_eq!(p.clean_server(), "socks5://127.0.0.1:1080");

        let p2 = UpstreamProxy::parse("proxy.local:8080", Some("u1"), Some("pw1")).unwrap();
        assert_eq!(p2.scheme, "http");
        assert_eq!(p2.username, "u1");
        assert_eq!(p2.password, "pw1");

        assert!(UpstreamProxy::parse("http://bad\r\n@host:8080", None, None).is_err());
        assert!(UpstreamProxy::parse("ftp://host:21", None, None).is_err());
        assert!(UpstreamProxy::parse("http://host:0", None, None).is_err());
        let long_u = "a".repeat(256);
        assert!(UpstreamProxy::parse("socks5://127.0.0.1:1080", Some(&long_u), None).is_err());

        assert_eq!(
            redact_proxy_creds("failed http://user:secret@1.2.3.4:8080/path"),
            "failed http://***@1.2.3.4:8080/path"
        );
    }

    async fn read_ws_client_frame(stream: &mut TcpStream) -> String {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.unwrap();
        let masked = (hdr[1] & 0x80) != 0;
        let mut len = (hdr[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            stream.read_exact(&mut mask).await.unwrap();
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        if masked {
            for (i, b) in buf.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        String::from_utf8(buf).unwrap()
    }

    async fn write_ws_server_frame(stream: &mut TcpStream, fin: bool, opcode: u8, data: &[u8]) {
        let mut frame = Vec::with_capacity(10 + data.len());
        frame.push((if fin { 0x80 } else { 0 }) | opcode);
        if data.len() < 126 {
            frame.push(data.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(data);
        stream.write_all(&frame).await.unwrap();
    }

    #[tokio::test]
    async fn test_cdp_websocket_client_roundtrip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hdr_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                hdr_buf.extend_from_slice(&tmp[..n]);
                if hdr_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();

            let req_text = read_ws_client_frame(&mut s).await;
            let req_json: Value = serde_json::from_str(&req_text).unwrap();
            let id = req_json["id"].as_u64().unwrap();

            // Send an unrelated event first, then a Ping, then a >126 byte fragmented response.
            let evt = br#"{"method":"Page.frameNavigated","params":{}}"#;
            write_ws_server_frame(&mut s, true, 0x1, evt).await;
            write_ws_server_frame(&mut s, true, 0x9, b"hi").await;
            let pong = read_ws_client_frame(&mut s).await;
            assert_eq!(pong, "hi");

            let big_val = "x".repeat(200);
            let resp = serde_json::json!({
                "id": id,
                "result": { "result": { "value": big_val } }
            })
            .to_string();
            let bytes = resp.as_bytes();
            let mid = bytes.len() / 2;
            write_ws_server_frame(&mut s, false, 0x1, &bytes[..mid]).await;
            write_ws_server_frame(&mut s, true, 0x0, &bytes[mid..]).await;
        });

        let ws_url = format!("ws://127.0.0.1:{port}/devtools/page/1");
        let mut client = CdpClient::connect(&ws_url, Duration::from_secs(5))
            .await
            .unwrap();
        let val = client
            .eval_js("1 + 1", Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(val.as_str(), Some("x".repeat(200).as_str()));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_local_proxy_relay_http_connect() {
        let echo_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let up_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let expected_auth = format!("Basic {}", encode_base64(b"u1:p2"));
        let up_task = tokio::spawn(async move {
            let (s, _) = up_listener.accept().await.unwrap();
            let mut reader = BufReader::new(s);
            let mut saw_auth = false;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                if line
                    .to_ascii_lowercase()
                    .starts_with("proxy-authorization:")
                {
                    assert!(line.contains(&expected_auth));
                    saw_auth = true;
                }
            }
            assert!(saw_auth);
            let mut s = reader.into_inner();
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut dst = TcpStream::connect(echo_addr).await.unwrap();
            let _ = copy_bidirectional(&mut s, &mut dst).await;
        });

        let upstream = UpstreamProxy::parse(
            &format!("http://u1:p2@127.0.0.1:{}", up_addr.port()),
            None,
            None,
        )
        .unwrap();
        let relay = LocalProxyRelay::start(upstream).await.unwrap();
        let relay_port: u16 = relay.local_url.rsplit(':').next().unwrap().parse().unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let (raw, _) = read_http_head(&mut client, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("200 Connection Established"));
        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        timeout(Duration::from_secs(5), client.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"ping");
        drop(client);

        relay.shutdown().await;
        timeout(Duration::from_secs(5), echo_task)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), up_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn test_profile_prune_keeps_cookies_drops_caches() {
        let base = std::env::temp_dir().join(format!("wmux_cdp_prune_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("ShaderCache")).unwrap();
        fs::create_dir_all(base.join("Default/Cache")).unwrap();
        fs::create_dir_all(base.join("Default/Network")).unwrap();
        fs::write(base.join("SingletonLock"), b"lock").unwrap();
        fs::write(base.join("Default/LOCK"), b"lock").unwrap();
        fs::write(base.join("Default/Network/Cookies"), b"cookie-db").unwrap();

        prune_profile_dir(&base);
        assert!(!base.join("SingletonLock").exists());
        assert!(!base.join("Default/LOCK").exists());
        assert!(!base.join("ShaderCache").exists());
        assert!(!base.join("Default/Cache").exists());
        assert_eq!(
            fs::read(base.join("Default/Network/Cookies")).unwrap(),
            b"cookie-db"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
