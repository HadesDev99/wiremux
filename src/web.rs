//! Embedded pure-Rust HTTP/1.1 Web UI and JSON API for WireMux.
//!
//! Zero external HTTP framework dependencies: serves the single-file dashboard
//! compiled into the binary (`ui/index.html`) plus JSON control and telemetry endpoints
//! for both `wiremux run --web`, Linux `wiremux up --web`, and the Tauri Desktop wrapper.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex, RwLock, Semaphore};
use tokio::time::timeout;

use crate::cdp::shutdown_all_browsers;
use crate::config::{
    allocate_slots, decode_base64, encode_base64, is_safe_cred, json_escape, parse_port_map_json,
    parse_wg_conf, serialize_port_map_json, BASE_PORT,
};
use crate::proxy::{ct_eq, AuthPolicy, EmbeddedRuntime, Ipv4Cidr, LiveTunnelInfo};
use crate::vpn::{
    extract_endpoint_host_from_conf, ConnectRequest, PatchAccountRequest, VpnManager,
};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const MAX_REQ_BYTES: usize = 96 * 1024;
const REQ_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct ManagedConfig {
    pub confs_dir: PathBuf,
    pub start_port: u16,
    pub listen_host: Ipv4Addr,
    pub public_host: String,
    pub user: String,
    pub pass: String,
    pub allow_ips: Vec<String>,
    pub keepalive: i32,
    pub state_file: Option<PathBuf>,
    pub vpn_dir: Option<PathBuf>,
}

impl Default for ManagedConfig {
    fn default() -> Self {
        Self {
            confs_dir: PathBuf::from("confs"),
            start_port: BASE_PORT,
            listen_host: Ipv4Addr::LOCALHOST,
            public_host: String::new(),
            user: "wmuxadmin".to_string(),
            pass: "WireMuxPass123456".to_string(),
            allow_ips: Vec::new(),
            keepalive: -1,
            state_file: None,
            vpn_dir: None,
        }
    }
}

pub struct ManagedController {
    cfg: ManagedConfig,
    runtime: Option<EmbeddedRuntime>,
    exit_ips: HashMap<u16, String>,
}

impl ManagedController {
    pub fn new(cfg: ManagedConfig) -> Self {
        Self {
            cfg,
            runtime: None,
            exit_ips: HashMap::new(),
        }
    }

    pub fn config(&self) -> &ManagedConfig {
        &self.cfg
    }

    pub fn is_running(&self) -> bool {
        self.runtime.is_some()
    }

    pub fn resolve_vpn_dir(&self) -> PathBuf {
        if let Some(ref d) = self.cfg.vpn_dir {
            return d.clone();
        }
        if let Some(ref sf) = self.cfg.state_file {
            if let Some(parent) = sf.parent() {
                return parent.join("vpn");
            }
        }
        self.cfg.confs_dir.join(".wiremux-vpn")
    }

    pub fn collect_existing_endpoints(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for fname in self.list_conf_files() {
            let fp = self.cfg.confs_dir.join(&fname);
            if let Ok(txt) = fs::read_to_string(&fp) {
                let stem = fp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                if let Some(h) = extract_endpoint_host_from_conf(&txt, stem) {
                    out.insert(h);
                }
            }
        }
        out
    }

    pub async fn reload_if_running(&mut self) -> Result<bool, String> {
        if self.runtime.is_none() {
            return Ok(false);
        }
        self.stop_tunnels().await;
        if !self.list_conf_files().is_empty() {
            self.start_tunnels().await?;
        }
        Ok(true)
    }

    pub fn persist_config(&self) {
        let Some(path) = &self.cfg.state_file else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "CONFS_DIR={}\nSTART_PORT={}\nLISTEN_HOST={}\nPUBLIC_HOST={}\nUSER={}\nPASS={}\nKEEPALIVE={}\n",
            self.cfg.confs_dir.display(),
            self.cfg.start_port,
            self.cfg.listen_host,
            self.cfg.public_host,
            self.cfg.user,
            self.cfg.pass,
            self.cfg.keepalive
        );
        let _ = fs::write(path, body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }

    pub fn load_persisted(path: &Path, mut base: ManagedConfig) -> ManagedConfig {
        base.state_file = Some(path.to_path_buf());
        let Ok(txt) = fs::read_to_string(path) else {
            return base;
        };
        for line in txt.lines() {
            let Some((k, v)) = line.trim().split_once('=') else {
                continue;
            };
            let val = v.trim();
            match k.trim() {
                "CONFS_DIR" if !val.is_empty() => base.confs_dir = PathBuf::from(val),
                "START_PORT" => {
                    if let Ok(p) = val.parse::<u16>() {
                        if p > 0 {
                            base.start_port = p;
                        }
                    }
                }
                "LISTEN_HOST" => {
                    if let Ok(ip) = val.parse::<Ipv4Addr>() {
                        base.listen_host = ip;
                    }
                }
                "PUBLIC_HOST" => base.public_host = val.to_string(),
                "USER" if is_safe_cred(val, 3, 32) => base.user = val.to_string(),
                "PASS" if is_safe_cred(val, 8, 64) => base.pass = val.to_string(),
                "KEEPALIVE" => {
                    if let Ok(ka) = val.parse::<i32>() {
                        base.keepalive = ka;
                    }
                }
                _ => {}
            }
        }
        base
    }

    pub fn list_conf_files(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.cfg.confs_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        if !name.starts_with('.') && name.ends_with(".conf") {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
        names.sort();
        names
    }

    pub async fn start_tunnels(&mut self) -> Result<usize, String> {
        if self.runtime.is_some() {
            return Ok(self
                .runtime
                .as_ref()
                .map(|r| r.snapshot().len())
                .unwrap_or(0));
        }
        let conf_dir = &self.cfg.confs_dir;
        if !conf_dir.is_dir() {
            return Err(format!("Config folder not found: {}", conf_dir.display()));
        }
        let files = self.list_conf_files();
        if files.is_empty() {
            return Err(format!("No .conf files found in {}", conf_dir.display()));
        }
        let mut parsed = Vec::with_capacity(files.len());
        for fname in &files {
            let fp = conf_dir.join(fname);
            let txt = fs::read_to_string(&fp)
                .map_err(|e| format!("Failed reading {}: {e}", fp.display()))?;
            let stem = fp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let mut item = parse_wg_conf(&txt, stem)?;
            if self.cfg.keepalive >= 0 {
                item.keepalive = if self.cfg.keepalive == 0 {
                    0
                } else {
                    (self.cfg.keepalive as u16).clamp(10, 300)
                };
            }
            parsed.push(item);
        }

        let map_file = conf_dir.join(".port_map.json");
        let existing_map: BTreeMap<String, usize> = fs::read_to_string(&map_file)
            .map(|t| parse_port_map_json(&t))
            .unwrap_or_default();
        let (allocated, new_map) = allocate_slots(parsed, &existing_map)?;
        let _ = fs::write(&map_file, serialize_port_map_json(&new_map));

        let tunnels: Vec<(u16, _)> = allocated
            .iter()
            .map(|t| (self.cfg.start_port + t.slot as u16, t.conf.clone()))
            .collect();
        let count = tunnels.len();
        let rt = EmbeddedRuntime::start(
            self.cfg.listen_host,
            &self.cfg.user,
            &self.cfg.pass,
            &self.cfg.allow_ips,
            tunnels,
        )
        .await?;
        self.exit_ips.clear();
        self.runtime = Some(rt);
        Ok(count)
    }

    pub async fn stop_tunnels(&mut self) {
        if let Some(rt) = self.runtime.take() {
            rt.shutdown().await;
        }
        self.exit_ips.clear();
    }

    pub fn update_config(&mut self, map: &HashMap<String, String>) -> Result<(), String> {
        if let Some(dir) = map.get("confs_dir") {
            let trimmed = dir.trim();
            if trimmed.is_empty() {
                return Err("confs_dir cannot be empty".to_string());
            }
            self.cfg.confs_dir = PathBuf::from(trimmed);
        }
        if let Some(p) = map.get("start_port") {
            let port: u16 = p
                .parse()
                .map_err(|_| format!("Invalid start_port: {p:?}"))?;
            if port == 0 {
                return Err("start_port must be >= 1".to_string());
            }
            self.cfg.start_port = port;
        }
        if let Some(lh) = map.get("listen_host") {
            let ip: Ipv4Addr = lh
                .trim()
                .parse()
                .map_err(|_| format!("Invalid listen_host IPv4: {lh:?}"))?;
            self.cfg.listen_host = ip;
        }
        if let Some(ph) = map.get("public_host") {
            self.cfg.public_host = ph.trim().to_string();
        }
        if let Some(ka) = map.get("keepalive") {
            let val: i32 = ka
                .parse()
                .map_err(|_| format!("Invalid keepalive: {ka:?}"))?;
            if !(-1..=300).contains(&val) {
                return Err("keepalive must be between -1 and 300".to_string());
            }
            self.cfg.keepalive = val;
        }
        if let Some(u) = map.get("user") {
            if !is_safe_cred(u.trim(), 3, 32) {
                return Err("Username must be 3 to 32 safe alphanumeric chars".to_string());
            }
            self.cfg.user = u.trim().to_string();
        }
        if let Some(p) = map.get("pass") {
            if !is_safe_cred(p.trim(), 8, 64) {
                return Err("Password must be 8 to 64 safe alphanumeric chars".to_string());
            }
            self.cfg.pass = p.trim().to_string();
        }
        self.persist_config();
        Ok(())
    }

    pub fn save_uploaded_conf(&self, filename: &str, content: &str) -> Result<String, String> {
        let clean = sanitize_conf_filename(filename)?;
        if content.len() > 64 * 1024 {
            return Err("Config file exceeds 64 KB limit".to_string());
        }
        let stem = clean.strip_suffix(".conf").unwrap_or(&clean);
        parse_wg_conf(content, stem)?;
        fs::create_dir_all(&self.cfg.confs_dir)
            .map_err(|e| format!("Failed creating {}: {e}", self.cfg.confs_dir.display()))?;
        let dst = self.cfg.confs_dir.join(&clean);
        fs::write(&dst, content).map_err(|e| format!("Failed writing {}: {e}", dst.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
        }
        Ok(clean)
    }

    pub fn delete_conf(&self, filename: &str) -> Result<(), String> {
        let clean = sanitize_conf_filename(filename)?;
        let dst = self.cfg.confs_dir.join(&clean);
        if dst.is_file() {
            fs::remove_file(&dst).map_err(|e| format!("Failed removing {clean}: {e}"))?;
        }
        Ok(())
    }
}

/// Read-only live snapshot fed by `wiremux serve` daemon mode (Linux systemd or standalone `serve`).
#[derive(Clone, Debug)]
pub struct DaemonWebSnapshot {
    pub mode: String,
    pub listen_host: Ipv4Addr,
    pub active_conns: usize,
    pub tunnels: Vec<LiveTunnelInfo>,
}

pub enum WebBackend {
    Managed {
        ctrl: Arc<Mutex<ManagedController>>,
        vpn: Arc<VpnManager>,
    },
    Daemon {
        snapshot: Arc<RwLock<DaemonWebSnapshot>>,
        auth: Arc<RwLock<AuthPolicy>>,
        exit_ips: Arc<Mutex<HashMap<u16, String>>>,
    },
}

pub struct WebHandle {
    pub local_addr: SocketAddr,
    backend: Arc<WebBackend>,
    stop_tx: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl WebHandle {
    pub async fn shutdown(self) {
        if let WebBackend::Managed { vpn, .. } = self.backend.as_ref() {
            vpn.cancel_all_sessions();
        }
        shutdown_all_browsers();
        let _ = self.stop_tx.send(());
        let _ = self.task.await;
    }
}

/// Spawn the embedded Web UI + JSON API for interactive `wiremux run` and Desktop mode.
pub async fn spawn_managed_web(
    bind_addr: SocketAddr,
    controller: Arc<Mutex<ManagedController>>,
    bearer_token: Option<String>,
) -> Result<WebHandle, String> {
    let vpn_dir = controller.lock().await.resolve_vpn_dir();
    let vpn = VpnManager::new(vpn_dir, Arc::clone(&controller));
    spawn_web_server(
        bind_addr,
        Arc::new(WebBackend::Managed {
            ctrl: controller,
            vpn,
        }),
        bearer_token,
    )
    .await
}

/// Spawn the embedded Web UI + JSON API attached to a running `wiremux serve` daemon.
pub async fn spawn_daemon_web(
    bind_addr: SocketAddr,
    snapshot: Arc<RwLock<DaemonWebSnapshot>>,
    auth: Arc<RwLock<AuthPolicy>>,
    bearer_token: Option<String>,
) -> Result<WebHandle, String> {
    spawn_web_server(
        bind_addr,
        Arc::new(WebBackend::Daemon {
            snapshot,
            auth,
            exit_ips: Arc::new(Mutex::new(HashMap::new())),
        }),
        bearer_token,
    )
    .await
}

async fn spawn_web_server(
    bind_addr: SocketAddr,
    backend: Arc<WebBackend>,
    bearer_token: Option<String>,
) -> Result<WebHandle, String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed binding Web UI on {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed reading Web UI local_addr: {e}"))?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let tok = Arc::new(bearer_token);
    let backend_ret = Arc::clone(&backend);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let be = Arc::clone(&backend);
                            let t = Arc::clone(&tok);
                            tokio::spawn(async move {
                                let _ = handle_http_conn(stream, peer, be, t).await;
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                }
            }
        }
    });
    Ok(WebHandle {
        local_addr,
        backend: backend_ret,
        stop_tx,
        task,
    })
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, u16> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = timeout(REQ_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| 408u16)?
            .map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16 * 1024 {
            return Err(431);
        }
    };

    let head_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| 400u16)?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(400u16)?;
    let mut rl_parts = req_line.split_whitespace();
    let method = rl_parts.next().ok_or(400u16)?.to_string();
    let raw_target = rl_parts.next().ok_or(400u16)?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_REQ_BYTES {
        return Err(413);
    }

    let body_start = header_end + 4;
    while buf.len() - body_start < content_len {
        let n = timeout(REQ_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| 408u16)?
            .map_err(|_| 400u16)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() - body_start > MAX_REQ_BYTES {
            return Err(413);
        }
    }

    let body_end = (body_start + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[body_start..body_end]).into_owned();
    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

async fn send_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &str,
    body: &str,
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
Content-Type: {content_type}\r\n\
Content-Length: {}\r\n\
Cache-Control: no-store\r\n\
X-Content-Type-Options: nosniff\r\n\
{extra_headers}\
Connection: close\r\n\r\n\
{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn cookie_param<'a>(cookie_hdr: &'a str, key: &str) -> Option<&'a str> {
    for part in cookie_hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == key {
                return Some(v.trim());
            }
        }
    }
    None
}

fn check_basic_auth(auth_hdr: Option<&str>, expected_user: &[u8], expected_pass: &[u8]) -> bool {
    let Some(hdr) = auth_hdr else {
        return false;
    };
    let Some(b64) = hdr
        .strip_prefix("Basic ")
        .or_else(|| hdr.strip_prefix("basic "))
    else {
        return false;
    };
    let Some(raw) = decode_base64(b64.trim()) else {
        return false;
    };
    let Some(colon) = raw.iter().position(|&b| b == b':') else {
        return false;
    };
    ct_eq(&raw[..colon], expected_user) & ct_eq(&raw[colon + 1..], expected_pass)
}

async fn handle_http_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    backend: Arc<WebBackend>,
    bearer_token: Arc<Option<String>>,
) -> Result<(), ()> {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(code) => {
            send_response(&mut stream, code, "text/plain; charset=utf-8", "", "Error").await;
            return Ok(());
        }
    };

    // Enforce authentication (bearer token for Desktop/tokenized CLI, or HTTP Basic Auth)
    let mut set_cookie_hdr = String::new();
    if let Some(expected_tok) = bearer_token.as_deref() {
        let hdr_tok = req.headers.get("x-wiremux-token").map(String::as_str);
        let q_tok = query_param(&req.query, "token");
        let c_tok = req
            .headers
            .get("cookie")
            .and_then(|c| cookie_param(c, "wmux_tok"));
        let valid = hdr_tok
            .map(|t| ct_eq(t.as_bytes(), expected_tok.as_bytes()))
            .unwrap_or(false)
            || q_tok
                .map(|t| ct_eq(t.as_bytes(), expected_tok.as_bytes()))
                .unwrap_or(false)
            || c_tok
                .map(|t| ct_eq(t.as_bytes(), expected_tok.as_bytes()))
                .unwrap_or(false);
        if !valid {
            send_response(
                &mut stream,
                401,
                "text/plain; charset=utf-8",
                "",
                "Unauthorized: missing or invalid WireMux token",
            )
            .await;
            return Ok(());
        }
        if q_tok.is_some() && req.path == "/" {
            set_cookie_hdr = format!(
                "Set-Cookie: wmux_tok={expected_tok}; HttpOnly; SameSite=Strict; Path=/\r\n"
            );
        }
    } else {
        let (allowed_ip, authed) = match backend.as_ref() {
            WebBackend::Managed { ctrl, .. } => {
                let g = ctrl.lock().await;
                let ip_ok = if g.cfg.allow_ips.is_empty() {
                    true
                } else {
                    let cidrs: Vec<Ipv4Cidr> = g
                        .cfg
                        .allow_ips
                        .iter()
                        .flat_map(|s| s.split(','))
                        .filter_map(|tok| Ipv4Cidr::parse(tok).ok())
                        .collect();
                    let policy = AuthPolicy {
                        user: Vec::new(),
                        pass: Vec::new(),
                        allow_ips: cidrs,
                        no_auth: false,
                    };
                    policy.is_client_allowed(peer.ip())
                };
                let ok = check_basic_auth(
                    req.headers.get("authorization").map(String::as_str),
                    g.cfg.user.as_bytes(),
                    g.cfg.pass.as_bytes(),
                );
                (ip_ok, ok)
            }
            WebBackend::Daemon { auth, .. } => {
                let g = auth.read().await;
                let ip_ok = g.is_client_allowed(peer.ip());
                let cred_ok = check_basic_auth(
                    req.headers.get("authorization").map(String::as_str),
                    &g.user,
                    &g.pass,
                );
                (ip_ok, cred_ok)
            }
        };
        if !allowed_ip {
            send_response(
                &mut stream,
                403,
                "text/plain; charset=utf-8",
                "",
                "Forbidden client IP",
            )
            .await;
            return Ok(());
        }
        if !authed {
            send_response(
                &mut stream,
                401,
                "text/plain; charset=utf-8",
                "WWW-Authenticate: Basic realm=\"WireMux\"\r\n",
                "Authentication required",
            )
            .await;
            return Ok(());
        }
    }

    if matches!(req.method.as_str(), "POST" | "PATCH" | "DELETE")
        && req.headers.get("x-wiremux-action").map(String::as_str) != Some("1")
    {
        send_response(
            &mut stream,
            403,
            "text/plain; charset=utf-8",
            "",
            "Missing X-Wiremux-Action header",
        )
        .await;
        return Ok(());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                &set_cookie_hdr,
                INDEX_HTML,
            )
            .await;
        }
        ("GET", "/api/status") => {
            let json = build_status_json(&backend).await;
            send_response(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                "",
                &json,
            )
            .await;
        }
        ("POST", "/api/config") => match backend.as_ref() {
            WebBackend::Managed { ctrl, .. } => match parse_json_object(&req.body) {
                Ok(map) => {
                    let res = ctrl.lock().await.update_config(&map);
                    match res {
                        Ok(()) => {
                            send_response(
                                &mut stream,
                                200,
                                "application/json; charset=utf-8",
                                "",
                                "{\"ok\":true}",
                            )
                            .await;
                        }
                        Err(e) => {
                            send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e)
                                .await;
                        }
                    }
                }
                Err(e) => {
                    send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e).await;
                }
            },
            WebBackend::Daemon { .. } => {
                send_response(
                    &mut stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    "Daemon mode is read-only; manage configs via wiremux up",
                )
                .await;
            }
        },
        ("POST", "/api/start") => match backend.as_ref() {
            WebBackend::Managed { ctrl, .. } => match ctrl.lock().await.start_tunnels().await {
                Ok(n) => {
                    send_response(
                        &mut stream,
                        200,
                        "application/json; charset=utf-8",
                        "",
                        &format!("{{\"ok\":true,\"tunnels\":{n}}}"),
                    )
                    .await;
                }
                Err(e) => {
                    send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e).await;
                }
            },
            WebBackend::Daemon { .. } => {
                send_response(
                    &mut stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    "Daemon mode is controlled by systemd",
                )
                .await;
            }
        },
        ("POST", "/api/stop") => match backend.as_ref() {
            WebBackend::Managed { ctrl, .. } => {
                ctrl.lock().await.stop_tunnels().await;
                send_response(
                    &mut stream,
                    200,
                    "application/json; charset=utf-8",
                    "",
                    "{\"ok\":true}",
                )
                .await;
            }
            WebBackend::Daemon { .. } => {
                send_response(
                    &mut stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    "Daemon mode is controlled by systemd",
                )
                .await;
            }
        },
        ("POST", "/api/reload") => match backend.as_ref() {
            WebBackend::Managed { ctrl, .. } => {
                let mut g = ctrl.lock().await;
                g.stop_tunnels().await;
                match g.start_tunnels().await {
                    Ok(n) => {
                        send_response(
                            &mut stream,
                            200,
                            "application/json; charset=utf-8",
                            "",
                            &format!("{{\"ok\":true,\"tunnels\":{n}}}"),
                        )
                        .await;
                    }
                    Err(e) => {
                        send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e).await;
                    }
                }
            }
            WebBackend::Daemon { .. } => {
                send_response(
                    &mut stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    "Daemon mode is reloaded via wiremux up or SIGHUP",
                )
                .await;
            }
        },
        ("POST", "/api/upload") => match backend.as_ref() {
            WebBackend::Managed { ctrl, .. } => match parse_json_object(&req.body) {
                Ok(map) => {
                    let fname = map.get("filename").map(String::as_str).unwrap_or("");
                    let content = map.get("content").map(String::as_str).unwrap_or("");
                    match ctrl.lock().await.save_uploaded_conf(fname, content) {
                        Ok(saved) => {
                            send_response(
                                &mut stream,
                                200,
                                "application/json; charset=utf-8",
                                "",
                                &format!("{{\"ok\":true,\"filename\":{}}}", json_escape(&saved)),
                            )
                            .await;
                        }
                        Err(e) => {
                            send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e)
                                .await;
                        }
                    }
                }
                Err(e) => {
                    send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e).await;
                }
            },
            WebBackend::Daemon { .. } => {
                send_response(
                    &mut stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    "Daemon mode is read-only",
                )
                .await;
            }
        },
        ("POST", "/api/delete") => match backend.as_ref() {
            WebBackend::Managed { ctrl, vpn } => match parse_json_object(&req.body) {
                Ok(map) => {
                    let fname = map.get("filename").map(String::as_str).unwrap_or("");
                    match ctrl.lock().await.delete_conf(fname) {
                        Ok(()) => {
                            if let Ok(clean) = sanitize_conf_filename(fname) {
                                vpn.unlink_conf(&clean);
                            }
                            send_response(
                                &mut stream,
                                200,
                                "application/json; charset=utf-8",
                                "",
                                "{\"ok\":true}",
                            )
                            .await;
                        }
                        Err(e) => {
                            send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e)
                                .await;
                        }
                    }
                }
                Err(e) => {
                    send_response(&mut stream, 400, "text/plain; charset=utf-8", "", &e).await;
                }
            },
            WebBackend::Daemon { .. } => {
                send_response(
                    &mut stream,
                    403,
                    "text/plain; charset=utf-8",
                    "",
                    "Daemon mode is read-only",
                )
                .await;
            }
        },
        ("POST", "/api/probe") => {
            let target_port = parse_json_object(&req.body)
                .ok()
                .and_then(|m| m.get("port").and_then(|p| p.parse::<u16>().ok()));
            let count = run_exit_ip_probe(&backend, target_port).await;
            send_response(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                "",
                &format!("{{\"ok\":true,\"probed\":{count}}}"),
            )
            .await;
        }
        (m, p) if p.starts_with("/api/vpn/") => {
            handle_vpn_route(&mut stream, m, p, &req.query, &req.body, &backend).await;
        }
        _ => {
            send_response(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                "",
                "Not found",
            )
            .await;
        }
    }

    Ok(())
}

fn parse_json_value(body: &str) -> Result<Value, String> {
    if body.trim().is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(body).map_err(|e| format!("Invalid JSON payload: {e}"))
}

fn json_str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn query_bool(query: &str, key: &str, default_val: bool) -> bool {
    match query_param(query, key) {
        Some("1") | Some("true") | Some("yes") => true,
        Some("0") | Some("false") | Some("no") => false,
        _ => default_val,
    }
}

async fn send_json(stream: &mut TcpStream, status: u16, val: &Value) {
    let body = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    send_response(stream, status, "application/json; charset=utf-8", "", &body).await;
}

async fn handle_vpn_route(
    stream: &mut TcpStream,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    backend: &WebBackend,
) {
    let WebBackend::Managed { ctrl, vpn } = backend else {
        send_response(
            stream,
            403,
            "text/plain; charset=utf-8",
            "",
            "VPN account management is only available in Desktop and interactive run --web mode",
        )
        .await;
        return;
    };

    let vpn_snapshot = async || {
        let g = ctrl.lock().await;
        let tunnels = g.runtime.as_ref().map(|r| r.snapshot()).unwrap_or_default();
        let conf_files = g.list_conf_files();
        let exit_ips = g.exit_ips.clone();
        drop(g);
        let (accounts, conf_links) = vpn.list_public_snapshot(&tunnels, &exit_ips, &conf_files);
        serde_json::json!({
            "ok": true,
            "vpn_login_available": VpnManager::login_available(),
            "vpn_accounts": accounts,
            "conf_links": conf_links,
        })
    };

    match (method, path) {
        ("GET", "/api/vpn/accounts") => {
            send_json(stream, 200, &vpn_snapshot().await).await;
        }
        ("POST", "/api/vpn/connect") => {
            let v = match parse_json_value(body) {
                Ok(v) => v,
                Err(e) => {
                    send_response(stream, 400, "text/plain; charset=utf-8", "", &e).await;
                    return;
                }
            };
            let px_obj = v.get("proxy").and_then(Value::as_object);
            let req = ConnectRequest {
                provider: v
                    .get("provider")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                label: v
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                account_id: v
                    .get("account_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                auto_count: v.get("auto_count").and_then(Value::as_u64).unwrap_or(0) as usize,
                countries: json_str_list(&v, "countries"),
                keepalive: v.get("keepalive").and_then(Value::as_i64).map(|k| k as i32),
                timeout_secs: v.get("timeout").and_then(Value::as_u64).unwrap_or(300),
                proxy_mode: v
                    .get("proxy_mode")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                proxy_server: px_obj
                    .and_then(|o| o.get("server"))
                    .and_then(Value::as_str)
                    .or_else(|| v.get("proxy_server").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string(),
                proxy_user: px_obj
                    .and_then(|o| o.get("username"))
                    .and_then(Value::as_str)
                    .or_else(|| v.get("proxy_user").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string(),
                proxy_pass: px_obj
                    .and_then(|o| o.get("password"))
                    .and_then(Value::as_str)
                    .or_else(|| v.get("proxy_pass").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string(),
                save_proxy: v
                    .get("save_proxy")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            match vpn.start_connect(req).await {
                Ok(sess) => {
                    send_json(stream, 200, &serde_json::to_value(sess).unwrap_or_default()).await;
                }
                Err(e) => {
                    send_response(stream, 400, "text/plain; charset=utf-8", "", &e).await;
                }
            }
        }
        ("GET", p)
            if p == "/api/vpn/connect/status" || p.starts_with("/api/vpn/connect/status/") =>
        {
            let sid = if let Some(rest) = p.strip_prefix("/api/vpn/connect/status/") {
                rest
            } else {
                query_param(query, "id").unwrap_or("")
            };
            let Some(sess) = vpn.get_connect_status(sid) else {
                send_response(
                    stream,
                    404,
                    "text/plain; charset=utf-8",
                    "",
                    "Session not found",
                )
                .await;
                return;
            };
            send_json(stream, 200, &serde_json::to_value(sess).unwrap_or_default()).await;
        }
        ("POST", "/api/vpn/connect/cancel") => {
            let v = parse_json_value(body).unwrap_or(Value::Null);
            let sid = v
                .get("session_id")
                .and_then(Value::as_str)
                .or_else(|| query_param(query, "id"))
                .unwrap_or("");
            let cancelled = vpn.cancel_connect(sid);
            send_json(
                stream,
                200,
                &serde_json::json!({ "ok": cancelled, "status": "cancelled" }),
            )
            .await;
        }
        ("POST", "/api/vpn/sync-all") => {
            let v = parse_json_value(body).unwrap_or(Value::Null);
            let ids = json_str_list(&v, "ids");
            let res = vpn.sync_all(ids).await;
            let mut snap = vpn_snapshot().await;
            if let Some(obj) = snap.as_object_mut() {
                obj.insert("synced_count".into(), res.synced_count.into());
                obj.insert("ok_count".into(), res.ok_count.into());
                obj.insert("reauth_count".into(), res.reauth_count.into());
                obj.insert("error_count".into(), res.error_count.into());
            }
            send_json(stream, 200, &snap).await;
        }
        ("POST", "/api/vpn/batch-delete") => {
            let v = match parse_json_value(body) {
                Ok(v) => v,
                Err(e) => {
                    send_response(stream, 400, "text/plain; charset=utf-8", "", &e).await;
                    return;
                }
            };
            let ids = json_str_list(&v, "ids");
            let delete_confs = v
                .get("delete_confs")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let revoke = v
                .get("revoke_remote_keys")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let res = vpn.batch_delete_accounts(ids, delete_confs, revoke).await;
            let mut snap = vpn_snapshot().await;
            if let Some(obj) = snap.as_object_mut() {
                obj.insert("deleted_accounts".into(), res.deleted_accounts.into());
                obj.insert("deleted_confs".into(), res.deleted_confs.into());
                obj.insert("revoked_keys".into(), res.revoked_keys.into());
                obj.insert(
                    "skipped_busy".into(),
                    serde_json::to_value(res.skipped_busy).unwrap_or(Value::Array(Vec::new())),
                );
                obj.insert("reloaded".into(), res.reloaded.into());
            }
            send_json(stream, 200, &snap).await;
        }
        _ => {
            let Some(rest) = path.strip_prefix("/api/vpn/accounts/") else {
                send_response(stream, 404, "text/plain; charset=utf-8", "", "Not found").await;
                return;
            };
            let (vid, sub) = match rest.split_once('/') {
                Some((id, tail)) => (id, tail),
                None => (rest, ""),
            };
            if vid.is_empty() {
                send_response(stream, 404, "text/plain; charset=utf-8", "", "Not found").await;
                return;
            }

            match (method, sub) {
                ("POST", "generate") => {
                    let v = match parse_json_value(body) {
                        Ok(v) => v,
                        Err(e) => {
                            send_response(stream, 400, "text/plain; charset=utf-8", "", &e).await;
                            return;
                        }
                    };
                    let count = v.get("count").and_then(Value::as_u64).unwrap_or(1) as usize;
                    let countries = json_str_list(&v, "countries");
                    let keepalive = v.get("keepalive").and_then(Value::as_i64).map(|k| k as i32);
                    match vpn
                        .generate_for_account(vid, count, countries, keepalive)
                        .await
                    {
                        Ok(res) => {
                            let mut snap = vpn_snapshot().await;
                            if let Some(obj) = snap.as_object_mut() {
                                obj.insert("ok".into(), res.ok.into());
                                obj.insert("needs_reauth".into(), res.needs_reauth.into());
                                obj.insert("proxy_error".into(), res.proxy_error.into());
                                obj.insert("added_count".into(), res.added_count.into());
                                obj.insert(
                                    "added_files".into(),
                                    serde_json::to_value(res.added_files).unwrap_or_default(),
                                );
                                obj.insert("reloaded".into(), res.reloaded.into());
                                obj.insert("error".into(), res.error.into());
                                obj.insert(
                                    "errors".into(),
                                    serde_json::to_value(res.errors).unwrap_or_default(),
                                );
                            }
                            send_json(stream, 200, &snap).await;
                        }
                        Err(e) => {
                            let code = if e.contains("not found") { 404 } else { 400 };
                            send_response(stream, code, "text/plain; charset=utf-8", "", &e).await;
                        }
                    }
                }
                ("POST", "sync") => match vpn.sync_account(vid).await {
                    Ok(res) => {
                        let mut snap = vpn_snapshot().await;
                        if let Some(obj) = snap.as_object_mut() {
                            obj.insert("ok".into(), res.ok.into());
                            obj.insert("needs_reauth".into(), res.needs_reauth.into());
                            obj.insert("proxy_error".into(), res.proxy_error.into());
                            obj.insert("refreshed".into(), res.refreshed.into());
                            obj.insert("error".into(), res.error.into());
                        }
                        send_json(stream, 200, &snap).await;
                    }
                    Err(e) => {
                        let code = if e.contains("not found") { 404 } else { 400 };
                        send_response(stream, code, "text/plain; charset=utf-8", "", &e).await;
                    }
                },
                ("PATCH", "") | ("POST", "update") => {
                    let v = match parse_json_value(body) {
                        Ok(v) => v,
                        Err(e) => {
                            send_response(stream, 400, "text/plain; charset=utf-8", "", &e).await;
                            return;
                        }
                    };
                    let px_obj = v.get("proxy").and_then(Value::as_object);
                    let req = PatchAccountRequest {
                        label: v
                            .get("label")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        subscription_expires_at: v.get("subscription_expires_at").cloned(),
                        clear_subscription_expires_at: v
                            .get("clear_subscription_expires_at")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        subscription_note: v
                            .get("subscription_note")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        proxy_server: px_obj
                            .and_then(|o| o.get("server"))
                            .and_then(Value::as_str)
                            .or_else(|| v.get("proxy_server").and_then(Value::as_str))
                            .map(ToString::to_string),
                        proxy_user: px_obj
                            .and_then(|o| o.get("username"))
                            .and_then(Value::as_str)
                            .or_else(|| v.get("proxy_user").and_then(Value::as_str))
                            .map(ToString::to_string),
                        proxy_pass: px_obj
                            .and_then(|o| o.get("password"))
                            .and_then(Value::as_str)
                            .or_else(|| v.get("proxy_pass").and_then(Value::as_str))
                            .map(ToString::to_string),
                        clear_proxy: v
                            .get("clear_proxy")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    };
                    match vpn.patch_account(vid, req) {
                        Ok(_) => send_json(stream, 200, &vpn_snapshot().await).await,
                        Err(e) => {
                            let code = if e.contains("not found") { 404 } else { 400 };
                            send_response(stream, code, "text/plain; charset=utf-8", "", &e).await;
                        }
                    }
                }
                ("DELETE", "") | ("POST", "delete") => {
                    let v = parse_json_value(body).unwrap_or(Value::Null);
                    let delete_confs = v
                        .get("delete_confs")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| query_bool(query, "delete_confs", true));
                    let revoke = v
                        .get("revoke_remote_keys")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| query_bool(query, "revoke_remote_keys", true));
                    match vpn.delete_account(vid, delete_confs, revoke, true).await {
                        Ok(res) => {
                            let mut snap = vpn_snapshot().await;
                            if let Some(obj) = snap.as_object_mut() {
                                obj.insert("deleted_confs".into(), res.deleted_confs.into());
                                obj.insert("revoked_keys".into(), res.revoked_keys.into());
                                obj.insert("reloaded".into(), res.reloaded.into());
                            }
                            send_json(stream, 200, &snap).await;
                        }
                        Err(e) => {
                            let code = if e.contains("not found") { 404 } else { 400 };
                            send_response(stream, code, "text/plain; charset=utf-8", "", &e).await;
                        }
                    }
                }
                _ => {
                    send_response(stream, 404, "text/plain; charset=utf-8", "", "Not found").await;
                }
            }
        }
    }
}

async fn build_status_json(backend: &WebBackend) -> String {
    let ver = env!("CARGO_PKG_VERSION");
    match backend {
        WebBackend::Managed { ctrl, vpn } => {
            let g = ctrl.lock().await;
            let running = g.runtime.is_some();
            let active_conns = g.runtime.as_ref().map(|r| r.active_conns()).unwrap_or(0);
            let tunnels = g.runtime.as_ref().map(|r| r.snapshot()).unwrap_or_default();
            let conf_files = g.list_conf_files();
            let exit_ips = g.exit_ips.clone();
            let confs_dir = g.cfg.confs_dir.to_string_lossy().into_owned();
            let start_port = g.cfg.start_port;
            let listen_host = g.cfg.listen_host.to_string();
            let public_host = g.cfg.public_host.clone();
            let keepalive = g.cfg.keepalive;
            let user = g.cfg.user.clone();
            let pass = g.cfg.pass.clone();
            drop(g);

            let (vpn_accounts, conf_links) =
                vpn.list_public_snapshot(&tunnels, &exit_ips, &conf_files);
            let vpn_accounts_json =
                serde_json::to_string(&vpn_accounts).unwrap_or_else(|_| "[]".to_string());
            let conf_links_json =
                serde_json::to_string(&conf_links).unwrap_or_else(|_| "{}".to_string());
            let vpn_login_avail = VpnManager::login_available();

            let files_json: Vec<String> = conf_files.iter().map(|f| json_escape(f)).collect();
            let tunnels_json: Vec<String> = tunnels
                .iter()
                .map(|t| {
                    let exit_field = match exit_ips.get(&t.port) {
                        Some(ip) => format!(",\"exit_ip\":{}", json_escape(ip)),
                        None => ",\"exit_ip\":null".to_string(),
                    };
                    format!(
                        "{{\"port\":{},\"name\":{},\"endpoint\":{},\"last_handshake_epoch\":{},\"rx_bytes\":{},\"tx_bytes\":{}{exit_field}}}",
                        t.port,
                        json_escape(&t.name),
                        json_escape(&t.endpoint),
                        t.last_handshake_epoch,
                        t.rx_bytes,
                        t.tx_bytes
                    )
                })
                .collect();
            format!(
                "{{\"version\":{},\"mode\":\"userspace\",\"managed\":true,\"running\":{running},\"confs_dir\":{},\"start_port\":{},\"listen_host\":{},\"public_host\":{},\"keepalive\":{},\"user\":{},\"pass\":{},\"active_conns\":{active_conns},\"conf_files\":[{}],\"tunnels\":[{}],\"vpn_login_available\":{vpn_login_avail},\"vpn_accounts\":{vpn_accounts_json},\"conf_links\":{conf_links_json}}}",
                json_escape(ver),
                json_escape(&confs_dir),
                start_port,
                json_escape(&listen_host),
                json_escape(&public_host),
                keepalive,
                json_escape(&user),
                json_escape(&pass),
                files_json.join(","),
                tunnels_json.join(",")
            )
        }
        WebBackend::Daemon {
            snapshot,
            auth,
            exit_ips,
        } => {
            let snap = snapshot.read().await.clone();
            let (user_s, pass_s) = {
                let g = auth.read().await;
                (
                    String::from_utf8_lossy(&g.user).into_owned(),
                    String::from_utf8_lossy(&g.pass).into_owned(),
                )
            };
            let ips = exit_ips.lock().await;
            let tunnels_json: Vec<String> = snap
                .tunnels
                .iter()
                .map(|t| {
                    let exit_field = match ips.get(&t.port) {
                        Some(ip) => format!(",\"exit_ip\":{}", json_escape(ip)),
                        None => ",\"exit_ip\":null".to_string(),
                    };
                    format!(
                        "{{\"port\":{},\"name\":{},\"endpoint\":{},\"last_handshake_epoch\":{},\"rx_bytes\":{},\"tx_bytes\":{}{exit_field}}}",
                        t.port,
                        json_escape(&t.name),
                        json_escape(&t.endpoint),
                        t.last_handshake_epoch,
                        t.rx_bytes,
                        t.tx_bytes
                    )
                })
                .collect();
            format!(
                "{{\"version\":{},\"mode\":{},\"managed\":false,\"running\":true,\"confs_dir\":\"\",\"start_port\":0,\"listen_host\":{},\"public_host\":\"\",\"keepalive\":-1,\"user\":{},\"pass\":{},\"active_conns\":{},\"conf_files\":[],\"tunnels\":[{}],\"vpn_login_available\":false,\"vpn_accounts\":[],\"conf_links\":{{}}}}",
                json_escape(ver),
                json_escape(&snap.mode),
                json_escape(&snap.listen_host.to_string()),
                json_escape(&user_s),
                json_escape(&pass_s),
                snap.active_conns,
                tunnels_json.join(",")
            )
        }
    }
}

async fn run_exit_ip_probe(backend: &WebBackend, target_port: Option<u16>) -> usize {
    let (connect_host, user, pass, ports): (Ipv4Addr, String, String, Vec<u16>) = match backend {
        WebBackend::Managed { ctrl, .. } => {
            let g = ctrl.lock().await;
            let Some(rt) = &g.runtime else {
                return 0;
            };
            let host = if g.cfg.listen_host.is_unspecified() {
                Ipv4Addr::LOCALHOST
            } else {
                g.cfg.listen_host
            };
            let ps = rt
                .snapshot()
                .into_iter()
                .map(|t| t.port)
                .filter(|p| target_port.map(|tp| tp == *p).unwrap_or(true))
                .collect();
            (host, g.cfg.user.clone(), g.cfg.pass.clone(), ps)
        }
        WebBackend::Daemon { snapshot, auth, .. } => {
            let snap = snapshot.read().await.clone();
            let (u, p) = {
                let g = auth.read().await;
                (
                    String::from_utf8_lossy(&g.user).into_owned(),
                    String::from_utf8_lossy(&g.pass).into_owned(),
                )
            };
            let host = if snap.listen_host.is_unspecified() {
                Ipv4Addr::LOCALHOST
            } else {
                snap.listen_host
            };
            let ps = snap
                .tunnels
                .into_iter()
                .map(|t| t.port)
                .filter(|port| target_port.map(|tp| tp == *port).unwrap_or(true))
                .collect();
            (host, u, p, ps)
        }
    };

    let sem = Arc::new(Semaphore::new(16));
    let mut handles = Vec::with_capacity(ports.len());
    for port in ports {
        let s = Arc::clone(&sem);
        let u = user.clone();
        let p = pass.clone();
        handles.push(tokio::spawn(async move {
            let _permit = s.acquire().await.ok();
            let res = probe_proxy_port(connect_host, port, &u, &p).await;
            (port, res)
        }));
    }

    let mut probed = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(pair) = h.await {
            probed.push(pair);
        }
    }
    let count = probed.len();
    match backend {
        WebBackend::Managed { ctrl, .. } => {
            let mut g = ctrl.lock().await;
            for (port, ip) in probed {
                g.exit_ips.insert(port, ip);
            }
        }
        WebBackend::Daemon { exit_ips, .. } => {
            let mut g = exit_ips.lock().await;
            for (port, ip) in probed {
                g.insert(port, ip);
            }
        }
    }
    count
}

/// Probe exit IP through a local WireMux HTTP proxy port in pure Rust (no curl binary needed).
async fn probe_proxy_port(host: Ipv4Addr, port: u16, user: &str, pass: &str) -> String {
    let creds = encode_base64(format!("{user}:{pass}").as_bytes());
    let req = format!(
        "GET http://api.ipify.org/ HTTP/1.1\r\n\
Host: api.ipify.org\r\n\
Proxy-Authorization: Basic {creds}\r\n\
User-Agent: wiremux\r\n\
Connection: close\r\n\r\n"
    );
    let fut = async {
        let mut s = TcpStream::connect((host, port)).await.ok()?;
        s.write_all(req.as_bytes()).await.ok()?;
        let mut buf = Vec::with_capacity(512);
        let _ = s.read_to_end(&mut buf).await;
        let txt = String::from_utf8_lossy(&buf);
        let (head, body) = txt.split_once("\r\n\r\n")?;
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return None;
        }
        // Handle plain or chunked body by scanning lines for a valid IP address
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.parse::<IpAddr>().is_ok() {
                return Some(trimmed.to_string());
            }
        }
        None
    };
    match timeout(PROBE_TIMEOUT, fut).await {
        Ok(Some(ip)) => ip,
        _ => "FAIL".to_string(),
    }
}

/// Strictly validate an uploaded or deleted WireGuard config filename (no path traversal).
pub fn sanitize_conf_filename(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid filename length".to_string());
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.starts_with('.')
    {
        return Err("Filename must be a plain .conf basename".to_string());
    }
    if !trimmed.ends_with(".conf") {
        return Err("Filename must end with .conf".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' '))
    {
        return Err("Filename contains disallowed characters".to_string());
    }
    Ok(trimmed.to_string())
}

/// Minimal strict flat JSON object parser (strings, numbers, booleans, null) with zero serde deps.
pub fn parse_json_object(input: &str) -> Result<HashMap<String, String>, String> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let skip_ws = |idx: &mut usize| {
        while *idx < bytes.len() && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
    };
    let parse_str = |idx: &mut usize| -> Result<String, String> {
        if *idx >= bytes.len() || bytes[*idx] != b'"' {
            return Err("Expected JSON string".to_string());
        }
        *idx += 1;
        let mut out = String::new();
        while *idx < bytes.len() {
            let b = bytes[*idx];
            *idx += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if *idx >= bytes.len() {
                        return Err("Unterminated JSON escape".to_string());
                    }
                    let esc = bytes[*idx];
                    *idx += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            if *idx + 4 > bytes.len() {
                                return Err("Truncated \\u escape".to_string());
                            }
                            let hex = std::str::from_utf8(&bytes[*idx..*idx + 4])
                                .map_err(|_| "Bad \\u escape".to_string())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "Invalid \\u hex".to_string())?;
                            *idx += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("Unsupported JSON escape".to_string()),
                    }
                }
                _ => {
                    // Decode UTF-8 multi-byte character cleanly
                    let start = *idx - 1;
                    let s = std::str::from_utf8(&bytes[start..])
                        .map_err(|_| "Invalid UTF-8 in JSON string".to_string())?;
                    let ch = s.chars().next().ok_or_else(|| "EOF in JSON".to_string())?;
                    out.push(ch);
                    *idx = start + ch.len_utf8();
                }
            }
        }
        Err("Unterminated JSON string".to_string())
    };

    skip_ws(&mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return Err("Expected JSON object".to_string());
    }
    i += 1;
    let mut map = HashMap::new();
    loop {
        skip_ws(&mut i);
        if i >= bytes.len() {
            return Err("Unterminated JSON object".to_string());
        }
        if bytes[i] == b'}' {
            return Ok(map);
        }
        let key = parse_str(&mut i)?;
        skip_ws(&mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            return Err("Expected ':' in JSON object".to_string());
        }
        i += 1;
        skip_ws(&mut i);
        if i >= bytes.len() {
            return Err("Expected JSON value".to_string());
        }
        let val = if bytes[i] == b'"' {
            parse_str(&mut i)?
        } else {
            let start = i;
            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b' ' | b'\n' | b'\r' | b'\t')
            {
                i += 1;
            }
            std::str::from_utf8(&bytes[start..i])
                .map_err(|_| "Invalid JSON literal".to_string())?
                .to_string()
        };
        map.insert(key, val);
        skip_ws(&mut i);
        if i < bytes.len() && bytes[i] == b',' {
            i += 1;
            continue;
        }
        if i < bytes.len() && bytes[i] == b'}' {
            return Ok(map);
        }
        return Err("Expected ',' or '}' in JSON object".to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_conf_filename() {
        assert_eq!(sanitize_conf_filename("us-01.conf").unwrap(), "us-01.conf");
        assert!(sanitize_conf_filename("../evil.conf").is_err());
        assert!(sanitize_conf_filename("dir/a.conf").is_err());
        assert!(sanitize_conf_filename("a\\b.conf").is_err());
        assert!(sanitize_conf_filename(".hidden.conf").is_err());
        assert!(sanitize_conf_filename("notes.txt").is_err());
    }

    #[test]
    fn test_parse_json_object_escapes_and_numbers() {
        let body = r#"{"filename":"us-1.conf","content":"[Interface]\nPrivateKey = \"abc\"\n","port":10000,"ok":true}"#;
        let map = parse_json_object(body).unwrap();
        assert_eq!(map["filename"], "us-1.conf");
        assert_eq!(map["content"], "[Interface]\nPrivateKey = \"abc\"\n");
        assert_eq!(map["port"], "10000");
        assert_eq!(map["ok"], "true");
        assert!(parse_json_object("not json").is_err());
    }

    #[tokio::test]
    async fn test_managed_web_auth_and_status_endpoint() {
        let tmp = std::env::temp_dir().join(format!("wmux_web_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let cfg = ManagedConfig {
            confs_dir: tmp.clone(),
            user: "admin1".to_string(),
            pass: "SecretPass12345".to_string(),
            ..Default::default()
        };
        let ctrl = Arc::new(Mutex::new(ManagedController::new(cfg)));
        let handle = spawn_managed_web(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            ctrl,
            Some("tok123456".to_string()),
        )
        .await
        .unwrap();

        // Unauthorized request -> 401
        let mut s1 = TcpStream::connect(handle.local_addr).await.unwrap();
        s1.write_all(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.starts_with("HTTP/1.1 401"));

        // Authorized request with token -> 200 JSON
        let mut s2 = TcpStream::connect(handle.local_addr).await.unwrap();
        s2.write_all(
            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tok123456\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.starts_with("HTTP/1.1 200"));
        assert!(r2.contains("\"managed\":true"));
        assert!(r2.contains("\"mode\":\"userspace\""));
        assert!(r2.contains("\"vpn_login_available\":"));
        assert!(r2.contains("\"vpn_accounts\":[]"));
        assert!(r2.contains("\"conf_links\":{}"));

        // POST without CSRF header -> 403
        let mut s3 = TcpStream::connect(handle.local_addr).await.unwrap();
        s3.write_all(
            b"POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tok123456\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
        let mut r3 = String::new();
        s3.read_to_string(&mut r3).await.unwrap();
        assert!(r3.starts_with("HTTP/1.1 403"));

        // PATCH and DELETE without CSRF header -> 403
        let mut s4 = TcpStream::connect(handle.local_addr).await.unwrap();
        s4.write_all(
            b"PATCH /api/vpn/accounts/vpn_abc HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tok123456\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await
        .unwrap();
        let mut r4 = String::new();
        s4.read_to_string(&mut r4).await.unwrap();
        assert!(r4.starts_with("HTTP/1.1 403"));

        let mut s5 = TcpStream::connect(handle.local_addr).await.unwrap();
        s5.write_all(
            b"DELETE /api/vpn/accounts/vpn_abc HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tok123456\r\n\r\n",
        )
        .await
        .unwrap();
        let mut r5 = String::new();
        s5.read_to_string(&mut r5).await.unwrap();
        assert!(r5.starts_with("HTTP/1.1 403"));

        handle.shutdown().await;
        let _ = fs::remove_dir_all(&tmp);
    }

    async fn raw_req(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn test_vpn_routes_crud_redaction_and_daemon_guard() {
        let base = std::env::temp_dir().join(format!("wmux_web_vpn_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let confs_dir = base.join("confs");
        let vpn_dir = base.join("vpn");
        fs::create_dir_all(&confs_dir).unwrap();

        let cfg = ManagedConfig {
            confs_dir: confs_dir.clone(),
            vpn_dir: Some(vpn_dir.clone()),
            user: "admin1".to_string(),
            pass: "SecretPass12345".to_string(),
            ..Default::default()
        };
        let ctrl = Arc::new(Mutex::new(ManagedController::new(cfg)));
        let handle = spawn_managed_web(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&ctrl),
            Some("tokvpn123".to_string()),
        )
        .await
        .unwrap();

        // Unauthenticated GET /api/vpn/accounts -> 401
        let unauth = raw_req(
            handle.local_addr,
            "GET /api/vpn/accounts HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        // Authenticated GET /api/vpn/accounts returns 200.
        let list_res = raw_req(
            handle.local_addr,
            "GET /api/vpn/accounts HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tokvpn123\r\n\r\n",
        )
        .await;
        assert!(list_res.starts_with("HTTP/1.1 200"));

        // Seed an account directly through VpnManager and verify GET redaction + PATCH + DELETE.
        let WebBackend::Managed { vpn, .. } = handle.backend.as_ref() else {
            panic!("expected managed backend");
        };

        let acc = vpn
            .upsert_from_login(
                "surfshark",
                "SS Main",
                "",
                &serde_json::json!({ "email": "ss@example.com", "count": 2 }),
                "",
                "",
                "",
                None,
                false,
            )
            .unwrap();

        let patch_body = r#"{"label":"SS Updated","subscription_expires_at":"2028-01-01","subscription_note":"renewed","proxy":{"server":"http://127.0.0.1:8080","username":"u1","password":"super-secret-pw"}}"#;
        let patch_req = format!(
            "PATCH /api/vpn/accounts/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tokvpn123\r\nX-Wiremux-Action: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{patch_body}",
            acc.id,
            patch_body.len()
        );
        let patch_res = raw_req(handle.local_addr, &patch_req).await;
        assert!(patch_res.starts_with("HTTP/1.1 200"));
        assert!(patch_res.contains("SS Updated"));
        assert!(patch_res.contains("renewed"));
        assert!(patch_res.contains("\"has_password\":true"));
        assert!(!patch_res.contains("super-secret-pw"));

        let del_req = format!(
            "DELETE /api/vpn/accounts/{}?delete_confs=true&revoke_remote_keys=false HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: tokvpn123\r\nX-Wiremux-Action: 1\r\n\r\n",
            acc.id
        );
        let del_res = raw_req(handle.local_addr, &del_req).await;
        assert!(del_res.starts_with("HTTP/1.1 200"));
        assert!(del_res.contains("\"vpn_accounts\":[]"));
        handle.shutdown().await;

        // Daemon mode must reject /api/vpn/connect with 403.
        let snap = Arc::new(RwLock::new(DaemonWebSnapshot {
            mode: "kernel".to_string(),
            listen_host: Ipv4Addr::LOCALHOST,
            active_conns: 0,
            tunnels: Vec::new(),
        }));
        let auth = Arc::new(RwLock::new(AuthPolicy {
            user: b"u".to_vec(),
            pass: b"p".to_vec(),
            allow_ips: Vec::new(),
            no_auth: false,
        }));
        let dhandle = spawn_daemon_web(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            snap,
            auth,
            Some("dtok123".to_string()),
        )
        .await
        .unwrap();
        let dbody = r#"{"provider":"surfshark"}"#;
        let dreq = format!(
            "POST /api/vpn/connect HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Wiremux-Token: dtok123\r\nX-Wiremux-Action: 1\r\nContent-Length: {}\r\n\r\n{dbody}",
            dbody.len()
        );
        let dres = raw_req(dhandle.local_addr, &dreq).await;
        assert!(dres.starts_with("HTTP/1.1 403"));
        dhandle.shutdown().await;

        let _ = fs::remove_dir_all(&base);
    }
}
