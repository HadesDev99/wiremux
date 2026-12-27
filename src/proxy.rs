//! wiremux proxy engine (`wiremux serve` & `wiremux run` & desktop runtime):
//! dual-mode multi-port HTTP CONNECT + HTTP + SOCKS5 async proxy supporting both
//! Linux kernel WireGuard bind IPs and cross-platform userspace boringtun+smoltcp tunnels.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, BufRead};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::config::{decode_base64, parse_wg_conf, sha256_hex_prefix, ParsedConf};
use crate::userspace::{UserspaceStream, UserspaceTunnel};
use crate::web::{spawn_daemon_web, DaemonWebSnapshot, WebHandle};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const RELAY_BUF_SIZE: usize = 16 * 1024;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const DNS_STALE_TTL: Duration = Duration::from_secs(1800);
const DNS_CACHE_MAX_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    net: u32,
    mask: u32,
}

impl Ipv4Cidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (ip_s, prefix_len) = match s.split_once('/') {
            Some((a, b)) => {
                let p: u32 = b
                    .parse()
                    .map_err(|_| format!("Invalid CIDR prefix length in {s:?}"))?;
                if p > 32 {
                    return Err(format!("CIDR prefix out of range in {s:?}"));
                }
                (a, p)
            }
            None => (s, 32),
        };
        let ip: Ipv4Addr = ip_s
            .parse()
            .map_err(|_| format!("Invalid IPv4 address in allow_ip: {s:?}"))?;
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        Ok(Self {
            net: u32::from(ip) & mask,
            mask,
        })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.net
    }
}

#[derive(Clone, Debug)]
pub struct AuthPolicy {
    pub user: Vec<u8>,
    pub pass: Vec<u8>,
    pub allow_ips: Vec<Ipv4Cidr>,
    pub no_auth: bool,
}

impl AuthPolicy {
    pub fn is_client_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_ips.is_empty() {
            return true;
        }
        let v4 = match ip {
            IpAddr::V4(v) => v,
            IpAddr::V6(v) => match v.to_ipv4_mapped() {
                Some(mapped) => mapped,
                None => return false,
            },
        };
        self.allow_ips.iter().any(|cidr| cidr.contains(v4))
    }

    pub fn verify_creds(&self, u: &[u8], p: &[u8]) -> bool {
        ct_eq(u, &self.user) & ct_eq(p, &self.pass)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ListenerSpec {
    Kernel(Ipv4Addr),
    UserspaceFile {
        conf_path: PathBuf,
        conf_hash: String,
    },
    UserspaceInline(String),
}

#[derive(Clone)]
enum PortBackend {
    Kernel(Ipv4Addr),
    Userspace(Arc<UserspaceTunnel>),
}

#[derive(Clone, Debug)]
struct DaemonConfig {
    auth: AuthPolicy,
    max_conns: usize,
    listen_host: Ipv4Addr,
    web_listen: Option<SocketAddr>,
    tunnel_dns: bool,
    watch_stdin: bool,
    listeners: HashMap<u16, ListenerSpec>,
}

fn parse_bool_flag(raw: &str, line_num: usize, key: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "Line {line_num}: invalid boolean for {key}: {raw:?}"
        )),
    }
}

impl DaemonConfig {
    fn parse(text: &str) -> Result<Self, String> {
        let mut user: Option<String> = None;
        let mut pass: Option<String> = None;
        let mut no_auth = false;
        let mut tunnel_dns = false;
        let mut watch_stdin = false;
        let mut max_conns: usize = 6000;
        let mut listen_host = Ipv4Addr::UNSPECIFIED;
        let mut web_listen: Option<SocketAddr> = None;
        let mut allow_ips: Vec<Ipv4Cidr> = Vec::new();
        let mut listeners: HashMap<u16, ListenerSpec> = HashMap::new();

        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts[0] {
                "user" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `user <name>`", idx + 1));
                    }
                    user = Some(parts[1].to_string());
                }
                "pass" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `pass <secret>`", idx + 1));
                    }
                    pass = Some(parts[1].to_string());
                }
                "no_auth" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `no_auth true|false`", idx + 1));
                    }
                    no_auth = parse_bool_flag(parts[1], idx + 1, "no_auth")?;
                }
                "tunnel_dns" => {
                    if parts.len() != 2 {
                        return Err(format!(
                            "Line {}: expected `tunnel_dns true|false`",
                            idx + 1
                        ));
                    }
                    tunnel_dns = parse_bool_flag(parts[1], idx + 1, "tunnel_dns")?;
                }
                "watch_stdin" => {
                    if parts.len() != 2 {
                        return Err(format!(
                            "Line {}: expected `watch_stdin true|false`",
                            idx + 1
                        ));
                    }
                    watch_stdin = parse_bool_flag(parts[1], idx + 1, "watch_stdin")?;
                }
                "max_conns" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `max_conns <num>`", idx + 1));
                    }
                    let val: usize = parts[1]
                        .parse()
                        .map_err(|_| format!("Line {}: invalid max_conns", idx + 1))?;
                    max_conns = val.clamp(64, 65535);
                }
                "listen_host" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `listen_host <ipv4>`", idx + 1));
                    }
                    listen_host = parts[1]
                        .parse()
                        .map_err(|_| format!("Line {}: invalid listen_host", idx + 1))?;
                }
                "web_listen" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `web_listen <ip:port>`", idx + 1));
                    }
                    let addr: SocketAddr = parts[1]
                        .parse()
                        .map_err(|_| format!("Line {}: invalid web_listen", idx + 1))?;
                    web_listen = Some(addr);
                }
                "allow_ip" => {
                    if parts.len() != 2 {
                        return Err(format!("Line {}: expected `allow_ip <cidr>`", idx + 1));
                    }
                    for tok in parts[1].split(',') {
                        if !tok.trim().is_empty() {
                            allow_ips.push(Ipv4Cidr::parse(tok)?);
                        }
                    }
                }
                "listen" => {
                    if parts.len() != 3 {
                        return Err(format!(
                            "Line {}: expected `listen <port> <bind_ipv4>`",
                            idx + 1
                        ));
                    }
                    let port: u16 = parts[1]
                        .parse()
                        .map_err(|_| format!("Line {}: invalid port", idx + 1))?;
                    if port == 0 {
                        return Err(format!("Line {}: port cannot be 0", idx + 1));
                    }
                    let bind_ip: Ipv4Addr = parts[2]
                        .parse()
                        .map_err(|_| format!("Line {}: invalid bind_ip", idx + 1))?;
                    listeners.insert(port, ListenerSpec::Kernel(bind_ip));
                }
                "listen_wg" => {
                    let rest = line.strip_prefix("listen_wg").unwrap_or("").trim();
                    let Some((port_s, path_s)) = rest.split_once(char::is_whitespace) else {
                        return Err(format!(
                            "Line {}: expected `listen_wg <port> <conf_path>`",
                            idx + 1
                        ));
                    };
                    let port: u16 = port_s
                        .parse()
                        .map_err(|_| format!("Line {}: invalid port", idx + 1))?;
                    if port == 0 {
                        return Err(format!("Line {}: port cannot be 0", idx + 1));
                    }
                    let conf_path = PathBuf::from(path_s.trim());
                    let raw = fs::read_to_string(&conf_path).map_err(|e| {
                        format!(
                            "Line {}: failed reading {}: {e}",
                            idx + 1,
                            conf_path.display()
                        )
                    })?;
                    let conf_hash = sha256_hex_prefix(raw.as_bytes(), 16);
                    listeners.insert(
                        port,
                        ListenerSpec::UserspaceFile {
                            conf_path,
                            conf_hash,
                        },
                    );
                }
                other => {
                    return Err(format!("Line {}: unknown directive {other:?}", idx + 1));
                }
            }
        }

        let (u_bytes, p_bytes) = if no_auth && web_listen.is_none() {
            (
                user.unwrap_or_default().into_bytes(),
                pass.unwrap_or_default().into_bytes(),
            )
        } else {
            let u = user.ok_or_else(|| "Missing `user` directive".to_string())?;
            let p = pass.ok_or_else(|| "Missing `pass` directive".to_string())?;
            if u.is_empty() || p.is_empty() {
                return Err("Username and password must be non-empty".to_string());
            }
            (u.into_bytes(), p.into_bytes())
        };
        Ok(Self {
            auth: AuthPolicy {
                user: u_bytes,
                pass: p_bytes,
                allow_ips,
                no_auth,
            },
            max_conns,
            listen_host,
            web_listen,
            tunnel_dns,
            watch_stdin,
            listeners,
        })
    }
}

/// Constant-time byte slice equality to prevent credential timing leaks.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = *a.get(i).unwrap_or(&0);
        let bb = *b.get(i).unwrap_or(&0);
        diff |= ba ^ bb;
    }
    diff == 0
}

/// Returns true if an IPv4 address belongs to any non-global / internal / metadata range.
pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || a >= 224
}

struct DnsCacheEntry {
    ips: Vec<Ipv4Addr>,
    expires_at: Instant,
    stale_until: Instant,
}

struct DnsCache {
    map: RwLock<(HashMap<String, DnsCacheEntry>, VecDeque<String>)>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            map: RwLock::new((HashMap::new(), VecDeque::new())),
        }
    }

    fn get(&self, host: &str) -> Option<Vec<Ipv4Addr>> {
        let guard = self.map.read().ok()?;
        let entry = guard.0.get(host)?;
        if Instant::now() < entry.expires_at {
            Some(entry.ips.clone())
        } else {
            None
        }
    }

    fn get_stale(&self, host: &str) -> Option<Vec<Ipv4Addr>> {
        let guard = self.map.read().ok()?;
        let entry = guard.0.get(host)?;
        if Instant::now() < entry.stale_until {
            Some(entry.ips.clone())
        } else {
            None
        }
    }

    fn put(&self, host: String, ips: Vec<Ipv4Addr>) {
        if let Ok(mut guard) = self.map.write() {
            let (map, order) = &mut *guard;
            if !map.contains_key(&host) {
                if map.len() >= DNS_CACHE_MAX_ENTRIES {
                    while let Some(oldest) = order.pop_front() {
                        if map.remove(&oldest).is_some() {
                            break;
                        }
                    }
                }
                order.push_back(host.clone());
            }
            let now = Instant::now();
            map.insert(
                host,
                DnsCacheEntry {
                    ips,
                    expires_at: now + DNS_CACHE_TTL,
                    stale_until: now + DNS_STALE_TTL,
                },
            );
        }
    }
}

struct SharedState {
    auth: RwLock<Arc<AuthPolicy>>,
    dns: DnsCache,
    tunnel_dns: AtomicBool,
    max_conns: AtomicUsize,
    active_conns: AtomicUsize,
    #[cfg(test)]
    allow_private_destinations: bool,
}

struct ConnGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SharedState {
    fn new(auth: AuthPolicy, max_conns: usize) -> Self {
        Self {
            auth: RwLock::new(Arc::new(auth)),
            dns: DnsCache::new(),
            tunnel_dns: AtomicBool::new(false),
            max_conns: AtomicUsize::new(max_conns),
            active_conns: AtomicUsize::new(0),
            #[cfg(test)]
            allow_private_destinations: false,
        }
    }

    fn current_auth(&self) -> Arc<AuthPolicy> {
        self.auth.read().expect("auth lock poisoned").clone()
    }

    fn tunnel_dns_enabled(&self) -> bool {
        self.tunnel_dns.load(Ordering::Acquire)
    }

    fn set_tunnel_dns(&self, enabled: bool) {
        self.tunnel_dns.store(enabled, Ordering::Release);
    }

    fn update_policy(&self, auth: AuthPolicy, max_conns: usize) {
        if let Ok(mut w) = self.auth.write() {
            *w = Arc::new(auth);
        }
        self.max_conns.store(max_conns, Ordering::Release);
    }

    fn try_acquire_conn(&self) -> Option<ConnGuard<'_>> {
        let limit = self.max_conns.load(Ordering::Acquire);
        let mut cur = self.active_conns.load(Ordering::Relaxed);
        loop {
            if cur >= limit {
                return None;
            }
            match self.active_conns.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(ConnGuard {
                        counter: &self.active_conns,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn is_dest_blocked(&self, ip: Ipv4Addr) -> bool {
        #[cfg(test)]
        if self.allow_private_destinations {
            return false;
        }
        is_blocked_ipv4(ip)
    }
}

enum UpstreamStream {
    Kernel(TcpStream),
    Userspace(UserspaceStream),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Kernel(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Userspace(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Kernel(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamStream::Userspace(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Kernel(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Userspace(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Kernel(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Userspace(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

enum ResolveError {
    Blocked,
    Failed,
}

async fn resolve_safe_ipv4(
    state: &SharedState,
    backend: &PortBackend,
    host: &str,
    port: u16,
) -> Result<SocketAddrV4, ResolveError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let v4 = match ip {
            IpAddr::V4(v) => v,
            IpAddr::V6(v) => v.to_ipv4_mapped().ok_or(ResolveError::Blocked)?,
        };
        if state.is_dest_blocked(v4) {
            return Err(ResolveError::Blocked);
        }
        return Ok(SocketAddrV4::new(v4, port));
    }

    let lower = trimmed.to_ascii_lowercase();
    let use_tunnel_dns = state.tunnel_dns_enabled() && matches!(backend, PortBackend::Userspace(_));
    let cache_key = match backend {
        PortBackend::Userspace(tunn) if use_tunnel_dns => {
            format!("wg:{}:{lower}", tunn.endpoint_str)
        }
        _ => lower,
    };

    let ips = if let Some(cached) = state.dns.get(&cache_key) {
        cached
    } else if let PortBackend::Userspace(tunn) = backend.clone() {
        if use_tunnel_dns {
            match tunn.resolve_ipv4(trimmed).await {
                Ok(resolved) => {
                    let mut found_v4: Vec<Ipv4Addr> = Vec::new();
                    for v in resolved {
                        if state.is_dest_blocked(v) {
                            return Err(ResolveError::Blocked);
                        }
                        if !found_v4.contains(&v) {
                            found_v4.push(v);
                        }
                    }
                    if found_v4.is_empty() {
                        state
                            .dns
                            .get_stale(&cache_key)
                            .ok_or(ResolveError::Failed)?
                    } else {
                        state.dns.put(cache_key, found_v4.clone());
                        found_v4
                    }
                }
                Err(_) => state
                    .dns
                    .get_stale(&cache_key)
                    .ok_or(ResolveError::Failed)?,
            }
        } else {
            match resolve_host_ipv4(state, trimmed, port, cache_key.clone()).await {
                Ok(ips) => ips,
                Err(ResolveError::Blocked) => return Err(ResolveError::Blocked),
                Err(ResolveError::Failed) => state
                    .dns
                    .get_stale(&cache_key)
                    .ok_or(ResolveError::Failed)?,
            }
        }
    } else {
        match resolve_host_ipv4(state, trimmed, port, cache_key.clone()).await {
            Ok(ips) => ips,
            Err(ResolveError::Blocked) => return Err(ResolveError::Blocked),
            Err(ResolveError::Failed) => state
                .dns
                .get_stale(&cache_key)
                .ok_or(ResolveError::Failed)?,
        }
    };

    for v in &ips {
        if state.is_dest_blocked(*v) {
            return Err(ResolveError::Blocked);
        }
    }
    Ok(SocketAddrV4::new(ips[0], port))
}

async fn resolve_host_ipv4(
    state: &SharedState,
    trimmed: &str,
    port: u16,
    cache_key: String,
) -> Result<Vec<Ipv4Addr>, ResolveError> {
    let addrs = timeout(CONNECT_TIMEOUT, lookup_host((trimmed, port)))
        .await
        .map_err(|_| ResolveError::Failed)?
        .map_err(|_| ResolveError::Failed)?;
    let mut found_v4: Vec<Ipv4Addr> = Vec::new();
    for sa in addrs {
        match sa.ip() {
            IpAddr::V4(v) => {
                if state.is_dest_blocked(v) {
                    return Err(ResolveError::Blocked);
                }
                if !found_v4.contains(&v) {
                    found_v4.push(v);
                }
            }
            IpAddr::V6(v) => {
                if let Some(mapped) = v.to_ipv4_mapped() {
                    if state.is_dest_blocked(mapped) {
                        return Err(ResolveError::Blocked);
                    }
                    if !found_v4.contains(&mapped) {
                        found_v4.push(mapped);
                    }
                }
            }
        }
    }
    if found_v4.is_empty() {
        return Err(ResolveError::Failed);
    }
    state.dns.put(cache_key, found_v4.clone());
    Ok(found_v4)
}

async fn connect_bound(bind_ip: Ipv4Addr, target: SocketAddrV4) -> io::Result<TcpStream> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    sock.set_tcp_nodelay(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(bind_ip, 0)).into())?;
    let tokio_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
    let stream = timeout(CONNECT_TIMEOUT, tokio_sock.connect(SocketAddr::V4(target)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream connect timeout"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn connect_upstream(
    backend: &PortBackend,
    target: SocketAddrV4,
) -> io::Result<UpstreamStream> {
    match backend {
        PortBackend::Kernel(bind_ip) => Ok(UpstreamStream::Kernel(
            connect_bound(*bind_ip, target).await?,
        )),
        PortBackend::Userspace(tunnel) => {
            Ok(UpstreamStream::Userspace(tunnel.connect(target).await?))
        }
    }
}

async fn relay_half<R, W>(mut r: R, mut w: W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    loop {
        match timeout(IDLE_TIMEOUT, r.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let _ = w.shutdown().await;
                break;
            }
            Ok(Ok(n)) => {
                if timeout(IDLE_TIMEOUT, w.write_all(&buf[..n])).await.is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
}

async fn relay_bidirectional(client: TcpStream, upstream: UpstreamStream) {
    let (cr, cw) = client.into_split();
    let (ur, uw) = tokio::io::split(upstream);
    let _ = tokio::join!(relay_half(cr, uw), relay_half(ur, cw));
}

async fn handle_socks5(
    mut client: TcpStream,
    backend: PortBackend,
    state: Arc<SharedState>,
) -> io::Result<()> {
    let mut nmethods_buf = [0u8; 1];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut nmethods_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 methods timeout"))??;
    let nmethods = nmethods_buf[0] as usize;
    if nmethods == 0 {
        return Ok(());
    }
    let mut methods = vec![0u8; nmethods];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut methods))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 methods read timeout"))??;

    let auth = state.current_auth();
    if auth.no_auth && methods.contains(&0x00) {
        client.write_all(&[0x05, 0x00]).await?;
    } else {
        if !methods.contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;

        let mut auth_hdr = [0u8; 2];
        timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut auth_hdr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 auth timeout"))??;
        if auth_hdr[0] != 0x01 {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Ok(());
        }
        let mut uname = vec![0u8; auth_hdr[1] as usize];
        timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut uname))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 user timeout"))??;
        let mut plen_buf = [0u8; 1];
        timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut plen_buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 plen timeout"))??;
        let mut passwd = vec![0u8; plen_buf[0] as usize];
        timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut passwd))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 pass timeout"))??;

        if !auth.no_auth && !auth.verify_creds(&uname, &passwd) {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Ok(());
        }
        client.write_all(&[0x01, 0x00]).await?;
    }

    let mut req_hdr = [0u8; 4];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut req_hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 req timeout"))??;
    if req_hdr[0] != 0x05 {
        return Ok(());
    }
    if req_hdr[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let host_str = match req_hdr[3] {
        0x01 => {
            let mut ip4 = [0u8; 4];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut ip4))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 ipv4 timeout"))??;
            Ipv4Addr::from(ip4).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut dlen))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 dlen timeout"))??;
            let mut dom = vec![0u8; dlen[0] as usize];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut dom))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 domain timeout"))??;
            String::from_utf8(dom)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?
        }
        0x04 => {
            let mut ip6 = [0u8; 16];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut ip6))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 ipv6 timeout"))??;
            std::net::Ipv6Addr::from(ip6).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    let mut port_buf = [0u8; 2];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut port_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 port timeout"))??;
    let dst_port = u16::from_be_bytes(port_buf);

    let target = match resolve_safe_ipv4(&state, &backend, &host_str, dst_port).await {
        Ok(sa) => sa,
        Err(ResolveError::Blocked) => {
            let _ = client
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
        Err(ResolveError::Failed) => {
            let _ = client
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    let upstream = match connect_upstream(&backend, target).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    relay_bidirectional(client, upstream).await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_host_port(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let a = authority.trim();
    if a.is_empty() {
        return None;
    }
    if a.starts_with('[') {
        let close = a.find(']')?;
        let host = &a[1..close];
        let rest = &a[close + 1..];
        let port = if let Some(p_s) = rest.strip_prefix(':') {
            p_s.parse::<u16>().ok()?
        } else {
            default_port?
        };
        return Some((host.to_string(), port));
    }
    match a.rsplit_once(':') {
        Some((h, p_s)) if !h.is_empty() => Some((h.to_string(), p_s.parse::<u16>().ok()?)),
        None => Some((a.to_string(), default_port?)),
        _ => None,
    }
}

fn verify_http_proxy_auth(headers: &[(&str, &str)], policy: &AuthPolicy) -> bool {
    for &(name, val) in headers {
        if name.eq_ignore_ascii_case("proxy-authorization") {
            let mut parts = val.trim().splitn(2, ' ');
            let scheme = parts.next().unwrap_or("");
            let token = parts.next().unwrap_or("").trim();
            if scheme.eq_ignore_ascii_case("basic") {
                if let Some(decoded) = decode_base64(token) {
                    if let Some(colon) = decoded.iter().position(|&b| b == b':') {
                        return policy.verify_creds(&decoded[..colon], &decoded[colon + 1..]);
                    }
                }
            }
        }
    }
    false
}

async fn write_http_status(client: &mut TcpStream, status: &str, extra: &str) {
    let resp =
        format!("HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(resp.as_bytes()).await;
}

async fn handle_http(
    mut client: TcpStream,
    first_byte: u8,
    backend: PortBackend,
    state: Arc<SharedState>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    buf.push(first_byte);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            write_http_status(&mut client, "431 Request Header Fields Too Large", "").await;
            return Ok(());
        }
        let n = match timeout(HANDSHAKE_TIMEOUT, client.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = match std::str::from_utf8(&buf[..header_end - 4]) {
        Ok(s) => s,
        Err(_) => {
            write_http_status(&mut client, "400 Bad Request", "").await;
            return Ok(());
        }
    };
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let target_uri = req_parts.next().unwrap_or("");
    let version = req_parts.next().unwrap_or("HTTP/1.1");
    if method.is_empty() || target_uri.is_empty() || !version.starts_with("HTTP/") {
        write_http_status(&mut client, "400 Bad Request", "").await;
        return Ok(());
    }

    let mut headers: Vec<(&str, &str)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim(), v.trim()));
        }
    }

    let auth = state.current_auth();
    if !auth.no_auth && !verify_http_proxy_auth(&headers, &auth) {
        write_http_status(
            &mut client,
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"wiremux\"\r\n",
        )
        .await;
        return Ok(());
    }

    let leftover = &buf[header_end..];

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(target_uri, None) {
            Some(hp) => hp,
            None => {
                write_http_status(&mut client, "400 Bad Request", "").await;
                return Ok(());
            }
        };
        let target = match resolve_safe_ipv4(&state, &backend, &host, port).await {
            Ok(sa) => sa,
            Err(ResolveError::Blocked) => {
                write_http_status(&mut client, "403 Forbidden", "").await;
                return Ok(());
            }
            Err(ResolveError::Failed) => {
                eprintln!("wiremux proxy: 502 DNS resolution failed for {host}:{port}");
                write_http_status(&mut client, "502 Bad Gateway", "").await;
                return Ok(());
            }
        };
        let mut upstream = match connect_upstream(&backend, target).await {
            Ok(s) => s,
            Err(err) => {
                eprintln!("wiremux proxy: 502 upstream connect failed for {host}:{port}: {err}");
                write_http_status(&mut client, "502 Bad Gateway", "").await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        relay_bidirectional(client, upstream).await;
        return Ok(());
    }

    let rest = match target_uri
        .strip_prefix("http://")
        .or_else(|| target_uri.strip_prefix("HTTP://"))
    {
        Some(r) => r,
        None => {
            write_http_status(&mut client, "400 Bad Request", "").await;
            return Ok(());
        }
    };
    let (authority, path_part) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match parse_host_port(authority, Some(80)) {
        Some(hp) => hp,
        None => {
            write_http_status(&mut client, "400 Bad Request", "").await;
            return Ok(());
        }
    };
    let target = match resolve_safe_ipv4(&state, &backend, &host, port).await {
        Ok(sa) => sa,
        Err(ResolveError::Blocked) => {
            write_http_status(&mut client, "403 Forbidden", "").await;
            return Ok(());
        }
        Err(ResolveError::Failed) => {
            write_http_status(&mut client, "502 Bad Gateway", "").await;
            return Ok(());
        }
    };
    let mut upstream = match connect_upstream(&backend, target).await {
        Ok(s) => s,
        Err(_) => {
            write_http_status(&mut client, "502 Bad Gateway", "").await;
            return Ok(());
        }
    };

    let mut out_req = Vec::with_capacity(header_end + 64);
    out_req.extend_from_slice(format!("{method} {path_part} {version}\r\n").as_bytes());
    let mut has_host = false;
    for &(k, v) in &headers {
        if k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("keep-alive")
        {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        out_req.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_host {
        out_req.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    }
    out_req.extend_from_slice(b"Connection: close\r\n\r\n");
    out_req.extend_from_slice(leftover);

    upstream.write_all(&out_req).await?;
    relay_bidirectional(client, upstream).await;
    Ok(())
}

async fn handle_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    backend: PortBackend,
    state: Arc<SharedState>,
) {
    let _ = client.set_nodelay(true);
    if !state.current_auth().is_client_allowed(peer_addr.ip()) {
        return;
    }
    let _guard = match state.try_acquire_conn() {
        Some(g) => g,
        None => return,
    };

    let mut first = [0u8; 1];
    let res = timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first)).await;
    if let Ok(Ok(_)) = res {
        let _ = if first[0] == 0x05 {
            handle_socks5(client, backend, Arc::clone(&state)).await
        } else {
            handle_http(client, first[0], backend, Arc::clone(&state)).await
        };
    }
}

fn bind_listener(listen_host: Ipv4Addr, port: u16) -> io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::V4(SocketAddrV4::new(listen_host, port));
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

struct ActiveListener {
    listen_host: Ipv4Addr,
    spec: ListenerSpec,
    backend: PortBackend,
    stop_tx: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

fn spawn_port_listener(
    listen_host: Ipv4Addr,
    port: u16,
    spec: ListenerSpec,
    backend: PortBackend,
    state: Arc<SharedState>,
) -> io::Result<ActiveListener> {
    let listener = bind_listener(listen_host, port)?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let backend_clone = backend.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let st = Arc::clone(&state);
                            let be = backend_clone.clone();
                            tokio::spawn(handle_client(stream, peer, be, st));
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            }
        }
    });
    Ok(ActiveListener {
        listen_host,
        spec,
        backend,
        stop_tx,
        task,
    })
}

async fn reconcile_listeners(
    active: &mut HashMap<u16, ActiveListener>,
    listen_host: Ipv4Addr,
    desired: &HashMap<u16, ListenerSpec>,
    state: &Arc<SharedState>,
) -> (usize, usize, usize) {
    let mut removed = 0usize;
    let mut kept = 0usize;
    let mut added = 0usize;

    let to_stop: Vec<u16> = active
        .iter()
        .filter(|(port, item)| {
            item.listen_host != listen_host || desired.get(port) != Some(&item.spec)
        })
        .map(|(&port, _)| port)
        .collect();

    for port in to_stop {
        if let Some(entry) = active.remove(&port) {
            let _ = entry.stop_tx.send(());
            let _ = entry.task.await;
            if let PortBackend::Userspace(tunn) = entry.backend {
                tunn.shutdown();
            }
            removed += 1;
        }
    }

    for (&port, spec) in desired {
        if active.contains_key(&port) {
            kept += 1;
            continue;
        }
        let backend = match spec {
            ListenerSpec::Kernel(bind_ip) => PortBackend::Kernel(*bind_ip),
            ListenerSpec::UserspaceFile { conf_path, .. } => {
                let raw = match fs::read_to_string(conf_path) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("wiremux serve: failed reading {}: {e}", conf_path.display());
                        continue;
                    }
                };
                let stem = conf_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                let conf = match parse_wg_conf(&raw, stem) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("wiremux serve: invalid config {}: {e}", conf_path.display());
                        continue;
                    }
                };
                match UserspaceTunnel::spawn(conf, port as u32) {
                    Ok(t) => PortBackend::Userspace(t),
                    Err(e) => {
                        eprintln!("wiremux serve: failed spawning tunnel on :{port}: {e}");
                        continue;
                    }
                }
            }
            ListenerSpec::UserspaceInline(_) => continue,
        };
        match spawn_port_listener(listen_host, port, spec.clone(), backend, Arc::clone(state)) {
            Ok(entry) => {
                active.insert(port, entry);
                added += 1;
            }
            Err(err) => {
                eprintln!("wiremux serve: failed to bind {listen_host}:{port}: {err}");
            }
        }
    }

    (added, kept, removed)
}

fn load_config(path: &PathBuf) -> Result<DaemonConfig, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    DaemonConfig::parse(&text)
}

fn build_daemon_web_snapshot(
    active: &HashMap<u16, ActiveListener>,
    listen_host: Ipv4Addr,
    active_conns: usize,
) -> DaemonWebSnapshot {
    let mut tunnels = Vec::with_capacity(active.len());
    let mut has_userspace = false;
    for (&port, entry) in active {
        match &entry.backend {
            PortBackend::Userspace(tunn) => {
                has_userspace = true;
                let st = tunn.stats();
                tunnels.push(LiveTunnelInfo {
                    port,
                    name: tunn.name.clone(),
                    endpoint: tunn.endpoint_str.clone(),
                    last_handshake_epoch: st.last_handshake_epoch,
                    rx_bytes: st.rx_bytes,
                    tx_bytes: st.tx_bytes,
                });
            }
            PortBackend::Kernel(bind_ip) => {
                tunnels.push(LiveTunnelInfo {
                    port,
                    name: format!("port-{port}"),
                    endpoint: bind_ip.to_string(),
                    last_handshake_epoch: 0,
                    rx_bytes: 0,
                    tx_bytes: 0,
                });
            }
        }
    }
    tunnels.sort_by_key(|t| t.port);
    DaemonWebSnapshot {
        mode: if has_userspace {
            "userspace".to_string()
        } else {
            "kernel".to_string()
        },
        listen_host,
        active_conns,
        tunnels,
    }
}

enum StdinControl {
    Reload,
    RestartPort(u16),
    Eof,
}

fn spawn_stdin_watcher() -> mpsc::UnboundedReceiver<StdinControl> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(raw) => {
                    let cmd = raw.trim();
                    if cmd.eq_ignore_ascii_case("reload") {
                        if tx.send(StdinControl::Reload).is_err() {
                            return;
                        }
                    } else if let Some(rest) = cmd.strip_prefix("restart ") {
                        if let Ok(port) = rest.trim().parse::<u16>() {
                            if port > 0 && tx.send(StdinControl::RestartPort(port)).is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(StdinControl::Eof);
    });
    rx
}

#[allow(clippy::too_many_arguments)]
async fn apply_daemon_reload(
    cfg_path: &PathBuf,
    active: &mut HashMap<u16, ActiveListener>,
    current_listen_host: &mut Ipv4Addr,
    current_web_addr: &mut Option<SocketAddr>,
    web_handle: &mut Option<WebHandle>,
    web_snap: &Arc<tokio::sync::RwLock<DaemonWebSnapshot>>,
    web_auth: &Arc<tokio::sync::RwLock<AuthPolicy>>,
    state: &Arc<SharedState>,
) {
    match load_config(cfg_path) {
        Ok(next) => {
            let new_max = next.max_conns;
            *web_auth.write().await = next.auth.clone();
            state.update_policy(next.auth, new_max);
            state.set_tunnel_dns(next.tunnel_dns);
            *current_listen_host = next.listen_host;
            let (a, k, r) =
                reconcile_listeners(active, *current_listen_host, &next.listeners, state).await;
            if next.web_listen != *current_web_addr {
                if let Some(h) = web_handle.take() {
                    h.shutdown().await;
                }
                *current_web_addr = next.web_listen;
                if let Some(addr) = *current_web_addr {
                    match spawn_daemon_web(addr, Arc::clone(web_snap), Arc::clone(web_auth), None)
                        .await
                    {
                        Ok(h) => {
                            eprintln!("wiremux serve: Web UI listening on http://{}", h.local_addr);
                            *web_handle = Some(h);
                        }
                        Err(e) => eprintln!("wiremux serve: failed starting Web UI: {e}"),
                    }
                }
            }
            if web_handle.is_some() {
                *web_snap.write().await = build_daemon_web_snapshot(
                    active,
                    *current_listen_host,
                    state.active_conns.load(Ordering::Relaxed),
                );
            }
            eprintln!(
                "wiremux serve: reloaded (added={a}, kept={k}, removed={r}, max_conns={new_max})"
            );
        }
        Err(err) => {
            eprintln!("wiremux serve: reload ignored due to config error: {err}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn restart_single_port(
    cfg_path: &PathBuf,
    port: u16,
    active: &mut HashMap<u16, ActiveListener>,
    current_listen_host: &mut Ipv4Addr,
    current_web_addr: &mut Option<SocketAddr>,
    web_handle: &mut Option<WebHandle>,
    web_snap: &Arc<tokio::sync::RwLock<DaemonWebSnapshot>>,
    web_auth: &Arc<tokio::sync::RwLock<AuthPolicy>>,
    state: &Arc<SharedState>,
) {
    if let Some(entry) = active.remove(&port) {
        let _ = entry.stop_tx.send(());
        let _ = entry.task.await;
        if let PortBackend::Userspace(tunn) = entry.backend {
            tunn.shutdown();
        }
    }
    apply_daemon_reload(
        cfg_path,
        active,
        current_listen_host,
        current_web_addr,
        web_handle,
        web_snap,
        web_auth,
        state,
    )
    .await;
}

async fn run_daemon(cfg_path: PathBuf) -> Result<(), String> {
    let initial = load_config(&cfg_path)?;
    let web_auth = Arc::new(tokio::sync::RwLock::new(initial.auth.clone()));
    let state = Arc::new(SharedState::new(initial.auth, initial.max_conns));
    state.set_tunnel_dns(initial.tunnel_dns);
    let mut active: HashMap<u16, ActiveListener> = HashMap::new();
    let mut current_listen_host = initial.listen_host;
    let (added, _, _) =
        reconcile_listeners(&mut active, current_listen_host, &initial.listeners, &state).await;
    eprintln!(
        "wiremux serve: started ({added} ports active on {}, max_conns={})",
        current_listen_host, initial.max_conns
    );

    let web_snap = Arc::new(tokio::sync::RwLock::new(build_daemon_web_snapshot(
        &active,
        current_listen_host,
        state.active_conns.load(Ordering::Relaxed),
    )));
    let mut current_web_addr = initial.web_listen;
    let mut web_handle: Option<WebHandle> = None;
    if let Some(addr) = current_web_addr {
        match spawn_daemon_web(addr, Arc::clone(&web_snap), Arc::clone(&web_auth), None).await {
            Ok(h) => {
                eprintln!("wiremux serve: Web UI listening on http://{}", h.local_addr);
                web_handle = Some(h);
            }
            Err(e) => eprintln!("wiremux serve: failed starting Web UI: {e}"),
        }
    }

    let mut stdin_rx = if initial.watch_stdin {
        Some(spawn_stdin_watcher())
    } else {
        None
    };

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sighup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
        let mut sigterm = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
        let mut sigint = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
        let mut stats_tick = tokio::time::interval(Duration::from_secs(2));
        stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = stats_tick.tick() => {
                    if web_handle.is_some() {
                        *web_snap.write().await = build_daemon_web_snapshot(
                            &active,
                            current_listen_host,
                            state.active_conns.load(Ordering::Relaxed),
                        );
                    }
                }
                _ = sighup.recv() => {
                    apply_daemon_reload(
                        &cfg_path,
                        &mut active,
                        &mut current_listen_host,
                        &mut current_web_addr,
                        &mut web_handle,
                        &web_snap,
                        &web_auth,
                        &state,
                    ).await;
                }
                Some(ev) = async {
                    match stdin_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match ev {
                        StdinControl::Reload => {
                            apply_daemon_reload(
                                &cfg_path,
                                &mut active,
                                &mut current_listen_host,
                                &mut current_web_addr,
                                &mut web_handle,
                                &web_snap,
                                &web_auth,
                                &state,
                            ).await;
                        }
                        StdinControl::RestartPort(port) => {
                            restart_single_port(
                                &cfg_path,
                                port,
                                &mut active,
                                &mut current_listen_host,
                                &mut current_web_addr,
                                &mut web_handle,
                                &web_snap,
                                &web_auth,
                                &state,
                            ).await;
                        }
                        StdinControl::Eof => break,
                    }
                }
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
            }
        }
    }

    #[cfg(not(unix))]
    {
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                Some(ev) = async {
                    match stdin_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match ev {
                        StdinControl::Reload => {
                            apply_daemon_reload(
                                &cfg_path,
                                &mut active,
                                &mut current_listen_host,
                                &mut current_web_addr,
                                &mut web_handle,
                                &web_snap,
                                &web_auth,
                                &state,
                            ).await;
                        }
                        StdinControl::RestartPort(port) => {
                            restart_single_port(
                                &cfg_path,
                                port,
                                &mut active,
                                &mut current_listen_host,
                                &mut current_web_addr,
                                &mut web_handle,
                                &web_snap,
                                &web_auth,
                                &state,
                            ).await;
                        }
                        StdinControl::Eof => break,
                    }
                }
            }
        }
    }

    if let Some(h) = web_handle {
        h.shutdown().await;
    }
    for (_, entry) in active.drain() {
        let _ = entry.stop_tx.send(());
        let _ = entry.task.await;
        if let PortBackend::Userspace(tunn) = entry.backend {
            tunn.shutdown();
        }
    }
    eprintln!("wiremux serve: shutdown complete");
    Ok(())
}

pub fn run_serve(cfg_path: PathBuf) -> Result<(), String> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to build tokio runtime: {e}"))?;
    rt.block_on(run_daemon(cfg_path))
}

/// Live telemetry snapshot of one running userspace tunnel (for desktop GUI & CLI).
#[derive(Clone, Debug)]
pub struct LiveTunnelInfo {
    pub port: u16,
    pub name: String,
    pub endpoint: String,
    pub last_handshake_epoch: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Programmatic embedded userspace runtime used by `wiremux run` and the Tauri Desktop app.
pub struct EmbeddedRuntime {
    state: Arc<SharedState>,
    active: HashMap<u16, ActiveListener>,
}

impl EmbeddedRuntime {
    pub async fn start(
        listen_host: Ipv4Addr,
        user: &str,
        pass: &str,
        allow_ips: &[String],
        tunnels: Vec<(u16, ParsedConf)>,
    ) -> Result<Self, String> {
        let mut parsed_cidrs = Vec::new();
        for s in allow_ips {
            for tok in s.split(',') {
                if !tok.trim().is_empty() {
                    parsed_cidrs.push(Ipv4Cidr::parse(tok)?);
                }
            }
        }
        let max_conns = (tunnels.len() * 20).clamp(4000, 16000);
        let state = Arc::new(SharedState::new(
            AuthPolicy {
                user: user.as_bytes().to_vec(),
                pass: pass.as_bytes().to_vec(),
                allow_ips: parsed_cidrs,
                no_auth: false,
            },
            max_conns,
        ));
        let mut active = HashMap::new();
        for (port, conf) in tunnels {
            let fp = conf.fingerprint.clone();
            let tunn = UserspaceTunnel::spawn(conf, port as u32)?;
            let entry = spawn_port_listener(
                listen_host,
                port,
                ListenerSpec::UserspaceInline(fp),
                PortBackend::Userspace(tunn),
                Arc::clone(&state),
            )
            .map_err(|e| format!("Failed binding {listen_host}:{port}: {e}"))?;
            active.insert(port, entry);
        }
        Ok(Self { state, active })
    }

    pub fn active_conns(&self) -> usize {
        self.state.active_conns.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> Vec<LiveTunnelInfo> {
        let mut rows = Vec::with_capacity(self.active.len());
        for (&port, item) in &self.active {
            if let PortBackend::Userspace(tunn) = &item.backend {
                let st = tunn.stats();
                rows.push(LiveTunnelInfo {
                    port,
                    name: tunn.name.clone(),
                    endpoint: tunn.endpoint_str.clone(),
                    last_handshake_epoch: st.last_handshake_epoch,
                    rx_bytes: st.rx_bytes,
                    tx_bytes: st.tx_bytes,
                });
            }
        }
        rows.sort_by_key(|r| r.port);
        rows
    }

    pub async fn shutdown(mut self) {
        for (_, entry) in self.active.drain() {
            let _ = entry.stop_tx.send(());
            let _ = entry.task.await;
            if let PortBackend::Userspace(tunn) = entry.backend {
                tunn.shutdown();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_ssrf_ipv4_filter() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "10.66.66.1",
            "100.64.0.1",
            "100.96.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = blocked.parse().unwrap();
            assert!(is_blocked_ipv4(ip), "{blocked} must be blocked");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "104.28.196.77",
            "157.240.22.35",
            "198.51.100.10",
        ] {
            let ip: Ipv4Addr = allowed.parse().unwrap();
            assert!(!is_blocked_ipv4(ip), "{allowed} must be allowed");
        }
    }

    #[test]
    fn test_daemon_config_parser_and_cidr_allowlist() {
        let cfg = DaemonConfig::parse(
            "
            # sample config
            user wmuxuser
            pass StrongPass123456
            max_conns 8000
            listen_host 127.0.0.1
            allow_ip 127.0.0.1,198.51.100.0/24
            listen 10000 100.96.0.1
            listen 10001 100.96.0.2
            ",
        )
        .unwrap();
        assert_eq!(cfg.max_conns, 8000);
        assert_eq!(cfg.listen_host, Ipv4Addr::LOCALHOST);
        assert_eq!(cfg.listeners.len(), 2);
        assert!(cfg.auth.verify_creds(b"wmuxuser", b"StrongPass123456"));
        assert!(!cfg.auth.verify_creds(b"wmuxuser", b"wrong"));
        assert!(cfg.auth.is_client_allowed("127.0.0.1".parse().unwrap()));
        assert!(cfg.auth.is_client_allowed("198.51.100.42".parse().unwrap()));
        assert!(!cfg.auth.is_client_allowed("203.0.113.9".parse().unwrap()));

        let tmp_conf = std::env::temp_dir().join("wiremux_test_listen_wg.conf");
        fs::write(&tmp_conf, "[Interface]\nPrivateKey = dummy\n").unwrap();
        let wg_cfg = DaemonConfig::parse(&format!(
            "user u1\npass StrongPass123456\nlisten_host 127.0.0.1\nlisten_wg 10050 {}\n",
            tmp_conf.display()
        ))
        .unwrap();
        let _ = fs::remove_file(&tmp_conf);
        assert!(matches!(
            wg_cfg.listeners.get(&10050),
            Some(ListenerSpec::UserspaceFile { conf_hash, .. }) if conf_hash.len() == 16
        ));
    }

    #[test]
    fn test_base64_and_ct_eq() {
        assert_eq!(decode_base64("YWJjOnNlY3JldA==").unwrap(), b"abc:secret");
        assert!(decode_base64("not-valid!!!").is_none());
        assert!(ct_eq(b"hello", b"hello"));
        assert!(!ct_eq(b"hello", b"hella"));
        assert!(!ct_eq(b"hello", b"hello2"));
    }

    #[tokio::test]
    async fn test_http_connect_auth_ssrf_and_socks5_end_to_end() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let proxy_strict = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let strict_port = proxy_strict.local_addr().unwrap().port();
        let strict_state = Arc::new(SharedState::new(
            AuthPolicy {
                user: b"u1".to_vec(),
                pass: b"p1".to_vec(),
                allow_ips: vec![],
                no_auth: false,
            },
            100,
        ));
        let st_clone = Arc::clone(&strict_state);
        tokio::spawn(async move {
            while let Ok((s, peer)) = proxy_strict.accept().await {
                tokio::spawn(handle_client(
                    s,
                    peer,
                    PortBackend::Kernel(Ipv4Addr::LOCALHOST),
                    Arc::clone(&st_clone),
                ));
            }
        });

        let mut c1 = TcpStream::connect(("127.0.0.1", strict_port))
            .await
            .unwrap();
        c1.write_all(b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = vec![0u8; 256];
        let n1 = c1.read(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1[..n1]).starts_with("HTTP/1.1 407"));

        let mut c2 = TcpStream::connect(("127.0.0.1", strict_port))
            .await
            .unwrap();
        c2.write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: Basic dTE6cDE=\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r2 = vec![0u8; 256];
        let n2 = c2.read(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2[..n2]).starts_with("HTTP/1.1 403"));

        let proxy_open = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = proxy_open.local_addr().unwrap().port();
        let mut open_state = SharedState::new(
            AuthPolicy {
                user: b"u1".to_vec(),
                pass: b"p1".to_vec(),
                allow_ips: vec![],
                no_auth: false,
            },
            100,
        );
        open_state.allow_private_destinations = true;
        let open_state = Arc::new(open_state);
        let st2 = Arc::clone(&open_state);
        tokio::spawn(async move {
            while let Ok((s, peer)) = proxy_open.accept().await {
                tokio::spawn(handle_client(
                    s,
                    peer,
                    PortBackend::Kernel(Ipv4Addr::LOCALHOST),
                    Arc::clone(&st2),
                ));
            }
        });

        let mut c3 = TcpStream::connect(("127.0.0.1", open_port)).await.unwrap();
        c3.write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nProxy-Authorization: Basic dTE6cDE=\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r3 = vec![0u8; 128];
        let n3 = c3.read(&mut r3).await.unwrap();
        assert!(String::from_utf8_lossy(&r3[..n3]).starts_with("HTTP/1.1 200"));
        c3.write_all(b"ping-http").await.unwrap();
        let n3b = c3.read(&mut r3).await.unwrap();
        assert_eq!(&r3[..n3b], b"ping-http");

        let mut c4 = TcpStream::connect(("127.0.0.1", open_port)).await.unwrap();
        c4.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m4 = [0u8; 2];
        c4.read_exact(&mut m4).await.unwrap();
        assert_eq!(m4, [0x05, 0x02]);
        c4.write_all(&[0x01, 2, b'u', b'1', 2, b'p', b'1'])
            .await
            .unwrap();
        let mut a4 = [0u8; 2];
        c4.read_exact(&mut a4).await.unwrap();
        assert_eq!(a4, [0x01, 0x00]);
        let pbytes = echo_port.to_be_bytes();
        c4.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pbytes[0], pbytes[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c4.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        c4.write_all(b"ping-socks5").await.unwrap();
        let mut r4 = [0u8; 32];
        let n4 = c4.read(&mut r4).await.unwrap();
        assert_eq!(&r4[..n4], b"ping-socks5");

        let mut c5 = TcpStream::connect(("127.0.0.1", open_port)).await.unwrap();
        c5.write_all(
            format!(
                "GET http://127.0.0.1:{echo_port}/check HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic dTE6cDE=\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r5 = vec![0u8; 512];
        let n5 = c5.read(&mut r5).await.unwrap();
        let forwarded = String::from_utf8_lossy(&r5[..n5]);
        assert!(forwarded.starts_with("GET /check HTTP/1.1\r\n"));
        assert!(!forwarded
            .to_ascii_lowercase()
            .contains("proxy-authorization"));
    }

    #[tokio::test]
    async fn test_reconcile_listeners_zero_downtime_add_keep_remove() {
        let probe1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p1 = probe1.local_addr().unwrap().port();
        drop(probe1);
        let probe2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = probe2.local_addr().unwrap().port();
        drop(probe2);

        let state = Arc::new(SharedState::new(
            AuthPolicy {
                user: b"u".to_vec(),
                pass: b"p".to_vec(),
                allow_ips: vec![],
                no_auth: false,
            },
            64,
        ));
        let mut active: HashMap<u16, ActiveListener> = HashMap::new();

        let d1 = HashMap::from([(p1, ListenerSpec::Kernel(Ipv4Addr::LOCALHOST))]);
        assert_eq!(
            reconcile_listeners(&mut active, Ipv4Addr::LOCALHOST, &d1, &state).await,
            (1, 0, 0)
        );

        let d2 = HashMap::from([
            (p1, ListenerSpec::Kernel(Ipv4Addr::LOCALHOST)),
            (p2, ListenerSpec::Kernel(Ipv4Addr::LOCALHOST)),
        ]);
        assert_eq!(
            reconcile_listeners(&mut active, Ipv4Addr::LOCALHOST, &d2, &state).await,
            (1, 1, 0)
        );
        assert!(TcpStream::connect(("127.0.0.1", p1)).await.is_ok());
        assert!(TcpStream::connect(("127.0.0.1", p2)).await.is_ok());

        assert_eq!(
            reconcile_listeners(&mut active, Ipv4Addr::LOCALHOST, &d1, &state).await,
            (0, 1, 1)
        );
        assert!(TcpStream::connect(("127.0.0.1", p1)).await.is_ok());
        assert!(TcpStream::connect(("127.0.0.1", p2)).await.is_err());

        assert_eq!(
            reconcile_listeners(&mut active, Ipv4Addr::LOCALHOST, &HashMap::new(), &state).await,
            (0, 0, 1)
        );
    }

    #[test]
    fn test_live_max_conns_update_and_raii_guard() {
        let st = SharedState::new(
            AuthPolicy {
                user: b"u".to_vec(),
                pass: b"p".to_vec(),
                allow_ips: vec![],
                no_auth: false,
            },
            1,
        );
        let g1 = st.try_acquire_conn();
        assert!(g1.is_some());
        assert!(st.try_acquire_conn().is_none());

        st.update_policy(
            AuthPolicy {
                user: b"u".to_vec(),
                pass: b"p".to_vec(),
                allow_ips: vec![],
                no_auth: false,
            },
            2,
        );
        let g2 = st.try_acquire_conn();
        assert!(g2.is_some());
        assert!(st.try_acquire_conn().is_none());
        drop(g1);
        drop(g2);
        assert_eq!(st.active_conns.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_daemon_config_supports_embedded_sidecar_directives() {
        let cfg = DaemonConfig::parse(
            "listen_host 127.0.0.1\nno_auth true\ntunnel_dns true\nwatch_stdin true\nmax_conns 2000\n",
        )
        .unwrap();
        assert!(cfg.auth.no_auth);
        assert!(cfg.tunnel_dns);
        assert!(cfg.watch_stdin);
        assert_eq!(cfg.listen_host, Ipv4Addr::LOCALHOST);
        assert_eq!(cfg.max_conns, 2000);

        // Web UI still requires explicit user/pass even if no_auth is true.
        assert!(DaemonConfig::parse(
            "listen_host 127.0.0.1\nno_auth true\nweb_listen 127.0.0.1:18080\n"
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_no_auth_mode_accepts_http_and_socks5_without_credentials() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let mut st = SharedState::new(
            AuthPolicy {
                user: Vec::new(),
                pass: Vec::new(),
                allow_ips: vec![],
                no_auth: true,
            },
            32,
        );
        st.allow_private_destinations = true;
        let st = Arc::new(st);
        let st_clone = Arc::clone(&st);
        tokio::spawn(async move {
            while let Ok((s, peer)) = proxy.accept().await {
                tokio::spawn(handle_client(
                    s,
                    peer,
                    PortBackend::Kernel(Ipv4Addr::LOCALHOST),
                    Arc::clone(&st_clone),
                ));
            }
        });

        let mut c_http = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        c_http
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut r_http = [0u8; 128];
        let n_http = c_http.read(&mut r_http).await.unwrap();
        assert!(String::from_utf8_lossy(&r_http[..n_http]).starts_with("HTTP/1.1 200"));
        c_http.write_all(b"ok-noauth-http").await.unwrap();
        let n_echo = c_http.read(&mut r_http).await.unwrap();
        assert_eq!(&r_http[..n_echo], b"ok-noauth-http");

        let mut c_s5 = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        c_s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m5 = [0u8; 2];
        c_s5.read_exact(&mut m5).await.unwrap();
        assert_eq!(m5, [0x05, 0x00]);
        let pb = echo_port.to_be_bytes();
        c_s5.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pb[0], pb[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c_s5.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        c_s5.write_all(b"ok-noauth-s5").await.unwrap();
        let mut r5 = [0u8; 32];
        let n5 = c_s5.read(&mut r5).await.unwrap();
        assert_eq!(&r5[..n5], b"ok-noauth-s5");
    }

    #[test]
    fn test_dns_cache_stale_fallback() {
        let cache = DnsCache::new();
        let key = "wg:1.2.3.4:51820:muse.ai".to_string();
        let ip = Ipv4Addr::new(104, 18, 1, 2);
        cache.put(key.clone(), vec![ip]);
        assert_eq!(cache.get(&key), Some(vec![ip]));

        // Simulate fresh TTL expiry while remaining inside the stale fallback window.
        {
            let mut guard = cache.map.write().unwrap();
            let entry = guard.0.get_mut(&key).unwrap();
            entry.expires_at = Instant::now() - Duration::from_secs(1);
            entry.stale_until = Instant::now() + Duration::from_secs(60);
        }
        assert_eq!(cache.get(&key), None);
        assert_eq!(cache.get_stale(&key), Some(vec![ip]));

        // After stale_until also expires, get_stale returns None.
        {
            let mut guard = cache.map.write().unwrap();
            let entry = guard.0.get_mut(&key).unwrap();
            entry.stale_until = Instant::now() - Duration::from_secs(1);
        }
        assert_eq!(cache.get_stale(&key), None);
    }
}
