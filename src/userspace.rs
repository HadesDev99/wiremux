//! Userspace WireGuard (`boringtun`) + userspace TCP/IP (`smoltcp`) tunnel engine.
//!
//! Runs completely in-process with zero OS TUN adapters, zero root/Admin privileges,
//! and full isolation for hundreds of overlapping `10.2.0.2/32` WireGuard configs
//! across macOS, Windows, and Linux (including Docker, OpenVZ, and LXC).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::socket::udp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, UdpSocket};
use tokio::sync::{mpsc, oneshot, AcquireError, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time;

use crate::config::{decode_base64, ParsedConf};

const TCP_RX_BUF: usize = 256 * 1024;
const TCP_TX_BUF: usize = 256 * 1024;
const MAX_WG_PACKET: usize = 2048;
const STREAM_CHAN_CAP: usize = 32;
const STREAM_TX_CHAN_CAP: usize = 32;
const CONNECT_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_WAIT_TIMEOUT: Duration = Duration::from_secs(8);
const DNS_RETRY_AFTER: Duration = Duration::from_millis(1200);
const DEFAULT_TUNNEL_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const FALLBACK_TUNNEL_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

#[derive(Default)]
pub struct TunnelStats {
    pub last_handshake_epoch: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
}

#[derive(Clone, Debug)]
pub struct TunnelStatsSnapshot {
    pub last_handshake_epoch: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl TunnelStats {
    pub fn snapshot(&self) -> TunnelStatsSnapshot {
        TunnelStatsSnapshot {
            last_handshake_epoch: self.last_handshake_epoch.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
        }
    }
}

struct VirtualDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VirtRxToken(Vec<u8>);

impl RxToken for VirtRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VirtTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = VirtRxToken;
    type TxToken<'a> = VirtTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VirtRxToken(pkt), VirtTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

enum StreamCommand {
    Connect {
        target: SocketAddrV4,
        reply: oneshot::Sender<io::Result<UserspaceStream>>,
    },
    ResolveDns {
        host: String,
        reply: oneshot::Sender<io::Result<Vec<Ipv4Addr>>>,
    },
    Write {
        handle: SocketHandle,
        conn_id: u64,
        data: Vec<u8>,
    },
    Shutdown {
        handle: SocketHandle,
        conn_id: u64,
    },
    DropStream {
        handle: SocketHandle,
        conn_id: u64,
    },
}

struct PendingDnsQuery {
    packet: Vec<u8>,
    reply: oneshot::Sender<io::Result<Vec<Ipv4Addr>>>,
    created_at: StdInstant,
    retried: bool,
}

struct ActiveTcpConn {
    conn_id: u64,
    connect_reply: Option<oneshot::Sender<io::Result<UserspaceStream>>>,
    to_client: Option<mpsc::Sender<Vec<u8>>>,
    tx_sem: Arc<Semaphore>,
    pending_tx: VecDeque<(Vec<u8>, usize)>,
    client_shutdown: bool,
    peer_eof_sent: bool,
    created_at: StdInstant,
}

type PermitFut = Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

/// Async TCP stream running inside an isolated `smoltcp` + `boringtun` userspace tunnel.
pub struct UserspaceStream {
    handle: SocketHandle,
    conn_id: u64,
    cmd_tx: mpsc::UnboundedSender<StreamCommand>,
    from_tunnel: mpsc::Receiver<Vec<u8>>,
    tx_sem: Arc<Semaphore>,
    tx_wait: Option<PermitFut>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    write_closed: bool,
}

impl Drop for UserspaceStream {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(StreamCommand::DropStream {
            handle: self.handle,
            conn_id: self.conn_id,
        });
    }
}

impl AsyncRead for UserspaceStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let avail = &self.read_buf[self.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match self.from_tunnel.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                if chunk.is_empty() {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for UserspaceStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "userspace stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Enforce bounded in-flight upload queue (32 x 16 KiB = 512 KiB) per TCP stream.
        if let Some(wait) = self.tx_wait.as_mut() {
            match wait.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    permit.forget();
                    self.tx_wait = None;
                }
                Poll::Ready(Err(_)) => {
                    self.tx_wait = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tunnel closed",
                    )));
                }
            }
        } else {
            let acquired = self.tx_sem.try_acquire().map(|p| p.forget());
            match acquired {
                Ok(()) => {}
                Err(tokio::sync::TryAcquireError::NoPermits) => {
                    let mut fut: PermitFut = Box::pin(Arc::clone(&self.tx_sem).acquire_owned());
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            self.tx_wait = Some(fut);
                            return Poll::Pending;
                        }
                        Poll::Ready(Ok(permit)) => permit.forget(),
                        Poll::Ready(Err(_)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "tunnel closed",
                            )));
                        }
                    }
                }
                Err(tokio::sync::TryAcquireError::Closed) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tunnel closed",
                    )));
                }
            }
        }
        let n = buf.len().min(16 * 1024);
        self.cmd_tx
            .send(StreamCommand::Write {
                handle: self.handle,
                conn_id: self.conn_id,
                data: buf[..n].to_vec(),
            })
            .map_err(|_| {
                self.tx_sem.add_permits(1);
                io::Error::new(io::ErrorKind::BrokenPipe, "tunnel closed")
            })?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.cmd_tx.send(StreamCommand::Shutdown {
                handle: self.handle,
                conn_id: self.conn_id,
            });
        }
        Poll::Ready(Ok(()))
    }
}

pub struct UserspaceTunnel {
    pub name: String,
    pub endpoint_str: String,
    cmd_tx: mpsc::UnboundedSender<StreamCommand>,
    stop: Arc<Notify>,
    stats: Arc<TunnelStats>,
}

impl UserspaceTunnel {
    pub fn spawn(conf: ParsedConf, tunnel_index: u32) -> Result<Arc<Self>, String> {
        let priv_vec = decode_base64(&conf.private_key)
            .ok_or_else(|| format!("Invalid PrivateKey in {}", conf.name))?;
        let pub_vec = decode_base64(&conf.public_key)
            .ok_or_else(|| format!("Invalid PublicKey in {}", conf.name))?;
        let priv_arr: [u8; 32] = priv_vec
            .try_into()
            .map_err(|_| format!("PrivateKey must be 32 bytes in {}", conf.name))?;
        let pub_arr: [u8; 32] = pub_vec
            .try_into()
            .map_err(|_| format!("PublicKey must be 32 bytes in {}", conf.name))?;
        let psk_arr: Option<[u8; 32]> = if conf.preshared_key.is_empty() {
            None
        } else {
            let v = decode_base64(&conf.preshared_key)
                .ok_or_else(|| format!("Invalid PresharedKey in {}", conf.name))?;
            Some(
                v.try_into()
                    .map_err(|_| format!("PresharedKey must be 32 bytes in {}", conf.name))?,
            )
        };

        let static_private = StaticSecret::from(priv_arr);
        let peer_public = PublicKey::from(pub_arr);
        let keepalive = if conf.keepalive > 0 {
            Some(conf.keepalive)
        } else {
            None
        };
        let tunn = Tunn::new(
            static_private,
            peer_public,
            psk_arr,
            keepalive,
            tunnel_index,
            None,
        );

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let stop = Arc::new(Notify::new());
        let stats = Arc::new(TunnelStats::default());

        let tunnel = Arc::new(Self {
            name: conf.name.clone(),
            endpoint_str: conf.endpoint.clone(),
            cmd_tx,
            stop: Arc::clone(&stop),
            stats: Arc::clone(&stats),
        });

        tokio::spawn(run_tunnel_actor(
            conf,
            tunn,
            cmd_rx,
            tunnel.cmd_tx.clone(),
            stop,
            stats,
        ));
        Ok(tunnel)
    }

    pub async fn connect(&self, target: SocketAddrV4) -> io::Result<UserspaceStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StreamCommand::Connect { target, reply: tx })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "userspace tunnel stopped"))?;
        time::timeout(CONNECT_WAIT_TIMEOUT, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "userspace connect timeout"))?
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionReset, "tunnel actor dropped"))?
    }

    pub async fn resolve_ipv4(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(StreamCommand::ResolveDns {
                host: host.to_string(),
                reply: tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "userspace tunnel stopped"))?;
        time::timeout(DNS_WAIT_TIMEOUT, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel DNS timeout"))?
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionReset, "tunnel actor dropped"))?
    }

    pub fn stats(&self) -> TunnelStatsSnapshot {
        self.stats.snapshot()
    }

    pub fn shutdown(&self) {
        self.stop.notify_one();
    }
}

impl Drop for UserspaceTunnel {
    fn drop(&mut self) {
        self.stop.notify_one();
    }
}

fn encode_dns_a_query(tx_id: u16, host: &str) -> io::Result<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS hostname",
        ));
    }
    let mut pkt = Vec::with_capacity(trimmed.len() + 18);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1 standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR=0
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DNS label",
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if offset >= pkt.len() || steps > 128 {
            return None;
        }
        let len = pkt[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        offset += 1 + (len as usize);
        steps += 1;
    }
}

fn decode_dns_a_response(expected_tx_id: u16, pkt: &[u8]) -> Option<Vec<Ipv4Addr>> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return None; // Not a response
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Some(Vec::new());
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        if off + 4 > pkt.len() {
            return None;
        }
        off += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off)?;
        if off + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        off += rdlen;
    }
    Some(ips)
}

fn smol_now(epoch: StdInstant) -> SmolInstant {
    SmolInstant::from_millis(epoch.elapsed().as_millis() as i64)
}

async fn resolve_endpoint(ep: &str) -> io::Result<SocketAddr> {
    if let Ok(sa) = ep.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let mut addrs = lookup_host(ep).await?;
    let mut fallback = None;
    for sa in &mut addrs {
        if sa.is_ipv4() {
            return Ok(sa);
        }
        if fallback.is_none() {
            fallback = Some(sa);
        }
    }
    fallback.ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "endpoint DNS empty"))
}

fn update_stats_from_tunn(tunn: &Tunn, stats: &TunnelStats) {
    let (hs_age, tx_b, rx_b, _, _) = tunn.stats();
    stats.tx_bytes.store(tx_b as u64, Ordering::Relaxed);
    stats.rx_bytes.store(rx_b as u64, Ordering::Relaxed);
    if let Some(age) = hs_age {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        stats
            .last_handshake_epoch
            .store(now_s.saturating_sub(age.as_secs()), Ordering::Relaxed);
    }
}

/// Target OS UDP socket buffer size (4 MiB). Best-effort so constrained kernels clamp silently,
/// while Windows (which defaults to ~64 KiB) avoids burst packet drops under multi-stream uploads.
const UDP_SOCK_BUF_BYTES: usize = 4 * 1024 * 1024;

fn bind_tuned_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(UDP_SOCK_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCK_BUF_BYTES);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

async fn run_tunnel_actor(
    conf: ParsedConf,
    mut tunn: Tunn,
    mut cmd_rx: mpsc::UnboundedReceiver<StreamCommand>,
    cmd_tx_self: mpsc::UnboundedSender<StreamCommand>,
    stop: Arc<Notify>,
    stats: Arc<TunnelStats>,
) {
    let peer_addr = match resolve_endpoint(&conf.endpoint).await {
        Ok(sa) => sa,
        Err(err) => {
            eprintln!(
                "wiremux userspace [{}]: failed resolving endpoint {}: {err}",
                conf.name, conf.endpoint
            );
            return;
        }
    };

    let bind_any: SocketAddr = if peer_addr.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let udp = match bind_tuned_udp(bind_any) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("wiremux userspace [{}]: UDP bind failed: {err}", conf.name);
            return;
        }
    };
    if let Err(err) = udp.connect(peer_addr).await {
        eprintln!(
            "wiremux userspace [{}]: UDP connect {peer_addr} failed: {err}",
            conf.name
        );
        return;
    }

    let epoch = StdInstant::now();
    let mut device = VirtualDevice::new(conf.mtu as usize);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5eed_cafe);
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(epoch));
    iface.update_ip_addrs(|addrs| {
        let [a, b, c, d] = conf.wg_ipv4.octets();
        let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), 32));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(Vec::new());
    let dns_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 16 * 1024]);
    let dns_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0u8; 16 * 1024]);
    let mut dns_sock = udp::Socket::new(dns_rx, dns_tx);
    let _ = dns_sock.bind(53000u16);
    let dns_handle = sockets.add(dns_sock);
    let dns_server = conf.dns_ipv4.unwrap_or(DEFAULT_TUNNEL_DNS);
    let [da, db, dc, dd] = dns_server.octets();
    let dns_endpoint = IpEndpoint::new(IpAddress::v4(da, db, dc, dd), 53);
    let mut pending_dns: HashMap<u16, PendingDnsQuery> = HashMap::new();
    let mut next_dns_id: u16 = 0x1337;
    let mut dns_buf = [0u8; 2048];

    let mut conns: HashMap<SocketHandle, ActiveTcpConn> = HashMap::new();
    let mut next_conn_id: u64 = 1;
    let mut next_ephem_port: u16 = 49152;
    let mut udp_rx_buf = [0u8; MAX_WG_PACKET];
    let mut wg_scratch = [0u8; MAX_WG_PACKET];

    // Initiate proactive handshake if persistent keepalive is enabled
    if conf.keepalive > 0 {
        if let TunnResult::WriteToNetwork(pkt) =
            tunn.format_handshake_initiation(&mut wg_scratch, false)
        {
            let _ = udp.send(pkt).await;
        }
    }

    let mut wg_tick = time::interval(Duration::from_millis(250));
    wg_tick.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

    loop {
        // 1. Pump smoltcp state machine and flush any outgoing IPv4 packets through boringtun
        let now = smol_now(epoch);
        let _ = iface.poll(now, &mut device, &mut sockets);
        while let Some(ip_pkt) = device.tx_queue.pop_front() {
            if let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&ip_pkt, &mut wg_scratch) {
                let _ = udp.send(enc).await;
            }
        }

        // 2. Service in-tunnel UDP DNS replies, retries, and timeouts
        let mut needs_repoll = false;
        let mut backpressured = false;
        {
            let ds = sockets.get_mut::<udp::Socket>(dns_handle);
            while ds.can_recv() {
                match ds.recv_slice(&mut dns_buf) {
                    Ok((len, _meta)) if len >= 12 => {
                        let tx_id = u16::from_be_bytes([dns_buf[0], dns_buf[1]]);
                        if let Some(ips) = decode_dns_a_response(tx_id, &dns_buf[..len]) {
                            if let Some(pending) = pending_dns.remove(&tx_id) {
                                let res = if ips.is_empty() {
                                    Err(io::Error::new(
                                        io::ErrorKind::AddrNotAvailable,
                                        "tunnel DNS returned no A records",
                                    ))
                                } else {
                                    Ok(ips)
                                };
                                let _ = pending.reply.send(res);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            let mut expired_dns: Vec<u16> = Vec::new();
            let [fa, fb, fc, fd] = FALLBACK_TUNNEL_DNS.octets();
            let fallback_dns_ep = IpEndpoint::new(IpAddress::v4(fa, fb, fc, fd), 53);
            for (&tx_id, pending) in pending_dns.iter_mut() {
                let elapsed = pending.created_at.elapsed();
                if elapsed >= DNS_WAIT_TIMEOUT {
                    expired_dns.push(tx_id);
                } else if !pending.retried && elapsed >= DNS_RETRY_AFTER && ds.can_send() {
                    let retry_ep = if dns_server == DEFAULT_TUNNEL_DNS {
                        fallback_dns_ep
                    } else {
                        dns_endpoint
                    };
                    if ds.send_slice(&pending.packet, retry_ep).is_ok() {
                        pending.retried = true;
                        needs_repoll = true;
                    }
                }
            }
            for tx_id in expired_dns {
                if let Some(pending) = pending_dns.remove(&tx_id) {
                    let _ = pending.reply.send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tunnel DNS timeout",
                    )));
                }
            }
        }

        // 3. Service all active TCP sockets (handshake completion, RX -> client, pending TX -> smoltcp, cleanup)
        let mut to_remove: Vec<SocketHandle> = Vec::new();

        for (&handle, conn) in conns.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            // Check pending connect completion
            if conn.connect_reply.is_some() {
                if sock.state() == TcpState::Established {
                    if let Some(reply) = conn.connect_reply.take() {
                        let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
                        conn.to_client = Some(tx);
                        let stream = UserspaceStream {
                            handle,
                            conn_id: conn.conn_id,
                            cmd_tx: cmd_tx_self.clone(),
                            from_tunnel: rx,
                            tx_sem: Arc::clone(&conn.tx_sem),
                            tx_wait: None,
                            read_buf: Vec::new(),
                            read_pos: 0,
                            eof: false,
                            write_closed: false,
                        };
                        if reply.send(Ok(stream)).is_err() {
                            conn.tx_sem.close();
                            sock.abort();
                            to_remove.push(handle);
                            continue;
                        }
                    }
                } else if sock.state() == TcpState::Closed
                    || conn.created_at.elapsed() >= CONNECT_WAIT_TIMEOUT
                {
                    if let Some(reply) = conn.connect_reply.take() {
                        let _ = reply.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "remote peer refused or timed out",
                        )));
                    }
                    conn.tx_sem.close();
                    sock.abort();
                    to_remove.push(handle);
                    continue;
                }
            }

            // Pump queued client writes into smoltcp TX ring and release backpressure permits per drained chunk
            while sock.can_send() {
                let Some((chunk, off)) = conn.pending_tx.front_mut() else {
                    break;
                };
                match sock.send_slice(&chunk[*off..]) {
                    Ok(0) => break,
                    Ok(sent) => {
                        *off += sent;
                        needs_repoll = true;
                        if *off >= chunk.len() {
                            conn.pending_tx.pop_front();
                            conn.tx_sem.add_permits(1);
                        }
                    }
                    Err(_) => break,
                }
            }

            if conn.client_shutdown && conn.pending_tx.is_empty() && sock.is_open() {
                sock.close();
                needs_repoll = true;
            }

            // Drain smoltcp RX ring to client channel (backpressure-aware via try_reserve)
            if let Some(tx) = &conn.to_client {
                while sock.can_recv() {
                    let Ok(permit) = tx.try_reserve() else {
                        backpressured = true;
                        break;
                    };
                    let mut tmp = vec![0u8; 16 * 1024];
                    match sock.recv_slice(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            tmp.truncate(n);
                            permit.send(tmp);
                            needs_repoll = true;
                        }
                        Err(_) => break,
                    }
                }
                if !sock.may_recv() && !sock.can_recv() && !conn.peer_eof_sent {
                    match tx.try_send(Vec::new()) {
                        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                            conn.peer_eof_sent = true;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            backpressured = true;
                        }
                    }
                }
            }

            if !sock.is_active() && conn.connect_reply.is_none() {
                to_remove.push(handle);
            }
        }

        for h in to_remove {
            if let Some(conn) = conns.remove(&h) {
                conn.tx_sem.close();
            }
            sockets.remove(h);
        }

        if needs_repoll {
            let now2 = smol_now(epoch);
            let _ = iface.poll(now2, &mut device, &mut sockets);
            while let Some(ip_pkt) = device.tx_queue.pop_front() {
                if let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&ip_pkt, &mut wg_scratch)
                {
                    let _ = udp.send(enc).await;
                }
            }
        }

        let mut poll_wait = iface
            .poll_delay(smol_now(epoch), &sockets)
            .map(|d| Duration::from_millis(d.total_millis().max(1)))
            .unwrap_or_else(|| Duration::from_millis(100));
        if backpressured {
            poll_wait = poll_wait.min(Duration::from_millis(5));
        }

        tokio::select! {
            _ = stop.notified() => break,
            _ = time::sleep(poll_wait) => {}
            _ = wg_tick.tick() => {
                match tunn.update_timers(&mut wg_scratch) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let _ = udp.send(pkt).await;
                    }
                    TunnResult::Err(_) if conf.keepalive > 0 => {
                        if let TunnResult::WriteToNetwork(pkt) =
                            tunn.format_handshake_initiation(&mut wg_scratch, true)
                        {
                            let _ = udp.send(pkt).await;
                        }
                    }
                    _ => {}
                }
                update_stats_from_tunn(&tunn, &stats);
            }
            recv_res = udp.recv(&mut udp_rx_buf) => {
                if let Ok(mut n) = recv_res {
                    let src_ip = Some(peer_addr.ip());
                    for batch_idx in 0..32 {
                        let mut res = tunn.decapsulate(src_ip, &udp_rx_buf[..n], &mut wg_scratch);
                        loop {
                            match res {
                                TunnResult::WriteToNetwork(pkt) => {
                                    let _ = udp.send(pkt).await;
                                    // Drain queued packets after handshake completion
                                    res = tunn.decapsulate(None, &[], &mut wg_scratch);
                                }
                                TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                    device.rx_queue.push_back(ip_pkt.to_vec());
                                    break;
                                }
                                TunnResult::WriteToTunnelV6(_, _) | TunnResult::Done | TunnResult::Err(_) => {
                                    break;
                                }
                            }
                        }
                        if batch_idx + 1 == 32 {
                            break;
                        }
                        match udp.try_recv(&mut udp_rx_buf) {
                            Ok(next_n) => n = next_n,
                            Err(_) => break,
                        }
                    }
                    update_stats_from_tunn(&tunn, &stats);
                }
            }
            cmd = cmd_rx.recv() => {
                let mut cur_cmd = cmd;
                for batch_idx in 0..32 {
                    match cur_cmd {
                        Some(StreamCommand::Connect { target, reply }) => {
                            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]);
                            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]);
                            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                            sock.set_nagle_enabled(false);
                            sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                            let mut local_port = next_ephem_port;
                            for _ in 0..1024 {
                                let in_use = sockets.iter().any(|(_, s)| {
                                    matches!(s, smoltcp::socket::Socket::Tcp(ts) if ts.local_endpoint().map(|e| e.port) == Some(local_port))
                                });
                                if !in_use {
                                    break;
                                }
                                local_port = if local_port == 65535 { 49152 } else { local_port + 1 };
                            }
                            next_ephem_port = if local_port == 65535 { 49152 } else { local_port + 1 };
                            let [a, b, c, d] = target.ip().octets();
                            let remote = (IpAddress::v4(a, b, c, d), target.port());
                            if let Err(err) = sock.connect(iface.context(), remote, local_port) {
                                let _ = reply.send(Err(io::Error::other(format!("smoltcp connect: {err:?}"))));
                            } else {
                                let handle = sockets.add(sock);
                                let conn_id = next_conn_id;
                                next_conn_id = next_conn_id.wrapping_add(1).max(1);
                                conns.insert(handle, ActiveTcpConn {
                                    conn_id,
                                    connect_reply: Some(reply),
                                    to_client: None,
                                    tx_sem: Arc::new(Semaphore::new(STREAM_TX_CHAN_CAP)),
                                    pending_tx: VecDeque::new(),
                                    client_shutdown: false,
                                    peer_eof_sent: false,
                                    created_at: StdInstant::now(),
                                });
                            }
                        }
                        Some(StreamCommand::ResolveDns { host, reply }) => {
                            let mut tx_id = next_dns_id;
                            for _ in 0..64 {
                                tx_id = tx_id.wrapping_add(1).max(1);
                                if !pending_dns.contains_key(&tx_id) {
                                    break;
                                }
                            }
                            next_dns_id = tx_id;
                            match encode_dns_a_query(tx_id, &host) {
                                Ok(packet) => {
                                    let ds = sockets.get_mut::<udp::Socket>(dns_handle);
                                    if ds.send_slice(&packet, dns_endpoint).is_ok() {
                                        pending_dns.insert(
                                            tx_id,
                                            PendingDnsQuery {
                                                packet,
                                                reply,
                                                created_at: StdInstant::now(),
                                                retried: false,
                                            },
                                        );
                                    } else {
                                        let _ = reply.send(Err(io::Error::other(
                                            "tunnel DNS socket queue full",
                                        )));
                                    }
                                }
                                Err(err) => {
                                    let _ = reply.send(Err(err));
                                }
                            }
                        }
                        Some(StreamCommand::Write { handle, conn_id, data }) => {
                            if let Some(conn) = conns.get_mut(&handle) {
                                if conn.conn_id == conn_id {
                                    conn.pending_tx.push_back((data, 0));
                                }
                            }
                        }
                        Some(StreamCommand::Shutdown { handle, conn_id }) => {
                            if let Some(conn) = conns.get_mut(&handle) {
                                if conn.conn_id == conn_id {
                                    conn.client_shutdown = true;
                                }
                            }
                        }
                        Some(StreamCommand::DropStream { handle, conn_id }) => {
                            // Guard against SocketHandle ABA reuse and keep conn tracked until smoltcp finishes closing so SocketSet never leaks.
                            if let Some(conn) = conns.get_mut(&handle) {
                                if conn.conn_id == conn_id {
                                    conn.to_client = None;
                                    conn.tx_sem.close();
                                    conn.pending_tx.clear();
                                    conn.client_shutdown = true;
                                    let sock = sockets.get_mut::<tcp::Socket>(handle);
                                    if sock.can_recv() {
                                        sock.abort();
                                    } else if sock.is_open() {
                                        sock.close();
                                    }
                                }
                            }
                        }
                        None => return,
                    }
                    if batch_idx + 1 == 32 {
                        break;
                    }
                    match cmd_rx.try_recv() {
                        Ok(next_c) => cur_cmd = Some(next_c),
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn dns_encode_and_decode_a_records_with_cname_and_compression() {
        let q = encode_dns_a_query(0x4242, "muse.ai").unwrap();
        assert_eq!(&q[0..2], &[0x42, 0x42]);
        assert!(q.ends_with(&[0x00, 0x00, 0x01, 0x00, 0x01]));

        // Build response with 1 question (muse.ai), 1 CNAME answer, and 2 A answers using pointers.
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x4242u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&3u16.to_be_bytes()); // ANCOUNT=3
        resp.extend_from_slice(&[0, 0, 0, 0]);
        // Question at offset 12: muse.ai
        resp.extend_from_slice(&[4, b'm', b'u', b's', b'e', 2, b'a', b'i', 0]);
        resp.extend_from_slice(&[0, 1, 0, 1]);
        // Answer 1: pointer to offset 12, CNAME (type 5) -> edge.muse.ai
        resp.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 7]);
        resp.extend_from_slice(&[4, b'e', b'd', b'g', b'e', 0xC0, 12]);
        // Answer 2: pointer, A (type 1) -> 104.18.1.2
        resp.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 18, 1, 2]);
        // Answer 3: pointer, A (type 1) -> 104.18.1.3
        resp.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 18, 1, 3]);

        let ips = decode_dns_a_response(0x4242, &resp).unwrap();
        assert_eq!(
            ips,
            vec![Ipv4Addr::new(104, 18, 1, 2), Ipv4Addr::new(104, 18, 1, 3)]
        );
        assert!(decode_dns_a_response(0x9999, &resp).is_none());
    }

    #[tokio::test]
    async fn userspace_stream_tx_backpressure_blocks_and_wakes() {
        let mut sockets = SocketSet::new(Vec::new());
        let sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64]),
            tcp::SocketBuffer::new(vec![0u8; 64]),
        );
        let handle = sockets.add(sock);
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (_rx_tx, from_tunnel) = mpsc::channel(4);
        let tx_sem = Arc::new(Semaphore::new(2));
        let mut stream = UserspaceStream {
            handle,
            conn_id: 1,
            cmd_tx,
            from_tunnel,
            tx_sem: Arc::clone(&tx_sem),
            tx_wait: None,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
            write_closed: false,
        };

        // First 2 writes consume both permits immediately.
        assert_eq!(stream.write(b"aaa").await.unwrap(), 3);
        assert_eq!(stream.write(b"bbb").await.unwrap(), 3);
        assert_eq!(tx_sem.available_permits(), 0);

        // Third write blocks until actor releases 1 permit.
        let sem_rel = Arc::clone(&tx_sem);
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            sem_rel.add_permits(1);
        });
        assert_eq!(stream.write(b"ccc").await.unwrap(), 3);
        releaser.await.unwrap();

        // Drain emitted commands and confirm 3 writes arrived.
        let mut writes = 0usize;
        while let Ok(cmd) = cmd_rx.try_recv() {
            if matches!(cmd, StreamCommand::Write { .. }) {
                writes += 1;
            }
        }
        assert_eq!(writes, 3);
    }

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_upload_integrity_over_loopback_wireguard() {
        use tokio::io::AsyncReadExt;

        let cli_secret = StaticSecret::from([0x11u8; 32]);
        let cli_pub = PublicKey::from(&cli_secret);
        let srv_secret = StaticSecret::from([0x22u8; 32]);
        let srv_pub = PublicKey::from(&srv_secret);

        let srv_udp = bind_tuned_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let srv_stop = Arc::new(Notify::new());
        let srv_stop_c = Arc::clone(&srv_stop);

        let peer_task = tokio::spawn(async move {
            let mut tunn = Tunn::new(srv_secret, cli_pub, None, None, 2, None);
            let epoch = StdInstant::now();
            let mut dev = VirtualDevice::new(1380);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0x1234_5678;
            let mut iface = Interface::new(icfg, &mut dev, smol_now(epoch));
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(10, 99, 0, 1), 24));
            });
            let mut sockets = SocketSet::new(Vec::new());
            let mut handles = Vec::new();
            for _ in 0..10 {
                let mut s = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 128 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 128 * 1024]),
                );
                s.listen(9000).unwrap();
                handles.push(sockets.add(s));
            }
            let mut client_udp: Option<SocketAddr> = None;
            let mut rx_buf = [0u8; MAX_WG_PACKET];
            let mut scratch = [0u8; MAX_WG_PACKET];
            let mut echo_buf = vec![0u8; 32 * 1024];

            loop {
                let _ = iface.poll(smol_now(epoch), &mut dev, &mut sockets);
                for &h in &handles {
                    let s = sockets.get_mut::<tcp::Socket>(h);
                    let free = s.send_capacity().saturating_sub(s.send_queue());
                    if s.can_recv() && free > 0 {
                        let cap = free.min(echo_buf.len());
                        if let Ok(n) = s.recv_slice(&mut echo_buf[..cap]) {
                            if n > 0 {
                                let written = s.send_slice(&echo_buf[..n]).unwrap_or(0);
                                assert_eq!(written, n);
                            }
                        }
                    } else if !s.may_recv() && !s.can_recv() && s.state() == TcpState::CloseWait {
                        s.close();
                    }
                }
                let _ = iface.poll(smol_now(epoch), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    if let Some(dst) = client_udp {
                        if let TunnResult::WriteToNetwork(enc) =
                            tunn.encapsulate(&pkt, &mut scratch)
                        {
                            let _ = srv_udp.send_to(enc, dst).await;
                        }
                    }
                }
                tokio::select! {
                    _ = srv_stop_c.notified() => break,
                    _ = time::sleep(Duration::from_millis(2)) => {}
                    r = srv_udp.recv_from(&mut rx_buf) => {
                        if let Ok((mut n, mut src)) = r {
                            for batch_idx in 0..64 {
                                client_udp = Some(src);
                                let mut res = tunn.decapsulate(Some(src.ip()), &rx_buf[..n], &mut scratch);
                                loop {
                                    match res {
                                        TunnResult::WriteToNetwork(pkt) => {
                                            let _ = srv_udp.send_to(pkt, src).await;
                                            res = tunn.decapsulate(None, &[], &mut scratch);
                                        }
                                        TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                            dev.rx_queue.push_back(ip_pkt.to_vec());
                                            break;
                                        }
                                        _ => break,
                                    }
                                }
                                if batch_idx + 1 == 64 {
                                    break;
                                }
                                match srv_udp.try_recv_from(&mut rx_buf) {
                                    Ok(next) => {
                                        n = next.0;
                                        src = next.1;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
            }
        });

        let conf = ParsedConf {
            name: "loopback-test".to_string(),
            fingerprint: "0123456789abcdef".to_string(),
            private_key: b64_encode(cli_secret.as_bytes()),
            public_key: b64_encode(srv_pub.as_bytes()),
            preshared_key: String::new(),
            endpoint: srv_addr.to_string(),
            wg_ipv4: Ipv4Addr::new(10, 99, 0, 2),
            dns_ipv4: Some(Ipv4Addr::new(10, 99, 0, 1)),
            mtu: 1380,
            keepalive: 25,
        };
        let tunnel = UserspaceTunnel::spawn(conf, 1).unwrap();
        time::sleep(Duration::from_millis(120)).await;

        let target = SocketAddrV4::new(Ipv4Addr::new(10, 99, 0, 1), 9000);
        let n_streams = 6usize;
        let payload_len = 512 * 1024usize;
        let mut join_set = Vec::new();
        for sid in 0..n_streams {
            let tun = Arc::clone(&tunnel);
            join_set.push(tokio::spawn(async move {
                let stream = tun
                    .connect(target)
                    .await
                    .map_err(|e| format!("stream {sid} connect: {e}"))?;
                let (mut rd, mut wr) = tokio::io::split(stream);
                let expected: Vec<u8> = (0..payload_len)
                    .map(|i| (((sid * 37) + i) % 251) as u8)
                    .collect();
                let to_send = expected.clone();
                let writer = tokio::spawn(async move {
                    wr.write_all(&to_send).await?;
                    wr.shutdown().await?;
                    Ok::<(), io::Error>(())
                });
                let mut got = Vec::with_capacity(payload_len);
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = time::timeout(Duration::from_secs(12), rd.read(&mut buf))
                        .await
                        .map_err(|_| {
                            format!(
                                "stream {sid} read timeout at {}/{payload_len} bytes",
                                got.len()
                            )
                        })?
                        .map_err(|e| format!("stream {sid} read err: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                writer
                    .await
                    .unwrap()
                    .map_err(|e| format!("stream {sid} write err: {e}"))?;
                if got.len() != expected.len() {
                    return Err(format!(
                        "stream {sid} length mismatch: got {} expected {}",
                        got.len(),
                        expected.len()
                    ));
                }
                if let Some(pos) = got.iter().zip(expected.iter()).position(|(a, b)| a != b) {
                    return Err(format!(
                        "stream {sid} byte mismatch at {pos}: got {} expected {}",
                        got[pos], expected[pos]
                    ));
                }
                Ok::<(), String>(())
            }));
        }

        let mut failures = Vec::new();
        for h in join_set {
            if let Err(msg) = h.await.unwrap() {
                failures.push(msg);
            }
        }
        tunnel.shutdown();
        srv_stop.notify_one();
        let _ = peer_task.await;
        assert!(
            failures.is_empty(),
            "Concurrent upload integrity failed: {failures:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rapid_connect_drop_churn_never_hits_handle_aba() {
        use tokio::io::AsyncReadExt;

        let cli_secret = StaticSecret::from([0x33u8; 32]);
        let cli_pub = PublicKey::from(&cli_secret);
        let srv_secret = StaticSecret::from([0x44u8; 32]);
        let srv_pub = PublicKey::from(&srv_secret);

        let srv_udp = bind_tuned_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let srv_stop = Arc::new(Notify::new());
        let srv_stop_c = Arc::clone(&srv_stop);

        let peer_task = tokio::spawn(async move {
            let mut tunn = Tunn::new(srv_secret, cli_pub, None, None, 3, None);
            let epoch = StdInstant::now();
            let mut dev = VirtualDevice::new(1380);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0xabcd_ef01;
            let mut iface = Interface::new(icfg, &mut dev, smol_now(epoch));
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(10, 99, 1, 1), 24));
            });
            let mut sockets = SocketSet::new(Vec::new());
            let mut handles = Vec::new();
            for _ in 0..72 {
                let mut s = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; 4 * 1024]),
                    tcp::SocketBuffer::new(vec![0u8; 4 * 1024]),
                );
                s.listen(9001).unwrap();
                handles.push(sockets.add(s));
            }
            let mut client_udp: Option<SocketAddr> = None;
            let mut rx_buf = [0u8; MAX_WG_PACKET];
            let mut scratch = [0u8; MAX_WG_PACKET];
            let mut tmp = [0u8; 1024];

            loop {
                let _ = iface.poll(smol_now(epoch), &mut dev, &mut sockets);
                for &h in &handles {
                    let s = sockets.get_mut::<tcp::Socket>(h);
                    if s.can_recv() && s.can_send() {
                        if let Ok(n) = s.recv_slice(&mut tmp) {
                            if n > 0 {
                                let _ = s.send_slice(&tmp[..n]);
                                s.close();
                            }
                        }
                    } else if s.state() == TcpState::Closed {
                        let _ = s.listen(9001);
                    }
                }
                let _ = iface.poll(smol_now(epoch), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    if let Some(dst) = client_udp {
                        if let TunnResult::WriteToNetwork(enc) =
                            tunn.encapsulate(&pkt, &mut scratch)
                        {
                            let _ = srv_udp.send_to(enc, dst).await;
                        }
                    }
                }
                tokio::select! {
                    _ = srv_stop_c.notified() => break,
                    _ = time::sleep(Duration::from_millis(2)) => {}
                    r = srv_udp.recv_from(&mut rx_buf) => {
                        if let Ok((mut n, mut src)) = r {
                            for batch_idx in 0..64 {
                                client_udp = Some(src);
                                let mut res = tunn.decapsulate(Some(src.ip()), &rx_buf[..n], &mut scratch);
                                loop {
                                    match res {
                                        TunnResult::WriteToNetwork(pkt) => {
                                            let _ = srv_udp.send_to(pkt, src).await;
                                            res = tunn.decapsulate(None, &[], &mut scratch);
                                        }
                                        TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                            dev.rx_queue.push_back(ip_pkt.to_vec());
                                            break;
                                        }
                                        _ => break,
                                    }
                                }
                                if batch_idx + 1 == 64 {
                                    break;
                                }
                                match srv_udp.try_recv_from(&mut rx_buf) {
                                    Ok(next) => {
                                        n = next.0;
                                        src = next.1;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
            }
        });

        let conf = ParsedConf {
            name: "churn-test".to_string(),
            fingerprint: "fedcba9876543210".to_string(),
            private_key: b64_encode(cli_secret.as_bytes()),
            public_key: b64_encode(srv_pub.as_bytes()),
            preshared_key: String::new(),
            endpoint: srv_addr.to_string(),
            wg_ipv4: Ipv4Addr::new(10, 99, 1, 2),
            dns_ipv4: Some(Ipv4Addr::new(10, 99, 1, 1)),
            mtu: 1380,
            keepalive: 25,
        };
        let tunnel = UserspaceTunnel::spawn(conf, 2).unwrap();
        time::sleep(Duration::from_millis(120)).await;

        let target = SocketAddrV4::new(Ipv4Addr::new(10, 99, 1, 1), 9001);
        let mut tasks = Vec::new();
        for w in 0..8usize {
            let tun = Arc::clone(&tunnel);
            tasks.push(tokio::spawn(async move {
                for i in 0..8usize {
                    let mut stream = tun
                        .connect(target)
                        .await
                        .map_err(|e| format!("worker {w} iter {i} connect failed: {e}"))?;
                    let msg = format!("ping-{w}-{i}");
                    stream
                        .write_all(msg.as_bytes())
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut got = Vec::new();
                    let mut buf = [0u8; 64];
                    loop {
                        let n = time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                            .await
                            .map_err(|_| format!("worker {w} iter {i} read timeout"))?
                            .map_err(|e| e.to_string())?;
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                    }
                    if got != msg.as_bytes() {
                        return Err(format!("worker {w} iter {i} mismatch: got {got:?}"));
                    }
                    drop(stream);
                }
                Ok::<(), String>(())
            }));
        }

        let mut errs = Vec::new();
        for t in tasks {
            if let Err(e) = t.await.unwrap() {
                errs.push(e);
            }
        }
        tunnel.shutdown();
        srv_stop.notify_one();
        let _ = peer_task.await;
        assert!(errs.is_empty(), "Churn test failed: {errs:?}");
    }
}
