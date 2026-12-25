//! Userspace WireGuard (`boringtun`) + userspace TCP/IP (`smoltcp`) tunnel engine.
//!
//! Runs completely in-process with zero OS TUN adapters, zero root/Admin privileges,
//! and full isolation for hundreds of overlapping `10.2.0.2/32` WireGuard configs
//! across macOS, Windows, and Linux (including Docker, OpenVZ, and LXC).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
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
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, UdpSocket};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time;

use crate::config::{decode_base64, ParsedConf};

const TCP_RX_BUF: usize = 64 * 1024;
const TCP_TX_BUF: usize = 64 * 1024;
const MAX_WG_PACKET: usize = 2048;
const STREAM_CHAN_CAP: usize = 32;
const CONNECT_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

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
    Write {
        handle: SocketHandle,
        data: Vec<u8>,
    },
    Shutdown {
        handle: SocketHandle,
    },
    DropStream {
        handle: SocketHandle,
    },
}

struct ActiveTcpConn {
    connect_reply: Option<oneshot::Sender<io::Result<UserspaceStream>>>,
    to_client: Option<mpsc::Sender<Vec<u8>>>,
    pending_tx: VecDeque<u8>,
    client_shutdown: bool,
    peer_eof_sent: bool,
    created_at: StdInstant,
}

/// Async TCP stream running inside an isolated `smoltcp` + `boringtun` userspace tunnel.
pub struct UserspaceStream {
    handle: SocketHandle,
    cmd_tx: mpsc::UnboundedSender<StreamCommand>,
    from_tunnel: mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    write_closed: bool,
}

impl Drop for UserspaceStream {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(StreamCommand::DropStream {
            handle: self.handle,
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
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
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
        let n = buf.len().min(16 * 1024);
        // shortcut: unbounded cmd channel lacks write backpressure on huge uploads; upgrade to bounded channel with async poll waker if multi-GB uploads matter.
        self.cmd_tx
            .send(StreamCommand::Write {
                handle: self.handle,
                data: buf[..n].to_vec(),
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tunnel closed"))?;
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
    let udp = match UdpSocket::bind(bind_any).await {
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
    let mut conns: HashMap<SocketHandle, ActiveTcpConn> = HashMap::new();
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

        // 2. Service all active TCP sockets (handshake completion, RX -> client, pending TX -> smoltcp, cleanup)
        let mut to_remove: Vec<SocketHandle> = Vec::new();
        let mut needs_repoll = false;
        let mut backpressured = false;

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
                            cmd_tx: cmd_tx_self.clone(),
                            from_tunnel: rx,
                            read_buf: Vec::new(),
                            read_pos: 0,
                            eof: false,
                            write_closed: false,
                        };
                        if reply.send(Ok(stream)).is_err() {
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
                    sock.abort();
                    to_remove.push(handle);
                    continue;
                }
            }

            // Pump queued client writes into smoltcp TX ring
            if !conn.pending_tx.is_empty() && sock.can_send() {
                let (s1, _) = conn.pending_tx.as_slices();
                if !s1.is_empty() {
                    if let Ok(sent) = sock.send_slice(s1) {
                        if sent > 0 {
                            conn.pending_tx.drain(..sent);
                            needs_repoll = true;
                        }
                    }
                }
                if !conn.pending_tx.is_empty() && sock.can_send() {
                    let (s1, _) = conn.pending_tx.as_slices();
                    if !s1.is_empty() {
                        if let Ok(sent) = sock.send_slice(s1) {
                            if sent > 0 {
                                conn.pending_tx.drain(..sent);
                                needs_repoll = true;
                            }
                        }
                    }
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
            conns.remove(&h);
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
                    TunnResult::Err(_) => {}
                    _ => {}
                }
                update_stats_from_tunn(&tunn, &stats);
            }
            recv_res = udp.recv(&mut udp_rx_buf) => {
                if let Ok(mut n) = recv_res {
                    let src_ip = Some(peer_addr.ip());
                    for _ in 0..32 {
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
                for _ in 0..32 {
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
                                conns.insert(handle, ActiveTcpConn {
                                    connect_reply: Some(reply),
                                    to_client: None,
                                    pending_tx: VecDeque::new(),
                                    client_shutdown: false,
                                    peer_eof_sent: false,
                                    created_at: StdInstant::now(),
                                });
                            }
                        }
                        Some(StreamCommand::Write { handle, data }) => {
                            if let Some(conn) = conns.get_mut(&handle) {
                                conn.pending_tx.extend(data);
                            }
                        }
                        Some(StreamCommand::Shutdown { handle }) => {
                            if let Some(conn) = conns.get_mut(&handle) {
                                conn.client_shutdown = true;
                            }
                        }
                        Some(StreamCommand::DropStream { handle }) => {
                            if let Some(mut conn) = conns.remove(&handle) {
                                conn.to_client = None;
                                if sockets.iter().any(|(h, _)| h == handle) {
                                    let sock = sockets.get_mut::<tcp::Socket>(handle);
                                    sock.close();
                                }
                            }
                        }
                        None => return,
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
