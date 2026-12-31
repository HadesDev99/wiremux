//! Pure-logic configuration parser, SHA-256 fingerprinting, sticky slot allocator,
//! incremental kernel diff planner, wiremuxd config renderer, and grouped SNAT builder.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_STATE_DIR: &str = "/etc/wiremux";
pub const IFACE_PREFIX: &str = "wmux";
pub const BASE_PORT: u16 = 10000;
pub const BASE_TABLE: u32 = 20000;
pub const MAX_SLOTS: usize = 1000;
pub const BYPASS_RULE_PREF: u32 = BASE_TABLE - 1;
pub const BIND_SUBNET: &str = "100.96.0.0/22";
pub const TARGET_CONNTRACK_MAX: u64 = 131072;
pub const SNAT_CHAIN: &str = "WIREMUX_SNAT";
pub const MSS_CHAIN: &str = "WIREMUX_TCPMSS";
pub const SERVICE_PROXY: &str = "wiremuxd.service";
pub const SERVICE_TUNNELS: &str = "wiremux.service";
pub const BIN_PATH: &str = "/usr/local/bin/wiremux";
pub const PROXY_USER: &str = "wiremux";
pub const UFW_COMMENT: &str = "wiremux";

#[derive(Clone, Debug)]
pub struct ParsedConf {
    pub name: String,
    pub fingerprint: String,
    pub private_key: String,
    pub public_key: String,
    pub preshared_key: String,
    pub endpoint: String,
    pub wg_ipv4: Ipv4Addr,
    pub dns_ipv4: Option<Ipv4Addr>,
    pub mtu: u16,
    pub keepalive: u16,
}

#[derive(Clone, Debug)]
pub struct AllocatedTunnel {
    pub conf: ParsedConf,
    pub slot: usize,
    pub iface: String,
    pub bind_ip: Ipv4Addr,
    pub table_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelSig {
    pub slot: usize,
    pub iface: String,
    pub bind_ip: String,
    pub table_id: u32,
    pub fingerprint: String,
    pub public_key: String,
    pub psk_hash: String,
    pub endpoint: String,
    pub wg_ipv4: String,
    pub mtu: u16,
    pub keepalive: u16,
}

#[derive(Debug)]
pub struct TunnelDiff {
    pub to_remove: Vec<String>,
    pub to_add: Vec<AllocatedTunnel>,
    pub to_update: Vec<AllocatedTunnel>,
    pub unchanged: Vec<AllocatedTunnel>,
}

/// FIPS 180-4 SHA-256 (zero external dependency).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(add);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex_prefix(data: &[u8], hex_chars: usize) -> String {
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(hex_chars);
    for b in digest {
        if s.len() >= hex_chars {
            break;
        }
        s.push_str(&format!("{b:02x}"));
    }
    s.truncate(hex_chars);
    s
}

/// Strict RFC 4648 Base64 decoder (zero external dependency).
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.trim().as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &c) in chunk.iter().enumerate() {
            vals[i] = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' if i >= 2 => {
                    pad += 1;
                    0
                }
                _ => return None,
            };
        }
        if pad == 1 && chunk[3] != b'=' {
            return None;
        }
        if pad == 2 && (chunk[2] != b'=' || chunk[3] != b'=') {
            return None;
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad == 0 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

/// RFC 4648 Base64 encoder (zero external dependency).
pub fn encode_base64(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn validate_wg_key(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    let val = raw.trim();
    if val.is_empty() {
        return Err(format!("Missing {field}"));
    }
    if val.contains('*') {
        let preview: String = val.chars().take(8).collect();
        return Err(format!(
            "{field} is masked ({preview}...), use original key"
        ));
    }
    let decoded = decode_base64(val).ok_or_else(|| format!("{field} is not valid Base64"))?;
    if decoded.len() != 32 {
        return Err(format!("{field} must decode to 32 bytes"));
    }
    Ok(decoded)
}

fn is_safe_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_endpoint(raw: &str) -> Result<String, String> {
    let ep = raw.trim();
    if ep.is_empty() || !ep.contains(':') {
        return Err(format!("Invalid Peer Endpoint: {ep:?}"));
    }
    let (host, port_s, is_v6) = if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("Invalid IPv6 Peer Endpoint: {ep:?}"))?;
        h.parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 host in Endpoint: {h:?}"))?;
        (h, p, true)
    } else {
        let (h, p) = ep
            .rsplit_once(':')
            .ok_or_else(|| format!("Invalid Peer Endpoint: {ep:?}"))?;
        if h.parse::<IpAddr>().is_err() && !is_safe_hostname(h) {
            return Err(format!("Invalid hostname in Endpoint: {h:?}"));
        }
        (h, p, false)
    };
    let port: u16 = port_s
        .parse()
        .map_err(|_| format!("Invalid port in Endpoint: {ep:?}"))?;
    if port == 0 {
        return Err("Endpoint port cannot be 0".to_string());
    }
    Ok(if is_v6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '#' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches('_').chars().take(40).collect()
}

fn looks_like_node_comment(c: &str) -> bool {
    let b = c.as_bytes();
    b.len() >= 4
        && b[0].is_ascii_uppercase()
        && b[1].is_ascii_uppercase()
        && b[2] == b'-'
        && b[3].is_ascii_alphanumeric()
}

pub fn parse_wg_conf(raw_text: &str, fallback_name: &str) -> Result<ParsedConf, String> {
    if raw_text.trim().is_empty() {
        return Err("Empty WireGuard config".to_string());
    }
    let mut section = String::new();
    let mut iface: HashMap<String, String> = HashMap::new();
    let mut peer: HashMap<String, String> = HashMap::new();
    let mut comments: Vec<String> = Vec::new();

    for raw_line in raw_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') {
            let c = line.trim_start_matches(['#', ';', ' ']).trim();
            if !c.is_empty() && !c.contains('=') {
                comments.push(c.to_string());
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let vv = v.split(" #").next().unwrap_or("").trim().to_string();
        if section == "interface" {
            iface.insert(kl, vv);
        } else if section == "peer" {
            peer.insert(kl, vv);
        }
    }

    if iface.is_empty() || peer.is_empty() {
        return Err("Config must contain [Interface] and [Peer] sections".to_string());
    }

    let priv_raw = iface.get("privatekey").map(|s| s.trim()).unwrap_or("");
    let pub_raw = peer.get("publickey").map(|s| s.trim()).unwrap_or("");
    let psk_raw = peer.get("presharedkey").map(|s| s.trim()).unwrap_or("");

    let priv_bytes = validate_wg_key(priv_raw, "PrivateKey")?;
    let pub_bytes = validate_wg_key(pub_raw, "PublicKey")?;
    if !psk_raw.is_empty() {
        validate_wg_key(psk_raw, "PresharedKey")?;
    }

    let endpoint = validate_endpoint(peer.get("endpoint").map(|s| s.as_str()).unwrap_or(""))?;

    let mut wg_ipv4 = Ipv4Addr::new(10, 2, 0, 2);
    if let Some(addr_val) = iface.get("address") {
        for part in addr_val.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            let ip_s = p.split('/').next().unwrap_or(p).trim();
            if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
                wg_ipv4 = v4;
                break;
            }
        }
    }

    let mut dns_ipv4 = None;
    if let Some(dns_val) = iface.get("dns") {
        for part in dns_val.split(',') {
            let p = part.trim();
            if let Ok(v4) = p.parse::<Ipv4Addr>() {
                dns_ipv4 = Some(v4);
                break;
            }
        }
    }

    let mtu = iface
        .get("mtu")
        .and_then(|s| s.parse::<u16>().ok())
        .map(|v| v.clamp(1280, 1420))
        .unwrap_or(1380);

    let keepalive = match peer
        .get("persistentkeepalive")
        .and_then(|s| s.parse::<i32>().ok())
    {
        Some(v) if v <= 0 => 0,
        Some(v) => (v as u16).clamp(10, 300),
        None => 25,
    };

    // Hash PrivateKey + Peer PublicKey + Endpoint host so providers that share one key pair
    // across locations (Surfshark, Mullvad, Windscribe) get distinct sticky slots while port-only
    // endpoint edits keep their existing slot.
    let endpoint_host = endpoint
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]:").map(|(h, _)| h))
        .or_else(|| endpoint.rsplit_once(':').map(|(h, _)| h))
        .unwrap_or(&endpoint);
    let mut fp_input =
        Vec::with_capacity(priv_bytes.len() + pub_bytes.len() + endpoint_host.len() + 2);
    fp_input.extend_from_slice(&priv_bytes);
    fp_input.push(0);
    fp_input.extend_from_slice(&pub_bytes);
    fp_input.push(0);
    fp_input.extend_from_slice(endpoint_host.to_ascii_lowercase().as_bytes());
    let fingerprint = sha256_hex_prefix(&fp_input, 16);
    let mut name = sanitize_name(fallback_name);
    if name.is_empty() {
        for c in &comments {
            if looks_like_node_comment(c) {
                name = sanitize_name(c);
                break;
            }
        }
    }
    if name.is_empty() {
        name = format!("wg_{}", &fingerprint[..8]);
    }

    Ok(ParsedConf {
        name,
        fingerprint,
        private_key: priv_raw.to_string(),
        public_key: pub_raw.to_string(),
        preshared_key: psk_raw.to_string(),
        endpoint,
        wg_ipv4,
        dns_ipv4,
        mtu,
        keepalive,
    })
}

/// Unique CGNAT /32 local bind IP per slot (100.96.0.1 .. 100.96.3.250).
pub fn slot_bind_ip(slot: usize) -> Result<Ipv4Addr, String> {
    if slot >= MAX_SLOTS {
        return Err(format!("Slot {slot} exceeds MAX_SLOTS ({MAX_SLOTS})"));
    }
    let hi = (slot / 250) as u8;
    let lo = ((slot % 250) + 1) as u8;
    Ok(Ipv4Addr::new(100, 96, hi, lo))
}

pub fn allocate_slots(
    parsed_confs: Vec<ParsedConf>,
    existing_map: &BTreeMap<String, usize>,
) -> Result<(Vec<AllocatedTunnel>, BTreeMap<String, usize>), String> {
    let mut seen_fps: HashSet<String> = HashSet::new();
    for item in &parsed_confs {
        if !seen_fps.insert(item.fingerprint.clone()) {
            return Err(format!("Duplicate WireGuard tunnel in {}", item.name));
        }
    }
    if parsed_confs.len() > MAX_SLOTS {
        return Err(format!(
            "Too many configs ({} > {MAX_SLOTS})",
            parsed_confs.len()
        ));
    }

    let mut new_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut used_slots: HashSet<usize> = HashSet::new();
    for item in &parsed_confs {
        if let Some(&old_slot) = existing_map.get(&item.fingerprint) {
            if old_slot < MAX_SLOTS && !used_slots.contains(&old_slot) {
                new_map.insert(item.fingerprint.clone(), old_slot);
                used_slots.insert(old_slot);
            }
        }
    }

    let mut next_free = 0usize;
    for item in &parsed_confs {
        if new_map.contains_key(&item.fingerprint) {
            continue;
        }
        while used_slots.contains(&next_free) {
            next_free += 1;
        }
        if next_free >= MAX_SLOTS {
            return Err("No free proxy port slots remaining".to_string());
        }
        new_map.insert(item.fingerprint.clone(), next_free);
        used_slots.insert(next_free);
    }

    let mut allocated: Vec<AllocatedTunnel> = Vec::with_capacity(parsed_confs.len());
    for item in parsed_confs {
        let slot = new_map[&item.fingerprint];
        allocated.push(AllocatedTunnel {
            bind_ip: slot_bind_ip(slot)?,
            iface: format!("{IFACE_PREFIX}{slot}"),
            table_id: BASE_TABLE + slot as u32,
            slot,
            conf: item,
        });
    }
    allocated.sort_by_key(|t| t.slot);
    Ok((allocated, new_map))
}

pub fn normalize_allow_ips(raw_ips: &[String]) -> Result<Vec<String>, String> {
    let mut cleaned: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for entry in raw_ips {
        for tok in entry.split(',') {
            let s = tok.trim();
            if s.is_empty() {
                continue;
            }
            let (ip_s, prefix) = match s.split_once('/') {
                Some((a, b)) => {
                    let p: u8 = b
                        .parse()
                        .map_err(|_| format!("Invalid --allow-ip address or CIDR: {s:?}"))?;
                    if p > 32 {
                        return Err(format!("Invalid --allow-ip CIDR prefix: {s:?}"));
                    }
                    (a, p)
                }
                None => (s, 32),
            };
            let ip: Ipv4Addr = ip_s.parse().map_err(|_| {
                format!("Only IPv4 addresses/CIDRs are supported in --allow-ip: {s:?}")
            })?;
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            let net = Ipv4Addr::from(u32::from(ip) & mask);
            let norm = if prefix == 32 {
                net.to_string()
            } else {
                format!("{net}/{prefix}")
            };
            if seen.insert(norm.clone()) {
                cleaned.push(norm);
            }
        }
    }
    Ok(cleaned)
}

pub fn is_safe_cred(val: &str, min_len: usize, max_len: usize) -> bool {
    val.len() >= min_len
        && val.len() <= max_len
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn build_wiremuxd_config(
    allocated: &[AllocatedTunnel],
    username: &str,
    password: &str,
    start_port: u16,
    allow_ips: &[String],
) -> Result<String, String> {
    build_wiremuxd_config_with_mode(
        allocated, username, password, start_port, "0.0.0.0", allow_ips, None, "",
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_wiremuxd_config_with_mode(
    allocated: &[AllocatedTunnel],
    username: &str,
    password: &str,
    start_port: u16,
    listen_host: &str,
    allow_ips: &[String],
    userspace_conf_paths: Option<&HashMap<String, String>>,
    web_listen: &str,
) -> Result<String, String> {
    if !is_safe_cred(username, 3, 32) {
        return Err("Proxy username must be 3 to 32 safe alphanumeric chars".to_string());
    }
    if !is_safe_cred(password, 8, 64) {
        return Err("Proxy password must be 8 to 64 safe alphanumeric chars".to_string());
    }
    let listen_ip: Ipv4Addr = listen_host
        .trim()
        .parse()
        .map_err(|_| format!("Invalid --listen-host IPv4: {listen_host:?}"))?;
    let web_addr = web_listen.trim();
    if !web_addr.is_empty() && web_addr.parse::<std::net::SocketAddr>().is_err() {
        return Err(format!(
            "Invalid --web bind address (expected IP:PORT): {web_addr:?}"
        ));
    }
    let mut allowed = normalize_allow_ips(allow_ips)?;
    if !allowed.is_empty() && !allowed.iter().any(|x| x == "127.0.0.1") {
        allowed.insert(0, "127.0.0.1".to_string());
    }
    let max_conns = (allocated.len() * 20).clamp(4000, 16000);
    let mut lines = vec![
        "# Managed by wiremux".to_string(),
        format!("user {username}"),
        format!("pass {password}"),
        format!("max_conns {max_conns}"),
        format!("listen_host {listen_ip}"),
    ];
    if !web_addr.is_empty() {
        lines.push(format!("web_listen {web_addr}"));
    }
    if !allowed.is_empty() {
        lines.push(format!("allow_ip {}", allowed.join(",")));
    }
    for item in allocated {
        let port = start_port
            .checked_add(item.slot as u16)
            .ok_or_else(|| "Listening port overflow".to_string())?;
        if let Some(paths) = userspace_conf_paths {
            let p = paths
                .get(&item.conf.fingerprint)
                .ok_or_else(|| format!("Missing conf path for {}", item.conf.name))?;
            lines.push(format!("listen_wg {port} {p}"));
        } else {
            lines.push(format!("listen {port} {}", item.bind_ip));
        }
    }
    Ok(lines.join("\n") + "\n")
}

pub fn format_export_lists(
    allocated: &[AllocatedTunnel],
    public_host: &str,
    username: &str,
    password: &str,
    start_port: u16,
    enable_socks: bool,
) -> (String, String, String) {
    let scheme = if enable_socks { "socks5" } else { "http" };
    let mut plain = Vec::with_capacity(allocated.len());
    let mut named = Vec::with_capacity(allocated.len());
    let mut raw = Vec::with_capacity(allocated.len());
    for item in allocated {
        let port = start_port as usize + item.slot;
        let url = format!("{scheme}://{username}:{password}@{public_host}:{port}");
        plain.push(url.clone());
        named.push(format!("{}|{url}", item.conf.name));
        raw.push(format!("{public_host}:{port}:{username}:{password}"));
    }
    let join = |v: Vec<String>| {
        if v.is_empty() {
            String::new()
        } else {
            v.join("\n") + "\n"
        }
    };
    (join(plain), join(named), join(raw))
}

pub fn tunnel_signature(item: &AllocatedTunnel) -> TunnelSig {
    let psk_hash = if item.conf.preshared_key.is_empty() {
        String::new()
    } else {
        sha256_hex_prefix(item.conf.preshared_key.as_bytes(), 16)
    };
    TunnelSig {
        slot: item.slot,
        iface: item.iface.clone(),
        bind_ip: item.bind_ip.to_string(),
        table_id: item.table_id,
        fingerprint: item.conf.fingerprint.clone(),
        public_key: item.conf.public_key.clone(),
        psk_hash,
        endpoint: item.conf.endpoint.clone(),
        wg_ipv4: item.conf.wg_ipv4.to_string(),
        mtu: item.conf.mtu,
        keepalive: item.conf.keepalive,
    }
}

pub fn compute_tunnel_diff(
    allocated: &[AllocatedTunnel],
    prev_state: &HashMap<String, TunnelSig>,
    live_ifaces: &HashSet<String>,
) -> TunnelDiff {
    let desired_names: HashSet<&str> = allocated.iter().map(|t| t.iface.as_str()).collect();
    let mut to_remove_set: HashSet<String> = live_ifaces
        .iter()
        .filter(|iface| !desired_names.contains(iface.as_str()))
        .cloned()
        .collect();
    let mut to_add = Vec::new();
    let mut to_update = Vec::new();
    let mut unchanged = Vec::new();

    for item in allocated {
        let sig = tunnel_signature(item);
        let old = prev_state.get(&item.iface);
        if !live_ifaces.contains(&item.iface) {
            to_add.push(item.clone());
        } else if old == Some(&sig) {
            unchanged.push(item.clone());
        } else if let Some(prev) = old {
            if prev.bind_ip == sig.bind_ip && prev.table_id == sig.table_id {
                to_update.push(item.clone());
            } else {
                to_remove_set.insert(item.iface.clone());
                to_add.push(item.clone());
            }
        } else {
            to_remove_set.insert(item.iface.clone());
            to_add.push(item.clone());
        }
    }

    let mut to_remove: Vec<String> = to_remove_set.into_iter().collect();
    to_remove.sort();
    TunnelDiff {
        to_remove,
        to_add,
        to_update,
        unchanged,
    }
}

pub fn build_iptables_restore_rules(allocated: &[AllocatedTunnel]) -> String {
    let mut nat_lines = vec![
        "*nat".to_string(),
        format!(":{SNAT_CHAIN} - [0:0]"),
        format!("-F {SNAT_CHAIN}"),
    ];
    if !allocated.is_empty() {
        let mut counts: BTreeMap<Ipv4Addr, usize> = BTreeMap::new();
        for item in allocated {
            *counts.entry(item.conf.wg_ipv4).or_insert(0) += 1;
        }
        let (&majority_ip, &majority_count) = counts
            .iter()
            .max_by_key(|&(_, count)| *count)
            .expect("allocated is non-empty");
        let use_catchall = majority_count > 1;
        for item in allocated {
            if use_catchall && item.conf.wg_ipv4 == majority_ip {
                continue;
            }
            nat_lines.push(format!(
                "-A {SNAT_CHAIN} -o {} -s {}/32 -j SNAT --to-source {}",
                item.iface, item.bind_ip, item.conf.wg_ipv4
            ));
        }
        if use_catchall {
            nat_lines.push(format!(
                "-A {SNAT_CHAIN} -o {IFACE_PREFIX}+ -s {BIND_SUBNET} -j SNAT --to-source {majority_ip}"
            ));
        }
    }
    nat_lines.push("COMMIT".to_string());

    let mut mangle_lines = vec![
        "*mangle".to_string(),
        format!(":{MSS_CHAIN} - [0:0]"),
        format!("-F {MSS_CHAIN}"),
    ];
    if !allocated.is_empty() {
        mangle_lines.push(format!(
            "-A {MSS_CHAIN} -o {IFACE_PREFIX}+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
        ));
    }
    mangle_lines.push("COMMIT".to_string());

    nat_lines.extend(mangle_lines);
    nat_lines.join("\n") + "\n"
}

pub fn build_wg_setconf_text(item: &AllocatedTunnel) -> String {
    let mut lines = vec![
        "[Interface]".to_string(),
        format!("PrivateKey = {}", item.conf.private_key),
        String::new(),
        "[Peer]".to_string(),
        format!("PublicKey = {}", item.conf.public_key),
    ];
    if !item.conf.preshared_key.is_empty() {
        lines.push(format!("PresharedKey = {}", item.conf.preshared_key));
    }
    lines.push("AllowedIPs = 0.0.0.0/0".to_string());
    lines.push(format!("Endpoint = {}", item.conf.endpoint));
    lines.push(format!("PersistentKeepalive = {}", item.conf.keepalive));
    lines.join("\n") + "\n"
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    Auto,
    Kernel,
    Userspace,
}

impl RunMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "kernel" => Ok(Self::Kernel),
            "userspace" | "user" => Ok(Self::Userspace),
            other => Err(format!(
                "Invalid --mode {other:?} (expected auto, kernel, or userspace)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Kernel => "kernel",
            Self::Userspace => "userspace",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedSettings {
    pub start_port: u16,
    pub public_host: String,
    pub listen_host: String,
    pub web_listen: String,
    pub socks5: bool,
    pub allow_ips: Vec<String>,
    pub keepalive: i32,
    pub mode: RunMode,
}

impl Default for PersistedSettings {
    fn default() -> Self {
        Self {
            start_port: BASE_PORT,
            public_host: String::new(),
            listen_host: "0.0.0.0".to_string(),
            web_listen: String::new(),
            socks5: false,
            allow_ips: Vec::new(),
            keepalive: -1,
            mode: RunMode::Auto,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgPeerHealth {
    pub iface: String,
    pub endpoint: String,
    pub latest_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn serialize_settings(s: &PersistedSettings) -> String {
    format!(
        "START_PORT={}\nPUBLIC_HOST={}\nLISTEN_HOST={}\nWEB_LISTEN={}\nSOCKS5={}\nALLOW_IPS={}\nKEEPALIVE={}\nMODE={}\n",
        s.start_port,
        s.public_host,
        s.listen_host,
        s.web_listen,
        if s.socks5 { "1" } else { "0" },
        s.allow_ips.join(","),
        s.keepalive,
        s.mode.as_str()
    )
}

pub fn parse_settings(text: &str) -> PersistedSettings {
    let mut s = PersistedSettings::default();
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let val = v.trim();
        match k.trim() {
            "START_PORT" => {
                if let Ok(p) = val.parse::<u16>() {
                    if p > 0 {
                        s.start_port = p;
                    }
                }
            }
            "PUBLIC_HOST" => s.public_host = val.to_string(),
            "LISTEN_HOST" => {
                if val.parse::<Ipv4Addr>().is_ok() {
                    s.listen_host = val.to_string();
                }
            }
            "WEB_LISTEN" => {
                if val.is_empty() || val.parse::<std::net::SocketAddr>().is_ok() {
                    s.web_listen = val.to_string();
                }
            }
            "SOCKS5" => s.socks5 = matches!(val, "1" | "true" | "yes"),
            "ALLOW_IPS" => {
                s.allow_ips = val
                    .split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(ToString::to_string)
                    .collect();
            }
            "KEEPALIVE" => {
                if let Ok(ka) = val.parse::<i32>() {
                    s.keepalive = ka;
                }
            }
            "MODE" => {
                if let Ok(m) = RunMode::parse(val) {
                    s.mode = m;
                }
            }
            _ => {}
        }
    }
    s
}

/// Parse `wg show all dump` peer rows for wiremux interfaces (wmux*).
pub fn parse_wg_dump(text: &str) -> HashMap<String, WgPeerHealth> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        // Peer rows have 9 columns: iface, pubkey, psk, endpoint, allowed_ips, handshake, rx, tx, keepalive
        if cols.len() != 9 {
            continue;
        }
        let iface = cols[0];
        let is_wmux = iface
            .strip_prefix(IFACE_PREFIX)
            .map(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
        if !is_wmux {
            continue;
        }
        let endpoint = if cols[3] == "(none)" {
            String::new()
        } else {
            cols[3].to_string()
        };
        let latest_handshake = cols[5].parse::<u64>().unwrap_or(0);
        let rx_bytes = cols[6].parse::<u64>().unwrap_or(0);
        let tx_bytes = cols[7].parse::<u64>().unwrap_or(0);
        out.insert(
            iface.to_string(),
            WgPeerHealth {
                iface: iface.to_string(),
                endpoint,
                latest_handshake,
                rx_bytes,
                tx_bytes,
            },
        );
    }
    out
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Serialize sticky port_map as clean human-readable JSON (no serde needed).
pub fn serialize_port_map_json(map: &BTreeMap<String, usize>) -> String {
    let mut lines = vec!["{".to_string()];
    let len = map.len();
    for (idx, (k, v)) in map.iter().enumerate() {
        let comma = if idx + 1 < len { "," } else { "" };
        lines.push(format!("  \"{k}\": {v}{comma}"));
    }
    lines.push("}".to_string());
    lines.join("\n") + "\n"
}

pub fn parse_port_map_json(text: &str) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let s = line.trim().trim_end_matches(',');
        if let Some((k_part, v_part)) = s.split_once(':') {
            let k = k_part.trim().trim_matches('"');
            if !k.is_empty() {
                if let Ok(slot) = v_part.trim().parse::<usize>() {
                    out.insert(k.to_string(), slot);
                }
            }
        }
    }
    out
}

pub fn serialize_active_state(state: &HashMap<String, TunnelSig>) -> String {
    let mut items: Vec<&TunnelSig> = state.values().collect();
    items.sort_by_key(|s| s.slot);
    let mut out = String::new();
    for s in items {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            s.iface,
            s.slot,
            s.bind_ip,
            s.table_id,
            s.fingerprint,
            s.public_key,
            s.psk_hash,
            s.endpoint,
            s.wg_ipv4,
            s.mtu,
            s.keepalive
        ));
    }
    out
}

pub fn parse_active_state(text: &str) -> HashMap<String, TunnelSig> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 11 {
            continue;
        }
        let (Ok(slot), Ok(table_id), Ok(mtu), Ok(keepalive)) = (
            cols[1].parse::<usize>(),
            cols[3].parse::<u32>(),
            cols[9].parse::<u16>(),
            cols[10].parse::<u16>(),
        ) else {
            continue;
        };
        let sig = TunnelSig {
            iface: cols[0].to_string(),
            slot,
            bind_ip: cols[2].to_string(),
            table_id,
            fingerprint: cols[4].to_string(),
            public_key: cols[5].to_string(),
            psk_hash: cols[6].to_string(),
            endpoint: cols[7].to_string(),
            wg_ipv4: cols[8].to_string(),
            mtu,
            keepalive,
        };
        out.insert(sig.iface.clone(), sig);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_b64_32(bytes: [u8; 32]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(44);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn key(seed: u32) -> String {
        let mut b = [0u8; 32];
        let s = seed.to_be_bytes();
        for i in 0..8 {
            b[i * 4..(i + 1) * 4].copy_from_slice(&s);
        }
        encode_b64_32(b)
    }

    fn conf(seed: u32, addr: &str, comment: &str) -> String {
        let hdr = if comment.is_empty() {
            String::new()
        } else {
            format!("# {comment}\n")
        };
        format!(
            "{hdr}[Interface]\nPrivateKey = {}\nAddress = {addr}, fd00::2/128\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 149.22.80.{}:51820\n",
            key(seed),
            key(seed + 100),
            (seed % 250) + 1
        )
    }

    #[test]
    fn test_sha256_nist_vector() {
        assert_eq!(
            sha256_hex_prefix(b"abc", 64),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_parse_conf_handles_duplicate_addresses_and_comments() {
        let p = parse_wg_conf(&conf(1, "10.2.0.2/32", "US-CA#754"), "").unwrap();
        assert_eq!(p.name, "US-CA#754");
        assert_eq!(p.wg_ipv4, Ipv4Addr::new(10, 2, 0, 2));
        assert_eq!(p.endpoint, "149.22.80.2:51820");
        assert_eq!(p.fingerprint.len(), 16);
    }

    #[test]
    fn test_rejects_masked_keys_and_bad_endpoints() {
        let base = conf(1, "10.2.0.2/32", "");
        assert!(parse_wg_conf(&base.replace(&key(1), "ABCD****"), "").is_err());
        assert!(
            parse_wg_conf(&base.replace("149.22.80.2:51820", "bad host;rm:51820"), "").is_err()
        );
        assert!(parse_wg_conf(&base.replace(":51820", ":70000"), "").is_err());
    }

    #[test]
    fn test_500_duplicate_configs_sticky_ports() {
        let confs: Vec<ParsedConf> = (1..=500)
            .map(|i| parse_wg_conf(&conf(i, "10.2.0.2/32", ""), &format!("us-wg-{i:03}")).unwrap())
            .collect();
        let (allocated, pmap) = allocate_slots(confs.clone(), &BTreeMap::new()).unwrap();
        assert_eq!(allocated.len(), 500);
        let ips: HashSet<Ipv4Addr> = allocated.iter().map(|t| t.bind_ip).collect();
        assert_eq!(ips.len(), 500);
        assert!(allocated.iter().all(|t| t.iface.starts_with(IFACE_PREFIX)));

        // Round-trip JSON serialization of port_map
        let rt = parse_port_map_json(&serialize_port_map_json(&pmap));
        assert_eq!(rt, pmap);

        let orig_port_3 = allocated
            .iter()
            .find(|t| t.conf.name == "us-wg-003")
            .unwrap()
            .slot;
        let mut updated: Vec<ParsedConf> = confs
            .into_iter()
            .filter(|c| c.name != "us-wg-002")
            .collect();
        updated.push(parse_wg_conf(&conf(505, "10.2.0.2/32", ""), "us-wg-505").unwrap());
        let (alloc2, _) = allocate_slots(updated, &pmap).unwrap();
        let new_port_3 = alloc2
            .iter()
            .find(|t| t.conf.name == "us-wg-003")
            .unwrap()
            .slot;
        let port_505 = alloc2
            .iter()
            .find(|t| t.conf.name == "us-wg-505")
            .unwrap()
            .slot;
        assert_eq!(new_port_3, orig_port_3);
        assert_eq!(port_505, 1);
    }

    #[test]
    fn test_duplicate_tunnel_rejected_and_shared_private_key_allowed() {
        let c1 = parse_wg_conf(&conf(7, "10.2.0.2/32", ""), "a").unwrap();
        let c2 = parse_wg_conf(&conf(7, "10.2.0.2/32", ""), "b").unwrap();
        assert!(allocate_slots(vec![c1, c2], &BTreeMap::new()).is_err());

        // Surfshark / Mullvad style: same PrivateKey across distinct server locations
        let sg = format!(
            "[Interface]\nAddress = 10.14.0.2/16\nPrivateKey = {}\nDNS = 162.252.172.57\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = sg-sng.prod.surfshark.com:51820\n",
            key(42),
            key(101)
        );
        let jp = format!(
            "[Interface]\nAddress = 10.14.0.2/16\nPrivateKey = {}\nDNS = 162.252.172.57\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = jp-tok.prod.surfshark.com:51820\n",
            key(42),
            key(102)
        );
        let p_sg = parse_wg_conf(&sg, "sg-sng").unwrap();
        let p_jp = parse_wg_conf(&jp, "jp-tok").unwrap();
        assert_ne!(p_sg.fingerprint, p_jp.fingerprint);
        let (alloc, _) = allocate_slots(vec![p_sg, p_jp], &BTreeMap::new()).unwrap();
        assert_eq!(alloc.len(), 2);
        assert_eq!(alloc[0].slot, 0);
        assert_eq!(alloc[1].slot, 1);
    }

    #[test]
    fn test_wiremuxd_config_exports_and_allow_ip() {
        let confs = vec![
            parse_wg_conf(&conf(1, "10.2.0.2/32", ""), "node-1").unwrap(),
            parse_wg_conf(&conf(2, "10.2.0.2/32", ""), "node-2").unwrap(),
        ];
        let (allocated, _) = allocate_slots(confs, &BTreeMap::new()).unwrap();
        let cfg = build_wiremuxd_config(
            &allocated,
            "wmuxuser1",
            "StrongPass123456",
            BASE_PORT,
            &["198.51.100.5, 203.0.113.0/24".to_string()],
        )
        .unwrap();
        assert!(cfg.contains("allow_ip 127.0.0.1,198.51.100.5,203.0.113.0/24"));
        assert!(cfg.contains("max_conns 4000"));
        assert!(cfg.contains("listen 10000 100.96.0.1"));
        assert!(cfg.contains("listen 10001 100.96.0.2"));

        let mut paths = HashMap::new();
        paths.insert(
            allocated[0].conf.fingerprint.clone(),
            "/etc/wiremux/confs/node-1.conf".to_string(),
        );
        paths.insert(
            allocated[1].conf.fingerprint.clone(),
            "/etc/wiremux/confs/node-2.conf".to_string(),
        );
        let cfg_us = build_wiremuxd_config_with_mode(
            &allocated,
            "wmuxuser1",
            "StrongPass123456",
            BASE_PORT,
            "127.0.0.1",
            &[],
            Some(&paths),
            "127.0.0.1:18080",
        )
        .unwrap();
        assert!(cfg_us.contains("listen_host 127.0.0.1"));
        assert!(cfg_us.contains("web_listen 127.0.0.1:18080"));
        assert!(cfg_us.contains("listen_wg 10000 /etc/wiremux/confs/node-1.conf"));
        assert!(cfg_us.contains("listen_wg 10001 /etc/wiremux/confs/node-2.conf"));

        let (plain, named, raw) = format_export_lists(
            &allocated,
            "203.0.113.10",
            "wmuxuser1",
            "StrongPass123456",
            BASE_PORT,
            false,
        );
        assert!(plain.contains("http://wmuxuser1:StrongPass123456@203.0.113.10:10000"));
        assert!(!plain.contains("node-1|"));
        assert!(named.contains("node-1|http://wmuxuser1:StrongPass123456@203.0.113.10:10000"));
        assert!(raw.contains("203.0.113.10:10001:wmuxuser1:StrongPass123456"));

        assert!(normalize_allow_ips(&["198.51.100.5\nallow_ip 0.0.0.0/0".to_string()]).is_err());
        assert!(normalize_allow_ips(&["2001:db8::1".to_string()]).is_err());
    }

    #[test]
    fn test_grouped_snat_500_identical_and_mixed() {
        let confs: Vec<ParsedConf> = (1..=500)
            .map(|i| parse_wg_conf(&conf(i, "10.2.0.2/32", ""), &format!("p-{i}")).unwrap())
            .collect();
        let (alloc, _) = allocate_slots(confs, &BTreeMap::new()).unwrap();
        let rules = build_iptables_restore_rules(&alloc);
        let snat: Vec<&str> = rules
            .lines()
            .filter(|l| l.starts_with(&format!("-A {SNAT_CHAIN} ")))
            .collect();
        assert_eq!(snat.len(), 1);
        assert_eq!(
            snat[0],
            format!(
                "-A {SNAT_CHAIN} -o {IFACE_PREFIX}+ -s {BIND_SUBNET} -j SNAT --to-source 10.2.0.2"
            )
        );

        let mut mixed: Vec<ParsedConf> = (1..=50)
            .map(|i| parse_wg_conf(&conf(i, "10.2.0.2/32", ""), &format!("p-{i}")).unwrap())
            .collect();
        mixed.push(parse_wg_conf(&conf(601, "172.16.0.2/32", ""), "w-1").unwrap());
        mixed.push(parse_wg_conf(&conf(602, "172.16.0.2/32", ""), "w-2").unwrap());
        let (alloc_m, _) = allocate_slots(mixed, &BTreeMap::new()).unwrap();
        let rules_m = build_iptables_restore_rules(&alloc_m);
        let snat_m: Vec<&str> = rules_m
            .lines()
            .filter(|l| l.starts_with(&format!("-A {SNAT_CHAIN} ")))
            .collect();
        assert_eq!(snat_m.len(), 3);
        assert!(snat_m[2].ends_with("--to-source 10.2.0.2"));
    }

    #[test]
    fn test_scale_50_to_100_diff_and_state_roundtrip() {
        let confs50: Vec<ParsedConf> = (1..=50)
            .map(|i| parse_wg_conf(&conf(i, "10.2.0.2/32", ""), &format!("p-{i:03}")).unwrap())
            .collect();
        let (alloc50, pmap50) = allocate_slots(confs50.clone(), &BTreeMap::new()).unwrap();
        let prev_state: HashMap<String, TunnelSig> = alloc50
            .iter()
            .map(|t| (t.iface.clone(), tunnel_signature(t)))
            .collect();
        let rt_state = parse_active_state(&serialize_active_state(&prev_state));
        assert_eq!(rt_state, prev_state);
        let live: HashSet<String> = prev_state.keys().cloned().collect();

        let mut next_confs = vec![parse_wg_conf(
            &conf(1, "10.2.0.2/32", "").replace(":51820", ":51821"),
            "p-001",
        )
        .unwrap()];
        next_confs.extend(confs50[1..49].iter().cloned());
        for i in 51..=100 {
            next_confs
                .push(parse_wg_conf(&conf(i, "10.2.0.2/32", ""), &format!("p-{i:03}")).unwrap());
        }
        let (alloc_next, _) = allocate_slots(next_confs, &pmap50).unwrap();
        let diff = compute_tunnel_diff(&alloc_next, &prev_state, &live);
        assert_eq!(diff.unchanged.len(), 48);
        assert_eq!(diff.to_update.len(), 2);
        assert_eq!(diff.to_add.len(), 49);
        assert!(diff.to_remove.is_empty());
    }

    #[test]
    fn test_keepalive_zero_preserved() {
        let raw = format!("{}PersistentKeepalive = 0\n", conf(9, "10.2.0.2/32", ""));
        assert_eq!(parse_wg_conf(&raw, "k").unwrap().keepalive, 0);
    }

    #[test]
    fn test_settings_roundtrip_and_wg_dump_parser() {
        let s = PersistedSettings {
            start_port: 20000,
            public_host: "203.0.113.10".to_string(),
            listen_host: "127.0.0.1".to_string(),
            web_listen: "127.0.0.1:18080".to_string(),
            socks5: true,
            allow_ips: vec!["198.51.100.5".to_string(), "203.0.113.0/24".to_string()],
            keepalive: 0,
            mode: RunMode::Userspace,
        };
        let rt = parse_settings(&serialize_settings(&s));
        assert_eq!(rt, s);

        let dump = "\
wg0\tpriv\tpub\t51820\toff\n\
wg0\tpeer0\t(none)\t1.2.3.4:51820\t10.66.66.2/32\t1700000000\t100\t200\t25\n\
wmux0\tpriv\tpub\t41000\toff\n\
wmux0\tpeer1\t(none)\t162.159.192.1:4500\t0.0.0.0/0\t1700000123\t8192\t4096\t25\n\
wmux1\tpriv\tpub\t41001\toff\n\
wmux1\tpeer2\t(none)\t(none)\t0.0.0.0/0\t0\t0\t148\toff\n";
        let health = parse_wg_dump(dump);
        assert_eq!(health.len(), 2);
        assert!(!health.contains_key("wg0"));
        assert_eq!(health["wmux0"].endpoint, "162.159.192.1:4500");
        assert_eq!(health["wmux0"].latest_handshake, 1700000123);
        assert_eq!(health["wmux0"].rx_bytes, 8192);
        assert_eq!(health["wmux1"].endpoint, "");
        assert_eq!(health["wmux1"].latest_handshake, 0);
        assert_eq!(json_escape("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }
}
