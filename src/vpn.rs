//! In-app Surfshark and Proton VPN account management, session persistence,
//! automated WireGuard `.conf` provisioning, and silent headless refresh.
//!
//! Uses locally installed Chrome/Chromium/Edge via CDP (`crate::cdp`) so
//! provider auth, 2FA, and Cloudflare checks happen natively inside the browser
//! without shipping Python, curl_cffi, or extra TLS libraries.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::digest::{digest, SHA512};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{oneshot, Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::cdp::{
    allocate_ephemeral_port, cdp_http_get_json, detect_browser, graceful_close, launch_browser,
    preflight_proxy, prune_profile_dir, BrowserChild, CdpClient, LocalProxyRelay, UpstreamProxy,
};
use crate::config::{encode_base64, parse_wg_conf};
use crate::proxy::LiveTunnelInfo;
use crate::web::{sanitize_conf_filename, ManagedController};

pub const SUPPORTED_VPN_PROVIDERS: &[&str] = &["surfshark", "proton"];
pub const DEFAULT_VPN_COUNTRIES: &[&str] = &["US", "CA", "GB", "AU", "JP", "SG"];

pub const SURFSHARK_START_URL: &str = "https://my.surfshark.com/vpn/manual-setup/main/wireguard";
pub const SURFSHARK_ADDRESS: &str = "10.14.0.2/16";
pub const SURFSHARK_DNS: &str = "162.252.172.57, 149.154.159.92";
pub const SURFSHARK_MAX_KEYS: usize = 50;
pub const SURFSHARK_PER_KEY: usize = 10;
pub const SURFSHARK_RECOMMENDED_MAX: usize = 25;
pub const SURFSHARK_MAX_BATCH: usize = 50;

pub const PROTON_START_URL: &str = "https://account.protonvpn.com/downloads";
pub const PROTON_DEFAULT_API_ORIGIN: &str = "https://account.protonvpn.com";
pub const PROTON_DEFAULT_PLUS_MAX: usize = 10;
pub const PROTON_MAX_BATCH: usize = 20;
pub const PROTON_DELINQUENT_GRACE_DAYS: i64 = 14;

pub const WG_PORT: u16 = 51820;

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_hex(bytes_len: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes_len];
    getrandom::getrandom(&mut buf).map_err(|e| format!("RNG error: {e}"))?;
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn clamp_scalar(mut raw: [u8; 32]) -> [u8; 32] {
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
    raw
}

/// Pure-Rust RFC 7748 public key derivation from a 32-byte scalar.
pub(crate) fn x25519_public_from_private(raw_priv: [u8; 32]) -> [u8; 32] {
    let secret = X25519StaticSecret::from(clamp_scalar(raw_priv));
    X25519PublicKey::from(&secret).to_bytes()
}

/// Generate a `(private_key_b64, public_key_b64)` X25519 pair for Surfshark WireGuard.
pub fn generate_x25519_keypair() -> Result<(String, String), String> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|e| format!("RNG error: {e}"))?;
    let priv_bytes = clamp_scalar(raw);
    let pub_bytes = x25519_public_from_private(priv_bytes);
    Ok((encode_base64(&priv_bytes), encode_base64(&pub_bytes)))
}

/// Derive `(ed25519_pub_bytes, x25519_priv_bytes)` from a 32-byte Ed25519 seed (matching Proton).
pub(crate) fn proton_keypair_from_seed(seed: [u8; 32]) -> Result<([u8; 32], [u8; 32]), String> {
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| "Failed deriving Proton Ed25519 keypair".to_string())?;
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(kp.public_key().as_ref());
    let sha = digest(&SHA512, &seed);
    let mut x_raw = [0u8; 32];
    x_raw.copy_from_slice(&sha.as_ref()[..32]);
    Ok((ed_pub, clamp_scalar(x_raw)))
}

/// Generate `(ed25519_public_b64, x25519_private_b64)` for Proton VPN certificates.
pub fn generate_proton_ed25519_keypair() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("RNG error: {e}"))?;
    let (ed_pub, x_priv) = proton_keypair_from_seed(seed)?;
    Ok((encode_base64(&ed_pub), encode_base64(&x_priv)))
}

fn normalize_available_countries(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for item in raw {
        let up = item.trim().to_ascii_uppercase();
        let cc = if up == "UK" { "GB".to_string() } else { up };
        if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_uppercase()) {
            set.insert(cc);
        }
    }
    set.into_iter().collect()
}

fn extract_available_countries(login_info: &Value) -> Vec<String> {
    let Some(arr) = login_info
        .get("availableCountries")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    normalize_available_countries(
        arr.iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string),
    )
}

/// Returns true when the requested list selects every eligible provider country (`ALL` or `*`).
pub fn is_all_countries(countries: &[String]) -> bool {
    countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case("ALL") || c == "*")
}

/// Normalize ISO-3166 alpha-2 country codes (`UK -> GB`), supporting `ALL`/`*` global spread.
pub fn normalize_countries(countries: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in countries {
        for tok in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            let up = trimmed.to_ascii_uppercase();
            if up == "ALL" || up == "*" || up == "ANY" {
                return vec!["ALL".to_string()];
            }
            let code = if up == "UK" { "GB".to_string() } else { up };
            if code.len() == 2
                && code.bytes().all(|b| b.is_ascii_uppercase())
                && !out.contains(&code)
            {
                out.push(code);
            }
        }
    }
    if out.is_empty() {
        DEFAULT_VPN_COUNTRIES
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        out
    }
}

fn is_routable_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !is_cgnat
}

/// Order public IPv4 addresses round-robin across /24 subnets for IP diversity.
pub fn spread_by_subnet(ips: &[String]) -> Vec<String> {
    let mut by_sub: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unique: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in ips {
        let trimmed = raw.trim();
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if is_routable_public_ipv4(ip) {
                let s = ip.to_string();
                if seen.insert(s.clone()) {
                    unique.push(s);
                }
            }
        }
    }
    unique.sort();
    for ip in unique {
        let mut parts = ip.split('.');
        if let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) {
            by_sub.entry(format!("{a}.{b}.{c}")).or_default().push(ip);
        }
    }
    let mut ordered = Vec::new();
    let keys: Vec<String> = by_sub.keys().cloned().collect();
    while by_sub.values().any(|v| !v.is_empty()) {
        for k in &keys {
            if let Some(bucket) = by_sub.get_mut(k) {
                if !bucket.is_empty() {
                    ordered.push(bucket.remove(0));
                }
            }
        }
    }
    ordered
}

pub fn endpoint_host(endpoint: &str) -> String {
    let ep = endpoint.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once("]:") {
            return h.trim().to_ascii_lowercase();
        }
    }
    if let Some((h, _)) = ep.rsplit_once(':') {
        return h.trim().to_ascii_lowercase();
    }
    ep.to_ascii_lowercase()
}

/// Convert a provider tunnel name (e.g. `pt-US-CA#754`) into a unique valid `.conf` basename.
pub fn make_safe_conf_filename(raw_stem: &str, existing: &HashSet<String>) -> String {
    let mut cleaned = String::with_capacity(raw_stem.len());
    let mut prev_dash = false;
    for ch in raw_stem.trim().chars() {
        let ok = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-');
        if ok {
            cleaned.push(ch);
            prev_dash = ch == '-';
        } else if !prev_dash && !cleaned.is_empty() {
            cleaned.push('-');
            prev_dash = true;
        }
    }
    let base = cleaned.trim_matches(['-', '_', '.']);
    let stem = if base.is_empty() {
        "vpn-tunnel".to_string()
    } else {
        base.chars().take(96).collect::<String>()
    };
    let first = format!("{stem}.conf");
    if !existing.contains(&first) && sanitize_conf_filename(&first).is_ok() {
        return first;
    }
    for i in 2..=9999 {
        let cand = format!("{stem}-{i}.conf");
        if !existing.contains(&cand) && sanitize_conf_filename(&cand).is_ok() {
            return cand;
        }
    }
    format!("vpn-{}.conf", now_epoch())
}

// -------------------- Surfshark data & planning --------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SurfsharkCluster {
    #[serde(rename = "countryCode", default)]
    pub country_code: String,
    #[serde(rename = "connectionName", default)]
    pub connection_name: String,
    #[serde(default)]
    pub location: String,
    #[serde(rename = "pubKey", default)]
    pub pub_key: String,
    #[serde(default)]
    pub load: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedSurfsharkEndpoint {
    pub name: String,
    pub country_code: String,
    pub location: String,
    pub pub_key: String,
    pub endpoint: String,
}

/// Plan unique Surfshark endpoints across cities, expanding via resolved IPv4s when needed.
pub fn plan_surfshark_endpoints(
    clusters: &[SurfsharkCluster],
    count: usize,
    countries: &[String],
    exclude_endpoints: &HashSet<String>,
    city_ips: Option<&HashMap<String, Vec<String>>>,
) -> Result<Vec<PlannedSurfsharkEndpoint>, String> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let target_cc = normalize_countries(countries);
    let allow_all = is_all_countries(&target_cc);
    let order: HashMap<&str, usize> = target_cc
        .iter()
        .enumerate()
        .map(|(i, cc)| (cc.as_str(), i))
        .collect();

    let mut filtered: Vec<&SurfsharkCluster> = clusters
        .iter()
        .filter(|c| {
            let cc = c.country_code.to_ascii_uppercase();
            let cc_ok = if allow_all {
                !cc.is_empty()
            } else {
                order.contains_key(cc.as_str())
            };
            cc_ok && !c.pub_key.trim().is_empty() && !c.connection_name.trim().is_empty()
        })
        .collect();
    if filtered.is_empty() {
        return Err(if allow_all {
            "No Surfshark servers found for the selected countries".to_string()
        } else {
            format!(
                "No Surfshark servers found for countries: {}",
                target_cc.join(", ")
            )
        });
    }

    if allow_all {
        filtered.sort_by(|a, b| {
            a.load
                .unwrap_or(50)
                .cmp(&b.load.unwrap_or(50))
                .then_with(|| {
                    a.country_code
                        .to_ascii_uppercase()
                        .cmp(&b.country_code.to_ascii_uppercase())
                })
                .then_with(|| a.connection_name.cmp(&b.connection_name))
        });
    } else {
        filtered.sort_by(|a, b| {
            let oa = order[a.country_code.to_ascii_uppercase().as_str()];
            let ob = order[b.country_code.to_ascii_uppercase().as_str()];
            oa.cmp(&ob)
                .then_with(|| a.load.unwrap_or(50).cmp(&b.load.unwrap_or(50)))
                .then_with(|| a.connection_name.cmp(&b.connection_name))
        });
    }

    let excluded_hosts: HashSet<String> = exclude_endpoints
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| endpoint_host(s))
        .collect();

    let mut by_cc: HashMap<String, Vec<&SurfsharkCluster>> = HashMap::new();
    let mut cc_order: Vec<String> = Vec::new();
    for c in filtered {
        let cc = c.country_code.to_ascii_uppercase();
        if !by_cc.contains_key(&cc) {
            cc_order.push(cc.clone());
        }
        by_cc.entry(cc).or_default().push(c);
    }

    let mut ordered_clusters: Vec<&SurfsharkCluster> = Vec::new();
    while by_cc.values().any(|v| !v.is_empty()) {
        for cc in &cc_order {
            if let Some(bucket) = by_cc.get_mut(cc) {
                if !bucket.is_empty() {
                    ordered_clusters.push(bucket.remove(0));
                }
            }
        }
    }

    let mut items: Vec<PlannedSurfsharkEndpoint> = Vec::new();
    for c in &ordered_clusters {
        if items.len() >= count {
            break;
        }
        if excluded_hosts.contains(&endpoint_host(&c.connection_name)) {
            continue;
        }
        let short = c
            .connection_name
            .split('.')
            .next()
            .unwrap_or(&c.connection_name);
        items.push(PlannedSurfsharkEndpoint {
            name: format!("ss-{short}"),
            country_code: c.country_code.to_ascii_uppercase(),
            location: if c.location.is_empty() {
                short.to_string()
            } else {
                c.location.clone()
            },
            pub_key: c.pub_key.clone(),
            endpoint: format!("{}:{WG_PORT}", c.connection_name),
        });
    }

    if items.len() >= count {
        return Ok(items);
    }

    if let Some(ips_map) = city_ips {
        let mut used_hosts = excluded_hosts;
        for it in &items {
            used_hosts.insert(endpoint_host(&it.endpoint));
        }
        let mut per_city_pool: HashMap<&str, Vec<String>> = HashMap::new();
        let mut per_city_idx: HashMap<&str, usize> = HashMap::new();
        for c in &ordered_clusters {
            let host = c.connection_name.as_str();
            let mut seen_city = HashSet::new();
            let mut uniq = Vec::new();
            if let Some(raw_ips) = ips_map.get(host) {
                for ip in spread_by_subnet(raw_ips) {
                    let h = endpoint_host(&ip);
                    if !used_hosts.contains(&h) && seen_city.insert(h) {
                        uniq.push(ip);
                    }
                }
            }
            per_city_pool.insert(host, uniq);
            per_city_idx.insert(host, 2);
        }

        while items.len() < count {
            let mut progressed = false;
            for c in &ordered_clusters {
                if items.len() >= count {
                    break;
                }
                let host = c.connection_name.as_str();
                let Some(pool) = per_city_pool.get_mut(host) else {
                    continue;
                };
                while let Some(first) = pool.first() {
                    if used_hosts.contains(&endpoint_host(first)) {
                        pool.remove(0);
                    } else {
                        break;
                    }
                }
                if pool.is_empty() {
                    continue;
                }
                let ip = pool.remove(0);
                used_hosts.insert(endpoint_host(&ip));
                let short = host.split('.').next().unwrap_or(host);
                let idx = per_city_idx.get_mut(host).expect("city idx present");
                let cur_idx = *idx;
                *idx += 1;
                items.push(PlannedSurfsharkEndpoint {
                    name: format!("ss-{short}-{cur_idx}"),
                    country_code: c.country_code.to_ascii_uppercase(),
                    location: format!(
                        "{} {cur_idx}",
                        if c.location.is_empty() {
                            short
                        } else {
                            &c.location
                        }
                    ),
                    pub_key: c.pub_key.clone(),
                    endpoint: format!("{ip}:{WG_PORT}"),
                });
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
    }

    if items.is_empty() {
        return Err(
            "No unused Surfshark endpoints available for the selected countries".to_string(),
        );
    }
    Ok(items)
}

pub fn build_surfshark_conf(
    priv_b64: &str,
    server_pubkey: &str,
    endpoint: &str,
    label: &str,
    key_name: &str,
    keepalive: i32,
) -> String {
    let ka = if keepalive <= 0 {
        0
    } else {
        keepalive.clamp(10, 300)
    };
    format!(
        "# {label} ({key_name})\n\
[Interface]\n\
Address = {SURFSHARK_ADDRESS}\n\
PrivateKey = {priv_b64}\n\
DNS = {SURFSHARK_DNS}\n\n\
[Peer]\n\
PublicKey = {server_pubkey}\n\
AllowedIPs = 0.0.0.0/0\n\
Endpoint = {endpoint}\n\
PersistentKeepalive = {ka}\n"
    )
}

// -------------------- Proton data & planning --------------------

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProtonLogicalServer {
    #[serde(rename = "EntryIP", default)]
    pub entry_ip: String,
    #[serde(rename = "X25519PublicKey", default)]
    pub x25519_public_key: String,
    #[serde(rename = "Label", default)]
    pub label: String,
    #[serde(rename = "Status", default = "default_status_one")]
    pub status: Option<i64>,
}

fn default_status_one() -> Option<i64> {
    Some(1)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProtonLogical {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "ExitCountry", default)]
    pub exit_country: String,
    #[serde(rename = "City", default)]
    pub city: String,
    #[serde(rename = "Tier", default)]
    pub tier: i64,
    #[serde(rename = "Features", default)]
    pub features: i64,
    #[serde(rename = "Status", default)]
    pub status: i64,
    #[serde(rename = "Score", default)]
    pub score: Option<f64>,
    #[serde(rename = "Load", default)]
    pub load: Option<i64>,
    #[serde(rename = "Servers", default)]
    pub servers: Vec<ProtonLogicalServer>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SelectedProtonPeer {
    pub name: String,
    pub country_code: String,
    pub city: String,
    pub entry_ip: String,
    pub pub_key: String,
    pub label: String,
    score: f64,
    load: i64,
}

/// Select diverse non-SecureCore, non-Tor Proton WireGuard servers matching tier and countries.
pub fn select_proton_servers(
    logicals: &[ProtonLogical],
    max_tier: i64,
    count: usize,
    countries: &[String],
    exclude_endpoints: &HashSet<String>,
) -> Result<Vec<SelectedProtonPeer>, String> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let target_cc = normalize_countries(countries);
    let allow_all = is_all_countries(&target_cc);
    let order: HashSet<&str> = target_cc.iter().map(String::as_str).collect();
    let excluded_hosts: HashSet<String> = exclude_endpoints
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| endpoint_host(s))
        .collect();

    let mut by_cc: HashMap<String, Vec<SelectedProtonPeer>> = HashMap::new();
    for log_srv in logicals {
        if log_srv.status != 1 || log_srv.tier > max_tier {
            continue;
        }
        // Skip SecureCore (1) and Tor (2) servers for clean exit IPs and lower latency.
        if (log_srv.features & 3) != 0 {
            continue;
        }
        let cc = log_srv.exit_country.to_ascii_uppercase();
        if cc.is_empty() || (!allow_all && !order.contains(cc.as_str())) {
            continue;
        }
        let Some(srv) = log_srv.servers.iter().find(|s| {
            s.status.unwrap_or(1) == 1
                && !s.entry_ip.trim().is_empty()
                && !s.x25519_public_key.trim().is_empty()
                && !excluded_hosts.contains(&endpoint_host(&s.entry_ip))
        }) else {
            continue;
        };
        by_cc
            .entry(cc.clone())
            .or_default()
            .push(SelectedProtonPeer {
                name: if log_srv.name.is_empty() {
                    format!("{cc}-wg")
                } else {
                    log_srv.name.clone()
                },
                country_code: cc,
                city: log_srv.city.clone(),
                entry_ip: srv.entry_ip.trim().to_string(),
                pub_key: srv.x25519_public_key.trim().to_string(),
                label: srv.label.clone(),
                score: log_srv.score.unwrap_or(99.0),
                load: log_srv.load.unwrap_or(100),
            });
    }

    for pool in by_cc.values_mut() {
        pool.sort_by(|a, b| {
            a.score
                .partial_cmp(&b.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.load.cmp(&b.load))
                .then_with(|| a.name.cmp(&b.name))
        });
    }

    let cc_order: Vec<String> = if allow_all {
        let mut keys: Vec<(f64, i64, String)> = by_cc
            .iter()
            .filter_map(|(cc, pool)| pool.first().map(|p| (p.score, p.load, cc.clone())))
            .collect();
        keys.sort_by(|a, b| {
            a.0.partial_cmp(&b.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        keys.into_iter().map(|(_, _, cc)| cc).collect()
    } else {
        target_cc.clone()
    };

    let mut chosen = Vec::new();
    let mut seen_ips = excluded_hosts;
    while chosen.len() < count {
        let mut progressed = false;
        for cc in &cc_order {
            if chosen.len() >= count {
                break;
            }
            let Some(pool) = by_cc.get_mut(cc) else {
                continue;
            };
            while let Some(first) = pool.first() {
                if seen_ips.contains(&endpoint_host(&first.entry_ip)) {
                    pool.remove(0);
                } else {
                    break;
                }
            }
            if pool.is_empty() {
                continue;
            }
            let srv = pool.remove(0);
            seen_ips.insert(endpoint_host(&srv.entry_ip));
            chosen.push(srv);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }

    if chosen.is_empty() {
        return Err(format!(
            "No eligible Proton VPN servers found for tier <= {max_tier} and countries: {}",
            target_cc.join(", ")
        ));
    }
    Ok(chosen)
}

pub fn build_proton_conf(
    x25519_priv_b64: &str,
    peer: &SelectedProtonPeer,
    device_name: &str,
    keepalive: i32,
) -> String {
    let ka = if keepalive <= 0 {
        0
    } else {
        keepalive.clamp(10, 300)
    };
    format!(
        "[Interface]\n\
# Key for {device_name}\n\
PrivateKey = {x25519_priv_b64}\n\
Address = 10.2.0.2/32\n\
DNS = 10.2.0.1\n\n\
[Peer]\n\
# {}\n\
PublicKey = {}\n\
AllowedIPs = 0.0.0.0/0\n\
Endpoint = {}:{WG_PORT}\n\
PersistentKeepalive = {ka}\n",
        peer.name, peer.pub_key, peer.entry_ip
    )
}

// -------------------- Subscription parsing --------------------

/// Howard Hinnant civil-from-epoch inverse: days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

fn parse_ymd(s: &str) -> Option<(i64, u32, u32)> {
    let mut it = s.split('-');
    let y = it.next()?.parse::<i64>().ok()?;
    let m = it.next()?.parse::<u32>().ok()?;
    let d = it.next()?.parse::<u32>().ok()?;
    if it.next().is_some() || !(1970..=2200).contains(&y) {
        return None;
    }
    Some((y, m, d))
}

fn parse_hms(s: &str) -> Option<(i64, i64, i64)> {
    let clean = s.split('.').next().unwrap_or(s);
    let mut it = clean.split(':');
    let h = it.next()?.parse::<i64>().ok()?;
    let m = it.next()?.parse::<i64>().ok()?;
    let sec = it.next().unwrap_or("0").parse::<i64>().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=59).contains(&sec) {
        return None;
    }
    Some((h, m, sec))
}

/// Parse Unix timestamp (sec or ms), `YYYY-MM-DD`, or ISO-8601 into Unix seconds.
pub fn parse_subscription_expiry(val: &Value) -> Option<i64> {
    if val.is_null() || val.is_boolean() {
        return None;
    }
    if let Some(n) = val.as_f64() {
        let mut secs = n;
        if secs > 1e12 {
            secs /= 1000.0;
        }
        let ts = secs as i64;
        return (ts >= 946_684_800).then_some(ts);
    }
    let raw = val.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    if (9..=15).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_digit()) {
        let mut n = raw.parse::<i64>().ok()?;
        if n > 1_000_000_000_000 {
            n /= 1000;
        }
        return (n >= 946_684_800).then_some(n);
    }
    if raw.len() == 10 {
        let (y, m, d) = parse_ymd(raw)?;
        let days = days_from_civil(y, m, d)?;
        return Some(days * 86_400 + 23 * 3600 + 59 * 60 + 59);
    }
    let (date_part, rest) = raw.split_once('T').or_else(|| raw.split_once(' '))?;
    let (y, m, d) = parse_ymd(date_part)?;
    let (time_part, offset_sec) = if let Some(t) = rest.strip_suffix('Z') {
        (t, 0i64)
    } else if let Some(pos) = rest.rfind('+') {
        let (t, off) = rest.split_at(pos);
        let (oh, om, _) = parse_hms(&off[1..])?;
        (t, oh * 3600 + om * 60)
    } else if let Some(pos) = rest.rfind('-') {
        let (t, off) = rest.split_at(pos);
        let (oh, om, _) = parse_hms(&off[1..])?;
        (t, -(oh * 3600 + om * 60))
    } else {
        (rest, 0i64)
    };
    let (h, mi, s) = parse_hms(time_part)?;
    let days = days_from_civil(y, m, d)?;
    let ts = days * 86_400 + h * 3600 + mi * 60 + s - offset_sec;
    (ts >= 946_684_800).then_some(ts)
}

fn parse_optional_bool(val: &Value) -> Option<bool> {
    if let Some(b) = val.as_bool() {
        return Some(b);
    }
    if let Some(n) = val.as_i64() {
        if n == 0 {
            return Some(false);
        }
        if n == 1 {
            return Some(true);
        }
    }
    if let Some(s) = val.as_str() {
        match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => return Some(true),
            "false" | "0" | "no" => return Some(false),
            _ => {}
        }
    }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SurfsharkSubInfo {
    pub subscription_expires_at: Option<i64>,
    pub subscription_renew: Option<bool>,
    pub plan: String,
    pub email: String,
}

pub fn extract_surfshark_subscription(
    sub_payload: Option<&Value>,
    me_payload: Option<&Value>,
) -> SurfsharkSubInfo {
    let mut candidates: Vec<&serde_json::Map<String, Value>> = Vec::new();
    let mut email = String::new();

    fn collect<'a>(
        root: Option<&'a Value>,
        candidates: &mut Vec<&'a serde_json::Map<String, Value>>,
        email: &mut String,
    ) {
        let Some(val) = root else { return };
        if let Some(arr) = val.as_array() {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    candidates.push(obj);
                }
            }
            return;
        }
        let Some(obj) = val.as_object() else { return };
        if email.is_empty() {
            let em = obj
                .get("email")
                .and_then(Value::as_str)
                .or_else(|| {
                    obj.get("user")
                        .and_then(|u| u.get("email"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("");
            if em.contains('@') {
                *email = em.trim().to_string();
            }
        }
        candidates.push(obj);
        for key in ["subscription", "currentSubscription", "data"] {
            if let Some(nested) = obj.get(key) {
                if let Some(nobj) = nested.as_object() {
                    candidates.push(nobj);
                    if let Some(s) = nobj.get("subscription").and_then(Value::as_object) {
                        candidates.push(s);
                    }
                    if let Some(arr) = nobj.get("subscriptions").and_then(Value::as_array) {
                        for item in arr {
                            if let Some(o) = item.as_object() {
                                candidates.push(o);
                            }
                        }
                    }
                } else if let Some(arr) = nested.as_array() {
                    for item in arr {
                        if let Some(o) = item.as_object() {
                            candidates.push(o);
                        }
                    }
                }
            }
        }
        if let Some(arr) = obj.get("subscriptions").and_then(Value::as_array) {
            for item in arr {
                if let Some(o) = item.as_object() {
                    candidates.push(o);
                }
            }
        }
    }

    collect(sub_payload, &mut candidates, &mut email);
    collect(me_payload, &mut candidates, &mut email);

    let mut best_exp: Option<i64> = None;
    let mut best_active: i32 = -1;
    let mut best_renew: Option<bool> = None;
    let mut best_plan = String::new();

    for item in candidates {
        let mut exp: Option<i64> = None;
        for ek in [
            "expiresAt",
            "expires_at",
            "validUntil",
            "valid_until",
            "currentPeriodEnd",
            "periodEnd",
            "endDate",
            "end_date",
        ] {
            if let Some(v) = item.get(ek) {
                exp = parse_subscription_expiry(v);
                if exp.is_some() {
                    break;
                }
            }
        }
        let status_low = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_active = if matches!(
            status_low.as_str(),
            "active" | "trialing" | "trial" | "valid" | ""
        ) {
            1
        } else {
            0
        };

        let mut renew: Option<bool> = None;
        for rk in [
            "renewable",
            "autoRenew",
            "auto_renew",
            "isRenewable",
            "renew",
        ] {
            if let Some(v) = item.get(rk) {
                renew = parse_optional_bool(v);
                if renew.is_some() {
                    break;
                }
            }
        }

        let mut plan = String::new();
        for pk in ["planName", "plan_name", "productName", "title"] {
            if let Some(s) = item.get(pk).and_then(Value::as_str) {
                if !s.trim().is_empty() {
                    plan = s.trim().to_string();
                    break;
                }
            }
        }
        if plan.is_empty() {
            for pk in ["plan", "product"] {
                if let Some(so) = item.get(pk).and_then(Value::as_object) {
                    if let Some(s) = so
                        .get("name")
                        .or_else(|| so.get("title"))
                        .or_else(|| so.get("displayName"))
                        .and_then(Value::as_str)
                    {
                        if !s.trim().is_empty() {
                            plan = s.trim().to_string();
                            break;
                        }
                    }
                }
            }
        }

        if let Some(e) = exp {
            if is_active > best_active
                || (is_active == best_active && best_exp.map(|be| e > be).unwrap_or(true))
            {
                best_exp = Some(e);
                best_active = is_active;
                if renew.is_some() {
                    best_renew = renew;
                }
                if !plan.is_empty() {
                    best_plan = plan;
                }
            }
        } else {
            if best_renew.is_none() && renew.is_some() {
                best_renew = renew;
            }
            if best_plan.is_empty() && !plan.is_empty() {
                best_plan = plan;
            }
        }
    }

    SurfsharkSubInfo {
        subscription_expires_at: best_exp,
        subscription_renew: best_renew,
        plan: best_plan,
        email,
    }
}

// -------------------- In-browser JS builders --------------------

pub const SURFSHARK_CHECK_LOGIN_JS: &str = r#"(async () => {
  try {
    if (location.pathname.startsWith('/auth')) {
      return { loggedIn: false, reason: 'auth_page' };
    }
    const title = (document.title || '').toLowerCase();
    const text = (document.body?.innerText || '').slice(0, 400).toLowerCase();
    if (
      title.includes('just a moment') ||
      text.includes('performing security verification') ||
      text.includes('verify you are human') ||
      document.querySelector('#challenge-stage, #turnstile-wrapper, iframe[src*="challenges.cloudflare.com"]')
    ) {
      return { loggedIn: false, reason: 'challenge_page' };
    }
    const r = await fetch('/vpn/p_api/v1/account/users/public-keys', { credentials: 'include' });
    if (r.status === 401 || r.status === 403) {
      return { loggedIn: false, status: r.status };
    }
    if (!r.ok) {
      return { loggedIn: false, status: r.status };
    }
    const list = await r.json();
    if (!Array.isArray(list)) {
      return { loggedIn: false, reason: 'unexpected_payload' };
    }
    let email = '';
    const m = (document.body?.innerText || '').match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
    if (m) email = m[0];
    let subscription = null;
    try {
      const sr = await fetch('/vpn/p_api/v1/payment/subscriptions/current', { credentials: 'include' });
      if (sr.ok) subscription = await sr.json();
    } catch {}
    let me = null;
    if (!email || !subscription) {
      try {
        const mr = await fetch('/vpn/p_api/v1/account/users/me', { credentials: 'include' });
        if (mr.ok) {
          me = await mr.json();
          if (!email && me && (me.email || (me.user && me.user.email))) {
            email = String(me.email || me.user.email);
          }
        }
      } catch {}
    }
    let availableCountries = [];
    try {
      const sig = (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) ? AbortSignal.timeout(8000) : undefined;
      const cr = await fetch('https://api.surfshark.com/v4/server/clusters/generic', { credentials: 'omit', signal: sig });
      if (cr.ok) {
        const cdata = await cr.json();
        if (Array.isArray(cdata)) {
          const set = new Set();
          for (const c of cdata) {
            if (c && c.pubKey && c.connectionName && c.countryCode) {
              const cc = String(c.countryCode).trim().toUpperCase();
              if (/^[A-Z]{2}$/.test(cc)) set.add(cc);
            }
          }
          availableCountries = Array.from(set).sort();
        }
      }
    } catch {}
    return {
      loggedIn: true,
      count: list.length,
      email,
      subscription,
      me,
      availableCountries,
    };
  } catch (e) {
    return { loggedIn: false, error: String(e) };
  }
})()"#;

pub const SURFSHARK_FETCH_CLUSTERS_JS: &str = r#"(async () => {
  try {
    const r = await fetch('https://api.surfshark.com/v4/server/clusters/generic', { credentials: 'omit' });
    if (!r.ok) return { ok: false, error: 'Failed to load Surfshark server list (HTTP ' + r.status + ')' };
    const data = await r.json();
    if (!Array.isArray(data)) return { ok: false, error: 'Unexpected Surfshark server list response' };
    const compact = data
      .filter(c => c && c.pubKey && c.connectionName && c.countryCode)
      .map(c => ({
        countryCode: c.countryCode,
        connectionName: c.connectionName,
        location: c.location || '',
        pubKey: c.pubKey,
        load: Number(c.load || 50),
      }));
    return { ok: true, clusters: compact };
  } catch (e) {
    return { ok: false, error: 'Surfshark server list fetch failed: ' + String(e) };
  }
})()"#;

pub fn build_surfshark_doh_expand_js(hosts: &[String]) -> String {
    let hosts_json = serde_json::to_string(hosts).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(async () => {{
  const HOSTS = {hosts_json};
  const out = {{}};
  for (const h of HOSTS) out[h] = [];
  const seen = {{}};
  for (const h of HOSTS) seen[h] = new Set();
  const resolveOne = async (host) => {{
    for (let round = 0; round < 3; round++) {{
      const urls = [
        ['https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(host) + '&type=A', {{ Accept: 'application/dns-json' }}],
        ['https://dns.google/resolve?name=' + encodeURIComponent(host) + '&type=A', {{}}],
      ];
      for (const [u, hdrs] of urls) {{
        try {{
          const r = await fetch(u, {{ headers: hdrs, credentials: 'omit' }});
          if (!r.ok) continue;
          const payload = await r.json();
          const answers = Array.isArray(payload && payload.Answer) ? payload.Answer : [];
          for (const ans of answers) {{
            if (ans && ans.type === 1 && ans.data && !seen[host].has(String(ans.data))) {{
              seen[host].add(String(ans.data));
              out[host].push(String(ans.data));
            }}
          }}
        }} catch {{}}
      }}
    }}
  }};
  let idx = 0;
  const worker = async () => {{
    while (idx < HOSTS.length) {{
      const h = HOSTS[idx++];
      await resolveOne(h);
    }}
  }};
  const n = Math.min(8, HOSTS.length);
  await Promise.all(Array.from({{ length: n }}, () => worker()));
  return {{ ok: true, ips: out }};
}})()"#
    )
}

#[derive(Clone, Debug, Serialize)]
pub struct SurfsharkKeyPayload {
    pub name: String,
    #[serde(rename = "pubKey")]
    pub pub_key: String,
    pub manual: bool,
}

pub fn build_surfshark_register_js(public_keys: &[SurfsharkKeyPayload]) -> String {
    let payload_json = serde_json::to_string(public_keys).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(async () => {{
  const KEYS = {payload_json};
  const API = '/vpn/p_api/v1/account/users/public-keys';
  const curResp = await fetch(API, {{ credentials: 'include' }});
  if (curResp.status === 401) {{
    return {{ ok: false, needsReauth: true, status: 401, error: 'Surfshark session expired' }};
  }}
  if (!curResp.ok) {{
    return {{ ok: false, status: curResp.status, error: 'Failed to list Surfshark keys' }};
  }}
  const existing = await curResp.json();
  if (!Array.isArray(existing)) {{
    return {{ ok: false, error: 'Unexpected Surfshark key list response' }};
  }}
  const haveByPub = new Map(existing.map(x => [x.pubKey, x]));
  const missing = KEYS.filter(k => !haveByPub.has(k.pubKey));
  if (existing.length + missing.length > {SURFSHARK_MAX_KEYS}) {{
    return {{
      ok: false,
      error: 'Surfshark key limit exceeded (' + existing.length + '/{SURFSHARK_MAX_KEYS})',
      existingCount: existing.length,
      neededNew: missing.length,
    }};
  }}
  const results = [];
  let posted = 0;
  for (const k of KEYS) {{
    if (haveByPub.has(k.pubKey)) {{
      const ex = haveByPub.get(k.pubKey);
      results.push({{ name: k.name, id: ex.id || '', pubKey: k.pubKey, status: 'exists', expiresAt: ex.expiresAt || '' }});
      continue;
    }}
    if (posted > 0) {{
      await new Promise(res => setTimeout(res, 700 + Math.floor(Math.random() * 500)));
    }}
    const r = await fetch(API, {{
      method: 'POST',
      credentials: 'include',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ name: k.name, pubKey: k.pubKey, manual: true }}),
    }});
    posted += 1;
    let body = {{}};
    let errText = '';
    if (r.ok) {{
      try {{ body = await r.json(); }} catch {{}}
    }} else {{
      errText = (await r.text()).slice(0, 200);
    }}
    results.push({{
      name: k.name,
      id: body.id || '',
      pubKey: k.pubKey,
      status: r.status,
      expiresAt: body.expiresAt || '',
      error: errText,
    }});
    if (r.status === 401 || r.status === 403 || r.status === 429) {{
      return {{
        ok: false,
        needsReauth: r.status === 401,
        status: r.status,
        error: r.status === 401 ? 'Surfshark session expired' : 'Surfshark rate limited or blocked request',
        registered: results,
      }};
    }}
  }}
  const finalResp = await fetch(API, {{ credentials: 'include' }});
  const finalList = finalResp.ok ? await finalResp.json() : existing;
  const failed = results.filter(x => x.status !== 200 && x.status !== 201 && x.status !== 'exists');
  return {{
    ok: failed.length === 0,
    registered: results,
    failedCount: failed.length,
    totalKeys: Array.isArray(finalList) ? finalList.length : null,
  }};
}})()"#
    )
}

pub fn build_surfshark_delete_keys_js(key_ids: &[String]) -> String {
    let ids_json = serde_json::to_string(key_ids).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(async () => {{
  const IDS = {ids_json};
  let revoked = 0;
  for (const id of IDS) {{
    const r = await fetch('/vpn/p_api/v1/account/users/public-keys/' + encodeURIComponent(id), {{
      method: 'DELETE',
      credentials: 'include',
    }});
    if (r.status === 200 || r.status === 204 || r.status === 404) {{
      revoked += 1;
    }} else if (r.status === 401 || r.status === 403 || r.status === 429) {{
      return {{ ok: false, status: r.status, revoked }};
    }}
  }}
  return {{ ok: true, revoked }};
}})()"#
    )
}

pub fn build_proton_check_js(uid: &str, app_version: &str) -> String {
    let uid_json = serde_json::to_string(uid.trim()).unwrap_or_else(|_| "\"\"".to_string());
    let app_ver_json =
        serde_json::to_string(app_version.trim()).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(async () => {{
  try {{
    if (location.pathname.startsWith('/login') || location.pathname.startsWith('/auth')) {{
      return {{ loggedIn: false, reason: 'login_page' }};
    }}
    let uid = {uid_json};
    if (!uid) {{
      for (const k of Object.keys(localStorage || {{}})) {{
        if (/^ps-\d+$/.test(k)) {{
          try {{
            const obj = JSON.parse(localStorage.getItem(k) || '{{}}');
            if (obj && obj.UID) {{ uid = String(obj.UID); break; }}
          }} catch {{}}
        }}
      }}
    }}
    if (!uid) {{
      return {{ loggedIn: false, reason: 'missing_uid' }};
    }}
    let appVer = {app_ver_json};
    if (!appVer) {{
      try {{
        const vr = await fetch('/assets/version.json', {{ cache: 'no-store' }});
        if (vr.ok) {{
          const vj = await vr.json();
          if (vj && vj.version) appVer = `web-vpn-settings@${{vj.version}}`;
        }}
      }} catch {{}}
    }}
    if (!appVer) {{
      return {{ loggedIn: false, reason: 'missing_appversion' }};
    }}
    const hdrs = {{ 'x-pm-uid': uid, 'x-pm-appversion': appVer }};
    const r = await fetch('/api/vpn/v2', {{ credentials: 'include', headers: hdrs }});
    if (r.status === 401 || r.status === 403 || r.status === 422) {{
      return {{ loggedIn: false, status: r.status }};
    }}
    if (!r.ok) {{
      return {{ loggedIn: false, status: r.status }};
    }}
    const data = await r.json();
    const vpn = (data && data.VPN) || {{}};
    const delinquent = Number((data && data.Delinquent) || 0);
    let email = '';
    try {{
      const ur = await fetch('/api/core/v4/users', {{ credentials: 'include', headers: hdrs }});
      if (ur.ok) {{
        const udata = await ur.json();
        email = String((udata && udata.User && (udata.User.Email || udata.User.Name)) || '');
      }}
    }} catch {{}}
    let certsCount = 0;
    try {{
      const cr = await fetch('/api/vpn/v1/certificate/all?Mode=persistent&Offset=0&Limit=51', {{ credentials: 'include', headers: hdrs }});
      if (cr.ok) {{
        const cdata = await cr.json();
        const clist = Array.isArray(cdata.Certificates) ? cdata.Certificates : [];
        certsCount = clist.length < 51 ? clist.length : Number(cdata.Total || clist.length || 0);
      }}
    }} catch {{}}
    let subExpiresAt = null;
    let subRenew = null;
    let subPlanTitle = '';
    for (const subPath of ['/api/payments/v5/subscription', '/api/payments/v4/subscription']) {{
      try {{
        const sr = await fetch(subPath, {{ credentials: 'include', headers: hdrs }});
        if (sr.ok) {{
          const sdata = await sr.json();
          const list = Array.isArray(sdata && sdata.Subscriptions)
            ? sdata.Subscriptions
            : (sdata && sdata.Subscription ? [sdata.Subscription] : []);
          const sub = list.find(x => x && x.PeriodEnd && Array.isArray(x.Plans) && x.Plans.some(p => String(p.Name || '').includes('vpn')))
            || list.find(x => x && x.PeriodEnd)
            || null;
          if (sub && sub.PeriodEnd) {{
            subExpiresAt = Number(sub.PeriodEnd);
            if (typeof sub.Renew === 'number' || typeof sub.Renew === 'boolean') subRenew = Boolean(sub.Renew);
            const plans = Array.isArray(sub.Plans) ? sub.Plans : [];
            if (plans[0] && (plans[0].Title || plans[0].DisplayName)) {{
              subPlanTitle = String(plans[0].Title || plans[0].DisplayName);
            }}
            break;
          }}
        }}
        if (sr.status === 422) break;
      }} catch {{}}
    }}
    let subGraceEnd = null;
    if (delinquent > 0) {{
      for (const invPath of ['/api/payments/v5/invoices', '/api/payments/v4/invoices']) {{
        try {{
          const ir = await fetch(invPath, {{ credentials: 'include', headers: hdrs }});
          if (ir.ok) {{
            const idata = await ir.json();
            const invs = Array.isArray(idata && idata.Invoices) ? idata.Invoices : [];
            const unpaid = invs.filter(x => x && (Number(x.State) === 0 || Number(x.AmountDue || 0) > Number(x.AmountCharged || 0)));
            const dueTimes = unpaid.map(x => Number(x.DueTime || x.CreateTime || 0)).filter(t => t > 946684800);
            if (dueTimes.length > 0) {{
              subGraceEnd = Math.min(...dueTimes) + ({PROTON_DELINQUENT_GRACE_DAYS} * 86400);
            }}
            break;
          }}
          if (ir.status === 422) break;
        }} catch {{}}
      }}
    }}
    const rawMaxConnect = Number(vpn.MaxConnect || 1);
    const maxConnect = vpn.BrowserExtension && rawMaxConnect > 1 ? rawMaxConnect - 1 : rawMaxConnect;
    const maxTier = Number(vpn.MaxTier || 0);
    let availableCountries = [];
    try {{
      const sig = (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) ? AbortSignal.timeout(10000) : undefined;
      const lr = await fetch('/api/vpn/v1/logicals', {{ credentials: 'include', headers: hdrs, signal: sig }});
      if (lr.ok) {{
        const ldata = await lr.json();
        const raw = Array.isArray(ldata && ldata.LogicalServers) ? ldata.LogicalServers : [];
        const set = new Set();
        for (const s of raw) {{
          if (!s || Number(s.Status) !== 1 || Number(s.Tier || 0) > maxTier) continue;
          if ((Number(s.Features || 0) & 3) !== 0) continue;
          const srvs = Array.isArray(s.Servers) ? s.Servers : [];
          if (!srvs.some(x => x && Number(x.Status ?? 1) === 1 && x.EntryIP && x.X25519PublicKey)) continue;
          const cc = String(s.ExitCountry || '').trim().toUpperCase();
          if (/^[A-Z]{{2}}$/.test(cc)) set.add(cc);
        }}
        availableCountries = Array.from(set).sort();
      }}
    }} catch {{}}
    return {{
      loggedIn: true,
      uid,
      appVersion: appVer,
      apiOrigin: location.origin,
      maxConnect,
      maxTier,
      planTitle: String(vpn.PlanTitle || vpn.PlanName || subPlanTitle || ''),
      username: email || String(vpn.Name || ''),
      certsCount,
      subscriptionExpiresAt: subExpiresAt,
      subscriptionRenew: subRenew,
      subscriptionDelinquent: delinquent,
      subscriptionGraceEnd: subGraceEnd,
      availableCountries,
    }};
  }} catch (e) {{
    return {{ loggedIn: false, error: String(e) }};
  }}
}})()"#
    )
}

pub fn build_proton_logicals_js(uid: &str, app_version: &str) -> String {
    let hdr_json = serde_json::json!({
        "x-pm-uid": uid,
        "x-pm-appversion": app_version,
    })
    .to_string();
    format!(
        r#"(async () => {{
  const r = await fetch('/api/vpn/v1/logicals', {{ credentials: 'include', headers: {hdr_json} }});
  if (r.status === 401) return {{ ok: false, needsReauth: true, status: 401 }};
  if (!r.ok) return {{ ok: false, status: r.status, error: 'Failed to load Proton servers' }};
  const data = await r.json();
  const raw = Array.isArray(data.LogicalServers) ? data.LogicalServers : [];
  const compact = raw
    .filter(s => s && s.Status === 1 && ((s.Features || 0) & 3) === 0 && Array.isArray(s.Servers) && s.Servers.some(x => x && x.X25519PublicKey && x.EntryIP))
    .map(s => ({{
      Name: s.Name,
      ExitCountry: s.ExitCountry,
      City: s.City || '',
      Tier: s.Tier || 0,
      Features: s.Features || 0,
      Status: s.Status,
      Score: s.Score,
      Load: s.Load,
      Servers: s.Servers.slice(0, 2).map(x => ({{
        EntryIP: x.EntryIP,
        X25519PublicKey: x.X25519PublicKey,
        Label: x.Label || '',
        Status: x.Status,
      }})),
    }}));
  return {{ ok: true, logicals: compact }};
}})()"#
    )
}

#[derive(Clone, Debug, Serialize)]
pub struct ProtonRegItem {
    #[serde(rename = "edPubKey")]
    pub ed_pub_key: String,
    #[serde(rename = "deviceName")]
    pub device_name: String,
    pub features: Value,
}

pub fn build_proton_register_js(uid: &str, app_version: &str, items: &[ProtonRegItem]) -> String {
    let hdr_json = serde_json::json!({
        "x-pm-uid": uid,
        "x-pm-appversion": app_version,
        "Content-Type": "application/json",
    })
    .to_string();
    let items_json = serde_json::to_string(items).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(async () => {{
  const ITEMS = {items_json};
  const HDRS = {hdr_json};
  const results = [];
  for (let i = 0; i < ITEMS.length; i++) {{
    if (i > 0) await new Promise(res => setTimeout(res, 500 + Math.floor(Math.random() * 400)));
    const it = ITEMS[i];
    const r = await fetch('/api/vpn/v1/certificate', {{
      method: 'POST',
      credentials: 'include',
      headers: HDRS,
      body: JSON.stringify({{
        ClientPublicKey: it.edPubKey,
        Mode: 'persistent',
        DeviceName: it.deviceName,
        Features: it.features,
      }}),
    }});
    let body = {{}};
    let errText = '';
    if (r.ok) {{
      try {{ body = await r.json(); }} catch {{}}
    }} else {{
      errText = (await r.text()).slice(0, 200);
    }}
    results.push({{
      deviceName: it.deviceName,
      serialNumber: body.SerialNumber || '',
      fingerprint: body.ClientKeyFingerprint || '',
      expirationTime: body.ExpirationTime || 0,
      status: r.status,
      error: errText,
    }});
    if (r.status === 401 || r.status === 403 || r.status === 422 || r.status === 429) {{
      return {{
        ok: false,
        needsReauth: r.status === 401 || r.status === 422,
        status: r.status,
        error: r.status === 401 ? 'Proton session expired' : (r.status === 422 ? 'Proton web app version outdated or invalid request' : 'Proton rate limited or blocked request'),
        registered: results,
      }};
    }}
  }}
  const failed = results.filter(x => x.status !== 200 && x.status !== 201);
  return {{ ok: failed.length === 0, registered: results, failedCount: failed.length }};
}})()"#
    )
}

pub fn build_proton_delete_certs_js(uid: &str, app_version: &str, key_ids: &[String]) -> String {
    let hdr_json = serde_json::json!({
        "x-pm-uid": uid,
        "x-pm-appversion": app_version,
        "Content-Type": "application/json",
    })
    .to_string();
    let ids_json = serde_json::to_string(key_ids).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(async () => {{
  const IDS = {ids_json};
  const HDRS = {hdr_json};
  let revoked = 0;
  for (const id of IDS) {{
    const payload = /^\d+$/.test(id) ? {{ SerialNumber: id }} : {{ ClientPublicKeyFingerprint: id }};
    const r = await fetch('/api/vpn/v1/certificate', {{
      method: 'DELETE',
      credentials: 'include',
      headers: HDRS,
      body: JSON.stringify(payload),
    }});
    if (r.status === 404 || r.status === 204) {{
      revoked += 1;
    }} else if (r.status === 200) {{
      let body = {{}};
      try {{ body = await r.json(); }} catch {{}}
      if (!('Count' in body) || Number(body.Count || 0) > 0) revoked += 1;
    }} else if (r.status === 401 || r.status === 403 || r.status === 422 || r.status === 429) {{
      return {{ ok: false, status: r.status, revoked }};
    }}
  }}
  return {{ ok: true, revoked }};
}})()"#
    )
}

// -------------------- Store models & public projections --------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VpnAccount {
    pub id: String,
    pub provider: String,
    pub label: String,
    #[serde(default)]
    pub account_email: String,
    #[serde(default)]
    pub plan: String,
    #[serde(default)]
    pub max_connections: usize,
    #[serde(default)]
    pub max_tier: i64,
    #[serde(default)]
    pub max_keys: usize,
    #[serde(default)]
    pub remote_keys_count: usize,
    #[serde(default)]
    pub subscription_expires_at: Option<i64>,
    #[serde(default)]
    pub subscription_renew: Option<bool>,
    #[serde(default)]
    pub subscription_delinquent: i64,
    #[serde(default)]
    pub subscription_expires_manual: bool,
    #[serde(default)]
    pub subscription_note: String,
    #[serde(default)]
    pub x_pm_uid: String,
    #[serde(default)]
    pub x_pm_appversion: String,
    #[serde(default)]
    pub api_origin: String,
    #[serde(default)]
    pub available_countries: Vec<String>,
    #[serde(default)]
    pub proxy: Option<UpstreamProxy>,
    #[serde(default)]
    pub proxy_error: bool,
    #[serde(default = "default_connected")]
    pub status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

fn default_connected() -> String {
    "connected".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyPublic {
    pub server: String,
    pub username: String,
    pub has_password: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct VpnAccountPublic {
    pub id: String,
    pub provider: String,
    pub label: String,
    pub account_email: String,
    pub plan: String,
    pub max_connections: usize,
    pub recommended_limit: usize,
    pub max_tier: i64,
    pub max_keys: usize,
    pub remote_keys_count: usize,
    pub available_countries: Vec<String>,
    pub conf_count: usize,
    pub healthy_conf_count: usize,
    pub has_profile: bool,
    pub proxy: Option<ProxyPublic>,
    pub proxy_error: bool,
    pub subscription_expires_at: Option<i64>,
    pub subscription_renew: Option<bool>,
    pub subscription_delinquent: i64,
    pub subscription_expires_manual: bool,
    pub subscription_note: String,
    pub status: String,
    pub last_error: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfVpnLink {
    pub vpn_account_id: String,
    pub provider: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub key_name: String,
    #[serde(default)]
    pub endpoint: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConfLinkPublic {
    pub vpn_account_id: String,
    pub provider: String,
    pub label: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ConnectSessionPublic {
    pub session_id: String,
    pub provider: String,
    pub status: String,
    pub message: String,
    pub vpn_account_id: Option<String>,
    pub label: String,
    pub auto_count: usize,
    pub added_count: usize,
    pub reloaded: bool,
    pub error: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ConnectRequest {
    pub provider: String,
    pub label: String,
    pub account_id: String,
    pub auto_count: usize,
    pub countries: Vec<String>,
    pub keepalive: Option<i32>,
    pub timeout_secs: u64,
    pub proxy_mode: String,
    pub proxy_server: String,
    pub proxy_user: String,
    pub proxy_pass: String,
    pub save_proxy: bool,
}

#[derive(Clone, Debug, Default)]
pub struct PatchAccountRequest {
    pub label: Option<String>,
    pub subscription_expires_at: Option<Value>,
    pub clear_subscription_expires_at: bool,
    pub subscription_note: Option<String>,
    pub proxy_server: Option<String>,
    pub proxy_user: Option<String>,
    pub proxy_pass: Option<String>,
    pub clear_proxy: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncResult {
    pub ok: bool,
    pub needs_reauth: bool,
    pub proxy_error: bool,
    pub refreshed: bool,
    pub error: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SyncAllResult {
    pub ok: bool,
    pub synced_count: usize,
    pub ok_count: usize,
    pub reauth_count: usize,
    pub error_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct GenerateResult {
    pub ok: bool,
    pub needs_reauth: bool,
    pub proxy_error: bool,
    pub added_count: usize,
    pub added_files: Vec<String>,
    pub reloaded: bool,
    pub error: String,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeleteResult {
    pub ok: bool,
    pub deleted_confs: usize,
    pub revoked_keys: usize,
    pub reloaded: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct BatchDeleteResult {
    pub ok: bool,
    pub deleted_accounts: usize,
    pub deleted_confs: usize,
    pub revoked_keys: usize,
    pub skipped_busy: Vec<String>,
    pub reloaded: bool,
}

#[derive(Default)]
struct VpnStoreState {
    accounts: Vec<VpnAccount>,
    links: HashMap<String, ConfVpnLink>,
}

pub fn compute_recommended_limit(provider: &str, max_connections: usize) -> usize {
    match provider {
        "surfshark" => SURFSHARK_RECOMMENDED_MAX,
        "proton" => {
            if max_connections > 0 {
                max_connections
            } else {
                PROTON_DEFAULT_PLUS_MAX
            }
        }
        _ => 10,
    }
}

pub fn is_valid_vpn_id(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn profile_dir_for(profiles_root: &Path, vid: &str) -> Result<PathBuf, String> {
    let clean = vid.trim();
    if !is_valid_vpn_id(clean) {
        return Err("Invalid VPN account ID".to_string());
    }
    let root = if profiles_root.is_absolute() {
        profiles_root.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("Failed resolving cwd: {e}"))?
            .join(profiles_root)
    };
    let cand = root.join(clean);
    if cand.parent() != Some(root.as_path()) {
        return Err("Invalid VPN profile path".to_string());
    }
    Ok(cand)
}

fn read_json_file<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> T {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid state file path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let body = serde_json::to_vec_pretty(val)
        .map_err(|e| format!("Failed serializing {}: {e}", path.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("state"),
        random_hex(6).unwrap_or_else(|_| std::process::id().to_string())
    ));
    fs::write(&tmp, body).map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed replacing {}: {e}", path.display())
    })
}

fn public_proxy(p: &Option<UpstreamProxy>) -> Option<ProxyPublic> {
    p.as_ref().map(|up| ProxyPublic {
        server: up.clean_server(),
        username: up.username.clone(),
        has_password: !up.password.is_empty(),
    })
}

fn apply_auto_subscription(
    acc: &mut VpnAccount,
    expires_at: Option<&Value>,
    renew: Option<&Value>,
    delinquent: Option<i64>,
    grace_end: Option<&Value>,
) {
    if let Some(d) = delinquent {
        acc.subscription_delinquent = d.max(0);
    }
    if !acc.subscription_expires_manual {
        if acc.subscription_delinquent > 0 {
            acc.subscription_expires_at = grace_end.and_then(parse_subscription_expiry);
        } else if let Some(exp) = expires_at.and_then(parse_subscription_expiry) {
            acc.subscription_expires_at = Some(exp);
        }
    }
    if let Some(r) = renew.and_then(parse_optional_bool) {
        acc.subscription_renew = Some(r);
    }
}

fn is_url_on_hosts(url: &str, hosts: &[&str]) -> bool {
    let Some((_, after)) = url.split_once("://") else {
        return false;
    };
    let authority = after.split('/').next().unwrap_or(after);
    let host_part = authority
        .split('?')
        .next()
        .unwrap_or(authority)
        .split('#')
        .next()
        .unwrap_or(authority);
    let host = host_part
        .split(':')
        .next()
        .unwrap_or(host_part)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    hosts
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

fn url_path(url: &str) -> &str {
    let Some((_, after)) = url.split_once("://") else {
        return "";
    };
    match after.split_once('/') {
        Some((_, rest)) => rest,
        None => "",
    }
}

fn pick_page_target(
    targets: &Value,
    home_hosts: &[&str],
    prefer_external: bool,
) -> Option<(String, String)> {
    let arr = targets.as_array()?;
    let pages: Vec<(&str, &str)> = arr
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        .filter_map(|t| {
            let ws = t.get("webSocketDebuggerUrl").and_then(Value::as_str)?;
            let url = t.get("url").and_then(Value::as_str).unwrap_or("");
            Some((ws, url))
        })
        .collect();
    if pages.is_empty() {
        return None;
    }
    if prefer_external && pages.len() > 1 {
        if let Some((ws, url)) = pages.iter().rev().find(|(_, u)| {
            !u.is_empty() && !u.starts_with("about:") && !is_url_on_hosts(u, home_hosts)
        }) {
            return Some(((*ws).to_string(), (*url).to_string()));
        }
    }
    if let Some((ws, url)) = pages.iter().find(|(_, u)| is_url_on_hosts(u, home_hosts)) {
        return Some(((*ws).to_string(), (*url).to_string()));
    }
    Some((pages[0].0.to_string(), pages[0].1.to_string()))
}

async fn find_cookie_prefix_value(
    browser_cdp: &mut CdpClient,
    domains: &[&str],
    name_prefix: &str,
    strip_prefix: bool,
) -> String {
    let Ok(res) = browser_cdp
        .call(
            "Storage.getCookies",
            serde_json::json!({}),
            Duration::from_secs(10),
        )
        .await
    else {
        return String::new();
    };
    let Some(cookies) = res.get("cookies").and_then(Value::as_array) else {
        return String::new();
    };
    for c in cookies {
        let dom = c
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if !domains
            .iter()
            .any(|d| dom == *d || dom.ends_with(&format!(".{d}")))
        {
            continue;
        }
        let name = c.get("name").and_then(Value::as_str).unwrap_or("");
        if strip_prefix {
            if let Some(uid) = name.strip_prefix(name_prefix) {
                if !uid.is_empty() {
                    return uid.to_string();
                }
            }
        } else if name == name_prefix {
            let val = c.get("value").and_then(Value::as_str).unwrap_or("");
            if !val.is_empty() {
                return val.to_string();
            }
        }
    }
    String::new()
}

async fn find_proton_uid_from_cookies(browser_cdp: &mut CdpClient) -> String {
    find_cookie_prefix_value(browser_cdp, &["proton.me", "protonvpn.com"], "AUTH-", true).await
}

fn provider_home_hosts(provider: &str) -> &'static [&'static str] {
    match provider {
        "surfshark" => &["my.surfshark.com"],
        _ => &["account.protonvpn.com", "account.proton.me"],
    }
}

fn provider_title(provider: &str) -> &'static str {
    match provider {
        "surfshark" => "Surfshark",
        "proton" => "Proton VPN",
        _ => "VPN",
    }
}

fn provider_preflight_host(provider: &str) -> &'static str {
    match provider {
        "surfshark" => "my.surfshark.com",
        _ => "account.protonvpn.com",
    }
}

enum SilentOp {
    Sync,
    Generate {
        count: usize,
        countries: Vec<String>,
        keepalive: Option<i32>,
    },
    RevokeKeys {
        key_ids: Vec<String>,
    },
}

struct SilentOpOutcome {
    ok: bool,
    needs_reauth: bool,
    proxy_error: bool,
    error: String,
    added_files: Vec<String>,
    revoked_keys: usize,
    errors: Vec<String>,
}

struct ProfileGuard {
    active: Arc<Mutex<HashSet<String>>>,
    vid: String,
}

impl Drop for ProfileGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.active.lock() {
            g.remove(&self.vid);
        }
    }
}

fn copy_dir_or_move(src: &Path, dst: &Path) -> Result<(), String> {
    if src == dst {
        return Ok(());
    }
    if dst.exists() {
        let _ = fs::remove_dir_all(dst);
    }
    if fs::rename(src, dst).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
        }
        return Ok(());
    }
    // Cross-device fallback: recursive copy then remove source.
    fn rec_copy(from: &Path, to: &Path) -> std::io::Result<()> {
        fs::create_dir_all(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let dest_path = to.join(entry.file_name());
            if ty.is_dir() {
                rec_copy(&entry.path(), &dest_path)?;
            } else if ty.is_file() {
                fs::copy(entry.path(), dest_path)?;
            }
        }
        Ok(())
    }
    rec_copy(src, dst).map_err(|e| format!("Failed saving VPN browser profile: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o700));
    }
    let _ = fs::remove_dir_all(src);
    Ok(())
}

/// Manages Surfshark and Proton VPN accounts, persistent browser profiles, and `.conf` links.
pub struct VpnManager {
    vpn_dir: PathBuf,
    controller: Arc<AsyncMutex<ManagedController>>,
    store: Mutex<VpnStoreState>,
    active_profiles: Arc<Mutex<HashSet<String>>>,
    refresh_sem: Arc<Semaphore>,
    sessions: Mutex<HashMap<String, ConnectSessionPublic>>,
    cancels: Mutex<HashMap<String, oneshot::Sender<()>>>,
}

impl VpnManager {
    pub fn new(vpn_dir: PathBuf, controller: Arc<AsyncMutex<ManagedController>>) -> Arc<Self> {
        let accounts: Vec<VpnAccount> = read_json_file(&vpn_dir.join("accounts.json"));
        let links: HashMap<String, ConfVpnLink> = read_json_file(&vpn_dir.join("conf_links.json"));
        Arc::new(Self {
            vpn_dir,
            controller,
            store: Mutex::new(VpnStoreState { accounts, links }),
            active_profiles: Arc::new(Mutex::new(HashSet::new())),
            refresh_sem: Arc::new(Semaphore::new(2)),
            sessions: Mutex::new(HashMap::new()),
            cancels: Mutex::new(HashMap::new()),
        })
    }

    pub fn login_available() -> bool {
        detect_browser().is_some()
    }

    fn accounts_path(&self) -> PathBuf {
        self.vpn_dir.join("accounts.json")
    }

    fn links_path(&self) -> PathBuf {
        self.vpn_dir.join("conf_links.json")
    }

    fn profiles_root(&self) -> PathBuf {
        self.vpn_dir.join("profiles")
    }

    fn try_lock_profile(&self, vid: &str) -> Option<ProfileGuard> {
        let mut g = self.active_profiles.lock().ok()?;
        if g.contains(vid) {
            return None;
        }
        g.insert(vid.to_string());
        Some(ProfileGuard {
            active: Arc::clone(&self.active_profiles),
            vid: vid.to_string(),
        })
    }

    fn has_profile(&self, vid: &str) -> bool {
        profile_dir_for(&self.profiles_root(), vid)
            .map(|p| p.is_dir())
            .unwrap_or(false)
    }

    fn delete_profile_dir(&self, vid: &str) {
        if let Ok(p) = profile_dir_for(&self.profiles_root(), vid) {
            if p.exists() {
                let _ = fs::remove_dir_all(&p);
            }
        }
    }

    fn persist_accounts(&self, accounts: &[VpnAccount]) -> Result<(), String> {
        write_json_atomic(&self.accounts_path(), &accounts)
    }

    fn persist_links(&self, links: &HashMap<String, ConfVpnLink>) -> Result<(), String> {
        write_json_atomic(&self.links_path(), links)
    }

    pub(crate) fn get_account(&self, vid: &str) -> Option<VpnAccount> {
        self.store
            .lock()
            .ok()?
            .accounts
            .iter()
            .find(|a| a.id == vid)
            .cloned()
    }

    pub fn unlink_conf(&self, filename: &str) {
        if let Ok(mut g) = self.store.lock() {
            if g.links.remove(filename).is_some() {
                let _ = self.persist_links(&g.links);
            }
        }
    }

    pub fn list_public_snapshot(
        &self,
        live_tunnels: &[LiveTunnelInfo],
        exit_ips: &HashMap<u16, String>,
        conf_files: &[String],
    ) -> (Vec<VpnAccountPublic>, HashMap<String, ConfLinkPublic>) {
        let now = now_epoch().max(0) as u64;
        let conf_set: HashSet<&str> = conf_files.iter().map(String::as_str).collect();
        let mut tunnel_healthy: HashMap<&str, bool> = HashMap::new();
        for t in live_tunnels {
            let probed_ok = exit_ips
                .get(&t.port)
                .map(|ip| !ip.is_empty() && ip != "FAIL")
                .unwrap_or(false);
            let hs_ok =
                t.last_handshake_epoch > 0 && now.saturating_sub(t.last_handshake_epoch) <= 180;
            tunnel_healthy.insert(t.name.as_str(), probed_ok || hs_ok);
        }

        let (accounts, links) = match self.store.lock() {
            Ok(g) => (g.accounts.clone(), g.links.clone()),
            Err(_) => return (Vec::new(), HashMap::new()),
        };

        let mut labels_by_id: HashMap<&str, &str> = HashMap::new();
        for a in &accounts {
            labels_by_id.insert(a.id.as_str(), a.label.as_str());
        }

        let mut conf_counts: HashMap<String, usize> = HashMap::new();
        let mut healthy_counts: HashMap<String, usize> = HashMap::new();
        let mut conf_links_pub: HashMap<String, ConfLinkPublic> = HashMap::new();

        for (fname, link) in &links {
            if !conf_set.contains(fname.as_str()) {
                continue;
            }
            *conf_counts.entry(link.vpn_account_id.clone()).or_insert(0) += 1;
            let stem = fname.strip_suffix(".conf").unwrap_or(fname);
            if tunnel_healthy.get(stem).copied().unwrap_or(false) {
                *healthy_counts
                    .entry(link.vpn_account_id.clone())
                    .or_insert(0) += 1;
            }
            let lbl = labels_by_id
                .get(link.vpn_account_id.as_str())
                .copied()
                .unwrap_or(&link.vpn_account_id)
                .to_string();
            conf_links_pub.insert(
                fname.clone(),
                ConfLinkPublic {
                    vpn_account_id: link.vpn_account_id.clone(),
                    provider: link.provider.clone(),
                    label: lbl,
                },
            );
        }

        let pub_accounts: Vec<VpnAccountPublic> = accounts
            .into_iter()
            .map(|a| {
                let conf_count = conf_counts.get(&a.id).copied().unwrap_or(0);
                let healthy_conf_count = healthy_counts.get(&a.id).copied().unwrap_or(0);
                let has_profile = self.has_profile(&a.id);
                let recommended_limit = compute_recommended_limit(&a.provider, a.max_connections);
                VpnAccountPublic {
                    id: a.id,
                    provider: a.provider,
                    label: a.label,
                    account_email: a.account_email,
                    plan: a.plan,
                    max_connections: a.max_connections,
                    recommended_limit,
                    max_tier: a.max_tier,
                    max_keys: a.max_keys,
                    remote_keys_count: a.remote_keys_count,
                    available_countries: a.available_countries,
                    conf_count,
                    healthy_conf_count,
                    has_profile,
                    proxy: public_proxy(&a.proxy),
                    proxy_error: a.proxy_error,
                    subscription_expires_at: a.subscription_expires_at,
                    subscription_renew: a.subscription_renew,
                    subscription_delinquent: a.subscription_delinquent,
                    subscription_expires_manual: a.subscription_expires_manual,
                    subscription_note: a.subscription_note,
                    status: a.status,
                    last_error: a.last_error,
                    created_at: a.created_at,
                    updated_at: a.updated_at,
                }
            })
            .collect();

        (pub_accounts, conf_links_pub)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn upsert_from_login(
        &self,
        provider: &str,
        label: &str,
        account_id: &str,
        login_info: &Value,
        uid: &str,
        app_version: &str,
        api_origin: &str,
        proxy: Option<UpstreamProxy>,
        set_proxy: bool,
    ) -> Result<VpnAccount, String> {
        let prov = provider.trim().to_ascii_lowercase();
        if !SUPPORTED_VPN_PROVIDERS.contains(&prov.as_str()) {
            return Err(format!("Unsupported VPN provider: {provider}"));
        }
        let avail_countries = extract_available_countries(login_info);
        let now = now_epoch();

        let (
            email,
            plan,
            max_conn,
            max_tier,
            max_keys,
            remote_keys,
            exp_val,
            renew_val,
            delinq,
            grace_val,
        ) = if prov == "surfshark" {
            let sub = extract_surfshark_subscription(
                login_info.get("subscription"),
                login_info.get("me"),
            );
            let em = login_info
                .get("email")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or(sub.email);
            let pl = if sub.plan.is_empty() {
                "Unlimited".to_string()
            } else {
                sub.plan
            };
            let rk = login_info.get("count").and_then(Value::as_u64).unwrap_or(0) as usize;
            (
                em,
                pl,
                SURFSHARK_RECOMMENDED_MAX,
                0i64,
                SURFSHARK_MAX_KEYS,
                rk,
                sub.subscription_expires_at.map(Value::from),
                sub.subscription_renew.map(Value::from),
                None,
                None,
            )
        } else {
            let em = login_info
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let pl = login_info
                .get("planTitle")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mc = login_info
                .get("maxConnect")
                .and_then(Value::as_u64)
                .unwrap_or(PROTON_DEFAULT_PLUS_MAX as u64) as usize;
            let mt = login_info
                .get("maxTier")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let rk = login_info
                .get("certsCount")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            (
                em,
                pl,
                mc.max(1),
                mt,
                50usize,
                rk,
                login_info.get("subscriptionExpiresAt").cloned(),
                login_info.get("subscriptionRenew").cloned(),
                login_info
                    .get("subscriptionDelinquent")
                    .and_then(Value::as_i64),
                login_info.get("subscriptionGraceEnd").cloned(),
            )
        };

        let mut g = self
            .store
            .lock()
            .map_err(|_| "VPN store lock poisoned".to_string())?;
        let target_idx = if !account_id.is_empty() {
            g.accounts.iter().position(|a| a.id == account_id)
        } else if !email.is_empty() {
            g.accounts
                .iter()
                .position(|a| a.provider == prov && a.account_email.eq_ignore_ascii_case(&email))
        } else {
            None
        };

        let saved = if let Some(idx) = target_idx {
            let acc = &mut g.accounts[idx];
            if !label.trim().is_empty() {
                acc.label = label.trim().chars().take(120).collect();
            }
            if !email.is_empty() {
                acc.account_email = email;
            }
            if !plan.is_empty() {
                acc.plan = plan;
            }
            if max_conn > 0 {
                acc.max_connections = max_conn;
            }
            if max_tier >= 0 {
                acc.max_tier = max_tier;
            }
            acc.max_keys = max_keys;
            acc.remote_keys_count = remote_keys;
            if !avail_countries.is_empty() {
                acc.available_countries = avail_countries;
            }
            if prov == "proton" {
                if !uid.is_empty() {
                    acc.x_pm_uid = uid.to_string();
                }
                if !app_version.is_empty() {
                    acc.x_pm_appversion = app_version.to_string();
                }
                if !api_origin.is_empty() {
                    acc.api_origin = api_origin.to_string();
                }
            }
            apply_auto_subscription(
                acc,
                exp_val.as_ref(),
                renew_val.as_ref(),
                delinq,
                grace_val.as_ref(),
            );
            if set_proxy {
                acc.proxy = proxy;
                acc.proxy_error = false;
            } else if acc.proxy.is_none() || acc.proxy == proxy {
                acc.proxy_error = false;
            }
            acc.status = "connected".to_string();
            acc.last_error.clear();
            acc.updated_at = now;
            acc.clone()
        } else {
            let id = format!("vpn_{}", random_hex(5)?);
            let default_label = format!(
                "{} {}",
                provider_title(&prov),
                if email.is_empty() {
                    id.clone()
                } else {
                    email.clone()
                }
            );
            let mut acc = VpnAccount {
                id,
                provider: prov.clone(),
                label: if label.trim().is_empty() {
                    default_label
                } else {
                    label.trim().chars().take(120).collect()
                },
                account_email: email,
                plan,
                max_connections: max_conn,
                max_tier,
                max_keys,
                remote_keys_count: remote_keys,
                available_countries: avail_countries,
                x_pm_uid: if prov == "proton" {
                    uid.to_string()
                } else {
                    String::new()
                },
                x_pm_appversion: if prov == "proton" {
                    app_version.to_string()
                } else {
                    String::new()
                },
                api_origin: if prov == "proton" {
                    if api_origin.is_empty() {
                        PROTON_DEFAULT_API_ORIGIN.to_string()
                    } else {
                        api_origin.to_string()
                    }
                } else {
                    String::new()
                },
                proxy: if set_proxy { proxy } else { None },
                proxy_error: false,
                status: "connected".to_string(),
                last_error: String::new(),
                created_at: now,
                updated_at: now,
                ..Default::default()
            };
            apply_auto_subscription(
                &mut acc,
                exp_val.as_ref(),
                renew_val.as_ref(),
                delinq,
                grace_val.as_ref(),
            );
            g.accounts.push(acc.clone());
            acc
        };
        self.persist_accounts(&g.accounts)?;
        Ok(saved)
    }

    fn update_account_countries(&self, vid: &str, raw_countries: Vec<String>) {
        let norm = normalize_available_countries(raw_countries);
        if norm.is_empty() {
            return;
        }
        if let Ok(mut g) = self.store.lock() {
            if let Some(acc) = g.accounts.iter_mut().find(|a| a.id == vid) {
                if acc.available_countries != norm {
                    acc.available_countries = norm;
                    acc.updated_at = now_epoch();
                    let _ = self.persist_accounts(&g.accounts);
                }
            }
        }
    }

    fn update_account_status(
        &self,
        vid: &str,
        status: Option<&str>,
        proxy_error: Option<bool>,
        last_error: Option<&str>,
        remote_keys_count: Option<usize>,
    ) {
        if let Ok(mut g) = self.store.lock() {
            if let Some(acc) = g.accounts.iter_mut().find(|a| a.id == vid) {
                if let Some(st) = status {
                    acc.status = st.to_string();
                }
                if let Some(pe) = proxy_error {
                    acc.proxy_error = pe;
                }
                if let Some(err) = last_error {
                    acc.last_error = err.chars().take(300).collect();
                }
                if let Some(rk) = remote_keys_count {
                    acc.remote_keys_count = rk;
                }
                acc.updated_at = now_epoch();
                let _ = self.persist_accounts(&g.accounts);
            }
        }
    }

    pub fn patch_account(&self, vid: &str, req: PatchAccountRequest) -> Result<VpnAccount, String> {
        let mut g = self
            .store
            .lock()
            .map_err(|_| "VPN store lock poisoned".to_string())?;
        let Some(acc) = g.accounts.iter_mut().find(|a| a.id == vid) else {
            return Err("VPN account not found".to_string());
        };
        if let Some(lbl) = req.label {
            let trimmed = lbl.trim();
            if !trimmed.is_empty() {
                acc.label = trimmed.chars().take(120).collect();
            }
        }
        if req.clear_subscription_expires_at {
            acc.subscription_expires_at = None;
            acc.subscription_expires_manual = false;
        } else if let Some(exp_val) = req.subscription_expires_at {
            if exp_val.is_null() || exp_val.as_str() == Some("") {
                acc.subscription_expires_at = None;
                acc.subscription_expires_manual = false;
            } else {
                let ts = parse_subscription_expiry(&exp_val)
                    .ok_or_else(|| "Invalid subscription expiration date".to_string())?;
                acc.subscription_expires_at = Some(ts);
                acc.subscription_expires_manual = true;
            }
        }
        if let Some(note) = req.subscription_note {
            acc.subscription_note = note.trim().chars().take(240).collect();
        }
        if req.clear_proxy {
            acc.proxy = None;
            acc.proxy_error = false;
            acc.last_error.clear();
        } else if let Some(srv) = req.proxy_server {
            let trimmed = srv.trim();
            if !trimmed.is_empty() {
                let keep_pass = req
                    .proxy_pass
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .or_else(|| {
                        acc.proxy
                            .as_ref()
                            .filter(|old| old.clean_server() == trimmed)
                            .map(|old| old.password.as_str())
                    });
                let parsed = UpstreamProxy::parse(trimmed, req.proxy_user.as_deref(), keep_pass)?;
                acc.proxy = Some(parsed);
                acc.proxy_error = false;
                acc.last_error.clear();
            }
        }
        acc.updated_at = now_epoch();
        let out = acc.clone();
        self.persist_accounts(&g.accounts)?;
        Ok(out)
    }

    pub fn get_connect_status(&self, session_id: &str) -> Option<ConnectSessionPublic> {
        self.sessions.lock().ok()?.get(session_id).cloned()
    }

    pub fn cancel_connect(&self, session_id: &str) -> bool {
        let tx = self
            .cancels
            .lock()
            .ok()
            .and_then(|mut m| m.remove(session_id));
        if let Some(sender) = tx {
            let _ = sender.send(());
            if let Ok(mut sm) = self.sessions.lock() {
                if let Some(s) = sm.get_mut(session_id) {
                    if matches!(
                        s.status.as_str(),
                        "starting" | "waiting_login" | "provisioning"
                    ) {
                        s.status = "cancelled".to_string();
                        s.message = "Cancelled VPN login".to_string();
                    }
                }
            }
            return true;
        }
        false
    }

    pub fn cancel_all_sessions(&self) {
        let senders: Vec<oneshot::Sender<()>> = self
            .cancels
            .lock()
            .map(|mut m| m.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        for tx in senders {
            let _ = tx.send(());
        }
    }

    fn set_session_state<F: FnOnce(&mut ConnectSessionPublic)>(&self, sid: &str, f: F) {
        if let Ok(mut sm) = self.sessions.lock() {
            if let Some(s) = sm.get_mut(sid) {
                f(s);
            }
        }
    }

    pub async fn start_connect(
        self: &Arc<Self>,
        req: ConnectRequest,
    ) -> Result<ConnectSessionPublic, String> {
        let prov = req.provider.trim().to_ascii_lowercase();
        if !SUPPORTED_VPN_PROVIDERS.contains(&prov.as_str()) {
            return Err(format!("Unsupported VPN provider: {}", req.provider));
        }

        let existing = if !req.account_id.is_empty() {
            let acc = self
                .get_account(&req.account_id)
                .ok_or_else(|| "VPN account not found".to_string())?;
            if acc.provider != prov {
                return Err("Provider mismatch for existing VPN account".to_string());
            }
            Some(acc)
        } else {
            None
        };

        let mode = if req.proxy_mode.is_empty() {
            if !req.proxy_server.trim().is_empty() {
                "proxy"
            } else if existing.as_ref().and_then(|a| a.proxy.as_ref()).is_some() {
                "account"
            } else {
                "default"
            }
        } else {
            req.proxy_mode.as_str()
        };

        let (effective_proxy, set_proxy) = match mode {
            "account" => {
                let p = existing
                    .as_ref()
                    .and_then(|a| a.proxy.clone())
                    .ok_or_else(|| "Selected VPN account has no saved proxy".to_string())?;
                (Some(p), false)
            }
            "proxy" => {
                let pass_ov = if !req.proxy_pass.is_empty() {
                    Some(req.proxy_pass.as_str())
                } else {
                    existing
                        .as_ref()
                        .and_then(|a| a.proxy.as_ref())
                        .filter(|old| old.clean_server() == req.proxy_server.trim())
                        .map(|old| old.password.as_str())
                };
                let parsed = UpstreamProxy::parse(
                    &req.proxy_server,
                    Some(req.proxy_user.as_str()),
                    pass_ov,
                )?;
                (Some(parsed), req.save_proxy)
            }
            _ => {
                let clear = existing.as_ref().and_then(|a| a.proxy.as_ref()).is_some()
                    && req.save_proxy
                    && req.proxy_mode == "default";
                (None, clear)
            }
        };

        if let Some(ref px) = effective_proxy {
            preflight_proxy(
                px,
                provider_preflight_host(&prov),
                443,
                Duration::from_secs(6),
            )
            .await?;
        }

        let browser_path = detect_browser().ok_or_else(|| {
            "Chrome, Chromium, Brave, or Microsoft Edge was not found on this machine".to_string()
        })?;

        // Cancel any previous interactive login session so only one visible Chrome runs at a time.
        self.cancel_all_sessions();

        let sid = format!("sess_{}", random_hex(6)?);
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let title = provider_title(&prov);
        let public = ConnectSessionPublic {
            session_id: sid.clone(),
            provider: prov.clone(),
            status: "starting".to_string(),
            message: format!("Opening browser to sign in to {title}..."),
            vpn_account_id: existing.as_ref().map(|a| a.id.clone()),
            label: if req.label.trim().is_empty() {
                title.to_string()
            } else {
                req.label.trim().to_string()
            },
            auto_count: req.auto_count,
            ..Default::default()
        };

        if let Ok(mut sm) = self.sessions.lock() {
            // Keep session history small.
            if sm.len() > 20 {
                let stale: Vec<String> = sm
                    .iter()
                    .filter(|(_, v)| {
                        !matches!(
                            v.status.as_str(),
                            "starting" | "waiting_login" | "provisioning"
                        )
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in stale {
                    sm.remove(&k);
                }
            }
            sm.insert(sid.clone(), public.clone());
        }
        if let Ok(mut cm) = self.cancels.lock() {
            cm.insert(sid.clone(), cancel_tx);
        }

        let mgr = Arc::clone(self);
        let sid_bg = sid.clone();
        let countries = normalize_countries(&req.countries);
        let timeout_secs = if req.timeout_secs == 0 {
            300
        } else {
            req.timeout_secs.clamp(60, 900)
        };
        tokio::spawn(async move {
            mgr.run_connect_session(
                sid_bg,
                browser_path,
                prov,
                req.label,
                req.account_id,
                req.auto_count,
                countries,
                req.keepalive,
                timeout_secs,
                effective_proxy,
                set_proxy,
                cancel_rx,
            )
            .await;
        });

        Ok(public)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_connect_session(
        self: Arc<Self>,
        sid: String,
        browser_path: PathBuf,
        provider: String,
        label: String,
        existing_account_id: String,
        auto_count: usize,
        countries: Vec<String>,
        keepalive: Option<i32>,
        timeout_secs: u64,
        effective_proxy: Option<UpstreamProxy>,
        set_proxy: bool,
        mut cancel_rx: oneshot::Receiver<()>,
    ) {
        let title = provider_title(&provider);
        let home_hosts = provider_home_hosts(&provider);
        let start_url = match provider.as_str() {
            "surfshark" => SURFSHARK_START_URL,
            _ => PROTON_START_URL,
        };

        let profiles_root = self.profiles_root();
        let _ = fs::create_dir_all(&profiles_root);
        let mut _profile_guard: Option<ProfileGuard> = None;
        let mut using_existing_profile = false;
        let profile_dir = if !existing_account_id.is_empty() {
            match profile_dir_for(&profiles_root, &existing_account_id) {
                Ok(p) if p.is_dir() => {
                    if let Some(g) = self.try_lock_profile(&existing_account_id) {
                        _profile_guard = Some(g);
                        using_existing_profile = true;
                        p
                    } else {
                        profiles_root.join(format!(
                            ".tmp-{}-{}",
                            provider,
                            random_hex(5).unwrap_or_else(|_| "0".to_string())
                        ))
                    }
                }
                _ => profiles_root.join(format!(
                    ".tmp-{}-{}",
                    provider,
                    random_hex(5).unwrap_or_else(|_| "0".to_string())
                )),
            }
        } else {
            profiles_root.join(format!(
                ".tmp-{}-{}",
                provider,
                random_hex(5).unwrap_or_else(|_| "0".to_string())
            ))
        };

        let mut relay: Option<LocalProxyRelay> = None;
        if let Some(ref px) = effective_proxy {
            match LocalProxyRelay::start(px.clone()).await {
                Ok(r) => relay = Some(r),
                Err(e) => {
                    self.set_session_state(&sid, |s| {
                        s.status = "failed".to_string();
                        s.error = Some(e.clone());
                        s.message = e;
                    });
                    if let Ok(mut cm) = self.cancels.lock() {
                        cm.remove(&sid);
                    }
                    return;
                }
            }
        }

        let port = match allocate_ephemeral_port() {
            Ok(p) => p,
            Err(e) => {
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                self.set_session_state(&sid, |s| {
                    s.status = "failed".to_string();
                    s.error = Some(e.clone());
                    s.message = e;
                });
                if let Ok(mut cm) = self.cancels.lock() {
                    cm.remove(&sid);
                }
                return;
            }
        };

        let mut child: BrowserChild = match launch_browser(
            &browser_path,
            port,
            &profile_dir,
            start_url,
            false,
            relay.as_ref().map(|r| r.local_url.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                if !using_existing_profile {
                    let _ = fs::remove_dir_all(&profile_dir);
                }
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                self.set_session_state(&sid, |s| {
                    s.status = "failed".to_string();
                    s.error = Some(e.clone());
                    s.message = e;
                });
                if let Ok(mut cm) = self.cancels.lock() {
                    cm.remove(&sid);
                }
                return;
            }
        };

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut browser_ws: Option<String> = None;
        let mut page_ws: Option<String> = None;
        let mut cancelled = false;

        while Instant::now() < deadline {
            if cancel_rx.try_recv().is_ok() {
                cancelled = true;
                break;
            }
            if !child.is_running() {
                self.set_session_state(&sid, |s| {
                    s.status = "failed".to_string();
                    let msg = "Browser window closed before sign-in finished".to_string();
                    s.error = Some(msg.clone());
                    s.message = msg;
                });
                if !using_existing_profile {
                    let _ = fs::remove_dir_all(&profile_dir);
                }
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                if let Ok(mut cm) = self.cancels.lock() {
                    cm.remove(&sid);
                }
                return;
            }
            if browser_ws.is_none() {
                if let Ok(ver) =
                    cdp_http_get_json(port, "/json/version", Duration::from_millis(1500)).await
                {
                    browser_ws = ver
                        .get("webSocketDebuggerUrl")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                }
            }
            if browser_ws.is_some() && page_ws.is_none() {
                if let Ok(targets) =
                    cdp_http_get_json(port, "/json/list", Duration::from_millis(1500)).await
                {
                    if let Some((ws, _)) = pick_page_target(&targets, home_hosts, false) {
                        page_ws = Some(ws);
                    }
                }
            }
            if browser_ws.is_some() && page_ws.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(350)).await;
        }

        if cancelled || browser_ws.is_none() || page_ws.is_none() {
            graceful_close(None, &mut child).await;
            if using_existing_profile {
                prune_profile_dir(&profile_dir);
            } else {
                let _ = fs::remove_dir_all(&profile_dir);
            }
            if let Some(r) = relay {
                r.shutdown().await;
            }
            if !cancelled {
                self.set_session_state(&sid, |s| {
                    s.status = "failed".to_string();
                    let msg = format!("Browser startup timed out after {timeout_secs}s");
                    s.error = Some(msg.clone());
                    s.message = msg;
                });
            }
            if let Ok(mut cm) = self.cancels.lock() {
                cm.remove(&sid);
            }
            return;
        }

        let mut browser_cdp =
            CdpClient::connect(browser_ws.as_deref().unwrap(), Duration::from_secs(10))
                .await
                .ok();
        let mut current_page_ws = page_ws.unwrap();
        let mut page_cdp = CdpClient::connect(&current_page_ws, Duration::from_secs(10))
            .await
            .ok();

        self.set_session_state(&sid, |s| {
            s.status = "waiting_login".to_string();
            s.message = format!("Browser window opened. Please sign in to {title}...");
        });

        let mut login_info: Option<Value> = None;
        let mut captured_uid = String::new();
        let mut captured_appver = String::new();
        let mut captured_origin = match provider.as_str() {
            "proton" => PROTON_DEFAULT_API_ORIGIN.to_string(),
            _ => String::new(),
        };

        let mut closed_early = false;
        while Instant::now() < deadline {
            if cancel_rx.try_recv().is_ok() {
                cancelled = true;
                break;
            }
            if !child.is_running() {
                closed_early = true;
                break;
            }

            let mut cur_url = String::new();
            if let Ok(targets) =
                cdp_http_get_json(port, "/json/list", Duration::from_millis(1500)).await
            {
                if let Some((next_ws, next_url)) = pick_page_target(&targets, home_hosts, true) {
                    cur_url = next_url;
                    if next_ws != current_page_ws || page_cdp.is_none() {
                        current_page_ws = next_ws;
                        page_cdp = CdpClient::connect(&current_page_ws, Duration::from_secs(10))
                            .await
                            .ok();
                    }
                }
            }

            let on_home = is_url_on_hosts(&cur_url, home_hosts);
            let path = url_path(&cur_url);
            let on_auth =
                path.starts_with("auth") || path.starts_with("login") || path.contains("/login");

            if on_home && !on_auth {
                if let Some(ref mut pcdp) = page_cdp {
                    if provider == "surfshark" {
                        if let Ok(check) = pcdp
                            .eval_js(SURFSHARK_CHECK_LOGIN_JS, Duration::from_secs(25))
                            .await
                        {
                            if check.get("loggedIn").and_then(Value::as_bool) == Some(true) {
                                login_info = Some(check);
                                break;
                            }
                        }
                    } else {
                        if captured_uid.is_empty() {
                            if let Some(ref mut bcdp) = browser_cdp {
                                captured_uid = find_proton_uid_from_cookies(bcdp).await;
                            }
                        }
                        let js = build_proton_check_js(&captured_uid, &captured_appver);
                        if let Ok(check) = pcdp.eval_js(&js, Duration::from_secs(25)).await {
                            if check.get("loggedIn").and_then(Value::as_bool) == Some(true) {
                                if let Some(u) = check.get("uid").and_then(Value::as_str) {
                                    captured_uid = u.to_string();
                                }
                                if let Some(av) = check.get("appVersion").and_then(Value::as_str) {
                                    captured_appver = av.to_string();
                                }
                                if let Some(ao) = check.get("apiOrigin").and_then(Value::as_str) {
                                    captured_origin = ao.to_string();
                                }
                                login_info = Some(check);
                                break;
                            }
                        }
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(1500)).await;
        }

        let mut persist_vid = String::new();
        if cancelled {
            // Leave status set to cancelled.
        } else if closed_early {
            self.set_session_state(&sid, |s| {
                s.status = "failed".to_string();
                let msg = "Browser window closed before sign-in finished".to_string();
                s.error = Some(msg.clone());
                s.message = msg;
            });
        } else if let Some(info) = login_info {
            self.set_session_state(&sid, |s| {
                s.status = "provisioning".to_string();
                s.message = if auto_count > 0 {
                    format!(
                        "Signed in to {title}. Saving session and generating WireGuard configs..."
                    )
                } else {
                    format!("Signed in to {title}. Saving account...")
                };
            });

            match self.upsert_from_login(
                &provider,
                &label,
                &existing_account_id,
                &info,
                &captured_uid,
                &captured_appver,
                &captured_origin,
                effective_proxy.clone(),
                set_proxy,
            ) {
                Ok(saved) => {
                    persist_vid = saved.id.clone();
                    self.set_session_state(&sid, |s| {
                        s.vpn_account_id = Some(saved.id.clone());
                        s.label = saved.label.clone();
                    });

                    let mut added_files = Vec::new();
                    let mut errs = Vec::new();
                    let mut reloaded = false;
                    let mut prov_err: Option<String> = None;

                    if auto_count > 0 {
                        if let Some(ref mut pcdp) = page_cdp {
                            match self
                                .provision_in_page(
                                    &saved,
                                    pcdp,
                                    auto_count,
                                    &countries,
                                    keepalive,
                                    &captured_uid,
                                    &captured_appver,
                                )
                                .await
                            {
                                Ok((files, e_list, did_reload)) => {
                                    added_files = files;
                                    errs = e_list;
                                    reloaded = did_reload;
                                }
                                Err(e) => {
                                    self.update_account_status(
                                        &saved.id,
                                        None,
                                        None,
                                        Some(&e),
                                        None,
                                    );
                                    prov_err = Some(e);
                                }
                            }
                        } else {
                            prov_err =
                                Some("Lost browser tab before generating configs".to_string());
                        }
                    }

                    if let Some(err_msg) = prov_err {
                        self.set_session_state(&sid, |s| {
                            s.status = "failed".to_string();
                            let full =
                                format!("Account saved, but generating configs failed: {err_msg}");
                            s.error = Some(full.clone());
                            s.message = full;
                        });
                    } else {
                        let added_n = added_files.len();
                        let msg = if added_n > 0 {
                            format!(
                                "Connected {} and generated {} config file(s)",
                                saved.label, added_n
                            )
                        } else {
                            format!("Connected {}", saved.label)
                        };
                        self.set_session_state(&sid, |s| {
                            s.status = "succeeded".to_string();
                            s.added_count = added_n;
                            s.reloaded = reloaded;
                            s.errors = errs;
                            s.message = msg;
                        });
                    }
                }
                Err(e) => {
                    self.set_session_state(&sid, |s| {
                        s.status = "failed".to_string();
                        s.error = Some(e.clone());
                        s.message = e;
                    });
                }
            }
        } else {
            self.set_session_state(&sid, |s| {
                s.status = "failed".to_string();
                let msg = format!("{title} sign-in timed out after {timeout_secs}s");
                s.error = Some(msg.clone());
                s.message = msg;
            });
        }

        drop(page_cdp);
        graceful_close(browser_cdp, &mut child).await;
        if let Some(r) = relay {
            r.shutdown().await;
        }

        if using_existing_profile {
            prune_profile_dir(&profile_dir);
        } else if !persist_vid.is_empty() {
            prune_profile_dir(&profile_dir);
            if let Ok(target_dir) = profile_dir_for(&profiles_root, &persist_vid) {
                let _ = copy_dir_or_move(&profile_dir, &target_dir);
            } else {
                let _ = fs::remove_dir_all(&profile_dir);
            }
        } else {
            let _ = fs::remove_dir_all(&profile_dir);
        }

        if let Ok(mut cm) = self.cancels.lock() {
            cm.remove(&sid);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn provision_in_page(
        &self,
        acc: &VpnAccount,
        page_cdp: &mut CdpClient,
        count: usize,
        countries: &[String],
        keepalive: Option<i32>,
        proton_uid: &str,
        proton_appver: &str,
    ) -> Result<(Vec<String>, Vec<String>, bool), String> {
        let existing_endpoints = {
            let ctrl = self.controller.lock().await;
            ctrl.collect_existing_endpoints()
        };
        let mut added_files = Vec::new();
        let mut errors = Vec::new();

        if acc.provider == "surfshark" {
            let n = count.clamp(1, SURFSHARK_MAX_BATCH);
            let ka = keepalive.unwrap_or(0);
            let cl_val = page_cdp
                .eval_js(SURFSHARK_FETCH_CLUSTERS_JS, Duration::from_secs(30))
                .await?;
            if cl_val.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(cl_val
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Failed to load Surfshark server list")
                    .to_string());
            }
            let clusters: Vec<SurfsharkCluster> = cl_val
                .get("clusters")
                .cloned()
                .ok_or_else(|| "Missing Surfshark clusters".to_string())
                .and_then(|v| {
                    serde_json::from_value(v)
                        .map_err(|e| format!("Invalid Surfshark cluster list: {e}"))
                })?;
            self.update_account_countries(
                &acc.id,
                clusters
                    .iter()
                    .filter(|c| {
                        !c.pub_key.trim().is_empty() && !c.connection_name.trim().is_empty()
                    })
                    .map(|c| c.country_code.clone())
                    .collect(),
            );

            let mut planned =
                plan_surfshark_endpoints(&clusters, n, countries, &existing_endpoints, None)?;
            if planned.len() < n {
                let target_cc = normalize_countries(countries);
                let mut hosts: Vec<String> = clusters
                    .iter()
                    .filter(|c| target_cc.contains(&c.country_code.to_ascii_uppercase()))
                    .map(|c| c.connection_name.clone())
                    .collect();
                hosts.sort();
                hosts.dedup();
                if !hosts.is_empty() {
                    let doh_js = build_surfshark_doh_expand_js(&hosts);
                    if let Ok(doh_val) = page_cdp.eval_js(&doh_js, Duration::from_secs(60)).await {
                        if let Some(ips_obj) = doh_val.get("ips").and_then(Value::as_object) {
                            let mut map = HashMap::new();
                            for (h, arr) in ips_obj {
                                let list: Vec<String> = arr
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(Value::as_str)
                                            .map(ToString::to_string)
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                map.insert(h.clone(), list);
                            }
                            if let Ok(expanded) = plan_surfshark_endpoints(
                                &clusters,
                                n,
                                countries,
                                &existing_endpoints,
                                Some(&map),
                            ) {
                                planned = expanded;
                            }
                        }
                    }
                }
            }

            let num_keys = planned.len().div_ceil(SURFSHARK_PER_KEY);
            let suffix: String = acc
                .id
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let prefix = format!("wmux-{suffix}-{}", now_epoch() % 100_000);
            let mut keypairs: Vec<(String, String, String, String)> = Vec::with_capacity(num_keys);
            let mut payload = Vec::with_capacity(num_keys);
            for i in 1..=num_keys {
                let (priv_b64, pub_b64) = generate_x25519_keypair()?;
                let kname = format!("{prefix}-{i:02}");
                payload.push(SurfsharkKeyPayload {
                    name: kname.clone(),
                    pub_key: pub_b64.clone(),
                    manual: true,
                });
                keypairs.push((kname, priv_b64, pub_b64, String::new()));
            }
            let reg_timeout = Duration::from_secs((payload.len() as u64 * 5 + 20).max(45));
            let reg = page_cdp
                .eval_js(&build_surfshark_register_js(&payload), reg_timeout)
                .await?;
            let reg_rows = reg
                .get("registered")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut ok_pubs = HashSet::new();
            let mut id_by_pub = HashMap::new();
            for row in &reg_rows {
                let pubk = row.get("pubKey").and_then(Value::as_str).unwrap_or("");
                let st = row.get("status");
                let ok_status = st
                    .and_then(Value::as_u64)
                    .is_some_and(|c| c == 200 || c == 201)
                    || st.and_then(Value::as_str) == Some("exists");
                if ok_status {
                    ok_pubs.insert(pubk.to_string());
                    id_by_pub.insert(
                        pubk.to_string(),
                        row.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    );
                }
            }
            if ok_pubs.is_empty() {
                return Err(reg
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Surfshark key registration failed")
                    .to_string());
            }
            for kp in &mut keypairs {
                if let Some(id) = id_by_pub.get(&kp.2) {
                    kp.3 = id.clone();
                }
            }
            if let Some(err) = reg.get("error").and_then(Value::as_str) {
                if !err.is_empty() {
                    errors.push(err.to_string());
                }
            }

            let ctrl = self.controller.lock().await;
            let mut existing_files: HashSet<String> = ctrl.list_conf_files().into_iter().collect();
            let mut new_links = Vec::new();
            for (i, item) in planned.iter().enumerate() {
                let kp = &keypairs[i / SURFSHARK_PER_KEY];
                if !ok_pubs.contains(&kp.2) {
                    continue;
                }
                let conf = build_surfshark_conf(
                    &kp.1,
                    &item.pub_key,
                    &item.endpoint,
                    &item.location,
                    &kp.0,
                    ka,
                );
                let fname = make_safe_conf_filename(&item.name, &existing_files);
                match ctrl.save_uploaded_conf(&fname, &conf) {
                    Ok(saved_name) => {
                        existing_files.insert(saved_name.clone());
                        added_files.push(saved_name.clone());
                        new_links.push((
                            saved_name,
                            ConfVpnLink {
                                vpn_account_id: acc.id.clone(),
                                provider: "surfshark".to_string(),
                                key_id: kp.3.clone(),
                                key_name: kp.0.clone(),
                                endpoint: item.endpoint.clone(),
                            },
                        ));
                    }
                    Err(e) => errors.push(e),
                }
            }
            drop(ctrl);

            if !new_links.is_empty() {
                if let Ok(mut g) = self.store.lock() {
                    for (fn_name, link) in new_links {
                        g.links.insert(fn_name, link);
                    }
                    let _ = self.persist_links(&g.links);
                }
            }
            let total_keys = reg
                .get("totalKeys")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            self.update_account_status(
                &acc.id,
                Some("connected"),
                Some(false),
                Some(""),
                total_keys,
            );
        } else {
            let n = count.clamp(1, PROTON_MAX_BATCH);
            let ka = keepalive.unwrap_or(25);
            let uid = if !proton_uid.is_empty() {
                proton_uid
            } else {
                acc.x_pm_uid.as_str()
            };
            let app_ver = if !proton_appver.is_empty() {
                proton_appver
            } else {
                acc.x_pm_appversion.as_str()
            };
            let log_res = page_cdp
                .eval_js(
                    &build_proton_logicals_js(uid, app_ver),
                    Duration::from_secs(45),
                )
                .await?;
            if log_res.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(log_res
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Failed to load Proton servers")
                    .to_string());
            }
            let logicals: Vec<ProtonLogical> = log_res
                .get("logicals")
                .cloned()
                .ok_or_else(|| "Missing Proton logical servers".to_string())
                .and_then(|v| {
                    serde_json::from_value(v)
                        .map_err(|e| format!("Invalid Proton server list: {e}"))
                })?;
            self.update_account_countries(
                &acc.id,
                logicals
                    .iter()
                    .filter(|s| {
                        s.status == 1
                            && s.tier <= acc.max_tier
                            && (s.features & 3) == 0
                            && s.servers.iter().any(|x| {
                                x.status.unwrap_or(1) == 1
                                    && !x.entry_ip.trim().is_empty()
                                    && !x.x25519_public_key.trim().is_empty()
                            })
                    })
                    .map(|s| s.exit_country.clone())
                    .collect(),
            );
            let peers =
                select_proton_servers(&logicals, acc.max_tier, n, countries, &existing_endpoints)?;

            let suffix: String = acc
                .id
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let ts_tag = now_epoch() % 10_000;
            let mut prepared = Vec::with_capacity(peers.len());
            let mut js_items = Vec::with_capacity(peers.len());
            for (idx, peer) in peers.iter().enumerate() {
                let (ed_pub, x_priv) = generate_proton_ed25519_keypair()?;
                let dev_name = format!(
                    "wmux-{suffix}-{}-{ts_tag}-{}",
                    peer.country_code.to_ascii_lowercase(),
                    idx + 1
                );
                let mut features = serde_json::json!({
                    "peerName": peer.name,
                    "peerIp": peer.entry_ip,
                    "peerPublicKey": peer.pub_key,
                    "platform": "Linux",
                });
                if !peer.label.is_empty() {
                    features["Bouncing"] = Value::String(peer.label.clone());
                }
                js_items.push(ProtonRegItem {
                    ed_pub_key: ed_pub,
                    device_name: dev_name.clone(),
                    features,
                });
                prepared.push((peer, x_priv, dev_name));
            }
            let reg_timeout = Duration::from_secs((js_items.len() as u64 * 5 + 20).max(45));
            let reg = page_cdp
                .eval_js(
                    &build_proton_register_js(uid, app_ver, &js_items),
                    reg_timeout,
                )
                .await?;
            let reg_rows = reg
                .get("registered")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut by_dev = HashMap::new();
            for row in &reg_rows {
                if let Some(dn) = row.get("deviceName").and_then(Value::as_str) {
                    by_dev.insert(dn.to_string(), row);
                }
            }

            let ctrl = self.controller.lock().await;
            let mut existing_files: HashSet<String> = ctrl.list_conf_files().into_iter().collect();
            let mut new_links = Vec::new();
            let mut certs_added = 0usize;
            for (peer, x_priv, dev_name) in &prepared {
                let Some(row) = by_dev.get(dev_name) else {
                    continue;
                };
                let st = row.get("status").and_then(Value::as_u64).unwrap_or(0);
                if st != 200 && st != 201 {
                    continue;
                }
                certs_added += 1;
                let conf = build_proton_conf(x_priv, peer, dev_name, ka);
                let key_id = row
                    .get("serialNumber")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| row.get("fingerprint").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string();
                let fname = make_safe_conf_filename(&format!("pt-{}", peer.name), &existing_files);
                match ctrl.save_uploaded_conf(&fname, &conf) {
                    Ok(saved_name) => {
                        existing_files.insert(saved_name.clone());
                        added_files.push(saved_name.clone());
                        new_links.push((
                            saved_name,
                            ConfVpnLink {
                                vpn_account_id: acc.id.clone(),
                                provider: "proton".to_string(),
                                key_id,
                                key_name: dev_name.clone(),
                                endpoint: format!("{}:{WG_PORT}", peer.entry_ip),
                            },
                        ));
                    }
                    Err(e) => errors.push(e),
                }
            }
            drop(ctrl);

            if certs_added == 0 {
                return Err(reg
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Proton certificate registration failed")
                    .to_string());
            }
            if let Some(err) = reg.get("error").and_then(Value::as_str) {
                if !err.is_empty() {
                    errors.push(err.to_string());
                }
            }
            if !new_links.is_empty() {
                if let Ok(mut g) = self.store.lock() {
                    for (fn_name, link) in new_links {
                        g.links.insert(fn_name, link);
                    }
                    let _ = self.persist_links(&g.links);
                }
            }
            self.update_account_status(
                &acc.id,
                Some("connected"),
                Some(false),
                Some(""),
                Some(acc.remote_keys_count + certs_added),
            );
        }

        let reloaded = if !added_files.is_empty() {
            let mut ctrl = self.controller.lock().await;
            match ctrl.reload_if_running().await {
                Ok(r) => r,
                Err(e) => {
                    errors.push(format!("Config reload note: {e}"));
                    false
                }
            }
        } else {
            false
        };

        Ok((added_files, errors, reloaded))
    }

    async fn run_silent_profile_op(&self, vid: &str, op: SilentOp) -> SilentOpOutcome {
        let Some(acc) = self.get_account(vid) else {
            return SilentOpOutcome {
                ok: false,
                needs_reauth: false,
                proxy_error: false,
                error: "VPN account not found".to_string(),
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        };
        let Some(browser_path) = detect_browser() else {
            return SilentOpOutcome {
                ok: false,
                needs_reauth: false,
                proxy_error: false,
                error: "Chrome/Chromium/Edge not found".to_string(),
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        };
        let Ok(profile_dir) = profile_dir_for(&self.profiles_root(), vid) else {
            return SilentOpOutcome {
                ok: false,
                needs_reauth: false,
                proxy_error: false,
                error: "Invalid VPN profile path".to_string(),
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        };
        if !profile_dir.is_dir() {
            let msg = "No saved browser profile, please sign in again".to_string();
            self.update_account_status(vid, Some("needs_reauth"), None, Some(&msg), None);
            return SilentOpOutcome {
                ok: false,
                needs_reauth: true,
                proxy_error: false,
                error: msg,
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        }
        let Some(_guard) = self.try_lock_profile(vid) else {
            return SilentOpOutcome {
                ok: false,
                needs_reauth: false,
                proxy_error: false,
                error: "VPN browser profile is currently busy".to_string(),
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        };
        let Ok(_permit) = self.refresh_sem.acquire().await else {
            return SilentOpOutcome {
                ok: false,
                needs_reauth: false,
                proxy_error: false,
                error: "Refresh queue unavailable".to_string(),
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        };

        let api_origin = if acc.api_origin.is_empty() {
            PROTON_DEFAULT_API_ORIGIN.to_string()
        } else {
            acc.api_origin.trim_end_matches('/').to_string()
        };
        let start_url = match acc.provider.as_str() {
            "surfshark" => SURFSHARK_START_URL.to_string(),
            _ => format!("{api_origin}/downloads"),
        };
        let home_hosts = provider_home_hosts(&acc.provider);
        let title = provider_title(&acc.provider);

        let mut relay: Option<LocalProxyRelay> = None;
        if let Some(ref px) = acc.proxy {
            let target_host = provider_preflight_host(&acc.provider);
            if let Err(e) = preflight_proxy(px, target_host, 443, Duration::from_secs(6)).await {
                self.update_account_status(vid, None, Some(true), Some(&e), None);
                return SilentOpOutcome {
                    ok: false,
                    needs_reauth: false,
                    proxy_error: true,
                    error: e,
                    added_files: Vec::new(),
                    revoked_keys: 0,
                    errors: Vec::new(),
                };
            }
            match LocalProxyRelay::start(px.clone()).await {
                Ok(r) => relay = Some(r),
                Err(e) => {
                    return SilentOpOutcome {
                        ok: false,
                        needs_reauth: false,
                        proxy_error: true,
                        error: e,
                        added_files: Vec::new(),
                        revoked_keys: 0,
                        errors: Vec::new(),
                    };
                }
            }
        }

        let port = match allocate_ephemeral_port() {
            Ok(p) => p,
            Err(e) => {
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                return SilentOpOutcome {
                    ok: false,
                    needs_reauth: false,
                    proxy_error: false,
                    error: e,
                    added_files: Vec::new(),
                    revoked_keys: 0,
                    errors: Vec::new(),
                };
            }
        };

        let mut child = match launch_browser(
            &browser_path,
            port,
            &profile_dir,
            &start_url,
            true,
            relay.as_ref().map(|r| r.local_url.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                if let Some(r) = relay {
                    r.shutdown().await;
                }
                return SilentOpOutcome {
                    ok: false,
                    needs_reauth: false,
                    proxy_error: false,
                    error: e,
                    added_files: Vec::new(),
                    revoked_keys: 0,
                    errors: Vec::new(),
                };
            }
        };

        let boot_deadline = Instant::now() + Duration::from_secs(12);
        let mut browser_ws = None;
        let mut page_ws = None;
        while Instant::now() < boot_deadline {
            if !child.is_running() {
                break;
            }
            if browser_ws.is_none() {
                if let Ok(ver) =
                    cdp_http_get_json(port, "/json/version", Duration::from_millis(1500)).await
                {
                    browser_ws = ver
                        .get("webSocketDebuggerUrl")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                }
            }
            if browser_ws.is_some() && page_ws.is_none() {
                if let Ok(targets) =
                    cdp_http_get_json(port, "/json/list", Duration::from_millis(1500)).await
                {
                    if let Some((ws, _)) = pick_page_target(&targets, home_hosts, false) {
                        page_ws = Some(ws);
                    }
                }
            }
            if browser_ws.is_some() && page_ws.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }

        if browser_ws.is_none() || page_ws.is_none() {
            graceful_close(None, &mut child).await;
            prune_profile_dir(&profile_dir);
            if let Some(r) = relay {
                r.shutdown().await;
            }
            return SilentOpOutcome {
                ok: false,
                needs_reauth: false,
                proxy_error: false,
                error: "Timed out starting headless browser for VPN refresh".to_string(),
                added_files: Vec::new(),
                revoked_keys: 0,
                errors: Vec::new(),
            };
        }

        let mut browser_cdp =
            CdpClient::connect(browser_ws.as_deref().unwrap(), Duration::from_secs(10))
                .await
                .ok();
        let mut current_page_ws = page_ws.unwrap();
        let mut page_cdp = CdpClient::connect(&current_page_ws, Duration::from_secs(12))
            .await
            .ok();

        let poll_start = Instant::now();
        let poll_deadline = poll_start + Duration::from_secs(25);
        let mut login_info: Option<Value> = None;
        let mut login_page_hits = 0usize;
        let mut redirected_to_login = false;
        let mut proxy_failed = false;
        let mut uid = acc.x_pm_uid.clone();
        let mut appver = acc.x_pm_appversion.clone();
        let mut origin = api_origin.clone();

        while Instant::now() < poll_deadline {
            if !child.is_running() {
                break;
            }
            let elapsed = poll_start.elapsed().as_secs_f32();
            if let Ok(targets) =
                cdp_http_get_json(port, "/json/list", Duration::from_millis(1500)).await
            {
                if let Some((next_ws, next_url)) = pick_page_target(&targets, home_hosts, false) {
                    if relay.as_ref().is_some()
                        && (next_url.starts_with("chrome-error://")
                            || (relay.as_ref().unwrap().upstream_errors() >= 2 && elapsed >= 2.0))
                    {
                        proxy_failed = true;
                        break;
                    }
                    if next_ws != current_page_ws || page_cdp.is_none() {
                        current_page_ws = next_ws;
                        page_cdp = CdpClient::connect(&current_page_ws, Duration::from_secs(12))
                            .await
                            .ok();
                    }
                }
            }

            if let Some(ref mut pcdp) = page_cdp {
                if acc.provider == "surfshark" {
                    if let Ok(check) = pcdp
                        .eval_js(SURFSHARK_CHECK_LOGIN_JS, Duration::from_secs(25))
                        .await
                    {
                        if check.get("loggedIn").and_then(Value::as_bool) == Some(true) {
                            login_info = Some(check);
                            break;
                        }
                        if check.get("reason").and_then(Value::as_str) == Some("auth_page") {
                            login_page_hits += 1;
                            if login_page_hits >= 2 && elapsed >= 3.5 {
                                redirected_to_login = true;
                                break;
                            }
                        } else {
                            login_page_hits = 0;
                        }
                    }
                } else {
                    let mut check = pcdp
                        .eval_js(&build_proton_check_js("", ""), Duration::from_secs(25))
                        .await
                        .ok();
                    if check
                        .as_ref()
                        .and_then(|c| c.get("reason"))
                        .and_then(Value::as_str)
                        == Some("missing_uid")
                    {
                        let mut fb_uid = String::new();
                        if let Some(ref mut bcdp) = browser_cdp {
                            fb_uid = find_proton_uid_from_cookies(bcdp).await;
                        }
                        if fb_uid.is_empty() {
                            fb_uid = uid.clone();
                        }
                        if !fb_uid.is_empty() {
                            check = pcdp
                                .eval_js(
                                    &build_proton_check_js(&fb_uid, ""),
                                    Duration::from_secs(25),
                                )
                                .await
                                .ok();
                        }
                    }
                    if let Some(c) = check {
                        if c.get("loggedIn").and_then(Value::as_bool) == Some(true) {
                            if let Some(u) = c.get("uid").and_then(Value::as_str) {
                                uid = u.to_string();
                            }
                            if let Some(av) = c.get("appVersion").and_then(Value::as_str) {
                                appver = av.to_string();
                            }
                            if let Some(ao) = c.get("apiOrigin").and_then(Value::as_str) {
                                origin = ao.to_string();
                            }
                            login_info = Some(c);
                            break;
                        }
                        if c.get("reason").and_then(Value::as_str) == Some("login_page") {
                            login_page_hits += 1;
                            if login_page_hits >= 2 && elapsed >= 4.0 {
                                redirected_to_login = true;
                                break;
                            }
                        } else {
                            login_page_hits = 0;
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }

        let mut outcome = SilentOpOutcome {
            ok: false,
            needs_reauth: false,
            proxy_error: false,
            error: String::new(),
            added_files: Vec::new(),
            revoked_keys: 0,
            errors: Vec::new(),
        };

        if proxy_failed {
            let msg = "VPN proxy connection failed during session refresh, change or remove proxy"
                .to_string();
            self.update_account_status(vid, None, Some(true), Some(&msg), None);
            outcome.proxy_error = true;
            outcome.error = msg;
        } else if let Some(info) = login_info {
            let saved = self
                .upsert_from_login(
                    &acc.provider,
                    "",
                    vid,
                    &info,
                    &uid,
                    &appver,
                    &origin,
                    acc.proxy.clone(),
                    false,
                )
                .unwrap_or(acc);

            match op {
                SilentOp::Sync => {
                    outcome.ok = true;
                }
                SilentOp::Generate {
                    count,
                    countries,
                    keepalive,
                } => {
                    if let Some(ref mut pcdp) = page_cdp {
                        match self
                            .provision_in_page(
                                &saved, pcdp, count, &countries, keepalive, &uid, &appver,
                            )
                            .await
                        {
                            Ok((files, errs, _)) => {
                                outcome.ok = true;
                                outcome.added_files = files;
                                outcome.errors = errs;
                            }
                            Err(e) => {
                                self.update_account_status(vid, None, None, Some(&e), None);
                                outcome.error = e;
                            }
                        }
                    } else {
                        outcome.error = "Browser tab closed during config generation".to_string();
                    }
                }
                SilentOp::RevokeKeys { key_ids } => {
                    let uniq: Vec<String> = key_ids
                        .into_iter()
                        .filter(|k| !k.is_empty())
                        .collect::<HashSet<_>>()
                        .into_iter()
                        .collect();
                    if uniq.is_empty() {
                        outcome.ok = true;
                    } else if let Some(ref mut pcdp) = page_cdp {
                        let js = if saved.provider == "surfshark" {
                            build_surfshark_delete_keys_js(&uniq)
                        } else {
                            build_proton_delete_certs_js(&uid, &appver, &uniq)
                        };
                        if let Ok(res) = pcdp.eval_js(&js, Duration::from_secs(30)).await {
                            outcome.revoked_keys =
                                res.get("revoked").and_then(Value::as_u64).unwrap_or(0) as usize;
                            outcome.ok = res.get("ok").and_then(Value::as_bool).unwrap_or(false);
                        }
                    }
                }
            }
        } else {
            let msg = if redirected_to_login {
                format!("{title} session expired, please sign in again")
            } else {
                format!(
                    "{title} session could not be refreshed automatically, please sign in again"
                )
            };
            self.update_account_status(vid, Some("needs_reauth"), None, Some(&msg), None);
            outcome.needs_reauth = true;
            outcome.error = msg;
        }

        drop(page_cdp);
        graceful_close(browser_cdp, &mut child).await;
        prune_profile_dir(&profile_dir);
        if let Some(r) = relay {
            r.shutdown().await;
        }
        outcome
    }

    pub async fn sync_account(&self, vid: &str) -> Result<SyncResult, String> {
        if self.get_account(vid).is_none() {
            return Err("VPN account not found".to_string());
        }
        let res = self.run_silent_profile_op(vid, SilentOp::Sync).await;
        Ok(SyncResult {
            ok: res.ok,
            needs_reauth: res.needs_reauth,
            proxy_error: res.proxy_error,
            refreshed: res.ok,
            error: res.error,
        })
    }

    pub async fn sync_all(self: &Arc<Self>, ids: Vec<String>) -> SyncAllResult {
        let targets: Vec<String> = if ids.is_empty() {
            self.store
                .lock()
                .map(|g| g.accounts.iter().map(|a| a.id.clone()).collect())
                .unwrap_or_default()
        } else {
            ids
        };
        let mut set = JoinSet::new();
        for vid in targets {
            let mgr = Arc::clone(self);
            set.spawn(async move { mgr.sync_account(&vid).await });
        }
        let mut out = SyncAllResult {
            ok: true,
            synced_count: 0,
            ok_count: 0,
            reauth_count: 0,
            error_count: 0,
        };
        while let Some(joined) = set.join_next().await {
            if let Ok(Ok(r)) = joined {
                out.synced_count += 1;
                if r.ok {
                    out.ok_count += 1;
                } else if r.needs_reauth {
                    out.reauth_count += 1;
                } else {
                    out.error_count += 1;
                }
            }
        }
        out
    }

    pub async fn generate_for_account(
        &self,
        vid: &str,
        count: usize,
        countries: Vec<String>,
        keepalive: Option<i32>,
    ) -> Result<GenerateResult, String> {
        if self.get_account(vid).is_none() {
            return Err("VPN account not found".to_string());
        }
        let res = self
            .run_silent_profile_op(
                vid,
                SilentOp::Generate {
                    count,
                    countries,
                    keepalive,
                },
            )
            .await;
        let reloaded = !res.added_files.is_empty() && self.controller.lock().await.is_running();
        Ok(GenerateResult {
            ok: res.ok,
            needs_reauth: res.needs_reauth,
            proxy_error: res.proxy_error,
            added_count: res.added_files.len(),
            added_files: res.added_files,
            reloaded,
            error: res.error,
            errors: res.errors,
        })
    }

    pub async fn delete_account(
        &self,
        vid: &str,
        delete_confs: bool,
        revoke_remote_keys: bool,
        auto_reload: bool,
    ) -> Result<DeleteResult, String> {
        if self.get_account(vid).is_none() {
            return Err("VPN account not found".to_string());
        }
        let busy = self
            .active_profiles
            .lock()
            .map(|g| g.contains(vid))
            .unwrap_or(false);
        if busy {
            return Err("VPN account is busy with another operation".to_string());
        }
        let linked: Vec<(String, ConfVpnLink)> = self
            .store
            .lock()
            .map(|g| {
                g.links
                    .iter()
                    .filter(|(_, l)| l.vpn_account_id == vid)
                    .map(|(f, l)| (f.clone(), l.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut revoked_keys = 0usize;
        if revoke_remote_keys {
            let key_ids: Vec<String> = linked
                .iter()
                .map(|(_, l)| l.key_id.clone())
                .filter(|s| !s.is_empty())
                .collect();
            if !key_ids.is_empty() && self.has_profile(vid) {
                let op = self
                    .run_silent_profile_op(vid, SilentOp::RevokeKeys { key_ids })
                    .await;
                revoked_keys = op.revoked_keys;
            }
        }

        let mut deleted_confs = 0usize;
        if delete_confs && !linked.is_empty() {
            let ctrl = self.controller.lock().await;
            for (fname, _) in &linked {
                if ctrl.delete_conf(fname).is_ok() {
                    deleted_confs += 1;
                }
            }
        }

        if let Ok(mut g) = self.store.lock() {
            g.accounts.retain(|a| a.id != vid);
            g.links.retain(|_, l| l.vpn_account_id != vid);
            let _ = self.persist_accounts(&g.accounts);
            let _ = self.persist_links(&g.links);
        }
        self.delete_profile_dir(vid);

        let reloaded = if auto_reload && deleted_confs > 0 {
            self.controller
                .lock()
                .await
                .reload_if_running()
                .await
                .unwrap_or(false)
        } else {
            false
        };

        Ok(DeleteResult {
            ok: true,
            deleted_confs,
            revoked_keys,
            reloaded,
        })
    }

    pub async fn batch_delete_accounts(
        &self,
        ids: Vec<String>,
        delete_confs: bool,
        revoke_remote_keys: bool,
    ) -> BatchDeleteResult {
        let mut uniq = Vec::new();
        for id in ids {
            if !uniq.contains(&id) {
                uniq.push(id);
            }
        }
        let mut out = BatchDeleteResult {
            ok: true,
            deleted_accounts: 0,
            deleted_confs: 0,
            revoked_keys: 0,
            skipped_busy: Vec::new(),
            reloaded: false,
        };
        for vid in uniq {
            let busy = self
                .active_profiles
                .lock()
                .map(|g| g.contains(&vid))
                .unwrap_or(false);
            if busy {
                out.skipped_busy.push(vid);
                continue;
            }
            if let Ok(res) = self
                .delete_account(&vid, delete_confs, revoke_remote_keys, false)
                .await
            {
                out.deleted_accounts += 1;
                out.deleted_confs += res.deleted_confs;
                out.revoked_keys += res.revoked_keys;
            }
        }
        if out.deleted_confs > 0 {
            out.reloaded = self
                .controller
                .lock()
                .await
                .reload_if_running()
                .await
                .unwrap_or(false);
        }
        out
    }
}

/// Helper used by `ManagedController::collect_existing_endpoints` to parse endpoint hostnames.
pub fn extract_endpoint_host_from_conf(conf_text: &str, stem: &str) -> Option<String> {
    parse_wg_conf(conf_text, stem)
        .ok()
        .map(|p| endpoint_host(&p.endpoint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::decode_base64;

    fn make_key(seed: u8) -> String {
        encode_base64(&[seed; 32])
    }

    fn hex_decode_32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    #[test]
    fn test_x25519_rfc7748_vector() {
        // RFC 7748 Section 6.1 private scalar -> basepoint public key.
        let scalar =
            hex_decode_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        assert_eq!(hex_encode(&x25519_public_from_private(scalar)), expected);

        let (priv_b64, pub_b64) = generate_x25519_keypair().unwrap();
        assert_eq!(decode_base64(&priv_b64).unwrap().len(), 32);
        assert_eq!(decode_base64(&pub_b64).unwrap().len(), 32);
    }

    #[test]
    fn test_proton_ed25519_rfc8032_and_birational_map() {
        // RFC 8032 Section 7.1 TEST 1.
        let seed =
            hex_decode_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expected_ed_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let (ed_pub, x_priv) = proton_keypair_from_seed(seed).unwrap();
        assert_eq!(hex_encode(&ed_pub), expected_ed_pub);

        // Verify birational equivalence u = (1 + y) / (1 - y) mod p where p = 2^255 - 19.
        let x_pub = x25519_public_from_private(x_priv);
        // Compute using small BigInt mod-p arithmetic via simple limbs? Reuse simple u128/Montgomery not needed:
        // verify round-trip against ring + SHA-512 clamping and known Proton X25519 basepoint output.
        let sha = digest(&SHA512, &seed);
        let mut expected_priv = [0u8; 32];
        expected_priv.copy_from_slice(&sha.as_ref()[..32]);
        expected_priv = clamp_scalar(expected_priv);
        assert_eq!(x_priv, expected_priv);
        assert_eq!(x_pub.len(), 32);

        // Known RFC 8032 TEST 1 converted public key (Edwards -> Montgomery):
        // y = 0xd75a98... => u = 0xd8a6c... (check curve conversion with exact mod p helper).
        let u_from_y = edwards_y_to_montgomery_u(&ed_pub);
        assert_eq!(x_pub, u_from_y);

        for _ in 0..16 {
            let (ed_b64, x_b64) = generate_proton_ed25519_keypair().unwrap();
            let ed_bytes: [u8; 32] = decode_base64(&ed_b64).unwrap().try_into().unwrap();
            let x_bytes: [u8; 32] = decode_base64(&x_b64).unwrap().try_into().unwrap();
            assert_eq!(
                x25519_public_from_private(x_bytes),
                edwards_y_to_montgomery_u(&ed_bytes)
            );
        }
    }

    // Minimal little-endian 256-bit mod (2^255 - 19) helper solely for verifying birational map in tests.
    fn edwards_y_to_montgomery_u(ed_pub: &[u8; 32]) -> [u8; 32] {
        // Compute mod p = 2^255 - 19 using 5x51-bit limbs (no extra crate).
        type Fe = [u64; 5];
        const MASK51: u64 = (1u64 << 51) - 1;
        fn reduce(mut a: Fe) -> Fe {
            for _ in 0..2 {
                let c0 = a[0] >> 51;
                a[0] &= MASK51;
                a[1] += c0;
                let c1 = a[1] >> 51;
                a[1] &= MASK51;
                a[2] += c1;
                let c2 = a[2] >> 51;
                a[2] &= MASK51;
                a[3] += c2;
                let c3 = a[3] >> 51;
                a[3] &= MASK51;
                a[4] += c3;
                let c4 = a[4] >> 51;
                a[4] &= MASK51;
                a[0] += c4 * 19;
            }
            a
        }
        fn from_bytes(b: &[u8; 32]) -> Fe {
            let load64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
            // MASK51 on limb 4 keeps bits 204..=254 and clears the Ed25519 sign bit (bit 255).
            [
                load64(0) & MASK51,
                (load64(6) >> 3) & MASK51,
                (load64(12) >> 6) & MASK51,
                (load64(19) >> 1) & MASK51,
                (load64(24) >> 12) & MASK51,
            ]
        }
        fn to_bytes(mut a: Fe) -> [u8; 32] {
            a = reduce(a);
            let mut q = (a[0] + 19) >> 51;
            q = (a[1] + q) >> 51;
            q = (a[2] + q) >> 51;
            q = (a[3] + q) >> 51;
            q = (a[4] + q) >> 51;
            a[0] += 19 * q;
            let mut c = a[0] >> 51;
            a[0] &= MASK51;
            a[1] += c;
            c = a[1] >> 51;
            a[1] &= MASK51;
            a[2] += c;
            c = a[2] >> 51;
            a[2] &= MASK51;
            a[3] += c;
            c = a[3] >> 51;
            a[3] &= MASK51;
            a[4] += c;
            a[4] &= MASK51;
            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&(a[0] | (a[1] << 51)).to_le_bytes());
            out[8..16].copy_from_slice(&((a[1] >> 13) | (a[2] << 38)).to_le_bytes());
            out[16..24].copy_from_slice(&((a[2] >> 26) | (a[3] << 25)).to_le_bytes());
            out[24..32].copy_from_slice(&((a[3] >> 39) | (a[4] << 12)).to_le_bytes());
            out
        }
        fn add(a: Fe, b: Fe) -> Fe {
            reduce([
                a[0] + b[0],
                a[1] + b[1],
                a[2] + b[2],
                a[3] + b[3],
                a[4] + b[4],
            ])
        }
        fn sub(a: Fe, b: Fe) -> Fe {
            // Add 2*p to keep limbs positive before reduce.
            let p0 = 2 * ((1u64 << 51) - 19);
            let p1 = 2 * MASK51;
            reduce([
                a[0] + p0 - b[0],
                a[1] + p1 - b[1],
                a[2] + p1 - b[2],
                a[3] + p1 - b[3],
                a[4] + p1 - b[4],
            ])
        }
        fn mul(a: Fe, b: Fe) -> Fe {
            let mut t = [0u128; 5];
            for (i, &ai) in a.iter().enumerate() {
                for (j, &bj) in b.iter().enumerate() {
                    let k = i + j;
                    let prod = (ai as u128) * (bj as u128);
                    if k < 5 {
                        t[k] += prod;
                    } else {
                        t[k - 5] += prod * 19;
                    }
                }
            }
            for _ in 0..2 {
                let c0 = t[0] >> 51;
                t[0] &= MASK51 as u128;
                t[1] += c0;
                let c1 = t[1] >> 51;
                t[1] &= MASK51 as u128;
                t[2] += c1;
                let c2 = t[2] >> 51;
                t[2] &= MASK51 as u128;
                t[3] += c2;
                let c3 = t[3] >> 51;
                t[3] &= MASK51 as u128;
                t[4] += c3;
                let c4 = t[4] >> 51;
                t[4] &= MASK51 as u128;
                t[0] += c4 * 19;
            }
            [
                t[0] as u64,
                t[1] as u64,
                t[2] as u64,
                t[3] as u64,
                t[4] as u64,
            ]
        }
        fn inv(z: Fe) -> Fe {
            // z^(p-2) mod p; p - 2 = 2^255 - 21.
            let mut exp = [0xffu8; 32];
            exp[0] = 0xeb; // 255 - 20 = 235 = 0xeb
            exp[31] = 0x7f;
            let mut res = [1u64, 0, 0, 0, 0];
            let mut base = z;
            for byte in exp {
                for bit in 0..8 {
                    if ((byte >> bit) & 1) != 0 {
                        res = mul(res, base);
                    }
                    base = mul(base, base);
                }
            }
            res
        }
        let one = [1u64, 0, 0, 0, 0];
        let y = from_bytes(ed_pub);
        let num = add(one, y);
        let den = sub(one, y);
        to_bytes(mul(num, inv(den)))
    }

    #[test]
    fn test_plan_surfshark_endpoints_filter_exclude_and_expand() {
        let clusters = vec![
            SurfsharkCluster {
                country_code: "US".into(),
                connection_name: "us-nyc.prod.surfshark.com".into(),
                location: "NYC".into(),
                pub_key: make_key(1),
                load: Some(20),
            },
            SurfsharkCluster {
                country_code: "GB".into(),
                connection_name: "uk-lon.prod.surfshark.com".into(),
                location: "LON".into(),
                pub_key: make_key(2),
                load: Some(15),
            },
            SurfsharkCluster {
                country_code: "DE".into(),
                connection_name: "de-ber.prod.surfshark.com".into(),
                location: "BER".into(),
                pub_key: make_key(3),
                load: Some(10),
            },
        ];
        let mut excluded = HashSet::new();
        excluded.insert("us-nyc.prod.surfshark.com:51820".to_string());
        let mut city_ips = HashMap::new();
        city_ips.insert(
            "us-nyc.prod.surfshark.com".to_string(),
            vec!["1.1.1.1".into(), "1.1.1.1".into(), "8.8.8.8".into()],
        );
        city_ips.insert(
            "uk-lon.prod.surfshark.com".to_string(),
            vec!["9.9.9.9".into(), "9.9.10.9".into()],
        );

        let planned = plan_surfshark_endpoints(
            &clusters,
            4,
            &["US".into(), "UK".into()],
            &excluded,
            Some(&city_ips),
        )
        .unwrap();
        assert_eq!(planned.len(), 4);
        let eps: HashSet<&str> = planned.iter().map(|p| p.endpoint.as_str()).collect();
        assert_eq!(eps.len(), 4);
        assert!(!eps.contains("us-nyc.prod.surfshark.com:51820"));
        assert_eq!(planned[0].country_code, "GB");
        assert!(planned
            .iter()
            .all(|p| p.country_code == "US" || p.country_code == "GB"));
    }

    #[test]
    fn test_select_proton_servers_tier_features_and_exclusion() {
        let mk_srv =
            |name: &str, cc: &str, tier: i64, features: i64, ip: &str, score: f64| ProtonLogical {
                name: name.into(),
                exit_country: cc.into(),
                city: String::new(),
                tier,
                features,
                status: 1,
                score: Some(score),
                load: Some(20),
                servers: vec![ProtonLogicalServer {
                    entry_ip: ip.into(),
                    x25519_public_key: make_key(10),
                    label: String::new(),
                    status: Some(1),
                }],
            };
        let logicals = vec![
            mk_srv("US-FREE#1", "US", 0, 0, "198.51.100.10", 1.0),
            mk_srv("US-SC#1", "US", 2, 1, "198.51.100.11", 0.5),
            mk_srv("US-TOR#1", "US", 2, 2, "198.51.100.12", 0.5),
            mk_srv("US-PLUS#1", "US", 2, 0, "198.51.100.13", 0.8),
            mk_srv("JP-FREE#1", "JP", 0, 0, "203.0.113.20", 1.2),
        ];

        let free_only = select_proton_servers(
            &logicals,
            0,
            5,
            &["US".into(), "JP".into()],
            &HashSet::new(),
        )
        .unwrap();
        let names: Vec<&str> = free_only.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["US-FREE#1", "JP-FREE#1"]);

        let mut excl = HashSet::new();
        excl.insert("198.51.100.10:51820".to_string());
        let plus_filtered =
            select_proton_servers(&logicals, 2, 5, &["US".into(), "JP".into()], &excl).unwrap();
        let names2: Vec<&str> = plus_filtered.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names2, vec!["US-PLUS#1", "JP-FREE#1"]);
    }

    #[test]
    fn test_subscription_expiry_parsing_and_surfshark_extraction() {
        assert_eq!(
            parse_subscription_expiry(&serde_json::json!(1_700_000_000)),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_subscription_expiry(&serde_json::json!(1_700_000_000_000i64)),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_subscription_expiry(&serde_json::json!("2027-01-01")),
            Some(1_798_847_999)
        );
        assert_eq!(
            parse_subscription_expiry(&serde_json::json!("2027-01-01T00:00:00Z")),
            Some(1_798_761_600)
        );

        let sub = serde_json::json!({
            "data": {
                "subscriptions": [{
                    "status": "active",
                    "expiresAt": "2028-06-15T12:00:00Z",
                    "autoRenew": true,
                    "plan": { "name": "Starter 24m" }
                }]
            }
        });
        let me = serde_json::json!({ "email": "alice@example.com" });
        let extracted = extract_surfshark_subscription(Some(&sub), Some(&me));
        assert_eq!(extracted.email, "alice@example.com");
        assert_eq!(extracted.plan, "Starter 24m");
        assert_eq!(extracted.subscription_renew, Some(true));
        assert!(extracted.subscription_expires_at.is_some());

        // Manual expiry must survive automatic refresh updates.
        let mut acc = VpnAccount {
            subscription_expires_at: Some(1_800_000_000),
            subscription_expires_manual: true,
            ..Default::default()
        };
        apply_auto_subscription(
            &mut acc,
            Some(&serde_json::json!(1_900_000_000)),
            Some(&serde_json::json!(false)),
            None,
            None,
        );
        assert_eq!(acc.subscription_expires_at, Some(1_800_000_000));
        assert_eq!(acc.subscription_renew, Some(false));
    }

    #[tokio::test]
    async fn test_vpn_store_persistence_permissions_redaction_and_path_guard() {
        let base = std::env::temp_dir().join(format!("wmux_vpn_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let confs_dir = base.join("confs");
        let vpn_dir = base.join("vpn");
        fs::create_dir_all(&confs_dir).unwrap();

        let ctrl = Arc::new(AsyncMutex::new(ManagedController::new(
            crate::web::ManagedConfig {
                confs_dir,
                vpn_dir: Some(vpn_dir.clone()),
                ..Default::default()
            },
        )));
        let mgr = VpnManager::new(vpn_dir.clone(), ctrl);
        let px = UpstreamProxy::parse("http://u1:supersecret@127.0.0.1:8080", None, None).unwrap();
        let saved = mgr
            .upsert_from_login(
                "proton",
                "Main Proton",
                "",
                &serde_json::json!({
                    "username": "p@example.com",
                    "planTitle": "VPN Plus",
                    "maxConnect": 10,
                    "maxTier": 2,
                    "certsCount": 1,
                    "availableCountries": ["us", "uk", "JP", "invalid", "jp", "NL"],
                }),
                "secret-uid",
                "web-vpn-settings@5.0.0",
                "https://account.protonvpn.com",
                Some(px),
                true,
            )
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(vpn_dir.join("accounts.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (pub_list, _) = mgr.list_public_snapshot(&[], &HashMap::new(), &[]);
        assert_eq!(pub_list.len(), 1);
        let serialized = serde_json::to_string(&pub_list[0]).unwrap();
        assert_eq!(pub_list[0].id, saved.id);
        assert!(!serialized.contains("supersecret"));
        assert!(!serialized.contains("secret-uid"));
        assert!(!serialized.contains("web-vpn-settings@5.0.0"));
        assert!(pub_list[0].proxy.as_ref().unwrap().has_password);
        assert_eq!(
            pub_list[0].available_countries,
            vec!["GB", "JP", "NL", "US"]
        );

        // Sync payload without availableCountries must preserve the previously cached list.
        mgr.upsert_from_login(
            "proton",
            "",
            &saved.id,
            &serde_json::json!({
                "username": "p@example.com",
                "planTitle": "VPN Plus",
                "maxConnect": 10,
                "maxTier": 2,
                "certsCount": 2,
            }),
            "",
            "",
            "",
            None,
            false,
        )
        .unwrap();
        let (pub_after, _) = mgr.list_public_snapshot(&[], &HashMap::new(), &[]);
        assert_eq!(
            pub_after[0].available_countries,
            vec!["GB", "JP", "NL", "US"]
        );

        // Path traversal guard.
        assert!(profile_dir_for(&vpn_dir.join("profiles"), "../evil").is_err());
        assert!(profile_dir_for(&vpn_dir.join("profiles"), "a/b").is_err());

        // Safe conf filename generation passes sanitize_conf_filename.
        let mut used = HashSet::new();
        let fn1 = make_safe_conf_filename("pt-US-CA#754", &used);
        assert!(sanitize_conf_filename(&fn1).is_ok());
        assert!(!fn1.contains('#'));
        used.insert(fn1.clone());
        let fn2 = make_safe_conf_filename("pt-US-CA#754", &used);
        assert_ne!(fn1, fn2);
        assert!(sanitize_conf_filename(&fn2).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_worldwide_countries_and_all_spread() {
        assert_eq!(normalize_countries(&["all".to_string()]), vec!["ALL"]);
        assert_eq!(normalize_countries(&["*".to_string()]), vec!["ALL"]);
        assert_eq!(
            normalize_countries(&["vn, kr, uk, tw".to_string()]),
            vec!["VN", "KR", "GB", "TW"]
        );

        let ss_clusters = vec![
            SurfsharkCluster {
                country_code: "VN".to_string(),
                connection_name: "vn-hcm.prod.surfshark.com".to_string(),
                location: "Ho Chi Minh City".to_string(),
                pub_key: make_key(1),
                load: Some(25),
            },
            SurfsharkCluster {
                country_code: "BR".to_string(),
                connection_name: "br-sao.prod.surfshark.com".to_string(),
                location: "Sao Paulo".to_string(),
                pub_key: make_key(2),
                load: Some(15),
            },
            SurfsharkCluster {
                country_code: "CH".to_string(),
                connection_name: "ch-zur.prod.surfshark.com".to_string(),
                location: "Zurich".to_string(),
                pub_key: make_key(3),
                load: Some(20),
            },
            SurfsharkCluster {
                country_code: "ZA".to_string(),
                connection_name: "za-jnb.prod.surfshark.com".to_string(),
                location: "Johannesburg".to_string(),
                pub_key: make_key(4),
                load: Some(30),
            },
        ];
        let mut excl = HashSet::new();
        excl.insert("za-jnb.prod.surfshark.com:51820".to_string());
        let ss_plan =
            plan_surfshark_endpoints(&ss_clusters, 4, &["ALL".to_string()], &excl, None).unwrap();
        let ss_ccs: HashSet<&str> = ss_plan.iter().map(|p| p.country_code.as_str()).collect();
        assert_eq!(ss_ccs.len(), 3);
        assert!(ss_ccs.contains("BR") && ss_ccs.contains("CH") && ss_ccs.contains("VN"));
        assert!(!ss_ccs.contains("ZA"));

        let pt_logicals = vec![
            ProtonLogical {
                name: "CH#1".to_string(),
                exit_country: "CH".to_string(),
                city: "Zurich".to_string(),
                tier: 2,
                features: 0,
                status: 1,
                score: Some(1.2),
                load: Some(20),
                servers: vec![ProtonLogicalServer {
                    entry_ip: "198.51.100.10".to_string(),
                    x25519_public_key: make_key(10),
                    label: "0".to_string(),
                    status: Some(1),
                }],
            },
            ProtonLogical {
                name: "VN#1".to_string(),
                exit_country: "VN".to_string(),
                city: "Ho Chi Minh".to_string(),
                tier: 0,
                features: 0,
                status: 1,
                score: Some(1.5),
                load: Some(30),
                servers: vec![ProtonLogicalServer {
                    entry_ip: "198.51.100.11".to_string(),
                    x25519_public_key: make_key(11),
                    label: "1".to_string(),
                    status: Some(1),
                }],
            },
            ProtonLogical {
                name: "BR#1".to_string(),
                exit_country: "BR".to_string(),
                city: "Sao Paulo".to_string(),
                tier: 2,
                features: 0,
                status: 1,
                score: Some(1.8),
                load: Some(25),
                servers: vec![ProtonLogicalServer {
                    entry_ip: "198.51.100.12".to_string(),
                    x25519_public_key: make_key(12),
                    label: "2".to_string(),
                    status: Some(1),
                }],
            },
            // SecureCore must be skipped even under ALL.
            ProtonLogical {
                name: "IS-CH#1".to_string(),
                exit_country: "IS".to_string(),
                city: "Reykjavik".to_string(),
                tier: 2,
                features: 1,
                status: 1,
                score: Some(0.5),
                load: Some(5),
                servers: vec![ProtonLogicalServer {
                    entry_ip: "198.51.100.13".to_string(),
                    x25519_public_key: make_key(13),
                    label: "3".to_string(),
                    status: Some(1),
                }],
            },
            // Over-tier must be skipped when max_tier == 1.
            ProtonLogical {
                name: "KR#9".to_string(),
                exit_country: "KR".to_string(),
                city: "Seoul".to_string(),
                tier: 2,
                features: 0,
                status: 1,
                score: Some(0.8),
                load: Some(10),
                servers: vec![ProtonLogicalServer {
                    entry_ip: "198.51.100.14".to_string(),
                    x25519_public_key: make_key(14),
                    label: "4".to_string(),
                    status: Some(1),
                }],
            },
        ];
        let pt_all =
            select_proton_servers(&pt_logicals, 2, 5, &["ALL".to_string()], &HashSet::new())
                .unwrap();
        let pt_ccs: HashSet<&str> = pt_all.iter().map(|p| p.country_code.as_str()).collect();
        assert!(pt_ccs.contains("CH") && pt_ccs.contains("VN") && pt_ccs.contains("BR"));
        assert!(!pt_ccs.contains("IS"));

        let pt_free =
            select_proton_servers(&pt_logicals, 0, 5, &["ALL".to_string()], &HashSet::new())
                .unwrap();
        assert_eq!(pt_free.len(), 1);
        assert_eq!(pt_free[0].country_code, "VN");
    }
}
