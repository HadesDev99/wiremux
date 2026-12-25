//! Linux kernel WireGuard orchestration, batched ip/iptables operations, systemd units,
//! UFW management, CSPRNG credentials, and live status probing.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{
    allocate_slots, build_iptables_restore_rules, build_wg_setconf_text,
    build_wiremuxd_config_with_mode, compute_tunnel_diff, format_export_lists, json_escape,
    normalize_allow_ips, parse_active_state, parse_port_map_json, parse_settings, parse_wg_conf,
    parse_wg_dump, serialize_active_state, serialize_port_map_json, serialize_settings,
    tunnel_signature, AllocatedTunnel, PersistedSettings, RunMode, TunnelSig, BASE_TABLE,
    BIND_SUBNET, BIN_PATH, BYPASS_RULE_PREF, IFACE_PREFIX, MAX_SLOTS, MSS_CHAIN, PROXY_USER,
    SERVICE_PROXY, SERVICE_TUNNELS, SNAT_CHAIN, TARGET_CONNTRACK_MAX, UFW_COMMENT,
};
use crate::proxy::is_blocked_ipv4;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct UpOptions {
    pub state_dir: PathBuf,
    pub start_port: Option<u16>,
    pub public_host: Option<String>,
    pub listen_host: Option<String>,
    pub socks5: Option<bool>,
    pub new_password: bool,
    pub allow_ips: Option<Vec<String>>,
    pub clear_allow_ip: bool,
    pub keepalive: Option<i32>,
    pub mode: Option<RunMode>,
    pub web_listen: Option<String>,
    pub no_web: bool,
    pub ufw: bool,
}

fn require_root(action: &str) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(format!("{action} must run as root on Linux"));
    }
    Ok(())
}

fn which(bin: &str) -> bool {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(bin);
            if cand.is_file() {
                if let Ok(meta) = fs::metadata(&cand) {
                    if meta.permissions().mode() & 0o111 != 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

struct CmdOut {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run_cmd(prog: &str, args: &[&str], input: Option<&str>, check: bool) -> Result<CmdOut, String> {
    let mut cmd = Command::new(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn {prog}: {e}"))?;
    if let Some(text) = input {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("Failed writing stdin to {prog}: {e}"))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for {prog}: {e}"))?;
    let res = CmdOut {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    if check && !res.ok {
        return Err(format!(
            "Command `{prog} {}` failed: {}",
            args.join(" "),
            res.stderr.trim()
        ));
    }
    Ok(res)
}

fn write_secret_file(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating dir {}: {e}", parent.display()))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wiremux");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating temp file {}: {e}", tmp_path.display()))?;
    let write_res = f.write_all(content.as_bytes()).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing {}: {e}", path.display()));
    }
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed replacing {}: {e}", path.display())
    })
}

fn chown_path(path: &Path, owner_group: &str) -> Result<(), String> {
    let p_str = path.to_string_lossy();
    run_cmd("chown", &[owner_group, p_str.as_ref()], None, true)?;
    Ok(())
}

fn write_sysctl(dotted_key: &str, val: &str) {
    let p = PathBuf::from("/proc/sys").join(dotted_key.replace('.', "/"));
    if p.is_file() {
        let _ = fs::write(&p, format!("{val}\n"));
    }
}

fn ensure_kernel_sysctls(persist: bool) -> Result<(), String> {
    let rp_path = Path::new("/proc/sys/net/ipv4/conf/all/rp_filter");
    if let Ok(cur) = fs::read_to_string(rp_path) {
        if cur.trim() == "1" {
            write_sysctl("net.ipv4.conf.all.rp_filter", "2");
        }
    }
    let ct_path = Path::new("/proc/sys/net/netfilter/nf_conntrack_max");
    if let Ok(cur) = fs::read_to_string(ct_path) {
        if let Ok(v) = cur.trim().parse::<u64>() {
            if v < TARGET_CONNTRACK_MAX {
                write_sysctl(
                    "net.netfilter.nf_conntrack_max",
                    &TARGET_CONNTRACK_MAX.to_string(),
                );
            }
        }
    }
    if persist {
        let sysctl_file = Path::new("/etc/sysctl.d/99-wiremux.conf");
        fs::write(
            sysctl_file,
            format!(
                "net.ipv4.conf.all.rp_filter = 2\nnet.netfilter.nf_conntrack_max = {TARGET_CONNTRACK_MAX}\n"
            ),
        )
        .map_err(|e| format!("Failed writing {}: {e}", sysctl_file.display()))?;
    }
    Ok(())
}

fn random_string(alphabet: &[u8], len: usize) -> Result<String, String> {
    let mut urand =
        File::open("/dev/urandom").map_err(|e| format!("Failed opening /dev/urandom: {e}"))?;
    let limit = (256usize / alphabet.len()) * alphabet.len();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        urand
            .read_exact(&mut buf)
            .map_err(|e| format!("Failed reading /dev/urandom: {e}"))?;
        for &b in &buf {
            if (b as usize) < limit {
                out.push(alphabet[(b as usize) % alphabet.len()] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn load_or_create_credentials(state_dir: &Path, regen: bool) -> Result<(String, String), String> {
    let creds_file = state_dir.join("credentials.env");
    if creds_file.is_file() && !regen {
        if let Ok(txt) = fs::read_to_string(&creds_file) {
            let mut user = String::new();
            let mut pass = String::new();
            for line in txt.lines() {
                if let Some((k, v)) = line.trim().split_once('=') {
                    if k == "PROXY_USER" {
                        user = v.to_string();
                    } else if k == "PROXY_PASS" {
                        pass = v.to_string();
                    }
                }
            }
            if !user.is_empty() && !pass.is_empty() {
                return Ok((user, pass));
            }
        }
    }
    let lower = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let alnum = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let user = format!("wmux{}", random_string(lower, 5)?);
    let pass = random_string(alnum, 22)?;
    write_secret_file(
        &creds_file,
        &format!("PROXY_USER={user}\nPROXY_PASS={pass}\n"),
        0o600,
    )?;
    Ok((user, pass))
}

fn detect_public_ipv4() -> Result<String, String> {
    if let Ok(out) = run_cmd(
        "ip",
        &["-4", "-o", "addr", "show", "scope", "global"],
        None,
        false,
    ) {
        for line in out.stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let ifname = parts[1];
                if ifname.starts_with("wg")
                    || ifname.starts_with(IFACE_PREFIX)
                    || ifname.starts_with("docker")
                    || ifname.starts_with("br-")
                    || ifname.starts_with("veth")
                {
                    continue;
                }
                let cand = parts[3].split('/').next().unwrap_or("");
                if let Ok(ip) = cand.parse::<Ipv4Addr>() {
                    if !is_blocked_ipv4(ip) {
                        return Ok(ip.to_string());
                    }
                }
            }
        }
    }
    let out = run_cmd(
        "curl",
        &["-fsS", "--max-time", "6", "https://api.ipify.org"],
        None,
        true,
    )?;
    let ip = out.stdout.trim().to_string();
    if ip.is_empty() {
        return Err("Unable to detect public IPv4; pass --public-host".to_string());
    }
    Ok(ip)
}

fn is_wmux_iface(name: &str) -> bool {
    name.strip_prefix(IFACE_PREFIX)
        .map(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or(false)
}

fn iface_slot(name: &str) -> Option<u32> {
    name.strip_prefix(IFACE_PREFIX)?.parse::<u32>().ok()
}

fn list_live_wmux_ifaces() -> HashSet<String> {
    let mut found = HashSet::new();
    if let Ok(out) = run_cmd("ip", &["-o", "link", "show"], None, false) {
        for line in out.stdout.lines() {
            let mut parts = line.splitn(3, ':');
            let _idx = parts.next();
            if let Some(raw_if) = parts.next() {
                let ifname = raw_if.trim().split('@').next().unwrap_or("");
                if is_wmux_iface(ifname) {
                    found.insert(ifname.to_string());
                }
            }
        }
    }
    found
}

fn has_bypass_rule() -> bool {
    let prefix = format!("{BYPASS_RULE_PREF}:");
    if let Ok(out) = run_cmd("ip", &["-4", "rule", "show"], None, false) {
        return out.stdout.lines().any(|l| l.trim().starts_with(&prefix));
    }
    false
}

fn ip_batch(cmds: &[String], check: bool) -> Result<(), String> {
    if cmds.is_empty() {
        return Ok(());
    }
    let payload = cmds.join("\n") + "\n";
    if check {
        run_cmd("ip", &["-4", "-batch", "-"], Some(&payload), true)?;
    } else {
        let _ = run_cmd(
            "ip",
            &["-4", "-force", "-batch", "-"],
            Some(&payload),
            false,
        );
    }
    Ok(())
}

fn ensure_iptables_hook(table: &str, hook: &str, chain: &str) -> Result<(), String> {
    let exists = run_cmd(
        "iptables",
        &["-t", table, "-C", hook, "-j", chain],
        None,
        false,
    )?;
    if !exists.ok {
        run_cmd(
            "iptables",
            &["-t", table, "-A", hook, "-j", chain],
            None,
            true,
        )?;
    }
    Ok(())
}

fn apply_wg_conf(item: &AllocatedTunnel, run_dir: &Path, sync: bool) -> Result<(), String> {
    let wg_file = run_dir.join(format!("{}.wg", item.iface));
    write_secret_file(&wg_file, &build_wg_setconf_text(item), 0o600)?;
    let subcmd = if sync { "syncconf" } else { "setconf" };
    let wg_str = wg_file.to_string_lossy().into_owned();
    let res = run_cmd("wg", &[subcmd, &item.iface, &wg_str], None, true);
    let _ = fs::remove_file(&wg_file);
    res.map(|_| ())
}

fn wait_ports_ready(ports: &[u16]) {
    if ports.is_empty() {
        return;
    }
    thread::sleep(Duration::from_millis(50));
    let mut targets = vec![ports[0]];
    if let Some(&last) = ports.last() {
        if last != ports[0] {
            targets.push(last);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let all_ok = targets.iter().all(|&p| {
            let addr = SocketAddr::from(([127, 0, 0, 1], p));
            TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
        });
        if all_ok {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn teardown_kernel_state() -> usize {
    for (table, hook, chain) in [
        ("nat", "POSTROUTING", SNAT_CHAIN),
        ("mangle", "POSTROUTING", MSS_CHAIN),
    ] {
        while run_cmd(
            "iptables",
            &["-t", table, "-D", hook, "-j", chain],
            None,
            false,
        )
        .map(|o| o.ok)
        .unwrap_or(false)
        {}
        let _ = run_cmd("iptables", &["-t", table, "-F", chain], None, false);
        let _ = run_cmd("iptables", &["-t", table, "-X", chain], None, false);
    }

    let mut batch: Vec<String> = Vec::new();
    let bypass_prefix = format!("{BYPASS_RULE_PREF}:");
    if let Ok(out) = run_cmd("ip", &["-4", "rule", "show"], None, false) {
        for line in out.stdout.lines() {
            let s = line.trim();
            if s.starts_with(&bypass_prefix) && s.contains(BIND_SUBNET) {
                batch.push(format!("rule del pref {BYPASS_RULE_PREF}"));
                continue;
            }
            if let Some((pref_s, rest)) = s.split_once(':') {
                if rest.contains("from 100.96.") {
                    if let Ok(pref) = pref_s.trim().parse::<u32>() {
                        if pref >= BASE_TABLE && pref < BASE_TABLE + MAX_SLOTS as u32 {
                            batch.push(format!("rule del pref {pref}"));
                            batch.push(format!("route flush table {pref}"));
                        }
                    }
                }
            }
        }
    }

    let mut live: Vec<String> = list_live_wmux_ifaces().into_iter().collect();
    live.sort();
    for ifname in &live {
        batch.push(format!("link del dev {ifname}"));
    }
    let _ = ip_batch(&batch, false);
    live.len()
}

struct SyncStats {
    added: usize,
    updated: usize,
    kept: usize,
    removed: usize,
}

fn sync_kernel_tunnels(
    allocated: &[AllocatedTunnel],
    prev_state: &HashMap<String, TunnelSig>,
) -> Result<(HashMap<String, TunnelSig>, SyncStats), String> {
    if allocated.is_empty() {
        let removed = teardown_kernel_state();
        return Ok((
            HashMap::new(),
            SyncStats {
                added: 0,
                updated: 0,
                kept: 0,
                removed,
            },
        ));
    }

    ensure_kernel_sysctls(false)?;
    let live_ifaces = list_live_wmux_ifaces();
    let diff = compute_tunnel_diff(allocated, prev_state, &live_ifaces);

    // Phase A1: tolerate already-absent rules/routes while tearing down removed slots
    let mut cleanup_cmds: Vec<String> = Vec::new();
    for ifname in &diff.to_remove {
        if let Some(slot) = iface_slot(ifname) {
            let tid = BASE_TABLE + slot;
            cleanup_cmds.push(format!("rule del pref {tid}"));
            cleanup_cmds.push(format!("route flush table {tid}"));
        }
        cleanup_cmds.push(format!("link del dev {ifname}"));
    }
    for item in &diff.to_add {
        cleanup_cmds.push(format!("rule del pref {}", item.table_id));
    }
    ip_batch(&cleanup_cmds, false)?;

    // Phase A2: strictly create new wireguard links and apply MTU updates in one batch
    let mut create_cmds: Vec<String> = Vec::new();
    for item in &diff.to_add {
        create_cmds.push(format!("link add dev {} type wireguard", item.iface));
        create_cmds.push(format!("link set mtu {} dev {}", item.conf.mtu, item.iface));
    }
    for item in &diff.to_update {
        let old_mtu = prev_state.get(&item.iface).map(|s| s.mtu);
        if old_mtu != Some(item.conf.mtu) {
            create_cmds.push(format!("link set mtu {} dev {}", item.conf.mtu, item.iface));
        }
    }
    ip_batch(&create_cmds, true)?;

    // Phase B: disable per-interface rp_filter (0 forks) and load WG keys in parallel
    for item in &diff.to_add {
        write_sysctl(&format!("net.ipv4.conf.{}.rp_filter", item.iface), "0");
    }

    let run_dir = PathBuf::from("/run/wiremux");
    fs::create_dir_all(&run_dir).map_err(|e| format!("Failed creating /run/wiremux: {e}"))?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

    let mut jobs: VecDeque<(&AllocatedTunnel, bool)> = VecDeque::new();
    for item in &diff.to_add {
        jobs.push_back((item, false));
    }
    for item in &diff.to_update {
        jobs.push_back((item, true));
    }
    if !jobs.is_empty() {
        let workers = jobs.len().min(8);
        let queue = Mutex::new(jobs);
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        thread::scope(|s| {
            for _ in 0..workers {
                let q = &queue;
                let err_slot = &first_err;
                let rd = &run_dir;
                s.spawn(move || loop {
                    if err_slot.lock().unwrap().is_some() {
                        break;
                    }
                    let next = q.lock().unwrap().pop_front();
                    let Some((item, sync)) = next else {
                        break;
                    };
                    if let Err(e) = apply_wg_conf(item, rd, sync) {
                        let mut g = err_slot.lock().unwrap();
                        if g.is_none() {
                            *g = Some(e);
                        }
                        break;
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap() {
            return Err(e);
        }
    }

    // Phase C: assign bind IPs, bring links UP, add policy routes/rules + O(1) bypass jump
    let mut activate_cmds: Vec<String> = Vec::new();
    for item in &diff.to_add {
        activate_cmds.push(format!("addr add {}/32 dev {}", item.bind_ip, item.iface));
        activate_cmds.push(format!("link set up dev {}", item.iface));
        activate_cmds.push(format!(
            "route replace default dev {} table {}",
            item.iface, item.table_id
        ));
        activate_cmds.push(format!(
            "rule add pref {} from {}/32 lookup {}",
            item.table_id, item.bind_ip, item.table_id
        ));
    }
    ip_batch(&activate_cmds, true)?;
    if !has_bypass_rule() {
        let pref_s = BYPASS_RULE_PREF.to_string();
        let _ = run_cmd(
            "ip",
            &[
                "-4",
                "rule",
                "add",
                "pref",
                &pref_s,
                "not",
                "from",
                BIND_SUBNET,
                "goto",
                "32766",
            ],
            None,
            false,
        );
    }

    // Phase D: atomically refresh grouped WIREMUX_SNAT and WIREMUX_TCPMSS via iptables-restore
    let rules_payload = build_iptables_restore_rules(allocated);
    run_cmd(
        "iptables-restore",
        &["--noflush"],
        Some(&rules_payload),
        true,
    )?;
    ensure_iptables_hook("nat", "POSTROUTING", SNAT_CHAIN)?;
    ensure_iptables_hook("mangle", "POSTROUTING", MSS_CHAIN)?;

    let new_state: HashMap<String, TunnelSig> = allocated
        .iter()
        .map(|t| (t.iface.clone(), tunnel_signature(t)))
        .collect();
    Ok((
        new_state,
        SyncStats {
            added: diff.to_add.len(),
            updated: diff.to_update.len(),
            kept: diff.unchanged.len(),
            removed: diff.to_remove.len(),
        },
    ))
}

fn has_kernel_wireguard() -> bool {
    if Path::new("/sys/module/wireguard").is_dir() {
        return true;
    }
    which("modprobe")
        && run_cmd("modprobe", &["wireguard"], None, false)
            .map(|o| o.ok)
            .unwrap_or(false)
}

fn check_kernel_wireguard() -> Result<(), String> {
    if has_kernel_wireguard() {
        return Ok(());
    }
    Err("Linux kernel WireGuard module is unavailable (requires Linux kernel >= 5.6 or wireguard-dkms; use `--mode userspace` on OpenVZ/LXC/containers)".to_string())
}

fn delete_ufw_wiremux_rules() {
    if !which("ufw") {
        return;
    }
    if let Ok(out) = run_cmd("ufw", &["status", "numbered"], None, false) {
        let mut nums: Vec<u32> = Vec::new();
        for line in out.stdout.lines() {
            if line.contains(UFW_COMMENT) {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix('[') {
                    if let Some((num_s, _)) = rest.split_once(']') {
                        if let Ok(n) = num_s.trim().parse::<u32>() {
                            nums.push(n);
                        }
                    }
                }
            }
        }
        nums.sort_unstable_by(|a, b| b.cmp(a));
        for n in nums {
            let ns = n.to_string();
            let _ = run_cmd("ufw", &["--force", "delete", &ns], None, false);
        }
    }
}

pub fn cmd_install(state_dir: &Path) -> Result<(), String> {
    require_root("install")?;
    let kernel_wg = has_kernel_wireguard();
    if !kernel_wg {
        eprintln!(
            "Note: kernel WireGuard module not detected; `wiremux up` will automatically use userspace mode."
        );
    }

    let required: &[&str] = if kernel_wg {
        &["wg", "ip", "iptables", "iptables-restore", "curl"]
    } else {
        &["curl"]
    };
    let missing: Vec<&str> = required.iter().copied().filter(|b| !which(b)).collect();
    if !missing.is_empty() {
        if !which("apt-get") {
            return Err(format!(
                "Missing dependencies ({}). Auto-install supports Debian/Ubuntu apt-get; install them manually first.",
                missing.join(", ")
            ));
        }
        let mut up = Command::new("apt-get");
        up.args(["update", "-qq"])
            .env("DEBIAN_FRONTEND", "noninteractive");
        if !up.status().map(|s| s.success()).unwrap_or(false) {
            return Err("apt-get update failed".to_string());
        }
        let mut inst = Command::new("apt-get");
        inst.args([
            "install",
            "-y",
            "-qq",
            "wireguard-tools",
            "iproute2",
            "iptables",
            "curl",
            "ca-certificates",
        ])
        .env("DEBIAN_FRONTEND", "noninteractive");
        if !inst.status().map(|s| s.success()).unwrap_or(false) {
            return Err("apt-get install failed".to_string());
        }
    }

    // Install current binary atomically to /usr/local/bin/wiremux (safe even if wiremux serve is live)
    let cur_exe = env::current_exe().map_err(|e| format!("Failed locating current binary: {e}"))?;
    let dst_bin = Path::new(BIN_PATH);
    let same_file = fs::canonicalize(&cur_exe).ok() == fs::canonicalize(dst_bin).ok();
    if !same_file {
        let tmp_bin = Path::new("/usr/local/bin/.wiremux.new");
        fs::copy(&cur_exe, tmp_bin)
            .map_err(|e| format!("Failed copying binary to {}: {e}", tmp_bin.display()))?;
        fs::set_permissions(tmp_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Failed chmod on binary: {e}"))?;
        fs::rename(tmp_bin, dst_bin).map_err(|e| format!("Failed installing {BIN_PATH}: {e}"))?;
    }

    if !run_cmd("id", &["-u", PROXY_USER], None, false)?.ok {
        run_cmd(
            "useradd",
            &[
                "--system",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                PROXY_USER,
            ],
            None,
            true,
        )?;
    }

    let confs_dir = state_dir.join("confs");
    fs::create_dir_all(&confs_dir)
        .map_err(|e| format!("Failed creating {}: {e}", confs_dir.display()))?;
    chown_path(state_dir, &format!("root:{PROXY_USER}"))?;
    fs::set_permissions(state_dir, fs::Permissions::from_mode(0o750))
        .map_err(|e| format!("Failed chmod on state_dir: {e}"))?;
    fs::set_permissions(&confs_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("Failed chmod on confs dir: {e}"))?;

    let state_s = state_dir.to_string_lossy();
    let unit_proxy = format!(
        "[Unit]\n\
Description=wiremux Rust multi-port HTTP/SOCKS5 proxy daemon\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
User={PROXY_USER}\n\
Group={PROXY_USER}\n\
ExecStart={BIN_PATH} serve {state_s}/wiremuxd.conf\n\
ExecReload=/bin/kill -HUP $MAINPID\n\
Restart=always\n\
RestartSec=2\n\
LimitNOFILE=65535\n\
NoNewPrivileges=true\n\
ProtectSystem=strict\n\
ProtectHome=true\n\
PrivateTmp=true\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    );
    let unit_tunnels = format!(
        "[Unit]\n\
Description=wiremux Kernel WireGuard Multi-Tunnel Multiplexer\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart={BIN_PATH} --state-dir {state_s} up\n\
ExecStop={BIN_PATH} --state-dir {state_s} down\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    );

    fs::write(format!("/etc/systemd/system/{SERVICE_PROXY}"), unit_proxy)
        .map_err(|e| format!("Failed writing {SERVICE_PROXY}: {e}"))?;
    fs::write(
        format!("/etc/systemd/system/{SERVICE_TUNNELS}"),
        unit_tunnels,
    )
    .map_err(|e| format!("Failed writing {SERVICE_TUNNELS}: {e}"))?;
    ensure_kernel_sysctls(true)?;
    run_cmd("systemctl", &["daemon-reload"], None, true)?;
    run_cmd("systemctl", &["enable", SERVICE_TUNNELS], None, true)?;
    println!(
        "Installed wiremux ({BIN_PATH}). Place .conf files in {state_s}/confs/ and run: wiremux up"
    );
    Ok(())
}

pub fn cmd_up(opts: UpOptions) -> Result<(), String> {
    require_root("up")?;
    let conf_dir = opts.state_dir.join("confs");
    let state_file = opts.state_dir.join("active_state.tsv");
    let settings_file = opts.state_dir.join("settings.env");

    // Merge explicitly passed flags onto persisted settings so reboots preserve exact behavior
    let mut settings: PersistedSettings = fs::read_to_string(&settings_file)
        .map(|t| parse_settings(&t))
        .unwrap_or_default();
    if let Some(p) = opts.start_port {
        if p == 0 {
            return Err("Invalid --start-port: 0".to_string());
        }
        settings.start_port = p;
    }
    if let Some(h) = opts.public_host {
        settings.public_host = h;
    }
    if let Some(lh) = opts.listen_host {
        let _: Ipv4Addr = lh
            .trim()
            .parse()
            .map_err(|_| format!("Invalid --listen-host IPv4: {lh:?}"))?;
        settings.listen_host = lh.trim().to_string();
    }
    if let Some(s) = opts.socks5 {
        settings.socks5 = s;
    }
    if opts.clear_allow_ip {
        settings.allow_ips.clear();
    } else if let Some(ips) = opts.allow_ips {
        settings.allow_ips = normalize_allow_ips(&ips)?;
    }
    if let Some(ka) = opts.keepalive {
        settings.keepalive = ka;
    }
    if let Some(m) = opts.mode {
        settings.mode = m;
    }
    if opts.no_web {
        settings.web_listen.clear();
    } else if let Some(wl) = opts.web_listen {
        let trimmed = wl.trim();
        let _: std::net::SocketAddr = trimmed
            .parse()
            .map_err(|_| format!("Invalid --web bind address (expected IP:PORT): {trimmed:?}"))?;
        settings.web_listen = trimmed.to_string();
    }
    write_secret_file(&settings_file, &serialize_settings(&settings), 0o600)?;

    let effective_mode = match settings.mode {
        RunMode::Kernel => {
            check_kernel_wireguard()?;
            RunMode::Kernel
        }
        RunMode::Userspace => RunMode::Userspace,
        RunMode::Auto => {
            if has_kernel_wireguard() && which("wg") && which("ip") && which("iptables-restore") {
                RunMode::Kernel
            } else {
                RunMode::Userspace
            }
        }
    };

    let mut conf_files: Vec<PathBuf> = Vec::new();
    if conf_dir.is_dir() {
        let entries = fs::read_dir(&conf_dir)
            .map_err(|e| format!("Failed reading {}: {e}", conf_dir.display()))?;
        for entry in entries.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if !name.starts_with('.') && name.ends_with(".conf") && p.is_file() {
                    conf_files.push(p);
                }
            }
        }
    }
    conf_files.sort();

    if conf_files.is_empty() {
        let _ = run_cmd("systemctl", &["stop", SERVICE_PROXY], None, false);
        let removed = teardown_kernel_state();
        let _ = fs::remove_file(&state_file);
        println!(
            "No .conf files found in {} (removed {removed} stale tunnels)",
            conf_dir.display()
        );
        return Ok(());
    }

    let mut parsed = Vec::with_capacity(conf_files.len());
    let mut conf_path_by_fp: HashMap<String, String> = HashMap::new();
    for fp in &conf_files {
        let txt =
            fs::read_to_string(fp).map_err(|e| format!("Failed reading {}: {e}", fp.display()))?;
        let stem = fp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let mut item = parse_wg_conf(&txt, stem)?;
        if settings.keepalive >= 0 {
            item.keepalive = if settings.keepalive == 0 {
                0
            } else {
                (settings.keepalive as u16).clamp(10, 300)
            };
        }
        conf_path_by_fp.insert(item.fingerprint.clone(), fp.to_string_lossy().into_owned());
        parsed.push(item);
    }

    let map_file = opts.state_dir.join("port_map.json");
    let existing_map: BTreeMap<String, usize> = fs::read_to_string(&map_file)
        .map(|t| parse_port_map_json(&t))
        .unwrap_or_default();
    let prev_state: HashMap<String, TunnelSig> = fs::read_to_string(&state_file)
        .map(|t| parse_active_state(&t))
        .unwrap_or_default();

    let (allocated, new_map) = allocate_slots(parsed, &existing_map)?;
    write_secret_file(&map_file, &serialize_port_map_json(&new_map), 0o600)?;

    let (user, pass) = load_or_create_credentials(&opts.state_dir, opts.new_password)?;
    let (cfg_text, stats) = if effective_mode == RunMode::Userspace {
        let removed_k = teardown_kernel_state();
        let _ = fs::remove_file(&state_file);
        chown_path(&conf_dir, &format!("root:{PROXY_USER}"))?;
        let _ = fs::set_permissions(&conf_dir, fs::Permissions::from_mode(0o750));
        for fp in &conf_files {
            chown_path(fp, &format!("root:{PROXY_USER}"))?;
            let _ = fs::set_permissions(fp, fs::Permissions::from_mode(0o640));
        }
        let cfg = build_wiremuxd_config_with_mode(
            &allocated,
            &user,
            &pass,
            settings.start_port,
            &settings.listen_host,
            &settings.allow_ips,
            Some(&conf_path_by_fp),
            &settings.web_listen,
        )?;
        (
            cfg,
            SyncStats {
                added: allocated.len(),
                updated: 0,
                kept: 0,
                removed: removed_k,
            },
        )
    } else {
        let _ = fs::set_permissions(&conf_dir, fs::Permissions::from_mode(0o700));
        let cfg = build_wiremuxd_config_with_mode(
            &allocated,
            &user,
            &pass,
            settings.start_port,
            &settings.listen_host,
            &settings.allow_ips,
            None,
            &settings.web_listen,
        )?;
        let (new_state, st) = sync_kernel_tunnels(&allocated, &prev_state)?;
        write_secret_file(&state_file, &serialize_active_state(&new_state), 0o600)?;
        (cfg, st)
    };

    let cfg_path = opts.state_dir.join("wiremuxd.conf");
    let cfg_changed = fs::read_to_string(&cfg_path).ok().as_deref() != Some(cfg_text.as_str());
    if cfg_changed {
        write_secret_file(&cfg_path, &cfg_text, 0o640)?;
        chown_path(&cfg_path, &format!("root:{PROXY_USER}"))?;
    }

    let ports: Vec<u16> = allocated
        .iter()
        .map(|t| settings.start_port + t.slot as u16)
        .collect();
    let svc_active = run_cmd("systemctl", &["is-active", SERVICE_PROXY], None, false)?
        .stdout
        .trim()
        == "active";
    if !svc_active {
        run_cmd("systemctl", &["start", SERVICE_PROXY], None, true)?;
        wait_ports_ready(&ports);
    } else if cfg_changed || effective_mode == RunMode::Userspace {
        run_cmd(
            "systemctl",
            &["reload-or-restart", SERVICE_PROXY],
            None,
            true,
        )?;
        wait_ports_ready(&ports);
    }

    let pub_host = if settings.public_host.is_empty() {
        detect_public_ipv4()?
    } else {
        settings.public_host.clone()
    };
    let (plain_txt, named_txt, raw_txt) = format_export_lists(
        &allocated,
        &pub_host,
        &user,
        &pass,
        settings.start_port,
        settings.socks5,
    );
    write_secret_file(&opts.state_dir.join("proxies_url.txt"), &plain_txt, 0o600)?;
    write_secret_file(&opts.state_dir.join("proxies_named.txt"), &named_txt, 0o600)?;
    write_secret_file(&opts.state_dir.join("proxies_raw.txt"), &raw_txt, 0o600)?;

    if opts.ufw && which("ufw") {
        let max_slot = allocated.iter().map(|t| t.slot).max().unwrap_or(0);
        let end_port = settings.start_port as usize + max_slot.max(499);
        let range = format!("{}:{end_port}/tcp", settings.start_port);
        let _ = run_cmd(
            "ufw",
            &["allow", &range, "comment", UFW_COMMENT],
            None,
            false,
        );
    }

    let min_p = ports.first().copied().unwrap_or(settings.start_port);
    let max_p = ports.last().copied().unwrap_or(settings.start_port);
    let sdir = opts.state_dir.display();
    println!(
        "Active tunnels: {} [mode={}] (added={}, kept={}, updated={}, removed={}) ports {min_p} to {max_p}, user={user}",
        allocated.len(),
        effective_mode.as_str(),
        stats.added,
        stats.kept,
        stats.updated,
        stats.removed
    );
    println!("Standard URL list: {sdir}/proxies_url.txt");
    println!("Named URL list: {sdir}/proxies_named.txt");
    println!("Raw host:port:user:pass list: {sdir}/proxies_raw.txt");
    if !settings.web_listen.is_empty() {
        println!(
            "Web UI dashboard: http://{} (HTTP Basic Auth user={user})",
            settings.web_listen
        );
    }
    Ok(())
}

pub fn cmd_down(state_dir: &Path) -> Result<(), String> {
    require_root("down")?;
    let _ = run_cmd("systemctl", &["stop", SERVICE_PROXY], None, false);
    let removed = teardown_kernel_state();
    let _ = fs::remove_file(state_dir.join("active_state.tsv"));
    println!("Stopped {SERVICE_PROXY} and removed {removed} {IFACE_PREFIX}* interfaces.");
    Ok(())
}

pub fn cmd_uninstall(state_dir: &Path, purge: bool) -> Result<(), String> {
    require_root("uninstall")?;
    let _ = run_cmd(
        "systemctl",
        &["disable", "--now", SERVICE_PROXY],
        None,
        false,
    );
    let _ = run_cmd(
        "systemctl",
        &["disable", "--now", SERVICE_TUNNELS],
        None,
        false,
    );
    let removed = teardown_kernel_state();
    delete_ufw_wiremux_rules();
    for p in [
        format!("/etc/systemd/system/{SERVICE_PROXY}"),
        format!("/etc/systemd/system/{SERVICE_TUNNELS}"),
        "/etc/sysctl.d/99-wiremux.conf".to_string(),
        BIN_PATH.to_string(),
        "/usr/local/sbin/wiremux".to_string(),
        "/usr/local/bin/wiremuxd".to_string(),
    ] {
        let _ = fs::remove_file(p);
    }
    let _ = run_cmd("systemctl", &["daemon-reload"], None, false);
    if purge && state_dir.exists() {
        fs::remove_dir_all(state_dir)
            .map_err(|e| format!("Failed removing {}: {e}", state_dir.display()))?;
        println!(
            "Uninstalled wiremux, removed {removed} tunnels, and purged {}.",
            state_dir.display()
        );
    } else {
        let _ = fs::remove_file(state_dir.join("active_state.tsv"));
        println!(
            "Uninstalled wiremux and removed {removed} tunnels. Kept {} (rerun with --purge to delete stored .conf files and credentials).",
            state_dir.display()
        );
    }
    Ok(())
}

fn rewrite_proxy_to_loopback(px_url: &str) -> String {
    if let Some(at_idx) = px_url.find('@') {
        let after_at = &px_url[at_idx + 1..];
        if let Some(colon_idx) = after_at.find(':') {
            return format!("{}@127.0.0.1{}", &px_url[..at_idx], &after_at[colon_idx..]);
        }
    }
    px_url.to_string()
}

pub fn cmd_status(state_dir: &Path, probe: bool, as_json: bool) -> Result<(), String> {
    let svc_out = run_cmd("systemctl", &["is-active", SERVICE_PROXY], None, false)?;
    let svc = {
        let t = svc_out.stdout.trim();
        if t.is_empty() {
            "inactive"
        } else {
            t
        }
    };
    let mut live_ifaces: Vec<String> = list_live_wmux_ifaces().into_iter().collect();
    live_ifaces.sort_by_key(|name| iface_slot(name).unwrap_or(u32::MAX));
    let wmux_count = live_ifaces.len();

    let pid_out = run_cmd(
        "systemctl",
        &["show", "-p", "MainPID", "--value", SERVICE_PROXY],
        None,
        false,
    )?;
    let mut rss_kib = 0u64;
    let mut priv_kib = 0u64;
    let mut threads = 0u32;
    if let Ok(pid) = pid_out.stdout.trim().parse::<u32>() {
        if pid > 0 {
            if let Ok(smaps) = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")) {
                for line in smaps.lines() {
                    if let Some(rest) = line.strip_prefix("Rss:") {
                        if let Some(kb) =
                            rest.split_whitespace().next().and_then(|s| s.parse().ok())
                        {
                            rss_kib = kb;
                        }
                    } else if let Some(rest) = line.strip_prefix("Private_Dirty:") {
                        if let Some(kb) =
                            rest.split_whitespace().next().and_then(|s| s.parse().ok())
                        {
                            priv_kib = kb;
                        }
                    }
                }
            }
            if let Ok(st) = fs::read_to_string(format!("/proc/{pid}/status")) {
                for line in st.lines() {
                    if let Some(rest) = line.strip_prefix("Threads:") {
                        if let Some(n) = rest.split_whitespace().next().and_then(|s| s.parse().ok())
                        {
                            threads = n;
                        }
                    }
                }
            }
        }
    }

    let wg_health = run_cmd("wg", &["show", "all", "dump"], None, false)
        .map(|o| parse_wg_dump(&o.stdout))
        .unwrap_or_default();
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let settings: PersistedSettings = fs::read_to_string(state_dir.join("settings.env"))
        .map(|t| parse_settings(&t))
        .unwrap_or_default();

    let mut userspace_ports: Vec<(u16, String)> = Vec::new();
    if let Ok(cfg_txt) = fs::read_to_string(state_dir.join("wiremuxd.conf")) {
        for line in cfg_txt.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("listen_wg ") {
                if let Some((port_s, path_s)) = rest.trim().split_once(char::is_whitespace) {
                    if let Ok(port) = port_s.parse::<u16>() {
                        let name = Path::new(path_s.trim())
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("tunnel")
                            .to_string();
                        userspace_ports.push((port, name));
                    }
                }
            }
        }
    }
    userspace_ports.sort_by_key(|(p, _)| *p);
    let is_userspace = svc == "active" && live_ifaces.is_empty() && !userspace_ports.is_empty();
    let active_mode = if is_userspace { "userspace" } else { "kernel" };

    let recent_handshakes = live_ifaces
        .iter()
        .filter(|iface| {
            wg_health
                .get(*iface)
                .map(|h| {
                    h.latest_handshake > 0 && now_epoch.saturating_sub(h.latest_handshake) <= 180
                })
                .unwrap_or(false)
        })
        .count();

    let mut probed_by_port: HashMap<u16, (String, String)> = HashMap::new();
    let mut probed_rows: Vec<String> = Vec::new();
    if probe {
        let named = state_dir.join("proxies_named.txt");
        let probe_file = if named.is_file() {
            named
        } else {
            state_dir.join("proxies_url.txt")
        };
        if probe_file.is_file() {
            let content = fs::read_to_string(&probe_file).unwrap_or_default();
            let entries: Vec<(usize, String)> = content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .enumerate()
                .map(|(i, l)| (i, l.to_string()))
                .collect();
            let total = entries.len();
            if total > 0 {
                let workers = total.min(16);
                let queue = Mutex::new(VecDeque::from(entries));
                let results: Mutex<Vec<(u16, String, String)>> =
                    Mutex::new(vec![(0, String::new(), String::new()); total]);
                thread::scope(|s| {
                    for _ in 0..workers {
                        let q = &queue;
                        let r = &results;
                        s.spawn(move || loop {
                            let next = q.lock().unwrap().pop_front();
                            let Some((idx, line)) = next else {
                                break;
                            };
                            let (name, px_url) = match line.split_once('|') {
                                Some((n, u)) => (n, u),
                                None => ("px", line.as_str()),
                            };
                            let port: u16 = px_url
                                .rsplit(':')
                                .next()
                                .and_then(|p| p.parse().ok())
                                .unwrap_or(0);
                            let local_px = rewrite_proxy_to_loopback(px_url);
                            let ip_txt = match run_cmd(
                                "curl",
                                &[
                                    "-s",
                                    "--max-time",
                                    "8",
                                    "-x",
                                    &local_px,
                                    "https://api64.ipify.org",
                                ],
                                None,
                                false,
                            ) {
                                Ok(o) if o.ok && !o.stdout.trim().is_empty() => {
                                    o.stdout.trim().to_string()
                                }
                                _ => "FAIL".to_string(),
                            };
                            r.lock().unwrap()[idx] = (port, name.to_string(), ip_txt);
                        });
                    }
                });
                for (port, name, ip_txt) in results.into_inner().unwrap() {
                    probed_rows.push(format!("  {name} (:{port}) -> {ip_txt}"));
                    probed_by_port.insert(port, (name, ip_txt));
                }
            }
        }
    }

    if as_json {
        let mut tunnel_objs = Vec::new();
        let total_tunnels = if is_userspace {
            for (port, name) in &userspace_ports {
                let exit_field = if probe {
                    match probed_by_port.get(port) {
                        Some((_, ip)) => format!(",\"exit_ip\":{}", json_escape(ip)),
                        None => ",\"exit_ip\":null".to_string(),
                    }
                } else {
                    String::new()
                };
                tunnel_objs.push(format!(
                    "{{\"iface\":\"userspace\",\"name\":{},\"port\":{port},\"endpoint\":\"\",\"latest_handshake\":0,\"handshake_age_sec\":null,\"rx_bytes\":0,\"tx_bytes\":0{exit_field}}}",
                    json_escape(name)
                ));
            }
            userspace_ports.len()
        } else {
            for iface in &live_ifaces {
                let slot = iface_slot(iface).unwrap_or(0);
                let port = settings.start_port.saturating_add(slot as u16);
                let (endpoint, hs, age_json, rx, tx) = match wg_health.get(iface) {
                    Some(h) => {
                        let age = if h.latest_handshake > 0 {
                            now_epoch.saturating_sub(h.latest_handshake).to_string()
                        } else {
                            "null".to_string()
                        };
                        (
                            h.endpoint.as_str(),
                            h.latest_handshake,
                            age,
                            h.rx_bytes,
                            h.tx_bytes,
                        )
                    }
                    None => ("", 0, "null".to_string(), 0, 0),
                };
                let exit_field = if probe {
                    match probed_by_port.get(&port) {
                        Some((_, ip)) => format!(",\"exit_ip\":{}", json_escape(ip)),
                        None => ",\"exit_ip\":null".to_string(),
                    }
                } else {
                    String::new()
                };
                tunnel_objs.push(format!(
                    "{{\"iface\":{},\"port\":{port},\"endpoint\":{},\"latest_handshake\":{hs},\"handshake_age_sec\":{age_json},\"rx_bytes\":{rx},\"tx_bytes\":{tx}{exit_field}}}",
                    json_escape(iface),
                    json_escape(endpoint)
                ));
            }
            wmux_count
        };
        println!(
            "{{\"service\":{},\"mode\":{},\"rss_kib\":{rss_kib},\"private_dirty_kib\":{priv_kib},\"threads\":{threads},\"tunnels_total\":{total_tunnels},\"handshakes_recent\":{recent_handshakes},\"tunnels\":[{}]}}",
            json_escape(svc),
            json_escape(active_mode),
            tunnel_objs.join(",")
        );
        return Ok(());
    }

    let rss_mb = rss_kib as f64 / 1024.0;
    if is_userspace {
        println!(
            "wiremuxd service: {svc} | mode: userspace | tunnels: {} | wiremuxd RSS: {rss_mb:.1} MiB",
            userspace_ports.len()
        );
    } else {
        println!(
            "wiremuxd service: {svc} | mode: kernel | {IFACE_PREFIX} interfaces: {wmux_count} (recent handshakes: {recent_handshakes}/{wmux_count}) | wiremuxd RSS: {rss_mb:.1} MiB"
        );
    }
    for row in probed_rows {
        println!("{row}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rewrite_proxy_to_loopback() {
        assert_eq!(
            rewrite_proxy_to_loopback("http://user:pass@203.0.113.10:10000"),
            "http://user:pass@127.0.0.1:10000"
        );
        assert_eq!(
            rewrite_proxy_to_loopback("socks5://u:p@example.com:10005"),
            "socks5://u:p@127.0.0.1:10005"
        );
    }

    #[test]
    fn test_random_string_length_and_charset() {
        let s = random_string(b"abc123", 32).unwrap();
        assert_eq!(s.len(), 32);
        assert!(s.bytes().all(|b| b"abc123".contains(&b)));
    }
}
