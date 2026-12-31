//! wiremux: cross-platform single static Rust binary supporting both Linux kernel WireGuard
//! and zero-root userspace WireGuard (boringtun + smoltcp) on macOS, Windows, and Linux.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
use wiremux::config::RunMode;
use wiremux::config::{
    allocate_slots, format_export_lists, parse_port_map_json, parse_wg_conf,
    serialize_port_map_json, BASE_PORT, DEFAULT_STATE_DIR,
};
#[cfg(target_os = "linux")]
use wiremux::kernel::{self, UpOptions};
use wiremux::proxy::{self, EmbeddedRuntime};
use wiremux::web::{spawn_managed_web, ManagedConfig, ManagedController};

fn print_help() {
    println!(
        "wiremux {} : Cross-platform WireGuard HTTP/SOCKS5 multiplexer (kernel + userspace)\n\
\n\
Usage:\n\
  wiremux [--state-dir DIR] <command> [options]\n\
\n\
Cross-platform commands (macOS, Windows, Linux without root):\n\
  run --confs DIR [options]   Run all .conf files in userspace (boringtun + smoltcp) in 1 process\n\
  serve <config_path>         Run the multi-port HTTP/SOCKS5 proxy daemon (kernel or userspace)\n\
\n\
Linux VPS systemd commands (requires root):\n\
  install                     Install wiremux binary, sysctl, and systemd units\n\
  up [options]                Apply /etc/wiremux/confs with --mode auto|kernel|userspace\n\
  status [--json] [--probe]   Show tunnel health, RSS memory, and optional exit IPs\n\
  down                        Stop proxy daemon and remove all wmux* kernel interfaces\n\
  uninstall [--purge]         Remove systemd units, sysctl, UFW rules, and wiremux binary\n\
\n\
Options for `run`:\n\
  --confs DIR                 Folder containing WireGuard .conf files (optional when --web is set)\n\
  --start-port PORT           Base listening TCP port (default: {BASE_PORT})\n\
  --listen-host IP            Local bind address (default: 127.0.0.1)\n\
  --public-host HOST          Host written into exported proxy URLs (default: listen-host)\n\
  --user NAME                 Proxy username (default: auto-generated)\n\
  --pass SECRET               Proxy password (default: auto-generated)\n\
  --allow-ip CIDR             Restrict proxy access to IPv4/CIDR (repeatable or comma-separated)\n\
  --keepalive SECONDS         Override PersistentKeepalive (0 = on-demand, -1 = keep .conf)\n\
  --socks5                    Export socks5:// URLs (every port speaks both HTTP and SOCKS5)\n\
  --export-dir DIR            Directory to write proxies_{{url,named,raw}}.txt\n\
  --web IP:PORT               Enable embedded Web UI dashboard (e.g. 127.0.0.1:18080)\n\
  --web-token SECRET          Optional URL/header token for Web UI instead of Basic Auth\n\
\n\
Options for Linux `up` (persisted in <state-dir>/settings.env across reboots):\n\
  --mode auto|kernel|userspace  Select kernel WireGuard or zero-interface userspace mode\n\
  --start-port PORT           Base listening TCP port (default: {BASE_PORT})\n\
  --listen-host IP            Listening bind address (default: 0.0.0.0)\n\
  --public-host HOST          Override public IPv4/hostname in exported proxy lists\n\
  --web IP:PORT               Enable embedded Web UI dashboard inside wiremux serve\n\
  --no-web                    Disable persisted Web UI dashboard\n\
  --socks5 / --http           Choose socks5:// or http:// prefix in exported URLs\n\
  --new-password              Rotate proxy credentials\n\
  --allow-ip CIDR             Restrict proxy access to IPv4 or CIDR\n\
  --clear-allow-ip            Remove persisted --allow-ip restriction\n\
  --keepalive SECONDS         Override PersistentKeepalive (0 = on-demand, -1 = keep .conf)\n\
  --ufw                       Allow wiremux TCP port window in UFW",
        env!("CARGO_PKG_VERSION")
    );
}

fn gen_portable_secret(alphabet: &[u8], len: usize) -> String {
    // Use /dev/urandom on Unix; fallback to high-entropy system time mixing on non-Unix
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let limit = (256usize / alphabet.len()) * alphabet.len();
            let mut out = String::with_capacity(len);
            let mut buf = [0u8; 64];
            while out.len() < len && f.read_exact(&mut buf).is_ok() {
                for &b in &buf {
                    if (b as usize) < limit {
                        out.push(alphabet[(b as usize) % alphabet.len()] as char);
                        if out.len() == len {
                            break;
                        }
                    }
                }
            }
            if out.len() == len {
                return out;
            }
        }
    }
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        ^ (std::process::id() as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.push(alphabet[(seed as usize) % alphabet.len()] as char);
    }
    out
}

fn cmd_run(rest: &[String], state_dir: &Path) -> Result<(), String> {
    let mut confs_dir: Option<PathBuf> = None;
    let mut start_port: u16 = BASE_PORT;
    let mut listen_host = Ipv4Addr::LOCALHOST;
    let mut public_host = String::new();
    let mut user = String::new();
    let mut pass = String::new();
    let mut allow_ips: Vec<String> = Vec::new();
    let mut keepalive: i32 = -1;
    let mut socks5 = false;
    let mut export_dir: Option<PathBuf> = None;
    let mut web_bind: Option<SocketAddr> = None;
    let mut web_token: Option<String> = None;

    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--confs" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --confs".to_string())?;
                confs_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--start-port" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --start-port".to_string())?;
                start_port = v
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid --start-port: {v:?}"))?;
                i += 2;
            }
            "--listen-host" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --listen-host".to_string())?;
                listen_host = v
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("Invalid --listen-host IPv4: {v:?}"))?;
                i += 2;
            }
            "--public-host" => {
                public_host = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --public-host".to_string())?
                    .clone();
                i += 2;
            }
            "--user" => {
                user = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --user".to_string())?
                    .clone();
                i += 2;
            }
            "--pass" => {
                pass = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --pass".to_string())?
                    .clone();
                i += 2;
            }
            "--allow-ip" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --allow-ip".to_string())?;
                allow_ips.push(v.clone());
                i += 2;
            }
            "--keepalive" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --keepalive".to_string())?;
                keepalive = v
                    .parse::<i32>()
                    .map_err(|_| format!("Invalid --keepalive: {v:?}"))?;
                i += 2;
            }
            "--socks5" => {
                socks5 = true;
                i += 1;
            }
            "--export-dir" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --export-dir".to_string())?;
                export_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--web" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --web".to_string())?;
                let addr: SocketAddr = v
                    .parse()
                    .map_err(|_| format!("Invalid --web bind address (expected IP:PORT): {v:?}"))?;
                web_bind = Some(addr);
                i += 2;
            }
            "--web-token" => {
                let v = rest
                    .get(i + 1)
                    .ok_or_else(|| "Missing value for --web-token".to_string())?;
                web_token = Some(v.clone());
                i += 2;
            }
            other => return Err(format!("Unknown flag for `run`: {other:?}")),
        }
    }

    if user.is_empty() {
        user = format!(
            "wmux{}",
            gen_portable_secret(b"abcdefghijklmnopqrstuvwxyz0123456789", 5)
        );
    }
    if pass.is_empty() {
        pass = gen_portable_secret(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            22,
        );
    }

    if let Some(web_addr) = web_bind {
        let conf_dir = confs_dir.unwrap_or_else(|| PathBuf::from("confs"));
        let _ = fs::create_dir_all(&conf_dir);
        let mcfg = ManagedConfig {
            confs_dir: conf_dir,
            start_port,
            listen_host,
            public_host,
            user: user.clone(),
            pass: pass.clone(),
            allow_ips,
            keepalive,
            state_file: None,
            vpn_dir: None,
        };
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(2);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to build tokio runtime: {e}"))?;

        return rt.block_on(async move {
            let ctrl = Arc::new(tokio::sync::Mutex::new(ManagedController::new(mcfg)));
            if !ctrl.lock().await.list_conf_files().is_empty() {
                match ctrl.lock().await.start_tunnels().await {
                    Ok(n) => println!("wiremux userspace: started {n} tunnels"),
                    Err(e) => eprintln!("wiremux userspace: startup note: {e}"),
                }
            }
            let web_handle =
                spawn_managed_web(web_addr, Arc::clone(&ctrl), web_token.clone()).await?;
            if let Some(tok) = &web_token {
                println!(
                    "wiremux Web UI: http://{}/?token={tok}",
                    web_handle.local_addr
                );
            } else {
                println!(
                    "wiremux Web UI: http://{} (Basic Auth user={user}, pass={pass})",
                    web_handle.local_addr
                );
            }
            let _ = tokio::signal::ctrl_c().await;
            println!("Shutting down wiremux...");
            web_handle.shutdown().await;
            wiremux::cdp::shutdown_all_browsers();
            ctrl.lock().await.stop_tunnels().await;
            Ok(())
        });
    }

    let conf_dir = confs_dir.ok_or_else(|| {
        "Usage: wiremux run --confs <dir> [options] (or pass --web 127.0.0.1:18080)".to_string()
    })?;
    if !conf_dir.is_dir() {
        return Err(format!("Confs directory not found: {}", conf_dir.display()));
    }

    let mut conf_files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&conf_dir)
        .map_err(|e| format!("Failed reading {}: {e}", conf_dir.display()))?
        .flatten()
    {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if !name.starts_with('.') && name.ends_with(".conf") && p.is_file() {
                conf_files.push(p);
            }
        }
    }
    conf_files.sort();
    if conf_files.is_empty() {
        return Err(format!("No .conf files found in {}", conf_dir.display()));
    }

    let mut parsed = Vec::with_capacity(conf_files.len());
    for fp in &conf_files {
        let txt =
            fs::read_to_string(fp).map_err(|e| format!("Failed reading {}: {e}", fp.display()))?;
        let stem = fp.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let mut item = parse_wg_conf(&txt, stem)?;
        if keepalive >= 0 {
            item.keepalive = if keepalive == 0 {
                0
            } else {
                (keepalive as u16).clamp(10, 300)
            };
        }
        parsed.push(item);
    }

    let map_file = export_dir
        .as_deref()
        .unwrap_or(state_dir)
        .join("port_map.json");
    let existing_map: BTreeMap<String, usize> = fs::read_to_string(&map_file)
        .map(|t| parse_port_map_json(&t))
        .unwrap_or_default();
    let (allocated, new_map) = allocate_slots(parsed, &existing_map)?;
    if let Some(dir) = &export_dir {
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(&map_file, serialize_port_map_json(&new_map));
    }

    let pub_host = if public_host.is_empty() {
        listen_host.to_string()
    } else {
        public_host
    };

    let (plain, named, raw) =
        format_export_lists(&allocated, &pub_host, &user, &pass, start_port, socks5);
    if let Some(dir) = &export_dir {
        let _ = fs::write(dir.join("proxies_url.txt"), &plain);
        let _ = fs::write(dir.join("proxies_named.txt"), &named);
        let _ = fs::write(dir.join("proxies_raw.txt"), &raw);
    }

    let tunnels: Vec<(u16, _)> = allocated
        .iter()
        .map(|t| (start_port + t.slot as u16, t.conf.clone()))
        .collect();
    let min_p = tunnels.first().map(|(p, _)| *p).unwrap_or(start_port);
    let max_p = tunnels.last().map(|(p, _)| *p).unwrap_or(start_port);
    println!(
        "wiremux userspace: {} tunnels listening on {listen_host}:{min_p}..{max_p} (HTTP + SOCKS5, user={user})",
        tunnels.len()
    );
    print!("{named}");

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let engine = EmbeddedRuntime::start(listen_host, &user, &pass, &allow_ips, tunnels).await?;
        let _ = tokio::signal::ctrl_c().await;
        println!("Shutting down wiremux userspace tunnels...");
        engine.shutdown().await;
        Ok(())
    })
}

fn run_cli(args: &[String]) -> Result<(), String> {
    let mut state_dir = PathBuf::from(DEFAULT_STATE_DIR);
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "-V" | "--version" => {
                println!("wiremux {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--state-dir" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| "Missing value for --state-dir".to_string())?;
                state_dir = PathBuf::from(val);
                idx += 2;
            }
            s if s.starts_with("--state-dir=") => {
                state_dir = PathBuf::from(&s["--state-dir=".len()..]);
                idx += 1;
            }
            _ => break,
        }
    }

    let Some(cmd) = args.get(idx).map(String::as_str) else {
        print_help();
        return Err("Missing command".to_string());
    };
    let rest = &args[idx + 1..];

    match cmd {
        "run" => cmd_run(rest, &state_dir),
        "serve" => {
            let Some(cfg) = rest.first() else {
                return Err("Usage: wiremux serve <config_path>".to_string());
            };
            proxy::run_serve(PathBuf::from(cfg))
        }
        #[cfg(target_os = "linux")]
        "install" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                print_help();
                return Ok(());
            }
            kernel::cmd_install(&state_dir)
        }
        #[cfg(target_os = "linux")]
        "up" => {
            let mut opts = UpOptions {
                state_dir,
                start_port: None,
                public_host: None,
                listen_host: None,
                socks5: None,
                new_password: false,
                allow_ips: None,
                clear_allow_ip: false,
                keepalive: None,
                mode: None,
                web_listen: None,
                no_web: false,
                ufw: false,
            };
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "-h" | "--help" => {
                        print_help();
                        return Ok(());
                    }
                    "--mode" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --mode".to_string())?;
                        opts.mode = Some(RunMode::parse(v)?);
                        i += 2;
                    }
                    "--start-port" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --start-port".to_string())?;
                        let port = v
                            .parse::<u16>()
                            .map_err(|_| format!("Invalid --start-port: {v:?}"))?;
                        opts.start_port = Some(port);
                        i += 2;
                    }
                    "--listen-host" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --listen-host".to_string())?;
                        opts.listen_host = Some(v.clone());
                        i += 2;
                    }
                    "--public-host" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --public-host".to_string())?;
                        opts.public_host = Some(v.clone());
                        i += 2;
                    }
                    "--socks5" => {
                        opts.socks5 = Some(true);
                        i += 1;
                    }
                    "--http" => {
                        opts.socks5 = Some(false);
                        i += 1;
                    }
                    "--new-password" => {
                        opts.new_password = true;
                        i += 1;
                    }
                    "--allow-ip" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --allow-ip".to_string())?;
                        opts.allow_ips.get_or_insert_with(Vec::new).push(v.clone());
                        i += 2;
                    }
                    "--clear-allow-ip" => {
                        opts.clear_allow_ip = true;
                        i += 1;
                    }
                    "--keepalive" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --keepalive".to_string())?;
                        let ka = v
                            .parse::<i32>()
                            .map_err(|_| format!("Invalid --keepalive: {v:?}"))?;
                        opts.keepalive = Some(ka);
                        i += 2;
                    }
                    "--web" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or_else(|| "Missing value for --web".to_string())?;
                        opts.web_listen = Some(v.clone());
                        i += 2;
                    }
                    "--no-web" => {
                        opts.no_web = true;
                        i += 1;
                    }
                    "--ufw" => {
                        opts.ufw = true;
                        i += 1;
                    }
                    other => return Err(format!("Unknown flag for `up`: {other:?}")),
                }
            }
            kernel::cmd_up(opts)
        }
        #[cfg(target_os = "linux")]
        "down" => kernel::cmd_down(&state_dir),
        #[cfg(target_os = "linux")]
        "uninstall" => {
            let mut purge = false;
            for a in rest {
                match a.as_str() {
                    "--purge" => purge = true,
                    "-h" | "--help" => {
                        print_help();
                        return Ok(());
                    }
                    other => return Err(format!("Unknown flag for `uninstall`: {other:?}")),
                }
            }
            kernel::cmd_uninstall(&state_dir, purge)
        }
        #[cfg(target_os = "linux")]
        "status" => {
            let mut probe = false;
            let mut as_json = false;
            for a in rest {
                match a.as_str() {
                    "--probe" => probe = true,
                    "--json" => as_json = true,
                    "-h" | "--help" => {
                        print_help();
                        return Ok(());
                    }
                    other => return Err(format!("Unknown flag for `status`: {other:?}")),
                }
            }
            kernel::cmd_status(&state_dir, probe, as_json)
        }
        #[cfg(not(target_os = "linux"))]
        "install" | "up" | "down" | "uninstall" | "status" => Err(format!(
            "`{cmd}` manages Linux systemd/kernel tunnels. On macOS/Windows, use `wiremux run --confs <dir>` or the wiremux Desktop app."
        )),
        other => Err(format!("Unknown command: {other:?} (run `wiremux --help`)")),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(err) = run_cli(&args) {
        eprintln!("Error: {err}");
        process::exit(2);
    }
}
