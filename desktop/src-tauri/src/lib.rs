use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::oneshot;

use wiremux::config::BASE_PORT;
use wiremux::web::{spawn_managed_web, ManagedConfig, ManagedController};

struct DesktopState {
    dashboard_url: String,
    confs_dir: PathBuf,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    let _ = getrandom::getrandom(&mut buf);
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn random_alnum(len: usize) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let limit = (256 / ALPHA.len()) * ALPHA.len();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        let _ = getrandom::getrandom(&mut buf);
        for &b in &buf {
            if (b as usize) < limit {
                out.push(ALPHA[(b as usize) % ALPHA.len()] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    out
}

fn show_main_window(app: &AppHandle, url: &str) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }
    if let Ok(parsed) = Url::parse(url) {
        if let Ok(win) = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(parsed))
            .title("WireMux")
            .inner_size(1140.0, 760.0)
            .min_inner_size(860.0, 560.0)
            .center()
            .build()
        {
            let _ = win.show();
            let _ = win.set_focus();
        }
    }
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(st) = app.try_state::<DesktopState>() {
                show_main_window(app, &st.dashboard_url);
            }
        }))
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("wiremux-desktop"));
            let default_confs = data_dir.join("confs");
            let env_path = data_dir.join("desktop.env");
            let _ = fs::create_dir_all(&default_confs);

            let defaults = ManagedConfig {
                confs_dir: default_confs.clone(),
                start_port: BASE_PORT,
                listen_host: Ipv4Addr::LOCALHOST,
                public_host: String::new(),
                user: format!("wmux{}", random_alnum(5).to_ascii_lowercase()),
                pass: random_alnum(20),
                allow_ips: Vec::new(),
                keepalive: -1,
                state_file: Some(env_path.clone()),
                vpn_dir: Some(data_dir.join("vpn")),
            };
            let cfg = ManagedController::load_persisted(&env_path, defaults);
            let confs_dir = cfg.confs_dir.clone();
            let _ = fs::create_dir_all(&confs_dir);

            let token = random_hex(24);
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

            let token_bg = token.clone();
            std::thread::spawn(move || {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 4))
                    .unwrap_or(2);
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(workers)
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("Tokio init failed: {e}")));
                        return;
                    }
                };
                rt.block_on(async move {
                    let ctrl = Arc::new(tokio::sync::Mutex::new(ManagedController::new(cfg)));
                    ctrl.lock().await.persist_config();
                    if !ctrl.lock().await.list_conf_files().is_empty() {
                        let _ = ctrl.lock().await.start_tunnels().await;
                    }
                    match spawn_managed_web(
                        SocketAddr::from(([127, 0, 0, 1], 0)),
                        Arc::clone(&ctrl),
                        Some(token_bg),
                    )
                    .await
                    {
                        Ok(handle) => {
                            let _ = ready_tx.send(Ok(handle.local_addr));
                            let _ = shutdown_rx.await;
                            handle.shutdown().await;
                            ctrl.lock().await.stop_tunnels().await;
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                        }
                    }
                });
            });

            let web_addr = ready_rx
                .recv()
                .map_err(|e| format!("Failed starting WireMux engine: {e}"))?
                .map_err(|e| format!("WireMux Web UI bind error: {e}"))?;
            let dashboard_url = format!("http://{web_addr}/?token={token}");

            app.manage(DesktopState {
                dashboard_url: dashboard_url.clone(),
                confs_dir,
                shutdown_tx: Mutex::new(Some(shutdown_tx)),
            });

            let open_item = MenuItem::with_id(app, "open", "Open WireMux", true, None::<&str>)?;
            let browser_item =
                MenuItem::with_id(app, "browser", "Open in Browser", true, None::<&str>)?;
            let folder_item =
                MenuItem::with_id(app, "folder", "Open Configs Folder", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit WireMux", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[&open_item, &browser_item, &folder_item, &sep, &quit_item],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("WireMux")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => {
                        if let Some(st) = app.try_state::<DesktopState>() {
                            show_main_window(app, &st.dashboard_url);
                        }
                    }
                    "browser" => {
                        if let Some(st) = app.try_state::<DesktopState>() {
                            let _ = app.opener().open_url(&st.dashboard_url, None::<&str>);
                        }
                    }
                    "folder" => {
                        if let Some(st) = app.try_state::<DesktopState>() {
                            let _ = app
                                .opener()
                                .open_path(st.confs_dir.to_string_lossy().as_ref(), None::<&str>);
                        }
                    }
                    "quit" => {
                        wiremux::cdp::shutdown_all_browsers();
                        if let Some(st) = app.try_state::<DesktopState>() {
                            if let Some(tx) = st.shutdown_tx.lock().ok().and_then(|mut g| g.take())
                            {
                                let _ = tx.send(());
                            }
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(st) = app.try_state::<DesktopState>() {
                            show_main_window(app, &st.dashboard_url);
                        }
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _ = tray_builder.build(app)?;

            show_main_window(app.handle(), &dashboard_url);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("error building WireMux desktop application");

    app.run(|app_handle, event| {
        if let RunEvent::ExitRequested { .. } | RunEvent::Exit = event {
            wiremux::cdp::shutdown_all_browsers();
            if let Some(st) = app_handle.try_state::<DesktopState>() {
                if let Some(tx) = st.shutdown_tx.lock().ok().and_then(|mut g| g.take()) {
                    let _ = tx.send(());
                }
            }
        }
    });
}
