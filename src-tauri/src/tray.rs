use std::collections::HashSet;
use std::sync::Arc;

use kestrel_core::ipc::{DaemonRequest, DaemonResponse};
use kestrel_core::{Profile, ProtocolConfig, ProtocolKind, TunnelStatus};
use kestrel_daemon::client::send_or_local;
use kestrel_daemon::TunnelManager;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

pub const TRAY_ID: &str = "kestrel-tray";

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn protocol_badge(proto: &ProtocolKind) -> &'static str {
    match proto {
        ProtocolKind::WireGuard => "WG",
        ProtocolKind::OpenVpn => "OpenVPN",
        ProtocolKind::Vless => "VLESS",
        ProtocolKind::Vmess => "VMess",
        ProtocolKind::Trojan => "Trojan",
        ProtocolKind::Shadowsocks => "SS",
        ProtocolKind::Hysteria2 => "Hy2",
        ProtocolKind::Socks5 => "SOCKS5",
        ProtocolKind::Custom => "Custom",
    }
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let header = MenuItem::with_id(app, "header", "Kestrel VPN — Loading...", false, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let show_item = MenuItem::with_id(app, "show", "Open Kestrel", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Kestrel", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&header, &sep, &show_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("Kestrel VPN");

    #[cfg(not(target_os = "macos"))]
    {
        builder = builder.show_menu_on_left_click(false);
    }

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                #[cfg(not(target_os = "macos"))]
                show_main_window(tray.app_handle());
                let _ = tray;
            }
        })
        .on_menu_event(|app, event| {
            let id = event.id.as_ref().to_string();
            if id == "show" {
                show_main_window(app);
            } else if id == "quit" {
                app.exit(0);
            } else if id == "disconnect_all" {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = handle.state::<crate::AppState>();
                    let _ = send_or_local(&state.manager, DaemonRequest::DisconnectAll).await;
                    let _ = rebuild_tray_menu(&handle).await;
                    let _ = handle.emit("kestrel://state-changed", ());
                });
            } else if let Some(raw_uuid) = id.strip_prefix("profile:") {
                if let Ok(profile_id) = Uuid::parse_str(raw_uuid) {
                    let handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        handle_tray_profile_toggle(&handle, profile_id).await;
                    });
                }
            }
        })
        .build(app)?;

    let handle = app.handle().clone();
    tauri::async_runtime::spawn(async move {
        let _ = rebuild_tray_menu(&handle).await;
        let mut last_sig = String::new();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            let state = handle.state::<crate::AppState>();
            let sig = compute_tray_signature(&state.manager).await;
            if sig != last_sig {
                last_sig = sig;
                let _ = rebuild_tray_menu(&handle).await;
            }
        }
    });

    Ok(())
}

async fn fetch_profiles_and_connected(
    manager: &Arc<TunnelManager>,
) -> (Vec<Profile>, HashSet<Uuid>) {
    let profiles = match send_or_local(manager, DaemonRequest::ListProfiles).await {
        Ok(DaemonResponse::Profiles(mut list)) => {
            list.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.name.cmp(&b.name)));
            list
        }
        _ => Vec::new(),
    };
    let connected = match send_or_local(manager, DaemonRequest::GetStatus).await {
        Ok(DaemonResponse::ActiveTunnels(list)) => list
            .into_iter()
            .filter(|t| t.status == TunnelStatus::Connected)
            .map(|t| t.profile_id)
            .collect(),
        _ => HashSet::new(),
    };
    (profiles, connected)
}

async fn compute_tray_signature(manager: &Arc<TunnelManager>) -> String {
    let (profiles, connected) = fetch_profiles_and_connected(manager).await;
    profiles
        .iter()
        .map(|p| {
            let on = if connected.contains(&p.id) { '1' } else { '0' };
            format!("{}:{}:{}", p.id, p.name, on)
        })
        .collect::<Vec<_>>()
        .join("|")
}

async fn handle_tray_profile_toggle(app: &AppHandle, profile_id: Uuid) {
    let state = app.state::<crate::AppState>();
    let (profiles, connected) = fetch_profiles_and_connected(&state.manager).await;
    let is_connected = connected.contains(&profile_id);

    if is_connected {
        match send_or_local(&state.manager, DaemonRequest::Disconnect { profile_id }).await {
            Ok(DaemonResponse::Error { message }) => {
                show_main_window(app);
                let _ = app.emit("kestrel://tray-error", message);
            }
            Err(err) => {
                show_main_window(app);
                let _ = app.emit("kestrel://tray-error", err.to_string());
            }
            _ => {}
        }
        let _ = rebuild_tray_menu(app).await;
        let _ = app.emit("kestrel://state-changed", ());
        return;
    }

    if let Some(prof) = profiles.iter().find(|p| p.id == profile_id) {
        if let ProtocolConfig::OpenVpn(ovpn) = &prof.config {
            let has_pass = ovpn.password.as_ref().is_some_and(|p| !p.is_empty());
            if ovpn.requires_auth && !has_pass {
                show_main_window(app);
                let _ = app.emit("kestrel://prompt-auth", profile_id.to_string());
                let _ = rebuild_tray_menu(app).await;
                return;
            }
        }
    }

    match send_or_local(
        &state.manager,
        DaemonRequest::Connect {
            profile_id,
            username: None,
            password: None,
        },
    )
    .await
    {
        Ok(DaemonResponse::Error { message }) => {
            show_main_window(app);
            if message.contains("AUTH_REQUIRED") || message.contains("AUTH_FAILED") {
                let _ = app.emit("kestrel://prompt-auth", profile_id.to_string());
            } else {
                let _ = app.emit("kestrel://tray-error", message);
            }
        }
        Err(err) => {
            show_main_window(app);
            let _ = app.emit("kestrel://tray-error", err.to_string());
        }
        _ => {}
    }

    let _ = rebuild_tray_menu(app).await;
    let _ = app.emit("kestrel://state-changed", ());
}

pub async fn rebuild_tray_menu(app: &AppHandle) -> tauri::Result<()> {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return Ok(());
    };
    let state = app.state::<crate::AppState>();
    let (profiles, connected) = fetch_profiles_and_connected(&state.manager).await;
    let connected_count = connected.len();

    let header_text = if connected_count == 0 {
        "Kestrel VPN — Disconnected".to_string()
    } else if connected_count == 1 {
        "Kestrel VPN — 1 tunnel active".to_string()
    } else {
        format!("Kestrel VPN — {connected_count} tunnels active")
    };

    let tooltip = if connected_count == 0 {
        "Kestrel VPN — Disconnected".to_string()
    } else {
        let names: Vec<String> = profiles
            .iter()
            .filter(|p| connected.contains(&p.id))
            .map(|p| p.name.clone())
            .collect();
        format!("Kestrel VPN — Active: {}", names.join(", "))
    };

    let menu = Menu::new(app)?;
    let header_item = MenuItem::with_id(app, "header", &header_text, false, None::<&str>)?;
    menu.append(&header_item)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;

    if profiles.is_empty() {
        let empty = MenuItem::with_id(
            app,
            "empty",
            "No VPN profiles saved",
            false,
            None::<&str>,
        )?;
        menu.append(&empty)?;
    } else {
        for prof in &profiles {
            let is_on = connected.contains(&prof.id);
            let label = format!("{}  [{}]", prof.name, protocol_badge(&prof.protocol));
            let item = CheckMenuItem::with_id(
                app,
                format!("profile:{}", prof.id),
                label,
                true,
                is_on,
                None::<&str>,
            )?;
            menu.append(&item)?;
        }
    }

    menu.append(&PredefinedMenuItem::separator(app)?)?;
    let disconnect_all = MenuItem::with_id(
        app,
        "disconnect_all",
        "Disconnect All Tunnels",
        connected_count > 0,
        None::<&str>,
    )?;
    let show_item = MenuItem::with_id(app, "show", "Open Kestrel", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Kestrel", true, None::<&str>)?;
    menu.append(&disconnect_all)?;
    menu.append(&show_item)?;
    menu.append(&quit_item)?;

    tray.set_menu(Some(menu))?;
    let _ = tray.set_tooltip(Some(tooltip));
    Ok(())
}
