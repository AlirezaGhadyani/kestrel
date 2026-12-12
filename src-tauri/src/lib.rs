use std::sync::Arc;

use kestrel_core::ipc::{DaemonRequest, DaemonResponse};
use kestrel_core::parsers::parse_profile;
use kestrel_core::routing::ParallelRoutingPlan;
use kestrel_core::{
    ActiveTunnelInfo, BinaryHealth, EngineKind, EngineUpdateInfo, InstalledAppInfo, ParallelRole,
    Profile, SplitTunnelConfig,
};
use kestrel_daemon::client::send_or_local;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use kestrel_daemon::client::try_send_ipc;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use kestrel_daemon::platform::hidden_std_command;
use kestrel_daemon::TunnelManager;
#[cfg(desktop)]
use tauri::WindowEvent;
#[cfg(mobile)]
use tauri_plugin_kestrel_vpn::{KestrelVpnExt, MobileConnectRequest};
use tauri::{AppHandle, State};
use uuid::Uuid;

#[cfg(desktop)]
mod tray;

pub(crate) struct AppState {
    pub(crate) manager: Arc<TunnelManager>,
}

fn unwrap_response<T>(resp: DaemonResponse, map: impl FnOnce(DaemonResponse) -> Option<T>) -> Result<T, String> {
    match resp {
        DaemonResponse::Error { message } => Err(message),
        other => map(other).ok_or_else(|| "unexpected daemon response".to_string()),
    }
}

async fn dispatch(state: &State<'_, AppState>, req: DaemonRequest) -> Result<DaemonResponse, String> {
    send_or_local(&state.manager, req)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_health(state: State<'_, AppState>) -> Result<BinaryHealth, String> {
    let resp = dispatch(&state, DaemonRequest::GetHealth).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::Health(h) => Some(h),
        _ => None,
    })
}

#[tauri::command]
async fn list_profiles(state: State<'_, AppState>) -> Result<Vec<Profile>, String> {
    let resp = dispatch(&state, DaemonRequest::ListProfiles).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::Profiles(p) => Some(p),
        _ => None,
    })
}

#[tauri::command]
async fn import_profile_raw(
    #[allow(unused_variables)] app: AppHandle,
    state: State<'_, AppState>,
    name: Option<String>,
    raw: String,
    username: Option<String>,
    password: Option<String>,
) -> Result<Profile, String> {
    let mut profile = parse_profile(name.as_deref(), &raw).map_err(|e| e.to_string())?;
    if let kestrel_core::ProtocolConfig::OpenVpn(ref mut ovpn) = profile.config {
        if let Some(u) = username.filter(|s| !s.trim().is_empty()) {
            ovpn.username = Some(u.trim().to_string());
        }
        if let Some(p) = password.filter(|s| !s.is_empty()) {
            ovpn.password = Some(p);
        }
    }
    let resp = dispatch(
        &state,
        DaemonRequest::UpsertProfile {
            profile: Box::new(profile),
        },
    )
    .await?;
    let saved = unwrap_response(resp, |r| match r {
        DaemonResponse::ProfileSaved(p) => Some(*p),
        _ => None,
    })?;
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    Ok(saved)
}

#[tauri::command]
async fn update_openvpn_auth(
    state: State<'_, AppState>,
    profile_id: Uuid,
    username: String,
    password: String,
) -> Result<Profile, String> {
    let resp = dispatch(
        &state,
        DaemonRequest::UpdateOpenVpnAuth {
            profile_id,
            username,
            password,
        },
    )
    .await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::ProfileSaved(p) => Some(*p),
        _ => None,
    })
}

#[tauri::command]
async fn save_profile(
    #[allow(unused_variables)] app: AppHandle,
    state: State<'_, AppState>,
    profile: Profile,
) -> Result<Profile, String> {
    let resp = dispatch(
        &state,
        DaemonRequest::UpsertProfile {
            profile: Box::new(profile),
        },
    )
    .await?;
    let saved = unwrap_response(resp, |r| match r {
        DaemonResponse::ProfileSaved(p) => Some(*p),
        _ => None,
    })?;
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    Ok(saved)
}

#[tauri::command]
async fn rename_profile(
    #[allow(unused_variables)] app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Uuid,
    name: String,
) -> Result<Profile, String> {
    let resp = dispatch(&state, DaemonRequest::RenameProfile { profile_id, name }).await?;
    let saved = unwrap_response(resp, |r| match r {
        DaemonResponse::ProfileSaved(p) => Some(*p),
        _ => None,
    })?;
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    Ok(saved)
}

#[tauri::command]
async fn delete_profile(
    #[allow(unused_variables)] app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Uuid,
) -> Result<(), String> {
    let resp = dispatch(&state, DaemonRequest::DeleteProfile { profile_id }).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::Ok => Some(()),
        _ => None,
    })?;
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    Ok(())
}

#[cfg(mobile)]
async fn sync_mobile_tunnel(app: &AppHandle, manager: &TunnelManager) -> Result<(), String> {
    if let Some(payload) = manager.current_mobile_payload().await {
        app.kestrel_vpn()
            .connect(MobileConnectRequest {
                config_json: payload.config_json,
                split_mode: payload.split_mode,
                split_apps: payload.split_apps,
                dns_servers: payload.dns_servers,
            })
            .map_err(|e| e.to_string())?;
    } else {
        app.kestrel_vpn().disconnect().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn connect_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Uuid,
    username: Option<String>,
    password: Option<String>,
) -> Result<Vec<ActiveTunnelInfo>, String> {
    let resp = dispatch(
        &state,
        DaemonRequest::Connect {
            profile_id,
            username,
            password,
        },
    )
    .await?;
    let res = unwrap_response(resp, |r| match r {
        DaemonResponse::ActiveTunnels(t) => Some(t),
        _ => None,
    });
    #[cfg(mobile)]
    if res.is_ok() {
        sync_mobile_tunnel(&app, &state.manager).await?;
    }
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    res
}

#[tauri::command]
async fn disconnect_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Uuid,
) -> Result<Vec<ActiveTunnelInfo>, String> {
    let resp = dispatch(&state, DaemonRequest::Disconnect { profile_id }).await?;
    let res = unwrap_response(resp, |r| match r {
        DaemonResponse::ActiveTunnels(t) => Some(t),
        _ => None,
    });
    #[cfg(mobile)]
    if res.is_ok() {
        sync_mobile_tunnel(&app, &state.manager).await?;
    }
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    res
}

#[tauri::command]
async fn disconnect_all(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let resp = dispatch(&state, DaemonRequest::DisconnectAll).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::ActiveTunnels(_) => Some(()),
        _ => None,
    })?;
    #[cfg(mobile)]
    app.kestrel_vpn().disconnect().map_err(|e| e.to_string())?;
    #[cfg(desktop)]
    let _ = tray::rebuild_tray_menu(&app).await;
    Ok(())
}

#[tauri::command]
async fn get_active_tunnels(state: State<'_, AppState>) -> Result<Vec<ActiveTunnelInfo>, String> {
    let resp = dispatch(&state, DaemonRequest::GetStatus).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::ActiveTunnels(t) => Some(t),
        _ => None,
    })
}

#[tauri::command]
async fn update_split_tunnel(
    state: State<'_, AppState>,
    profile_id: Uuid,
    split_tunnel: SplitTunnelConfig,
) -> Result<Profile, String> {
    let resp = dispatch(
        &state,
        DaemonRequest::UpdateSplitTunnel {
            profile_id,
            split_tunnel,
        },
    )
    .await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::ProfileSaved(p) => Some(*p),
        _ => None,
    })
}

#[tauri::command]
async fn update_parallel_policy(
    state: State<'_, AppState>,
    profile_id: Uuid,
    parallel_role: ParallelRole,
    priority: u16,
) -> Result<Profile, String> {
    let resp = dispatch(
        &state,
        DaemonRequest::UpdateParallelPolicy {
            profile_id,
            parallel_role,
            priority,
        },
    )
    .await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::ProfileSaved(p) => Some(*p),
        _ => None,
    })
}

#[tauri::command]
async fn preview_routing_plan(state: State<'_, AppState>) -> Result<ParallelRoutingPlan, String> {
    let resp = dispatch(&state, DaemonRequest::PreviewRoutingPlan).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::RoutingPlan(p) => Some(p),
        _ => None,
    })
}

#[tauri::command]
async fn get_logs(state: State<'_, AppState>, limit: usize) -> Result<Vec<String>, String> {
    let resp = dispatch(&state, DaemonRequest::GetLogs { limit }).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::Logs(l) => Some(l),
        _ => None,
    })
}

#[tauri::command]
async fn list_installed_apps(state: State<'_, AppState>) -> Result<Vec<InstalledAppInfo>, String> {
    Ok(state.manager.discover_apps())
}

#[tauri::command]
async fn check_engine_updates(state: State<'_, AppState>) -> Result<Vec<EngineUpdateInfo>, String> {
    let resp = dispatch(&state, DaemonRequest::CheckEngineUpdates).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::EngineUpdates(u) => Some(u),
        _ => None,
    })
}

#[tauri::command]
async fn update_engine(
    state: State<'_, AppState>,
    engine: EngineKind,
) -> Result<EngineUpdateInfo, String> {
    let resp = dispatch(&state, DaemonRequest::UpdateEngine { engine }).await?;
    unwrap_response(resp, |r| match r {
        DaemonResponse::EngineUpdated(u) => Some(u),
        _ => None,
    })
}

#[tauri::command]
async fn start_elevated_daemon() -> Result<BinaryHealth, String> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        return Err("Android/iOS manage VPN permissions via OS VPN settings.".to_string());
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        // If already running elevated over IPC, return health immediately
        if let Ok(DaemonResponse::Health(h)) = try_send_ipc(&DaemonRequest::GetHealth).await {
            if h.elevated_privileges {
                return Ok(h);
            }
        }

        let daemon_bin = locate_daemon_binary().ok_or_else(|| {
            "Could not locate kestrel-daemon executable. Reinstall Kestrel or build kestrel-daemon."
                .to_string()
        })?;

        #[cfg(target_os = "windows")]
        {
            let path_escaped = daemon_bin.to_string_lossy().replace('\'', "''");
            let ps_cmd = format!(
                "Start-Process -FilePath '{path_escaped}' -Verb RunAs -WindowStyle Hidden"
            );
            let status = hidden_std_command("powershell")
                .args(["-NoProfile", "-Command", &ps_cmd])
                .status()
                .map_err(|e| format!("Failed to trigger UAC elevation: {e}"))?;
            if !status.success() {
                return Err("Administrator elevation was cancelled or denied.".to_string());
            }
        }

        #[cfg(target_os = "macos")]
        {
            let path_escaped = daemon_bin.to_string_lossy().replace('"', "\\\"");
            let script = format!("do shell script \"\\\"{path_escaped}\\\" >/dev/null 2>&1 &\" with administrator privileges");
            let status = hidden_std_command("osascript")
                .args(["-e", &script])
                .status()
                .map_err(|e| format!("Failed to trigger macOS elevation: {e}"))?;
            if !status.success() {
                return Err("Administrator elevation was cancelled.".to_string());
            }
        }

        #[cfg(target_os = "linux")]
        {
            let mut child = std::process::Command::new("pkexec")
                .arg(&daemon_bin)
                .spawn()
                .map_err(|e| format!("Failed to trigger pkexec elevation: {e}"))?;
            let _ = child.try_wait();
        }

        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if let Ok(DaemonResponse::Health(h)) = try_send_ipc(&DaemonRequest::GetHealth).await {
                if h.elevated_privileges {
                    return Ok(h);
                }
            }
        }

        Err("Admin daemon did not respond on IPC within 6 seconds.".to_string())
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn locate_daemon_binary() -> Option<std::path::PathBuf> {
    let exe_name = if cfg!(target_os = "windows") {
        "kestrel-daemon.exe"
    } else {
        "kestrel-daemon"
    };

    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            for candidate in [
                dir.join(exe_name),
                dir.join("resources").join(exe_name),
                dir.join("..").join("Resources").join(exe_name),
            ] {
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    for sys_path in [
        format!("/usr/lib/kestrel/{exe_name}"),
        format!("/usr/local/bin/{exe_name}"),
        format!("/usr/bin/{exe_name}"),
    ] {
        let p = std::path::PathBuf::from(sys_path);
        if p.exists() {
            return Some(p);
        }
    }

    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let cargo_bin = std::path::PathBuf::from(home)
            .join(".cargo")
            .join("bin")
            .join(exe_name);
        if cargo_bin.exists() {
            return Some(cargo_bin);
        }
    }

    None
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let manager = TunnelManager::with_default_paths().expect("failed to initialize TunnelManager");

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_kestrel_vpn::init())
        .manage(AppState {
            manager: Arc::clone(&manager),
        });

    #[cfg(desktop)]
    let builder = builder
        .setup(|app| {
            tray::setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        });

    builder
        .invoke_handler(tauri::generate_handler![
            get_health,
            list_profiles,
            import_profile_raw,
            update_openvpn_auth,
            save_profile,
            rename_profile,
            delete_profile,
            connect_profile,
            disconnect_profile,
            disconnect_all,
            get_active_tunnels,
            update_split_tunnel,
            update_parallel_policy,
            preview_routing_plan,
            get_logs,
            list_installed_apps,
            check_engine_updates,
            update_engine,
            start_elevated_daemon
        ])
        .run(tauri::generate_context!())
        .expect("error while running Kestrel");
}
