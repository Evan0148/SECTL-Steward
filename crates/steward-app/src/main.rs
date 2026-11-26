//! Entrypoint for SECTL 集控管家 (`steward-app`) with tray residency, dynamic WebView lifecycle, and `--steward-shot` mode.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod host;
mod state;
mod tray;
mod windows;

use crate::host::DesktopStewardHost;
use crate::state::StewardRuntime;
use crate::tray::init_tray;
use crate::windows::{
    close_window, open_or_focus_main_window, open_power_overlay, OVERLAY_POWER_LABEL,
};
use std::path::PathBuf;
use std::sync::Arc;
use steward_core::{
    CommandDispatcher, ControlEvent, ControlHubRunner, IpcKind, IpcMessage, NoopProtector,
    StewardIpcServer, StewardStore, DEFAULT_PIPE_NAME,
};
use steward_win::{DpapiProtector, DryRunPowerExecutor, SingleInstanceGuard, Win32PowerExecutor};
use tauri::{Manager, RunEvent};

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "steward=info,warn".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--steward-shot") {
        let out_dir = args
            .get(pos + 1)
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("steward-shot"));
        run_offline_shot(&out_dir);
        return;
    }

    let background_only = args.iter().any(|a| a == "--background");
    let guard = match SingleInstanceGuard::acquire() {
        Ok(Some(g)) => Some(g),
        Ok(None) => {
            // Signal the running instance via NamedPipe to reveal/focus its console window.
            #[cfg(windows)]
            if !background_only {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let req = IpcMessage {
                        id: "wake-1".into(),
                        kind: IpcKind::Req,
                        topic: "window.open".into(),
                        payload: serde_json::json!({}),
                    };
                    let _ = rt.block_on(steward_core::ipc::send_pipe_request(
                        DEFAULT_PIPE_NAME,
                        &req,
                    ));
                }
            }
            return;
        }
        Err(err) => {
            eprintln!("Single-instance check warning: {err}");
            None
        }
    };

    let store = StewardStore::new(StewardStore::default_base_dir(), Arc::new(DpapiProtector))
        .expect("Failed to open SECTL Steward local store");
    let runtime = StewardRuntime::build(store, Arc::new(Win32PowerExecutor), guard, None)
        .expect("Failed to initialize SECTL Steward runtime");

    let rt_setup = Arc::clone(&runtime);
    let rt_run = Arc::clone(&runtime);

    let app = tauri::Builder::default()
        .manage(Arc::clone(&runtime))
        .invoke_handler(tauri::generate_handler![
            commands::get_snapshot,
            commands::save_connection_settings,
            commands::set_control_enabled,
            commands::set_local_remote_allowed,
            commands::set_autostart,
            commands::set_theme,
            commands::start_sectl_login,
            commands::cancel_sectl_login,
            commands::logout_sectl,
            commands::enroll_with_pair_code,
            commands::list_my_sites,
            commands::enroll_with_account,
            commands::clear_enrollment,
            commands::fetch_class_tree,
            commands::bind_class,
            commands::launch_app_local,
            commands::set_admin_pin,
            commands::verify_admin_pin_and_unlock,
            commands::cancel_power_countdown,
            commands::dismiss_broadcast,
            commands::trigger_screen_off,
            commands::preview_overlay,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = rt_setup.app_handle.set(handle.clone());

            let tray_controls = init_tray(&handle, Arc::clone(&rt_setup))?;
            app.manage(tray_controls);

            let host = Arc::new(DesktopStewardHost {
                runtime: Arc::clone(&rt_setup),
            });
            let dispatcher = Arc::new(CommandDispatcher::new(
                rt_setup.store.clone(),
                host,
                Arc::clone(&rt_setup.settings),
                Arc::clone(&rt_setup.state),
            ));
            let runner = Arc::new(ControlHubRunner::new(
                rt_setup.store.clone(),
                dispatcher,
                Arc::clone(&rt_setup.settings),
                Arc::clone(&rt_setup.state),
                Arc::clone(&rt_setup.credential),
            ));
            let _ = rt_setup.runner.set(Arc::clone(&runner));

            // 1. Background SECTL Control Hub WebSocket loop
            let runner_loop = Arc::clone(&runner);
            let ws_cancel = rt_setup.shutdown_token.clone();
            tauri::async_runtime::spawn(async move {
                runner_loop.run(ws_cancel).await;
            });

            // 2. Overlapped NamedPipe IPC loop for sibling SECTL apps
            let (ipc_server, mut class_rx) = StewardIpcServer::new(
                rt_setup.pipe_name.clone(),
                Arc::clone(&rt_setup.settings),
            );
            let mut open_rx = ipc_server.subscribe_open_window();
            let ipc_cancel = rt_setup.shutdown_token.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(err) = ipc_server.run(ipc_cancel).await {
                    tracing::error!("Steward NamedPipe IPC error: {err}");
                }
            });

            // 2b. Bring main console window to front when second instance signals window.open
            let app_wake = handle.clone();
            let wake_cancel = rt_setup.shutdown_token.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        _ = wake_cancel.cancelled() => break,
                        res = open_rx.recv() => {
                            if res.is_ok() {
                                let _ = open_or_focus_main_window(&app_wake, None);
                            }
                        }
                    }
                }
            });

            // 3. Synchronize class updates from sibling apps to local settings
            let rt_class = Arc::clone(&rt_setup);
            let class_cancel = rt_setup.shutdown_token.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        _ = class_cancel.cancelled() => break,
                        evt = class_rx.recv() => {
                            if let Ok(changed) = evt {
                                {
                                    let mut s = rt_class.settings.lock().expect("settings lock");
                                    s.bound_class_id = changed.class_id;
                                    if changed.class_label.is_some() {
                                        s.bound_class_label = changed.class_label;
                                    }
                                    let _ = rt_class.store.save_settings(&s);
                                }
                                rt_class.emit_snapshot();
                            }
                        }
                    }
                }
            });

            // 4. Control Hub events -> recent log & UI refresh
            let mut hub_rx = runner.subscribe();
            let rt_hub = Arc::clone(&rt_setup);
            let hub_cancel = rt_setup.shutdown_token.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        _ = hub_cancel.cancelled() => break,
                        evt = hub_rx.recv() => {
                            if let Ok(event) = evt {
                                match event {
                                    ControlEvent::StatusChanged { detail, .. } => {
                                        *rt_hub.status_detail.lock().expect("detail lock") = detail;
                                    }
                                    ControlEvent::CommandLogged { id, cmd, ok, message } => {
                                        rt_hub.push_command_log(id, cmd, ok, message);
                                    }
                                    ControlEvent::DesiredStateUpdated { .. }
                                    | ControlEvent::Revoked { .. } => {}
                                }
                                rt_hub.emit_snapshot();
                            }
                        }
                    }
                }
            });

            // 5. Power countdown ticks -> open/update/close top cancellation banner
            let mut pwr_rx = rt_setup.power.subscribe();
            let rt_pwr = Arc::clone(&rt_setup);
            let pwr_cancel = rt_setup.shutdown_token.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        _ = pwr_cancel.cancelled() => break,
                        evt = pwr_rx.recv() => {
                            if let Ok(pe) = evt {
                                if let Some(app_ref) = rt_pwr.app_handle.get() {
                                    if pe.active {
                                        let _ = open_power_overlay(app_ref);
                                    } else {
                                        close_window(app_ref, OVERLAY_POWER_LABEL);
                                    }
                                }
                                rt_pwr.emit_snapshot();
                            }
                        }
                    }
                }
            });

            if !background_only {
                open_or_focus_main_window(&handle, None)?;
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Failed to build SECTL Steward Tauri application");

    app.run(move |_app_handle, event| {
        if let RunEvent::ExitRequested { api, .. } = event {
            if !rt_run.should_exit() {
                // Closing the main dashboard WebView frees WebView2 RAM while keeping Tray + core alive.
                api.prevent_exit();
            }
        }
    });
}

fn run_offline_shot(out_dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(out_dir);
    let temp_store_dir = out_dir.join("offline-store");
    let store = StewardStore::new(temp_store_dir, Arc::new(NoopProtector))
        .expect("Failed to open offline shot store");
    let rt = StewardRuntime::build(
        store,
        Arc::new(DryRunPowerExecutor::default()),
        None,
        Some(r"\\.\pipe\sectl-steward-offline-shot".into()),
    )
    .expect("Failed to build offline Steward runtime");
    rt.refresh_summary_sync();
    let snapshot = rt.snapshot();
    let json = serde_json::to_string_pretty(&snapshot).unwrap_or_default();
    let out_file = out_dir.join("steward-shot-snapshot.json");
    std::fs::write(&out_file, json).expect("Failed to write shot snapshot");
    let _ = std::fs::write(
        out_dir.join("oauth-callback-light.html"),
        steward_core::build_callback_html(
            true,
            "您已允许通过 SECTL 账号访问集控地点与设备管理权限。",
            steward_core::ThemeMode::Light,
        ),
    );
    let _ = std::fs::write(
        out_dir.join("oauth-callback-dark.html"),
        steward_core::build_callback_html(
            true,
            "您已允许通过 SECTL 账号访问集控地点与设备管理权限。",
            steward_core::ThemeMode::Dark,
        ),
    );
    println!(
        "STEWARD_SHOT_OK apps={} writable={} pipe={}",
        snapshot.apps.len(),
        snapshot
            .summary
            .freeze_status
            .as_ref()
            .map(|f| f.appdata_writable)
            .unwrap_or(false),
        snapshot.pipe_name
    );
}
