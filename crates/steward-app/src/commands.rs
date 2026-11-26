//! Tauri IPC command handlers called by the Vue 3 Steward frontend.

use crate::state::{BroadcastNoticeState, LockOverlayState, StewardRuntime, StewardSnapshot};
use crate::tray::TrayControls;
use crate::windows::{
    close_window, open_broadcast_overlay, open_lock_overlay, open_power_overlay,
    OVERLAY_BROADCAST_LABEL, OVERLAY_LOCK_LABEL, OVERLAY_POWER_LABEL,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use steward_core::{
    build_authorize_url, create_pkce_pair, normalize_base_url, start_loopback_callback, ApiError,
    AppTarget, DeviceAuthBody, DeviceCredential, PinHash, PowerAction, PowerScheduleRequest,
    SiteSummary, SiteTree, ThemeMode, STEWARD_OAUTH_CLIENT_ID, STEWARD_OAUTH_SCOPES,
};
use tauri::{AppHandle, State};
use tokio_util::sync::CancellationToken;

#[tauri::command]
pub async fn get_snapshot(rt: State<'_, Arc<StewardRuntime>>) -> Result<StewardSnapshot, String> {
    let rt_bg = Arc::clone(rt.inner());
    tokio::task::spawn_blocking(move || {
        rt_bg.refresh_summary_sync();
        rt_bg.snapshot()
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_connection_settings(
    rt: State<'_, Arc<StewardRuntime>>,
    server_url: String,
    device_name: String,
) -> Result<StewardSnapshot, String> {
    let normalized_url = normalize_base_url(&server_url).map_err(|e| e.to_string())?;
    let trimmed_name = device_name.trim().to_string();
    if trimmed_name.is_empty() {
        return Err("设备名称不能为空".into());
    }
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.server_url = normalized_url;
        s.device_name = trimmed_name;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    if let Some(runner) = rt.runner.get() {
        runner.notify_config_changed();
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub fn set_control_enabled(
    rt: State<'_, Arc<StewardRuntime>>,
    enabled: bool,
) -> Result<StewardSnapshot, String> {
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.control_enabled = enabled;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    if let Some(runner) = rt.runner.get() {
        runner.notify_config_changed();
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub fn set_local_remote_allowed(
    rt: State<'_, Arc<StewardRuntime>>,
    tray: State<'_, TrayControls>,
    allowed: bool,
) -> Result<StewardSnapshot, String> {
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.local_remote_allowed = allowed;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    let _ = tray.remote_allowed_item.set_checked(allowed);
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub fn set_autostart(
    rt: State<'_, Arc<StewardRuntime>>,
    enabled: bool,
) -> Result<StewardSnapshot, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    steward_win::set_autostart_enabled(enabled, &exe)?;
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.autostart = enabled;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub fn set_theme(
    rt: State<'_, Arc<StewardRuntime>>,
    theme: ThemeMode,
) -> Result<StewardSnapshot, String> {
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.theme = theme;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub async fn start_sectl_login(
    rt: State<'_, Arc<StewardRuntime>>,
) -> Result<StewardSnapshot, String> {
    if let Some(prev) = rt.login_cancel.lock().expect("cancel lock").take() {
        prev.cancel();
    }
    let cancel = CancellationToken::new();
    *rt.login_cancel.lock().expect("cancel lock") = Some(cancel.clone());
    *rt.login_error.lock().expect("err lock") = None;

    let theme = rt.settings.lock().expect("settings lock").theme;
    let (state_str, verifier, challenge) = create_pkce_pair();
    let (redirect_uri, rx) = start_loopback_callback(state_str.clone(), theme, cancel.clone())
        .await
        .map_err(|e| e.to_string())?;

    let authorize_url = build_authorize_url(
        STEWARD_OAUTH_CLIENT_ID,
        &redirect_uri,
        STEWARD_OAUTH_SCOPES,
        &state_str,
        &challenge,
    );

    if let Err(err) = steward_win::open_https_url(&authorize_url) {
        cancel.cancel();
        *rt.login_error.lock().expect("err lock") = Some(err.clone());
        return Err(err);
    }

    rt.login_pending.store(true, Ordering::SeqCst);
    rt.emit_snapshot();

    let rt_bg = Arc::clone(rt.inner());
    let device_uuid = rt_bg.account.device_uuid();
    tokio::spawn(async move {
        let result = async {
            let cb = rx
                .await
                .map_err(|_| "登录回调监听意外关闭".to_string())?
                .map_err(|e| e.to_string())?;
            let session = rt_bg
                .account
                .oauth()
                .exchange_code(&cb.code, &redirect_uri, verifier.as_str(), &device_uuid)
                .await
                .map_err(|e| e.to_string())?;
            rt_bg
                .account
                .save_session(&session)
                .map_err(|e| e.to_string())?;

            let server_url = rt_bg.settings.lock().expect("settings lock").server_url.clone();
            if let Ok(sites) = rt_bg.api.list_my_sites(&server_url, &session.access_token).await {
                *rt_bg.account_sites.lock().expect("sites lock") = sites;
            }
            Ok::<(), String>(())
        }
        .await;

        rt_bg.login_pending.store(false, Ordering::SeqCst);
        *rt_bg.login_cancel.lock().expect("cancel lock") = None;
        if let Err(err) = result {
            if !cancel.is_cancelled() {
                *rt_bg.login_error.lock().expect("err lock") = Some(err);
            }
        }
        rt_bg.emit_snapshot();
    });

    Ok(rt.snapshot())
}

#[tauri::command]
pub fn cancel_sectl_login(rt: State<'_, Arc<StewardRuntime>>) -> StewardSnapshot {
    if let Some(tok) = rt.login_cancel.lock().expect("cancel lock").take() {
        tok.cancel();
    }
    rt.login_pending.store(false, Ordering::SeqCst);
    *rt.login_error.lock().expect("err lock") = None;
    rt.emit_snapshot();
    rt.snapshot()
}

#[tauri::command]
pub async fn logout_sectl(
    rt: State<'_, Arc<StewardRuntime>>,
) -> Result<StewardSnapshot, String> {
    rt.account.sign_out().await.map_err(|e| e.to_string())?;
    rt.account_sites.lock().expect("sites lock").clear();
    *rt.login_error.lock().expect("err lock") = None;
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub async fn enroll_with_pair_code(
    rt: State<'_, Arc<StewardRuntime>>,
    site_id: String,
    pair_code: String,
    server_url: String,
    device_name: String,
) -> Result<StewardSnapshot, String> {
    let host = sysinfo_host_fallback(&device_name);
    let base = normalize_base_url(&server_url).map_err(|e| e.to_string())?;
    let res = rt
        .api
        .enroll_with_pair_code(&base, &site_id, &pair_code, &device_name, &host, None)
        .await
        .map_err(|e| e.to_string())?;
    persist_enrollment(&rt, base, device_name, res)?;
    Ok(rt.snapshot())
}

#[tauri::command]
pub async fn list_my_sites(
    rt: State<'_, Arc<StewardRuntime>>,
    server_url: String,
) -> Result<Vec<SiteSummary>, String> {
    let base = normalize_base_url(&server_url).map_err(|e| e.to_string())?;
    let mut token = rt
        .account
        .get_valid_access_token(false)
        .await
        .map_err(|e| e.to_string())?;

    let sites = match rt.api.list_my_sites(&base, &token).await {
        Ok(list) => list,
        Err(ApiError::Server { code, .. }) if code == "not_authed" => {
            token = rt
                .account
                .get_valid_access_token(true)
                .await
                .map_err(|e| e.to_string())?;
            rt.api
                .list_my_sites(&base, &token)
                .await
                .map_err(|e| e.to_string())?
        }
        Err(err) => return Err(err.to_string()),
    };

    *rt.account_sites.lock().expect("sites lock") = sites.clone();
    rt.emit_snapshot();
    Ok(sites)
}

#[tauri::command]
pub async fn enroll_with_account(
    rt: State<'_, Arc<StewardRuntime>>,
    server_url: String,
    site_id: String,
    device_name: String,
) -> Result<StewardSnapshot, String> {
    let host = sysinfo_host_fallback(&device_name);
    let base = normalize_base_url(&server_url).map_err(|e| e.to_string())?;
    let bound = rt.settings.lock().expect("settings lock").bound_class_id.clone();

    let mut token = rt
        .account
        .get_valid_access_token(false)
        .await
        .map_err(|e| e.to_string())?;

    let res = match rt
        .api
        .enroll_with_token(&base, &token, &site_id, &device_name, &host, None, bound.as_deref())
        .await
    {
        Ok(r) => r,
        Err(ApiError::Server { code, .. }) if code == "not_authed" => {
            token = rt
                .account
                .get_valid_access_token(true)
                .await
                .map_err(|e| e.to_string())?;
            rt.api
                .enroll_with_token(
                    &base,
                    &token,
                    &site_id,
                    &device_name,
                    &host,
                    None,
                    bound.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?
        }
        Err(err) => return Err(err.to_string()),
    };

    persist_enrollment(&rt, base, device_name, res)?;
    Ok(rt.snapshot())
}

#[tauri::command]
pub async fn clear_enrollment(
    rt: State<'_, Arc<StewardRuntime>>,
    unenroll_remote: bool,
) -> Result<StewardSnapshot, String> {
    let cred = rt.credential.lock().expect("cred lock").clone();
    if unenroll_remote {
        if let Some(c) = cred {
            let auth = DeviceAuthBody {
                device_id: c.device_id,
                secret: c.secret,
            };
            let _ = rt.api.unenroll(&c.server_url, &auth).await;
        }
    }
    *rt.credential.lock().expect("cred lock") = None;
    rt.store.delete_credential().map_err(|e| e.to_string())?;
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.control_enabled = false;
        s.bound_class_id = None;
        s.bound_class_label = None;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    {
        let mut st = rt.state.lock().expect("state lock");
        st.revoked = false;
        st.revoked_reason = None;
        st.applied_state_revision = 0;
        rt.store.save_state(&st).map_err(|e| e.to_string())?;
    }
    if let Some(runner) = rt.runner.get() {
        runner.notify_config_changed();
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub async fn fetch_class_tree(rt: State<'_, Arc<StewardRuntime>>) -> Result<SiteTree, String> {
    let cred = rt
        .credential
        .lock()
        .expect("cred lock")
        .clone()
        .ok_or_else(|| "设备尚未接入 SECTL 集控地点".to_string())?;
    let auth = DeviceAuthBody {
        device_id: cred.device_id,
        secret: cred.secret,
    };
    rt.api
        .get_device_tree(&cred.server_url, &auth)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn bind_class(
    rt: State<'_, Arc<StewardRuntime>>,
    class_id: Option<String>,
    class_label: Option<String>,
) -> Result<StewardSnapshot, String> {
    let cred = rt
        .credential
        .lock()
        .expect("cred lock")
        .clone()
        .ok_or_else(|| "设备尚未接入 SECTL 集控地点".to_string())?;
    let auth = DeviceAuthBody {
        device_id: cred.device_id,
        secret: cred.secret,
    };

    // Protocol v4 §2.10.1 rule: switching between two bound classes clears old binding first.
    let current_bound = rt
        .settings
        .lock()
        .expect("settings lock")
        .bound_class_id
        .clone();
    if let (Some(prev), Some(next)) = (current_bound.as_deref(), class_id.as_deref()) {
        if prev != next {
            let _ = rt.api.assign_class(&cred.server_url, &auth, None).await;
        }
    }

    rt.api
        .assign_class(&cred.server_url, &auth, class_id.as_deref())
        .await
        .map_err(|e| e.to_string())?;

    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.bound_class_id = class_id;
        s.bound_class_label = class_label;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    if let Some(runner) = rt.runner.get() {
        runner.notify_config_changed();
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub async fn launch_app_local(target: AppTarget) -> Result<String, String> {
    tokio::task::spawn_blocking(move || steward_win::launch_whitelisted_app(target).map(|r| r.detail))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn set_admin_pin(
    rt: State<'_, Arc<StewardRuntime>>,
    pin: String,
) -> Result<StewardSnapshot, String> {
    let hash = PinHash::from_pin(&pin).map_err(|e| e.to_string())?;
    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.admin_pin_hash = Some(hash);
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    rt.emit_snapshot();
    Ok(rt.snapshot())
}

#[tauri::command]
pub fn verify_admin_pin_and_unlock(
    app: AppHandle,
    rt: State<'_, Arc<StewardRuntime>>,
    pin: String,
) -> Result<bool, String> {
    let matched = {
        let s = rt.settings.lock().expect("settings lock");
        match &s.admin_pin_hash {
            Some(h) => h.verify(&pin),
            None => return Err("尚未配置应急管理员 PIN".into()),
        }
    };
    if matched {
        *rt.active_lock.lock().expect("lock overlay lock") = None;
        close_window(&app, OVERLAY_LOCK_LABEL);
        rt.emit_snapshot();
    }
    Ok(matched)
}

#[tauri::command]
pub fn cancel_power_countdown(app: AppHandle, rt: State<'_, Arc<StewardRuntime>>) -> bool {
    let cancelled = rt.power.cancel_pending();
    close_window(&app, OVERLAY_POWER_LABEL);
    rt.emit_snapshot();
    cancelled
}

#[tauri::command]
pub fn dismiss_broadcast(app: AppHandle, rt: State<'_, Arc<StewardRuntime>>) {
    *rt.active_broadcast.lock().expect("broadcast lock") = None;
    close_window(&app, OVERLAY_BROADCAST_LABEL);
    rt.emit_snapshot();
}

#[tauri::command]
pub async fn trigger_screen_off(rt: State<'_, Arc<StewardRuntime>>) -> Result<(), String> {
    let rt_bg = Arc::clone(rt.inner());
    tokio::task::spawn_blocking(move || rt_bg.power.screen_off())
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn preview_overlay(
    app: AppHandle,
    rt: State<'_, Arc<StewardRuntime>>,
    kind: String,
) -> Result<(), String> {
    match kind.as_str() {
        "broadcast" => {
            *rt.active_broadcast.lock().expect("broadcast lock") = Some(BroadcastNoticeState {
                title: "SECTL 集控演练公告".into(),
                message: "这是一条本地安全演练公告条，不会向集控端回传或影响其它应用。".into(),
                duration_seconds: 15,
            });
            open_broadcast_overlay(&app).map_err(|e| e.to_string())?;
        }
        "lock" => {
            let has_pin = rt
                .settings
                .lock()
                .expect("settings lock")
                .admin_pin_hash
                .is_some();
            *rt.active_lock.lock().expect("lock lock") = Some(LockOverlayState {
                reason: Some("这是应急锁屏幕布演练；若已设置本地 PIN，输入后即可解锁。".into()),
                duration_seconds: Some(300),
                has_admin_pin: has_pin,
            });
            open_lock_overlay(&app).map_err(|e| e.to_string())?;
        }
        "power" => {
            rt.power.schedule(PowerScheduleRequest {
                action: PowerAction::Shutdown,
                delay_seconds: 30,
                reason: Some("本地演练：30 秒关机缓冲，可随时点「立即取消」".into()),
            })?;
            open_power_overlay(&app).map_err(|e| e.to_string())?;
        }
        _ => return Err("未知浮层预览类型".into()),
    }
    rt.emit_snapshot();
    Ok(())
}

fn persist_enrollment(
    rt: &Arc<StewardRuntime>,
    server_url: String,
    device_name: String,
    res: steward_core::DeviceEnrollResult,
) -> Result<(), String> {
    let site_public_id = res
        .site
        .as_ref()
        .map(|s| s.public_id.clone())
        .unwrap_or_default();
    let site_name = res
        .site
        .as_ref()
        .map(|s| s.name.clone())
        .unwrap_or_default();
    let site_id = res
        .site
        .as_ref()
        .map(|s| s.id.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or(res.site_id);

    let cred = DeviceCredential {
        server_url: server_url.clone(),
        device_id: res.device_id,
        secret: res.secret,
        site_id,
        site_public_id,
        site_name,
        ws_path: res.ws_path,
    };
    rt.store.save_credential(&cred).map_err(|e| e.to_string())?;
    *rt.credential.lock().expect("cred lock") = Some(cred);

    {
        let mut s = rt.settings.lock().expect("settings lock");
        s.server_url = server_url;
        s.device_name = device_name;
        s.control_enabled = true;
        rt.store.save_settings(&s).map_err(|e| e.to_string())?;
    }
    {
        let mut st = rt.state.lock().expect("state lock");
        st.revoked = false;
        st.revoked_reason = None;
        rt.store.save_state(&st).map_err(|e| e.to_string())?;
    }
    if let Some(runner) = rt.runner.get() {
        runner.notify_config_changed();
    }
    rt.emit_snapshot();
    Ok(())
}

fn sysinfo_host_fallback(device_name: &str) -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            device_name
                .strip_suffix("-Steward")
                .unwrap_or(device_name)
                .to_string()
        })
}
