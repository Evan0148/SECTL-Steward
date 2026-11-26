//! Shared runtime state, DTO snapshots, and event serialization for SECTL Steward.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use steward_core::{
    AccountSessionManager, AppTarget, ControlHubRunner, DeviceCredential, SiteSummary,
    StewardApiClient, StewardSettings, StewardState, StewardStatus, StewardStore,
    SystemSummaryReport, DEFAULT_PIPE_NAME,
};
use steward_win::{
    collect_system_summary, detect_installed_apps, AppScanInfo, PowerCoordinator, PowerExecutor,
    PowerOverlayEvent, SingleInstanceGuard,
};
use tauri::{AppHandle, Emitter};
use tokio_util::sync::CancellationToken;

const MAX_RECENT_UI_COMMANDS: usize = 30;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub signed_in: bool,
    pub sub: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandLogEntry {
    pub id: String,
    pub cmd: String,
    pub ok: bool,
    pub message: String,
    pub at_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastNoticeState {
    pub title: String,
    pub message: String,
    pub duration_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockOverlayState {
    pub reason: Option<String>,
    pub duration_seconds: Option<u64>,
    pub has_admin_pin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StewardSnapshot {
    pub version: String,
    pub status: StewardStatus,
    pub status_detail: Option<String>,
    pub control_enabled: bool,
    pub local_remote_allowed: bool,
    pub autostart: bool,
    pub theme: steward_core::ThemeMode,
    pub server_url: String,
    pub device_name: String,
    pub has_admin_pin: bool,
    pub enrolled: bool,
    pub device_id: Option<String>,
    pub site_id: Option<String>,
    pub site_public_id: Option<String>,
    pub site_name: Option<String>,
    pub bound_class_id: Option<String>,
    pub bound_class_label: Option<String>,
    pub revoked: bool,
    pub revoked_reason: Option<String>,
    pub pipe_name: String,
    pub account: AccountSummary,
    pub login_pending: bool,
    pub login_error: Option<String>,
    pub account_sites: Vec<SiteSummary>,
    pub summary: SystemSummaryReport,
    pub apps: Vec<AppScanInfo>,
    pub recent_commands: Vec<CommandLogEntry>,
    pub power_countdown: Option<PowerOverlayEvent>,
    pub active_broadcast: Option<BroadcastNoticeState>,
    pub active_lock: Option<LockOverlayState>,
}

/// Central container shared across Tauri commands, tray actions, and async background runners.
pub struct StewardRuntime {
    pub store: StewardStore,
    pub api: StewardApiClient,
    pub settings: Arc<Mutex<StewardSettings>>,
    pub state: Arc<Mutex<StewardState>>,
    pub credential: Arc<Mutex<Option<DeviceCredential>>>,
    pub account: Arc<AccountSessionManager>,
    pub login_pending: AtomicBool,
    pub login_error: Mutex<Option<String>>,
    pub login_cancel: Mutex<Option<CancellationToken>>,
    pub account_sites: Mutex<Vec<SiteSummary>>,
    pub power: Arc<PowerCoordinator>,
    pub runner: OnceLock<Arc<ControlHubRunner>>,
    pub app_handle: OnceLock<AppHandle>,
    pub shutdown_token: CancellationToken,
    pub allow_exit: AtomicBool,
    pub pipe_name: String,
    pub status_detail: Mutex<Option<String>>,
    pub recent_commands: Mutex<VecDeque<CommandLogEntry>>,
    pub active_broadcast: Mutex<Option<BroadcastNoticeState>>,
    pub active_lock: Mutex<Option<LockOverlayState>>,
    pub cached_apps: Mutex<Vec<AppScanInfo>>,
    pub last_summary: Mutex<SystemSummaryReport>,
    pub _instance_guard: Option<SingleInstanceGuard>,
}

impl StewardRuntime {
    pub fn build(
        store: StewardStore,
        power_executor: Arc<dyn PowerExecutor>,
        instance_guard: Option<SingleInstanceGuard>,
        pipe_name: Option<String>,
    ) -> anyhow::Result<Arc<Self>> {
        let mut settings = store.load_settings().unwrap_or_default();
        if instance_guard.is_some() {
            settings.autostart = steward_win::get_autostart_enabled();
        }
        let state = store.load_state().unwrap_or_default();
        let credential = store.load_credential()?;
        let bound_class_id = settings.bound_class_id.clone();

        let settings_arc = Arc::new(Mutex::new(settings.clone()));
        let account = Arc::new(AccountSessionManager::new(
            store.clone(),
            Arc::clone(&settings_arc),
        ));

        let cached_apps = detect_installed_apps();
        let initial_summary = SystemSummaryReport {
            platform_version: env!("CARGO_PKG_VERSION").to_string(),
            os_name: "Windows".into(),
            hostname: settings
                .device_name
                .strip_suffix("-Steward")
                .unwrap_or(&settings.device_name)
                .to_string(),
            uptime_seconds: 0,
            cpu_usage_pct: 0.0,
            memory_total_mb: 0,
            memory_used_mb: 0,
            apps_installed: cached_apps
                .iter()
                .filter(|a| a.installed)
                .map(|a| a.target)
                .collect::<Vec<AppTarget>>(),
            bound_class_id,
            freeze_status: None,
        };

        Ok(Arc::new(Self {
            store,
            api: StewardApiClient::new(),
            settings: settings_arc,
            state: Arc::new(Mutex::new(state)),
            credential: Arc::new(Mutex::new(credential)),
            account,
            login_pending: AtomicBool::new(false),
            login_error: Mutex::new(None),
            login_cancel: Mutex::new(None),
            account_sites: Mutex::new(Vec::new()),
            power: Arc::new(PowerCoordinator::new(power_executor)),
            runner: OnceLock::new(),
            app_handle: OnceLock::new(),
            shutdown_token: CancellationToken::new(),
            allow_exit: AtomicBool::new(false),
            pipe_name: pipe_name.unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string()),
            status_detail: Mutex::new(None),
            recent_commands: Mutex::new(VecDeque::with_capacity(MAX_RECENT_UI_COMMANDS)),
            active_broadcast: Mutex::new(None),
            active_lock: Mutex::new(None),
            cached_apps: Mutex::new(cached_apps),
            last_summary: Mutex::new(initial_summary),
            _instance_guard: instance_guard,
        }))
    }

    pub fn refresh_summary_sync(&self) -> SystemSummaryReport {
        let bound = self
            .settings
            .lock()
            .expect("settings lock")
            .bound_class_id
            .clone();
        let apps = detect_installed_apps();
        *self.cached_apps.lock().expect("apps lock") = apps;
        let report = collect_system_summary(self.store.base_dir(), bound);
        *self.last_summary.lock().expect("summary lock") = report.clone();
        report
    }

    pub fn push_command_log(&self, id: String, cmd: String, ok: bool, message: String) {
        let mut guard = self.recent_commands.lock().expect("log lock");
        if guard.len() >= MAX_RECENT_UI_COMMANDS {
            guard.pop_back();
        }
        guard.push_front(CommandLogEntry {
            id,
            cmd,
            ok,
            message,
            at_iso: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        });
    }

    pub fn snapshot(&self) -> StewardSnapshot {
        let settings = self.settings.lock().expect("settings lock").clone();
        let state = self.state.lock().expect("state lock").clone();
        let cred = self.credential.lock().expect("cred lock").clone();
        let status = self
            .runner
            .get()
            .map(|r| r.current_status())
            .unwrap_or(if state.revoked {
                StewardStatus::Revoked
            } else {
                StewardStatus::Stopped
            });

        let account = match self.account.load_session() {
            Some(sess) => AccountSummary {
                signed_in: true,
                sub: Some(sess.sub),
                display_name: Some(sess.display_name),
                email: sess.email,
            },
            None => AccountSummary::default(),
        };

        StewardSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            status,
            status_detail: self.status_detail.lock().expect("detail lock").clone(),
            control_enabled: settings.control_enabled,
            local_remote_allowed: settings.local_remote_allowed,
            autostart: settings.autostart,
            theme: settings.theme,
            server_url: settings.server_url,
            device_name: settings.device_name,
            has_admin_pin: settings.admin_pin_hash.is_some(),
            enrolled: cred.is_some(),
            device_id: cred.as_ref().map(|c| c.device_id.clone()),
            site_id: cred.as_ref().map(|c| c.site_id.clone()),
            site_public_id: cred.as_ref().map(|c| c.site_public_id.clone()),
            site_name: cred.as_ref().map(|c| c.site_name.clone()),
            bound_class_id: settings.bound_class_id,
            bound_class_label: settings.bound_class_label,
            revoked: state.revoked,
            revoked_reason: state.revoked_reason,
            pipe_name: self.pipe_name.clone(),
            account,
            login_pending: self.login_pending.load(Ordering::SeqCst),
            login_error: self.login_error.lock().expect("login err lock").clone(),
            account_sites: self.account_sites.lock().expect("sites lock").clone(),
            summary: self.last_summary.lock().expect("summary lock").clone(),
            apps: self.cached_apps.lock().expect("apps lock").clone(),
            recent_commands: self
                .recent_commands
                .lock()
                .expect("log lock")
                .iter()
                .cloned()
                .collect(),
            power_countdown: self.power.current_countdown(),
            active_broadcast: self
                .active_broadcast
                .lock()
                .expect("broadcast lock")
                .clone(),
            active_lock: self.active_lock.lock().expect("lock overlay lock").clone(),
        }
    }

    pub fn emit_snapshot(&self) {
        if let Some(app) = self.app_handle.get() {
            let _ = app.emit("steward://state-changed", self.snapshot());
        }
    }

    pub fn allow_exit_now(&self) {
        self.allow_exit.store(true, Ordering::SeqCst);
        self.shutdown_token.cancel();
    }

    pub fn should_exit(&self) -> bool {
        self.allow_exit.load(Ordering::SeqCst)
    }
}
