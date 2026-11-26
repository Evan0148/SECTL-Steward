//! Safe command execution dispatcher with expiry guard, 512 LRU idempotency, local toggle, and watchdog timeout.

use crate::probe::FreezeStatus;
use crate::protocol::{AppTarget, CommandSpec};
use crate::storage::{StewardSettings, StewardState, StewardStore};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Timeout enclosing any individual host action so stalled OS calls cannot wedge WebSocket loops.
pub const DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppLaunchRequest {
    pub target: AppTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppLaunchResult {
    pub target: AppTarget,
    pub launched: bool,
    pub pid: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastNoticeRequest {
    pub title: String,
    pub message: String,
    pub duration_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LockScreenRequest {
    pub reason: Option<String>,
    pub duration_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PowerAction {
    Shutdown,
    Reboot,
    Sleep,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PowerScheduleRequest {
    pub action: PowerAction,
    pub delay_seconds: u64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PowerScheduleResult {
    pub scheduled: bool,
    pub action: PowerAction,
    pub delay_seconds: u64,
    pub cancellable_locally: bool,
}

/// Non-PII hardware/runtime summary returned by `system.summary`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SystemSummaryReport {
    pub platform_version: String,
    pub os_name: String,
    pub hostname: String,
    pub uptime_seconds: u64,
    pub cpu_usage_pct: f32,
    pub memory_total_mb: u64,
    pub memory_used_mb: u64,
    pub apps_installed: Vec<AppTarget>,
    pub bound_class_id: Option<String>,
    pub freeze_status: Option<FreezeStatus>,
}

/// Platform host operations injected by `steward-app` / `steward-win` (or fake mocks in tests).
pub trait StewardHost: Send + Sync {
    fn system_summary(&self) -> BoxFuture<'_, Result<SystemSummaryReport, String>>;
    fn lock_screen(&self, req: LockScreenRequest) -> BoxFuture<'_, Result<(), String>>;
    fn broadcast_notice(&self, req: BroadcastNoticeRequest) -> BoxFuture<'_, Result<(), String>>;
    fn launch_app(&self, req: AppLaunchRequest) -> BoxFuture<'_, Result<AppLaunchResult, String>>;
    fn screen_off(&self) -> BoxFuture<'_, Result<(), String>>;
    fn schedule_power(&self, req: PowerScheduleRequest) -> BoxFuture<'_, Result<PowerScheduleResult, String>>;
}

/// Outcome returned by [`CommandDispatcher::dispatch`].
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    pub ok: bool,
    pub code: Option<String>,
    pub message: Option<String>,
    pub data: Option<Value>,
}

/// Validates and routes incoming Control Hub commands to the host implementation.
pub struct CommandDispatcher {
    store: StewardStore,
    host: Arc<dyn StewardHost>,
    settings: Arc<Mutex<StewardSettings>>,
    state: Arc<Mutex<StewardState>>,
}

impl CommandDispatcher {
    pub fn new(
        store: StewardStore,
        host: Arc<dyn StewardHost>,
        settings: Arc<Mutex<StewardSettings>>,
        state: Arc<Mutex<StewardState>>,
    ) -> Self {
        Self {
            store,
            host,
            settings,
            state,
        }
    }

    /// Executes one validated command with local-policy checks, replay guard, and timeout watchdog.
    pub async fn dispatch(
        &self,
        cmd_id: &str,
        command_name: &str,
        params: &Value,
        expires_at_ms: Option<i64>,
        now_ms: i64,
    ) -> DispatchOutcome {
        let local_allowed = {
            let guard = self.settings.lock().expect("settings lock");
            guard.control_enabled && guard.local_remote_allowed
        };
        if !local_allowed {
            return DispatchOutcome {
                ok: false,
                code: Some("REMOTE_DISABLED_LOCALLY".into()),
                message: Some("设备已在本机暂停接收远程控制指令".into()),
                data: None,
            };
        }

        if let Some(exp) = expires_at_ms {
            if now_ms > exp {
                return DispatchOutcome {
                    ok: false,
                    code: Some("CMD_EXPIRED".into()),
                    message: Some("指令已超过安全有效期，已拒绝执行".into()),
                    data: None,
                };
            }
        }

        let spec = match CommandSpec::parse(command_name, params) {
            Ok(s) => s,
            Err(err) => {
                return DispatchOutcome {
                    ok: false,
                    code: Some("INVALID_PARAMS".into()),
                    message: Some(err.to_string()),
                    data: None,
                };
            }
        };

        {
            let mut st = self.state.lock().expect("state lock");
            if !st.record_if_new(cmd_id) {
                return DispatchOutcome {
                    ok: false,
                    code: Some("CMD_DUPLICATE".into()),
                    message: Some("重复指令已忽略".into()),
                    data: None,
                };
            }
            let _ = self.store.save_state(&st);
        }

        let fut = self.execute_spec(spec);
        match tokio::time::timeout(DISPATCH_TIMEOUT, fut).await {
            Ok(Ok(data)) => DispatchOutcome {
                ok: true,
                code: None,
                message: Some("已执行".into()),
                data: Some(data),
            },
            Ok(Err(err)) => DispatchOutcome {
                ok: false,
                code: Some("EXECUTION_FAILED".into()),
                message: Some(err),
                data: None,
            },
            Err(_) => DispatchOutcome {
                ok: false,
                code: Some("CMD_TIMEOUT".into()),
                message: Some("指令执行超时".into()),
                data: None,
            },
        }
    }

    async fn execute_spec(&self, spec: CommandSpec) -> Result<Value, String> {
        match spec {
            CommandSpec::PowerShutdown {
                delay_seconds,
                reason,
            } => {
                let res = self
                    .host
                    .schedule_power(PowerScheduleRequest {
                        action: PowerAction::Shutdown,
                        delay_seconds,
                        reason,
                    })
                    .await?;
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
            }
            CommandSpec::PowerReboot {
                delay_seconds,
                reason,
            } => {
                let res = self
                    .host
                    .schedule_power(PowerScheduleRequest {
                        action: PowerAction::Reboot,
                        delay_seconds,
                        reason,
                    })
                    .await?;
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
            }
            CommandSpec::PowerSleep { reason } => {
                let res = self
                    .host
                    .schedule_power(PowerScheduleRequest {
                        action: PowerAction::Sleep,
                        delay_seconds: 0,
                        reason,
                    })
                    .await?;
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
            }
            CommandSpec::ScreenOff => {
                self.host.screen_off().await?;
                Ok(json!({ "screenOff": true }))
            }
            CommandSpec::AppLaunch { target } => {
                let res = self.host.launch_app(AppLaunchRequest { target }).await?;
                Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
            }
            CommandSpec::NoticeBroadcast {
                title,
                message,
                duration_seconds,
            } => {
                self.host
                    .broadcast_notice(BroadcastNoticeRequest {
                        title,
                        message,
                        duration_seconds,
                    })
                    .await?;
                Ok(json!({ "displayed": true, "durationSeconds": duration_seconds }))
            }
            CommandSpec::ScreenLock {
                reason,
                duration_seconds,
            } => {
                self.host
                    .lock_screen(LockScreenRequest {
                        reason,
                        duration_seconds,
                    })
                    .await?;
                Ok(json!({ "locked": true }))
            }
            CommandSpec::SystemSummary => {
                let mut report = self.host.system_summary().await?;
                report.bound_class_id = self
                    .settings
                    .lock()
                    .expect("settings lock")
                    .bound_class_id
                    .clone();
                Ok(serde_json::to_value(report).map_err(|e| e.to_string())?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::NoopProtector;
    use tempfile::TempDir;

    struct FakeHost;
    impl StewardHost for FakeHost {
        fn system_summary(&self) -> BoxFuture<'_, Result<SystemSummaryReport, String>> {
            Box::pin(async {
                Ok(SystemSummaryReport {
                    platform_version: "0.1.0".into(),
                    os_name: "Windows".into(),
                    hostname: "ROOM-101".into(),
                    uptime_seconds: 1200,
                    cpu_usage_pct: 12.5,
                    memory_total_mb: 16384,
                    memory_used_mb: 4096,
                    apps_installed: vec![AppTarget::Teachcraft],
                    bound_class_id: None,
                    freeze_status: None,
                })
            })
        }
        fn lock_screen(&self, _req: LockScreenRequest) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn broadcast_notice(
            &self,
            _req: BroadcastNoticeRequest,
        ) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn launch_app(
            &self,
            req: AppLaunchRequest,
        ) -> BoxFuture<'_, Result<AppLaunchResult, String>> {
            Box::pin(async move {
                Ok(AppLaunchResult {
                    target: req.target,
                    launched: true,
                    pid: Some(4242),
                    detail: "launched".into(),
                })
            })
        }
        fn screen_off(&self) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn schedule_power(
            &self,
            req: PowerScheduleRequest,
        ) -> BoxFuture<'_, Result<PowerScheduleResult, String>> {
            Box::pin(async move {
                Ok(PowerScheduleResult {
                    scheduled: true,
                    action: req.action,
                    delay_seconds: req.delay_seconds,
                    cancellable_locally: true,
                })
            })
        }
    }

    #[tokio::test]
    async fn dispatcher_blocks_local_override_expired_and_replayed_commands() {
        let dir = TempDir::new().unwrap();
        let store = StewardStore::new(dir.path().to_path_buf(), Arc::new(NoopProtector)).unwrap();
        let settings = Arc::new(Mutex::new(StewardSettings {
            control_enabled: true,
            local_remote_allowed: false,
            bound_class_id: Some("class-9a".into()),
            ..Default::default()
        }));
        let state = Arc::new(Mutex::new(StewardState::default()));
        let dispatcher = CommandDispatcher::new(
            store,
            Arc::new(FakeHost),
            Arc::clone(&settings),
            Arc::clone(&state),
        );

        let blocked = dispatcher
            .dispatch("id-1", "system.summary", &json!({}), Some(2000), 1000)
            .await;
        assert_eq!(blocked.code.as_deref(), Some("REMOTE_DISABLED_LOCALLY"));

        settings.lock().unwrap().local_remote_allowed = true;

        let expired = dispatcher
            .dispatch("id-2", "power.reboot", &json!({ "delay_seconds": 30 }), Some(999), 1000)
            .await;
        assert_eq!(expired.code.as_deref(), Some("CMD_EXPIRED"));

        let ok = dispatcher
            .dispatch("id-3", "system.summary", &json!({}), Some(2000), 1000)
            .await;
        assert!(ok.ok);
        assert_eq!(
            ok.data.unwrap()["boundClassId"].as_str(),
            Some("class-9a")
        );

        let dup = dispatcher
            .dispatch("id-3", "system.summary", &json!({}), Some(2000), 1000)
            .await;
        assert_eq!(dup.code.as_deref(), Some("CMD_DUPLICATE"));
    }
}
