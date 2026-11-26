//! Cancelable power countdown coordinator and Windows power/display actuators.

use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use steward_core::{PowerAction, PowerScheduleRequest, PowerScheduleResult, MIN_POWER_DELAY_SECONDS};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Event emitted to drive the desktop top countdown cancellation overlay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PowerOverlayEvent {
    pub active: bool,
    pub action: PowerAction,
    pub remaining_seconds: u64,
    pub reason: Option<String>,
    pub cancelled: bool,
}

/// Abstracts actual OS power calls so tests and visual demos never power off the host.
pub trait PowerExecutor: Send + Sync {
    fn execute_power(&self, action: PowerAction, reason: Option<&str>) -> Result<(), String>;
    fn turn_screen_off(&self) -> Result<(), String>;
}

/// Safe dry-run executor for unit tests and `--steward-shot` demos.
#[derive(Debug, Default)]
pub struct DryRunPowerExecutor {
    pub log: Mutex<Vec<String>>,
}

impl PowerExecutor for DryRunPowerExecutor {
    fn execute_power(&self, action: PowerAction, reason: Option<&str>) -> Result<(), String> {
        self.log
            .lock()
            .expect("log lock")
            .push(format!("power:{action:?}:{}", reason.unwrap_or("")));
        Ok(())
    }

    fn turn_screen_off(&self) -> Result<(), String> {
        self.log
            .lock()
            .expect("log lock")
            .push("screen_off".into());
        Ok(())
    }
}

/// Real Windows actuator using async `PostMessageW(SC_MONITORPOWER)` and `InitiateSystemShutdownExW`.
#[derive(Debug, Default)]
pub struct Win32PowerExecutor;

#[cfg(windows)]
impl PowerExecutor for Win32PowerExecutor {
    fn execute_power(&self, action: PowerAction, reason: Option<&str>) -> Result<(), String> {
        match action {
            PowerAction::Sleep => {
                use windows::Win32::System::Power::SetSuspendState;
                let ok = unsafe { SetSuspendState(false, false, false) };
                if !ok.as_bool() {
                    return Err("系统拒绝进入睡眠状态".into());
                }
                Ok(())
            }
            PowerAction::Shutdown | PowerAction::Reboot => {
                enable_shutdown_privilege()?;
                use windows::core::PCWSTR;
                use windows::Win32::System::Shutdown::{
                    InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED,
                    SHTDN_REASON_MAJOR_APPLICATION, SHTDN_REASON_MINOR_MAINTENANCE,
                };
                let msg_text = reason.unwrap_or("SECTL 集控管家执行远程电源计划");
                let msg_wide: Vec<u16> = msg_text.encode_utf16().chain(Some(0)).collect();
                let reboot_after = matches!(action, PowerAction::Reboot);
                unsafe {
                    InitiateSystemShutdownExW(
                        PCWSTR::null(),
                        PCWSTR(msg_wide.as_ptr()),
                        0,
                        false,
                        reboot_after,
                        SHTDN_REASON_MAJOR_APPLICATION
                            | SHTDN_REASON_MINOR_MAINTENANCE
                            | SHTDN_REASON_FLAG_PLANNED,
                    )
                }
                .map_err(|err| format!("触发系统电源操作失败: {err}"))
            }
        }
    }

    fn turn_screen_off(&self) -> Result<(), String> {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            PostMessageW, HWND_BROADCAST, SC_MONITORPOWER, WM_SYSCOMMAND,
        };
        // Use PostMessageW so hung foreground windows cannot block Steward's command thread.
        unsafe {
            PostMessageW(
                HWND_BROADCAST,
                WM_SYSCOMMAND,
                WPARAM(SC_MONITORPOWER as usize),
                LPARAM(2),
            )
        }
        .map_err(|err| format!("发送熄屏消息失败: {err}"))
    }
}

#[cfg(not(windows))]
impl PowerExecutor for Win32PowerExecutor {
    fn execute_power(&self, _action: PowerAction, _reason: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn turn_screen_off(&self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(windows)]
fn enable_shutdown_privilege() -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .map_err(|e| format!("OpenProcessToken failed: {e}"))?;

    let mut luid = LUID::default();
    let lookup_res = unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_SHUTDOWN_NAME, &mut luid) };
    if let Err(err) = lookup_res {
        unsafe {
            let _ = CloseHandle(token);
        }
        return Err(format!("LookupPrivilegeValueW failed: {err}"));
    }

    let mut tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    let adj = unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) };
    unsafe {
        let _ = CloseHandle(token);
    }
    adj.map_err(|e| format!("AdjustTokenPrivileges failed: {e}"))
}

/// Manages cancellable local countdowns prior to shutdown/reboot and broadcasts overlay ticks.
pub struct PowerCoordinator {
    executor: Arc<dyn PowerExecutor>,
    active_cancel: Mutex<Option<CancellationToken>>,
    current_overlay: Mutex<Option<PowerOverlayEvent>>,
    events: broadcast::Sender<PowerOverlayEvent>,
}

impl PowerCoordinator {
    pub fn new(executor: Arc<dyn PowerExecutor>) -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            executor,
            active_cancel: Mutex::new(None),
            current_overlay: Mutex::new(None),
            events,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PowerOverlayEvent> {
        self.events.subscribe()
    }

    pub fn current_countdown(&self) -> Option<PowerOverlayEvent> {
        self.current_overlay.lock().expect("overlay lock").clone()
    }

    /// Immediately turns off the monitor without tearing down sessions.
    pub fn screen_off(&self) -> Result<(), String> {
        self.executor.turn_screen_off()
    }

    /// Cancels any active shutdown/reboot countdown before it fires.
    pub fn cancel_pending(&self) -> bool {
        let token = self.active_cancel.lock().expect("cancel lock").take();
        if let Some(tok) = token {
            tok.cancel();
            let cancelled_evt = {
                let mut guard = self.current_overlay.lock().expect("overlay lock");
                let prev = guard.take();
                PowerOverlayEvent {
                    active: false,
                    action: prev.map(|p| p.action).unwrap_or(PowerAction::Shutdown),
                    remaining_seconds: 0,
                    reason: Some("教师已在本机取消电源任务".into()),
                    cancelled: true,
                }
            };
            let _ = self.events.send(cancelled_evt);
            true
        } else {
            false
        }
    }

    /// Schedules shutdown/reboot with mandatory >=10s cancel window, or executes sleep cleanly.
    pub fn schedule(self: &Arc<Self>, req: PowerScheduleRequest) -> Result<PowerScheduleResult, String> {
        if matches!(req.action, PowerAction::Sleep) {
            self.executor
                .execute_power(PowerAction::Sleep, req.reason.as_deref())?;
            return Ok(PowerScheduleResult {
                scheduled: true,
                action: PowerAction::Sleep,
                delay_seconds: 0,
                cancellable_locally: false,
            });
        }

        let delay = req.delay_seconds.max(MIN_POWER_DELAY_SECONDS);
        let _ = self.cancel_pending();

        let token = CancellationToken::new();
        {
            *self.active_cancel.lock().expect("cancel lock") = Some(token.clone());
        }

        let initial_evt = PowerOverlayEvent {
            active: true,
            action: req.action,
            remaining_seconds: delay,
            reason: req.reason.clone(),
            cancelled: false,
        };
        {
            *self.current_overlay.lock().expect("overlay lock") = Some(initial_evt.clone());
        }
        let _ = self.events.send(initial_evt);

        let me = Arc::clone(self);
        let action = req.action;
        let reason = req.reason;
        tokio::spawn(async move {
            for remaining in (1..delay).rev() {
                tokio::select! {
                    _ = token.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                if token.is_cancelled() {
                    return;
                }
                let tick_evt = PowerOverlayEvent {
                    active: true,
                    action,
                    remaining_seconds: remaining,
                    reason: reason.clone(),
                    cancelled: false,
                };
                *me.current_overlay.lock().expect("overlay lock") = Some(tick_evt.clone());
                let _ = me.events.send(tick_evt);
            }

            tokio::select! {
                _ = token.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            if token.is_cancelled() {
                return;
            }
            *me.active_cancel.lock().expect("cancel lock") = None;
            *me.current_overlay.lock().expect("overlay lock") = None;
            let _ = me.executor.execute_power(action, reason.as_deref());
            let _ = me.events.send(PowerOverlayEvent {
                active: false,
                action,
                remaining_seconds: 0,
                reason,
                cancelled: false,
            });
        });

        Ok(PowerScheduleResult {
            scheduled: true,
            action,
            delay_seconds: delay,
            cancellable_locally: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_countdown_prevents_power_execution() {
        let dry = Arc::new(DryRunPowerExecutor::default());
        let coord = Arc::new(PowerCoordinator::new(dry.clone()));

        let res = coord
            .schedule(PowerScheduleRequest {
                action: PowerAction::Shutdown,
                delay_seconds: 12,
                reason: Some("测试倒计时".into()),
            })
            .unwrap();
        assert!(res.scheduled);
        assert!(res.cancellable_locally);
        assert!(coord.current_countdown().is_some());

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(coord.cancel_pending());
        assert!(coord.current_countdown().is_none());

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(dry.log.lock().unwrap().is_empty());
    }
}
