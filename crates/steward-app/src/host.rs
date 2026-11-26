//! Implementation of `steward_core::StewardHost` bridging remote commands to Windows controllers & overlays.

use crate::state::{BroadcastNoticeState, LockOverlayState, StewardRuntime};
use crate::windows::{
    close_window, open_broadcast_overlay, open_lock_overlay, OVERLAY_BROADCAST_LABEL,
    OVERLAY_LOCK_LABEL,
};
use futures_util::future::BoxFuture;
use std::sync::Arc;
use std::time::Duration;
use steward_core::{
    AppLaunchRequest, AppLaunchResult, BroadcastNoticeRequest, LockScreenRequest,
    PowerScheduleRequest, PowerScheduleResult, StewardHost, SystemSummaryReport,
};

pub struct DesktopStewardHost {
    pub runtime: Arc<StewardRuntime>,
}

impl StewardHost for DesktopStewardHost {
    fn system_summary(&self) -> BoxFuture<'_, Result<SystemSummaryReport, String>> {
        let rt = Arc::clone(&self.runtime);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || rt.refresh_summary_sync())
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn lock_screen(&self, req: LockScreenRequest) -> BoxFuture<'_, Result<(), String>> {
        let rt = Arc::clone(&self.runtime);
        Box::pin(async move {
            let has_admin_pin = rt
                .settings
                .lock()
                .expect("settings lock")
                .admin_pin_hash
                .is_some();
            *rt.active_lock.lock().expect("lock overlay lock") = Some(LockOverlayState {
                reason: req.reason,
                duration_seconds: req.duration_seconds,
                has_admin_pin,
            });
            if let Some(app) = rt.app_handle.get() {
                let _ = open_lock_overlay(app);
            }
            rt.emit_snapshot();

            if let Some(secs) = req.duration_seconds {
                let rt_unlock = Arc::clone(&rt);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    let mut guard = rt_unlock.active_lock.lock().expect("lock overlay lock");
                    if guard.is_some() {
                        *guard = None;
                        drop(guard);
                        if let Some(app) = rt_unlock.app_handle.get() {
                            close_window(app, OVERLAY_LOCK_LABEL);
                        }
                        rt_unlock.emit_snapshot();
                    }
                });
            }
            Ok(())
        })
    }

    fn broadcast_notice(&self, req: BroadcastNoticeRequest) -> BoxFuture<'_, Result<(), String>> {
        let rt = Arc::clone(&self.runtime);
        Box::pin(async move {
            let duration = req.duration_seconds;
            *rt.active_broadcast.lock().expect("broadcast lock") = Some(BroadcastNoticeState {
                title: req.title,
                message: req.message,
                duration_seconds: duration,
            });
            if let Some(app) = rt.app_handle.get() {
                let _ = open_broadcast_overlay(app);
            }
            rt.emit_snapshot();

            let rt_hide = Arc::clone(&rt);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(duration)).await;
                *rt_hide.active_broadcast.lock().expect("broadcast lock") = None;
                if let Some(app) = rt_hide.app_handle.get() {
                    close_window(app, OVERLAY_BROADCAST_LABEL);
                }
                rt_hide.emit_snapshot();
            });
            Ok(())
        })
    }

    fn launch_app(&self, req: AppLaunchRequest) -> BoxFuture<'_, Result<AppLaunchResult, String>> {
        let target = req.target;
        Box::pin(async move {
            tokio::task::spawn_blocking(move || steward_win::launch_whitelisted_app(target))
                .await
                .map_err(|e| e.to_string())?
        })
    }

    fn screen_off(&self) -> BoxFuture<'_, Result<(), String>> {
        let rt = Arc::clone(&self.runtime);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || rt.power.screen_off())
                .await
                .map_err(|e| e.to_string())?
        })
    }

    fn schedule_power(
        &self,
        req: PowerScheduleRequest,
    ) -> BoxFuture<'_, Result<PowerScheduleResult, String>> {
        let rt = Arc::clone(&self.runtime);
        Box::pin(async move { rt.power.schedule(req) })
    }
}
