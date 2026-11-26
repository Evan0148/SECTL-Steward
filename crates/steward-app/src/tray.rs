//! System tray setup, live remote-control toggle sync, and safe exit menu handling.

use crate::state::StewardRuntime;
use crate::windows::{open_lock_overlay, open_or_focus_main_window};
use std::sync::Arc;
use tauri::menu::{CheckMenuItem, CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::AppHandle;

pub const TRAY_ID: &str = "steward-tray";
const MENU_OPEN: &str = "tray_open_console";
const MENU_TOGGLE_REMOTE: &str = "tray_toggle_remote";
const MENU_QUICK_LOCK: &str = "tray_quick_lock";
const MENU_EXIT: &str = "tray_exit";

/// Holds checkable tray menu item handle so UI toggles keep tray checkmarks synchronized.
pub struct TrayControls {
    pub remote_allowed_item: CheckMenuItem<tauri::Wry>,
}

/// Builds the tray icon and context menu for background-first Steward residency.
pub fn init_tray(app: &AppHandle, runtime: Arc<StewardRuntime>) -> tauri::Result<TrayControls> {
    let initial_allowed = runtime
        .settings
        .lock()
        .expect("settings lock")
        .local_remote_allowed;

    let open_item = MenuItemBuilder::with_id(MENU_OPEN, "打开 SECTL 集控管家").build(app)?;
    let remote_allowed_item =
        CheckMenuItemBuilder::with_id(MENU_TOGGLE_REMOTE, "允许接收远程控制指令")
            .checked(initial_allowed)
            .build(app)?;
    let lock_item = MenuItemBuilder::with_id(MENU_QUICK_LOCK, "立即锁定教室大屏").build(app)?;
    let exit_item = MenuItemBuilder::with_id(MENU_EXIT, "退出集控管家").build(app)?;

    let menu = MenuBuilder::new(app)
        .item(&open_item)
        .separator()
        .item(&remote_allowed_item)
        .item(&lock_item)
        .separator()
        .item(&exit_item)
        .build()?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("SECTL 集控管家")
        .menu(&menu)
        .show_menu_on_left_click(false);

    if let Ok(tray_icon) = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png")) {
        builder = builder.icon(tray_icon);
    } else if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let rt_menu = Arc::clone(&runtime);
    let remote_item_clone = remote_allowed_item.clone();
    builder
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = open_or_focus_main_window(tray.app_handle(), None);
            }
        })
        .on_menu_event(move |app, event| match event.id().as_ref() {
            MENU_OPEN => {
                let _ = open_or_focus_main_window(app, None);
            }
            MENU_TOGGLE_REMOTE => {
                let next_val = {
                    let mut s = rt_menu.settings.lock().expect("settings lock");
                    s.local_remote_allowed = !s.local_remote_allowed;
                    let _ = rt_menu.store.save_settings(&s);
                    s.local_remote_allowed
                };
                let _ = remote_item_clone.set_checked(next_val);
                rt_menu.emit_snapshot();
            }
            MENU_QUICK_LOCK => {
                let has_pin = rt_menu
                    .settings
                    .lock()
                    .expect("settings lock")
                    .admin_pin_hash
                    .is_some();
                *rt_menu.active_lock.lock().expect("lock lock") = Some(crate::state::LockOverlayState {
                    reason: Some("由本地托盘触发临时课堂锁定".into()),
                    duration_seconds: None,
                    has_admin_pin: has_pin,
                });
                let _ = open_lock_overlay(app);
                rt_menu.emit_snapshot();
            }
            MENU_EXIT => {
                // Prevent bypassing an active lock screen from the tray menu.
                if rt_menu.active_lock.lock().expect("lock lock").is_some() {
                    let _ = open_lock_overlay(app);
                    return;
                }
                rt_menu.allow_exit_now();
                app.exit(0);
            }
            _ => {}
        })
        .build(app)?;

    Ok(TrayControls {
        remote_allowed_item,
    })
}
