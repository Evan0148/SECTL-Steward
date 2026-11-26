//! Dynamic on-demand main console window and frameless safety overlay windows.

use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

pub const MAIN_WINDOW_LABEL: &str = "main";
pub const OVERLAY_BROADCAST_LABEL: &str = "overlay-broadcast";
pub const OVERLAY_LOCK_LABEL: &str = "overlay-lock";
pub const OVERLAY_POWER_LABEL: &str = "overlay-power";

/// Creates the main console WebView on demand (or focuses it if open).
///
/// Closing the main window destroys its WebView completely to keep idle background memory
/// minimal (`~10 MB`); opening again reconstructs it lazily from `dist/`.
pub fn open_or_focus_main_window(app: &AppHandle, tab: Option<&str>) -> tauri::Result<()> {
    if let Some(win) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        return Ok(());
    }
    let route = match tab {
        Some(t) if !t.is_empty() => format!("index.html?view=main&tab={t}"),
        _ => "index.html?view=main".to_string(),
    };
    WebviewWindowBuilder::new(app, MAIN_WINDOW_LABEL, WebviewUrl::App(route.into()))
        .title("SECTL 集控管家")
        .inner_size(1140.0, 780.0)
        .min_inner_size(900.0, 620.0)
        .center()
        .build()?;
    Ok(())
}

/// Opens or refocuses the top notice broadcast banner window.
pub fn open_broadcast_overlay(app: &AppHandle) -> tauri::Result<()> {
    if let Some(win) = app.get_webview_window(OVERLAY_BROADCAST_LABEL) {
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(
        app,
        OVERLAY_BROADCAST_LABEL,
        WebviewUrl::App("index.html?view=broadcast".into()),
    )
    .title("SECTL 集控公告")
    .inner_size(700.0, 150.0)
    .position(320.0, 24.0)
    .decorations(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .resizable(false)
    .build()?;
    Ok(())
}

/// Closes a dynamic overlay window if open.
pub fn close_window(app: &AppHandle, label: &str) {
    if let Some(win) = app.get_webview_window(label) {
        let _ = win.close();
    }
}

/// Opens the topmost fullscreen lock screen curtain with offline Admin PIN unlock.
pub fn open_lock_overlay(app: &AppHandle) -> tauri::Result<()> {
    if let Some(win) = app.get_webview_window(OVERLAY_LOCK_LABEL) {
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(
        app,
        OVERLAY_LOCK_LABEL,
        WebviewUrl::App("index.html?view=lock".into()),
    )
    .title("SECTL 锁定保护")
    .fullscreen(true)
    .decorations(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .closable(false)
    .build()?;
    Ok(())
}

/// Opens or refocuses the topmost cancellable power countdown banner.
pub fn open_power_overlay(app: &AppHandle) -> tauri::Result<()> {
    if let Some(win) = app.get_webview_window(OVERLAY_POWER_LABEL) {
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(
        app,
        OVERLAY_POWER_LABEL,
        WebviewUrl::App("index.html?view=power".into()),
    )
    .title("SECTL 电源倒计时")
    .inner_size(640.0, 128.0)
    .position(340.0, 24.0)
    .decorations(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .resizable(false)
    .build()?;
    Ok(())
}
