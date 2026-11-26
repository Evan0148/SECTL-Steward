//! Windows native controllers: DPAPI credential protection, non-PII system metrics, whitelisted app scanning/launching, cancelable power countdowns, autostart, and single-instance mutex.

pub mod apps;
pub mod autostart;
pub mod dpapi;
pub mod metrics;
pub mod power;

pub use apps::{detect_installed_apps, launch_whitelisted_app, open_https_url, AppScanInfo};
pub use autostart::{
    get_autostart_enabled, set_autostart_enabled, SingleInstanceGuard,
};
pub use dpapi::DpapiProtector;
pub use metrics::collect_system_summary;
pub use power::{
    DryRunPowerExecutor, PowerCoordinator, PowerExecutor, PowerOverlayEvent,
    Win32PowerExecutor,
};
