//! Non-PII hardware and runtime health metrics collected via `sysinfo`.

use crate::apps::detect_installed_apps;
use std::path::Path;
use steward_core::{FreezeGuardProbe, SystemSummaryReport};
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

/// Collects hardware, uptime, installed sibling apps, and persistence probe state without any PII fields.
pub fn collect_system_summary(store_dir: &Path, bound_class_id: Option<String>) -> SystemSummaryReport {
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_cpu_usage())
            .with_memory(MemoryRefreshKind::everything()),
    );
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let uptime_seconds = System::uptime();
    let now_epoch = chrono::Utc::now().timestamp().max(0) as u64;
    let freeze_status = Some(FreezeGuardProbe::check(store_dir, uptime_seconds, now_epoch));

    let apps_installed = detect_installed_apps()
        .into_iter()
        .filter(|a| a.installed)
        .map(|a| a.target)
        .collect();

    SystemSummaryReport {
        platform_version: env!("CARGO_PKG_VERSION").to_string(),
        os_name: System::long_os_version().unwrap_or_else(|| "Windows".to_string()),
        hostname: System::host_name().unwrap_or_else(|| "Classroom-PC".to_string()),
        uptime_seconds,
        cpu_usage_pct: (sys.global_cpu_usage() * 10.0).round() / 10.0,
        memory_total_mb: sys.total_memory() / (1024 * 1024),
        memory_used_mb: sys.used_memory() / (1024 * 1024),
        apps_installed,
        bound_class_id,
        freeze_status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn collects_summary_without_errors() {
        let dir = TempDir::new().unwrap();
        let report = collect_system_summary(dir.path(), Some("c-1".into()));
        assert!(!report.hostname.is_empty());
        assert!(report.memory_total_mb > 0);
        assert_eq!(report.bound_class_id.as_deref(), Some("c-1"));
        assert!(report.freeze_status.as_ref().unwrap().appdata_writable);
    }
}
