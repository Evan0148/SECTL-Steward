//! Persistence and Windows Freeze-Guard / DeepFreeze rollback probe.

use crate::storage::save_json_atomic;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Probe result reported on the Steward dashboard and `system.summary`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FreezeStatus {
    pub appdata_writable: bool,
    pub protection_suspected: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeMarker {
    boot_epoch_seconds: u64,
    first_seen_epoch_seconds: u64,
    writes_observed: u64,
}

/// Checks whether writes under `%LOCALAPPDATA%\SECTL-Steward` persist across boots or suggest disk freeze protection.
pub struct FreezeGuardProbe;

impl FreezeGuardProbe {
    pub fn check(base_dir: &Path, uptime_seconds: u64, now_epoch_seconds: u64) -> FreezeStatus {
        let marker_path = base_dir.join("probe-marker.json");
        let last_boot = now_epoch_seconds.saturating_sub(uptime_seconds);

        let existing = fs::read_to_string(&marker_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ProbeMarker>(&raw).ok());

        let (next_marker, protection_suspected, detail) = match existing {
            Some(prev) if prev.boot_epoch_seconds + 120 < last_boot => (
                ProbeMarker {
                    boot_epoch_seconds: last_boot,
                    first_seen_epoch_seconds: prev.first_seen_epoch_seconds,
                    writes_observed: prev.writes_observed.saturating_add(1),
                },
                false,
                format!(
                    "本地持久化正常（累计跨重启写入 {} 次）",
                    prev.writes_observed.saturating_add(1)
                ),
            ),
            Some(prev) => (
                ProbeMarker {
                    boot_epoch_seconds: prev.boot_epoch_seconds,
                    first_seen_epoch_seconds: prev.first_seen_epoch_seconds,
                    writes_observed: prev.writes_observed,
                },
                false,
                "本地配置区可写（未检测到还原回滚）".to_string(),
            ),
            None => (
                ProbeMarker {
                    boot_epoch_seconds: last_boot,
                    first_seen_epoch_seconds: now_epoch_seconds,
                    writes_observed: 1,
                },
                base_dir.join("credential.json").exists(),
                "已初始化持久化探针；若机器开启冰点还原，建议将凭据纳入保护白名单".to_string(),
            ),
        };

        match save_json_atomic(&marker_path, &next_marker) {
            Ok(()) => FreezeStatus {
                appdata_writable: true,
                protection_suspected,
                detail,
            },
            Err(err) => FreezeStatus {
                appdata_writable: false,
                protection_suspected: true,
                detail: format!("数据目录不可写或受系统写保护: {err}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn probe_writes_and_advances_across_boots() {
        let dir = TempDir::new().unwrap();
        let s1 = FreezeGuardProbe::check(dir.path(), 100, 10_000);
        assert!(s1.appdata_writable);
        assert!(!s1.protection_suspected);

        let s2 = FreezeGuardProbe::check(dir.path(), 50, 20_000);
        assert!(s2.appdata_writable);
        assert!(s2.detail.contains("2 次"));
    }
}
