//! Strict whitelist scanner and launcher for sibling SECTL classroom software.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use steward_core::{AppLaunchResult, AppTarget};

/// Discovery metadata surfaced in the Steward UI ("应用调度") without leaking user paths to Control Hub.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppScanInfo {
    pub target: AppTarget,
    pub display_name: String,
    pub installed: bool,
    pub executable_hint: Option<String>,
}

/// Scans standard install locations on Windows for the three whitelisted SECTL desktop apps.
pub fn detect_installed_apps() -> Vec<AppScanInfo> {
    [
        AppTarget::Teachcraft,
        AppTarget::Secrandom,
        AppTarget::Corkboard,
    ]
    .into_iter()
    .map(|target| {
        let exe = resolve_whitelisted_executable(target);
        AppScanInfo {
            target,
            display_name: target.display_name().to_string(),
            installed: exe.is_some(),
            executable_hint: exe.map(|p| p.to_string_lossy().into_owned()),
        }
    })
    .collect()
}

/// Launches one strictly whitelisted sibling app directly via CreateProcess (never via cmd/shell).
pub fn launch_whitelisted_app(target: AppTarget) -> Result<AppLaunchResult, String> {
    let exe = resolve_whitelisted_executable(target).ok_or_else(|| {
        format!(
            "未在本机找到 {}，请先确认该应用已安装",
            target.display_name()
        )
    })?;

    let mut cmd = Command::new(&exe);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    let child = cmd
        .spawn()
        .map_err(|err| format!("启动 {} 失败: {err}", target.display_name()))?;
    let pid = child.id();

    Ok(AppLaunchResult {
        target,
        launched: true,
        pid: Some(pid),
        detail: format!("已启动 {} (PID {})", target.display_name(), pid),
    })
}

/// Safely opens an `https://` URL in the user's default browser without invoking cmd/shell.
pub fn open_https_url(raw_url: &str) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if !trimmed.starts_with("https://") {
        return Err("仅允许打开 HTTPS 链接".into());
    }
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let url_wide: Vec<u16> = trimmed.encode_utf16().chain(Some(0)).collect();
        let res = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(op.as_ptr()),
                PCWSTR(url_wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res.0 as usize) <= 32 {
            return Err(format!("打开系统浏览器失败 (ShellExecute code {})", res.0 as usize));
        }
    }
    Ok(())
}

fn resolve_whitelisted_executable(target: AppTarget) -> Option<PathBuf> {
    candidate_paths(target)
        .into_iter()
        .find(|p| p.is_file())
        .or_else(|| read_app_paths_registry(target).filter(|p| p.is_file()))
}

fn candidate_paths(target: AppTarget) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for env_key in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(val) = std::env::var_os(env_key) {
            roots.push(PathBuf::from(val));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Programs"));
    }

    let mut out = Vec::new();
    let rels: &[&str] = match target {
        AppTarget::Teachcraft => &[
            r"TeachCraft\TeachCraft.Desktop.exe",
            r"TeachCraft\TeachCraft.exe",
            r"SECTL\TeachCraft\TeachCraft.Desktop.exe",
        ],
        AppTarget::Secrandom => &[
            r"SecRandom\SecRandom.exe",
            r"SECTL\SecRandom\SecRandom.exe",
        ],
        AppTarget::Corkboard => &[
            r"Corkboard\Corkboard.exe",
            r"SECTL\Corkboard\Corkboard.exe",
        ],
    };

    for root in roots {
        for rel in rels {
            out.push(root.join(rel));
        }
    }

    if target == AppTarget::Teachcraft {
        // Check workspace release/debug builds only as local development convenience.
        for dev in [
            r"D:\Documents\TeachCraft\src\TeachCraft.Desktop\bin\Release\net10.0\win-x64\TeachCraft.Desktop.exe",
            r"D:\Documents\TeachCraft\src\TeachCraft.Desktop\bin\Debug\net10.0\TeachCraft.Desktop.exe",
        ] {
            out.push(PathBuf::from(dev));
        }
    }
    out
}

#[cfg(windows)]
fn read_app_paths_registry(target: AppTarget) -> Option<PathBuf> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, REG_VALUE_TYPE,
    };

    let exe_key = match target {
        AppTarget::Teachcraft => "TeachCraft.Desktop.exe",
        AppTarget::Secrandom => "SecRandom.exe",
        AppTarget::Corkboard => "Corkboard.exe",
    };
    let subkey: Vec<u16> = format!(
        "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{}\0",
        exe_key
    )
    .encode_utf16()
    .collect();

    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let mut hkey = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(hive, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey)
        };
        if status.is_err() {
            continue;
        }
        let mut buf = [0u16; 520];
        let mut bytes = (buf.len() * 2) as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR::null(),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut bytes),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if q.is_ok() && kind == REG_SZ && bytes >= 2 {
            let len = (bytes as usize / 2).saturating_sub(1);
            let s = String::from_utf16_lossy(&buf[..len])
                .trim_matches('"')
                .trim()
                .to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn read_app_paths_registry(_target: AppTarget) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_three_whitelisted_targets() {
        let apps = detect_installed_apps();
        assert_eq!(apps.len(), 3);
        assert_eq!(apps[0].target, AppTarget::Teachcraft);
        assert_eq!(apps[1].target, AppTarget::Secrandom);
        assert_eq!(apps[2].target, AppTarget::Corkboard);
    }
}
