//! HKCU Run autostart toggle and single-instance Windows named mutex guard.

use std::path::Path;

const AUTOSTART_VALUE_NAME: &str = "SECTL-Steward";
const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\SECTL-Steward-SingleInstance-v1";

/// Holds a Windows named mutex alive until dropped on process shutdown.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows::Win32::Foundation::HANDLE,
}

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl SingleInstanceGuard {
    /// Attempts to acquire the per-session single-instance mutex. Returns `Ok(None)` if already running.
    #[cfg(windows)]
    pub fn acquire() -> Result<Option<Self>, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
        use windows::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = SINGLE_INSTANCE_MUTEX_NAME
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) }
            .map_err(|err| format!("创建单实例互斥锁失败: {err}"))?;
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(Self { handle }))
    }

    #[cfg(not(windows))]
    pub fn acquire() -> Result<Option<Self>, String> {
        Ok(Some(Self {}))
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

/// Checks whether the per-user HKCU Run autostart entry exists.
#[cfg(windows)]
pub fn get_autostart_enabled() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    let run_key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let val_name: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(Some(0))
        .collect();

    let mut hkey = HKEY::default();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(run_key.as_ptr()), 0, KEY_READ, &mut hkey) }
        .is_err()
    {
        return false;
    }
    let exists = unsafe {
        RegQueryValueExW(hkey, PCWSTR(val_name.as_ptr()), None, None, None, None)
    }
    .is_ok();
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    exists
}

#[cfg(not(windows))]
pub fn get_autostart_enabled() -> bool {
    false
}

/// Enables or disables per-user login autostart via `HKCU\...\Run`.
#[cfg(windows)]
pub fn set_autostart_enabled(enabled: bool, exe_path: &Path) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_SZ,
    };

    let run_key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
        .encode_utf16()
        .collect();
    let val_name: Vec<u16> = AUTOSTART_VALUE_NAME
        .encode_utf16()
        .chain(Some(0))
        .collect();

    let mut hkey = HKEY::default();
    let open_err = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(run_key.as_ptr()),
            0,
            KEY_WRITE,
            &mut hkey,
        )
    };
    if open_err != ERROR_SUCCESS {
        return Err(format!("打开注册表开机启动项失败: {:?}", open_err));
    }

    let result = if enabled {
        let cmd_str = format!("\"{}\" --background", exe_path.to_string_lossy());
        let cmd_wide: Vec<u16> = cmd_str.encode_utf16().chain(Some(0)).collect();
        let bytes = unsafe {
            std::slice::from_raw_parts(cmd_wide.as_ptr() as *const u8, cmd_wide.len() * 2)
        };
        let set_err =
            unsafe { RegSetValueExW(hkey, PCWSTR(val_name.as_ptr()), 0, REG_SZ, Some(bytes)) };
        if set_err == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("写入开机启动项失败: {:?}", set_err))
        }
    } else {
        let del_err = unsafe { RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr())) };
        if del_err == ERROR_SUCCESS || del_err == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("移除开机启动项失败: {:?}", del_err))
        }
    };

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}

#[cfg(not(windows))]
pub fn set_autostart_enabled(_enabled: bool, _exe_path: &Path) -> Result<(), String> {
    Ok(())
}
