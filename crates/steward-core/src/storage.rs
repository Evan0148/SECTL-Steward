//! Atomic configuration, encrypted credential persistence, PBKDF2 PIN hashing, and bounded replay state.

use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// Maximum executed command IDs retained in the replay LRU queue.
pub const MAX_RECENT_COMMAND_IDS: usize = 512;

/// PBKDF2 iteration count for the local Admin PIN.
pub const PIN_PBKDF2_ITERATIONS: u32 = 100_000;

/// Encryption boundary implemented by DPAPI in `steward-win` and [`NoopProtector`] in offline tests.
pub trait CredentialProtector: Send + Sync {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, String>;
    fn unprotect(&self, cipher: &[u8]) -> Result<Vec<u8>, String>;
}

/// Transparent in-memory protector strictly for unit tests and offline screenshot demos.
#[derive(Debug, Default)]
pub struct NoopProtector;

impl CredentialProtector for NoopProtector {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, String> {
        Ok(plain.to_vec())
    }

    fn unprotect(&self, cipher: &[u8]) -> Result<Vec<u8>, String> {
        Ok(cipher.to_vec())
    }
}

/// Persistence errors surfaced cleanly so corrupted encrypted credentials fail closed.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("凭证保护层异常或凭证文件已损坏: {0}")]
    CredentialCorrupted(String),
    #[error("配置文件读写失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("数据序列化失败: {0}")]
    Json(#[from] serde_json::Error),
    #[error("PIN 格式不合法: {0}")]
    InvalidPin(String),
}

/// UI color theme preference matching `sectl.cn` Light / Dark palettes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ThemeMode {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Salted PBKDF2-SHA256 verifier for the offline emergency Admin PIN.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PinHash {
    pub iterations: u32,
    pub salt_b64: String,
    pub hash_b64: String,
}

impl std::fmt::Debug for PinHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinHash")
            .field("iterations", &self.iterations)
            .field("hash", &"[REDACTED]")
            .finish()
    }
}

impl PinHash {
    /// Creates a salted PBKDF2-SHA256 digest from a plain PIN (4..=32 chars).
    pub fn from_pin(pin: &str) -> Result<Self, StorageError> {
        let trimmed = pin.trim();
        let count = trimmed.chars().count();
        if !(4..=32).contains(&count) {
            return Err(StorageError::InvalidPin(
                "管理员 PIN 长度须为 4 到 32 位".into(),
            ));
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut derived = Zeroizing::new([0u8; 32]);
        let pin_bytes = Zeroizing::new(trimmed.as_bytes().to_vec());
        pbkdf2_hmac::<Sha256>(&pin_bytes, &salt, PIN_PBKDF2_ITERATIONS, &mut *derived);

        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        Ok(Self {
            iterations: PIN_PBKDF2_ITERATIONS,
            salt_b64: engine.encode(salt),
            hash_b64: engine.encode(*derived),
        })
    }

    /// Verifies a candidate PIN in constant time.
    pub fn verify(&self, candidate: &str) -> bool {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let Ok(salt) = engine.decode(&self.salt_b64) else {
            return false;
        };
        let Ok(expected) = engine.decode(&self.hash_b64) else {
            return false;
        };
        if salt.is_empty() || expected.len() != 32 || self.iterations < 10_000 {
            return false;
        }
        let mut actual = Zeroizing::new([0u8; 32]);
        let cand_bytes = Zeroizing::new(candidate.trim().as_bytes().to_vec());
        pbkdf2_hmac::<Sha256>(&cand_bytes, &salt, self.iterations, &mut *actual);
        bool::from(actual.ct_eq(&expected))
    }
}

/// Encrypted device credential payload persisted via DPAPI.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCredential {
    pub server_url: String,
    pub device_id: String,
    pub secret: String,
    pub site_id: String,
    #[serde(default)]
    pub site_public_id: String,
    #[serde(default)]
    pub site_name: String,
    #[serde(default)]
    pub ws_path: Option<String>,
}

impl std::fmt::Debug for DeviceCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCredential")
            .field("server_url", &self.server_url)
            .field("device_id", &self.device_id)
            .field("secret", &"[REDACTED]")
            .field("site_id", &self.site_id)
            .field("site_public_id", &self.site_public_id)
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtectedEnvelope {
    version: u8,
    cipher_b64: String,
}

/// Persistent user configuration (`settings.json`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StewardSettings {
    #[serde(default = "default_server_url")]
    pub server_url: String,
    #[serde(default = "default_device_name")]
    pub device_name: String,
    /// Master hub connection toggle — defaults to `false`.
    #[serde(default)]
    pub control_enabled: bool,
    /// Tray-accessible emergency override that rejects all remote control commands while true = allowed.
    #[serde(default = "default_true")]
    pub local_remote_allowed: bool,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub preferred_site_id: Option<String>,
    #[serde(default)]
    pub bound_class_id: Option<String>,
    #[serde(default)]
    pub bound_class_label: Option<String>,
    #[serde(default)]
    pub admin_pin_hash: Option<PinHash>,
    #[serde(default = "default_device_uuid")]
    pub oauth_device_uuid: String,
}

impl std::fmt::Debug for StewardSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StewardSettings")
            .field("server_url", &self.server_url)
            .field("device_name", &self.device_name)
            .field("control_enabled", &self.control_enabled)
            .field("local_remote_allowed", &self.local_remote_allowed)
            .field("autostart", &self.autostart)
            .field("theme", &self.theme)
            .field("bound_class_id", &self.bound_class_id)
            .field("has_admin_pin", &self.admin_pin_hash.is_some())
            .finish()
    }
}

impl Default for StewardSettings {
    fn default() -> Self {
        Self {
            server_url: default_server_url(),
            device_name: default_device_name(),
            control_enabled: false,
            local_remote_allowed: true,
            autostart: false,
            theme: ThemeMode::Auto,
            preferred_site_id: None,
            bound_class_id: None,
            bound_class_label: None,
            admin_pin_hash: None,
            oauth_device_uuid: default_device_uuid(),
        }
    }
}

fn default_device_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn default_server_url() -> String {
    "https://sectl.cn".to_string()
}

fn default_device_name() -> String {
    let host = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Classroom-PC".to_string());
    format!("{}-Steward", host.trim())
}

fn default_true() -> bool {
    true
}

/// Persistent protocol state (`state.json`) tracking desired revision, eviction, and command replay LRU.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StewardState {
    #[serde(default)]
    pub applied_state_revision: i64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_reason: Option<String>,
    #[serde(default)]
    pub recent_command_ids: VecDeque<String>,
}

impl StewardState {
    /// Records `command_id` into the 512-entry LRU if unseen. Returns `false` for duplicates.
    pub fn record_if_new(&mut self, command_id: &str) -> bool {
        if command_id.is_empty() {
            return false;
        }
        if self.recent_command_ids.iter().any(|existing| existing == command_id) {
            return false;
        }
        if self.recent_command_ids.len() >= MAX_RECENT_COMMAND_IDS {
            self.recent_command_ids.pop_front();
        }
        self.recent_command_ids.push_back(command_id.to_string());
        true
    }
}

/// Atomic file store rooted at `%LOCALAPPDATA%\SECTL-Steward` (or an isolated test directory).
#[derive(Clone)]
pub struct StewardStore {
    base_dir: PathBuf,
    protector: Arc<dyn CredentialProtector>,
}

impl std::fmt::Debug for StewardStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StewardStore")
            .field("base_dir", &self.base_dir)
            .finish()
    }
}

impl StewardStore {
    /// Creates a store rooted at `base_dir` using the given `protector`.
    pub fn new(base_dir: PathBuf, protector: Arc<dyn CredentialProtector>) -> Result<Self, StorageError> {
        fs::create_dir_all(&base_dir)?;
        Ok(Self { base_dir, protector })
    }

    /// Default `%LOCALAPPDATA%\SECTL-Steward` path.
    pub fn default_base_dir() -> PathBuf {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(dir).join("SECTL-Steward");
        }
        std::env::temp_dir().join("SECTL-Steward")
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn settings_path(&self) -> PathBuf {
        self.base_dir.join("settings.json")
    }

    pub fn state_path(&self) -> PathBuf {
        self.base_dir.join("state.json")
    }

    pub fn credential_path(&self) -> PathBuf {
        self.base_dir.join("credential.json")
    }

    pub fn account_path(&self) -> PathBuf {
        self.base_dir.join("account.json")
    }

    pub fn load_settings(&self) -> Result<StewardSettings, StorageError> {
        load_json_or_default(&self.settings_path())
    }

    pub fn save_settings(&self, settings: &StewardSettings) -> Result<(), StorageError> {
        save_json_atomic(&self.settings_path(), settings)
    }

    pub fn load_state(&self) -> Result<StewardState, StorageError> {
        let mut state: StewardState = load_json_or_default(&self.state_path())?;
        while state.recent_command_ids.len() > MAX_RECENT_COMMAND_IDS {
            state.recent_command_ids.pop_front();
        }
        Ok(state)
    }

    pub fn save_state(&self, state: &StewardState) -> Result<(), StorageError> {
        save_json_atomic(&self.state_path(), state)
    }

    /// Loads and decrypts `credential.json`; fails closed if tampered or undecryptable.
    pub fn load_credential(&self) -> Result<Option<DeviceCredential>, StorageError> {
        self.load_protected(&self.credential_path())
    }

    /// Encrypts and atomically writes `credential.json`.
    pub fn save_credential(&self, cred: &DeviceCredential) -> Result<(), StorageError> {
        self.save_protected(&self.credential_path(), cred)
    }

    /// Removes `credential.json` if present.
    pub fn delete_credential(&self) -> Result<(), StorageError> {
        let path = self.credential_path();
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Loads and decrypts SECTL OAuth account session (`account.json`); fails closed on tamper.
    pub fn load_account_session(&self) -> Result<Option<crate::oauth::OAuthSession>, StorageError> {
        self.load_protected(&self.account_path())
    }

    /// Encrypts and atomically writes SECTL OAuth account session (`account.json`).
    pub fn save_account_session(&self, sess: &crate::oauth::OAuthSession) -> Result<(), StorageError> {
        self.save_protected(&self.account_path(), sess)
    }

    /// Removes `account.json` if present.
    pub fn delete_account_session(&self) -> Result<(), StorageError> {
        let path = self.account_path();
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn load_protected<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>, StorageError> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let env: ProtectedEnvelope = serde_json::from_str(&raw)
            .map_err(|e| StorageError::CredentialCorrupted(e.to_string()))?;
        if env.version != 1 {
            return Err(StorageError::CredentialCorrupted(format!(
                "不支持的凭证封装版本: {}",
                env.version
            )));
        }
        use base64::Engine;
        let cipher = base64::engine::general_purpose::STANDARD
            .decode(&env.cipher_b64)
            .map_err(|e| StorageError::CredentialCorrupted(e.to_string()))?;
        let plain = Zeroizing::new(
            self.protector
                .unprotect(&cipher)
                .map_err(StorageError::CredentialCorrupted)?,
        );
        let val: T = serde_json::from_slice(&plain)
            .map_err(|e| StorageError::CredentialCorrupted(e.to_string()))?;
        Ok(Some(val))
    }

    fn save_protected<T: Serialize>(&self, path: &Path, val: &T) -> Result<(), StorageError> {
        let plain = Zeroizing::new(serde_json::to_vec(val)?);
        let cipher = self
            .protector
            .protect(&plain)
            .map_err(StorageError::CredentialCorrupted)?;
        use base64::Engine;
        let env = ProtectedEnvelope {
            version: 1,
            cipher_b64: base64::engine::general_purpose::STANDARD.encode(cipher),
        };
        save_json_atomic(path, &env)
    }
}

fn load_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, StorageError> {
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub(crate) fn save_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(value)?;
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("data"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(&json)?;
        file.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    struct RejectAllProtector;
    impl CredentialProtector for RejectAllProtector {
        fn protect(&self, plain: &[u8]) -> Result<Vec<u8>, String> {
            Ok(plain.to_vec())
        }
        fn unprotect(&self, _cipher: &[u8]) -> Result<Vec<u8>, String> {
            Err("invalid ciphertext".to_string())
        }
    }

    #[test]
    fn settings_defaults_keep_control_and_autostart_disabled() {
        let dir = TempDir::new().unwrap();
        let store = StewardStore::new(dir.path().to_path_buf(), Arc::new(NoopProtector)).unwrap();
        let settings = store.load_settings().unwrap();
        assert!(!settings.control_enabled);
        assert!(!settings.autostart);
        assert!(settings.local_remote_allowed);
    }

    #[test]
    fn pin_hash_verifies_constant_time_and_rejects_short_pins() {
        assert!(PinHash::from_pin("123").is_err());
        let hash = PinHash::from_pin("246810").unwrap();
        assert!(hash.verify("246810"));
        assert!(!hash.verify("246811"));
        assert!(!format!("{hash:?}").contains("246810"));
    }

    #[test]
    fn lru_caps_at_512_and_deduplicates() {
        let mut state = StewardState::default();
        for i in 0..600 {
            assert!(state.record_if_new(&format!("cmd-{i}")));
        }
        assert_eq!(state.recent_command_ids.len(), MAX_RECENT_COMMAND_IDS);
        assert!(!state.record_if_new("cmd-599"));
        assert!(state.record_if_new("cmd-0"));
    }

    #[test]
    fn corrupted_credential_fails_closed() {
        let dir = TempDir::new().unwrap();
        let store_ok =
            StewardStore::new(dir.path().to_path_buf(), Arc::new(NoopProtector)).unwrap();
        let cred = DeviceCredential {
            server_url: "https://sectl.cn".into(),
            device_id: "dev-1".into(),
            secret: "super-secret-value".into(),
            site_id: "site-1".into(),
            site_public_id: "SC-Z42DV8".into(),
            site_name: "致远楼".into(),
            ws_path: None,
        };
        assert!(!format!("{cred:?}").contains("super-secret-value"));
        store_ok.save_credential(&cred).unwrap();

        let store_strict =
            StewardStore::new(dir.path().to_path_buf(), Arc::new(RejectAllProtector)).unwrap();
        assert!(matches!(
            store_strict.load_credential(),
            Err(StorageError::CredentialCorrupted(_))
        ));
    }
}
