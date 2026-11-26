//! SECTL Control Hub v4 protocol types, ID/code normalization, and safe command schema parsing.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use url::Url;

/// Canonical platform identifier registered on SECTL Control Hub.
pub const STEWARD_PLATFORM: &str = "steward";

/// SECTL Control Hub WebSocket protocol version.
pub const STEWARD_PROTOCOL_VERSION: u32 = 4;

/// 31-character unambiguous Crockford-style alphabet used by SECTL site IDs and pair codes.
pub const PAIR_ALPHABET: &str = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/// Capability identifiers advertised in the WebSocket `hello` handshake.
pub const STEWARD_CAPABILITIES: &[&str] = &[
    "status.read",
    "class.select",
    "class.release",
    "power.shutdown",
    "power.reboot",
    "power.sleep",
    "screen.off",
    "app.launch",
    "notice.broadcast",
    "screen.lock",
    "system.summary",
];

/// Minimum delay enforced before executing shutdown or reboot.
pub const MIN_POWER_DELAY_SECONDS: u64 = 10;

/// Maximum delay allowed for scheduled shutdown or reboot.
pub const MAX_POWER_DELAY_SECONDS: u64 = 600;

/// Default delay when `power.shutdown` or `power.reboot` omits `delay_seconds`.
pub const DEFAULT_POWER_DELAY_SECONDS: u64 = 30;

/// Protocol validation and parsing errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("服务地址无效: {0}")]
    InvalidBaseUrl(String),
    #[error("仅允许 HTTPS 服务地址（本地调试除外）")]
    InsecureScheme,
    #[error("地点 ID 格式不正确（应为 SC-XXXXXX）")]
    InvalidSiteId,
    #[error("配对码格式不正确（应为 8 位有效字符，如 ABCD-7KQ2）")]
    InvalidPairCode,
    #[error("不支持的控制指令: {0}")]
    UnsupportedCommand(String),
    #[error("指令参数无效: {0}")]
    InvalidParams(String),
}

/// Connection lifecycle state exposed to UI and tray indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StewardStatus {
    Stopped,
    Connecting,
    Online,
    Reconnecting,
    Revoked,
    Error,
}

impl StewardStatus {
    /// Transitions connection state on a WebSocket disconnect or eviction.
    ///
    /// Preserves [`StewardStatus::Revoked`] as a terminal state that cannot be
    /// overwritten by transient reconnect or stop transitions.
    pub fn on_disconnect(self, eviction_reason: Option<&str>) -> Self {
        if self == Self::Revoked {
            return Self::Revoked;
        }
        if matches!(eviction_reason, Some("revoked")) {
            return Self::Revoked;
        }
        if matches!(eviction_reason, Some("superseded" | "replaced")) {
            return Self::Stopped;
        }
        Self::Reconnecting
    }

    /// Transitions state when connection is disabled locally; preserves [`StewardStatus::Revoked`].
    pub fn on_local_stop(self) -> Self {
        if self == Self::Revoked {
            Self::Revoked
        } else {
            Self::Stopped
        }
    }
}

/// Whitelisted sibling SECTL applications launchable via `app.launch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppTarget {
    Teachcraft,
    Secrandom,
    Corkboard,
}

impl AppTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Teachcraft => "teachcraft",
            Self::Secrandom => "secrandom",
            Self::Corkboard => "corkboard",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Teachcraft => "知微 · TeachCraft",
            Self::Secrandom => "SecRandom",
            Self::Corkboard => "Corkboard",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "teachcraft" => Ok(Self::Teachcraft),
            "secrandom" => Ok(Self::Secrandom),
            "corkboard" => Ok(Self::Corkboard),
            _ => Err(ProtocolError::InvalidParams(format!(
                "不允许启动未列入白名单的应用: {}",
                raw.trim()
            ))),
        }
    }
}

/// Validated remote command specification after protocol parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "parsed", rename_all = "camelCase")]
pub enum CommandSpec {
    PowerShutdown {
        delay_seconds: u64,
        reason: Option<String>,
    },
    PowerReboot {
        delay_seconds: u64,
        reason: Option<String>,
    },
    PowerSleep {
        reason: Option<String>,
    },
    ScreenOff,
    AppLaunch {
        target: AppTarget,
    },
    NoticeBroadcast {
        title: String,
        message: String,
        duration_seconds: u64,
    },
    ScreenLock {
        reason: Option<String>,
        duration_seconds: Option<u64>,
    },
    SystemSummary,
}

impl CommandSpec {
    /// Parses and validates an incoming v4 command and its JSON arguments.
    pub fn parse(command_name: &str, params: &Value) -> Result<Self, ProtocolError> {
        let obj = params.as_object();
        match command_name.trim() {
            "power.shutdown" => {
                let (delay_seconds, reason) = parse_power_args(obj)?;
                Ok(Self::PowerShutdown {
                    delay_seconds,
                    reason,
                })
            }
            "power.reboot" => {
                let (delay_seconds, reason) = parse_power_args(obj)?;
                Ok(Self::PowerReboot {
                    delay_seconds,
                    reason,
                })
            }
            "power.sleep" => Ok(Self::PowerSleep {
                reason: sanitize_optional_text(obj, "reason", 120),
            }),
            "screen.off" => Ok(Self::ScreenOff),
            "app.launch" => {
                let raw_target = obj
                    .and_then(|m| m.get("target"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| ProtocolError::InvalidParams("缺少 target 参数".into()))?;
                Ok(Self::AppLaunch {
                    target: AppTarget::parse(raw_target)?,
                })
            }
            "notice.broadcast" => {
                let title = obj
                    .and_then(|m| m.get("title"))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_single_line(s, 60))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "集控通知".to_string());
                let message = obj
                    .and_then(|m| m.get("message"))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_multiline(s, 500))
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ProtocolError::InvalidParams("公告内容不能为空".into()))?;
                let duration_seconds = obj
                    .and_then(|m| m.get("duration_seconds"))
                    .and_then(Value::as_u64)
                    .unwrap_or(15)
                    .clamp(5, 300);
                Ok(Self::NoticeBroadcast {
                    title,
                    message,
                    duration_seconds,
                })
            }
            "screen.lock" => {
                let reason = sanitize_optional_text(obj, "reason", 120);
                let duration_seconds = obj
                    .and_then(|m| m.get("duration_seconds"))
                    .and_then(Value::as_u64)
                    .map(|d| d.clamp(30, 14_400));
                Ok(Self::ScreenLock {
                    reason,
                    duration_seconds,
                })
            }
            "system.summary" => Ok(Self::SystemSummary),
            other => Err(ProtocolError::UnsupportedCommand(other.to_string())),
        }
    }
}

fn parse_power_args(
    obj: Option<&serde_json::Map<String, Value>>,
) -> Result<(u64, Option<String>), ProtocolError> {
    let delay = match obj.and_then(|m| m.get("delay_seconds")).and_then(Value::as_u64) {
        Some(val) if val < MIN_POWER_DELAY_SECONDS => {
            return Err(ProtocolError::InvalidParams(format!(
                "倒计时缓冲不能小于 {} 秒",
                MIN_POWER_DELAY_SECONDS
            )));
        }
        Some(val) if val > MAX_POWER_DELAY_SECONDS => MAX_POWER_DELAY_SECONDS,
        Some(val) => val,
        None => DEFAULT_POWER_DELAY_SECONDS,
    };
    Ok((delay, sanitize_optional_text(obj, "reason", 120)))
}

fn sanitize_single_line(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect()
}

fn sanitize_multiline(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect()
}

fn sanitize_optional_text(
    obj: Option<&serde_json::Map<String, Value>>,
    key: &str,
    max_chars: usize,
) -> Option<String> {
    obj.and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .map(|s| sanitize_single_line(s, max_chars))
        .filter(|s| !s.is_empty())
}

/// Validates and canonicalizes a SECTL server base URL.
pub fn normalize_base_url(input: &str) -> Result<String, ProtocolError> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ProtocolError::InvalidBaseUrl("地址不能为空".into()));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };
    let parsed =
        Url::parse(&with_scheme).map_err(|e| ProtocolError::InvalidBaseUrl(e.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ProtocolError::InvalidBaseUrl("缺少主机名".into()))?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        "http" => return Err(ProtocolError::InsecureScheme),
        other => {
            return Err(ProtocolError::InvalidBaseUrl(format!(
                "不支持的协议: {}",
                other
            )));
        }
    }
    let port_suffix = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = parsed.path().trim_end_matches('/');
    Ok(format!(
        "{}://{}{}{}",
        parsed.scheme(),
        host,
        port_suffix,
        path
    ))
}

/// Builds a `wss://` or local `ws://` endpoint URL from an HTTP base URL and optional `wsPath`.
pub fn derive_ws_url(base_url: &str, ws_path: Option<&str>) -> Result<String, ProtocolError> {
    let canonical = normalize_base_url(base_url)?;
    let ws_base = if let Some(rest) = canonical.strip_prefix("https://") {
        format!("wss://{}", rest)
    } else if let Some(rest) = canonical.strip_prefix("http://") {
        format!("ws://{}", rest)
    } else {
        return Err(ProtocolError::InsecureScheme);
    };
    let path = ws_path
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or("/control/ws");
    let normalized_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}", path)
    };
    Ok(format!("{}{}", ws_base, normalized_path))
}

/// Normalizes a site public ID into canonical `SC-XXXXXX` form.
pub fn normalize_site_id(input: &str) -> Result<String, ProtocolError> {
    let cleaned: String = input
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect();
    let body = cleaned.strip_prefix("SC").unwrap_or(&cleaned);
    if body.len() != 6 || !body.chars().all(|c| PAIR_ALPHABET.contains(c)) {
        return Err(ProtocolError::InvalidSiteId);
    }
    Ok(format!("SC-{}", body))
}

/// Normalizes a pairing code into canonical `XXXX-XXXX` form.
pub fn normalize_pair_code(input: &str) -> Result<String, ProtocolError> {
    let cleaned: String = input
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect();
    if cleaned.len() != 8 || !cleaned.chars().all(|c| PAIR_ALPHABET.contains(c)) {
        return Err(ProtocolError::InvalidPairCode);
    }
    Ok(format!("{}-{}", &cleaned[..4], &cleaned[4..]))
}

/// Shared device credential payload sent in `/control/api/device/*` POST bodies.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAuthBody {
    pub device_id: String,
    pub secret: String,
}

impl std::fmt::Debug for DeviceAuthBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthBody")
            .field("device_id", &self.device_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Site summary returned by `GET /control/api/sites`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteSummary {
    pub id: String,
    #[serde(default)]
    pub public_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub role_text: String,
    #[serde(default)]
    pub device_count: u64,
}

/// Enrollment result returned by `/control/api/enroll` and `/control/api/device/enroll`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceEnrollResult {
    pub device_id: String,
    pub secret: String,
    #[serde(default)]
    pub site_id: String,
    #[serde(default)]
    pub site: Option<SiteBrief>,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_seconds: u64,
    #[serde(default = "default_offline")]
    pub offline_after_seconds: u64,
    #[serde(default)]
    pub ws_path: Option<String>,
}

impl std::fmt::Debug for DeviceEnrollResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceEnrollResult")
            .field("device_id", &self.device_id)
            .field("secret", &"[REDACTED]")
            .field("site_id", &self.site_id)
            .field("site", &self.site)
            .finish()
    }
}

fn default_heartbeat() -> u64 {
    25
}
fn default_offline() -> u64 {
    75
}

/// Nested site brief inside enrollment or tree responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteBrief {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub public_id: String,
    #[serde(default)]
    pub name: String,
}

/// Classroom node inside a site grade tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClassNode {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub floor: i64,
    #[serde(default)]
    pub room_code: Option<String>,
}

/// Grade node inside a site tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GradeNode {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub classes: Vec<ClassNode>,
}

/// Bound device summary returned inside `/control/api/device/tree`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceTreeInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub class_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
}

/// Full class hierarchy tree returned by `/control/api/device/tree` and `/assign`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteTree {
    #[serde(default)]
    pub site: Option<SiteBrief>,
    #[serde(default)]
    pub grades: Vec<GradeNode>,
    #[serde(default)]
    pub device: Option<DeviceTreeInfo>,
}

/// Generic SECTL v4 WebSocket outbound request frame (`{ id, type: "req", topic, payload }`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsReqMessage<T> {
    pub id: String,
    #[serde(rename = "type")]
    pub msg_type: &'static str,
    pub topic: &'static str,
    pub payload: T,
}

/// Payload sent inside `{ id, type: "req", topic: "hello", payload }`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ClientHelloPayload {
    pub protocol: u32,
    pub platform: &'static str,
    pub device_id: String,
    pub secret: String,
    pub device_name: String,
    pub version: String,
    pub capabilities: Vec<String>,
    pub applied_state_revision: i64,
}

impl std::fmt::Debug for ClientHelloPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientHelloPayload")
            .field("protocol", &self.protocol)
            .field("platform", &self.platform)
            .field("device_id", &self.device_id)
            .field("secret", &"[REDACTED]")
            .field("applied_state_revision", &self.applied_state_revision)
            .finish()
    }
}

/// Payload sent inside `cmd.ack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdAckPayload {
    pub accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Payload sent inside `cmd.result`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CmdResultPayload {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Inbound WebSocket frame envelope matching SECTL Control Hub v4 (`{ id?, type: "res"|"evt", topic?, ok?, code?, message?, payload? }`).
#[derive(Debug, Clone, Deserialize)]
pub struct InboundWsFrame {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub msg_type: String,
    #[serde(default)]
    pub topic: Option<String>,
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_site_id_and_pair_code() {
        assert_eq!(normalize_site_id("sc z42dv8").unwrap(), "SC-Z42DV8");
        assert_eq!(normalize_site_id("SC-Z42DV8").unwrap(), "SC-Z42DV8");
        assert!(normalize_site_id("SC-0OIL1").is_err());

        assert_eq!(normalize_pair_code("abcd 7kq2").unwrap(), "ABCD-7KQ2");
        assert!(normalize_pair_code("ABCD-1O0L").is_err());
    }

    #[test]
    fn normalizes_urls_and_enforces_https() {
        assert_eq!(normalize_base_url("sectl.cn/").unwrap(), "https://sectl.cn");
        assert_eq!(
            normalize_base_url("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            derive_ws_url("https://sectl.cn", None).unwrap(),
            "wss://sectl.cn/control/ws"
        );
        assert!(matches!(
            normalize_base_url("http://sectl.cn"),
            Err(ProtocolError::InsecureScheme)
        ));
    }

    #[test]
    fn command_validation_blocks_unsafe_params() {
        assert!(matches!(
            CommandSpec::parse("power.shutdown", &json!({ "delay_seconds": 5 })),
            Err(ProtocolError::InvalidParams(_))
        ));
        assert_eq!(
            CommandSpec::parse("power.shutdown", &json!({ "delay_seconds": 15 })).unwrap(),
            CommandSpec::PowerShutdown {
                delay_seconds: 15,
                reason: None
            }
        );
        assert!(matches!(
            CommandSpec::parse("app.launch", &json!({ "target": "cmd.exe" })),
            Err(ProtocolError::InvalidParams(_))
        ));
        assert_eq!(
            CommandSpec::parse("app.launch", &json!({ "target": "TeachCraft" })).unwrap(),
            CommandSpec::AppLaunch {
                target: AppTarget::Teachcraft
            }
        );
    }

    #[test]
    fn revoked_status_is_terminal() {
        assert_eq!(
            StewardStatus::Online.on_disconnect(Some("revoked")),
            StewardStatus::Revoked
        );
        assert_eq!(
            StewardStatus::Revoked.on_disconnect(Some("superseded")),
            StewardStatus::Revoked
        );
        assert_eq!(StewardStatus::Revoked.on_local_stop(), StewardStatus::Revoked);
    }
}
