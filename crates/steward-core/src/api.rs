//! HTTP client for SECTL Control Hub v4 enrollment, site lookup, and class tree binding.

use crate::protocol::{
    normalize_base_url, normalize_pair_code, normalize_site_id, DeviceAuthBody, DeviceEnrollResult,
    ProtocolError, SiteSummary, SiteTree, STEWARD_PLATFORM,
};
use reqwest::Client;
use serde::Serialize;
use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;

/// Structured HTTP / Control Hub API error.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    Protocol(#[from] ProtocolError),
    #[error("网络请求失败: {0}")]
    Http(#[from] reqwest::Error),
    #[error("服务端返回错误 ({code}): {message}")]
    Server { code: String, message: String },
    #[error("响应解析失败: {0}")]
    InvalidPayload(String),
}

/// Stateful HTTP wrapper matching SECTL v4 envelope conventions (wrapped `.data` & flat responses).
#[derive(Clone, Debug)]
pub struct StewardApiClient {
    http: Client,
}

impl Default for StewardApiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl StewardApiClient {
    pub fn new() -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .user_agent(concat!("SECTL-Steward/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client builder should succeed");
        Self { http }
    }

    /// Dual-factor accountless pairing via `POST /control/api/enroll`.
    pub async fn enroll_with_pair_code(
        &self,
        server_url: &str,
        site_id: &str,
        pair_code: &str,
        device_name: &str,
        machine_host: &str,
        machine_guid: Option<&str>,
    ) -> Result<DeviceEnrollResult, ApiError> {
        let base = normalize_base_url(server_url)?;
        let site = normalize_site_id(site_id)?;
        let code = normalize_pair_code(pair_code)?;
        let body = json!({
            "site_id": site,
            "code": code,
            "platform": STEWARD_PLATFORM,
            "device_name": device_name.trim(),
            "machine": {
                "host": machine_host,
                "guid": machine_guid,
            }
        });
        let raw: Value = self
            .http
            .post(format!("{base}/control/api/enroll"))
            .json(&body)
            .send()
            .await?
            .json()
            .await?;
        let data = unwrap_data(raw)?;
        serde_json::from_value(data).map_err(|e| ApiError::InvalidPayload(e.to_string()))
    }

    /// Fetches authorized sites for an authenticated SECTL account (`GET /control/api/sites`).
    pub async fn list_my_sites(
        &self,
        server_url: &str,
        bearer_token: &str,
    ) -> Result<Vec<SiteSummary>, ApiError> {
        let base = normalize_base_url(server_url)?;
        let raw: Value = self
            .http
            .get(format!("{base}/control/api/sites"))
            .bearer_auth(bearer_token.trim())
            .send()
            .await?
            .json()
            .await?;
        let data = unwrap_data(raw)?;
        let sites_val = data
            .get("sites")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![]));
        serde_json::from_value(sites_val).map_err(|e| ApiError::InvalidPayload(e.to_string()))
    }

    /// Account-based device enrollment (`POST /control/api/device/enroll`).
    pub async fn enroll_with_token(
        &self,
        server_url: &str,
        bearer_token: &str,
        site_id: &str,
        device_name: &str,
        machine_host: &str,
        machine_guid: Option<&str>,
        class_id: Option<&str>,
    ) -> Result<DeviceEnrollResult, ApiError> {
        let base = normalize_base_url(server_url)?;
        let body = json!({
            "siteId": site_id.trim(),
            "platform": STEWARD_PLATFORM,
            "deviceName": device_name.trim(),
            "machine": {
                "host": machine_host,
                "guid": machine_guid,
            },
            "classId": class_id,
        });
        let raw: Value = self
            .http
            .post(format!("{base}/control/api/device/enroll"))
            .bearer_auth(bearer_token.trim())
            .json(&body)
            .send()
            .await?
            .json()
            .await?;
        let data = unwrap_data(raw)?;
        serde_json::from_value(data).map_err(|e| ApiError::InvalidPayload(e.to_string()))
    }

    /// Fetches the site's grade/class tree (`POST /control/api/device/tree`, flat response safe).
    pub async fn get_device_tree(
        &self,
        server_url: &str,
        auth: &DeviceAuthBody,
    ) -> Result<SiteTree, ApiError> {
        self.post_device_json(server_url, "/control/api/device/tree", auth)
            .await
    }

    /// Binds or unbinds the classroom assignment (`POST /control/api/device/assign`).
    pub async fn assign_class(
        &self,
        server_url: &str,
        auth: &DeviceAuthBody,
        class_id: Option<&str>,
    ) -> Result<SiteTree, ApiError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct AssignBody<'a> {
            device_id: &'a str,
            secret: &'a str,
            class_id: Option<&'a str>,
        }
        let body = AssignBody {
            device_id: &auth.device_id,
            secret: &auth.secret,
            class_id,
        };
        self.post_device_json(server_url, "/control/api/device/assign", &body)
            .await
    }

    /// Unenrolls the current device (`POST /control/api/device/unenroll`).
    pub async fn unenroll(
        &self,
        server_url: &str,
        auth: &DeviceAuthBody,
    ) -> Result<(), ApiError> {
        let base = normalize_base_url(server_url)?;
        let raw: Value = self
            .http
            .post(format!("{base}/control/api/device/unenroll"))
            .json(auth)
            .send()
            .await?
            .json()
            .await?;
        let _ = unwrap_data(raw)?;
        Ok(())
    }

    async fn post_device_json<B: Serialize, T: serde::de::DeserializeOwned>(
        &self,
        server_url: &str,
        path: &str,
        body: &B,
    ) -> Result<T, ApiError> {
        let base = normalize_base_url(server_url)?;
        let raw: Value = self
            .http
            .post(format!("{base}{path}"))
            .json(body)
            .send()
            .await?
            .json()
            .await?;
        let data = unwrap_data(raw)?;
        serde_json::from_value(data).map_err(|e| ApiError::InvalidPayload(e.to_string()))
    }
}

/// Unwraps SECTL API envelopes that may use `{ ok: true, data: ... }` or flat `{ ok: true, ... }`.
pub fn unwrap_data(root: Value) -> Result<Value, ApiError> {
    if let Some(ok) = root.get("ok").and_then(Value::as_bool) {
        if !ok {
            let code = root
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("API_ERROR")
                .to_string();
            let message = root
                .get("message")
                .or_else(|| root.get("error"))
                .and_then(Value::as_str)
                .unwrap_or("请求失败")
                .to_string();
            return Err(ApiError::Server { code, message });
        }
    }
    if let Some(data) = root.get("data") {
        if data.is_object() {
            return Ok(data.clone());
        }
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_handles_both_wrapped_and_flat_responses() {
        let wrapped = json!({
            "ok": true,
            "data": { "sites": [{ "id": "s1", "name": "致远楼" }] }
        });
        assert!(unwrap_data(wrapped).unwrap().get("sites").is_some());

        let flat = json!({
            "ok": true,
            "site": { "id": "s1", "publicId": "SC-Z42DV8", "name": "致远楼" },
            "grades": [{ "id": "g1", "name": "初三", "classes": [] }]
        });
        assert!(unwrap_data(flat).unwrap().get("grades").is_some());

        let err = json!({
            "ok": false,
            "code": "SITE_NO_CLASSES",
            "message": "该地点暂未配置班级"
        });
        assert!(matches!(
            unwrap_data(err),
            Err(ApiError::Server { code, .. }) if code == "SITE_NO_CLASSES"
        ));
    }
}
