//! Overlapped Windows NamedPipe IPC (`\\.\pipe\sectl-steward`) using NDJSON framing.

use crate::storage::StewardSettings;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

/// Default Windows NamedPipe address shared with TeachCraft / SecRandom / Corkboard.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\sectl-steward";

/// Upper bound per NDJSON message line to prevent memory exhaustion.
pub const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IpcKind {
    Req,
    Res,
    Evt,
}

/// NDJSON message exchanged over `\\.\pipe\sectl-steward`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IpcMessage {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: IpcKind,
    pub topic: String,
    #[serde(default)]
    pub payload: Value,
}

/// Local IPC notification emitted by Steward or sibling apps.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ClassChangedEvent {
    pub class_id: Option<String>,
    pub class_label: Option<String>,
    pub source_app: String,
}

/// Asynchronous multi-client overlapped NamedPipe server.
pub struct StewardIpcServer {
    pipe_name: String,
    settings: Arc<Mutex<StewardSettings>>,
    class_tx: broadcast::Sender<ClassChangedEvent>,
    open_tx: broadcast::Sender<()>,
}

impl StewardIpcServer {
    pub fn new(
        pipe_name: impl Into<String>,
        settings: Arc<Mutex<StewardSettings>>,
    ) -> (Self, broadcast::Receiver<ClassChangedEvent>) {
        let (class_tx, class_rx) = broadcast::channel(32);
        let (open_tx, _) = broadcast::channel(8);
        (
            Self {
                pipe_name: pipe_name.into(),
                settings,
                class_tx,
                open_tx,
            },
            class_rx,
        )
    }

    pub fn subscribe_open_window(&self) -> broadcast::Receiver<()> {
        self.open_tx.subscribe()
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Runs the overlapped accept loop until `cancel` triggers.
    #[cfg(windows)]
    pub async fn run(&self, cancel: CancellationToken) -> std::io::Result<()> {
        use tokio::net::windows::named_pipe::ServerOptions;

        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&self.pipe_name)?;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("Steward NamedPipe server shutting down");
                    return Ok(());
                }
                accept_res = server.connect() => {
                    accept_res?;
                    let client = server;
                    server = ServerOptions::new().create(&self.pipe_name)?;
                    let settings = Arc::clone(&self.settings);
                    let class_tx = self.class_tx.clone();
                    let open_tx = self.open_tx.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_windows_client(client, settings, class_tx, open_tx).await {
                            warn!("NamedPipe client closed with error: {err}");
                        }
                    });
                }
            }
        }
    }

    #[cfg(not(windows))]
    pub async fn run(&self, cancel: CancellationToken) -> std::io::Result<()> {
        cancel.cancelled().await;
        Ok(())
    }
}

#[cfg(windows)]
async fn handle_windows_client(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    settings: Arc<Mutex<StewardSettings>>,
    class_tx: broadcast::Sender<ClassChangedEvent>,
    open_tx: broadcast::Sender<()>,
) -> std::io::Result<()> {
    let (reader, mut writer) = tokio::io::split(pipe);
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        if line.len() > MAX_IPC_LINE_BYTES {
            let err_msg = IpcMessage {
                id: "err".into(),
                kind: IpcKind::Res,
                topic: "error".into(),
                payload: json!({ "ok": false, "code": "FRAME_TOO_LARGE" }),
            };
            let mut out = serde_json::to_string(&err_msg).unwrap_or_default();
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<IpcMessage>(&line) {
            Ok(req) => route_ipc_request(&req, &settings, &class_tx, &open_tx),
            Err(err) => IpcMessage {
                id: "invalid".into(),
                kind: IpcKind::Res,
                topic: "error".into(),
                payload: json!({ "ok": false, "code": "INVALID_JSON", "message": err.to_string() }),
            },
        };
        let mut encoded = serde_json::to_string(&response).unwrap_or_default();
        encoded.push('\n');
        writer.write_all(encoded.as_bytes()).await?;
        writer.flush().await?;
    }
    Ok(())
}

fn route_ipc_request(
    req: &IpcMessage,
    settings: &Arc<Mutex<StewardSettings>>,
    class_tx: &broadcast::Sender<ClassChangedEvent>,
    open_tx: &broadcast::Sender<()>,
) -> IpcMessage {
    match req.topic.as_str() {
        "ping" | "steward.status" => {
            let s = settings.lock().expect("settings lock");
            IpcMessage {
                id: req.id.clone(),
                kind: IpcKind::Res,
                topic: req.topic.clone(),
                payload: json!({
                    "ok": true,
                    "app": "sectl-steward",
                    "version": env!("CARGO_PKG_VERSION"),
                    "controlEnabled": s.control_enabled,
                    "localRemoteAllowed": s.local_remote_allowed,
                    "boundClassId": s.bound_class_id,
                    "boundClassLabel": s.bound_class_label,
                }),
            }
        }
        "window.open" => {
            let _ = open_tx.send(());
            IpcMessage {
                id: req.id.clone(),
                kind: IpcKind::Res,
                topic: "window.open".into(),
                payload: json!({ "ok": true }),
            }
        }
        "class.changed" => {
            let class_id = req
                .payload
                .get("classId")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let class_label = req
                .payload
                .get("classLabel")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let source_app = req
                .payload
                .get("sourceApp")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let _ = class_tx.send(ClassChangedEvent {
                class_id: class_id.clone(),
                class_label: class_label.clone(),
                source_app,
            });
            IpcMessage {
                id: req.id.clone(),
                kind: IpcKind::Res,
                topic: "class.changed".into(),
                payload: json!({ "ok": true, "classId": class_id }),
            }
        }
        other => IpcMessage {
            id: req.id.clone(),
            kind: IpcKind::Res,
            topic: other.to_string(),
            payload: json!({ "ok": false, "code": "UNKNOWN_TOPIC" }),
        },
    }
}

/// Sends a single NDJSON request to an active Windows NamedPipe server and awaits its response.
///
/// Retries automatically on `ERROR_PIPE_BUSY` (231) while the server recycles/creates a new
/// pipe instance for concurrent callers, matching Tokio's recommended Windows client pattern.
#[cfg(windows)]
pub async fn send_pipe_request(
    pipe_name: &str,
    req: &IpcMessage,
) -> std::io::Result<IpcMessage> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let client = {
        let mut attempts = 0u32;
        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(231) && attempts < 40 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                }
                Err(e) => return Err(e),
            }
        }
    };
    let (reader, mut writer) = tokio::io::split(client);
    let mut encoded = serde_json::to_string(req).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    })?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;

    let mut lines = BufReader::new(reader).lines();
    let line = lines
        .next_line()
        .await?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF on pipe"))?;
    serde_json::from_str(&line).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use tokio::time::{sleep, Duration};

    #[tokio::test]
    async fn overlapped_named_pipe_handles_concurrent_clients() {
        let pipe = format!(r"\\.\pipe\sectl-steward-test-{}", uuid::Uuid::new_v4());
        let settings = Arc::new(Mutex::new(StewardSettings {
            bound_class_id: Some("cls-301".into()),
            ..Default::default()
        }));
        let (server, mut rx) = StewardIpcServer::new(pipe.clone(), settings);
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();

        let task = tokio::spawn(async move { server.run(cancel_srv).await });
        sleep(Duration::from_millis(40)).await;

        let req_ping = IpcMessage {
            id: "1".into(),
            kind: IpcKind::Req,
            topic: "ping".into(),
            payload: json!({}),
        };
        let req_class = IpcMessage {
            id: "2".into(),
            kind: IpcKind::Req,
            topic: "class.changed".into(),
            payload: json!({ "classId": "cls-302", "sourceApp": "teachcraft" }),
        };

        let (res1, res2) = tokio::join!(
            send_pipe_request(&pipe, &req_ping),
            send_pipe_request(&pipe, &req_class)
        );
        let res1 = res1.unwrap();
        let res2 = res2.unwrap();
        assert_eq!(res1.payload["ok"], json!(true));
        assert_eq!(res1.payload["boundClassId"], json!("cls-301"));
        assert_eq!(res2.payload["classId"], json!("cls-302"));

        let evt = rx.recv().await.unwrap();
        assert_eq!(evt.source_app, "teachcraft");

        cancel.cancel();
        let _ = task.await;
    }
}
