//! SECTL Control Hub v4 WebSocket runtime using `{ id, type: "req"|"res"|"evt", topic, payload }` framing.

use crate::dispatcher::{CommandDispatcher, DispatchOutcome};
use crate::protocol::{
    derive_ws_url, ClientHelloPayload, CmdAckPayload, CmdResultPayload, InboundWsFrame,
    StewardStatus, WsReqMessage, STEWARD_CAPABILITIES, STEWARD_PLATFORM, STEWARD_PROTOCOL_VERSION,
};
use crate::storage::{DeviceCredential, StewardSettings, StewardState, StewardStore};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, Notify};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Runtime event pushed to tray/UI listeners whenever connection or desired state updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ControlEvent {
    StatusChanged {
        status: StewardStatus,
        detail: Option<String>,
    },
    CommandLogged {
        id: String,
        cmd: String,
        ok: bool,
        message: String,
    },
    DesiredStateUpdated {
        revision: i64,
        class_id: Option<String>,
    },
    Revoked {
        reason: Option<String>,
    },
}

/// Manages the WebSocket lifecycle toward SECTL Control Hub v4.
pub struct ControlHubRunner {
    store: StewardStore,
    dispatcher: Arc<CommandDispatcher>,
    settings: Arc<Mutex<StewardSettings>>,
    state: Arc<Mutex<StewardState>>,
    credential: Arc<Mutex<Option<DeviceCredential>>>,
    status: Arc<Mutex<StewardStatus>>,
    wake: Arc<Notify>,
    events: broadcast::Sender<ControlEvent>,
    req_seq: AtomicU64,
}

impl ControlHubRunner {
    pub fn new(
        store: StewardStore,
        dispatcher: Arc<CommandDispatcher>,
        settings: Arc<Mutex<StewardSettings>>,
        state: Arc<Mutex<StewardState>>,
        credential: Arc<Mutex<Option<DeviceCredential>>>,
    ) -> Self {
        let initial_status = if state.lock().expect("state lock").revoked {
            StewardStatus::Revoked
        } else {
            StewardStatus::Stopped
        };
        let (events, _) = broadcast::channel(64);
        Self {
            store,
            dispatcher,
            settings,
            state,
            credential,
            status: Arc::new(Mutex::new(initial_status)),
            wake: Arc::new(Notify::new()),
            events,
            req_seq: AtomicU64::new(1),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ControlEvent> {
        self.events.subscribe()
    }

    pub fn current_status(&self) -> StewardStatus {
        *self.status.lock().expect("status lock")
    }

    /// Triggers the runtime loop to re-evaluate settings, credentials, or bound class occupancy.
    pub fn notify_config_changed(&self) {
        self.wake.notify_one();
    }

    fn next_req_id(&self, prefix: &str) -> String {
        let n = self.req_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{n}")
    }

    fn set_status(&self, next: StewardStatus, detail: Option<String>) {
        let mut guard = self.status.lock().expect("status lock");
        *guard = next;
        let _ = self.events.send(ControlEvent::StatusChanged {
            status: next,
            detail,
        });
    }

    /// Runs the reconnect/WebSocket loop until `cancel` triggers.
    pub async fn run(&self, cancel: CancellationToken) {
        let mut backoff_secs = 1u64;

        loop {
            if cancel.is_cancelled() {
                break;
            }

            let is_revoked = self.state.lock().expect("state lock").revoked;
            if is_revoked {
                self.set_status(StewardStatus::Revoked, Some("设备凭证已被吊销".into()));
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = self.wake.notified() => continue,
                }
            }

            let enabled = self.settings.lock().expect("settings lock").control_enabled;
            let cred_opt = self.credential.lock().expect("cred lock").clone();
            let Some(cred) = cred_opt.filter(|_| enabled) else {
                let next = self.current_status().on_local_stop();
                self.set_status(next, None);
                backoff_secs = 1;
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = self.wake.notified() => continue,
                }
            };

            let ws_url = match derive_ws_url(&cred.server_url, cred.ws_path.as_deref()) {
                Ok(u) => u,
                Err(err) => {
                    self.set_status(StewardStatus::Error, Some(err.to_string()));
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = self.wake.notified() => continue,
                        _ = tokio::time::sleep(Duration::from_secs(15)) => continue,
                    }
                }
            };

            self.set_status(StewardStatus::Connecting, Some(ws_url.clone()));
            match self.connect_session(&ws_url, &cred, &cancel).await {
                SessionEnd::Cancelled => break,
                SessionEnd::ConfigChanged => {
                    backoff_secs = 1;
                    continue;
                }
                SessionEnd::Evicted(reason) => {
                    if reason.as_deref() == Some("revoked") || reason.as_deref() == Some("device_revoked") {
                        {
                            let mut st = self.state.lock().expect("state lock");
                            st.revoked = true;
                            st.revoked_reason = reason.clone();
                            let _ = self.store.save_state(&st);
                        }
                        self.set_status(StewardStatus::Revoked, Some("设备已被服务端吊销".into()));
                        let _ = self.events.send(ControlEvent::Revoked { reason });
                    } else {
                        let next = self.current_status().on_disconnect(reason.as_deref());
                        self.set_status(next, reason);
                    }
                    backoff_secs = 1;
                }
                SessionEnd::Disconnected(detail) => {
                    let next = self.current_status().on_disconnect(None);
                    self.set_status(next, Some(detail));
                    let wait = backoff_secs;
                    backoff_secs = (backoff_secs * 2).min(60);
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = self.wake.notified() => {
                            backoff_secs = 1;
                            continue;
                        }
                        _ = tokio::time::sleep(Duration::from_secs(wait)) => continue,
                    }
                }
            }
        }
    }

    async fn connect_session(
        &self,
        ws_url: &str,
        cred: &DeviceCredential,
        cancel: &CancellationToken,
    ) -> SessionEnd {
        let (ws_stream, _) = match tokio::time::timeout(
            Duration::from_secs(12),
            tokio_tungstenite::connect_async(ws_url),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => return SessionEnd::Disconnected(err.to_string()),
            Err(_) => return SessionEnd::Disconnected("WebSocket 握手超时".into()),
        };

        let (mut write, mut read) = ws_stream.split();
        let hello_id = self.next_req_id("hello");
        let (hello_req, initial_class_id) = {
            let settings = self.settings.lock().expect("settings lock");
            let state = self.state.lock().expect("state lock");
            let req = WsReqMessage {
                id: hello_id.clone(),
                msg_type: "req",
                topic: "hello",
                payload: ClientHelloPayload {
                    protocol: STEWARD_PROTOCOL_VERSION,
                    platform: STEWARD_PLATFORM,
                    device_id: cred.device_id.clone(),
                    secret: cred.secret.clone(),
                    device_name: settings.device_name.clone(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    capabilities: STEWARD_CAPABILITIES.iter().map(|s| s.to_string()).collect(),
                    applied_state_revision: state.applied_state_revision,
                },
            };
            (req, settings.bound_class_id.clone())
        };
        let hello_json = serde_json::to_string(&hello_req).unwrap_or_default();
        if let Err(err) = write.send(Message::Text(hello_json.into())).await {
            return SessionEnd::Disconnected(err.to_string());
        }

        let mut sent_class_id: Option<String> = None;
        let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
        heartbeat.tick().await;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => return SessionEnd::Cancelled,
                _ = self.wake.notified() => {
                    let (enabled, wanted_class) = {
                        let s = self.settings.lock().expect("settings lock");
                        (s.control_enabled, s.bound_class_id.clone())
                    };
                    if !enabled {
                        if sent_class_id.is_some() {
                            let release_msg = WsReqMessage {
                                id: self.next_req_id("rel"),
                                msg_type: "req",
                                topic: "class.release",
                                payload: json!({ "platform": STEWARD_PLATFORM }),
                            };
                            let _ = write.send(Message::Text(serde_json::to_string(&release_msg).unwrap_or_default().into())).await;
                        }
                        return SessionEnd::ConfigChanged;
                    }
                    if wanted_class != sent_class_id {
                        if let Err(err) = self.sync_class_occupancy(&mut write, &mut sent_class_id, wanted_class).await {
                            return SessionEnd::Disconnected(err);
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    let ping_req = WsReqMessage {
                        id: self.next_req_id("ping"),
                        msg_type: "req",
                        topic: "ping",
                        payload: json!({}),
                    };
                    if let Err(err) = write.send(Message::Text(serde_json::to_string(&ping_req).unwrap_or_default().into())).await {
                        return SessionEnd::Disconnected(err.to_string());
                    }
                }
                frame_opt = read.next() => {
                    let Some(frame_res) = frame_opt else {
                        return SessionEnd::Disconnected("连接已关闭".into());
                    };
                    match frame_res {
                        Ok(Message::Text(text)) => {
                            let step = self.handle_inbound_text(&text, Some(&hello_id)).await;
                            if step.hello_ok {
                                info!("Authenticated SECTL Hub v4 WS: {}", cred.device_id);
                                self.set_status(StewardStatus::Online, Some(cred.site_name.clone()));
                                let wanted = self.settings.lock().expect("settings lock").bound_class_id.clone().or_else(|| initial_class_id.clone());
                                if wanted.is_some() {
                                    if let Err(err) = self.sync_class_occupancy(&mut write, &mut sent_class_id, wanted).await {
                                        return SessionEnd::Disconnected(err);
                                    }
                                }
                            }
                            for outbound in step.outbound {
                                if let Err(err) = write.send(Message::Text(outbound.into())).await {
                                    return SessionEnd::Disconnected(err.to_string());
                                }
                            }
                            if let Some(evicted_reason) = step.evicted {
                                return SessionEnd::Evicted(Some(evicted_reason));
                            }
                        }
                        Ok(Message::Close(frame)) => {
                            if let Some(cf) = frame {
                                if u16::from(cf.code) == 4003 && cf.reason.contains("revoked") {
                                    return SessionEnd::Evicted(Some("revoked".into()));
                                }
                            }
                            return SessionEnd::Disconnected("服务端主动关闭连接".into());
                        }
                        Ok(Message::Ping(payload)) => {
                            let _ = write.send(Message::Pong(payload)).await;
                        }
                        Ok(_) => {}
                        Err(err) => return SessionEnd::Disconnected(err.to_string()),
                    }
                }
            }
        }
    }

    async fn sync_class_occupancy<S>(
        &self,
        write: &mut S,
        sent_class_id: &mut Option<String>,
        wanted_class: Option<String>,
    ) -> Result<(), String>
    where
        S: futures_util::Sink<Message> + Unpin,
        S::Error: std::fmt::Display,
    {
        if *sent_class_id == wanted_class {
            return Ok(());
        }
        if sent_class_id.is_some() {
            let rel = WsReqMessage {
                id: self.next_req_id("rel"),
                msg_type: "req",
                topic: "class.release",
                payload: json!({ "platform": STEWARD_PLATFORM }),
            };
            write
                .send(Message::Text(serde_json::to_string(&rel).unwrap_or_default().into()))
                .await
                .map_err(|e| e.to_string())?;
        }
        if let Some(ref cid) = wanted_class {
            let sel = WsReqMessage {
                id: self.next_req_id("sel"),
                msg_type: "req",
                topic: "class.select",
                payload: json!({ "class_id": cid, "platform": STEWARD_PLATFORM }),
            };
            write
                .send(Message::Text(serde_json::to_string(&sel).unwrap_or_default().into()))
                .await
                .map_err(|e| e.to_string())?;
        }
        *sent_class_id = wanted_class;
        Ok(())
    }

    /// Processes a single inbound Hub v4 JSON frame (`res` or `evt`) into outbound requests.
    pub async fn handle_inbound_text(&self, raw: &str, hello_req_id: Option<&str>) -> FrameStep {
        let Ok(frame) = serde_json::from_str::<InboundWsFrame>(raw) else {
            debug!("Ignoring unparseable WS text");
            return FrameStep::default();
        };

        let mut step = FrameStep::default();
        match frame.msg_type.as_str() {
            "res" => {
                if let Some(hid) = hello_req_id {
                    if frame.id.as_deref() == Some(hid) {
                        if frame.ok == Some(true) {
                            step.hello_ok = true;
                        } else if frame.code.as_deref() == Some("device_revoked") {
                            step.evicted = Some("revoked".into());
                        } else {
                            step.evicted = frame.code.or(Some("hello_rejected".into()));
                        }
                    }
                }
            }
            "evt" => match frame.topic.as_deref().unwrap_or("") {
                "evicted" => {
                    let reason = frame
                        .payload
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("evicted")
                        .to_string();
                    step.evicted = Some(reason);
                }
                "desired_state" => {
                    if let Some(rev) = frame.payload.get("revision").and_then(Value::as_i64) {
                        let mut st = self.state.lock().expect("state lock");
                        if rev > st.applied_state_revision {
                            st.applied_state_revision = rev;
                            let _ = self.store.save_state(&st);
                            let class_id = frame
                                .payload
                                .get("class_id")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            let _ = self.events.send(ControlEvent::DesiredStateUpdated {
                                revision: rev,
                                class_id,
                            });
                        }
                    }
                }
                "cmd" => {
                    let cmd_id = frame
                        .payload
                        .get("command_id")
                        .or_else(|| frame.payload.get("id"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .or(frame.id);
                    let Some(id) = cmd_id else {
                        return step;
                    };
                    let cmd_name = frame
                        .payload
                        .get("cmd")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let args = frame
                        .payload
                        .get("args")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let expires_at = frame.payload.get("expires_at").and_then(Value::as_i64);

                    let now_ms = chrono::Utc::now().timestamp_millis();
                    if let Some(exp) = expires_at {
                        if now_ms > exp {
                            let nack = WsReqMessage {
                                id: id.clone(),
                                msg_type: "req",
                                topic: "cmd.ack",
                                payload: CmdAckPayload {
                                    accepted: false,
                                    code: Some("expired".into()),
                                },
                            };
                            if let Ok(encoded) = serde_json::to_string(&nack) {
                                step.outbound.push(encoded);
                            }
                            return step;
                        }
                    }

                    let ack = WsReqMessage {
                        id: id.clone(),
                        msg_type: "req",
                        topic: "cmd.ack",
                        payload: CmdAckPayload {
                            accepted: true,
                            code: None,
                        },
                    };
                    if let Ok(encoded) = serde_json::to_string(&ack) {
                        step.outbound.push(encoded);
                    }

                    let outcome: DispatchOutcome = self
                        .dispatcher
                        .dispatch(&id, &cmd_name, &args, expires_at, now_ms)
                        .await;

                    let _ = self.events.send(ControlEvent::CommandLogged {
                        id: id.clone(),
                        cmd: cmd_name,
                        ok: outcome.ok,
                        message: outcome.message.clone().unwrap_or_default(),
                    });

                    let result = WsReqMessage {
                        id,
                        msg_type: "req",
                        topic: "cmd.result",
                        payload: CmdResultPayload {
                            ok: outcome.ok,
                            code: outcome.code,
                            message: outcome.message,
                            data: outcome.data,
                        },
                    };
                    if let Ok(encoded) = serde_json::to_string(&result) {
                        step.outbound.push(encoded);
                    }
                }
                other => {
                    warn!("Unhandled Hub evt topic: {}", other);
                }
            },
            other => {
                warn!("Unhandled WS frame type: {}", other);
            }
        }
        step
    }
}

#[derive(Debug, Default)]
pub struct FrameStep {
    pub hello_ok: bool,
    pub outbound: Vec<String>,
    pub evicted: Option<String>,
}

enum SessionEnd {
    Cancelled,
    ConfigChanged,
    Evicted(Option<String>),
    Disconnected(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::{
        AppLaunchRequest, AppLaunchResult, BroadcastNoticeRequest, LockScreenRequest,
        PowerScheduleRequest, PowerScheduleResult, StewardHost, SystemSummaryReport,
    };
    use crate::protocol::AppTarget;
    use crate::storage::NoopProtector;
    use futures_util::future::BoxFuture;
    use tempfile::TempDir;

    struct DummyHost;
    impl StewardHost for DummyHost {
        fn system_summary(&self) -> BoxFuture<'_, Result<SystemSummaryReport, String>> {
            Box::pin(async {
                Ok(SystemSummaryReport {
                    platform_version: "0.1.0".into(),
                    os_name: "Windows".into(),
                    hostname: "HOST".into(),
                    uptime_seconds: 60,
                    cpu_usage_pct: 5.0,
                    memory_total_mb: 8192,
                    memory_used_mb: 2048,
                    apps_installed: vec![AppTarget::Teachcraft],
                    bound_class_id: None,
                    freeze_status: None,
                })
            })
        }
        fn lock_screen(&self, _: LockScreenRequest) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn broadcast_notice(&self, _: BroadcastNoticeRequest) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn launch_app(&self, r: AppLaunchRequest) -> BoxFuture<'_, Result<AppLaunchResult, String>> {
            Box::pin(async move {
                Ok(AppLaunchResult {
                    target: r.target,
                    launched: true,
                    pid: Some(100),
                    detail: "ok".into(),
                })
            })
        }
        fn screen_off(&self) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn schedule_power(
            &self,
            r: PowerScheduleRequest,
        ) -> BoxFuture<'_, Result<PowerScheduleResult, String>> {
            Box::pin(async move {
                Ok(PowerScheduleResult {
                    scheduled: true,
                    action: r.action,
                    delay_seconds: r.delay_seconds,
                    cancellable_locally: true,
                })
            })
        }
    }

    #[tokio::test]
    async fn handles_v4_cmd_evt_ack_result_and_revoked_eviction() {
        let dir = TempDir::new().unwrap();
        let store = StewardStore::new(dir.path().to_path_buf(), Arc::new(NoopProtector)).unwrap();
        let settings = Arc::new(Mutex::new(StewardSettings {
            control_enabled: true,
            ..Default::default()
        }));
        let state = Arc::new(Mutex::new(StewardState::default()));
        let cred = Arc::new(Mutex::new(None));
        let dispatcher = Arc::new(CommandDispatcher::new(
            store.clone(),
            Arc::new(DummyHost),
            Arc::clone(&settings),
            Arc::clone(&state),
        ));
        let runner = ControlHubRunner::new(store, dispatcher, settings, state, cred);

        let hello_res = runner
            .handle_inbound_text(r#"{"id":"hello-1","type":"res","ok":true,"payload":{"protocol":4}}"#, Some("hello-1"))
            .await;
        assert!(hello_res.hello_ok);

        let cmd_json = json!({
            "type": "evt",
            "topic": "cmd",
            "payload": {
                "id": "cmd_100",
                "command_id": "cmd_100",
                "cmd": "notice.broadcast",
                "args": { "title": "通知", "message": "下课请关机", "duration_seconds": 15 },
                "expires_at": chrono::Utc::now().timestamp_millis() + 30_000
            }
        })
        .to_string();

        let step = runner.handle_inbound_text(&cmd_json, None).await;
        assert_eq!(step.outbound.len(), 2);
        let ack: Value = serde_json::from_str(&step.outbound[0]).unwrap();
        let res: Value = serde_json::from_str(&step.outbound[1]).unwrap();
        assert_eq!(ack["type"], "req");
        assert_eq!(ack["topic"], "cmd.ack");
        assert_eq!(ack["payload"]["accepted"], true);
        assert_eq!(res["type"], "req");
        assert_eq!(res["topic"], "cmd.result");
        assert_eq!(res["payload"]["ok"], true);

        let evicted = runner
            .handle_inbound_text(r#"{"type":"evt","topic":"evicted","payload":{"reason":"revoked"}}"#, None)
            .await;
        assert_eq!(evicted.evicted.as_deref(), Some("revoked"));
    }
}
