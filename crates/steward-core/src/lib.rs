//! Core protocol, encrypted storage, SECTL v4 client, Windows NamedPipe IPC, and command dispatch for SECTL Steward.

pub mod api;
pub mod client;
pub mod dispatcher;
pub mod ipc;
pub mod oauth;
pub mod probe;
pub mod protocol;
pub mod storage;

pub use api::{ApiError, StewardApiClient};
pub use client::{ControlEvent, ControlHubRunner};
pub use dispatcher::{
    AppLaunchRequest, AppLaunchResult, BroadcastNoticeRequest, CommandDispatcher, LockScreenRequest,
    PowerAction, PowerScheduleRequest, PowerScheduleResult, StewardHost, SystemSummaryReport,
};
pub use ipc::{IpcKind, IpcMessage, StewardIpcServer, DEFAULT_PIPE_NAME};
pub use oauth::{
    build_authorize_url, build_callback_html, create_pkce_pair, start_loopback_callback,
    AccountSessionManager, OAuthError, OAuthSession, SectlOAuthClient, STEWARD_OAUTH_API_BASE_URL,
    STEWARD_OAUTH_CLIENT_ID, STEWARD_OAUTH_PLATFORM_ID, STEWARD_OAUTH_SCOPES,
    STEWARD_OAUTH_WEB_BASE_URL,
};
pub use probe::{FreezeGuardProbe, FreezeStatus};
pub use protocol::{
    normalize_base_url, normalize_pair_code, normalize_site_id, AppTarget, CommandSpec,
    DeviceAuthBody, DeviceEnrollResult, SiteSummary, SiteTree, StewardStatus,
    MIN_POWER_DELAY_SECONDS, STEWARD_CAPABILITIES, STEWARD_PLATFORM, STEWARD_PROTOCOL_VERSION,
};
pub use storage::{
    CredentialProtector, DeviceCredential, NoopProtector, PinHash, StewardSettings, StewardState,
    StewardStore, StorageError, ThemeMode, MAX_RECENT_COMMAND_IDS,
};
