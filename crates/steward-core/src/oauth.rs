//! SECTL OAuth 2.0 + PKCE (S256) client, DPAPI session management, and safe loopback callback server.

use crate::storage::{StewardSettings, StewardStore, ThemeMode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::{rngs::OsRng, RngCore};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex};
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::Zeroizing;

/// Public client configuration for SECTL Steward registered on sectl.cn.
pub const STEWARD_OAUTH_CLIENT_ID: &str = "6b08489d0003b426dc92";
pub const STEWARD_OAUTH_PLATFORM_ID: &str = "platform_ec9246b9bc1fb7a2";
pub const STEWARD_OAUTH_WEB_BASE_URL: &str = "https://sectl.cn";
pub const STEWARD_OAUTH_API_BASE_URL: &str = "https://appwrite.sectl.cn";
pub const STEWARD_OAUTH_SCOPES: &str = "user:read cloud:read cloud:write";

const REFRESH_LEEWAY_SECONDS: i64 = 300;
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);

/// Errors emitted by SECTL OAuth authorization, callback listening, or token refresh.
#[derive(Debug, Error)]
pub enum OAuthError {
    #[error("尚未登录 SECTL 账号，请先点击登录")]
    NotSignedIn,
    #[error("登录已过期或已被撤销，请重新登录 SECTL 账号")]
    SessionExpired,
    #[error("回调校验失败（state 不匹配）")]
    StateMismatch,
    #[error("等待浏览器授权登录超时，请重试")]
    Timeout,
    #[error("已取消本次 SECTL 登录")]
    Cancelled,
    #[error("授权被拒绝或失败: {0}")]
    Rejected(String),
    #[error("网络请求失败: {0}")]
    Http(#[from] reqwest::Error),
    #[error("本地回调监听启动失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("凭据存储失败: {0}")]
    Storage(#[from] crate::storage::StorageError),
    #[error("OAuth 服务端响应无效: {0}")]
    Server(String),
}

/// Generated PKCE verifier/challenge pair and anti-CSRF `state`.
#[derive(Clone)]
pub struct PkceRequest {
    pub state: String,
    pub code_verifier: Zeroizing<String>,
    pub code_challenge: String,
    pub redirect_uri: String,
    pub authorize_url: String,
}

impl std::fmt::Debug for PkceRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkceRequest")
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

/// DPAPI-protected SECTL user session persisted to `account.json`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OAuthSession {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_at_epoch: Option<i64>,
    #[serde(default)]
    pub sub: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub scope: String,
}

impl std::fmt::Debug for OAuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthSession")
            .field("sub", &self.sub)
            .field("display_name", &self.display_name)
            .field("has_refresh", &self.refresh_token.is_some())
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponseDto {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    scope: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserInfoDto {
    sub: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OAuthErrDto {
    error: Option<String>,
    message: Option<String>,
}

/// Callback query parameters delivered to `http://127.0.0.1:<port>/callback`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthCallbackResult {
    pub code: String,
    pub state: String,
}

/// Generates random `(state, code_verifier, code_challenge)` ready to pair with an ephemeral loopback port.
pub fn create_pkce_pair() -> (String, Zeroizing<String>, String) {
    let mut verifier_rand = [0u8; 32];
    OsRng.fill_bytes(&mut verifier_rand);
    let code_verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(verifier_rand));

    let challenge_digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(challenge_digest);

    let mut state_rand = [0u8; 24];
    OsRng.fill_bytes(&mut state_rand);
    let state = URL_SAFE_NO_PAD.encode(state_rand);
    (state, code_verifier, code_challenge)
}

/// Generates PKCE verifier/challenge and builds the exact `https://sectl.cn/login?redirect=...` URL.
pub fn create_pkce_request(
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
) -> PkceRequest {
    let (state, code_verifier, code_challenge) = create_pkce_pair();
    let authorize_url = build_authorize_url(client_id, redirect_uri, scopes, &state, &code_challenge);
    PkceRequest {
        state,
        code_verifier,
        code_challenge,
        redirect_uri: redirect_uri.to_string(),
        authorize_url,
    }
}

/// Builds `https://sectl.cn/login?redirect=/oauth/authorize?...` matching `TeachCraft`.
pub fn build_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    scopes: &str,
    state: &str,
    code_challenge: &str,
) -> String {
    let mut auth = Url::parse("https://sectl.cn/oauth/authorize").expect("valid static url");
    auth.query_pairs_mut()
        .append_pair("client_id", client_id.trim())
        .append_pair("redirect_uri", redirect_uri.trim())
        .append_pair("response_type", "code")
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", scopes.trim())
        .append_pair("state", state);

    let query = auth.query().unwrap_or_default().replace('+', "%20");
    let authorize_path = format!("{}?{}", auth.path(), query);

    let mut login =
        Url::parse(&format!("{STEWARD_OAUTH_WEB_BASE_URL}/login")).expect("valid static url");
    login
        .query_pairs_mut()
        .append_pair("redirect", &authorize_path);
    login.into()
}

pub use oauth_html::build_callback_html;

/// Spawns a single-use loopback HTTP listener on `127.0.0.1:0` waiting for `/callback`.
pub async fn start_loopback_callback(
    expected_state: String,
    theme: ThemeMode,
    cancel: CancellationToken,
) -> Result<(String, oneshot::Receiver<Result<OAuthCallbackResult, OAuthError>>), OAuthError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
        let outcome = tokio::time::timeout(CALLBACK_TIMEOUT, async {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return Err(OAuthError::Cancelled),
                    accept_res = listener.accept() => {
                        let (mut stream, _) = match accept_res {
                            Ok(pair) => pair,
                            Err(e) => return Err(OAuthError::Io(e)),
                        };
                        let mut buf = [0u8; 8192];
                        let n = match stream.read(&mut buf).await {
                            Ok(n) if n > 0 => n,
                            _ => continue,
                        };
                        let raw_req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = raw_req.lines().next().unwrap_or("");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("");
                        if !path.starts_with("/callback") {
                            let _ = stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            continue;
                        }

                        match parse_callback_query(path, &expected_state) {
                            Ok(parsed) => {
                                let html = build_callback_html(
                                    true,
                                    "您已允许通过 SECTL 账号访问集控地点与设备管理权限。",
                                    theme,
                                );
                                let _ = stream.write_all(http_ok_html(&html).as_bytes()).await;
                                let _ = stream.flush().await;
                                return Ok(parsed);
                            }
                            Err(err) => {
                                let html = build_callback_html(false, &err.to_string(), theme);
                                let _ = stream.write_all(http_ok_html(&html).as_bytes()).await;
                                let _ = stream.flush().await;
                                return Err(err);
                            }
                        }
                    }
                }
            }
        })
        .await;

        let final_res = match outcome {
            Ok(inner) => inner,
            Err(_) => Err(OAuthError::Timeout),
        };
        let _ = tx.send(final_res);
    });

    Ok((redirect_uri, rx))
}

fn parse_callback_query(path: &str, expected_state: &str) -> Result<OAuthCallbackResult, OAuthError> {
    let url = Url::parse(&format!("http://127.0.0.1{path}"))
        .map_err(|e| OAuthError::Rejected(e.to_string()))?;

    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut error_desc = None;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            "error_description" => error_desc = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err_code) = error {
        let msg = error_desc.unwrap_or(err_code);
        return Err(OAuthError::Rejected(msg));
    }

    let got_state = state.ok_or(OAuthError::StateMismatch)?;
    if got_state.len() != expected_state.len()
        || !bool::from(got_state.as_bytes().ct_eq(expected_state.as_bytes()))
    {
        return Err(OAuthError::StateMismatch);
    }

    let got_code = code
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OAuthError::Rejected("回调缺少授权码 code".into()))?;

    Ok(OAuthCallbackResult {
        code: got_code,
        state: got_state,
    })
}

fn http_ok_html(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

mod oauth_html {
    use crate::storage::ThemeMode;

    fn escape_html(raw: &str) -> String {
        raw.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    }

    /// Builds an offline, TeachCraft-inspired OAuth callback page respecting Steward's Light/Dark/Auto theme.
    pub fn build_callback_html(success: bool, detail: &str, theme: ThemeMode) -> String {
        let escaped = escape_html(detail);
        let title = if success {
            "SECTL 集控管家 · 登录成功"
        } else {
            "SECTL 集控管家 · 登录未完成"
        };
        let heading = if success {
            "您已成功完成身份认证。"
        } else {
            "身份认证未能完成。"
        };
        let body_copy = if success {
            format!("{escaped} 请返回 SECTL 集控管家继续使用。")
        } else {
            escaped
        };
        let msg_class = if success {
            "redirect-message"
        } else {
            "redirect-message is-error"
        };
        let footer_action = if success {
            r#"<span class="meta-text">SECTL 账号授权</span>"#
        } else {
            r#"<span class="meta-text">请返回集控管家重新登录</span>"#
        };
        let bar_grad = if success {
            "linear-gradient(90deg,#2563eb,#3b82f6,#93c5fd)"
        } else {
            "linear-gradient(90deg,#dc2626,#ef4444,#fca5a5)"
        };
        let color1 = if success { "#2563eb" } else { "#dc2626" };
        let color2 = if success { "#0ea5e9" } else { "#b91c1c" };
        let color3 = if success { "#f59e0b" } else { "#fca5a5" };

        let theme_attr = match theme {
            ThemeMode::Light => "light",
            ThemeMode::Dark => "dark",
            ThemeMode::Auto => "auto",
        };
        let light_accent = if success { "#2563eb" } else { "#dc2626" };
        let dark_accent = if success { "#60a5fa" } else { "#f87171" };

        let mut html = format!(
            r#"<!doctype html>
<html lang="zh-CN" data-theme="{theme_attr}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#f7fbff;--ink:#0f172a;--subink:#334155;--muted:#64748b;--line:#cbd5e1;--accent:{light_accent};--err:#b91c1c;--glow-in:rgba(247,251,255,.94);--glow-mid:rgba(247,251,255,.65);--glow-out:rgba(247,251,255,0);--badge-bg:#2563eb;--badge-stroke:#dbeafe;--badge-fg:#faf6ed}}
:root[data-theme="dark"]{{color-scheme:dark;--bg:#050505;--ink:#faf6ed;--subink:#d4d4d8;--muted:#a1a1aa;--line:rgba(255,255,255,.16);--accent:{dark_accent};--err:#fca5a5;--glow-in:rgba(5,5,5,.90);--glow-mid:rgba(5,5,5,.62);--glow-out:rgba(5,5,5,0);--badge-bg:#1e293b;--badge-stroke:#3b82f6;--badge-fg:#faf6ed}}
@media (prefers-color-scheme:dark){{:root[data-theme="auto"]{{color-scheme:dark;--bg:#050505;--ink:#faf6ed;--subink:#d4d4d8;--muted:#a1a1aa;--line:rgba(255,255,255,.16);--accent:{dark_accent};--err:#fca5a5;--glow-in:rgba(5,5,5,.90);--glow-mid:rgba(5,5,5,.62);--glow-out:rgba(5,5,5,0);--badge-bg:#1e293b;--badge-stroke:#3b82f6;--badge-fg:#faf6ed}}}}
*{{box-sizing:border-box}}
html,body{{margin:0;height:100%;min-height:100%}}
body{{background:var(--bg);color:var(--ink);font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei UI','Microsoft YaHei',sans-serif;-webkit-font-smoothing:antialiased;overflow:hidden}}
.nav-progress{{position:fixed;top:0;left:0;width:100%;height:2px;z-index:10;pointer-events:none;background:{bar_grad};transform-origin:0% 50%;transform:scaleX(0);opacity:0;animation:navSweep 1.35s cubic-bezier(.16,1,.3,1) forwards}}
.auth-success-container{{position:relative;width:100%;min-height:100vh;height:100vh;display:flex;justify-content:center;align-items:center;overflow:hidden;padding:24px}}
.particles-container{{position:absolute;inset:0;width:100%;height:100%;z-index:0;pointer-events:none;overflow:hidden}}
#particles{{position:absolute;inset:0;width:100%;height:100%;display:block;pointer-events:none}}
.content{{position:relative;z-index:1;display:flex;flex-direction:column;align-items:center;gap:24px;text-align:center;max-width:560px;padding:16px 24px;animation:contentRise .42s cubic-bezier(.22,.61,.36,1) both}}
.content::before{{content:'';position:absolute;inset:-64px -88px;z-index:-1;pointer-events:none;background:radial-gradient(closest-side,var(--glow-in) 34%,var(--glow-mid) 64%,var(--glow-out) 100%)}}
.brand{{display:inline-flex;align-items:center;gap:12px;height:48px;user-select:none}}
.brand-mark{{width:40px;height:40px;flex-shrink:0;display:block}}
.brand-wordmark{{font-size:26px;font-weight:600;letter-spacing:-.02em;line-height:1;color:var(--ink);display:inline-flex;align-items:baseline;gap:8px}}
.brand-en{{font-weight:400;color:var(--subink);letter-spacing:-.015em}}
h1{{margin:0;font-size:32px;font-weight:600;line-height:1.25;letter-spacing:-.015em;color:var(--ink)}}
.redirect-message{{margin:0;font-size:14px;line-height:1.65;color:var(--muted);max-width:500px}}
.redirect-message.is-error{{color:var(--err)}}
.links{{display:flex;align-items:center;justify-content:center;flex-wrap:wrap;gap:8px;font-size:14px;line-height:1.4}}
.meta-text{{color:var(--muted);font-weight:400}}
.separator{{color:var(--line);user-select:none}}
.docs-link{{appearance:none;background:none;border:0;padding:0;margin:0;font:inherit;font-size:14px;font-weight:500;color:var(--accent);cursor:pointer;text-decoration:none}}
.docs-link:hover{{text-decoration:underline}}
.docs-link:focus-visible{{outline:2px solid var(--accent);outline-offset:3px;border-radius:4px}}
.docs-link.is-muted{{color:var(--muted);cursor:default;text-decoration:none}}
@keyframes navSweep{{0%{{opacity:1;transform:scaleX(0)}}60%{{opacity:1;transform:scaleX(.78)}}82%{{opacity:1;transform:scaleX(1)}}100%{{opacity:0;transform:scaleX(1)}}}}
@keyframes contentRise{{from{{opacity:0;transform:translateY(10px) scale(.985)}}to{{opacity:1;transform:none}}}}
@media (max-width:520px){{.content{{padding:24px 20px;gap:20px}}h1{{font-size:26px}}.brand-wordmark{{font-size:22px}}}}
@media (prefers-reduced-motion:reduce){{.nav-progress{{display:none}}.content{{animation:none}}#particles{{opacity:.85}}}}
</style>
</head>
<body>
<div class="nav-progress" role="progressbar" aria-hidden="true"></div>
<main class="auth-success-container">
  <div class="particles-container" aria-hidden="true">
    <canvas id="particles"></canvas>
  </div>
  <div class="content">
    <div class="brand">
      <svg class="brand-mark" viewBox="0 0 120 120" width="40" height="40" fill="none" aria-hidden="true">
        <rect x="8" y="8" width="104" height="104" rx="26" fill="var(--badge-bg)" stroke="var(--badge-stroke)" stroke-width="3"/>
        <rect x="29" y="31" width="62" height="43" rx="6" stroke="var(--badge-fg)" stroke-width="7"/>
        <line x1="60" y1="74" x2="60" y2="91" stroke="var(--badge-fg)" stroke-width="7" stroke-linecap="round"/>
        <line x1="40" y1="91" x2="80" y2="91" stroke="var(--badge-fg)" stroke-width="7" stroke-linecap="round"/>
      </svg>
      <span class="brand-wordmark">集控管家 <span class="brand-en">SECTL Steward</span></span>
    </div>
    <h1>{heading}</h1>
    <p class="{msg_class}">{body_copy}</p>
    <div class="links">
      <span class="meta-text">SECTL Steward</span>
      <span class="separator" aria-hidden="true">|</span>
      {footer_action}
      <span class="separator" aria-hidden="true">|</span>
      <button type="button" class="docs-link" id="close-tab">关闭此页</button>
    </div>
  </div>
</main>
<script>
(function(){{
  var closeBtn=document.getElementById('close-tab');
  if(closeBtn){{
    closeBtn.addEventListener('click',function(){{
      window.close();
      setTimeout(function(){{
        if(!window.closed){{
          closeBtn.textContent='请手动关闭此标签页';
          closeBtn.classList.add('is-muted');
        }}
      }},150);
    }});
  }}
  var canvas=document.getElementById('particles');
  if(!canvas)return;
  var ctx=canvas.getContext('2d');
  if(!ctx)return;
  var mq=window.matchMedia?window.matchMedia('(prefers-reduced-motion: reduce)'):null;
  var reduce=!!(mq&&mq.matches);
  var grad3=[[1,1,0],[-1,1,0],[1,-1,0],[-1,-1,0],[1,0,1],[-1,0,1],[1,0,-1],[-1,0,-1],[0,1,1],[0,-1,1],[0,1,-1],[0,-1,-1]];
  var perm=new Uint8Array(512),perm12=new Uint8Array(512);
  (function(){{
    var s=1337,p=new Uint8Array(256);
    for(var i=0;i<256;i++)p[i]=i;
    for(var i=255;i>0;i--){{s=(s*16807)%2147483647;var j=s%(i+1),tmp=p[i];p[i]=p[j];p[j]=tmp;}}
    for(var i=0;i<512;i++){{perm[i]=p[i&255];perm12[i]=perm[i]%12;}}
  }})();
  var F3=1/3,G3=1/6;
  function snoise(xin,yin,zin){{
    var n0,n1,n2,n3,s=(xin+yin+zin)*F3;
    var i=Math.floor(xin+s),j=Math.floor(yin+s),k=Math.floor(zin+s);
    var t=(i+j+k)*G3,X0=i-t,Y0=j-t,Z0=k-t;
    var x0=xin-X0,y0=yin-Y0,z0=zin-Z0;
    var i1,j1,k1,i2,j2,k2;
    if(x0>=y0){{
      if(y0>=z0){{i1=1;j1=0;k1=0;i2=1;j2=1;k2=0;}}
      else if(x0>=z0){{i1=1;j1=0;k1=0;i2=1;j2=0;k2=1;}}
      else{{i1=0;j1=0;k1=1;i2=1;j2=0;k2=1;}}
    }}else{{
      if(y0<z0){{i1=0;j1=0;k1=1;i2=0;j2=1;k2=1;}}
      else if(x0<z0){{i1=0;j1=1;k1=0;i2=0;j2=1;k2=1;}}
      else{{i1=0;j1=1;k1=0;i2=1;j2=1;k2=0;}}
    }}
    var x1=x0-i1+G3,y1=y0-j1+G3,z1=z0-k1+G3;
    var x2=x0-i2+2*G3,y2=y0-j2+2*G3,z2=z0-k2+2*G3;
    var x3=x0-1+3*G3,y3=y0-1+3*G3,z3=z0-1+3*G3;
    var ii=i&255,jj=j&255,kk=k&255;
    var t0=0.6-x0*x0-y0*y0-z0*z0;
    if(t0<0)n0=0;else{{t0*=t0;var g0=grad3[perm12[ii+perm[jj+perm[kk]]]];n0=t0*t0*(g0[0]*x0+g0[1]*y0+g0[2]*z0);}}
    var t1=0.6-x1*x1-y1*y1-z1*z1;
    if(t1<0)n1=0;else{{t1*=t1;var g1=grad3[perm12[ii+i1+perm[jj+j1+perm[kk+k1]]]];n1=t1*t1*(g1[0]*x1+g1[1]*y1+g1[2]*z1);}}
    var t2=0.6-x2*x2-y2*y2-z2*z2;
    if(t2<0)n2=0;else{{t2*=t2;var g2=grad3[perm12[ii+i2+perm[jj+j2+perm[kk+k2]]]];n2=t2*t2*(g2[0]*x2+g2[1]*y2+g2[2]*z2);}}
    var t3=0.6-x3*x3-y3*y3-z3*z3;
    if(t3<0)n3=0;else{{t3*=t3;var g3=grad3[perm12[ii+1+perm[jj+1+perm[kk+1]]]];n3=t3*t3*(g3[0]*x3+g3[1]*y3+g3[2]*z3);}}
    return 32*(n0+n1+n2+n3);
  }}
  function smoothstep(e0,e1,x){{
    var t=(x-e0)/(e1-e0);
    if(t<0)t=0;else if(t>1)t=1;
    return t*t*(3-2*t);
  }}
  function rgb(hex){{return [parseInt(hex.slice(1,3),16),parseInt(hex.slice(3,5),16),parseInt(hex.slice(5,7),16)];}}
  function mix(a,b,t){{return [a[0]+(b[0]-a[0])*t,a[1]+(b[1]-a[1])*t,a[2]+(b[2]-a[2])*t];}}
  var PALETTE=[];
  (function(){{
    var c1=rgb('{color1}'),c2=rgb('{color2}'),c3=rgb('{color3}'),h=0.8;
    for(var i=0;i<128;i++){{
      var p=i/127;
      var c=p<h?mix(c1,c2,p/h):mix(c2,c3,(p-h)/(1-h));
      PALETTE.push('rgb('+Math.round(c[0])+','+Math.round(c[1])+','+Math.round(c[2])+')');
    }}
  }})();
  var w=0,h=0,dpr=1,unit=300,cx=0,cy=0,count=0;
  var refX,refY,posX,posY,scaleArr,velArr,seedArr;
  var ringX=0,ringY=0,pointerX=0,pointerY=0,pointerActive=false,clickPulse=0;
  var simTime=0,raf=0,lastTs=0,resizeTimer=0;
  var NORM_SCALE=0.25,RING_WIDTH=0.011,RING_WIDTH2=0.078,RING_DISP=0.36;
  function init(){{
    dpr=Math.min(window.devicePixelRatio||1,2);
    w=window.innerWidth;h=window.innerHeight;
    canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr);
    canvas.style.width=w+'px';canvas.style.height=h+'px';
    ctx.setTransform(dpr,0,0,dpr,0,0);
    ctx.lineCap='round';
    cx=w*0.5;cy=h*0.5;
    unit=Math.max(220,Math.min(w,h)*0.5);
    var pad=28,pw=w+pad*2,ph=h+pad*2;
    var target=Math.max(850,Math.min(2350,Math.round((w*h)/480)));
    var r=Math.max(17,Math.min(26,Math.sqrt((pw*ph)/(target*1.45))));
    var cell=r/Math.SQRT2,gw=Math.ceil(pw/cell),gh=Math.ceil(ph/cell);
    var grid=new Int32Array(gw*gh);grid.fill(-1);
    var pts=[],active=[];
    var seed=48271;
    function rnd(){{seed=(seed*16807)%2147483647;return (seed-1)/2147483646;}}
    function insert(x,y){{var idx=pts.length>>1;pts.push(x,y);active.push(idx);grid[Math.floor(y/cell)*gw+Math.floor(x/cell)]=idx;}}
    insert(pw*0.5,ph*0.5);
    var r2=r*r;
    while(active.length>0&&(pts.length>>1)<2500){{
      var ai=Math.floor(rnd()*active.length);
      var pi=active[ai],px=pts[pi*2],py=pts[pi*2+1],found=false;
      for(var k=0;k<14;k++){{
        var ang=rnd()*6.2831853,rad=r*(1+rnd());
        var nx=px+Math.cos(ang)*rad,ny=py+Math.sin(ang)*rad;
        if(nx<0||nx>=pw||ny<0||ny>=ph)continue;
        var gx=Math.floor(nx/cell),gy=Math.floor(ny/cell),ok=true;
        var x0=Math.max(0,gx-2),x1=Math.min(gw-1,gx+2),y0=Math.max(0,gy-2),y1=Math.min(gh-1,gy+2);
        for(var yy=y0;yy<=y1&&ok;yy++){{
          for(var xx=x0;xx<=x1;xx++){{
            var ni=grid[yy*gw+xx];
            if(ni>=0){{var dx=pts[ni*2]-nx,dy=pts[ni*2+1]-ny;if(dx*dx+dy*dy<r2){{ok=false;break;}}}}
          }}
        }}
        if(ok){{insert(nx,ny);found=true;break;}}
      }}
      if(!found){{active[ai]=active[active.length-1];active.pop();}}
    }}
    count=pts.length>>1;
    refX=new Float32Array(count);refY=new Float32Array(count);
    posX=new Float32Array(count);posY=new Float32Array(count);
    scaleArr=new Float32Array(count);velArr=new Float32Array(count);seedArr=new Float32Array(count);
    for(var i=0;i<count;i++){{
      var sx=pts[i*2]-pad,sy=pts[i*2+1]-pad;
      refX[i]=((sx-cx)/unit)*NORM_SCALE;refY[i]=((sy-cy)/unit)*NORM_SCALE;seedArr[i]=0.88+rnd()*0.24;
    }}
    stepSim(0.016,true);
  }}
  function stepSim(dt,first){{
    simTime+=dt;clickPulse*=Math.exp(-4.2*dt);
    var tHalf=simTime*0.5;
    var wx=snoise(simTime*0.42+94.234,0,0),wy=snoise(simTime*0.48+21.028,0,0);
    if(pointerActive){{
      var mx=((pointerX-cx)/unit)*NORM_SCALE,my=((pointerY-cy)/unit)*NORM_SCALE;
      var tx=mx*0.92+wx*0.016,ty=my*0.92+wy*0.016,follow=1-Math.exp(-5.6*dt);
      ringX+=(tx-ringX)*follow;ringY+=(ty-ringY)*follow;
    }}else{{
      var tx=wx*0.042,ty=wy*0.024,drift=first?1:(1-Math.exp(-2.1*dt));
      ringX+=(tx-ringX)*drift;ringY+=(ty-ringY)*drift;
    }}
    var ringRadius=0.122+Math.sin(simTime)*0.014+Math.cos(simTime*2.5)*0.008+clickPulse;
    var damp=Math.pow(0.8,dt*60),impulseScale=(1-damp)/0.2,scaleEase=1-damp,velEase=1-Math.pow(0.5,dt*60);
    for(var i=0;i<count;i++){{
      var rx=refX[i],ry=refY[i],dxr=rx-ringX,dyr=ry-ringY,dist=Math.sqrt(dxr*dxr+dyr*dyr);
      var noise0=snoise(rx*0.2+18.4924,ry*0.2+72.9744,tHalf*0.5);
      var d1x=rx+noise0*0.005-ringX,d1y=ry+noise0*0.005-ringY,dist1=Math.sqrt(d1x*d1x+d1y*d1y);
      var t=smoothstep(ringRadius-RING_WIDTH*2,ringRadius,dist)-smoothstep(ringRadius,ringRadius+RING_WIDTH,dist1);
      var t2=smoothstep(ringRadius-RING_WIDTH2*2,ringRadius,dist)-smoothstep(ringRadius,ringRadius+RING_WIDTH2,dist1);
      var t3=smoothstep(ringRadius+RING_WIDTH2,ringRadius,dist);
      if(t<0)t=0;if(t2<0)t2=0;
      t=t*t;t2=t2*t2*t2;
      t+=t2*3.1+t3*0.22+snoise(rx*30+11.4924,ry*30+12.9744,tHalf*0.5)*t3*0.32;
      var bWave=(snoise(rx*2+18.4924,ry*2+72.9744,tHalf*0.5)+1.35)*0.5;
      t+=bWave*bWave*0.34;
      var n1=snoise(rx*4+88.494,ry*4+32.4397,tHalf*0.35),n2=snoise(rx*4+50.904,ry*4+120.947,tHalf*0.35);
      var n3=snoise(rx*20+18.4924,ry*20+72.9744,tHalf*0.5),n4=snoise(rx*20+50.904,ry*20+120.947,tHalf*0.5);
      var cDist=dist<1?dist:1;
      var dispX=n1*0.024+n3*0.004+Math.sin(rx*20+tHalf*4)*0.014*cDist;
      var dispY=n2*0.024+n4*0.004+Math.cos(ry*20+tHalf*3)*0.014*cDist;
      var push=Math.pow(t2,0.75)*RING_DISP,fxPush=-(ringX-(rx+dispX))*push,fyPush=-(ringY-(ry+dispY))*push;
      if(first){{posX[i]=fxPush*4.2;posY[i]=fyPush*4.2;scaleArr[i]=t;velArr[i]=t*0.5;}}
      else{{posX[i]=posX[i]*damp+fxPush*impulseScale;posY[i]=posY[i]*damp+fyPush*impulseScale;scaleArr[i]+=(t-scaleArr[i])*scaleEase;velArr[i]+=(scaleArr[i]*0.5-velArr[i])*velEase;}}
    }}
  }}
  function draw(){{
    ctx.clearRect(0,0,w,h);
    var tHalf=simTime*0.5,baseLen=Math.max(2.6,Math.min(3.8,Math.min(w,h)*0.0034)),invNorm=unit/NORM_SCALE;
    for(var i=0;i<count;i++){{
      var sc=scaleArr[i]*seedArr[i];
      if(sc<=0.18)continue;
      var rx=refX[i],ry=refY[i];
      var n1=snoise(rx*4+88.494,ry*4+32.4397,tHalf*0.35),n2=snoise(rx*4+50.904,ry*4+120.947,tHalf*0.35);
      var fx=rx+n1*0.024+posX[i]*0.25,fy=ry+n2*0.024+posY[i]*0.25;
      var sx=cx+fx*invNorm,sy=cy+fy*invNorm;
      if(sx<-24||sx>w+24||sy<-24||sy>h+24)continue;
      var vis=smoothstep(0.18,0.44,sc),len=Math.min(16,sc*baseLen),thick=Math.max(1.15,len*0.37),halfSeg=Math.max(0.35,(len-thick)*0.5);
      var noiseAngle=snoise(fx*10+18.4924,fy*10+72.9744,simTime*0.85);
      var theta=Math.atan2(fy-ringY,fx-ringX)+noiseAngle*0.45,ux=Math.cos(theta)*halfSeg,uy=Math.sin(theta)*halfSeg;
      var nc=(snoise(fx*2+74.664,fy*2+91.556,tHalf)+1)*0.5,prog=smoothstep(0,0.78,Math.pow(nc,1.45));
      ctx.lineWidth=thick;ctx.strokeStyle=PALETTE[Math.min(127,Math.max(0,(prog*127)|0))];ctx.globalAlpha=vis*Math.min(0.94,0.34+sc*0.24);
      ctx.beginPath();ctx.moveTo(sx-ux,sy-uy);ctx.lineTo(sx+ux,sy+uy);ctx.stroke();
    }}
    ctx.globalAlpha=1;
  }}
  function step(ts){{raf=requestAnimationFrame(step);var dt=lastTs?Math.min(0.05,(ts-lastTs)*0.001):0.016;lastTs=ts;if(dt<=0)dt=0.016;stepSim(dt,false);draw();}}
  function start(){{cancelAnimationFrame(raf);lastTs=0;if(!reduce&&!document.hidden)raf=requestAnimationFrame(step);}}
  function onMove(e){{pointerX=e.clientX;pointerY=e.clientY;pointerActive=true;}}
  function onTouch(e){{if(e.touches&&e.touches.length>0){{pointerX=e.touches[0].clientX;pointerY=e.touches[0].clientY;pointerActive=true;}}}}
  window.addEventListener('pointermove',onMove,{{passive:true}});
  window.addEventListener('mousemove',onMove,{{passive:true}});
  window.addEventListener('touchstart',onTouch,{{passive:true}});
  window.addEventListener('touchmove',onTouch,{{passive:true}});
  window.addEventListener('pointerdown',function(){{clickPulse=0.024;}},{{passive:true}});
  document.addEventListener('mouseleave',function(){{pointerActive=false;}});
  window.addEventListener('blur',function(){{pointerActive=false;}});
  init();draw();start();
  if(mq&&mq.addEventListener){{mq.addEventListener('change',function(e){{reduce=e.matches;if(reduce){{cancelAnimationFrame(raf);draw();}}else start();}});}}
  window.addEventListener('resize',function(){{clearTimeout(resizeTimer);resizeTimer=setTimeout(function(){{init();draw();start();}},140);}});
  document.addEventListener('visibilitychange',function(){{if(document.hidden)cancelAnimationFrame(raf);else start();}});
}})();
</script>
</body>
</html>"#
        );
        let _ = &mut html;
        html
    }
}

/// HTTP client talking to `https://appwrite.sectl.cn/api/oauth/*`.
#[derive(Clone, Debug)]
pub struct SectlOAuthClient {
    http: Client,
    api_base: String,
    client_id: String,
}

impl SectlOAuthClient {
    pub fn new(api_base: impl Into<String>, client_id: impl Into<String>) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .user_agent(concat!("SECTL-Steward/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client builder should succeed");
        Self {
            http,
            api_base: api_base.into().trim_end_matches('/').to_string(),
            client_id: client_id.into(),
        }
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        device_uuid: &str,
    ) -> Result<OAuthSession, OAuthError> {
        let params = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", &self.client_id),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
            ("device_uuid", device_uuid),
        ];
        let token_dto = self.post_token("api/oauth/token", &params).await?;
        let access_token = token_dto
            .access_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| OAuthError::Server("未返回 access_token".into()))?;
        let now = chrono::Utc::now().timestamp();
        let expires_at_epoch = token_dto.expires_in.filter(|&e| e > 0).map(|e| now + e);

        let user = self.get_userinfo(&access_token).await.unwrap_or_default();
        Ok(OAuthSession {
            access_token,
            refresh_token: token_dto.refresh_token.filter(|s| !s.trim().is_empty()),
            expires_at_epoch,
            sub: user.sub,
            display_name: user.display_name,
            email: user.email,
            scope: token_dto
                .scope
                .unwrap_or_else(|| STEWARD_OAUTH_SCOPES.to_string()),
        })
    }

    pub async fn refresh_token(
        &self,
        refresh_token: &str,
        device_uuid: &str,
        prev: &OAuthSession,
    ) -> Result<OAuthSession, OAuthError> {
        let params = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", &self.client_id),
            ("device_uuid", device_uuid),
        ];
        let token_dto = self.post_token("api/oauth/refresh", &params).await?;
        let access_token = token_dto
            .access_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| OAuthError::Server("刷新未返回 access_token".into()))?;
        let now = chrono::Utc::now().timestamp();
        let expires_at_epoch = token_dto.expires_in.filter(|&e| e > 0).map(|e| now + e);

        Ok(OAuthSession {
            access_token,
            refresh_token: token_dto
                .refresh_token
                .filter(|s| !s.trim().is_empty())
                .or_else(|| prev.refresh_token.clone()),
            expires_at_epoch,
            sub: prev.sub.clone(),
            display_name: prev.display_name.clone(),
            email: prev.email.clone(),
            scope: token_dto.scope.unwrap_or_else(|| prev.scope.clone()),
        })
    }

    pub async fn get_userinfo(&self, access_token: &str) -> Result<SectlUserInfo, OAuthError> {
        let resp = self
            .http
            .get(format!("{}/api/oauth/userinfo", self.api_base))
            .bearer_auth(access_token)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(OAuthError::Server(format!("userinfo status {}", resp.status())));
        }
        let dto: UserInfoDto = resp
            .json()
            .await
            .map_err(|e| OAuthError::Server(e.to_string()))?;
        let display_name = dto
            .name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(dto.preferred_username.as_deref().filter(|s| !s.trim().is_empty()))
            .or(dto.email.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("已登录")
            .trim()
            .to_string();
        Ok(SectlUserInfo {
            sub: dto.sub.unwrap_or_default(),
            display_name,
            email: dto.email.filter(|s| !s.trim().is_empty()),
        })
    }

    pub async fn logout(&self, access_token: &str, refresh_token: Option<&str>) {
        let mut form = vec![("client_id", self.client_id.as_str())];
        if let Some(rt) = refresh_token.filter(|s| !s.trim().is_empty()) {
            form.push(("refresh_token", rt));
        }
        let _ = self
            .http
            .post(format!("{}/api/oauth/logout", self.api_base))
            .bearer_auth(access_token)
            .form(&form)
            .timeout(Duration::from_secs(5))
            .send()
            .await;
    }

    async fn post_token(
        &self,
        path: &str,
        form: &[(&str, &str)],
    ) -> Result<TokenResponseDto, OAuthError> {
        let resp = self
            .http
            .post(format!("{}/{path}", self.api_base))
            .form(form)
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            let err_dto = serde_json::from_str::<OAuthErrDto>(&body).ok();
            let code = err_dto
                .as_ref()
                .and_then(|e| e.error.as_deref())
                .unwrap_or("");
            if status.as_u16() == 401 || code == "invalid_grant" {
                return Err(OAuthError::SessionExpired);
            }
            let detail = err_dto
                .and_then(|e| e.message.or(e.error))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(OAuthError::Server(detail));
        }
        serde_json::from_str::<TokenResponseDto>(&body)
            .map_err(|e| OAuthError::Server(e.to_string()))
    }
}

#[derive(Debug, Clone, Default)]
pub struct SectlUserInfo {
    pub sub: String,
    pub display_name: String,
    pub email: Option<String>,
}

/// Manages single-flight token refresh and DPAPI persistence for the active SECTL account.
pub struct AccountSessionManager {
    store: StewardStore,
    oauth: SectlOAuthClient,
    settings: Arc<std::sync::Mutex<StewardSettings>>,
    gate: Mutex<()>,
}

impl AccountSessionManager {
    pub fn new(
        store: StewardStore,
        settings: Arc<std::sync::Mutex<StewardSettings>>,
    ) -> Self {
        Self {
            store,
            oauth: SectlOAuthClient::new(STEWARD_OAUTH_API_BASE_URL, STEWARD_OAUTH_CLIENT_ID),
            settings,
            gate: Mutex::new(()),
        }
    }

    pub fn oauth(&self) -> &SectlOAuthClient {
        &self.oauth
    }

    pub fn load_session(&self) -> Option<OAuthSession> {
        self.store.load_account_session().ok().flatten()
    }

    pub fn save_session(&self, session: &OAuthSession) -> Result<(), OAuthError> {
        self.store.save_account_session(session)?;
        Ok(())
    }

    pub fn device_uuid(&self) -> String {
        let mut s = self.settings.lock().expect("settings lock");
        if s.oauth_device_uuid.trim().is_empty() {
            s.oauth_device_uuid = uuid::Uuid::new_v4().to_string();
            let _ = self.store.save_settings(&s);
        }
        s.oauth_device_uuid.clone()
    }

    /// Returns a fresh `access_token`, refreshing single-flight if within 5 minutes of expiry.
    pub async fn get_valid_access_token(&self, force_refresh: bool) -> Result<String, OAuthError> {
        let now = chrono::Utc::now().timestamp();
        if !force_refresh {
            if let Some(sess) = self.store.load_account_session()? {
                let fresh = sess
                    .expires_at_epoch
                    .map(|exp| exp - now > REFRESH_LEEWAY_SECONDS)
                    .unwrap_or(true);
                if fresh {
                    return Ok(sess.access_token);
                }
            } else {
                return Err(OAuthError::NotSignedIn);
            }
        }

        let _lock = self.gate.lock().await;
        let now_after = chrono::Utc::now().timestamp();
        let current = self
            .store
            .load_account_session()?
            .ok_or(OAuthError::NotSignedIn)?;

        if !force_refresh {
            let still_fresh = current
                .expires_at_epoch
                .map(|exp| exp - now_after > REFRESH_LEEWAY_SECONDS)
                .unwrap_or(true);
            if still_fresh {
                return Ok(current.access_token);
            }
        }

        let Some(ref rt) = current.refresh_token else {
            let _ = self.store.delete_account_session();
            return Err(OAuthError::SessionExpired);
        };

        let uuid = self.device_uuid();
        match self.oauth.refresh_token(rt, &uuid, &current).await {
            Ok(updated) => {
                self.store.save_account_session(&updated)?;
                Ok(updated.access_token)
            }
            Err(OAuthError::SessionExpired) => {
                let _ = self.store.delete_account_session();
                Err(OAuthError::SessionExpired)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn sign_out(&self) -> Result<(), OAuthError> {
        let _lock = self.gate.lock().await;
        if let Ok(Some(sess)) = self.store.load_account_session() {
            self.oauth
                .logout(&sess.access_token, sess.refresh_token.as_deref())
                .await;
        }
        self.store.delete_account_session()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::NoopProtector;
    use tempfile::TempDir;

    #[test]
    fn pkce_challenge_and_authorize_url_match_sectl_contract() {
        let req = create_pkce_request(
            STEWARD_OAUTH_CLIENT_ID,
            "http://127.0.0.1:54321/callback",
            STEWARD_OAUTH_SCOPES,
        );
        assert_eq!(req.code_verifier.len(), 43);
        assert!(req.authorize_url.starts_with("https://sectl.cn/login?redirect="));
        assert!(req.authorize_url.contains("6b08489d0003b426dc92"));
        assert!(req.authorize_url.contains("code_challenge_method%3DS256"));
        assert!(!format!("{req:?}").contains(req.code_verifier.as_str()));
    }

    #[tokio::test]
    async fn loopback_callback_validates_state_and_returns_code() {
        let cancel = CancellationToken::new();
        let (redirect, rx) = start_loopback_callback("state-xyz".into(), ThemeMode::Dark, cancel.clone())
            .await
            .unwrap();
        let url: Url = redirect.parse().unwrap();
        let port = url.port().unwrap();

        let client = Client::new();
        let res = client
            .get(format!("http://127.0.0.1:{port}/callback?code=auth-999&state=state-xyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 200);
        let body = res.text().await.unwrap();
        assert!(body.contains(r#"data-theme="dark""#));
        assert!(body.contains("您已成功完成身份认证。"));
        let parsed = rx.await.unwrap().unwrap();
        assert_eq!(parsed.code, "auth-999");
        assert_eq!(parsed.state, "state-xyz");

        // Verify state mismatch is rejected
        let cancel2 = CancellationToken::new();
        let (redirect2, rx2) = start_loopback_callback("expected-state".into(), ThemeMode::Light, cancel2)
            .await
            .unwrap();
        let url2: Url = redirect2.parse().unwrap();
        let _ = client
            .get(format!(
                "http://127.0.0.1:{}/callback?code=auth-999&state=wrong-state",
                url2.port().unwrap()
            ))
            .send()
            .await
            .unwrap();
        assert!(matches!(rx2.await.unwrap(), Err(OAuthError::StateMismatch)));
    }

    #[test]
    fn callback_html_respects_light_dark_auto_themes_and_escapes_errors() {
        let light = build_callback_html(true, "成功", ThemeMode::Light);
        assert!(light.contains(r#"data-theme="light""#));
        assert!(light.contains("SECTL Steward"));

        let dark = build_callback_html(true, "成功", ThemeMode::Dark);
        assert!(dark.contains(r#"data-theme="dark""#));
        assert!(dark.contains("#050505"));

        let err_auto = build_callback_html(false, "<script>alert(1)</script>", ThemeMode::Auto);
        assert!(err_auto.contains(r#"data-theme="auto""#));
        assert!(err_auto.contains("@media (prefers-color-scheme:dark)"));
        assert!(!err_auto.contains("<script>alert(1)</script>"));
        assert!(err_auto.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn oauth_session_persists_with_redacted_debug() {
        let dir = TempDir::new().unwrap();
        let store = StewardStore::new(dir.path().to_path_buf(), Arc::new(NoopProtector)).unwrap();
        let sess = OAuthSession {
            access_token: "secret-jwt-access".into(),
            refresh_token: Some("secret-refresh".into()),
            expires_at_epoch: Some(9_999_999_999),
            sub: "user_123".into(),
            display_name: "林老师".into(),
            email: Some("lin@sectl.cn".into()),
            scope: STEWARD_OAUTH_SCOPES.into(),
        };
        assert!(!format!("{sess:?}").contains("secret-jwt-access"));
        store.save_account_session(&sess).unwrap();
        assert_eq!(store.load_account_session().unwrap().unwrap(), sess);
    }
}
