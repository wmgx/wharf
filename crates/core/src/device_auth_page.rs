//! CLI 浏览器一键授权的原生服务端渲染确认页（零 `web/` 改动）。

use std::{net::SocketAddr, sync::Arc};

use axum::{
  Form,
  extract::{ConnectInfo, Query, State},
  http::{HeaderMap, Method, header},
  response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  seal::{KeyShare, Role},
  view::Perm,
};

use super::{
  DeviceState, PENDING, SealedCredentials, csrf_ok, csrf_token,
  normalize_user_code,
};
use crate::{
  api::AppError,
  auth::hash_token,
  db::now_ms,
  gate::passes::{escape_html, html_page},
  state::AppState,
};

#[derive(Deserialize)]
pub struct PageQuery {
  #[serde(default)]
  code: Option<String>,
  #[serde(default)]
  hop: Option<String>,
}

fn render_login_form(
  code: &str,
  totp_enabled: bool,
  error: Option<&str>,
) -> Response {
  let err_html = error
    .map(|e| format!("<p class=\"err\">{}</p>", escape_html(e)))
    .unwrap_or_default();
  let code_banner = if code.is_empty() {
    String::new()
  } else {
    format!(
      "<p>登录后将确认终端授权码 <strong>{}</strong>。</p>",
      escape_html(code)
    )
  };
  let totp_input = if totp_enabled {
    "<input type=\"text\" name=\"totp\" inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"两步验证码或恢复码\" required>"
  } else {
    ""
  };
  let inner = format!(
    "{code_banner}{err_html}\
<form method=\"POST\" action=\"/device-auth/login\">\
<input type=\"hidden\" name=\"code\" value=\"{}\">\
<input type=\"text\" name=\"username\" autocomplete=\"username\" placeholder=\"管理员账号\" required>\
<input type=\"password\" name=\"password\" autocomplete=\"current-password\" placeholder=\"密码\" required>\
{totp_input}\
<button type=\"submit\">登录并继续确认</button>\
</form>",
    escape_html(code),
  );
  html_page(200, "登录 Wharf 控制面", &inner)
}

/// `GET /device-auth`：浏览器端 CLI 授权确认页（未登录时直接展示同源登录表单）。
pub async fn page_get(
  State(s): State<Arc<AppState>>,
  Query(q): Query<PageQuery>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let norm_code = q
    .code
    .as_deref()
    .map(normalize_user_code)
    .unwrap_or_default();
  let Some(user) = crate::login::session_user(&s, &headers).await?
  else {
    // wharf_session 为 SameSite=Strict，从终端外部点击链接时需同源跳转一次才能携带既有会话。
    if q.hop.as_deref() != Some("1") {
      let mut target = "/device-auth?hop=1".to_string();
      if !norm_code.is_empty() {
        target.push_str("&code=");
        target.push_str(&urlencoding::encode(&norm_code));
      }
      let escaped = escape_html(&target);
      let mut r = crate::gate::response(
        200,
        None,
        &format!(
          "<meta http-equiv=\"refresh\" content=\"0;url={escaped}\">正在跳转…"
        ),
        &[],
      );
      r.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
      );
      return Ok(r);
    }
    let totp = crate::totp::view(&s.db).await?.enabled;
    return Ok(render_login_form(&norm_code, totp, None));
  };

  if norm_code.is_empty() {
    let inner = "<p>请输入终端上显示的 8 位授权码（例如 ABCD-EFGH）：</p>\
<form method=\"GET\" action=\"/device-auth\">\
<input type=\"hidden\" name=\"hop\" value=\"1\">\
<input type=\"text\" name=\"code\" placeholder=\"XXXX-XXXX\" autocomplete=\"off\" required>\
<button type=\"submit\">查询授权请求</button>\
</form>";
    return Ok(html_page(200, "CLI 浏览器授权", inner));
  }

  let now = now_ms();
  let summary = {
    let mut table = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    table.retain(|_, entry| entry.expires_at > now);
    table
      .values()
      .find(|e| {
        e.user_code == norm_code
          && matches!(e.state, DeviceState::Pending)
      })
      .map(|e| {
        (
          e.user_code.clone(),
          e.core_key_fingerprint.clone(),
          e.name.clone(),
          e.settings.clone(),
          e.hostname.clone(),
          e.source_ip.clone(),
          ((e.expires_at - now).max(0) / 1000) as u64,
        )
      })
  };
  let Some((
    user_code,
    fingerprint,
    name,
    settings,
    hostname,
    source_ip,
    secs_left,
  )) = summary
  else {
    return Ok(html_page(
      404,
      "授权码无效或已过期",
      "<p class=\"err\">找不到对应的待批准请求（可能已过期、已使用或输入有误）。请回到终端重新执行 <code>wharf login --browser</code>。</p>",
    ));
  };

  let session_hash = hash_token(
    crate::login::cookie_value(&headers).unwrap_or_default(),
  );
  let rt = crate::gate::rt_key(&s.db).await?;
  let csrf = csrf_token(&rt, &session_hash, &user_code);

  let perm_names: Vec<&str> =
    settings.perms.iter().map(|p| p.as_str()).collect();
  let high_risk = settings
    .perms
    .iter()
    .any(|p| matches!(p, Perm::Admin | Perm::Host | Perm::Exec));
  let risk_html = if high_risk {
    "<p class=\"err\">注意：本次授权包含高权限（admin / host / exec），请确认终端归属后再批准。</p>"
  } else {
    ""
  };
  let name_label = name
    .as_deref()
    .map(escape_html)
    .unwrap_or_else(|| "自动生成（cli-...）".into());
  let host_label = hostname
    .as_deref()
    .map(|h| {
      format!("{}（{}）", escape_html(h), escape_html(&source_ip))
    })
    .unwrap_or_else(|| escape_html(&source_ip));
  let exp_label = settings
    .expires_at
    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
    .unwrap_or_else(|| "永不过期".into());
  let mut extra = String::new();
  if let Some(max) = settings.max_uses {
    extra.push_str(&format!(
      "<p>使用次数上限：<strong>{max} 次</strong>（用完自动销毁）</p>"
    ));
  }
  if !settings.allowed_from.is_empty() {
    extra.push_str(&format!(
      "<p>来源限制：{}</p>",
      escape_html(&settings.allowed_from.join("、"))
    ));
  }
  if !settings.services.is_empty() {
    extra.push_str(&format!(
      "<p>限定服务：{}</p>",
      escape_html(&settings.services.join("、"))
    ));
  }
  let inner = format!(
    "<p>当前登录账号：<strong>{}</strong></p>\
<p>请确认终端显示一致：</p>\
<p>授权码：<strong style=\"font-family:monospace;font-size:20px;letter-spacing:2px;\">{}</strong></p>\
<p>控制面公钥指纹：<code style=\"font-family:monospace;\">{}</code></p>\
<p>请求来源：{host_label}</p>\
<p>令牌名称：{name_label}</p>\
<p>申请权限：<strong>{}</strong></p>\
<p>有效期：{}</p>{extra}{risk_html}\
<form method=\"POST\" action=\"/device-auth\" style=\"margin-bottom:10px;\">\
<input type=\"hidden\" name=\"code\" value=\"{}\">\
<input type=\"hidden\" name=\"csrf\" value=\"{}\">\
<input type=\"hidden\" name=\"decision\" value=\"approve\">\
<button type=\"submit\">批准并授权 CLI</button>\
</form>\
<form method=\"POST\" action=\"/device-auth\">\
<input type=\"hidden\" name=\"code\" value=\"{}\">\
<input type=\"hidden\" name=\"csrf\" value=\"{}\">\
<input type=\"hidden\" name=\"decision\" value=\"deny\">\
<button type=\"submit\" style=\"background:#fff;color:#b91c1c;border:1px solid #fecaca;\">拒绝</button>\
</form>\
<p class=\"meta\">授权码剩余约 {secs_left} 秒过期。</p>",
    escape_html(&user),
    escape_html(&user_code),
    escape_html(&fingerprint),
    escape_html(&perm_names.join("、")),
    escape_html(&exp_label),
    escape_html(&user_code),
    escape_html(&csrf),
    escape_html(&user_code),
    escape_html(&csrf),
  );
  Ok(html_page(200, "确认授权 CLI 登录", &inner))
}

#[derive(Deserialize)]
pub struct LoginForm {
  #[serde(default)]
  code: String,
  #[serde(default)]
  username: String,
  #[serde(default)]
  password: String,
  #[serde(default)]
  totp: Option<String>,
}

/// `POST /device-auth/login`：在授权页就地完成管理员登录并跳回确认页。
pub async fn page_login(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Form(form): Form<LoginForm>,
) -> Result<Response, AppError> {
  crate::auth::require_same_origin(
    &Method::POST,
    Some(peer.ip()),
    &headers,
  )?;
  let norm_code = normalize_user_code(&form.code);
  match crate::login::verify_browser_login(
    &s,
    peer.ip(),
    &headers,
    &form.username,
    form.password,
    form.totp,
  )
  .await
  {
    Ok(cookie) => {
      let mut target = "/device-auth?hop=1".to_string();
      if !norm_code.is_empty() {
        target.push_str("&code=");
        target.push_str(&urlencoding::encode(&norm_code));
      }
      Ok(crate::gate::response(302, Some(&target), "", &[cookie]))
    }
    Err(err) => {
      let totp = crate::totp::view(&s.db).await?.enabled;
      Ok(render_login_form(&norm_code, totp, Some(&err.message)))
    }
  }
}

#[derive(Deserialize)]
pub struct DecisionForm {
  #[serde(default)]
  code: String,
  #[serde(default)]
  csrf: String,
  #[serde(default)]
  decision: String,
}

fn auto_token_name() -> String {
  let mut suffix = [0u8; 2];
  let _ = getrandom::fill(&mut suffix);
  format!(
    "cli-{}-{}",
    Utc::now().format("%Y%m%d-%H%M"),
    hex::encode(suffix)
  )
}

/// `POST /device-auth`：管理员批准或拒绝 CLI 登录请求。
pub async fn page_post(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Form(form): Form<DecisionForm>,
) -> Result<Response, AppError> {
  crate::auth::require_same_origin(
    &Method::POST,
    Some(peer.ip()),
    &headers,
  )?;
  let Some(user) = crate::login::session_user(&s, &headers).await?
  else {
    return Ok(html_page(
      401,
      "会话已失效",
      "<p class=\"err\">登录会话已过期，请刷新页面重新登录。</p>",
    ));
  };
  let norm_code = normalize_user_code(&form.code);
  let session_hash = hash_token(
    crate::login::cookie_value(&headers).unwrap_or_default(),
  );
  let rt = crate::gate::rt_key(&s.db).await?;
  if !csrf_ok(&rt, &session_hash, &norm_code, &form.csrf) {
    return Ok(html_page(
      403,
      "表单校验失败",
      "<p class=\"err\">页面校验失败，请刷新后重试。</p>",
    ));
  }

  let now = now_ms();
  if form.decision == "deny" {
    let found = {
      let mut table =
        PENDING.lock().unwrap_or_else(|e| e.into_inner());
      table.retain(|_, entry| entry.expires_at > now);
      if let Some(entry) = table.values_mut().find(|e| {
        e.user_code == norm_code
          && matches!(e.state, DeviceState::Pending)
      }) {
        entry.state = DeviceState::Denied;
        true
      } else {
        false
      }
    };
    if !found {
      return Ok(html_page(
        404,
        "授权码无效或已过期",
        "<p class=\"err\">该授权请求已不存在或已处理。</p>",
      ));
    }
    crate::audit::login_event(
      &s,
      "device_auth_denied",
      &user,
      crate::login::source(peer.ip(), &headers),
    )
    .await;
    return Ok(html_page(
      200,
      "已拒绝授权",
      "<p>已拒绝此次 CLI 登录请求，可以关闭此页面。</p>",
    ));
  }

  if form.decision != "approve" {
    return Ok(html_page(
      400,
      "无效操作",
      "<p class=\"err\">未知操作类型。</p>",
    ));
  }

  // 原子取出待批准请求，避免重复提交生成多枚令牌。
  let entry = {
    let mut table = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    table.retain(|_, entry| entry.expires_at > now);
    let key = table
      .iter()
      .find(|(_, e)| {
        e.user_code == norm_code
          && matches!(e.state, DeviceState::Pending)
      })
      .map(|(k, _)| k.clone());
    key.and_then(|k| table.remove(&k))
  };
  let Some(mut entry) = entry else {
    return Ok(html_page(
      404,
      "授权码无效或已过期",
      "<p class=\"err\">该授权请求已过期或已处理，请回到终端重新发起。</p>",
    ));
  };

  let token_name = entry.name.clone().unwrap_or_else(auto_token_name);
  let source_ip = crate::login::client_key(peer.ip(), &headers);
  let created = match crate::tokens::create_internal(
    &s,
    &format!("页面:{user}"),
    &source_ip,
    token_name,
    entry.settings.clone(),
  )
  .await
  {
    Ok(created) => created,
    Err(err) => {
      return Ok(html_page(
        409,
        "创建令牌失败",
        &format!(
          "<p class=\"err\">{}</p><p>请回到终端更换 <code>--name</code> 后重试。</p>",
          escape_html(&err.message)
        ),
      ));
    }
  };

  let core_key = s.core_keys().public_key();
  let plaintext = serde_json::to_vec(&SealedCredentials {
    token: &created.token,
    core_key: &core_key,
    token_name: &created.name,
    perms: &created.perms,
  })
  .map_err(|_| ApiError::internal("序列化授权载荷失败"))?;
  let server_share = KeyShare::generate();
  let server_public_key = server_share.public.clone();
  let (mut sealer, _) = server_share
    .finish(&entry.cli_public_key, &entry.device_code, Role::Core)
    .map_err(|_| ApiError::internal("加密授权载荷失败"))?;
  let sealed_payload =
    URL_SAFE_NO_PAD.encode(sealer.seal(&plaintext));

  entry.state = DeviceState::Approved {
    server_public_key,
    sealed_payload,
  };
  {
    let mut table = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    table.insert(entry.device_code.clone(), entry);
  }
  crate::audit::login_event(
    &s,
    "device_auth_approved",
    &user,
    format!(
      "{} token={}",
      crate::login::source(peer.ip(), &headers),
      created.name
    ),
  )
  .await;

  Ok(html_page(
    200,
    "CLI 授权成功",
    &format!(
      "<p>已为终端签发访问令牌 <strong>{}</strong> 并加密回传。</p>\
<p>可以关闭此页面，回到终端继续使用 <code>wharf</code>。</p>",
      escape_html(&created.name),
    ),
  ))
}
