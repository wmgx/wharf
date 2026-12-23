//! 域名会话时长覆写与敏感后台二次认证（`/gate/step-up`）。

use std::{net::SocketAddr, sync::Arc};

use axum::{
  Form,
  extract::{ConnectInfo, Query, State},
  http::{HeaderMap, header},
  response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use sha2::Sha256;
use wharf_api_types::{ApiError, spec::SsoSpec};

use crate::{
  api::AppError,
  db::{Db, now_ms, sql_err},
  lockout::{self, LockScope},
  login,
  state::AppState,
  world::World,
};

use super::{
  login_path,
  passes::{escape_html, html_page},
  rd_url, response, rt_key,
};

pub(crate) const DEFAULT_STEP_UP_MAX_AGE_SECS: u64 = 900;
pub(crate) const MIN_SESSION_MAX_AGE_SECS: u64 = 60;
pub(crate) const MAX_SESSION_MAX_AGE_SECS: u64 = 30 * 86_400;
pub(crate) const MIN_STEP_UP_MAX_AGE_SECS: u64 = 60;
pub(crate) const MAX_STEP_UP_MAX_AGE_SECS: u64 = 86_400;

const CSRF_CONTEXT: &[u8] = b"wharf-step-up-csrf-v1:";

#[derive(Debug, Clone)]
pub(crate) struct SessionInfo {
  pub username: String,
  pub created_at_secs: i64,
  pub expires_at_secs: i64,
  pub step_up_at_secs: Option<i64>,
  /// `None` 表示管理员（允许全部域名）；`Some` 表示普通登录账号允许的门禁域名白名单。
  pub allowed_routes: Option<Vec<String>>,
}

impl SessionInfo {
  pub(crate) fn allows_route(&self, host: &str) -> bool {
    let Some(allowed) = &self.allowed_routes else {
      return true;
    };
    let target = crate::world::normalize_hostname(host);
    allowed
      .iter()
      .any(|item| item.eq_ignore_ascii_case(&target))
  }
}

/// 读取当前浏览器会话的身份、过期时间和最近二次认证时间（秒）。
pub(crate) async fn session_info(
  db: &Db,
  hash: String,
) -> Result<Option<SessionInfo>, ApiError> {
  db.call(move |c| {
    let now = now_ms();
    if let Some(admin_info) = c
      .query_row(
        "SELECT a.username, s.created_at, s.expires_at, s.step_up_at
         FROM sessions s, admin a
         WHERE s.hash = ?1 AND s.expires_at > ?2 AND a.id = 1",
        params![hash, now],
        |r| {
          Ok(SessionInfo {
            username: r.get(0)?,
            created_at_secs: r.get::<_, i64>(1)? / 1000,
            expires_at_secs: r.get::<_, i64>(2)? / 1000,
            step_up_at_secs: r
              .get::<_, Option<i64>>(3)?
              .map(|ms| ms / 1000),
            allowed_routes: None,
          })
        },
      )
      .optional()
      .map_err(sql_err)?
    {
      return Ok(Some(admin_info));
    }
    crate::sso_users::lookup_session_info(c, &hash, now)
  })
  .await
}

/// 按域名配置计算此次会话的有效到期时间（秒）；返回 `None` 表示需要二次验证。
pub(crate) fn effective_domain_exp(
  sso: Option<&SsoSpec>,
  info: &SessionInfo,
  now: i64,
) -> Option<i64> {
  let mut exp = info.expires_at_secs;
  if let Some(sso) = sso {
    if sso.step_up {
      let step_up_at = info.step_up_at_secs?;
      let win = sso
        .step_up_max_age_secs
        .unwrap_or(DEFAULT_STEP_UP_MAX_AGE_SECS)
        as i64;
      let su_exp = step_up_at.saturating_add(win);
      if su_exp <= now {
        return None;
      }
      exp = exp.min(su_exp);
    }
    if let Some(max_age) = sso.session_max_age_secs {
      let auth_at = info
        .step_up_at_secs
        .unwrap_or(info.created_at_secs)
        .max(info.created_at_secs);
      let max_exp = auth_at.saturating_add(max_age as i64);
      if max_exp <= now {
        return None;
      }
      exp = exp.min(max_exp);
    }
  }
  (exp > now).then_some(exp)
}

/// 校验域名会话时长覆写和二次认证字段。
pub(crate) fn validate_sso_session(
  host: &str,
  sso: &SsoSpec,
) -> Result<(), ApiError> {
  let fail =
    |msg: &str| ApiError::invalid(format!("域名 {host}：{msg}"));
  if let Some(secs) = sso.session_max_age_secs {
    if sso.public {
      return Err(fail("公开站点不加门禁，无需设置域名会话时长"));
    }
    if !(MIN_SESSION_MAX_AGE_SECS..=MAX_SESSION_MAX_AGE_SECS)
      .contains(&secs)
    {
      return Err(fail("域名会话时长须在 60 秒到 30 天之间"));
    }
  }
  if let Some(secs) = sso.step_up_max_age_secs {
    if !sso.step_up {
      return Err(fail(
        "开启二次认证（step_up）后才能设置二次认证有效期",
      ));
    }
    if !(MIN_STEP_UP_MAX_AGE_SECS..=MAX_STEP_UP_MAX_AGE_SECS)
      .contains(&secs)
    {
      return Err(fail("二次认证有效期须在 60 秒到 24 小时之间"));
    }
  }
  Ok(())
}

pub(crate) fn step_up_path(rd: &str) -> String {
  format!(
    "/gate/step-up?{}",
    reqwest::Url::parse_with_params(
      "https://example.test",
      [("rd", rd)]
    )
    .unwrap()
    .query()
    .unwrap()
  )
}

enum StepUpTarget {
  GateRoute { host: String, url: String },
  OidcAuthorize { client_id: String, path: String },
}

impl StepUpTarget {
  fn label(&self) -> &str {
    match self {
      Self::GateRoute { host, .. } => host,
      Self::OidcAuthorize { client_id, .. } => client_id,
    }
  }
}

async fn valid_target(
  db: &Db,
  world: &World,
  rd: &str,
) -> Option<StepUpTarget> {
  if rd.starts_with("/oidc/authorize?")
    && !rd.starts_with("//")
    && !rd.chars().any(|ch| ch.is_control() || ch == '\\')
  {
    let parsed =
      reqwest::Url::parse(&format!("https://example.test{rd}"))
        .ok()?;
    let client_id = parsed.query_pairs().find_map(|(k, v)| {
      (k == "client_id").then(|| v.into_owned())
    })?;
    if crate::oidc::has_client(db, world, &client_id).await {
      return Some(StepUpTarget::OidcAuthorize {
        client_id,
        path: rd.to_string(),
      });
    }
    return None;
  }
  let url = rd_url(world, rd)?;
  Some(StepUpTarget::GateRoute {
    host: url.host_str()?.to_string(),
    url: rd.to_string(),
  })
}

fn csrf_mac(key: &[u8], session_hash: &str) -> Hmac<Sha256> {
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受任意长度密钥");
  mac.update(CSRF_CONTEXT);
  mac.update(session_hash.as_bytes());
  mac
}

pub(crate) fn csrf_token(key: &[u8], session_hash: &str) -> String {
  URL_SAFE_NO_PAD
    .encode(csrf_mac(key, session_hash).finalize().into_bytes())
}

fn csrf_valid(key: &[u8], session_hash: &str, token: &str) -> bool {
  URL_SAFE_NO_PAD.decode(token).is_ok_and(|raw| {
    csrf_mac(key, session_hash).verify_slice(&raw).is_ok()
  })
}

fn render_form(
  status: u16,
  host: &str,
  rd: &str,
  csrf: &str,
  totp_enabled: bool,
  error: Option<&str>,
) -> Response {
  let host_esc = escape_html(host);
  let rd_esc = escape_html(rd);
  let csrf_esc = escape_html(csrf);
  let err_html = error
    .map(|msg| format!("<p class=\"err\">{}</p>", escape_html(msg)))
    .unwrap_or_default();
  let (prompt, input) = if totp_enabled {
    (
      "请输入 6 位动态验证码（或一次性恢复码）继续访问。",
      "<input type=\"text\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"6 位验证码或恢复码\" autofocus required>",
    )
  } else {
    (
      "请输入登录密码继续访问。",
      "<input type=\"password\" name=\"password\" autocomplete=\"current-password\" placeholder=\"登录密码\" autofocus required>",
    )
  };
  let inner = format!(
    "<p>正在访问 <strong>{host_esc}</strong>，需要再次验证身份。{prompt}</p>\
     {err_html}\
     <form method=\"post\" action=\"/gate/step-up\">\
     <input type=\"hidden\" name=\"rd\" value=\"{rd_esc}\">\
     <input type=\"hidden\" name=\"csrf\" value=\"{csrf_esc}\">\
     {input}\
     <button type=\"submit\">验证并继续</button>\
     </form>"
  );
  html_page(status, "二次验证身份", &inner)
}

#[derive(Deserialize)]
pub struct StepUpQuery {
  rd: String,
}

#[derive(Deserialize)]
pub struct StepUpForm {
  rd: String,
  csrf: String,
  #[serde(default)]
  code: String,
  #[serde(default)]
  password: String,
}

fn login_redirect(next: &str) -> Response {
  response(302, Some(&crate::sso_users::auth_path(next)), "", &[])
}

pub async fn get(
  State(s): State<Arc<AppState>>,
  Query(q): Query<StepUpQuery>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let Some(actor) =
    crate::sso_users::browser_actor(&s, &headers).await?
  else {
    return Ok(login_redirect(&step_up_path(&q.rd)));
  };
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(target) = valid_target(&s.db, &snap.world, &q.rd).await
  else {
    return Ok(html_page(
      400,
      "地址不对",
      "<p>跳转地址无效，请返回原页面重试。</p>",
    ));
  };
  let session_hash = actor.session_hash().to_string();
  let csrf = csrf_token(&rt_key(&s.db).await?, &session_hash);
  let totp_enabled = match &actor {
    crate::sso_users::GateActor::Admin { .. } => {
      crate::totp::view(&s.db).await?.enabled
    }
    crate::sso_users::GateActor::SsoUser { user, .. } => {
      user.totp_enabled
    }
  };
  Ok(render_form(
    200,
    target.label(),
    &q.rd,
    &csrf,
    totp_enabled,
    None,
  ))
}

pub async fn post(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Form(form): Form<StepUpForm>,
) -> Result<Response, AppError> {
  let Some(actor) =
    crate::sso_users::browser_actor(&s, &headers).await?
  else {
    return Ok(login_redirect(&step_up_path(&form.rd)));
  };
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(target) = valid_target(&s.db, &snap.world, &form.rd).await
  else {
    return Ok(html_page(
      400,
      "地址不对",
      "<p>跳转地址无效，请返回原页面重试。</p>",
    ));
  };
  let user = actor.username().to_string();
  let session_hash = actor.session_hash().to_string();
  let is_admin =
    matches!(actor, crate::sso_users::GateActor::Admin { .. });
  let key = rt_key(&s.db).await?;
  let csrf = csrf_token(&key, &session_hash);
  if !csrf_valid(&key, &session_hash, &form.csrf) {
    return Ok(html_page(
      403,
      "验证已过期",
      "<p>验证页面已过期，请返回刷新后重试。</p>",
    ));
  }
  let totp_enabled = match &actor {
    crate::sso_users::GateActor::Admin { .. } => {
      crate::totp::view(&s.db).await?.enabled
    }
    crate::sso_users::GateActor::SsoUser { user: sso_u, .. } => {
      sso_u.totp_enabled
    }
  };
  let client_key = login::client_key(peer.ip(), &headers);
  if let Some(minutes) =
    lockout::locked(LockScope::AdminLogin, &client_key)
  {
    return Ok(render_form(
      429,
      target.label(),
      &form.rd,
      &csrf,
      totp_enabled,
      Some(&format!("输错次数太多，请 {minutes} 分钟后再试")),
    ));
  }
  let mut used_recovery = false;
  let verified = if is_admin {
    if totp_enabled {
      let code = form.code.clone();
      match s
        .db
        .call_credentials(move |c, cred_key| {
          crate::totp::verify(c, cred_key, &code)
        })
        .await?
      {
        Some(recovery) => {
          used_recovery = recovery;
          true
        }
        None => false,
      }
    } else {
      let Some((_, password_hash)) = login::admin(&s.db).await?
      else {
        return Ok(html_page(
          400,
          "未初始化",
          "<p>管理员账号未初始化。</p>",
        ));
      };
      login::verify_password_async(
        form.password.clone(),
        password_hash,
      )
      .await?
    }
  } else if totp_enabled {
    let u = user.clone();
    let code = form.code.clone();
    s.db
      .call_credentials(move |c, cred_key| {
        crate::sso_users::verify_user_totp(c, cred_key, &u, &code)
      })
      .await?
  } else {
    crate::sso_users::verify_user_password(
      &s.db,
      &user,
      form.password.clone(),
    )
    .await?
  };
  if !verified {
    lockout::record_and_notify(
      &s,
      LockScope::AdminLogin,
      &client_key,
      Some(target.label()),
    )
    .await;
    let msg = if totp_enabled {
      "验证码不对，请重试"
    } else {
      "密码不对，请重试"
    };
    return Ok(render_form(
      401,
      target.label(),
      &form.rd,
      &csrf,
      totp_enabled,
      Some(msg),
    ));
  }
  lockout::clear(LockScope::AdminLogin, &client_key);
  if used_recovery {
    crate::totp::used(&s, &user, client_key).await;
  }
  let now = now_ms();
  let hash_for_db = session_hash.clone();
  let host_for_audit = target.label().to_string();
  let actor_for_db = user.clone();
  s.db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      if is_admin {
        tx.execute(
          "UPDATE sessions SET step_up_at = ?1, last_seen_at = ?1 WHERE hash = ?2",
          params![now, hash_for_db],
        )
        .map_err(sql_err)?;
      } else {
        crate::sso_users::record_step_up(&tx, &hash_for_db, now)?;
      }
      tx.execute(
        "INSERT INTO audit_log (at,kind,actor,method,path) VALUES (?1,'login',?2,'step_up',?3)",
        params![now, actor_for_db, host_for_audit],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)
    })
    .await?;
  let location = match target {
    StepUpTarget::GateRoute { url, .. } => login_path(&url),
    StepUpTarget::OidcAuthorize { client_id, path } => {
      crate::oidc::mark_reauth(&session_hash, &client_id, now / 1000);
      path
    }
  };
  let mut r = response(302, Some(&location), "", &[]);
  r.headers_mut()
    .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
  Ok(r)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::auth::hash_token;
  use serde_json::json;

  fn sso_from(v: serde_json::Value) -> SsoSpec {
    serde_json::from_value(v).unwrap()
  }

  #[test]
  fn domain_session_max_age_caps_rt_and_triggers_step_up_after_expiry()
   {
    let sso = sso_from(json!({
      "mode": "gate",
      "session_max_age_secs": 3600
    }));
    let info = SessionInfo {
      username: "admin".into(),
      created_at_secs: 1000,
      expires_at_secs: 1000 + 7 * 86_400,
      step_up_at_secs: None,
      allowed_routes: None,
    };
    // 未超时时截断到 created_at + 3600
    assert_eq!(
      effective_domain_exp(Some(&sso), &info, 1500),
      Some(4600)
    );
    // 超过 1 小时后拒绝静默放行，强制二次验证
    assert_eq!(effective_domain_exp(Some(&sso), &info, 4600), None);
    // 完成二次验证后重新起算 1 小时
    let stepped = SessionInfo {
      step_up_at_secs: Some(4605),
      ..info
    };
    assert_eq!(
      effective_domain_exp(Some(&sso), &stepped, 4610),
      Some(8205)
    );
  }

  #[test]
  fn step_up_requires_fresh_verification_and_honors_window() {
    let sso = sso_from(json!({
      "mode": "gate",
      "step_up": true,
      "step_up_max_age_secs": 600
    }));
    let fresh_login = SessionInfo {
      username: "admin".into(),
      created_at_secs: 1000,
      expires_at_secs: 100_000,
      step_up_at_secs: None,
      allowed_routes: None,
    };
    // 普通登录尚未完成 step-up，拒绝直接进入
    assert_eq!(
      effective_domain_exp(Some(&sso), &fresh_login, 1005),
      None
    );
    let verified = SessionInfo {
      step_up_at_secs: Some(1010),
      ..fresh_login
    };
    assert_eq!(
      effective_domain_exp(Some(&sso), &verified, 1500),
      Some(1610)
    );
    // 超过 600 秒窗口后再次拦截
    assert_eq!(
      effective_domain_exp(Some(&sso), &verified, 1610),
      None
    );
  }

  #[test]
  fn world_validates_session_max_age_and_step_up_bounds() {
    assert!(
      validate_sso_session(
        "a.example.test",
        &sso_from(json!({"mode":"gate","session_max_age_secs":3600,"step_up":true,"step_up_max_age_secs":900}))
      )
      .is_ok()
    );
    // 公开站点禁止设置 session_max_age_secs
    assert!(
      validate_sso_session(
        "a.example.test",
        &sso_from(json!({"mode":"oidc","public":true,"oidc":{"redirect_uris":["/cb"]},"session_max_age_secs":3600}))
      )
      .is_err()
    );
    // 超出范围拒绝
    assert!(
      validate_sso_session(
        "a.example.test",
        &sso_from(json!({"mode":"gate","session_max_age_secs":30}))
      )
      .is_err()
    );
    // 未开启 step_up 不能设置 step_up_max_age_secs
    assert!(
      validate_sso_session(
        "a.example.test",
        &sso_from(json!({"mode":"gate","step_up_max_age_secs":600}))
      )
      .is_err()
    );
  }

  #[tokio::test]
  async fn step_up_route_requires_reauth_and_allows_entry_after_verify()
   {
    use crate::gate::{LoginQuery, login as gate_login};
    let state = crate::rules::tests::test_state();
    let pw_hash = login::hash_password("CorrectPass123!").unwrap();
    let raw_cookie = "step-up-test-session-token";
    let sess_hash = hash_token(raw_cookie);
    let now = now_ms();
    state
      .db
      .call(move |c| {
        login::set_admin(c, "admin", &pw_hash)?;
        c.execute(
          "INSERT INTO sessions (hash, created_at, expires_at, source, last_seen_at) VALUES (?1, ?2, ?3, 'test', ?2)",
          params![sess_hash, now, now + 86_400_000],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    state
      .db
      .call(move |c| {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "gateway".into(),
            name: "edge".into(),
            spec: json!({"kind":"caddy","server":"s1","default":true}),
            meta: json!({}),
          },
        )?;
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "route".into(),
            name: "admin.example.test".into(),
            spec: json!({"hostname":"admin.example.test","upstream":"127.0.0.1:8080","sso":{"mode":"gate","step_up":true}}),
            meta: json!({}),
          },
        )
      })
      .await
      .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(
      header::COOKIE,
      format!("wharf_session={raw_cookie}").parse().unwrap(),
    );
    // 1. 首次访问 /gate/login 应被拦到 /gate/step-up
    let res = gate_login(
      State(state.clone()),
      Query(LoginQuery {
        rd: "https://admin.example.test/panel".into(),
        hop: None,
        silent: None,
        native: None,
      }),
      headers.clone(),
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(res.status(), 302);
    let loc = res.headers()[header::LOCATION].to_str().unwrap();
    assert!(loc.starts_with("/gate/step-up?rd="), "loc={loc}");

    // 2. 错误密码返回 401 且不写入 step_up_at
    let key = rt_key(&state.db).await.unwrap();
    let csrf = csrf_token(&key, &hash_token(raw_cookie));
    let peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let bad = post(
      State(state.clone()),
      ConnectInfo(peer),
      headers.clone(),
      Form(StepUpForm {
        rd: "https://admin.example.test/panel".into(),
        csrf: csrf.clone(),
        code: String::new(),
        password: "WrongPassword!".into(),
      }),
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(bad.status(), 401);

    // 3. 正确密码返回 302 到 /gate/login，再访问 /gate/login 直接签票放行
    let ok = post(
      State(state.clone()),
      ConnectInfo(peer),
      headers.clone(),
      Form(StepUpForm {
        rd: "https://admin.example.test/panel".into(),
        csrf,
        code: String::new(),
        password: "CorrectPass123!".into(),
      }),
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(ok.status(), 302);
    assert!(
      ok.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .starts_with("/gate/login?rd=")
    );
    let after = gate_login(
      State(state.clone()),
      Query(LoginQuery {
        rd: "https://admin.example.test/panel".into(),
        hop: None,
        silent: None,
        native: None,
      }),
      headers,
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(after.status(), 302);
    assert!(
      after.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .starts_with("https://admin.example.test/_wharf/gate?code=")
    );
  }
}
