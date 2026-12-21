//! 门禁一次性/限次临时通行证（`wharf gate pass`）与临时门禁会话存储（共用 `gate_temp_sessions`）。

use std::{
  collections::BTreeSet, net::IpAddr, sync::Arc, time::Duration,
};

use axum::{
  Json,
  extract::{Path, State},
  http::{HeaderMap, StatusCode, header},
  response::{IntoResponse, Response},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  spec::{SsoMode, route_url},
  view::{
    GatePassCreateRequest, GatePassCreated, GatePassView, Perm,
  },
};

use crate::{
  api::AppError,
  auth::{Auth, hash_token, new_token},
  db::{now_ms, sql_err},
  lockout::{self, LockScope},
  state::AppState,
  world::{World, new_id, normalize_hostname},
};

use super::{
  credentials::{access_cookie_capped, rt_sign},
  gate_cookie_secure, is_https, key,
  paths::site_gate_rd,
  response, revocations, rt_key,
};

const MIN_PASS_TTL_SECS: u64 = 60;
const MAX_PASS_TTL_SECS: u64 = 7 * 86400;
const MIN_SESSION_TTL_SECS: u64 = 5 * 60;
const MAX_PASS_USES: u32 = 1000;
const MAX_NOTE_CHARS: usize = 200;

pub(crate) fn escape_html(s: &str) -> String {
  let mut out = String::with_capacity(s.len());
  for ch in s.chars() {
    match ch {
      '&' => out.push_str("&amp;"),
      '<' => out.push_str("&lt;"),
      '>' => out.push_str("&gt;"),
      '"' => out.push_str("&quot;"),
      '\'' => out.push_str("&#39;"),
      _ => out.push(ch),
    }
  }
  out
}

pub(crate) fn html_page(
  status: u16,
  title: &str,
  inner: &str,
) -> Response {
  let title_esc = escape_html(title);
  let doc = format!(
    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"robots\" content=\"noindex,nofollow\">\
<title>{title_esc}</title>\
<style>\
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
background:#f6f7f9;color:#111827;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;}}\
main{{width:100%;max-width:380px;margin:16px;padding:28px 24px;background:#fff;\
border:1px solid #e5e7eb;border-radius:12px;box-shadow:0 4px 16px rgba(0,0,0,.05);}}\
h1{{margin:0 0 12px;font-size:18px;font-weight:600;}}\
p{{margin:0 0 14px;font-size:14px;line-height:1.6;color:#4b5563;word-break:break-word;}}\
.err{{color:#b91c1c;background:#fef2f2;border:1px solid #fecaca;padding:8px 10px;border-radius:8px;}}\
input[type=password],input[type=text]{{width:100%;box-sizing:border-box;padding:10px 12px;\
margin-bottom:14px;font-size:15px;border:1px solid #d1d5db;border-radius:8px;}}\
button{{width:100%;padding:10px 14px;font-size:15px;font-weight:500;color:#fff;background:#111827;\
border:0;border-radius:8px;cursor:pointer;}}\
button:hover{{background:#1f2937;}}\
.meta{{font-size:12px;color:#6b7280;margin-top:12px;}}\
</style></head><body><main><h1>{title_esc}</h1>{inner}</main></body></html>"
  );
  let mut r = (
    StatusCode::from_u16(status)
      .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
    doc,
  )
    .into_response();
  let h = r.headers_mut();
  h.insert(
    header::CONTENT_TYPE,
    "text/html; charset=utf-8".parse().unwrap(),
  );
  h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
  h.insert("x-robots-tag", "noindex, nofollow".parse().unwrap());
  h.insert(
    "content-security-policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
      .parse()
      .unwrap(),
  );
  r
}

fn format_duration_zh(secs: u64) -> String {
  if secs.is_multiple_of(86400) {
    format!("{} 天", secs / 86400)
  } else if secs.is_multiple_of(3600) {
    format!("{} 小时", secs / 3600)
  } else if secs >= 60 {
    format!("{} 分钟", secs / 60)
  } else {
    format!("{secs} 秒")
  }
}

pub(crate) fn route_allows_pass(
  world: &World,
  host: &str,
) -> Result<(), ApiError> {
  let Some(route) = world.routes.get(host) else {
    return Err(ApiError::not_found(format!("域名 {host} 不存在")));
  };
  let Some(sso) = route.spec.sso.as_ref().filter(|s| s.gated())
  else {
    return Err(ApiError::invalid(format!("域名 {host} 没开门禁")));
  };
  if sso.mode == SsoMode::Login {
    return Err(ApiError::invalid(format!(
      "域名 {host} 开启了代登录，临时通行证无法收回应用内部登录态，不支持签发；如需临时展示请改用 wharf route share"
    )));
  }
  Ok(())
}

/// 查询临时会话（`pass` 或 `share`），返回 `(subject, exp_secs, kind, ref_id)`。
pub(crate) fn temp_session(
  c: &Connection,
  hash: &str,
  host: &str,
  now: i64,
) -> Result<Option<(String, i64, String, String)>, ApiError> {
  let row: Option<(String, i64, String, String)> = c
    .query_row(
      "SELECT subject, expires_at, kind, ref_id FROM gate_temp_sessions
       WHERE hash = ?1 AND host = ?2 AND expires_at > ?3",
      params![hash, host, now],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .optional()
    .map_err(sql_err)?;
  let Some((subject, exp_ms, kind, ref_id)) = row else {
    return Ok(None);
  };
  if kind == "pass" {
    let alive: Option<bool> = c
      .query_row(
        "SELECT revoked_at IS NULL FROM gate_passes WHERE id = ?1",
        [&ref_id],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?;
    if alive != Some(true) {
      return Ok(None);
    }
  }
  Ok(Some((subject, exp_ms / 1000, kind, ref_id)))
}

/// 写入一条新的临时会话，返回写入数据库的 `session_hash`（供 `rt_sign` 使用）。
pub(crate) fn create_temp_session(
  c: &Connection,
  kind: &str,
  ref_id: &str,
  host: &str,
  subject: &str,
  exp_ms: i64,
  now: i64,
) -> Result<String, ApiError> {
  let hash = hash_token(&new_token());
  c.execute(
    "INSERT INTO gate_temp_sessions (hash, kind, ref_id, host, subject, expires_at, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    params![hash, kind, ref_id, host, subject, exp_ms, now],
  )
  .map_err(sql_err)?;
  Ok(hash)
}

/// 清理已过期的临时会话、孤儿分享计数以及历史已撤销/超期通行证。
pub(crate) fn cleanup_expired_rows(
  c: &Connection,
  live_routes: &BTreeSet<String>,
  now: i64,
) -> Result<(), ApiError> {
  c.execute(
    "DELETE FROM gate_temp_sessions WHERE expires_at <= ?1",
    [now],
  )
  .map_err(sql_err)?;

  let mut share_stmt = c
    .prepare(
      "SELECT DISTINCT ref_id FROM gate_temp_sessions WHERE kind = 'share'",
    )
    .map_err(sql_err)?;
  let share_refs: Vec<String> = share_stmt
    .query_map([], |r| r.get(0))
    .map_err(sql_err)?
    .collect::<Result<_, _>>()
    .map_err(sql_err)?;
  drop(share_stmt);
  for host in share_refs {
    if !live_routes.contains(&host) {
      c.execute(
        "DELETE FROM gate_temp_sessions WHERE kind = 'share' AND ref_id = ?1",
        [&host],
      )
      .map_err(sql_err)?;
      revocations::record_subject(c, format!("_share:{host}"))?;
    }
  }

  let mut use_stmt = c
    .prepare("SELECT hostname FROM share_uses")
    .map_err(sql_err)?;
  let use_hosts: Vec<String> = use_stmt
    .query_map([], |r| r.get(0))
    .map_err(sql_err)?
    .collect::<Result<_, _>>()
    .map_err(sql_err)?;
  drop(use_stmt);
  for host in use_hosts {
    if !live_routes.contains(&host) {
      c.execute(
        "DELETE FROM share_uses WHERE hostname = ?1",
        [&host],
      )
      .map_err(sql_err)?;
    }
  }

  let cutoff = now - 7 * 86400 * 1000;
  c.execute(
    "DELETE FROM gate_passes
     WHERE (revoked_at IS NOT NULL OR expires_at < ?1)
       AND NOT EXISTS (
         SELECT 1 FROM gate_temp_sessions s
         WHERE s.kind = 'pass' AND s.ref_id = gate_passes.id
       )",
    [cutoff],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub async fn list_passes(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> Result<Json<Vec<GatePassView>>, AppError> {
  auth.require(Perm::Admin)?;
  let now = now_ms();
  let rows = s
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT p.id, p.host, p.note, p.max_uses, p.used_count,
                  p.session_ttl_secs, p.created_at, p.expires_at, p.last_used_at,
                  (SELECT COUNT(*) FROM gate_temp_sessions s
                   WHERE s.kind = 'pass' AND s.ref_id = p.id AND s.expires_at > ?1)
           FROM gate_passes p
           WHERE p.revoked_at IS NULL
           ORDER BY p.created_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([now], |r| {
          let max_uses = r.get::<_, u32>(3)?;
          let used_count = r.get::<_, u32>(4)?;
          let expires_at = r.get::<_, i64>(7)?;
          Ok(GatePassView {
            id: r.get(0)?,
            host: r.get(1)?,
            note: r.get(2)?,
            max_uses,
            used_count,
            session_ttl_secs: r.get::<_, i64>(5)?.max(0) as u64,
            created_at: r.get(6)?,
            expires_at,
            last_used_at: r.get(8)?,
            expired: expires_at <= now,
            exhausted: used_count >= max_uses,
            active_sessions: r.get::<_, u32>(9)?,
          })
        })
        .map_err(sql_err)?;
      iter.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  Ok(Json(rows))
}

pub async fn create_pass(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<GatePassCreateRequest>,
) -> Result<Json<GatePassCreated>, AppError> {
  auth.require(Perm::Admin)?;
  let host = normalize_hostname(&req.host)?;
  if !(MIN_PASS_TTL_SECS..=MAX_PASS_TTL_SECS).contains(&req.ttl_secs)
  {
    return Err(
      ApiError::invalid("通行链接有效期须在 1 分钟到 7 天之间")
        .into(),
    );
  }
  if !(1..=MAX_PASS_USES).contains(&req.max_uses) {
    return Err(
      ApiError::invalid(format!(
        "通行链接可用次数须在 1 到 {MAX_PASS_USES} 之间"
      ))
      .into(),
    );
  }
  let session_ttl_secs = req.session_ttl_secs.unwrap_or_else(|| {
    req.ttl_secs.clamp(MIN_SESSION_TTL_SECS, MAX_PASS_TTL_SECS)
  });
  if !(MIN_SESSION_TTL_SECS..=MAX_PASS_TTL_SECS)
    .contains(&session_ttl_secs)
  {
    return Err(
      ApiError::invalid("临时会话时长须在 5 分钟到 7 天之间").into(),
    );
  }
  let note = req.note.trim().to_string();
  if note.chars().count() > MAX_NOTE_CHARS {
    return Err(
      ApiError::invalid(format!("备注最多 {MAX_NOTE_CHARS} 个字符"))
        .into(),
    );
  }
  let snap = crate::snapshot::load(&s.db).await?;
  route_allows_pass(&snap.world, &host)?;
  let gw_spec = snap
    .world
    .routes
    .get(&host)
    .and_then(|r| snap.world.live_gateway(&host, &r.spec))
    .and_then(|g| snap.world.gateways.get(g))
    .map(|g| &g.spec);
  let base_url = route_url(&host, gw_spec);

  let id = new_id("gp");
  let code = format!("wgp_{}", new_token());
  let code_hash = hash_token(&code);
  let now = now_ms();
  let expires_at = now + (req.ttl_secs as i64) * 1000;
  let max_uses = req.max_uses;
  let pass_view = GatePassView {
    id: id.clone(),
    host: host.clone(),
    note: note.clone(),
    max_uses,
    used_count: 0,
    session_ttl_secs,
    created_at: now,
    expires_at,
    last_used_at: None,
    expired: false,
    exhausted: false,
    active_sessions: 0,
  };
  s.db
    .call(move |c| {
      c.execute(
        "INSERT INTO gate_passes
         (id, hash, host, note, max_uses, used_count, session_ttl_secs, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8)",
        params![
          id,
          code_hash,
          host,
          note,
          max_uses,
          session_ttl_secs as i64,
          now,
          expires_at
        ],
      )
      .map(|_| ())
      .map_err(sql_err)
    })
    .await?;
  Ok(Json(GatePassCreated {
    pass: pass_view,
    url: format!("{base_url}/_wharf/gate?code={code}"),
  }))
}

pub async fn remove_pass(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
  auth.require(Perm::Admin)?;
  let removed = s
    .db
    .call(move |c| revoke_pass_row(c, &id, now_ms()))
    .await?;
  Ok(Json(json!({ "removed": removed })))
}

pub(crate) fn revoke_pass_row(
  c: &Connection,
  id: &str,
  now: i64,
) -> Result<bool, ApiError> {
  let tx = c.unchecked_transaction().map_err(sql_err)?;
  let changed = tx
    .execute(
      "UPDATE gate_passes SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
      params![id, now],
    )
    .map_err(sql_err)?;
  tx.execute(
    "DELETE FROM gate_temp_sessions WHERE kind = 'pass' AND ref_id = ?1",
    [id],
  )
  .map_err(sql_err)?;
  if changed > 0 {
    revocations::record_subject(&tx, format!("_pass:{id}"))?;
  }
  tx.commit().map_err(sql_err)?;
  Ok(changed > 0)
}

/// 紧急吊销全部临时通行证与临时会话（供 `revoke-all` 在事务内调用）。
pub(crate) fn revoke_all(
  c: &Connection,
  now: i64,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE gate_passes SET revoked_at = ?1 WHERE revoked_at IS NULL",
    [now],
  )
  .map_err(sql_err)?;
  let mut stmt = c
    .prepare("SELECT DISTINCT subject FROM gate_temp_sessions")
    .map_err(sql_err)?;
  let subjects: Vec<String> = stmt
    .query_map([], |r| r.get(0))
    .map_err(sql_err)?
    .collect::<Result<_, _>>()
    .map_err(sql_err)?;
  drop(stmt);
  for subject in subjects {
    revocations::record_subject(c, subject)?;
  }
  c.execute("DELETE FROM gate_temp_sessions", [])
    .map_err(sql_err)?;
  Ok(())
}

enum PassErr {
  Missing,
  Revoked,
  Expired,
  Exhausted,
}

struct PassValid {
  id: String,
  note: String,
  remaining: u32,
  session_ttl_secs: u64,
}

struct PassRow {
  id: String,
  note: String,
  max_uses: u32,
  used_count: u32,
  session_ttl_secs: i64,
  expires_at: i64,
  revoked_at: Option<i64>,
}

fn inspect_pass(
  c: &Connection,
  code: &str,
  host: &str,
  now: i64,
) -> Result<Result<PassValid, PassErr>, ApiError> {
  let hash = hash_token(code);
  let row = c
    .query_row(
      "SELECT id, note, max_uses, used_count, session_ttl_secs, expires_at, revoked_at
       FROM gate_passes WHERE hash = ?1 AND host = ?2",
      params![hash, host],
      |r| {
        Ok(PassRow {
          id: r.get(0)?,
          note: r.get(1)?,
          max_uses: r.get(2)?,
          used_count: r.get(3)?,
          session_ttl_secs: r.get(4)?,
          expires_at: r.get(5)?,
          revoked_at: r.get(6)?,
        })
      },
    )
    .optional()
    .map_err(sql_err)?;
  let Some(row) = row else {
    return Ok(Err(PassErr::Missing));
  };
  if row.revoked_at.is_some() {
    return Ok(Err(PassErr::Revoked));
  }
  if row.expires_at <= now {
    return Ok(Err(PassErr::Expired));
  }
  if row.used_count >= row.max_uses {
    return Ok(Err(PassErr::Exhausted));
  }
  Ok(Ok(PassValid {
    id: row.id,
    note: row.note,
    remaining: row.max_uses - row.used_count,
    session_ttl_secs: row.session_ttl_secs.max(1) as u64,
  }))
}

struct PassRedeemed {
  subject: String,
  session_hash: String,
  session_ttl_secs: i64,
  exp_secs: i64,
}

fn redeem_pass_tx(
  c: &Connection,
  code: &str,
  host: &str,
  now: i64,
) -> Result<Result<PassRedeemed, PassErr>, ApiError> {
  let tx = c.unchecked_transaction().map_err(sql_err)?;
  let valid = match inspect_pass(&tx, code, host, now)? {
    Ok(v) => v,
    Err(err) => return Ok(Err(err)),
  };
  let changed = tx
    .execute(
      "UPDATE gate_passes
       SET used_count = used_count + 1, last_used_at = ?2
       WHERE id = ?1 AND revoked_at IS NULL AND expires_at > ?2 AND used_count < max_uses",
      params![valid.id, now],
    )
    .map_err(sql_err)?;
  if changed == 0 {
    return Ok(Err(PassErr::Exhausted));
  }
  let session_ttl_secs = valid.session_ttl_secs as i64;
  let exp_ms = now + session_ttl_secs * 1000;
  let subject = format!("_pass:{}", valid.id);
  let session_hash = create_temp_session(
    &tx, "pass", &valid.id, host, &subject, exp_ms, now,
  )?;
  tx.commit().map_err(sql_err)?;
  Ok(Ok(PassRedeemed {
    subject,
    session_hash,
    session_ttl_secs,
    exp_secs: exp_ms / 1000,
  }))
}

async fn pass_err_response(
  s: &Arc<AppState>,
  host: &str,
  source: String,
  err: PassErr,
) -> Response {
  match err {
    PassErr::Revoked => html_page(
      410,
      "通行链接已撤销",
      "<p>这个临时通行链接已被管理员撤销。</p>",
    ),
    PassErr::Expired => html_page(
      410,
      "通行链接已过期",
      "<p>这个临时通行链接已超过有效期。</p>",
    ),
    PassErr::Exhausted => html_page(
      410,
      "通行次数已用完",
      "<p>这个临时通行链接的使用次数已用完。</p>",
    ),
    PassErr::Missing => {
      lockout::record_and_notify(
        s,
        LockScope::GatePass,
        &source,
        Some(host),
      )
      .await;
      crate::audit::login_event(s, "gate_pass_failed", host, source)
        .await;
      tokio::time::sleep(Duration::from_millis(200)).await;
      html_page(
        404,
        "通行链接无效",
        "<p>未找到对应的临时通行链接，请确认链接是否完整。</p>",
      )
    }
  }
}

/// `GET /_wharf/gate?code=wgp_...`：只读渲染确认页，防止链接预览消耗次数。
pub(super) async fn redeem_get(
  s: &Arc<AppState>,
  peer: IpAddr,
  headers: &HeaderMap,
  host: &str,
  code: &str,
  rd: Option<&str>,
) -> Result<Response, AppError> {
  let source = crate::login::client_key(peer, headers);
  if lockout::locked(LockScope::GatePass, &source).is_some() {
    return Ok(html_page(
      429,
      "尝试次数过多",
      "<p class=\"err\">当前来源验证失败次数过多，请稍后再试。</p>",
    ));
  }
  let snap = crate::snapshot::load(&s.db).await?;
  if route_allows_pass(&snap.world, host).is_err() {
    return Ok(html_page(
      404,
      "通行链接不可用",
      "<p>该域名未开启门禁或不支持临时通行证。</p>",
    ));
  }
  let code_owned = code.to_string();
  let host_owned = host.to_string();
  let now = now_ms();
  match s
    .db
    .call(move |c| inspect_pass(c, &code_owned, &host_owned, now))
    .await?
  {
    Ok(valid) => {
      let safe_rd = site_gate_rd(rd.unwrap_or("/"));
      let note_html = if valid.note.is_empty() {
        String::new()
      } else {
        format!("<p>备注：{}</p>", escape_html(&valid.note))
      };
      let inner = format!(
        "<p>你正在通过临时通行链接访问 <strong>{}</strong>。</p>{note_html}\
<form method=\"POST\" action=\"/_wharf/gate\">\
<input type=\"hidden\" name=\"code\" value=\"{}\">\
<input type=\"hidden\" name=\"rd\" value=\"{}\">\
<button type=\"submit\">进入站点</button>\
</form>\
<p class=\"meta\">本次点击将消耗 1 次通行额度（剩余 {} 次），进入后会话有效期 {}。</p>",
        escape_html(host),
        escape_html(code),
        escape_html(safe_rd),
        valid.remaining,
        format_duration_zh(valid.session_ttl_secs),
      );
      Ok(html_page(200, "临时通行确认", &inner))
    }
    Err(err) => Ok(pass_err_response(s, host, source, err).await),
  }
}

/// `POST /_wharf/gate`（表单含 `code=wgp_...`）：原子扣减次数并签发单域名临时门禁 Cookie。
pub(super) async fn redeem_post(
  s: &Arc<AppState>,
  peer: IpAddr,
  headers: &HeaderMap,
  host: &str,
  code: &str,
  rd: Option<&str>,
) -> Result<Response, AppError> {
  let source = crate::login::client_key(peer, headers);
  if lockout::locked(LockScope::GatePass, &source).is_some() {
    return Ok(html_page(
      429,
      "尝试次数过多",
      "<p class=\"err\">当前来源验证失败次数过多，请稍后再试。</p>",
    ));
  }
  let snap = crate::snapshot::load(&s.db).await?;
  if route_allows_pass(&snap.world, host).is_err() {
    return Ok(html_page(
      404,
      "通行链接不可用",
      "<p>该域名未开启门禁或不支持临时通行证。</p>",
    ));
  }
  let code_owned = code.to_string();
  let host_owned = host.to_string();
  let now = now_ms();
  match s
    .db
    .call(move |c| redeem_pass_tx(c, &code_owned, &host_owned, now))
    .await?
  {
    Ok(r) => {
      lockout::clear(LockScope::GatePass, &source);
      crate::audit::login_event(
        s,
        "gate_pass_redeemed",
        host,
        source,
      )
      .await;
      let secure = is_https(peer, headers);
      let now_secs = now / 1000;
      let cookies = vec![
        access_cookie_capped(
          &key(&s.db).await?,
          &r.subject,
          host,
          now_secs,
          r.session_ttl_secs,
          secure,
        ),
        gate_cookie_secure(
          "wharf_gate_rt",
          &rt_sign(
            &rt_key(&s.db).await?,
            &r.session_hash,
            host,
            r.exp_secs,
          ),
          r.session_ttl_secs,
          secure,
        ),
      ];
      Ok(response(
        302,
        Some(site_gate_rd(rd.unwrap_or("/"))),
        "",
        &cookies,
      ))
    }
    Err(err) => Ok(pass_err_response(s, host, source, err).await),
  }
}

#[cfg(test)]
#[path = "passes_tests.rs"]
mod tests;
