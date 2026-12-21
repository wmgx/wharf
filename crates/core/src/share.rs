//! 临时分享：列表、到期自动清理、访问密码（PIN）与访问次数上限。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
  sync::Arc,
  time::Duration,
};

use axum::{
  Json, extract::State, http::HeaderMap, response::Response,
};
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::Semaphore;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, ApplyRequest, Layer, Plan, PlanRequest},
  spec::{Change, route_url},
  view::{
    Issue, IssueLevel, IssueSubject, Perm, ShareProtection, ShareView,
  },
};

use crate::{
  api::{ApiResult, AppError},
  auth::Auth,
  db::{now_ms, sql_err},
  gate::{
    self,
    passes::{create_temp_session, escape_html, html_page},
  },
  lockout::{self, LockScope},
  planner, snapshot,
  state::AppState,
  world::World,
};

const SHARE_SESSION_MAX_SECS: i64 = 24 * 3600;
static PIN_VERIFY_LIMIT: Semaphore = Semaphore::const_new(2);

/// 已经失效的分享域名。
pub fn expired(world: &World, now_ms: i64) -> Vec<String> {
  world
    .routes
    .iter()
    .filter(|(_, r)| r.spec.expires_at.is_some_and(|ms| ms <= now_ms))
    .map(|(host, _)| host.clone())
    .collect()
}

/// 每个失效的分享一条待处理。
pub fn issues(world: &World, now_ms: i64) -> Vec<Issue> {
  world
    .routes
    .iter()
    .filter(|(_, r)| r.spec.expires_at.is_some_and(|ms| ms <= now_ms))
    .map(|(host, r)| {
      let (title, hint) = if r.spec.share_keep {
        (
          format!("临时分享 {host} 已失效（已设到期保留）"),
          format!(
            "wharf route share renew {host} --ttl 2h --apply 或 wharf route share prune --apply"
          ),
        )
      } else {
        (
          format!("临时分享 {host} 已失效（等待自动清理）"),
          "wharf route share prune --apply".into(),
        )
      };
      Issue {
        code: "share_expired".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "route".into(),
          name: host.clone(),
        }),
        title,
        hint: Some(hint),
        ack: None,
        alert: None,
      }
    })
    .collect()
}

/// `GET /api/shares`：列出所有临时分享（按服务范围过滤）。
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<ShareView>> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let now = now_ms();
  let uses: BTreeMap<String, (i64, u32)> = s
    .db
    .call(|c| {
      let mut stmt = c
        .prepare(
          "SELECT hostname, expires_at, used_count FROM share_uses",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([], |r| {
          Ok((
            r.get::<_, String>(0)?,
            (r.get::<_, i64>(1)?, r.get::<_, u32>(2)?),
          ))
        })
        .map_err(sql_err)?;
      iter.collect::<Result<BTreeMap<_, _>, _>>().map_err(sql_err)
    })
    .await?;

  let mut out = Vec::new();
  for (host, row) in &snap.world.routes {
    let Some(expires_at) = row.spec.expires_at else {
      continue;
    };
    if let Some(allowed) = auth.services.as_ref()
      && !crate::token_scope::route_spec_in_scope(allowed, &row.spec)
    {
      continue;
    }
    let gateway =
      snap.world.live_gateway(host, &row.spec).map(str::to_string);
    let gw_spec = gateway
      .as_deref()
      .and_then(|g| snap.world.gateways.get(g))
      .map(|g| &g.spec);
    let protection = if row.spec.share_pin_hash.is_some() {
      ShareProtection::Pin
    } else if row.spec.sso.as_ref().is_some_and(|s| s.gated()) {
      ShareProtection::Gate
    } else if row.spec.auth {
      ShareProtection::Auth
    } else {
      ShareProtection::Public
    };
    let used_count = uses
      .get(host)
      .filter(|(exp, _)| *exp == expires_at)
      .map_or(0, |(_, count)| *count);
    let exhausted =
      row.spec.share_max_uses.is_some_and(|max| used_count >= max);
    out.push(ShareView {
      hostname: host.clone(),
      url: route_url(host, gw_spec),
      service: row.spec.service.clone(),
      port: row.spec.port.clone(),
      gateway,
      expires_at,
      expired: expires_at <= now,
      keep: row.spec.share_keep,
      protection,
      has_pin: row.spec.share_pin_hash.is_some(),
      max_uses: row.spec.share_max_uses,
      used_count,
      exhausted,
    });
  }
  out.sort_by(|a, b| {
    a.expires_at
      .cmp(&b.expires_at)
      .then_with(|| a.hostname.cmp(&b.hostname))
  });
  Ok(Json(out))
}

fn current_share_used(
  c: &Connection,
  host: &str,
  expires_at: i64,
) -> Result<u32, ApiError> {
  let row: Option<(i64, u32)> = c
    .query_row(
      "SELECT expires_at, used_count FROM share_uses WHERE hostname = ?1",
      [host],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql_err)?;
  Ok(
    row
      .filter(|(exp, _)| *exp == expires_at)
      .map_or(0, |(_, n)| n),
  )
}

/// 在已开启的事务内原子递增分享使用次数；若已达上限返回 `Ok(false)`。
fn consume_share_use_in_tx(
  tx: &Connection,
  host: &str,
  expires_at: i64,
  max_uses: u32,
  now: i64,
) -> Result<bool, ApiError> {
  let existing: Option<(i64, u32)> = tx
    .query_row(
      "SELECT expires_at, used_count FROM share_uses WHERE hostname = ?1",
      [host],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql_err)?;
  match existing {
    None => {
      tx.execute(
        "INSERT INTO share_uses (hostname, expires_at, used_count, updated_at)
         VALUES (?1, ?2, 1, ?3)",
        params![host, expires_at, now],
      )
      .map_err(sql_err)?;
      Ok(true)
    }
    Some((old_exp, _)) if old_exp != expires_at => {
      // 续期后 expires_at 变化，自动开启新一轮计数。
      tx.execute(
        "UPDATE share_uses SET expires_at = ?2, used_count = 1, updated_at = ?3
         WHERE hostname = ?1",
        params![host, expires_at, now],
      )
      .map_err(sql_err)?;
      Ok(true)
    }
    Some((_, used)) if used >= max_uses => Ok(false),
    Some(_) => {
      let changed = tx
        .execute(
          "UPDATE share_uses SET used_count = used_count + 1, updated_at = ?3
           WHERE hostname = ?1 AND expires_at = ?2 AND used_count < ?4",
          params![host, expires_at, now, max_uses],
        )
        .map_err(sql_err)?;
      Ok(changed == 1)
    }
  }
}

fn render_share_form(
  host: &str,
  has_pin: bool,
  remaining: Option<u32>,
  rd: &str,
  error: Option<&str>,
) -> String {
  let err_html = error
    .map(|e| format!("<p class=\"err\">{}</p>", escape_html(e)))
    .unwrap_or_default();
  let meta_html = remaining
    .map(|n| format!("<p class=\"meta\">本次进入将消耗 1 次访问额度（剩余 {n} 次）。</p>"))
    .unwrap_or_default();
  let host_esc = escape_html(host);
  let rd_esc = escape_html(rd);
  if has_pin {
    format!(
      "{err_html}<p>请输入 <strong>{host_esc}</strong> 的临时分享访问密码。</p>\
<form method=\"POST\" action=\"/_wharf/gate\">\
<input type=\"hidden\" name=\"rd\" value=\"{rd_esc}\">\
<input type=\"password\" name=\"pin\" placeholder=\"访问密码\" autocomplete=\"one-time-code\" required autofocus>\
<button type=\"submit\">进入分享</button>\
</form>{meta_html}"
    )
  } else {
    format!(
      "{err_html}<p>你正在打开 <strong>{host_esc}</strong> 的限次临时分享。</p>\
<form method=\"POST\" action=\"/_wharf/gate\">\
<input type=\"hidden\" name=\"rd\" value=\"{rd_esc}\">\
<button type=\"submit\">继续访问</button>\
</form>{meta_html}"
    )
  }
}

/// `GET /_wharf/gate?rd=...`（仅用于带 `--pin` 或 `--max-uses` 的临时分享，纯只读）。
pub(crate) async fn site_pin_get(
  s: &Arc<AppState>,
  host: &str,
  rd: Option<&str>,
) -> Result<Response, AppError> {
  let snap = snapshot::load(&s.db).await?;
  let now = now_ms();
  let Some(route) = snap.world.routes.get(host) else {
    return Ok(html_page(
      404,
      "分享不存在",
      "<p>未找到该临时分享。</p>",
    ));
  };
  let Some(expires_at) = route.spec.expires_at else {
    return Ok(html_page(400, "请求无效", "<p>缺少登录参数。</p>"));
  };
  if !route.spec.uses_share_gate() {
    return Ok(html_page(400, "请求无效", "<p>缺少登录参数。</p>"));
  }
  if expires_at <= now {
    return Ok(html_page(
      410,
      "临时分享已过期",
      "<p>这个临时分享已经超过有效期。</p>",
    ));
  }
  let remaining = if let Some(max_uses) = route.spec.share_max_uses {
    let host_owned = host.to_string();
    let used = s
      .db
      .call(move |c| current_share_used(c, &host_owned, expires_at))
      .await?;
    if used >= max_uses {
      return Ok(html_page(
        410,
        "访问次数已用完",
        "<p>这个临时分享的访问次数已用完。</p>",
      ));
    }
    Some(max_uses - used)
  } else {
    None
  };
  let has_pin = route.spec.share_pin_hash.is_some();
  let title = if has_pin {
    "临时分享验证"
  } else {
    "临时分享访问确认"
  };
  let body = render_share_form(
    host,
    has_pin,
    remaining,
    gate::login_rd(rd.unwrap_or("/")),
    None,
  );
  Ok(html_page(200, title, &body))
}

async fn verify_pin_bounded(
  pin: String,
  hash: String,
) -> Result<bool, ApiError> {
  let permit = tokio::time::timeout(
    Duration::from_secs(3),
    PIN_VERIFY_LIMIT.acquire(),
  )
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Busy, "密码验证繁忙，稍后再试")
  })?
  .map_err(|_| ApiError::internal("密码验证不可用"))?;
  tokio::task::spawn_blocking(move || {
    let _permit = permit;
    wharf_api_types::share_pin::verify_pin(&pin, &hash)
  })
  .await
  .map_err(|e| ApiError::internal(format!("密码验证失败：{e}")))
}

/// `POST /_wharf/gate`（无 `code`，用于验证分享 PIN 与消耗浏览次数）。
pub(crate) async fn site_pin_post(
  s: &Arc<AppState>,
  peer: IpAddr,
  headers: &HeaderMap,
  host: &str,
  pin: Option<&str>,
  rd: Option<&str>,
) -> Result<Response, AppError> {
  let snap = snapshot::load(&s.db).await?;
  let now = now_ms();
  let Some(route) = snap.world.routes.get(host) else {
    return Ok(html_page(
      404,
      "分享不存在",
      "<p>未找到该临时分享。</p>",
    ));
  };
  let Some(expires_at) = route.spec.expires_at else {
    return Ok(html_page(
      400,
      "请求无效",
      "<p>该域名不是临时分享。</p>",
    ));
  };
  if !route.spec.uses_share_gate() {
    return Ok(html_page(
      400,
      "请求无效",
      "<p>该分享未启用密码或次数校验。</p>",
    ));
  }
  if expires_at <= now {
    return Ok(html_page(
      410,
      "临时分享已过期",
      "<p>这个临时分享已经超过有效期。</p>",
    ));
  }
  let safe_rd = gate::login_rd(rd.unwrap_or("/"));
  let source = crate::login::client_key(peer, headers);

  if let Some(pin_hash) = route.spec.share_pin_hash.clone() {
    if lockout::locked(LockScope::SharePin, &source).is_some() {
      return Ok(html_page(
        429,
        "尝试次数过多",
        "<p class=\"err\">当前来源输错密码次数过多，请 15 分钟后再试。</p>",
      ));
    }
    let candidate = pin.unwrap_or_default().trim().to_string();
    let ok = !candidate.is_empty()
      && verify_pin_bounded(candidate, pin_hash).await?;
    if !ok {
      lockout::record_and_notify(
        s,
        LockScope::SharePin,
        &source,
        Some(host),
      )
      .await;
      crate::audit::login_event(s, "share_pin_failed", host, source)
        .await;
      tokio::time::sleep(Duration::from_millis(200)).await;
      let body = render_share_form(
        host,
        true,
        None,
        safe_rd,
        Some("访问密码错误，请重试。"),
      );
      return Ok(html_page(401, "临时分享验证", &body));
    }
    lockout::clear(LockScope::SharePin, &source);
  }

  let exp_ms = (now + SHARE_SESSION_MAX_SECS * 1000).min(expires_at);
  let session_ttl_secs = ((exp_ms - now) / 1000).max(1);
  let subject = format!("_share:{host}");
  let host_owned = host.to_string();
  let subject_owned = subject.clone();
  let max_uses = route.spec.share_max_uses;
  let session_hash = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      if let Some(limit) = max_uses
        && !consume_share_use_in_tx(
          &tx,
          &host_owned,
          expires_at,
          limit,
          now,
        )?
      {
        return Ok(None);
      }
      let hash = create_temp_session(
        &tx,
        "share",
        &host_owned,
        &host_owned,
        &subject_owned,
        exp_ms,
        now,
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(Some(hash))
    })
    .await?;

  let Some(session_hash) = session_hash else {
    return Ok(html_page(
      410,
      "访问次数已用完",
      "<p>这个临时分享的访问次数已用完。</p>",
    ));
  };
  let secure = gate::is_https(peer, headers);
  let now_secs = now / 1000;
  let cookies = vec![
    gate::access_cookie_capped(
      &gate::key(&s.db).await?,
      &subject,
      host,
      now_secs,
      session_ttl_secs,
      secure,
    ),
    gate::gate_cookie_secure(
      "wharf_gate_rt",
      &gate::rt_sign(
        &gate::rt_key(&s.db).await?,
        &session_hash,
        host,
        exp_ms / 1000,
      ),
      session_ttl_secs,
      secure,
    ),
  ];
  Ok(gate::response(302, Some(safe_rd), "", &cookies))
}

/// `GET /gate/key`（`X-Wharf-Share: consume`）：非 HTML 访问纯 `--max-uses` 分享时逐请求扣次。
pub(crate) async fn consume_share(
  s: &Arc<AppState>,
  host: &str,
  _source: &str,
) -> Result<Response, AppError> {
  let snap = snapshot::load(&s.db).await?;
  let now = now_ms();
  let Some(route) = snap.world.routes.get(host) else {
    return Ok(gate::response(404, None, "分享不存在", &[]));
  };
  let (Some(expires_at), Some(max_uses)) =
    (route.spec.expires_at, route.spec.share_max_uses)
  else {
    return Ok(gate::response(403, None, "非限次分享", &[]));
  };
  if route.spec.share_pin_hash.is_some() {
    return Ok(gate::response(
      401,
      None,
      "需要输入分享访问密码",
      &[],
    ));
  }
  if expires_at <= now {
    return Ok(gate::response(410, None, "这个临时分享已过期", &[]));
  }
  let Some(_activity) =
    s.core_move.background_write("消耗分享访问次数")
  else {
    return Ok(gate::response(
      503,
      None,
      "控制面正在搬迁，限次分享暂时不可用",
      &[],
    ));
  };
  let host_owned = host.to_string();
  let allowed = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let ok = consume_share_use_in_tx(
        &tx,
        &host_owned,
        expires_at,
        max_uses,
        now,
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(ok)
    })
    .await?;
  if allowed {
    Ok(gate::response(200, None, "", &[]))
  } else {
    Ok(gate::response(
      410,
      None,
      "这个临时分享的访问次数已用完",
      &[],
    ))
  }
}

fn auto_clean_candidates(
  world: &World,
  now: i64,
  server_online: impl Fn(&str) -> bool,
) -> Vec<String> {
  let mut out: Vec<String> = world
    .routes
    .iter()
    .filter(|(_, r)| {
      r.spec.expires_at.is_some_and(|ms| ms <= now)
        && !r.spec.share_keep
    })
    .filter(|(_, r)| {
      world
        .route_gateway(&r.spec)
        .and_then(|g| world.gateways.get(g))
        .is_none_or(|g| server_online(&g.spec.server))
    })
    .map(|(host, _)| host.clone())
    .collect();
  out.sort();
  out
}

fn safe_cleanup_plan(plan: &Plan, targets: &[String]) -> bool {
  let allowed: BTreeSet<String> =
    targets.iter().map(|h| format!("route/{h}")).collect();
  let mut saw_route = false;
  for item in &plan.items {
    if item.layer == Layer::Config {
      if item.action != Action::Delete
        || !allowed.contains(&item.address)
      {
        return false;
      }
      saw_route = true;
    }
  }
  saw_route
}

/// 定时自动清理到期且未设 `--keep` 的临时分享（走标准 plan → apply 删路由与 DNS）。
pub(crate) async fn cleanup_expired(
  state: &Arc<AppState>,
) -> Result<usize, ApiError> {
  if state.is_safe_mode() {
    return Ok(0);
  }
  let Some(_write) = state.core_move.background_write("清理过期分享")
  else {
    return Ok(0);
  };
  let snap = snapshot::load(&state.db).await?;
  let candidates =
    auto_clean_candidates(&snap.world, now_ms(), |srv| {
      state.hub.is_online(srv)
    });
  if candidates.is_empty() {
    return Ok(0);
  }
  let changes = candidates
    .iter()
    .map(|hostname| Change::RemoveRoute {
      hostname: hostname.clone(),
    })
    .collect();
  let planned = planner::make_plan_inner(
    state,
    PlanRequest {
      changes,
      note: Some("自动清理过期临时分享".into()),
      ..Default::default()
    },
    snap,
    true,
    true,
  )
  .await?;
  if !safe_cleanup_plan(&planned.plan, &candidates) {
    tracing::warn!(
      "自动清理过期分享生成的计划包含预期外改动，已跳过"
    );
    return Ok(0);
  }
  let confirm = planned.plan.needs_confirm.clone();
  let plan_id = planned.plan.plan_id.clone();
  planner::save(state, &planned).await?;
  match crate::apply::start_with_actor(
    state.clone(),
    ApplyRequest {
      plan_id,
      confirm,
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from([
      Perm::Read,
      Perm::Plan,
      Perm::Apply,
      Perm::Confirm,
    ]),
    None,
    "自动清理过期分享",
  )
  .await
  {
    Ok(_) => {
      tracing::info!(
        count = candidates.len(),
        hosts = %candidates.join(","),
        "已触发自动清理过期临时分享"
      );
      Ok(candidates.len())
    }
    Err(e) if e.code == ErrorCode::Busy => Ok(0),
    Err(e) => Err(e),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;
  use wharf_api_types::spec::RouteSpec;

  fn share_db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
      "CREATE TABLE gate_keys (name TEXT PRIMARY KEY, hash TEXT UNIQUE, hosts TEXT, created_at INTEGER, last_used_at INTEGER);",
    )
    .unwrap();
    c.execute_batch(crate::gate::ACCESS_MIGRATION).unwrap();
    c
  }

  #[test]
  fn share_uses_atomic_limit_and_renew_reset() {
    let c = share_db();
    let exp1 = 2_000_000_000_000_i64;
    let exp2 = 2_000_003_600_000_i64;
    let now = 1_900_000_000_000_i64;
    assert!(
      consume_share_use_in_tx(&c, "s.example.test", exp1, 2, now)
        .unwrap()
    );
    assert!(
      consume_share_use_in_tx(&c, "s.example.test", exp1, 2, now + 1)
        .unwrap()
    );
    assert!(
      !consume_share_use_in_tx(
        &c,
        "s.example.test",
        exp1,
        2,
        now + 2
      )
      .unwrap()
    );
    assert_eq!(
      current_share_used(&c, "s.example.test", exp1).unwrap(),
      2
    );
    // 续期后 expires_at 变更：当前计数归零，可再次正常消耗。
    assert_eq!(
      current_share_used(&c, "s.example.test", exp2).unwrap(),
      0
    );
    assert!(
      consume_share_use_in_tx(&c, "s.example.test", exp2, 2, now + 3)
        .unwrap()
    );
    assert_eq!(
      current_share_used(&c, "s.example.test", exp2).unwrap(),
      1
    );
  }

  #[test]
  fn share_cleanup_skips_keep_and_offline_gateways() {
    let mut w = World::default();
    for (name, server) in [("gw1", "s1"), ("gw2", "s2")] {
      w.gateways.insert(
        name.into(),
        crate::world::GatewayRow {
          spec: serde_json::from_value(json!({
            "kind": "caddy",
            "server": server,
            "default": name == "gw1",
            "wildcard": ["example.test"]
          }))
          .unwrap(),
          version: 1,
        },
      );
    }
    let add =
      |w: &mut World, host: &str, gw: &str, exp: i64, keep: bool| {
        let spec: RouteSpec = serde_json::from_value(json!({
          "hostname": host,
          "service": "app",
          "gateway": gw,
          "expires_at": exp,
          "share_keep": keep
        }))
        .unwrap();
        w.routes.insert(
          host.into(),
          crate::world::RouteRow {
            id: host.into(),
            spec,
            version: 1,
          },
        );
      };
    let now = 1_700_000_000_000_i64;
    add(&mut w, "auto.example.test", "gw1", now - 1000, false);
    add(&mut w, "keep.example.test", "gw1", now - 1000, true);
    add(&mut w, "offline.example.test", "gw2", now - 1000, false);
    add(&mut w, "live.example.test", "gw1", now + 60_000, false);

    let list = auto_clean_candidates(&w, now, |srv| srv == "s1");
    assert_eq!(list, vec!["auto.example.test"]);

    let iss = issues(&w, now);
    let keep_issue = iss
      .iter()
      .find(|i| i.title.contains("keep.example.test"))
      .unwrap();
    assert!(keep_issue.title.contains("已设到期保留"));
    let auto_issue = iss
      .iter()
      .find(|i| i.title.contains("auto.example.test"))
      .unwrap();
    assert!(auto_issue.title.contains("等待自动清理"));
  }
}
