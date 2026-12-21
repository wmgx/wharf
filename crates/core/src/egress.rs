//! 出口（p8）。服务器设置里两项：
//!
//! - `egress`：这台提供出口，规则（全部 / 预置分组 / 自定义域名）决定经它出去的域名；
//! - `via`：这台经哪台的出口出去。它的 agent 在本机起分流代理，dockerd 拉镜像、
//!   构建、拉代码都指向本机代理（[local_url]），按出口的规则分流，出口连不上时直连。
//!
//! 控制面调厂商 API（Cloudflare、Tailscale）用控制面设置 [API_VIA]，按同一套规则分流。

use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, EgressConfig, EgressLogResult, EgressRoute,
    EgressRuntimeState, EgressServe,
  },
  egress::{EgressProxy, EgressSpec, LOCAL_PORT, SERVE_PORT},
  spec::ServerSettings,
};

use crate::{db::now_ms, snapshot::Snapshot, state::AppState};

/// 代理口令，Wharf 自动生成。
pub const TOKEN_SECRET: &str = "EGRESS_TOKEN";
/// 控制面设置：调厂商 API 经哪台的出口。
pub const API_VIA: &str = "egress.api_via";

/// 本机分流代理的地址（agent 和 dockerd 用宿主机网络，git 容器也是）。
pub fn local_url() -> String {
  format!("http://127.0.0.1:{LOCAL_PORT}")
}

/// 这台经哪台出口出去（空字符串当没设）。
pub fn via(s: &ServerSettings) -> Option<&str> {
  via_candidates(s).next()
}

pub(crate) fn via_candidates(
  s: &ServerSettings,
) -> impl Iterator<Item = &str> {
  s.via
    .as_deref()
    .into_iter()
    .flat_map(|v| v.split(','))
    .map(str::trim)
    .filter(|v| !v.is_empty())
}

pub(crate) fn proxy_credentials<'a>(
  spec: &EgressProxy,
  snap: &'a Snapshot,
) -> Result<&'a str, ApiError> {
  let Some(name) = &spec.auth_secret else {
    return Ok("");
  };
  crate::api::check_secret_name(name)
    .map_err(|_| ApiError::invalid("外部出口认证密钥名不合法"))?;
  crate::secret_policy::reject_system_secret(name, "外部出口")?;
  if snap.secret_restrictions.contains_key(name) {
    return Err(ApiError::invalid("外部出口不能引用限定服务的密钥"));
  }
  let raw = snap
    .secrets
    .get(name)
    .ok_or_else(|| ApiError::not_found("外部出口认证密钥不存在"))?;
  validate_proxy_credentials(raw)?;
  Ok(raw)
}

pub(crate) fn validate_proxy_credentials(
  raw: &str,
) -> Result<(), ApiError> {
  if !raw.split_once(':').is_some_and(|(user, password)| {
    (1..=255).contains(&user.len())
      && (1..=255).contains(&password.len())
      && !raw.chars().any(char::is_control)
  }) {
    return Err(ApiError::invalid(
      "外部出口认证密钥格式应为 用户名:密码",
    ));
  }
  Ok(())
}

fn proxy<'a>(
  exit: &str,
  world: &'a crate::world::World,
) -> Option<&'a EgressProxy> {
  world
    .egress_proxies
    .get(exit.strip_prefix("proxy:")?)
    .map(|r| &r.spec)
}

/// 经 `exit` 出去要用的东西：出口的 `内网地址:端口`、口令、规则。
pub fn route(
  exit: &str,
  snap: &Snapshot,
) -> Result<EgressRoute, ApiError> {
  if let Some(p) = proxy(exit, &snap.world) {
    return Ok(EgressRoute {
      exit: p.address.clone(),
      token: proxy_credentials(p, snap)?.into(),
      all: p.rules.all,
      domains: p.rules.domains(),
      alternates: vec![],
      strict: false,
    });
  }
  let row = snap
    .world
    .servers
    .get(exit)
    .ok_or_else(|| crate::world::server_not_found(exit))?;
  let spec = row.settings.egress.as_ref().ok_or_else(|| {
    ApiError::invalid(format!("服务器 {exit} 没有开外网代理"))
      .with_hint(format!(
        "wharf server set {exit} --egress github,cloudflare --apply"
      ))
  })?;
  let ip = private_ip(exit, snap)?;
  let token =
    snap.secrets.get(TOKEN_SECRET).cloned().ok_or_else(|| {
      ApiError::new(ErrorCode::Conflict, "外网代理的口令还没生成")
        .with_hint(format!(
          "先执行 wharf apply，让 {exit} 开启外网代理"
        ))
    })?;
  Ok(EgressRoute {
    alternates: vec![],
    strict: false,
    exit: crate::render::host_port(&ip, SERVE_PORT),
    token,
    all: spec.all,
    domains: spec.domains(),
  })
}

fn private_ip(
  server: &str,
  snap: &Snapshot,
) -> Result<String, ApiError> {
  snap
    .net(&snap.world)
    .private
    .get(server)
    .map(|a| a.ip.clone())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Conflict,
        format!("服务器 {server} 没有内网地址，外网代理用不了"),
      )
    })
}

/// 设置是否自洽：规则写对，`via` 指向别的、提供出口的服务器。
pub fn validate(
  name: &str,
  s: &ServerSettings,
  servers: &std::collections::BTreeMap<
    String,
    crate::world::ServerRow,
  >,
) -> Result<(), ApiError> {
  if let Some(spec) = &s.egress {
    spec.validate().map_err(ApiError::invalid)?;
  }
  if s.egress.is_none()
    && let Some((user, _)) = servers.iter().find(|(n, r)| {
      *n != name
        && via_candidates(&r.settings).any(|exit| exit == name)
    })
  {
    return Err(
      ApiError::invalid(format!(
        "{user} 还在借 {name} 访问外网，不能关"
      ))
      .with_hint(format!(
        "先执行 wharf server set {user} --via \"\""
      )),
    );
  }
  if s.egress_strict && via(s).is_none() {
    return Err(ApiError::invalid("严格出口模式需要设置 --via"));
  }
  let mut exits = std::collections::BTreeSet::new();
  for v in via_candidates(s) {
    if !exits.insert(v) || exits.len() > 8 {
      return Err(ApiError::invalid(
        "出口列表最多允许 8 个不同的地址",
      ));
    }
    if v.starts_with("proxy:") {
      // 允许一次计划同时登记和引用出口，最终引用在 World 中校验。
      continue;
    }
    if v.contains("://") {
      if wharf_api_types::egress::upstream_url(v).is_none() {
        return Err(ApiError::invalid(
          "外部出口须为不含凭据的 HTTP 或 SOCKS5 地址",
        ));
      }
      continue;
    }
    if v == name {
      return Err(ApiError::invalid("不能借自己访问外网"));
    }
    let ok =
      servers.get(v).is_some_and(|r| r.settings.egress.is_some());
    if !ok {
      return Err(
        ApiError::invalid(format!(
          "服务器 {v} 不存在或没有开外网代理"
        ))
        .with_hint(format!(
          "wharf server set {v} --egress github,cloudflare"
        )),
      );
    }
  }
  Ok(())
}

/// 计划校验：控制面仍在通过 `api_via` 借用某台机器的出口时，禁止关闭该机出口。
pub fn validate_api_via(
  current: &crate::world::World,
  desired: &crate::world::World,
  api_via: Option<&str>,
) -> Result<(), ApiError> {
  let Some(exit) = api_via.map(str::trim).filter(|v| !v.is_empty())
  else {
    return Ok(());
  };
  if let Some(name) = exit.strip_prefix("proxy:")
    && !desired.egress_proxies.contains_key(name)
  {
    return Err(ApiError::invalid(format!(
      "控制面仍在使用外部出口 {name}"
    )));
  }
  if current
    .servers
    .get(exit)
    .is_some_and(|s| s.settings.egress.is_some())
    && desired
      .servers
      .get(exit)
      .is_none_or(|s| s.settings.egress.is_none())
  {
    return Err(
      ApiError::invalid(format!(
        "控制面还在借 {exit} 访问外部 API，不能关"
      ))
      .with_hint("先执行 wharf network egress --off 关闭控制面出口"),
    );
  }
  Ok(())
}

/// 下发给这台 agent 的出口配置（计划比较时也用，口令除外）。
pub fn config_for(
  server: &str,
  snap: &Snapshot,
  token: &str,
) -> Result<EgressConfig, ApiError> {
  let row = snap
    .world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?;
  let serve = match &row.settings.egress {
    Some(_) => Some(EgressServe {
      bind: private_ip(server, snap)?,
      token: token.to_string(),
    }),
    None => None,
  };
  let mut routes = via_candidates(&row.settings).map(|exit| {
    if wharf_api_types::egress::upstream_url(exit).is_some() {
      let rules = row.settings.egress.as_ref();
      return Ok(EgressRoute {
        exit: exit.into(),
        token: String::new(),
        all: rules.is_none_or(|rules| rules.all),
        domains: rules.map_or_else(Vec::new, EgressSpec::domains),
        alternates: vec![],
        strict: false,
      });
    }
    route(exit, snap)
  });
  let route = if let Some(mut first) = routes.next().transpose()? {
    first.alternates = routes.collect::<Result<Vec<_>, _>>()?;
    first.strict = row.settings.egress_strict;
    Some(first)
  } else {
    None
  };
  Ok(EgressConfig { serve, route })
}

/// 计划用：这台出口相关的有效设置（自己的规则、监听 IP、经哪台、那台的出口地址与规则）。
#[derive(Debug, PartialEq, serde::Serialize)]
pub(crate) struct Effective {
  pub egress: Option<EgressSpec>,
  pub serve_bind: Option<String>,
  pub via: Vec<String>,
  pub via_exits: Vec<String>,
  pub via_rules: Vec<Option<EgressSpec>>,
  pub via_auth_secrets: Vec<Option<String>>,
  pub strict: bool,
}

pub(crate) fn effective(
  server: &str,
  world: &crate::world::World,
  net: &crate::render::Net,
) -> Option<Effective> {
  let settings = &world.servers.get(server)?.settings;
  let via: Vec<_> =
    via_candidates(settings).map(str::to_owned).collect();
  if settings.egress.is_none() && via.is_empty() {
    return None;
  }
  let serve_bind = settings
    .egress
    .as_ref()
    .and_then(|_| net.private.get(server).map(|a| a.ip.clone()));
  let via_exits = via
    .iter()
    .map(|exit| {
      if let Some(p) = proxy(exit, world) {
        p.address.clone()
      } else if wharf_api_types::egress::upstream_url(exit).is_some()
      {
        exit.clone()
      } else {
        net
          .private
          .get(exit)
          .map(|a| crate::render::host_port(&a.ip, SERVE_PORT))
          .unwrap_or_default()
      }
    })
    .collect();
  let via_auth_secrets = via
    .iter()
    .map(|exit| {
      proxy(exit, world).and_then(|p| p.auth_secret.clone())
    })
    .collect();
  let via_rules = via
    .iter()
    .map(|exit| {
      if let Some(p) = proxy(exit, world) {
        return Some(p.rules.clone());
      }
      world
        .servers
        .get(exit)
        .and_then(|row| row.settings.egress.clone())
    })
    .collect();
  Some(Effective {
    egress: settings.egress.clone(),
    serve_bind,
    via,
    via_exits,
    via_rules,
    via_auth_secrets,
    strict: settings.egress_strict,
  })
}

/// 核对 agent 上报的运行态是否与当前期望出口一致（旧 agent 无 runtime 字段时不调用）。
pub(crate) fn runtime_matches(
  desired: Option<&Effective>,
  runtime: &EgressRuntimeState,
) -> bool {
  let Some(eff) = desired else {
    return runtime.serve_bind.is_none() && runtime.exits.is_empty();
  };
  if runtime.serve_bind != eff.serve_bind {
    return false;
  }
  if eff.via.is_empty() {
    return runtime.exits.is_empty();
  }
  if runtime.exits != eff.via_exits {
    return false;
  }
  let (want_all, want_domains, want_strict) =
    if wharf_api_types::egress::upstream_url(&eff.via[0]).is_some() {
      let rules = eff.egress.as_ref();
      (
        rules.is_none_or(|r| r.all),
        rules.map_or_else(Vec::new, EgressSpec::domains),
        eff.strict,
      )
    } else {
      let rules = eff.via_rules.first().and_then(Option::as_ref);
      (
        rules.is_some_and(|r| r.all),
        rules.map_or_else(Vec::new, EgressSpec::domains),
        eff.strict,
      )
    };
  runtime.all == want_all
    && runtime.domains == want_domains
    && runtime.strict == want_strict
}

/// 没有就生成口令，返回它。
async fn ensure_token(
  state: &AppState,
  run_id: &str,
) -> Result<String, ApiError> {
  let fresh = crate::backup::random_hex();
  let run_id = run_id.to_string();
  state
    .db
    .call_credentials(move |c, key| {
      crate::apply::record_retry_changes(c, key, &run_id, |tx| {
        key.put_secret(tx, TOKEN_SECRET, &fresh, now_ms(), false)?;
        key
          .secret(tx, TOKEN_SECRET)?
          .ok_or_else(|| ApiError::internal("出口口令不存在"))
      })
    })
    .await
}

pub(crate) fn proxy_endpoint(
  route: &EgressRoute,
) -> wharf_providers::http::ProxyEndpoint {
  if wharf_api_types::egress::upstream_url(&route.exit).is_some() {
    wharf_providers::http::ProxyEndpoint {
      url: route.exit.clone(),
      basic_auth: route.token.split_once(':').map(
        |(user, password)| (user.to_string(), password.to_string()),
      ),
    }
  } else {
    wharf_providers::http::ProxyEndpoint {
      url: format!("http://{}", route.exit),
      basic_auth: Some(("wharf".into(), route.token.clone())),
    }
  }
}

pub(crate) fn api_route(
  snap: &Snapshot,
) -> Option<(&str, wharf_providers::http::Route)> {
  let exit = snap.api_via.as_deref()?.trim();
  let route = route(exit, snap).ok()?;
  let endpoint = proxy_endpoint(&route);
  let route = wharf_providers::http::Route::with_proxy_url(
    &endpoint.url,
    endpoint
      .basic_auth
      .as_ref()
      .map(|(user, password)| (user.as_str(), password.as_str())),
    route.all,
    route.domains,
  )
  .ok()?;
  Some((exit, route))
}

pub(crate) fn api_proxy(
  snap: &Snapshot,
) -> Option<(&str, reqwest::Proxy)> {
  api_route(snap).map(|(name, route)| (name, route.proxy))
}

/// 控制面加载快照后调用：按 [API_VIA] 设置厂商 API 的分流。出口配置不全时直连。
pub fn apply_api_route(snap: &Snapshot) {
  wharf_providers::http::set_route(
    api_route(snap).map(|(_, route)| route),
  );
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct ApiVia {
  /// 托管服务器名或 proxy:名称，空表示直连。
  #[serde(default)]
  pub via: Option<String>,
  /// 预置分组（只读，给页面用）。
  #[serde(default, skip_deserializing)]
  pub presets: Vec<serde_json::Value>,
  #[serde(default, skip_deserializing)]
  pub proxies: std::collections::BTreeMap<String, EgressProxy>,
  #[serde(default, skip_deserializing)]
  pub serve_port: u16,
}

impl ApiVia {
  fn view(via: Option<String>, world: crate::world::World) -> Self {
    Self {
      via,
      presets: presets(),
      proxies: world
        .egress_proxies
        .into_iter()
        .map(|(name, row)| (name, row.spec))
        .collect(),
      serve_port: SERVE_PORT,
    }
  }
}

fn presets() -> Vec<serde_json::Value> {
  wharf_api_types::egress::PRESETS
    .iter()
    .map(|(n, l, d)| serde_json::json!({ "name": n, "label": l, "domains": d }))
    .collect()
}

/// `GET /api/egress`：控制面调厂商 API 经哪台出口。
pub async fn get(
  axum::extract::State(s): axum::extract::State<
    std::sync::Arc<AppState>,
  >,
  auth: crate::auth::Auth,
) -> crate::api::ApiResult<ApiVia> {
  auth.require(wharf_api_types::view::Perm::Read)?;
  let view = s
    .db
    .call(|c| {
      let world =
        crate::world::World::from_rows(crate::db::all_resources(c)?)?;
      Ok(ApiVia::view(crate::db::setting(c, API_VIA)?, world))
    })
    .await?;
  Ok(axum::Json(view))
}

/// `PUT /api/egress`：设置控制面调厂商 API 经哪台出口，马上生效。
pub async fn put(
  axum::extract::State(s): axum::extract::State<
    std::sync::Arc<AppState>,
  >,
  auth: crate::auth::Auth,
  axum::Json(req): axum::Json<ApiVia>,
) -> crate::api::ApiResult<ApiVia> {
  auth.require(wharf_api_types::view::Perm::Admin)?;
  let via = req
    .via
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty());
  if let Some(v) = &via {
    let snap = crate::snapshot::load(&s.db).await?;
    route(v, &snap)?;
  }
  let saved = via;
  s.db
    .call(move |c| {
      if let Some(exit) = &saved {
        let world = crate::world::World::from_rows(
          crate::db::all_resources(c)?,
        )?;
        if proxy(exit, &world).is_none()
          && world
            .servers
            .get(exit)
            .is_none_or(|row| row.settings.egress.is_none())
        {
          return Err(ApiError::invalid("出口已关闭或删除"));
        }
      }
      crate::db::set_setting(c, API_VIA, saved.as_deref())
    })
    .await?;
  // 重新加载一次，让新设置马上生效。
  let snap = crate::snapshot::sync_runtime(&s.db).await?;
  Ok(axum::Json(ApiVia::view(snap.api_via, snap.world)))
}

#[derive(serde::Deserialize)]
pub struct EgressLogQuery {
  server: String,
  #[serde(default)]
  limit: Option<u32>,
  #[serde(default)]
  filter: Option<String>,
  #[serde(default)]
  top: bool,
}

/// `GET /api/egress/log`：查询指定服务器出口分流代理的内存环形日志与域名汇总（R29.1）。
pub async fn log(
  axum::extract::State(s): axum::extract::State<
    std::sync::Arc<AppState>,
  >,
  auth: crate::auth::Auth,
  axum::extract::Query(q): axum::extract::Query<EgressLogQuery>,
) -> crate::api::ApiResult<EgressLogResult> {
  auth.require(wharf_api_types::view::Perm::Read)?;
  let server = q.server.trim().to_string();
  if server.is_empty() {
    return Err(ApiError::invalid("需要指定服务器名").into());
  }
  let snap = crate::snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&server) {
    return Err(crate::world::server_not_found(&server).into());
  }
  let filter = match q
    .filter
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
  {
    Some(raw) => {
      let lower = raw.to_ascii_lowercase();
      if !matches!(
        lower.as_str(),
        "failed" | "direct" | "via" | "exit" | "blocked" | "all"
      ) {
        return Err(
          ApiError::invalid(format!("未知过滤条件：{raw}"))
            .with_hint("可选：failed、direct、via、blocked")
            .into(),
        );
      }
      Some(lower)
    }
    None => None,
  };
  let limit = q.limit.unwrap_or(50).clamp(1, 200);
  let mut res: EgressLogResult = s
    .hub
    .call(
      &server,
      AgentOp::EgressLog {
        limit,
        filter,
        top: q.top,
      },
      std::time::Duration::from_secs(15),
      None,
      &tokio_util::sync::CancellationToken::new(),
    )
    .await?;
  res.server = server;
  Ok(axum::Json(res))
}

/// 计划步骤：按设置让这台的 agent 起停出口、本地分流。
pub async fn apply(
  state: &AppState,
  run_id: &str,
  server: &str,
  cancel: &tokio_util::sync::CancellationToken,
) -> Result<(), ApiError> {
  let snap = crate::snapshot::load(&state.db).await?;
  let build = snap
    .agent(server)
    .and_then(|a| a.report.as_ref())
    .map(|r| r.build.as_str());
  if crate::agent_upgrade::outdated(build) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("服务器 {server} 的 agent 版本太旧，不支持外网代理"),
      )
      .with_hint("运行 wharf ops upgrade"),
    );
  }
  let token = ensure_token(state, run_id).await?;
  // 口令刚生成时快照里还没有，重新加载。
  let snap = crate::snapshot::load(&state.db).await?;
  let cfg = config_for(server, &snap, &token)?;
  state
    .hub
    .call::<serde_json::Value>(
      server,
      AgentOp::Egress(cfg),
      std::time::Duration::from_secs(30),
      None,
      cancel,
    )
    .await?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::world::{ServerRow, World};
  use serde_json::json;

  #[test]
  fn disable_egress_blocked_when_used_by_api_via() {
    let mut current = World::default();
    current.servers.insert(
      "vultr".into(),
      ServerRow {
        settings: serde_json::from_value(json!({
          "egress": {"presets": ["cloudflare"]}
        }))
        .unwrap(),
        version: 1,
      },
    );
    let mut desired = current.clone();
    desired.servers.get_mut("vultr").unwrap().settings.egress = None;

    let err = validate_api_via(&current, &desired, Some("vultr"))
      .unwrap_err();
    assert!(err.message.contains("vultr"), "{}", err.message);
    assert!(err.hint.unwrap().contains("wharf network egress --off"));
    validate_api_via(&current, &desired, None).unwrap();
    validate_api_via(&current, &current, Some("vultr")).unwrap();
  }

  #[tokio::test]
  async fn external_egress_tracks_credential_rotation() {
    use crate::db::{self, Write};
    let s = crate::rules::tests::test_state();
    s.db.call_credentials(|c, key| {
      for (kind, name, spec) in [
        ("server", "s1", json!({"via":"proxy:office", "egress_strict":true})),
        ("egress_proxy", "office", json!({"address":"socks5://203.0.113.4:1080", "auth_secret":"EXIT", "rules":{"all":true}})),
      ] {
        db::apply_write(c, &Write::Upsert {kind:kind.into(), name:name.into(), spec, meta:json!({})})?;
      }
      let fresh = || format!("user:{}", crate::backup::random_hex());
      key.put_secret(c, "EXIT", &fresh(), now_ms(), false)?;
      assert!(key.rotate_secret(c, "EXIT", "", now_ms(), None, false).is_err());
      key.rotate_secret(c, "EXIT", &fresh(), now_ms(), None, false)
    }).await.unwrap();
    let snap = crate::snapshot::load(&s.db).await.unwrap();
    assert!(snap.pending.egresses.contains("s1"));
    assert!(
      crate::missing_refs::collect_plan_missing(&snap.world, &snap)
        .is_empty()
    );
    let route = config_for("s1", &snap, "").unwrap().route.unwrap();
    assert!(
      route.all
        && route.strict
        && route.token == snap.secrets["EXIT"]
    );
    let mut next = snap.world.clone();
    next.egress_proxies.clear();
    assert!(next.validate_against(&snap.world).is_err());
  }

  #[test]
  fn egress_plan_detects_ip_and_runtime_drift() {
    let mut world = World::default();
    world.servers.insert(
      "exit1".into(),
      ServerRow {
        settings: serde_json::from_value(json!({
          "egress": {"presets": ["github"]}
        }))
        .unwrap(),
        version: 1,
      },
    );
    world.servers.insert(
      "app1".into(),
      ServerRow {
        settings: serde_json::from_value(json!({
          "via": "exit1"
        }))
        .unwrap(),
        version: 1,
      },
    );
    let mut net_before = crate::render::Net::default();
    net_before.private.insert(
      "exit1".into(),
      wharf_api_types::spec::PrivateAddr {
        network: wharf_api_types::spec::PrivateNetwork::Tailscale,
        ip: "100.64.0.1".into(),
      },
    );
    let mut net_after = crate::render::Net::default();
    net_after.private.insert(
      "exit1".into(),
      wharf_api_types::spec::PrivateAddr {
        network: wharf_api_types::spec::PrivateNetwork::Tailscale,
        ip: "100.64.0.9".into(),
      },
    );

    let before_exit =
      effective("exit1", &world, &net_before).unwrap();
    let after_exit = effective("exit1", &world, &net_after).unwrap();
    assert_ne!(before_exit, after_exit);
    assert_eq!(after_exit.serve_bind.as_deref(), Some("100.64.0.9"));

    let before_app = effective("app1", &world, &net_before).unwrap();
    let after_app = effective("app1", &world, &net_after).unwrap();
    assert_ne!(before_app, after_app);
    assert_eq!(after_app.via_exits, vec!["100.64.0.9:8118"]);

    let dead_runtime = EgressRuntimeState::default();
    assert!(!runtime_matches(Some(&after_exit), &dead_runtime));
    let stale_runtime = EgressRuntimeState {
      serve_bind: None,
      exits: vec!["100.64.0.1:8118".into()],
      all: false,
      domains: after_exit.egress.as_ref().unwrap().domains(),
      strict: false,
    };
    assert!(!runtime_matches(Some(&after_app), &stale_runtime));
    let synced_runtime = EgressRuntimeState {
      exits: vec!["100.64.0.9:8118".into()],
      ..stale_runtime
    };
    assert!(runtime_matches(Some(&after_app), &synced_runtime));
  }
}
