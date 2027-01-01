//! cloudflare_tunnel 网关：在厂商账号下建一条隧道（名字 `wharf-<网关>`），
//! 由 Wharf 独占它的入口规则；网关所在的服务器上跑 cloudflared 连接器。
//!
//! 同步顺序：找到或创建隧道 → 写入入口规则 → 部署连接器 → 等隧道变成 healthy。
//! 连接器的 token 只在执行时取，写进 0600 的 compose，不进计划、不算进哈希。

use std::{collections::BTreeMap, time::Duration};

use rusqlite::params;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, ProjectUp, ProjectUpResult},
  spec::{GatewaySpec, TunnelOriginSpec},
};
use wharf_providers::{TunnelProvider, TunnelRef, TunnelRule};

use crate::{
  apply::cancellable,
  db::{self, now_ms, sql_err},
  hub::ProgressFn,
  render,
  snapshot::{self, Snapshot},
  state::AppState,
  world::gateway_project,
};

const CONNECTOR_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const HEALTHY_WAIT: Duration = Duration::from_secs(60);

pub fn tunnel_name(gateway: &str) -> String {
  format!("wharf-{gateway}")
}

/// Cloudflare Tunnel 路径转发使用的大小写不敏感正则（与 `ingress_rules` 共用）。
pub(crate) fn path_regex_pattern(path: &str) -> String {
  if let Some(prefix) = path.strip_suffix('*') {
    format!("(?i)^{}.*$", regex::escape(prefix))
  } else {
    format!("(?i)^{}$", regex::escape(path))
  }
}

pub(crate) fn ingress_rules(
  world: &crate::world::World,
  gateway: &GatewaySpec,
  sites: &[render::Site],
) -> Result<Vec<TunnelRule>, ApiError> {
  let default = TunnelOriginSpec::default();
  let base = gateway.tunnel_origin.as_ref().unwrap_or(&default);
  let mut rules = Vec::new();
  for site in sites {
    let hostname = Some(site.hostname.clone());
    if site.disabled || site.offline {
      rules.push(TunnelRule {
        hostname,
        service: if site.disabled {
          "http_status:503"
        } else {
          "http_status:410"
        }
        .into(),
        ..Default::default()
      });
      continue;
    }
    let route = world.routes[&site.hostname]
      .spec
      .tunnel_origin
      .as_ref()
      .unwrap_or(&default);
    let https = route.https.or(base.https).unwrap_or(false);
    let http2_origin = route.http2_origin.or(base.http2_origin);
    if http2_origin == Some(true) && !https {
      return Err(ApiError::invalid(format!(
        "路由 {}：http2_origin 需要启用 HTTPS 回源",
        site.hostname
      )));
    }
    let scheme = if https { "https" } else { "http" };
    let origin_request: BTreeMap<_, _> = [
      (
        "noTLSVerify",
        route
          .no_tls_verify
          .or(base.no_tls_verify)
          .map(serde_json::Value::from),
      ),
      ("http2Origin", http2_origin.map(serde_json::Value::from)),
      (
        "httpHostHeader",
        route
          .http_host_header
          .as_ref()
          .or(base.http_host_header.as_ref())
          .map(|host| serde_json::Value::from(host.as_str())),
      ),
      (
        "originServerName",
        route
          .origin_server_name
          .as_ref()
          .or(base.origin_server_name.as_ref())
          .map(|host| serde_json::Value::from(host.as_str())),
      ),
      (
        "connectTimeout",
        route
          .connect_timeout_secs
          .or(base.connect_timeout_secs)
          .map(serde_json::Value::from),
      ),
      (
        "tlsTimeout",
        route
          .tls_timeout_secs
          .or(base.tls_timeout_secs)
          .map(serde_json::Value::from),
      ),
      (
        "keepAliveTimeout",
        route
          .keep_alive_timeout_secs
          .or(base.keep_alive_timeout_secs)
          .map(serde_json::Value::from),
      ),
    ]
    .into_iter()
    .filter_map(|(key, value)| {
      value.map(|value| (key.to_owned(), value))
    })
    .collect();
    let mut paths: Vec<_> = site.paths.iter().collect();
    paths.sort_by_key(|p| render::path_specificity_key(&p.path));
    for path in paths {
      let pattern = path_regex_pattern(&path.path);
      let mut origin_request = origin_request.clone();
      if let Some(host) = &path.upstream_host {
        origin_request
          .insert("httpHostHeader".into(), host.as_str().into());
      }
      rules.push(TunnelRule {
        hostname: hostname.clone(),
        path: Some(pattern),
        service: format!("{scheme}://{}", path.upstream),
        origin_request,
      });
    }
    rules.push(TunnelRule {
      hostname,
      path: None,
      service: format!("{scheme}://{}", site.upstream),
      origin_request,
    });
  }
  Ok(rules)
}

pub(crate) fn ready<'a>(
  snap: &'a Snapshot,
  gateway: &str,
  spec: &wharf_api_types::spec::GatewaySpec,
) -> Option<&'a db::TunnelRow> {
  snap.tunnels.get(gateway).filter(|t| {
    spec.kind == wharf_api_types::spec::GatewayKind::CloudflareTunnel
      && spec.account.as_deref() == Some(t.account.as_str())
      && !t.config_hash.is_empty()
  })
}

pub(crate) async fn switch_existing_rules(
  snap: &Snapshot,
  gateway: &str,
  render: &snapshot::GatewayRender,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let row = ready(snap, gateway, &snap.world.gateways[gateway].spec)
    .ok_or_else(|| {
      ApiError::invalid("控制面隧道尚未部署，请先应用网关计划")
    })?;
  let provider =
    snapshot::tunnel_provider(account(snap, &row.account)?)?;
  let tunnel = TunnelRef {
    scope: row.scope.clone(),
    id: row.tunnel_id.clone(),
  };
  match call_checked(
    cancel,
    "切换控制面隧道入口规则",
    provider.put_rules(&tunnel, &render.tunnel_rules),
  )
  .await?
  {
    ProviderOutcome::Ok(()) => Ok(()),
    ProviderOutcome::NotFound(_) => Err(
      ApiError::new(
        ErrorCode::NotFound,
        format!("Cloudflare 上找不到网关 {gateway} 的隧道"),
      )
      .with_hint("远端隧道可能已被删除，请重新执行 wharf plan && wharf apply 重建")
      .suggest("wharf plan"),
    ),
  }
}

fn account<'a>(
  snap: &'a Snapshot,
  name: &str,
) -> Result<&'a db::AccountRow, ApiError> {
  snap
    .accounts
    .iter()
    .find(|a| a.name == name)
    .ok_or_else(|| {
      ApiError::invalid(format!("厂商账号 {name} 不存在"))
        .suggest("wharf ops account list")
    })
}

async fn call<T>(
  cancel: &CancellationToken,
  what: &str,
  fut: impl std::future::Future<
    Output = Result<T, wharf_providers::ProviderError>,
  >,
) -> Result<T, ApiError> {
  cancellable(cancel, snapshot::with_timeout(what, fut)).await
}

enum ProviderOutcome<T> {
  Ok(T),
  NotFound(wharf_providers::ProviderError),
}

async fn call_checked<T>(
  cancel: &CancellationToken,
  what: &str,
  fut: impl std::future::Future<
    Output = Result<T, wharf_providers::ProviderError>,
  >,
) -> Result<ProviderOutcome<T>, ApiError> {
  call(cancel, what, async move {
    match fut.await {
      Ok(v) => Ok(ProviderOutcome::Ok(v)),
      Err(e) if e.is_not_found() => Ok(ProviderOutcome::NotFound(e)),
      Err(e) => Err(e),
    }
  })
  .await
}

async fn find_or_create_tunnel(
  state: &AppState,
  snap: &Snapshot,
  provider: &dyn TunnelProvider,
  gateway: &str,
  account_name: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<TunnelRef, ApiError> {
  let name = tunnel_name(gateway);
  let found = call(cancel, "查找隧道", provider.find(&name)).await?;
  let tunnel = match found {
    Some(t) => {
      progress(format!("找到已有的隧道 {name}"));
      t
    }
    None => {
      progress(format!("创建隧道 {name}"));
      call(cancel, "创建隧道", provider.create(&name)).await?
    }
  };
  let values = (
    gateway.to_string(),
    account_name.to_string(),
    tunnel.scope.clone(),
    tunnel.id.clone(),
  );
  let previous = snap
    .tunnels
    .get(gateway)
    .filter(|old| {
      !snap.pending.tunnel_deletes.iter().any(|p| {
        p.account == old.account && p.tunnel_id == old.tunnel_id
      })
    })
    .cloned();
  state
    .db
    .call(move |c| {
      let (gateway, account, scope, id) = values;
      let tx = c.transaction().map_err(sql_err)?;
      if let Some(old) = previous.filter(|p| p.account != account) {
        crate::pending::put_tunnel_delete(
          &tx,
          ("", ""),
          &crate::pending::TunnelDeletePayload {
            gateway: gateway.clone(),
            account: old.account,
            scope: old.scope,
            tunnel_id: old.tunnel_id,
          },
        )?;
      }
      crate::pending::clear(
        &tx,
        "tunnel_delete",
        &format!("{account}:{id}"),
      )?;
      tx.execute(
        "INSERT INTO tunnels (gateway, account, scope, tunnel_id, config_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, '', ?5)
         ON CONFLICT (gateway) DO UPDATE SET account = excluded.account, scope = excluded.scope,
           tunnel_id = excluded.tunnel_id, config_hash = ''",
        params![gateway, account, scope, id, now_ms()],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)
    })
    .await?;
  Ok(tunnel)
}

/// 找到这个网关的隧道：先看控制面的记录，再按名字到厂商那边找，都没有就创建。
/// 返回 `(隧道引用, 是否来自本地缓存)`。
async fn ensure_tunnel(
  state: &AppState,
  snap: &Snapshot,
  provider: &dyn TunnelProvider,
  gateway: &str,
  account_name: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(TunnelRef, bool), ApiError> {
  if let Some(row) = snap
    .tunnels
    .get(gateway)
    .filter(|row| row.account == account_name)
  {
    return Ok((
      TunnelRef {
        scope: row.scope.clone(),
        id: row.tunnel_id.clone(),
      },
      true,
    ));
  }
  let tunnel = find_or_create_tunnel(
    state,
    snap,
    provider,
    gateway,
    account_name,
    progress,
    cancel,
  )
  .await?;
  Ok((tunnel, false))
}

#[allow(clippy::too_many_arguments)]
async fn sync_tunnel_rules_and_token(
  state: &AppState,
  snap: &Snapshot,
  provider: &dyn TunnelProvider,
  gateway: &str,
  account_name: &str,
  rules: &[TunnelRule],
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(TunnelRef, String), ApiError> {
  let (mut tunnel, mut from_cache) = ensure_tunnel(
    state,
    snap,
    provider,
    gateway,
    account_name,
    progress,
    cancel,
  )
  .await?;
  loop {
    progress(format!("写入隧道入口规则（{} 条）", rules.len()));
    for rule in rules {
      let host = rule.hostname.as_deref().unwrap_or("*");
      let path = rule.path.as_deref().unwrap_or("");
      progress(format!("  {host} {path} → {}", rule.service));
    }
    let missing_err = match call_checked(
      cancel,
      "写入隧道入口规则",
      provider.put_rules(&tunnel, rules),
    )
    .await?
    {
      ProviderOutcome::Ok(()) => match call_checked(
        cancel,
        "读取隧道连接器 token",
        provider.token(&tunnel),
      )
      .await?
      {
        ProviderOutcome::Ok(token) => return Ok((tunnel, token)),
        ProviderOutcome::NotFound(e) => e,
      },
      ProviderOutcome::NotFound(e) => e,
    };
    if !from_cache {
      return Err(snapshot::provider_error(missing_err));
    }
    progress(format!(
      "远端隧道 {} 已不存在，清理旧映射并重新创建",
      tunnel.id
    ));
    let stale_gw = gateway.to_string();
    let stale_id = tunnel.id.clone();
    state
      .db
      .call(move |c| {
        c.execute(
          "DELETE FROM tunnels WHERE gateway = ?1 AND tunnel_id = ?2",
          params![stale_gw, stale_id],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await?;
    tunnel = find_or_create_tunnel(
      state,
      snap,
      provider,
      gateway,
      account_name,
      progress,
      cancel,
    )
    .await?;
    from_cache = false;
  }
}

#[allow(clippy::too_many_arguments)]
async fn wait_healthy(
  provider: &dyn TunnelProvider,
  tunnel: &TunnelRef,
  gateway: &str,
  changing_account: bool,
  wait_limit: Duration,
  poll_interval: Duration,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let deadline = tokio::time::Instant::now() + wait_limit;
  let mut last_status: Option<String> = None;
  loop {
    let polled = tokio::select! {
      () = cancel.cancelled() => {
        return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
      }
      r = tokio::time::timeout(
        Duration::from_secs(90),
        provider.status(tunnel),
      ) => r,
    };
    let last_err = match polled {
      Ok(Ok(status)) => {
        if status == "healthy" {
          progress("隧道已连接（healthy）".into());
          return Ok(());
        }
        last_status = Some(status);
        None
      }
      Ok(Err(e)) if !e.retryable => {
        return Err(snapshot::provider_error(e));
      }
      Ok(Err(e)) => Some(e.message),
      Err(_) => Some("读取隧道状态超时".into()),
    };
    if tokio::time::Instant::now() > deadline {
      if changing_account {
        return Err(
          ApiError::new(
            ErrorCode::AgentFailed,
            format!("网关 {gateway} 的新隧道尚未连接，暂缓切换 DNS"),
          )
          .suggest("wharf plan"),
        );
      }
      match (&last_status, last_err.as_deref()) {
        (None, Some(err)) => progress(format!(
          "提醒：读取隧道状态多次失败（{err}），cloudflared 可能尚未就绪，查看 wharf gateway logs {gateway}"
        )),
        (status, _) => progress(format!(
          "提醒：隧道状态是 {}，cloudflared 可能连不上 Cloudflare，查看 wharf gateway logs {gateway}",
          status.as_deref().unwrap_or("未知")
        )),
      }
      return Ok(());
    }
    tokio::select! {
      () = cancel.cancelled() => {
        return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
      }
      () = tokio::time::sleep(poll_interval) => {}
    }
  }
}

pub async fn sync(
  state: &AppState,
  snap: &Snapshot,
  gateway: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let world = &snap.world;
  let gw = &world.gateways[gateway].spec;
  let account_name = gw.account.as_deref().ok_or_else(|| {
    ApiError::invalid(format!("网关 {gateway} 没有指定厂商账号"))
  })?;
  let provider =
    snapshot::tunnel_provider(account(snap, account_name)?)?;
  let net = snap.net(world);
  let r = snapshot::gateway_render(world, &net, gateway)?;
  let (tunnel, token) = sync_tunnel_rules_and_token(
    state,
    snap,
    provider.as_ref(),
    gateway,
    account_name,
    &r.tunnel_rules,
    &progress,
    cancel,
  )
  .await?;
  let compose = render::tunnel_compose(gateway, gw, Some(&token));
  let server = &gw.server;
  let result: ProjectUpResult = state
    .hub
    .call(
      server,
      AgentOp::ProjectUp(ProjectUp {
        image_pull_mode: None,
        local_images: Default::default(),
        project: gateway_project(gateway),
        compose,
        hash: r.compose_hash.clone(),
        pull: snap.pull_policy(&world.servers[server])?,
        pull_missing_only: false,
        retire: None,
        rollback: true,
        pins: Default::default(),
        expected_images: Default::default(),
        no_start: false,
        trial: None,
        start_timeout_secs: None,
        readiness: None,
        init: None,
        networks: Default::default(),
        project_env: None,
        host_binds: Vec::new(),
        volume_owners: Default::default(),
        project_files: Vec::new(),
        workload_egress: false,
        refresh_files_from: None,
      }),
      CONNECTOR_TIMEOUT,
      Some(progress.clone()),
      cancel,
    )
    .await?;
  if result.containers.iter().any(|c| c.state != "running")
    || result.containers.is_empty()
  {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("网关 {gateway} 的 cloudflared 没有运行起来"),
      )
      .suggest(format!("wharf gateway logs {gateway}")),
    );
  }

  let changing_account = snap
    .pending
    .tunnel_deletes
    .iter()
    .any(|p| p.gateway == gateway)
    || snap
      .tunnels
      .get(gateway)
      .is_some_and(|t| t.account != account_name);
  // 换账号时，只有新连接器可用才能切 DNS 并删旧隧道。
  wait_healthy(
    provider.as_ref(),
    &tunnel,
    gateway,
    changing_account,
    HEALTHY_WAIT,
    Duration::from_secs(3),
    &progress,
    cancel,
  )
  .await?;
  let (g, hash) = (gateway.to_string(), r.config_hash.clone());
  state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE tunnels SET config_hash = ?1 WHERE gateway = ?2",
        params![hash, g],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await?;

  Ok(())
}

pub async fn destroy_ref(
  snap: &Snapshot,
  account_name: &str,
  scope: &str,
  id: &str,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let provider =
    snapshot::tunnel_provider(account(snap, account_name)?)?;
  let tunnel = TunnelRef {
    scope: scope.into(),
    id: id.into(),
  };
  call(cancel, "删除隧道", provider.delete(&tunnel)).await
}

/// 网关删除后删掉它的隧道。控制面没有记录时什么也不做。
pub async fn destroy(
  state: &AppState,
  snap: &Snapshot,
  gateway: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let Some(row) = snap.tunnels.get(gateway) else {
    return Ok(());
  };
  progress(format!("删除隧道 {}", tunnel_name(gateway)));
  destroy_ref(snap, &row.account, &row.scope, &row.tunnel_id, cancel)
    .await?;
  let g = gateway.to_string();
  state
    .db
    .call(move |c| {
      c.execute("DELETE FROM tunnels WHERE gateway = ?1", params![g])
        .map_err(sql_err)?;
      Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
  use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
  };
  use wharf_providers::{
    BoxFut, DnsRecordSpec, DnsRecordType, ProviderError, error::code,
  };

  use super::*;

  struct MockTunnel {
    stale_id: String,
    new_id: String,
    status_calls: AtomicU32,
  }

  impl TunnelProvider for MockTunnel {
    fn find<'a>(
      &'a self,
      _name: &'a str,
    ) -> BoxFut<'a, Option<TunnelRef>> {
      Box::pin(async { Ok(None) })
    }

    fn create<'a>(&'a self, _name: &'a str) -> BoxFut<'a, TunnelRef> {
      let id = self.new_id.clone();
      Box::pin(async move {
        Ok(TunnelRef {
          scope: "acc1".into(),
          id,
        })
      })
    }

    fn put_rules<'a>(
      &'a self,
      tunnel: &'a TunnelRef,
      _rules: &'a [TunnelRule],
    ) -> BoxFut<'a, ()> {
      let stale = tunnel.id == self.stale_id;
      Box::pin(async move {
        if stale {
          Err(
            ProviderError::new(code::PROVIDER_REJECTED, "找不到")
              .with_detail("HTTP 404 on PUT /configurations"),
          )
        } else {
          Ok(())
        }
      })
    }

    fn get_rules<'a>(
      &'a self,
      _tunnel: &'a TunnelRef,
    ) -> BoxFut<'a, Option<Vec<TunnelRule>>> {
      Box::pin(async { Ok(Some(vec![])) })
    }

    fn token<'a>(
      &'a self,
      tunnel: &'a TunnelRef,
    ) -> BoxFut<'a, String> {
      let id = tunnel.id.clone();
      Box::pin(async move { Ok(format!("tok-{id}")) })
    }

    fn status<'a>(
      &'a self,
      _tunnel: &'a TunnelRef,
    ) -> BoxFut<'a, String> {
      let call = self.status_calls.fetch_add(1, Ordering::SeqCst);
      Box::pin(async move {
        match call {
          0 => Err(
            ProviderError::new(
              code::PROVIDER_UNAVAILABLE,
              "临时不可用",
            )
            .retryable(),
          ),
          1 => Ok("inactive".into()),
          _ => Ok("healthy".into()),
        }
      })
    }

    fn delete<'a>(
      &'a self,
      _tunnel: &'a TunnelRef,
    ) -> BoxFut<'a, ()> {
      Box::pin(async { Ok(()) })
    }

    fn dns_target(&self, tunnel: &TunnelRef) -> DnsRecordSpec {
      DnsRecordSpec {
        record_type: DnsRecordType::CNAME,
        content: format!("{}.cfargotunnel.com", tunnel.id),
        ttl: 1,
        proxied: true,
        priority: None,
        weight: None,
        port: None,
      }
    }
  }

  #[tokio::test]
  async fn tunnel_sync_recovers_from_404_and_retries_transient_status()
   {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        c.execute(
          "INSERT INTO tunnels (gateway, account, scope, tunnel_id, config_hash, created_at)
           VALUES ('gw', 'cf', 'acc1', 'stale-tun', 'h1', 1)",
          [],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let mock = MockTunnel {
      stale_id: "stale-tun".into(),
      new_id: "fresh-tun".into(),
      status_calls: AtomicU32::new(0),
    };
    let progress: ProgressFn = Arc::new(|_| {});
    let cancel = CancellationToken::new();

    // 1. 缓存隧道 404 时清旧映射并自动重建，返回新隧道和 token。
    let (tunnel, token) = sync_tunnel_rules_and_token(
      &state,
      &snap,
      &mock,
      "gw",
      "cf",
      &[TunnelRule {
        hostname: Some("a.example.test".into()),
        service: "http://127.0.0.1:20000".into(),
        ..Default::default()
      }],
      &progress,
      &cancel,
    )
    .await
    .unwrap();
    assert_eq!(tunnel.id, "fresh-tun");
    assert_eq!(token, "tok-fresh-tun");
    let reloaded = snapshot::load(&state.db).await.unwrap();
    assert_eq!(reloaded.tunnels["gw"].tunnel_id, "fresh-tun");

    // 2. wait_healthy 重试可重试瞬态错直到 healthy。
    wait_healthy(
      &mock,
      &tunnel,
      "gw",
      true,
      Duration::from_secs(2),
      Duration::from_millis(5),
      &progress,
      &cancel,
    )
    .await
    .unwrap();
    assert_eq!(mock.status_calls.load(Ordering::SeqCst), 3);
  }
}
