//! 发布验收的门禁生效校验与 HTTPS 穿透验证。

use std::{
  net::IpAddr,
  time::{Duration, Instant},
};

use chrono::Utc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  agent::GatewayProbeResult,
  spec::{GatewayKind, GatewaySpec, RouteSpec, SsoMode},
  verify::{VerifyItem, VerifyItemStatus},
};

use crate::{
  render::Net, snapshot::Snapshot, state::AppState, views::LiveMap,
  world::gateway_project,
};

use super::{
  http::{
    HttpProbeInput, ProbeCallError, ProbeClients, elapsed_ms,
    make_item, remaining, send_http_probe,
  },
  service::check_service_local_liveness,
};

const CHECK_ENTRY_CAP: Duration = Duration::from_secs(10);

pub(super) struct RouteHttpCtx<'a> {
  pub(super) state: &'a AppState,
  pub(super) snap: &'a Snapshot,
  pub(super) net: &'a Net,
  pub(super) clients: &'a ProbeClients,
  pub(super) live: &'a LiveMap,
  pub(super) host: &'a str,
  pub(super) probe_host: &'a str,
  pub(super) base_url: &'a str,
  pub(super) spec: &'a RouteSpec,
  pub(super) gateway: Option<(&'a str, &'a GatewaySpec)>,
  pub(super) safe_ips: &'a [IpAddr],
  pub(super) allowed_gateway_ips: &'a [IpAddr],
  pub(super) via_cloudflare: bool,
  pub(super) can_direct_probe: bool,
  pub(super) is_internal_tls: bool,
  pub(super) is_auto_tls: bool,
  pub(super) use_egress: bool,
  pub(super) has_wharf_gate: bool,
  pub(super) has_basic_auth: bool,
  pub(super) has_allow_ips: bool,
  pub(super) blocks_get: bool,
  pub(super) http_layer: &'a str,
  pub(super) backing_service: Option<&'a str>,
}

pub(super) async fn verify_route_gate_and_https(
  ctx: &RouteHttpCtx<'_>,
  probe_backend_on_basic_auth: bool,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  let root_url = format!("{}/", ctx.base_url.trim_end_matches('/'));

  if ctx.spec.redirect.is_some() {
    items.push(make_item(
      "gate",
      ctx.host,
      VerifyItemStatus::Skip,
      "跳转路由不适用门禁",
      None,
    ));
    match send_http_probe(
      ctx.clients,
      HttpProbeInput {
        registered_host: ctx.probe_host,
        url: &root_url,
        resolved_ips: Some(ctx.safe_ips),
        allowed_gateway_ips: ctx.allowed_gateway_ips,
        via_cloudflare: ctx.via_cloudflare,
        internal_tls: ctx.is_internal_tls,
        auto_tls: ctx.is_auto_tls,
        use_egress: ctx.use_egress,
        check_gate: false,
        cookie: None,
        keyword: None,
      },
      deadline,
      cancel,
    )
    .await
    {
      Ok(info) => {
        let expired =
          info.cert_expires.is_some_and(|e| e <= Utc::now());
        let (status, detail) = if expired {
          (VerifyItemStatus::Fail, "HTTPS 证书已过期".to_string())
        } else if matches!(info.status, 301 | 302 | 307 | 308) {
          (
            VerifyItemStatus::Pass,
            format!(
              "HTTP {}（已返回跳转，未跟随外部目标）",
              info.status
            ),
          )
        } else {
          (
            VerifyItemStatus::Fail,
            format!(
              "跳转路由未返回跳转状态码（HTTP {}）",
              info.status
            ),
          )
        };
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          status,
          detail,
          Some(info.elapsed_ms),
        ));
      }
      Err(ProbeCallError::Failed(msg)) => items.push(make_item(
        ctx.http_layer,
        ctx.base_url,
        VerifyItemStatus::Fail,
        msg,
        None,
      )),
      Err(other) => return Err(other),
    }
    return Ok(());
  }

  if ctx.has_wharf_gate {
    return verify_wharf_gated_route(
      ctx, &root_url, items, deadline, cancel,
    )
    .await;
  }

  verify_ungated_or_basic_auth_route(
    ctx,
    &root_url,
    probe_backend_on_basic_auth,
    items,
    deadline,
    cancel,
  )
  .await
}

enum EntryProbe {
  Result(GatewayProbeResult),
  TimedOut(String),
}

async fn run_check_entry_bounded(
  ctx: &RouteHttpCtx<'_>,
  gw_name: &str,
  gw: &GatewaySpec,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<EntryProbe, ProbeCallError> {
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = CHECK_ENTRY_CAP.min(rem);
  let project = ctx
    .live
    .get(&gw.server)
    .and_then(|res| res.as_ref().ok())
    .and_then(|map| map.get(&gateway_project(gw_name)));
  let step_cancel = cancel.child_token();
  let _drop_cancel = step_cancel.clone().drop_guard();
  tokio::select! {
    biased;
    _ = cancel.cancelled() => Err(ProbeCallError::Cancelled),
    res = tokio::time::timeout(
      cap,
      crate::gateway_probe::check_entry(
        ctx.state,
        ctx.snap,
        ctx.net,
        (ctx.host, ctx.spec, gw_name),
        project,
        &step_cancel,
      ),
    ) => match res {
      Ok(entry) => Ok(EntryProbe::Result(entry)),
      Err(_) if remaining(deadline).is_none() => {
        Err(ProbeCallError::TimedOut)
      }
      Err(_) => Ok(EntryProbe::TimedOut("网关本机穿透探测超时".into())),
    },
  }
}

async fn try_local_liveness(
  ctx: &RouteHttpCtx<'_>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<Option<(bool, String)>, ProbeCallError> {
  let Some(svc) = ctx.backing_service else {
    return Ok(None);
  };
  let Some(row) = ctx.snap.world.services.get(svc) else {
    return Ok(None);
  };
  if row.spec.stopped {
    return Ok(None);
  }
  check_service_local_liveness(
    ctx.state,
    ctx.snap,
    svc,
    row,
    ctx.snap.world.route_port(ctx.spec),
    deadline,
    cancel,
  )
  .await
}

async fn verify_gated_backend_via_gateway_or_local(
  ctx: &RouteHttpCtx<'_>,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  let started = Instant::now();
  // cf_origin_only 路由在网关侧仅能做上游 TCP 探测，托管服务优先经本机端口验证 HTTP 状态。
  if ctx.spec.cf_origin_only
    && let Some((ok, detail)) =
      try_local_liveness(ctx, deadline, cancel).await?
  {
    if ok {
      items.push(make_item(
        ctx.http_layer,
        ctx.base_url,
        VerifyItemStatus::Pass,
        format!("已由服务本机端口验证门禁后后端（{detail}）"),
        Some(elapsed_ms(started)),
      ));
      return Ok(());
    }
    if !detail.contains("agent 离线") {
      items.push(make_item(
        ctx.http_layer,
        ctx.base_url,
        VerifyItemStatus::Fail,
        format!("门禁后后端本机端口异常：{detail}"),
        Some(elapsed_ms(started)),
      ));
      return Ok(());
    }
  }

  let can_gateway_probe = ctx.gateway.is_some_and(|(_, gw)| {
    ctx.state.hub.is_online(&gw.server)
      && (gw.kind != GatewayKind::Caddy
        || ctx.state.hub.supports_gateway_probe(&gw.server))
  });
  if can_gateway_probe && let Some((gw_name, gw)) = ctx.gateway {
    match run_check_entry_bounded(ctx, gw_name, gw, deadline, cancel)
      .await?
    {
      EntryProbe::Result(entry) if entry.cert_pending => {
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          VerifyItemStatus::Fail,
          format!("证书待签发，HTTPS 还不可用（{}）", entry.detail),
          Some(elapsed_ms(started)),
        ));
        return Ok(());
      }
      EntryProbe::Result(entry) => {
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          if entry.ok {
            VerifyItemStatus::Pass
          } else {
            VerifyItemStatus::Fail
          },
          if entry.ok {
            format!("已由网关本机验证门禁后后端（{}）", entry.detail)
          } else {
            format!(
              "网关本机穿透门禁失败：{}（避免门禁重定向掩盖后端故障）",
              entry.detail
            )
          },
          Some(elapsed_ms(started)),
        ));
        return Ok(());
      }
      EntryProbe::TimedOut(timeout_msg) => {
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          VerifyItemStatus::Fail,
          format!("{timeout_msg}，无法验证门禁后的服务"),
          Some(elapsed_ms(started)),
        ));
        return Ok(());
      }
    }
  }

  if !ctx.spec.cf_origin_only
    && let Some((ok, detail)) =
      try_local_liveness(ctx, deadline, cancel).await?
  {
    items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      if ok {
        VerifyItemStatus::Pass
      } else {
        VerifyItemStatus::Fail
      },
      if ok {
        format!("已由服务本机端口验证门禁后后端（{detail}）")
      } else {
        format!("无法验证门禁后的服务：{detail}")
      },
      Some(elapsed_ms(started)),
    ));
    return Ok(());
  }

  items.push(make_item(
    ctx.http_layer,
    ctx.base_url,
    VerifyItemStatus::Fail,
    "无法验证门禁后的服务",
    Some(elapsed_ms(started)),
  ));
  Ok(())
}

async fn verify_wharf_gated_route(
  ctx: &RouteHttpCtx<'_>,
  root_url: &str,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  match send_http_probe(
    ctx.clients,
    HttpProbeInput {
      registered_host: ctx.probe_host,
      url: root_url,
      resolved_ips: Some(ctx.safe_ips),
      allowed_gateway_ips: ctx.allowed_gateway_ips,
      via_cloudflare: ctx.via_cloudflare,
      internal_tls: ctx.is_internal_tls,
      auto_tls: ctx.is_auto_tls,
      use_egress: ctx.use_egress,
      check_gate: true,
      cookie: None,
      keyword: None,
    },
    deadline,
    cancel,
  )
  .await
  {
    Ok(info) => {
      let (status, detail) = if ctx.has_allow_ips
        && info.status == 403
      {
        (
          VerifyItemStatus::Fail,
          "来源 IP 白名单返回 HTTP 403，无法验证门禁是否生效（无法判断不能算通过）"
            .to_string(),
        )
      } else if info.gate_rejected {
        (
          VerifyItemStatus::Pass,
          format!(
            "门禁已按配置生效：未登录访问被拦截（HTTP {}）",
            info.status
          ),
        )
      } else if info.status >= 500 {
        (
          VerifyItemStatus::Fail,
          format!(
            "门禁探测返回 HTTP {}，网关或门禁异常",
            info.status
          ),
        )
      } else {
        (
          VerifyItemStatus::Fail,
          format!(
            "门禁未按配置生效：未登录访问返回 HTTP {}，未被门禁拦截",
            info.status
          ),
        )
      };
      items.push(make_item(
        "gate",
        ctx.host,
        status,
        detail,
        Some(info.elapsed_ms),
      ));
    }
    Err(ProbeCallError::Failed(msg)) => items.push(make_item(
      "gate",
      ctx.host,
      VerifyItemStatus::Fail,
      format!("门禁检查失败：{msg}"),
      None,
    )),
    Err(other) => return Err(other),
  }

  if !ctx.can_direct_probe {
    return verify_gated_backend_via_gateway_or_local(
      ctx, items, deadline, cancel,
    )
    .await;
  }

  let Some(cookie) =
    crate::gate::probe_cookie(&ctx.state.db, ctx.probe_host).await
  else {
    items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      VerifyItemStatus::Fail,
      "无法签发门禁探测凭证，无法验证门禁后的服务",
      None,
    ));
    return Ok(());
  };
  match send_http_probe(
    ctx.clients,
    HttpProbeInput {
      registered_host: ctx.probe_host,
      url: root_url,
      resolved_ips: Some(ctx.safe_ips),
      allowed_gateway_ips: ctx.allowed_gateway_ips,
      via_cloudflare: ctx.via_cloudflare,
      internal_tls: false,
      auto_tls: ctx.is_auto_tls,
      use_egress: false,
      check_gate: true,
      cookie: Some(cookie),
      keyword: None,
    },
    deadline,
    cancel,
  )
  .await
  {
    Ok(info) => {
      if ctx.has_allow_ips && info.status == 403 {
        return verify_gated_backend_via_gateway_or_local(
          ctx, items, deadline, cancel,
        )
        .await;
      }
      let expired =
        info.cert_expires.is_some_and(|e| e <= Utc::now());
      let is_header_sso = ctx
        .spec
        .sso
        .as_ref()
        .is_some_and(|s| s.mode == SsoMode::Header);
      let (status, detail) = if expired {
        (VerifyItemStatus::Fail, "HTTPS 证书已过期".to_string())
      } else if info.gate_rejected {
        (
          VerifyItemStatus::Fail,
          format!(
            "门禁未放行探针（HTTP {} 重定向/拒绝），无法穿透门禁验证后端，防止门禁重定向掩盖后端故障",
            info.status
          ),
        )
      } else if info.status >= 500 {
        let suffix = if matches!(info.status, 502 | 504) {
          "：网关连不上上游"
        } else {
          ""
        };
        (
          VerifyItemStatus::Fail,
          format!(
            "已穿过门禁，但后端返回 HTTP {}{suffix}",
            info.status
          ),
        )
      } else if ctx.blocks_get && info.status == 405 {
        (
          VerifyItemStatus::Pass,
          "HTTP 405（已限制允许的 HTTP 方法）".to_string(),
        )
      } else if is_header_sso && matches!(info.status, 401 | 403) {
        (
          VerifyItemStatus::Pass,
          format!(
            "HTTP {}（已穿过门禁，后端存活但拒识探针用户）",
            info.status
          ),
        )
      } else {
        (
          VerifyItemStatus::Pass,
          format!("HTTP {}（已穿过门禁）", info.status),
        )
      };
      items.push(make_item(
        ctx.http_layer,
        ctx.base_url,
        status,
        detail,
        Some(info.elapsed_ms),
      ));
    }
    Err(ProbeCallError::Failed(msg)) => items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      VerifyItemStatus::Fail,
      msg,
      None,
    )),
    Err(other) => return Err(other),
  }
  Ok(())
}

async fn verify_backend_on_allow_ips_403(
  ctx: &RouteHttpCtx<'_>,
  expired: bool,
  elapsed: u64,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  if expired {
    items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      VerifyItemStatus::Fail,
      "HTTPS 证书已过期",
      Some(elapsed),
    ));
    return Ok(());
  }
  if let Some((ok, detail)) =
    try_local_liveness(ctx, deadline, cancel).await?
  {
    items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      if ok {
        VerifyItemStatus::Pass
      } else {
        VerifyItemStatus::Fail
      },
      if ok {
        format!(
          "来源 IP 白名单返回 HTTP 403，已由服务本机端口验证后端（{detail}）"
        )
      } else {
        format!(
          "来源 IP 白名单返回 HTTP 403，且服务本机端口异常：{detail}"
        )
      },
      Some(elapsed),
    ));
    return Ok(());
  }
  items.push(make_item(
    ctx.http_layer,
    ctx.base_url,
    VerifyItemStatus::Fail,
    "来源 IP 白名单返回 HTTP 403，无法验证后端服务是否正常（无法判断不能算通过）",
    Some(elapsed),
  ));
  Ok(())
}

async fn verify_ungated_or_basic_auth_route(
  ctx: &RouteHttpCtx<'_>,
  root_url: &str,
  probe_backend_on_basic_auth: bool,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  match send_http_probe(
    ctx.clients,
    HttpProbeInput {
      registered_host: ctx.probe_host,
      url: root_url,
      resolved_ips: Some(ctx.safe_ips),
      allowed_gateway_ips: ctx.allowed_gateway_ips,
      via_cloudflare: ctx.via_cloudflare,
      internal_tls: ctx.is_internal_tls,
      auto_tls: ctx.is_auto_tls,
      use_egress: ctx.use_egress,
      check_gate: true,
      cookie: None,
      keyword: None,
    },
    deadline,
    cancel,
  )
  .await
  {
    Ok(info) => {
      let expired =
        info.cert_expires.is_some_and(|e| e <= Utc::now());
      if ctx.has_basic_auth {
        let (g_status, g_detail) = if info.status == 401 {
          (
            VerifyItemStatus::Pass,
            "Basic Auth 门禁已生效（HTTP 401）".to_string(),
          )
        } else if ctx.has_allow_ips && info.status == 403 {
          (
            VerifyItemStatus::Fail,
            "来源 IP 白名单返回 HTTP 403，无法验证 Basic Auth 门禁是否生效（无法判断不能算通过）"
              .to_string(),
          )
        } else {
          (
            VerifyItemStatus::Fail,
            format!(
              "Basic Auth 门禁未按配置生效：未认证请求返回 HTTP {}",
              info.status
            ),
          )
        };
        items.push(make_item(
          "gate",
          ctx.host,
          g_status,
          g_detail,
          Some(info.elapsed_ms),
        ));
        if ctx.has_allow_ips && info.status == 403 {
          return verify_backend_on_allow_ips_403(
            ctx,
            expired,
            info.elapsed_ms,
            items,
            deadline,
            cancel,
          )
          .await;
        }
        let (mut h_status, mut h_detail) = if expired {
          (VerifyItemStatus::Fail, "HTTPS 证书已过期".to_string())
        } else if info.status >= 500 {
          (VerifyItemStatus::Fail, format!("HTTP {}", info.status))
        } else {
          (VerifyItemStatus::Pass, format!("HTTP {}", info.status))
        };
        if h_status == VerifyItemStatus::Pass
          && probe_backend_on_basic_auth
          && let Some((ok, detail)) =
            try_local_liveness(ctx, deadline, cancel).await?
        {
          if ok {
            h_detail
              .push_str(&format!("（且服务本机端口 {detail}）"));
          } else {
            h_status = VerifyItemStatus::Fail;
            h_detail = format!(
              "Basic Auth 返回 HTTP {}，但服务本机端口异常：{detail}",
              info.status
            );
          }
        }
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          h_status,
          h_detail,
          Some(info.elapsed_ms),
        ));
      } else if info.gate_rejected {
        items.push(make_item(
          "gate",
          ctx.host,
          VerifyItemStatus::Fail,
          format!(
            "未配置门禁但收到门禁拦截响应（HTTP {}），请检查网关配置是否漂移",
            info.status
          ),
          Some(info.elapsed_ms),
        ));
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          VerifyItemStatus::Fail,
          format!(
            "收到未预期的门禁拦截（HTTP {}），无法确认后端响应",
            info.status
          ),
          Some(info.elapsed_ms),
        ));
      } else {
        let g_detail =
          if ctx.spec.sso.as_ref().is_some_and(|s| s.public) {
            "公开站点（sso.public = true），未启用入口门禁"
          } else if ctx.has_allow_ips && info.status == 403 {
            "未配置门禁（来源 IP 白名单返回 HTTP 403）"
          } else {
            "未配置门禁"
          };
        items.push(make_item(
          "gate",
          ctx.host,
          VerifyItemStatus::Skip,
          g_detail,
          None,
        ));
        if ctx.has_allow_ips && info.status == 403 {
          return verify_backend_on_allow_ips_403(
            ctx,
            expired,
            info.elapsed_ms,
            items,
            deadline,
            cancel,
          )
          .await;
        }
        let (status, mut detail) = if expired {
          (VerifyItemStatus::Fail, "HTTPS 证书已过期".to_string())
        } else if info.status >= 500 {
          let suffix = if matches!(info.status, 502 | 504) {
            "：网关连不上上游"
          } else {
            ""
          };
          (
            VerifyItemStatus::Fail,
            format!("HTTP {}{suffix}", info.status),
          )
        } else if ctx.blocks_get && info.status == 405 {
          (
            VerifyItemStatus::Pass,
            "HTTP 405（已限制允许的 HTTP 方法）".to_string(),
          )
        } else {
          (VerifyItemStatus::Pass, format!("HTTP {}", info.status))
        };
        if ctx.is_internal_tls {
          detail.push_str("（自签证书）");
        }
        if let Some(via) = &info.via_egress {
          detail.push_str(&format!("（经 {via} 出口）"));
        }
        items.push(make_item(
          ctx.http_layer,
          ctx.base_url,
          status,
          detail,
          Some(info.elapsed_ms),
        ));
      }
    }
    Err(ProbeCallError::Failed(msg)) => {
      items.push(make_item(
        "gate",
        ctx.host,
        if ctx.has_basic_auth {
          VerifyItemStatus::Fail
        } else {
          VerifyItemStatus::Skip
        },
        if ctx.has_basic_auth {
          format!("无法连接入口验证 Basic Auth 门禁：{msg}")
        } else {
          "未配置门禁".into()
        },
        None,
      ));
      items.push(make_item(
        ctx.http_layer,
        ctx.base_url,
        VerifyItemStatus::Fail,
        msg,
        None,
      ));
    }
    Err(other) => return Err(other),
  }
  Ok(())
}
