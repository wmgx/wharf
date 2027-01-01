//! 发布验收的门禁生效校验、HTTPS 穿透验证与指定路径探测。

use std::{net::IpAddr, time::Instant};

use chrono::Utc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  spec::{GatewaySpec, RouteSpec, SsoMode},
  verify::{
    VerifyItem, VerifyItemStatus, VerifyPathCheck,
    sanitize_path_for_display,
  },
};

use crate::{
  render::Net, snapshot::Snapshot, state::AppState, views::LiveMap,
  world::gateway_project,
};

use super::{
  http::{
    HttpProbeInput, ProbeCallError, ProbeClients, elapsed_ms,
    judge_path_probe, make_item, path_in_skip_paths, remaining,
    send_http_probe,
  },
  service::{check_service_local_liveness, check_service_local_path},
};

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
          (VerifyItemStatus::Fail, "HTTPS 证书已过期".into())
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
          VerifyItemStatus::Pass,
          "来源 IP 白名单已拦截未授权访问（HTTP 403）".into(),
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

  if ctx.is_internal_tls {
    let Some((gw_name, gw)) = ctx.gateway else {
      items.push(make_item(
        ctx.http_layer,
        ctx.base_url,
        VerifyItemStatus::Fail,
        "缺少可用网关，无法穿透自签证书门禁验证后端",
        None,
      ));
      return Ok(());
    };
    let project = ctx
      .live
      .get(&gw.server)
      .and_then(|res| res.as_ref().ok())
      .and_then(|map| map.get(&gateway_project(gw_name)));
    let started = Instant::now();
    let entry = crate::gateway_probe::check_entry(
      ctx.state,
      ctx.snap,
      ctx.net,
      (ctx.host, ctx.spec, gw_name),
      project,
      cancel,
    )
    .await;
    if cancel.is_cancelled() {
      return Err(ProbeCallError::Cancelled);
    }
    if remaining(deadline).is_none() {
      return Err(ProbeCallError::TimedOut);
    }
    items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      if entry.ok {
        VerifyItemStatus::Pass
      } else {
        VerifyItemStatus::Fail
      },
      if entry.ok {
        format!("自签证书网关本机已穿过门禁验证后端（{}）", entry.detail)
      } else {
        format!(
          "自签证书网关本机穿透门禁失败：{}（避免门禁重定向掩盖后端故障）",
          entry.detail
        )
      },
      Some(elapsed_ms(started)),
    ));
    return Ok(());
  }

  let Some(cookie) =
    crate::gate::probe_cookie(&ctx.state.db, ctx.probe_host).await
  else {
    items.push(make_item(
      ctx.http_layer,
      ctx.base_url,
      VerifyItemStatus::Fail,
      "无法签发门禁探测凭证，不能穿透门禁验证后端（无法判断不能算通过）",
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
      internal_tls: false,
      auto_tls: ctx.is_auto_tls,
      use_egress: ctx.use_egress,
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
      let expired =
        info.cert_expires.is_some_and(|e| e <= Utc::now());
      let is_header_sso = ctx
        .spec
        .sso
        .as_ref()
        .is_some_and(|s| s.mode == SsoMode::Header);
      let (status, mut detail) = if expired {
        (VerifyItemStatus::Fail, "HTTPS 证书已过期".into())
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
      } else if ctx.has_allow_ips && info.status == 403 {
        (
          VerifyItemStatus::Pass,
          "HTTP 403（已启用来源 IP 白名单）".into(),
        )
      } else if ctx.blocks_get && info.status == 405 {
        (
          VerifyItemStatus::Pass,
          "HTTP 405（已限制允许的 HTTP 方法）".into(),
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
            "Basic Auth 门禁已生效（HTTP 401）".into(),
          )
        } else if ctx.has_allow_ips && info.status == 403 {
          (
            VerifyItemStatus::Pass,
            "来源 IP 白名单已拦截未授权访问（HTTP 403）".into(),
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
        let (mut h_status, mut h_detail) = if expired {
          (VerifyItemStatus::Fail, "HTTPS 证书已过期".into())
        } else if info.status >= 500 {
          (VerifyItemStatus::Fail, format!("HTTP {}", info.status))
        } else {
          (VerifyItemStatus::Pass, format!("HTTP {}", info.status))
        };
        if h_status == VerifyItemStatus::Pass
          && probe_backend_on_basic_auth
          && let Some(svc) = ctx.backing_service
          && let Some(row) = ctx.snap.world.services.get(svc)
          && !row.spec.stopped
        {
          let probe = check_service_local_liveness(
            ctx.state,
            ctx.snap,
            svc,
            row,
            ctx.snap.world.route_port(ctx.spec),
            deadline,
            cancel,
          )
          .await?;
          if let Some((ok, detail)) = probe {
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
        let (g_status, g_detail) =
          if ctx.spec.sso.as_ref().is_some_and(|s| s.public) {
            (
              VerifyItemStatus::Skip,
              "公开站点（sso.public = true），未启用入口门禁".into(),
            )
          } else if ctx.has_allow_ips && info.status == 403 {
            (
              VerifyItemStatus::Pass,
              "来源 IP 白名单已生效（HTTP 403）".into(),
            )
          } else {
            (VerifyItemStatus::Skip, "未配置门禁".into())
          };
        items.push(make_item(
          "gate", ctx.host, g_status, g_detail, None,
        ));
        let (status, mut detail) = if expired {
          (VerifyItemStatus::Fail, "HTTPS 证书已过期".into())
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
        } else if ctx.has_allow_ips && info.status == 403 {
          (
            VerifyItemStatus::Pass,
            "HTTP 403（已启用来源 IP 白名单）".into(),
          )
        } else if ctx.blocks_get && info.status == 405 {
          (
            VerifyItemStatus::Pass,
            "HTTP 405（已限制允许的 HTTP 方法）".into(),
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

pub(super) async fn verify_route_path(
  ctx: &RouteHttpCtx<'_>,
  check: &VerifyPathCheck,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<VerifyItem, ProbeCallError> {
  let clean = sanitize_path_for_display(&check.path);
  let url =
    format!("{}{}", ctx.base_url.trim_end_matches('/'), check.path);
  let subject =
    format!("{}{clean}", ctx.base_url.trim_end_matches('/'));
  let in_skip_paths = ctx.has_wharf_gate
    && ctx.spec.sso.as_ref().is_some_and(|s| {
      path_in_skip_paths(&check.path, &s.skip_paths)
    });

  let blocked_on_wire = ctx.has_basic_auth
    || ctx.has_allow_ips
    || (ctx.has_wharf_gate && ctx.is_internal_tls && !in_skip_paths);
  if blocked_on_wire {
    if let Some(svc) = ctx.backing_service
      && let Some(row) = ctx.snap.world.services.get(svc)
    {
      let port_override = check.port.clone().or_else(|| {
        ctx.snap.world.route_port(ctx.spec).map(str::to_owned)
      });
      let scoped = VerifyPathCheck {
        port: port_override,
        ..check.clone()
      };
      return check_service_local_path(
        ctx.state,
        ctx.snap,
        svc,
        row,
        &scoped,
        Some("经服务本机端口探测"),
        deadline,
        cancel,
      )
      .await;
    }
    return Ok(make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      "无法穿透当前门禁或访问限制验证外部上游路径（无法判断不能算通过）",
      None,
    ));
  }

  let (cookie, penetrated) = if ctx.has_wharf_gate && !in_skip_paths {
    let Some(cookie) =
      crate::gate::probe_cookie(&ctx.state.db, ctx.probe_host).await
    else {
      return Ok(make_item(
        "path",
        subject,
        VerifyItemStatus::Fail,
        "无法签发门禁探测凭证，无法穿透门禁验证路径",
        None,
      ));
    };
    (Some(cookie), true)
  } else {
    (None, false)
  };

  match send_http_probe(
    ctx.clients,
    HttpProbeInput {
      registered_host: ctx.probe_host,
      url: &url,
      resolved_ips: Some(ctx.safe_ips),
      internal_tls: ctx.is_internal_tls,
      auto_tls: ctx.is_auto_tls,
      use_egress: ctx.use_egress,
      check_gate: true,
      cookie,
      keyword: check.keyword.as_deref(),
    },
    deadline,
    cancel,
  )
  .await
  {
    Ok(info) => {
      let note = if in_skip_paths {
        Some("skip_paths 未经门禁直达")
      } else if penetrated {
        Some("已穿过门禁")
      } else {
        None
      };
      Ok(judge_path_probe(
        subject,
        check,
        &info,
        in_skip_paths,
        penetrated,
        note,
      ))
    }
    Err(ProbeCallError::Failed(msg)) => Ok(make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      msg,
      None,
    )),
    Err(other) => Err(other),
  }
}
