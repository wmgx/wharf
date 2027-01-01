//! 发布验收的服务侧检查：容器与健康、服务端口、自定义监控、本机端口路径探测。

use std::{
  collections::BTreeMap,
  time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, HttpCheck, HttpCheckResult, judge_http_check},
  verify::{
    VerifyItem, VerifyItemStatus, VerifyPathCheck,
    sanitize_path_for_display,
  },
  view::CheckStatus,
};

use crate::{
  doctor,
  doctor_diagnose::{self, Target as DiagnoseTarget},
  snapshot::Snapshot,
  state::AppState,
  views::LiveMap,
  world::{ServiceRow, World},
};

use super::http::{
  ProbeCallError, elapsed_ms, make_item, remaining, service_port_url,
};

const PORT_CAP: Duration = Duration::from_secs(10);
const MONITOR_CAP: Duration = Duration::from_secs(15);
const DIAGNOSE_CAP: Duration = Duration::from_secs(5);

#[allow(clippy::too_many_arguments)]
pub(super) async fn check_service_container(
  state: &AppState,
  world: &World,
  live: &LiveMap,
  service: &str,
  row: &ServiceRow,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  let started = Instant::now();
  let mut check = doctor::container_of_service(world, live, service);
  if !row.spec.stopped
    && check.status == CheckStatus::Bad
    && let Some(rem) = remaining(deadline)
  {
    let mut checks = vec![check];
    let targets = vec![DiagnoseTarget {
      service: service.into(),
      server: row.spec.server.clone(),
      port: row.host_ports.values().next().copied(),
      local_loopback_ok: true,
      http_failed: false,
      link_unreachable: false,
      link_subject: None,
      container_subject: checks[0].subject.clone(),
    }];
    tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ProbeCallError::Cancelled),
      _ = tokio::time::timeout(
        DIAGNOSE_CAP.min(rem),
        doctor_diagnose::enrich(state, std::iter::once((&mut checks, targets))),
      ) => {}
    }
    check = checks.remove(0);
  }
  let (status, detail) = match check.status {
    CheckStatus::Ok => {
      let healthy = live
        .get(&row.spec.server)
        .and_then(|res| res.as_ref().ok())
        .and_then(|map| map.get(service))
        .is_some_and(|p| {
          p.containers.iter().any(|c| {
            !c.foreign && c.health.as_deref() == Some("healthy")
          })
        });
      (
        VerifyItemStatus::Pass,
        if healthy {
          "运行中（健康）".into()
        } else {
          check.detail
        },
      )
    }
    CheckStatus::Warn => (
      VerifyItemStatus::Fail,
      format!("{}，尚未就绪（无法判断不能算通过）", check.detail),
    ),
    CheckStatus::Bad => (VerifyItemStatus::Fail, check.detail),
    CheckStatus::Skip if row.spec.stopped => {
      (VerifyItemStatus::Skip, "服务按配置处于停止状态".into())
    }
    CheckStatus::Skip => (
      VerifyItemStatus::Fail,
      format!("无法确认容器状态：{}", check.detail),
    ),
  };
  items.push(make_item(
    "container",
    check.subject,
    status,
    crate::log_redact::redact_text(&detail),
    Some(elapsed_ms(started)),
  ));
  Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn check_service_ports(
  state: &AppState,
  snap: &Snapshot,
  service: &str,
  row: &ServiceRow,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  if row.spec.stopped {
    items.push(make_item(
      "port",
      service,
      VerifyItemStatus::Skip,
      "服务按配置处于停止状态",
      None,
    ));
    return Ok(());
  }
  let targets: Vec<_> = crate::service_monitor::ports(row).collect();
  if targets.is_empty() {
    items.push(make_item(
      "port",
      service,
      VerifyItemStatus::Skip,
      "服务未声明需探测的端口",
      None,
    ));
    return Ok(());
  }
  let started = Instant::now();
  let Some((server, _)) =
    crate::service_monitor::probe_server(state, snap, service, row)
  else {
    items.push(make_item(
      "port",
      service,
      VerifyItemStatus::Fail,
      "agent 离线，无法探测服务端口",
      Some(elapsed_ms(started)),
    ));
    return Ok(());
  };
  if !state.hub.supports_service_checks(server) {
    items.push(make_item(
      "port",
      service,
      VerifyItemStatus::Fail,
      format!(
        "服务器 {server} 的 agent 版本旧，无法探测端口，请先 wharf ops upgrade"
      ),
      Some(elapsed_ms(started)),
    ));
    return Ok(());
  }
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = PORT_CAP.min(rem);
  let res: Result<Vec<bool>, ApiError> = state
    .hub
    .call(
      server,
      AgentOp::PortChecks {
        checks: targets.iter().map(|(_, c)| c.clone()).collect(),
      },
      cap,
      None,
      cancel,
    )
    .await;
  if cancel.is_cancelled() {
    return Err(ProbeCallError::Cancelled);
  }
  if remaining(deadline).is_none() {
    return Err(ProbeCallError::TimedOut);
  }
  let ms = elapsed_ms(started);
  match res {
    Ok(results) if results.len() == targets.len() => {
      for ((port_name, check), ok) in targets.into_iter().zip(results)
      {
        items.push(make_item(
          "port",
          format!("{service}:{port_name}"),
          if ok {
            VerifyItemStatus::Pass
          } else {
            VerifyItemStatus::Fail
          },
          if ok {
            format!("端口 {port_name}（:{}）监听正常", check.port)
          } else {
            format!("端口 {port_name}（:{}）未通过探测", check.port)
          },
          Some(ms),
        ));
      }
    }
    Ok(_) => items.push(make_item(
      "port",
      service,
      VerifyItemStatus::Fail,
      "端口探测返回结果数量不匹配，无法判断",
      Some(ms),
    )),
    Err(e) if e.code == ErrorCode::Timeout => {
      return Err(ProbeCallError::TimedOut);
    }
    Err(e) if e.code == ErrorCode::Cancelled => {
      return Err(ProbeCallError::Cancelled);
    }
    Err(e) => items.push(make_item(
      "port",
      service,
      VerifyItemStatus::Fail,
      format!("未取得端口探测结果：{}", e.message),
      Some(ms),
    )),
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn check_service_monitor(
  state: &AppState,
  snap: &Snapshot,
  service: &str,
  row: &ServiceRow,
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<(), ProbeCallError> {
  let Some(monitor) =
    row.spec.monitor.as_ref().filter(|_| !row.spec.stopped)
  else {
    return Ok(());
  };
  let started = Instant::now();
  let subject =
    format!("{service}{}", sanitize_path_for_display(&monitor.path));
  let Some((server, _)) =
    crate::service_monitor::probe_server(state, snap, service, row)
  else {
    items.push(make_item(
      "monitor",
      subject,
      VerifyItemStatus::Fail,
      "agent 离线，无法执行服务监控探测",
      Some(elapsed_ms(started)),
    ));
    return Ok(());
  };
  if let Err(err) =
    crate::monitor::require_agent_on(state, &row.spec, server)
  {
    items.push(make_item(
      "monitor",
      subject,
      VerifyItemStatus::Fail,
      err.message,
      Some(elapsed_ms(started)),
    ));
    return Ok(());
  }
  let secrets = crate::secret_policy::service_secrets(
    &snap.world,
    service,
    &snap.secrets,
  );
  let mut job =
    match crate::monitor::build_http_check(row, monitor, &secrets) {
      Ok(job) => job,
      Err(err) => {
        items.push(make_item(
          "monitor",
          subject,
          VerifyItemStatus::Fail,
          crate::log_redact::redact_text(&err),
          Some(elapsed_ms(started)),
        ));
        return Ok(());
      }
    };
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = MONITOR_CAP.min(rem);
  job.timeout_secs = job.timeout_secs.min(cap.as_secs().max(1));
  let res: Result<HttpCheckResult, ApiError> = state
    .hub
    .call(server, AgentOp::HttpCheck(job), cap, None, cancel)
    .await;
  if cancel.is_cancelled() {
    return Err(ProbeCallError::Cancelled);
  }
  if remaining(deadline).is_none() {
    return Err(ProbeCallError::TimedOut);
  }
  let ms = elapsed_ms(started);
  match res {
    Ok(result) => {
      let (ok, detail) = crate::monitor::judge(monitor, &result);
      items.push(make_item(
        "monitor",
        subject,
        if ok {
          VerifyItemStatus::Pass
        } else {
          VerifyItemStatus::Fail
        },
        crate::log_redact::redact_text(&detail),
        Some(ms),
      ));
    }
    Err(e) if e.code == ErrorCode::Timeout => {
      return Err(ProbeCallError::TimedOut);
    }
    Err(e) if e.code == ErrorCode::Cancelled => {
      return Err(ProbeCallError::Cancelled);
    }
    Err(e) => items.push(make_item(
      "monitor",
      subject,
      VerifyItemStatus::Fail,
      format!("未取得服务监控结果：{}", e.message),
      Some(ms),
    )),
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn check_service_local_path(
  state: &AppState,
  snap: &Snapshot,
  service: &str,
  row: &ServiceRow,
  check: &VerifyPathCheck,
  note: Option<&str>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<VerifyItem, ProbeCallError> {
  let started = Instant::now();
  let clean = sanitize_path_for_display(&check.path);
  let subject = format!("{service}{clean}");
  if row.spec.stopped {
    return Ok(make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      "服务已按配置停止，无法验证路径",
      Some(elapsed_ms(started)),
    ));
  }
  let Some((server, _)) =
    crate::service_monitor::probe_server(state, snap, service, row)
  else {
    return Ok(make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      "agent 离线，无法经服务端口探测路径",
      Some(elapsed_ms(started)),
    ));
  };
  let (port_name, url) =
    match service_port_url(row, check.port.as_deref(), &check.path) {
      Ok(pair) => pair,
      Err(err) => {
        return Ok(make_item(
          "path",
          subject,
          VerifyItemStatus::Fail,
          err,
          Some(elapsed_ms(started)),
        ));
      }
    };
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = MONITOR_CAP.min(rem);
  let job = HttpCheck {
    url,
    headers: BTreeMap::new(),
    keyword: check.keyword.clone(),
    timeout_secs: cap.as_secs().clamp(1, 10),
  };
  let res: Result<HttpCheckResult, ApiError> = state
    .hub
    .call(server, AgentOp::HttpCheck(job), cap, None, cancel)
    .await;
  if cancel.is_cancelled() {
    return Err(ProbeCallError::Cancelled);
  }
  if remaining(deadline).is_none() {
    return Err(ProbeCallError::TimedOut);
  }
  let ms = elapsed_ms(started);
  let subject = format!("{service}:{port_name}{clean}");
  match res {
    Ok(result) => {
      let (ok, mut detail) = judge_http_check(
        check.status,
        check.keyword.as_deref(),
        &result,
      );
      if let Some(extra) = note {
        detail.push_str(&format!("（{extra}）"));
      }
      Ok(make_item(
        "path",
        subject,
        if ok {
          VerifyItemStatus::Pass
        } else {
          VerifyItemStatus::Fail
        },
        crate::log_redact::redact_text(&detail),
        Some(ms),
      ))
    }
    Err(e) if e.code == ErrorCode::Timeout => {
      Err(ProbeCallError::TimedOut)
    }
    Err(e) if e.code == ErrorCode::Cancelled => {
      Err(ProbeCallError::Cancelled)
    }
    Err(e) => Ok(make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      format!("本机端口路径探测失败：{}", e.message),
      Some(ms),
    )),
  }
}

pub(super) async fn check_service_local_liveness(
  state: &AppState,
  snap: &Snapshot,
  service: &str,
  row: &ServiceRow,
  port: Option<&str>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<Option<(bool, String)>, ProbeCallError> {
  let Some((server, _)) =
    crate::service_monitor::probe_server(state, snap, service, row)
  else {
    return Ok(Some((false, "agent 离线，无法检查后端端口".into())));
  };
  let Ok((_, url)) = service_port_url(row, port, "/") else {
    return Ok(None);
  };
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = MONITOR_CAP.min(rem);
  let job = HttpCheck {
    url,
    headers: BTreeMap::new(),
    keyword: None,
    timeout_secs: cap.as_secs().clamp(1, 10),
  };
  let res: Result<HttpCheckResult, ApiError> = state
    .hub
    .call(server, AgentOp::HttpCheck(job), cap, None, cancel)
    .await;
  if cancel.is_cancelled() {
    return Err(ProbeCallError::Cancelled);
  }
  if remaining(deadline).is_none() {
    return Err(ProbeCallError::TimedOut);
  }
  match res {
    Ok(r) => match r.status {
      Some(code) if code < 500 => {
        Ok(Some((true, format!("HTTP {code}"))))
      }
      Some(code) => Ok(Some((false, format!("返回 HTTP {code}")))),
      None => {
        Ok(Some((false, r.error.unwrap_or_else(|| "无应答".into()))))
      }
    },
    Err(e) if e.code == ErrorCode::Timeout => {
      Err(ProbeCallError::TimedOut)
    }
    Err(e) if e.code == ErrorCode::Cancelled => {
      Err(ProbeCallError::Cancelled)
    }
    Err(e) => Ok(Some((false, e.message))),
  }
}
