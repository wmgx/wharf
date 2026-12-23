//! 宿主机程序（只读接管）：列出宿主机上 systemd 跑的、自己装的程序；"接管"的那些每 5 分钟看一次，
//! 不在运行了进"需要注意"并推送，恢复再推送。不改它们的配置、不重启。
//!
//! 接管列表存在设置 `host_units.<服务器>`（JSON 数组），不走计划：只是盯着看。

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, HostUnit},
  host_ops::{
    HostUnitActionRequest, HostUnitActionResult,
    is_protected_host_unit, normalize_host_unit_name,
  },
  view::{Issue, IssueLevel, IssueSubject, Perm},
};

use crate::{
  api::ApiResult, auth::Auth, db, shell, snapshot, state::AppState,
  world::server_not_found,
};

const EVERY: Duration = Duration::from_secs(300);
const TIMEOUT: Duration = Duration::from_secs(90);

fn key(server: &str) -> String {
  format!("host_units.{server}")
}

async fn watched(state: &AppState, server: &str) -> BTreeSet<String> {
  let k = key(server);
  state
    .db
    .call(move |c| db::setting(c, &k))
    .await
    .ok()
    .flatten()
    .and_then(|v| serde_json::from_str(&v).ok())
    .unwrap_or_default()
}

pub(crate) async fn watched_subjects(
  state: &AppState,
  world: &crate::world::World,
) -> Result<BTreeSet<String>, ApiError> {
  let rows = state
    .db
    .call(|c| db::settings_with_prefix(c, "host_units."))
    .await?;
  let mut subjects = BTreeSet::new();
  for (server, raw) in rows {
    if world.servers.contains_key(&server) {
      let units: BTreeSet<String> =
        serde_json::from_str(&raw).map_err(db::json_err)?;
      subjects.extend(
        units.into_iter().map(|unit| format!("{server}:{unit}")),
      );
    }
  }
  Ok(subjects)
}

fn unit_matches(a: &str, b: &str) -> bool {
  a == b
    || a.trim_end_matches(".service")
      == b.trim_end_matches(".service")
}

fn is_unit_healthy(state: &str) -> bool {
  // systemd 仅对 RemainAfterExit=yes 且退出码为 0 的 active 单元报告 SubState=exited。
  matches!(state, "running" | "exited")
}

async fn fetch(
  state: &AppState,
  server: &str,
  watch: &BTreeSet<String>,
  cancel: &CancellationToken,
) -> Result<Vec<HostUnit>, ApiError> {
  let op = if !watch.is_empty()
    && state.hub.supports_host_units_v2(server)
  {
    AgentOp::HostUnitsWith {
      watched: watch.iter().cloned().collect(),
    }
  } else {
    AgentOp::HostUnits
  };
  state.hub.call(server, op, TIMEOUT, None, cancel).await
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(150)).await;
    loop {
      if !state.core_move.frozen()
        && let Ok(snap) = snapshot::load(&state.db).await
      {
        if let Some(_write) =
          state.core_move.background_write("清理宿主机服务告警")
          && let Ok(keep) =
            watched_subjects(&state, &snap.world).await
        {
          crate::rules::retain_subjects(
            &state,
            "host_unit_down",
            &keep,
          )
          .await;
        }
        // 先在不持写锁状态下做 90s RPC 探测，仅在写规则状态时短持 background_write。
        for server in snap.world.servers.keys() {
          if state.core_move.frozen() {
            break;
          }
          check(&state, server, false).await;
        }
      }
      tokio::time::sleep(EVERY).await;
    }
  });
}

async fn check(state: &AppState, server: &str, write_admitted: bool) {
  let watch = watched(state, server).await;
  if watch.is_empty() || !state.hub.is_online(server) {
    return;
  }
  let Ok(units) =
    fetch(state, server, &watch, &CancellationToken::new()).await
  else {
    return;
  };
  let current = watched(state, server).await;
  let _write = if write_admitted {
    None
  } else {
    match state.core_move.background_write("记录宿主机服务状态")
    {
      Some(guard) => Some(guard),
      None => return,
    }
  };
  for unit in watch.intersection(&current) {
    let st = units
      .iter()
      .find(|u| unit_matches(&u.unit, unit))
      .map_or("没有在运行".to_string(), |u| u.state.clone());
    let ok = is_unit_healthy(&st);
    crate::rules::observe(
      state,
      "hostunit.running",
      &format!("{server}:{unit}"),
      f64::from(u8::from(ok)),
      &st,
    )
    .await;
  }
}

pub fn issues(world: &crate::world::World) -> Vec<Issue> {
  crate::rules::firing_subjects("host_unit_down")
    .into_iter()
    .filter(|(subject, _)| {
      world.servers.contains_key(
        subject.split_once(':').map_or(subject.as_str(), |s| s.0),
      )
    })
    .map(|(subject, title)| {
      let (alert, ack) =
        crate::rules::issue_alert("host_unit_down", &subject);
      let server = subject
        .split_once(':')
        .map_or(subject.as_str(), |(server, _)| server);
      Issue {
        code: "host_unit_down".into(),
        level: IssueLevel::Fault,
        subject: Some(IssueSubject {
          kind: "server".into(),
          name: server.into(),
        }),
        title,
        hint: None,
        ack,
        alert,
      }
    })
    .collect()
}

#[derive(Serialize)]
pub struct HostUnitView {
  #[serde(flatten)]
  unit: HostUnit,
  watched: bool,
  #[serde(skip_serializing_if = "std::ops::Not::not")]
  protected: bool,
}

impl HostUnitView {
  fn new(
    mut unit: HostUnit,
    watch: &BTreeSet<String>,
    log_values: &[String],
  ) -> Self {
    unit.command = crate::redact::redact_command(
      &wharf_api_types::mask_values(&unit.command, log_values),
    );
    let protected = is_protected_host_unit(&unit.unit);
    Self {
      watched: watch.iter().any(|w| unit_matches(&unit.unit, w)),
      protected,
      unit,
    }
  }
}

#[test]
fn host_unit_masks_registered_positional_secret() {
  let view = HostUnitView::new(
    HostUnit {
      command:
        "/usr/bin/example fixture-unit-key --token other-token".into(),
      ..Default::default()
    },
    &BTreeSet::new(),
    &["fixture-unit-key".into()],
  );
  assert_eq!(view.unit.command, "/usr/bin/example *** --token ***");
}

/// `GET /api/servers/{name}/host-units`：现场读一次（要几秒）。
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(server): Path<String>,
) -> ApiResult<Vec<HostUnitView>> {
  let snap = snapshot::load(&s.db).await?;
  crate::host_access::require_with(
    &auth,
    crate::host_access::HostTarget::HostUnits { server: &server },
    snap.world.servers.get(&server).map(|r| &r.settings),
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  let watch = watched(&s, &server).await;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let units = fetch(&s, &server, &watch, &cancel).await?;
  let mut out: Vec<HostUnitView> = units
    .into_iter()
    .map(|unit| HostUnitView::new(unit, &watch, &snap.log_values))
    .collect();
  // 接管了但现在没列出来的（停了、被删了），也要能看到。
  for w in &watch {
    if !out.iter().any(|v| unit_matches(&v.unit.unit, w)) {
      out.push(HostUnitView {
        unit: HostUnit {
          unit: w.clone(),
          state: "没有在运行".into(),
          ..Default::default()
        },
        watched: true,
        protected: is_protected_host_unit(w),
      });
    }
  }
  Ok(Json(out))
}

#[derive(Deserialize)]
pub struct WatchBody {
  watch: bool,
}

/// `PUT /api/servers/{name}/host-units/{unit}/watch`：接管（只读盯着）或取消。
pub async fn set_watch(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path((server, unit)): Path<(String, String)>,
  Json(body): Json<WatchBody>,
) -> ApiResult<serde_json::Value> {
  let snap = snapshot::load(&s.db).await?;
  crate::host_access::require_with(
    &auth,
    crate::host_access::HostTarget::HostUnits { server: &server },
    snap.world.servers.get(&server).map(|r| &r.settings),
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  if unit.is_empty()
    || unit.starts_with('-')
    || unit.contains("..")
    || !unit
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || b"@._-:".contains(&c))
  {
    return Err(
      ApiError::invalid(format!("unit 名不合法：{unit}")).into(),
    );
  }
  let mut watch = watched(&s, &server).await;
  let mut removed = Vec::new();
  if body.watch {
    if !watch.iter().any(|w| unit_matches(w, &unit)) {
      watch.insert(unit.clone());
    }
  } else {
    removed = watch
      .iter()
      .filter(|w| unit_matches(w, &unit))
      .cloned()
      .collect();
    for w in &removed {
      watch.remove(w);
    }
  }
  let value = serde_json::to_string(&watch).unwrap_or_default();
  let k = key(&server);
  s.db
    .call(move |c| {
      db::set_setting(
        c,
        &k,
        (!value.is_empty() && value != "[]")
          .then_some(value.as_str()),
      )
    })
    .await?;
  if !body.watch {
    let mut clear_names: BTreeSet<String> =
      removed.into_iter().collect();
    clear_names.insert(unit.clone());
    for name in clear_names {
      crate::rules::lifecycle::clear(
        &s,
        "host_unit_down",
        &format!("{server}:{name}"),
      )
      .await;
    }
  }
  check(&s, &server, true).await;
  Ok(Json(serde_json::json!({ "watched": watch })))
}

#[derive(Deserialize)]
pub struct LogsQuery {
  #[serde(default = "default_lines")]
  lines: u32,
}

fn default_lines() -> u32 {
  200
}

/// `GET /api/servers/{name}/host-units/{unit}/logs`
pub async fn logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path((server, unit)): Path<(String, String)>,
  Query(q): Query<LogsQuery>,
) -> ApiResult<String> {
  let snap = snapshot::load(&s.db).await?;
  crate::host_access::require_with(
    &auth,
    crate::host_access::HostTarget::HostUnits { server: &server },
    snap.world.servers.get(&server).map(|r| &r.settings),
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  let watch = watched(&s, &server).await;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  if !watch.iter().any(|w| unit_matches(w, &unit))
    && !fetch(&s, &server, &watch, &cancel)
      .await?
      .iter()
      .any(|u| unit_matches(&u.unit, &unit))
  {
    let message = format!(
      "unit {unit} 不在宿主机程序列表或已接管名单中，不能读取其日志"
    );
    let hint =
      "仅支持查看“宿主机程序”里列出的非系统服务日志，或先接管该程序";
    return Err(
      ApiError::new(ErrorCode::Forbidden, message)
        .with_hint(hint)
        .into(),
    );
  }
  let text: String = s
    .hub
    .call(
      &server,
      AgentOp::HostUnitLogs {
        unit,
        lines: q.lines,
      },
      TIMEOUT,
      None,
      &cancel,
    )
    .await?;
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let cleaned = crate::log_redact::redact_text(&text);
  Ok(Json(crate::log_search::convert_text_timestamps(
    &cleaned, offset,
  )))
}

/// `POST /api/servers/{name}/host-units/{unit}/action`：启停或重启允许的宿主机程序。
pub async fn action(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path((server, unit)): Path<(String, String)>,
  Json(body): Json<HostUnitActionRequest>,
) -> ApiResult<HostUnitActionResult> {
  auth.require(Perm::Apply)?;
  let snap = snapshot::load(&s.db).await?;
  crate::host_access::require_with(
    &auth,
    crate::host_access::HostTarget::HostUnitControl {
      server: &server,
    },
    snap.world.servers.get(&server).map(|r| &r.settings),
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  let unit = normalize_host_unit_name(&unit)?;
  if is_protected_host_unit(&unit) {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        format!(
          "系统关键服务 {unit} 受保护，禁止通过 Wharf 启停或重启"
        ),
      )
      .with_hint(
        "为避免锁死机器，sshd、docker、containerd、tailscaled、wharf 等关键服务仅允许人工在宿主机上操作",
      )
      .into(),
    );
  }
  let conn = s.hub.host_ops_v1_conn_id(&server)?;
  let command = format!("systemctl {} {unit}", body.action.as_str());
  let audit =
    shell::start(&s.db, &auth.name, &server, "exec", Some(&command))
      .await?;
  let result = s
    .hub
    .call_bound::<HostUnitActionResult>(
      (&server, conn),
      AgentOp::HostUnitAction {
        unit: unit.clone(),
        action: body.action,
      },
      Duration::from_secs(75),
      None,
      &CancellationToken::new(),
    )
    .await;
  let end = match &result {
    Ok(res) => shell::End {
      exit_code: Some(0),
      duration_ms: Some(res.duration_ms),
      output_bytes: None,
      error: None,
    },
    Err(err) => shell::End::error(err),
  };
  shell::finish(&s.db, audit, end).await;
  let mut res = result?;
  res.server = server.clone();
  // action 本身已是写路由，check 内部先完成 RPC 再更新规则状态，不跨 RPC 占 background_write。
  check(&s, &server, true).await;
  Ok(Json(res))
}

#[cfg(test)]
mod action_tests {
  use super::*;
  use wharf_api_types::{
    host_ops::HostUnitAction, spec::ServerSettings,
  };

  fn auth_with(perms: &[Perm]) -> Auth {
    Auth {
      name: "tester".into(),
      perms: perms.iter().copied().collect(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: false,
    }
  }

  #[tokio::test]
  async fn host_unit_action_blocks_protected_requires_core_admin_and_audits()
   {
    let state = crate::rules::tests::test_state();
    let settings = ServerSettings {
      host_system: true,
      ..ServerSettings::default()
    };
    state
      .db
      .call(move |c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: crate::world::KIND_SERVER.into(),
            name: "s1".into(),
            spec: serde_json::to_value(&settings).unwrap(),
            meta: serde_json::json!({}),
          },
        )?;
        db::set_setting(c, "core.server", Some("s1"))
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::HostUnitAction { unit, action } => Ok(
        serde_json::to_value(HostUnitActionResult {
          server: String::new(),
          unit,
          action,
          before_state: "dead".into(),
          after_state: "running".into(),
          active_state: "active".into(),
          sub_state: "running".into(),
          duration_ms: 42,
        })
        .unwrap(),
      ),
      AgentOp::HostUnits => Ok(serde_json::json!([])),
      _ => Err(ApiError::internal("unexpected")),
    });
    state.hub.enable_mock_host_ops_v1("s1");

    // 1) 控制面所在机（或无法确认控制面位置）非 admin 令牌必须拒绝。
    let err = action(
      State(state.clone()),
      auth_with(&[Perm::Apply, Perm::Host]),
      Path(("s1".into(), "demo.service".into())),
      Json(HostUnitActionRequest {
        action: HostUnitAction::Start,
      }),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.0.code, ErrorCode::Forbidden);

    // 2) 关键系统服务硬拦截（即使带 admin + host）。
    for protected in [
      "sshd",
      "docker.service",
      "containerd.service",
      "tailscaled.service",
      "wharf-agent.service",
    ] {
      let err = action(
        State(state.clone()),
        auth_with(&[Perm::Admin, Perm::Apply, Perm::Host]),
        Path(("s1".into(), protected.into())),
        Json(HostUnitActionRequest {
          action: HostUnitAction::Restart,
        }),
      )
      .await
      .err()
      .unwrap();
      assert_eq!(err.0.code, ErrorCode::Forbidden);
    }

    // 3) 非关键自有服务放行并记录 shell_log 审计。
    let Json(res) = action(
      State(state.clone()),
      auth_with(&[Perm::Admin, Perm::Apply, Perm::Host]),
      Path(("s1".into(), "demo".into())),
      Json(HostUnitActionRequest {
        action: HostUnitAction::Start,
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(res.server, "s1");
    assert_eq!(res.unit, "demo.service");
    assert_eq!(res.after_state, "running");
    let count: i64 = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT count(*) FROM shell_log WHERE kind = 'exec' AND command = 'systemctl start demo.service'",
          [],
          |r| r.get(0),
        )
        .map_err(db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(count, 1);
  }

  #[tokio::test]
  async fn host_unit_check_treats_remain_after_exit_as_healthy_and_uses_v2_when_supported()
   {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    assert!(is_unit_healthy("running"));
    assert!(is_unit_healthy("exited"));
    assert!(!is_unit_healthy("failed"));
    assert!(!is_unit_healthy("没有在运行"));

    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        db::set_setting(
          c,
          "host_units.s1",
          Some(r#"["netfilter-persistent.service"]"#),
        )
      })
      .await
      .unwrap();
    let saw_v2 =
      std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_v1 =
      std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let v2 = saw_v2.clone();
    let v1 = saw_v1.clone();
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::HostUnits => {
        v1.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(serde_json::json!([{
          "unit": "netfilter-persistent.service",
          "state": "exited"
        }]))
      }
      AgentOp::HostUnitsWith { watched } => {
        v2.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(watched, vec!["netfilter-persistent.service"]);
        Ok(serde_json::json!([{
          "unit": "netfilter-persistent.service",
          "state": "exited"
        }]))
      }
      other => panic!("unexpected op: {other:?}"),
    });

    // 旧 agent 回退 HostUnits，且 RemainAfterExit 的 exited 状态不应触发 host_unit_down。
    check(&state, "s1", true).await;
    assert!(saw_v1.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!saw_v2.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
      !crate::rules::firing_subjects("host_unit_down")
        .iter()
        .any(|(s, _)| s == "s1:netfilter-persistent.service")
    );

    // 启用 host_units_v2 后应改走 HostUnitsWith 传递已接管名单。
    state.hub.enable_mock_host_units_v2("s1");
    check(&state, "s1", true).await;
    assert!(saw_v2.load(std::sync::atomic::Ordering::SeqCst));
  }
}
