use std::{sync::Arc, time::Duration};

use axum::{
  Extension, Json,
  extract::{Path, Query, RawQuery, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode, agent::AgentOp, view::Perm,
};

use crate::{auth::Auth, snapshot, state::AppState};

use super::{ApiResult, AppError};

#[derive(Deserialize)]
pub(crate) struct LogsQuery {
  pub(crate) file: Option<String>,
  #[serde(default)]
  pub(crate) container: Option<String>,
  #[serde(default = "default_tail")]
  pub(crate) tail: u32,
  /// 只看这个时间之后的：`30m`、`2h`、`3d` 或 RFC 3339 时间。
  #[serde(default)]
  pub(crate) since: Option<String>,
  /// 关键字，不分大小写。
  #[serde(default)]
  pub(crate) grep: Option<String>,
  /// 只看报错，按内容去重计数。
  #[serde(default)]
  pub(crate) errors: bool,
  /// 每行最多多少字符。
  #[serde(default)]
  pub(crate) max_line: Option<usize>,
  #[serde(default)]
  pub(crate) previous: Option<u32>,
  #[serde(default)]
  pub(crate) previous_list: bool,
  #[serde(default)]
  pub(crate) sanitize: bool,
  #[serde(skip)]
  pub(crate) filters: crate::log_search::Filters,
}

impl LogsQuery {
  pub(crate) fn window(
    &self,
  ) -> Result<(Option<String>, Option<String>), ApiError> {
    let now = chrono::Utc::now();
    let parse = |value: Option<&str>, flag: &str| {
      value
        .map(|value| {
          crate::log_search::anchor_time(value, now).ok_or_else(
            || {
              ApiError::invalid(format!("{flag} 时间范围不合法"))
                .with_hint("写成 30m、2h、3d 或 RFC 3339 时间")
            },
          )
        })
        .transpose()
    };
    let since = parse(
      self.since.as_deref().filter(|s| !s.trim().is_empty()),
      "--since",
    )?;
    let until = parse(self.filters.until.as_deref(), "--until")?;
    if let Some((start, end)) = since
      .as_deref()
      .and_then(crate::log_search::parse_rfc3339_utc)
      .zip(
        until
          .as_deref()
          .and_then(crate::log_search::parse_rfc3339_utc),
      )
      && start > end
    {
      return Err(ApiError::invalid("--since 必须早于 --until"));
    }
    Ok((since, until))
  }

  fn grep(&self) -> Option<&str> {
    self.grep.as_deref().filter(|g| !g.trim().is_empty())
  }

  pub(crate) fn filtering(&self) -> bool {
    self.grep().is_some() || self.errors || self.filters.active()
  }

  pub(crate) fn search(
    &self,
    limit: usize,
    until: Option<&str>,
  ) -> Result<Option<crate::log_search::RunSearch>, ApiError> {
    if !self.filtering() && self.max_line.is_none() {
      return Ok(None);
    }
    crate::log_search::RunSearch::new(
      &crate::log_search::Options {
        grep: self.grep(),
        errors: self.errors,
        max_line: self.max_line.unwrap_or(500).max(20),
        limit,
        filters: Some(&self.filters),
        until: until.and_then(crate::log_search::parse_rfc3339_utc),
      },
      (2 << 20) - 1024,
      true,
    )
    .map(Some)
  }
}

fn default_tail() -> u32 {
  200
}

pub(super) async fn project_logs(
  s: &AppState,
  server: &str,
  project: String,
  q: &LogsQuery,
  container: Option<String>,
) -> Result<Json<Value>, AppError> {
  let conn = container
    .as_ref()
    .map(|_| s.hub.exec_v2_conn_id(server, "按子容器看日志"))
    .transpose()?;
  Ok(Json(
    fetch_logs(s, server, q, conn, |tail, since, until| {
      AgentOp::Logs {
        container: container.clone(),
        project: project.clone(),
        tail,
        follow: false,
        since,
        until,
      }
    })
    .await?,
  ))
}

pub(super) const MAX_LOG_TAIL: u32 = 5000;

/// 取日志并按 `q` 筛选。`op` 由行数和时间范围生成 agent 操作。
async fn fetch_logs(
  s: &AppState,
  server: &str,
  q: &LogsQuery,
  conn: Option<u64>,
  op: impl Fn(u32, Option<String>, Option<String>) -> AgentOp,
) -> Result<Value, ApiError> {
  let (since, until) = q.window()?;
  let tail = q.tail.clamp(1, MAX_LOG_TAIL);
  let search = q.search(tail as usize, until.as_deref())?;
  let files_conn = until
    .as_ref()
    .map(|_| s.hub.files_v2_conn_id(server, "按 --until 查日志"))
    .transpose()?;
  if let (Some(exec_conn), Some(files_conn)) = (conn, files_conn)
    && exec_conn != files_conn
  {
    return Err(crate::hub::offline(server));
  }
  let fetch_limit = if q.filtering() { MAX_LOG_TAIL } else { tail };
  let op = op(fetch_limit, since, until);
  let cancel = tokio_util::sync::CancellationToken::new();
  let logs: String = s
    .hub
    .call_optional_bound(
      server,
      conn.or(files_conn),
      op,
      Duration::from_secs(40),
      None,
      &cancel,
    )
    .await?;
  let cleaned = if q.sanitize {
    let snap = snapshot::load_inner(&s.db).await?;
    let ctx =
      crate::log_redact::SanitizeContext::from_snapshot(&snap);
    crate::log_redact::sanitize_text(&logs, &ctx)
  } else {
    crate::log_redact::redact_text(&logs)
  };
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let cleaned =
    crate::log_search::convert_text_timestamps(&cleaned, offset);
  let mut v = filter_logs(server, search, &cleaned);
  mark_tail_truncated(
    &mut v,
    &cleaned,
    fetch_limit as usize,
    q.filtering(),
  );
  Ok(v)
}

fn mark_tail_truncated(
  v: &mut Value,
  logs: &str,
  fetch_limit: usize,
  filtering: bool,
) {
  if filtering
    && fetch_limit > 0
    && logs.lines().count() >= fetch_limit
  {
    v["truncated"] = json!(true);
    if v.get("hint").is_none() {
      v["hint"] = json!(format!(
        "仅扫描了最近 {fetch_limit} 行日志（已达上限截断），可用 --since / --until 缩小时间范围"
      ));
    }
  }
}

pub(super) fn filter_logs(
  server: &str,
  search: Option<crate::log_search::RunSearch>,
  logs: &str,
) -> Value {
  let Some(search) = search else {
    return json!({ "server": server, "logs": logs });
  };
  let mut v =
    serde_json::to_value(search.text(logs)).unwrap_or_default();
  v["server"] = json!(server);
  if v["truncated"].as_bool() == Some(true) && v.get("hint").is_none()
  {
    v["hint"] = json!(
      "结果已截断，可用 --since / --until 或更精确的 --grep 缩小范围"
    );
  }
  v
}

/// `GET /api/servers/{name}/agent-logs`：这台机器上 agent 自己的日志。
pub(super) async fn agent_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(crate::world::server_not_found(&name).into());
  }
  Ok(Json(
    fetch_logs(&s, &name, &q, None, |tail, since, until| {
      AgentOp::ContainerLogs {
        container: "wharf-agent".into(),
        tail,
        since,
        until,
      }
    })
    .await?,
  ))
}

/// `GET /api/core/logs`：控制面自己的日志。优先查已知控制面所在机，其余在线机器兜底，单机出错不打断。
pub(super) async fn core_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let id = std::fs::read_to_string("/proc/self/mountinfo")
    .ok()
    .and_then(|m| wharf_api_types::agent::container_id(&m))
    .ok_or_else(|| {
      ApiError::invalid("控制面不在容器里运行，看不了它的日志")
        .with_hint("在控制面所在的机器上直接看进程的输出")
    })?;
  Ok(Json(core_logs_for_id(&s, &id, &q).await?))
}

pub(super) async fn core_logs_for_id(
  s: &AppState,
  id: &str,
  q: &LogsQuery,
) -> Result<Value, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let preferred = crate::core_node::server_of(&snap);
  let mut candidates: Vec<String> = Vec::new();
  if let Some(ref host) = preferred
    && snap.world.servers.contains_key(host)
    && s.hub.is_online(host)
  {
    candidates.push(host.clone());
  }
  for name in snap.world.servers.keys() {
    if preferred.as_deref() != Some(name.as_str())
      && s.hub.is_online(name)
    {
      candidates.push(name.clone());
    }
  }
  let mut preferred_err: Option<ApiError> = None;
  let mut last_err: Option<ApiError> = None;
  for name in candidates {
    let found =
      fetch_logs(s, &name, q, None, |tail, since, until| {
        AgentOp::ContainerLogs {
          container: id.to_string(),
          tail,
          since,
          until,
        }
      })
      .await;
    match found {
      Ok(v) => return Ok(v),
      // 不在这台机器上：问下一台。
      Err(e) if matches!(e.code, ErrorCode::NotFound) => continue,
      Err(e)
        if e.code == ErrorCode::Conflict
          && q.filters.until.is_some() =>
      {
        // 先用旧协议确认控制面容器在这台机器上，避免无关旧 agent 挡住查询。
        let present = s
          .hub
          .call::<String>(
            &name,
            AgentOp::ContainerLogs {
              container: id.to_string(),
              tail: 0,
              since: None,
              until: None,
            },
            Duration::from_secs(10),
            None,
            &tokio_util::sync::CancellationToken::new(),
          )
          .await;
        match present {
          Ok(_) => return Err(e),
          Err(probe) if probe.code == ErrorCode::NotFound => continue,
          Err(probe) => {
            tracing::warn!(
              "探测服务器 {name} 控制面容器失败：{}",
              probe.message
            );
            if preferred.as_deref() == Some(name.as_str()) {
              preferred_err = Some(e);
            } else {
              last_err = Some(probe);
            }
          }
        }
      }
      Err(e) if e.code == ErrorCode::InvalidInput => return Err(e),
      Err(e) => {
        tracing::warn!(
          "查询服务器 {name} 上的控制面日志失败：{}",
          e.message
        );
        if preferred.as_deref() == Some(name.as_str()) {
          preferred_err = Some(e);
        } else {
          last_err = Some(e);
        }
      }
    }
  }
  if let Some(err) = preferred_err.or(last_err) {
    return Err(err);
  }
  Err(
    ApiError::new(
      ErrorCode::AgentFailed,
      "找不到和控制面在同一台机器上、在线的 agent",
    )
    .with_hint("控制面所在机器的 agent 要在线，并且是最新版本：wharf server upgrade --all"),
  )
}

pub(crate) async fn service_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
  Extension(audit): Extension<crate::audit::AuditSlot>,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  crate::token_scope::require_service(&auth, &name)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let snap = snapshot::load(&s.db).await?;
  let (server, project) =
    crate::multi_logs::service_target(&snap, &name)?;
  if let Some(path) = &q.file {
    if q.container.is_some()
      || q.previous_list
      || q.previous.is_some()
    {
      return Err(
        ApiError::invalid(
          "--file 不能与 --container 或 --previous 同用",
        )
        .into(),
      );
    }
    wharf_api_types::spec::validate_extra_log_path(path)?;
    let spec = &snap.world.services[&name].spec;
    if !spec.extra_logs.contains(path) {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 未声明日志文件 {path}"
        ))
        .with_hint(format!("用 --add-extra-log {path} 声明后再查"))
        .into(),
      );
    }
    crate::data::validate_extra_logs(&name, spec)?;
    audit.require_record(format!("logs {name}:{path}"));
    return Ok(Json(
      file_logs(&s, &snap, &name, server, path, &q).await?,
    ));
  }
  if q.container.is_some()
    && (q.previous_list || q.previous.is_some())
  {
    return Err(
      ApiError::invalid("重建前日志不支持 --container")
        .with_hint("用 --grep 关键字筛选")
        .into(),
    );
  }
  crate::service_container::validate(
    &snap.world.services[&name],
    &name,
    q.container.as_deref(),
  )?;
  if q.previous_list || q.previous.is_some() {
    if q.previous_list && q.filters.active() {
      return Err(
        ApiError::invalid("--previous-list 不能与日志筛选同用")
          .into(),
      );
    }
    let values = crate::log_redact::service_values(
      &snap.world.services[&name].spec,
    );
    return Ok(Json(
      previous_logs(&s, server, project, &q, &values).await?,
    ));
  }
  project_logs(&s, server, project, &q, q.container.clone()).await
}

async fn file_logs(
  s: &AppState,
  snap: &snapshot::Snapshot,
  name: &str,
  server: &str,
  path: &str,
  q: &LogsQuery,
) -> Result<Value, ApiError> {
  use wharf_api_types::agent::{FileTailResult, FilesOp};

  let (since, until) = q.window()?;
  let limit = q.tail.clamp(1, 2000);
  let search = q.search(limit as usize, None)?;
  let window = since.is_some() || until.is_some();
  let lines = if search.is_some() || window {
    2000
  } else {
    limit
  };
  let (result, values): (FileTailResult, _) =
    crate::files_api::read_from_snapshot(
      s,
      snap,
      name,
      FilesOp::ExtraLog {
        service: name.into(),
        path: path.into(),
        lines,
      },
    )
    .await
    .map_err(|e| {
      if e.code == ErrorCode::NotFound {
        ApiError::not_found(format!("日志文件 {path} 尚未创建"))
          .with_hint("确认应用已在该服务的托管数据目录中写入文件")
      } else {
        e
      }
    })?;
  let text = if q.sanitize {
    let ctx = crate::log_redact::SanitizeContext::from_snapshot(snap);
    crate::log_redact::sanitize_text_with(
      &result.content,
      &values,
      &ctx,
    )
  } else {
    crate::log_redact::redact_text_with(&result.content, &values)
  };
  let (logs, has_time) = if window {
    file_log_window(
      &text,
      since.as_deref(),
      until.as_deref(),
      limit as usize,
      search.is_some(),
    )
  } else {
    (text, true)
  };
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let logs =
    crate::log_search::convert_text_timestamps(&logs, offset);
  let mut out = filter_logs(server, search, &logs);
  if !has_time {
    out["hint"] = json!("文件中没有可用于筛选的时间");
  }
  out["file"] = json!(path);
  out["truncated"] =
    json!(result.truncated || out["truncated"] == true);
  Ok(out)
}

pub(super) fn file_log_window(
  text: &str,
  since: Option<&str>,
  until: Option<&str>,
  limit: usize,
  searching: bool,
) -> (String, bool) {
  use crate::log_search::parse_rfc3339_utc;
  let start = since.and_then(parse_rfc3339_utc);
  let end = until.and_then(parse_rfc3339_utc);
  let mut time = None;
  let mut included = Vec::new();
  for line in text.lines() {
    if let Some(ts) = line
      .split_ascii_whitespace()
      .next()
      .and_then(parse_rfc3339_utc)
    {
      time = Some(ts);
    }
    if time.is_some_and(|ts| {
      start.is_none_or(|start| ts >= start)
        && end.is_none_or(|end| ts <= end)
    }) {
      included.push(line);
    }
  }
  let from = if searching {
    0
  } else {
    included.len().saturating_sub(limit)
  };
  let mut text = included[from..].join("\n");
  if !text.is_empty() {
    text.push('\n');
  }
  (text, time.is_some())
}

pub(super) async fn previous_logs(
  s: &AppState,
  server: &str,
  project: String,
  q: &LogsQuery,
  values: &[String],
) -> Result<Value, ApiError> {
  use wharf_api_types::agent::{PrevLogMeta, PrevLogOutput};

  if q.previous_list && q.previous.is_some() {
    return Err(ApiError::invalid(
      "不能同时选择旧日志列表和指定份数",
    ));
  }
  let (since, until) = q.window()?;
  let search =
    q.search(q.tail.clamp(1, 2000) as usize, until.as_deref())?;
  let conn = if until.is_some() {
    s.hub.files_v2_conn_id(server, "按 --until 查旧日志")?
  } else {
    s.hub.runtime_v2_conn_id(server)?
  };
  let fetch_limit = if q.filtering() {
    2000
  } else {
    q.tail.min(2000)
  };
  let op = AgentOp::PreviousLogs {
    project,
    index: q.previous.unwrap_or(1),
    tail: fetch_limit,
    since,
    list: q.previous_list,
    until,
  };
  let cancel = tokio_util::sync::CancellationToken::new();
  let timeout = Duration::from_secs(40);
  if q.previous_list {
    let entries: Vec<PrevLogMeta> = s
      .hub
      .call_bound((server, conn), op, timeout, None, &cancel)
      .await?;
    return Ok(json!({ "server": server, "entries": entries }));
  }
  let out: PrevLogOutput = s
    .hub
    .call_bound((server, conn), op, timeout, None, &cancel)
    .await?;
  let logs = if q.sanitize {
    let snap = snapshot::load_inner(&s.db).await?;
    let ctx =
      crate::log_redact::SanitizeContext::from_snapshot(&snap);
    crate::log_redact::sanitize_text_with(&out.logs, values, &ctx)
  } else {
    crate::log_redact::redact_text_with(&out.logs, values)
  };
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let logs =
    crate::log_search::convert_text_timestamps(&logs, offset);
  let mut v = filter_logs(server, search, &logs);
  mark_tail_truncated(
    &mut v,
    &logs,
    fetch_limit as usize,
    q.filtering(),
  );
  v["previous"] = json!({ "index": out.index, "at": out.at, "reason": out.reason, "available": out.available });
  Ok(v)
}

pub(super) async fn multi_service_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(services): Query<crate::multi_logs::Services>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  if q.container.is_some() {
    return Err(
      ApiError::invalid("--container 只能用于单个服务").into(),
    );
  }
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  if q.previous_list || q.previous.is_some() {
    return Err(
      ApiError::invalid("查看重建前日志每次只能指定一个服务").into(),
    );
  }
  Ok(Json(
    crate::multi_logs::fetch(&s, &auth, services, q).await?,
  ))
}
