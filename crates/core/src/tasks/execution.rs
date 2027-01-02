use super::*;

/// 替换密钥、下发、把输出里的密钥值换成 `***`。
pub(super) async fn execute(
  state: &Arc<AppState>,
  (run_id, name): (i64, &str),
  spec: &TaskSpec,
  snap: &snapshot::Snapshot,
  input: Option<TaskInput>,
  request: &RunTaskRequest,
  cancel: &CancellationToken,
) -> (
  TaskStatus,
  Option<i32>,
  String,
  Option<u64>,
  Option<artifacts::Stored>,
) {
  if matches!(spec.how, TaskKind::Action { .. }) {
    // 落库之后重新取清单。读写性质变化时，本次记录和确认都不再适用。
    let result = match (
      action_approval(state, name, spec).await,
      snapshot::load(&state.db).await,
    ) {
      (Ok(admin), Ok(current))
        if scheduled::effect(&current.world, &spec.how)
          == scheduled::effect(&snap.world, &spec.how) =>
      {
        scheduled::invoke_scheduled(
          state, name, spec, &current, admin, cancel,
        )
        .await
      }
      _ => (TaskStatus::Failed, "动作定义已变更或无法读取".into()),
    };
    return (result.0, None, result.1, None, None);
  }
  if let Err(e) = crate::secret_policy::validate_task_restrictions(
    name,
    &spec.how,
    &snap.secret_restrictions,
  ) {
    return (TaskStatus::Failed, None, e.message, None, None);
  }
  let secrets =
    crate::secret_policy::non_system_secrets(&snap.secrets);
  if let Err(e) = crate::secret_policy::validate_task_env(
    name,
    request.env.values().map(String::as_str),
    &snap.secret_restrictions,
  ) {
    return (TaskStatus::Failed, None, e.message, None, None);
  }
  let mut used = crate::secret_policy::redact_values(&secrets);
  used.extend(
    request
      .env
      .iter()
      .filter(|(key, _)| crate::redact::is_sensitive_env_key(key))
      .flat_map(|(_, value)| {
        let resolved = render::substitute(value, Some(&secrets)).ok();
        std::iter::once(value.clone()).chain(resolved)
      })
      .filter(|value| value.len() >= 6),
  );
  let redact = |s: String| {
    crate::log_redact::redact_text(&wharf_api_types::mask_values(
      &s, &used,
    ))
  };
  let result = run_on_agent(
    state,
    (run_id, name),
    spec,
    (snap, &secrets),
    input,
    request,
    cancel,
  )
  .await;
  match result {
    Ok(r) => {
      let status = if r.timed_out {
        TaskStatus::TimedOut
      } else if r.exit_code == Some(0) {
        TaskStatus::Succeeded
      } else {
        TaskStatus::Failed
      };
      let mut output = redact(r.output);
      if let Some(warning) = r.artifacts_warning {
        use std::fmt::Write;
        let _ = write!(output, "\n{}", redact(warning));
      }
      let artifacts =
        (!r.artifacts.is_empty()).then(|| artifacts::Stored {
          server: spec.server.clone(),
          files: r.artifacts,
          keep: spec.artifacts_keep.unwrap_or(5),
        });
      (status, r.exit_code, output, r.mem_peak, artifacts)
    }
    Err(e) => {
      let status = if e.code == ErrorCode::Cancelled {
        return (
          TaskStatus::Cancelled,
          None,
          "已手动取消".into(),
          None,
          None,
        );
      } else if e.code == ErrorCode::Timeout {
        TaskStatus::TimedOut
      } else {
        TaskStatus::Failed
      };
      (status, None, redact(e.message), None, None)
    }
  }
}

pub(super) fn effective_task_limits(
  spec: &TaskSpec,
  defaults: Option<&wharf_api_types::spec::Limits>,
) -> Result<Option<wharf_api_types::spec::Limits>, ApiError> {
  let mut limits = spec.limits.clone().unwrap_or_default();
  crate::world::validate_limits(&mut limits)?;
  if (!limits.is_empty() || spec.inherit_server_limits)
    && !matches!(
      spec.how,
      TaskKind::Script { .. } | TaskKind::Container { .. }
    )
  {
    let kind = match spec.how {
      TaskKind::Action { .. } => "服务动作",
      TaskKind::Exec { .. } => "Exec",
      TaskKind::Host { .. } => "Host",
      _ => "外部报到",
    };
    return Err(
      ApiError::invalid(format!("{kind} 任务没有独立容器上限"))
        .with_hint(
          "Exec 请调整目标服务，需独立限额时使用镜像或脚本任务",
        ),
    );
  }
  if spec.inherit_server_limits
    && let Some(defaults) = defaults
  {
    limits.memory_mb = limits.memory_mb.or(defaults.memory_mb);
    limits.cpu_milli = limits.cpu_milli.or(defaults.cpu_milli);
    limits.pids = limits.pids.or(defaults.pids);
  }
  crate::world::validate_limits(&mut limits)?;
  Ok((!limits.is_empty()).then_some(limits))
}

async fn run_on_agent(
  state: &Arc<AppState>,
  (run_id, name): (i64, &str),
  spec: &TaskSpec,
  (snap, secrets): (&snapshot::Snapshot, &BTreeMap<String, String>),
  input: Option<TaskInput>,
  request: &RunTaskRequest,
  cancel: &CancellationToken,
) -> Result<TaskRunResult, ApiError> {
  let texts = crate::missing_refs::task_texts(&spec.how)
    .filter(|(field, _)| {
      field
        .strip_prefix("env.")
        .is_none_or(|key| !request.env.contains_key(key))
    })
    .chain(
      request
        .env
        .iter()
        .map(|(key, value)| (format!("env.{key}"), value.as_str())),
    );
  crate::missing_refs::check_text(
    &format!("task/{name}"),
    texts,
    secrets,
  )?;
  let net = snap.net(&snap.world);
  let (proxy_bypass, proxy_conn) = if spec.use_egress {
    crate::workload_egress::validate(
      &snap.world,
      &net,
      &spec.server,
    )?;
    let conn = crate::workload_egress::preflight(
      &state.hub,
      &spec.server,
      false,
      cancel,
    )
    .await?;
    if request.conn.is_some_and(|bound| bound != conn) {
      return Err(crate::hub::offline(&spec.server));
    }
    if matches!(&spec.how, TaskKind::Exec { .. })
      && state.hub.exec_v2_conn_id(&spec.server, "任务分流代理")?
        != conn
    {
      return Err(crate::hub::offline(&spec.server));
    }
    (Some(crate::workload_egress::bypass(&net)), Some(conn))
  } else {
    (None, None)
  };
  let caller = format!("任务 {name}");
  let sub = |text: &str| {
    let text = crate::refs::resolve_from(
      text,
      &caller,
      &spec.server,
      &snap.world,
      &net,
      false,
    )?;
    render::substitute(&text, Some(secrets))
  };
  let env_with_overrides = |env: &BTreeMap<String, String>| {
    let mut merged = env.clone();
    merged.extend(request.env.clone());
    merged
      .into_iter()
      .map(|(k, v)| Ok((k, sub(&v)?)))
      .collect::<Result<_, ApiError>>()
  };
  let server = snap
    .world
    .servers
    .get(&spec.server)
    .ok_or_else(|| crate::world::server_not_found(&spec.server))?;
  let limits = effective_task_limits(
    spec,
    server.settings.task_limits.as_ref(),
  )?;
  let limit_conn = limits
    .as_ref()
    .map(|_| state.hub.task_limits_conn_id(&spec.server))
    .transpose()?;
  let runtime_conn = match &spec.how {
    TaskKind::Script {
      runtime_env: Some(_),
      ..
    } => Some(state.hub.task_runtime_conn_id(&spec.server)?),
    // 旧 agent 沿用按任务拉基础镜像的路径。
    TaskKind::Script { image: None, .. } => {
      state.hub.task_runtime_conn_id(&spec.server).ok()
    }
    _ => None,
  };
  let bound_conn =
    request.conn.or(proxy_conn).or(limit_conn).or(runtime_conn);
  if [request.conn, proxy_conn, limit_conn, runtime_conn]
    .into_iter()
    .flatten()
    .any(|id| Some(id) != bound_conn)
  {
    return Err(
      ApiError::new(ErrorCode::Conflict, "服务器的 agent 连接已变化")
        .with_hint("请重新运行任务"),
    );
  }
  let how = match &spec.how {
    TaskKind::Action { .. } => {
      return Err(ApiError::invalid("服务动作由控制面调用"));
    }
    TaskKind::Ping { .. } => {
      return Err(ApiError::invalid("外部报到任务由别处运行"));
    }
    TaskKind::Host { command } => {
      let job = HostExecJob {
        workload_no_proxy: proxy_bypass.clone(),
        stream: false,
        command: sub(command)?,
        timeout_secs: spec.timeout_secs,
        cwd: "/root".into(),
      };
      let r = crate::shell::run_host_cancellable(
        state.clone(),
        &format!("task:{name}"),
        spec.server.clone(),
        job,
        Some(command),
        cancel.child_token(),
      )
      .await?;
      return Ok(TaskRunResult {
        artifacts: Vec::new(),
        artifacts_warning: None,
        result: None,
        mem_peak: None,
        exit_code: Some(r.exit_code),
        timed_out: false,
        output: format!("{}{}", r.stdout, r.stderr),
        duration_ms: r.duration_ms,
      });
    }
    TaskKind::Exec {
      service,
      container,
      command,
    } => TaskHow::Exec {
      project: service.clone(),
      service: container.clone(),
      command: sub(command)?,
      env: env_with_overrides(&BTreeMap::new())?,
      cancellable: true,
    },
    TaskKind::Script {
      runtime,
      runtime_env,
      code,
      deps,
      image,
      env,
      ..
    } => {
      let env = env_with_overrides(env)?;
      let image = if let Some(conn) = runtime_conn {
        crate::task_runtimes::prepare(
          state,
          snap,
          (&spec.server, conn),
          runtime_env.as_deref().unwrap_or_else(|| runtime.key()),
          Some(*runtime),
          cancel,
        )
        .await?
        .id
      } else {
        image
          .clone()
          .unwrap_or_else(|| script_image(*runtime).to_string())
      };
      TaskHow::Script {
        image,
        local_image: runtime_conn.is_some(),
        runtime: *runtime,
        code: code.clone(),
        deps: deps.clone(),
        mirrors: server.settings.build_env.clone(),
        env,
      }
    }
    TaskKind::Container {
      image,
      command,
      env,
      mounts,
    } => TaskHow::Container {
      image: image.clone(),
      command: command.as_deref().map(&sub).transpose()?,
      env: env_with_overrides(env)?,
      mounts: mounts.clone(),
    },
  };
  let build = snap
    .agent(&spec.server)
    .and_then(|a| a.report.as_ref())
    .map(|r| r.build.as_str());
  if crate::agent_upgrade::outdated(build) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "服务器 {} 的 agent 版本太旧，不支持定时任务",
          spec.server
        ),
      )
      .with_hint("运行 wharf ops upgrade"),
    );
  }
  let conn = if matches!(
    &how,
    TaskHow::Script { .. } | TaskHow::Container { .. }
  ) {
    state
      .hub
      .task_artifacts_conn_id(&spec.server)
      .ok()
      .filter(|id| bound_conn.is_none_or(|bound| bound == *id))
  } else {
    None
  };
  let job = TaskRunJob {
    workload_no_proxy: proxy_bypass,
    limits,
    name: name.to_string(),
    how,
    input,
    network_host: false,
    out_dir: false,
    wait_for_deps: false,
    run_id: conn.map(|_| run_id),
    artifacts_max_bytes: conn.map(|_| {
      u64::from(spec.artifacts_max_mb.unwrap_or(50)) * 1024 * 1024
    }),
    artifacts_keep: conn.map(|_| spec.artifacts_keep.unwrap_or(5)),
    timeout_secs: spec.timeout_secs,
    pull: snap.pull_policy(server)?,
  };
  // 拉镜像的时间另算。
  let wait = Duration::from_secs(spec.timeout_secs + 15 * 60);
  let old_agent = matches!(&job.how, TaskHow::Script { .. })
    && !state.hub.supports_build_v2(&spec.server);
  let mut result: TaskRunResult = state
    .hub
    .call_optional_bound(
      &spec.server,
      bound_conn.or(conn),
      AgentOp::TaskRun(job),
      wait,
      None,
      cancel,
    )
    .await?;
  if old_agent {
    result.output = format!(
      "{}\n{}",
      crate::build::old_agent_warning(&spec.server),
      result.output
    );
  }
  Ok(result)
}

pub(crate) fn script_image(runtime: ScriptRuntime) -> &'static str {
  runtime.image()
}

// 管理员授权只从控制面写入的数据库字段读取，不信任请求或导入数据。
async fn action_approval(
  state: &AppState,
  name: &str,
  spec: &TaskSpec,
) -> Result<bool, ApiError> {
  let name = name.to_owned();
  let (raw, admin): (String, bool) = state.db.call(move |c| {
    c.query_row(
      "SELECT spec, COALESCE(json_extract(spec,'$._action_admin'),0) FROM tasks WHERE name=?1",
      [name],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(sql_err)
  }).await?;
  let mut saved: TaskSpec =
    serde_json::from_str(&raw).map_err(db::json_err)?;
  saved.server.clone_from(&spec.server);
  if saved != *spec {
    return Err(ApiError::new(ErrorCode::Conflict, "任务配置已变更"));
  }
  Ok(admin)
}
