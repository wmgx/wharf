use super::*;

const HOST_MAX: u64 = 600;
const OTHER_MAX: u64 = 6 * 3600;

pub(super) fn validate_task_token(
  token: &str,
  old: Option<&str>,
  used: bool,
) -> Result<(), ApiError> {
  if old == Some(token) {
    return Ok(());
  }
  if token.len() < 24
    || used
    || !token
      .bytes()
      .all(|b| b.is_ascii_graphic() && !b"/?#".contains(&b))
  {
    return Err(
      ApiError::invalid(
        "口令至少需要 24 个字符，且不能和其他任务重复",
      )
      .with_hint("留空即可由 Wharf 自动生成随机口令"),
    );
  }
  Ok(())
}

pub(crate) fn validate_script(
  runtime: ScriptRuntime,
  code: &str,
  deps: &str,
  image: Option<&str>,
) -> Result<(), ApiError> {
  if deps.len() > 16 * 1024 {
    return Err(ApiError::invalid("依赖清单不能超过 16KB"));
  }
  if runtime == ScriptRuntime::Shell && !deps.trim().is_empty() {
    return Err(ApiError::invalid("shell 脚本不支持依赖清单"));
  }
  if code.trim().is_empty() {
    return Err(ApiError::invalid("脚本内容不能为空"));
  }
  if code.len() > 256 * 1024 {
    return Err(ApiError::invalid("脚本内容不能超过 256KB"));
  }
  if image.is_some_and(|s| s.trim().is_empty()) {
    return Err(ApiError::invalid("镜像不能为空"));
  }
  Ok(())
}

pub(super) fn validate_task_refs<'a>(
  auth: &Auth,
  name: &str,
  world: &crate::world::World,
  texts: impl IntoIterator<Item = &'a str>,
) -> Result<(), ApiError> {
  use wharf_api_types::references::{
    parse_service_ref, placeholders,
  };
  for text in texts {
    for placeholder in
      placeholders(text).filter(|p| p.starts_with('@'))
    {
      let reference =
        parse_service_ref(placeholder).ok_or_else(|| {
          ApiError::invalid(format!("任务 {name} 的服务引用格式不对"))
            .with_hint("引用写作 [[@服务名]] 或 [[@服务名.端口名]]")
        })?;
      crate::token_scope::require_service(auth, reference.service)?;
      crate::refs::validate_task_ref(name, world, &reference)?;
    }
  }
  Ok(())
}

pub(super) fn validate(
  name: &str,
  spec: &TaskSpec,
  snap: &snapshot::Snapshot,
) -> Result<(), ApiError> {
  validate_name("task", name)?;
  if matches!(spec.how, TaskKind::Action { .. }) {
    scheduled::validate(name, spec, snap, true)?;
  } else {
    crate::secret_policy::validate_task(name, &spec.how)?;
  }
  let server = if let TaskKind::Exec { service, .. } = &spec.how {
    let row = snap.world.services.get(service).ok_or_else(|| {
      ApiError::not_found(format!("没有服务 {service}"))
        .with_hint("wharf service list")
    })?;
    exec_target(snap, service).unwrap_or(&row.spec.server)
  } else {
    &spec.server
  };
  let settings = &snap
    .world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?
    .settings;
  effective_task_limits(spec, settings.task_limits.as_ref())?;
  validate_schedule(spec)?;
  if let Some(n) = spec.notify_after
    && !(1..=10).contains(&n)
  {
    return Err(ApiError::invalid(
      "连续失败通知次数须在 1 到 10 之间",
    ));
  }
  if spec.use_egress {
    if matches!(spec.how, TaskKind::Ping { .. }) {
      return Err(ApiError::invalid("外部报到任务不能使用分流代理"));
    }
    crate::workload_egress::validate(
      &snap.world,
      &snap.net(&snap.world),
      server,
    )?;
    if let TaskKind::Container { env, .. }
    | TaskKind::Script { env, .. } = &spec.how
    {
      wharf_api_types::egress::workload_env(
        "127.0.0.1",
        "",
        &mut env.clone(),
      )?;
    }
  }
  if spec.skip_if_stopped && spec.how.service().is_none() {
    return Err(ApiError::invalid(
      "skip_if_stopped 仅适用于容器内执行和服务动作任务",
    ));
  }
  if let Some(mins) = spec.catch_up_mins {
    if matches!(spec.how, TaskKind::Ping { .. })
      || spec.schedule.is_empty()
    {
      return Err(ApiError::invalid(
        "补跑只适用于由 Wharf 定时执行的任务",
      ));
    }
    if !(1..=1440).contains(&mins) {
      return Err(ApiError::invalid(
        "补跑宽限时间要在 1 到 1440 分钟之间",
      ));
    }
  }
  if spec
    .artifacts_max_mb
    .is_some_and(|size| !(1..=200).contains(&size))
    || spec
      .artifacts_keep
      .is_some_and(|keep| !(1..=20).contains(&keep))
  {
    return Err(ApiError::invalid(
      "产物大小上限须为 1 到 200 MiB，保留次数须为 1 到 20",
    ));
  }
  let max = match spec.how {
    TaskKind::Host { .. } => HOST_MAX,
    _ => OTHER_MAX,
  };
  if !(1..=max).contains(&spec.timeout_secs) {
    return Err(ApiError::invalid(format!(
      "超时要在 1 到 {max} 秒之间"
    )));
  }
  let blank = |s: &str| s.trim().is_empty();
  match &spec.how {
    TaskKind::Action { .. } => {}
    TaskKind::Exec { command, .. } => {
      if blank(command) {
        return Err(ApiError::invalid("命令不能为空"));
      }
    }
    TaskKind::Script {
      code,
      image,
      deps,
      runtime,
      backup,
      ..
    } => {
      validate_script(*runtime, code, deps, image.as_deref())?;
      if let Some(backup) = backup {
        if !snap.world.servers.contains_key(&backup.to) {
          return Err(crate::world::server_not_found(&backup.to));
        }
        if backup.to == spec.server {
          return Err(
            ApiError::invalid(
              "备份目标服务器不能与任务执行服务器相同",
            )
            .with_hint("请先修改备份目标服务器或关闭备份"),
          );
        }
        wharf_api_types::backup::validate_backup_excludes(
          &backup.exclude,
        )?;
        if let Some(retention) = backup.retention {
          wharf_api_types::backup::validate_retention(retention)?;
        }
      }
    }
    TaskKind::Container { image, mounts, .. } => {
      if blank(image) {
        return Err(ApiError::invalid("镜像不能为空"));
      }
      if let Some(m) = mounts
        .iter()
        .find(|m| !m.starts_with('/') || !m.contains(':'))
      {
        return Err(ApiError::invalid(format!(
          "挂载要写成 `/宿主机路径:/容器路径[:ro]`：{m}"
        )));
      }
    }
    TaskKind::Host { command } => {
      if blank(command) {
        return Err(ApiError::invalid("命令不能为空"));
      }
    }
    TaskKind::Ping { grace_mins, .. } => {
      if !(1..=7 * 24 * 60).contains(grace_mins) {
        return Err(ApiError::invalid(
          "宽限时间要在 1 分钟到 7 天之间",
        ));
      }
    }
  }
  if spec.expect_regex && spec.expect_output.is_none() {
    return Err(ApiError::invalid(
      "开启 expect_regex 时必须同时指定 expect_output",
    ));
  }
  if let Some(ref pat) = spec.expect_output {
    if pat.is_empty() || pat.len() > 4096 {
      return Err(ApiError::invalid(
        "expect_output 长度须为 1 到 4096 字节",
      ));
    }
    if spec.expect_regex {
      compile_expect_regex(pat)?;
    }
  }
  Ok(())
}

pub(crate) fn need_perm(
  auth: &Auth,
  spec: &TaskSpec,
  world: &crate::world::World,
  core_server: Option<&str>,
) -> Result<(), crate::api::AppError> {
  if let TaskKind::Action { service, .. } = &spec.how {
    auth.require(Perm::Apply)?;
    auth.require(Perm::Use)?;
    crate::token_scope::require_service(auth, service)?;
    return Ok(());
  }
  let target = crate::host_access::HostTarget::Task(spec);
  if crate::host_access::assess(target).required {
    return crate::host_access::require_with(
      auth,
      target,
      world.servers.get(&spec.server).map(|row| &row.settings),
      core_server,
    );
  }
  auth.require(Perm::Apply)?;
  if matches!(
    spec.how,
    TaskKind::Script { .. }
      | TaskKind::Exec { .. }
      | TaskKind::Container { .. }
  ) {
    auth.require(Perm::Exec)?;
  }
  Ok(())
}

// 限定服务的令牌只新增动作任务的写权限，保留原有的详情读取规则。
pub(super) fn need_change_perm(
  auth: &Auth,
  spec: &TaskSpec,
  world: &crate::world::World,
  core_server: Option<&str>,
) -> Result<(), crate::api::AppError> {
  if let Some(allowed) = &auth.services
    && !matches!(spec.how, TaskKind::Action { .. })
  {
    return Err(
      crate::token_scope::forbidden(&auth.name, allowed, "").into(),
    );
  }
  need_perm(auth, spec, world, core_server)
}

pub(crate) fn check_cli<'a>(
  headers: &axum::http::HeaderMap,
  mut tasks: impl Iterator<Item = &'a TaskSpec>,
) -> Result<(), ApiError> {
  if crate::api::cli_api(headers).is_some_and(|api| api < 4)
    && tasks.any(|spec| matches!(spec.how, TaskKind::Action { .. }))
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "存在服务动作任务，请先运行 wharf ops self-update 升级 CLI",
    ));
  }
  Ok(())
}

pub(super) fn check_action_write(
  auth: &Auth,
  spec: &TaskSpec,
  world: &crate::world::World,
) -> Result<(), crate::api::AppError> {
  if scheduled::effect(world, &spec.how) == Some(Effect::Write) {
    auth.require(Perm::Admin)?;
  }
  Ok(())
}

pub(super) fn validate_run_env(
  env: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
  if env.len() > 64
    || env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
      > 64 * 1024
  {
    return Err(ApiError::invalid(
      "临时环境变量最多 64 个、共 64 KiB",
    ));
  }
  for (key, value) in env {
    let mut bytes = key.bytes();
    if key.starts_with("WHARF_")
      || !bytes
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
      || !bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
    {
      return Err(ApiError::invalid(
        "临时环境变量名格式不正确，且不能以 WHARF_ 开头",
      ));
    }
    if value.len() > 16 * 1024 || value.contains('\0') {
      return Err(ApiError::invalid(
        "临时环境变量值最多 16 KiB，且不能包含 NUL",
      ));
    }
  }
  Ok(())
}

pub(super) fn validate_schedule(
  spec: &TaskSpec,
) -> Result<(), ApiError> {
  if spec.schedule.is_empty()
    && !matches!(spec.how, TaskKind::Ping { .. })
  {
    return Ok(());
  }
  Cron::parse(&spec.schedule).map(|_| ())
}
