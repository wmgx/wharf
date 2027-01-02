use super::*;

pub(crate) fn validate_limits(
  limits: &mut wharf_api_types::spec::Limits,
) -> Result<(), ApiError> {
  limits.normalize();
  if limits.memory_mb.is_some_and(|n| n < 32) {
    return Err(ApiError::invalid("内存上限至少 32 MB"));
  }
  if limits.cpu_milli.is_some_and(|n| n < 10) {
    return Err(ApiError::invalid("CPU 上限至少 0.01 核"));
  }
  Ok(())
}

pub(super) fn normalize_runtime_options(
  spec: &mut ServiceSpec,
) -> Result<(), ApiError> {
  if let Some(limits) = &mut spec.limits {
    validate_limits(limits)?;
    if limits.is_empty() {
      spec.limits = None;
    }
  }
  for limits in spec.container_limits.values_mut() {
    validate_limits(limits)?;
  }
  spec.container_limits.retain(|_, limits| !limits.is_empty());
  for cap in &mut spec.cap_add {
    *cap = cap.to_ascii_uppercase();
    if let Some(value) = cap.strip_prefix("CAP_") {
      *cap = value.to_owned();
    }
    if !CAPABILITIES.contains(&cap.as_str()) {
      return Err(
        ApiError::invalid(format!("内核能力 {cap} 不支持"))
          .with_hint("填写具体能力名，例如 NET_BIND_SERVICE"),
      );
    }
  }
  spec.cap_add.sort_unstable();
  spec.cap_add.dedup();
  Ok(())
}

const CAPABILITIES: &[&str] = &[
  "AUDIT_CONTROL",
  "AUDIT_READ",
  "AUDIT_WRITE",
  "BLOCK_SUSPEND",
  "BPF",
  "CHECKPOINT_RESTORE",
  "CHOWN",
  "DAC_OVERRIDE",
  "DAC_READ_SEARCH",
  "FOWNER",
  "FSETID",
  "IPC_LOCK",
  "IPC_OWNER",
  "KILL",
  "LEASE",
  "LINUX_IMMUTABLE",
  "MAC_ADMIN",
  "MAC_OVERRIDE",
  "MKNOD",
  "NET_ADMIN",
  "NET_BIND_SERVICE",
  "NET_BROADCAST",
  "NET_RAW",
  "PERFMON",
  "SETFCAP",
  "SETGID",
  "SETPCAP",
  "SETUID",
  "SYS_ADMIN",
  "SYS_BOOT",
  "SYS_CHROOT",
  "SYS_MODULE",
  "SYS_NICE",
  "SYS_PACCT",
  "SYS_PTRACE",
  "SYS_RAWIO",
  "SYS_RESOURCE",
  "SYS_TIME",
  "SYS_TTY_CONFIG",
  "SYSLOG",
  "WAKE_ALARM",
];

fn validate_runtime_options(
  spec: &ServiceSpec,
) -> Result<(), ApiError> {
  if matches!(spec.source, Source::Compose { .. })
    && let Some(field) = spec.image_runtime_fields().next()
  {
    return Err(
      ApiError::invalid(format!("{field} 只用于镜像和构建来源"))
        .with_hint(format!(
          "在 Compose 的 services.<组件>.{field} 设置"
        )),
    );
  }
  if !matches!(spec.source, Source::Compose { .. })
    && !spec.container_limits.is_empty()
  {
    return Err(ApiError::invalid(
      "container_limits 只用于 Compose 来源",
    ));
  }
  if spec.pull_policy.is_some()
    && matches!(spec.source, Source::Build(_))
  {
    return Err(ApiError::invalid(
      "pull_policy 只用于镜像和 Compose 来源",
    ));
  }
  if spec.pull_policy
    == Some(wharf_api_types::spec::ImagePullMode::Never)
    && spec.auto_update
  {
    return Err(ApiError::invalid(
      "pull_policy=never 不能开启自动更新",
    ));
  }
  if spec
    .command
    .as_ref()
    .is_some_and(|argv| argv.iter().any(|arg| arg.contains('\0')))
  {
    return Err(ApiError::invalid("启动参数不合法")
      .with_hint("逐个传入参数；需要 shell 时显式提供相应 argv，镜像 ENTRYPOINT 仍会保留"));
  }
  if spec.shm_size == Some(0) {
    return Err(
      ApiError::invalid("共享内存大小不合法")
        .with_hint("例如 --shm-size 128m"),
    );
  }
  if let Some(log) = &spec.log_max {
    log.validate()?;
  }
  if spec.hostname.as_ref().is_some_and(|hostname| {
    hostname.len() > 253
      || hostname.split('.').any(|label| {
        label.is_empty()
          || label.len() > 63
          || label.starts_with('-')
          || label.ends_with('-')
          || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
      })
  }) {
    return Err(
      ApiError::invalid("容器主机名不合法")
        .with_hint("例如 --hostname worker-a"),
    );
  }
  for group in &spec.group_add {
    if let Some(host) = group.strip_prefix("host:") {
      if !wharf_api_types::spec::HOST_GROUPS.contains(&host) {
        return Err(
          ApiError::invalid(format!("宿主机组 {host} 不支持"))
            .with_hint("可选 host:video、host:render、host:dialout"),
        );
      }
      continue;
    }
    if group.is_empty()
      || !group
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
      return Err(ApiError::invalid(format!(
        "容器组 {group} 不支持"
      )));
    }
  }
  for (name, limit) in &spec.ulimits {
    const NAMES: &[&str] = &[
      "as",
      "core",
      "cpu",
      "data",
      "fsize",
      "locks",
      "memlock",
      "msgqueue",
      "nice",
      "nofile",
      "nproc",
      "rss",
      "rtprio",
      "rttime",
      "sigpending",
      "stack",
    ];
    let bound = |value| if value == -1 { i64::MAX } else { value };
    if !NAMES.contains(&name.as_str())
      || limit.soft < -1
      || limit.hard < -1
      || (limit.soft == -1 && limit.hard != -1)
      || bound(limit.soft) > bound(limit.hard)
    {
      return Err(
        ApiError::invalid(format!(
          "{name} 的软上限必须小于等于硬上限"
        ))
        .with_hint("例如 --add-ulimit nofile=1024:2048"),
      );
    }
  }
  for (target, size) in &spec.tmpfs {
    if *size == 0
      || !target.starts_with('/')
      || target.contains(['\0', '$'])
      || target[1..]
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
      return Err(
        ApiError::invalid(format!(
          "tmpfs {target} 需要绝对规范路径和正数大小"
        ))
        .with_hint("例如 --add-tmpfs /tmp:64m"),
      );
    }
    let path = std::path::Path::new(target);
    for other in spec
      .volumes
      .iter()
      .map(|volume| &volume.target)
      .chain(spec.files.iter().map(|file| &file.path))
      .chain(spec.tmpfs.keys().filter(|other| *other != target))
      .map(String::as_str)
      .chain(std::iter::once(crate::render::SECRET_FILE_DIR))
    {
      let other_path = std::path::Path::new(other);
      if path.starts_with(other_path) || other_path.starts_with(path)
      {
        return Err(
          ApiError::invalid(format!(
            "tmpfs {target} 与挂载 {other} 冲突"
          ))
          .with_hint("换一个临时目录"),
        );
      }
    }
  }
  if let Some(value) = spec.timezone.as_deref() {
    crate::config_api::validate_container_timezone(value)?;
  }
  Ok(())
}

pub(super) fn validate_deploy_options(
  name: &str,
  spec: &ServiceSpec,
) -> Result<(), ApiError> {
  validate_runtime_options(spec)?;
  if matches!(spec.source, Source::Compose { .. })
    && (spec.stop_grace_secs.is_some() || spec.stop_signal.is_some())
  {
    return Err(
      ApiError::invalid(format!(
        "服务 {name} 的停机选项仅支持镜像和构建来源"
      ))
      .with_hint(
        "在 compose 文件里设置 stop_grace_period 或 stop_signal",
      ),
    );
  }
  if spec
    .stop_grace_secs
    .is_some_and(|n| !(1..=600).contains(&n))
  {
    return Err(ApiError::invalid(format!(
      "服务 {name} 的优雅停机等待时长需在 1 到 600 秒之间"
    )));
  }
  if let Some(signal) = &spec.stop_signal {
    wharf_api_types::compose::normalize_stop_signal(signal).map_err(
      |mut err| {
        err.message = format!("服务 {name} 的停机信号不支持");
        err
      },
    )?;
  }
  if let Some(cmd) = &spec.init_cmd {
    if cmd.trim().is_empty() {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的初始化命令不能为空"
      )));
    }
    if cmd.len() > 4096 {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的初始化命令不能超过 4096 字节"
      )));
    }
    if let Source::Compose {
      content: Some(yaml),
      ..
    } = &spec.source
    {
      crate::render::compose_target(
        name,
        yaml,
        spec.container.as_deref(),
      )
      .map_err(|error| {
        error.with_hint(
          "在 container 中指定执行初始化命令的 compose 服务",
        )
      })?;
    }
  }
  if let Some(secs) = spec.init_timeout_secs {
    if !(10..=1800).contains(&secs) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的初始化超时需在 10 到 1800 秒之间"
      )));
    }
    if spec.init_cmd.is_none() {
      return Err(ApiError::invalid(format!(
        "服务 {name} 没有设置初始化命令，不能单独设置初始化超时"
      )));
    }
  }
  Ok(())
}
