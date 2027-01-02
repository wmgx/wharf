use super::build::check_build;
use super::*;

pub(super) fn validate_service(
  world: &World,
  name: &str,
  spec: &ServiceSpec,
) -> Result<(), ApiError> {
  validate_name("服务", name)?;
  if spec
    .start_timeout_secs
    .is_some_and(|n| !(10..=1800).contains(&n))
  {
    return Err(ApiError::invalid(
      "启动等待上限需在 10 到 1800 秒之间",
    ));
  }
  validate_tags(&spec.tags)?;
  validate_display_metadata(spec)?;
  if let Some(host) = &spec.primary_domain {
    if is_wildcard_hostname(host) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的主域名不能是泛域名 {host}"
      )));
    }
    let Some(route) = world.routes.get(host) else {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的主域名 {host} 不存在"
        ))
        .with_hint("请先为该服务绑定此域名，或清空主域名设置"),
      );
    };
    if route.spec.service != name {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的主域名 {host} 未指向该服务"
        ))
        .with_hint("只能选择指向该服务的域名作为主域名"),
      );
    }
    if route.spec.expires_at.is_some() {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的主域名 {host} 不能设为临时分享域名"
      )));
    }
  }
  crate::updates::validate_ignore(spec)?;
  crate::compose_env::validate(spec)?;
  if let Some(user) = &spec.user {
    let valid = |part: &str| {
      !part.is_empty()
        && part.len() <= 128
        && part.bytes().all(|c| {
          c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')
        })
    };
    let valid = user
      .split_once(':')
      .map_or_else(|| valid(user), |(u, g)| valid(u) && valid(g));
    if !valid || matches!(spec.source, Source::Compose { .. }) {
      return Err(ApiError::invalid(
        "运行用户仅用于镜像和构建来源，格式为用户或用户:组",
      ));
    }
  }
  validate_deploy_options(name, spec)?;
  if name.starts_with(GATEWAY_PROJECT_PREFIX) {
    return Err(ApiError::invalid(format!(
      "服务名不能以 {GATEWAY_PROJECT_PREFIX} 开头，它留给网关用"
    )));
  }
  if name == crate::render::BACKUP_PROJECT {
    return Err(ApiError::invalid(format!(
      "服务名 {name} 留给备份服务用，换一个名字"
    )));
  }
  if matches!(
    name,
    crate::render::CORE_BACKUP_PROJECT | crate::core_backup::REPO
  ) {
    return Err(ApiError::invalid(format!(
      "服务名 {name} 留给控制面备份用，换一个名字"
    )));
  }
  if !world.servers.contains_key(&spec.server) {
    return Err(server_not_found(&spec.server));
  }
  if spec.lan.is_some()
    && matches!(spec.source, Source::Compose { .. })
  {
    return Err(
      ApiError::invalid(format!(
        "服务 {name} 的局域网开关仅支持镜像和构建来源"
      ))
      .with_hint("在 Compose 的 ports 中显式设置绑定地址"),
    );
  }
  if spec.lan == Some(true)
    && world.servers[&spec.server].settings.lan_addrs.is_empty()
  {
    return Err(
      ApiError::invalid(format!(
        "服务器 {} 没有局域网地址",
        spec.server
      ))
      .with_hint("先配置服务器的 LAN 地址，或恢复继承"),
    );
  }
  for host in spec.extra_hosts.keys() {
    if host == "host.docker.internal"
      || !normalize_hostname(host)
        .is_ok_and(|normalized| normalized == *host)
    {
      return Err(crate::render::extra_host_error(host));
    }
  }
  if let Some(backup) = &spec.backup {
    if spec.volumes.iter().any(|v| v.host_path.is_some())
      && !spec.files.iter().any(|file| file.init_only)
      && !spec
        .volumes
        .iter()
        .any(|v| v.host_path.is_none() && v.from_service.is_none())
    {
      return Err(ApiError::invalid(format!(
        "服务 {name} 没有自有托管卷，外部卷和共享卷需要单独备份"
      )));
    }
    wharf_api_types::backup::validate_backup_excludes(
      &backup.exclude,
    )?;
    if let Some(retention) = backup.retention {
      wharf_api_types::backup::validate_retention(retention)?;
    }
    if !world.servers.contains_key(&backup.to) {
      return Err(server_not_found(&backup.to));
    }
    if backup.to == spec.server {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的备份要存到另一台服务器，不能是它所在的 {}",
        spec.server
      )));
    }
    if spec.volumes.is_empty()
      && !spec.files.iter().any(|file| file.init_only)
      && !matches!(spec.source, Source::Compose { .. })
    {
      return Err(ApiError::invalid(format!(
        "服务 {name} 没有数据卷，不需要备份"
      )));
    }
  }
  if matches!(spec.source, Source::Build(_))
    && spec.effective_auto_update_policy()
      != wharf_api_types::spec::AutoUpdatePolicy::Digest
  {
    return Err(
      ApiError::invalid(format!(
        "服务 {name} 是代码构建来源，自动更新策略只能为 digest"
      ))
      .with_hint(
        "SemVer（patch / minor）策略只用于镜像和 Compose 来源",
      ),
    );
  }
  if spec.auto_update_backup && spec.backup.is_none() {
    return Err(
      ApiError::invalid(format!(
        "服务 {name} 开启了更新前自动备份，但未配置备份策略"
      ))
      .with_hint(format!(
        "先配置备份：wharf data backup set {name} --to <服务器>，或加 --no-backup-before-update 关闭"
      )),
    );
  }
  match &spec.source {
    Source::Image(image) => {
      if image.trim().is_empty()
        || image.contains(char::is_whitespace)
      {
        return Err(ApiError::invalid(format!(
          "服务 {name} 的镜像名不合法"
        )));
      }
    }
    Source::Build(b) => check_build(name, b)?,
    Source::Compose { content, file } => {
      let Some(content) = content else {
        return Err(
          ApiError::invalid(format!(
            "服务 {name} 的 compose 内容为空{}",
            file
              .as_ref()
              .map(|f| format!(
                "（file = {f} 需要由 CLI 读取后提交）"
              ))
              .unwrap_or_default()
          ))
          .with_hint("用 wharf CLI 提交，它会读取文件内容"),
        );
      };
      crate::render::check_compose_template(name, content)?;
      if !spec.volumes.is_empty() {
        return Err(ApiError::invalid(format!(
          "服务 {name}：compose 来源的数据卷请直接写在 compose 文件里"
        )));
      }
    }
  }
  crate::host_access::validate_service_ports(world, name, spec)?;
  let mut port_names = BTreeSet::new();
  for port in &spec.ports {
    validate_name("端口", &port.name)?;
    if !port_names.insert(&port.name) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的端口名 {} 重复",
        port.name
      )));
    }
    let p = &port.name;
    if port.container == Some(0) || port.host == Some(0) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的端口 {p} 不能是 0"
      )));
    }
    match spec.source {
      Source::Compose { .. } => {
        if port.container.is_some() {
          return Err(ApiError::invalid(format!(
            "服务 {name} 的端口 {p}：compose 来源只填宿主机端口 host，容器端口写在 compose 里"
          )));
        }
        if port.host.is_none() {
          return Err(ApiError::invalid(format!(
            "服务 {name} 的端口 {p}：compose 来源要填 compose 里发布的宿主机端口 host"
          )));
        }
      }
      Source::Image(_) | Source::Build(_) => {
        if port.container.is_none() {
          return Err(ApiError::invalid(format!(
            "服务 {name} 的端口 {p}：要填容器内端口 container"
          )));
        }
      }
    }
  }
  crate::shared_volumes::validate_service(name, spec)?;
  crate::data::validate_extra_logs(name, spec)?;
  wharf_api_types::spec::validate_wait_for(spec)?;
  wharf_api_types::spec::validate_service_links(name, &spec.links)?;
  if let Some(schedule) = &spec.restart_schedule {
    crate::tasks::restart_schedule::validate(schedule)?;
  }
  let mut volume_names = BTreeSet::new();
  for volume in &spec.volumes {
    if let Some(owner) = &volume.owner
      && (volume.from_service.is_some()
        || volume.host_path.is_some()
        || (owner != "auto"
          && wharf_api_types::spec::parse_uid_gid(owner).is_none()))
    {
      return Err(
        ApiError::invalid(format!(
          "卷 {} 的属主只用于自有托管目录",
          volume.name
        ))
        .with_hint(
          "填写 UID:GID 或 auto，或用 --unset-volume-owner 清除",
        ),
      );
    }
    if let Some(host_path) = &volume.host_path {
      if !volume.name.is_empty() || volume.from_service.is_some() {
        return Err(ApiError::invalid(
          "外部挂载不能同时声明卷名或共享卷",
        ));
      }
      wharf_api_types::adopt_data::validate_host_bind(
        host_path,
        &volume.target,
      )?;
      let target = std::path::Path::new(&volume.target);
      if spec.volumes.iter().any(|v| {
        !std::ptr::eq(v, volume)
          && (target.starts_with(&v.target)
            || std::path::Path::new(&v.target).starts_with(target))
      }) || spec
        .files
        .iter()
        .any(|f| std::path::Path::new(&f.path).starts_with(target))
      {
        return Err(ApiError::invalid(format!(
          "外部挂载 {} 与其他挂载或文件重叠",
          volume.target
        )));
      }
      continue;
    }
    validate_name("数据卷", &volume.name)?;
    if !volume_names.insert(&volume.name) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的数据卷名 {} 重复",
        volume.name
      )));
    }
    if !volume.target.starts_with('/') || volume.target.contains(':')
    {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的数据卷 {} 的挂载点必须是容器内的绝对路径",
        volume.name
      )));
    }
    if crate::render::reserved_secret_mount(&volume.target) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的数据卷 {} 不能挂载到 {} 或其子路径",
        volume.name,
        crate::render::SECRET_FILE_DIR
      )));
    }
  }
  check_files(name, &spec.files)?;
  crate::project_files::validate(name, spec)?;
  for key in spec.env.keys() {
    let ok = !key.is_empty()
      && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
      && !key.as_bytes()[0].is_ascii_digit();
    if !ok {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的环境变量名 {key} 不合法"
      )));
    }
  }
  Ok(())
}

/// 配置文件：容器内绝对路径、不重复，单个 64 KB 以内，最多 20 个。
fn check_files(
  name: &str,
  files: &[wharf_api_types::spec::FileSpec],
) -> Result<(), ApiError> {
  if files.len() > 20 {
    return Err(ApiError::invalid(format!(
      "服务 {name} 的配置文件超过 20 个"
    )));
  }
  let mut paths = BTreeSet::new();
  for f in files {
    if f.file.is_some() {
      return Err(ApiError::invalid(format!("服务 {name} 的配置文件 {} 的 file 字段需要由 CLI 读取后提交", f.path))
        .with_hint("用 wharf plan -f 提交，CLI 会自动读取外置文件"));
    }
    let dir = crate::render::SECRET_FILE_DIR;
    if crate::render::reserved_secret_mount(&f.path) {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的配置文件路径 {} 不能放在 {dir}/ 下",
          f.path
        ))
        .with_hint(
          "该目录保留给 [[FILE:SECRET]]，普通配置文件请换其他路径",
        ),
      );
    }
    let ok = f.path.starts_with('/')
      && !f.path.ends_with('/')
      && !f.path.split('/').any(|p| p == ".." || p == ".")
      && !f.path.chars().any(|c| c.is_whitespace() || c == ':');
    if !ok {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的配置文件路径 {} 不对，要写容器内的绝对路径，例如 /etc/app/config.yaml",
        f.path
      )));
    }
    if !paths.insert(&f.path) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的配置文件 {} 重复",
        f.path
      )));
    }
    if f.content.len() > 64 * 1024 {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的配置文件 {} 超过 64 KB",
          f.path
        ))
        .with_hint("大文件放进数据卷，用 wharf 的文件上传"),
      );
    }
  }
  Ok(())
}
