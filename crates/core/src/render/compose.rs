use super::template::{
  SecretContext, substitute_compose, substitute_values,
};
use super::*;

mod files;
mod infra;
mod settings;

pub use files::add_files;
pub use infra::{
  BACKUP_PROJECT, CORE_BACKUP_PROJECT, DEFAULT_CLOUDFLARED_IMAGE,
  TUNNEL_TOKEN_SECRET, backup_server_compose,
  core_backup_server_compose, gateway_compose, gateway_image,
  tunnel_compose,
};
use settings::{apply_compose_settings, compose_with_resolved_env};
pub use settings::{compose_target, compose_with_settings};

/// 服务数据目录：`/srv/<service>/<volume>`。
pub fn volume_dir(service: &str, volume: &str) -> String {
  format!("/srv/{service}/{volume}")
}

pub fn volume_host_dir(
  service: &str,
  v: &wharf_api_types::spec::VolumeSpec,
) -> Result<String, ApiError> {
  if let Some(path) = &v.host_path {
    return Ok(path.clone());
  }
  match &v.from_service {
    Some(raw) => {
      let (owner, volume) = crate::shared_volumes::parse_ref(raw)?;
      Ok(volume_dir(owner, volume))
    }
    None => Ok(volume_dir(service, &v.name)),
  }
}

pub fn service_dirs(name: &str, spec: &ServiceSpec) -> Vec<String> {
  let mut seen = BTreeSet::new();
  spec
    .volumes
    .iter()
    .filter(|v| v.host_path.is_none())
    .filter_map(|v| volume_host_dir(name, v).ok())
    .filter(|dir| seen.insert(dir.clone()))
    .collect()
}

#[derive(Serialize)]
pub(super) struct ComposeFile {
  pub(super) name: String,
  pub(super) services: BTreeMap<String, ComposeService>,
  #[serde(skip_serializing_if = "BTreeMap::is_empty")]
  pub(super) configs: BTreeMap<String, ComposeConfigDef>,
}

#[derive(Serialize)]
pub(super) struct ComposeConfigDef {
  pub(super) content: String,
}

#[derive(Serialize)]
pub(super) struct ComposeConfigRef {
  pub(super) source: String,
  pub(super) target: String,
}

#[derive(Serialize)]
pub(super) struct ComposeService {
  pub(super) image: String,
  pub(super) restart: &'static str,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) stop_grace_period: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) stop_signal: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) mem_limit: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) cpus: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) network_mode: Option<&'static str>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) entrypoint: Option<Vec<String>>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub(super) command: Option<Vec<String>>,
  #[serde(skip_serializing_if = "BTreeMap::is_empty")]
  pub(super) environment: BTreeMap<String, String>,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub(super) ports: Vec<String>,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub(super) volumes: Vec<Value>,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub(super) configs: Vec<ComposeConfigRef>,
  pub(super) labels: BTreeMap<String, String>,
  #[serde(skip_serializing_if = "BTreeMap::is_empty")]
  pub(super) extra_hosts: BTreeMap<String, std::net::IpAddr>,
  #[serde(flatten)]
  pub(super) runtime: BTreeMap<&'static str, Value>,
}

impl ComposeService {
  pub(super) fn with_limits(
    mut self,
    limits: Option<&wharf_api_types::spec::Limits>,
  ) -> Self {
    if let Some(limits) = limits {
      self.mem_limit = limits.memory_mb.map(|mb| format!("{mb}m"));
      self.cpus = limits.cpu_milli.map(cpus_text);
      if let Some(pids) = limits.pids {
        self.runtime.insert("pids_limit", Value::from(pids));
      }
    }
    self
  }
}

pub(super) fn to_yaml(file: &ComposeFile) -> String {
  let body = serde_yaml_ng::to_string(file).unwrap_or_default();
  format!("# 由 Wharf 生成，不要手改。\n{body}")
}

pub(crate) fn host_port(ip: &str, port: u16) -> String {
  if ip.contains(':') && !ip.starts_with('[') {
    format!("[{ip}]:{port}")
  } else {
    format!("{ip}:{port}")
  }
}

/// 构建来源的镜像名：`wharf-build/<服务>:<指纹>`。指纹来自构建配置和端口
/// （端口决定模板里的 `$PORT`），配置不变就不用重新构建。
pub fn build_image(
  name: &str,
  build: &BuildSource,
  ports: &[PortSpec],
) -> String {
  // 模板只用到容器端口（`$PORT`），宿主机端口变了不用重新构建。
  let input =
    serde_json::json!({ "build": build, "port": build_port(ports) });
  let key = hash(&input.to_string());
  format!("{BUILD_IMAGE_PREFIX}{name}:{}", &key[..12])
}

/// 构建来源模板里的 `$PORT`：第一个端口，没有端口时 8080。
pub fn build_port(ports: &[PortSpec]) -> u16 {
  ports.first().and_then(|p| p.container).unwrap_or(8080)
}

/// compose 里 cpus 的写法：500 → "0.5"，1000 → "1"，1250 → "1.25"。
pub fn cpus_text(milli: u32) -> String {
  let s = format!("{:.3}", f64::from(milli) / 1000.0);
  s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// 服务的 compose 文件。image 来源自动生成；compose 来源原样使用。
/// 端口只绑定 127.0.0.1 和内网地址，不绑定 0.0.0.0。
pub fn service_compose(
  name: &str,
  spec: &ServiceSpec,
  host_ports: &BTreeMap<String, u16>,
  bind_ips: &[String],
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<(String, SecretMounts), ApiError> {
  let (compose, mounts) =
    service_compose_base(name, spec, host_ports, bind_ips, secrets)?;
  Ok((crate::named_networks::render(name, spec, compose)?, mounts))
}

fn service_compose_base(
  name: &str,
  spec: &ServiceSpec,
  host_ports: &BTreeMap<String, u16>,
  bind_ips: &[String],
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<(String, SecretMounts), ApiError> {
  match &spec.source {
    Source::Compose { content, .. } => {
      let content = content.as_deref().unwrap_or_default();
      let updated;
      let content = if spec.extra_hosts.is_empty() {
        content
      } else {
        updated = compose_extra_hosts(name, content, spec)?;
        &updated
      };
      let component = crate::compose_env::component_settings(spec);
      let spec = component.as_ref();
      let template =
        apply_compose_settings(name, content, spec, false)?;
      let legacy = substitute_compose(name, &template, secrets);
      let Some(secrets) = secrets.filter(|_| !spec.env.is_empty())
      else {
        return legacy;
      };
      let resolved =
        compose_with_resolved_env(name, content, spec, secrets)?;
      if let Ok((text, mounts)) = &legacy
        && *mounts == resolved.1
        && (text == &resolved.0
          || parse_compose(text)? == parse_compose(&resolved.0)?)
      {
        return legacy;
      }
      Ok(resolved)
    }
    Source::Image(_) | Source::Build(_) => {
      let (mut service, files) = image_service(name, spec, secrets)?;
      for port in &spec.ports {
        let (Some(host), Some(container)) =
          (host_ports.get(&port.name), port.container)
        else {
          continue;
        };
        let protocol = if port.udp { "/udp" } else { "" };
        service
          .ports
          .push(format!("127.0.0.1:{host}:{container}{protocol}"));
        for ip in bind_ips {
          let bind = self::host_port(ip, *host);
          service.ports.push(format!("{bind}:{container}{protocol}"));
        }
      }
      service.volumes.extend(
        spec
          .volumes
          .iter()
          .filter(|v| v.host_path.is_none())
          .map(|v| {
            let host = volume_host_dir(name, v)?;
            let ro = if v.read_only { ":ro" } else { "" };
            Ok(Value::String(format!("{host}:{}{ro}", v.target)))
          })
          .collect::<Result<Vec<_>, ApiError>>()?,
      );
      let file = ComposeFile {
        configs: BTreeMap::new(),
        name: name.to_string(),
        services: BTreeMap::from([(name.to_string(), service)]),
      };
      let text = to_yaml(&file);
      Ok((
        render_image_options(name, spec, text)?,
        image_mounts(name, files),
      ))
    }
  }
}

fn render_image_options(
  name: &str,
  spec: &ServiceSpec,
  text: String,
) -> Result<String, ApiError> {
  let binds: Vec<_> = spec.volumes.iter().filter_map(|v| {
    v.host_path.as_ref().map(|path| serde_json::json!({
      "type": "bind", "source": path, "target": v.target, "read_only": v.read_only,
      "bind": {"create_host_path": false, "propagation": "rprivate"}
    }))
  }).collect();
  if binds.is_empty() && spec.user.is_none() {
    return Ok(text);
  }
  let mut doc = parse_compose(&text)?;
  if let Some(user) = &spec.user {
    doc["services"][name]["user"] = Value::String(user.clone());
  }
  if binds.is_empty() {
    return serde_yaml_ng::to_string(&doc)
      .map_err(|_| ApiError::internal("无法渲染运行用户"));
  }
  let volumes = &mut doc["services"][name]["volumes"];
  let mut all = volumes.as_sequence().cloned().unwrap_or_default();
  for bind in binds {
    all.push(
      serde_yaml_ng::to_value(bind)
        .map_err(|_| ApiError::internal("无法渲染外部挂载"))?,
    );
  }
  *volumes = Value::Sequence(all);
  serde_yaml_ng::to_string(&doc)
    .map_err(|_| ApiError::internal("无法渲染外部挂载"))
}

pub(crate) fn extra_host_error(host: &str) -> ApiError {
  ApiError::invalid(format!(
    "主机映射 {host} 格式不对或与现有映射冲突"
  ))
  .with_hint("用 NAME=IP，每个名称只留一条映射")
}

fn compose_extra_hosts(
  name: &str,
  content: &str,
  spec: &ServiceSpec,
) -> Result<String, ApiError> {
  let target =
    compose_target(name, content, spec.container.as_deref())?;
  let mut doc = parse_compose_template(content)?;
  let body = &mut doc["services"][target.as_str()];
  let mut hosts = Vec::new();
  match &body["extra_hosts"] {
    Value::Null => {}
    Value::Mapping(map) => {
      for (host, ip) in map {
        let host = host
          .as_str()
          .ok_or_else(|| extra_host_error("extra_hosts"))?;
        let ip = ip.as_str().ok_or_else(|| extra_host_error(host))?;
        hosts.push((host.to_string(), ip.to_string()));
      }
    }
    Value::Sequence(entries) => {
      for entry in entries {
        let (host, ip) = entry
          .as_str()
          .and_then(|s| {
            s.split_once('=').or_else(|| s.split_once(':'))
          })
          .ok_or_else(|| extra_host_error("extra_hosts"))?;
        hosts.push((host.to_string(), ip.to_string()));
      }
    }
    _ => return Err(extra_host_error("extra_hosts")),
  }
  let mut changed = false;
  for (host, ip) in &spec.extra_hosts {
    let mut existing = hosts
      .iter()
      .filter(|(key, _)| key.eq_ignore_ascii_case(host))
      .peekable();
    if existing.peek().is_none() {
      hosts.push((host.clone(), ip.to_string()));
      changed = true;
    } else if existing.any(|(_, value)| {
      value
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .ok()
        .as_ref()
        != Some(ip)
    }) {
      return Err(extra_host_error(host));
    }
  }
  if !changed {
    return Ok(content.to_string());
  }
  body["extra_hosts"] = Value::Sequence(
    hosts
      .into_iter()
      .map(|(host, ip)| Value::String(format!("{host}={ip}")))
      .collect(),
  );
  serde_yaml_ng::to_string(&doc)
    .map_err(|_| ApiError::internal("无法生成 Compose 主机映射"))
}

fn yaml_runtime(value: impl Serialize) -> Result<Value, ApiError> {
  serde_yaml_ng::to_value(value)
    .map_err(|_| ApiError::internal("无法渲染运行参数"))
}

fn container_timezone(value: &str) -> String {
  if let Some(offset) = value.strip_prefix('+') {
    format!("UTC-{offset}")
  } else if let Some(offset) = value.strip_prefix('-') {
    format!("UTC+{offset}")
  } else {
    value.to_owned()
  }
}

fn image_runtime(
  spec: &ServiceSpec,
) -> Result<BTreeMap<&'static str, Value>, ApiError> {
  let mut fields = BTreeMap::new();
  for (key, value) in [
    ("shm_size", yaml_runtime(spec.shm_size)?),
    ("init", yaml_runtime(spec.init)?),
    ("hostname", yaml_runtime(&spec.hostname)?),
    ("cap_add", yaml_runtime(&spec.cap_add)?),
    ("ulimits", yaml_runtime(&spec.ulimits)?),
    ("group_add", yaml_runtime(&spec.group_add)?),
    (
      "pids_limit",
      yaml_runtime(
        spec.limits.as_ref().and_then(|limits| limits.pids),
      )?,
    ),
  ] {
    if !value.is_null()
      && !value.as_sequence().is_some_and(Vec::is_empty)
      && !value
        .as_mapping()
        .is_some_and(serde_yaml_ng::Mapping::is_empty)
    {
      fields.insert(key, value);
    }
  }
  if let Some(limit) = spec.log_max {
    fields.insert("logging", yaml_runtime(serde_json::json!({
      "driver": "json-file",
      "options": {"max-size": limit.max_bytes.to_string(), "max-file": limit.max_files.to_string()},
    }))?);
  }
  Ok(fields)
}

fn image_service(
  name: &str,
  spec: &ServiceSpec,
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<(ComposeService, BTreeSet<String>), ApiError> {
  let image = match &spec.source {
    Source::Build(b) => build_image(name, b, &spec.ports),
    Source::Image(image) => image.clone(),
    Source::Compose { .. } => unreachable!(),
  };
  let mut files = BTreeSet::new();
  let mut environment = BTreeMap::new();
  for (key, value) in &spec.env {
    // compose 会对 `$` 做变量插值，原样传给容器要写成 `$$`。
    let value = substitute_values(
      value,
      secrets,
      SecretContext::Env,
      &mut files,
    )?;
    environment.insert(key.clone(), value.replace('$', "$$"));
  }
  if let Some(tz) = spec
    .timezone
    .as_deref()
    .filter(|tz| *tz != "off" && *tz != "default")
  {
    environment
      .entry("TZ".into())
      .or_insert_with(|| container_timezone(tz));
  }
  let volumes = spec.tmpfs.iter().map(|(target, size)| {
    yaml_runtime(serde_json::json!({"type": "tmpfs", "target": target, "tmpfs": {"size": size}}))
  }).collect::<Result<_, _>>()?;
  Ok((
    ComposeService {
      stop_grace_period: spec
        .stop_grace_secs
        .map(|n| format!("{n}s")),
      stop_signal: spec
        .stop_signal
        .as_deref()
        .map(wharf_api_types::compose::normalize_stop_signal)
        .transpose()?,
      configs: vec![],
      image,
      restart: "unless-stopped",
      mem_limit: spec
        .limits
        .as_ref()
        .and_then(|l| l.memory_mb)
        .map(|mb| format!("{mb}m")),
      cpus: spec
        .limits
        .as_ref()
        .and_then(|l| l.cpu_milli)
        .map(cpus_text),
      network_mode: None,
      entrypoint: None,
      command: spec.command.as_ref().map(|argv| {
        argv.iter().map(|arg| arg.replace('$', "$$")).collect()
      }),
      runtime: image_runtime(spec)?,
      environment,
      ports: Vec::new(),
      volumes,
      extra_hosts: spec.extra_hosts.clone(),
      labels: BTreeMap::from([(
        "wharf.service".to_string(),
        name.to_string(),
      )]),
    },
    files,
  ))
}

/// 试跑用的 compose：同一个镜像和环境变量，不发布端口、不自动重启。
/// 只用于 image、build 来源且没有数据卷的服务。
fn image_mounts(name: &str, files: BTreeSet<String>) -> SecretMounts {
  if files.is_empty() {
    return BTreeMap::new();
  }
  BTreeMap::from([(name.to_string(), files)])
}

pub fn trial_compose(
  name: &str,
  spec: &ServiceSpec,
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<(String, SecretMounts), ApiError> {
  let (mut service, files) = image_service(name, spec, secrets)?;
  service.restart = "no";
  service.stop_grace_period = None;
  service.labels =
    BTreeMap::from([("wharf.trial".into(), name.into())]);
  let text = to_yaml(&ComposeFile {
    configs: BTreeMap::new(),
    name: format!("{TRIAL_PROJECT_PREFIX}{name}"),
    services: BTreeMap::from([(name.to_string(), service)]),
  });
  Ok((
    render_image_options(name, spec, text)?,
    image_mounts(name, files),
  ))
}

// 容器内路径按组件比较，不能在控制面上做文件系统解析。
pub(crate) fn normalized_mount_target(
  target: &str,
) -> Option<PathBuf> {
  let target = Path::new(target);
  if !target.is_absolute() {
    return None;
  }
  let mut normalized = PathBuf::from("/");
  for component in target.components() {
    match component {
      Component::Normal(part) => normalized.push(part),
      Component::ParentDir => {
        normalized.pop();
      }
      _ => {}
    }
  }
  Some(normalized)
}

pub(crate) fn reserved_secret_mount(target: &str) -> bool {
  normalized_mount_target(target)
    .is_some_and(|path| path.starts_with(SECRET_FILE_DIR))
}

pub(super) fn check_compose_secret_volumes(
  name: &str,
  doc: &Value,
) -> Result<(), ApiError> {
  let volumes =
    doc["services"]
      .as_mapping()
      .into_iter()
      .flat_map(|services| {
        services.values().flat_map(|service| {
          service["volumes"].as_sequence().into_iter().flatten()
        })
      });
  for volume in volumes {
    let target = if let Some(short) = volume.as_str() {
      // 从右往左拆，源路径可带 Compose 变量及其默认值。
      let (head, tail) =
        short.rsplit_once(':').unwrap_or(("", short));
      if tail.starts_with('/') {
        Some(tail)
      } else {
        head.rsplit_once(':').map(|(_, target)| target)
      }
    } else {
      volume.get("target").and_then(Value::as_str)
    };
    if target.is_some_and(reserved_secret_mount) {
      return Err(ApiError::invalid(format!(
        "服务 {name} 的 compose 卷不能挂载到 {SECRET_FILE_DIR} 或其子路径"
      )));
    }
  }
  Ok(())
}

/// compose 来源的基本检查：必须有 services，P1 不支持 build。
pub fn check_compose_template(
  name: &str,
  content: &str,
) -> Result<(), ApiError> {
  let mut value: Value =
    serde_yaml_ng::from_str(content).map_err(|e| {
      ApiError::invalid(format!(
        "服务 {name} 的 compose 不是合法的 YAML：{e}"
      ))
    })?;
  let services = value
    .get("services")
    .and_then(|s| s.as_mapping())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      ApiError::invalid(format!(
        "服务 {name} 的 compose 里没有 services"
      ))
    })?;
  for (svc, body) in services {
    if body.get("build").is_some() {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的 compose 里 {} 用了 build，不在服务器上构建",
          svc.as_str().unwrap_or("?")
        ))
        .with_hint("先构建并推送镜像，compose 里改用 image"),
      );
    }
  }
  merge_compose(&mut value).map_err(|_| {
    ApiError::invalid(format!(
      "服务 {name} 的 compose YAML 合并不合法"
    ))
  })?;
  check_compose_secret_volumes(name, &value)
}

pub fn check_compose(
  name: &str,
  content: &str,
) -> Result<(), ApiError> {
  let doc = parse_compose_template(content)?;
  crate::syntax_check::validate_compose_structure(name, &doc)?;
  if let Some(field) = crate::live_limits::conflicting_limits(&doc) {
    return Err(ApiError::invalid(format!(
      "服务 {name} 的 Compose 中 {field} 与 deploy.resources.limits 对应值不一致"
    )));
  }
  check_compose_secret_volumes(name, &doc)
}
