//! `wharf.toml` 清单定义与解析校验。

use std::{
  collections::{BTreeMap, BTreeSet},
  path::{Path, PathBuf},
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use wharf_api_types::{
  ApiError, build, normalize_host,
  references::{parse_placeholder, placeholders},
  spec::{
    BuildSource, LinkMode, PortSpec, RouteDnsMode, RouteProfile,
    RouteSpec, SsoMode, SsoSpec, VolumeSpec, parse_uid_gid,
  },
  symlink::check_relative_entry,
  validate_name,
  verify::{
    MAX_VERIFY_PATHS, VerifyPathCheck, VerifyRequest,
    validate_path_check, validate_verify_request,
  },
};

use crate::client::CliResult;

pub(crate) const MANIFEST_FILE: &str = "wharf.toml";

const HOOK_FIELD_HINTS: &[&str] = &[
  "pre_up",
  "post_up",
  "pre_deploy",
  "post_deploy",
  "hooks",
  "hook",
  "scripts",
];

/// 项目根目录 `wharf.toml` 清单。
/// 注意：为兼容 TOML 序列化规则，标量字段声明在表与数组表字段之前。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct WharfManifest {
  /// 服务名；省略时按项目目录名推导（同 `wharf deploy`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// 目标服务器名；新建省略时单机自动选，已有服务省略时保持线上现值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  /// 构建覆盖项；省略时沿用 `wharf deploy` 自动识别（已有服务保持线上现值）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub build: Option<UpBuildSpec>,
  /// 服务端口列表（复用 `PortSpec`）；省略时新建按自动识别端口，已有服务保持线上现值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ports: Option<Vec<PortSpec>>,
  /// 环境变量；密钥只能写 `[[NAME]]` 引用。已有服务中未写出的键保持线上现值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub env: Option<BTreeMap<String, String>>,
  /// 数据目录挂载（复用 `VolumeSpec`）；省略时已有服务保持线上现值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub volumes: Option<Vec<VolumeSpec>>,
  /// 显式声明的服务关联（目标服务名 → 备注），仅用于依赖视图与迁移/改名/删除提醒，不改变启停顺序；省略时已有服务保持线上现值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub links: Option<BTreeMap<String, String>>,
  /// 域名及门禁配置（字段复用 `RouteSpec`）；删掉某个域名时不自动删除线上路由，只提示。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub routes: Option<Vec<UpRouteSpec>>,
  /// 发布验收配置（`wharf up --apply` 成功后自动执行；加 `--no-verify` 跳过）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub verify: Option<UpVerifySpec>,
}

/// 项目发布验收配置（`wharf.toml` 的 `[verify]` 段）。
/// 标量字段声明在数组表字段之前，保证 TOML 序列化兼容。
#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct UpVerifySpec {
  /// 总超时上限（如 `"60s"`、`"2m"`），默认 `"60s"`，最大 300 秒。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timeout: Option<String>,
  /// 单路径快捷验收路径（以 `/` 开头）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// 单路径快捷验收的期望状态码（100–599，需配合 `path`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<u16>,
  /// 单路径快捷验收的期望关键字（需配合 `path`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keyword: Option<String>,
  /// 指定验收目标域名（省略时默认验收服务自身及其关联路由）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub host: Option<String>,
  /// 默认端口名（无路由或经端口探测时使用）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  /// 多路径验收列表（`[[verify.paths]]`）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<VerifyPathCheck>,
}

/// 构建覆盖项（复用 `BuildSource` 字段，源码包由 `wharf up` 自动打包上传）。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct UpBuildSpec {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dockerfile: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dockerfile_content: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub template: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub base: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub install: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub start: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub push_to: Option<String>,
  // ---- 以下为表字段 ----
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub build_args: Option<BTreeMap<String, String>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub build_secrets: Option<BTreeMap<String, String>>,
}

impl UpBuildSpec {
  pub fn is_empty(&self) -> bool {
    self.path.is_none()
      && self.dockerfile.is_none()
      && self.dockerfile_content.is_none()
      && self.template.is_none()
      && self.base.is_none()
      && self.install.is_none()
      && self.start.is_none()
      && self.target.is_none()
      && self.push_to.is_none()
      && self.build_args.as_ref().is_none_or(BTreeMap::is_empty)
      && self.build_secrets.as_ref().is_none_or(BTreeMap::is_empty)
  }

  pub(crate) fn from_build_source(
    b: &BuildSource,
    safe_build_args: BTreeMap<String, String>,
  ) -> Option<Self> {
    let spec = Self {
      path: b.path.clone(),
      dockerfile: b.dockerfile.clone(),
      dockerfile_content: b.dockerfile_content.clone(),
      template: b.template.clone(),
      base: b.base.clone(),
      install: b.install.clone(),
      start: b.start.clone(),
      target: b.target.clone(),
      push_to: b.push_to.clone(),
      build_args: (!safe_build_args.is_empty())
        .then_some(safe_build_args),
      build_secrets: (!b.build_secrets.is_empty())
        .then(|| b.build_secrets.clone()),
    };
    (!spec.is_empty()).then_some(spec)
  }
}

/// 项目域名与门禁配置（字段与语义直接复用 `RouteSpec` / `SsoSpec`）。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct UpRouteSpec {
  pub hostname: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup_gateway: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failover_minutes: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dns_ttl: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dns: Option<RouteDnsMode>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub link: Option<LinkMode>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auth: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub internal: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rate_limit: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub block_scanners: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cf_origin_only: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub security_headers: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub noindex: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub compress: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cache_static: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mask_5xx: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub profile: Option<RouteProfile>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default_path: Option<String>,
  /// 代登录默认应用账号名（仅配合 `sso.mode = "login"` 且 `use_account = true`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sso_account: Option<String>,
  // ---- 以下为表字段 ----
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sso: Option<SsoSpec>,
}

impl UpRouteSpec {
  pub(crate) fn from_route_spec(spec: &RouteSpec) -> Self {
    Self {
      hostname: spec.hostname.clone(),
      port: spec.port.clone(),
      gateway: spec.gateway.clone(),
      backup_gateway: spec.backup_gateway.clone(),
      failover_minutes: spec.failover_minutes,
      dns_ttl: spec.dns_ttl,
      dns: (!spec.dns.is_auto()).then_some(spec.dns),
      link: (!spec.link.is_auto()).then_some(spec.link),
      auth: spec.auth.then_some(true),
      internal: spec.internal.then_some(true),
      rate_limit: spec.rate_limit,
      block_scanners: spec.block_scanners.then_some(true),
      cf_origin_only: spec.cf_origin_only.then_some(true),
      disabled: spec.disabled.then_some(true),
      security_headers: spec.security_headers.then_some(true),
      noindex: spec.noindex.then_some(true),
      compress: spec.compress.then_some(true),
      cache_static: spec.cache_static.then_some(true),
      mask_5xx: spec.mask_5xx.then_some(true),
      profile: spec.profile,
      default_path: spec.default_path.clone(),
      sso_account: None,
      sso: spec.sso.clone(),
    }
  }
}

pub(crate) fn detect_env_plaintext_secret(
  key: &str,
  value: &str,
) -> Option<&'static str> {
  super::secret::detect_plaintext_secret(key, value)
}

/// 规范化 `build.path`：`.` 与 `./` 表示项目根目录，规范化为 `None`；
/// 子目录返回去除 `./` 后的相对路径；空字符串、绝对路径、含 `..` 或 `\` 返回错误。
pub(crate) fn normalize_build_path(
  raw: &str,
) -> Result<Option<String>, &'static str> {
  if raw.trim().is_empty() {
    return Err("不能为空");
  }
  if raw.starts_with('/') || raw.contains('\\') {
    return Err("须为项目内相对路径");
  }
  let rel = check_relative_entry(Path::new(raw))
    .map_err(|_| "须为项目内相对路径（不能包含 .. 或绝对路径）")?;
  if rel.as_os_str().is_empty() {
    return Ok(None);
  }
  let parts: Vec<&str> = rel
    .components()
    .filter_map(|c| match c {
      std::path::Component::Normal(s) => s.to_str(),
      _ => None,
    })
    .collect();
  if parts.is_empty() {
    Ok(None)
  } else {
    Ok(Some(parts.join("/")))
  }
}

/// 校验项目目录存在，只读 `<dir>/wharf.toml`，绝不向上级目录递归查找。
pub(crate) fn manifest_path_in_dir(dir: &Path) -> CliResult<PathBuf> {
  let meta = std::fs::metadata(dir).map_err(|e| {
    ApiError::invalid(format!("读取目录 {} 失败：{e}", dir.display()))
  })?;
  if !meta.is_dir() {
    return Err(
      ApiError::invalid(format!("{} 不是目录", dir.display()))
        .with_hint(
          "wharf up 接收项目目录，例如 wharf up 或 wharf up ./app",
        )
        .into(),
    );
  }
  Ok(dir.join(MANIFEST_FILE))
}

pub(crate) fn load_manifest(
  dir: &Path,
) -> CliResult<(PathBuf, WharfManifest)> {
  let path = manifest_path_in_dir(dir)?;
  let meta = match std::fs::metadata(&path) {
    Ok(meta) => meta,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Err(
        ApiError::invalid(format!(
          "{} 里没有 {MANIFEST_FILE}",
          dir.display()
        ))
        .with_hint(
          "wharf up 只读取指定目录下的 wharf.toml，不会向上级目录查找；可先运行 wharf up --init 生成",
        )
        .suggest("wharf up --init")
        .into(),
      );
    }
    Err(e) => {
      return Err(
        ApiError::invalid(format!(
          "读取 {} 失败：{e}",
          path.display()
        ))
        .into(),
      );
    }
  };
  if !meta.is_file() {
    return Err(
      ApiError::invalid(format!("{} 不是普通文件", path.display()))
        .into(),
    );
  }
  let text = std::fs::read_to_string(&path).map_err(|e| {
    ApiError::invalid(format!("读取 {} 失败：{e}", path.display()))
  })?;
  let manifest = parse_and_validate_manifest(&path, dir, &text)?;
  Ok((path, manifest))
}

/// 字段的点分路径，不带 Option 层产生的 `?`。
fn field_path(path: &serde_ignored::Path) -> String {
  use serde_ignored::Path;
  let (parent, key) = match path {
    Path::Root => return String::new(),
    Path::Some { parent }
    | Path::NewtypeStruct { parent }
    | Path::NewtypeVariant { parent } => return field_path(parent),
    Path::Seq { parent, index } => (parent, index.to_string()),
    Path::Map { parent, key } => (parent, key.clone()),
  };
  let parent = field_path(parent);
  if parent.is_empty() {
    key
  } else {
    format!("{parent}.{key}")
  }
}

pub(crate) fn parse_and_validate_manifest(
  path: &Path,
  dir: &Path,
  text: &str,
) -> CliResult<WharfManifest> {
  let mut unknown = Vec::new();
  let de = toml::Deserializer::parse(text).map_err(|e| {
    ApiError::invalid(format!("{} 语法不对：{e}", path.display()))
  })?;
  let manifest: WharfManifest =
    serde_ignored::deserialize(de, |p| unknown.push(field_path(&p)))
      .map_err(|e| {
        ApiError::invalid(format!(
          "{} 字段格式不对：{e}",
          path.display()
        ))
      })?;

  let mut errors = Vec::new();
  let mut hook_hint = false;
  let mut unknown_details = Vec::new();
  for field in &unknown {
    let first = field.split('.').next().unwrap_or_default();
    if HOOK_FIELD_HINTS.contains(&first) {
      hook_hint = true;
    }
    let line = super::render::find_key_line(text, field);
    unknown_details.push(json!({ "field": field, "line": line }));
    match line {
      Some(line) => {
        errors.push(format!("未知字段 `{field}`（第 {line} 行）"))
      }
      None => errors.push(format!("未知字段 `{field}`")),
    }
  }

  validate_manifest_semantics(dir, &manifest, &mut errors);

  if !errors.is_empty() {
    let mut message = format!(
      "{} 发现 {} 处配置错误：",
      path.display(),
      errors.len()
    );
    for item in &errors {
      message.push_str("\n- ");
      message.push_str(item);
    }
    let mut err = ApiError::invalid(message).with_details(json!({
      "file": path.display().to_string(),
      "errors": errors,
      "unknown_fields": unknown_details,
    }));
    err = if hook_hint {
      err.with_hint(
        "wharf.toml 不支持本机钩子（如 pre_up），任何内容都不会在本机执行；修正配置后重试",
      )
    } else {
      err.with_hint(
        "核对 wharf.toml 字段与格式（可用 wharf schema wharf_manifest 查阅字段定义）",
      )
    };
    return Err(err.into());
  }

  Ok(manifest)
}

fn validate_manifest_semantics(
  dir: &Path,
  m: &WharfManifest,
  errors: &mut Vec<String>,
) {
  if let Some(name) = &m.name {
    validate_service_name(name, errors);
  } else if let Err(err) = crate::commands::dir_name(dir) {
    match err {
      crate::client::CliError::Api(e) => {
        errors.push(format!("服务名推导失败：{}", e.message));
      }
      crate::client::CliError::Exit(_) => {
        errors.push(
          "从目录名取不出服务名，请在 wharf.toml 填写 name".into(),
        );
      }
    }
  }

  if let Some(server) = &m.server
    && let Err(e) = validate_name("服务器", server)
  {
    errors.push(e.message);
  }

  if let Some(b) = &m.build {
    validate_build(b, errors);
  }

  let mut port_names = BTreeSet::new();
  let mut udp_ports = BTreeSet::new();
  if let Some(ports) = &m.ports {
    for (idx, p) in ports.iter().enumerate() {
      if let Err(e) = validate_name("端口", &p.name) {
        errors.push(format!("ports[{idx}]：{}", e.message));
      } else if !port_names.insert(p.name.clone()) {
        errors.push(format!("端口名 {} 重复", p.name));
      }
      if p.udp {
        udp_ports.insert(p.name.clone());
      }
      if p.container.is_none_or(|c| c == 0) {
        errors.push(format!(
          "ports[{idx}]（{}）：构建来源必须填写非零 container 端口",
          p.name
        ));
      }
      if p.host == Some(0) {
        errors.push(format!(
          "ports[{idx}]（{}）：host 端口不能为 0",
          p.name
        ));
      }
    }
  }

  if let Some(env) = &m.env {
    for (key, value) in env {
      if key.is_empty()
        || key.contains('=')
        || key.contains('\0')
        || key.contains('\n')
      {
        errors.push(format!("环境变量名 {key:?} 不合法"));
        continue;
      }
      for raw in placeholders(value) {
        if let Err(e) = parse_placeholder(raw, true) {
          errors.push(format!("环境变量 {key}：{}", e.message));
        }
      }
      if let Some(reason) = detect_env_plaintext_secret(key, value) {
        errors.push(format!(
          "环境变量 {key} 疑似明文密钥（{reason}）；wharf.toml 中密钥只能写 [[NAME]] 引用"
        ));
      }
    }
  }

  if let Some(volumes) = &m.volumes {
    let mut vol_names = BTreeSet::new();
    let mut vol_targets = BTreeSet::new();
    for (idx, v) in volumes.iter().enumerate() {
      if !v.target.starts_with('/')
        || v.target.contains('\0')
        || v.target.split('/').any(|s| s == "..")
      {
        errors.push(format!(
          "volumes[{idx}]：容器路径 {:?} 必须是合法绝对路径",
          v.target
        ));
      } else if !vol_targets.insert(v.target.clone()) {
        errors.push(format!("数据卷挂载路径 {} 重复", v.target));
      }
      if let Some(raw) = &v.from_service {
        if v.host_path.is_some() {
          errors.push(format!(
            "volumes[{idx}]：from_service 和 host_path 不能同时指定"
          ));
        }
        match raw.split_once(':') {
          Some((owner, vol))
            if !owner.is_empty() && !vol.is_empty() => {}
          _ => errors.push(format!(
            "volumes[{idx}]：共享卷 from_service={raw:?} 应写成 <服务名>:<卷名>"
          )),
        }
      } else if v.host_path.is_none()
        && let Err(e) = validate_name("数据卷", &v.name)
      {
        errors.push(format!("volumes[{idx}]：{}", e.message));
      }
      if !v.name.is_empty() && !vol_names.insert(v.name.clone()) {
        errors.push(format!("数据卷名称 {} 重复", v.name));
      }
      if let Some(owner) = &v.owner
        && owner != "auto"
        && parse_uid_gid(owner).is_none()
      {
        errors.push(format!(
          "volumes[{idx}]：owner={owner:?} 格式不对，应为 UID:GID 或 auto"
        ));
      }
    }
  }

  if let Some(links) = &m.links
    && let Err(e) = wharf_api_types::spec::validate_service_links(
      m.name.as_deref().unwrap_or_default(),
      links,
    )
  {
    errors.push(format!("links：{}", e.message));
  }

  if let Some(routes) = &m.routes {
    let mut hosts = BTreeSet::new();
    for (idx, r) in routes.iter().enumerate() {
      let host = normalize_host(&r.hostname);
      if host.is_empty() || !host.contains('.') {
        errors.push(format!(
          "routes[{idx}]：域名 {:?} 不完整",
          r.hostname
        ));
      } else if !hosts.insert(host.clone()) {
        errors.push(format!("routes[{idx}]：域名 {host} 重复"));
      }
      if let Some(port) = &r.port
        && m.ports.is_some()
      {
        if !port_names.contains(port) {
          errors.push(format!(
            "routes[{idx}]（{host}）：引用了未声明的端口 {port}"
          ));
        } else if udp_ports.contains(port) {
          errors.push(format!(
            "routes[{idx}]（{host}）：UDP 端口 {port} 不能用于 HTTP 域名路由"
          ));
        }
      }
      if r.auth == Some(true) && r.sso.is_some() {
        errors.push(format!(
          "routes[{idx}]（{host}）：auth 和 sso 门禁不能同时开启"
        ));
      }
      if let Some(sso) = &r.sso {
        if sso.public
          && matches!(sso.mode, SsoMode::Gate | SsoMode::Header)
        {
          errors.push(format!(
            "routes[{idx}]（{host}）：sso.public 仅支持 login 或 oidc 模式"
          ));
        }
        if sso.mode == SsoMode::Oidc && sso.oidc.is_none() {
          errors.push(format!(
            "routes[{idx}]（{host}）：sso.mode = \"oidc\" 需要填写 [routes.sso.oidc]"
          ));
        }
      }
      if let Some(acc) = &r.sso_account {
        if acc.trim().is_empty() {
          errors.push(format!(
            "routes[{idx}]（{host}）：sso_account 不能为空"
          ));
        } else if let Some(sso) = &r.sso
          && !(sso.mode == SsoMode::Login
            && sso.login.as_ref().is_some_and(|l| l.use_account))
        {
          errors.push(format!(
            "routes[{idx}]（{host}）：sso_account 仅用于 sso.mode = \"login\" 且 login.use_account = true"
          ));
        }
      }
    }
  }

  if let Some(v) = &m.verify {
    validate_verify(m, v, &port_names, &udp_ports, errors);
  }
}

fn validate_verify(
  m: &WharfManifest,
  v: &UpVerifySpec,
  port_names: &BTreeSet<String>,
  udp_ports: &BTreeSet<String>,
  errors: &mut Vec<String>,
) {
  let start_errors = errors.len();
  if let Some(raw) = &v.timeout
    && let Err(err) =
      crate::commands::verify::parse_verify_timeout(raw)
  {
    if let crate::client::CliError::Api(api) = err {
      errors.push(format!("verify.timeout：{}", api.message));
    } else {
      errors.push(format!("verify.timeout={raw:?} 无效"));
    }
  }
  if let Some(host) = &v.host {
    let trimmed = host.trim();
    if let Err(e) = validate_verify_request(&VerifyRequest {
      target: trimmed.to_string(),
      ..Default::default()
    }) {
      errors.push(format!("verify.host={host:?}：{}", e.message));
    } else {
      let norm = normalize_host(trimmed);
      if norm.is_empty() || !norm.contains('.') {
        errors.push(format!("verify.host={host:?} 不是合法域名"));
      } else if let Some(routes) = &m.routes
        && !routes.iter().any(|r| normalize_host(&r.hostname) == norm)
      {
        errors.push(format!(
          "verify.host={norm} 未在 [[routes]] 中声明，验收只能指向本服务已登记域名"
        ));
      }
    }
  }
  if let Some(port) = &v.port {
    if let Err(e) = validate_name("端口", port) {
      errors.push(format!("verify.port：{}", e.message));
    } else if m.ports.is_some() {
      if !port_names.contains(port) {
        errors.push(format!("verify.port 引用了未声明的端口 {port}"));
      } else if udp_ports.contains(port) {
        errors.push(format!(
          "verify.port={port} 是 UDP 端口，不能做 HTTP 验收"
        ));
      }
    }
  }
  if v.path.is_none() && (v.status.is_some() || v.keyword.is_some()) {
    errors.push(
      "verify.status / verify.keyword 需要配合 verify.path 使用"
        .into(),
    );
  }
  if let Some(path) = &v.path {
    let check = VerifyPathCheck {
      path: path.clone(),
      status: v.status,
      keyword: v.keyword.clone(),
      port: v.port.clone(),
    };
    if let Err(e) = validate_path_check(&check) {
      errors.push(format!("verify.path：{}", e.message));
    }
  }
  let total = usize::from(v.path.is_some()) + v.paths.len();
  if total > MAX_VERIFY_PATHS {
    errors.push(format!(
      "verify 路径检查总数（{total}）不能超过 {MAX_VERIFY_PATHS} 条"
    ));
  }
  for (idx, item) in v.paths.iter().enumerate() {
    if let Err(e) = validate_path_check(item) {
      errors.push(format!("verify.paths[{idx}]：{}", e.message));
    }
    if let Some(port) = &item.port
      && m.ports.is_some()
    {
      if !port_names.contains(port) {
        errors.push(format!(
          "verify.paths[{idx}] 引用了未声明的端口 {port}"
        ));
      } else if udp_ports.contains(port) {
        errors.push(format!(
          "verify.paths[{idx}] 使用了 UDP 端口 {port}，不能做 HTTP 验收"
        ));
      }
    }
  }
  if errors.len() == start_errors {
    let target = m.name.as_deref().unwrap_or("service");
    if let Err(crate::client::CliError::Api(api)) =
      crate::commands::verify::build_up_verify_request(
        target,
        Some(v),
      )
    {
      errors.push(format!("verify：{}", api.message));
    }
  }
}

fn validate_service_name(name: &str, errors: &mut Vec<String>) {
  if let Err(e) = validate_name("服务", name) {
    errors.push(e.message);
    return;
  }
  if name.starts_with("wharf-gw-")
    || name.starts_with("wharf-task-")
    || name.starts_with("wharf-try-")
    || matches!(name, "wharf-backup" | "wharf-core-backup")
  {
    errors.push(format!("服务名 {name} 为 Wharf 保留前缀/名称"));
  }
}

fn validate_build(b: &UpBuildSpec, errors: &mut Vec<String>) {
  if let Some(raw) = &b.path
    && normalize_build_path(raw).is_err()
  {
    errors.push(format!(
      "build.path 路径 {raw:?} 不合法，须为项目内相对路径（根目录可写 \".\" 或 \"./\"）"
    ));
  }
  if let Some(raw) = &b.dockerfile
    && !matches!(normalize_build_path(raw), Ok(Some(_)))
  {
    errors.push(format!(
      "build.dockerfile 路径 {raw:?} 不合法，须为项目内相对文件路径"
    ));
  }
  let template_opts = b.template.is_some()
    || b.base.is_some()
    || b.install.is_some()
    || b.start.is_some();
  if let Some(t) = &b.template
    && t != "auto"
    && !matches!(t.as_str(), "python" | "node" | "go" | "static")
  {
    errors.push(format!(
      "build.template={t:?} 不存在，可选：auto、python、node、go、static"
    ));
  }
  if b.base.as_deref().is_some_and(|s| {
    s.trim().is_empty() || s.contains(char::is_whitespace)
  }) {
    errors.push("build.base 基础镜像名不合法".into());
  }
  if b.start.as_deref().is_some_and(|s| s.trim().is_empty()) {
    errors.push("build.start 启动命令不能为空".into());
  }
  if b.install.as_deref().is_some_and(|s| s.trim().is_empty()) {
    errors.push("build.install 安装命令不能为空".into());
  }
  if let Some(content) = &b.dockerfile_content {
    if content.trim().is_empty() {
      errors.push("build.dockerfile_content 不能为空".into());
    }
    if b.dockerfile.is_some() || template_opts {
      errors.push(
        "build.dockerfile_content 不能与 dockerfile/template/base/install/start 同时设置"
          .into(),
      );
    }
  }
  if b.dockerfile.is_some() && template_opts {
    errors.push(
      "build.dockerfile 不能与 template/base/install/start 同时设置"
        .into(),
    );
  }
  if let Some(target) = &b.target {
    if !build::is_valid_build_target(target) {
      errors.push(format!("build.target={target:?} 不合法"));
    }
    if template_opts {
      errors.push(
        "build.target 仅用于多阶段 Dockerfile，不能与模板选项同时设置"
          .into(),
      );
    }
  }
  if let Some(args) = &b.build_args {
    if args.len() > build::MAX_BUILD_ARGS {
      errors.push(format!(
        "build.build_args 不能超过 {} 个",
        build::MAX_BUILD_ARGS
      ));
    }
    for (k, v) in args {
      if !build::is_valid_build_arg_key(k) {
        errors.push(format!(
          "build.build_args 键名 {k} 不合法或属于保留名"
        ));
      }
      if v.contains('\0') || v.len() > build::MAX_BUILD_ARG_VALUE {
        errors.push(format!("build.build_args.{k} 的值不合法或过长"));
      }
      if let Some(reason) = detect_env_plaintext_secret(k, v) {
        errors.push(format!(
          "build.build_args.{k} 疑似明文密钥（{reason}）；敏感构建凭据请改用 build.build_secrets"
        ));
      } else if placeholders(v).next().is_some() {
        errors.push(format!(
          "build.build_args.{k} 不能引用密钥占位符，敏感构建凭据请改用 build.build_secrets"
        ));
      }
    }
  }
  if let Some(secrets) = &b.build_secrets {
    if secrets.len() > build::MAX_BUILD_SECRETS {
      errors.push(format!(
        "build.build_secrets 不能超过 {} 个",
        build::MAX_BUILD_SECRETS
      ));
    }
    for (id, name) in secrets {
      if !build::is_valid_build_secret_id(id) {
        errors.push(format!("build.build_secrets id {id} 不合法"));
      }
      let ok = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|c| {
          c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
        });
      if !ok {
        errors.push(format!(
          "build.build_secrets.{id} 引用的密钥名 {name} 不合法"
        ));
      }
    }
  }
  if let Some(push_to) = &b.push_to
    && let Err(e) = build::validate_push_to(push_to.trim())
  {
    errors.push(format!("build.push_to：{}", e.message));
  }
}
