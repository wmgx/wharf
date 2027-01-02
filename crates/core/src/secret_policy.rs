//! 模板可引用的密钥与应用账号。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Layer, Plan},
  spec::{
    BuildSource, LoginSpec, RouteSpec, ServerSettings, ServiceSpec,
    Source,
  },
  view::TaskKind,
};

use crate::{
  render::{self, Placeholder, SecretMode},
  secret_restrictions::Restrictions,
  world::World,
};

const WHARF_PREFIX: &str = "WHARF_";
const ACME_PREFIX: &str = "ACME_DNS_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretMeta {
  pub label: &'static str,
  pub managed: bool,
  pub redact: bool,
}

pub fn describe(name: &str) -> Option<SecretMeta> {
  let (label, managed, redact) = match name {
    crate::link::CA_CERT_SECRET => ("机器互联", true, false),
    n if n.starts_with(crate::link::CERT_PREFIX) => {
      ("机器互联", true, false)
    }
    n if n.starts_with(crate::link::SECRET_PREFIX) => {
      ("机器互联", true, true)
    }
    crate::core_backup::OWNER_SECRET
    | "WHARF_CORE_BACKUP_HTTP_HASH" => ("控制面备份", true, false),
    n if n.starts_with("WHARF_CORE_BACKUP_") => {
      ("控制面备份", true, true)
    }
    "WHARF_BACKUP_HTTP_HASH" => ("备份", true, false),
    n if n.starts_with("WHARF_BACKUP_HTTP_HASH_") => {
      ("备份", true, false)
    }
    n if n.starts_with(crate::backup::SECRET_PREFIX) => {
      ("备份", true, true)
    }
    n if n
      .starts_with(crate::tasks::data_backup::HTTP_HASH_PREFIX) =>
    {
      ("任务备份", true, false)
    }
    n if n.starts_with(crate::tasks::data_backup::SECRET_PREFIX) => {
      ("任务备份", true, true)
    }
    crate::render::TUNNEL_TOKEN_SECRET => ("隧道", true, true),
    n if n.starts_with(crate::acme_dns::SECRET_PREFIX)
      || n.starts_with(ACME_PREFIX) =>
    {
      ("DNS 证书验证", true, true)
    }
    n if n.starts_with(WHARF_PREFIX) => ("Wharf 内部", true, true),
    n if n.starts_with(crate::oidc::SECRET_PREFIX) => {
      ("OIDC", true, true)
    }
    n if n.starts_with(crate::notify_keys::SECRET_PREFIX) => {
      ("通知", true, true)
    }
    n if crate::notify_targets::is_chat_id_secret(n) => {
      ("通知对象", true, false)
    }
    n if n.starts_with(crate::notify_targets::SECRET_PREFIX) => {
      ("通知对象", true, true)
    }
    n if n.starts_with(crate::public_services::SECRET_PREFIX) => {
      ("公共服务", true, true)
    }
    crate::egress::TOKEN_SECRET => ("外网代理", true, true),
    n if n.starts_with(crate::tailscale::HEADSCALE_PREFIX) => {
      ("Headscale 组网", false, true)
    }
    crate::tailscale::OAUTH_SECRET => ("Tailscale 组网", false, true),
    crate::protection::ACL_SECRET => {
      ("Tailscale ACL 写入", false, true)
    }
    crate::notify::FEISHU_WEBHOOK
    | crate::notify::FEISHU_SECRET
    | crate::notify::WEBHOOK_URL
    | crate::notify::WEBHOOK_SECRET
    | crate::notify::BARK_URL
    | crate::notify::TELEGRAM_BOT_TOKEN
    | crate::notify::DINGTALK_WEBHOOK
    | crate::notify::DINGTALK_SECRET => ("通知", false, true),
    crate::notify::TELEGRAM_CHAT_ID => ("通知", false, false),
    n if render::is_auth_secret(n) => ("登录保护", false, false),
    _ => return None,
  };
  Some(SecretMeta {
    label,
    managed,
    redact,
  })
}

pub fn system_label(name: &str) -> Option<&'static str> {
  // 通知 URL 与公共服务受控密钥由控制面管理，但业务服务仍可按白名单引用。
  if name.starts_with(crate::notify_keys::SECRET_PREFIX)
    || name.starts_with(crate::public_services::SECRET_PREFIX)
  {
    return None;
  }
  describe(name).map(|meta| meta.label)
}

pub fn is_system_secret(name: &str) -> bool {
  system_label(name).is_some()
}

pub fn is_managed_secret(name: &str) -> bool {
  describe(name).is_some_and(|meta| meta.managed)
}

pub fn redact_values(all: &BTreeMap<String, String>) -> Vec<String> {
  let mut values = BTreeSet::new();
  for (name, value) in all {
    if value.len() < 6
      || describe(name).is_some_and(|meta| !meta.redact)
    {
      continue;
    }
    values.insert(value.clone());
    if name.starts_with(crate::tailscale::HEADSCALE_PREFIX)
      && let Ok(config) = crate::tailscale::parse_headscale(value)
    {
      values.insert(config.auth_key);
    }
    values.extend(pem_body(value).map(str::to_string));
  }
  let mut values: Vec<_> = values.into_iter().collect();
  values.sort_by_key(|value| std::cmp::Reverse(value.len()));
  values
}

pub fn pem_body(value: &str) -> impl Iterator<Item = &str> {
  let pem = value.trim_start().lines().next().is_some_and(|line| {
    line.starts_with("-----BEGIN ")
      && line.trim_end().ends_with("PRIVATE KEY-----")
  });
  value.lines().map(str::trim).filter(move |line| {
    pem && line.len() >= 6 && !line.starts_with("-----")
  })
}

pub fn refuse_managed(name: &str) -> Result<(), ApiError> {
  if is_managed_secret(name) {
    return Err(ApiError::new(ErrorCode::Forbidden, format!("{name} 是 Wharf 内部保留密钥，不能直接修改或删除"))
      .with_hint("业务密钥请换一个不以 WHARF_、OIDC_、ACME_DNS_、NOTIFY_URL_、PUBSVC_ 开头的名字；隧道密钥用 wharf gateway rotate-link"));
  }
  Ok(())
}

pub fn reject_system_secret(
  name: &str,
  context: &str,
) -> Result<(), ApiError> {
  if let Some(label) = system_label(name) {
    return Err(ApiError::invalid(format!("{context} 不能引用系统密钥 {name}（属于{label}）"))
      .with_hint("WHARF_*、OIDC_*、ACME_DNS_* 等系统密钥只由 Wharf 内部使用；业务配置请单独创建普通密钥"));
  }
  Ok(())
}

pub fn non_system_secrets(
  all: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
  all
    .iter()
    .filter(|(name, _)| !is_system_secret(name))
    .map(|(name, value)| (name.clone(), value.clone()))
    .collect()
}

pub(crate) fn placeholders_checked(
  text: &str,
  allow_account: bool,
  allow_file: bool,
) -> impl Iterator<Item = Result<Placeholder<'_>, ApiError>> {
  render::placeholders(text).filter_map(move |inner| {
    render::parse_placeholder(inner, allow_account)
      .and_then(|p| {
        if !allow_file && let Some(p) = &p {
          render::reject_file(p)?;
        }
        Ok(p)
      })
      .transpose()
  })
}

fn service_templates(
  spec: &ServiceSpec,
) -> impl Iterator<Item = &str> {
  let compose = match &spec.source {
    Source::Compose { content, .. } => content.as_deref(),
    _ => None,
  };
  spec
    .env
    .values()
    .map(String::as_str)
    .chain(compose)
    .chain(spec.files.iter().map(|f| f.content.as_str()))
}

pub fn service_account_refs(
  spec: &ServiceSpec,
) -> impl Iterator<Item = (&str, &str)> {
  service_templates(spec)
    .flat_map(|text| {
      placeholders_checked(text, true, true).filter_map(Result::ok)
    })
    .map(|p| p.name)
    .filter_map(|name| Some((name, render::account_ref(name)?)))
}

pub(crate) fn action_secret(spec: &ServiceSpec) -> Option<&str> {
  spec
    .actions
    .as_ref()
    .map(|a| a.secret.as_str())
    .filter(|n| !n.is_empty())
}

pub(crate) fn git_token(spec: &ServiceSpec) -> Option<&str> {
  match &spec.source {
    Source::Build(BuildSource { git: Some(git), .. }) => {
      git.token_secret.as_deref()
    }
    _ => None,
  }
}

pub(crate) fn build_secrets(
  spec: &ServiceSpec,
) -> impl Iterator<Item = &str> {
  match &spec.source {
    Source::Build(build) => Some(build.build_secrets.values()),
    _ => None,
  }
  .into_iter()
  .flatten()
  .map(String::as_str)
}

pub(crate) fn service_render_refs(
  spec: &ServiceSpec,
) -> impl Iterator<Item = &str> {
  service_templates(spec)
    .flat_map(move |text| {
      placeholders_checked(text, true, true)
        .filter_map(Result::ok)
        .filter(move |p| {
          p.mode != SecretMode::Plain
            || wharf_api_types::references::parse_public_ref(
              p.name,
              spec.self_refs,
            )
            .is_none()
        })
    })
    .chain(
      spec
        .monitor
        .iter()
        .flat_map(|m| m.headers.values())
        .flat_map(|text| {
          placeholders_checked(text, false, false)
            .filter_map(Result::ok)
        }),
    )
    .map(|p| p.name)
    .filter(|name| render::account_ref(name).is_none())
}

pub fn service_uses_secret(spec: &ServiceSpec, name: &str) -> bool {
  service_render_refs(spec)
    .chain(git_token(spec))
    .chain(action_secret(spec))
    .chain(build_secrets(spec))
    .any(|secret| secret == name)
}

pub fn other_secret_refs<'a>(
  world: &World,
  tasks: impl IntoIterator<Item = (&'a str, &'a TaskKind)>,
  name: &str,
) -> Vec<String> {
  let uses = |text: &str| {
    placeholders_checked(text, false, false)
      .filter_map(Result::ok)
      .any(|p| p.name == name)
  };
  let mut refs = Vec::new();
  for (proxy, row) in &world.egress_proxies {
    if row.spec.auth_secret.as_deref() == Some(name) {
      refs.push(format!("egress_proxy:{proxy}"));
    }
  }
  for (server, row) in &world.servers {
    if mirror_templates(&row.settings).any(uses) {
      refs.push(format!("server:{server}"));
    }
  }
  for (gateway, row) in &world.gateways {
    if row.spec.tls_cert.as_deref() == Some(name)
      || row.spec.tls_key.as_deref() == Some(name)
    {
      refs.push(format!("gateway_cert:{gateway}"));
    }
    if row.spec.acme_ca.as_ref().is_some_and(|ca| {
      ca.eab_kid_secret.as_deref() == Some(name)
        || ca.eab_hmac_secret.as_deref() == Some(name)
    }) {
      refs.push(format!("gateway_acme_eab:{gateway}"));
    }
  }
  for (host, row) in &world.routes {
    if row.spec.auth && render::route_auth_secret(host) == name {
      refs.push(format!("route_auth:{host}"));
    }
    if row.spec.tls_cert.as_deref() == Some(name)
      || row.spec.tls_key.as_deref() == Some(name)
    {
      refs.push(format!("route_cert:{host}"));
    }
    if route_login(&row.spec).is_some_and(|login| {
      crate::sso_login::secret_refs(login).contains(name)
    }) {
      refs.push(format!("sso:{host}"));
    }
    if row.spec.oidc_bearer.as_ref().is_some_and(|bearer| {
      bearer.clients.values().any(|secret| secret == name)
    }) {
      refs.push(format!("route_bearer:{host}"));
    }
  }
  for (app, row) in &world.edge_apps {
    if edge_git_token(&row.spec) == Some(name)
      || edge_env_secret_refs(&row.spec).any(|s| s == name)
    {
      refs.push(format!("edge:{app}"));
    }
  }
  for (task, how) in tasks {
    let used = task_templates(how).into_iter().any(uses);
    if used {
      refs.push(format!("task:{task}"));
    }
  }
  refs.sort_unstable();
  refs
}

fn mirror_templates(
  settings: &ServerSettings,
) -> impl Iterator<Item = &str> {
  settings
    .registry_mirrors
    .values()
    .flatten()
    .chain(&settings.github_mirror)
    .map(String::as_str)
}

pub fn validate_restrictions(
  world: &World,
  restrictions: &Restrictions,
) -> Result<(), ApiError> {
  for (name, allowed) in restrictions {
    if let Some((proxy, _)) = world
      .egress_proxies
      .iter()
      .find(|(_, r)| r.spec.auth_secret.as_deref() == Some(name))
    {
      return Err(restricted_error(
        name,
        allowed,
        &format!("外部出口 {proxy}"),
      ));
    }
    if let Some((service, _)) =
      world.services.iter().find(|(service, row)| {
        !allowed.contains(*service)
          && service_uses_secret(&row.spec, name)
      })
    {
      return Err(restricted_error(
        name,
        allowed,
        &format!("服务 {service}"),
      ));
    }
    for (host, route) in &world.routes {
      if route_login(&route.spec).is_some_and(|login| {
        crate::sso_login::secret_refs(login).contains(name)
      }) {
        return Err(restricted_error(
          name,
          allowed,
          &format!("域名 {host} 的代登录"),
        ));
      }
      if route.spec.oidc_bearer.as_ref().is_some_and(|bearer| {
        bearer.clients.values().any(|secret| secret == name)
      }) {
        return Err(restricted_error(
          name,
          allowed,
          &format!("域名 {host} 的 API 令牌代换"),
        ));
      }
    }
    for (app, row) in &world.edge_apps {
      if edge_git_token(&row.spec) == Some(name)
        || edge_env_secret_refs(&row.spec).any(|s| s == name)
      {
        return Err(restricted_error(
          name,
          allowed,
          &format!("边缘应用 {app}"),
        ));
      }
    }
    for (server, row) in &world.servers {
      if mirror_templates(&row.settings)
        .flat_map(|text| placeholders_checked(text, false, true))
        .any(|p| matches!(p, Ok(p) if p.name == name))
      {
        return Err(restricted_error(
          name,
          allowed,
          &format!("服务器 {server} 的镜像源"),
        ));
      }
    }
  }
  Ok(())
}

fn restricted_error(
  name: &str,
  allowed: &BTreeSet<String>,
  context: &str,
) -> ApiError {
  let services = allowed
    .iter()
    .map(String::as_str)
    .collect::<Vec<_>>()
    .join("、");
  ApiError::invalid(format!(
    "{context}不能引用密钥 {name}，仅允许服务 {services} 引用"
  ))
}

pub(crate) fn edge_git_token(
  spec: &wharf_api_types::spec::EdgeAppSpec,
) -> Option<&str> {
  spec.source.as_ref()?.git.as_ref()?.token_secret.as_deref()
}

pub fn edge_env_secret_refs(
  spec: &wharf_api_types::spec::EdgeAppSpec,
) -> impl Iterator<Item = &str> {
  spec.env.values().flat_map(|text| {
    placeholders_checked(text, false, false)
      .filter_map(Result::ok)
      .map(|p| p.name)
  })
}

pub fn edge_env_has_secret(raw: &str) -> bool {
  placeholders_checked(raw, false, false).any(|p| p.is_ok())
}

fn direct_refs<'a>(
  world: &'a World,
  service: &str,
) -> impl Iterator<Item = &'a str> {
  world.services.get(service).into_iter().flat_map(|r| {
    service_render_refs(&r.spec)
      .chain(git_token(&r.spec))
      .chain(build_secrets(&r.spec))
  })
}

fn owned_refs(world: &World, service: &str) -> BTreeSet<String> {
  direct_refs(world, service)
    .map(str::to_string)
    .chain(
      world
        .routes
        .values()
        .filter(|r| r.spec.service == service)
        .filter_map(|r| route_login(&r.spec))
        .flat_map(crate::sso_login::secret_refs),
    )
    .filter(|n| !is_system_secret(n))
    .collect()
}

fn route_login(route: &RouteSpec) -> Option<&LoginSpec> {
  route.sso.as_ref()?.login.as_ref()
}

pub(crate) fn oidc_names(
  world: &World,
  service: &str,
) -> BTreeSet<String> {
  world
    .routes
    .iter()
    .filter(|(_, row)| {
      row.spec.service == service
        && crate::oidc::route_is_oidc(&row.spec)
    })
    .map(|(host, _)| crate::oidc::secret_name(host))
    .collect()
}

pub fn service_secrets(
  world: &World,
  service: &str,
  all: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
  let mut names = owned_refs(world, service);
  names.extend(oidc_names(world, service));
  names
    .into_iter()
    .filter_map(|name| {
      let value = all.get(&name)?.clone();
      Some((name, value))
    })
    .collect()
}

pub fn login_secrets(
  world: &World,
  route: &RouteSpec,
  all: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
  let mut secrets = service_secrets(world, &route.service, all);
  secrets.retain(|name, _| {
    !is_system_secret(name) && login_owns(world, &route.service, name)
  });
  secrets
}

fn validate_login(
  world: &World,
  host: &str,
  route: &RouteSpec,
  login: &LoginSpec,
) -> Result<(), ApiError> {
  let context = format!("域名 {host} 的代登录");
  let service = &route.service;
  if let Some(script) = &login.script {
    for value in script.env.values() {
      crate::sso_login::env_refs(value)?;
    }
  }
  for name in crate::sso_login::secret_refs(login) {
    reject_system_secret(&name, &context)?;
    if !login_owns(world, service, &name) {
      return Err(
        ApiError::invalid(format!(
          "{context}引用了服务 {service} 未声明的密钥：{name}"
        ))
        .with_hint(format!(
          "先在服务 {service} 的配置中引用这个密钥，再配置代登录"
        )),
      );
    }
  }
  Ok(())
}

pub fn validate_world(world: &World) -> Result<(), ApiError> {
  for (name, row) in &world.services {
    let context = format!("服务 {name}");
    let oidc = oidc_names(world, name);
    if let Some(m) = &row.spec.monitor {
      for text in m.headers.values() {
        for p in placeholders_checked(text, false, false) {
          reject_system_secret(p?.name, &context)?;
        }
      }
    }
    for p in service_templates(&row.spec)
      .flat_map(|text| placeholders_checked(text, true, true))
    {
      let p = p?;
      if p.mode == SecretMode::Plain
        && wharf_api_types::references::parse_public_ref(
          p.name,
          row.spec.self_refs,
        )
        .is_some()
      {
        continue;
      }
      if p.mode != SecretMode::Plain || !oidc.contains(p.name) {
        reject_system_secret(p.name, &context)?;
      }
    }
    for secret in git_token(&row.spec)
      .into_iter()
      .chain(action_secret(&row.spec))
    {
      reject_system_secret(secret, &context)?;
    }
    for secret in build_secrets(&row.spec) {
      reject_system_secret(secret, &context)?;
    }
  }
  for (name, app) in &world.edge_apps {
    let context = format!("边缘应用 {name}");
    if let Some(secret) = edge_git_token(&app.spec) {
      reject_system_secret(secret, &context)?;
    }
    for text in app.spec.env.values() {
      for inner in render::placeholders(text) {
        if inner.trim().starts_with('@') {
          return Err(ApiError::invalid(format!(
            "{context} 运行在 Cloudflare，环境变量不能引用内网服务 [[{inner}]]"
          )));
        }
      }
      for p in placeholders_checked(text, false, false) {
        reject_system_secret(p?.name, &context)?;
      }
    }
  }
  for (name, server) in &world.servers {
    for text in mirror_templates(&server.settings) {
      reject_templates(text, &format!("服务器 {name} 的镜像源"))?;
    }
  }
  for (name, row) in &world.gateways {
    if let Some(page) = &row.spec.error_page {
      validate_gateway_text(page, &format!("网关 {name} 的错误页"))?;
    }
    for upstream in
      row.spec.layer4.iter().filter_map(|f| f.upstream.as_deref())
    {
      validate_gateway_text(
        upstream,
        &format!("入口 {name} 的四层转发上游"),
      )?;
    }
  }
  for (host, row) in &world.routes {
    let spec = &row.spec;
    if let Some(login) = route_login(spec) {
      validate_login(world, host, spec, login)?;
    }
    if let Some(caddy) = &spec.caddy {
      validate_gateway_text(
        caddy,
        &format!("路由 {host}：自定义 Caddy 配置"),
      )?;
    }
    if let Some(inject) = &spec.inject {
      validate_inject_text(
        &inject.js,
        &format!("路由 {host}：网页注入脚本"),
      )?;
    }
    for upstream in spec
      .upstream
      .iter()
      .chain(spec.paths.iter().filter_map(|p| p.upstream.as_ref()))
    {
      validate_gateway_text(
        upstream,
        &format!("路由 {host} 的上游"),
      )?;
    }
  }
  Ok(())
}

fn validate_gateway_text(
  text: &str,
  context: &str,
) -> Result<(), ApiError> {
  if [
    render::ACME_DNS_KEY,
    render::ACME_DNS_URL,
    "[[WHARF_",
    "[[ACME_DNS_",
  ]
  .into_iter()
  .any(|pattern| text.contains(pattern))
  {
    return Err(
      ApiError::invalid(format!(
        "{context}里不能出现 Wharf 内部占位符"
      ))
      .with_hint("去掉 [[WHARF_*]] 和 [[ACME_DNS_*]] 后重试"),
    );
  }
  if let Some(p) = placeholders_checked(text, true, false).next() {
    let p = p?;
    reject_system_secret(p.name, context)?;
    return Err(
      ApiError::invalid(format!("{context}不能引用密钥 {}", p.name))
        .with_hint("在目标服务的配置中引用密钥"),
    );
  }
  Ok(())
}

fn validate_inject_text(
  text: &str,
  context: &str,
) -> Result<(), ApiError> {
  if [
    render::ACME_DNS_KEY,
    render::ACME_DNS_URL,
    "[[WHARF_",
    "[[ACME_DNS_",
  ]
  .into_iter()
  .any(|pattern| text.contains(pattern))
  {
    return Err(
      ApiError::invalid(format!(
        "{context}不能包含 Wharf 内部占位符"
      ))
      .with_hint(
        "注入脚本对浏览器明文可见，禁止替换密钥或内部占位符",
      ),
    );
  }
  for item in placeholders_checked(text, true, true) {
    let p = item?;
    if p.mode == SecretMode::Plain
      && p.name.bytes().all(|b| b.is_ascii_digit())
    {
      continue;
    }
    return Err(
      ApiError::invalid(format!(
        "{context}禁止包含密钥或应用账号占位符 [[{}]]",
        p.name
      ))
      .with_hint(
        "注入脚本对浏览器明文可见，禁止替换密钥或应用密码；真实凭据请走服务端 /_wharf/login",
      ),
    );
  }
  Ok(())
}

fn reject_templates(
  text: &str,
  context: &str,
) -> Result<(), ApiError> {
  placeholders_checked(text, false, false)
    .try_for_each(|p| reject_system_secret(p?.name, context))
}

pub fn validate_task(
  name: &str,
  how: &TaskKind,
) -> Result<(), ApiError> {
  let context = format!("任务 {name}");
  task_templates(how)
    .into_iter()
    .try_for_each(|text| reject_templates(text, &context))
}

pub fn validate_task_restrictions(
  task: &str,
  how: &TaskKind,
  restrictions: &Restrictions,
) -> Result<(), ApiError> {
  validate_task_values(task, task_templates(how), restrictions)
}

pub(crate) fn validate_task_env<'a>(
  task: &str,
  values: impl Iterator<Item = &'a str> + Clone,
  restrictions: &Restrictions,
) -> Result<(), ApiError> {
  let context = format!("任务 {task}");
  for value in values.clone() {
    reject_templates(value, &context)?;
  }
  validate_task_values(task, values, restrictions)
}

fn validate_task_values<'a>(
  task: &str,
  values: impl IntoIterator<Item = &'a str>,
  restrictions: &Restrictions,
) -> Result<(), ApiError> {
  if restrictions.is_empty() {
    return Ok(());
  }
  for p in values
    .into_iter()
    .flat_map(|text| placeholders_checked(text, false, true))
    .filter_map(Result::ok)
  {
    let name = p.name;
    if let Some(allowed) = restrictions.get(name) {
      return Err(restricted_error(
        name,
        allowed,
        &format!("任务 {task}"),
      ));
    }
  }
  Ok(())
}

fn task_templates(how: &TaskKind) -> Vec<&str> {
  match how {
    TaskKind::Exec { command, .. } | TaskKind::Host { command } => {
      vec![command]
    }
    TaskKind::Container { command, env, .. } => command
      .iter()
      .chain(env.values())
      .map(String::as_str)
      .collect(),
    TaskKind::Script { env, .. } => {
      env.values().map(String::as_str).collect()
    }
    TaskKind::Action { .. } => crate::missing_refs::task_texts(how)
      .map(|(_, s)| s)
      .collect(),
    TaskKind::Ping { .. } => Vec::new(),
  }
}

pub fn validate_accounts(
  world: &World,
  links: &crate::app_accounts::AccountLinks,
) -> Result<(), ApiError> {
  for (service, row) in &world.services {
    for (_, account) in service_account_refs(&row.spec) {
      if !crate::app_accounts::linked_account(
        world, service, account, links,
      ) {
        return Err(ApiError::invalid(format!("服务 {service} 不能引用应用账号 {account}"))
          .with_hint(format!("只能引用已关联到该服务域名的应用账号；先用 wharf network sso account link {account} <域名> 关联")));
      }
    }
  }
  Ok(())
}

fn other_users<'a>(
  world: &'a World,
  service: &'a str,
  name: &'a str,
) -> impl Iterator<Item = &'a String> {
  world.services.iter().filter_map(move |(n, row)| {
    (n != service
      && (action_secret(&row.spec) == Some(name)
        || owned_refs(world, n).contains(name)))
    .then_some(n)
  })
}

fn login_owns(world: &World, service: &str, name: &str) -> bool {
  direct_refs(world, service).any(|r| r == name)
    || other_users(world, service, name).next().is_none()
}

fn borrowing(
  world: &World,
  service: &str,
  name: &str,
) -> Option<String> {
  if world
    .services
    .get(service)
    .and_then(|row| action_secret(&row.spec))
    == Some(name)
    || owned_refs(world, service).contains(name)
  {
    return None;
  }
  let others = other_users(world, service, name)
    .map(String::as_str)
    .collect::<Vec<_>>();
  (!others.is_empty()).then(|| others.join("、"))
}

fn borrowing_error(
  service: &str,
  name: &str,
  others: &str,
) -> ApiError {
  ApiError::new(ErrorCode::Forbidden, format!("服务 {service} 要引用的密钥 {name} 已经被服务 {others} 使用；跨服务共用密钥需要 admin 权限"))
    .with_hint("请用户在页面上执行，或给这个服务单独建一个密钥")
}

pub fn require_plan_git_secrets(
  current: &World,
  desired: &World,
  admin: bool,
) -> Result<(), ApiError> {
  if !admin {
    for (service, row) in &desired.services {
      for name in git_token(&row.spec)
        .into_iter()
        .chain(action_secret(&row.spec))
      {
        if let Some(others) = borrowing(current, service, name) {
          return Err(borrowing_error(service, name, &others));
        }
      }
    }
  }
  Ok(())
}

/// 返回新增引用已有他服密钥的 (服务, 密钥)。
pub fn borrows_other_service_secret(
  plan: &Plan,
  current_world: &World,
) -> Vec<(String, String)> {
  let mut borrowed = BTreeSet::new();
  for item in &plan.items {
    if item.layer != Layer::Config {
      continue;
    }
    let Some(after) = &item.after else {
      continue;
    };
    if let Some(service) = item.address.strip_prefix("service/")
      && let Ok(spec) =
        serde_json::from_value::<ServiceSpec>(after.clone())
    {
      for name in service_render_refs(&spec)
        .chain(git_token(&spec))
        .chain(action_secret(&spec))
        .chain(build_secrets(&spec))
      {
        if !is_system_secret(name)
          && borrowing(current_world, service, name).is_some()
        {
          borrowed.insert((service.to_string(), name.to_string()));
        }
      }
    }
    if item.address.starts_with("route/")
      && let Ok(route) =
        serde_json::from_value::<RouteSpec>(after.clone())
      && let Some(login) = route_login(&route)
    {
      for name in crate::sso_login::secret_refs(login) {
        if !is_system_secret(&name)
          && borrowing(current_world, &route.service, &name).is_some()
        {
          borrowed.insert((route.service.clone(), name));
        }
      }
    }
  }
  borrowed.into_iter().collect()
}

pub fn require_apply(
  plan: &Plan,
  world: &World,
  admin: bool,
) -> Result<(), ApiError> {
  if !admin
    && let Some((service, name)) =
      borrows_other_service_secret(plan, world).into_iter().next()
    && let Some(others) = borrowing(world, &service, &name)
  {
    return Err(borrowing_error(&service, &name, &others));
  }
  Ok(())
}

pub(crate) fn fleet_secret_refs(
  fleet: &wharf_api_types::spec::Fleet,
  known: &BTreeMap<String, String>,
) -> (BTreeSet<String>, Vec<String>) {
  let mut refs = BTreeSet::new();
  let mut warnings = Vec::new();
  refs.extend(
    fleet
      .egress_proxies
      .values()
      .filter_map(|p| p.auth_secret.as_ref())
      .filter(|n| !is_system_secret(n) && known.contains_key(*n))
      .cloned(),
  );
  for (name, spec) in &fleet.services {
    refs.extend(
      service_render_refs(spec)
        .chain(git_token(spec))
        .chain(action_secret(spec))
        .chain(build_secrets(spec))
        .filter(|n| known.contains_key(*n))
        .map(str::to_string),
    );
    if service_account_refs(spec).next().is_some() {
      warnings
        .push(format!("服务 {name} 引用应用账号，请在目标集群补配"));
    }
    if matches!(&spec.source, Source::Build(build) if build.git.is_none())
    {
      warnings.push(format!(
        "服务 {name} 使用本地代码包，请在目标集群重新上传"
      ));
    }
    for volume in &spec.volumes {
      if let Some((owner, _)) = volume
        .from_service
        .as_deref()
        .and_then(|r| r.split_once(':'))
        && !fleet.services.contains_key(owner)
      {
        warnings.push(format!(
          "服务 {name} 引用未打包服务 {owner} 的共享卷"
        ));
      }
    }
  }
  for route in &fleet.routes {
    if route.auth {
      let name = render::route_auth_secret(&route.hostname);
      if known.contains_key(&name) {
        refs.insert(name);
      }
    }
    if let Some(login) = route_login(route) {
      refs.extend(
        crate::sso_login::secret_refs(login)
          .into_iter()
          .filter(|name| known.contains_key(name)),
      );
    }
  }
  for spec in fleet.edge_apps.values() {
    refs.extend(
      edge_git_token(spec)
        .into_iter()
        .chain(edge_env_secret_refs(spec))
        .filter(|n| !is_system_secret(n) && known.contains_key(*n))
        .map(str::to_string),
    );
  }
  for task in fleet.tasks.values() {
    for text in task_templates(&task.how) {
      for p in placeholders_checked(text, false, false)
        .filter_map(Result::ok)
      {
        if !is_system_secret(p.name) && known.contains_key(p.name) {
          refs.insert(p.name.to_string());
        }
      }
    }
  }
  (refs, warnings)
}

#[cfg(test)]
mod edge_env_tests {
  use super::*;
  use serde_json::json;
  use wharf_api_types::spec::EdgeAppSpec;

  #[test]
  fn edge_env_secret_policy_and_restrictions() {
    let make = |env: serde_json::Value| -> World {
      let spec: EdgeAppSpec = serde_json::from_value(json!({
        "account": "cf",
        "kind": "worker",
        "env": env,
      }))
      .unwrap();
      let mut world = World::default();
      world.edge_apps.insert(
        "api".into(),
        crate::world::EdgeRow { spec, version: 1 },
      );
      world
    };

    // 正常业务密钥通过，且被 other_secret_refs / fleet_secret_refs 收集
    let ok = make(json!({"API_KEY": "[[MY_KEY]]", "MODE": "prod"}));
    validate_world(&ok).unwrap();
    assert_eq!(
      other_secret_refs(&ok, std::iter::empty(), "MY_KEY"),
      vec!["edge:api"]
    );
    let known = BTreeMap::from([("MY_KEY".into(), "v".into())]);
    let fleet = wharf_api_types::spec::Fleet {
      edge_apps: BTreeMap::from([(
        "api".into(),
        ok.edge_apps["api"].spec.clone(),
      )]),
      ..Default::default()
    };
    let (refs, _) = fleet_secret_refs(&fleet, &known);
    assert!(refs.contains("MY_KEY"));

    // 拒绝受限密钥（仅允许其他服务引用）
    let mut restrictions = Restrictions::new();
    restrictions
      .insert("MY_KEY".into(), BTreeSet::from(["svc-a".into()]));
    assert!(validate_restrictions(&ok, &restrictions).is_err());

    // 拒绝系统密钥、FILE 挂载与内网服务引用
    assert!(
      validate_world(&make(json!({"X": "[[WHARF_LINK_TOKEN]]"})))
        .is_err()
    );
    assert!(
      validate_world(&make(json!({"X": "[[FILE:MY_KEY]]"}))).is_err()
    );
    assert!(
      validate_world(&make(json!({"X": "[[@backend]]"}))).is_err()
    );
  }
}
