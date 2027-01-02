//! 从已部署服务提炼脱敏中立应用配方（复用 `service_render::export` 安全管线）。

use std::collections::BTreeMap;

use wharf_api_types::{
  ApiError,
  recipe::{
    ExtractRecipeRequest, RECIPE_FORMAT_VERSION,
    RECIPE_SERVICE_NAME_TOKEN, RecipeFileTemplate, RecipeMonitor,
    RecipePort, RecipeRouteHint, RecipeSecretParam, RecipeSource,
    RecipeSpec, RecipeVarParam, RecipeVolume,
    detect_plaintext_secret, format_secret_token, format_var_token,
    normalize_param_key,
  },
  references::{
    Part, PublicRef, SecretMode, next_placeholder, parse_placeholder,
    parse_public_ref, parse_service_ref,
  },
  secret_detect,
  spec::{Source, SsoMode},
  split_note, validate_name,
};

use crate::{log_redact, service_render::export, snapshot::Snapshot};

use super::{
  compose::sanitize_compose,
  redact::{
    SensitiveContext, contains_email, contains_non_loopback_ipv4,
    has_non_local_http_url, is_url_or_domain_env_key,
    replace_ci_boundary,
  },
};

pub(crate) struct Extractor<'a> {
  pub(crate) source_service: &'a str,
  ctx: &'a SensitiveContext,
  vars: BTreeMap<String, RecipeVarParam>,
  secrets: BTreeMap<String, RecipeSecretParam>,
  warnings: Vec<String>,
  anon_counter: usize,
}

impl<'a> Extractor<'a> {
  fn new(source_service: &'a str, ctx: &'a SensitiveContext) -> Self {
    Self {
      source_service,
      ctx,
      vars: BTreeMap::new(),
      secrets: BTreeMap::new(),
      warnings: Vec::new(),
      anon_counter: 0,
    }
  }

  pub(crate) fn known_secrets(&self) -> &[String] {
    &self.ctx.known_secrets
  }

  pub(crate) fn contains_known_ip(&self, text: &str) -> bool {
    self.ctx.contains_known_ip(text)
  }

  pub(crate) fn warn(&mut self, msg: impl Into<String>) {
    let msg = msg.into();
    if !self.warnings.contains(&msg) {
      self.warnings.push(msg);
    }
  }

  fn register_var(&mut self, raw_key: &str, desc: &str) -> String {
    let key = normalize_param_key(raw_key);
    self
      .vars
      .entry(key.clone())
      .or_insert_with(|| RecipeVarParam {
        key: key.clone(),
        required: true,
        default: None,
        description: desc.into(),
      });
    key
  }

  fn register_secret(
    &mut self,
    raw_key: &str,
    is_file: bool,
    desc: &str,
  ) -> String {
    let key = normalize_param_key(raw_key);
    let entry =
      self.secrets.entry(key.clone()).or_insert_with(|| {
        RecipeSecretParam {
          key: key.clone(),
          required: true,
          file: is_file,
          description: desc.into(),
        }
      });
    if is_file {
      entry.file = true;
    }
    key
  }

  fn next_key(&mut self, prefix: &str) -> String {
    self.anon_counter += 1;
    format!("{prefix}_{}", self.anon_counter)
  }

  pub(crate) fn sanitize_scalar(
    &mut self,
    env_key: Option<&str>,
    value: &str,
    field: &str,
  ) -> Result<String, ApiError> {
    let mut out = String::new();
    let mut rest = value;
    let mut had_placeholder = false;

    while let Some((pos, inner)) = next_placeholder(rest) {
      let literal = &rest[..pos];
      if !literal.is_empty() {
        out.push_str(
          &self.sanitize_literal_segment(env_key, literal, field),
        );
      }
      if inner.starts_with("SELF_") {
        out.push_str("[[");
        out.push_str(inner);
        out.push_str("]]");
      } else if let Some(svc_ref) = parse_service_ref(inner) {
        had_placeholder = true;
        let hint = match svc_ref.part {
          Part::Host => "HOST",
          Part::Port => "PORT",
          Part::Both => "ADDR",
        };
        let suggested = env_key
          .map(|k| format!("{k}_{hint}"))
          .unwrap_or_else(|| self.next_key("SERVICE"));
        let key = self.register_var(
          &suggested,
          "依赖服务地址（部署时可填 [[@服务名]] 或主机:端口）",
        );
        out.push_str(&format_var_token(&key));
      } else if let Some(PublicRef::Var(var_name)) =
        parse_public_ref(inner, false)
      {
        had_placeholder = true;
        let key = self.register_var(var_name, "集群变量占位符");
        out.push_str(&format_var_token(&key));
      } else if let Some(p) = parse_placeholder(inner, true)? {
        had_placeholder = true;
        let is_file = p.mode == SecretMode::File;
        let suggested = if p.name.starts_with("account.") {
          env_key
            .map(normalize_param_key)
            .unwrap_or_else(|| self.next_key("ACCOUNT_SECRET"))
        } else {
          p.name.to_string()
        };
        let key = self.register_secret(
          &suggested,
          is_file,
          if is_file {
            "密钥文件占位符（部署时映射到 Wharf 密钥名）"
          } else {
            "密钥占位符（部署时映射到 Wharf 密钥名）"
          },
        );
        out.push_str(&format_secret_token(p.mode, &key));
      } else {
        out.push_str("[[");
        out.push_str(inner);
        out.push_str("]]");
      }
      rest = &rest[pos + inner.len() + 4..];
    }

    if !rest.is_empty() {
      if had_placeholder {
        out.push_str(
          &self.sanitize_literal_segment(env_key, rest, field),
        );
      } else {
        out.push_str(
          &self.sanitize_whole_literal(env_key, rest, field),
        );
      }
    }
    Ok(out)
  }

  fn sanitize_literal_segment(
    &mut self,
    env_key: Option<&str>,
    seg: &str,
    field: &str,
  ) -> String {
    let srv_prefix = format!("/srv/{}/", self.source_service);
    if seg.contains(&srv_prefix) {
      return seg.replace(
        &srv_prefix,
        &format!("/srv/{RECIPE_SERVICE_NAME_TOKEN}/"),
      );
    }
    if self.ctx.contains_known_secret(seg)
      || detect_plaintext_secret(seg).is_some()
    {
      let suggested = env_key
        .map(normalize_param_key)
        .unwrap_or_else(|| self.next_key("SECRET"));
      let key =
        self.register_secret(&suggested, false, "脱敏后的密钥占位符");
      self.warn(format!(
        "已将 {field} 中的敏感值脱敏为密钥占位符 {{{{secret:{key}}}}}"
      ));
      return format_secret_token(SecretMode::Plain, &key);
    }
    if self.ctx.contains_known_host(seg)
      || self.ctx.contains_known_ip(seg)
      || contains_non_loopback_ipv4(seg)
      || contains_email(seg)
    {
      let suggested = env_key
        .map(normalize_param_key)
        .unwrap_or_else(|| self.next_key("VALUE"));
      let key =
        self.register_var(&suggested, "部署实例相关的域名或地址");
      self.warn(format!(
        "已将 {field} 中的域名或主机地址脱敏为变量占位符 {{{{var:{key}}}}}"
      ));
      return format_var_token(&key);
    }
    seg.to_string()
  }

  fn sanitize_whole_literal(
    &mut self,
    env_key: Option<&str>,
    val: &str,
    field: &str,
  ) -> String {
    if self.ctx.contains_known_secret(val)
      || detect_plaintext_secret(val).is_some()
      || env_key.is_some_and(|k| {
        secret_detect::env_secret_reason(k, val).is_some()
      })
    {
      let suggested = env_key
        .map(normalize_param_key)
        .unwrap_or_else(|| self.next_key("SECRET"));
      let key =
        self.register_secret(&suggested, false, "脱敏后的密钥占位符");
      self.warn(format!(
        "已将疑似明文密钥 {field} 脱敏为密钥占位符 {{{{secret:{key}}}}}"
      ));
      return format_secret_token(SecretMode::Plain, &key);
    }
    if self.ctx.contains_known_host(val)
      || self.ctx.contains_known_ip(val)
      || contains_non_loopback_ipv4(val)
      || contains_email(val)
      || (env_key.is_some_and(is_url_or_domain_env_key)
        && (has_non_local_http_url(val) || val.contains('.')))
    {
      let suggested = env_key
        .map(normalize_param_key)
        .unwrap_or_else(|| self.next_key("VALUE"));
      let key =
        self.register_var(&suggested, "部署实例相关的域名或地址");
      self.warn(format!(
        "已将 {field} 中的域名或地址脱敏为变量占位符 {{{{var:{key}}}}}"
      ));
      return format_var_token(&key);
    }
    let srv_prefix = format!("/srv/{}/", self.source_service);
    if val.contains(&srv_prefix) {
      return val.replace(
        &srv_prefix,
        &format!("/srv/{RECIPE_SERVICE_NAME_TOKEN}/"),
      );
    }
    val.to_string()
  }

  fn sanitize_note(&mut self, raw: &str) -> String {
    let (plain, sealed) = split_note(raw);
    if !sealed.is_empty() {
      self.warn("已剥离服务备忘中的加密密文行（wharf-enc:v1:）");
    }
    if plain.is_empty() {
      return String::new();
    }
    let mut text =
      log_redact::redact_text_with(&plain, &self.ctx.known_secrets);
    for host in &self.ctx.known_hosts {
      text = replace_ci_boundary(&text, host, "<DOMAIN>");
    }
    for ip in &self.ctx.known_ips {
      text = text.replace(ip, "<SERVER_IP>");
    }
    let lines: Vec<String> = text
      .lines()
      .map(|line| {
        if detect_plaintext_secret(line).is_some() {
          self.warn("备忘中疑似包含明文密钥的行已替换为 ***");
          "***".to_string()
        } else {
          line.to_string()
        }
      })
      .collect();
    lines.join("\n").trim().to_string()
  }
}

fn extract_route_hints(
  service: &str,
  snap: &Snapshot,
  ext: &mut Extractor<'_>,
) -> Vec<RecipeRouteHint> {
  let mut out = Vec::new();
  for (host, row) in &snap.world.routes {
    if row.spec.service != service {
      continue;
    }
    if row.spec.caddy.is_some() {
      ext.warn(
        "原路由包含自定义 Caddy 片段，配方未保留；部署后请按需检查",
      );
    }
    if row.spec.inject.is_some() {
      ext
        .warn("原路由包含网页注入脚本，配方未保留；部署后请按需检查");
    }
    let mut hint = RecipeRouteHint {
      port: row.spec.port.clone(),
      auth: row.spec.auth,
      block_scanners: row.spec.block_scanners,
      rate_limit: row.spec.rate_limit,
      internal: row.spec.internal,
      ..Default::default()
    };
    if let Some(sso) = &row.spec.sso {
      hint.sso_mode = Some(sso.mode.clone());
      hint.sso_public = sso.public;
      hint.sso_header = sso.header.clone();
      hint.sso_skip_paths = sso
        .skip_paths
        .iter()
        .filter(|p| {
          p.starts_with('/') && !ext.ctx.contains_known_host(p)
        })
        .cloned()
        .collect();
      if let Some(oidc) = &sso.oidc {
        let https_prefix = format!("https://{host}");
        let http_prefix = format!("http://{host}");
        for uri in &oidc.redirect_uris {
          if uri.starts_with('/') {
            hint.sso_oidc_redirect_paths.push(uri.clone());
          } else if let Some(path) = uri
            .strip_prefix(&https_prefix)
            .or_else(|| uri.strip_prefix(&http_prefix))
            && path.starts_with('/')
          {
            hint.sso_oidc_redirect_paths.push(path.to_string());
          } else if !uri.to_ascii_lowercase().starts_with("http://")
            && !uri.to_ascii_lowercase().starts_with("https://")
            && !ext.ctx.contains_known_host(uri)
            && !ext.ctx.contains_known_ip(uri)
          {
            hint.sso_oidc_redirect_paths.push(uri.clone());
          } else {
            ext.warn("原 OIDC 回调地址含外部域名，配方已略过");
          }
        }
      }
      if sso.mode == SsoMode::Login {
        ext.warn("原路由为 login 代登录门禁，配方仅保留模式建议、不含账号凭据");
      }
    }
    if let Some(raw_note) = snap.route_notes.get(host) {
      hint.note = ext.sanitize_note(raw_note);
    }
    if !out.contains(&hint) {
      out.push(hint);
    }
  }
  out
}

/// 从快照中的现有服务提炼脱敏配方与提示列表。
pub(crate) fn from_service(
  snap: &Snapshot,
  req: &ExtractRecipeRequest,
) -> Result<(RecipeSpec, Vec<String>), ApiError> {
  let row = snap
    .world
    .services
    .get(&req.service)
    .ok_or_else(|| crate::api::service_not_found(&req.service))?;
  let spec = &row.spec;
  let recipe_name = req
    .name
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(&req.service)
    .to_string();
  validate_name("配方", &recipe_name)?;

  let ctx = SensitiveContext::build(snap, spec);
  let mut ext = Extractor::new(&req.service, &ctx);

  let (source, is_compose) = match &spec.source {
    Source::Build(_) => {
      return Err(
        ApiError::invalid("构建来源的服务暂不支持直接提炼配方")
          .with_hint("请先发布可拉取镜像或改用 Compose，或手工整理配方 TOML 导入"),
      );
    }
    Source::Image(img) => {
      if !export::check_image_ref(img)
        || ctx.contains_known_secret(img)
      {
        return Err(ApiError::invalid("服务镜像无法安全提炼进配方"));
      }
      (RecipeSource::Image(img.clone()), false)
    }
    Source::Compose {
      content: Some(content),
      ..
    } => {
      let clean_yaml = sanitize_compose(&mut ext, content)?;
      (
        RecipeSource::Compose {
          content: clean_yaml,
          container: spec.container.clone(),
        },
        true,
      )
    }
    Source::Compose { content: None, .. } => {
      return Err(ApiError::invalid(
        "服务缺少 Compose 内容，无法提炼配方",
      ));
    }
  };

  let mut env = BTreeMap::new();
  for (k, v) in &spec.env {
    if k == "WHARF_HEARTBEAT_URL" {
      continue;
    }
    let clean =
      ext.sanitize_scalar(Some(k), v, &format!("env.{k}"))?;
    env.insert(k.clone(), clean);
  }

  let ports: Vec<RecipePort> = spec
    .ports
    .iter()
    .map(|p| RecipePort {
      name: p.name.clone(),
      container: (!is_compose).then_some(p.container).flatten(),
      host: is_compose.then_some(p.host).flatten(),
      udp: p.udp,
    })
    .collect();

  let mut volumes = Vec::new();
  if !is_compose {
    for v in &spec.volumes {
      if v.host_path.is_some() || v.from_service.is_some() {
        ext.warn(format!(
          "已略过外部或共享卷挂载 {}，部署后请按需配置",
          v.target
        ));
        continue;
      }
      volumes.push(RecipeVolume {
        name: v.name.clone(),
        target: v.target.clone(),
        read_only: v.read_only,
        owner: v.owner.clone(),
      });
    }
  }

  let mut files = Vec::new();
  for f in &spec.files {
    export::safe_target(&f.path, &ctx.known_secrets)?;
    ext.warn(format!(
      "服务包含配置文件 {}，配方仅保留路径模板、未保存原文件内容",
      f.path
    ));
    files.push(RecipeFileTemplate {
      path: f.path.clone(),
      required: true,
      raw: f.raw,
      init_only: f.init_only,
      mode: f.mode.clone(),
      owner: f.owner.clone(),
      on_change: f.on_change.clone(),
      description: "请补充脱敏模板，或在部署时通过 --file 提供"
        .into(),
      template: None,
    });
  }

  let command = if !is_compose {
    match &spec.command {
      Some(args) => {
        let mut out = Vec::with_capacity(args.len());
        for (i, arg) in args.iter().enumerate() {
          out.push(ext.sanitize_scalar(
            None,
            arg,
            &format!("command[{i}]"),
          )?);
        }
        Some(out)
      }
      None => None,
    }
  } else {
    None
  };
  let init_cmd = match &spec.init_cmd {
    Some(cmd) => Some(ext.sanitize_scalar(None, cmd, "init_cmd")?),
    None => None,
  };
  let monitor = spec.monitor.as_ref().map(|m| {
    if !m.headers.is_empty() {
      ext.warn("原服务监控包含自定义请求头，配方未保留以防泄露凭据");
    }
    let keyword = m.keyword.as_ref().and_then(|kw| {
      if ctx.contains_known_secret(kw)
        || detect_plaintext_secret(kw).is_some()
        || ctx.contains_known_host(kw)
      {
        ext.warn("原服务监控关键字包含敏感或私域信息，配方已略过");
        None
      } else {
        Some(kw.clone())
      }
    });
    RecipeMonitor {
      path: m.path.clone(),
      port: m.port.clone(),
      interval_secs: m.interval_secs,
      retries: m.retries,
      expect: m.expect,
      keyword,
    }
  });

  if spec.actions.is_some() {
    ext.warn("配方不包含服务动作绑定，部署后请重新绑定");
  }
  if !spec.extra_hosts.is_empty() {
    ext.warn("已略过服务 extra_hosts（含集群主机 IP 映射）");
  }
  if !spec.networks.is_empty() {
    ext.warn("已略过集群自定义网络挂载，部署后请按需加入目标网络");
  }
  if !spec.wait_for.is_empty() {
    ext.warn("已略过集群特定服务启动依赖 wait_for");
  }

  let hostname = (!is_compose)
    .then(|| spec.hostname.clone())
    .flatten()
    .filter(|h| !ctx.contains_known_host(h));

  let routes = extract_route_hints(&req.service, snap, &mut ext);
  let note = snap
    .notes
    .get(&req.service)
    .map(|raw| ext.sanitize_note(raw))
    .unwrap_or_default();

  let mut tags = spec.tags.clone();
  tags.extend(super::normalize_extra_tags(&req.tags)?);

  let mut recipe = RecipeSpec {
    format_version: RECIPE_FORMAT_VERSION,
    name: recipe_name,
    title: req
      .title
      .as_deref()
      .map(str::trim)
      .unwrap_or_default()
      .to_string(),
    description: req
      .description
      .as_deref()
      .map(str::trim)
      .unwrap_or_default()
      .to_string(),
    tags,
    note,
    command,
    init_cmd,
    init_timeout_secs: spec.init_timeout_secs,
    start_timeout_secs: spec.start_timeout_secs,
    stop_grace_secs: (!is_compose)
      .then_some(spec.stop_grace_secs)
      .flatten(),
    stop_signal: (!is_compose)
      .then(|| spec.stop_signal.clone())
      .flatten(),
    shm_size: (!is_compose).then_some(spec.shm_size).flatten(),
    cap_add: if is_compose {
      vec![]
    } else {
      spec.cap_add.clone()
    },
    init: (!is_compose).then_some(spec.init).flatten(),
    group_add: if is_compose {
      vec![]
    } else {
      spec.group_add.clone()
    },
    hostname,
    timezone: (!is_compose).then(|| spec.timezone.clone()).flatten(),
    pull_policy: spec.pull_policy,
    user: (!is_compose).then(|| spec.user.clone()).flatten(),
    self_refs: spec.self_refs,
    compose_env: spec.compose_env,
    source,
    ports,
    volumes,
    files,
    env,
    vars: ext.vars.into_values().collect(),
    secrets: ext.secrets.into_values().collect(),
    routes,
    limits: spec.limits.clone(),
    container_limits: if is_compose {
      spec.container_limits.clone()
    } else {
      BTreeMap::new()
    },
    ulimits: if is_compose {
      BTreeMap::new()
    } else {
      spec.ulimits.clone()
    },
    tmpfs: if is_compose {
      BTreeMap::new()
    } else {
      spec.tmpfs.clone()
    },
    log_max: (!is_compose).then_some(spec.log_max).flatten(),
    monitor,
  };

  recipe.validate_and_normalize()?;
  verify_no_sensitive_leak(&recipe, &ctx)?;
  Ok((recipe, ext.warnings))
}

/// 终审防线：确认序列化后的配方不残留任何已知密钥、集群真实域名或机器 IP。
fn verify_no_sensitive_leak(
  recipe: &RecipeSpec,
  ctx: &SensitiveContext,
) -> Result<(), ApiError> {
  let raw =
    serde_json::to_string(recipe).map_err(crate::db::json_err)?;
  if ctx.contains_known_secret(&raw) {
    return Err(ApiError::invalid(
      "安全终审拦截：提炼结果中仍包含集群密钥明文，已中止保存",
    ));
  }
  if ctx.contains_known_host(&raw) {
    return Err(ApiError::invalid(
      "安全终审拦截：提炼结果中仍包含集群真实域名，已中止保存",
    ));
  }
  if ctx.contains_known_ip(&raw) {
    return Err(ApiError::invalid(
      "安全终审拦截：提炼结果中仍包含集群机器 IP，已中止保存",
    ));
  }
  Ok(())
}
