//! 应用配方结构与安全校验。

use std::collections::{BTreeMap, BTreeSet};

use crate::{
  ApiError,
  agent::BUILD_IMAGE_PREFIX,
  references::{SecretMode, valid_var_name},
  secret_detect,
  spec::{parse_file_mode, parse_uid_gid},
  validate_container_name, validate_name,
};

use super::{
  RECIPE_FORMAT_VERSION, RecipeSecretParam, RecipeSource, RecipeSpec,
  RecipeToken, RecipeVarParam, detect_plaintext_secret,
  find_raw_cluster_ref, has_sealed_note_line,
  neutralize_recipe_tokens, normalize_param_key, scan_recipe_tokens,
};

const MAX_TITLE_CHARS: usize = 120;
const MAX_DESCRIPTION_CHARS: usize = 1000;
const MAX_NOTE_CHARS: usize = 20000;
const MAX_COMPOSE_BYTES: usize = 256 * 1024;
const MAX_FILE_TEMPLATE_BYTES: usize = 64 * 1024;
const MAX_TAGS: usize = 32;

fn validate_tag(tag: &str) -> Result<String, ApiError> {
  let tag = tag.trim();
  if !(1..=32).contains(&tag.chars().count())
    || !tag
      .chars()
      .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
  {
    Err(
      ApiError::invalid(format!("配方标签 '{tag}' 不合法"))
        .with_hint("标签长度须为 1 到 32 个字符，使用字母、数字、连字符或下划线"),
    )
  } else {
    Ok(tag.to_string())
  }
}

fn valid_image_ref(image: &str) -> bool {
  !image.is_empty()
    && image.len() <= 255
    && !image.starts_with(BUILD_IMAGE_PREFIX)
    && image
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"-._/:@".contains(&b))
}

fn check_template_field(
  field: &str,
  text: &str,
  used_vars: &mut BTreeSet<String>,
  used_secrets: &mut BTreeMap<String, bool>,
) -> Result<(), ApiError> {
  if has_sealed_note_line(text) {
    return Err(ApiError::invalid(format!(
      "配方字段 {field} 不能包含加密备忘密文行"
    )));
  }
  if let Some(raw) = find_raw_cluster_ref(text) {
    return Err(
      ApiError::invalid(format!(
        "配方字段 {field} 包含集群绑定引用 {raw}"
      ))
      .with_hint("配方内请改用 {{secret:KEY}} 或 {{var:KEY}} 占位符，部署时再映射"),
    );
  }
  for tok in scan_recipe_tokens(text)? {
    match tok {
      RecipeToken::ServiceName => {}
      RecipeToken::Var(k) => {
        used_vars.insert(k.to_string());
      }
      RecipeToken::Secret { mode, key } => {
        let entry =
          used_secrets.entry(key.to_string()).or_insert(false);
        if mode == SecretMode::File {
          *entry = true;
        }
      }
    }
  }
  if let Some(reason) = detect_plaintext_secret(text) {
    return Err(
      ApiError::invalid(format!(
        "配方字段 {field} 疑似包含明文密钥（{reason}）"
      ))
      .with_hint(
        "请改用 {{secret:KEY}} 占位符，配方绝不保存明文密钥",
      ),
    );
  }
  Ok(())
}

impl RecipeSpec {
  /// 校验配方格式、来源约束与无明文密钥规则，并补全模板引用的参数声明。
  pub fn validate_and_normalize(&mut self) -> Result<(), ApiError> {
    if self.format_version != RECIPE_FORMAT_VERSION {
      return Err(ApiError::invalid(format!(
        "不支持的配方格式版本 {}（当前支持 {RECIPE_FORMAT_VERSION}）",
        self.format_version
      )));
    }
    self.name = self.name.trim().to_string();
    validate_name("配方", &self.name)?;
    self.title = self.title.trim().to_string();
    if self.title.chars().count() > MAX_TITLE_CHARS {
      return Err(ApiError::invalid(format!(
        "配方标题最多 {MAX_TITLE_CHARS} 个字"
      )));
    }
    self.description = self.description.trim().to_string();
    if self.description.chars().count() > MAX_DESCRIPTION_CHARS {
      return Err(ApiError::invalid(format!(
        "配方简介最多 {MAX_DESCRIPTION_CHARS} 个字"
      )));
    }
    self.note = self.note.trim().to_string();
    if self.note.chars().count() > MAX_NOTE_CHARS {
      return Err(ApiError::invalid(format!(
        "配方备忘最多 {MAX_NOTE_CHARS} 个字"
      )));
    }
    if has_sealed_note_line(&self.note) {
      return Err(ApiError::invalid("配方备忘不能包含加密密文行"));
    }
    if let Some(reason) = detect_plaintext_secret(&self.note) {
      return Err(ApiError::invalid(format!(
        "配方备忘疑似包含明文密钥（{reason}）"
      )));
    }
    if self.tags.len() > MAX_TAGS {
      return Err(ApiError::invalid(format!(
        "每个配方最多 {MAX_TAGS} 个标签"
      )));
    }
    let mut normalized_tags = BTreeSet::new();
    for tag in &self.tags {
      normalized_tags.insert(validate_tag(tag)?);
    }
    self.tags = normalized_tags;

    let mut used_vars = BTreeSet::new();
    let mut used_secrets = BTreeMap::new();
    let is_compose =
      matches!(self.source, RecipeSource::Compose { .. });

    self.validate_source(&mut used_vars, &mut used_secrets)?;
    self.validate_ports(is_compose)?;
    self.validate_volumes()?;
    self.validate_files(&mut used_vars, &mut used_secrets)?;
    self
      .validate_env_and_commands(&mut used_vars, &mut used_secrets)?;
    self.validate_routes_and_monitor()?;
    self.reconcile_params(used_vars, used_secrets)?;
    Ok(())
  }

  fn validate_source(
    &self,
    used_vars: &mut BTreeSet<String>,
    used_secrets: &mut BTreeMap<String, bool>,
  ) -> Result<(), ApiError> {
    match &self.source {
      RecipeSource::Image(img) => {
        if !valid_image_ref(img) {
          return Err(
            ApiError::invalid(format!("配方镜像 '{img}' 不合法"))
              .with_hint("须为可拉取的镜像名，不能是本地构建镜像 wharf-build/*"),
          );
        }
        if !self.container_limits.is_empty() {
          return Err(ApiError::invalid(
            "container_limits 只用于 Compose 来源配方",
          ));
        }
      }
      RecipeSource::Compose { content, container } => {
        if content.trim().is_empty() {
          return Err(ApiError::invalid("Compose 配方内容不能为空"));
        }
        if content.len() > MAX_COMPOSE_BYTES {
          return Err(ApiError::invalid(
            "Compose 配方内容不能超过 256 KB",
          ));
        }
        if let Some(c) = container {
          validate_container_name(c)?;
        }
        if !self.volumes.is_empty() {
          return Err(ApiError::invalid(
            "Compose 配方的数据卷请直接写在 compose 内容中（可用 /srv/{{SERVICE_NAME}}/<卷名>）",
          ));
        }
        if self.command.is_some()
          || self.shm_size.is_some()
          || !self.cap_add.is_empty()
          || !self.ulimits.is_empty()
          || self.init.is_some()
          || !self.group_add.is_empty()
          || self.hostname.is_some()
          || !self.tmpfs.is_empty()
          || self.timezone.is_some()
          || self.log_max.is_some()
          || self.user.is_some()
          || self.stop_grace_secs.is_some()
          || self.stop_signal.is_some()
        {
          return Err(ApiError::invalid(
            "镜像专属运行选项不能用于 Compose 配方，请写在 compose 内容中",
          ));
        }
        check_template_field(
          "source.compose.content",
          content,
          used_vars,
          used_secrets,
        )?;
      }
    }
    Ok(())
  }

  fn validate_ports(&self, is_compose: bool) -> Result<(), ApiError> {
    let mut port_names = BTreeSet::new();
    for port in &self.ports {
      validate_name("端口", &port.name)?;
      if !port_names.insert(&port.name) {
        return Err(ApiError::invalid(format!(
          "配方端口名 {} 重复",
          port.name
        )));
      }
      if port.container == Some(0) || port.host == Some(0) {
        return Err(ApiError::invalid(format!(
          "配方端口 {} 不能为 0",
          port.name
        )));
      }
      if is_compose {
        if port.container.is_some() {
          return Err(ApiError::invalid(format!(
            "Compose 配方端口 {} 只填 host，不填 container",
            port.name
          )));
        }
      } else if port.container.is_none() {
        return Err(ApiError::invalid(format!(
          "镜像配方端口 {} 缺少 container 端口",
          port.name
        )));
      }
    }
    Ok(())
  }

  fn validate_volumes(&self) -> Result<(), ApiError> {
    let mut vol_names = BTreeSet::new();
    for vol in &self.volumes {
      validate_name("数据卷", &vol.name)?;
      if !vol_names.insert(&vol.name) {
        return Err(ApiError::invalid(format!(
          "配方数据卷 {} 重复",
          vol.name
        )));
      }
      if !vol.target.starts_with('/')
        || vol.target.contains([':', '\n', '\r', '\0'])
      {
        return Err(ApiError::invalid(format!(
          "配方数据卷目标路径 '{}' 不合法",
          vol.target
        )));
      }
      if let Some(owner) = &vol.owner
        && parse_uid_gid(owner).is_none()
      {
        return Err(ApiError::invalid(format!(
          "配方数据卷属主 '{owner}' 格式不对，应为 uid:gid"
        )));
      }
    }
    Ok(())
  }

  fn validate_files(
    &self,
    used_vars: &mut BTreeSet<String>,
    used_secrets: &mut BTreeMap<String, bool>,
  ) -> Result<(), ApiError> {
    let mut file_paths = BTreeSet::new();
    for file in &self.files {
      if !file.path.starts_with('/')
        || file.path.contains(['\n', '\r', '\0'])
      {
        return Err(ApiError::invalid(format!(
          "配方配置文件路径 '{}' 不合法",
          file.path
        )));
      }
      if !file_paths.insert(&file.path) {
        return Err(ApiError::invalid(format!(
          "配方配置文件路径 {} 重复",
          file.path
        )));
      }
      if let Some(mode) = &file.mode
        && parse_file_mode(mode).is_none()
      {
        return Err(ApiError::invalid(format!(
          "配方配置文件权限 '{mode}' 格式不对，应为四位八进制如 0644"
        )));
      }
      if let Some(owner) = &file.owner
        && parse_uid_gid(owner).is_none()
      {
        return Err(ApiError::invalid(format!(
          "配方配置文件属主 '{owner}' 格式不对，应为 uid:gid"
        )));
      }
      if let Some(tpl) = &file.template {
        if tpl.len() > MAX_FILE_TEMPLATE_BYTES {
          return Err(ApiError::invalid(format!(
            "配方配置文件 {} 模板不能超过 64 KB",
            file.path
          )));
        }
        check_template_field(
          &format!("files[{}]", file.path),
          tpl,
          used_vars,
          used_secrets,
        )?;
      }
    }
    Ok(())
  }

  fn validate_env_and_commands(
    &self,
    used_vars: &mut BTreeSet<String>,
    used_secrets: &mut BTreeMap<String, bool>,
  ) -> Result<(), ApiError> {
    for (k, v) in &self.env {
      if k.is_empty()
        || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
      {
        return Err(ApiError::invalid(format!(
          "配方环境变量名 '{k}' 不合法"
        )));
      }
      check_template_field(
        &format!("env.{k}"),
        v,
        used_vars,
        used_secrets,
      )?;
      let masked = neutralize_recipe_tokens(v);
      if let Some(reason) =
        secret_detect::env_secret_reason(k, &masked)
      {
        return Err(
          ApiError::invalid(format!(
            "配方环境变量 {k} 疑似包含明文密钥（{reason}）"
          ))
          .with_hint(format!(
            "请改用 {{{{secret:{}}}}} 占位符",
            normalize_param_key(k)
          )),
        );
      }
    }
    if let Some(cmd) = &self.command {
      for (i, arg) in cmd.iter().enumerate() {
        check_template_field(
          &format!("command[{i}]"),
          arg,
          used_vars,
          used_secrets,
        )?;
      }
    }
    if let Some(init_cmd) = &self.init_cmd {
      check_template_field(
        "init_cmd",
        init_cmd,
        used_vars,
        used_secrets,
      )?;
    }
    Ok(())
  }

  fn validate_routes_and_monitor(&mut self) -> Result<(), ApiError> {
    for route in &mut self.routes {
      route.note = route.note.trim().to_string();
      if has_sealed_note_line(&route.note) {
        return Err(ApiError::invalid(
          "配方路由建议备注不能包含加密密文行",
        ));
      }
      if let Some(reason) = detect_plaintext_secret(&route.note) {
        return Err(ApiError::invalid(format!(
          "配方路由建议备注疑似包含明文密钥（{reason}）"
        )));
      }
      if let Some(header) = &route.sso_header
        && (header.is_empty()
          || header.len() > 64
          || !header.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
          }))
      {
        return Err(ApiError::invalid(format!(
          "配方路由 sso_header '{header}' 不合法"
        )));
      }
      for p in &route.sso_skip_paths {
        if !p.starts_with('/') || p.contains(['\n', '\r', '\0']) {
          return Err(ApiError::invalid(format!(
            "配方路由 skip_paths '{p}' 须以 / 开头"
          )));
        }
      }
      for uri in &route.sso_oidc_redirect_paths {
        let lower = uri.to_ascii_lowercase();
        if lower.starts_with("http://")
          || lower.starts_with("https://")
          || uri.contains(['\n', '\r', '\0'])
        {
          return Err(ApiError::invalid(format!(
            "配方 OIDC 回调 '{uri}' 不能包含真实域名，请写相对路径（如 /oauth/callback）或客户端自定义协议"
          )));
        }
      }
    }
    if let Some(monitor) = &self.monitor {
      if !monitor.path.starts_with('/') {
        return Err(ApiError::invalid("配方监控路径须以 / 开头"));
      }
      if let Some(kw) = &monitor.keyword
        && let Some(reason) = detect_plaintext_secret(kw)
      {
        return Err(ApiError::invalid(format!(
          "配方监控关键字疑似包含明文密钥（{reason}）"
        )));
      }
    }
    Ok(())
  }

  fn reconcile_params(
    &mut self,
    used_vars: BTreeSet<String>,
    used_secrets: BTreeMap<String, bool>,
  ) -> Result<(), ApiError> {
    let mut seen_vars = BTreeSet::new();
    for var in &self.vars {
      if !valid_var_name(&var.key) {
        return Err(ApiError::invalid(format!(
          "配方变量名 '{}' 不合法",
          var.key
        )));
      }
      if !seen_vars.insert(var.key.clone()) {
        return Err(ApiError::invalid(format!(
          "配方变量 {} 重复声明",
          var.key
        )));
      }
      if let Some(default) = &var.default
        && let Some(reason) = detect_plaintext_secret(default)
          .or_else(|| {
            secret_detect::env_secret_reason(&var.key, default)
          })
      {
        return Err(ApiError::invalid(format!(
          "配方变量 {} 的默认值疑似包含明文密钥（{reason}）",
          var.key
        )));
      }
    }
    for key in used_vars {
      if seen_vars.insert(key.clone()) {
        self.vars.push(RecipeVarParam {
          key,
          required: true,
          default: None,
          description: String::new(),
        });
      }
    }

    let mut seen_secrets = BTreeSet::new();
    for sec in &mut self.secrets {
      if !valid_var_name(&sec.key) {
        return Err(ApiError::invalid(format!(
          "配方密钥占位符 '{}' 不合法",
          sec.key
        )));
      }
      if !seen_secrets.insert(sec.key.clone()) {
        return Err(ApiError::invalid(format!(
          "配方密钥占位符 {} 重复声明",
          sec.key
        )));
      }
      if used_secrets.get(&sec.key).copied().unwrap_or(false) {
        sec.file = true;
      }
    }
    for (key, is_file) in used_secrets {
      if seen_secrets.insert(key.clone()) {
        self.secrets.push(RecipeSecretParam {
          key,
          required: true,
          file: is_file,
          description: String::new(),
        });
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::super::*;
  use crate::{
    SEALED_NOTE_PREFIX,
    spec::{Limits, SsoMode},
  };
  use std::collections::{BTreeMap, BTreeSet};

  fn sample_image_recipe() -> RecipeSpec {
    RecipeSpec {
      format_version: RECIPE_FORMAT_VERSION,
      name: "vaultwarden".into(),
      title: "Vaultwarden".into(),
      description: "密码管理器".into(),
      tags: BTreeSet::from(["personal".into()]),
      note: "首次启动后关闭注册".into(),
      command: None,
      init_cmd: None,
      init_timeout_secs: None,
      start_timeout_secs: None,
      stop_grace_secs: None,
      stop_signal: None,
      shm_size: None,
      cap_add: vec![],
      init: None,
      group_add: vec![],
      hostname: None,
      timezone: Some("Asia/Shanghai".into()),
      pull_policy: None,
      user: None,
      self_refs: false,
      compose_env: false,
      source: RecipeSource::Image("vaultwarden/server:1.33.2".into()),
      ports: vec![RecipePort {
        name: "http".into(),
        container: Some(80),
        host: None,
        udp: false,
      }],
      volumes: vec![RecipeVolume {
        name: "data".into(),
        target: "/data".into(),
        read_only: false,
        owner: None,
      }],
      files: vec![],
      env: BTreeMap::from([
        ("SIGNUPS_ALLOWED".into(), "false".into()),
        ("DOMAIN".into(), "{{var:DOMAIN}}".into()),
        ("ADMIN_TOKEN".into(), "{{secret:ADMIN_TOKEN}}".into()),
        (
          "DSN".into(),
          "postgres://app:{{secret:url:DB_PASS}}@db/app".into(),
        ),
        ("GO_TPL".into(), "{{ .Labels.instance }}".into()),
      ]),
      vars: vec![],
      secrets: vec![],
      routes: vec![RecipeRouteHint {
        port: Some("http".into()),
        sso_mode: Some(SsoMode::Gate),
        sso_skip_paths: vec!["/api/alive".into()],
        block_scanners: true,
        ..Default::default()
      }],
      limits: Some(Limits {
        memory_mb: Some(256),
        cpu_milli: None,
        pids: Some(128),
      }),
      container_limits: BTreeMap::new(),
      ulimits: BTreeMap::new(),
      tmpfs: BTreeMap::new(),
      log_max: None,
      monitor: None,
    }
  }

  #[test]
  fn recipe_tokens_validate_and_substitute() {
    let mut recipe = sample_image_recipe();
    recipe.validate_and_normalize().unwrap();
    assert_eq!(recipe.vars.len(), 1);
    assert_eq!(recipe.vars[0].key, "DOMAIN");
    let secret_keys: Vec<_> =
      recipe.secrets.iter().map(|s| s.key.as_str()).collect();
    assert_eq!(secret_keys, ["ADMIN_TOKEN", "DB_PASS"]);

    let vars = BTreeMap::from([(
      "DOMAIN".into(),
      "https://vault.example.test".into(),
    )]);
    let secrets = BTreeMap::from([
      ("ADMIN_TOKEN".into(), "MY_VAULT_ADMIN".into()),
      ("DB_PASS".into(), "MY_PG_PASS".into()),
    ]);
    assert_eq!(
      substitute_recipe_tokens(
        "postgres://app:{{secret:url:DB_PASS}}@{{SERVICE_NAME}}/app {{ .Keep }}",
        "vault2",
        &vars,
        &secrets,
      )
      .unwrap(),
      "postgres://app:[[url:MY_PG_PASS]]@vault2/app {{ .Keep }}"
    );

    let mut raw_ref = sample_image_recipe();
    raw_ref
      .env
      .insert("ADMIN_TOKEN".into(), "[[OLD_SECRET]]".into());
    assert!(raw_ref.validate_and_normalize().is_err());

    let mut plain_secret = sample_image_recipe();
    plain_secret
      .env
      .insert("API_TOKEN".into(), "ghp_1234567890abcdefghij".into());
    assert!(plain_secret.validate_and_normalize().is_err());

    let mut sealed = sample_image_recipe();
    sealed.note = format!("公开行\n{SEALED_NOTE_PREFIX}deadbeef");
    assert!(sealed.validate_and_normalize().is_err());

    let mut oidc_url = sample_image_recipe();
    oidc_url.routes[0]
      .sso_oidc_redirect_paths
      .push("https://real.example.test/callback".into());
    assert!(oidc_url.validate_and_normalize().is_err());
  }
}
