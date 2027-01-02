use super::compose::check_compose_secret_volumes;
use super::*;

pub const SECRET_FILE_DIR: &str = "/run/wharf-secrets";

pub(crate) fn reject_file(
  placeholder: &Placeholder<'_>,
) -> Result<(), ApiError> {
  let name = placeholder.name;
  if placeholder.mode == SecretMode::File {
    return Err(ApiError::invalid(format!("此处不支持 [[FILE:{name}]]，文件形式密钥仅用于服务的环境变量、compose 和配置文件"))
      .with_hint(format!("改用 [[{name}]] 或编码修饰符 [[url:{name}]]、[[b64:{name}]]、[[json:{name}]]")));
  }
  Ok(())
}

fn encode_secret(
  mode: SecretMode,
  value: &str,
) -> Result<String, ApiError> {
  Ok(match mode {
    SecretMode::Plain => value.to_string(),
    SecretMode::Url => urlencoding::encode(value).into_owned(),
    SecretMode::B64 => STANDARD.encode(value),
    SecretMode::Json => {
      let json = serde_json::to_string(value)
        .map_err(|_| ApiError::internal("密钥 JSON 编码失败"))?;
      json[1..json.len() - 1].to_string()
    }
    SecretMode::File => unreachable!(),
  })
}

pub(crate) fn rewrite_placeholders(
  text: &str,
  service: bool,
  mut replace: impl FnMut(
    Placeholder<'_>,
  ) -> Result<Option<String>, ApiError>,
) -> Result<String, ApiError> {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some((start, inner)) = next_placeholder(rest) {
    let end = start + inner.len() + 4;
    out.push_str(&rest[..start]);
    let value = match parse_placeholder(inner, service)? {
      Some(p) => replace(p)?,
      None => None,
    };
    out.push_str(value.as_deref().unwrap_or(&rest[start..end]));
    rest = &rest[end..];
  }
  out.push_str(rest);
  Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SecretContext {
  Text,
  Env,
  Compose,
  ConfigFile,
}

pub fn substitute(
  text: &str,
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<String, ApiError> {
  substitute_values(
    text,
    secrets,
    SecretContext::Text,
    &mut BTreeSet::new(),
  )
}

pub(crate) fn project_env_value(
  text: &str,
  secrets: &BTreeMap<String, String>,
) -> Result<String, ApiError> {
  let mut files = BTreeSet::new();
  let value = substitute_values(
    text,
    Some(secrets),
    SecretContext::Env,
    &mut files,
  )?;
  if !files.is_empty() {
    return Err(ApiError::invalid(
      "Compose 项目变量不能引用密钥文件",
    ));
  }
  Ok(value)
}

pub(super) fn substitute_values(
  text: &str,
  secrets: Option<&BTreeMap<String, String>>,
  context: SecretContext,
  files: &mut BTreeSet<String>,
) -> Result<String, ApiError> {
  let service = context != SecretContext::Text;
  let mut missing = BTreeSet::new();
  let out = rewrite_placeholders(text, service, |p| {
    if !service {
      reject_file(&p)?;
    }
    let Some(secrets) = secrets else {
      return Ok(None);
    };
    let name = p.name;
    match secrets.get(name) {
      Some(_) if p.mode == SecretMode::File => {
        files.insert(name.to_string());
        Ok(Some(format!("{SECRET_FILE_DIR}/{name}")))
      }
      Some(value) => {
        let value = encode_secret(p.mode, value)?;
        Ok(Some(if context == SecretContext::Compose {
          value.replace('$', "$$")
        } else {
          value
        }))
      }
      None
        if context == SecretContext::ConfigFile
          && p.mode == SecretMode::Plain =>
      {
        Ok(None)
      }
      None => {
        if let Some(account) =
          service.then(|| account_ref(name)).flatten()
        {
          return Err(
            ApiError::invalid(format!("应用账号 {account} 不存在"))
              .with_hint("先设置应用账号，密码从标准输入读取")
              .suggest(format!(
                "wharf network sso account set {account} --user <用户名>"
              )),
          );
        }
        missing.insert(name.to_string());
        Ok(None)
      }
    }
  })?;
  if let Some(first) = missing.first() {
    return Err(
      ApiError::invalid(format!(
        "密钥不存在：{}",
        missing.iter().cloned().collect::<Vec<_>>().join("、")
      ))
      .with_hint("可以随机生成业务密钥，或从标准输入设置已有的值")
      .suggest(format!("wharf secret set {first} --generate"))
      .suggest(format!("wharf secret set {first}")),
    );
  }
  Ok(out)
}

pub(crate) type SecretMounts = BTreeMap<String, BTreeSet<String>>;

fn compose_shape(value: &Value) -> Value {
  match value {
    Value::Mapping(map) => Value::Mapping(
      map
        .iter()
        .map(|(k, v)| (k.clone(), compose_shape(v)))
        .collect(),
    ),
    Value::Sequence(seq) => {
      Value::Sequence(seq.iter().map(compose_shape).collect())
    }
    Value::Tagged(tag) => {
      let mut tag = tag.clone();
      tag.value = compose_shape(&tag.value);
      Value::Tagged(tag)
    }
    _ => Value::Null,
  }
}

fn yaml_contains(value: &Value, text: &str) -> bool {
  match value {
    Value::String(value) => value.contains(text),
    Value::Sequence(values) => {
      values.iter().any(|value| yaml_contains(value, text))
    }
    Value::Mapping(values) => values.iter().any(|(key, value)| {
      yaml_contains(key, text) || yaml_contains(value, text)
    }),
    Value::Tagged(tag) => yaml_contains(&tag.value, text),
    _ => false,
  }
}

pub(crate) fn parse_compose_template(
  content: &str,
) -> Result<Value, ApiError> {
  if !content.contains("[[") {
    return parse_compose(content);
  }
  let mut prefix = "wharf_retag_ref_".to_string();
  let original = serde_yaml_ng::from_str::<Value>(content).ok();
  while content.contains(&prefix)
    || original
      .as_ref()
      .is_some_and(|doc| yaml_contains(doc, &prefix))
  {
    prefix.push('_');
  }
  let mut markers = Vec::new();
  let marked = mark_compose_refs(content, |raw| {
    let marker = format!("{prefix}{}_end", markers.len());
    markers.push(raw);
    marker
  });
  let mut doc = parse_compose(&marked)?;
  restore_compose_refs(&mut doc, &prefix, &markers);
  Ok(doc)
}

pub(crate) fn mark_compose_refs<'a>(
  content: &'a str,
  mut marker: impl FnMut(&'a str) -> String,
) -> String {
  let mut marked = String::new();
  let mut rest = content;
  while let Some((start, inner)) = next_placeholder(rest) {
    let end = start + inner.len() + 4;
    marked.push_str(&rest[..start]);
    let raw = &rest[start..end];
    if parse_placeholder(inner, true).is_ok_and(|p| p.is_some())
      || wharf_api_types::references::parse_public_ref(inner, true)
        .is_some()
      || !crate::refs::used(raw).is_empty()
    {
      marked.push_str(&marker(raw));
    } else {
      marked.push_str(raw);
    }
    rest = &rest[end..];
  }
  marked.push_str(rest);
  marked
}

fn restore_compose_refs(
  value: &mut Value,
  prefix: &str,
  markers: &[&str],
) {
  match value {
    Value::String(s) if s.contains(prefix) => {
      for (i, raw) in markers.iter().enumerate() {
        *s = s.replace(&format!("{prefix}{i}_end"), raw);
      }
    }
    Value::Mapping(map) => {
      *map = std::mem::take(map)
        .into_iter()
        .map(|(mut k, mut v)| {
          restore_compose_refs(&mut k, prefix, markers);
          restore_compose_refs(&mut v, prefix, markers);
          (k, v)
        })
        .collect();
    }
    Value::Sequence(seq) => {
      for child in seq {
        restore_compose_refs(child, prefix, markers);
      }
    }
    Value::Tagged(tag) => {
      restore_compose_refs(&mut tag.value, prefix, markers)
    }
    _ => {}
  }
}

pub(super) fn substitute_compose(
  service: &str,
  content: &str,
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<(String, SecretMounts), ApiError> {
  let out = substitute_values(
    content,
    secrets,
    SecretContext::Compose,
    &mut BTreeSet::new(),
  )?;
  if out == content {
    return Ok((out, BTreeMap::new()));
  }
  let bad = || {
    let names: BTreeSet<_> = placeholders(content)
      .filter_map(|inner| {
        parse_placeholder(inner, true).ok().flatten()
      })
      .map(|p| p.name)
      .collect();
    let names = names.into_iter().collect::<Vec<_>>();
    let name = names.first().copied().unwrap_or_default();
    ApiError::invalid(format!("服务 {service} 的 compose 填入密钥 {} 后不是合法的 YAML", names.join("、")))
      .with_hint(format!("密钥值里有引号或换行：在双引号里改用 [[json:{name}]]，或改用 [[FILE:{name}]]"))
  };
  let mut after: Value =
    serde_yaml_ng::from_str(&out).map_err(|_| bad())?;
  // 未加引号的 [[X]] 会被 YAML 读成两层列表，先用标量代替占位符。
  let mut prefix = "wharf_secret_ref_".to_string();
  while content.contains(&prefix) || yaml_contains(&after, &prefix) {
    prefix.push('_');
  }
  let mut markers = Vec::new();
  let marked = rewrite_placeholders(content, true, |p| {
    let marker = match p.mode {
      SecretMode::File => {
        let marker = format!("{prefix}{}_end", markers.len());
        markers.push((p.name.to_string(), marker.clone()));
        marker
      }
      _ => prefix.clone(),
    };
    Ok(Some(marker))
  })?;
  let before: Value =
    serde_yaml_ng::from_str(&marked).map_err(|_| bad())?;
  if compose_shape(&before) != compose_shape(&after) {
    return Err(bad());
  }
  merge_compose(&mut after).map_err(|_| bad())?;
  check_compose_secret_volumes(service, &after)?;
  Ok((out, collect_compose_file_secrets(before, &markers)?))
}

fn collect_compose_file_secrets(
  mut doc: Value,
  markers: &[(String, String)],
) -> Result<SecretMounts, ApiError> {
  if markers.is_empty() {
    return Ok(BTreeMap::new());
  }
  let bad = || {
    ApiError::invalid("[[FILE:...]] 只能写在 services 下的容器配置里")
  };
  merge_compose(&mut doc).map_err(|_| bad())?;
  let services = doc
    .get("services")
    .and_then(Value::as_mapping)
    .ok_or_else(bad)?;
  let mut found = BTreeSet::new();
  let mut mounts = SecretMounts::new();
  for (container, body) in services {
    let container = container.as_str().ok_or_else(bad)?;
    for (name, marker) in markers {
      if yaml_contains(body, marker) {
        found.insert(marker);
        mounts
          .entry(container.to_string())
          .or_default()
          .insert(name.clone());
      }
    }
  }
  if found.len() != markers.len() {
    return Err(bad());
  }
  Ok(mounts)
}

pub fn service_account_refs(world: &World) -> BTreeSet<String> {
  world
    .services
    .values()
    .flat_map(|row| {
      crate::secret_policy::service_account_refs(&row.spec)
    })
    .map(|(name, _)| name.to_string())
    .collect()
}

/// 配置文件内容里的 `[[密钥名]]` 只替换确实存在的密钥，别的原样保留
/// （TOML 的 `[[servers]]` 这类写法不能当成密钥引用）。`secrets` 为空时原样返回。
pub fn file_content(
  content: &str,
  secrets: Option<&BTreeMap<String, String>>,
  files: &mut BTreeSet<String>,
) -> Result<String, ApiError> {
  substitute_values(
    content,
    secrets,
    SecretContext::ConfigFile,
    files,
  )
}
