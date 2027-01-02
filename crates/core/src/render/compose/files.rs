use super::*;

/// 把配置文件放进 compose：顶层 `configs` 用 `content` 写内容，容器的 `configs` 引用它。
/// compose 判断要不要重建容器时不看内容，所以名字里带内容的哈希，内容一变名字就变，容器跟着重建。
/// `files` 是（容器内路径，已替换好的内容）。没有配置文件时原样返回，不重新生成 YAML。
pub fn add_files(
  name: &str,
  spec: &ServiceSpec,
  compose: &str,
  files: &[(String, String)],
  file_secrets: BTreeSet<String>,
  mut mounts: SecretMounts,
  secrets: Option<&BTreeMap<String, String>>,
) -> Result<String, ApiError> {
  if files.is_empty() && mounts.is_empty() {
    return Ok(compose.to_string());
  }
  let bad = || {
    ApiError::invalid(format!(
      "服务 {name} 的 compose 写法没法自动加上配置文件"
    ))
    .with_hint(
      "检查容器和顶层 configs 的写法，以及是否重复使用 /run/wharf-secrets 下的路径",
    )
  };
  let mut doc: Value =
    serde_yaml_ng::from_str(compose).map_err(|_| bad())?;
  let merged = parse_compose(compose).map_err(|_| bad())?;
  let secret_files = !mounts.is_empty() || !file_secrets.is_empty();
  if secret_files {
    check_compose_secret_volumes(name, &merged)?;
    doc = merged.clone();
  }
  let mut defs = Mapping::new();
  let mut refs = BTreeMap::<String, Vec<ComposeConfigRef>>::new();
  let mut add =
    |target: &str, id: String, path: String, content: String| {
      let def = serde_yaml_ng::to_value(ComposeConfigDef { content })
        .map_err(|_| bad())?;
      defs.insert(Value::String(id.clone()), def);
      refs.entry(target.to_string()).or_default().push(
        ComposeConfigRef {
          source: id,
          target: path,
        },
      );
      Ok::<_, ApiError>(())
    };
  if !files.is_empty() {
    let target = match &spec.source {
      Source::Compose { .. } => {
        compose_target(name, compose, spec.container.as_deref())?
      }
      _ => name.to_string(),
    };
    for (i, (path, content)) in files.iter().enumerate() {
      if spec
        .files
        .iter()
        .any(|spec| spec.path == *path && spec.managed_dir())
      {
        continue;
      }
      let content = content.replace('$', "$$");
      let id = format!("wharf-file-{i}-{}", &hash(&content)[..12]);
      add(&target, id, path.clone(), content)?;
    }
    if !file_secrets.is_empty() {
      mounts.entry(target).or_default().extend(file_secrets);
    }
  }
  for (container, names) in mounts {
    for secret in names {
      let content = secrets
        .and_then(|s| s.get(&secret))
        .ok_or_else(bad)?
        .replace('$', "$$");
      let id =
        format!("wharf-secret-{secret}-{}", &hash(&content)[..12]);
      add(
        &container,
        id,
        format!("{SECRET_FILE_DIR}/{secret}"),
        content,
      )?;
    }
  }
  let key = |s: &str| Value::String(s.to_string());
  let root = doc.as_mapping_mut().ok_or_else(bad)?;
  let configs = root.entry(key("configs")).or_insert_with(|| {
    merged.get("configs").cloned().unwrap_or(Value::Null)
  });
  if configs.is_null() {
    *configs = Value::Mapping(Mapping::new());
  }
  let configs = configs.as_mapping_mut().ok_or_else(bad)?;
  for (id, def) in defs {
    if id
      .as_str()
      .is_some_and(|id| id.starts_with("wharf-secret-"))
      && configs.contains_key(&id)
    {
      return Err(bad());
    }
    configs.insert(id, def);
  }
  for (target, additions) in refs {
    let services = root
      .entry(key("services"))
      .or_insert_with(|| merged["services"].clone())
      .as_mapping_mut()
      .ok_or_else(bad)?;
    let svc = services
      .entry(key(&target))
      .or_insert_with(|| merged["services"][target.as_str()].clone())
      .as_mapping_mut()
      .ok_or_else(bad)?;
    // 只补受本次挂载覆盖的继承项，保留其余存量输出。
    let list = svc.entry(key("configs")).or_insert_with(|| {
      merged["services"][target.as_str()]
        .get("configs")
        .cloned()
        .unwrap_or(Value::Null)
    });
    if list.is_null() {
      *list = Value::Sequence(vec![]);
    }
    let list = list.as_sequence_mut().ok_or_else(bad)?;
    for entry in additions {
      if reserved_secret_mount(&entry.target) {
        let mount = normalized_mount_target(&entry.target);
        if list.iter().any(|v| {
          let existing = match v.as_str() {
            Some(source) => {
              normalized_mount_target(&format!("/{source}"))
            }
            None => v
              .get("target")
              .and_then(Value::as_str)
              .and_then(normalized_mount_target),
          };
          existing.is_some() && existing == mount
        }) {
          return Err(ApiError::invalid(format!(
            "服务 {name} 的容器 {target} 已有重复的挂载目标 {}",
            entry.target
          )));
        }
      }
      let file =
        spec.files.iter().find(|file| file.path == entry.target);
      let mut value =
        serde_yaml_ng::to_value(entry).map_err(|_| bad())?;
      if let Some(file) = file {
        if let Some((uid, gid)) = file
          .owner
          .as_deref()
          .and_then(wharf_api_types::spec::parse_uid_gid)
        {
          value["uid"] = Value::String(uid.to_string());
          value["gid"] = Value::String(gid.to_string());
        }
        if let Some(mode) = &file.mode {
          value["mode"] = Value::String(mode.clone());
        }
      }
      list.push(value);
    }
  }
  let head = if compose.starts_with('#') {
    compose
      .lines()
      .next()
      .map(|l| format!("{l}\n"))
      .unwrap_or_default()
  } else {
    String::new()
  };
  Ok(format!(
    "{head}{}",
    serde_yaml_ng::to_string(&doc).map_err(|_| bad())?
  ))
}
