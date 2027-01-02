use super::*;

/// 服务设置作用的容器：写了 `container` 就是它，否则 compose 里只能有一个容器。
pub fn compose_target(
  name: &str,
  content: &str,
  container: Option<&str>,
) -> Result<String, ApiError> {
  let value = parse_compose_template(content)?;
  let names: Vec<String> = value
    .get("services")
    .and_then(|s| s.as_mapping())
    .into_iter()
    .flat_map(|m| m.keys())
    .filter_map(|k| k.as_str().map(str::to_string))
    .collect();
  match container {
    Some(c) if names.iter().any(|n| n == c) => Ok(c.to_string()),
    Some(c) => Err(ApiError::invalid(format!(
      "服务 {name} 的 compose 里没有容器 {c}"
    ))
    .with_hint(format!("可选的容器：{}", names.join("、")))),
    None if names.len() == 1 => Ok(names[0].clone()),
    None => Err(ApiError::invalid(format!(
      "服务 {name} 的 compose 里有 {} 个容器，要选环境变量和资源上限加在哪个容器上",
      names.len()
    ))
    .with_hint(format!("在设置里选择容器（{}）", names.join("、")))),
  }
}

/// 给 compose 里的一个容器加上服务设置里的资源上限和环境变量，其余文本保持原样
/// （注释、`[[密钥]]` 引用都不动，所以不重新生成 YAML，只插入几行）。
pub fn compose_with_settings(
  name: &str,
  content: &str,
  spec: &ServiceSpec,
) -> Result<String, ApiError> {
  let spec = crate::compose_env::component_settings(spec);
  apply_compose_settings(name, content, &spec, true)
}

pub(super) fn apply_compose_settings(
  name: &str,
  content: &str,
  spec: &ServiceSpec,
  check_inherited: bool,
) -> Result<String, ApiError> {
  let mut out = content.to_string();
  let limits = spec.limits.clone().unwrap_or_default();
  if !limits.is_empty() || !spec.env.is_empty() {
    let target =
      compose_target(name, content, spec.container.as_deref())?;
    if !limits.is_empty()
      && spec.container_limits.contains_key(&target)
    {
      return Err(
        ApiError::invalid(format!(
          "组件 {target} 同时使用两种资源上限"
        ))
        .with_hint(format!(
          "同一组件只保留 container_limits.{target}"
        )),
      );
    }
    out = insert_compose_settings(
      name,
      &out,
      &target,
      &limits,
      &spec.env,
      ComposeOverlay::Legacy { check_inherited },
    )?;
  }
  if let Some(mode) = spec.pull_policy {
    let document = parse_compose_template(&out)?;
    wharf_api_types::compose::static_project_images(&document)?;
    let components =
      document["services"].as_mapping().expect("已校验组件");
    let policy = match mode {
      wharf_api_types::spec::ImagePullMode::IfMissing => "missing",
      wharf_api_types::spec::ImagePullMode::Never => "never",
      wharf_api_types::spec::ImagePullMode::Always => "always",
    };
    for (name, component) in components {
      let Some(name) = name.as_str() else {
        return Err(ApiError::invalid("Compose 组件名称不合法"));
      };
      if let Some(value) = component.get("pull_policy") {
        if value.as_str() != Some(policy) {
          return Err(
            ApiError::invalid(format!(
              "组件 {name} 的 pull_policy 与项目拉取策略冲突"
            ))
            .with_hint("使原文策略与项目策略一致，或去掉原文策略"),
          );
        }
      } else {
        out = insert_compose_settings(
          name,
          &out,
          name,
          &Default::default(),
          &BTreeMap::new(),
          ComposeOverlay::PullPolicy(policy),
        )?;
      }
    }
  }
  for (target, limits) in &spec.container_limits {
    if limits.is_empty() {
      continue;
    }
    let document = parse_compose_template(&out)?;
    let services = document["services"].as_mapping();
    if !services
      .is_some_and(|services| services.contains_key(target.as_str()))
    {
      let names = services
        .into_iter()
        .flat_map(|s| s.keys())
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("、");
      return Err(
        ApiError::invalid(format!("Compose 中没有组件 {target}"))
          .with_hint(format!("可选组件：{names}")),
      );
    }
    out = insert_compose_settings(
      name,
      &out,
      target,
      limits,
      &BTreeMap::new(),
      ComposeOverlay::Component,
    )?;
  }
  Ok(out)
}

enum ComposeOverlay<'a> {
  Legacy { check_inherited: bool },
  Component,
  PullPolicy(&'a str),
}

fn insert_compose_settings(
  name: &str,
  content: &str,
  target: &str,
  limits: &wharf_api_types::spec::Limits,
  env: &BTreeMap<String, String>,
  overlay: ComposeOverlay<'_>,
) -> Result<String, ApiError> {
  let legacy = matches!(overlay, ComposeOverlay::Legacy { .. });
  let dimensions = [
    ("mem_limit", "memory", limits.memory_mb.is_some()),
    ("cpus", "cpus", limits.cpu_milli.is_some()),
    ("pids_limit", "pids", limits.pids.is_some()),
  ];
  let unsupported = || {
    if !legacy {
      let fields = if let ComposeOverlay::PullPolicy(_) = overlay {
        "pull_policy".into()
      } else {
        dimensions
          .iter()
          .filter(|(_, _, enabled)| *enabled)
          .map(|(key, _, _)| *key)
          .collect::<Vec<_>>()
          .join("、")
      };
      return ApiError::invalid(format!(
        "无法在 Compose 组件 {target} 添加 {fields}"
      ))
      .with_hint("在原文中设置该项，或把该服务改成块状写法");
    }
    ApiError::invalid(format!(
      "服务 {name} 的 compose 写法没法自动加上环境变量或资源上限"
    ))
    .with_hint("直接写在 compose 文件里（environment、mem_limit、cpus），然后去掉设置里的")
  };
  // 新改动检查继承字段，已存配置渲染仍允许原来生效的覆盖。
  let value = if !matches!(
    overlay,
    ComposeOverlay::Legacy {
      check_inherited: false
    }
  ) {
    parse_compose_template(content)?
  } else {
    serde_yaml_ng::from_str(content).map_err(|_| unsupported())?
  };
  let body = &value["services"][target];
  for (key, deploy, enabled) in dimensions {
    if enabled
      && (!legacy || key == "pids_limit")
      && (body.get(key).is_some()
        || body["deploy"]["resources"]["limits"]
          .get(deploy)
          .is_some())
    {
      return Err(
        ApiError::invalid(format!(
          "组件 {target} 的 {key} 已在 Compose 原文设置"
        ))
        .with_hint(
          "在原文修改，或删掉原文中的同一项再用 wharf service limits",
        ),
      );
    }
  }
  if legacy
    && (limits.memory_mb.is_some() || limits.cpu_milli.is_some())
    && ["mem_limit", "cpus", "deploy"]
      .iter()
      .any(|key| body.get(*key).is_some())
  {
    return Err(ApiError::invalid(format!(
      "服务 {name} 的 compose 里已经写了 mem_limit、cpus 或 deploy，不能再在这里设资源上限"
    )).with_hint("两处留一处：去掉 compose 里的，或者去掉这里的资源上限"));
  }
  let existing: Vec<String> = match body.get("environment") {
    Some(serde_yaml_ng::Value::Mapping(m)) => m
      .keys()
      .filter_map(|k| k.as_str().map(str::to_string))
      .collect(),
    Some(serde_yaml_ng::Value::Sequence(l)) => l
      .iter()
      .filter_map(|v| v.as_str())
      .map(|v| v.split('=').next().unwrap_or(v).to_string())
      .collect(),
    _ => vec![],
  };
  if let Some(dup) = env.keys().find(|k| existing.contains(k)) {
    return Err(
      ApiError::invalid(format!(
        "环境变量 {dup} 在 compose 里已经写了"
      ))
      .with_hint("两处留一处：去掉 compose 里的，或者去掉设置里的"),
    );
  }

  // 按行定位：services 下的容器、容器里的 environment。
  let lines: Vec<(usize, &str)> = content
    .split_inclusive('\n')
    .scan(0, |offset, line| {
      let start = *offset;
      *offset += line.len();
      Some((start, line))
    })
    .collect();
  let code = |line: &str| {
    !line.trim().is_empty() && !line.trim_start().starts_with('#')
  };
  let indent =
    |line: &str| line.len() - line.trim_start_matches(' ').len();
  let key = |line: &str| {
    line
      .split(" #")
      .next()
      .unwrap()
      .trim()
      .strip_suffix(':')
      .map(|k| k.trim_matches(['"', '\'']).to_string())
  };
  if lines.iter().any(|(_, l)| l.contains('\t')) {
    return Err(unsupported());
  }
  let services = lines
    .iter()
    .position(|(_, l)| {
      code(l)
        && indent(l) == 0
        && key(l).as_deref() == Some("services")
    })
    .ok_or_else(unsupported)?;
  let n = lines[services + 1..]
    .iter()
    .find(|(_, l)| code(l))
    .map(|(_, l)| indent(l))
    .filter(|n| *n > 0)
    .ok_or_else(unsupported)?;
  let header = (services + 1..lines.len())
    .take_while(|i| !code(lines[*i].1) || indent(lines[*i].1) >= n)
    .find(|i| {
      let l = lines[*i].1;
      code(l) && indent(l) == n && key(l).as_deref() == Some(target)
    })
    .ok_or_else(unsupported)?;
  let body_end = (header + 1..lines.len())
    .find(|i| code(lines[*i].1) && indent(lines[*i].1) <= n)
    .unwrap_or(lines.len());
  let m = lines[header + 1..body_end]
    .iter()
    .find(|(_, l)| code(l))
    .map(|(_, l)| indent(l))
    .filter(|m| *m > n)
    .ok_or_else(unsupported)?;
  let eol = if lines[header].1.ends_with("\r\n") {
    "\r\n"
  } else {
    "\n"
  };
  let pad = " ".repeat(m);
  let quote = |v: &str| {
    serde_json::to_string(&v.replace('$', "$$")).unwrap_or_default()
  };
  let mut edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
  let memory = limits.memory_mb.map(|mb| format!("{mb}m"));
  let cpus = limits.cpu_milli.map(cpus_text);
  let mut added = String::new();
  if let ComposeOverlay::PullPolicy(policy) = overlay {
    added.push_str(&format!("{pad}pull_policy: {policy}{eol}"));
  }
  if let Some(memory) = &memory {
    added.push_str(&format!("{pad}mem_limit: {memory}{eol}"));
  }
  if let Some(cpus) = &cpus {
    added.push_str(&format!("{pad}cpus: \"{cpus}\"{eol}"));
  }
  if let Some(pids) = limits.pids {
    added.push_str(&format!("{pad}pids_limit: {pids}{eol}"));
  }
  if !env.is_empty() {
    let env_line = (header + 1..body_end).find(|i| {
      let l = lines[*i].1;
      code(l)
        && indent(l) == m
        && l.trim_start().starts_with("environment:")
    });
    match env_line {
      None => {
        if !existing.is_empty() {
          return Err(unsupported());
        }
        added.push_str(&format!("{pad}environment:{eol}"));
        for (k, v) in env {
          added.push_str(&format!("{pad}  {k}: {}{eol}", quote(v)));
        }
      }
      Some(e) => {
        let (start, line) = lines[e];
        let end = start + line.len();
        let item = lines[e + 1..body_end]
          .iter()
          .find(|(_, l)| code(l))
          .filter(|(_, l)| indent(l) > m)
          .map(|(_, l)| *l);
        let mut header = String::new();
        let (range, k_pad, list) = if let Some(item) = item {
          if key(line).as_deref() != Some("environment") {
            return Err(unsupported());
          }
          (
            end..end,
            " ".repeat(indent(item)),
            item.trim_start().starts_with("- "),
          )
        } else {
          let rest = line
            .trim_start()
            .strip_prefix("environment:")
            .unwrap_or_default();
          let (value, comment) =
            rest.split_once('#').unwrap_or((rest, ""));
          if !existing.is_empty()
            || !matches!(value.trim(), "" | "{}" | "[]")
          {
            return Err(unsupported());
          }
          header = format!("{pad}environment:");
          if !comment.is_empty() {
            header.push_str(" #");
            header.push_str(comment.trim_end());
          }
          header.push_str(eol);
          (start..end, format!("{pad}  "), false)
        };
        let mut text = header;
        for (k, v) in env {
          if list {
            text.push_str(&format!(
              "{k_pad}- {}{eol}",
              quote(&format!("{k}={v}"))
            ));
          } else {
            text.push_str(&format!("{k_pad}{k}: {}{eol}", quote(v)));
          }
        }
        edits.push((range, text));
      }
    }
  }
  if !added.is_empty() {
    let end = lines[header].0 + lines[header].1.len();
    edits.push((end..end, added));
  }
  edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
  let mut out = content.to_string();
  for (range, text) in edits {
    out.replace_range(range, &text);
  }
  // 插完再解析一遍，确认加到了对的容器上。
  let parsed: serde_yaml_ng::Value =
    serde_yaml_ng::from_str(&out).map_err(|_| unsupported())?;
  let actual = &parsed["services"][target];
  if let ComposeOverlay::PullPolicy(policy) = overlay
    && actual["pull_policy"].as_str() != Some(policy)
  {
    return Err(unsupported());
  }
  for (key, expected) in [("mem_limit", memory), ("cpus", cpus)] {
    if let Some(expected) = expected
      && actual.get(key).and_then(|v| v.as_str())
        != Some(expected.as_str())
    {
      return Err(unsupported());
    }
  }
  if let Some(pids) = limits.pids
    && actual["pids_limit"].as_u64() != Some(u64::from(pids))
  {
    return Err(unsupported());
  }
  for k in env.keys() {
    let found = match actual.get("environment") {
      Some(serde_yaml_ng::Value::Mapping(map)) => {
        map.get(k.as_str()).is_some()
      }
      Some(serde_yaml_ng::Value::Sequence(l)) => l
        .iter()
        .filter_map(|v| v.as_str())
        .any(|v| v.split('=').next() == Some(k.as_str())),
      _ => false,
    };
    if !found {
      return Err(unsupported());
    }
  }
  Ok(out)
}

pub(super) fn compose_with_resolved_env(
  name: &str,
  content: &str,
  spec: &ServiceSpec,
  secrets: &BTreeMap<String, String>,
) -> Result<(String, SecretMounts), ApiError> {
  // 服务设置里的环境变量先求值，再作为 YAML 字符串插入。
  let (content, mut mounts) =
    substitute_compose(name, content, Some(secrets))?;
  let mut file_secrets = BTreeSet::new();
  let mut spec = spec.clone();
  for value in spec.env.values_mut() {
    *value = substitute_values(
      value,
      Some(secrets),
      SecretContext::Env,
      &mut file_secrets,
    )?;
  }
  let out = apply_compose_settings(name, &content, &spec, false)?;
  if !file_secrets.is_empty() {
    let target =
      compose_target(name, &content, spec.container.as_deref())
        .map_err(|_| {
          ApiError::invalid(format!(
            "服务 {name} 的 compose 无法定位配置文件的目标容器"
          ))
        })?;
    mounts.entry(target).or_default().extend(file_secrets);
  }
  Ok((out, mounts))
}
