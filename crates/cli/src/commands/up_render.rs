//! `wharf.toml` 行号定位、已有服务反向生成、TOML 渲染与独占写入。

use std::{collections::BTreeMap, io::Write, path::Path};

use wharf_api_types::{
  ApiError, ErrorCode,
  spec::{PortSpec, Source},
  view::{RouteView, ServiceView},
};

use crate::{
  client::CliResult,
  deploy::{DetectResult, ExposedPort},
};

use super::manifest::{
  MANIFEST_FILE, UpBuildSpec, UpRouteSpec, WharfManifest,
  detect_env_plaintext_secret,
};
use super::preserved::is_owned_normal_route;

/// 在 TOML 原文中按 `serde_ignored` 路径定位 1-based 行号。
pub(crate) fn find_key_line(text: &str, path: &str) -> Option<usize> {
  let target: Vec<&str> = path.split('.').collect();
  let mut current: Vec<String> = Vec::new();
  let mut arrays: BTreeMap<Vec<String>, usize> = BTreeMap::new();
  let mut fallback: Option<usize> = None;

  for (idx, raw) in text.lines().enumerate() {
    let line_no = idx + 1;
    let line = strip_toml_comment(raw).trim();
    if line.is_empty() {
      continue;
    }
    if let Some(inner) =
      line.strip_prefix("[[").and_then(|s| s.strip_suffix("]]"))
    {
      let header = parse_dotted_keys(inner);
      let resolved = resolve_header(&current, &arrays, &header, true);
      let count = arrays.entry(resolved.clone()).or_insert(0);
      let elem = *count;
      *count += 1;
      current = resolved.clone();
      current.push(elem.to_string());
      if path_matches(&resolved, &target)
        || path_matches(&current, &target)
      {
        return Some(line_no);
      }
      continue;
    }
    if let Some(inner) =
      line.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
    {
      let header = parse_dotted_keys(inner);
      current = resolve_header(&current, &arrays, &header, false);
      if path_matches(&current, &target) {
        return Some(line_no);
      }
      continue;
    }
    if let Some((lhs, _)) = split_key_value(line) {
      let mut full = current.clone();
      full.extend(parse_dotted_keys(lhs));
      if path_matches(&full, &target) {
        return Some(line_no);
      }
      if target.len() > full.len()
        && full
          .iter()
          .zip(target.iter())
          .all(|(a, b)| a.as_str() == *b)
      {
        fallback.get_or_insert(line_no);
      }
    }
  }
  fallback
}

fn resolve_header(
  current: &[String],
  arrays: &BTreeMap<Vec<String>, usize>,
  header: &[String],
  is_array: bool,
) -> Vec<String> {
  let mut out = Vec::new();
  for (i, seg) in header.iter().enumerate() {
    let is_last = i + 1 == header.len();
    out.push(seg.clone());
    if !(is_array && is_last)
      && let Some(&count) = arrays.get(&out)
      && count > 0
      && current.starts_with(&out)
    {
      out.push((count - 1).to_string());
    }
  }
  out
}

fn path_matches(actual: &[String], target: &[&str]) -> bool {
  actual.len() == target.len()
    && actual
      .iter()
      .zip(target.iter())
      .all(|(a, b)| a.as_str() == *b)
}

fn strip_toml_comment(line: &str) -> &str {
  let mut in_double = false;
  let mut in_single = false;
  let mut escape = false;
  for (i, ch) in line.char_indices() {
    if escape {
      escape = false;
      continue;
    }
    match ch {
      '\\' if in_double => escape = true,
      '"' if !in_single => in_double = !in_double,
      '\'' if !in_double => in_single = !in_single,
      '#' if !in_double && !in_single => return &line[..i],
      _ => {}
    }
  }
  line
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
  let mut in_double = false;
  let mut in_single = false;
  let mut escape = false;
  for (i, ch) in line.char_indices() {
    if escape {
      escape = false;
      continue;
    }
    match ch {
      '\\' if in_double => escape = true,
      '"' if !in_single => in_double = !in_double,
      '\'' if !in_double => in_single = !in_single,
      '=' if !in_double && !in_single => {
        return Some((line[..i].trim(), line[i + 1..].trim()));
      }
      _ => {}
    }
  }
  None
}

fn parse_dotted_keys(raw: &str) -> Vec<String> {
  let mut out = Vec::new();
  let mut buf = String::new();
  let mut in_double = false;
  let mut in_single = false;
  let mut escape = false;
  for ch in raw.chars() {
    if escape {
      buf.push(ch);
      escape = false;
      continue;
    }
    match ch {
      '\\' if in_double => escape = true,
      '"' if !in_single => in_double = !in_double,
      '\'' if !in_double => in_single = !in_single,
      '.' if !in_double && !in_single => {
        let part = buf.trim().to_string();
        if !part.is_empty() {
          out.push(part);
        }
        buf.clear();
      }
      _ => buf.push(ch),
    }
  }
  let tail = buf.trim().to_string();
  if !tail.is_empty() {
    out.push(tail);
  }
  out
}

/// 反向生成结果（供 `--init --from` 输出与测试）。
pub(crate) struct ReverseBuild {
  pub manifest: WharfManifest,
  pub skipped_secret_envs: Vec<(String, &'static str)>,
  pub skipped_secret_build_args: Vec<(String, &'static str)>,
  pub warnings: Vec<String>,
  pub routes: Vec<String>,
}

/// 从已有服务与关联路由反向生成 `WharfManifest`，绝不写出任何密钥明文。
pub(crate) fn manifest_from_service(
  service: &ServiceView,
  all_routes: &[RouteView],
) -> CliResult<ReverseBuild> {
  let Source::Build(build_src) = &service.spec.source else {
    let kind = match &service.spec.source {
      Source::Image(_) => "镜像",
      Source::Compose { .. } => "Compose",
      Source::Build(_) => unreachable!(),
    };
    return Err(
      ApiError::invalid(format!(
        "服务 {} 是{kind}来源，不是本机源码构建服务，无法反向生成 {MANIFEST_FILE}",
        service.name
      ))
      .with_hint(format!(
        "导出通用意图文件请用 wharf plan export --service {}",
        service.name
      ))
      .into(),
    );
  };
  if build_src.upload.is_none() && build_src.git.is_some() {
    return Err(
      ApiError::invalid(format!(
        "服务 {} 使用 Git 仓库构建，不是本机代码包来源",
        service.name
      ))
      .with_hint(format!(
        "wharf up 用于本机项目目录打包部署；Git 构建服务请用 wharf service deploy 或 wharf plan export --service {}",
        service.name
      ))
      .into(),
    );
  }

  let mut safe_env = BTreeMap::new();
  let mut skipped_secret_envs = Vec::new();
  let mut warnings = Vec::new();
  for (key, value) in &service.spec.env {
    if let Some(reason) = detect_env_plaintext_secret(key, value) {
      skipped_secret_envs.push((key.clone(), reason));
      warnings.push(format!(
        "环境变量 {key} 的值疑似明文密钥（{reason}），未写入 {MANIFEST_FILE}；建议先 wharf secret set <名> 后改为 {key} = \"[[<名>]]\""
      ));
    } else {
      safe_env.insert(key.clone(), value.clone());
    }
  }

  let mut safe_build_args = BTreeMap::new();
  let mut skipped_secret_build_args = Vec::new();
  for (key, value) in &build_src.build_args {
    if let Some(reason) = detect_env_plaintext_secret(key, value) {
      skipped_secret_build_args.push((key.clone(), reason));
      warnings.push(format!(
        "构建参数 build.build_args.{key} 的值疑似明文密钥（{reason}），未写入 {MANIFEST_FILE}；建议先 wharf secret set <名> 后改用 build.build_secrets"
      ));
    } else {
      safe_build_args.insert(key.clone(), value.clone());
    }
  }

  let mut matched_routes: Vec<&RouteView> = all_routes
    .iter()
    .filter(|r| is_owned_normal_route(&service.name, r))
    .collect();
  matched_routes
    .sort_by(|a, b| a.spec.hostname.cmp(&b.spec.hostname));

  let route_hosts: Vec<String> = matched_routes
    .iter()
    .map(|r| r.spec.hostname.clone())
    .collect();
  let routes: Vec<UpRouteSpec> = matched_routes
    .iter()
    .map(|r| UpRouteSpec::from_route_spec(&r.spec))
    .collect();

  let manifest = WharfManifest {
    name: Some(service.name.clone()),
    server: Some(service.spec.server.clone()),
    build: UpBuildSpec::from_build_source(build_src, safe_build_args),
    ports: (!service.spec.ports.is_empty())
      .then(|| service.spec.ports.clone()),
    env: (!safe_env.is_empty()).then_some(safe_env),
    volumes: (!service.spec.volumes.is_empty())
      .then(|| service.spec.volumes.clone()),
    links: (!service.spec.links.is_empty())
      .then(|| service.spec.links.clone()),
    routes: (!routes.is_empty()).then_some(routes),
    verify: None,
  };

  Ok(ReverseBuild {
    manifest,
    skipped_secret_envs,
    skipped_secret_build_args,
    warnings,
    routes: route_hosts,
  })
}

pub(crate) fn manifest_to_toml(
  manifest: &WharfManifest,
) -> CliResult<String> {
  match toml::to_string_pretty(manifest) {
    Ok(text) => Ok(text),
    Err(_) => {
      let value = toml::Value::try_from(manifest).map_err(|e| {
        ApiError::internal(format!("生成 TOML 值失败：{e}"))
      })?;
      toml::to_string_pretty(&value).map_err(|e| {
        ApiError::internal(format!("序列化 TOML 失败：{e}")).into()
      })
    }
  }
}

pub(crate) fn default_port_spec(port: ExposedPort) -> PortSpec {
  PortSpec {
    name: if port.udp { "udp" } else { "http" }.into(),
    container: Some(port.port),
    host: None,
    udp: port.udp,
  }
}

pub(crate) fn render_init_toml(
  name: &str,
  detected: &DetectResult,
) -> CliResult<String> {
  let manifest = WharfManifest {
    name: Some(name.to_string()),
    ports: Some(vec![default_port_spec(detected.default_port)]),
    ..Default::default()
  };
  let body = manifest_to_toml(&manifest)?;
  let summary = match detected.mode {
    "template" => format!(
      "{} 模板（启动：{}），默认端口 {}",
      detected.language.as_deref().unwrap_or("自动"),
      detected
        .start
        .as_deref()
        .unwrap_or_default()
        .replace('\n', "; "),
      detected.default_port.port,
    ),
    "file" => format!(
      "使用 {}，默认端口 {}",
      detected.path.as_deref().unwrap_or("Dockerfile"),
      detected.default_port.port,
    ),
    _ => format!("默认端口 {}", detected.default_port.port),
  };
  Ok(format!(
    "# Wharf 项目部署配置，由 wharf up --init 生成。\n\
     # 自动识别：{summary}\n\
     # 预览计划：wharf up    执行部署：wharf up --apply\n\
     # server = \"s1\"  # 省略时单机自动选；多机请填写目标服务器名\n\n\
     {body}\n\
     # [build]\n\
     # template = \"python\"  # 可选：auto / python / node / go / static\n\
     # base = \"python:3.13-slim\"\n\
     # start = \"uvicorn main:app --host 0.0.0.0 --port $PORT\"\n\n\
     # [env]\n\
     # APP_ENV = \"production\"\n\
     # API_KEY = \"[[MY_API_KEY]]\"  # 密钥只能写 [[NAME]] 引用，禁止明文\n\n\
     # [[volumes]]\n\
     # name = \"data\"\n\
     # target = \"/data\"\n\n\
     # [links]\n\
     # db = \"管理面板里填的上游地址\"\n\n\
     # [[routes]]\n\
     # hostname = \"{name}.example.test\"\n\
     # port = \"http\"\n\
     # [routes.sso]\n\
     # mode = \"gate\"\n\n\
     # [verify]\n\
     # timeout = \"60s\"\n\
     # path = \"/health\"\n\
     # status = 200\n\
     # keyword = \"ok\"\n"
  ))
}

pub(crate) fn render_from_toml(
  service: &str,
  rev: &ReverseBuild,
  preserved: &[String],
) -> CliResult<String> {
  let body = manifest_to_toml(&rev.manifest)?;
  let mut out = format!(
    "# Wharf 项目部署配置，由 wharf up --init --from {service} 反向生成。\n\
     # 预览计划：wharf up    执行部署：wharf up --apply\n"
  );
  if !rev.skipped_secret_envs.is_empty() {
    out.push_str(
      "# 以下线上明文环境变量疑似密钥，已跳过未写出值（wharf up 默认保持线上现值）：\n",
    );
    for (key, reason) in &rev.skipped_secret_envs {
      out.push_str(&format!(
        "#   - {key}（{reason}）：建议 wharf secret set <名> 后改为 {key} = \"[[<名>]]\"\n"
      ));
    }
  }
  if !rev.skipped_secret_build_args.is_empty() {
    out.push_str(
      "# 以下线上明文构建参数疑似密钥，已跳过未写出值（wharf up 默认保持线上现值）：\n",
    );
    for (key, reason) in &rev.skipped_secret_build_args {
      out.push_str(&format!(
        "#   - build.build_args.{key}（{reason}）：建议 wharf secret set <名> 后改用 build.build_secrets\n"
      ));
    }
  }
  if !preserved.is_empty() {
    out.push_str(&format!(
      "# 未写入本文件的线上字段（wharf up 时自动保持线上现值）：{}\n",
      preserved.join("、")
    ));
  }
  out.push('\n');
  out.push_str(&body);
  Ok(out)
}

/// 原子创建 `wharf.toml`，已有文件（含符号链接）绝不覆盖。
pub(crate) fn write_manifest_exclusive(
  path: &Path,
  content: &str,
) -> CliResult<()> {
  if std::fs::symlink_metadata(path).is_ok() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("{} 已存在，不会覆盖", path.display()),
      )
      .with_hint("如需重新生成，请先手动备份并移走现有 wharf.toml")
      .into(),
    );
  }
  let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .open(path)
    .map_err(|e| {
      if e.kind() == std::io::ErrorKind::AlreadyExists {
        ApiError::new(
          ErrorCode::Conflict,
          format!("{} 已存在，不会覆盖", path.display()),
        )
        .with_hint("如需重新生成，请先手动备份并移走现有 wharf.toml")
      } else {
        ApiError::invalid(format!(
          "写入 {} 失败：{e}",
          path.display()
        ))
      }
    })?;
  file.write_all(content.as_bytes()).map_err(|e| {
    ApiError::invalid(format!("写入 {} 失败：{e}", path.display()))
  })?;
  Ok(())
}
