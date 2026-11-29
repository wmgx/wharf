//! 应用配方 Compose 模板校验与提炼脱敏（复用 `service_render::export` 白名单）。

use serde_yaml_ng::Value;
use wharf_api_types::{
  ApiError,
  recipe::{RECIPE_SERVICE_NAME_TOKEN, neutralize_recipe_tokens},
};

use crate::{render, service_render::export};

use super::{extract::Extractor, redact::contains_non_loopback_ipv4};

/// 校验入库/导入的 Compose 配方 YAML（拒绝外部宿主机绑定、build/extends/include 与明文密钥）。
pub(crate) fn validate_recipe_compose(
  content: &str,
  known_secrets: &[String],
) -> Result<(), ApiError> {
  let mut doc = render::parse_compose_template(content)?;
  let root = doc
    .as_mapping_mut()
    .ok_or_else(|| ApiError::invalid("Compose 配方须为 YAML 映射"))?;
  export::validate_compose_root(root)?;
  let services = root
    .get("services")
    .and_then(Value::as_mapping)
    .ok_or_else(|| {
      ApiError::invalid("Compose 配方缺少 services 节")
    })?;
  if services.is_empty() {
    return Err(ApiError::invalid("Compose 配方 services 不能为空"));
  }
  for (comp, body) in services {
    if !comp.as_str().is_some_and(export::identifier) {
      return Err(ApiError::invalid("Compose 配方组件名不合法"));
    }
    let body = body
      .as_mapping()
      .ok_or_else(|| ApiError::invalid("Compose 组件定义须为映射"))?;
    for (k, v) in body {
      let key = k.as_str().unwrap_or_default();
      match key {
        "include" | "extends" | "build" => {
          return Err(ApiError::invalid(format!(
            "Compose 配方不支持字段 {key}"
          )));
        }
        "image" => {
          if !v.as_str().is_some_and(export::check_image_ref) {
            return Err(ApiError::invalid(
              "Compose 配方镜像名不合法或包含本地构建镜像",
            ));
          }
        }
        "volumes" => {
          let seq = v.as_sequence().ok_or_else(|| {
            ApiError::invalid("Compose 配方 volumes 须为列表")
          })?;
          for item in seq {
            validate_recipe_compose_volume(item, known_secrets)?;
          }
        }
        _ => {}
      }
    }
  }
  let masked_yaml = neutralize_recipe_tokens(content);
  let masked_doc = render::parse_compose_template(&masked_yaml)?;
  export::safe_tree(&masked_doc, "compose", known_secrets)?;
  Ok(())
}

fn valid_recipe_mount_source(source: &str) -> bool {
  if let Some(sub) = source.strip_prefix("/srv/{{SERVICE_NAME}}/") {
    return !sub.is_empty()
      && !sub.contains("..")
      && !sub.contains(['\0', '\n', '\r', ':']);
  }
  export::identifier(source)
}

fn validate_recipe_compose_volume(
  value: &Value,
  known_secrets: &[String],
) -> Result<(), ApiError> {
  if let Some(short) = value.as_str() {
    if short.starts_with('/') && !short.contains(':') {
      return export::safe_target(short, known_secrets);
    }
    let (head, tail) = short.rsplit_once(':').ok_or_else(|| {
      ApiError::invalid("Compose 配方卷挂载格式不对")
    })?;
    let (source, target) = if tail.starts_with('/') {
      (head, tail)
    } else {
      head.rsplit_once(':').ok_or_else(|| {
        ApiError::invalid("Compose 配方卷挂载格式不对")
      })?
    };
    export::safe_target(target, known_secrets)?;
    if !valid_recipe_mount_source(source) {
      return Err(
        ApiError::invalid(format!(
          "Compose 配方不允许绑定外部宿主机路径：{source}"
        ))
        .with_hint(
          "托管卷请写成 /srv/{{SERVICE_NAME}}/<卷名>:<容器路径>，或使用 Docker 命名卷",
        ),
      );
    }
    return Ok(());
  }
  let map = value
    .as_mapping()
    .ok_or_else(|| ApiError::invalid("Compose 配方卷定义不合法"))?;
  let kind = map.get("type").and_then(Value::as_str);
  let target =
    map.get("target").and_then(Value::as_str).unwrap_or("");
  export::safe_target(target, known_secrets)?;
  if kind == Some("tmpfs") {
    return Ok(());
  }
  if let Some(source) = map.get("source").and_then(Value::as_str)
    && !valid_recipe_mount_source(source)
  {
    return Err(
      ApiError::invalid(format!(
        "Compose 配方不允许绑定外部宿主机路径：{source}"
      ))
      .with_hint(
        "托管卷请写成 /srv/{{SERVICE_NAME}}/<卷名>，或使用 Docker 命名卷",
      ),
    );
  }
  Ok(())
}

/// 提炼时按 `service_render::export` 白名单脱敏 Compose YAML。
pub(crate) fn sanitize_compose(
  ext: &mut Extractor<'_>,
  yaml: &str,
) -> Result<String, ApiError> {
  let mut doc = render::parse_compose_template(yaml)?;
  let root = doc.as_mapping_mut().ok_or_else(|| {
    ApiError::invalid("Compose 配置格式不合法，无法提炼配方")
  })?;
  export::validate_compose_root(root)?;
  let services = root
    .get_mut("services")
    .and_then(Value::as_mapping_mut)
    .ok_or_else(|| {
      ApiError::invalid("Compose 配置缺少 services 节，无法提炼配方")
    })?;
  if services.is_empty() {
    return Err(ApiError::invalid("Compose 配置 services 不能为空"));
  }
  for (comp_key, body) in services {
    let comp = comp_key
      .as_str()
      .filter(|s| export::identifier(s))
      .ok_or_else(|| ApiError::invalid("Compose 组件名不合法"))?
      .to_string();
    let body = body
      .as_mapping_mut()
      .ok_or_else(|| ApiError::invalid("Compose 组件定义须为映射"))?;
    body.retain(|k, _| {
      !k.as_str().is_some_and(|s| s.starts_with("x-"))
    });
    let mut env = export::env_map(
      body.remove("environment").unwrap_or_default(),
    )?;
    env.remove("WHARF_HEARTBEAT_URL");
    for (k, v) in &mut env {
      let key = k
        .as_str()
        .filter(|s| export::env_name(s))
        .ok_or_else(|| ApiError::invalid("Compose 环境变量名不合法"))?
        .to_string();
      if !v.is_null() {
        let text = match v {
          Value::String(s) => s.clone(),
          Value::Bool(_) | Value::Number(_) => {
            serde_yaml_ng::to_string(v)
              .map_err(|_| {
                ApiError::invalid("Compose 环境变量格式不合法")
              })?
              .trim_end_matches('\n')
              .to_string()
          }
          _ => {
            return Err(ApiError::invalid(
              "Compose 环境变量值只支持标量",
            ));
          }
        };
        let clean = ext.sanitize_scalar(
          Some(&key),
          &text,
          &format!("compose.{comp}.environment.{key}"),
        )?;
        *v = Value::String(clean);
      }
    }

    for (k, v) in &mut *body {
      match k.as_str().unwrap_or_default() {
        "image" => {
          if !v.as_str().is_some_and(export::check_image_ref) {
            return Err(ApiError::invalid(format!(
              "Compose 组件 {comp} 的镜像无法安全提炼（不支持本地构建镜像）"
            )));
          }
        }
        "command" | "entrypoint" => {
          let field = format!("compose.{comp}.command");
          match v {
            Value::Null => {}
            Value::Sequence(items) => {
              for item in items {
                let text = item.as_str().ok_or_else(|| {
                  ApiError::invalid("Compose command 参数须为字符串")
                })?;
                *item = Value::String(
                  ext.sanitize_scalar(None, text, &field)?,
                );
              }
            }
            _ => {
              let text = v.as_str().ok_or_else(|| {
                ApiError::invalid("Compose command 须为字符串或列表")
              })?;
              *v = Value::String(
                ext.sanitize_scalar(None, text, &field)?,
              );
            }
          }
        }
        "volumes" => {
          let seq = v.as_sequence_mut().ok_or_else(|| {
            ApiError::invalid("Compose volumes 须为列表")
          })?;
          let mut kept = Vec::new();
          for item in seq.drain(..) {
            if let Some(rewritten) =
              sanitize_compose_mount(ext, item)?
            {
              kept.push(rewritten);
            }
          }
          *seq = kept;
        }
        "labels" => sanitize_compose_labels(ext, v, &comp)?,
        "ports" => {
          let seq = v.as_sequence_mut().ok_or_else(|| {
            ApiError::invalid("Compose ports 须为列表")
          })?;
          for port in seq {
            match port {
              Value::String(s) => {
                *s = sanitize_compose_port(ext, s)?;
              }
              Value::Number(n)
                if n
                  .as_u64()
                  .is_some_and(|p| (1..=65535).contains(&p)) => {}
              Value::Number(_) => {
                return Err(ApiError::invalid(
                  "Compose 端口号不合法",
                ));
              }
              _ => {
                return Err(ApiError::invalid(
                  "Compose 端口定义不合法",
                ));
              }
            }
          }
          ext.warn(
            "Compose 配方保留模板显式端口映射，同机部署多实例时注意端口冲突",
          );
        }
        "extends" | "build" => {
          return Err(ApiError::invalid(format!(
            "Compose 配方不支持字段 {}",
            k.as_str().unwrap_or_default()
          )));
        }
        other if export::validate_compose_static_field(other, v) => {}
        other => {
          return Err(ApiError::invalid(format!(
            "Compose 字段 {other} 无法安全提炼进配方"
          )));
        }
      }
    }
    if !env.is_empty() {
      body.insert("environment".into(), Value::Mapping(env));
    }
    if let Some(Value::Sequence(vols)) = body.get("volumes")
      && vols.is_empty()
    {
      body.remove("volumes");
    }
  }
  serde_yaml_ng::to_string(&doc)
    .map_err(|_| ApiError::invalid("序列化脱敏后的 Compose 失败"))
}

fn sanitize_compose_mount(
  ext: &mut Extractor<'_>,
  mut value: Value,
) -> Result<Option<Value>, ApiError> {
  let own_prefix = format!("/srv/{}/", ext.source_service);
  if let Some(short) = value.as_str() {
    if short.starts_with('/') && !short.contains(':') {
      export::safe_target(short, ext.known_secrets())?;
      return Ok(Some(value));
    }
    let (head, tail) = short
      .rsplit_once(':')
      .ok_or_else(|| ApiError::invalid("Compose 卷挂载格式不对"))?;
    let (source, target, mode) = if tail.starts_with('/') {
      (head, tail, "")
    } else {
      let (s, t) = head
        .rsplit_once(':')
        .ok_or_else(|| ApiError::invalid("Compose 卷挂载格式不对"))?;
      (s, t, tail)
    };
    export::safe_target(target, ext.known_secrets())?;
    let new_source =
      if let Some(sub) = source.strip_prefix(&own_prefix) {
        format!("/srv/{RECIPE_SERVICE_NAME_TOKEN}/{sub}")
      } else if export::identifier(source) {
        source.to_string()
      } else {
        ext.warn(format!(
          "已略过 Compose 外部宿主机挂载 {target}（原源路径已隐藏）"
        ));
        return Ok(None);
      };
    let formatted = if mode.is_empty() {
      format!("{new_source}:{target}")
    } else {
      format!("{new_source}:{target}:{mode}")
    };
    return Ok(Some(Value::String(formatted)));
  }
  let map = value
    .as_mapping_mut()
    .ok_or_else(|| ApiError::invalid("Compose 卷定义不合法"))?;
  let kind = map.get("type").and_then(Value::as_str).unwrap_or("");
  let target = map
    .get("target")
    .and_then(Value::as_str)
    .unwrap_or("")
    .to_string();
  export::safe_target(&target, ext.known_secrets())?;
  if kind == "tmpfs" {
    return Ok(Some(value));
  }
  if let Some(source) = map.get_mut("source") {
    let path = source.as_str().ok_or_else(|| {
      ApiError::invalid("Compose 卷 source 须为字符串")
    })?;
    if let Some(sub) = path.strip_prefix(&own_prefix) {
      *source = Value::String(format!(
        "/srv/{RECIPE_SERVICE_NAME_TOKEN}/{sub}"
      ));
    } else if !export::identifier(path) {
      ext.warn(format!(
        "已略过 Compose 外部宿主机挂载 {target}（原源路径已隐藏）"
      ));
      return Ok(None);
    }
  }
  Ok(Some(value))
}

fn sanitize_compose_labels(
  ext: &mut Extractor<'_>,
  value: &mut Value,
  comp: &str,
) -> Result<(), ApiError> {
  let field = format!("compose.{comp}.labels");
  match value {
    Value::Mapping(labels) => {
      labels.retain(|k, _| {
        !k.as_str().is_some_and(|s| s.starts_with("wharf."))
      });
      for item in labels.values_mut() {
        let text = item.as_str().ok_or_else(|| {
          ApiError::invalid("Compose label 值须为字符串")
        })?;
        *item =
          Value::String(ext.sanitize_scalar(None, text, &field)?);
      }
    }
    Value::Sequence(labels) => {
      labels.retain(|v| {
        !v.as_str().is_some_and(|s| s.starts_with("wharf."))
      });
      for item in labels {
        let text = item.as_str().ok_or_else(|| {
          ApiError::invalid("Compose label 须为字符串")
        })?;
        if let Some((k, v)) = text.split_once('=') {
          let clean = ext.sanitize_scalar(None, v, &field)?;
          *item = Value::String(format!("{k}={clean}"));
        }
      }
    }
    _ => return Err(ApiError::invalid("Compose labels 格式不合法")),
  }
  Ok(())
}

fn sanitize_compose_port(
  ext: &mut Extractor<'_>,
  raw: &str,
) -> Result<String, ApiError> {
  if !raw.bytes().all(|b| {
    b.is_ascii_digit() || b":.-/[]abcdefABCDEFtcpu".contains(&b)
  }) {
    return Err(ApiError::invalid("Compose 端口格式不合法"));
  }
  if let Some((bind, rest)) = raw.split_once(':')
    && rest.contains(':')
    && bind != "127.0.0.1"
    && bind != "0.0.0.0"
    && (ext.contains_known_ip(bind)
      || contains_non_loopback_ipv4(bind))
  {
    ext.warn("Compose 端口绑定中的具体主机 IP 已脱敏为 127.0.0.1");
    return Ok(format!("127.0.0.1:{rest}"));
  }
  Ok(raw.to_string())
}
