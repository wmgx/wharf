use super::*;

pub(crate) fn normalize_service_tag(
  tag: &str,
) -> Result<&str, ApiError> {
  let tag = tag.trim();
  if !(1..=32).contains(&tag.chars().count())
    || !tag
      .chars()
      .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
  {
    Err(
      ApiError::invalid("标签长度须为 1 到 32 个字符")
        .with_hint("使用字母、数字、连字符或下划线"),
    )
  } else {
    Ok(tag)
  }
}

pub(super) fn validate_tags(
  tags: &BTreeSet<String>,
) -> Result<(), ApiError> {
  if tags.len() > 32 {
    return Err(ApiError::invalid("每个服务最多 32 个标签"));
  }
  for tag in tags {
    normalize_service_tag(tag)?;
  }
  Ok(())
}

pub(super) fn normalize_display_metadata(
  spec: &mut ServiceSpec,
) -> Result<(), ApiError> {
  spec.display_name = match spec.display_name.take() {
    Some(raw) => {
      let s = raw.trim();
      if s.is_empty() {
        None
      } else {
        Some(s.to_string())
      }
    }
    None => None,
  };
  spec.group = match spec.group.take() {
    Some(raw) => {
      let s = raw.trim();
      if s.is_empty() {
        None
      } else {
        Some(s.to_string())
      }
    }
    None => None,
  };
  spec.primary_domain = match spec.primary_domain.take() {
    Some(raw) => {
      let s = raw.trim();
      if s.is_empty() {
        None
      } else {
        Some(normalize_route_hostname(s)?)
      }
    }
    None => None,
  };
  validate_display_metadata(spec)
}

pub(super) fn validate_display_metadata(
  spec: &ServiceSpec,
) -> Result<(), ApiError> {
  if let Some(name) = &spec.display_name {
    let trimmed = name.trim();
    if trimmed.is_empty()
      || trimmed.chars().count() > 64
      || name.chars().any(char::is_control)
    {
      return Err(ApiError::invalid(
        "服务展示名称需为 1 到 64 个非控制字符",
      ));
    }
  }
  if let Some(group) = &spec.group {
    let trimmed = group.trim();
    if trimmed.is_empty()
      || trimmed.chars().count() > 40
      || group.chars().any(char::is_control)
    {
      return Err(ApiError::invalid(
        "服务分组需为 1 到 40 个非控制字符",
      ));
    }
  }
  Ok(())
}
