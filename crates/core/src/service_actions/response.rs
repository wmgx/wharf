//! 先判定应用是否成功，再按白名单返回字段，不转发上游原文。

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::HttpFetchResult,
  mask_values,
  service_actions::{
    ActionResult, ActionSet, ActionSpec, Effect, pick,
  },
};

fn field<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
  path.split('.').try_fold(value, |v, key| v.get(key))
}

fn selected(value: &Value, path: &str) -> bool {
  if let Some(items) = value.as_array() {
    return items.iter().any(|item| selected(item, path));
  }
  match path.split_once('.') {
    None => value.get(path).is_some(),
    Some((head, rest)) => {
      value.get(head).is_some_and(|v| selected(v, rest))
    }
  }
}

fn empty(value: &Value) -> bool {
  match value {
    Value::Null => true,
    Value::Object(map) => map.is_empty(),
    Value::Array(items) => items.is_empty(),
    Value::String(text) => text.is_empty(),
    _ => false,
  }
}

pub(super) fn failure(
  action: &ActionSpec,
  status: Option<u16>,
  message: &str,
) -> ApiError {
  let mut hints = Vec::new();
  if matches!(status, Some(401 | 403)) {
    hints.push("请检查服务绑定的密钥");
  }
  if action.effect == Some(Effect::Write) {
    hints
      .push("操作可能已部分生效，请先用查询动作核对，再决定是否重试");
  }
  let message = match status {
    Some(code) => format!("HTTP {code}，{message}"),
    None => message.to_string(),
  };
  let mut error = ApiError::new(ErrorCode::AgentFailed, message);
  if !hints.is_empty() {
    error.hint = Some(hints.join("。"));
  }
  error
}

pub(super) fn filter(
  set: &ActionSet,
  action: &ActionSpec,
  reply: HttpFetchResult,
  masks: &[String],
) -> Result<ActionResult, ApiError> {
  let fail = |message: &str| failure(action, reply.status, message);
  let Some(status) = reply.status.filter(|_| reply.error.is_none())
  else {
    return Err(fail("请求失败或超时"));
  };
  if reply.body.len() >= 256 * 1024 {
    return Err(fail("返回内容太大"));
  }
  let data: Value = serde_json::from_str(&reply.body)
    .map_err(|_| fail("返回内容不是合法 JSON"))?;
  if !(200..300).contains(&status)
    || set
      .ok
      .as_ref()
      .is_some_and(|ok| field(&data, &ok.path) != Some(&ok.equals))
  {
    let detail = set
      .error
      .as_ref()
      .and_then(|path| field(&data, path))
      .and_then(Value::as_str)
      .filter(|s| !s.is_empty())
      .unwrap_or("应用返回失败");
    let message: String =
      mask_values(detail, masks).chars().take(300).collect();
    return Err(fail(&message));
  }
  let fields: Vec<_> =
    action.returns.iter().map(String::as_str).collect();
  let warning = (!fields.is_empty()
    && !empty(&data)
    && !fields.iter().any(|path| selected(&data, path)))
  .then(|| {
    "未找到任何声明的返回字段，应用升级后接口可能已变更".into()
  });
  let result = if fields.is_empty() {
    json!({"success": true})
  } else if data.is_null() {
    Value::Null
  } else {
    pick(&data, &fields).unwrap_or_else(|| json!({}))
  };
  // 同时覆盖对象键、嵌套内容和转义后的密钥。脱敏破坏 JSON 时拒绝返回。
  let result =
    serde_json::from_str(&mask_values(&result.to_string(), masks))
      .map_err(|_| fail("返回内容无法安全脱敏"))?;
  Ok(ActionResult { result, warning })
}
