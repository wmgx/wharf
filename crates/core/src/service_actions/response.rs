//! 先判定应用是否成功，再按白名单返回字段，不转发上游原文。

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{HTTP_CONNECT_FAILED, HTTP_TIMEOUT, HttpFetchResult},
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
    Some((head, rest)) => value.get(head).is_some_and(|v| {
      (!v.is_string() && empty(v)) || selected(v, rest)
    }),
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

fn redact(value: &mut Value, masks: &[String]) {
  let contains_secret = |text: &str| {
    masks.iter().any(|m| !m.is_empty() && text.contains(m))
  };
  match value {
    Value::String(text) if contains_secret(text) => {
      *text = mask_values(text, masks);
    }
    Value::Number(n) if contains_secret(&n.to_string()) => {
      *value = Value::String("***".into());
    }
    Value::Array(items) => {
      for item in items {
        redact(item, masks);
      }
    }
    Value::Object(map) => {
      for (mut key, mut item) in std::mem::take(map) {
        if contains_secret(&key) {
          key = mask_values(&key, masks);
        }
        redact(&mut item, masks);
        map.insert(key, item);
      }
    }
    _ => {}
  }
}

pub(super) fn interrupted(
  action: &ActionSpec,
  code: ErrorCode,
) -> ApiError {
  let (code, reason) = if code == ErrorCode::Timeout {
    (ErrorCode::Timeout, "超时")
  } else {
    (ErrorCode::AgentFailed, "连接中断")
  };
  if action.effect == Some(Effect::Write) {
    ApiError::new(code, format!("写动作{reason}，结果未知"))
      .with_details(json!({"uncertain": true}))
  } else {
    ApiError::new(code, format!("请求{reason}"))
  }
}

pub(super) fn invalid_reply(
  action: &ActionSpec,
  status: u16,
  message: &str,
) -> ApiError {
  if action.effect == Some(Effect::Write) {
    return ApiError::new(
      ErrorCode::AgentFailed,
      format!("HTTP {status}，{message}，写动作结果未知"),
    )
    .with_details(json!({"uncertain": true}));
  }
  failure(action, status, message)
}

fn failure(
  action: &ActionSpec,
  status: u16,
  message: &str,
) -> ApiError {
  let mut hints = Vec::new();
  if matches!(status, 401 | 403) {
    hints.push("请检查服务绑定的密钥");
  }
  if action.effect == Some(Effect::Write) {
    hints
      .push("操作可能已部分生效，请先用查询动作核对，再决定是否重试");
  }
  let mut error = ApiError::new(
    ErrorCode::AgentFailed,
    format!("HTTP {status}，{message}"),
  );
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
  let Some(status) = reply.status.filter(|_| reply.error.is_none())
  else {
    let code = match reply.error.as_deref() {
      Some(HTTP_CONNECT_FAILED) => {
        return Err(ApiError::new(
          ErrorCode::AgentFailed,
          HTTP_CONNECT_FAILED,
        ));
      }
      // 旧版 Agent 不区分断线和超时。
      Some(
        HTTP_TIMEOUT | "请求失败或超时" | "读取应答失败或超时",
      ) => ErrorCode::Timeout,
      _ => ErrorCode::AgentFailed,
    };
    return Err(interrupted(action, code));
  };
  let invalid = |message| invalid_reply(action, status, message);
  if reply.body.len() >= 256 * 1024 {
    return Err(invalid("返回内容太大"));
  }
  let success = (200..300).contains(&status);
  let data: Value = if success && reply.body.is_empty() {
    Value::Null
  } else {
    serde_json::from_str(&reply.body)
      .map_err(|_| invalid("返回内容不是合法 JSON"))?
  };
  let check = set.ok.as_ref();
  let actual = check.and_then(|ok| field(&data, &ok.path));
  if !success || actual != check.map(|ok| &ok.equals) {
    let detail = set
      .error
      .as_ref()
      .and_then(|path| field(&data, path))
      .and_then(Value::as_str)
      .filter(|s| !s.is_empty());
    if success
      && action.effect == Some(Effect::Write)
      && detail.is_none()
      && actual.is_none()
    {
      return Err(invalid("缺少执行结果字段"));
    }
    let detail = detail.unwrap_or("应用返回失败");
    let message: String =
      mask_values(detail, masks).chars().take(300).collect();
    return Err(failure(action, status, &message));
  }
  let fields: Vec<_> =
    action.returns.iter().map(String::as_str).collect();
  let warning = (!fields.is_empty()
    && !empty(&data)
    && !fields.iter().any(|path| selected(&data, path)))
  .then(|| {
    "未找到任何声明的返回字段，应用升级后接口可能已变更".into()
  });
  let mut result = if fields.is_empty() {
    json!({"success": true})
  } else if data.is_null() {
    Value::Null
  } else {
    pick(&data, &fields).unwrap_or_else(|| json!({}))
  };
  redact(&mut result, masks);
  Ok(ActionResult { result, warning })
}
