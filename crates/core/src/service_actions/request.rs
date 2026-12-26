//! 只把声明过且确实有值的参数写入固定请求。

use std::collections::BTreeMap;

use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::HttpFetch,
  service_actions::{ActionAuth, ActionSpec},
};

pub(super) fn unsupported() -> ApiError {
  ApiError::new(ErrorCode::NotImplemented, "暂不支持文件上传和下载")
}

pub(super) fn build(
  action: &ActionSpec,
  auth: Option<(&ActionAuth, &str)>,
  port: u16,
  defaults: &BTreeMap<String, Value>,
  args: &BTreeMap<String, Value>,
  now_ms: i64,
) -> Result<HttpFetch, ApiError> {
  if action.uses_file() {
    return Err(unsupported());
  }
  if let Some(key) =
    args.keys().find(|k| !action.args.contains_key(*k))
  {
    let available =
      action.args.keys().cloned().collect::<Vec<_>>().join("、");
    return Err(
      ApiError::invalid(format!("未知参数 {key}"))
        .with_hint(format!("可用参数：{available}")),
    );
  }
  let (method, template) = action.method_path()?;
  let mut path = template.to_owned();
  let mut query = Vec::new();
  let mut body = None;
  let mut headers = Vec::new();
  if let Some((auth, secret)) = auth {
    let value = auth.value.replace("{{secret}}", secret);
    if secret.is_empty()
      || value.chars().any(char::is_control)
      || HeaderValue::from_str(&value).is_err()
    {
      return Err(ApiError::invalid("请检查动作绑定的认证密钥"));
    }
    headers.push((auth.header.clone(), value));
  }
  for (name, arg) in &action.args {
    let Some(raw) = args
      .get(name)
      .or_else(|| defaults.get(name))
      .or(arg.default.as_ref())
    else {
      if arg.required {
        return Err(ApiError::invalid(format!(
          "缺少必填参数 {name}"
        )));
      }
      continue;
    };
    let value = arg.convert(name, raw, now_ms)?;
    let text = || {
      value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
    };
    match arg.to.as_deref().and_then(|s| s.split_once('.')) {
      None => {
        path = path.replace(
          &format!("{{{name}}}"),
          &urlencoding::encode(&text()),
        );
      }
      Some(("json", field)) => {
        let mut target = body.get_or_insert_with(|| json!({}));
        for key in field.split('.') {
          target = &mut target[key];
        }
        *target = value;
      }
      Some(("query", key)) => query.push(format!(
        "{}={}",
        urlencoding::encode(key),
        urlencoding::encode(&text())
      )),
      Some(("header", key)) => headers.push((key.to_owned(), text())),
      _ => return Err(ApiError::invalid("参数目标不合法")),
    }
  }
  let mut url = format!("http://127.0.0.1:{port}{path}");
  if !reqwest::Url::parse(&url)
    .is_ok_and(|parsed| parsed.path() == path)
  {
    return Err(ApiError::invalid("动作路径不合法"));
  }
  if !query.is_empty() {
    url.push('?');
    url.push_str(&query.join("&"));
  }
  if body.is_some() {
    headers.push(("Content-Type".into(), "application/json".into()));
  }
  Ok(HttpFetch {
    url,
    method: method.into(),
    headers,
    body: body.map(|v| v.to_string()),
    timeout_secs: 30,
  })
}
