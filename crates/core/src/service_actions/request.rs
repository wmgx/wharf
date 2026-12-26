//! 只把声明过且确实有值的参数写入固定请求。

use std::collections::BTreeMap;

use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  agent::HttpFetch,
  service_actions::{ActionAuth, ActionSpec, ArgType},
};

#[derive(Default)]
pub(super) struct Form {
  fields: Vec<(String, String)>,
  file: Option<String>,
}

impl Form {
  pub fn multipart(
    &self,
    boundary: &str,
    filename: Option<&str>,
    size: u64,
  ) -> (String, String, u64) {
    let escape = |s: &str| {
      s.replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
    };
    let mut prefix = String::new();
    for (name, value) in &self.fields {
      prefix.push_str(&format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{value}\r\n",
        escape(name)
      ));
    }
    if let Some((field, filename)) =
      self.file.as_deref().zip(filename)
    {
      prefix.push_str(&format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
        escape(field), escape(filename),
      ));
    }
    let end = if filename.is_some() { "\r\n" } else { "" };
    let suffix = format!("{end}--{boundary}--\r\n");
    let len = size + (prefix.len() + suffix.len()) as u64;
    (prefix, suffix, len)
  }

  pub fn is_form(&self) -> bool {
    self.file.is_some()
  }
}

pub(super) fn build(
  action: &ActionSpec,
  auth: Option<(&ActionAuth, &str)>,
  port: u16,
  defaults: &BTreeMap<String, Value>,
  args: &BTreeMap<String, Value>,
  now_ms: i64,
  upload: bool,
) -> Result<(HttpFetch, Form), ApiError> {
  let mut form = Form::default();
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
    if arg.kind == ArgType::File {
      if args.contains_key(name) || arg.required && !upload {
        return Err(ApiError::invalid(format!(
          "请通过上传接口提供文件参数 {name}"
        )));
      }
      form.file = arg
        .to
        .as_deref()
        .and_then(|v| v.strip_prefix("form."))
        .map(str::to_owned);
      continue;
    }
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
      Some(("form", key)) => {
        form.fields.push((key.to_owned(), text()))
      }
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
  if upload && !form.is_form() {
    return Err(ApiError::invalid("此动作不接受上传文件"));
  }
  Ok((
    HttpFetch {
      url,
      method: method.into(),
      headers,
      body: body.map(|v| v.to_string()),
      timeout_secs: 30,
    },
    form,
  ))
}

#[test]
fn multipart_length_and_escaping() {
  let form = Form {
    fields: vec![("ab\"\r\n".into(), "三".into())],
    file: Some("file".into()),
  };
  let (prefix, suffix, len) =
    form.multipart("xyz", Some("a\"\r\n.txt"), 3);
  let body = format!("{prefix}abc{suffix}");
  assert_eq!(
    body,
    concat!(
      "--xyz\r\nContent-Disposition: form-data; name=\"ab%22%0D%0A\"\r\n\r\n三\r\n",
      "--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a%22%0D%0A.txt\"\r\n",
      "Content-Type: application/octet-stream\r\n\r\nabc\r\n--xyz--\r\n"
    )
  );
  assert_eq!(len, body.len() as u64);
}
