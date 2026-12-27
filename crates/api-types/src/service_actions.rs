//! 服务动作的配置和公开清单。清单不含认证信息、请求模板和宿主机地址。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate};
use reqwest::header::{HeaderName, HeaderValue};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{ApiError, validate_name};

pub const RESERVED_ARGS: &[&str] = &[
  "json",
  "quiet",
  "fields",
  "page-size",
  "page",
  "changed",
  "include-volatile",
  "reason",
  "url",
  "token",
  "help",
  "output",
  "force",
  "timeout",
];

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActionBinding {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub set: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub secret: String,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub defaults: BTreeMap<String, Value>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActionSet {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub about: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auth: Option<ActionAuth>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ok: Option<ActionCheck>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub actions: BTreeMap<String, ActionSpec>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActionAuth {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub header: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub value: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActionCheck {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub path: String,
  #[serde(default, skip_serializing_if = "Value::is_null")]
  pub equals: Value,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActionSpec {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub about: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub effect: Option<Effect>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub request: String,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub args: BTreeMap<String, ActionArg>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub returns: Vec<String>,
  #[serde(default, skip_serializing_if = "ResponseKind::is_json")]
  pub response: ResponseKind,
}

#[derive(
  Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
  Read,
  Write,
}

#[derive(
  Debug,
  Default,
  Clone,
  Copy,
  PartialEq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
  #[default]
  Json,
  File,
}

impl ResponseKind {
  fn is_json(&self) -> bool {
    *self == Self::Json
  }
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActionArg {
  #[serde(
    rename = "type",
    default,
    skip_serializing_if = "ArgType::is_missing"
  )]
  pub kind: ArgType,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub to: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub position: Option<u8>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub required: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub repeat: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default: Option<Value>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub about: String,
}

#[derive(
  Debug,
  Default,
  Clone,
  Copy,
  PartialEq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ArgType {
  #[default]
  #[serde(skip)]
  Missing,
  String,
  Int,
  Bytes,
  TimeMs,
  File,
}

impl ArgType {
  fn is_missing(&self) -> bool {
    *self == Self::Missing
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionListItem {
  pub name: String,
  pub set: String,
  pub about: String,
  pub actions: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub items: Vec<ActionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionSummary {
  pub name: String,
  pub about: String,
  pub effect: Effect,
  pub response: ResponseKind,
  #[serde(default)]
  pub needs_input: bool,
  #[serde(default)]
  pub has_file_arg: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionCatalog {
  pub name: String,
  pub set: String,
  pub about: String,
  pub actions: BTreeMap<String, ActionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionInfo {
  pub about: String,
  pub effect: Effect,
  pub response: ResponseKind,
  pub args: BTreeMap<String, ActionArg>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub returns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionResult {
  pub result: Value,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub warning: Option<String>,
}

fn check_header(name: &str) -> Result<(), ApiError> {
  let lower = name.to_ascii_lowercase();
  if HeaderName::from_bytes(name.as_bytes()).is_err()
    || lower.starts_with("x-forwarded-")
    || matches!(
      lower.as_str(),
      "host"
        | "content-length"
        | "content-type"
        | "expect"
        | "upgrade"
        | "forwarded"
        | "transfer-encoding"
        | "connection"
        | "cookie"
    )
  {
    return Err(ApiError::invalid(format!("不允许的请求头 {name}")));
  }
  Ok(())
}

pub fn check_field(path: &str) -> Result<(), ApiError> {
  if path.split('.').any(|s| s.trim().is_empty()) {
    return Err(ApiError::invalid("字段路径不能为空"));
  }
  Ok(())
}

impl ActionSet {
  pub fn validate(&self) -> Result<(), ApiError> {
    if self.actions.is_empty()
      || self.actions.len() > 64
      || !serde_json::to_vec(self).is_ok_and(|v| v.len() <= 64 * 1024)
    {
      return Err(ApiError::invalid(
        "一份定义需要 1 到 64 个动作，最多 64 KiB",
      ));
    }
    if let Some(auth) = &self.auth {
      check_header(&auth.header)?;
      if auth.value.matches("{{secret}}").count() != 1
        || auth.value.chars().any(char::is_control)
        || HeaderValue::from_str(&auth.value).is_err()
      {
        return Err(ApiError::invalid(
          "认证头的值必须合法且恰好包含一个 {{secret}}",
        ));
      }
    }
    if let Some(ok) = &self.ok {
      check_field(&ok.path)?;
      if ok.equals.is_null() {
        return Err(ApiError::invalid("请指定 ok.equals"));
      }
    }
    if let Some(field) = &self.error {
      check_field(field)?;
    }
    for (name, action) in &self.actions {
      validate_name("动作", name)?;
      action.validate(self.auth.as_ref()).map_err(|mut e| {
        e.message = format!("动作 {name}：{}", e.message);
        e
      })?;
    }
    Ok(())
  }

  pub fn validate_defaults(
    &self,
    defaults: &BTreeMap<String, Value>,
  ) -> Result<(), ApiError> {
    for (name, value) in defaults {
      let mut found = false;
      for arg in
        self.actions.values().filter_map(|a| a.args.get(name))
      {
        found = true;
        arg.convert(name, value, 0)?;
      }
      if !found {
        return Err(ApiError::invalid(format!(
          "默认参数 {name} 未定义"
        )));
      }
    }
    Ok(())
  }
}

impl ActionSpec {
  pub fn uses_file(&self) -> bool {
    self.response == ResponseKind::File
      || self.args.values().any(|a| a.kind == ArgType::File)
  }

  pub fn method_path(&self) -> Result<(&str, &str), ApiError> {
    let (method, path) =
      self.request.split_once(' ').unwrap_or_default();
    if method == "DELETE" {
      return Err(ApiError::invalid(
        "暂不支持 DELETE，删除动作需要确认机制",
      ));
    }
    if !matches!(method, "GET" | "POST" | "PUT" | "PATCH")
      || !path.starts_with('/')
      || path.contains("//")
      || path.contains(['%', '?', '#', '\\'])
      || path.chars().any(|c| c.is_control() || c.is_whitespace())
      || path.split('/').any(|s| matches!(s, "." | ".."))
    {
      return Err(ApiError::invalid(
        "请求应为 GET、POST、PUT 或 PATCH 加以 / 开头的路径",
      ));
    }
    let mut sample = path.to_string();
    for name in self.args.keys() {
      sample = sample.replace(&format!("{{{name}}}"), "_");
    }
    if sample.contains(['{', '}']) {
      return Err(ApiError::invalid(
        "路径中有未声明的参数或大括号不匹配",
      ));
    }
    if !reqwest::Url::parse(&format!("http://localhost{sample}"))
      .is_ok_and(|url| url.path() == sample)
    {
      return Err(ApiError::invalid("动作路径模板不合法"));
    }
    Ok((method, path))
  }

  fn validate(
    &self,
    auth: Option<&ActionAuth>,
  ) -> Result<(), ApiError> {
    if self.about.trim().is_empty()
      || self.effect.is_none()
      || self.args.len() > 32
    {
      return Err(ApiError::invalid(
        "必须填写 about 和 effect，最多 32 个参数",
      ));
    }
    if self.response == ResponseKind::File && !self.returns.is_empty()
    {
      return Err(ApiError::invalid("文件响应不能指定 returns"));
    }
    for field in &self.returns {
      check_field(field)?;
    }
    let (_, path) = self.method_path()?;
    let mut positions = BTreeSet::new();
    let mut headers = BTreeSet::new();
    if let Some(auth) = auth {
      headers.insert(auth.header.to_ascii_lowercase());
    }
    let mut json = BTreeSet::new();
    let mut form = false;
    let mut files = 0;
    for (name, arg) in &self.args {
      validate_name("参数", name)?;
      if RESERVED_ARGS.contains(&name.as_str())
        || arg.kind.is_missing()
      {
        return Err(ApiError::invalid(format!(
          "参数 {name} 是保留名或缺少 type"
        )));
      }
      if let Some(pos) = arg.position
        && (pos == 0 || !positions.insert(pos))
      {
        return Err(ApiError::invalid("位置参数从 1 开始，不能重复"));
      }
      let placeholder = format!("{{{name}}}");
      let to = arg.to.as_deref().and_then(|s| s.split_once('.'));
      if arg.repeat && !matches!(to, Some(("json", _))) {
        return Err(ApiError::invalid("repeat 只能用于 json 参数"));
      }
      if arg.kind == ArgType::File {
        files += 1;
        if !matches!(to, Some(("form", _))) {
          return Err(ApiError::invalid("文件参数只能发到 form"));
        }
      }
      if let Some(value) = &arg.default {
        arg.convert(name, value, 0)?;
      }
      if path.contains(&placeholder) {
        if arg.to.is_some()
          || !arg.required
          || !matches!(arg.kind, ArgType::String | ArgType::Int)
        {
          return Err(ApiError::invalid(format!(
            "路径参数 {name} 必须是必填的 string 或 int，不能指定 to"
          )));
        }
        continue;
      }
      let Some((target, field)) = to.filter(|(_, f)| !f.is_empty())
      else {
        return Err(ApiError::invalid(format!(
          "参数 {name} 缺少有效的 to"
        )));
      };
      match target {
        "header" => {
          check_header(field)?;
          if !headers.insert(field.to_ascii_lowercase()) {
            return Err(ApiError::invalid(format!(
              "请求头 {field} 重复或与认证头冲突"
            )));
          }
        }
        "json" => {
          check_field(field)?;
          if !json.insert(field)
            || json.iter().any(|other| {
              field.starts_with(&format!("{other}."))
                || other.starts_with(&format!("{field}."))
            })
          {
            return Err(ApiError::invalid("JSON 参数路径冲突"));
          }
        }
        "form" => form = true,
        "query" => {}
        _ => {
          return Err(ApiError::invalid(format!(
            "参数 {name} 的 to 不合法"
          )));
        }
      }
    }
    if positions
      .last()
      .is_some_and(|p| usize::from(*p) != positions.len())
    {
      return Err(ApiError::invalid("位置参数必须连续"));
    }
    let last = positions.last().copied();
    if self.args.values().any(|arg| {
      arg.repeat && arg.position.is_some() && arg.position != last
    }) {
      return Err(ApiError::invalid("只有最后一个位置参数可以重复"));
    }
    if form && (!json.is_empty() || files != 1) {
      return Err(ApiError::invalid(
        "form 需要恰好一个文件参数，不能与 json 混用",
      ));
    }
    Ok(())
  }
}

fn time_ms(raw: &str, now_ms: i64) -> Option<i64> {
  if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
    return Some(dt.timestamp_millis());
  }
  if let Ok(date) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
    return Some(
      date.and_hms_opt(0, 0, 0)?.and_utc().timestamp_millis(),
    );
  }
  let scale = match raw.as_bytes().last()? {
    b'd' => 86_400_000,
    b'h' => 3_600_000,
    b'm' => 60_000,
    b's' => 1000,
    _ => return raw.parse().ok(),
  };
  let n: i64 = raw[..raw.len() - 1].parse().ok()?;
  if n < 0 {
    return None;
  }
  now_ms.checked_add(n.checked_mul(scale)?)
}

impl ActionArg {
  pub fn convert(
    &self,
    name: &str,
    raw: &Value,
    now_ms: i64,
  ) -> Result<Value, ApiError> {
    let invalid =
      || ApiError::invalid(format!("参数 {name} 类型或格式不对"));
    let one = |v: &Value| {
      let s = v.as_str().unwrap_or_default();
      let out = match self.kind {
        ArgType::String => v.as_str().map(Value::from),
        ArgType::Int => {
          v.as_i64().or_else(|| s.parse().ok()).map(Value::from)
        }
        ArgType::Bytes => v
          .as_u64()
          .or_else(|| s.parse().ok())
          .or_else(|| crate::host_ops::parse_bytes(s, true).ok())
          .map(Value::from),
        ArgType::TimeMs => {
          v.as_i64().or_else(|| time_ms(s, now_ms)).map(Value::from)
        }
        ArgType::File | ArgType::Missing => None,
      };
      let value = out.ok_or_else(invalid)?;
      if self.to.is_none()
        && (s.is_empty() && v.is_string()
          || matches!(s, "." | "..")
          || s.contains(['/', '\\']))
      {
        return Err(ApiError::invalid(format!(
          "路径参数 {name} 必须是单个非空路径段"
        )));
      }
      if self.to.as_ref().is_some_and(|t| t.starts_with("header."))
        && (s.chars().any(char::is_control)
          || HeaderValue::from_str(s).is_err())
      {
        return Err(invalid());
      }
      Ok(value)
    };
    if !self.repeat {
      return one(raw);
    }
    let items = raw
      .as_array()
      .map_or(std::slice::from_ref(raw), Vec::as_slice);
    if self.required && items.is_empty() {
      return Err(invalid());
    }
    items
      .iter()
      .map(one)
      .collect::<Result<Vec<_>, _>>()
      .map(Value::Array)
  }
}

/// 按字段路径取值，遇到数组按项保留结构。
pub fn pick(value: &Value, fields: &[&str]) -> Option<Value> {
  match value {
    Value::Array(items) => Some(Value::Array(
      items
        .iter()
        .map(|item| {
          pick(item, fields)
            .unwrap_or_else(|| Value::Object(Map::new()))
        })
        .collect(),
    )),
    Value::Object(map) => {
      let selected: Map<_, _> = map
        .iter()
        .filter_map(|(key, value)| {
          if fields.contains(&key.as_str()) {
            return Some((key.clone(), value.clone()));
          }
          let nested: Vec<_> = fields
            .iter()
            .filter_map(|field| {
              let (head, rest) = field.split_once('.')?;
              (head == key).then_some(rest)
            })
            .collect();
          if nested.is_empty() {
            return None;
          }
          pick(value, &nested).map(|value| (key.clone(), value))
        })
        .collect();
      (!selected.is_empty()).then_some(Value::Object(selected))
    }
    _ => None,
  }
}
