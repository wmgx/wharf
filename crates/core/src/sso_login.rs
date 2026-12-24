//! 按域名配置代登录，测试接口只返回遮盖后的摘要和脚本日志。
use crate::gate::takeover_path;
use crate::{
  api::ApiResult, auth::Auth, render as config, snapshot,
  state::AppState, tasks,
};
use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, LazyLock, Mutex},
  time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, HttpFetch, HttpFetchResult, TaskHow, TaskRunJob,
    TaskRunResult, sso_runner_name,
  },
  mask_values as mask,
  spec::{
    Extract, LoginScript, LoginSpec, LoginStep, LoginWrite, SsoMode,
    SsoSpec,
  },
  view::{Perm, SsoStepResult, SsoTestRequest, SsoTestResult},
};

pub(crate) mod ops;

type Values = BTreeMap<String, String>;
type CookieJar = BTreeMap<String, (String, String)>;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
const TEST_TIMEOUT: Duration = Duration::from_secs(13 * 60);
// 弱引用不保留已经完成的域名。
static LOCKS: LazyLock<
  Mutex<BTreeMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
> = LazyLock::new(Mutex::default);

pub struct Outcome {
  pub ok: bool,
  pub steps: Vec<SsoStepResult>,
  pub check: Option<SsoStepResult>,
  pub set_cookies: Vec<String>,
  pub vars: Values,
  pub script_storage: Storage,
  pub script_log: Option<String>,
}

fn references(text: &str) -> Result<Vec<&str>, ApiError> {
  let mut rest = text;
  let mut names = Vec::new();
  while let Some((_, after)) = rest.split_once("{{") {
    let (name, next) = after
      .split_once("}}")
      .ok_or_else(|| ApiError::invalid("模板缺少 }}"))?;
    if name.is_empty() || name.contains(['{', '}']) {
      return Err(ApiError::invalid("模板名字无效"));
    }
    names.push(name);
    rest = next;
  }
  Ok(names)
}
pub fn render(
  text: &str,
  vars: &Values,
  secrets: &Values,
) -> Result<String, ApiError> {
  references(text)?;
  let mut result = String::new();
  let mut rest = text;
  while let Some((before, after)) = rest.split_once("{{") {
    let (name, next) = after.split_once("}}").unwrap();
    result.push_str(before);
    let value = if let Some(key) = name.strip_prefix("secret.") {
      secrets.get(key)
    } else {
      vars.get(name)
    }
    .ok_or_else(|| ApiError::invalid(format!("取不到 {name}")))?;
    result.push_str(value);
    rest = next;
  }
  result.push_str(rest);
  Ok(result)
}
fn strings(value: &serde_json::Value) -> Vec<&str> {
  match value {
    serde_json::Value::String(s) => vec![s],
    serde_json::Value::Array(a) => {
      a.iter().flat_map(strings).collect()
    }
    serde_json::Value::Object(o) => {
      o.values().flat_map(strings).collect()
    }
    _ => Vec::new(),
  }
}
pub fn secret_refs(login: &LoginSpec) -> BTreeSet<String> {
  let value =
    serde_json::json!([login.steps, login.check, login.write]);
  let mut names: BTreeSet<String> = strings(&value)
    .into_iter()
    .filter_map(|s| references(s).ok())
    .flatten()
    .filter_map(|s| s.strip_prefix("secret.").map(str::to_string))
    .collect();
  if let Some(script) = &login.script {
    names.extend(
      script
        .env
        .values()
        .filter_map(|value| env_refs(value).ok())
        .flatten()
        .map(str::to_string),
    );
  }
  names
}

pub(crate) fn env_refs(value: &str) -> Result<Vec<&str>, ApiError> {
  crate::render::placeholders(value)
    .filter_map(|inner| {
      crate::render::parse_placeholder(inner, false).transpose()
    })
    .map(|p| {
      let p = p?;
      crate::render::reject_file(&p)?;
      Ok(p.name)
    })
    .collect()
}
pub(crate) fn takeover_matches(path: &str, paths: &[String]) -> bool {
  let path = path.trim_end_matches('/');
  paths.iter().any(|prefix| {
    let prefix = prefix.trim_end_matches('/');
    !prefix.is_empty()
      && (path == prefix
        || path
          .strip_prefix(prefix)
          .is_some_and(|rest| rest.starts_with('/')))
  })
}

pub(crate) fn takeover_rd<'a>(
  login: &'a LoginSpec,
  raw: Option<&'a str>,
) -> &'a str {
  raw
    .filter(|rd| {
      takeover_path(rd).is_some_and(|path| {
        login
          .takeover
          .as_ref()
          .is_none_or(|t| !takeover_matches(&path, &t.paths))
      })
    })
    .or(login.entry.as_deref())
    .unwrap_or("/")
}

pub fn validate(host: &str, sso: &SsoSpec) -> Result<(), ApiError> {
  validate_with_ports(host, sso, &[None])
}

pub(crate) fn validate_route(
  world: &crate::world::World,
  host: &str,
  route: &wharf_api_types::spec::RouteSpec,
  sso: &SsoSpec,
) -> Result<(), ApiError> {
  // 默认 443（含外部反代/端口映射）始终允许，同时放行路由网关显式配置的非 443 端口。
  let mut ports = vec![None];
  for name in world.route_gateways(route) {
    if let Some(gw) = world.gateways.get(name) {
      let port = gw.spec.https_port.filter(|&p| p != 443);
      if !ports.contains(&port) {
        ports.push(port);
      }
    }
  }
  validate_with_ports(host, sso, &ports)
}

fn validate_with_ports(
  host: &str,
  sso: &SsoSpec,
  oidc_ports: &[Option<u16>],
) -> Result<(), ApiError> {
  let fail = |s: &str| ApiError::invalid(format!("域名 {host}：{s}"));
  if (sso.mode == SsoMode::Login) != sso.login.is_some() {
    return Err(fail(
      "只有 login 方式才能写代登录配置，login 方式必须有配置",
    ));
  }
  crate::oidc::validate_with_ports(host, sso, oidc_ports)?;
  if sso.public
    && (!matches!(sso.mode, SsoMode::Login | SsoMode::Oidc)
      || sso.trust_internal
      || !sso.skip_paths.is_empty())
  {
    return Err(fail(
      "公开站点只能用 login 或 oidc 方式，也不需要排除路径和组网内免登录",
    ));
  }
  let Some(login) = &sso.login else {
    return Ok(());
  };
  let account_ref = |name: &str| -> Result<bool, ApiError> {
    if name.starts_with("account.") && !login.use_account {
      return Err(
        fail("代登录模板引用了应用账号")
          .with_hint("在登录配置里加 use_account: true"),
      );
    }
    Ok(matches!(name, "account.username" | "account.password"))
  };
  if login
    .entry
    .as_deref()
    .is_some_and(|e| takeover_path(e).is_none())
  {
    return Err(fail("entry 要写成站内路径，例如 /admin/"));
  }
  if let Some(t) = &login.takeover {
    if t.paths.is_empty()
      || t.paths.iter().any(|p| {
        p == "/"
          || p.contains(['?', '#'])
          || takeover_path(p).as_ref() != Some(p)
      })
    {
      return Err(fail(
        "takeover.paths 至少填一条站内登录路径，例如 /login",
      ));
    }
    let entry = login.entry.as_deref().unwrap_or("/");
    if takeover_path(entry)
      .is_none_or(|path| takeover_matches(&path, &t.paths))
    {
      return Err(fail("代登录完成后的 entry 不能指向接管的登录页"));
    }
    if t.native_minutes == 0 {
      return Err(fail("takeover.native_minutes 须大于 0"));
    }
  }
  if login.script.is_some() != login.steps.is_empty() {
    return Err(fail("steps 和 script 必须二选一"));
  }
  if !(1..=720).contains(&login.ttl_hours) {
    return Err(fail("ttl_hours 须为 1 到 720"));
  }
  if let Some(hours) = login.check_every_hours
    && !(1..=168).contains(&hours)
  {
    return Err(fail(
      "check_every_hours 须为 1 到 168（1 小时到 7 天）",
    ));
  }
  if let Some(script) = &login.script {
    tasks::validate_script(
      script.runtime,
      &script.code,
      &script.deps,
      script.image.as_deref(),
    )
    .map_err(|e| fail(&e.message))?;
    if !(5..=120).contains(&script.timeout_secs) {
      return Err(fail("脚本 timeout_secs 须为 5 到 120"));
    }
    for (key, value) in &script.env {
      if key.starts_with("WHARF_") {
        return Err(
          fail("脚本环境变量不能以 WHARF_ 开头")
            .with_hint("WHARF_ 开头的环境变量由 Wharf 注入"),
        );
      }
      if key.is_empty() || key.contains(['=', '\n', '\r', '\0']) {
        return Err(fail("脚本环境变量名无效"));
      }
      if value.contains(['\n', '\r', '\0']) {
        return Err(fail("脚本环境变量的值含换行或空字符"));
      }
      env_refs(value).map_err(|mut error| {
        error.message = format!("域名 {host}：{}", error.message);
        error
      })?;
    }
  } else if login.steps.len() > 5
    || !(1..=8).contains(&login.write.len())
  {
    return Err(fail("登录步骤须为 1 到 5 步，写入须为 1 到 8 项"));
  }
  let mut known = BTreeSet::new();
  for (i, step) in
    login.steps.iter().chain(login.check.iter()).enumerate()
  {
    if let Some(name) = &step.name
      && (name.len() > 80 || name.contains(['\n', '\r', '\0']))
    {
      return Err(fail("步骤名称不能超过 80 字符或包含换行"));
    }
    if !step.path.starts_with('/')
      || step.path.starts_with("//")
      || !matches!(
        step.method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
      )
      || [
        step.form.is_some(),
        step.json.is_some(),
        step.body.is_some(),
      ]
      .into_iter()
      .filter(|v| *v)
      .count()
        > 1
    {
      return Err(fail("登录步骤的路径、方法或正文写得不对"));
    }
    if i == login.steps.len()
      && (step.method != "GET"
        || step.form.is_some()
        || step.json.is_some()
        || step.body.is_some()
        || !step.extract.is_empty())
    {
      return Err(fail("check 只支持 GET、path、expect 和 headers"));
    }
    let mut value = serde_json::to_value(step).unwrap();
    if let Some(obj) = value.as_object_mut() {
      obj.remove("name");
    }
    for text in strings(&value) {
      for name in references(text)? {
        if name.strip_prefix("secret.").is_none_or(|n| n.is_empty())
          && !known.contains(name)
          && !account_ref(name)?
        {
          return Err(fail(&format!(
            "第 {} 步用了 {name}，前面没有取过这个值",
            i + 1
          )));
        }
      }
    }
    for rule in &step.extract {
      let name = rule.name();
      if name.is_empty()
        || name == "secret"
        || !name.bytes().all(|b| {
          b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
        })
      {
        return Err(fail(
          "取值名字只允许小写字母、数字和 _，不能叫 secret",
        ));
      }
      known.insert(name.to_string());
    }
  }
  for write in &login.write {
    for text in strings(&serde_json::to_value(write).unwrap()) {
      for name in references(text)? {
        if name.strip_prefix("secret.").is_none_or(|n| n.is_empty())
          && !known.contains(name)
          && !account_ref(name)?
        {
          return Err(fail(&format!("写入用了未取过的值 {name}")));
        }
      }
    }
  }
  Ok(())
}

fn parse_cookie_expires(raw: &str) -> Option<i64> {
  let trimmed = raw.trim();
  if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(trimmed) {
    return Some(dt.timestamp());
  }
  for fmt in [
    "%a, %d %b %Y %H:%M:%S GMT",
    "%a, %d-%b-%Y %H:%M:%S GMT",
    "%A, %d-%b-%y %H:%M:%S GMT",
    "%a %b %e %H:%M:%S %Y",
  ] {
    if let Ok(dt) =
      chrono::NaiveDateTime::parse_from_str(trimmed, fmt)
    {
      return Some(dt.and_utc().timestamp());
    }
  }
  None
}

// 名字 -> (值, 原始 Set-Cookie)。处理过期删除、首尾引号与空名。
fn jar_update(jar: &mut CookieJar, headers: &[(String, String)]) {
  jar_update_at(jar, headers, crate::db::now_ms() / 1000);
}

fn jar_update_at(
  jar: &mut CookieJar,
  headers: &[(String, String)],
  now_secs: i64,
) {
  for (_, raw) in headers
    .iter()
    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
  {
    let mut parts = raw.split(';');
    let Some((raw_name, raw_val)) =
      parts.next().and_then(|pair| pair.split_once('='))
    else {
      continue;
    };
    let name = raw_name.trim();
    if name.is_empty() {
      continue;
    }
    let mut max_age: Option<i64> = None;
    let mut expires: Option<i64> = None;
    for attr in parts {
      if let Some((k, v)) = attr.split_once('=') {
        let k = k.trim();
        let v = v.trim();
        if k.eq_ignore_ascii_case("max-age") {
          if let Ok(secs) = v.parse::<i64>() {
            max_age = Some(secs);
          }
        } else if k.eq_ignore_ascii_case("expires") {
          expires = parse_cookie_expires(v);
        }
      }
    }
    let expired = match max_age {
      Some(secs) => secs <= 0,
      None => expires.is_some_and(|ts| ts <= now_secs),
    };
    if expired {
      jar.remove(name);
      continue;
    }
    let trimmed = raw_val.trim();
    let val = trimmed
      .strip_prefix('"')
      .and_then(|s| s.strip_suffix('"'))
      .unwrap_or(trimmed);
    jar.insert(name.into(), (val.into(), raw.clone()));
  }
}
fn extract(
  rule: &Extract,
  headers: &[(String, String)],
  body: &str,
  jar: &CookieJar,
) -> Result<String, ApiError> {
  let value = match rule {
    Extract::Json { path, .. } => {
      serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|mut v| {
          for key in path.split('.') {
            v = if v.is_array() {
              v.get(key.parse::<usize>().ok()?)?
            } else {
              v.get(key)?
            }
            .clone();
          }
          match v {
            serde_json::Value::String(s) => Some(s),
            serde_json::Value::Number(_)
            | serde_json::Value::Bool(_) => Some(v.to_string()),
            _ => None,
          }
        })
    }
    Extract::Body { between, .. } => body
      .split_once(&between[0])
      .and_then(|(_, s)| s.split_once(&between[1]))
      .map(|(s, _)| s.to_string()),
    Extract::Header { header, .. } => headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(header))
      .map(|(_, v)| v.clone()),
    Extract::Cookie { cookie, .. } => {
      jar.get(cookie).map(|(v, _)| v.clone())
    }
  };
  value.ok_or_else(|| {
    ApiError::invalid(format!("取不到 {}", rule.name()))
  })
}
fn render_json(
  value: &mut serde_json::Value,
  vars: &Values,
  secrets: &Values,
) -> Result<(), ApiError> {
  match value {
    serde_json::Value::String(s) => *s = render(s, vars, secrets)?,
    serde_json::Value::Array(a) => {
      for v in a {
        render_json(v, vars, secrets)?;
      }
    }
    serde_json::Value::Object(o) => {
      for v in o.values_mut() {
        render_json(v, vars, secrets)?;
      }
    }
    _ => {}
  }
  Ok(())
}
fn job(
  upstream: &str,
  step: &LoginStep,
  vars: &Values,
  secrets: &Values,
  jar: &CookieJar,
) -> Result<HttpFetch, ApiError> {
  let path = render(&step.path, vars, secrets)?;
  if !path.starts_with('/') || path.starts_with("//") {
    return Err(ApiError::invalid(
      "替换后的路径必须以 / 开头且不能以 // 开头",
    ));
  }
  let mut headers: Vec<(String, String)> = step
    .headers
    .iter()
    .map(|(k, v)| Ok((k.clone(), render(v, vars, secrets)?)))
    .collect::<Result<_, ApiError>>()?;
  let (body, content_type) = if let Some(form) = &step.form {
    (
      Some(
        form
          .iter()
          .map(|(k, v)| {
            Ok(format!(
              "{}={}",
              urlencoding::encode(k),
              urlencoding::encode(&render(v, vars, secrets)?)
            ))
          })
          .collect::<Result<Vec<_>, ApiError>>()?
          .join("&"),
      ),
      "application/x-www-form-urlencoded",
    )
  } else if let Some(json) = &step.json {
    let mut json = json.clone();
    render_json(&mut json, vars, secrets)?;
    (Some(json.to_string()), "application/json")
  } else {
    (
      step
        .body
        .as_ref()
        .map(|s| render(s, vars, secrets))
        .transpose()?,
      "text/plain",
    )
  };
  if body.is_some()
    && !headers
      .iter()
      .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
  {
    headers.push(("Content-Type".into(), content_type.into()));
  }
  if !jar.is_empty() {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    headers.push((
      "Cookie".into(),
      jar
        .iter()
        .map(|(k, (v, _))| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; "),
    ));
  }
  Ok(HttpFetch {
    url: format!("http://{upstream}{path}"),
    method: step.method.clone(),
    headers,
    body,
    timeout_secs: 15,
  })
}

pub fn cookie_header(
  name: &str,
  value: &str,
  http_only: bool,
) -> Result<String, ApiError> {
  if name.is_empty()
    || !name.bytes().all(|b| {
      b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    })
    || !value.bytes().all(|b| {
      matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
    })
  {
    return Err(ApiError::invalid("应用 cookie 格式不对"));
  }
  Ok(format!(
    "{name}={value}; Path=/; Secure{}; SameSite=Lax",
    if http_only { "; HttpOnly" } else { "" }
  ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptResult {
  #[serde(default)]
  cookies: Vec<ScriptCookie>,
  #[serde(default)]
  local_storage: Values,
  #[serde(default)]
  session_storage: Values,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptCookie {
  name: String,
  value: String,
  #[serde(default = "default_http_only")]
  http_only: bool,
}

fn default_http_only() -> bool {
  true
}

type Storage = Vec<(bool, String, String)>;

fn parse_script_result(
  value: serde_json::Value,
) -> Result<(CookieJar, Storage), ApiError> {
  let result: ScriptResult = serde_json::from_value(value)
    .map_err(|_| ApiError::invalid("result.json 格式不对"))?;
  if result.cookies.is_empty()
    && result.local_storage.is_empty()
    && result.session_storage.is_empty()
  {
    return Err(ApiError::invalid(
      "result.json 没有要写入浏览器的内容",
    ));
  }
  if result.cookies.len() > 16
    || result.cookies.iter().any(|c| c.value.len() > 4096)
  {
    return Err(ApiError::invalid(
      "cookie 最多 16 个，单个值最多 4KB",
    ));
  }
  let bytes: usize = result
    .cookies
    .iter()
    .map(|c| c.name.len() + c.value.len())
    .chain(
      result
        .local_storage
        .iter()
        .chain(&result.session_storage)
        .map(|(k, v)| k.len() + v.len()),
    )
    .sum();
  if bytes > 32 * 1024 {
    return Err(ApiError::invalid("浏览器写入内容不能超过 32KB"));
  }
  let cookies = result
    .cookies
    .into_iter()
    .map(|cookie| {
      let header =
        cookie_header(&cookie.name, &cookie.value, cookie.http_only)?;
      Ok((cookie.name, (cookie.value, header)))
    })
    .collect::<Result<_, ApiError>>()?;
  let storage = result
    .local_storage
    .into_iter()
    .map(|(key, value)| (true, key, value))
    .chain(
      result
        .session_storage
        .into_iter()
        .map(|(key, value)| (false, key, value)),
    )
    .collect();
  Ok((cookies, storage))
}

pub fn missing_account(hostname: &str) -> ApiError {
  ApiError::invalid(format!(
    "域名 {hostname} 没有默认应用账号，代登录会失败"
  ))
  .with_hint(format!(
    "wharf network sso account link <名称> {hostname} --default"
  ))
}

async fn account_vars(
  db: &crate::db::Db,
  hostname: &str,
  use_account: bool,
) -> Result<Values, ApiError> {
  if !use_account {
    return Ok(Values::new());
  }
  let hostname = hostname.to_string();
  db.call_credentials(move |c, key| {
    let (name, username): (String, String) = c.query_row(
      "SELECT a.name, a.username FROM app_accounts a JOIN app_account_domains d ON d.account = a.name
       WHERE d.hostname = ?1 AND d.is_default = 1",
      [&hostname],
      |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(crate::db::sql_err)?.ok_or_else(|| missing_account(&hostname))?;
    let password = key.app_password(c, &name)?.ok_or_else(|| missing_account(&hostname))?;
    Ok(Values::from([
      ("account.username".into(), username),
      ("account.password".into(), password),
    ]))
  }).await
}

fn script_env(
  script: &LoginScript,
  secrets: &Values,
  vars: &Values,
  hostname: &str,
  upstream: &str,
) -> Result<Values, ApiError> {
  crate::missing_refs::check_text(
    &format!("route/{hostname} sso.login"),
    script
      .env
      .iter()
      .map(|(k, v)| (format!("env.{k}"), v.as_str())),
    secrets,
  )?;
  let mut env: Values = script
    .env
    .iter()
    .map(|(key, value)| {
      Ok((key.clone(), config::substitute(value, Some(secrets))?))
    })
    .collect::<Result<_, ApiError>>()?;
  env.insert("WHARF_UPSTREAM".into(), format!("http://{upstream}"));
  env.insert("WHARF_HOST".into(), hostname.into());
  for (field, key) in [
    ("account.username", "WHARF_USERNAME"),
    ("account.password", "WHARF_PASSWORD"),
  ] {
    if let Some(value) = vars.get(field) {
      env.insert(key.into(), value.clone());
    }
  }
  Ok(env)
}

async fn run_script(
  state: &Arc<AppState>,
  server: &str,
  job: TaskRunJob,
  cancel: &CancellationToken,
) -> Result<TaskRunResult, ApiError> {
  let wait_for_deps = job.wait_for_deps;
  let (state, server, cancel) =
    (state.clone(), server.to_string(), cancel.clone());
  // 请求被浏览器丢弃时，仍要让 hub 读到取消信号并通知 agent。
  tokio::spawn(async move {
    state
      .hub
      .call(
        &server,
        AgentOp::TaskRun(job),
        if wait_for_deps {
          TEST_TIMEOUT
        } else {
          TOTAL_TIMEOUT
        },
        None,
        &cancel,
      )
      .await
  })
  .await
  .map_err(|_| ApiError::internal("代登录请求中断"))?
}

async fn execute(
  state: &Arc<AppState>,
  hostname: &str,
  wait_for_deps: bool,
  draft: Option<&LoginSpec>,
) -> Result<Outcome, ApiError> {
  if let Some(draft_login) = draft {
    let synthetic = SsoSpec {
      login: Some(draft_login.clone()),
      header: None,
      trust_internal: false,
      mode: SsoMode::Login,
      skip_paths: vec![],
      public: false,
      oidc: None,
      session_max_age_secs: None,
      step_up: false,
      step_up_max_age_secs: None,
    };
    validate(hostname, &synthetic)?;
  }
  let lock = {
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    locks.retain(|_, v| v.strong_count() > 0);
    let lock = locks
      .get(hostname)
      .and_then(|v| v.upgrade())
      .unwrap_or_default();
    locks.insert(hostname.into(), Arc::downgrade(&lock));
    lock
  };
  let _guard = if wait_for_deps {
    tokio::time::timeout(TEST_TIMEOUT, lock.lock())
      .await
      .map_err(|_| {
        ApiError::new(ErrorCode::Timeout, "等待上次代登录超时")
      })?
  } else {
    lock.try_lock().map_err(|_| {
      ApiError::new(ErrorCode::Conflict, "已有代登录在运行，稍后重试")
    })?
  };
  let snap = snapshot::load(&state.db).await?;
  let route = snap.world.routes.get(hostname).ok_or_else(|| {
    ApiError::not_found(format!("域名 {hostname} 不存在"))
  })?;
  let (login, secrets) = if let Some(draft_login) = draft {
    let mut draft_route = route.spec.clone();
    draft_route.sso = Some(SsoSpec {
      login: Some(draft_login.clone()),
      header: None,
      trust_internal: false,
      mode: SsoMode::Login,
      skip_paths: vec![],
      public: false,
      oidc: None,
      session_max_age_secs: None,
      step_up: false,
      step_up_max_age_secs: None,
    });
    let secrets = crate::secret_policy::login_secrets(
      &snap.world,
      &draft_route,
      &snap.secrets,
    );
    (draft_login, secrets)
  } else {
    let login = route
      .spec
      .sso
      .as_ref()
      .filter(|s| s.mode == SsoMode::Login)
      .and_then(|s| s.login.as_ref())
      .ok_or_else(|| ApiError::invalid("域名没有配置代登录"))?;
    let secrets = crate::secret_policy::login_secrets(
      &snap.world,
      &route.spec,
      &snap.secrets,
    );
    (login, secrets)
  };
  let vars =
    account_vars(&state.db, hostname, login.use_account).await?;
  if !snap.world.services.contains_key(&route.spec.service) {
    return Err(ApiError::invalid(format!(
      "域名 {hostname} 没有指向服务，不能代登录"
    )));
  }
  let gateway =
    login_gateway(&snap.world, hostname, &route.spec, |server| {
      state.hub.is_online(server)
    })
    .ok_or_else(|| ApiError::invalid("域名没有入口"))?;
  let server = &snap.world.gateways[gateway].spec.server;
  if !state.hub.is_online(server) {
    return Err(ApiError::new(
      ErrorCode::AgentOffline,
      format!("服务器 {server} 不在线"),
    ));
  }
  if crate::agent_upgrade::outdated(
    snap
      .agent(server)
      .and_then(|a| a.report.as_ref())
      .map(|r| r.build.as_str()),
  ) {
    return Err(
      ApiError::invalid(format!(
        "服务器 {server} 的 agent 版本太旧，升级后才能代登录"
      ))
      .with_hint("先运行 wharf ops upgrade"),
    );
  }
  let net = snap.net(&snap.world);
  let rendered =
    snapshot::gateway_render(&snap.world, &net, gateway)?;
  let upstream = &rendered
    .sites
    .iter()
    .find(|s| s.hostname == hostname)
    .ok_or_else(|| ApiError::invalid("域名没有上游"))?
    .upstream;
  let cancel = CancellationToken::new();
  let _cancel_on_drop = cancel.clone().drop_guard();
  let mut deadline = tokio::time::Instant::now() + TOTAL_TIMEOUT;
  let mut outcome = Outcome {
    ok: true,
    steps: vec![],
    check: None,
    set_cookies: vec![],
    vars,
    script_storage: vec![],
    script_log: None,
  };
  let mut jar = BTreeMap::new();
  let mut hidden: Vec<String> = snap
    .secrets
    .values()
    .chain(outcome.vars.values())
    .cloned()
    .collect();
  if let Some(script) = &login.script {
    crate::log_redact::add_encoded_values(&mut hidden);
    let env = script_env(
      script,
      &secrets,
      &outcome.vars,
      hostname,
      upstream,
    )?;
    let server_row = &snap.world.servers[server];
    let job = TaskRunJob {
      workload_no_proxy: None,
      limits: None,
      name: config::hash(hostname)[..32].to_string(),
      how: TaskHow::Script {
        local_image: false,
        image: script.image.clone().unwrap_or_else(|| {
          tasks::script_image(script.runtime).into()
        }),
        runtime: script.runtime,
        code: script.code.clone(),
        deps: script.deps.clone(),
        mirrors: server_row.settings.build_env.clone(),
        env,
      },
      input: None,
      network_host: true,
      out_dir: true,
      wait_for_deps,
      run_id: None,
      artifacts_max_bytes: None,
      artifacts_keep: None,
      timeout_secs: script.timeout_secs,
      pull: snap.pull_policy(server_row)?,
    };
    let result = run_script(state, server, job, &cancel)
      .await
      .map_err(|mut e| {
        e.message = mask(&e.message, &hidden);
        e.hint = e.hint.map(|hint| mask(&hint, &hidden));
        e.suggest
          .iter_mut()
          .for_each(|command| *command = mask(command, &hidden));
        e
      })?;
    deadline = post_script_deadline(
      tokio::time::Instant::now(),
      Duration::from_millis(result.duration_ms),
    );
    let json = result
      .result
      .as_deref()
      .filter(|text| text.len() <= 64 * 1024)
      .and_then(|text| {
        serde_json::from_str::<serde_json::Value>(text).ok()
      });
    if let Some(json) = &json {
      hidden.extend(strings(json).into_iter().map(str::to_string));
    }
    outcome.script_log = Some(mask(&result.output, &hidden));
    let writes = if result.timed_out {
      Err(ApiError::invalid("代登录脚本超时"))
    } else if result.exit_code != Some(0) {
      Err(ApiError::invalid("代登录脚本退出失败"))
    } else {
      json
        .ok_or_else(|| ApiError::invalid("result.json 缺失或无效"))
        .and_then(parse_script_result)
    };
    outcome.ok = writes.is_ok();
    let error = match writes {
      Ok((cookies, storage)) => {
        outcome.set_cookies =
          cookies.values().map(|(_, raw)| raw.clone()).collect();
        jar = cookies;
        outcome.script_storage = storage;
        None
      }
      Err(e) => Some(e.message),
    };
    outcome.steps.push(SsoStepResult {
      number: 1,
      name: None,
      method: "SCRIPT".into(),
      path: "WHARF_OUT".into(),
      status: None,
      ms: result.duration_ms,
      extracted: BTreeMap::new(),
      error,
    });
    if !outcome.ok {
      return Ok(outcome);
    }
  }
  let script_steps = outcome.steps.len();
  for (i, step) in
    login.steps.iter().chain(login.check.iter()).enumerate()
  {
    let start = Instant::now();
    let is_check = i == login.steps.len();
    let mut summary = SsoStepResult {
      number: i + 1 + script_steps,
      name: step.name.clone(),
      method: step.method.clone(),
      path: step.path.clone(),
      status: None,
      ms: 0,
      extracted: BTreeMap::new(),
      error: None,
    };
    let mut response = HttpFetchResult::default();
    let result = async {
      let request =
        job(upstream, step, &outcome.vars, &secrets, &jar)?;
      response = tokio::time::timeout_at(
        deadline,
        state.hub.call(
          server,
          AgentOp::HttpFetch(request),
          Duration::from_secs(15),
          None,
          &cancel,
        ),
      )
      .await
      .map_err(|_| {
        ApiError::new(ErrorCode::Timeout, "代登录超过 60 秒")
      })??;
      summary.status = response.status;
      jar_update(&mut jar, &response.headers);
      if let Some(e) = &response.error {
        return Err(ApiError::invalid(e));
      }
      for rule in &step.extract {
        // 先收集能取到的值，状态码失败的正文也必须遮盖它们。
        if let Ok(value) =
          extract(rule, &response.headers, &response.body, &jar)
        {
          outcome.vars.insert(rule.name().into(), value);
        }
      }
      if !response.status.is_some_and(|s| {
        step.expect.as_ref().map_or(
          if is_check {
            s == 200
          } else {
            (200..400).contains(&s)
          },
          |codes| codes.contains(&s),
        )
      }) {
        return Err(ApiError::invalid("应答状态码不符合预期"));
      }
      for rule in &step.extract {
        let value =
          extract(rule, &response.headers, &response.body, &jar)?;
        summary
          .extracted
          .insert(rule.name().into(), value.chars().count());
      }
      Ok::<_, ApiError>(())
    }
    .await;
    hidden.extend(outcome.vars.values().cloned());
    hidden.extend(jar.values().map(|(v, _)| v.clone()));
    summary.path = mask(&summary.path, &hidden);
    if let Err(error) = result {
      cancel.cancel();
      outcome.ok = false;
      let body = mask(&response.body, &hidden)
        .chars()
        .take(300)
        .collect::<String>();
      summary.error = Some(format!(
        "{}{}",
        mask(&error.message, &hidden),
        if body.is_empty() {
          String::new()
        } else {
          format!("：{body}")
        }
      ));
    }
    summary.ms = start.elapsed().as_millis() as u64;
    if is_check {
      outcome.check = Some(summary);
    } else {
      outcome.steps.push(summary);
    }
    if !outcome.ok {
      break;
    }
  }
  if outcome.script_log.is_none() {
    outcome.set_cookies =
      jar.into_values().map(|(_, raw)| raw).collect();
  }
  Ok(outcome)
}

fn login_gateway<'a>(
  world: &'a crate::world::World,
  host: &str,
  route: &'a wharf_api_types::spec::RouteSpec,
  online: impl Fn(&str) -> bool,
) -> Option<&'a str> {
  let live = world.live_gateway(host, route)?;
  std::iter::once(live)
    .chain(world.route_gateways(route))
    .find(|name| {
      world
        .gateways
        .get(*name)
        .is_some_and(|g| online(&g.spec.server))
    })
    .or(Some(live))
}

type CleanupTargets<'a> =
  BTreeMap<&'a str, (BTreeSet<String>, BTreeSet<String>)>;

fn script_cleanup_targets(
  world: &crate::world::World,
) -> CleanupTargets<'_> {
  let mut wanted = CleanupTargets::new();
  for (host, route) in &world.routes {
    let Some(script) = route
      .spec
      .sso
      .as_ref()
      .and_then(|sso| sso.login.as_ref())
      .and_then(|login| login.script.as_ref())
    else {
      continue;
    };
    let image = script
      .image
      .as_deref()
      .unwrap_or_else(|| tasks::script_image(script.runtime));
    for gateway in world.route_gateways(&route.spec) {
      let Some(gateway) = world.gateways.get(gateway) else {
        continue;
      };
      let (domains, runners) =
        wanted.entry(&gateway.spec.server).or_default();
      domains.insert(config::hash(host)[..32].into());
      runners.insert(sso_runner_name(script.runtime, image));
    }
  }
  wanted
}

pub async fn cleanup(state: &AppState) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let mut wanted = script_cleanup_targets(&snap.world);
  let cancel = CancellationToken::new();
  for server in snap.world.servers.keys() {
    if !state.hub.is_online(server)
      || crate::agent_upgrade::outdated(
        snap
          .agent(server)
          .and_then(|a| a.report.as_ref())
          .map(|r| r.build.as_str()),
      )
    {
      continue;
    }
    let (domains, runners) =
      wanted.remove(server.as_str()).unwrap_or_default();
    let result = state
      .hub
      .call::<serde_json::Value>(
        server,
        AgentOp::SsoCleanup {
          domains: domains.into_iter().collect(),
          runners: runners.into_iter().collect(),
        },
        Duration::from_secs(60),
        None,
        &cancel,
      )
      .await;
    if let Err(e) = result {
      tracing::warn!("清理服务器 {server} 上的代登录容器失败：{e}");
    }
  }
  Ok(())
}

pub async fn record(
  state: &AppState,
  host: &str,
  ok: bool,
  error: Option<String>,
) -> Result<(), ApiError> {
  let Some(_write) =
    state.core_move.background_write("记录代登录状态")
  else {
    return Ok(());
  };
  let host_owned = host.to_string();
  let result = wharf_api_types::view::SsoLoginState {
    at: crate::db::now_ms(),
    ok,
    error: error.map(|error| crate::log_redact::redact_text(&error)),
  };
  let detail = result.error.clone().unwrap_or_default();
  state.db.call(move |c| {
    let value = serde_json::to_string(&result).map_err(|_| ApiError::internal("代登录结果格式不对"))?;
    let tx = c.unchecked_transaction().map_err(crate::db::sql_err)?;
    crate::db::set_setting(&tx, &format!("sso.login.{host_owned}"), Some(&value))?;
    tx.execute("INSERT INTO audit_log (at,kind,actor,method,path,status,detail) VALUES (?1,'api','Wharf','sso',?2,?3,?4)", rusqlite::params![result.at, host_owned, if ok {200} else {400}, result.error]).map_err(crate::db::sql_err)?;
    tx.commit().map_err(crate::db::sql_err)
  }).await?;
  crate::rules::observe(
    state,
    "sso_login.ok",
    host,
    f64::from(u8::from(ok)),
    if ok {
      "代登录恢复正常"
    } else {
      detail.as_str()
    },
  )
  .await;
  Ok(())
}

const MIN_POST_SCRIPT_WINDOW: Duration = Duration::from_secs(20);

fn post_script_deadline(
  now: tokio::time::Instant,
  script_elapsed: Duration,
) -> tokio::time::Instant {
  let remaining = TOTAL_TIMEOUT
    .saturating_sub(script_elapsed)
    .max(MIN_POST_SCRIPT_WINDOW);
  now + remaining
}
pub fn issues(
  snap: &snapshot::Snapshot,
) -> Vec<wharf_api_types::view::Issue> {
  use wharf_api_types::view::{Issue, IssueLevel, IssueSubject};
  snap
    .world
    .routes
    .iter()
    .filter(|(_, r)| {
      r.spec
        .sso
        .as_ref()
        .is_some_and(|s| s.mode == SsoMode::Login)
    })
    .filter_map(|(host, _)| {
      let result = snap.sso_login.get(host)?;
      (!result.ok).then(|| Issue {
        code: "sso_login_failed".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "route".into(),
          name: host.clone(),
        }),
        title: format!("{host} 代登录失败"),
        hint: Some(format!(
          "{}；用 wharf network sso test {host} 查看",
          result.error.as_deref().unwrap_or("登录失败")
        )),
        ack: None,
        alert: None,
      })
    })
    .collect()
}
pub async fn run(
  state: &Arc<AppState>,
  hostname: &str,
) -> Result<Outcome, ApiError> {
  run_with_deps(state, hostname, false).await
}

async fn run_with_deps(
  state: &Arc<AppState>,
  hostname: &str,
  wait_for_deps: bool,
) -> Result<Outcome, ApiError> {
  let outcome = execute(state, hostname, wait_for_deps, None).await;
  let (ok, error) = match &outcome {
    Ok(o) => (
      o.ok,
      o.steps.iter().chain(o.check.iter()).find_map(|step| {
        step
          .error
          .as_ref()
          .map(|e| format!("第 {} 步：{e}", step.number))
      }),
    ),
    Err(e) => (false, Some(e.message.clone())),
  };
  record(state, hostname, ok, error).await?;
  outcome
}

async fn summarize_test_outcome(
  state: &Arc<AppState>,
  hostname: &str,
  outcome: Outcome,
  draft: Option<&LoginSpec>,
) -> Result<SsoTestResult, ApiError> {
  let mut would_write = Vec::new();
  if outcome.ok {
    let snap = snapshot::load(&state.db).await?;
    let route = snap
      .world
      .routes
      .get(hostname)
      .ok_or_else(|| ApiError::invalid("代登录配置已改变"))?;
    let (login, secrets) = if let Some(draft_login) = draft {
      let mut draft_route = route.spec.clone();
      draft_route.sso = Some(SsoSpec {
        login: Some(draft_login.clone()),
        header: None,
        trust_internal: false,
        mode: SsoMode::Login,
        skip_paths: vec![],
        public: false,
        oidc: None,
        session_max_age_secs: None,
        step_up: false,
        step_up_max_age_secs: None,
      });
      let secrets = crate::secret_policy::login_secrets(
        &snap.world,
        &draft_route,
        &snap.secrets,
      );
      (draft_login, secrets)
    } else {
      let login = route
        .spec
        .sso
        .as_ref()
        .and_then(|s| s.login.as_ref())
        .ok_or_else(|| ApiError::invalid("代登录配置已改变"))?;
      let secrets = crate::secret_policy::login_secrets(
        &snap.world,
        &route.spec,
        &snap.secrets,
      );
      (login, secrets)
    };
    let hidden: Vec<_> = secrets
      .values()
      .chain(outcome.vars.values())
      .cloned()
      .collect();
    if outcome.script_log.is_some() {
      for raw in &outcome.set_cookies {
        if let Some((name, value)) =
          raw.split(';').next().and_then(|s| s.split_once('='))
        {
          would_write.push(format!(
            "cookie {}（{} 个字符）",
            mask(name, &hidden),
            value.chars().count()
          ));
        }
      }
      for (local, key, value) in &outcome.script_storage {
        let storage = if *local {
          "localStorage"
        } else {
          "sessionStorage"
        };
        would_write.push(format!(
          "{storage} {}（{} 个字符）",
          mask(key, &hidden),
          value.chars().count()
        ));
      }
    } else {
      for write in &login.write {
        let summary = match write {
          LoginWrite::Cookies(_) => format!(
            "应用自己的 {} 个 cookie：{}",
            outcome.set_cookies.len(),
            outcome
              .set_cookies
              .iter()
              .filter_map(|s| s.split_once('=').map(|(n, _)| n))
              .collect::<Vec<_>>()
              .join("、")
          ),
          LoginWrite::Cookie { name, value, .. } => format!(
            "cookie {name}（{} 个字符）",
            render(value, &outcome.vars, &secrets)?.chars().count()
          ),
          LoginWrite::LocalStorage { key, value } => format!(
            "localStorage {key}（{} 个字符）",
            render(value, &outcome.vars, &secrets)?.chars().count()
          ),
          LoginWrite::SessionStorage { key, value } => format!(
            "sessionStorage {key}（{} 个字符）",
            render(value, &outcome.vars, &secrets)?.chars().count()
          ),
        };
        would_write.push(mask(&summary, &hidden));
      }
    }
  }
  Ok(SsoTestResult {
    ok: outcome.ok,
    steps: outcome.steps,
    check: outcome.check,
    would_write,
    script_log: outcome.script_log,
  })
}

pub(crate) async fn test_live_route(
  state: &Arc<AppState>,
  hostname: &str,
  wait_for_deps: bool,
) -> Result<SsoTestResult, ApiError> {
  let outcome = tokio::time::timeout(
    TEST_TIMEOUT,
    run_with_deps(state, hostname, wait_for_deps),
  )
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Timeout, "代登录测试超时")
  })??;
  summarize_test_outcome(state, hostname, outcome, None).await
}

pub async fn test(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(hostname): Path<String>,
  body: axum::body::Bytes,
) -> ApiResult<SsoTestResult> {
  auth.require(Perm::Admin)?;
  let hostname = wharf_api_types::normalize_host(&hostname);
  let req: SsoTestRequest = if body.is_empty() {
    SsoTestRequest::default()
  } else {
    serde_json::from_slice(&body)
      .map_err(|_| ApiError::invalid("代登录测试请求体格式不对"))?
  };
  let result = if let Some(draft) = req.login.as_ref() {
    let outcome = tokio::time::timeout(
      TEST_TIMEOUT,
      execute(&state, &hostname, true, Some(draft)),
    )
    .await
    .map_err(|_| {
      ApiError::new(ErrorCode::Timeout, "代登录测试超时")
    })??;
    summarize_test_outcome(&state, &hostname, outcome, Some(draft))
      .await?
  } else {
    test_live_route(&state, &hostname, true).await?
  };
  Ok(Json(result))
}

#[cfg(test)]
mod tests {
  #[test]
  fn offline_primary_uses_backup_and_cleanup_keeps_both_scripts() {
    let mut world = crate::world::World::default();
    for (name, server) in [("edge", "s1"), ("backup", "s2")] {
      world.gateways.insert(
        name.into(),
        crate::world::GatewayRow {
          spec: serde_json::from_value(
            serde_json::json!({"kind":"caddy","server":server}),
          )
          .unwrap(),
          version: 1,
        },
      );
    }
    let host = "ssologin.example.test";
    let spec = serde_json::from_value(serde_json::json!({
      "hostname": host, "gateway": "edge", "backup_gateway": "backup", "service":"app",
      "sso": {"mode":"login", "login":{"script":{"runtime":"python","code":"print(0)"}}}
    })).unwrap();
    assert_eq!(
      login_gateway(&world, host, &spec, |s| s == "s2"),
      Some("backup")
    );
    world.routes.insert(
      host.into(),
      crate::world::RouteRow {
        id: "rt_sso".into(),
        version: 1,
        spec,
      },
    );
    let wanted = script_cleanup_targets(&world);
    assert_eq!(wanted["s1"], wanted["s2"]);
    assert_eq!(wanted["s2"].0.len(), 1);
    assert_eq!(wanted["s2"].1.len(), 1);
  }

  use super::*;
  use serde_json::json;

  #[tokio::test]
  async fn script_env_includes_default_account() {
    let hostname = "app.example.com";
    let db = crate::db::Db::memory();
    db.call_credentials(move |c, key| {
      key.put_app_account(
        c,
        "x",
        "fixture-user",
        "fixture-value",
        None,
        0,
      )?;
      c.execute(
        "INSERT INTO app_account_domains VALUES ('x', ?1, 1)",
        [hostname],
      )
      .map_err(crate::db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
    let script = serde_json::from_value(
      json!({ "runtime": "shell", "code": "true" }),
    )
    .unwrap();
    let vars = account_vars(&db, hostname, true).await.unwrap();
    let env = script_env(
      &script,
      &Values::new(),
      &vars,
      hostname,
      "127.0.0.1:80",
    )
    .unwrap();
    assert_eq!(env["WHARF_USERNAME"], "fixture-user");
    assert_eq!(env["WHARF_PASSWORD"], "fixture-value");
  }

  #[test]
  fn script_environment_renders_and_tracks_encoded_secrets() {
    let script = serde_json::from_value(json!({
      "runtime": "shell", "code": "true",
      "env": {"URL": "[[url:K]]", "BASE64": "[[b64:K]]", "JSON": "[[json:K]]"}
    })).unwrap();
    let secrets = Values::from([("K".into(), "p@s#1\n\"\\".into())]);
    let env = script_env(
      &script,
      &secrets,
      &Values::new(),
      "a.example.test",
      "100.64.0.10:80",
    )
    .unwrap();
    assert_eq!(env["URL"], "p%40s%231%0A%22%5C");
    assert_eq!(env["BASE64"], "cEBzIzEKIlw=");
    assert_eq!(env["JSON"], r#"p@s#1\n\"\\"#);
    assert_eq!(
      env_refs("[[url:K]] [[b64:K]] [[json:K]]").unwrap(),
      ["K"; 3]
    );
  }

  #[test]
  fn login_chooses_steps_or_script() {
    let steps = json!([{"path": "/login"}]);
    let script = json!({"runtime": "shell", "code": "exit 0"});
    let check = |login| {
      let sso = serde_json::from_value(json!({
        "mode": "login", "login": login
      }))
      .unwrap();
      validate("a.example.test", &sso)
    };
    assert!(
      check(json!({"steps": steps, "write": [{"cookies": "all"}]}))
        .is_ok()
    );
    assert!(check(json!({"script": script})).is_ok());
    assert!(
      check(json!({"steps": steps, "script": script})).is_err()
    );
    assert!(check(json!({})).is_err());
  }

  #[test]
  fn takeover_validates_paths_and_return_address() {
    let spec = |path| {
      serde_json::from_value::<SsoSpec>(json!({
        "mode": "login",
        "public": true,
        "login": {
          "script": {"runtime": "shell", "code": "true"},
          "entry": "/console",
          "takeover": {"paths": [path], "rd_param": "redirect_uri"}
        }
      }))
      .unwrap()
    };
    for bad in [
      "login",
      "//outside.example.test",
      "/_wharf/login",
      "/a/../_wharf/login",
    ] {
      assert!(validate("a.example.test", &spec(bad)).is_err());
    }
    assert!(takeover_matches("/login", &["/login/".into()]));
    let sso = spec("/login");
    assert!(validate("a.example.test", &sso).is_ok());
    let login = sso.login.as_ref().unwrap();
    for bad in [
      "https://outside.example.test/",
      "//outside.example.test/",
      "/\\outside.example.test/",
      "/login/",
    ] {
      assert_eq!(takeover_rd(login, Some(bad)), "/console");
    }
    assert_eq!(
      takeover_rd(login, Some("/details?q=1")),
      "/details?q=1"
    );
  }

  #[test]
  fn valid_script_result() {
    let (cookies, storage) = parse_script_result(json!({
      "cookies": [{"name": "session", "value": "abc"}],
      "local_storage": {"color": "green"},
      "session_storage": {"tab": "one"},
    }))
    .unwrap();
    assert_eq!(
      cookies["session"].1,
      "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"
    );
    assert_eq!(
      storage,
      vec![
        (true, "color".into(), "green".into()),
        (false, "tab".into(), "one".into())
      ]
    );
  }

  #[test]
  fn invalid_script_result() {
    assert!(
      parse_script_result(json!({
        "cookies": [{"name": "session", "value": "invalid; Path=/"}],
      }))
      .is_err()
    );
  }

  #[test]
  fn templates() {
    let vars = Values::from([("csrf".into(), "value".into())]);
    assert_eq!(
      render("a{{csrf}}", &vars, &Values::new()).unwrap(),
      "avalue"
    );
    assert!(render("{{missing}}", &vars, &Values::new()).is_err());
    assert_eq!(
      render(
        "{{secret.USER}}",
        &Values::new(),
        &Values::from([("USER".into(), "{{csrf}}".into())])
      )
      .unwrap(),
      "{{csrf}}"
    );
  }
  #[test]
  fn public_only_with_login() {
    let sso = |mode: &str, entry: &str| -> SsoSpec {
      serde_json::from_value(serde_json::json!({"mode":mode,"public":true,"login":(mode=="login").then(||serde_json::json!({"steps":[{"path":"/login"}],"write":[{"cookies":"all"}],"entry":entry}))})).unwrap()
    };
    validate("a.example.test", &sso("login", "/admin/")).unwrap();
    assert!(validate("a.example.test", &sso("gate", "/")).is_err());
    assert!(
      validate("a.example.test", &sso("login", "//evil")).is_err()
    );
  }
  #[test]
  fn between() {
    let r = Extract::Body {
      name: "csrf".into(),
      between: ["a=".into(), ";".into()],
    };
    assert_eq!(
      extract(&r, &[], "a=abc;", &BTreeMap::new()).unwrap(),
      "abc"
    );
    assert!(extract(&r, &[], "missing", &BTreeMap::new()).is_err());
  }
  #[test]
  fn json_path() {
    let r = Extract::Json {
      name: "id".into(),
      path: "data.items.0.id".into(),
    };
    assert_eq!(
      extract(
        &r,
        &[],
        r#"{"data":{"items":[{"id":42}]}}"#,
        &BTreeMap::new()
      )
      .unwrap(),
      "42"
    );
  }
  #[test]
  fn cookies() {
    let mut jar = BTreeMap::new();
    jar_update(
      &mut jar,
      &[
        ("Set-Cookie".into(), "sid=old; Path=/".into()),
        ("set-cookie".into(), "sid=new; Secure".into()),
      ],
    );
    assert_eq!(jar["sid"], ("new".into(), "sid=new; Secure".into()));
  }
  #[test]
  fn masking() {
    let s = mask(
      "password=secret-value csrf=abc sid=long-secret-value",
      &[
        "secret-value".into(),
        "abc".into(),
        "long-secret-value".into(),
      ],
    );
    assert!(!s.contains("secret-value"));
    assert!(!s.contains("abc"));
  }

  #[test]
  fn post_script_deadline_preserves_check_window() {
    let now = tokio::time::Instant::now();
    assert_eq!(
      post_script_deadline(now, Duration::from_secs(5)),
      now + Duration::from_secs(55)
    );
    assert_eq!(
      post_script_deadline(now, Duration::from_secs(75)),
      now + MIN_POST_SCRIPT_WINDOW
    );
  }

  #[test]
  fn jar_update_handles_expiry_quotes_and_cookie_header_samesite() {
    let mut jar = BTreeMap::new();
    let now = 1_700_000_000;
    jar_update_at(
      &mut jar,
      &[
        ("Set-Cookie".into(), "sid=\"quoted-1\"; Path=/".into()),
        ("Set-Cookie".into(), "temp=keep; Max-Age=60".into()),
        ("Set-Cookie".into(), "=ignored".into()),
      ],
      now,
    );
    assert_eq!(jar["sid"].0, "quoted-1");
    assert_eq!(jar["temp"].0, "keep");
    assert!(!jar.contains_key(""));
    jar_update_at(
      &mut jar,
      &[
        ("Set-Cookie".into(), "sid=gone; Max-Age=0".into()),
        (
          "Set-Cookie".into(),
          "temp=old; Expires=Thu, 01 Jan 1970 00:00:00 GMT".into(),
        ),
      ],
      now,
    );
    assert!(!jar.contains_key("sid"));
    assert!(!jar.contains_key("temp"));
    let header = cookie_header("app_sid", "v1", true).unwrap();
    assert!(header.contains("SameSite=Lax"), "{header}");
  }

  #[test]
  fn login_step_name_roundtrip_and_zero_drift() {
    // 旧数据不含 name 时反序列化后重新序列化不应引入 name 字段（保证零漂移）
    let legacy =
      serde_json::json!({"method": "GET", "path": "/login"});
    let step: LoginStep = serde_json::from_value(legacy).unwrap();
    assert_eq!(step.name, None);
    let dumped = serde_json::to_value(&step).unwrap();
    assert!(dumped.get("name").is_none());

    // 带 name 时校验通过且保持原值
    let named: SsoSpec = serde_json::from_value(serde_json::json!({
      "mode": "login",
      "login": {
        "steps": [{
          "name": "获取登录态",
          "method": "POST",
          "path": "/api/login",
          "extract": [{"from": "cookie", "name": "sid", "cookie": "sid"}]
        }],
        "write": [{"to": "cookie", "name": "sid", "value": "{{sid}}"}]
      }
    }))
    .unwrap();
    validate("app.example.test", &named).unwrap();
    assert_eq!(
      named.login.as_ref().unwrap().steps[0].name.as_deref(),
      Some("获取登录态")
    );

    // 含换行或过长的步骤名应拒绝
    let mut bad = named.clone();
    bad.login.as_mut().unwrap().steps[0].name =
      Some("坏\n名字".into());
    assert!(validate("app.example.test", &bad).is_err());
  }
}
