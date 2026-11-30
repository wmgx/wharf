//! Cloudflare Workers / Pages。
//!
//! - 单文件 Worker 直接调接口上传，带上现有的兼容日期和 `keep_bindings`，
//!   面板里配置的变量、密钥、绑定都保留；
//! - 回滚用 Cloudflare 自己的版本：Workers 部署旧 version，Pages 回滚到旧 deployment；
//! - Workers 的自定义域名由 Cloudflare 连同 DNS 一起管；Pages 的自定义域名要另外写 CNAME。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex},
};

use reqwest::Method;
use serde_json::{Value, json};

use crate::{
  BoxFut, DnsRecordSpec, DnsRecordType, EdgeAccountUsage, EdgeEnvVar,
  EdgeKind, EdgeProject, EdgeProvider, EdgeSplitTarget,
  EdgeTailFilter, EdgeTailSession, EdgeVersion, EdgeVersionEnv,
  WorkerScript,
  error::{ProviderError, code},
  match_zone,
};

use super::client::{CloudflareClient, segment};

type Result<T> = std::result::Result<T, ProviderError>;

/// 新建 Worker 时的兼容日期。已有的 Worker 沿用它自己的。
const DEFAULT_COMPAT_DATE: &str = "2025-09-01";

pub(super) struct CloudflareEdge {
  pub(super) client: Arc<CloudflareClient>,
  /// 允许操作的 zone 白名单；空表示放行 token 可见的全部 zone。
  zones: Vec<String>,
  account: Mutex<Option<String>>,
}

impl CloudflareEdge {
  pub(super) fn new(
    client: Arc<CloudflareClient>,
    zones: Vec<String>,
  ) -> Self {
    Self {
      client,
      zones,
      account: Mutex::new(None),
    }
  }

  async fn account(&self) -> Result<String> {
    if let Some(id) = self.account.lock().unwrap().clone() {
      return Ok(id);
    }
    let id = self
      .client
      .single_account("Account → Workers Scripts → Edit，Account → Cloudflare Pages → Edit")
      .await?;
    *self.account.lock().unwrap() = Some(id.clone());
    Ok(id)
  }

  async fn get(&self, path: &str) -> Result<Value> {
    self.client.call(Method::GET, path, None).await
  }

  /// GET，对象不存在时返回 `None`。
  async fn get_opt(&self, path: &str) -> Result<Option<Value>> {
    match self.get(path).await {
      Ok(v) => Ok(Some(v)),
      Err(e) if CloudflareClient::is_not_found(&e) => Ok(None),
      Err(e) => Err(e),
    }
  }

  // WORKERS

  async fn worker_scripts(
    &self,
    account: &str,
  ) -> Result<Vec<Value>> {
    self
      .client
      .list_pages(
        &format!("/accounts/{}/workers/scripts", segment(account)?),
        "worker scripts",
      )
      .await
  }

  /// 账户的 workers.dev 子域名，没开通时为空。
  async fn workers_subdomain(&self, account: &str) -> Option<String> {
    let path = format!(
      "/accounts/{}/workers/subdomain",
      segment(account).ok()?
    );
    let data = self.get(&path).await.ok()?;
    data["result"]["subdomain"]
      .as_str()
      .filter(|s| !s.is_empty())
      .map(str::to_string)
  }

  async fn worker(
    &self,
    account: &str,
    name: &str,
  ) -> Result<Option<EdgeProject>> {
    let scripts = self.worker_scripts(account).await?;
    let Some(script) =
      scripts.iter().find(|s| s["id"].as_str() == Some(name))
    else {
      return Ok(None);
    };
    let mut project = worker_project(script);
    let base = format!(
      "/accounts/{}/workers/scripts/{}",
      segment(account)?,
      segment(name)?
    );
    let enabled = self
      .get_opt(&format!("{base}/subdomain"))
      .await?
      .is_some_and(|d| d["result"]["enabled"] == true);
    if enabled
      && let Some(sub) = self.workers_subdomain(account).await
    {
      project.url = Some(format!("https://{name}.{sub}.workers.dev"));
    }
    if let Some(list) = self
      .client
      .list_pages_field_opt(
        &format!("{base}/deployments"),
        "deployments",
        "worker deployments",
      )
      .await?
    {
      let latest = list
        .iter()
        .max_by_key(|x| {
          x["created_on"].as_str().unwrap_or_default().to_string()
        })
        .cloned();
      if let Some(latest) = latest {
        project.deployed_at = str_of(&latest["created_on"]);
        project.deployed_by = str_of(&latest["source"]);
      }
    }
    Ok(Some(project))
  }

  async fn worker_versions(
    &self,
    account: &str,
    name: &str,
  ) -> Result<Vec<EdgeVersion>> {
    let base = format!(
      "/accounts/{}/workers/scripts/{}",
      segment(account)?,
      segment(name)?
    );
    let deployments = self
      .client
      .list_pages_field_opt(
        &format!("{base}/deployments"),
        "deployments",
        "worker deployments",
      )
      .await?;
    let (active, last, percentages) = worker_deployment_index(
      deployments.as_deref().unwrap_or_default(),
    );
    let mut items = self
      .client
      .list_pages_field(
        &format!("{base}/versions"),
        "items",
        "worker versions",
      )
      .await?;
    items.sort_by_key(|v| {
      std::cmp::Reverse(v["number"].as_i64().unwrap_or(0))
    });
    Ok(
      items
        .iter()
        .filter_map(|v| {
          let id = str_of(&v["id"])?;
          let percentage = percentages.get(&id).copied();
          Some(EdgeVersion {
            active: active.contains(&id),
            last_deployed_at: last.get(&id).cloned(),
            id,
            created_at: str_of(&v["metadata"]["created_on"])
              .unwrap_or_default(),
            source: str_of(&v["metadata"]["source"]),
            message: str_of(&v["annotations"]["workers/message"]),
            url: None,
            env: None,
            branch: None,
            percentage,
          })
        })
        .collect(),
    )
  }

  async fn zone_id(&self, hostname: &str) -> Result<String> {
    let zones = self.client.list_zones().await?;
    let names: Vec<String> = zones
      .iter()
      .filter(|z| {
        self.zones.is_empty()
          || self
            .zones
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&z.name))
      })
      .map(|z| z.name.clone())
      .collect();
    let zone = match_zone(&names, hostname).ok_or_else(|| {
      ProviderError::new(
        code::ZONE_NOT_FOUND,
        format!("没有可用的 Cloudflare zone 包含 '{hostname}'"),
      )
    })?;
    zones
      .into_iter()
      .find(|z| z.name == zone)
      .map(|z| z.id)
      .ok_or_else(|| ProviderError::internal("匹配到的 zone 不见了"))
  }

  async fn worker_domains(
    &self,
    account: &str,
    name: &str,
  ) -> Result<Vec<Value>> {
    let list = self
      .client
      .list_pages(
        &format!(
          "/accounts/{}/workers/domains?service={}",
          segment(account)?,
          segment(name)?
        ),
        "worker domains",
      )
      .await?;
    Ok(
      list
        .into_iter()
        .filter(|d| d["service"].as_str() == Some(name))
        .collect(),
    )
  }

  // PAGES

  async fn pages_project(
    &self,
    account: &str,
    name: &str,
  ) -> Result<Option<EdgeProject>> {
    Ok(
      self
        .get_opt(&format!(
          "/accounts/{}/pages/projects/{}",
          segment(account)?,
          segment(name)?
        ))
        .await?
        .map(|d| pages_project(&d["result"])),
    )
  }

  async fn pages_versions_env(
    &self,
    account: &str,
    name: &str,
    env: EdgeVersionEnv,
  ) -> Result<Vec<EdgeVersion>> {
    let base = format!(
      "/accounts/{}/pages/projects/{}",
      segment(account)?,
      segment(name)?
    );
    let project = self.get(&base).await?;
    let canonical =
      str_of(&project["result"]["canonical_deployment"]["id"]);
    let query = match env {
      EdgeVersionEnv::Production => "?env=production",
      EdgeVersionEnv::Preview => "?env=preview",
      EdgeVersionEnv::All => "",
    };
    let items = self
      .client
      .list_pages(
        &format!("{base}/deployments{query}"),
        "pages deployments",
      )
      .await?;
    Ok(
      items
        .iter()
        .filter_map(|d| pages_version(d, canonical.as_deref()))
        .collect(),
    )
  }

  async fn worker_routes(&self, zone_id: &str) -> Result<Vec<Value>> {
    self
      .client
      .list_pages(
        &format!("/zones/{}/workers/routes", segment(zone_id)?),
        "worker routes",
      )
      .await
  }
}

fn pages_version(
  d: &Value,
  canonical: Option<&str>,
) -> Option<EdgeVersion> {
  let id = str_of(&d["id"])?;
  let active = canonical == Some(id.as_str());
  let created_at = str_of(&d["created_on"]);
  let deployed = active
    || (d["latest_stage"]["status"] == "success"
      && d["is_skipped"] != true);
  Some(EdgeVersion {
    active,
    id,
    last_deployed_at: created_at.clone().filter(|_| deployed),
    created_at: created_at.unwrap_or_default(),
    source: str_of(&d["deployment_trigger"]["type"]),
    message: str_of(
      &d["deployment_trigger"]["metadata"]["commit_message"],
    ),
    url: str_of(&d["url"]),
    env: str_of(&d["environment"]),
    branch: str_of(&d["deployment_trigger"]["metadata"]["branch"]),
    percentage: None,
  })
}

fn worker_deployment_index(
  deployments: &[Value],
) -> (Vec<String>, BTreeMap<String, String>, BTreeMap<String, f64>) {
  let mut deployments: Vec<_> = deployments.iter().collect();
  deployments.sort_by_key(|d| {
    std::cmp::Reverse(d["created_on"].as_str().unwrap_or_default())
  });
  let mut active = Vec::new();
  let mut last = BTreeMap::new();
  let mut percentages = BTreeMap::new();
  for (index, deployment) in deployments.into_iter().enumerate() {
    for version in
      deployment["versions"].as_array().into_iter().flatten()
    {
      let pct = version["percentage"].as_f64();
      if pct.is_some_and(|p| p <= 0.0) {
        continue;
      }
      let Some(id) = str_of(&version["version_id"]) else {
        continue;
      };
      if index == 0 {
        active.push(id.clone());
        if let Some(p) = pct {
          percentages.insert(id.clone(), p);
        }
      }
      if let Some(time) = deployment["created_on"]
        .as_str()
        .filter(|time| !time.is_empty())
      {
        last.entry(id).or_insert_with(|| time.to_string());
      }
    }
  }
  (active, last, percentages)
}

fn str_of(v: &Value) -> Option<String> {
  v.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

fn worker_project(script: &Value) -> EdgeProject {
  EdgeProject {
    name: str_of(&script["id"]).unwrap_or_default(),
    modified_at: str_of(&script["modified_on"]),
    modules: script["has_modules"] == true,
    ..EdgeProject::default()
  }
}

fn pages_project(p: &Value) -> EdgeProject {
  let latest = &p["latest_deployment"];
  EdgeProject {
    name: str_of(&p["name"]).unwrap_or_default(),
    url: str_of(&p["subdomain"]).map(|s| format!("https://{s}")),
    modified_at: str_of(&latest["created_on"])
      .or_else(|| str_of(&p["created_on"])),
    modules: false,
    production_branch: str_of(&p["production_branch"]),
    subdomain: str_of(&p["subdomain"]),
    deployed_at: str_of(&latest["created_on"]),
    deployed_by: str_of(&latest["deployment_trigger"]["type"]),
  }
}

/// `content/v2` 对 module Worker 返回 multipart（每个模块一段），
/// 旧格式的直接是脚本。只支持一个模块，返回（文件名，内容）。
fn split_script(body: &str) -> Result<(String, String)> {
  let Some(boundary) = body
    .strip_prefix("--")
    .and_then(|rest| rest.lines().next())
    .map(|b| format!("--{}", b.trim_end()))
  else {
    return Ok(("worker.js".into(), body.to_string()));
  };
  let parts: Vec<&str> = body
    .split(boundary.as_str())
    .map(|p| p.trim_start_matches("\r\n").trim_start_matches('\n'))
    .filter(|p| !p.is_empty() && !p.starts_with("--"))
    .collect();
  let [part] = parts.as_slice() else {
    return Err(ProviderError::invalid(format!(
      "这个 Worker 有 {} 个模块，目前只支持拉取单文件 Worker",
      parts.len()
    )));
  };
  let (head, content) = part
    .split_once("\r\n\r\n")
    .or_else(|| part.split_once("\n\n"))
    .ok_or_else(|| {
      ProviderError::internal("读不懂 Cloudflare 返回的脚本")
    })?;
  let filename = head
    .split(';')
    .find_map(|kv| kv.trim().strip_prefix("filename=\""))
    .and_then(|v| v.split('"').next())
    .filter(|f| !f.is_empty() && !f.contains('/'))
    .unwrap_or("worker.js");
  let content = content
    .strip_suffix("\r\n")
    .or_else(|| content.strip_suffix('\n'))
    .unwrap_or(content);
  Ok((filename.to_string(), content.to_string()))
}

/// 主机名放进 URL 路径前校验一下。
fn host_segment(hostname: &str) -> Result<&str> {
  if hostname.is_empty()
    || !hostname
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
  {
    return Err(ProviderError::invalid("域名不合法"));
  }
  Ok(hostname)
}

/// 提取 Worker Route Pattern（如 `example.test/api/*` 或 `*.example.test/v1/*`）对应的 zone 主机名。
pub fn route_host(pattern: &str) -> Result<&str> {
  if pattern.is_empty()
    || pattern.contains("://")
    || pattern.contains(char::is_whitespace)
    || pattern.contains('?')
    || pattern.contains('#')
  {
    return Err(ProviderError::invalid(format!(
      "Worker 路由模式 {pattern} 不合法"
    )));
  }
  let Some((host, _path)) = pattern.split_once('/') else {
    return Err(ProviderError::invalid(format!(
      "Worker 路由模式 {pattern} 需要包含路径（如 example.test/api/*）"
    )));
  };
  let bare = host.strip_prefix("*.").unwrap_or(host);
  if bare.is_empty()
    || !bare.contains('.')
    || bare.starts_with('.')
    || bare.ends_with('.')
    || bare.contains("..")
    || !bare
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
  {
    return Err(ProviderError::invalid(format!(
      "Worker 路由模式 {pattern} 的主机名不合法"
    )));
  }
  Ok(bare)
}

/// 生成 Worker `PATCH /settings` 请求体：仅更新 Wharf 托管的 `plain_text` 变量，
/// 完整保留未纳管绑定并通过 `keep_bindings: ["secret_text"]` 保护全部加密密钥。
pub fn worker_env_patch(
  settings: Option<&Value>,
  vars: &[EdgeEnvVar],
  remove: &[String],
) -> Option<Value> {
  let existing = settings
    .and_then(|s| s["bindings"].as_array())
    .cloned()
    .unwrap_or_default();
  let non_secret_before: Vec<Value> = existing
    .iter()
    .filter(|b| b["type"].as_str() != Some("secret_text"))
    .cloned()
    .collect();
  let touched: BTreeSet<&str> = vars
    .iter()
    .map(|v| v.name.as_str())
    .chain(remove.iter().map(String::as_str))
    .collect();
  let mut bindings: Vec<Value> = non_secret_before
    .iter()
    .filter(|b| {
      b["name"].as_str().is_none_or(|n| !touched.contains(n))
    })
    .cloned()
    .collect();
  for var in vars.iter().filter(|v| !v.secret) {
    bindings.push(json!({
      "type": "plain_text",
      "name": var.name,
      "text": var.value,
    }));
  }
  if bindings == non_secret_before {
    return None;
  }
  Some(json!({
    "bindings": bindings,
    "keep_bindings": ["secret_text"],
  }))
}

/// 生成 Pages `PATCH /pages/projects/{name}` 的环境变量补丁（同时更新 production 与 preview）。
pub fn pages_env_patch(
  vars: &[EdgeEnvVar],
  remove: &[String],
) -> Option<Value> {
  let mut env_vars = serde_json::Map::new();
  let keep: BTreeSet<&str> =
    vars.iter().map(|v| v.name.as_str()).collect();
  for key in remove {
    if !keep.contains(key.as_str()) {
      env_vars.insert(key.clone(), Value::Null);
    }
  }
  for var in vars {
    env_vars.insert(
      var.name.clone(),
      json!({
        "type": if var.secret { "secret_text" } else { "plain_text" },
        "value": var.value,
      }),
    );
  }
  if env_vars.is_empty() {
    return None;
  }
  let map = Value::Object(env_vars);
  Some(json!({
    "deployment_configs": {
      "production": { "env_vars": map.clone() },
      "preview": { "env_vars": map },
    }
  }))
}

/// 构造 Workers Tail `POST /tails` 请求体。
pub fn tail_start_body(filter: &EdgeTailFilter) -> Value {
  let mut filters = Vec::new();
  if let Some(status) = filter.status.as_deref() {
    let outcomes: Vec<&str> = match status {
      "ok" => vec!["ok"],
      "error" => vec![
        "exception",
        "exceededCpu",
        "exceededMemory",
        "scriptNotFound",
        "responseStreamDisconnected",
        "unknown",
      ],
      "canceled" => vec!["canceled"],
      _ => vec![],
    };
    if !outcomes.is_empty() {
      filters.push(json!({ "outcome": outcomes }));
    }
  }
  if let Some(method) =
    filter.method.as_deref().filter(|m| !m.is_empty())
  {
    filters.push(json!({ "method": [method.to_ascii_uppercase()] }));
  }
  if let Some(search) =
    filter.search.as_deref().filter(|s| !s.is_empty())
  {
    filters.push(json!({ "query": search }));
  }
  if filters.is_empty() {
    json!({})
  } else {
    json!({ "filters": filters })
  }
}

/// 构造 Worker Cron Triggers `PUT /schedules` 请求体（空列表会清空远端触发器）。
pub fn worker_crons_body(crons: &[String]) -> Value {
  Value::Array(
    crons.iter().map(|cron| json!({ "cron": cron })).collect(),
  )
}

/// 解析 Cloudflare GraphQL `workersInvocationsAdaptive` 返回的账户级当日用量。
pub fn parse_workers_daily_usage(
  data: &Value,
) -> Result<EdgeAccountUsage> {
  let Some(accounts) = data["viewer"]["accounts"].as_array() else {
    return Err(ProviderError::new(
      code::PROVIDER_RESPONSE,
      "Cloudflare Analytics 返回格式异常（缺少 viewer.accounts）",
    ));
  };
  let mut usage = EdgeAccountUsage::default();
  for account in accounts {
    let Some(rows) = account["workersInvocationsAdaptive"].as_array()
    else {
      continue;
    };
    for row in rows {
      let requests = row["sum"]["requests"].as_u64().unwrap_or(0);
      let errors = row["sum"]["errors"].as_u64().unwrap_or(0);
      let subrequests =
        row["sum"]["subrequests"].as_u64().unwrap_or(0);
      usage.total_requests =
        usage.total_requests.saturating_add(requests);
      usage.total_errors = usage.total_errors.saturating_add(errors);
      usage.total_subrequests =
        usage.total_subrequests.saturating_add(subrequests);
      if let Some(script) = str_of(&row["dimensions"]["scriptName"]) {
        let entry = usage.by_script.entry(script).or_default();
        entry.requests = entry.requests.saturating_add(requests);
        entry.errors = entry.errors.saturating_add(errors);
        entry.subrequests =
          entry.subrequests.saturating_add(subrequests);
      }
    }
  }
  Ok(usage)
}

/// 上传单文件 Worker 的 metadata：沿用现有设置，保留现有绑定。
pub fn upload_metadata(
  script: &WorkerScript,
  settings: Option<&Value>,
) -> Value {
  let mut meta = json!({});
  if script.modules {
    meta["main_module"] = json!(script.filename);
  } else {
    meta["body_part"] = json!("script");
  }
  let date = settings
    .and_then(|s| str_of(&s["compatibility_date"]))
    .unwrap_or_else(|| DEFAULT_COMPAT_DATE.to_string());
  meta["compatibility_date"] = json!(date);
  if let Some(flags) = settings
    .and_then(|s| s["compatibility_flags"].as_array())
    .filter(|f| !f.is_empty())
  {
    meta["compatibility_flags"] = json!(flags);
  }
  let mut keep: Vec<String> = settings
    .and_then(|s| s["bindings"].as_array())
    .map(|b| b.iter().filter_map(|b| str_of(&b["type"])).collect())
    .unwrap_or_default();
  keep.sort();
  keep.dedup();
  // 带静态资源（Workers Assets）的 Worker：只换脚本，资源沿用上一个版本的。
  if keep.iter().any(|t| t == "assets") {
    meta["keep_assets"] = json!(true);
  }
  if !keep.is_empty() {
    meta["keep_bindings"] = json!(keep);
  }
  meta
}

impl EdgeProvider for CloudflareEdge {
  fn account_id(&self) -> BoxFut<'_, String> {
    Box::pin(self.account())
  }

  fn list(&self) -> BoxFut<'_, Vec<(EdgeKind, EdgeProject)>> {
    Box::pin(async move {
      let account = self.account().await?;
      let mut out: Vec<(EdgeKind, EdgeProject)> = self
        .worker_scripts(&account)
        .await?
        .iter()
        .map(|s| (EdgeKind::Worker, worker_project(s)))
        .collect();
      let pages = self
        .client
        .list_pages(
          &format!("/accounts/{}/pages/projects", segment(&account)?),
          "pages projects",
        )
        .await;
      match pages {
        Ok(list) => out.extend(
          list.iter().map(|p| (EdgeKind::Pages, pages_project(p))),
        ),
        // token 没有 Pages 权限时只列 Workers。
        Err(e) if e.code == code::AUTH_FAILED => {}
        Err(e) => return Err(e),
      }
      Ok(out)
    })
  }

  fn get<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
  ) -> BoxFut<'a, Option<EdgeProject>> {
    Box::pin(async move {
      let account = self.account().await?;
      match kind {
        EdgeKind::Worker => self.worker(&account, name).await,
        EdgeKind::Pages => self.pages_project(&account, name).await,
      }
    })
  }

  fn download_worker<'a>(
    &'a self,
    name: &'a str,
  ) -> BoxFut<'a, WorkerScript> {
    Box::pin(async move {
      let account = self.account().await?;
      let modules = self
        .worker_scripts(&account)
        .await?
        .iter()
        .find(|s| s["id"].as_str() == Some(name))
        .map(|s| s["has_modules"] == true)
        .ok_or_else(|| {
          ProviderError::new(
            code::PROVIDER_REJECTED,
            format!("Cloudflare 上没有 Worker {name}"),
          )
        })?;
      let content = self
        .client
        .get_text(&format!(
          "/accounts/{}/workers/scripts/{}/content/v2",
          segment(&account)?,
          segment(name)?
        ))
        .await?;
      let (filename, content) = split_script(&content)?;
      Ok(WorkerScript {
        filename,
        content,
        modules,
      })
    })
  }

  fn upload_worker<'a>(
    &'a self,
    name: &'a str,
    script: &'a WorkerScript,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      let base = format!(
        "/accounts/{}/workers/scripts/{}",
        segment(&account)?,
        segment(name)?
      );
      let settings =
        self.get_opt(&format!("{base}/settings")).await?;
      let existed = settings.is_some();
      let meta = upload_metadata(
        script,
        settings.as_ref().map(|s| &s["result"]),
      );
      let meta = serde_json::to_vec(&meta)
        .map_err(|e| ProviderError::internal(e.to_string()))?;
      let (part, content_type) = if script.modules {
        (script.filename.as_str(), "application/javascript+module")
      } else {
        ("script", "application/javascript")
      };
      self
        .client
        .send_multipart(
          Method::PUT,
          &base,
          &[
            ("metadata", "blob", "application/json", &meta),
            (
              part,
              &script.filename,
              content_type,
              script.content.as_bytes(),
            ),
          ],
        )
        .await?;
      if !existed {
        // 新建的 Worker 打开 workers.dev 地址，方便直接访问。
        let _ = self
          .client
          .call(
            Method::POST,
            &format!("{base}/subdomain"),
            Some(&json!({ "enabled": true })),
          )
          .await;
      }
      Ok(())
    })
  }

  fn upload_worker_version<'a>(
    &'a self,
    name: &'a str,
    script: &'a WorkerScript,
    message: Option<&'a str>,
  ) -> BoxFut<'a, String> {
    Box::pin(async move {
      let account = self.account().await?;
      let base = format!(
        "/accounts/{}/workers/scripts/{}",
        segment(&account)?,
        segment(name)?
      );
      let settings =
        self.get_opt(&format!("{base}/settings")).await?;
      let mut meta = upload_metadata(
        script,
        settings.as_ref().map(|s| &s["result"]),
      );
      if let Some(msg) = message.filter(|m| !m.trim().is_empty()) {
        meta["annotations"] = json!({ "workers/message": msg });
      }
      let meta = serde_json::to_vec(&meta)
        .map_err(|e| ProviderError::internal(e.to_string()))?;
      let (part, content_type) = if script.modules {
        (script.filename.as_str(), "application/javascript+module")
      } else {
        ("script", "application/javascript")
      };
      let resp = self
        .client
        .send_multipart(
          Method::POST,
          &format!("{base}/versions"),
          &[
            ("metadata", "blob", "application/json", &meta),
            (
              part,
              &script.filename,
              content_type,
              script.content.as_bytes(),
            ),
          ],
        )
        .await?;
      str_of(&resp["result"]["id"]).ok_or_else(|| {
        ProviderError::new(
          code::PROVIDER_RESPONSE,
          "Cloudflare 上传 Worker 版本未返回版本 id",
        )
      })
    })
  }

  fn ensure_pages<'a>(
    &'a self,
    name: &'a str,
  ) -> BoxFut<'a, EdgeProject> {
    Box::pin(async move {
      let account = self.account().await?;
      if let Some(p) = self.pages_project(&account, name).await? {
        return Ok(p);
      }
      let data = self
        .client
        .call(
          Method::POST,
          &format!("/accounts/{}/pages/projects", segment(&account)?),
          Some(&json!({ "name": name, "production_branch": "main" })),
        )
        .await?;
      Ok(pages_project(&data["result"]))
    })
  }

  fn versions_env<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    env: EdgeVersionEnv,
  ) -> BoxFut<'a, Vec<EdgeVersion>> {
    Box::pin(async move {
      let account = self.account().await?;
      match kind {
        EdgeKind::Worker => {
          self.worker_versions(&account, name).await
        }
        EdgeKind::Pages => {
          self.pages_versions_env(&account, name, env).await
        }
      }
    })
  }

  fn rollback<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    version: &'a str,
  ) -> BoxFut<'a, String> {
    Box::pin(async move {
      let account = self.account().await?;
      match kind {
        EdgeKind::Worker => {
          self
            .client
            .call(
              Method::POST,
              &format!(
                "/accounts/{}/workers/scripts/{}/deployments",
                segment(&account)?,
                segment(name)?
              ),
              Some(&json!({
                "strategy": "percentage",
                "versions": [{ "version_id": version, "percentage": 100 }],
                "annotations": { "workers/message": "Wharf 回滚" },
              })),
            )
            .await?;
          Ok(version.to_string())
        }
        EdgeKind::Pages => {
          let response = self
            .client
            .call(
              Method::POST,
              &format!(
                "/accounts/{}/pages/projects/{}/deployments/{}/rollback",
                segment(&account)?,
                segment(name)?,
                segment(version)?
              ),
              None,
            )
            .await?;
          Ok(
            str_of(&response["result"]["id"])
              .unwrap_or_else(|| version.to_string()),
          )
        }
      }
    })
  }

  fn split_worker<'a>(
    &'a self,
    name: &'a str,
    versions: &'a [EdgeSplitTarget],
    message: Option<&'a str>,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      let body = json!({
        "strategy": "percentage",
        "versions": versions
          .iter()
          .map(|v| json!({
            "version_id": v.version_id,
            "percentage": v.percentage,
          }))
          .collect::<Vec<_>>(),
        "annotations": {
          "workers/message": message
            .filter(|m| !m.trim().is_empty())
            .unwrap_or("Wharf 灰度分流"),
        },
      });
      self
        .client
        .call(
          Method::POST,
          &format!(
            "/accounts/{}/workers/scripts/{}/deployments",
            segment(&account)?,
            segment(name)?
          ),
          Some(&body),
        )
        .await?;
      Ok(())
    })
  }

  fn sync_env<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    vars: &'a [EdgeEnvVar],
    remove: &'a [String],
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      match kind {
        EdgeKind::Worker => {
          let base = format!(
            "/accounts/{}/workers/scripts/{}",
            segment(&account)?,
            segment(name)?
          );
          let settings =
            self.get_opt(&format!("{base}/settings")).await?;
          let existing_secrets: BTreeSet<String> = settings
            .as_ref()
            .and_then(|s| s["result"]["bindings"].as_array())
            .into_iter()
            .flatten()
            .filter(|b| b["type"].as_str() == Some("secret_text"))
            .filter_map(|b| str_of(&b["name"]))
            .collect();
          if let Some(patch) = worker_env_patch(
            settings.as_ref().map(|s| &s["result"]),
            vars,
            remove,
          ) {
            let body = serde_json::to_vec(&patch)
              .map_err(|e| ProviderError::internal(e.to_string()))?;
            self
              .client
              .send_multipart(
                Method::PATCH,
                &format!("{base}/settings"),
                &[("settings", "blob", "application/json", &body)],
              )
              .await?;
          }
          let drop_secrets: BTreeSet<&str> = remove
            .iter()
            .map(String::as_str)
            .chain(
              vars
                .iter()
                .filter(|v| !v.secret)
                .map(|v| v.name.as_str()),
            )
            .collect();
          for key in drop_secrets {
            if !existing_secrets.contains(key) {
              continue;
            }
            match self
              .client
              .call(
                Method::DELETE,
                &format!("{base}/secrets/{}", segment(key)?),
                None,
              )
              .await
            {
              Ok(_) => {}
              Err(e) if CloudflareClient::is_not_found(&e) => {}
              Err(e) => return Err(e),
            }
          }
          for var in vars.iter().filter(|v| v.secret) {
            self
              .client
              .call(
                Method::PUT,
                &format!("{base}/secrets"),
                Some(&json!({
                  "name": var.name,
                  "text": var.value,
                  "type": "secret_text",
                })),
              )
              .await?;
          }
        }
        EdgeKind::Pages => {
          let Some(patch) = pages_env_patch(vars, remove) else {
            return Ok(());
          };
          self
            .client
            .call(
              Method::PATCH,
              &format!(
                "/accounts/{}/pages/projects/{}",
                segment(&account)?,
                segment(name)?
              ),
              Some(&patch),
            )
            .await?;
        }
      }
      Ok(())
    })
  }

  fn domains<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
  ) -> BoxFut<'a, Vec<String>> {
    Box::pin(async move {
      let account = self.account().await?;
      let list = match kind {
        EdgeKind::Worker => self
          .worker_domains(&account, name)
          .await?
          .iter()
          .filter_map(|d| str_of(&d["hostname"]))
          .collect(),
        EdgeKind::Pages => self
          .client
          .list_pages(
            &format!(
              "/accounts/{}/pages/projects/{}/domains",
              segment(&account)?,
              segment(name)?
            ),
            "pages domains",
          )
          .await?
          .iter()
          .filter_map(|d| str_of(&d["name"]))
          .collect(),
      };
      Ok(list)
    })
  }

  fn attach_domain<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    hostname: &'a str,
    takeover: bool,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      if self
        .domains(kind, name)
        .await?
        .iter()
        .any(|d| d == hostname)
      {
        return Ok(());
      }
      match kind {
        EdgeKind::Worker => {
          let zone_id = self.zone_id(hostname).await?;
          let mut body = json!({
            "environment": "production",
            "hostname": host_segment(hostname)?,
            "service": name,
            "zone_id": zone_id,
          });
          if takeover {
            body["override_existing_dns_record"] = json!(true);
          }
          self
            .client
            .call(
              Method::PUT,
              &format!(
                "/accounts/{}/workers/domains",
                segment(&account)?
              ),
              Some(&body),
            )
            .await?;
        }
        EdgeKind::Pages => {
          self
            .client
            .call(
              Method::POST,
              &format!(
                "/accounts/{}/pages/projects/{}/domains",
                segment(&account)?,
                segment(name)?
              ),
              Some(&json!({ "name": host_segment(hostname)? })),
            )
            .await?;
        }
      }
      Ok(())
    })
  }

  fn detach_domain<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    hostname: &'a str,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      let path = match kind {
        EdgeKind::Worker => {
          let domains = self.worker_domains(&account, name).await?;
          let Some(id) = domains
            .iter()
            .find(|d| d["hostname"].as_str() == Some(hostname))
            .and_then(|d| str_of(&d["id"]))
          else {
            return Ok(());
          };
          format!(
            "/accounts/{}/workers/domains/{}",
            segment(&account)?,
            segment(&id)?
          )
        }
        EdgeKind::Pages => format!(
          "/accounts/{}/pages/projects/{}/domains/{}",
          segment(&account)?,
          segment(name)?,
          host_segment(hostname)?
        ),
      };
      match self.client.call(Method::DELETE, &path, None).await {
        Ok(_) => Ok(()),
        Err(e) if CloudflareClient::is_not_found(&e) => Ok(()),
        Err(e) => Err(e),
      }
    })
  }

  fn attach_route<'a>(
    &'a self,
    name: &'a str,
    pattern: &'a str,
  ) -> BoxFut<'a, String> {
    Box::pin(async move {
      let host = route_host(pattern)?;
      let zone_id = self.zone_id(host).await?;
      let existing = self.worker_routes(&zone_id).await?;
      if let Some(found) = existing
        .iter()
        .find(|r| r["pattern"].as_str() == Some(pattern))
      {
        if found["script"].as_str() == Some(name) {
          return str_of(&found["id"]).ok_or_else(|| {
            ProviderError::new(
              code::PROVIDER_RESPONSE,
              format!("Cloudflare 路由 {pattern} 缺少 id"),
            )
          });
        }
        let owner = found["script"].as_str().unwrap_or("其他脚本");
        return Err(ProviderError::new(
          code::FOREIGN_CONFLICT,
          format!(
            "Cloudflare 上路由 {pattern} 已绑定到 Worker {owner}，拒绝覆盖"
          ),
        ));
      }
      let resp = self
        .client
        .call(
          Method::POST,
          &format!("/zones/{}/workers/routes", segment(&zone_id)?),
          Some(&json!({
            "pattern": pattern,
            "script": name,
          })),
        )
        .await?;
      str_of(&resp["result"]["id"]).ok_or_else(|| {
        ProviderError::new(
          code::PROVIDER_RESPONSE,
          format!("Cloudflare 创建路由 {pattern} 未返回 id"),
        )
      })
    })
  }

  fn detach_route<'a>(
    &'a self,
    name: &'a str,
    pattern: &'a str,
    remote_id: Option<&'a str>,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let host = route_host(pattern)?;
      let zone_id = self.zone_id(host).await?;
      let id = if let Some(id) = remote_id.filter(|id| !id.is_empty())
      {
        id.to_string()
      } else {
        let existing = self.worker_routes(&zone_id).await?;
        let Some(id) = existing
          .iter()
          .find(|r| {
            r["pattern"].as_str() == Some(pattern)
              && r["script"].as_str() == Some(name)
          })
          .and_then(|r| str_of(&r["id"]))
        else {
          return Ok(());
        };
        id
      };
      match self
        .client
        .call(
          Method::DELETE,
          &format!(
            "/zones/{}/workers/routes/{}",
            segment(&zone_id)?,
            segment(&id)?
          ),
          None,
        )
        .await
      {
        Ok(_) => Ok(()),
        Err(e) if CloudflareClient::is_not_found(&e) => Ok(()),
        Err(e) => Err(e),
      }
    })
  }

  fn start_worker_tail<'a>(
    &'a self,
    name: &'a str,
    filter: &'a EdgeTailFilter,
  ) -> BoxFut<'a, EdgeTailSession> {
    Box::pin(async move {
      let account = self.account().await?;
      let body = tail_start_body(filter);
      let resp = self
        .client
        .call(
          Method::POST,
          &format!(
            "/accounts/{}/workers/scripts/{}/tails",
            segment(&account)?,
            segment(name)?
          ),
          Some(&body),
        )
        .await?;
      let id = str_of(&resp["result"]["id"]).ok_or_else(|| {
        ProviderError::new(
          code::PROVIDER_RESPONSE,
          "Cloudflare 创建 Worker Tail 会话未返回 id",
        )
      })?;
      let url = str_of(&resp["result"]["url"])
        .filter(|u| {
          u.starts_with("wss://") || u.starts_with("ws://")
        })
        .ok_or_else(|| {
          ProviderError::new(
            code::PROVIDER_RESPONSE,
            "Cloudflare 创建 Worker Tail 会话未返回有效的 WebSocket 地址",
          )
        })?;
      Ok(EdgeTailSession {
        id,
        url,
        expires_at: str_of(&resp["result"]["expires_at"]),
      })
    })
  }

  fn stop_worker_tail<'a>(
    &'a self,
    name: &'a str,
    tail_id: &'a str,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      match self
        .client
        .call(
          Method::DELETE,
          &format!(
            "/accounts/{}/workers/scripts/{}/tails/{}",
            segment(&account)?,
            segment(name)?,
            segment(tail_id)?
          ),
          None,
        )
        .await
      {
        Ok(_) => Ok(()),
        Err(e) if CloudflareClient::is_not_found(&e) => Ok(()),
        Err(e) => Err(e),
      }
    })
  }

  fn sync_worker_crons<'a>(
    &'a self,
    name: &'a str,
    crons: &'a [String],
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let account = self.account().await?;
      let body = worker_crons_body(crons);
      self
        .client
        .call(
          Method::PUT,
          &format!(
            "/accounts/{}/workers/scripts/{}/schedules",
            segment(&account)?,
            segment(name)?
          ),
          Some(&body),
        )
        .await?;
      Ok(())
    })
  }

  fn workers_daily_usage<'a>(
    &'a self,
    since_utc: &'a str,
    until_utc: &'a str,
  ) -> BoxFut<'a, EdgeAccountUsage> {
    Box::pin(async move {
      let account = self.account().await?;
      const QUERY: &str = r#"
        query($accountTag: String!, $since: Time!, $until: Time!) {
          viewer {
            accounts(filter: { accountTag: $accountTag }) {
              workersInvocationsAdaptive(
                limit: 1000
                filter: { datetime_geq: $since, datetime_lt: $until }
              ) {
                sum { requests errors subrequests }
                dimensions { scriptName }
              }
            }
          }
        }
      "#;
      let data = self
        .client
        .graphql(
          QUERY,
          json!({
            "accountTag": account,
            "since": since_utc,
            "until": until_utc,
          }),
        )
        .await?;
      parse_workers_daily_usage(&data)
    })
  }

  fn domain_dns(
    &self,
    kind: EdgeKind,
    project: &EdgeProject,
  ) -> Option<DnsRecordSpec> {
    match kind {
      EdgeKind::Worker => None,
      EdgeKind::Pages => Some(DnsRecordSpec {
        record_type: DnsRecordType::CNAME,
        content: project
          .subdomain
          .clone()
          .unwrap_or_else(|| format!("{}.pages.dev", project.name)),
        ttl: 1,
        proxied: true,
        priority: None,
        weight: None,
        port: None,
      }),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn splits_module_script_out_of_multipart() {
    let body = "--b1\r\nContent-Disposition: form-data; name=\"index.js\"; filename=\"index.js\"\r\nContent-Type: application/javascript+module\r\n\r\nexport default {}\n\r\n--b1--\r\n";
    assert_eq!(
      split_script(body).unwrap(),
      ("index.js".to_string(), "export default {}\n".to_string())
    );
    assert_eq!(
      split_script("addEventListener()").unwrap().1,
      "addEventListener()"
    );
    let two = "--b\r\nA: x\r\n\r\na\r\n--b\r\nA: y\r\n\r\nb\r\n--b--";
    assert!(split_script(two).is_err());
  }

  #[test]
  fn upload_keeps_existing_settings_and_bindings() {
    let script = WorkerScript {
      filename: "worker.js".into(),
      content: "export default {}".into(),
      modules: true,
    };
    let settings = json!({
      "compatibility_date": "2024-05-01",
      "compatibility_flags": ["nodejs_compat"],
      "bindings": [
        { "type": "secret_text", "name": "A" },
        { "type": "kv_namespace", "name": "B" },
        { "type": "secret_text", "name": "C" },
      ],
    });
    assert_eq!(
      upload_metadata(&script, Some(&settings)),
      json!({
        "main_module": "worker.js",
        "compatibility_date": "2024-05-01",
        "compatibility_flags": ["nodejs_compat"],
        "keep_bindings": ["kv_namespace", "secret_text"],
      })
    );
    let with_assets = json!({
      "compatibility_date": "2025-01-01",
      "bindings": [{ "type": "assets", "name": "ASSETS" }, { "type": "d1", "name": "DB" }],
    });
    let meta = upload_metadata(&script, Some(&with_assets));
    assert_eq!(meta["keep_assets"], json!(true));
    assert_eq!(meta["keep_bindings"], json!(["assets", "d1"]));
    let old = WorkerScript {
      modules: false,
      ..script
    };
    assert_eq!(
      upload_metadata(&old, None),
      json!({ "body_part": "script", "compatibility_date": DEFAULT_COMPAT_DATE })
    );
  }
}

#[cfg(test)]
#[test]
fn worker_deployment_index_tracks_all_traffic_history() {
  let d = json!([
    {"created_on":"t1", "versions":[{"version_id":"v1"}]},
    {"created_on":"t3", "versions":[{"version_id":"v3", "percentage":50}, {"version_id":"v4", "percentage":50}, {"version_id":"v2", "percentage":0}]},
    {"created_on":"t2", "versions":[{"version_id":"v3", "percentage":100}]}
  ]);
  let (active, last, percentages) =
    worker_deployment_index(d.as_array().unwrap());
  assert_eq!(active, ["v3", "v4"]);
  assert_eq!(last["v1"], "t1");
  assert_eq!(last["v3"], "t3");
  assert!(!last.contains_key("v2"));
  assert_eq!(percentages.get("v3"), Some(&50.0));
  assert_eq!(percentages.get("v4"), Some(&50.0));
  assert!(!percentages.contains_key("v2"));
}

#[cfg(test)]
#[test]
fn pages_history_counts_only_served_production_deployments() {
  let mut deployment = json!({
    "id":"p1","created_on":"t1","latest_stage":{"status":"failure"}
  });
  assert!(
    pages_version(&deployment, None)
      .unwrap()
      .last_deployed_at
      .is_none()
  );
  assert!(
    pages_version(&deployment, Some("p1"))
      .unwrap()
      .last_deployed_at
      .is_some()
  );
  deployment["latest_stage"]["status"] = json!("success");
  assert!(
    pages_version(&deployment, None)
      .unwrap()
      .last_deployed_at
      .is_some()
  );
  deployment["is_skipped"] = json!(true);
  assert!(
    pages_version(&deployment, None)
      .unwrap()
      .last_deployed_at
      .is_none()
  );
}

#[cfg(test)]
#[test]
fn worker_env_sync_and_pages_env_patch_preserve_unmanaged() {
  let settings = json!({
    "bindings": [
      { "type": "kv_namespace", "name": "KV", "namespace_id": "ns1" },
      { "type": "plain_text", "name": "DASHBOARD_VAR", "text": "keep-me" },
      { "type": "plain_text", "name": "OLD_WHARF", "text": "old" },
      { "type": "secret_text", "name": "DASHBOARD_SECRET" },
    ]
  });
  let vars = vec![
    EdgeEnvVar {
      name: "MODE".into(),
      value: "prod".into(),
      secret: false,
    },
    EdgeEnvVar {
      name: "API_TOKEN".into(),
      value: "tok-123".into(),
      secret: true,
    },
  ];
  let patch = worker_env_patch(
    Some(&settings),
    &vars,
    &["OLD_WHARF".to_string()],
  )
  .unwrap();
  assert_eq!(patch["keep_bindings"], json!(["secret_text"]));
  let bindings = patch["bindings"].as_array().unwrap();
  assert!(bindings.iter().any(|b| b["name"] == "KV"));
  assert!(bindings.iter().any(|b| b["name"] == "DASHBOARD_VAR"));
  assert!(!bindings.iter().any(|b| b["name"] == "OLD_WHARF"));
  assert!(
    bindings
      .iter()
      .any(|b| b["name"] == "MODE" && b["text"] == "prod")
  );
  assert!(!bindings.iter().any(|b| b["name"] == "API_TOKEN"));

  // 仅更新加密 secret 且未触碰明文绑定时无需 PATCH /settings
  let secret_only = vec![EdgeEnvVar {
    name: "API_TOKEN".into(),
    value: "tok-456".into(),
    secret: true,
  }];
  assert!(
    worker_env_patch(Some(&settings), &secret_only, &[]).is_none()
  );

  // Pages 同时更新 production 与 preview，移除键写 null
  let pages =
    pages_env_patch(&vars, &["OLD_WHARF".to_string()]).unwrap();
  for env in ["production", "preview"] {
    let ev = &pages["deployment_configs"][env]["env_vars"];
    assert_eq!(ev["OLD_WHARF"], Value::Null);
    assert_eq!(
      ev["MODE"],
      json!({"type": "plain_text", "value": "prod"})
    );
    assert_eq!(
      ev["API_TOKEN"],
      json!({"type": "secret_text", "value": "tok-123"})
    );
  }
}

#[cfg(test)]
#[test]
fn worker_route_host_extracts_wildcard_and_plain_hosts() {
  assert_eq!(
    route_host("example.test/api/*").unwrap(),
    "example.test"
  );
  assert_eq!(
    route_host("*.sub.example.test/v1/*").unwrap(),
    "sub.example.test"
  );
  assert!(route_host("https://example.test/api/*").is_err());
  assert!(route_host("example.test").is_err());
  assert!(route_host("example.test/api?x=1").is_err());
  assert!(route_host("localhost/api/*").is_err());
}

#[cfg(test)]
#[test]
fn pages_preview_versions_and_worker_split_percentages() {
  let preview = json!({
    "id": "dep-preview-1",
    "created_on": "2026-11-30T00:00:00Z",
    "environment": "preview",
    "url": "https://feat-1.site.pages.dev",
    "latest_stage": {"status": "success"},
    "deployment_trigger": {
      "type": "ad_hoc",
      "metadata": {"branch": "feat-1", "commit_message": "preview build"}
    }
  });
  let v = pages_version(&preview, Some("dep-prod-1")).unwrap();
  assert!(!v.active);
  assert_eq!(v.env.as_deref(), Some("preview"));
  assert_eq!(v.branch.as_deref(), Some("feat-1"));
  assert_eq!(v.url.as_deref(), Some("https://feat-1.site.pages.dev"));
}

#[cfg(test)]
#[test]
fn worker_tail_filter_body_maps_outcome_method_and_search() {
  assert_eq!(tail_start_body(&EdgeTailFilter::default()), json!({}));
  let body = tail_start_body(&EdgeTailFilter {
    status: Some("error".into()),
    method: Some("post".into()),
    search: Some("timeout".into()),
  });
  let filters = body["filters"].as_array().unwrap();
  assert_eq!(filters.len(), 3);
  assert!(
    filters[0]["outcome"]
      .as_array()
      .unwrap()
      .iter()
      .any(|v| v == "exception")
  );
  assert_eq!(filters[1], json!({ "method": ["POST"] }));
  assert_eq!(filters[2], json!({ "query": "timeout" }));
}

#[cfg(test)]
#[test]
fn worker_crons_body_builds_schedule_entries() {
  assert_eq!(worker_crons_body(&[]), json!([]));
  assert_eq!(
    worker_crons_body(&["*/5 * * * *".into(), "0 3 * * *".into()]),
    json!([
      { "cron": "*/5 * * * *" },
      { "cron": "0 3 * * *" },
    ])
  );
}

#[cfg(test)]
#[test]
fn workers_daily_usage_aggregates_scripts_and_totals() {
  let data = json!({
    "viewer": {
      "accounts": [{
        "workersInvocationsAdaptive": [
          {
            "sum": { "requests": 50000, "errors": 12, "subrequests": 3000 },
            "dimensions": { "scriptName": "api" }
          },
          {
            "sum": { "requests": 25000, "errors": 3, "subrequests": 1000 },
            "dimensions": { "scriptName": "api" }
          },
          {
            "sum": { "requests": 10000, "errors": 0, "subrequests": 500 },
            "dimensions": { "scriptName": "web" }
          }
        ]
      }]
    }
  });
  let usage = parse_workers_daily_usage(&data).unwrap();
  assert_eq!(usage.total_requests, 85_000);
  assert_eq!(usage.total_errors, 15);
  assert_eq!(usage.total_subrequests, 4_500);
  assert_eq!(usage.by_script["api"].requests, 75_000);
  assert_eq!(usage.by_script["api"].errors, 15);
  assert_eq!(usage.by_script["web"].requests, 10_000);
  assert!(parse_workers_daily_usage(&json!({})).is_err());
}
