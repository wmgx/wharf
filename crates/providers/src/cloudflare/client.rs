//! Thin Cloudflare v4 HTTP client.
//!
//! - 25s timeout, redirects disabled.
//! - Only GET is retried (429 / 5xx, honoring `Retry-After`, max 10s).
//!   Mutations are never replayed: the next plan observes the real state.
//! - Provider response bodies and the token never appear in errors.
//! - No `Debug` impl, the token must not leak through formatting.

use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::Value;

use crate::error::{ProviderError, code, redact};

type Result<T> = std::result::Result<T, ProviderError>;

pub struct CloudflareClient {
  client: crate::http::Http,
  token: String,
  #[cfg(test)]
  base_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Zone {
  pub id: String,
  pub name: String,
}

/// `errors[].message` of a Cloudflare JSON body, shortened.
fn cf_errors_value(data: &Value) -> Option<String> {
  let messages: Vec<String> = data["errors"]
    .as_array()?
    .iter()
    .filter_map(|e| {
      let msg = e["message"].as_str()?;
      Some(match e["code"].as_i64() {
        Some(c) => format!("{msg} [{c}]"),
        None => msg.to_string(),
      })
    })
    .collect();
  if messages.is_empty() {
    return None;
  }
  let joined = messages.join("；");
  Some(joined.chars().take(400).collect())
}

/// `errors[].message` of a Cloudflare error body, shortened.
fn cf_errors(body: &str) -> Option<String> {
  let data: Value = serde_json::from_str(body).ok()?;
  cf_errors_value(&data)
}

fn escape_multipart_param(value: &str) -> String {
  let mut out = String::with_capacity(value.len());
  for ch in value.chars() {
    match ch {
      '\r' | '\n' | '\0' => {}
      '\\' => out.push_str("\\\\"),
      '"' => out.push_str("\\\""),
      _ => out.push(ch),
    }
  }
  out
}

fn sanitize_header_value(value: &str) -> String {
  value
    .chars()
    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
    .collect()
}

fn build_multipart_body(
  parts: &[(&str, &str, &str, &[u8])],
) -> (String, Vec<u8>) {
  // 边界取所有分片元信息与内容的哈希，不会和内容本身冲突。
  let boundary = {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for (name, filename, content_type, data) in parts {
      h.update(name.as_bytes());
      h.update([0]);
      h.update(filename.as_bytes());
      h.update([0]);
      h.update(content_type.as_bytes());
      h.update([0]);
      h.update(data);
    }
    format!("wharf-{}", &hex::encode(h.finalize())[..32])
  };
  let cap: usize = parts
    .iter()
    .map(|(n, f, ct, d)| n.len() + f.len() + ct.len() + d.len() + 128)
    .sum::<usize>()
    + boundary.len()
    + 16;
  let mut body = Vec::with_capacity(cap);
  for (name, filename, content_type, data) in parts {
    let name = escape_multipart_param(name);
    let filename = escape_multipart_param(filename);
    let content_type = sanitize_header_value(content_type);
    body.extend_from_slice(
      format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
      )
      .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(b"\r\n");
  }
  body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
  (boundary, body)
}

fn retry_delay(
  attempt: u32,
  headers: Option<&reqwest::header::HeaderMap>,
) -> Duration {
  let secs = headers
    .and_then(|h| h.get("retry-after"))
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.parse::<u64>().ok())
    .unwrap_or(1 << attempt)
    .min(10);
  Duration::from_secs(secs)
}

fn page_done(
  data: &Value,
  page: u64,
  items_len: usize,
  default_per_page: usize,
) -> bool {
  if items_len == 0 {
    return true;
  }
  if let Some(total_pages) =
    data["result_info"]["total_pages"].as_u64()
  {
    return page >= total_pages;
  }
  let per_page = data["result_info"]["per_page"]
    .as_u64()
    .filter(|&n| n > 0)
    .map_or(default_per_page, |n| n as usize);
  items_len < per_page
}

fn malformed(detail: &str) -> ProviderError {
  ProviderError::new(
    code::PROVIDER_RESPONSE,
    "Cloudflare 返回的内容无法解析",
  )
  .with_detail(detail)
}

/// Provider identifiers are interpolated into URL paths.
pub fn segment(value: &str) -> Result<&str> {
  if value.is_empty()
    || !value
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
  {
    return Err(ProviderError::invalid("Cloudflare 对象 id 不合法"));
  }
  Ok(value)
}

impl CloudflareClient {
  pub fn new(token: &str) -> Result<Self> {
    if token.is_empty() {
      return Err(ProviderError::new(
        code::AUTH_FAILED,
        "账号 token 为空",
      ));
    }
    let client = crate::http::Http::new(Duration::from_secs(25))
      .map_err(|e| {
        ProviderError::internal(redact(&e.to_string(), token))
      })?;
    Ok(Self {
      client,
      token: token.to_string(),
      #[cfg(test)]
      base_url: None,
    })
  }

  fn endpoint(&self, path: &str) -> String {
    #[cfg(test)]
    if let Some(base) = &self.base_url {
      return format!("{base}{path}");
    }
    format!("https://api.cloudflare.com/client/v4{path}")
  }

  fn rejected_success_false(
    &self,
    method: &Method,
    path: &str,
    data: &Value,
  ) -> ProviderError {
    let reason = cf_errors_value(data)
      .map(|r| format!("（Cloudflare：{}）", redact(&r, &self.token)))
      .unwrap_or_default();
    ProviderError::new(
      code::PROVIDER_REJECTED,
      format!("Cloudflare 拒绝了这个操作{reason}"),
    )
    .with_detail(format!("success=false on {method} {path}"))
  }

  async fn request(
    &self,
    method: Method,
    path: &str,
    body: Option<&Value>,
  ) -> Result<Value> {
    let mut attempt = 0u32;
    loop {
      let response = match self
        .client
        .send(|c| {
          let req = c
            .request(method.clone(), self.endpoint(path))
            .bearer_auth(&self.token);
          match body {
            Some(body) => req.json(body),
            None => req,
          }
        })
        .await
      {
        Ok(resp) => resp,
        Err(_) if method == Method::GET && attempt < 2 => {
          let delay = retry_delay(attempt, None);
          attempt += 1;
          tokio::time::sleep(delay).await;
          continue;
        }
        Err(e) => return Err(self.send_error(e)),
      };
      let status = response.status();
      if method == Method::GET
        && attempt < 2
        && (status == StatusCode::TOO_MANY_REQUESTS
          || status.is_server_error())
      {
        let delay = retry_delay(attempt, Some(response.headers()));
        attempt += 1;
        tokio::time::sleep(delay).await;
        continue;
      }
      if !status.is_success() {
        return Err(
          self.http_error(status, &method, path, response).await,
        );
      }
      let text = match response.text().await {
        Ok(text) => text,
        Err(_) if method == Method::GET && attempt < 2 => {
          let delay = retry_delay(attempt, None);
          attempt += 1;
          tokio::time::sleep(delay).await;
          continue;
        }
        Err(e) => {
          return Err(malformed(&e.without_url().to_string()));
        }
      };
      // 有的删除接口（例如 Workers 自定义域名）成功时返回空内容。
      if text.trim().is_empty() && method == Method::DELETE {
        return Ok(Value::Null);
      }
      let data: Value = serde_json::from_str(&text)
        .map_err(|e| malformed(&e.to_string()))?;
      if data["success"] != true {
        return Err(
          self.rejected_success_false(&method, path, &data),
        );
      }
      return Ok(data);
    }
  }

  /// Map a non-2xx response. Cloudflare's own error messages (eg. a
  /// script syntax error) are appended: they never contain the token.
  async fn http_error(
    &self,
    status: StatusCode,
    method: &Method,
    path: &str,
    response: reqwest::Response,
  ) -> ProviderError {
    let detail =
      format!("HTTP {} on {method} {path}", status.as_u16());
    let body = response.text().await.unwrap_or_default();
    let reason = cf_errors(&body)
      .map(|r| format!("（Cloudflare：{}）", redact(&r, &self.token)))
      .unwrap_or_default();
    match status.as_u16() {
      401 | 403 => ProviderError::new(
        code::AUTH_FAILED,
        format!(
          "Cloudflare 拒绝了这个 token（无效或权限不够）{reason}"
        ),
      ),
      404 => ProviderError::new(
        code::PROVIDER_REJECTED,
        format!("Cloudflare 上找不到这个对象{reason}"),
      ),
      429 => ProviderError::new(
        code::RATE_LIMITED,
        "Cloudflare 请求太频繁，被限流",
      )
      .retryable(),
      500..=599 => ProviderError::new(
        code::PROVIDER_UNAVAILABLE,
        format!("Cloudflare 暂时不可用{reason}"),
      )
      .retryable(),
      _ => ProviderError::new(
        code::PROVIDER_REJECTED,
        format!("Cloudflare 拒绝了这个请求{reason}"),
      ),
    }
    .with_detail(detail)
  }

  fn send_error(&self, e: reqwest::Error) -> ProviderError {
    let timed_out = e.is_timeout();
    let detail = redact(&e.without_url().to_string(), &self.token);
    if timed_out {
      ProviderError::new(code::TIMEOUT, "请求 Cloudflare 超时")
        .retryable()
        .with_detail(detail)
    } else {
      ProviderError::new(
        code::PROVIDER_UNAVAILABLE,
        "连不上 Cloudflare",
      )
      .retryable()
      .with_detail(detail)
    }
  }

  /// GET a non-JSON body (eg. a Worker script).
  pub async fn get_text(&self, path: &str) -> Result<String> {
    let mut attempt = 0u32;
    loop {
      let response = match self
        .client
        .send(|c| c.get(self.endpoint(path)).bearer_auth(&self.token))
        .await
      {
        Ok(resp) => resp,
        Err(_) if attempt < 2 => {
          let delay = retry_delay(attempt, None);
          attempt += 1;
          tokio::time::sleep(delay).await;
          continue;
        }
        Err(e) => return Err(self.send_error(e)),
      };
      let status = response.status();
      if attempt < 2
        && (status == StatusCode::TOO_MANY_REQUESTS
          || status.is_server_error())
      {
        let delay = retry_delay(attempt, Some(response.headers()));
        attempt += 1;
        tokio::time::sleep(delay).await;
        continue;
      }
      if !status.is_success() {
        return Err(
          self.http_error(status, &Method::GET, path, response).await,
        );
      }
      match response.text().await {
        Ok(text) => return Ok(text),
        Err(_) if attempt < 2 => {
          let delay = retry_delay(attempt, None);
          attempt += 1;
          tokio::time::sleep(delay).await;
        }
        Err(e) => {
          return Err(malformed(&e.without_url().to_string()));
        }
      }
    }
  }

  /// `multipart/form-data` upload. Parts: (name, filename, content type, body).
  pub async fn send_multipart(
    &self,
    method: Method,
    path: &str,
    parts: &[(&str, &str, &str, &[u8])],
  ) -> Result<Value> {
    let (boundary, body) = build_multipart_body(parts);
    let url = self.endpoint(path);
    let req_method = method.clone();
    let content_type =
      format!("multipart/form-data; boundary={boundary}");
    let response = self
      .client
      .send(move |c| {
        c.request(req_method, url)
          .bearer_auth(&self.token)
          .header("content-type", content_type)
          .timeout(Duration::from_secs(120))
          .body(body)
      })
      .await
      .map_err(|e| self.send_error(e))?;
    let status = response.status();
    if !status.is_success() {
      return Err(
        self.http_error(status, &method, path, response).await,
      );
    }
    let data: Value = response
      .json()
      .await
      .map_err(|e| malformed(&e.without_url().to_string()))?;
    if data["success"] != true {
      return Err(self.rejected_success_false(&method, path, &data));
    }
    Ok(data)
  }

  /// JSON request for the edge module (same rules as the others).
  pub async fn call(
    &self,
    method: Method,
    path: &str,
    body: Option<&Value>,
  ) -> Result<Value> {
    self.request(method, path, body).await
  }

  /// Cloudflare GraphQL Analytics API (`POST /graphql`, returns `data` without `success: true`).
  pub async fn graphql(
    &self,
    query: &str,
    variables: Value,
  ) -> Result<Value> {
    let payload = serde_json::json!({
      "query": query,
      "variables": variables,
    });
    let response = self
      .client
      .send(|c| {
        c.post(self.endpoint("/graphql"))
          .bearer_auth(&self.token)
          .json(&payload)
      })
      .await
      .map_err(|e| self.send_error(e))?;
    let status = response.status();
    if !status.is_success() {
      return Err(
        self
          .http_error(status, &Method::POST, "/graphql", response)
          .await,
      );
    }
    let text = response
      .text()
      .await
      .map_err(|e| malformed(&e.without_url().to_string()))?;
    let data: Value = serde_json::from_str(&text)
      .map_err(|e| malformed(&e.to_string()))?;
    if let Some(reason) = cf_errors(&text) {
      let clean = redact(&reason, &self.token);
      let lc = clean.to_ascii_lowercase();
      let err_code = if lc.contains("not authorized")
        || lc.contains("authentication")
        || lc.contains("permission")
        || lc.contains("forbidden")
      {
        code::AUTH_FAILED
      } else {
        code::PROVIDER_REJECTED
      };
      return Err(
        ProviderError::new(
          err_code,
          format!("Cloudflare GraphQL 查询失败（{clean}）"),
        )
        .with_detail("errors on POST /graphql"),
      );
    }
    Ok(data["data"].clone())
  }

  /// True if the error is a provider 404 (`GET` of a missing object).
  pub fn is_not_found(error: &ProviderError) -> bool {
    error.is_not_found()
  }

  /// All zones the token can access.
  pub async fn list_zones(&self) -> Result<Vec<Zone>> {
    let mut zones = Vec::new();
    let mut prev_page: Option<Vec<Value>> = None;
    for page in 1..=200 {
      let data = self
        .request(
          Method::GET,
          &format!("/zones?per_page=50&page={page}"),
          None,
        )
        .await?;
      let items = data["result"]
        .as_array()
        .ok_or_else(|| malformed("zones result is not an array"))?;
      if data["result_info"]["total_pages"].as_u64().is_none()
        && prev_page.as_deref() == Some(items.as_slice())
      {
        return Ok(zones);
      }
      for item in items {
        if let (Some(id), Some(name)) =
          (item["id"].as_str(), item["name"].as_str())
        {
          zones.push(Zone {
            id: id.to_string(),
            name: name.to_ascii_lowercase(),
          });
        }
      }
      if page_done(&data, page, items.len(), 50) {
        return Ok(zones);
      }
      prev_page = Some(items.clone());
    }
    Err(
      ProviderError::new(
        code::PROVIDER_RESPONSE,
        "zone 太多，超过分页上限",
      )
      .with_detail("more than 200 pages of zones"),
    )
  }

  /// DNS records named exactly `hostname`.
  pub async fn list_dns(
    &self,
    zone: &str,
    hostname: &str,
  ) -> Result<Vec<Value>> {
    let zone = segment(zone)?;
    let mut records = Vec::new();
    let mut prev_page: Option<Vec<Value>> = None;
    for page in 1..=1000 {
      let data = self
        .request(
          Method::GET,
          &format!(
            "/zones/{zone}/dns_records?name={}&page={page}&per_page=100",
            urlencoding::encode(hostname)
          ),
          None,
        )
        .await?;
      let items = data["result"]
        .as_array()
        .ok_or_else(|| malformed("dns result is not an array"))?;
      if data["result_info"]["total_pages"].as_u64().is_none()
        && prev_page.as_deref() == Some(items.as_slice())
      {
        return Ok(records);
      }
      // Enforce exact host matching locally even if provider filtering changes.
      records.extend(
        items
          .iter()
          .filter(|record| {
            record["name"].as_str().is_some_and(|name| {
              name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(hostname.trim_end_matches('.'))
            })
          })
          .cloned(),
      );
      if page_done(&data, page, items.len(), 100) {
        return Ok(records);
      }
      prev_page = Some(items.clone());
    }
    Err(
      ProviderError::new(
        code::PROVIDER_RESPONSE,
        "DNS pagination limit exceeded",
      )
      .with_detail("more than 1000 pages of dns records"),
    )
  }

  /// 分页列出整个 zone 的全部 DNS 记录。
  pub async fn list_zone_dns(
    &self,
    zone: &str,
  ) -> Result<Vec<Value>> {
    let zone = segment(zone)?;
    let mut records = Vec::new();
    let mut prev_page: Option<Vec<Value>> = None;
    for page in 1..=200 {
      let data = self
        .request(
          Method::GET,
          &format!(
            "/zones/{zone}/dns_records?page={page}&per_page=100"
          ),
          None,
        )
        .await?;
      let items = data["result"]
        .as_array()
        .ok_or_else(|| malformed("dns result is not an array"))?;
      if data["result_info"]["total_pages"].as_u64().is_none()
        && prev_page.as_deref() == Some(items.as_slice())
      {
        return Ok(records);
      }
      records.extend(items.iter().cloned());
      if page_done(&data, page, items.len(), 100) {
        return Ok(records);
      }
      prev_page = Some(items.clone());
    }
    Err(
      ProviderError::new(
        code::PROVIDER_RESPONSE,
        "DNS pagination limit exceeded",
      )
      .with_detail("more than 200 pages of zone dns records"),
    )
  }

  /// `None` if the record doesn't exist.
  pub async fn get_dns(
    &self,
    zone: &str,
    id: &str,
  ) -> Result<Option<Value>> {
    let path = format!(
      "/zones/{}/dns_records/{}",
      segment(zone)?,
      segment(id)?
    );
    match self.request(Method::GET, &path, None).await {
      Ok(data) => Ok(Some(data["result"].clone())),
      Err(e) if Self::is_not_found(&e) => Ok(None),
      Err(e) => Err(e),
    }
  }

  pub async fn create_dns(
    &self,
    zone: &str,
    body: &Value,
  ) -> Result<Value> {
    let path = format!("/zones/{}/dns_records", segment(zone)?);
    Ok(
      self.request(Method::POST, &path, Some(body)).await?["result"]
        .clone(),
    )
  }

  /// PATCH only changes the given fields, so unmanaged fields survive.
  pub async fn patch_dns(
    &self,
    zone: &str,
    id: &str,
    body: &Value,
  ) -> Result<Value> {
    let path = format!(
      "/zones/{}/dns_records/{}",
      segment(zone)?,
      segment(id)?
    );
    Ok(
      self.request(Method::PATCH, &path, Some(body)).await?["result"]
        .clone(),
    )
  }

  pub async fn delete_dns(&self, zone: &str, id: &str) -> Result<()> {
    let path = format!(
      "/zones/{}/dns_records/{}",
      segment(zone)?,
      segment(id)?
    );
    self.request(Method::DELETE, &path, None).await?;
    Ok(())
  }

  pub async fn list_pages(
    &self,
    path: &str,
    what: &str,
  ) -> Result<Vec<Value>> {
    self.list_pages_inner(path, None, what).await
  }

  /// 分页读取 `result.<field>` 数组（例如 Workers versions 的 `result.items`）。
  pub async fn list_pages_field(
    &self,
    path: &str,
    field: &str,
    what: &str,
  ) -> Result<Vec<Value>> {
    self.list_pages_inner(path, Some(field), what).await
  }

  /// 分页读取 `result.<field>` 数组；对象不存在（404）返回 `Ok(None)`。
  pub async fn list_pages_field_opt(
    &self,
    path: &str,
    field: &str,
    what: &str,
  ) -> Result<Option<Vec<Value>>> {
    match self.list_pages_inner(path, Some(field), what).await {
      Ok(list) => Ok(Some(list)),
      Err(e) if Self::is_not_found(&e) => Ok(None),
      Err(e) => Err(e),
    }
  }

  async fn list_pages_inner(
    &self,
    path: &str,
    field: Option<&str>,
    what: &str,
  ) -> Result<Vec<Value>> {
    let sep = if path.contains('?') { '&' } else { '?' };
    // Pages 接口每页超过上限会直接报 Invalid list options，官方 wrangler 用 10。
    let per_page = if path.contains("/pages/projects") {
      10
    } else {
      50
    };
    let mut all = Vec::new();
    let mut prev_page: Option<Vec<Value>> = None;
    for page in 1..=200 {
      let data = self
        .request(
          Method::GET,
          &format!("{path}{sep}per_page={per_page}&page={page}"),
          None,
        )
        .await?;
      let items = match field {
        Some(f) => data["result"][f].as_array(),
        None => data["result"].as_array(),
      }
      .ok_or_else(|| {
        malformed(&format!("{what} result is not an array"))
      })?;
      if data["result_info"]["total_pages"].as_u64().is_none()
        && prev_page.as_deref() == Some(items.as_slice())
      {
        return Ok(all);
      }
      all.extend(items.iter().cloned());
      if page_done(&data, page, items.len(), per_page) {
        return Ok(all);
      }
      prev_page = Some(items.clone());
    }
    Err(
      ProviderError::new(
        code::PROVIDER_RESPONSE,
        "数量太多，超过分页上限",
      )
      .with_detail(format!("more than 200 pages of {what}")),
    )
  }

  /// token 能访问的账户 `(id, name)`。token 没有账户读取权限时 `/accounts`
  /// 返回空，所以再从可见 zone 的所属账户推出来。
  pub async fn list_accounts(&self) -> Result<Vec<(String, String)>> {
    let listed = self.list_pages("/accounts", "accounts").await;
    let zones = self.list_pages("/zones", "zones").await;
    let mut accounts: Vec<(String, String)> = Vec::new();
    let mut add = |a: &Value| {
      let Some(id) = a["id"].as_str() else { return };
      if !accounts.iter().any(|(existing, _)| existing == id) {
        accounts.push((
          id.to_string(),
          a["name"].as_str().unwrap_or_default().to_string(),
        ));
      }
    };
    if let Ok(listed) = &listed {
      listed.iter().for_each(&mut add);
    }
    if let Ok(zones) = &zones {
      zones.iter().for_each(|z| add(&z["account"]));
    }
    match (accounts.is_empty(), listed, zones) {
      (false, _, _) => Ok(accounts),
      (true, Err(e), _) | (true, _, Err(e)) => Err(e),
      (true, Ok(_), Ok(_)) => Ok(accounts),
    }
  }

  /// token 只能看到一个账户时用它（隧道、Workers 都建在账户下）。
  /// `permission`：看不到账户时提示需要的权限。
  pub async fn single_account(
    &self,
    permission: &str,
  ) -> Result<String> {
    let mut accounts = self.list_accounts().await?;
    match accounts.len() {
      1 => Ok(accounts.remove(0).0),
      0 => Err(ProviderError::invalid(format!(
        "这个 token 看不到任何 Cloudflare 账户。需要的权限：{permission}"
      ))),
      _ => Err(ProviderError::invalid(format!(
        "这个 token 能看到多个 Cloudflare 账户（{}），请换一个只属于一个账户的 token",
        accounts
          .iter()
          .map(|(_, n)| n.as_str())
          .collect::<Vec<_>>()
          .join("、")
      ))),
    }
  }

  /// 账户里没删除的隧道（原始对象）。
  pub async fn list_tunnels(
    &self,
    account: &str,
  ) -> Result<Vec<Value>> {
    self
      .list_pages(
        &format!(
          "/accounts/{}/cfd_tunnel?is_deleted=false",
          segment(account)?
        ),
        "tunnels",
      )
      .await
  }

  pub async fn get_tunnel_config(
    &self,
    account: &str,
    tunnel: &str,
  ) -> Result<Option<Value>> {
    let path = format!(
      "/accounts/{}/cfd_tunnel/{}/configurations",
      segment(account)?,
      segment(tunnel)?
    );
    match self.request(Method::GET, &path, None).await {
      Ok(data) => Ok(Some(data["result"]["config"].clone())),
      Err(e) if Self::is_not_found(&e) => Ok(None),
      Err(e) => Err(e),
    }
  }

  pub async fn put_tunnel_config(
    &self,
    account: &str,
    tunnel: &str,
    config: &Value,
  ) -> Result<()> {
    let path = format!(
      "/accounts/{}/cfd_tunnel/{}/configurations",
      segment(account)?,
      segment(tunnel)?
    );
    self
      .request(
        Method::PUT,
        &path,
        Some(&serde_json::json!({ "config": config })),
      )
      .await?;
    Ok(())
  }

  /// 创建由 Cloudflare 远程管理配置的隧道，返回 id。
  pub async fn create_tunnel(
    &self,
    account: &str,
    name: &str,
  ) -> Result<String> {
    let path = format!("/accounts/{}/cfd_tunnel", segment(account)?);
    let data = self
      .request(
        Method::POST,
        &path,
        Some(&serde_json::json!({
          "name": name,
          "config_src": "cloudflare",
        })),
      )
      .await?;
    data["result"]["id"]
      .as_str()
      .map(str::to_string)
      .ok_or_else(|| malformed("created tunnel has no id"))
  }

  /// 连接器的 token。不要打印返回值。
  pub async fn tunnel_token(
    &self,
    account: &str,
    tunnel: &str,
  ) -> Result<String> {
    let path = format!(
      "/accounts/{}/cfd_tunnel/{}/token",
      segment(account)?,
      segment(tunnel)?
    );
    let data = self.request(Method::GET, &path, None).await?;
    data["result"]
      .as_str()
      .filter(|t| !t.is_empty())
      .map(str::to_string)
      .ok_or_else(|| malformed("tunnel token is not a string"))
  }

  /// 隧道状态：healthy / degraded / down / inactive。
  pub async fn tunnel_status(
    &self,
    account: &str,
    tunnel: &str,
  ) -> Result<String> {
    let path = format!(
      "/accounts/{}/cfd_tunnel/{}",
      segment(account)?,
      segment(tunnel)?
    );
    let data = self.request(Method::GET, &path, None).await?;
    Ok(
      data["result"]["status"]
        .as_str()
        .unwrap_or("inactive")
        .to_string(),
    )
  }

  /// 先清掉已经不在的连接器留下的连接，再删除隧道。隧道不存在也算成功。
  pub async fn delete_tunnel(
    &self,
    account: &str,
    tunnel: &str,
  ) -> Result<()> {
    let base = format!(
      "/accounts/{}/cfd_tunnel/{}",
      segment(account)?,
      segment(tunnel)?
    );
    for path in [format!("{base}/connections"), base] {
      match self.request(Method::DELETE, &path, None).await {
        Ok(_) => {}
        Err(e) if Self::is_not_found(&e) => {}
        Err(e) => return Err(e),
      }
    }
    Ok(())
  }

  /// 向 Cloudflare Origin CA 申请源站证书（`POST /certificates`）。
  /// `origin_ca_key` 存在时走 `X-Auth-User-Service-Key` 认证，否则回退账号 Bearer token。
  pub async fn create_origin_cert(
    &self,
    origin_ca_key: Option<&str>,
    csr: &str,
    hostnames: &[String],
    requested_validity: u32,
  ) -> Result<crate::OriginCertResult> {
    if !crate::ORIGIN_CERT_VALIDITY_DAYS.contains(&requested_validity)
    {
      return Err(ProviderError::invalid(format!(
        "Cloudflare Origin CA 有效期只支持 7、30、90、365、730、1095 或 5475 天，收到 {requested_validity}"
      )));
    }
    if hostnames.is_empty() || csr.trim().is_empty() {
      return Err(ProviderError::invalid(
        "签发 Origin CA 证书需要非空域名列表和 CSR",
      ));
    }
    let ca_key =
      origin_ca_key.map(str::trim).filter(|k| !k.is_empty());
    let body = serde_json::json!({
      "csr": csr,
      "hostnames": hostnames,
      "request_type": "origin-ecc",
      "requested_validity": requested_validity,
    });
    let path = "/certificates";
    let response = self
      .client
      .send(|c| {
        let req = c.request(Method::POST, self.endpoint(path));
        let req = if let Some(key) = ca_key {
          req.header("X-Auth-User-Service-Key", key)
        } else {
          req.bearer_auth(&self.token)
        };
        req.json(&body)
      })
      .await
      .map_err(|e| {
        let mut err = self.send_error(e);
        if let Some(key) = ca_key {
          err.message = redact(&err.message, key);
          err.detail = err.detail.map(|d| redact(&d, key));
        }
        err
      })?;
    let status = response.status();
    if !status.is_success() {
      let mut err =
        self.http_error(status, &Method::POST, path, response).await;
      if let Some(key) = ca_key {
        err.message = redact(&err.message, key);
        err.detail = err.detail.map(|d| redact(&d, key));
      }
      return Err(err);
    }
    let text = response
      .text()
      .await
      .map_err(|e| malformed(&e.without_url().to_string()))?;
    let data: Value = serde_json::from_str(&text)
      .map_err(|e| malformed(&e.to_string()))?;
    if data["success"] != true {
      return Err(
        ProviderError::new(
          code::PROVIDER_REJECTED,
          "Cloudflare 拒绝了 Origin CA 证书签发请求",
        )
        .with_detail("success=false on POST /certificates"),
      );
    }
    let result = &data["result"];
    let id = result["id"]
      .as_str()
      .filter(|s| !s.is_empty())
      .ok_or_else(|| malformed("origin cert missing id"))?
      .to_string();
    let certificate = result["certificate"]
      .as_str()
      .filter(|s| s.contains("BEGIN CERTIFICATE"))
      .ok_or_else(|| {
        malformed("origin cert missing certificate PEM")
      })?
      .to_string();
    let expires_on =
      result["expires_on"].as_str().map(str::to_string);
    let hostnames = result["hostnames"].as_array().map_or_else(
      || hostnames.to_vec(),
      |arr| {
        arr
          .iter()
          .filter_map(|v| v.as_str().map(str::to_string))
          .collect()
      },
    );
    Ok(crate::OriginCertResult {
      id,
      certificate,
      expires_on,
      hostnames,
    })
  }
}

#[cfg(test)]
mod http_tests;
