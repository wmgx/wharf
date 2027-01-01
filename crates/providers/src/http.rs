//! 调厂商 API 的 HTTP 客户端：控制面设了出口时，按出口的规则决定每个请求走不走出口，
//! 出口连不上（出口机器离线）时用直连再发一次。

use std::{
  sync::RwLock,
  time::{Duration, Instant},
};

use reqwest::{Client, RequestBuilder, Response};
use sha2::{Digest, Sha256};

/// 经出口代理时的 TCP 建连超时。
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// 经出口出去的设置。
#[derive(Clone)]
pub struct Route {
  pub proxy: reqwest::Proxy,
  pub all: bool,
  pub domains: Vec<String>,
  fingerprint: [u8; 32],
}

impl Route {
  pub fn with_proxy_url(
    proxy_url: &str,
    basic_auth: Option<(&str, &str)>,
    all: bool,
    domains: Vec<String>,
  ) -> reqwest::Result<Self> {
    let mut proxy = reqwest::Proxy::all(proxy_url)?;
    if let Some((user, pass)) = basic_auth {
      proxy = proxy.basic_auth(user, pass);
    }
    let mut hasher = Sha256::new();
    hasher.update(proxy_url.as_bytes());
    hasher.update([0]);
    if let Some((user, pass)) = basic_auth {
      hasher.update(user.as_bytes());
      hasher.update([0]);
      hasher.update(pass.as_bytes());
    }
    hasher.update([0, u8::from(all)]);
    for domain in &domains {
      hasher.update([0]);
      hasher.update(domain.as_bytes());
    }
    Ok(Self {
      proxy,
      all,
      domains,
      fingerprint: hasher.finalize().into(),
    })
  }

  pub fn matches(&self, host: &str) -> bool {
    wharf_api_types::egress::via_exit(host, self.all, &self.domains)
  }
}

static DIRECT: RwLock<Option<Client>> = RwLock::new(None);
static EXIT: RwLock<Option<(Client, Route)>> = RwLock::new(None);

fn base_builder() -> reqwest::ClientBuilder {
  Client::builder()
    .connect_timeout(CONNECT_TIMEOUT)
    .redirect(reqwest::redirect::Policy::none())
}

fn shared_direct() -> reqwest::Result<Client> {
  if let Ok(guard) = DIRECT.read()
    && let Some(client) = guard.as_ref()
  {
    return Ok(client.clone());
  }
  let client = base_builder().no_proxy().build()?;
  if let Ok(mut guard) = DIRECT.write() {
    return Ok(guard.get_or_insert(client).clone());
  }
  Ok(client)
}

/// 控制面加载设置后调用；`None` 全部直连。
/// 仅在出口配置实质变化时重建全局代理连接池，避免每次加载快照丢弃连接复用。
pub fn set_route(route: Option<Route>) {
  let unchanged = EXIT.read().ok().is_some_and(|guard| {
    match (guard.as_ref(), route.as_ref()) {
      (None, None) => true,
      (Some((_, prev)), Some(next)) => {
        prev.fingerprint == next.fingerprint
      }
      _ => false,
    }
  });
  if unchanged {
    return;
  }
  let built = route.and_then(|r| {
    match base_builder().proxy(r.proxy.clone()).build() {
      Ok(client) => Some((client, r)),
      Err(e) => {
        tracing::warn!("初始化出口代理客户端失败：{e}");
        None
      }
    }
  });
  if let Ok(mut guard) = EXIT.write() {
    *guard = built;
  }
}

/// 判断经代理发请求时的错误是否发生在建连阶段（尚未连上代理，写请求也可安全回退直连）。
pub fn is_proxy_connect_error(error: &reqwest::Error) -> bool {
  if error.is_connect() {
    return true;
  }
  if !error.is_timeout() {
    return false;
  }
  let mut cause = std::error::Error::source(error);
  while let Some(err) = cause {
    let text = err.to_string().to_ascii_lowercase();
    if text.contains("connect") || text.contains("proxy") {
      return true;
    }
    cause = err.source();
  }
  false
}

fn should_fallback_direct(
  error: &reqwest::Error,
  elapsed: Duration,
  effective_timeout: Duration,
) -> bool {
  if is_proxy_connect_error(error) {
    return true;
  }
  // 全局 Client 只配置了 5s connect_timeout 与单请求总超时（无单独 read_timeout）。
  // 总超时明显大于建连超时却提前在建连超时窗口内结束，说明在连代理阶段即已超时，请求尚未发出。
  error.is_timeout()
    && effective_timeout >= CONNECT_TIMEOUT + Duration::from_secs(1)
    && elapsed + Duration::from_millis(500) < effective_timeout
}

#[derive(Clone)]
pub struct Http {
  timeout: Duration,
  direct: Client,
  /// 经出口的共享客户端和规则。
  exit: Option<(Client, Route)>,
}

/// 查更新等场景按服务器配置回退使用的 HTTP 代理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
  pub url: String,
  pub basic_auth: Option<(String, String)>,
}

impl ProxyEndpoint {
  pub fn from_url(url: impl Into<String>) -> Self {
    Self {
      url: url.into(),
      basic_auth: None,
    }
  }
}

impl Http {
  pub(crate) fn direct(timeout: Duration) -> reqwest::Result<Http> {
    Ok(Http {
      direct: shared_direct()?,
      timeout,
      exit: None,
    })
  }

  pub fn new(timeout: Duration) -> reqwest::Result<Http> {
    Ok(Http {
      timeout,
      direct: shared_direct()?,
      exit: EXIT.read().ok().and_then(|r| r.clone()),
    })
  }

  /// `req` 拼出请求；命中出口规则的经出口发，出口建连失败或建连超时时换直连再发。
  pub async fn send(
    &self,
    req: impl FnOnce(&Client) -> RequestBuilder,
  ) -> reqwest::Result<Response> {
    let mut request = req(&self.direct).build()?;
    if request.timeout().is_none() {
      *request.timeout_mut() = Some(self.timeout);
    }
    let effective_timeout =
      request.timeout().copied().unwrap_or(self.timeout);
    let host = request.url().host_str().unwrap_or("").to_string();
    let Some((client, _)) =
      self.exit.as_ref().filter(|(_, r)| r.matches(&host))
    else {
      return self.direct.execute(request).await;
    };
    let Some(retry) = request.try_clone() else {
      return client.execute(request).await;
    };
    let started = Instant::now();
    match client.execute(request).await {
      Err(e)
        if should_fallback_direct(
          &e,
          started.elapsed(),
          effective_timeout,
        ) =>
      {
        self.direct.execute(retry).await
      }
      r => r,
    }
  }
}

pub(crate) const BODY_READ_FAILED: &str = "读取响应失败";

/// 流式读取响应，拒绝超过限制的内容。
pub async fn limited_body(
  mut response: Response,
  max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
  let mut body = Vec::new();
  while let Some(chunk) =
    response.chunk().await.map_err(|_| BODY_READ_FAILED)?
  {
    if chunk.len() > max_bytes - body.len() {
      return Err("响应超过大小限制");
    }
    body.extend_from_slice(&chunk);
  }
  Ok(body)
}

fn redact_url_credentials(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(scheme_end) = rest.find("://") {
    let after_scheme = scheme_end + 3;
    out.push_str(&rest[..after_scheme]);
    rest = &rest[after_scheme..];
    let authority_end = rest
      .find(|c: char| {
        c.is_whitespace()
          || matches!(c, '/' | '?' | '#' | ')' | ']' | '"' | '\'')
      })
      .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some((_, host)) = authority.rsplit_once('@') {
      out.push_str("***@");
      out.push_str(host);
    } else {
      out.push_str(authority);
    }
    rest = &rest[authority_end..];
  }
  out.push_str(rest);
  out
}

enum NewerFetchError {
  Retryable(String),
  Fatal(String),
}

async fn fetch_newer_build<F, Fut>(
  api_base: &str,
  repo: &str,
  current: &str,
  send_get: F,
) -> Result<Option<String>, NewerFetchError>
where
  F: Fn(String) -> Fut,
  Fut: std::future::Future<Output = Result<Response, reqwest::Error>>,
{
  let get = |url: String| {
    let send_get = &send_get;
    async move {
      let r = send_get(url).await.map_err(|e| {
        NewerFetchError::Retryable(format!(
          "连不上 GitHub：{}",
          redact_url_credentials(&e.without_url().to_string())
        ))
      })?;
      if !r.status().is_success() {
        return Err(NewerFetchError::Retryable(format!(
          "GitHub 返回 {}",
          r.status()
        )));
      }
      r.json::<serde_json::Value>().await.map_err(|e| {
        NewerFetchError::Fatal(format!(
          "GitHub 返回的内容不对：{}",
          e.without_url()
        ))
      })
    }
  };
  let base = api_base.trim_end_matches('/');
  let releases =
    get(format!("{base}/repos/{repo}/releases?per_page=20")).await?;
  let latest = releases
    .as_array()
    .into_iter()
    .flatten()
    .find_map(|r| {
      r["tag_name"].as_str()?.strip_prefix("build-")?;
      r["target_commitish"].as_str().map(str::to_string)
    })
    .ok_or_else(|| {
      NewerFetchError::Fatal("GitHub 上还没有发布过构建".into())
    })?;
  if latest.starts_with(current) {
    return Ok(None);
  }
  // 发布可能比自己旧（新提交的发布还在打包），比一下先后。
  let cmp =
    get(format!("{base}/repos/{repo}/compare/{current}...{latest}"))
      .await?;
  Ok(
    (cmp["status"].as_str() == Some("ahead"))
      .then(|| latest.chars().take(7).collect()),
  )
}

async fn newer_build_at(
  api_base: &str,
  repo: &str,
  current: &str,
  proxies: &[ProxyEndpoint],
) -> Result<Option<String>, String> {
  let http =
    Http::new(Duration::from_secs(15)).map_err(|e| e.to_string())?;
  let first_err =
    match fetch_newer_build(api_base, repo, current, |url| {
      let http = http.clone();
      async move {
        http
          .send(|c| {
            c.get(&url)
              .header("user-agent", "wharf")
              .header("accept", "application/vnd.github+json")
          })
          .await
      }
    })
    .await
    {
      Ok(newer) => return Ok(newer),
      Err(NewerFetchError::Fatal(msg)) => return Err(msg),
      Err(NewerFetchError::Retryable(err)) => err,
    };
  let mut last_proxy_err = None;
  for proxy in proxies {
    let mut req_proxy = match reqwest::Proxy::all(&proxy.url) {
      Ok(p) => p,
      Err(e) => {
        last_proxy_err =
          Some(redact_url_credentials(&e.without_url().to_string()));
        continue;
      }
    };
    if let Some((user, pass)) = &proxy.basic_auth {
      req_proxy = req_proxy.basic_auth(user, pass);
    }
    let client = match base_builder()
      .proxy(req_proxy)
      .timeout(Duration::from_secs(15))
      .build()
    {
      Ok(c) => c,
      Err(e) => {
        last_proxy_err =
          Some(redact_url_credentials(&e.without_url().to_string()));
        continue;
      }
    };
    match fetch_newer_build(api_base, repo, current, |url| {
      let client = client.clone();
      async move {
        client
          .get(&url)
          .header("user-agent", "wharf")
          .header("accept", "application/vnd.github+json")
          .send()
          .await
      }
    })
    .await
    {
      Ok(newer) => return Ok(newer),
      Err(NewerFetchError::Fatal(msg)) => return Err(msg),
      Err(NewerFetchError::Retryable(err)) => {
        last_proxy_err = Some(err);
      }
    }
  }
  if let Some(proxy_err) = last_proxy_err {
    return Err(format!("{first_err}；经代理重试失败：{proxy_err}"));
  }
  Err(first_err)
}

/// 查 GitHub 上最新发布的 Wharf 构建（`build-<短提交号>`），和 `current` 比。
/// 返回 `Some(短提交号)` 表示有更新的构建，`None` 表示已经是最新。
pub async fn newer_build(
  repo: &str,
  current: &str,
) -> Result<Option<String>, String> {
  newer_build_with_proxies(repo, current, &[]).await
}

/// 与 [newer_build] 相同，但直连（或全局出口）失败时依次回退尝试给定的代理列表。
pub async fn newer_build_with_proxies(
  repo: &str,
  current: &str,
  proxies: &[ProxyEndpoint],
) -> Result<Option<String>, String> {
  newer_build_at("https://api.github.com", repo, current, proxies)
    .await
}

#[cfg(test)]
mod tests {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  use super::*;

  static ROUTE_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

  #[tokio::test]
  async fn reuses_pool_falls_back_on_connect_err_and_guards_writes() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    set_route(None);

    // 1. 多次 Http::new 复用同一全局连接池（同一 TCP 连接处理两次请求）。
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = accepts.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
          let mut buf = [0u8; 2048];
          loop {
            match stream.read(&mut buf).await {
              Ok(0) | Err(_) => break,
              Ok(_) => {
                if stream
                  .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                  )
                  .await
                  .is_err()
                {
                  break;
                }
              }
            }
          }
        });
      }
    });
    let target_url = format!("http://{target_addr}/ping");
    for _ in 0..2 {
      let http = Http::new(Duration::from_secs(5)).unwrap();
      let resp = http.send(|c| c.get(&target_url)).await.unwrap();
      assert_eq!(resp.status(), 200);
      assert_eq!(resp.text().await.unwrap(), "ok");
    }
    assert_eq!(
      accepts.load(Ordering::SeqCst),
      1,
      "多次 Http::new 应复用全局连接池"
    );

    // 2. 出口代理拒绝建连时（未连上代理），回退直连成功。
    // 使用非回环域名使 via_exit 命中出口代理，再通过 resolve 指向本地模拟目标。
    let closed_listener =
      TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let host = crate::gcp::hosts()[0];
    let url = format!("https://{host}/?private").parse().unwrap();
    let err = shared_direct()
      .unwrap()
      .get(format!("http://{closed_addr}"))
      .send()
      .await
      .unwrap_err()
      .with_url(url);
    assert_eq!(
      crate::gcp::network(&err, true).message,
      format!("Wharf 连不上 Google Cloud（{host}）")
    );
    let route = Route::with_proxy_url(
      &format!("http://{closed_addr}"),
      None,
      true,
      vec![],
    )
    .unwrap();
    set_route(Some(route.clone()));
    // 重复设置相同路由不应重建或破坏连接池。
    set_route(Some(route));
    let mut http = Http::new(Duration::from_secs(5)).unwrap();
    http.direct = base_builder()
      .no_proxy()
      .resolve("target.example", target_addr)
      .build()
      .unwrap();
    let fallback_url =
      format!("http://target.example:{}/ping", target_addr.port());
    let resp = http.send(|c| c.get(&fallback_url)).await.unwrap();
    assert_eq!(resp.status(), 200);

    // 3. 代理已成功建立 TCP 连接但响应超时：POST 写请求严禁回退直连。
    let direct_hits = Arc::new(AtomicUsize::new(0));
    let direct_hits_srv = direct_hits.clone();
    let direct_listener =
      TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    let direct_srv = tokio::spawn(async move {
      if let Ok((mut s, _)) = direct_listener.accept().await {
        direct_hits_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        let _ = s
          .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
          )
          .await;
      }
    });
    let stall_hits = Arc::new(AtomicUsize::new(0));
    let stall_hits_srv = stall_hits.clone();
    let stall_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_proxy.local_addr().unwrap();
    let stall_srv = tokio::spawn(async move {
      if let Ok((mut s, _)) = stall_proxy.accept().await {
        stall_hits_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
      }
    });
    set_route(Some(
      Route::with_proxy_url(
        &format!("http://{stall_addr}"),
        None,
        true,
        vec![],
      )
      .unwrap(),
    ));
    let mut http = Http::new(Duration::from_millis(250)).unwrap();
    http.direct = base_builder()
      .no_proxy()
      .resolve("mutate.example", direct_addr)
      .build()
      .unwrap();
    let write_url =
      format!("http://mutate.example:{}/mutate", direct_addr.port());
    let err = http
      .send(|c| c.post(&write_url).body("payload"))
      .await
      .unwrap_err();
    assert!(err.is_timeout());
    let err =
      err.with_url(format!("https://{host}/").parse().unwrap());
    let write = crate::gcp::network(&err, true);
    assert!(!write.retryable && write.message.contains("结果不确定"));
    assert_eq!(
      crate::gcp::network(&err, false).message,
      "Google Cloud 响应超时，请重试"
    );
    assert_eq!(
      stall_hits.load(Ordering::SeqCst),
      1,
      "请求必须经由出口代理发出"
    );
    assert_eq!(
      direct_hits.load(Ordering::SeqCst),
      0,
      "已连上代理后的写请求超时不得回退直连"
    );

    set_route(None);
    server.abort();
    direct_srv.abort();
    stall_srv.abort();
  }

  #[tokio::test]
  async fn newer_build_skips_six_formal_releases() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
      let mut releases: Vec<_> = (0..6)
        .map(|i| serde_json::json!({"tag_name": format!("v0.1.{i}")}))
        .collect();
      let formal_only = serde_json::to_string(&releases).unwrap();
      releases.push(serde_json::json!({
        "tag_name": "build-4d08beb",
        "target_commitish": "4d08bebc1234567890"
      }));
      let list = "/repos/wmgx/wharf/releases?per_page=20";
      for (path, body) in [
        (list, serde_json::to_string(&releases).unwrap()),
        (
          "/repos/wmgx/wharf/compare/0442ec5...4d08bebc1234567890",
          r#"{"status":"ahead"}"#.to_string(),
        ),
        (list, formal_only),
      ] {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0; 2048];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(
          String::from_utf8_lossy(&buf[..n])
            .starts_with(&format!("GET {path} "))
        );
        let resp = format!(
          "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
      }
    });
    let client = base_builder().no_proxy().build().unwrap();
    let check = || {
      fetch_newer_build(&base, "wmgx/wharf", "0442ec5", |url| {
        client.get(url).send()
      })
    };
    assert!(matches!(check().await, Ok(Some(s)) if s == "4d08beb"));
    assert!(matches!(
      check().await,
      Err(NewerFetchError::Fatal(s)) if s == "GitHub 上还没有发布过构建"
    ));
    server.await.unwrap();
  }

  #[tokio::test]
  async fn newer_build_falls_back_to_proxy_when_direct_fails() {
    let _guard = ROUTE_TEST_LOCK.lock().await;
    set_route(None);

    // 1. 模拟直连 GitHub 被立刻断开（例如 TLS 重置）。
    let dead_listener =
      TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    let dead_srv = tokio::spawn(async move {
      while let Ok((stream, _)) = dead_listener.accept().await {
        drop(stream);
      }
    });

    // 2. 模拟服务器设置的 HTTP 代理能正常访问 releases 与 compare 接口。
    let proxy_listener =
      TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_srv = tokio::spawn(async move {
      while let Ok((mut stream, _)) = proxy_listener.accept().await {
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let Ok(n) = stream.read(&mut buf).await else {
            return;
          };
          if n == 0 {
            return;
          }
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          let body = if first.contains("/releases") {
            r#"[{"tag_name":"build-4d08beb","target_commitish":"4d08bebc1234567890"}]"#
          } else if first
            .contains("/compare/0442ec5...4d08bebc1234567890")
          {
            r#"{"status":"ahead"}"#
          } else {
            "{}"
          };
          let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
          );
          let _ = stream.write_all(resp.as_bytes()).await;
        });
      }
    });

    let dead_base = format!("http://{dead_addr}");
    // 没有回退代理时直接报错。
    assert!(
      newer_build_at(&dead_base, "wmgx/wharf", "0442ec5", &[])
        .await
        .is_err()
    );
    // 配了回退代理时自动走代理拿到最新构建。
    let newer = newer_build_at(
      &dead_base,
      "wmgx/wharf",
      "0442ec5",
      &[ProxyEndpoint::from_url(format!("http://{proxy_addr}"))],
    )
    .await
    .unwrap();
    assert_eq!(newer.as_deref(), Some("4d08beb"));

    // 代理也失败时不得在错误里泄露代理口令。
    let err = newer_build_at(
      &dead_base,
      "wmgx/wharf",
      "0442ec5",
      &[ProxyEndpoint::from_url(format!(
        "http://u:secret-pass@{dead_addr}"
      ))],
    )
    .await
    .unwrap_err();
    assert!(
      !err.contains("secret-pass"),
      "错误信息不应泄露代理口令：{err}"
    );
    assert_eq!(
      redact_url_credentials(
        "err http://u:secret-pass@100.64.0.9:8118/x"
      ),
      "err http://***@100.64.0.9:8118/x"
    );

    dead_srv.abort();
    proxy_srv.abort();
  }
}
