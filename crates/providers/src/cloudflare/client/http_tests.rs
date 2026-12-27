//! Real loopback HTTP fixtures exercising the production reqwest code path.
//! No Cloudflare endpoints, accounts, or credentials are contacted.
use std::{
  sync::{Arc, Mutex},
  time::Duration,
};

use serde_json::{Value, json};

use super::CloudflareClient;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::TcpListener,
  task::JoinHandle,
};

#[allow(dead_code)]
struct Request {
  method: String,
  path: String,
  headers: String,
  body: Value,
  raw_body: Vec<u8>,
}
struct Response {
  status: u16,
  body: Value,
  raw_text: Option<String>,
  delay: Duration,
  drop_connection: bool,
}
impl Response {
  fn ok(result: Value) -> Self {
    Self {
      status: 200,
      body: json!({"success":true,"result":result}),
      raw_text: None,
      delay: Duration::ZERO,
      drop_connection: false,
    }
  }
  fn error(status: u16) -> Self {
    Self {
      status,
      body: json!({"success":false,"errors":[{"message":"fixture-secret must never leak"}]}),
      raw_text: None,
      delay: Duration::ZERO,
      drop_connection: false,
    }
  }
  fn text(status: u16, text: impl Into<String>) -> Self {
    Self {
      status,
      body: Value::Null,
      raw_text: Some(text.into()),
      delay: Duration::ZERO,
      drop_connection: false,
    }
  }
  fn drop_conn() -> Self {
    Self {
      status: 200,
      body: Value::Null,
      raw_text: None,
      delay: Duration::ZERO,
      drop_connection: true,
    }
  }
}
struct Fixture {
  base: String,
  task: JoinHandle<()>,
}
impl Drop for Fixture {
  fn drop(&mut self) {
    self.task.abort();
  }
}
impl Fixture {
  async fn start(
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
  ) -> Self {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let handler = handler.clone();
        tokio::spawn(async move {
          let mut bytes = Vec::new();
          let mut buf = [0u8; 4096];
          let header_end = loop {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
              return;
            }
            bytes.extend_from_slice(&buf[..n]);
            if let Some(pos) =
              bytes.windows(4).position(|s| s == b"\r\n\r\n")
            {
              break pos + 4;
            }
            assert!(
              bytes.len() < 65536,
              "unexpected fixture request size"
            );
          };
          let headers = String::from_utf8_lossy(&bytes[..header_end])
            .into_owned();
          let length = headers
            .lines()
            .find_map(|line| {
              let (name, value) = line.split_once(':')?;
              name
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
          while bytes.len() < header_end + length {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
              return;
            }
            bytes.extend_from_slice(&buf[..n]);
          }
          let mut first =
            headers.lines().next().unwrap().split_whitespace();
          let raw_body = if length == 0 {
            Vec::new()
          } else {
            bytes[header_end..header_end + length].to_vec()
          };
          let request = Request {
            method: first.next().unwrap().into(),
            path: first.next().unwrap().into(),
            headers,
            body: if raw_body.is_empty() {
              Value::Null
            } else {
              serde_json::from_slice(&raw_body).unwrap_or(Value::Null)
            },
            raw_body,
          };
          let response = handler(request);
          if !response.delay.is_zero() {
            tokio::time::sleep(response.delay).await;
          }
          if response.drop_connection {
            return;
          }
          let (content_type, body) = match response.raw_text {
            Some(text) => ("text/plain", text),
            None => ("application/json", response.body.to_string()),
          };
          let head = format!(
            "HTTP/1.1 {} Fixture\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nRetry-After: 0\r\nConnection: close\r\n\r\n",
            response.status,
            body.len()
          );
          let _ = stream.write_all(head.as_bytes()).await;
          let _ = stream.write_all(body.as_bytes()).await;
        });
      }
    });
    Self { base, task }
  }
  fn client(&self, timeout: Duration) -> CloudflareClient {
    CloudflareClient {
      client: crate::http::Http::new(timeout).unwrap(),
      token: "fixture-secret".into(),
      base_url: Some(self.base.clone()),
    }
  }
}

#[tokio::test]
async fn dns_http_paginates_and_filters_exact_hostname() {
  let paths = Arc::new(Mutex::new(Vec::new()));
  let seen = paths.clone();
  let fixture = Fixture::start(move |request| {
    assert_eq!(request.method, "GET");
    seen.lock().unwrap().push(request.path.clone());
    let mut response = if request.path.contains("page=1&") {
      Response::ok(json!(
        (0..100)
          .map(|i| json!({
            "id": format!("record{i}"),
            "name": "app.example.com",
            "type": "A",
            "content": "192.0.2.1"
          }))
          .collect::<Vec<_>>()
      ))
    } else {
      Response::ok(json!([
        { "id": "last", "name": "app.example.com", "type": "A" },
        { "id": "foreign", "name": "other.example.com", "type": "A" }
      ]))
    };
    response.body["result_info"] = json!({ "total_pages": 2 });
    response
  })
  .await;
  let records = fixture
    .client(Duration::from_secs(2))
    .list_dns("zone", "app.example.com")
    .await
    .unwrap();
  assert_eq!(records.len(), 101);
  assert!(records.iter().all(|r| r["name"] == "app.example.com"));
  let paths = paths.lock().unwrap();
  assert_eq!(paths.len(), 2);
  assert!(paths[1].contains("page=2&"));
}

#[tokio::test]
async fn dns_http_retries_get_and_sanitizes_authorization_errors() {
  let count = Arc::new(Mutex::new(0u32));
  let seen = count.clone();
  let fixture = Fixture::start(move |request| {
    if request.path.contains("denied.example.com") {
      return Response::error(403);
    }
    let mut count = seen.lock().unwrap();
    *count += 1;
    if *count == 1 {
      Response::error(429)
    } else {
      Response::ok(json!([]))
    }
  })
  .await;
  let client = fixture.client(Duration::from_secs(2));
  assert!(
    client
      .list_dns("zone", "ok.example.com")
      .await
      .unwrap()
      .is_empty()
  );
  assert_eq!(*count.lock().unwrap(), 2);
  let error = client
    .list_dns("zone", "denied.example.com")
    .await
    .unwrap_err();
  assert_eq!(error.code, "AuthFailed");
  assert!(!error.retryable);
  let rendered = format!("{error} {error:?}");
  assert!(!rendered.contains("fixture-secret"));
}

#[tokio::test]
async fn discover_lists_zones() {
  let fixture = Fixture::start(|request| {
    assert_eq!(request.method, "GET");
    assert!(request.path.starts_with("/zones"));
    Response::ok(json!([
      { "id": "z1", "name": "Example.com" },
      { "id": "z2", "name": "example.com" }
    ]))
  })
  .await;
  let found = super::super::discover_with(
    &fixture.client(Duration::from_secs(2)),
  )
  .await
  .unwrap();
  assert_eq!(found.zones, vec!["example.com"]);
  assert!(found.warnings.is_empty());
}

#[tokio::test]
async fn tunnel_find_or_create_writes_whole_config_and_fetches_token()
{
  use crate::TunnelProvider;
  let seen: Arc<Mutex<Vec<(String, String, Value)>>> =
    Default::default();
  let log = seen.clone();
  let fixture = Fixture::start(move |request| {
    let path = request.path.split('?').next().unwrap().to_string();
    log.lock().unwrap().push((
      request.method.clone(),
      path.clone(),
      request.body.clone(),
    ));
    match (request.method.as_str(), path.as_str()) {
      // token 没有账户读取权限：/accounts 为空，从 zone 推出账户。
      ("GET", "/accounts") => Response::ok(json!([])),
      ("GET", "/zones") => Response::ok(json!([
        { "id": "z1", "name": "example.com", "account": { "id": "acc1", "name": "me" } }
      ])),
      ("GET", "/accounts/acc1/cfd_tunnel") => Response::ok(json!([
        { "id": "other", "name": "someone-else" }
      ])),
      ("POST", "/accounts/acc1/cfd_tunnel") => {
        Response::ok(json!({ "id": "tun1" }))
      }
      ("PUT", "/accounts/acc1/cfd_tunnel/tun1/configurations") => {
        Response::ok(json!({}))
      }
      ("GET", "/accounts/acc1/cfd_tunnel/tun1/token") => {
        Response::ok(json!("connector-token"))
      }
      other => panic!("unexpected request {other:?}"),
    }
  })
  .await;
  let tunnels = super::super::tunnel::CloudflareTunnel {
    client: Arc::new(fixture.client(Duration::from_secs(2))),
  };
  assert_eq!(tunnels.find("wharf-edge").await.unwrap(), None);
  let t = tunnels.create("wharf-edge").await.unwrap();
  assert_eq!((t.scope.as_str(), t.id.as_str()), ("acc1", "tun1"));
  let rules = vec![crate::TunnelRule {
    hostname: Some("blog.example.com".into()),
    path: Some("^/api/.*$".into()),
    service: "https://127.0.0.1:20000".into(),
    origin_request: [("connectTimeout".into(), json!(10))].into(),
  }];
  tunnels.put_rules(&t, &rules).await.unwrap();
  assert_eq!(tunnels.token(&t).await.unwrap(), "connector-token");
  assert_eq!(tunnels.dns_target(&t).content, "tun1.cfargotunnel.com");

  let seen = seen.lock().unwrap();
  let created = seen
    .iter()
    .find(|(m, p, _)| m == "POST" && p == "/accounts/acc1/cfd_tunnel")
    .unwrap();
  assert_eq!(
    created.2,
    json!({ "name": "wharf-edge", "config_src": "cloudflare" })
  );
  let put = seen.iter().find(|(m, _, _)| m == "PUT").unwrap();
  assert_eq!(
    put.2,
    json!({ "config": { "ingress": [
      { "hostname": "blog.example.com", "path": "^/api/.*$", "service": "https://127.0.0.1:20000", "originRequest": { "connectTimeout": 10 } },
      { "service": "http_status:404" }
    ]}})
  );
}

#[tokio::test]
async fn cf_http_200_success_false_surfaces_redacted_error() {
  let fixture = Fixture::start(|request| {
    let mut resp = Response::ok(Value::Null);
    resp.body = json!({
      "success": false,
      "errors": [
        { "code": 10021, "message": format!("bad payload for {} with fixture-secret", request.method) }
      ]
    });
    resp
  })
  .await;
  let client = fixture.client(Duration::from_secs(2));

  let err = client
    .call(reqwest::Method::POST, "/test-json", Some(&json!({})))
    .await
    .unwrap_err();
  assert_eq!(err.code, crate::error::code::PROVIDER_REJECTED);
  assert!(err.message.contains("10021"), "{}", err.message);
  assert!(err.message.contains("bad payload"), "{}", err.message);
  assert!(!err.message.contains("fixture-secret"));
  assert!(err.message.contains("***"));

  let err = client
    .send_multipart(
      reqwest::Method::PUT,
      "/test-multipart",
      &[(
        "script",
        "index.js",
        "application/javascript",
        b"export {}",
      )],
    )
    .await
    .unwrap_err();
  assert_eq!(err.code, crate::error::code::PROVIDER_REJECTED);
  assert!(err.message.contains("10021"), "{}", err.message);
  assert!(!err.message.contains("fixture-secret"));
  assert!(err.message.contains("***"));
}

#[tokio::test]
async fn cf_get_and_get_text_retry_transient_transport_and_5xx() {
  let json_attempts = Arc::new(Mutex::new(0u32));
  let text_attempts = Arc::new(Mutex::new(0u32));
  let ja = json_attempts.clone();
  let ta = text_attempts.clone();
  let fixture = Fixture::start(move |request| {
    if request.path == "/flaky-json" {
      let mut n = ja.lock().unwrap();
      *n += 1;
      if *n == 1 {
        return Response::drop_conn();
      }
      return Response::ok(json!({"ok": true}));
    }
    if request.path == "/flaky-text" {
      let mut n = ta.lock().unwrap();
      *n += 1;
      return match *n {
        1 => Response::drop_conn(),
        2 => Response::error(502),
        _ => Response::text(200, "export default {}"),
      };
    }
    Response::error(404)
  })
  .await;
  let client = fixture.client(Duration::from_secs(5));
  let json_resp = client
    .call(reqwest::Method::GET, "/flaky-json", None)
    .await
    .unwrap();
  assert_eq!(json_resp["result"]["ok"], true);
  assert_eq!(*json_attempts.lock().unwrap(), 2);

  let script = client.get_text("/flaky-text").await.unwrap();
  assert_eq!(script, "export default {}");
  assert_eq!(*text_attempts.lock().unwrap(), 3);
}

#[tokio::test]
async fn multipart_escapes_headers_and_paginates_small_per_page() {
  let (_, raw) = super::build_multipart_body(&[(
    "bad\"\r\nX-Evil: 1",
    "a\\b\"c\r\n.js",
    "text/plain\r\nX-Injected: yes",
    b"body",
  )]);
  let text = String::from_utf8(raw).unwrap();
  assert!(!text.contains("\r\nX-Evil: 1"));
  assert!(!text.contains("\r\nX-Injected: yes"));
  assert!(text.contains("name=\"bad\\\"X-Evil: 1\""));
  assert!(text.contains("filename=\"a\\\\b\\\"c.js\""));
  assert!(
    text.contains("Content-Type: text/plainX-Injected: yes\r\n")
  );

  let dup_calls = Arc::new(Mutex::new(0u32));
  let dc = dup_calls.clone();
  let fixture = Fixture::start(move |request| {
    if request.path.starts_with("/small-pages") {
      let mut resp = if request.path.contains("page=1") {
        Response::ok(json!([{"id":"p1"},{"id":"p2"}]))
      } else {
        Response::ok(json!([{"id":"p3"}]))
      };
      // 不带 total_pages，专门覆盖 result_info.per_page 分支（< 50 也不截断）。
      resp.body["result_info"] = json!({"per_page": 2});
      return resp;
    }
    if request.path.starts_with("/unpaginated") {
      *dc.lock().unwrap() += 1;
      let items: Vec<Value> =
        (0..50).map(|i| json!({"id": format!("s{i}")})).collect();
      return Response::ok(json!(items));
    }
    Response::error(404)
  })
  .await;
  let client = fixture.client(Duration::from_secs(2));
  let small =
    client.list_pages("/small-pages", "small").await.unwrap();
  assert_eq!(small.len(), 3);
  let dup = client
    .list_pages("/unpaginated", "unpaginated")
    .await
    .unwrap();
  assert_eq!(dup.len(), 50);
  assert_eq!(*dup_calls.lock().unwrap(), 2);
}

#[tokio::test]
async fn edge_paginates_all_lists_and_enforces_zone_allowlist() {
  use crate::{EdgeKind, EdgeProvider, EdgeVersionEnv};
  let fixture = Fixture::start(|request| {
    let (path, query) = request
      .path
      .split_once('?')
      .unwrap_or((request.path.as_str(), ""));
    match (request.method.as_str(), path) {
      ("GET", "/accounts") => {
        Response::ok(json!([{ "id": "acc1", "name": "me" }]))
      }
      ("GET", "/zones") => Response::ok(json!([
        { "id": "z1", "name": "allowed.test", "account": { "id": "acc1", "name": "me" } },
        { "id": "z2", "name": "blocked.test", "account": { "id": "acc1", "name": "me" } }
      ])),
      ("GET", "/accounts/acc1/workers/scripts") => {
        Response::ok(json!([{ "id": "w1" }]))
      }
      ("GET", "/accounts/acc1/pages/projects") => {
        assert!(query.contains("per_page=10&"));
        let mut resp = if query.ends_with("&page=1") {
          Response::ok(json!([{ "name": "site-1" }]))
        } else {
          Response::ok(json!([{ "name": "site-2" }]))
        };
        resp.body["result_info"] =
          json!({ "per_page": 1, "total_pages": 2 });
        resp
      }
      ("GET", "/accounts/acc1/workers/scripts/w1/deployments") => {
        Response::ok(json!({
          "deployments": [{
            "created_on": "2026-01-02T00:00:00Z",
            "versions": [{ "version_id": "v2", "percentage": 100 }]
          }]
        }))
      }
      ("GET", "/accounts/acc1/workers/scripts/w1/versions") => {
        let mut resp = if query.contains("page=1") {
          Response::ok(json!({
            "items": [{ "id": "v1", "number": 1, "metadata": { "created_on": "2026-01-01T00:00:00Z" } }]
          }))
        } else {
          Response::ok(json!({
            "items": [{ "id": "v2", "number": 2, "metadata": { "created_on": "2026-01-02T00:00:00Z" } }]
          }))
        };
        resp.body["result_info"] =
          json!({ "per_page": 1, "total_pages": 2 });
        resp
      }
      ("GET", "/accounts/acc1/workers/domains") => {
        Response::ok(json!([]))
      }
      ("PUT", "/accounts/acc1/workers/domains") => {
        Response::ok(json!({ "id": "dom1" }))
      }
      other => panic!("unexpected edge fixture request {other:?}"),
    }
  })
  .await;
  let edge = super::super::edge::CloudflareEdge::new(
    Arc::new(fixture.client(Duration::from_secs(2))),
    vec!["allowed.test".into()],
  );
  let projects = edge.list().await.unwrap();
  assert_eq!(projects.len(), 3);
  assert!(
    projects
      .iter()
      .any(|(k, p)| *k == EdgeKind::Pages && p.name == "site-2")
  );

  let versions = edge
    .versions_env(EdgeKind::Worker, "w1", EdgeVersionEnv::Production)
    .await
    .unwrap();
  assert_eq!(versions.len(), 2);
  assert_eq!(versions[0].id, "v2");
  assert!(versions[0].active);

  let blocked = edge
    .attach_domain(EdgeKind::Worker, "w1", "app.blocked.test", false)
    .await
    .unwrap_err();
  assert_eq!(blocked.code, crate::error::code::ZONE_NOT_FOUND);
  edge
    .attach_domain(EdgeKind::Worker, "w1", "app.allowed.test", false)
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_get_rules_parses_ingress_and_handles_404() {
  use crate::{TunnelProvider, TunnelRef};
  let fixture = Fixture::start(|request| {
    if request.path == "/accounts/acc1/cfd_tunnel/tun1/configurations"
    {
      return Response::ok(json!({
        "config": {
          "ingress": [
            {
              "hostname": "Blog.Example.com",
              "path": "^/api/.*$",
              "service": "https://127.0.0.1:20000",
              "originRequest": { "connectTimeout": 10, "disableChunkedEncoding": false }
            },
            { "service": "http_status:404" }
          ]
        }
      }));
    }
    Response::error(404)
  })
  .await;
  let tunnels = super::super::tunnel::CloudflareTunnel {
    client: Arc::new(fixture.client(Duration::from_secs(2))),
  };
  let ok_ref = TunnelRef {
    scope: "acc1".into(),
    id: "tun1".into(),
  };
  assert_eq!(
    tunnels.get_rules(&ok_ref).await.unwrap(),
    Some(vec![crate::TunnelRule {
      hostname: Some("blog.example.com".into()),
      path: Some("^/api/.*$".into()),
      service: "https://127.0.0.1:20000".into(),
      origin_request: [("connectTimeout".into(), json!(10))].into(),
    }])
  );
  let missing_ref = TunnelRef {
    scope: "acc1".into(),
    id: "gone".into(),
  };
  assert_eq!(tunnels.get_rules(&missing_ref).await.unwrap(), None);
}

#[tokio::test]
async fn origin_cert_uses_user_service_key_and_bearer_fallback() {
  let seen = Arc::new(Mutex::new(Vec::new()));
  let rec = seen.clone();
  let fixture = Fixture::start(move |request| {
    rec.lock().unwrap().push((
      request.method.clone(),
      request.path.clone(),
      request.headers.to_ascii_lowercase(),
      request.body.clone(),
    ));
    Response::ok(json!({
      "id": "cert-123",
      "certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
      "expires_on": "2041-11-30 00:00:00 +0000 UTC",
      "hostnames": ["example.com", "*.example.com"]
    }))
  })
  .await;
  let client = fixture.client(Duration::from_secs(2));
  let hosts = vec!["example.com".into(), "*.example.com".into()];
  let csr = "-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----\n";

  let with_key = client
    .create_origin_cert(Some("v1.0-ca-key-secret"), csr, &hosts, 5475)
    .await
    .unwrap();
  assert_eq!(with_key.id, "cert-123");
  assert!(with_key.certificate.contains("BEGIN CERTIFICATE"));
  assert_eq!(with_key.hostnames, hosts);

  let with_bearer = client
    .create_origin_cert(None, csr, &hosts, 365)
    .await
    .unwrap();
  assert_eq!(with_bearer.id, "cert-123");

  let calls = seen.lock().unwrap();
  assert_eq!(calls.len(), 2);
  assert_eq!(calls[0].0, "POST");
  assert_eq!(calls[0].1, "/certificates");
  assert!(
    calls[0]
      .2
      .contains("x-auth-user-service-key: v1.0-ca-key-secret")
  );
  assert!(!calls[0].2.contains("authorization: bearer"));
  assert_eq!(calls[0].3["request_type"], "origin-ecc");
  assert_eq!(calls[0].3["requested_validity"], 5475);

  assert!(
    calls[1].2.contains("authorization: bearer fixture-secret")
  );
  assert!(!calls[1].2.contains("x-auth-user-service-key"));
  assert_eq!(calls[1].3["requested_validity"], 365);
}

#[tokio::test]
async fn origin_cert_redacts_ca_key_and_rejects_invalid_validity() {
  let fixture = Fixture::start(|_| Response {
    body: json!({
      "success": false,
      "errors": [{"code": 10000, "message": "denied for v1.0-super-secret-key"}]
    }),
    ..Response::error(403)
  })
  .await;
  let client = fixture.client(Duration::from_secs(2));
  let hosts = vec!["example.com".into()];
  let csr = "-----BEGIN CERTIFICATE REQUEST-----\nCSR\n-----END CERTIFICATE REQUEST-----\n";

  let invalid = client
    .create_origin_cert(None, csr, &hosts, 100)
    .await
    .unwrap_err();
  assert_eq!(invalid.code, crate::error::code::INVALID_CONFIG);

  let err = client
    .create_origin_cert(
      Some("v1.0-super-secret-key"),
      csr,
      &hosts,
      5475,
    )
    .await
    .unwrap_err();
  assert_eq!(err.code, crate::error::code::AUTH_FAILED);
  assert!(!err.message.contains("v1.0-super-secret-key"));
  assert!(err.message.contains("***"));
}
