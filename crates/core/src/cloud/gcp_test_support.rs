//! 仅测试使用的本地假 Google Cloud HTTP 服务，不访问真实云资源。
use super::connect;
use serde_json::Value;
use std::sync::Arc;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::TcpListener,
  task::JoinHandle,
};

pub(super) struct EndpointGuard;

impl EndpointGuard {
  pub(super) fn set(url: String) -> Self {
    *connect::TEST_GCP_ENDPOINT
      .lock()
      .unwrap_or_else(|e| e.into_inner()) = Some(url);
    Self
  }
}

impl Drop for EndpointGuard {
  fn drop(&mut self) {
    *connect::TEST_GCP_ENDPOINT
      .lock()
      .unwrap_or_else(|e| e.into_inner()) = None;
  }
}

pub(super) async fn serve_fake(
  handler: impl Fn(&str, &str, Value) -> (u16, Value)
  + Send
  + Sync
  + 'static,
) -> (String, JoinHandle<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let base = format!("http://{}", listener.local_addr().unwrap());
  let handler = Arc::new(handler);
  let task = tokio::spawn(async move {
    while let Ok((mut stream, _)) = listener.accept().await {
      let handler = handler.clone();
      tokio::spawn(async move {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 4096];
        let end = loop {
          let n = stream.read(&mut buf).await.unwrap_or(0);
          if n == 0 {
            return;
          }
          bytes.extend_from_slice(&buf[..n]);
          if let Some(p) =
            bytes.windows(4).position(|w| w == b"\r\n\r\n")
          {
            break p + 4;
          }
        };
        let headers =
          String::from_utf8_lossy(&bytes[..end]).into_owned();
        let len = headers
          .lines()
          .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
              .then(|| v.trim().parse::<usize>().unwrap_or(0))
          })
          .unwrap_or(0);
        while bytes.len() < end + len {
          let n = stream.read(&mut buf).await.unwrap_or(0);
          if n == 0 {
            return;
          }
          bytes.extend_from_slice(&buf[..n]);
        }
        let mut first =
          headers.lines().next().unwrap().split_whitespace();
        let method = first.next().unwrap_or_default().to_string();
        let path = first.next().unwrap_or_default().to_string();
        let body = if len == 0 {
          Value::Null
        } else {
          serde_json::from_slice(&bytes[end..end + len])
            .unwrap_or(Value::Null)
        };
        let (status, payload) = handler(&method, &path, body);
        let text = payload.to_string();
        let res = format!(
          "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
          text.len()
        );
        let _ = stream.write_all(res.as_bytes()).await;
      });
    }
  });
  (base, task)
}
