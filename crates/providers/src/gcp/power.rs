//! Google Cloud 实例电源接口与操作提交。轮询和取消由调用方控制。
use super::{
  Error, Method, Result, Session, Value, code, field, malformed,
  name, operation_name,
};
use wharf_api_types::cloud::{GcpIdentity, PowerAction};

pub(super) const DETAIL_FIELDS: &str = "id,name,zone,status,lastStartTimestamp,tags(items),serviceAccounts(email),networkInterfaces(name,network,accessConfigs(name,type,natIP,networkTier),ipv6AccessConfigs(externalIpv6))";

impl Session {
  pub(super) fn validate_identity(
    &self,
    vm: &GcpIdentity,
  ) -> Result<()> {
    if vm.project != self.project
      || vm.id.is_empty()
      || vm.id.len() > 20
      || !vm.id.bytes().all(|b| b.is_ascii_digit())
    {
      return Err(Error::invalid("Google Cloud 实例标识无效"));
    }
    name(&vm.zone)?;
    Ok(())
  }

  pub async fn instance_detail(
    &self,
    vm: &GcpIdentity,
  ) -> Result<Value> {
    self.validate_identity(vm)?;
    let path =
      format!("zones/{}/instances/{}", name(&vm.zone)?, vm.id);
    let instance = self
      .request(Method::GET, &path, &[("fields", DETAIL_FIELDS)], None)
      .await?
      .ok_or_else(|| {
        Error::new(
          code::PROVIDER_REJECTED,
          "云端找不到该 Google Cloud 实例",
        )
        .with_detail("HTTP 404 instance")
      })?;
    if field(&instance, "id")? != vm.id {
      return Err(malformed());
    }
    name(field(&instance, "name")?).map_err(|_| malformed())?;
    Ok(instance)
  }

  pub async fn submit_power(
    &self,
    vm: &GcpIdentity,
    instance_name: &str,
    action: PowerAction,
    request_id: &str,
  ) -> Result<Value> {
    self.validate_identity(vm)?;
    let zone = name(&vm.zone)?;
    let vm_name = name(instance_name)?;
    let verb = match action {
      PowerAction::Start => "start",
      PowerAction::Stop => "stop",
      PowerAction::Reboot => "reset",
    };
    let path = format!("zones/{zone}/instances/{vm_name}/{verb}");
    let operation = self
      .request(
        Method::POST,
        &path,
        &[("requestId", request_id)],
        None,
      )
      .await?
      .ok_or_else(malformed)?;
    operation_name(&operation)?;
    Ok(operation)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;
  use std::{
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
  };
  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  async fn serve_fake(
    handler: impl Fn(&str, &str, Value) -> (u16, Value)
    + Send
    + Sync
    + 'static,
  ) -> (String, tokio::task::JoinHandle<()>) {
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
              bytes.windows(4).position(|w| w == b"\r\n\r\n")
            {
              break pos + 4;
            }
          };
          let headers = String::from_utf8_lossy(&bytes[..header_end])
            .into_owned();
          let len = headers
            .lines()
            .find_map(|line| {
              let (k, v) = line.split_once(':')?;
              k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap_or(0))
            })
            .unwrap_or(0);
          while bytes.len() < header_end + len {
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
            serde_json::from_slice(
              &bytes[header_end..header_end + len],
            )
            .unwrap_or(Value::Null)
          };
          let (status, payload) = handler(&method, &path, body);
          let text = payload.to_string();
          let response = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
          );
          let _ = stream.write_all(response.as_bytes()).await;
        });
      }
    });
    (base, task)
  }

  #[tokio::test]
  async fn power_operation_polls_to_done_and_surfaces_error() {
    let polls = Arc::new(AtomicUsize::new(0));
    let polls_srv = polls.clone();
    let (base, handle) = serve_fake(move |method, path, _| {
      if method == "POST"
        && path.contains("/zones/us-west1-a/instances/vm-1/start")
        && path.contains("requestId=req-1")
      {
        return (
          200,
          json!({"name": "op-start-1", "status": "RUNNING"}),
        );
      }
      if method == "GET"
        && path.ends_with("/zones/us-west1-a/operations/op-start-1")
      {
        let n = polls_srv.fetch_add(1, Ordering::SeqCst);
        let status = if n == 0 { "RUNNING" } else { "DONE" };
        return (200, json!({"name": "op-start-1", "status": status}));
      }
      if method == "POST"
        && path.contains("/zones/us-west1-a/instances/vm-1/reset")
      {
        return (
          200,
          json!({
            "name": "op-reset-fail",
            "status": "DONE",
            "error": {"errors": [{"code": "RESOURCE_IN_USE", "message": "secret"}]}
          }),
        );
      }
      (404, json!({}))
    })
    .await;

    let session =
      Session::loopback_for_test("proj-a", &base, "tok").unwrap();
    let vm = GcpIdentity {
      project: "proj-a".into(),
      zone: "us-west1-a".into(),
      id: "12345".into(),
    };
    let op = session
      .submit_power(&vm, "vm-1", PowerAction::Start, "req-1")
      .await
      .unwrap();
    session
      .wait_operation(
        "zones/us-west1-a",
        operation_name(&op).unwrap(),
        Some(op.clone()),
        Duration::from_secs(5),
        &|_| {},
      )
      .await
      .unwrap();
    assert!(polls.load(Ordering::SeqCst) >= 2);

    let failed = session
      .submit_power(&vm, "vm-1", PowerAction::Reboot, "req-2")
      .await
      .unwrap();
    let err = session
      .wait_operation(
        "zones/us-west1-a",
        operation_name(&failed).unwrap(),
        Some(failed.clone()),
        Duration::from_secs(5),
        &|_| {},
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, code::PROVIDER_REJECTED);
    assert!(err.message.contains("RESOURCE_IN_USE"));
    assert!(!err.message.contains("secret"));

    handle.abort();
  }

  #[tokio::test]
  async fn operation_wait_times_out() {
    let (base, handle) = serve_fake(|_, _, _| {
      (200, json!({"name": "op-slow", "status": "RUNNING"}))
    })
    .await;
    let session =
      Session::loopback_for_test("proj-a", &base, "tok").unwrap();
    let err = session
      .wait_operation(
        "zones/us-west1-a",
        "op-slow",
        Some(json!({"name": "op-slow", "status": "RUNNING"})),
        Duration::from_millis(80),
        &|_| {},
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, code::TIMEOUT);
    handle.abort();
  }

  #[tokio::test]
  async fn operation_wait_fails_fast_on_404() {
    let polls = Arc::new(AtomicUsize::new(0));
    let polls_srv = polls.clone();
    let (base, handle) = serve_fake(move |_, _, _| {
      polls_srv.fetch_add(1, Ordering::SeqCst);
      (404, json!({}))
    })
    .await;
    let session =
      Session::loopback_for_test("proj-a", &base, "tok").unwrap();
    let err = session
      .wait_operation(
        "global",
        "op-missing",
        None,
        Duration::from_secs(5),
        &|_| {},
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, code::PROVIDER_UNAVAILABLE);
    assert!(err.message.contains("404"));
    assert_eq!(polls.load(Ordering::SeqCst), 3);
    handle.abort();
  }
}
