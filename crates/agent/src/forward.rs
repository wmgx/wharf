//! 端口转发：`wharf connect` 经控制面中转时，agent 这一端连上目标端口，
//! 读到的字节作为进度推回，控制面送来的输入写给目标。一条 TCP 连接一个请求。

use std::{collections::BTreeMap, net::IpAddr, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::TcpStream,
  sync::mpsc,
};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{ForwardJob, TerminalInput},
};

use crate::{
  docker::Docker,
  exec::Ctx,
  outbound::{DataSender, SendError},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const CHUNK: usize = 32 * 1024;

/// `out` 是发往控制面的通道：等它有空位再读下一块，目标比控制面快时自然限速。
pub async fn run(
  docker: &Docker,
  job: &ForwardJob,
  ctx: &Ctx,
  mut input: mpsc::Receiver<TerminalInput>,
  out: &DataSender,
) -> Result<Value, ApiError> {
  if job.port == 0 {
    return Err(ApiError::invalid("转发端口不能为 0"));
  }
  let addr = if let Some(host) = job.target.as_deref() {
    resolve_host_target(host, job.port, ctx).await?
  } else {
    vec![
      target(docker, job, ctx)
        .await?
        .parse()
        .map_err(|_| ApiError::internal("转发地址无效"))?,
    ]
  };
  let stream = tokio::select! {
    r = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr.as_slice())) => match r {
      Ok(Ok(s)) => s,
      Ok(Err(e)) => return Err(ApiError::new(ErrorCode::AgentFailed, format!("连不上转发目标：{e}"))),
      Err(_) => return Err(ApiError::new(ErrorCode::Timeout, "连接转发目标超时")),
    },
    _ = ctx.cancel.cancelled() => return Err(cancelled()),
  };
  let _ = stream.set_nodelay(true);
  // 空进度表示已连上：控制面收到它才开始送输入，保证输入不会先于本请求到达。
  send(out, ctx, String::new()).await?;
  let (mut rd, mut wr) = stream.into_split();
  let mut buf = vec![0u8; CHUNK];
  let mut total: u64 = 0;
  let mut input_open = true;
  let mut write_closed = false;
  let mut credit = job.window.map(|w| w.max(1));
  loop {
    let can_read = credit.is_none_or(|c| c > 0);
    tokio::select! {
      n = rd.read(&mut buf), if can_read => {
        let n = n.map_err(io)?;
        if n == 0 {
          break;
        }
        if let Some(c) = credit.as_mut() {
          *c = c.saturating_sub(1);
        }
        total += n as u64;
        let line = STANDARD.encode(&buf[..n]);
        send(out, ctx, line).await?;
      }
      msg = input.recv(), if input_open => match msg {
        Some(m) => {
          if let Some(add) = m.credit
            && let Some(c) = credit.as_mut()
          {
            *c = c.saturating_add(add);
          }
          if write_closed {
            continue;
          }
          let Some(data) = m.data.and_then(|d| STANDARD.decode(d).ok()) else { continue };
          // 空数据表示对端不再发送：半关闭写方向，但保持 input_open 以便继续接收流控 credit。
          if data.is_empty() {
            tokio::select! {
              _ = ctx.cancel.cancelled() => return Err(cancelled()),
              r = tokio::time::timeout(SHUTDOWN_TIMEOUT, wr.shutdown()) =>
                r.map_err(|_| ApiError::new(ErrorCode::Timeout, "关闭目标端口写入超时"))?.map_err(io)?,
            }
            write_closed = true;
            continue;
          }
          total += data.len() as u64;
          tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(cancelled()),
            r = tokio::time::timeout(WRITE_TIMEOUT, wr.write_all(&data)) =>
              r.map_err(|_| ApiError::new(ErrorCode::Timeout, "写入目标端口超时"))?.map_err(io)?,
          }
        }
        None => input_open = false,
      },
      _ = ctx.cancel.cancelled() => return Err(cancelled()),
    }
  }
  Ok(Value::from(total))
}

async fn send(
  out: &DataSender,
  ctx: &Ctx,
  line: String,
) -> Result<(), ApiError> {
  out
    .send(line, &ctx.cancel, WRITE_TIMEOUT)
    .await
    .map_err(|err| match err {
      SendError::Cancelled => cancelled(),
      SendError::Timeout => {
        ApiError::new(ErrorCode::Timeout, "转发写入控制面超时")
      }
    })
}

async fn resolve_host_target(
  host: &str,
  port: u16,
  ctx: &Ctx,
) -> Result<Vec<std::net::SocketAddr>, ApiError> {
  use wharf_api_types::net_probe::{blocked_host_target, dns_target};
  if host.len() > 253
    || !dns_target(host)
    || matches!(
      host.trim_end_matches('.').to_ascii_lowercase().as_str(),
      "metadata"
        | "metadata.google.internal"
        | "metadata.azure.internal"
    )
  {
    return Err(ApiError::invalid("目标地址无效或被禁止"));
  }
  let addrs = tokio::select! {
    result = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))) => {
      result.ok().and_then(Result::ok).ok_or_else(|| ApiError::new(ErrorCode::AgentFailed, "解析转发目标失败"))?.collect::<Vec<_>>()
    }
    _ = ctx.cancel.cancelled() => return Err(cancelled()),
  };
  if addrs.is_empty()
    || addrs.iter().any(|a| blocked_host_target(a.ip()))
  {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "转发目标包含云元数据或链路本地地址",
    ));
  }
  Ok(addrs)
}

async fn target(
  docker: &Docker,
  job: &ForwardJob,
  ctx: &Ctx,
) -> Result<String, ApiError> {
  let Some(project) = &job.project else {
    return Ok(format!("127.0.0.1:{}", job.port));
  };
  let state = docker.one_status(project, ctx).await?;
  let container = state
    .containers
    .iter()
    .filter(|c| !c.foreign && c.state == "running")
    .find(|c| job.service.as_deref().is_none_or(|s| s == c.service))
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::NotFound,
        format!("{project} 没有在运行的容器"),
      )
    })?;
  let out = docker
    .cmd()
    .args([
      "inspect",
      "--format",
      "{{json .NetworkSettings.Networks}}",
      &container.name,
    ])
    .timeout(Duration::from_secs(15))
    .run(ctx)
    .await?
    .check("查容器地址")?;
  let ip =
    pick_container_ip(&out.stdout, project).ok_or_else(|| {
      ApiError::new(
        ErrorCode::NotFound,
        format!("容器 {} 没有网络地址", container.name),
      )
      .with_hint("host 网络的容器请用宿主机端口连接")
    })?;
  Ok(format_host_port(&ip, job.port))
}

#[derive(serde::Deserialize)]
#[serde(default)]
#[derive(Default)]
struct NetEndpoint {
  #[serde(rename = "IPAddress")]
  ipv4: String,
  #[serde(rename = "GlobalIPv6Address")]
  ipv6: String,
  #[serde(rename = "Gateway")]
  gateway: String,
  #[serde(rename = "IPv6Gateway")]
  ipv6_gateway: String,
}

fn pick_container_ip(
  networks_json: &str,
  project: &str,
) -> Option<String> {
  let networks: BTreeMap<String, NetEndpoint> =
    serde_json::from_str(networks_json).ok()?;
  let prefix = format!("{project}_");
  networks
    .into_iter()
    .filter_map(|(name, endpoint)| {
      let ip: IpAddr = endpoint
        .ipv4
        .parse()
        .or_else(|_| endpoint.ipv6.parse())
        .ok()?;
      let internal = endpoint.gateway.is_empty()
        && endpoint.ipv6_gateway.is_empty();
      let foreign = !name.starts_with(&prefix);
      Some(((internal, foreign, ip.is_ipv6(), name), ip))
    })
    .min_by(|a, b| a.0.cmp(&b.0))
    .map(|(_, ip)| ip.to_string())
}

fn format_host_port(ip: &str, port: u16) -> String {
  if ip.contains(':') {
    format!("[{ip}]:{port}")
  } else {
    format!("{ip}:{port}")
  }
}

fn cancelled() -> ApiError {
  ApiError::new(ErrorCode::Cancelled, "转发已关闭")
}

fn io(e: std::io::Error) -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, format!("转发：{e}"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pick_ip_prefers_routable_and_brackets_ipv6() {
    let networks = r#"{"a_default":{"IPAddress":"100.64.0.2"},"b":{"GlobalIPv6Address":"fd00::2","IPv6Gateway":"fd00::1"}}"#;
    let ip = pick_container_ip(networks, "a").unwrap();
    assert_eq!(format_host_port(&ip, 5432), "[fd00::2]:5432");
  }

  #[tokio::test]
  async fn host_forward_blocks_metadata_even_when_mapped_to_ipv6() {
    let ctx = Ctx::detached();
    for host in [
      "169.254.169.254",
      "100.100.100.200",
      "::ffff:169.254.169.254",
      "fd00:ec2::254",
    ] {
      assert_eq!(
        resolve_host_target(host, 80, &ctx).await.unwrap_err().code,
        ErrorCode::Forbidden
      );
    }
    let expected =
      "127.0.0.1:5432".parse::<std::net::SocketAddr>().unwrap();
    assert_eq!(
      resolve_host_target("127.0.0.1", 5432, &ctx).await.unwrap(),
      [expected]
    );
  }

  #[tokio::test]
  async fn cancelled_forward_exits_while_outbound_full() {
    let (_out, _ctrl, _logs, mux) = crate::outbound::Outbound::new();
    let out = mux.register(1, 1);
    let ctx = Ctx::detached();
    send(&out, &ctx, String::new()).await.unwrap();
    let cancel = ctx.cancel.clone();
    tokio::spawn(async move { cancel.cancel() });
    let error = tokio::time::timeout(
      Duration::from_millis(100),
      send(&out, &ctx, "data".into()),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Cancelled);
  }

  #[tokio::test]
  async fn forward_respects_window_credit_and_rejects_port_zero() {
    let (_dir, docker) = crate::docker::fake_docker("exit 1");
    let (mut outbound, _ctrl, _logs, mux) =
      crate::outbound::Outbound::new();
    let out = mux.register(1, 8);
    let (_in_tx, in_rx) = mpsc::channel(8);
    let err = run(
      &docker,
      &ForwardJob {
        target: None,
        project: None,
        service: None,
        port: 0,
        window: Some(1),
      },
      &Ctx::detached(),
      in_rx,
      &out,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);

    // 验证信用窗口：window=1 时发完第一块就暂停读目标，收到 credit=2 后发完剩余并正常结束。
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let payload = vec![b'x'; CHUNK + 128];
    let server = tokio::spawn({
      let payload = payload.clone();
      async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(&payload).await.unwrap();
        s.shutdown().await.unwrap();
      }
    });
    let (in_tx, in_rx) = mpsc::channel(8);
    let out2 = mux.register(2, 8);
    let task = tokio::spawn({
      let docker = docker.clone();
      async move {
        run(
          &docker,
          &ForwardJob {
            target: None,
            project: None,
            service: None,
            port,
            window: Some(1),
          },
          &Ctx::detached(),
          in_rx,
          &out2,
        )
        .await
      }
    });

    // 首帧为空进度（ready），第二帧为第一个 CHUNK
    let mut got = Vec::new();
    let mut ready_seen = false;
    while got.is_empty() {
      let msg =
        tokio::time::timeout(Duration::from_secs(2), outbound.recv())
          .await
          .unwrap()
          .unwrap();
      if let wharf_api_types::agent::AgentMsg::Progress {
        line, ..
      } = msg
      {
        if line.is_empty() {
          ready_seen = true;
        } else {
          got.extend_from_slice(&STANDARD.decode(line).unwrap());
        }
      }
    }
    assert!(ready_seen);
    assert!(got.len() <= CHUNK);
    // 窗口已耗尽：短时间内不应继续收到第二块
    assert!(
      tokio::time::timeout(
        Duration::from_millis(120),
        outbound.recv()
      )
      .await
      .is_err()
    );
    // 补充 credit 后应把剩余数据发完并结束
    in_tx
      .send(TerminalInput {
        data: None,
        size: None,
        credit: Some(4),
      })
      .await
      .unwrap();
    while got.len() < payload.len() {
      let msg =
        tokio::time::timeout(Duration::from_secs(2), outbound.recv())
          .await
          .unwrap()
          .unwrap();
      if let wharf_api_types::agent::AgentMsg::Progress {
        line, ..
      } = msg
        && !line.is_empty()
      {
        got.extend_from_slice(&STANDARD.decode(line).unwrap());
      }
    }
    assert_eq!(got, payload);
    assert_eq!(
      task.await.unwrap().unwrap().as_u64(),
      Some(payload.len() as u64)
    );
    server.await.unwrap();
  }
}
