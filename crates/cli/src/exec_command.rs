use std::{
  io::{Read, Write},
  time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Args;
use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{ExecStreamEvent, HostExecResponse, ServiceExecResponse},
};

use crate::{
  client::{CliError, CliResult, Client, seg},
  print,
};

#[derive(Args)]
pub struct ExecArgs {
  /// 执行超时秒数（默认 30，最多 600）。
  #[arg(long)]
  timeout: Option<u64>,
  /// 工作目录，必须是绝对路径。
  #[arg(long)]
  cwd: Option<String>,
  /// 从本地文件读脚本，- 表示标准输入。
  #[arg(long, conflicts_with = "command")]
  script: Option<String>,
  /// 等命令结束后一次性返回输出。
  #[arg(long)]
  no_stream: bool,
}

const LIMIT: usize = 64 * 1024;

fn read_script(reader: impl Read) -> CliResult<String> {
  let mut bytes = Vec::new();
  reader
    .take((LIMIT + 1) as u64)
    .read_to_end(&mut bytes)
    .map_err(|_| ApiError::invalid("无法读取脚本"))?;
  if bytes.len() > LIMIT {
    return Err(ApiError::invalid("脚本不能超过 64 KiB").into());
  }
  String::from_utf8(bytes)
    .map_err(|_| ApiError::invalid("脚本必须使用 UTF-8").into())
}

pub(crate) fn read_exec_source(
  command: Vec<String>,
  script: Option<&str>,
) -> CliResult<String> {
  let command = match script {
    Some("-") => read_script(std::io::stdin().lock())?,
    Some(path) => {
      let file = std::fs::File::open(path).map_err(|e| {
        ApiError::invalid(format!("读取脚本 {path} 失败：{e}"))
      })?;
      read_script(file)?
    }
    None => match command.as_slice() {
      [only] => only.clone(),
      args => args
        .iter()
        .map(|arg| format!("'{}'", arg.replace('\'', "'\"'\"'")))
        .collect::<Vec<_>>()
        .join(" "),
    },
  };
  if command.trim().is_empty() || command.contains('\0') {
    return Err(ApiError::invalid("命令不能为空或包含 NUL").into());
  }
  if command.len() > LIMIT {
    return Err(ApiError::invalid("命令不能超过 64 KiB").into());
  }
  Ok(command)
}

pub(crate) async fn run(
  c: &Client,
  name: &str,
  service: bool,
  container: Option<String>,
  args: ExecArgs,
  command: Vec<String>,
  j: bool,
) -> CliResult<()> {
  let command = read_exec_source(command, args.script.as_deref())?;
  let timeout = args.timeout.unwrap_or(30);
  if !(1..=600).contains(&timeout) {
    return Err(
      ApiError::invalid("超时必须在 1 到 600 秒之间").into(),
    );
  }
  let mut body = json!({ "command": command, "timeout_secs": timeout, "cwd": args.cwd });
  if let Some(container) = container {
    body["container"] = json!(container);
  }
  let resource = if service { "services" } else { "servers" };
  let path = format!("/api/{resource}/{}/exec", seg(name));
  let timeout = Duration::from_secs(timeout + 45);
  let request = async {
    if !j && !args.no_stream {
      let mut done = None;
      let fallback = c
        .post_stream(
          &format!("{path}?stream=1"),
          &body,
          timeout,
          |line| {
            if done.is_some() {
              return Err(
                ApiError::internal("执行流在结束后还有数据").into(),
              );
            }
            let event: ExecStreamEvent = serde_json::from_str(line)
              .map_err(|_| {
              ApiError::internal("执行流事件格式无效")
            })?;
            match event {
              ExecStreamEvent::Stdout { data } => {
                write(&mut std::io::stdout(), &decode(&data)?)?
              }
              ExecStreamEvent::Stderr { data } => {
                write(&mut std::io::stderr(), &decode(&data)?)?
              }
              ExecStreamEvent::Done {
                exit_code,
                truncated,
                ..
              } => {
                done = Some((exit_code, truncated));
              }
              ExecStreamEvent::Error { error } => {
                return Err(error.into());
              }
            }
            Ok(())
          },
        )
        .await?;
      if let Some(response) = fallback {
        let r: HostExecResponse = serde_json::from_slice(&response)
          .map_err(|_| {
          ApiError::internal("无法读取非流式执行结果")
        })?;
        sync_output(&r.stdout, &r.stderr)?;
        return finish(r.exit_code, r.truncated, false);
      }
      let (code, truncated) = done.ok_or_else(|| {
        ApiError::internal("执行流中断，未收到退出状态")
      })?;
      return finish(code, truncated, false);
    }
    if service {
      let r: ServiceExecResponse =
        c.post_timeout(&path, &body, timeout).await?;
      if j {
        print::json(&r);
      } else {
        sync_output(&r.stdout, &r.stderr)?;
      }
      finish(r.exit_code, r.truncated, j)
    } else {
      let r: HostExecResponse =
        c.post_timeout(&path, &body, timeout).await?;
      if j {
        print::json(&r);
      } else {
        sync_output(&r.stdout, &r.stderr)?;
      }
      finish(r.exit_code, r.truncated, j)
    }
  };
  tokio::select! {
    result = request => result,
    _ = tokio::signal::ctrl_c() => {
      if !j {
        eprintln!("正在取消，等待远端清理。再按一次 Ctrl-C 立即退出");
      }
      tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        _ = tokio::signal::ctrl_c() => {}
      }
      if j {
        print::error(&ApiError::new(ErrorCode::Cancelled, "已中止等待远端命令"), true);
      }
      Err(CliError::Exit(130))
    }
  }
}

fn decode(data: &str) -> CliResult<Vec<u8>> {
  STANDARD
    .decode(data)
    .map_err(|_| ApiError::internal("执行流输出编码无效").into())
}

fn write(out: &mut impl Write, data: &[u8]) -> CliResult<()> {
  out
    .write_all(data)
    .and_then(|()| out.flush())
    .map_err(anyhow::Error::from)?;
  Ok(())
}

fn sync_output(stdout: &str, stderr: &str) -> CliResult<()> {
  write(&mut std::io::stdout(), stdout.as_bytes())?;
  write(&mut std::io::stderr(), stderr.as_bytes())
}

fn finish(exit_code: i32, truncated: bool, j: bool) -> CliResult<()> {
  if truncated && !j {
    eprintln!("\n[输出已截断]");
  }
  if exit_code == 0 {
    Ok(())
  } else {
    Err(CliError::Exit(exit_code))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn exec_script_preserves_content_and_rejects_oversize() {
    let script = "echo '$VAR'\nprintf \"%s\\n\" \"$VAR\"\n";
    assert_eq!(read_script(script.as_bytes()).unwrap(), script);
    assert!(read_script(&vec![b'a'; LIMIT + 1][..]).is_err());
  }

  #[test]
  fn exec_passes_through_remote_two_in_json_mode() {
    assert!(matches!(finish(2, false, true), Err(CliError::Exit(2))));
  }
}

pub(crate) async fn batch(
  c: &Client,
  mut servers: Vec<String>,
  all: bool,
  args: ExecArgs,
  command: Vec<String>,
  j: bool,
) -> CliResult<()> {
  use futures_util::{StreamExt, stream};
  let command = read_exec_source(command, args.script.as_deref())?;
  let seconds = args.timeout.unwrap_or(30);
  if !(1..=600).contains(&seconds) {
    return Err(
      ApiError::invalid("超时必须在 1 到 600 秒之间").into(),
    );
  }
  if all {
    servers = c
      .get::<Vec<wharf_api_types::view::ServerView>>("/api/servers")
      .await?
      .into_iter()
      .filter(|row| !row.retired)
      .map(|row| row.name)
      .collect();
  }
  servers.sort();
  servers.dedup();
  if servers.is_empty() {
    return Err(ApiError::invalid("没有可执行的目标机器").into());
  }
  let body =
    json!({"command":command,"timeout_secs":seconds,"cwd":args.cwd});
  let results = stream::iter(servers.into_iter().map(|server| {
    let body = &body;
    async move {
      let path = format!("/api/servers/{}/exec", seg(&server));
      let result = c
        .post_timeout::<_, HostExecResponse>(
          &path,
          body,
          Duration::from_secs(seconds + 45),
        )
        .await;
      (server, result)
    }
  }))
  .buffer_unordered(4);
  let mut rows = tokio::select! {
    _ = tokio::signal::ctrl_c() => return Err(CliError::Exit(130)),
    rows = results.collect::<Vec<_>>() => rows,
  };
  rows.sort_by(|a, b| a.0.cmp(&b.0));
  let ok = rows.iter().all(|(_, result)| {
    result.as_ref().is_ok_and(|r| r.exit_code == 0)
  });
  if j {
    print::json(
      &rows
        .iter()
        .map(|(server, result)| match result {
          Ok(result) => json!({"server":server,"result":result}),
          Err(CliError::Api(error)) => {
            json!({"server":server,"error":error})
          }
          Err(CliError::Exit(code)) => {
            json!({"server":server,"exit_code":code})
          }
        })
        .collect::<Vec<_>>(),
    );
  } else {
    for (server, result) in rows {
      match result {
        Ok(result) => {
          println!("[{server}] 退出码 {}", result.exit_code);
          sync_output(&result.stdout, &result.stderr)?;
          if result.truncated {
            eprintln!("[{server}] 输出已截断");
          }
        }
        Err(CliError::Api(error)) => {
          eprintln!("[{server}] {}", error.message)
        }
        Err(CliError::Exit(code)) => {
          eprintln!("[{server}] 退出码 {code}")
        }
      }
    }
  }
  if ok { Ok(()) } else { Err(CliError::Exit(4)) }
}

#[tokio::test]
async fn batch_exec_keeps_attempting_hosts_after_one_fails() {
  use clap::Parser;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let cli = crate::Cli::try_parse_from([
    "wharf",
    "exec",
    "--servers",
    "s2,s1,s1",
    "--timeout",
    "2",
    "--",
    "pwd",
  ])
  .unwrap();
  let crate::Command::Exec {
    server: None,
    servers,
    all,
    args,
    command,
  } = cli.command
  else {
    panic!("批量执行须接受 --servers，且不要求单机位置参数");
  };
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let mut seen = Vec::new();
    for _ in 0..2 {
      let (mut tcp, _) = listener.accept().await.unwrap();
      let mut head = Vec::new();
      while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
      }
      let head = String::from_utf8(head).unwrap();
      let request = head.lines().next().unwrap();
      let path =
        request.split_whitespace().nth(1).unwrap().to_owned();
      let length: usize = head
        .lines()
        .find_map(|line| {
          let (field, value) = line.split_once(':')?;
          field
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
      let mut body = vec![0; length];
      tcp.read_exact(&mut body).await.unwrap();
      assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["command"],
        "pwd"
      );
      let code = if path.contains("/s1/") { 7 } else { 0 };
      let body = json!({"exit_code":code,"stdout":"","stderr":"","truncated":false,"duration_ms":1}).to_string();
      tcp.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
      seen.push(path);
    }
    seen.sort();
    seen
  });
  let client = Client::test_endpoint(format!("http://{addr}"));
  let result = batch(
    &client,
    servers,
    all,
    args,
    command.into_iter().collect(),
    true,
  )
  .await;
  assert!(matches!(result, Err(CliError::Exit(4))));
  assert_eq!(
    server.await.unwrap(),
    ["/api/servers/s1/exec", "/api/servers/s2/exec"]
  );
}
