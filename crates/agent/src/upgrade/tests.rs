use super::*;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use wharf_api_types::agent::PullPolicy;

fn test_policy() -> PullPolicy {
  PullPolicy {
    mirrors: Default::default(),
    mirrors_only: false,
    attempt_timeout_secs: 10,
    git_proxy: None,
    github_mirror: None,
    registry_proxy: None,
    creds: Default::default(),
  }
}

fn fast_cfg(health_url: Option<String>) -> ReplaceConfig {
  ReplaceConfig {
    total_timeout: Duration::from_secs(3),
    op_timeout: Duration::from_secs(2),
    settle_delay: Duration::ZERO,
    poll_interval: Duration::from_millis(50),
    rollback_retry: Duration::from_millis(50),
    rollback_max_wait: Duration::from_secs(2),
    health_url,
  }
}

/// 启动一个本地 HTTP 响应桩，按固定状态与正文回应所有请求。
async fn spawn_health_server(
  response: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
          if line == "\r\n" {
            break;
          }
          line.clear();
        }
        let _ = stream.write_all(response.as_bytes()).await;
      });
    }
  });
  (format!("http://{addr}/healthz"), handle)
}

/// 构造带容器状态表的假 docker 脚本，覆盖 create / start / stop / rename / rm / inspect / logs。
fn replace_docker(
  name: &str,
  old_id: &str,
  system_label: &str,
  mode: &str,
) -> (tempfile::TempDir, Docker) {
  let script = format!(
    r#"
echo "$*" >> log
NAME="{name}"
OLD_ID="{old_id}"
MODE="{mode}"

if [ ! -f init-done ]; then
  printf '%s' "$OLD_ID" > "c_${{NAME}}_id"
  printf 'running' > "c_${{NAME}}_status"
  printf '' > "c_${{NAME}}_logs"
  touch init-done
fi

resolve_target() {{
  t="$1"
  if [ -f "c_${{t}}_id" ]; then
    printf '%s' "$t"
    return 0
  fi
  for f in c_*_id; do
    [ -f "$f" ] || continue
    if [ "$(cat "$f")" = "$t" ]; then
      b="${{f#c_}}"
      printf '%s' "${{b%_id}}"
      return 0
    fi
  done
  return 1
}}

case "$1" in
  inspect)
    if [ "$2" = "-f" ]; then
      fmt="$3"
      target="$4"
      key=$(resolve_target "$target") || {{
        echo "Error response from daemon: No such object: $target" >&2
        exit 1
      }}
      case "$fmt" in
        '{{{{.Id}}}}')
          cat "c_${{key}}_id"
          ;;
        '{{{{.State.Status}}}}|{{{{.State.ExitCode}}}}|{{{{.RestartCount}}}}|{{{{.State.Error}}}}')
          st=$(cat "c_${{key}}_status")
          printf '%s|0|0|\n' "$st"
          ;;
        *)
          st=$(cat "c_${{key}}_status")
          if [ "$st" = "running" ]; then echo true; else echo false; fi
          ;;
      esac
      exit 0
    fi
    target="$2"
    key=$(resolve_target "$target") || {{
      echo "Error response from daemon: No such object: $target" >&2
      exit 1
    }}
    id=$(cat "c_${{key}}_id")
    printf '[{{"Id":"%s","Name":"/%s","Image":"sha256:old","Config":{{"Image":"ghcr.io/wmgx/%s:latest","Env":["WHARF_LISTEN=127.0.0.1:17700"],"Labels":{{"wharf.system":"{system_label}"}},"Cmd":[]}},"HostConfig":{{"NetworkMode":"host","RestartPolicy":{{"Name":"unless-stopped"}}}}}}]\n' "$id" "$key" "$NAME"
    ;;
  rm)
    shift
    while [ "$1" = "-f" ]; do shift; done
    target="$1"
    if [ "$MODE" = "late_create_conflict" ] && [ "$target" = "$NAME" ] && [ ! -f rm-tried ]; then
      touch rm-tried
      echo "Error response from daemon: No such container: $target" >&2
      exit 1
    fi
    if key=$(resolve_target "$target"); then
      rm -f "c_${{key}}_id" "c_${{key}}_status" "c_${{key}}_logs"
      exit 0
    fi
    echo "Error response from daemon: No such container: $target" >&2
    exit 1
    ;;
  rename)
    src="$2"
    dst="$3"
    if [ "$MODE" = "late_create_conflict" ] && [ "$dst" = "$NAME" ] && [ ! -f conflict-once ]; then
      touch conflict-once
      printf 'new-late-id' > "c_${{NAME}}_id"
      printf 'created' > "c_${{NAME}}_status"
      printf '' > "c_${{NAME}}_logs"
      echo "Error response from daemon: Conflict. The container name \"/$NAME\" is already in use" >&2
      exit 1
    fi
    if [ -f "c_${{dst}}_id" ]; then
      echo "Error response from daemon: Conflict. The container name \"/$dst\" is already in use" >&2
      exit 1
    fi
    key=$(resolve_target "$src") || exit 1
    mv "c_${{key}}_id" "c_${{dst}}_id"
    mv "c_${{key}}_status" "c_${{dst}}_status"
    mv "c_${{key}}_logs" "c_${{dst}}_logs"
    ;;
  stop)
    target="$4"
    key=$(resolve_target "$target") || exit 1
    printf 'exited' > "c_${{key}}_status"
    ;;
  create)
    if [ "$MODE" = "late_create_conflict" ]; then
      sleep 10
    fi
    printf 'new-container-id' > "c_${{NAME}}_id"
    printf 'created' > "c_${{NAME}}_status"
    printf '' > "c_${{NAME}}_logs"
    echo "new-container-id"
    ;;
  start)
    target="$2"
    key=$(resolve_target "$target") || exit 1
    id=$(cat "c_${{key}}_id")
    if [ "$id" = "new-container-id" ]; then
      case "$MODE" in
        start_fail)
          echo "Error response from daemon: OCI runtime create failed" >&2
          exit 125
          ;;
        start_hang)
          sleep 10
          ;;
        ok_agent)
          printf 'running' > "c_${{key}}_status"
          printf '%s\n' "{connected}" > "c_${{key}}_logs"
          exit 0
          ;;
      esac
    fi
    printf 'running' > "c_${{key}}_status"
    ;;
  logs)
    shift
    while [ "$1" = "--tail" ]; do shift 2; done
    target="$1"
    if key=$(resolve_target "$target"); then
      cat "c_${{key}}_logs"
      exit 0
    fi
    exit 1
    ;;
  rmi)
    exit 0
    ;;
  *)
    exit 2
    ;;
esac
"#,
    connected = CONNECTED,
  );
  crate::docker::fake_docker(&script)
}

#[test]
fn strips_tag_and_digest() {
  assert_eq!(repository("ghcr.io/o/a:latest"), "ghcr.io/o/a");
  assert_eq!(repository("localhost:5000/a"), "localhost:5000/a");
  assert_eq!(repository("a@sha256:abc"), "a");
}

#[test]
fn carries_memory_limits() {
  for bytes in [268435456, 0] {
    let old = serde_json::json!({"HostConfig":{"Memory":bytes,"MemorySwap":bytes}});
    let (args, _) = create_args(&old, "wharf-agent");
    for flag in ["--memory", "--memory-swap"] {
      let value = args
        .windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str());
      let expected = (bytes > 0).then(|| bytes.to_string());
      assert_eq!(value, expected.as_deref());
    }
  }
}

#[test]
fn copies_container_config() {
  let old = serde_json::json!({
    "Config": {"Env": ["A=1"], "User": ""},
    "HostConfig": {
      "Binds": ["/srv:/srv", "/run/d.sock:/var/run/docker.sock"],
      "NetworkMode": "host",
      "RestartPolicy": {"Name": "unless-stopped"},
      "LogConfig": {"Type": "json-file", "Config": {}},
    },
  });
  let (args, env) = create_args(&old, "wharf-agent");
  let args = args.join(" ");
  assert_eq!(env, vec![("A".to_string(), "1".to_string())]);
  assert_eq!(
    args,
    "create --name wharf-agent -e A -v /srv:/srv \
     -v /run/d.sock:/var/run/docker.sock --network host \
     --restart unless-stopped --log-driver json-file"
  );
  assert_eq!(sock_bind(&old), "/run/d.sock:/var/run/docker.sock");
}

#[test]
fn resolve_core_health_url_maps_wildcard_and_port_bindings() {
  let host_default = serde_json::json!({
    "Config": {"Env": [], "Cmd": []},
    "HostConfig": {"NetworkMode": "host"}
  });
  assert_eq!(
    resolve_core_health_url(&host_default),
    "http://127.0.0.1:7700/healthz"
  );

  let host_v6 = serde_json::json!({
    "Config": {"Env": ["WHARF_LISTEN=127.0.0.1:7701"], "Cmd": ["--listen", "[::]:17700"]},
    "HostConfig": {"NetworkMode": "host"}
  });
  assert_eq!(
    resolve_core_health_url(&host_v6),
    "http://[::1]:17700/healthz"
  );

  let bridge_ports = serde_json::json!({
    "Config": {"Env": ["WHARF_LISTEN=0.0.0.0:7700"], "Cmd": []},
    "HostConfig": {
      "NetworkMode": "bridge",
      "PortBindings": {
        "7700/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18800"}]
      }
    }
  });
  assert_eq!(
    resolve_core_health_url(&bridge_ports),
    "http://127.0.0.1:18800/healthz"
  );
}

#[tokio::test]
async fn start_with_agent_uses_create_then_start_and_cleans_up_on_start_failure()
 {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
case "$1" in
  inspect)
    if [ "$2" = "-f" ]; then
      echo "Error response from daemon: No such object: $4" >&2
      exit 1
    fi
    case "$2" in
      core-cid)
        echo '[{"Id":"core-cid","Name":"/wharf-core","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core:latest","Env":["WHARF_LISTEN=127.0.0.1:17700"]},"HostConfig":{"NetworkMode":"host"}}]'
        ;;
      agent-cid)
        echo '[{"Id":"agent-cid","Name":"/wharf-agent","Image":"sha256:agent","HostConfig":{"Binds":["/var/run/docker.sock:/var/run/docker.sock"]}}]'
        ;;
      *)
        echo '[{"Id":"sha256:new"}]'
        ;;
    esac
    ;;
  create) echo "helper-cid"; exit 0 ;;
  start) echo "OCI start error" >&2; exit 125 ;;
  rm) exit 0 ;;
  *) exit 2 ;;
esac
"#,
  );
  let job = UpgradeJob {
    tag: None,
    pull: test_policy(),
    container: Some("core-cid".into()),
    ready: Some(" 监听 ".into()),
    expected_image: Some("sha256:new".into()),
    health_url: Some("http://127.0.0.1:17700/healthz".into()),
    total_timeout_secs: Some(180),
  };
  let err = start_with_agent(&docker, &job, &Ctx::detached(), || {
    Ok("agent-cid".into())
  })
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentFailed);
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(log.contains("create --label wharf.temp=1 --name wharf-agent-upgrade --network host"));
  assert!(
    log.contains("--health-url http://127.0.0.1:17700/healthz")
  );
  assert!(log.contains("--total-timeout-secs 180"));
  assert!(log.contains("start wharf-agent-upgrade"));
  assert!(log.contains("rm -f wharf-agent-upgrade"));
}

#[tokio::test]
async fn start_with_agent_refuses_force_remove_when_inspect_fails() {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
case "$1" in
  inspect)
    if [ "$2" = "-f" ]; then
      echo "Cannot connect to the Docker daemon" >&2
      exit 1
    fi
    case "$2" in
      core-cid)
        echo '[{"Id":"core-cid","Name":"/wharf-core","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core:latest"}}]'
        ;;
      *)
        echo '[{"Id":"sha256:new"}]'
        ;;
    esac
    ;;
  rm) exit 0 ;;
  *) exit 2 ;;
esac
"#,
  );
  let job = UpgradeJob {
    tag: None,
    pull: test_policy(),
    container: Some("core-cid".into()),
    ready: Some(" 监听 ".into()),
    expected_image: Some("sha256:new".into()),
    health_url: None,
    total_timeout_secs: None,
  };
  let err = start_with_agent(&docker, &job, &Ctx::detached(), || {
    Ok("agent-cid".into())
  })
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentFailed);
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(
    !log.contains("rm -f wharf-agent-upgrade"),
    "inspect 异常时绝不能误删可能仍在运行的升级助手"
  );
}

#[tokio::test]
async fn core_replace_rolls_back_when_new_container_start_fails() {
  let (dir, docker) =
    replace_docker("wharf-core", "old-core-id", "core", "start_fail");
  let err = replace_with(
    &docker,
    "old-core-id",
    "ghcr.io/wmgx/wharf-core:latest",
    "sha256:old",
    " 监听 ",
    fast_cfg(Some("http://127.0.0.1:1/healthz".into())),
  )
  .await
  .unwrap_err();
  assert!(err.to_string().contains("恢复旧容器"));
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_id"))
      .unwrap(),
    "old-core-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_status"))
      .unwrap(),
    "running"
  );
  assert!(!dir.path().join("c_wharf-core-old_id").exists());
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(log.contains("create --name wharf-core"));
  assert!(log.contains("start wharf-core"));
  assert!(log.contains("rename wharf-core-old wharf-core"));
}

#[tokio::test]
async fn core_replace_rolls_back_when_new_container_start_hangs_and_times_out()
 {
  let (dir, docker) =
    replace_docker("wharf-core", "old-core-id", "core", "start_hang");
  let mut cfg = fast_cfg(Some("http://127.0.0.1:1/healthz".into()));
  cfg.op_timeout = Duration::from_millis(250);
  cfg.total_timeout = Duration::from_secs(2);
  let err = replace_with(
    &docker,
    "old-core-id",
    "ghcr.io/wmgx/wharf-core:latest",
    "sha256:old",
    " 监听 ",
    cfg,
  )
  .await
  .unwrap_err();
  assert!(err.to_string().contains("恢复旧容器"));
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_id"))
      .unwrap(),
    "old-core-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_status"))
      .unwrap(),
    "running"
  );
  assert!(!dir.path().join("c_wharf-core-old_id").exists());
}

#[tokio::test]
async fn core_replace_rolls_back_when_health_check_times_out() {
  let (url, server) = spawn_health_server(
    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
  )
  .await;
  let (dir, docker) =
    replace_docker("wharf-core", "old-core-id", "core", "normal");
  let mut cfg = fast_cfg(Some(url));
  cfg.total_timeout = Duration::from_millis(450);
  let err = replace_with(
    &docker,
    "old-core-id",
    "ghcr.io/wmgx/wharf-core:latest",
    "sha256:old",
    " 监听 ",
    cfg,
  )
  .await
  .unwrap_err();
  server.abort();
  assert!(err.to_string().contains("恢复旧容器"));
  assert!(err.to_string().contains("健康检查"));
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_id"))
      .unwrap(),
    "old-core-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_status"))
      .unwrap(),
    "running"
  );
  assert!(!dir.path().join("c_wharf-core-old_id").exists());
}

#[tokio::test]
async fn core_replace_retries_rollback_when_late_create_causes_rename_conflict()
 {
  let (dir, docker) = replace_docker(
    "wharf-core",
    "old-core-id",
    "core",
    "late_create_conflict",
  );
  let mut cfg = fast_cfg(Some("http://127.0.0.1:1/healthz".into()));
  cfg.op_timeout = Duration::from_millis(250);
  cfg.total_timeout = Duration::from_secs(2);
  let err = replace_with(
    &docker,
    "old-core-id",
    "ghcr.io/wmgx/wharf-core:latest",
    "sha256:old",
    " 监听 ",
    cfg,
  )
  .await
  .unwrap_err();
  assert!(err.to_string().contains("恢复旧容器"));
  assert!(dir.path().join("conflict-once").exists());
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_id"))
      .unwrap(),
    "old-core-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_status"))
      .unwrap(),
    "running"
  );
  assert!(!dir.path().join("c_wharf-core-old_id").exists());
}

#[tokio::test]
async fn core_replace_succeeds_after_create_start_and_health_ok() {
  let (url, server) = spawn_health_server(
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
  )
  .await;
  let (dir, docker) =
    replace_docker("wharf-core", "old-core-id", "core", "normal");
  replace_with(
    &docker,
    "old-core-id",
    "ghcr.io/wmgx/wharf-core:latest",
    "sha256:old",
    " 监听 ",
    fast_cfg(Some(url)),
  )
  .await
  .unwrap();
  server.abort();
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_id"))
      .unwrap(),
    "new-container-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_status"))
      .unwrap(),
    "running"
  );
  assert!(!dir.path().join("c_wharf-core-old_id").exists());
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(log.contains("create --name wharf-core"));
  assert!(log.contains("--label wharf.system=core"));
  assert!(log.contains("start wharf-core"));
  assert!(log.contains("rm -f wharf-core-old"));
}

#[tokio::test]
async fn agent_replace_rolls_back_on_start_failure_and_ready_timeout()
{
  // 1) 新 agent start 失败（卡在 Created）→ 自动回滚恢复旧 agent
  let (dir, docker) = replace_docker(
    "wharf-agent",
    "old-agent-id",
    "agent",
    "start_fail",
  );
  let err = replace_with(
    &docker,
    "old-agent-id",
    "ghcr.io/wmgx/wharf-agent:latest",
    "sha256:old",
    CONNECTED,
    fast_cfg(None),
  )
  .await
  .unwrap_err();
  assert!(err.to_string().contains("恢复旧容器"));
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-agent_id"))
      .unwrap(),
    "old-agent-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-agent_status"))
      .unwrap(),
    "running"
  );

  // 2) 新 agent 未在总超时内连上控制面 → 自动回滚恢复旧 agent
  let (dir, docker) =
    replace_docker("wharf-agent", "old-agent-id", "agent", "normal");
  let mut cfg = fast_cfg(None);
  cfg.total_timeout = Duration::from_millis(400);
  let err = replace_with(
    &docker,
    "old-agent-id",
    "ghcr.io/wmgx/wharf-agent:latest",
    "sha256:old",
    CONNECTED,
    cfg,
  )
  .await
  .unwrap_err();
  assert!(err.to_string().contains("恢复旧容器"));
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-agent_id"))
      .unwrap(),
    "old-agent-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-agent_status"))
      .unwrap(),
    "running"
  );
}
