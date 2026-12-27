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
    max_ready_timeout: Duration::from_secs(3),
    op_timeout: Duration::from_secs(2),
    settle_delay: Duration::ZERO,
    poll_interval: Duration::from_millis(50),
    rollback_retry: Duration::from_millis(50),
    rollback_max_wait: Duration::from_secs(2),
    health_url,
    ..ReplaceConfig::production(None, REPLACE_TOTAL_SECS)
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
        '{{{{.Id}}}}|{{{{.State.Running}}}}|{{{{.State.Status}}}}')
          id=$(cat "c_${{key}}_id")
          st=$(cat "c_${{key}}_status")
          if [ "$st" = "running" ]; then run=true; else run=false; fi
          printf '%s|%s|%s\n' "$id" "$run" "$st"
          ;;
        '{{{{.State.Status}}}}|{{{{.State.ExitCode}}}}|{{{{.RestartCount}}}}|{{{{.State.Error}}}}')
          st=$(cat "c_${{key}}_status")
          code=0
          [ -f "c_${{key}}_exit" ] && code=$(cat "c_${{key}}_exit")
          printf '%s|%s|0|\n' "$st" "$code"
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
      rm -f "c_${{key}}_id" "c_${{key}}_status" "c_${{key}}_logs" "c_${{key}}_exit"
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
    if [ "$MODE" = "stop_fail" ]; then exit 1; fi
    printf 'exited' > "c_${{key}}_status"
    ;;
  run) exit 1 ;;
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
        exit_after_start)
          printf 'exited' > "c_${{key}}_status"
          printf '1' > "c_${{key}}_exit"
          printf 'WARN 连接控制面失败：TLS reset\n' > "c_${{key}}_logs"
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
      if [ "$MODE" = "slow_connect" ] && [ "$(cat "c_${{key}}_id")" = "new-container-id" ]; then
        n=0
        [ -f logs_calls ] && n=$(cat logs_calls)
        n=$((n + 1))
        printf '%s' "$n" > logs_calls
        if [ "$n" -lt 12 ]; then
          printf 'WARN 连接控制面失败：TLS handshake reset (%s)\n' "$n" >> "c_${{key}}_logs"
        else
          printf 'INFO %s\n' "{connected}" >> "c_${{key}}_logs"
        fi
      fi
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
fn keeps_init_flag() {
  let with = serde_json::json!({"HostConfig": {"Init": true}});
  assert!(
    create_args(&with, "wharf-agent")
      .0
      .iter()
      .any(|a| a == "--init")
  );
  for old in [
    serde_json::json!({"HostConfig": {"Init": false}}),
    serde_json::json!({"HostConfig": {"Init": null}}),
    serde_json::json!({"HostConfig": {}}),
  ] {
    assert!(
      !create_args(&old, "wharf-agent")
        .0
        .iter()
        .any(|a| a == "--init")
    );
  }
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
    pull_stall_timeout_secs: None,
    pull_max_timeout_secs: None,
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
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
    pull_stall_timeout_secs: None,
    pull_max_timeout_secs: None,
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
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
async fn replace_cleans_stale_backup_and_rolls_back_on_stop_or_snapshot_failure()
 {
  tokio::time::timeout(Duration::from_secs(2), async {
    let (dir, docker) = replace_docker(
      "wharf-agent",
      "old-agent-id",
      "agent",
      "ok_agent",
    );
    std::fs::write(
      dir.path().join("c_wharf-agent-old_id"),
      "stale-old-id",
    )
    .unwrap();
    std::fs::write(
      dir.path().join("c_wharf-agent-old_status"),
      "exited",
    )
    .unwrap();
    replace_with(
      &docker,
      "old-agent-id",
      "ghcr.io/wmgx/wharf-agent:latest",
      "sha256:old",
      CONNECTED,
      fast_cfg(None),
    )
    .await
    .unwrap();
    let log =
      std::fs::read_to_string(dir.path().join("log")).unwrap();
    let position = |cmd: &str| {
      log
        .find(cmd)
        .unwrap_or_else(|| panic!("缺少 {cmd}：\n{log}"))
    };
    assert!(
      position("rm -f stale-old-id")
        < position("rename old-agent-id wharf-agent-old")
    );
    assert!(
      position("logs new-container-id")
        < position("rm -f old-agent-id")
    );

    // 两种失败都发生在 create 前，原名必须重新指向正在运行的旧容器。
    let check_restored =
      |dir: &tempfile::TempDir, name: &str, id: &str| {
        let read = |file: &str| {
          std::fs::read_to_string(dir.path().join(file)).unwrap()
        };
        assert_eq!(read(&format!("c_{name}_id")), id);
        assert_eq!(read(&format!("c_{name}_status")), "running");
        let log = read("log");
        assert!(!log.contains("create --name"), "{log}");
        log
      };
    let (dir, docker) = replace_docker(
      "wharf-agent",
      "old-agent-id",
      "agent",
      "stop_fail",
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
    .unwrap_err()
    .to_string();
    assert!(
      err.contains("停止旧容器") && err.contains("已恢复旧容器"),
      "{err}"
    );
    let log = check_restored(&dir, "wharf-agent", "old-agent-id");
    assert!(log.contains("stop -t 10 old-agent-id"));

    let (dir, docker) =
      replace_docker("wharf-core", "old-core-id", "core", "normal");
    let mut cfg = fast_cfg(None);
    cfg.restore_snapshot = Some("snap-20261227".into());
    let err = replace_with(
      &docker,
      "old-core-id",
      "ghcr.io/wmgx/wharf-core:latest",
      "sha256:old",
      " 监听 ",
      cfg,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
      err.contains("恢复数据库热快照 snap-20261227 失败")
        && err.contains("已恢复旧容器"),
      "{err}"
    );
    let log = check_restored(&dir, "wharf-core", "old-core-id");
    assert!(log.contains("snapshot restore snap-20261227 --yes"));
  })
  .await
  .unwrap();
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
  assert!(log.contains("start new-container-id"));
  assert!(log.contains("rm -f new-container-id"));
  assert!(log.contains("rename old-core-id wharf-core"));
  assert!(log.contains("start old-core-id"));
  assert!(
    !log.contains("rm -f wharf-core\n"),
    "回滚不得按容器名盲删：\n{log}"
  );
}

#[tokio::test]
async fn core_replace_rolls_back_when_new_container_start_hangs_and_times_out()
 {
  let (dir, docker) =
    replace_docker("wharf-core", "old-core-id", "core", "start_hang");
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
  assert!(err.to_string().contains("启动新容器超时"), "{err}");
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
  let err = replace_with(
    &docker,
    "old-core-id",
    "ghcr.io/wmgx/wharf-core:latest",
    "sha256:old",
    " 监听 ",
    fast_cfg(Some(url)),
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
  assert!(err.to_string().contains("创建新容器超时"), "{err}");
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
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(
    log.contains("rm -f new-late-id"),
    "延迟创建的容器必须按确认 ID 删除：\n{log}"
  );
  assert!(
    !log.contains("rm -f wharf-core\n"),
    "回滚不得按容器名盲删：\n{log}"
  );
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
  assert!(log.contains("start new-container-id"));
  assert!(log.contains("rm -f old-core-id"));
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

#[test]
fn inherits_mounts_labels_resources_ipv6_and_diffs_image_env() {
  let old = serde_json::json!({
    "Config": {
      "Env": ["PATH=/usr/bin", "LANG=C.UTF-8", "WHARF_LOG=debug", "PATH=/custom"],
      "Labels": {"wharf.system": "core", "custom.owner": "ops"},
    },
    "HostConfig": {
      "Binds": ["/srv:/srv"],
      "Mounts": [
        {"Type": "bind", "Source": "/srv", "Target": "/srv"},
        {"Type": "bind", "Source": "/run/docker.sock", "Target": "/var/run/docker.sock", "ReadOnly": false, "BindOptions": {"Propagation": "rslave"}},
        {"Type": "volume", "Source": "wharf-data", "Target": "/data", "ReadOnly": true},
        {"Type": "tmpfs", "Target": "/tmp", "TmpfsOptions": {"SizeBytes": 67108864, "Mode": 448}}
      ],
      "NanoCpus": 1500000000u64,
      "CpuShares": 512u64,
      "Dns": ["1.1.1.1", "8.8.8.8"],
      "SecurityOpt": ["no-new-privileges:true"],
      "Ulimits": [{"Name": "nofile", "Soft": 65536, "Hard": 131072}],
      "RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 5},
      "PortBindings": {
        "7700/tcp": [{"HostIp": "::1", "HostPort": "7700"}],
        "443/udp": [{"HostIp": "127.0.0.1", "HostPort": "443"}]
      }
    }
  });
  let old_image_env =
    vec!["PATH=/usr/bin".into(), "LANG=C.UTF-8".into()];
  let (args, env) =
    create_args_with(&old, "wharf-core", &old_image_env);
  let joined = args.join(" ");
  assert_eq!(
    env,
    vec![
      ("WHARF_LOG".to_string(), "debug".to_string()),
      ("PATH".to_string(), "/custom".to_string()),
    ]
  );
  assert!(joined.contains("--cpus 1.5"));
  assert!(joined.contains("--cpu-shares 512"));
  assert!(joined.contains("--label custom.owner=ops"));
  assert!(joined.contains("--label wharf.system=core"));
  assert_eq!(
    joined.matches("/srv").count(),
    2,
    "Binds 与 Mounts 同目标应去重"
  );
  assert!(joined.contains(
    "--mount type=bind,source=/run/docker.sock,target=/var/run/docker.sock,bind-propagation=rslave"
  ));
  assert!(joined.contains(
    "--mount type=volume,source=wharf-data,target=/data,readonly"
  ));
  assert!(joined.contains(
    "--mount type=tmpfs,target=/tmp,tmpfs-size=67108864,tmpfs-mode=700"
  ));
  assert!(joined.contains("--dns 1.1.1.1 --dns 8.8.8.8"));
  assert!(joined.contains("--security-opt no-new-privileges:true"));
  assert!(joined.contains("--ulimit nofile=65536:131072"));
  assert!(joined.contains("--restart on-failure:5"));
  assert!(joined.contains("-p [::1]:7700:7700"));
  assert!(joined.contains("-p 127.0.0.1:443:443/udp"));
  assert_eq!(
    sock_bind(&old),
    "/run/docker.sock:/var/run/docker.sock"
  );
}

#[tokio::test]
async fn start_skips_when_already_on_image_and_rejects_expected_image_drift()
 {
  tokio::time::timeout(Duration::from_secs(2), async {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
echo "$*" >> log
case "$1 $2" in
  "inspect same"|"inspect old")
    printf '[{"Image":"sha256:%s","Config":{"Image":"ghcr.io/o/app:latest"}}]\n' "$2" ;;
  "inspect ghcr.io/o/app:same") echo '[{"Id":"sha256:same"}]' ;;
  "inspect ghcr.io/o/app:next") echo '[{"Id":"sha256:drifted"}]' ;;
  "pull "*) exit 0 ;;
  *) exit 1 ;;
esac
"#,
    );
    let mut job = UpgradeJob {
      tag: Some("same".into()),
      pull: test_policy(),
      container: Some("same".into()),
      ready: None,
      expected_image: None,
      health_url: None,
      total_timeout_secs: None,
      pull_stall_timeout_secs: None,
      pull_max_timeout_secs: None,
      keep_old_image: false,
      rollback_image: None,
      restore_snapshot: None,
    };
    let ctx = Ctx::detached();
    let agent = || Ok("agent-c".into());
    let result = start_with_agent(&docker, &job, &ctx, agent).await.unwrap();
    assert!(!result.started);

    job.container = Some("old".into());
    job.tag = Some("next".into());
    job.expected_image = Some("sha256:prepared".into());
    let err = start_with_agent(&docker, &job, &ctx, agent).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(err.message.contains("升级镜像已变化"));
    let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert!(log.contains("pull ghcr.io/o/app:same"));
    assert!(log.contains("inspect ghcr.io/o/app:next"));
    assert!(!log.contains("pull ghcr.io/o/app:next"));
    assert!(!log.contains(HELPER), "{log}");
    for op in ["tag ", "create ", "start ", "rm "] {
      assert!(!log.contains(op), "{log}");
    }
  }).await.unwrap();
}

#[tokio::test]
async fn start_checks_busy_before_tag_and_restores_tag_on_failure() {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
log="$WHARF_UPGRADE_LOG"
printf '%s\n' "$*" >> "$log"
case "$1" in
  inspect)
    if [ "$2" = "-f" ] && [ "$4" = "wharf-agent-upgrade" ]; then
      if [ "$WHARF_HELPER_BUSY" = "1" ]; then
        printf 'true\n'
      else
        printf 'false\n'
      fi
    elif [ "$2" = "target-c" ]; then
      printf '[{"Id":"target-c","Name":"/wharf-core","Image":"sha256:old","Config":{"Image":"ghcr.io/o/app:latest"},"HostConfig":{"Binds":[]}}]\n'
    elif [ "$2" = "agent-c" ]; then
      printf '[{"Id":"agent-c","Image":"sha256:agent","HostConfig":{"Binds":[]}}]\n'
    elif [ "$2" = "ghcr.io/o/app:sha-new" ]; then
      printf '[{"Id":"sha256:new"}]\n'
    fi
    ;;
  pull) exit 0 ;;
  tag) exit 0 ;;
  rm) exit 0 ;;
  create) exit 0 ;;
  start)
    printf 'simulated start failure\n' >&2
    exit 1
    ;;
  *) exit 1 ;;
esac
"#,
  );
  let log = dir.path().join("calls.log");
  let job = UpgradeJob {
    tag: Some("sha-new".into()),
    pull: test_policy(),
    container: Some("target-c".into()),
    ready: None,
    expected_image: None,
    health_url: None,
    total_timeout_secs: None,
    pull_stall_timeout_secs: None,
    pull_max_timeout_secs: None,
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
  };

  // 1. HELPER 忙碌时提前返回 Busy，不得打 docker tag。
  let wrap_busy = dir.path().join("docker-busy");
  std::fs::write(
    &wrap_busy,
    format!(
      "#!/bin/sh\nWHARF_HELPER_BUSY=1 WHARF_UPGRADE_LOG='{}' exec '{}' \"$@\"\n",
      log.display(),
      docker.bin
    ),
  )
  .unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
      &wrap_busy,
      std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
  }
  let busy_docker = Docker {
    bin: wrap_busy.to_string_lossy().into_owned(),
    data_dir: docker.data_dir.clone(),
  };
  let err =
    start_with_agent(&busy_docker, &job, &Ctx::detached(), || {
      Ok("agent-c".into())
    })
    .await
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::Busy);
  let calls = std::fs::read_to_string(&log).unwrap();
  assert!(
    !calls.contains("tag "),
    "Busy 时不应提前改写镜像 tag：\n{calls}"
  );

  // 2. 启动接班容器失败时应还原旧镜像 tag。
  let _ = std::fs::remove_file(&log);
  let wrap_fail = dir.path().join("docker-fail");
  std::fs::write(
    &wrap_fail,
    format!(
      "#!/bin/sh\nWHARF_HELPER_BUSY=0 WHARF_UPGRADE_LOG='{}' exec '{}' \"$@\"\n",
      log.display(),
      docker.bin
    ),
  )
  .unwrap();
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
      &wrap_fail,
      std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
  }
  let fail_docker = Docker {
    bin: wrap_fail.to_string_lossy().into_owned(),
    data_dir: docker.data_dir,
  };
  let err =
    start_with_agent(&fail_docker, &job, &Ctx::detached(), || {
      Ok("agent-c".into())
    })
    .await
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentFailed);
  let calls = std::fs::read_to_string(&log).unwrap();
  assert!(
    calls.contains("tag ghcr.io/o/app:sha-new ghcr.io/o/app:latest"),
    "应先打新 tag：\n{calls}"
  );
  assert!(
    calls.contains("tag sha256:old ghcr.io/o/app:latest"),
    "启动失败后应还原旧镜像 tag：\n{calls}"
  );
}

#[tokio::test]
async fn prepare_uses_pull_budget_and_reports_layers_on_stall() {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
case "$1" in
  inspect)
    if [ "$2" = "target-c" ]; then
      printf '[{"Id":"target-c","Name":"/wharf-agent","Image":"sha256:old","Config":{"Image":"ghcr.io/o/wharf-agent:latest"}}]\n'
      exit 0
    fi
    exit 1
    ;;
  pull)
    echo "111111111111: Pulling fs layer"
    echo "222222222222: Pulling fs layer"
    echo "333333333333: Pulling fs layer"
    echo "111111111111: Download complete"
    sleep 10
    ;;
  image)
    exit 0
    ;;
  *) exit 1 ;;
esac
"#,
  );
  let job = UpgradeJob {
    tag: Some("sha-new".into()),
    pull: test_policy(),
    container: Some("target-c".into()),
    ready: None,
    expected_image: None,
    health_url: None,
    total_timeout_secs: None,
    pull_stall_timeout_secs: Some(1),
    pull_max_timeout_secs: Some(10),
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
  };
  let err =
    prepare(&docker, &job, &Ctx::detached()).await.unwrap_err();
  assert_eq!(err.code, ErrorCode::Timeout);
  assert!(
    err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("镜像已拉取 1/3 层，重试会续传")),
    "prepare 拉取卡死应带已拉取 1/3 层提示，实际：{err:?}"
  );
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(
    !log.contains("tag ")
      && !log.contains("create ")
      && !log.contains("start "),
    "拉镜像失败不应影响当前运行容器：\n{log}"
  );
}

#[tokio::test]
async fn core_rollback_does_not_delete_old_container_when_rename_commits_late_and_inspect_errors()
 {
  // 模拟竞态：回滚 rename 已在 dockerd 生效但 CLI 超时返回失败，紧接着下一次 inspect 瞬态报错。
  // 旧逻辑把 inspect 报错折叠成 None 后执行 `rm -f wharf-core` 会误删已改回名的旧容器；
  // 新逻辑按 ID 操作且遇到 inspect 报错绝不盲删，重试后确认旧容器运行。
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
if [ ! -f init-done ]; then
  printf 'old-core-id' > c_wharf-core_id
  printf 'running' > c_wharf-core_status
  touch init-done
fi

resolve_target() {
  t="$1"
  if [ -f "c_${t}_id" ]; then printf '%s' "$t"; return 0; fi
  for f in c_*_id; do
    [ -f "$f" ] || continue
    if [ "$(cat "$f")" = "$t" ]; then
      b="${f#c_}"
      printf '%s' "${b%_id}"
      return 0
    fi
  done
  return 1
}

case "$1" in
  inspect)
    if [ "$2" = "-f" ]; then
      fmt="$3"
      target="$4"
      if [ "$target" = "wharf-core" ] && [ -f fail-next-inspect ]; then
        rm -f fail-next-inspect
        echo "Cannot connect to the Docker daemon" >&2
        exit 1
      fi
      key=$(resolve_target "$target") || {
        echo "Error response from daemon: No such object: $target" >&2
        exit 1
      }
      id=$(cat "c_${key}_id")
      st=$(cat "c_${key}_status")
      if [ "$st" = "running" ]; then run=true; else run=false; fi
      case "$fmt" in
        '{{.Id}}') printf '%s\n' "$id" ;;
        '{{.Id}}|{{.State.Running}}|{{.State.Status}}') printf '%s|%s|%s\n' "$id" "$run" "$st" ;;
        '{{.State.Status}}|{{.State.ExitCode}}|{{.RestartCount}}|{{.State.Error}}') printf '%s|0|0|\n' "$st" ;;
        *) printf '%s\n' "$run" ;;
      esac
      exit 0
    fi
    key=$(resolve_target "$2") || { echo "No such object: $2" >&2; exit 1; }
    id=$(cat "c_${key}_id")
    printf '[{"Id":"%s","Name":"/%s","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core:latest","Env":["WHARF_LISTEN=127.0.0.1:17700"],"Labels":{"wharf.system":"core"},"Cmd":[]},"HostConfig":{"NetworkMode":"host","RestartPolicy":{"Name":"unless-stopped"}}}]\n' "$id" "$key"
    ;;
  rename)
    src="$2"
    dst="$3"
    key=$(resolve_target "$src") || exit 1
    mv "c_${key}_id" "c_${dst}_id"
    mv "c_${key}_status" "c_${dst}_status"
    if [ "$dst" = "wharf-core" ] && [ ! -f rename-late ]; then
      touch rename-late
      touch fail-next-inspect
      echo "context deadline exceeded" >&2
      exit 1
    fi
    exit 0
    ;;
  stop)
    key=$(resolve_target "$4") || exit 1
    printf 'exited' > "c_${key}_status"
    exit 0
    ;;
  create)
    printf 'new-container-id' > c_wharf-core_id
    printf 'created' > c_wharf-core_status
    echo "new-container-id"
    exit 0
    ;;
  start)
    key=$(resolve_target "$2") || exit 1
    id=$(cat "c_${key}_id")
    if [ "$id" = "new-container-id" ]; then
      echo "Error: failed to start containers: wharf-core" >&2
      exit 125
    fi
    printf 'running' > "c_${key}_status"
    exit 0
    ;;
  rm)
    shift
    while [ "$1" = "-f" ]; do shift; done
    target="$1"
    if [ "$target" = "wharf-core" ] || [ "$target" = "old-core-id" ]; then
      touch bad-rm
    fi
    if key=$(resolve_target "$target"); then
      rm -f "c_${key}_id" "c_${key}_status"
      exit 0
    fi
    echo "Error response from daemon: No such container: $target" >&2
    exit 1
    ;;
  logs|tag|rmi) exit 0 ;;
  *) exit 2 ;;
esac
"#,
  );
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
  assert!(
    err.to_string().contains("已恢复旧容器"),
    "实际错误：{err}"
  );
  assert!(
    !dir.path().join("bad-rm").exists(),
    "不得按名字或旧容器 ID 误删旧容器"
  );
  assert!(dir.path().join("rename-late").exists());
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
async fn core_rollback_reports_failure_instead_of_recovered_when_restored_container_missing()
 {
  // 模拟 rename/start 返回 0 但回滚结束后 wharf-core 实际不存在：
  // 旧逻辑未做最终 inspect 核验，会误报“已恢复旧容器”；
  // 新逻辑必须持续重试并在超时后报“回滚失败”，绝不能报“已恢复旧容器”。
  let (_dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
if [ ! -f init-done ]; then
  printf 'old-core-id' > c_wharf-core_id
  printf 'running' > c_wharf-core_status
  touch init-done
fi

resolve_target() {
  t="$1"
  if [ -f "c_${t}_id" ]; then printf '%s' "$t"; return 0; fi
  for f in c_*_id; do
    [ -f "$f" ] || continue
    if [ "$(cat "$f")" = "$t" ]; then
      b="${f#c_}"
      printf '%s' "${b%_id}"
      return 0
    fi
  done
  return 1
}

case "$1" in
  inspect)
    if [ "$2" = "-f" ]; then
      fmt="$3"
      target="$4"
      key=$(resolve_target "$target") || {
        echo "Error response from daemon: No such object: $target" >&2
        exit 1
      }
      id=$(cat "c_${key}_id")
      st=$(cat "c_${key}_status")
      if [ "$st" = "running" ]; then run=true; else run=false; fi
      case "$fmt" in
        '{{.Id}}') printf '%s\n' "$id" ;;
        '{{.Id}}|{{.State.Running}}|{{.State.Status}}') printf '%s|%s|%s\n' "$id" "$run" "$st" ;;
        '{{.State.Status}}|{{.State.ExitCode}}|{{.RestartCount}}|{{.State.Error}}') printf '%s|0|0|\n' "$st" ;;
        *) printf '%s\n' "$run" ;;
      esac
      exit 0
    fi
    key=$(resolve_target "$2") || { echo "No such object: $2" >&2; exit 1; }
    id=$(cat "c_${key}_id")
    printf '[{"Id":"%s","Name":"/%s","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core:latest","Env":["WHARF_LISTEN=127.0.0.1:17700"],"Labels":{"wharf.system":"core"},"Cmd":[]},"HostConfig":{"NetworkMode":"host","RestartPolicy":{"Name":"unless-stopped"}}}]\n' "$id" "$key"
    ;;
  rename)
    src="$2"
    dst="$3"
    if [ "$dst" = "wharf-core" ]; then
      # 假装 rename 成功但未产生 wharf-core（模拟异常/消失）。
      exit 0
    fi
    key=$(resolve_target "$src") || exit 1
    mv "c_${key}_id" "c_${dst}_id"
    mv "c_${key}_status" "c_${dst}_status"
    exit 0
    ;;
  stop)
    key=$(resolve_target "$4") || exit 1
    printf 'exited' > "c_${key}_status"
    exit 0
    ;;
  create)
    printf 'new-container-id' > c_wharf-core_id
    printf 'created' > c_wharf-core_status
    echo "new-container-id"
    exit 0
    ;;
  start)
    if [ "$2" = "new-container-id" ]; then
      echo "Error: failed to start containers: wharf-core" >&2
      exit 125
    fi
    # 假装 start 返回 0，但 wharf-core 并不存在。
    exit 0
    ;;
  rm)
    shift
    while [ "$1" = "-f" ]; do shift; done
    if key=$(resolve_target "$1"); then
      rm -f "c_${key}_id" "c_${key}_status"
      exit 0
    fi
    echo "Error response from daemon: No such container: $1" >&2
    exit 1
    ;;
  logs|tag|rmi) exit 0 ;;
  *) exit 2 ;;
esac
"#,
  );
  let mut cfg = fast_cfg(Some("http://127.0.0.1:1/healthz".into()));
  cfg.rollback_max_wait = Duration::from_millis(300);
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
  let msg = err.to_string();
  assert!(msg.contains("回滚失败"), "应明确报回滚失败，实际：{msg}");
  assert!(
    !msg.contains("已恢复旧容器"),
    "容器不存在时绝不能报已恢复旧容器，实际：{msg}"
  );
}

#[tokio::test]
async fn core_rollback_reports_failure_when_old_container_not_running_after_start()
 {
  // 模拟 docker start 返回 0 但旧容器未进入 Running（仍为 exited）：
  // 必须报“回滚失败”并保留旧容器现场，不能报“已恢复旧容器”。
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
if [ ! -f init-done ]; then
  printf 'old-core-id' > c_wharf-core_id
  printf 'running' > c_wharf-core_status
  touch init-done
fi

resolve_target() {
  t="$1"
  if [ -f "c_${t}_id" ]; then printf '%s' "$t"; return 0; fi
  for f in c_*_id; do
    [ -f "$f" ] || continue
    if [ "$(cat "$f")" = "$t" ]; then
      b="${f#c_}"
      printf '%s' "${b%_id}"
      return 0
    fi
  done
  return 1
}

case "$1" in
  inspect)
    if [ "$2" = "-f" ]; then
      fmt="$3"
      target="$4"
      key=$(resolve_target "$target") || {
        echo "Error response from daemon: No such object: $target" >&2
        exit 1
      }
      id=$(cat "c_${key}_id")
      st=$(cat "c_${key}_status")
      if [ "$st" = "running" ]; then run=true; else run=false; fi
      case "$fmt" in
        '{{.Id}}') printf '%s\n' "$id" ;;
        '{{.Id}}|{{.State.Running}}|{{.State.Status}}') printf '%s|%s|%s\n' "$id" "$run" "$st" ;;
        '{{.State.Status}}|{{.State.ExitCode}}|{{.RestartCount}}|{{.State.Error}}') printf '%s|0|0|\n' "$st" ;;
        *) printf '%s\n' "$run" ;;
      esac
      exit 0
    fi
    key=$(resolve_target "$2") || { echo "No such object: $2" >&2; exit 1; }
    id=$(cat "c_${key}_id")
    printf '[{"Id":"%s","Name":"/%s","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core:latest","Env":["WHARF_LISTEN=127.0.0.1:17700"],"Labels":{"wharf.system":"core"},"Cmd":[]},"HostConfig":{"NetworkMode":"host","RestartPolicy":{"Name":"unless-stopped"}}}]\n' "$id" "$key"
    ;;
  rename)
    key=$(resolve_target "$2") || exit 1
    mv "c_${key}_id" "c_${3}_id"
    mv "c_${key}_status" "c_${3}_status"
    exit 0
    ;;
  stop)
    key=$(resolve_target "$4") || exit 1
    printf 'exited' > "c_${key}_status"
    exit 0
    ;;
  create)
    printf 'new-container-id' > c_wharf-core_id
    printf 'created' > c_wharf-core_status
    echo "new-container-id"
    exit 0
    ;;
  start)
    if [ "$2" = "new-container-id" ]; then
      echo "Error: failed to start containers: wharf-core" >&2
      exit 125
    fi
    # start 返回 0 但容器依然停在 exited，未进入 Running。
    exit 0
    ;;
  rm)
    shift
    while [ "$1" = "-f" ]; do shift; done
    if key=$(resolve_target "$1"); then
      rm -f "c_${key}_id" "c_${key}_status"
      exit 0
    fi
    echo "Error response from daemon: No such container: $1" >&2
    exit 1
    ;;
  logs|tag|rmi) exit 0 ;;
  *) exit 2 ;;
esac
"#,
  );
  let mut cfg = fast_cfg(Some("http://127.0.0.1:1/healthz".into()));
  cfg.rollback_max_wait = Duration::from_millis(300);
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
  let msg = err.to_string();
  assert!(msg.contains("回滚失败"), "应明确报回滚失败，实际：{msg}");
  assert!(
    !msg.contains("已恢复旧容器"),
    "旧容器未进入 Running 时不能报已恢复旧容器，实际：{msg}"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-core_id"))
      .unwrap(),
    "old-core-id",
    "回滚失败后应保留旧容器现场"
  );
}

#[test]
fn replace_keep_old_and_restore_snapshot_args() {
  let old = serde_json::json!({
    "Config": {
      "Env": ["WHARF_DATA_DIR=/data", "OTHER=ignore"],
      "User": "1000:1000"
    },
    "HostConfig": {
      "Binds": ["/var/lib/wharf-core:/data"]
    }
  });
  let (args, env) = snapshot_restore_args(
    &old,
    CORE_ROLLBACK_TAG,
    "20261130-010000Z-upgrade-abcd",
  );
  assert_eq!(env, vec![("WHARF_DATA_DIR".into(), "/data".into())]);
  assert_eq!(
    args,
    vec![
      "run",
      "--rm",
      "--label",
      "wharf.temp=1",
      "-e",
      "WHARF_DATA_DIR",
      "-u",
      "1000:1000",
      "-v",
      "/var/lib/wharf-core:/data",
      "wharf-core-rollback:prev",
      "snapshot",
      "restore",
      "20261130-010000Z-upgrade-abcd",
      "--yes"
    ]
  );
}

#[tokio::test]
async fn pinned_sha_core_upgrade_switches_to_latest_without_mutating_sha_tag()
 {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
printf '%s\n' "$*" >> calls.log
case "$1" in
  inspect)
    if [ "$2" = "-f" ] && [ "$4" = "wharf-agent-upgrade" ]; then
      printf 'false\n'
    elif [ "$2" = "target-sha" ]; then
      printf '[{"Id":"target-sha","Name":"/wharf-core","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core:sha-0442ec5"},"HostConfig":{"Binds":[]}}]\n'
    elif [ "$2" = "target-digest" ]; then
      printf '[{"Id":"target-digest","Name":"/wharf-core","Image":"sha256:old","Config":{"Image":"ghcr.io/wmgx/wharf-core@sha256:1111111111111111111111111111111111111111111111111111111111111111"},"HostConfig":{"Binds":[]}}]\n'
    elif [ "$2" = "agent-c" ]; then
      printf '[{"Id":"agent-c","Image":"sha256:agent","HostConfig":{"Binds":[]}}]\n'
    elif [ "$2" = "ghcr.io/wmgx/wharf-core:sha-4d08beb" ]; then
      printf '[{"Id":"sha256:new-sha"}]\n'
    elif [ "$2" = "ghcr.io/wmgx/wharf-core:latest" ]; then
      printf '[{"Id":"sha256:new-latest"}]\n'
    else
      exit 1
    fi
    ;;
  pull|tag|rm|create|start) exit 0 ;;
  *) exit 1 ;;
esac
"#,
  );

  // 1. 当前是 sha-0442ec5 且指定目标 sha-4d08beb：拉 sha-4d08beb，把新镜像打成 :latest，绝不覆盖 sha-0442ec5。
  let mut job_newer = UpgradeJob {
    tag: Some("sha-4d08beb".into()),
    pull: test_policy(),
    container: Some("target-sha".into()),
    ready: Some(" 监听 ".into()),
    expected_image: None,
    health_url: None,
    total_timeout_secs: None,
    pull_stall_timeout_secs: None,
    pull_max_timeout_secs: None,
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
  };
  let prep = prepare(&docker, &job_newer, &Ctx::detached())
    .await
    .unwrap();
  assert_eq!(prep.image, "ghcr.io/wmgx/wharf-core:sha-4d08beb");
  assert_eq!(prep.image_id.as_deref(), Some("sha256:new-sha"));
  job_newer.expected_image = prep.image_id;
  let started =
    start_with_agent(&docker, &job_newer, &Ctx::detached(), || {
      Ok("agent-c".into())
    })
    .await
    .unwrap();
  assert!(started.started);
  let calls =
    std::fs::read_to_string(dir.path().join("calls.log")).unwrap();
  assert!(
    calls.contains(
      "tag ghcr.io/wmgx/wharf-core:sha-4d08beb ghcr.io/wmgx/wharf-core:latest"
    ),
    "应把新构建打上 :latest 以便后续正常升级：\n{calls}"
  );
  assert!(
    !calls.contains("tag ghcr.io/wmgx/wharf-core:sha-4d08beb ghcr.io/wmgx/wharf-core:sha-0442ec5"),
    "不得篡改旧的不可变 sha-* 标签：\n{calls}"
  );
  assert!(
    calls.contains(
      "replace target-sha ghcr.io/wmgx/wharf-core:latest sha256:old"
    ),
    "接班容器应把控制面切到 :latest：\n{calls}"
  );

  // 2. 当前是 sha-0442ec5 但 tag 为 None（兜底场景）：不重拉 sha-0442ec5，而是拉 :latest 且无需 docker tag。
  let _ = std::fs::remove_file(dir.path().join("calls.log"));
  let mut job_fallback = UpgradeJob {
    tag: None,
    ..job_newer.clone()
  };
  job_fallback.expected_image = None;
  let prep = prepare(&docker, &job_fallback, &Ctx::detached())
    .await
    .unwrap();
  assert_eq!(prep.image, "ghcr.io/wmgx/wharf-core:latest");
  assert_eq!(prep.image_id.as_deref(), Some("sha256:new-latest"));
  job_fallback.expected_image = prep.image_id;
  let started = start_with_agent(
    &docker,
    &job_fallback,
    &Ctx::detached(),
    || Ok("agent-c".into()),
  )
  .await
  .unwrap();
  assert!(started.started);
  let calls =
    std::fs::read_to_string(dir.path().join("calls.log")).unwrap();
  assert!(
    !calls.contains("pull ghcr.io/wmgx/wharf-core:sha-0442ec5"),
    "不得再原地重拉 sha-0442ec5：\n{calls}"
  );
  assert!(
    !calls.contains("\ntag "),
    "已拉取 :latest 时无需额外 docker tag：\n{calls}"
  );
  assert!(
    calls.contains(
      "replace target-sha ghcr.io/wmgx/wharf-core:latest sha256:old"
    ),
    "应把控制面切到 :latest：\n{calls}"
  );

  // 3. 当前是 @sha256:... 摘要引用：升级后同样切到 :latest，不再用旧摘要重建。
  let _ = std::fs::remove_file(dir.path().join("calls.log"));
  let mut job_digest = UpgradeJob {
    tag: Some("sha-4d08beb".into()),
    container: Some("target-digest".into()),
    expected_image: None,
    ..job_newer
  };
  let prep = prepare(&docker, &job_digest, &Ctx::detached())
    .await
    .unwrap();
  job_digest.expected_image = prep.image_id;
  let started =
    start_with_agent(&docker, &job_digest, &Ctx::detached(), || {
      Ok("agent-c".into())
    })
    .await
    .unwrap();
  assert!(started.started);
  let calls =
    std::fs::read_to_string(dir.path().join("calls.log")).unwrap();
  assert!(
    calls.contains(
      "replace target-digest ghcr.io/wmgx/wharf-core:latest sha256:old"
    ),
    "@digest 控制面升级后应切到 :latest：\n{calls}"
  );
}

#[test]
fn slow_connect_renews_ready_wait_past_180s_and_caps_at_600s() {
  let cfg = ReplaceConfig::production(None, REPLACE_TOTAL_SECS);
  assert_eq!(cfg.total_timeout, Duration::from_secs(180));
  assert_eq!(cfg.max_ready_timeout, Duration::from_secs(600));
  let running = ContainerState {
    status: "running".into(),
    exit_code: 0,
    restart_count: 0,
    error: String::new(),
  };

  // 1) 慢连接：新容器持续运行、每 30 秒打印一次重连日志，第 200 秒才出现就绪日志 -> 不回滚。
  let mut wait = ReadyWait::new(cfg.total_timeout, &cfg);
  let mut elapsed = Duration::ZERO;
  let ready_at = loop {
    assert!(!wait.log_budget(elapsed).is_zero());
    let mut logs = String::new();
    for step in 1..=(elapsed.as_secs() / 30) {
      logs.push_str(&format!(
        "WARN 连接控制面失败：TLS handshake reset #{step}\n"
      ));
    }
    if elapsed >= Duration::from_secs(200) {
      logs.push_str(&format!("INFO {CONNECTED}\n"));
    }
    let pair = (logs, String::new());
    match wait.step(
      CONNECTED,
      elapsed,
      cfg.poll_interval,
      Some(&pair),
      Some(&running),
    ) {
      ReadyOutcome::Ready => break elapsed,
      ReadyOutcome::KeepWaiting(step) => elapsed += step,
      ReadyOutcome::Failed(err) => {
        panic!("200 秒才就绪但持续重连的新容器不应超时回滚：{err}");
      }
    }
  };
  assert_eq!(ready_at, Duration::from_secs(200));

  // 2) 持续重连但超过 600 秒总上限仍未就绪 -> 触发超时回滚。
  let mut wait = ReadyWait::new(cfg.total_timeout, &cfg);
  let mut elapsed = Duration::ZERO;
  let err = loop {
    if wait.log_budget(elapsed).is_zero() {
      break wait.timeout_err();
    }
    let mut logs = String::new();
    for step in 1..=(elapsed.as_secs() / 30) {
      logs.push_str(&format!(
        "WARN 连接控制面失败：TLS handshake reset #{step}\n"
      ));
    }
    let pair = (logs, String::new());
    match wait.step(
      CONNECTED,
      elapsed,
      cfg.poll_interval,
      Some(&pair),
      Some(&running),
    ) {
      ReadyOutcome::Ready => panic!("无就绪日志不应判定就绪"),
      ReadyOutcome::KeepWaiting(step) => elapsed += step,
      ReadyOutcome::Failed(err) => break err,
    }
  };
  assert!(
    err.contains("600 秒"),
    "超过总上限应报 600 秒超时，实际：{err}"
  );
  assert_eq!(elapsed, Duration::from_secs(600));
}

#[tokio::test]
async fn agent_replace_slow_connect_keeps_new_container_without_rollback()
 {
  let (dir, docker) = replace_docker(
    "wharf-agent",
    "old-agent-id",
    "agent",
    "slow_connect",
  );
  let mut cfg = fast_cfg(None);
  cfg.total_timeout = Duration::from_secs(2);
  cfg.max_ready_timeout = Duration::from_secs(20);
  cfg.op_timeout = Duration::from_secs(5);
  cfg.poll_interval = Duration::from_millis(200);

  let started = std::time::Instant::now();
  replace_with(
    &docker,
    "old-agent-id",
    "ghcr.io/wmgx/wharf-agent:latest",
    "sha256:old",
    CONNECTED,
    cfg,
  )
  .await
  .expect("持续有重连日志进展的慢连接不应回滚");
  assert!(
    started.elapsed() >= Duration::from_secs(2),
    "应跨过初始无进展窗口后再就绪，实际 {:?}",
    started.elapsed()
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-agent_id"))
      .unwrap(),
    "new-container-id"
  );
  assert_eq!(
    std::fs::read_to_string(dir.path().join("c_wharf-agent_status"))
      .unwrap(),
    "running"
  );
  assert!(!dir.path().join("c_wharf-agent-old_id").exists());
}

#[tokio::test]
async fn agent_replace_rolls_back_immediately_when_new_container_exits()
 {
  let (dir, docker) = replace_docker(
    "wharf-agent",
    "old-agent-id",
    "agent",
    "exit_after_start",
  );
  let mut cfg = ReplaceConfig::production(None, REPLACE_TOTAL_SECS);
  cfg.settle_delay = Duration::ZERO;
  cfg.poll_interval = Duration::from_millis(50);
  cfg.rollback_retry = Duration::from_millis(50);

  let started = std::time::Instant::now();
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
  assert!(
    started.elapsed() < Duration::from_secs(5),
    "容器已退出应立即回滚而不是等超时，实际 {:?}",
    started.elapsed()
  );
  let msg = err.to_string();
  assert!(
    msg.contains("新容器已退出（exit 1）")
      && msg.contains("恢复旧容器"),
    "退出回滚错误应包含退出码和恢复旧容器提示，实际：{msg}"
  );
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
  assert!(!dir.path().join("c_wharf-agent-old_id").exists());
}
