use super::*;
use wharf_api_types::agent::OneTimeSecret;

#[tokio::test]
async fn fetch_resumes_and_checks_hash() {
  let tmp = tempfile::tempdir().unwrap();
  let root = tmp.path().canonicalize().unwrap();
  let move_id = "a".repeat(32);
  let payload = b"01234567";
  let sha256 = hex::encode(Sha256::digest(payload));
  let dir = bundle_dir(&root, &move_id, &sha256).unwrap();
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("http://{}", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    use tokio::io::{AsyncBufReadExt, BufReader};
    for (offset, bytes) in [(0, "0123"), (4, "4567")] {
      let (stream, _) = listener.accept().await.unwrap();
      let mut reader = BufReader::new(stream);
      let mut range = None;
      let mut move_header = false;
      let mut path = String::new();
      reader.read_line(&mut path).await.unwrap();
      assert!(path.starts_with("GET /agent/uploads/"));
      loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap() == 0
          || line == "\r\n"
        {
          break;
        }
        move_header |= line
          .to_ascii_lowercase()
          .starts_with("x-wharf-core-move: ");
        if let Some(value) =
          line.to_ascii_lowercase().trim().strip_prefix("range: ")
        {
          range = Some(value.to_owned());
        }
      }
      assert!(move_header);
      assert_eq!(range, Some(format!("bytes={offset}-")));
      let response = format!(
        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {offset}-7/8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bytes}",
        8 - offset
      );
      let mut stream = reader.into_inner();
      stream.write_all(response.as_bytes()).await.unwrap();
      if offset == 0 {
        sleep(Duration::from_millis(100)).await;
      }
      stream.shutdown().await.unwrap();
    }
  });
  let job = CoreMoveFetchJob {
    local_source: None,
    verify_only: false,
    transfer_timeout_secs: Some(10),
    bwlimit_kbps: None,
    move_id,
    sha256,
    size_bytes: 8,
    token: OneTimeSecret("fixture".into()),
  };
  let result = fetch(&root, &url, job.clone(), &Ctx::detached())
    .await
    .unwrap();
  assert_eq!(result.resumed_from, 0);
  server.await.unwrap();
  assert_eq!(
    fs::read(dir.fd_path().join("bundle.enc"))
      .await
      .unwrap()
      .as_slice(),
    payload
  );
  fs::write(dir.fd_path().join("bundle.enc.part"), b"76543210")
    .await
    .unwrap();
  let bad = fetch(
    &root,
    &url,
    CoreMoveFetchJob {
      sha256: "b".repeat(64),
      ..job
    },
    &Ctx::detached(),
  )
  .await;
  assert!(bad.is_err_and(|error| error.code == ErrorCode::Conflict));
}

#[tokio::test]
async fn restore_reads_password_only_from_stdin() {
  let (tmp, docker) = crate::docker::fake_docker(
    "printf '%s\n' \"$@\" > args; cat > input",
  );
  let secret = OneTimeSecret("stdin-fixture".into());
  assert!(!format!("{secret:?}").contains(&secret.0));
  let result = restore_command(
    &docker,
    "core:test",
    "fixture",
    "fixture",
    false,
  )
  .input(secret.0.as_bytes().to_vec())
  .run(&Ctx::detached())
  .await
  .unwrap();
  assert!(result.success);
  assert!(
    !std::fs::read_to_string(tmp.path().join("args"))
      .unwrap()
      .contains(&secret.0)
  );
  assert_eq!(
    std::fs::read_to_string(tmp.path().join("input")).unwrap(),
    secret.0
  );
}

#[test]
fn meminfo_reads_bytes_and_rejects_missing_fields() {
  let raw = "MemTotal: 100 kB\nMemAvailable: 50 kB\nSwapTotal: 200 kB\nSwapFree: 150 kB\n";
  assert_eq!(meminfo(raw), Some([102400, 51200, 204800, 153600]));
  assert_eq!(meminfo("MemAvailable: 50 kB"), None);
}

#[tokio::test]
async fn staged_image_supports_same_host_upgrade_after_mirrored_native_pull()
 {
  use wharf_api_types::agent::{PullPolicy, UpgradeJob};

  let image_id = format!("sha256:{}", "a".repeat(64));
  let container_id = "b".repeat(64);
  let digest = format!("sha256:{}", "c".repeat(64));
  let script = r#"
printf '%s\n' "$*" >> commands
case "$1" in
  info) echo linux/aarch64 ;;
  pull|tag) ;;
  image)
    case "$4" in
      '{{.Id}}') echo "$IMAGE_ID_FIXTURE" ;;
      '{{.Os}}/{{.Architecture}}') echo linux/arm64 ;;
    esac
    ;;
  create)
    case " $* " in
      *" --name wharf-core "*)
        for ref do :; done
        printf '%s' "$ref" > container-image
        ;;
    esac
    echo "$CONTAINER_ID_FIXTURE"
    ;;
  start|rm|run) ;;
  inspect)
    case "$2" in
      -f) echo false; exit 0 ;;
      ghcr.io/acme/core:*) image='sha256:new'; ref="$2" ;;
      *) image="$IMAGE_ID_FIXTURE"; ref=$(cat container-image) ;;
    esac
    printf '[{"Id":"%s","Image":"%s","Config":{"Image":"%s"}}]\n' "$image" "$image" "$ref"
    ;;
  *) exit 1 ;;
esac
"#.replace("$IMAGE_ID_FIXTURE", &image_id)
  .replace("$CONTAINER_ID_FIXTURE", &container_id);
  let (tmp, docker) = crate::docker::fake_docker(&script);
  let policy = PullPolicy {
    mirrors: [("ghcr.io".into(), vec!["mirror.example".into()])]
      .into(),
    mirrors_only: true,
    attempt_timeout_secs: 10,
    git_proxy: None,
    github_mirror: None,
    registry_proxy: None,
    creds: Default::default(),
  };
  let ctx = Ctx::detached();
  let prepared = prepare(
    &docker,
    CoreMovePrepareJob {
      image: "ghcr.io/acme/core:stable".into(),
      digest: Some(digest.clone()),
      pull: policy.clone(),
    },
    &ctx,
  )
  .await
  .unwrap();
  assert_eq!(prepared.image_id, image_id);
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let listen = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let (mut stream, _) = listener.accept().await.unwrap();
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut reader = BufReader::new(&mut stream);
    loop {
      let mut request = String::new();
      if reader.read_line(&mut request).await.unwrap() == 0
        || request == "\r\n"
      {
        break;
      }
    }
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
  });
  let staged = start_staged(
    &docker,
    &CoreMoveStageJob {
      move_id: "a".repeat(32),
      sha256: "d".repeat(64),
      size_bytes: 10,
      image: prepared.image,
      image_id,
      listen,
      memory_bytes: 64 * 1024 * 1024,
      memory_swap_bytes: 128 * 1024 * 1024,
      archive_existing: false,
      password: OneTimeSecret(String::new()),
      container_env: Default::default(),
    },
    &ctx,
  )
  .await
  .unwrap();
  server.await.unwrap();
  assert_eq!(staged.container_id, container_id);
  for (tag, expected) in
    [(None, "stable"), (Some("next".into()), "next")]
  {
    let mut job = UpgradeJob {
      tag,
      pull: policy.clone(),
      container: Some(staged.container_id.clone()),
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
    let result =
      crate::upgrade::prepare(&docker, &job, &ctx).await.unwrap();
    assert_eq!(result.image, format!("ghcr.io/acme/core:{expected}"));
    assert_eq!(result.image_id.as_deref(), Some("sha256:new"));
    job.expected_image = result.image_id;
    let started =
      crate::upgrade::start_with_agent(&docker, &job, &ctx, || {
        Ok("agent-fixture".into())
      })
      .await
      .unwrap();
    assert!(started.started);
    assert_eq!(started.image, result.image);
  }
  let commands =
    std::fs::read_to_string(tmp.path().join("commands")).unwrap();
  assert!(commands.contains(&format!(
    "pull --platform linux/arm64 mirror.example/acme/core@{digest}"
  )));
  assert!(!commands.contains("pull --platform linux/arm64 ghcr.io/"));
  assert!(
    commands.contains(
      "tag ghcr.io/acme/core:next ghcr.io/acme/core:stable"
    )
  );
  assert!(commands.contains(&format!(
    "replace {container_id} ghcr.io/acme/core:stable"
  )));
}

#[tokio::test]
async fn target_preflight_checks_readonly_host_disk_and_rejects_volume()
 {
  let volume = serde_json::json!({"Mounts":[{"Type":"volume","Destination":"/var/lib/wharf"}]});
  assert!(
    agent_data_bind(&volume, Path::new("/var/lib/wharf")).is_err()
  );
  let (tmp, docker) = crate::docker::fake_docker(
    r#"printf '%s\n' "$@" >> args; echo '1 4096'"#,
  );
  assert_eq!(
    check_restore_dir(&docker, "agent:fixture", &Ctx::detached())
      .await
      .unwrap(),
    (true, 4096 * 1024)
  );
  let args =
    std::fs::read_to_string(tmp.path().join("args")).unwrap();
  assert!(args.contains("type=bind,src=/var/lib,dst=/host,readonly"));
  assert!(args.contains("df -Pk"));
}

#[tokio::test]
async fn prepare_normalizes_pinned_sha_image_to_latest_tag() {
  use wharf_api_types::agent::PullPolicy;

  let image_id = format!("sha256:{}", "e".repeat(64));
  let script = r#"
printf '%s\n' "$*" >> commands
case "$1" in
  info) echo linux/x86_64 ;;
  pull|tag) ;;
  image)
    case "$4" in
      '{{.Id}}') echo "$IMAGE_ID_FIXTURE" ;;
      '{{.Os}}/{{.Architecture}}') echo linux/amd64 ;;
    esac
    ;;
  *) exit 1 ;;
esac
"#
  .replace("$IMAGE_ID_FIXTURE", &image_id);
  let (tmp, docker) = crate::docker::fake_docker(&script);
  let policy = PullPolicy {
    mirrors: Default::default(),
    mirrors_only: false,
    attempt_timeout_secs: 10,
    git_proxy: None,
    github_mirror: None,
    registry_proxy: None,
    creds: Default::default(),
  };
  let prepared = prepare(
    &docker,
    CoreMovePrepareJob {
      image: "ghcr.io/wmgx/wharf-core:sha-0442ec5".into(),
      digest: None,
      pull: policy,
    },
    &Ctx::detached(),
  )
  .await
  .unwrap();
  assert_eq!(prepared.image, "ghcr.io/wmgx/wharf-core:latest");
  assert_eq!(prepared.image_id, image_id);
  let commands =
    std::fs::read_to_string(tmp.path().join("commands")).unwrap();
  assert!(
    commands.contains(
      "pull --platform linux/amd64 ghcr.io/wmgx/wharf-core:sha-0442ec5"
    ),
    "仍应先拉取源构建对应的 sha-* 镜像：\n{commands}"
  );
  assert!(
    commands.contains(&format!(
      "tag {image_id} ghcr.io/wmgx/wharf-core:latest"
    )),
    "拉取后应标记为可升级的 :latest 引用：\n{commands}"
  );
}
