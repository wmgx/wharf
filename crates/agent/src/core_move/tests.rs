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
      loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap() == 0
          || line == "\r\n"
        {
          break;
        }
        if let Some(value) =
          line.to_ascii_lowercase().trim().strip_prefix("range: ")
        {
          range = Some(value.to_owned());
        }
      }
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
