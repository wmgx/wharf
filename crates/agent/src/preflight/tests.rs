use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{
  ports::{parse_docker_ps_ports, parse_udp, query_ps_ports},
  *,
};

#[test]
fn parse_udp_extracts_listening_sockets_and_skips_connected() {
  let proc_udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00:00000000     0        0 100 2 0 0
   1: 0100007F:1F90 0200007F:0035 01 00000000:00000000 00:00000000 00:00000000     0        0 101 2 0 0
   2: 0100007F:2328 00000000:0000 07 00000000:00000000 00:00000000 00:00000000     0        0 102 2 0 0
";
  let addrs = parse_udp(proc_udp);
  assert_eq!(
    addrs,
    vec![
      SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
      SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000),
    ]
  );
}

#[test]
fn parse_docker_ps_ports_handles_formats_and_rejects_malformed() {
  let out = concat!(
    "web-1\tweb\t127.0.0.1:20080->80/tcp, [::]:20080->80/tcp, 443/tcp\n",
    "dns-1\t<no value>\t:::5353->53/udp, 0.0.0.0:8000-8001->8000-8001/tcp\n",
  );
  let parsed = parse_docker_ps_ports(out).unwrap();
  assert_eq!(parsed.len(), 5);
  assert_eq!(parsed[0].project.as_deref(), Some("web"));
  assert_eq!(
    (
      parsed[0].proto.as_str(),
      parsed[0].addr.as_str(),
      parsed[0].port
    ),
    ("tcp", "127.0.0.1", 20080)
  );
  assert_eq!(
    (
      parsed[1].proto.as_str(),
      parsed[1].addr.as_str(),
      parsed[1].port
    ),
    ("tcp", "::", 20080)
  );
  assert_eq!(parsed[2].project, None);
  assert_eq!(
    (
      parsed[2].proto.as_str(),
      parsed[2].addr.as_str(),
      parsed[2].port
    ),
    ("udp", "::", 5353)
  );
  assert_eq!(parsed[3].port, 8000);
  assert_eq!(parsed[4].port, 8001);
  assert!(parse_docker_ps_ports("broken-line-no-tabs\n").is_err());
}

#[tokio::test]
async fn query_ps_ports_fails_on_docker_ps_error_or_truncation() {
  let (_dir, docker_err) = crate::docker::fake_docker(
    r#"
echo "daemon busy" >&2
exit 1
"#,
  );
  let err = query_ps_ports(&docker_err, &Ctx::detached())
    .await
    .unwrap_err();
  assert!(err.contains("daemon busy"));

  let (_dir2, docker_trunc) = crate::docker::fake_docker(
    r#"
printf 'web-1\tweb\t127.0.0.1:80->80/tcp [行过长已截断]\n'
exit 0
"#,
  );
  let trunc = query_ps_ports(&docker_trunc, &Ctx::detached())
    .await
    .unwrap_err();
  assert!(trunc.contains("截断"));
}

#[tokio::test]
async fn fs_probe_enforces_concurrency_cap_and_timeout() {
  let sem = Arc::new(Semaphore::new(2));
  let ctx = Ctx::detached();
  let p1 = sem.clone().acquire_owned().await.unwrap();
  let p2 = sem.clone().acquire_owned().await.unwrap();
  let res =
    run_fs_probe_with(&sem, Duration::from_millis(30), &ctx, || 42)
      .await;
  assert_eq!(res, Err(FsProbeError::TimedOut));
  drop((p1, p2));
  let ok =
    run_fs_probe_with(&sem, Duration::from_millis(200), &ctx, || 42)
      .await;
  assert_eq!(ok, Ok(42));
}

#[test]
fn host_path_visibility_matches_container_mountinfo() {
  let mountinfo = "\
101 99 0:50 / / rw,relatime - overlay overlay rw
102 101 8:1 /srv /srv rw,relatime - ext4 /dev/sda1 rw
103 101 8:1 /var/lib/wharf /var/lib/wharf rw,relatime - ext4 /dev/sda1 rw
104 101 0:5 / /proc rw,nosuid - proc proc rw
";
  assert!(host_path_visible_in_container("/srv/app/data", mountinfo));
  assert!(host_path_visible_in_container(
    "/var/lib/wharf/projects",
    mountinfo
  ));
  assert!(!host_path_visible_in_container("/mnt/media", mountinfo));
  assert!(!host_path_visible_in_container("/opt/data", mountinfo));
  assert!(!host_path_visible_in_container("/proc/1", mountinfo));
}

#[test]
fn check_mount_detects_missing_dir_file_and_symlink() {
  let root = tempfile::tempdir_in(
    std::env::temp_dir().canonicalize().unwrap(),
  )
  .unwrap();
  let dir = root.path().join("okdir");
  std::fs::create_dir(&dir).unwrap();
  let file = root.path().join("regular");
  std::fs::write(&file, "x").unwrap();
  let link = root.path().join("sym");
  std::os::unix::fs::symlink(&dir, &link).unwrap();
  let missing = root.path().join("nope");

  let run_one = |p: &Path, kind: PreflightMountKind| {
    check_mount(
      &PreflightMountPath {
        address: "service/app".into(),
        path: p.display().to_string(),
        kind,
        must_exist: kind == PreflightMountKind::ExternalDir,
      },
      false,
      "",
    )
  };

  assert_eq!(
    run_one(&dir, PreflightMountKind::ExternalDir).state,
    PreflightMountState::Ok
  );
  assert_eq!(
    run_one(&missing, PreflightMountKind::ExternalDir).state,
    PreflightMountState::Missing
  );
  assert_eq!(
    run_one(&file, PreflightMountKind::ExternalDir).state,
    PreflightMountState::NotDir
  );
  assert_eq!(
    run_one(&link, PreflightMountKind::ExternalDir).state,
    PreflightMountState::NotDir
  );
  assert_eq!(
    run_one(&file, PreflightMountKind::ComposeBind).state,
    PreflightMountState::Ok
  );
  assert_eq!(
    run_one(&missing, PreflightMountKind::ComposeBind).state,
    PreflightMountState::Missing
  );
}

#[tokio::test]
async fn compose_check_validates_via_stdin_without_temp_files() {
  let (_dir, docker) = crate::docker::fake_docker(
    r#"
if [ "$1" = "compose" ] && [ "$4" = "-f" ] && [ "$5" = "-" ] && [ "$6" = "config" ] && [ "$7" = "--quiet" ]; then
  body=$(cat)
  if printf '%s' "$body" | grep -q "BAD_SYNTAX"; then
    echo "services.web Additional property BAD_SYNTAX is not allowed" >&2
    exit 1
  fi
  exit 0
fi
echo "unexpected args: $*" >&2
exit 2
"#,
  );
  let ok = check_compose(
    &docker,
    &PreflightComposeCheck {
      address: "service/app".into(),
      project: "app".into(),
      compose: "services:\n  web:\n    image: nginx:1\n".into(),
    },
    &Ctx::detached(),
  )
  .await
  .unwrap();
  assert!(ok.ok);
  assert!(ok.error.is_none());

  let bad = check_compose(
    &docker,
    &PreflightComposeCheck {
      address: "service/app".into(),
      project: "app".into(),
      compose: "services:\n  web:\n    BAD_SYNTAX: 1\n".into(),
    },
    &Ctx::detached(),
  )
  .await
  .unwrap();
  assert!(!bad.ok);
  assert!(
    bad
      .error
      .as_deref()
      .is_some_and(|e| e.contains("BAD_SYNTAX"))
  );
}
