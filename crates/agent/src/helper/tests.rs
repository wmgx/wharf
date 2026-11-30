use super::*;

fn host_ro_mount() -> Vec<InspectMount> {
  vec![InspectMount {
    kind: "bind".into(),
    source: "/".into(),
    destination: "/host".into(),
    rw: false,
  }]
}

struct Fixture(InspectContainer);

impl Fixture {
  fn new(
    id: &str,
    name: &str,
    status: &str,
    created: DateTime<Utc>,
    image: &str,
  ) -> Self {
    Self(InspectContainer(
      id.into(),
      format!("/{name}"),
      status.into(),
      created,
      image.into(),
      image.into(),
      Some(BTreeMap::new()),
      None,
      None,
      None,
    ))
  }

  fn labels(mut self, labels: &[(&str, &str)]) -> Self {
    self.0.6 = Some(
      labels
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect(),
    );
    self
  }

  fn sh(mut self, script: &str) -> Self {
    self.0.7 = Some(vec!["sh".into()]);
    self.0.8 = Some(vec!["-c".into(), script.into()]);
    self
  }

  fn cmd(mut self, ep: Option<&[&str]>, cmd: &[&str]) -> Self {
    self.0.7 =
      ep.map(|v| v.iter().copied().map(str::to_string).collect());
    self.0.8 =
      Some(cmd.iter().copied().map(str::to_string).collect());
    self
  }

  fn mounts(mut self, mounts: Vec<InspectMount>) -> Self {
    self.0.9 = Some(mounts);
    self
  }

  fn build(self) -> InspectContainer {
    self.0
  }
}

#[test]
fn sweep_cleans_stale_labeled_and_legacy_helpers() {
  let now = Utc::now();
  let old = now - chrono::Duration::minutes(30);
  let helper_img = "sha256:helper1111";
  let matcher = HelperImageMatcher {
    exact: BTreeSet::from([helper_img.into()]),
    repo: Some("ghcr.io/wmgx/wharf-agent".into()),
    self_id: Some("self-agent-id".into()),
  };

  // 新版带 wharf.helper=1 标签、非运行且超过 10 分钟：应清理。
  for status in ["created", "exited", "dead"] {
    let c = Fixture::new(
      "h1",
      "wharf-helper-exposure-1-aabbcc",
      status,
      old,
      helper_img,
    )
    .labels(&[
      ("wharf.temp", "1"),
      ("wharf.helper", "1"),
      ("wharf.system", "agent"),
    ])
    .sh("ss=$(chroot /host ss -H -tulnp)")
    .mounts(host_ro_mount())
    .build();
    assert!(
      should_sweep(&c, &matcher, now),
      "labeled helper in {status} should be swept"
    );
  }

  // 旧版本残留的匿名 chroot /host 与 wharf-exposure-* 容器：应清理。
  type LabelPair = (&'static str, &'static str);
  struct LegacyCase(
    &'static str,
    &'static str,
    &'static str,
    &'static [LabelPair],
  );
  let legacy_cases = [
    LegacyCase(
      "bold_thompson",
      "created",
      "chroot /host journalctl -u caddy -n 50",
      &[("wharf.system", "agent")],
    ),
    LegacyCase(
      "busy_dhawan",
      "exited",
      "\n{ chroot /host timeout -k 5 20 journalctl",
      &[("wharf.system", "agent"), ("wharf.temp", "1")],
    ),
    LegacyCase(
      "wharf-exposure-1764300000",
      "created",
      "ss=$(chroot /host ss -H -tulnp) || exit $?",
      &[("wharf.system", "agent"), ("wharf.temp", "1")],
    ),
    LegacyCase(
      "kind_newton",
      "created",
      "\nH=\"chroot /host\"\nfor u in $($H systemctl)",
      &[("wharf.system", "agent")],
    ),
    LegacyCase(
      "eager_curie",
      "created",
      "\ngrep '^PRETTY_NAME=' /host/etc/os-release\nchroot /host apt-get -s upgrade",
      &[("wharf.system", "agent"), ("wharf.temp", "1")],
    ),
  ];
  for LegacyCase(name, status, script, labels) in legacy_cases {
    let c = Fixture::new(name, name, status, old, helper_img)
      .labels(labels)
      .sh(script)
      .mounts(host_ro_mount())
      .build();
    assert!(
      should_sweep(&c, &matcher, now),
      "legacy helper {name} should be swept"
    );
  }
}

#[test]
fn sweep_protects_user_containers_and_running_helpers() {
  let now = Utc::now();
  let old = now - chrono::Duration::minutes(30);
  let fresh = now - chrono::Duration::minutes(3);
  let helper_img = "sha256:helper1111";
  let matcher = HelperImageMatcher {
    exact: BTreeSet::from([helper_img.into()]),
    repo: Some("ghcr.io/wmgx/wharf-agent".into()),
    self_id: Some("self-agent-id".into()),
  };

  let protected_cases = [
    // 运行中的新版辅助容器：绝对不删
    Fixture::new(
      "h-run",
      "wharf-helper-host-info-2-aabbcc",
      "running",
      old,
      helper_img,
    )
    .labels(&[("wharf.temp", "1"), ("wharf.helper", "1")])
    .sh("chroot /host journalctl")
    .mounts(host_ro_mount())
    .build(),
    // 未满 10 分钟的新建辅助容器：不删（避免与刚创建的容器竞争）
    Fixture::new(
      "h-fresh",
      "wharf-helper-exposure-3-aabbcc",
      "created",
      fresh,
      helper_img,
    )
    .labels(&[("wharf.temp", "1"), ("wharf.helper", "1")])
    .sh("ss=$(chroot /host ss -H -tulnp)")
    .mounts(host_ro_mount())
    .build(),
    // 未满 10 分钟的旧版辅助容器：不删
    Fixture::new(
      "h-legacy-fresh",
      "fresh_legacy",
      "created",
      fresh,
      helper_img,
    )
    .sh("chroot /host journalctl")
    .mounts(host_ro_mount())
    .build(),
    // 不同镜像的用户容器，即使命令也是 chroot /host
    Fixture::new("u1", "user_alpine", "created", old, "alpine:3.20")
      .sh("chroot /host ls")
      .mounts(host_ro_mount())
      .build(),
    // 同一镜像但命令不是 chroot /host
    Fixture::new("u2", "manual_agent_cmd", "exited", old, helper_img)
      .labels(&[("wharf.system", "agent")])
      .sh("echo hello")
      .mounts(host_ro_mount())
      .build(),
    // 带 compose 项目标签的用户容器
    Fixture::new("u3", "app-web-1", "exited", old, helper_img)
      .labels(&[("com.docker.compose.project", "app")])
      .sh("chroot /host ls")
      .mounts(host_ro_mount())
      .build(),
    // 没有只读 /:/host 挂载（可写挂载不算）
    Fixture::new("u4", "no_host_mount", "created", old, helper_img)
      .sh("chroot /host ls")
      .mounts(vec![InspectMount {
        kind: "bind".into(),
        source: "/".into(),
        destination: "/host".into(),
        rw: true,
      }])
      .build(),
    // 运行中的旧辅助容器
    Fixture::new("u5", "running_legacy", "running", old, helper_img)
      .labels(&[("wharf.temp", "1")])
      .sh("chroot /host journalctl")
      .mounts(host_ro_mount())
      .build(),
    // 普通用户容器
    Fixture::new("u6", "my-nginx", "exited", old, "nginx:latest")
      .cmd(None, &["nginx", "-g", "daemon off;"])
      .build(),
    // 备份 / 任务 / 修复等非辅助容器
    Fixture::new("u7", "wharf-restic-app", "exited", old, helper_img)
      .labels(&[("wharf.temp", "1"), ("wharf.restic.service", "app")])
      .sh("chroot /host ls")
      .mounts(host_ro_mount())
      .build(),
    // agent、core 与升级接班容器本体
    Fixture::new(
      "self-agent-id",
      "wharf-agent",
      "exited",
      old,
      helper_img,
    )
    .labels(&[("wharf.helper", "1")])
    .cmd(Some(&["wharf-agent"]), &["run"])
    .build(),
    Fixture::new("core-id", "wharf-core", "exited", old, helper_img)
      .labels(&[("wharf.helper", "1")])
      .cmd(Some(&["wharf-core"]), &["serve"])
      .build(),
    Fixture::new(
      "upgrade-id",
      "wharf-agent-upgrade",
      "exited",
      old,
      helper_img,
    )
    .labels(&[("wharf.temp", "1")])
    .cmd(Some(&["wharf-agent"]), &["replace"])
    .build(),
  ];
  for c in &protected_cases {
    assert!(
      !should_sweep(c, &matcher, now),
      "protected container {} must NOT be swept",
      c.1
    );
  }
}

#[tokio::test]
async fn run_and_cleanup_force_removes_created_helper_on_failure_and_timeout()
 {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
case "$1" in
  create)
    echo "cid-1"
    exit 0
    ;;
  start)
    # 模拟创建容器后启动失败（exit 125，容器停在 Created）或卡住超时
    if [ -f hang ]; then sleep 10; fi
    exit 125
    ;;
  rm) exit 0 ;;
esac
"#,
  );
  let helper_name = name("host-info");
  assert!(helper_name.starts_with(NAME_PREFIX));
  let cmd = run_cmd(&docker, &helper_name)
    .args(["--entrypoint", "sh", "agent:fixture", "-c", "true"])
    .timeout(Duration::from_secs(5));
  let out =
    run_and_cleanup(&docker, &helper_name, cmd, &Ctx::detached())
      .await
      .unwrap();
  assert!(!out.success);
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(log.contains(&format!("create --name {helper_name}")));
  assert!(log.contains("--label wharf.helper=1"));
  assert!(log.contains(&format!("start -a {helper_name}")));
  assert!(log.contains(&format!("rm -f {helper_name}")));

  // start 超时场景同样强制删除辅助容器。
  std::fs::write(dir.path().join("hang"), "").unwrap();
  let timeout_name = name("exposure");
  let cmd = run_cmd(&docker, &timeout_name)
    .args(["--entrypoint", "sh", "agent:fixture", "-c", "sleep 10"])
    .timeout(Duration::from_millis(400));
  let err =
    run_and_cleanup(&docker, &timeout_name, cmd, &Ctx::detached())
      .await
      .unwrap_err();
  assert_eq!(err.code, wharf_api_types::ErrorCode::Timeout);
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  assert!(log.contains(&format!("create --name {timeout_name}")));
  assert!(log.contains(&format!("start -a {timeout_name}")));
  assert!(log.contains(&format!("rm -f {timeout_name}")));
}

#[tokio::test]
async fn run_and_cleanup_creates_starts_waits_and_always_removes_on_success()
 {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
case "$1" in
  create)
    echo "cid-ok"
    exit 0
    ;;
  start)
    cat > stdin.txt
    printf 'hello-helper\n'
    exit 0
    ;;
  rm) exit 0 ;;
esac
"#,
  );
  let helper_name = name("core-restore");
  let cmd = run_cmd(&docker, &helper_name)
    .args(["-i", "--entrypoint", "sh", "agent:fixture", "-c", "cat"])
    .input(b"secret-pass".to_vec())
    .timeout(Duration::from_secs(2));
  let out =
    run_and_cleanup(&docker, &helper_name, cmd, &Ctx::detached())
      .await
      .unwrap();
  assert!(out.success);
  assert_eq!(out.stdout, "hello-helper\n");
  assert_eq!(
    std::fs::read_to_string(dir.path().join("stdin.txt")).unwrap(),
    "secret-pass"
  );
  let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
  let lines: Vec<&str> = log.lines().collect();
  assert_eq!(lines.len(), 3);
  assert!(
    lines[0].starts_with(&format!("create --name {helper_name}"))
  );
  assert_eq!(lines[1], format!("start -a -i {helper_name}"));
  assert_eq!(lines[2], format!("rm -f {helper_name}"));
}

#[tokio::test]
async fn run_and_cleanup_retries_remove_when_created_container_appears_late()
 {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
echo "$*" >> log
case "$1" in
  create)
    # 模拟 CLI 超时被杀，而 dockerd 稍后才把容器提交进容器表
    sleep 10
    ;;
  rm)
    if [ ! -f rm-seen ]; then
      touch rm-seen
      echo "Error response from daemon: No such container: $3" >&2
      exit 1
    fi
    touch removed-late
    exit 0
    ;;
esac
"#,
  );
  let helper_name = name("late-create");
  let cmd = run_cmd(&docker, &helper_name)
    .args(["--entrypoint", "sh", "agent:fixture", "-c", "true"])
    .timeout(Duration::from_millis(200));
  let err = run_and_cleanup_with_timeouts(
    &docker,
    &helper_name,
    cmd,
    Duration::from_millis(200),
    &[Duration::from_millis(80), Duration::from_millis(150)],
    &Ctx::detached(),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, wharf_api_types::ErrorCode::Timeout);
  for _ in 0..30 {
    if dir.path().join("removed-late").exists() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
  }
  assert!(
    dir.path().join("removed-late").exists(),
    "延迟提交的 Created 容器必须被补删"
  );
}

#[tokio::test]
async fn sweep_once_removes_upgraded_old_agent_legacy_helpers_only() {
  let now = Utc::now();
  let old = (now - chrono::Duration::hours(2)).to_rfc3339();
  let script = format!(
    r#"
case "$1:$2" in
  ps:-aq) printf 'c-legacy\nc-labeled\nc-user\nc-running\n' ;;
  container:inspect)
    printf '%s\n' \
      '["c-legacy","/bold_thompson","created","{old}","sha256:oldagent","sha256:oldagent",{{"wharf.system":"agent","wharf.temp":"1"}},["sh"],["-c","chroot /host journalctl"],[{{"Type":"bind","Source":"/","Destination":"/host","RW":false}}]]' \
      '["c-labeled","/wharf-helper-exposure-1-aabbcc","exited","{old}","sha256:newagent","sha256:newagent",{{"wharf.helper":"1"}},["sh"],["-c","ss=$(chroot /host ss)"],[]]' \
      '["c-user","/user-app","exited","{old}","sha256:userimg","nginx:latest",{{}},null,["nginx"],[{{"Type":"bind","Source":"/","Destination":"/host","RW":false}}]]' \
      '["c-running","/wharf-helper-host-info-2-ddeeff","running","{old}","sha256:newagent","sha256:newagent",{{"wharf.helper":"1"}},["sh"],["-c","chroot /host ls"],[]]'
    ;;
  image:inspect)
    printf '%s\n' '["sha256:oldagent",[],["ghcr.io/wmgx/wharf-agent@sha256:olddigest"],{{"wharf.system":"agent"}},["wharf-agent"]]'
    ;;
  rm:-f)
    printf '%s\n' "$@" > removed
    printf 'c-legacy\nc-labeled\n'
    ;;
  *) exit 2 ;;
esac
"#
  );
  let (dir, docker) = crate::docker::fake_docker(&script);
  let mut matcher = HelperImageMatcher {
    exact: BTreeSet::from(["sha256:newagent".into()]),
    repo: Some("ghcr.io/wmgx/wharf-agent".into()),
    self_id: Some("self-id".into()),
  };
  let count = sweep_once_with_matcher(
    &docker,
    &mut matcher,
    now,
    &Ctx::detached(),
  )
  .await
  .unwrap();
  assert_eq!(count, 2);
  let removed =
    std::fs::read_to_string(dir.path().join("removed")).unwrap();
  assert!(removed.contains("c-legacy"));
  assert!(removed.contains("c-labeled"));
  assert!(!removed.contains("c-user"));
  assert!(!removed.contains("c-running"));
}
