use super::*;

fn test_pull() -> PullPolicy {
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

#[tokio::test]
async fn core_upgrade_rollback_records_audit_and_alert_on_next_boot()
{
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("home", false, |op| match op {
    AgentOp::UpgradeLog => Ok(json!(
      "WARN 新容器没有起来（启动新容器失败：OCI error），恢复旧容器\n\
       WARN 升级失败，已恢复旧容器：启动新容器失败：OCI error\n"
    )),
    other => panic!("unexpected op: {other:?}"),
  });
  let pending = PendingCoreUpgrade {
    from_build: "1111111".into(),
    target_image: "ghcr.io/wmgx/wharf-core:latest".into(),
    actor: "admin".into(),
    server: "home".into(),
    container_id: "a".repeat(64),
    started_at: crate::db::now_ms() - 5_000,
  };
  save_pending_core_upgrade(&state, &pending).await.unwrap();

  check_pending_core_upgrade(
    &state,
    Some("a".repeat(64)),
    Duration::ZERO,
  )
  .await;

  state
    .db
    .call(|c| {
      assert!(crate::db::setting(c, CORE_PENDING_KEY)?.is_none());
      let (actor, method, path, status, detail): (
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
      ) = c
        .query_row(
          "SELECT actor, method, path, status, detail
           FROM audit_log
           WHERE method = 'upgrade_rollback'",
          [],
          |r| {
            Ok((
              r.get(0)?,
              r.get(1)?,
              r.get(2)?,
              r.get(3)?,
              r.get(4)?,
            ))
          },
        )
        .map_err(crate::db::sql_err)?;
      assert_eq!(actor, "admin");
      assert_eq!(method, "upgrade_rollback");
      assert_eq!(path, "/api/upgrade");
      assert_eq!(status, Some(500));
      let detail = detail.unwrap_or_default();
      assert!(detail.contains("已自动回滚"));
      assert!(detail.contains("启动新容器失败"));

      let (source, subject, title, ok): (
        String,
        Option<String>,
        String,
        i64,
      ) = c
        .query_row(
          "SELECT source, subject, title, ok
           FROM alert_history
           WHERE source = 'core_upgrade_rollback'",
          [],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(crate::db::sql_err)?;
      assert_eq!(source, "core_upgrade_rollback");
      assert_eq!(subject.as_deref(), Some("home"));
      assert!(title.contains("已自动回滚"));
      assert_eq!(ok, 0);
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn core_upgrade_success_clears_pending_without_rollback_alert()
{
  let state = crate::rules::tests::test_state();
  let pending = PendingCoreUpgrade {
    from_build: "1111111".into(),
    target_image: "ghcr.io/wmgx/wharf-core:latest".into(),
    actor: "admin".into(),
    server: "home".into(),
    container_id: "a".repeat(64),
    started_at: crate::db::now_ms() - 5_000,
  };
  save_pending_core_upgrade(&state, &pending).await.unwrap();

  check_pending_core_upgrade(
    &state,
    Some("b".repeat(64)),
    Duration::ZERO,
  )
  .await;

  state
    .db
    .call(|c| {
      assert!(crate::db::setting(c, CORE_PENDING_KEY)?.is_none());
      let audits: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM audit_log WHERE method = 'upgrade_rollback'",
          [],
          |r| r.get(0),
        )
        .map_err(crate::db::sql_err)?;
      let alerts: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM alert_history WHERE source = 'core_upgrade_rollback'",
          [],
          |r| r.get(0),
        )
        .map_err(crate::db::sql_err)?;
      assert_eq!(audits, 0);
      assert_eq!(alerts, 0);
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn core_upgrade_job_gates_health_url_by_safe_upgrade_capability()
 {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("home", false, |_| Ok(json!({})));

  // 旧 agent 不带 safe_upgrade 能力位：不下发新字段。
  let old_job = build_core_upgrade_job(
    &state,
    "home",
    test_pull(),
    "a".repeat(64),
    None,
  );
  assert!(old_job.health_url.is_none());
  assert!(old_job.total_timeout_secs.is_none());

  // 新 agent 带 safe_upgrade 能力位：下发健康检查地址和 3 分钟总超时。
  state.hub.enable_mock_safe_upgrade("home");
  let new_job = build_core_upgrade_job(
    &state,
    "home",
    test_pull(),
    "a".repeat(64),
    None,
  );
  assert_eq!(
    new_job.health_url.as_deref(),
    Some("http://127.0.0.1:7700/healthz")
  );
  assert_eq!(
    new_job.total_timeout_secs,
    Some(UPGRADE_REPLACE_TOTAL_SECS)
  );
  assert!(new_job.pull_stall_timeout_secs.is_none());
  assert!(new_job.pull_max_timeout_secs.is_none());

  // 启用 upgrade_pull_v2 能力位后，下发无进展超时与拉取总上限。
  state.hub.enable_mock_upgrade_pull_v2("home");
  let pull_v2_job = build_core_upgrade_job(
    &state,
    "home",
    test_pull(),
    "a".repeat(64),
    None,
  );
  assert_eq!(
    pull_v2_job.pull_stall_timeout_secs,
    Some(PULL_STALL_TIMEOUT.as_secs())
  );
  assert_eq!(
    pull_v2_job.pull_max_timeout_secs,
    Some(CORE_PULL_TIMEOUT.as_secs())
  );
}

#[tokio::test]
async fn core_upgrade_recovery_skips_write_when_core_move_is_frozen()
{
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let database = crate::db::Db::open(&path).unwrap();
  let pending = PendingCoreUpgrade {
    from_build: "1111111".into(),
    target_image: "ghcr.io/wmgx/wharf-core:latest".into(),
    actor: "admin".into(),
    server: "home".into(),
    container_id: "a".repeat(64),
    started_at: crate::db::now_ms() - 5_000,
  };
  let raw = serde_json::to_string(&pending).unwrap();
  database
    .call(move |c| {
      crate::db::set_setting(c, "core_move.fence", Some("move"))?;
      crate::db::set_setting(c, CORE_PENDING_KEY, Some(&raw))?;
      Ok(())
    })
    .await
    .unwrap();
  drop(database);

  let mut state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut state).unwrap();
  s.db = crate::db::Db::open(&path).unwrap();
  s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
    &s.db, &s.locks, None, None, None,
  )
  .await
  .unwrap();
  assert!(state.core_move.frozen());

  check_pending_core_upgrade(
    &state,
    Some("a".repeat(64)),
    Duration::ZERO,
  )
  .await;

  state
    .db
    .call(|c| {
      assert!(crate::db::setting(c, CORE_PENDING_KEY)?.is_some());
      let audits: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM audit_log WHERE method = 'upgrade_rollback'",
          [],
          |r| r.get(0),
        )
        .map_err(crate::db::sql_err)?;
      assert_eq!(audits, 0);
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn agents_after_persists_before_upgrade_retries_and_reports_missed()
 {
  let _lock = crate::rules::tests::TEST_LOCK.lock().await;
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      for name in ["s1", "s2"] {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "server".into(),
            name: name.into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
      }
      // 兼容旧版纯字符串标记。
      crate::db::set_setting(c, AGENTS_AFTER_KEY, Some("old1111"))
    })
    .await
    .unwrap();

  // 模拟 s1 在线但版本落后、s2 暂未重连；同时占用全局锁模拟 Busy。
  state
    .hub
    .mock_agent("s1", false, |_| Ok(serde_json::Value::Null));
  let global = state
    .locks
    .acquire(crate::locks::LockSpec::Global, "占锁测试")
    .unwrap();

  // 第 1 轮（非最终轮）：遇 Busy 与离线机不得删掉 AGENTS_AFTER_KEY。
  assert!(
    !agents_after_step(&state, "new2222", false).await.unwrap()
  );
  let still_set = state
    .db
    .call(|c| crate::db::setting(c, AGENTS_AFTER_KEY))
    .await
    .unwrap();
  assert!(still_set.is_some());

  // 最终轮耗尽后仍有落后/离线服务器（维持 Busy 防后台异步任务污染全局 LIVE_CACHE）：
  // 清理 AGENTS_AFTER_KEY 并持久化漏升告警。
  assert!(agents_after_step(&state, "new2222", true).await.unwrap());
  drop(global);
  let cleared = state
    .db
    .call(|c| crate::db::setting(c, AGENTS_AFTER_KEY))
    .await
    .unwrap();
  assert!(cleared.is_none());

  let snap = snapshot::load(&state.db).await.unwrap();
  let list = issues_for(&state, &snap, "new2222").await;
  assert_eq!(list.len(), 2);
  assert!(list.iter().all(|i| i.code == "agent_upgrade_missed"));

  // s1 升级成功后从漏升名单自动清除，只剩 s2。
  clear_missed_server(&state, "s1").await;
  let list = issues_for(&state, &snap, "new2222").await;
  assert_eq!(list.len(), 1);
  assert_eq!(
    list[0].subject.as_ref().map(|s| s.name.as_str()),
    Some("s2")
  );
}

async fn seed_outdated_server(state: &AppState, name: &str) {
  let name = name.to_string();
  state
    .db
    .call(move |c| {
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "server".into(),
          name: name.clone(),
          spec: serde_json::json!({}),
          meta: serde_json::json!({}),
        },
      )?;
      let report =
        serde_json::to_string(&wharf_api_types::agent::AgentReport {
          build: "old1111".into(),
          ..Default::default()
        })
        .map_err(crate::db::json_err)?;
      c.execute(
        "INSERT INTO agents (server, report) VALUES (?1, ?2)",
        rusqlite::params![name, report],
      )
      .map_err(crate::db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn agent_upgrade_slow_11m_pull_succeeds_and_uses_short_swap_timeout()
 {
  let state = crate::rules::tests::test_state();
  seed_outdated_server(&state, "home").await;
  let (mut req_rx, _cancel_rx) = state.hub.mock_agent_channel("home");
  state.hub.enable_mock_safe_upgrade("home");
  state.hub.enable_mock_upgrade_pull_v2("home");

  let start = tokio::time::Instant::now();
  let agent = tokio::spawn(async move {
    // 第一步：UpgradePrepare 单独拉镜像，总上限 30 分钟、无进展 3 分钟。
    let prep_req = req_rx.recv().await.unwrap();
    assert_eq!(
      prep_req.timeout_ms,
      PULL_MAX_TIMEOUT.as_millis() as u64
    );
    let AgentOp::UpgradePrepare(prep_job) = &prep_req.op else {
      panic!("第一步应为 UpgradePrepare，实际 {:?}", prep_req.op);
    };
    assert!(prep_job.container.is_none());
    assert!(prep_job.expected_image.is_none());
    assert_eq!(
      prep_job.pull_stall_timeout_secs,
      Some(PULL_STALL_TIMEOUT.as_secs())
    );
    assert_eq!(
      prep_job.pull_max_timeout_secs,
      Some(PULL_MAX_TIMEOUT.as_secs())
    );
    prep_req.progress("拉取 ghcr.io/wmgx/wharf-agent:sha-new");
    for step in 1..=12usize {
      tokio::time::sleep(Duration::from_secs(55)).await;
      prep_req.progress(format!("仍在拉取，已用 {step} 分钟"));
      prep_req.progress(format!(
        "镜像层：已下载 {step}/12，已解压 {step}/12"
      ));
    }
    prep_req.reply(Ok(json!({
      "image": "ghcr.io/wmgx/wharf-agent:sha-new",
      "image_id": "sha256:new"
    })));

    // 第二步：Upgrade 换容器携带 expected_image，且使用较短超时（180 秒）。
    let swap_req = req_rx.recv().await.unwrap();
    assert_eq!(swap_req.timeout_ms, SWAP_TIMEOUT.as_millis() as u64);
    let AgentOp::Upgrade(swap_job) = &swap_req.op else {
      panic!("第二步应为 Upgrade，实际 {:?}", swap_req.op);
    };
    assert_eq!(
      swap_job.expected_image.as_deref(),
      Some("sha256:new")
    );
    assert!(swap_job.pull_stall_timeout_secs.is_none());
    assert!(swap_job.pull_max_timeout_secs.is_none());
    assert_eq!(
      swap_job.total_timeout_secs,
      Some(UPGRADE_REPLACE_TOTAL_SECS)
    );
    swap_req.reply(Ok(json!({
      "image": "ghcr.io/wmgx/wharf-agent:sha-new",
      "started": false
    })));
  });

  let cancel = CancellationToken::new();
  let progress: ProgressFn = Arc::new(|_| {});
  upgrade_with_timeouts(
    &state,
    "home",
    progress,
    &cancel,
    AgentUpgradeTimeouts::default(),
  )
  .await
  .unwrap();
  agent.await.unwrap();
  assert!(
    start.elapsed() >= Duration::from_secs(11 * 60),
    "11 分钟持续有层进度的拉取不应超时，实际 {:?}",
    start.elapsed()
  );
}

#[tokio::test(start_paused = true)]
async fn agent_upgrade_pull_stall_3m_fails_without_swapping_and_reports_layers()
 {
  let state = crate::rules::tests::test_state();
  seed_outdated_server(&state, "home").await;
  let (mut req_rx, mut cancel_rx) =
    state.hub.mock_agent_channel("home");
  state.hub.enable_mock_upgrade_pull_v2("home");

  let start = tokio::time::Instant::now();
  let cancel = CancellationToken::new();
  let progress: ProgressFn = Arc::new(|_| {});
  let (res, ()) = tokio::join!(
    upgrade_with_timeouts(
      &state,
      "home",
      progress,
      &cancel,
      AgentUpgradeTimeouts {
        pull_stall_grace: Duration::ZERO,
        ..Default::default()
      },
    ),
    async {
      let prep_req = req_rx.recv().await.unwrap();
      let prep_id = prep_req.id;
      assert!(matches!(prep_req.op, AgentOp::UpgradePrepare(_)));
      tokio::time::sleep(Duration::from_secs(10)).await;
      prep_req.progress("镜像层：已下载 3/6，已解压 2/6");
      tokio::select! {
        cancelled = cancel_rx.recv() => {
          assert_eq!(cancelled, Some(prep_id), "应通知 agent 取消拉取请求");
        }
        () = async {
          for min in 1..=4u32 {
            tokio::time::sleep(Duration::from_secs(60)).await;
            prep_req.progress(format!("仍在拉取，已用 {min} 分钟"));
            prep_req.progress("镜像层：已下载 3/6，已解压 2/6");
          }
          std::future::pending::<()>().await;
        } => {}
      }
    }
  );
  let err = res.unwrap_err();
  assert_eq!(err.code, ErrorCode::Timeout);
  assert!(
    err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("镜像已拉取 3/6 层，重试会续传")),
    "拉取无进展超时应提示已拉取层数并可续传，实际：{err:?}"
  );
  assert!(
    start.elapsed() >= Duration::from_secs(190)
      && start.elapsed() < Duration::from_secs(210),
    "应在无进展 3 分钟时终止，实际 {:?}",
    start.elapsed()
  );
  assert!(
    req_rx.try_recv().is_err(),
    "拉镜像超时后不得下发 Upgrade 换容器请求"
  );
}

#[tokio::test]
async fn upgrade_each_surfaces_pull_resume_hint_on_agent_pull_failure()
 {
  let state = crate::rules::tests::test_state();
  seed_outdated_server(&state, "home").await;
  let (mut req_rx, _cancel_rx) = state.hub.mock_agent_channel("home");
  state.hub.enable_mock_upgrade_pull_v2("home");

  let agent = tokio::spawn(async move {
    let req = req_rx.recv().await.unwrap();
    assert!(matches!(req.op, AgentOp::UpgradePrepare(_)));
    req.progress("镜像层：已下载 4/7，已解压 3/7");
    req.reply(Err(ApiError::new(
      ErrorCode::Timeout,
      "docker pull 连续 180 秒无进展，已终止",
    )));
    // 拉镜像失败后不得再发 Upgrade 换容器请求。
    assert!(req_rx.try_recv().is_err());
  });

  let logs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  let logs_sink = logs.clone();
  let progress: ProgressFn = Arc::new(move |line| {
    logs_sink.lock().unwrap().push(line);
  });
  let cancel = CancellationToken::new();
  let err = upgrade_each(&state, &["home".into()], progress, &cancel)
    .await
    .unwrap_err();
  agent.await.unwrap();

  assert_eq!(err.code, ErrorCode::AgentFailed);
  assert!(
    err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("镜像已拉取 4/7 层，重试会续传")),
    "upgrade_each 返回错误应带出层数续传提示，实际：{err:?}"
  );
  let joined = logs.lock().unwrap().join("\n");
  assert!(
    joined.contains("镜像已拉取 4/7 层，重试会续传"),
    "进度日志应包含层数续传提示，实际：\n{joined}"
  );
}

#[tokio::test]
async fn agent_upgrade_legacy_agent_without_upgrade_pull_v2_uses_single_upgrade()
 {
  let state = crate::rules::tests::test_state();
  seed_outdated_server(&state, "legacy").await;
  let (mut req_rx, _cancel_rx) =
    state.hub.mock_agent_channel("legacy");

  let agent = tokio::spawn(async move {
    let req = req_rx.recv().await.unwrap();
    assert_eq!(
      req.timeout_ms,
      LEGACY_PULL_TIMEOUT.as_millis() as u64
    );
    let AgentOp::Upgrade(job) = &req.op else {
      panic!("旧 agent 应沿用单次 Upgrade，实际 {:?}", req.op);
    };
    assert!(job.expected_image.is_none());
    assert!(job.pull_stall_timeout_secs.is_none());
    assert!(job.pull_max_timeout_secs.is_none());
    req.reply(Ok(json!({
      "image": "ghcr.io/wmgx/wharf-agent:sha-new",
      "started": false
    })));
  });

  let cancel = CancellationToken::new();
  let progress: ProgressFn = Arc::new(|_| {});
  upgrade(&state, "legacy", progress, &cancel).await.unwrap();
  agent.await.unwrap();
}

#[tokio::test]
async fn core_upgrade_tag_resolves_pinned_sha_to_newer_or_latest_and_supports_override()
 {
  let state = crate::rules::tests::test_state();

  // 1. 当前镜像是固定 sha-* 标签且 newer 存在：目标必须切到 sha-<newer>，不能再发 None。
  let tag_newer = resolve_core_upgrade_tag(
    None,
    Some("ghcr.io/wmgx/wharf-core:sha-0442ec5"),
    Some("4d08beb"),
  );
  assert_eq!(tag_newer.as_deref(), Some("sha-4d08beb"));
  let job = build_core_upgrade_job(
    &state,
    "home",
    test_pull(),
    "a".repeat(64),
    tag_newer,
  );
  assert_eq!(job.tag.as_deref(), Some("sha-4d08beb"));

  // 2. 当前镜像是固定 sha-* 或 @sha256:... 但 newer 缺失：退回 latest。
  assert_eq!(
    resolve_core_upgrade_tag(
      None,
      Some("ghcr.io/wmgx/wharf-core:sha-0442ec5"),
      None,
    )
    .as_deref(),
    Some("latest")
  );
  assert_eq!(
    resolve_core_upgrade_tag(
      None,
      Some("ghcr.io/wmgx/wharf-core@sha256:0123456789abcdef"),
      None,
    )
    .as_deref(),
    Some("latest")
  );

  // 3. 官方 :latest 有 newer 时直拉 sha-<newer>，无 newer 时用 latest。
  assert_eq!(
    resolve_core_upgrade_tag(
      None,
      Some("ghcr.io/wmgx/wharf-core:latest"),
      Some("4d08beb"),
    )
    .as_deref(),
    Some("sha-4d08beb")
  );
  assert_eq!(
    resolve_core_upgrade_tag(
      None,
      Some("ghcr.io/wmgx/wharf-core:latest"),
      None,
    )
    .as_deref(),
    Some("latest")
  );

  // 4. 自定义可变标签（例如私有通道或测试 :move）不强改标签，也不触发 GitHub 查询。
  assert_eq!(
    resolve_core_upgrade_tag(
      None,
      Some("127.0.0.1:5000/wharf-core:move"),
      Some("4d08beb"),
    ),
    None
  );
  assert!(!needs_latest_check(
    None,
    Some("127.0.0.1:5000/wharf-core:move")
  ));
  assert!(needs_latest_check(
    None,
    Some("ghcr.io/wmgx/wharf-core:sha-0442ec5")
  ));

  // 5. 显式 --tag 始终优先，非法标签被拒绝。
  assert_eq!(
    resolve_core_upgrade_tag(
      Some("sha-1234567"),
      Some("ghcr.io/wmgx/wharf-core:sha-0442ec5"),
      Some("4d08beb"),
    )
    .as_deref(),
    Some("sha-1234567")
  );
  assert!(!needs_latest_check(
    Some("sha-1234567"),
    Some("ghcr.io/wmgx/wharf-core:sha-0442ec5")
  ));
  assert_eq!(
    validate_upgrade_tag(" sha-4d08beb ").unwrap(),
    "sha-4d08beb"
  );
  assert_eq!(validate_upgrade_tag("latest").unwrap(), "latest");
  for bad in ["", " ", "-bad", ".bad", "a/b", "a:b", "a@sha256:1"] {
    assert!(
      validate_upgrade_tag(bad).is_err(),
      "应拒绝非法标签 {bad:?}"
    );
  }

  // 6. 未启动升级且未手动指定 tag 时带出 check_error，已启动或手动指定 tag 时不附带。
  let mut unchanged = UpgradeResult {
    image: "ghcr.io/wmgx/wharf-core:latest".into(),
    started: false,
    check_error: None,
  };
  attach_check_error(
    &mut unchanged,
    None,
    Some("连不上 GitHub：TLS reset".into()),
  );
  assert_eq!(
    unchanged.check_error.as_deref(),
    Some("连不上 GitHub：TLS reset")
  );

  let mut explicit = UpgradeResult {
    image: "ghcr.io/wmgx/wharf-core:sha-4d08beb".into(),
    started: false,
    check_error: None,
  };
  attach_check_error(
    &mut explicit,
    Some("sha-4d08beb"),
    Some("连不上 GitHub：TLS reset".into()),
  );
  assert!(explicit.check_error.is_none());

  let mut started = UpgradeResult {
    image: "ghcr.io/wmgx/wharf-core:latest".into(),
    started: true,
    check_error: None,
  };
  attach_check_error(
    &mut started,
    None,
    Some("连不上 GitHub：TLS reset".into()),
  );
  assert!(started.check_error.is_none());
}

#[tokio::test]
async fn core_check_proxies_collects_via_git_proxy_and_pull_proxy() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call_credentials(|c, key| {
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "server".into(),
          name: "exit-node".into(),
          spec: json!({
            "egress": { "presets": ["github"] },
            "private_addr": { "ip": "100.64.0.9", "network": "tailscale" }
          }),
          meta: json!({}),
        },
      )?;
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "server".into(),
          name: "core-node".into(),
          spec: json!({
            "via": "exit-node",
            "git_proxy": "http://100.64.0.9:8118",
            "pull_proxy": "http://100.64.0.9:8119"
          }),
          meta: json!({}),
        },
      )?;
      c.execute(
        "INSERT INTO agents (server, public_key) VALUES ('core-node', 'pub-fixture')",
        [],
      )
      .map_err(crate::db::sql_err)?;
      crate::db::set_setting(
        c,
        crate::core_node::SERVER_KEY,
        Some("core-node"),
      )?;
      crate::db::set_setting(
        c,
        crate::core_node::PUBKEY_KEY,
        Some("pub-fixture"),
      )?;
      key.put_secret(
        c,
        crate::egress::TOKEN_SECRET,
        "tok123",
        crate::db::now_ms(),
        false,
      )?;
      Ok(())
    })
    .await
    .unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  let proxies = core_check_proxies(&snap, None);
  assert_eq!(
    proxies,
    vec![
      wharf_providers::http::ProxyEndpoint::from_url(
        crate::egress::local_url()
      ),
      wharf_providers::http::ProxyEndpoint {
        url: format!(
          "http://100.64.0.9:{}",
          wharf_api_types::egress::SERVE_PORT
        ),
        basic_auth: Some(("wharf".into(), "tok123".into())),
      },
      wharf_providers::http::ProxyEndpoint::from_url(
        "http://100.64.0.9:8118"
      ),
      wharf_providers::http::ProxyEndpoint::from_url(
        "http://100.64.0.9:8119"
      ),
    ]
  );
}

#[tokio::test(start_paused = true)]
async fn agent_upgrade_waits_for_slow_reconnect_past_old_240s_limit()
{
  assert!(
    RECONNECT_WAIT >= Duration::from_secs(600),
    "控制面等待新 agent 连回超时不应小于 agent 侧 600 秒上限，实际 {:?}",
    RECONNECT_WAIT
  );

  let state = crate::rules::tests::test_state();
  seed_outdated_server(&state, "home").await;
  let (mut req_rx, _cancel_rx) = state.hub.mock_agent_channel("home");
  state.hub.enable_mock_safe_upgrade("home");
  state.hub.enable_mock_upgrade_pull_v2("home");

  let start = tokio::time::Instant::now();
  let reconnect_state = state.clone();
  let agent = tokio::spawn(async move {
    let prep_req = req_rx.recv().await.unwrap();
    assert!(matches!(prep_req.op, AgentOp::UpgradePrepare(_)));
    prep_req.reply(Ok(json!({
      "image": "ghcr.io/wmgx/wharf-agent:sha-new",
      "image_id": "sha256:new"
    })));

    let swap_req = req_rx.recv().await.unwrap();
    assert!(matches!(swap_req.op, AgentOp::Upgrade(_)));
    swap_req.reply(Ok(json!({
      "image": "ghcr.io/wmgx/wharf-agent:sha-new",
      "started": true
    })));

    // 模拟慢网络：新 agent 300 秒后才连回控制面（超过旧的 240 秒上限，但在新上限内）。
    tokio::time::sleep(Duration::from_secs(300)).await;
    let _new_conn = reconnect_state.hub.mock_agent_channel("home");
  });

  let cancel = CancellationToken::new();
  let progress: ProgressFn = Arc::new(|_| {});
  upgrade_with_timeouts(
    &state,
    "home",
    progress,
    &cancel,
    AgentUpgradeTimeouts::default(),
  )
  .await
  .expect("新 agent 在 300 秒后连回不应超时");
  agent.await.unwrap();
  assert!(
    start.elapsed() >= Duration::from_secs(300),
    "应持续等到 300 秒后新 agent 上线，实际 {:?}",
    start.elapsed()
  );
}
