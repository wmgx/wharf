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
  );
  assert_eq!(
    new_job.health_url.as_deref(),
    Some("http://127.0.0.1:7700/healthz")
  );
  assert_eq!(
    new_job.total_timeout_secs,
    Some(UPGRADE_REPLACE_TOTAL_SECS)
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
