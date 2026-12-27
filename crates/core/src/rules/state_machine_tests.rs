use super::*;

const MIN: i64 = 60_000;

async fn monitor_fails(state: &AppState, start: i64) {
  for i in 0..3 {
    observe_at(
      state,
      start + i * MIN,
      "monitor.ok",
      "web",
      0.0,
      "超时",
    )
    .await;
  }
}

#[tokio::test]
async fn restart_preserves_firing_dedup_recovery_and_server_grace_from_uptime()
 {
  let _g = TEST_LOCK.lock().await;
  reset_memory();
  let db = db::Db::memory();
  let state = state_with_db(db.clone());
  seed_server_service(&state, "s1", "web").await;
  let t = beijing_ms(2026, 6, 1, 12, 0);
  let since = || firing_since("monitor_failed", "web");
  monitor_fails(&state, t).await;
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 1);
  assert!(!rows[0].2 && delivered(&rows[0].3));
  assert_eq!(since(), Some(t + 2 * MIN));

  reset_memory();
  let state = state_with_db(db.clone());
  monitor_fails(&state, t + 3 * MIN).await;
  assert_eq!(history_rows(&state).await, rows);
  assert_eq!(since(), Some(t + 2 * MIN));
  observe_at(&state, t + 6 * MIN, "monitor.ok", "web", 1.0, "").await;
  assert_eq!(since(), None);
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 2);
  assert!(rows[1].2 && delivered(&rows[1].3));

  // 第二次重启时离线告警已清除，恢复时间只能从可用性记录中找回。
  let back = t + 20 * MIN;
  for i in 1..=3 {
    observe_at(
      &state,
      back - (4 - i) * MIN,
      "server.online",
      "s1",
      0.0,
      "",
    )
    .await;
  }
  observe_at(&state, back, "server.online", "s1", 1.0, "").await;
  reset_memory();
  let state = state_with_db(db);
  monitor_fails(&state, back + MIN).await;
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 5);
  assert_eq!(rows[4].0, "monitor_failed");
  assert_eq!(rows[4].3.as_deref(), Some("被抑制：服务器 s1 刚恢复"));
  suppress::flush_due_unsuppressed(&state, back + 11 * MIN).await;
  assert_eq!(history_rows(&state).await, rows);
  observe_at(
    &state,
    back + 12 * MIN,
    "monitor.ok",
    "web",
    0.0,
    "仍超时",
  )
  .await;
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 6);
  assert_eq!(rows[5].0, "monitor_failed");
  assert!(!rows[5].2 && delivered(&rows[5].3));
}

#[tokio::test]
async fn mute_suppresses_fire_skips_unpushed_recovery_and_delivers_after_expiry()
 {
  let _g = TEST_LOCK.lock().await;
  reset_memory();
  let state = test_state();
  seed_server_service(&state, "s1", "web").await;
  ensure_loaded(&state).await;
  let t = beijing_ms(2026, 6, 1, 10, 0);
  with(|m| {
    m.config.insert(
      "monitor_failed".into(),
      Override {
        muted_until: Some(t + 10 * MIN),
        ..Default::default()
      },
    );
  });
  monitor_fails(&state, t).await;
  assert!(firing_since("monitor_failed", "web").is_some());
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 1);
  assert!(!rows[0].2);
  assert_eq!(rows[0].3.as_deref(), Some("静默中"));

  observe_at(&state, t + 11 * MIN, "monitor.ok", "web", 1.0, "")
    .await;
  assert_eq!(firing_since("monitor_failed", "web"), None);
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 2);
  assert!(rows[1].2);
  assert_eq!(rows[1].3.as_deref(), Some("触发未推送"));

  monitor_fails(&state, t + 12 * MIN).await;
  observe_at(&state, t + 15 * MIN, "monitor.ok", "web", 1.0, "")
    .await;
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 4);
  assert!(!rows[2].2 && delivered(&rows[2].3));
  assert!(rows[3].2 && delivered(&rows[3].3));
}

#[tokio::test]
async fn observe_state_machine_handles_flapping_sustained_hysteresis_gap_and_recovery()
 {
  let _g = TEST_LOCK.lock().await;
  reset_memory();
  let state = test_state();
  ensure_loaded(&state).await;
  with(|m| {
    m.config.insert(
      "host_swap_high".into(),
      Override {
        for_n: Some(3),
        ..Default::default()
      },
    );
  });
  let t = beijing_ms(2026, 6, 1, 14, 0);
  let sample = |minute: i64, value| {
    observe_at(
      &state,
      t + minute * MIN,
      "host.swap_pct",
      "s1",
      value,
      "",
    )
  };
  let since = || firing_since("host_swap_high", "s1");
  for (i, value) in [85., 85., 75., 85., 85.].into_iter().enumerate()
  {
    sample(i as i64, value).await;
  }
  assert_eq!(since(), None);
  assert!(history_rows(&state).await.is_empty());

  // 断档四分钟，前两个坏点不能计入本轮。
  sample(8, 85.).await;
  assert_eq!(since(), None);
  assert!(history_rows(&state).await.is_empty());
  sample(9, 85.).await;
  sample(10, 85.).await;
  assert_eq!(since(), Some(t + 10 * MIN));
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 1);
  assert!(!rows[0].2 && delivered(&rows[0].3));
  sample(11, 86.).await;
  sample(12, 90.).await;
  assert_eq!(history_rows(&state).await, rows);
  assert_eq!(since(), Some(t + 10 * MIN));
  sample(13, 75.).await;
  sample(14, 70.).await;
  assert_eq!(since(), Some(t + 10 * MIN));
  assert_eq!(history_rows(&state).await, rows);

  sample(15, 69.).await;
  assert_eq!(since(), None);
  let rows = history_rows(&state).await;
  assert_eq!(rows.len(), 2);
  assert!(rows[1].2 && delivered(&rows[1].3));
  sample(16, 65.).await;
  assert_eq!(history_rows(&state).await, rows);
}
