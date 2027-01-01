use std::sync::Arc;

use serde_json::json;
use wharf_api_types::{ApiError, ErrorCode, agent::AgentOp};

use crate::db;

use super::super::logs::{
  LogsQuery, MAX_LOG_TAIL, core_logs_for_id, file_log_window,
  filter_logs, previous_logs, project_logs,
};

#[test]
fn extra_log_filters_timestamps_and_context() {
  let text = "before-window\n2026-01-01T00:00:00Z before\nERROR\nafter\n2026-01-01T01:00:00Z late\n";
  let (logs, has_time) = file_log_window(
    text,
    Some("2026-01-01T00:00:00Z"),
    Some("2026-01-01T00:10:00Z"),
    200,
    true,
  );
  assert!(has_time);
  let mut q: LogsQuery =
    serde_json::from_value(json!({"grep": "ERROR"})).unwrap();
  q.filters =
    crate::log_search::Filters::query(Some("context=1")).unwrap();
  let out = filter_logs("s1", q.search(200, None).unwrap(), &logs);
  assert_eq!(
    out["logs"],
    "2026-01-01T00:00:00Z before\nERROR\nafter\n"
  );
  assert_eq!(out["scanned"], 3);
  assert_eq!(
    file_log_window("无时间\n", None, None, 200, false),
    (String::new(), false)
  );
}

#[tokio::test]
async fn until_does_not_dispatch_to_an_old_agent() {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |_| {
    unreachable!("旧 agent 不接收截止时间")
  });
  let mut q: LogsQuery = serde_json::from_value(json!({})).unwrap();
  q.filters =
    crate::log_search::Filters::query(Some("until=1h")).unwrap();
  let err = project_logs(&state, "s1", "app".into(), &q, None)
    .await
    .err()
    .unwrap()
    .0;
  assert_eq!(err.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn previous_logs_rejects_old_agent() {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |_| {
    unreachable!("不能向旧 agent 下发旧日志请求")
  });
  let q = serde_json::from_value::<LogsQuery>(json!({"previous": 1}))
    .unwrap();
  let error = previous_logs(&state, "s1", "app".into(), &q, &[])
    .await
    .unwrap_err();
  assert_eq!(error.code, ErrorCode::Conflict);
  assert!(
    error.hint.as_deref().unwrap().contains("wharf ops upgrade")
  );
}

#[tokio::test]
async fn core_logs_prioritizes_core_server_and_skips_other_server_errors()
 {
  let s = crate::rules::tests::test_state();
  s.db
    .call(|c| {
      for name in ["a-bad", "z-core"] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: name.into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let seen_tail = Arc::new(std::sync::atomic::AtomicU32::new(0));
  let tail_cap = seen_tail.clone();
  // 字母序排在前面的无关服务器返回超时错误，不应中断后续查询。
  s.hub.mock_agent("a-bad", false, |_| {
    Err(ApiError::new(ErrorCode::Timeout, "模拟无关服务器超时"))
  });
  s.hub.mock_agent("z-core", false, move |op| match op {
    AgentOp::ContainerLogs { tail, .. } => {
      tail_cap.store(tail, std::sync::atomic::Ordering::SeqCst);
      Ok(json!("core-ok\n"))
    }
    other => panic!("意外操作：{other:?}"),
  });
  let q: LogsQuery =
    serde_json::from_value(json!({ "tail": 999999 })).unwrap();
  let v = core_logs_for_id(&s, "0123456789ab", &q).await.unwrap();
  assert_eq!(v["server"], "z-core");
  assert_eq!(v["logs"], "core-ok\n");
  assert_eq!(
    seen_tail.load(std::sync::atomic::Ordering::SeqCst),
    MAX_LOG_TAIL
  );

  // 配置 core.server 后应优先查目标机器，不再先访问排在前面的无关服务器。
  s.db
    .call(|c| {
      db::set_setting(c, crate::core_node::SERVER_KEY, Some("z-core"))
    })
    .await
    .unwrap();
  s.hub.mock_agent("a-bad", false, |_| {
    panic!("配置 core.server 后不应先查无关服务器")
  });
  let v = core_logs_for_id(&s, "0123456789ab", &q).await.unwrap();
  assert_eq!(v["server"], "z-core");
  assert_eq!(v["logs"], "core-ok\n");
}
