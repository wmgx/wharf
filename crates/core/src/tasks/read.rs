use super::{
  ApiError, AppState, Auth, Cron, ErrorCode, OptionalExtension,
  RUN_COLS, TaskKind, TaskSpec, TaskView, Utc, need_perm, params,
  query_rows, run_view, sql_err, to_time, visible_services,
};

// 列表和详情只使用同一行中的配置和批准信息。执行前仍会重新核对。
#[derive(serde::Deserialize)]
struct StoredTask {
  #[serde(flatten)]
  spec: TaskSpec,
  #[serde(default, rename = "_action_admin")]
  admin: bool,
}

pub(super) async fn build_views(
  s: &AppState,
  auth: &Auth,
  only: Option<&str>,
  reveal: bool,
) -> Result<Vec<TaskView>, crate::api::AppError> {
  let only = only.map(str::to_owned);
  let tasks =
    s.db.call(move |c| query_rows(c, only.as_deref())).await?;
  views_from_rows(s, auth, tasks, reveal).await
}

async fn views_from_rows(
  s: &AppState,
  auth: &Auth,
  tasks: Vec<(String, StoredTask, i64)>,
  reveal: bool,
) -> Result<Vec<TaskView>, crate::api::AppError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let base = reveal
    .then(|| crate::join::default_url_from(s, &snap))
    .flatten();
  let core_server =
    reveal.then(|| crate::join::core_server_of(&snap)).flatten();
  let visible = visible_services(auth)?;
  let mut out = Vec::new();
  let now = Utc::now();
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  for (name, StoredTask { spec, admin }, updated) in tasks {
    if let Some(services) = &auth.services
      && spec.how.service().is_none_or(|s| !services.contains(s))
    {
      continue;
    }
    if reveal {
      need_perm(auth, &spec, &snap.world, core_server.as_deref())
        .map_err(|_| {
          ApiError::new(
            ErrorCode::Forbidden,
            "查看完整触发/报到地址需要对应执行权限",
          )
        })?;
    }
    let n = name.clone();
    let allowed = visible.clone();
    let last = s
      .db
      .call(move |c| {
        c.query_row(
          &format!("SELECT {RUN_COLS} FROM task_runs WHERE task = ?1 AND (?2 IS NULL OR service IN (SELECT value FROM json_each(?2))) ORDER BY id DESC LIMIT 1"),
          params![n, allowed],
          run_view,
        )
        .optional()
        .map_err(sql_err)
      })
      .await?;
    let next_at = spec
      .enabled
      .then(|| {
        Cron::parse(&spec.schedule)
          .ok()?
          .with_offset(offset)
          .next_after(now)
      })
      .flatten();
    let url = |prefix: &str, token: &str| {
      if token.is_empty() {
        return None;
      }
      if reveal {
        base.as_deref().map(|base| {
          format!("{}{prefix}{token}", base.trim_end_matches('/'))
        })
      } else {
        Some(crate::redact::mask_url_token(prefix, token))
      }
    };
    let ping_url = match &spec.how {
      TaskKind::Ping { token, .. } => url("/ping/", token),
      _ => None,
    };
    let hook_url = match &spec.how {
      TaskKind::Script {
        hook: Some(token), ..
      } => url("/hook/", token),
      _ => None,
    };
    let (target_server, migrating) =
      if let Some(service) = spec.how.service() {
        let target = super::exec_target(&snap, service).ok();
        (
          target.map(str::to_string),
          target.is_none()
            && snap.pending.migrations.contains_key(service),
        )
      } else {
        (None, false)
      };
    let action_effect =
      super::scheduled::effect(&snap.world, &spec.how);
    let action_issue = if matches!(spec.how, TaskKind::Action { .. })
    {
      super::scheduled::validate(&name, &spec, &snap, admin)
        .err()
        .map(super::scheduled::issue)
    } else {
      None
    };
    out.push(TaskView {
      action_effect,
      action_issue,
      effective_notify_after: Some(super::notify_after(&spec)),
      target_server,
      migrating,
      data_bytes: None,
      name,
      spec: crate::redact::redact_task_spec(&spec),
      last,
      next_at,
      ping_url,
      hook_url,
      updated_at: to_time(updated),
    });
  }
  Ok(out)
}

#[tokio::test]
async fn deleting_write_task_during_list_keeps_other_tasks_visible() {
  let s = crate::rules::tests::test_state();
  let tasks = s.db.call(|c| {
    c.execute_batch(r#"
      INSERT INTO resources(kind,name,spec,version,created_at,updated_at) VALUES
        ('service','app','{"server":"s1","source":{"image":"demo"},"actions":{"set":"demo"}}',1,0,0),
        ('action_set','demo','{"actions":{"sync":{"effect":"write","request":"POST /sync"}}}',1,0,0);
      INSERT INTO tasks (name, spec, created_at, updated_at) VALUES
        ('a','{"kind":"action","server":"s1","schedule":"","service":"app","action":"sync","timeout_secs":30,"_action_admin":true}',0,0),
        ('b','{"kind":"host","server":"s1","schedule":"","command":"true"}',0,0);
    "#).map_err(sql_err)?;
    let tasks = query_rows(c, None)?;
    c.execute("DELETE FROM tasks WHERE name='a'", []).map_err(sql_err)?;
    Ok(tasks)
  }).await.unwrap();
  let auth = Auth {
    name: "reader".into(),
    perms: [super::Perm::Read].into(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: false,
  };
  let views = views_from_rows(&s, &auth, tasks, false).await.unwrap();
  assert_eq!(views[0].action_effect, Some(super::Effect::Write));
  assert_eq!(views[0].action_issue, None);
  assert_eq!(views[1].name, "b");
}
