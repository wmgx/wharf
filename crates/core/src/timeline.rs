//! 服务的部署、备份、任务、自动重启、告警和操作记录。

use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, State},
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use wharf_api_types::view::{Perm, Timeline, TimelineItem};

use crate::{
  api::{ApiResult, service_not_found},
  auth::Auth,
  db::sql_err,
  snapshot,
  state::AppState,
};

#[derive(Deserialize)]
pub struct TimelineQuery {
  before: Option<i64>,
  limit: Option<u32>,
}

/// `GET /api/services/{name}/timeline`
pub async fn show(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<TimelineQuery>,
) -> ApiResult<Timeline> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&state.db).await?;
  let instance = snap
    .world
    .services
    .get(&name)
    .ok_or_else(|| service_not_found(&name))?
    .instance_id
    .clone();
  let before = q.before.unwrap_or(i64::MAX);
  let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
  let rows = state
    .db
    .call(move |c| {
      read(c, &name, Some(&instance), before, limit).map_err(sql_err)
    })
    .await?;
  let (items, next_before) = merge(rows, limit);
  Ok(Json(Timeline { items, next_before }))
}

fn read(
  c: &Connection,
  name: &str,
  instance: Option<&str>,
  before: i64,
  limit: usize,
) -> rusqlite::Result<Vec<TimelineItem>> {
  let mut rows = Vec::new();
  // 按完整时间组取数，边界同一毫秒的记录不会在下一页被跳过。
  let mut stmt = c.prepare(
      "SELECT created_at FROM (
         SELECT created_at, DENSE_RANK() OVER (ORDER BY created_at DESC) AS page
         FROM deployments WHERE service = ?1 AND created_at < ?2
       ) WHERE page <= ?3 ORDER BY created_at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(params![name, before, limit as i64 + 1], |r| {
        Ok(TimelineItem {
          at: r.get(0)?,
          kind: "deploy".into(),
          title: "部署".into(),
          ok: Some(true),
          actor: None,
          detail: None,
        })
      })?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mut stmt = c.prepare(
      "SELECT created_at, ok FROM (
         SELECT created_at, ok, DENSE_RANK() OVER (ORDER BY created_at DESC) AS page
         FROM backups WHERE service = ?1 AND created_at < ?2
       ) WHERE page <= ?3 ORDER BY created_at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(params![name, before, limit as i64 + 1], |r| {
        Ok(TimelineItem {
          at: r.get(0)?,
          kind: "backup".into(),
          title: "备份".into(),
          ok: Some(r.get(1)?),
          actor: None,
          detail: None,
        })
      })?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mut stmt = c.prepare(
      "SELECT started_at, task, status FROM (
         SELECT r.started_at, r.task, r.status, DENSE_RANK() OVER (ORDER BY r.started_at DESC) AS page
         FROM task_runs r WHERE r.service = ?1 AND r.started_at < ?2
           AND (?4 IS NULL OR r.service_instance_id IS NULL OR r.service_instance_id = ?4)
       ) WHERE page <= ?3 ORDER BY started_at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(
        params![name, before, limit as i64 + 1, instance],
        |r| {
          Ok(TimelineItem {
            at: r.get(0)?,
            kind: "task".into(),
            title: format!("任务 {}", r.get::<_, String>(1)?),
            ok: match r.get::<_, String>(2)?.as_str() {
              "succeeded" => Some(true),
              "running" | "skipped" => None,
              _ => Some(false),
            },
            actor: None,
            detail: None,
          })
        },
      )?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mut stmt = c.prepare(
      "SELECT at FROM (
         SELECT at, DENSE_RANK() OVER (ORDER BY at DESC) AS page
         FROM points WHERE subject = ?1 AND name = 'heal.restart' AND at < ?2
       ) WHERE page <= ?3 ORDER BY at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(params![name, before, limit as i64 + 1], |r| {
        Ok(TimelineItem {
          at: r.get(0)?,
          kind: "heal".into(),
          title: "自动重启".into(),
          ok: None,
          actor: None,
          detail: None,
        })
      })?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mut stmt = c.prepare(
      "SELECT at FROM (
         SELECT at, DENSE_RANK() OVER (ORDER BY at DESC) AS page
         FROM points WHERE subject = ?1 AND name = 'oom.kill' AND at < ?2
       ) WHERE page <= ?3 ORDER BY at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(params![name, before, limit as i64 + 1], |r| {
        Ok(TimelineItem {
          at: r.get(0)?,
          kind: "oom".into(),
          title: "内存超限被杀".into(),
          ok: None,
          actor: None,
          detail: None,
        })
      })?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mut stmt = c.prepare(
      "SELECT at, name FROM (
         SELECT at, name, DENSE_RANK() OVER (ORDER BY at DESC) AS page
         FROM points WHERE subject = ?1 AND name IN ('autoupdate.ok', 'autoupdate.fail') AND at < ?2
       ) WHERE page <= ?3 ORDER BY at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(params![name, before, limit as i64 + 1], |r| {
        Ok(TimelineItem {
          at: r.get(0)?,
          kind: "auto_update".into(),
          title: "自动更新".into(),
          ok: Some(r.get::<_, String>(1)? == "autoupdate.ok"),
          actor: None,
          detail: None,
        })
      })?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mem_subject = format!("服务 {name}");
  let unit_prefix = format!("{name}:");
  let mut stmt = c.prepare(
      "SELECT at, title, ok FROM (
         SELECT at, title, ok, DENSE_RANK() OVER (ORDER BY at DESC) AS page
         FROM alert_history
         WHERE at < ?2 AND (
           (subject = ?1 AND (
             source IN (
               'container_restarting', 'monitor_failed', 'http_5xx',
               'svc_mem_near_limit', 'oom_killed', 'heartbeat_late',
               'backup_spike', 'crash_guard', 'backup', 'heal',
               'auto_update', 'update'
             )
             OR source IN (SELECT name FROM alert_custom_rules WHERE service = ?1)
           ))
           OR (source = 'mem_forecast' AND subject = ?4)
           OR (source IN ('port_down', 'log_keyword') AND substr(subject, 1, length(?5)) = ?5)
         )
       ) WHERE page <= ?3 ORDER BY at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(
        params![
          name,
          before,
          limit as i64 + 1,
          mem_subject,
          unit_prefix
        ],
        |r| {
          Ok(TimelineItem {
            at: r.get(0)?,
            kind: "alert".into(),
            title: r.get(1)?,
            ok: Some(r.get(2)?),
            actor: None,
            detail: None,
          })
        },
      )?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let mut stmt = c.prepare(
      "SELECT at, title, snapshot FROM (
         SELECT at, title, snapshot, DENSE_RANK() OVER (ORDER BY at DESC) AS page
         FROM resource_snapshots WHERE service = ?1 AND at < ?2
       ) WHERE page <= ?3 ORDER BY at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(params![name, before, limit as i64 + 1], |r| {
        Ok(TimelineItem {
          at: r.get(0)?,
          kind: "resource".into(),
          title: r.get(1)?,
          ok: Some(false),
          actor: None,
          detail: Some(r.get(2)?),
        })
      })?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  let audit_prefix = format!("/api/services/{name}/");
  let mut stmt = c.prepare(
      "SELECT at, actor, method, path, status FROM (
         SELECT at, actor, method, path, status, DENSE_RANK() OVER (ORDER BY at DESC) AS page
         FROM audit_log WHERE kind = 'api' AND substr(path, 1, length(?4)) = ?4 AND at < ?2
       ) WHERE page <= ?3 ORDER BY at DESC",
    )?;
  rows.extend(
    stmt
      .query_map(
        params![name, before, limit as i64 + 1, audit_prefix],
        |r| {
          let path: String = r.get(3)?;
          let prefix = format!("/api/services/{name}");
          Ok(TimelineItem {
            at: r.get(0)?,
            kind: "op".into(),
            title: format!(
              "{} {}",
              r.get::<_, String>(2)?,
              &path[prefix.len()..]
            ),
            ok: Some(r.get::<_, u16>(4)? < 400),
            actor: Some(r.get(1)?),
            detail: None,
          })
        },
      )?
      .collect::<rusqlite::Result<Vec<_>>>()?,
  );
  Ok(rows)
}

#[cfg(test)]
pub(crate) fn read_for_test(
  c: &Connection,
  name: &str,
  before: i64,
  limit: usize,
) -> rusqlite::Result<Vec<TimelineItem>> {
  read(c, name, None, before, limit)
}

fn merge(
  mut rows: Vec<TimelineItem>,
  limit: usize,
) -> (Vec<TimelineItem>, Option<i64>) {
  rows.sort_by(|a, b| b.at.cmp(&a.at).then(a.kind.cmp(&b.kind)));
  if rows.len() <= limit {
    return (rows, None);
  }
  let t = rows[limit - 1].at;
  let next_before = rows.iter().any(|r| r.at < t).then_some(t);
  rows.retain(|r| r.at >= t);
  (rows, next_before)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn merge_keeps_complete_milliseconds() {
    let rows = |times: &[i64]| {
      times
        .iter()
        .map(|&at| TimelineItem {
          at,
          kind: "deploy".into(),
          title: "部署".into(),
          ok: Some(true),
          actor: None,
          detail: None,
        })
        .collect()
    };
    let (items, next) = merge(rows(&[1, 3, 2]), 5);
    assert_eq!(
      items.iter().map(|i| i.at).collect::<Vec<_>>(),
      [3, 2, 1]
    );
    assert_eq!(next, None);
    let (items, next) = merge(rows(&[5, 4, 3, 2, 1]), 3);
    assert_eq!(items.len(), 3);
    assert_eq!(next, Some(3));
    let (items, next) = merge(rows(&[5, 4, 3, 3, 2]), 3);
    assert_eq!(items.len(), 4);
    assert_eq!(next, Some(3));
    assert_eq!(merge(rows(&[3, 3, 3]), 2).1, None);
  }

  #[tokio::test]
  async fn query_keeps_large_millisecond_groups() {
    let db = crate::db::Db::memory();
    db.call(|c| {
      for at in std::iter::repeat_n(2, 52).chain([1]) {
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at)
           VALUES ('s1', 's2', '', '', '', '[]', ?1)",
          [at],
        ).map_err(sql_err)?;
      }
      let (first, next) = merge(read(c, "s1", None, i64::MAX, 50).map_err(sql_err)?, 50);
      assert_eq!(first.len(), 52);
      assert!(first.iter().all(|i| i.at == 2));
      assert_eq!(next, Some(2));
      let (last, next) = merge(read(c, "s1", None, next.unwrap(), 50).map_err(sql_err)?, 50);
      assert_eq!(last.len(), 1);
      assert_eq!(last[0].at, 1);
      assert_eq!(next, None);
      Ok(())
    }).await.unwrap();
  }
}

#[cfg(test)]
#[tokio::test]
async fn rebind_exec_task_preserves_timeline() {
  let db = crate::db::Db::memory();
  db.call(|c| {
    c.execute_batch("INSERT INTO task_runs (task,status,trigger,started_at,service,service_instance_id) VALUES
      ('dump','failed','manual',10,'web','a'), ('dump','succeeded','manual',20,'notes','b');").map_err(sql_err)?;
    let web = read(c, "web", Some("a"), i64::MAX, 10).map_err(sql_err)?;
    let notes = read(c, "notes", Some("b"), i64::MAX, 10).map_err(sql_err)?;
    assert_eq!(web[0].ok, Some(false));
    assert_eq!(notes[0].ok, Some(true));
    assert!(read(c, "web", Some("other"), i64::MAX, 10).map_err(sql_err)?.is_empty());
    Ok(())
  }).await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn timeline_includes_p13_alerts_and_escapes_underscore_service_audit()
 {
  let db = crate::db::Db::memory();
  db.call(|c| {
    c.execute_batch(
      "INSERT INTO alert_history (at, source, subject, title, ok) VALUES
        (100, 'heartbeat_late', 'app_a', '心跳超时', 0),
        (101, 'port_down', 'app_a:web', '端口不通', 0),
        (102, 'log_keyword', 'app_a:err', '日志命中', 0),
        (103, 'mem_forecast', '服务 app_a', '内存预计满', 0),
        (104, 'crash_guard', 'app_a', '崩溃回滚', 0),
        (105, 'port_down', 'app_a2:web', '其他服务端口', 0);
       INSERT INTO audit_log (at, kind, actor, method, path, status) VALUES
        (200, 'api', 'admin', 'POST', '/api/services/app_a/restart', 200),
        (201, 'api', 'admin', 'POST', '/api/services/appxa/restart', 200);",
    )
    .map_err(sql_err)?;
    let rows = read(c, "app_a", None, i64::MAX, 50).map_err(sql_err)?;
    let titles: Vec<_> = rows.iter().map(|r| r.title.as_str()).collect();
    assert!(titles.contains(&"心跳超时"));
    assert!(titles.contains(&"端口不通"));
    assert!(titles.contains(&"日志命中"));
    assert!(titles.contains(&"内存预计满"));
    assert!(titles.contains(&"崩溃回滚"));
    assert!(!titles.contains(&"其他服务端口"));
    let ops: Vec<_> = rows.iter().filter(|r| r.kind == "op").collect();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].at, 200);
    Ok(())
  })
  .await
  .unwrap();
}
