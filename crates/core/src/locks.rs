use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  path::PathBuf,
  sync::{Arc, Mutex, Weak},
  time::Duration,
};

use axum::{Json, extract::State};
use tokio::sync::Notify;
use wharf_api_types::{
  ApiError, ErrorCode,
  exec_guard::{ActiveLockInfo, LockQueueView, QueuedLockInfo},
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::now_ms,
  rules::op_silence::{Target, Windows},
  state::AppState,
};

#[derive(Clone)]
pub struct OpLocks {
  state: Arc<Mutex<LockState>>,
  notify: Arc<Notify>,
}

impl Default for OpLocks {
  fn default() -> Self {
    Self {
      state: Arc::new(Mutex::new(LockState::default())),
      notify: Arc::new(Notify::new()),
    }
  }
}

struct HeldLock {
  specs: Vec<LockSpec>,
  title: String,
  actor: Option<String>,
  run_id: Option<String>,
  acquired_at_ms: i64,
}

struct Waiter {
  id: u64,
  spec: LockSpec,
  title: String,
  actor: Option<String>,
  enqueued_at_ms: i64,
}

type KeyLocks =
  BTreeMap<(&'static str, String), Weak<tokio::sync::Mutex<()>>>;

#[derive(Default)]
struct LockState {
  keyed: KeyLocks,
  next: u64,
  next_waiter: u64,
  silence: Windows,
  held: BTreeMap<u64, HeldLock>,
  waiters: VecDeque<Waiter>,
}

impl LockState {
  fn busy_error(&self, spec: &LockSpec) -> ApiError {
    let now = now_ms();
    if let Some(holder) = self
      .held
      .values()
      .find(|held| held.specs.iter().any(|h| spec.conflicts(h)))
    {
      let held_secs = now.saturating_sub(holder.acquired_at_ms).max(0)
        as u64
        / 1000;
      let error = ApiError::new(
        ErrorCode::Busy,
        format!("正在执行：{}", holder.title),
      )
      .with_details(serde_json::json!({
        "title": holder.title,
        "actor": holder.actor,
        "run_id": holder.run_id,
        "held_secs": held_secs,
        "queued": self.waiters.len(),
      }));
      return if let Some(id) = &holder.run_id {
        error
          .with_hint(format!(
            "执行记录 {id}（已运行 {held_secs}s）；可加 --wait-lock 排队等待或 wharf run queue 查看"
          ))
          .suggest(format!("wharf run cancel {id}"))
      } else {
        error.with_hint(format!(
          "等当前操作结束后再试（已运行 {held_secs}s），或加 --wait-lock 排队等待"
        ))
      };
    }
    if let Some(waiter) = self
      .waiters
      .iter()
      .find(|waiter| spec.conflicts(&waiter.spec))
    {
      let waiting_secs =
        now.saturating_sub(waiter.enqueued_at_ms).max(0) as u64
          / 1000;
      return ApiError::new(
        ErrorCode::Busy,
        format!("已有操作在排队等待：{}", waiter.title),
      )
      .with_details(serde_json::json!({
        "title": waiter.title,
        "actor": waiter.actor,
        "waiting_secs": waiting_secs,
        "queued": self.waiters.len(),
      }))
      .with_hint(
        "可加 --wait-lock 排队等待，或运行 wharf run queue 查看队列",
      );
    }
    ApiError::new(ErrorCode::Busy, "当前有冲突的操作正在执行")
      .with_hint("稍后重试或加 --wait-lock 排队等待")
  }

  fn check(&self, spec: &LockSpec) -> Result<(), ApiError> {
    let blocked_by_held = self
      .held
      .values()
      .any(|held| held.specs.iter().any(|h| spec.conflicts(h)));
    let blocked_by_waiter =
      self.waiters.iter().any(|w| spec.conflicts(&w.spec));
    if blocked_by_held || blocked_by_waiter {
      return Err(self.busy_error(spec));
    }
    Ok(())
  }
}

pub enum LockSpec {
  Global,
  HostFile(String, PathBuf),
  Apply {
    services: BTreeSet<String>,
    block_backups: bool,
    bind_sources: Vec<PathBuf>,
  },
  Backup(String),
  CoreBackup,
  CoreMaintenance,
  BackupTarget(String),
  Cleanup(String),
  CleanupPath(PathBuf),
  TaskRuntime(String, Option<String>),
}

impl LockSpec {
  pub fn apply(services: impl IntoIterator<Item = String>) -> Self {
    Self::Apply {
      services: services.into_iter().collect(),
      block_backups: false,
      bind_sources: vec![],
    }
  }

  fn conflicts(&self, other: &Self) -> bool {
    use LockSpec::*;
    match (self, other) {
      // 不同文件可并发传输，和原来一样排斥其他运维操作。
      (HostFile(s, a), HostFile(t, b)) => s == t && a == b,
      (HostFile(..), _) | (_, HostFile(..)) => true,
      (Global, _) | (_, Global) => true,
      (
        Apply { .. } | CoreMaintenance,
        Apply { .. } | CoreMaintenance,
      ) => true,
      (CoreBackup, CoreBackup | CoreMaintenance)
      | (CoreMaintenance, CoreBackup) => true,
      (Backup(_), Backup(_)) => true,
      (BackupTarget(a), BackupTarget(b)) => a == b,
      (TaskRuntime(a, left), TaskRuntime(b, right)) => {
        a == b && (left.is_none() || right.is_none() || left == right)
      }
      (Apply { bind_sources, .. }, CleanupPath(path))
      | (CleanupPath(path), Apply { bind_sources, .. }) => {
        bind_sources.iter().any(|source| {
          source.starts_with(path) || path.starts_with(source)
        })
      }
      (CleanupPath(a), CleanupPath(b)) => {
        a.starts_with(b) || b.starts_with(a)
      }
      (
        Apply {
          block_backups: true,
          ..
        },
        Backup(_) | CoreBackup,
      )
      | (
        Backup(_) | CoreBackup,
        Apply {
          block_backups: true,
          ..
        },
      ) => true,
      (
        Apply { services, .. },
        Backup(service) | Cleanup(service),
      )
      | (
        Backup(service) | Cleanup(service),
        Apply { services, .. },
      ) => services.contains(service),
      (Backup(a) | Cleanup(a), Cleanup(b))
      | (Cleanup(a), Backup(b)) => a == b,
      _ => false,
    }
  }
}

pub struct OpLockGuard {
  state: Arc<Mutex<LockState>>,
  notify: Arc<Notify>,
  id: u64,
}

struct WaiterGuard {
  state: Arc<Mutex<LockState>>,
  notify: Arc<Notify>,
  waiter_id: Option<u64>,
}

impl WaiterGuard {
  fn disarm(&mut self) {
    self.waiter_id = None;
  }
}

impl Drop for WaiterGuard {
  fn drop(&mut self) {
    if let Some(id) = self.waiter_id.take() {
      let mut state =
        self.state.lock().unwrap_or_else(|p| p.into_inner());
      state.waiters.retain(|w| w.id != id);
      drop(state);
      self.notify.notify_waiters();
    }
  }
}

impl OpLocks {
  // 在操作锁之后、读取快照之前获取。只持有一个键，不带着同步锁等待。
  pub(crate) async fn lock_key(
    &self,
    kind: &'static str,
    name: &str,
  ) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = {
      let mut state =
        self.state.lock().unwrap_or_else(|p| p.into_inner());
      state.keyed.retain(|_, weak| weak.strong_count() > 0);
      let slot =
        state.keyed.entry((kind, name.to_owned())).or_default();
      slot.upgrade().unwrap_or_else(|| {
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        *slot = Arc::downgrade(&lock);
        lock
      })
    };
    lock.lock_owned().await
  }

  pub(crate) fn key_locked(
    &self,
    kind: &'static str,
    name: &str,
  ) -> bool {
    let lock = {
      let state =
        self.state.lock().unwrap_or_else(|p| p.into_inner());
      state
        .keyed
        .get(&(kind, name.to_owned()))
        .and_then(Weak::upgrade)
    };
    lock.is_some_and(|m| m.try_lock().is_err())
  }

  pub(crate) fn has_alert_windows(&self, now: i64) -> bool {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .silence
      .any(now)
  }

  pub(crate) fn powering(&self, server: &str) -> bool {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .silence
      .powering(server, now_ms())
  }

  pub(crate) fn has_active_service_silence(
    &self,
    service: &str,
  ) -> bool {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .silence
      .active_service(service)
  }

  pub(crate) fn alert_sample(
    &self,
    targets: &BTreeSet<Target>,
    rule: &str,
    subject: &str,
    healthy: bool,
    now: i64,
  ) -> (bool, Vec<String>) {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .silence
      .sample(targets, rule, subject, healthy, now)
  }

  pub(crate) fn global_held(&self) -> bool {
    self
      .state
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .held
      .values()
      .any(|held| {
        held.specs.iter().any(|spec| {
          matches!(spec, LockSpec::Global | LockSpec::HostFile(..))
        })
      })
  }

  /// 查询当前持有 `LockSpec::Backup(backup_key)` 的锁已预约的备份目标机。
  pub(crate) fn reserved_backup_target(
    &self,
    backup_key: &str,
  ) -> Option<String> {
    let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
    state.held.values().find_map(|held| {
      let matches = held.specs.iter().any(
        |spec| matches!(spec, LockSpec::Backup(k) if k == backup_key),
      );
      if !matches {
        return None;
      }
      held.specs.iter().find_map(|spec| match spec {
        LockSpec::BackupTarget(target) => Some(target.clone()),
        _ => None,
      })
    })
  }

  pub fn is_service_busy(&self, service: &str) -> bool {
    // 数据清理与持有该服务的操作互斥，复用同一冲突判定。
    let service = LockSpec::Cleanup(service.into());
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .held
      .values()
      .any(|held| {
        held.specs.iter().any(|spec| service.conflicts(spec))
      })
  }

  pub(crate) fn runtime_building(
    &self,
    name: &str,
    server: &str,
  ) -> bool {
    self.state.lock().unwrap_or_else(|p|p.into_inner()).held.values().any(|held|
      held.specs.iter().any(|spec|matches!(spec,LockSpec::TaskRuntime(n,Some(s)) if n==name && s==server))
    )
  }

  pub(crate) fn active(&self) -> Vec<String> {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .held
      .values()
      .map(|held| held.title.clone())
      .collect()
  }

  pub fn acquire(
    &self,
    spec: LockSpec,
    title: &str,
  ) -> Result<OpLockGuard, ApiError> {
    self.try_acquire(spec, title, None)
  }

  pub fn try_acquire(
    &self,
    spec: LockSpec,
    title: &str,
    actor: Option<&str>,
  ) -> Result<OpLockGuard, ApiError> {
    let mut state =
      self.state.lock().unwrap_or_else(|p| p.into_inner());
    state.check(&spec)?;
    let id = state.next;
    state.next += 1;
    state.held.insert(
      id,
      HeldLock {
        specs: vec![spec],
        title: title.to_string(),
        actor: actor.map(ToOwned::to_owned),
        run_id: None,
        acquired_at_ms: now_ms(),
      },
    );
    Ok(OpLockGuard {
      state: self.state.clone(),
      notify: self.notify.clone(),
      id,
    })
  }

  pub async fn acquire_or_wait(
    &self,
    spec: LockSpec,
    title: &str,
    actor: Option<&str>,
    wait: Duration,
  ) -> Result<OpLockGuard, ApiError> {
    if wait.is_zero() {
      return self.try_acquire(spec, title, actor);
    }
    let waiter_id = {
      let mut state =
        self.state.lock().unwrap_or_else(|p| p.into_inner());
      if state.check(&spec).is_ok() {
        let id = state.next;
        state.next += 1;
        state.held.insert(
          id,
          HeldLock {
            specs: vec![spec],
            title: title.to_string(),
            actor: actor.map(ToOwned::to_owned),
            run_id: None,
            acquired_at_ms: now_ms(),
          },
        );
        return Ok(OpLockGuard {
          state: self.state.clone(),
          notify: self.notify.clone(),
          id,
        });
      }
      let waiter_id = state.next_waiter;
      state.next_waiter += 1;
      state.waiters.push_back(Waiter {
        id: waiter_id,
        spec,
        title: title.to_string(),
        actor: actor.map(ToOwned::to_owned),
        enqueued_at_ms: now_ms(),
      });
      waiter_id
    };
    let mut waiter_guard = WaiterGuard {
      state: self.state.clone(),
      notify: self.notify.clone(),
      waiter_id: Some(waiter_id),
    };
    let deadline = tokio::time::Instant::now() + wait;
    loop {
      let notified = self.notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let outcome = {
        let mut state =
          self.state.lock().unwrap_or_else(|p| p.into_inner());
        let pos = state
          .waiters
          .iter()
          .position(|w| w.id == waiter_id)
          .expect("排队记录仍在队列中");
        let spec = &state.waiters[pos].spec;
        let blocked_by_held = state
          .held
          .values()
          .any(|h| h.specs.iter().any(|hs| spec.conflicts(hs)));
        let blocked_by_earlier = state
          .waiters
          .iter()
          .take(pos)
          .any(|earlier| spec.conflicts(&earlier.spec));
        if !blocked_by_held && !blocked_by_earlier {
          let waiter =
            state.waiters.remove(pos).expect("排队记录仍在队列中");
          let id = state.next;
          state.next += 1;
          state.held.insert(
            id,
            HeldLock {
              specs: vec![waiter.spec],
              title: waiter.title,
              actor: waiter.actor,
              run_id: None,
              acquired_at_ms: now_ms(),
            },
          );
          Ok(id)
        } else {
          Err(state.busy_error(spec))
        }
      };
      match outcome {
        Ok(id) => {
          waiter_guard.disarm();
          return Ok(OpLockGuard {
            state: self.state.clone(),
            notify: self.notify.clone(),
            id,
          });
        }
        Err(busy_err) => {
          let now = tokio::time::Instant::now();
          if now >= deadline {
            return Err(busy_err.with_hint(format!(
              "等待锁超过 {} 秒仍未轮到；可运行 wharf run queue 查看当前队列",
              wait.as_secs()
            )));
          }
          let remaining = deadline - now;
          if tokio::time::timeout(remaining, notified).await.is_err()
          {
            let err = {
              let state =
                self.state.lock().unwrap_or_else(|p| p.into_inner());
              state
                .waiters
                .iter()
                .find(|w| w.id == waiter_id)
                .map_or(busy_err, |w| state.busy_error(&w.spec))
            };
            return Err(err.with_hint(format!(
              "等待锁超过 {} 秒仍未轮到；可运行 wharf run queue 查看当前队列",
              wait.as_secs()
            )));
          }
        }
      }
    }
  }

  pub fn snapshot(&self) -> LockQueueView {
    let now = now_ms();
    let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
    let active = state
      .held
      .iter()
      .map(|(&id, held)| ActiveLockInfo {
        id,
        title: held.title.clone(),
        actor: held.actor.clone(),
        run_id: held.run_id.clone(),
        acquired_at_ms: held.acquired_at_ms,
        held_secs: now.saturating_sub(held.acquired_at_ms).max(0)
          as u64
          / 1000,
      })
      .collect();
    let queued = state
      .waiters
      .iter()
      .enumerate()
      .map(|(idx, waiter)| QueuedLockInfo {
        position: idx + 1,
        title: waiter.title.clone(),
        actor: waiter.actor.clone(),
        enqueued_at_ms: waiter.enqueued_at_ms,
        waiting_secs: now.saturating_sub(waiter.enqueued_at_ms).max(0)
          as u64
          / 1000,
      })
      .collect();
    LockQueueView { active, queued }
  }
}

pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<LockQueueView> {
  auth.require(Perm::Read)?;
  Ok(Json(s.locks.snapshot()))
}

impl OpLockGuard {
  pub(crate) fn silence_alerts(
    &self,
    targets: BTreeSet<Target>,
    reason: String,
  ) {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .silence
      .start(self.id, targets, reason, now_ms());
  }

  pub(crate) fn finish_silence(&self, success: bool) {
    self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .silence
      .finish(self.id, success, now_ms());
  }

  pub fn reserve_backup_target(
    &self,
    target: String,
  ) -> Result<(), ApiError> {
    self.reserve(LockSpec::BackupTarget(target))
  }

  pub(crate) fn reserve_cleanup_path(
    &self,
    path: PathBuf,
  ) -> Result<(), ApiError> {
    self.reserve(LockSpec::CleanupPath(path))
  }

  fn reserve(&self, spec: LockSpec) -> Result<(), ApiError> {
    let mut state =
      self.state.lock().unwrap_or_else(|p| p.into_inner());
    state.check(&spec)?;
    state
      .held
      .get_mut(&self.id)
      .expect("任务仍持有锁")
      .specs
      .push(spec);
    Ok(())
  }

  pub fn set_run(&self, id: &str) {
    if let Some(held) = self
      .state
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .held
      .get_mut(&self.id)
    {
      held.run_id = Some(id.to_string());
    }
  }

  pub fn release_apply(&self, service: &str) {
    {
      let mut state =
        self.state.lock().unwrap_or_else(|p| p.into_inner());
      if let Some(held) = state.held.get_mut(&self.id) {
        held.specs[0] = LockSpec::Cleanup(service.to_string());
      }
    }
    self.notify.notify_waiters();
  }
}

impl Drop for OpLockGuard {
  fn drop(&mut self) {
    {
      let mut state =
        self.state.lock().unwrap_or_else(|p| p.into_inner());
      state.silence.finish(self.id, false, now_ms());
      state.held.remove(&self.id);
    }
    self.notify.notify_waiters();
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cleanup_path_conflicts_with_new_shared_bind_on_another_service()
  {
    let locks = OpLocks::default();
    let cleanup = locks
      .acquire(LockSpec::Cleanup("app".into()), "清理")
      .unwrap();
    cleanup.reserve_cleanup_path("/srv/app".into()).unwrap();
    let error = locks
      .acquire(
        LockSpec::Apply {
          services: BTreeSet::from(["reader".into()]),
          block_backups: false,
          bind_sources: vec!["/srv/app/shared".into()],
        },
        "部署共享卷消费者",
      )
      .err()
      .unwrap();
    assert_eq!(error.code, ErrorCode::Busy);
    assert!(
      locks
        .acquire(LockSpec::apply(["reader".into()]), "无挂载部署")
        .is_ok()
    );
  }

  #[test]
  fn backup_does_not_block_other_service_apply_or_failover() {
    let locks = OpLocks::default();
    let backup = locks
      .acquire(LockSpec::Backup("s1".into()), "备份 s1")
      .unwrap();
    backup.set_run("r_fixture");
    assert!(
      locks
        .acquire(LockSpec::apply(["s2".into()]), "部署")
        .is_ok()
    );
    assert!(locks.acquire(LockSpec::apply([]), "切换路由").is_ok());
    let err = locks
      .acquire(LockSpec::apply(["s1".into()]), "重启")
      .err()
      .unwrap();
    assert_eq!(err.code, ErrorCode::Busy);
    assert_eq!(err.suggest, ["wharf run cancel r_fixture"]);
    assert!(
      locks.acquire(LockSpec::CoreBackup, "控制面备份").is_ok()
    );
  }

  #[tokio::test]
  async fn locks_fifo_queue_waits_reports_holder_and_cleans_up_on_timeout()
   {
    let locks = OpLocks::default();
    let first = locks
      .try_acquire(
        LockSpec::apply(["app".into()]),
        "执行计划 A",
        Some("网页 (admin)"),
      )
      .unwrap();
    first.set_run("r_first");

    let snap = locks.snapshot();
    assert_eq!(snap.active.len(), 1);
    assert_eq!(snap.active[0].title, "执行计划 A");
    assert_eq!(snap.active[0].actor.as_deref(), Some("网页 (admin)"));
    assert_eq!(snap.active[0].run_id.as_deref(), Some("r_first"));
    assert!(snap.queued.is_empty());

    // 不等待时报错带持锁人详情。
    let err = locks
      .acquire_or_wait(
        LockSpec::apply(["app".into()]),
        "执行计划 B",
        Some("令牌 ci"),
        Duration::ZERO,
      )
      .await
      .err()
      .unwrap();
    assert_eq!(err.code, ErrorCode::Busy);
    assert_eq!(
      err.details.as_ref().and_then(|d| d["run_id"].as_str()),
      Some("r_first")
    );

    // 排队等待超时的调用退出后必须清理 waiter 槽位。
    let timeout_err = locks
      .acquire_or_wait(
        LockSpec::apply(["app".into()]),
        "短等计划",
        Some("令牌 tmp"),
        Duration::from_millis(30),
      )
      .await
      .err()
      .unwrap();
    assert_eq!(timeout_err.code, ErrorCode::Busy);
    assert!(locks.snapshot().queued.is_empty());

    // 两个排队任务按 FIFO 依次获锁。
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let locks_a = locks.clone();
    let order_a = order.clone();
    let waiter_a = tokio::spawn(async move {
      let guard = locks_a
        .acquire_or_wait(
          LockSpec::apply(["app".into()]),
          "排队 A",
          Some("a"),
          Duration::from_secs(2),
        )
        .await
        .unwrap();
      order_a.lock().unwrap().push("A");
      tokio::time::sleep(Duration::from_millis(20)).await;
      drop(guard);
    });
    tokio::time::timeout(Duration::from_secs(1), async {
      while locks.snapshot().queued.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .unwrap();
    let locks_b = locks.clone();
    let order_b = order.clone();
    let waiter_b = tokio::spawn(async move {
      let _guard = locks_b
        .acquire_or_wait(
          LockSpec::apply(["app".into()]),
          "排队 B",
          Some("b"),
          Duration::from_secs(2),
        )
        .await
        .unwrap();
      order_b.lock().unwrap().push("B");
    });
    tokio::time::timeout(Duration::from_secs(1), async {
      while locks.snapshot().queued.len() < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .unwrap();
    let queued = locks.snapshot().queued;
    assert_eq!(queued[0].position, 1);
    assert_eq!(queued[0].title, "排队 A");
    assert_eq!(queued[1].position, 2);
    assert_eq!(queued[1].title, "排队 B");

    drop(first);
    waiter_a.await.unwrap();
    waiter_b.await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["A", "B"]);
    assert!(locks.snapshot().active.is_empty());
    assert!(locks.snapshot().queued.is_empty());
  }
}
