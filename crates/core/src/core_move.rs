mod cutover;
pub(crate) use cutover::{RETIRED, RetiredCore};
pub(crate) use cutover::{
  commit, cutover, finish, rollback, session,
};
mod preflight;
mod recovery;
#[cfg(test)]
use recovery::{UnfreezeRequest, expire_fence};
pub(crate) use recovery::{spawn_expiry, unfreeze};
mod transfer;
pub use preflight::plan;

use preflight::{PlanQuery, make_plan};

use std::{
  net::SocketAddr,
  path::PathBuf,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use axum::{
  Extension, Json,
  body::Body,
  extract::{ConnectInfo, Request, State},
  http::{HeaderMap, Method, StatusCode, header},
  middleware::Next,
  response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::{io::ReaderStream, sync::CancellationToken};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, CoreMovePrepareJob, CoreMovePrepareResult,
    CoreMoveStageJob, CoreMoveStageResult, OneTimeSecret,
  },
  view::{
    CORE_MOVE_WATCHDOG_MAX_SECS, CORE_MOVE_WATCHDOG_MIN_SECS,
    CORE_MOVE_WATCHDOG_SECS, CoreMovePlan, CoreMoveStatus, Perm,
  },
};

use crate::{
  api::{ApiResult, AppError},
  audit::AuditSlot,
  auth::{Auth, SkipAuthActivity},
  core_export::TempDir,
  db,
  locks::{LockSpec, OpLockGuard},
  state::AppState,
};

const FENCE_TTL_MS: i64 = 60 * 60 * 1000;
const FENCE_EXPIRY: &str = "core_move.fence_expiry";
const FENCE: &str = "core_move.fence";
pub(crate) const KIND: &str = "core_move";
const TARGET: &str = "wharf-core";

#[derive(Default)]
pub(crate) struct CoreMove {
  frozen: AtomicBool,
  takeover: bool,
  boot_frozen: AtomicBool,
  waiting_agents_at: std::sync::OnceLock<Instant>,
  listen: Option<SocketAddr>,
  writes: Arc<tokio::sync::RwLock<()>>,
  draining: Arc<AtomicBool>,
  pause_reason: Arc<Mutex<Option<&'static str>>>,
  writes_locked_until_restart: Arc<AtomicBool>,
  next_write: AtomicU64,
  active_writes: Arc<Mutex<std::collections::BTreeMap<u64, String>>>,
  operation: Arc<tokio::sync::Mutex<()>>,
  lock: Mutex<Option<OpLockGuard>>,
  download: Mutex<Option<Arc<Bundle>>>,
  progress: Mutex<Option<String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct PendingCoreMove {
  status: CoreMoveStatus,
  fence_hash: String,
  plan: CoreMovePlan,
  image_id: String,
  #[serde(default)]
  image: String,
  #[serde(default)]
  old_container_id: String,
  #[serde(default)]
  bundle_sha256: Option<String>,
  #[serde(default)]
  bundle_size: Option<u64>,
  previously_safe: bool,
  #[serde(default)]
  staged_container: Option<String>,
  #[serde(default)]
  cutover_gateways_queued: bool,
  #[serde(default)]
  cutover_target_url_started: bool,
  #[serde(default)]
  previous_routes: std::collections::BTreeMap<String, String>,
  #[serde(default)]
  participants: Vec<String>,
  #[serde(default)]
  cutover_timeout_secs: Option<u64>,
  #[serde(default)]
  source_url: Option<String>,
  #[serde(default)]
  force_fenced: bool,
  #[serde(default)]
  normal_recreated: bool,
}

struct Bundle {
  _directory: TempDir,
  path: PathBuf,
  move_id: String,
  sha256: String,
  size: u64,
  token: OneTimeSecret,
  token_hash: String,
  expires: Instant,
}

pub(crate) struct ActiveWrite {
  active_writes: Arc<Mutex<std::collections::BTreeMap<u64, String>>>,
  id: u64,
  _guard: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl Drop for ActiveWrite {
  fn drop(&mut self) {
    self
      .active_writes
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&self.id);
  }
}

struct Drain<'a>(&'a AtomicBool);

impl Drop for Drain<'_> {
  fn drop(&mut self) {
    self.0.store(false, Ordering::Release);
  }
}

struct OwnedDrain(Arc<AtomicBool>);

impl Drop for OwnedDrain {
  fn drop(&mut self) {
    self.0.store(false, Ordering::Release);
  }
}

struct OwnedPauseReasonGuard {
  pause_reason: Arc<Mutex<Option<&'static str>>>,
  writes_locked_until_restart: Arc<AtomicBool>,
}

impl Drop for OwnedPauseReasonGuard {
  fn drop(&mut self) {
    if !self.writes_locked_until_restart.load(Ordering::Acquire) {
      *self.pause_reason.lock().unwrap_or_else(|e| e.into_inner()) =
        None;
    }
  }
}

pub(crate) struct WritePause {
  _writes: tokio::sync::OwnedRwLockWriteGuard<()>,
  _drain: OwnedDrain,
  _reason: OwnedPauseReasonGuard,
}

impl CoreMove {
  pub fn frozen(&self) -> bool {
    self.frozen.load(Ordering::Acquire)
  }

  pub(crate) fn is_takeover(&self) -> bool {
    self.takeover
  }

  pub(crate) fn writes_locked_until_restart(&self) -> bool {
    self.writes_locked_until_restart.load(Ordering::Acquire)
  }

  pub(crate) fn lock_writes_until_restart(
    &self,
    reason: &'static str,
  ) {
    *self.pause_reason.lock().unwrap_or_else(|e| e.into_inner()) =
      Some(reason);
    self
      .writes_locked_until_restart
      .store(true, Ordering::Release);
  }

  pub(crate) fn busy_error(&self) -> ApiError {
    if self.writes_locked_until_restart() {
      let msg = self
        .pause_reason
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .unwrap_or(
          "主密钥轮换落盘异常，写入已冻结，请检查磁盘并重启控制面",
        );
      return ApiError::new(ErrorCode::Busy, msg);
    }
    if let Some(reason) =
      *self.pause_reason.lock().unwrap_or_else(|e| e.into_inner())
    {
      return ApiError::new(
        ErrorCode::Busy,
        format!("{reason}，请稍后重试"),
      );
    }
    busy()
  }

  pub(crate) fn try_lock_operation(
    &self,
  ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    self.operation.clone().try_lock_owned().ok()
  }

  pub(crate) async fn pause_writes(
    &self,
    reason: &'static str,
  ) -> Result<WritePause, ApiError> {
    if self.writes_locked_until_restart() {
      return Err(self.busy_error());
    }
    *self.pause_reason.lock().unwrap_or_else(|e| e.into_inner()) =
      Some(reason);
    let reason_guard = OwnedPauseReasonGuard {
      pause_reason: self.pause_reason.clone(),
      writes_locked_until_restart: self
        .writes_locked_until_restart
        .clone(),
    };
    self.draining.store(true, Ordering::Release);
    let drain = OwnedDrain(self.draining.clone());
    let writes = self.drain_writes().await?;
    Ok(WritePause {
      _writes: writes,
      _drain: drain,
      _reason: reason_guard,
    })
  }

  #[cfg(test)]
  pub(crate) fn set_frozen_for_test(&self, frozen: bool) {
    self.frozen.store(frozen, Ordering::Release);
  }

  pub(crate) fn background_write(
    &self,
    name: &str,
  ) -> Option<ActiveWrite> {
    self.enter_write(|| name.to_owned())
  }

  pub(crate) fn active_write_names(&self) -> Vec<String> {
    self
      .active_writes
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .values()
      .cloned()
      .collect()
  }

  fn enter_write(
    &self,
    label: impl FnOnce() -> String,
  ) -> Option<ActiveWrite> {
    let guard = self.writes.clone().try_read_owned().ok()?;
    if self.frozen()
      || self.draining.load(Ordering::Acquire)
      || self.writes_locked_until_restart.load(Ordering::Acquire)
    {
      return None;
    }
    let id = self.next_write.fetch_add(1, Ordering::Relaxed);
    self
      .active_writes
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(id, label());
    Some(ActiveWrite {
      active_writes: self.active_writes.clone(),
      id,
      _guard: guard,
    })
  }

  fn start_drain(&self) -> Drain<'_> {
    self.draining.store(true, Ordering::Release);
    Drain(&self.draining)
  }

  async fn drain_writes(
    &self,
  ) -> Result<tokio::sync::OwnedRwLockWriteGuard<()>, ApiError> {
    tokio::time::timeout(
      Duration::from_secs(60),
      self.writes.clone().write_owned(),
    )
    .await
    .map_err(|_| {
      let active =
        self.active_writes.lock().unwrap_or_else(|e| e.into_inner());
      ApiError::new(ErrorCode::Busy, "等待在途写请求超时（60 秒）")
        .with_hint(
          active.values().cloned().collect::<Vec<_>>().join("、"),
        )
    })
  }

  pub(crate) fn listen(&self) -> Option<SocketAddr> {
    self.listen
  }

  pub(crate) async fn load_fence_on_boot(
    db: &db::Db,
    locks: &crate::locks::OpLocks,
    takeover: Option<&str>,
    takeover_bundle: Option<&str>,
    listen: Option<SocketAddr>,
  ) -> anyhow::Result<Self> {
    let persisted = db.call(|c| db::setting(c, FENCE)).await?;
    let local_takeover = if persisted.is_some() || takeover.is_some()
    {
      db.call(|c| db::setting(c, cutover::LOCAL_TAKEOVER)).await?
    } else {
      None
    };
    if let Some(takeover) = takeover {
      anyhow::ensure!(
        persisted.as_deref() == Some(takeover)
          || local_takeover.as_deref() == Some(takeover),
        "搬迁接管标识和数据库围栏不匹配"
      );
    }
    let lock = persisted
      .as_ref()
      .map(|_| locks.acquire(LockSpec::Global, "控制面搬迁"))
      .transpose()?;
    if persisted.is_some() {
      let restored = takeover
        .zip(takeover_bundle)
        .map(|(move_id, meta)| {
          recovery::restored_bundle(move_id, meta)
        })
        .transpose()?;
      db.call(move |c| {
        let pending = crate::pending::load(c)?.core_move;
        if db::setting(c, FENCE_EXPIRY)?.is_none()
          && pending.as_ref().is_none_or(|p| {
            !matches!(
              p.status.phase.as_str(),
              "cutting_over"
                | "rolling_back"
                | "returning"
                | "committed"
                | "done"
            )
          })
        {
          let start =
            pending.map_or_else(db::now_ms, |p| p.status.started_at);
          db::set_setting(
            c,
            FENCE_EXPIRY,
            Some(&start.saturating_add(FENCE_TTL_MS).to_string()),
          )?;
        }
        if let Some(restored) = restored {
          recovery::record_restored(c, restored)?;
        }
        query_only(c, true)
      })
      .await?;
    }
    Ok(Self {
      frozen: AtomicBool::new(persisted.is_some()),
      takeover: takeover.is_some()
        || (persisted.is_some() && local_takeover == persisted),
      boot_frozen: persisted.is_some().into(),
      listen,
      lock: Mutex::new(lock),
      ..Self::default()
    })
  }
}

fn wait_for_agents(
  s: &AppState,
  p: &PendingCoreMove,
  forced: bool,
) -> Result<Vec<String>, ApiError> {
  let waiting: Vec<_> = p
    .participants
    .iter()
    .filter(|server| {
      !(s.hub.is_online(server)
        || forced && server.as_str() == p.status.from)
    })
    .collect();
  let limit = Duration::from_secs(45);
  let since = s.core_move.waiting_agents_at.get_or_init(Instant::now);
  if !waiting.is_empty() && since.elapsed() < limit {
    let names: Vec<_> =
      waiting.iter().map(|name| name.as_str()).collect();
    cutover::report_cutover(
      s,
      format!("等待 {} 的 agent 重连", names.join("、")),
    );
    return Err(ApiError::new(
      ErrorCode::Busy,
      "正在等待其他在线 agent 重连",
    ));
  }
  Ok(
    waiting
      .into_iter()
      .map(|name| format!("服务器 {name} 尚未重连"))
      .collect(),
  )
}

async fn completion_receipt(
  s: &AppState,
  auth: &Auth,
  peer: SocketAddr,
  headers: &HeaderMap,
  status: &CoreMoveStatus,
) {
  let source = crate::login::source(peer.ip(), headers);
  crate::security_receipt::send(
    s,
    &auth.name,
    &source,
    format!("完成控制面搬迁 {} → {}", status.from, status.to),
  )
  .await;
}

pub(crate) fn busy() -> ApiError {
  ApiError::new(ErrorCode::Busy, "控制面正在搬迁（只读冻结中）")
    .suggest("wharf ops core unfreeze-move")
}

/// 轮换写冻结态或盘上残留 `secrets.key.next` 时拒绝会产生远端副作用的搬迁推进操作
///（不用于 `unfreeze` / `rollback` 恢复路径）。
pub(super) fn reject_if_rekey_blocked(
  s: &AppState,
) -> Result<(), ApiError> {
  if s.core_move.writes_locked_until_restart() {
    return Err(s.core_move.busy_error());
  }
  crate::core_rekey::reject_if_pending_rekey(&s.data_dir)
}

#[derive(Clone)]
pub(crate) struct WriteAdmitted {
  _write: Arc<ActiveWrite>,
}

#[cfg(test)]
impl WriteAdmitted {
  pub(crate) fn for_test(core_move: &CoreMove) -> Self {
    Self {
      _write: Arc::new(
        core_move.background_write("测试请求").expect("测试写许可"),
      ),
    }
  }
}

pub async fn freeze_guard(
  State(s): State<Arc<AppState>>,
  mut req: Request,
  next: Next,
) -> Response {
  let path = req.uri().path();
  let move_operation = req.method() == Method::POST
    && matches!(
      path,
      "/api/core/move/freeze"
        | "/api/core/move/unfreeze"
        | "/api/core/move/export"
        | "/api/core/move/stage"
        | "/api/core/move/session"
        | "/api/core/move/cutover"
        | "/api/core/move/commit"
        | "/api/core/move/finish"
        | "/api/core/move/rollback"
    );
  let rekey_operation = req.method() == Method::POST
    && matches!(
      path,
      "/api/core/rekey" | "/api/core/rekey/purge-prev"
    );
  let audit_file = path.starts_with("/api/services/")
    && path.ends_with("/logs")
    && axum::extract::Query::<crate::api::LogsQuery>::try_from_uri(
      req.uri(),
    )
    .is_ok_and(|query| query.file.is_some());
  let read = (matches!(
    *req.method(),
    Method::GET | Method::HEAD | Method::OPTIONS
  ) || (*req.method() == Method::POST
    && path == "/api/routes/explain"))
    && !path.starts_with("/hook/")
    && !path.starts_with("/ping/")
    && !matches!(
      path,
      "/gate/login"
        | "/gate/refresh"
        | "/gate/site/login"
        | "/gate/site/gate"
        | "/oidc/authorize"
        | "/oidc/logout"
        | "/oidc/userinfo"
    )
    && !path.ends_with("/terminal")
    && !path.ends_with("/connect")
    && !crate::audit::should_record(&Method::GET, path);
  if move_operation {
    req.extensions_mut().insert(SkipAuthActivity);
  }
  if move_operation || rekey_operation || (read && !audit_file) {
    return next.run(req).await;
  }
  let write = s.core_move.enter_write(|| {
    let route = req
      .extensions()
      .get::<axum::extract::MatchedPath>()
      .map_or("<未匹配的路由>", |route| route.as_str());
    format!("{} {route}", req.method())
  });
  let Some(write) = write else {
    return if read {
      next.run(req).await
    } else {
      AppError(s.core_move.busy_error()).into_response()
    };
  };
  let admitted = WriteAdmitted {
    _write: Arc::new(write),
  };
  req.extensions_mut().insert(admitted.clone());
  let response = next.run(req).await;
  drop(admitted);
  response
}

fn require_sealed(
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
) -> Result<(), AppError> {
  sealed.map(|_| ()).ok_or_else(|| {
    ApiError::new(ErrorCode::Forbidden, "控制面搬迁必须使用加密通道")
      .into()
  })
}

fn query_only(
  c: &rusqlite::Connection,
  on: bool,
) -> Result<(), ApiError> {
  c.pragma_update(None, "query_only", on).map_err(db::sql_err)
}

// 持有同一个 SQLite 连接锁，暂停只读期间不会运行其他数据库任务。
pub(crate) fn with_fence_write<T>(
  c: &mut rusqlite::Connection,
  f: impl FnOnce(&mut rusqlite::Connection) -> Result<T, ApiError>,
) -> Result<T, ApiError> {
  query_only(c, false)?;
  let result = f(c);
  query_only(c, true)?;
  result
}

fn record_move(
  c: &rusqlite::Connection,
  actor: String,
  step: &str,
  detail: String,
  source: Option<String>,
) -> Result<(), ApiError> {
  crate::audit::insert_on(
    c,
    wharf_api_types::view::AuditEntry {
      id: 0,
      at: db::now_ms(),
      kind: "api".into(),
      actor,
      method: "POST".into(),
      path: format!("/api/core/move/{step}"),
      status: Some(200),
      duration_ms: None,
      detail: Some(detail),
      source,
    },
  )
  .map(|_| ())
}

fn require_move(auth: &Auth) -> Result<(), AppError> {
  auth.require(Perm::Admin)?;
  auth.require(Perm::Host)?;
  if auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "控制面搬迁需要不限服务的令牌",
      )
      .into(),
    );
  }
  Ok(())
}

#[derive(Deserialize)]
pub struct StatusQuery {
  #[serde(default)]
  settled: bool,
}

pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  axum::extract::Query(query): axum::extract::Query<StatusQuery>,
) -> ApiResult<Option<CoreMoveStatus>> {
  require_move(&auth)?;
  let _operation = if query.settled {
    Some(s.core_move.operation.try_lock().map_err(|_| busy())?)
  } else {
    None
  };
  let mut pending = s
    .db
    .call(|c| {
      let move_id = db::setting(c, FENCE)?
        .or(db::setting(c, cutover::LOCAL_TAKEOVER)?);
      let Some(move_id) = move_id else {
        return Ok(None);
      };
      let pending = cutover::load(c)?
        .filter(|pending| pending.status.move_id == move_id);
      Ok(Some(pending.map_or_else(
        || CoreMoveStatus {
          move_id,
          phase: "freezing".into(),
          ..Default::default()
        },
        |pending| pending.status,
      )))
    })
    .await?;
  if let Some(pending) = &mut pending {
    pending.transfer_progress = s
      .core_move
      .progress
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone();
  }
  Ok(Json(pending))
}

#[derive(Deserialize)]
pub struct FreezeRequest {
  #[serde(flatten)]
  plan: PlanQuery,
  confirm: String,
  password: OneTimeSecret,
  pull_timeout_secs: Option<u64>,
  cutover_timeout_secs: Option<u64>,
  source_url: Option<String>,
}

#[derive(Serialize)]
pub struct Frozen {
  status: CoreMoveStatus,
  fence_token: OneTimeSecret,
}

fn random() -> Result<String, ApiError> {
  let mut bytes = [0; 16];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(hex::encode(bytes))
}

fn hash(secret: &str) -> String {
  hex::encode(Sha256::digest(secret))
}

pub async fn freeze(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Extension(audit): Extension<AuditSlot>,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<FreezeRequest>,
) -> ApiResult<Frozen> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  if req.confirm != format!("core-move/{}", req.plan.to) {
    return Err(confirm_required(&req.plan.to).into());
  }
  if let Some(url) = req.source_url.as_deref() {
    preflight::validate_source_url(url)?;
  }
  let pull_timeout = req.pull_timeout_secs.unwrap_or(540);
  let cutover_timeout =
    req.cutover_timeout_secs.unwrap_or(CORE_MOVE_WATCHDOG_SECS);
  if !(1..=1800).contains(&pull_timeout)
    || !(CORE_MOVE_WATCHDOG_MIN_SECS..=CORE_MOVE_WATCHDOG_MAX_SECS)
      .contains(&cutover_timeout)
  {
    return Err(
      ApiError::invalid(
        format!("拉取超时须为 1–1800 秒，切换超时须为 {CORE_MOVE_WATCHDOG_MIN_SECS}–{CORE_MOVE_WATCHDOG_MAX_SECS} 秒"),
      )
      .into(),
    );
  }
  let operation = s.core_move.operation.clone().lock_owned().await;
  reject_if_rekey_blocked(&s)?;
  if s.core_move.frozen() || s.core_move.takeover {
    return Err(busy().into());
  }
  if s
    .db
    .call(|c| Ok(crate::pending::load(c)?.core_move.is_some()))
    .await?
  {
    return Err(
      ApiError::new(ErrorCode::Busy, "上一次控制面搬迁尚未收尾")
        .suggest("wharf ops core move --resume")
        .into(),
    );
  }
  let password_hash = verify_move_password(
    &s,
    &auth,
    &audit,
    peer,
    &headers,
    req.password.0,
  )
  .await?;
  let to = req.plan.to.clone();
  let (plan, container_id, snap, backup_target) =
    make_plan(&s, req.plan).await?;
  let row = snap
    .world
    .servers
    .get(&to)
    .ok_or_else(|| crate::world::server_not_found(&to))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let prepared: CoreMovePrepareResult = s
    .hub
    .call(
      &to,
      AgentOp::CoreMovePrepare(CoreMovePrepareJob {
        image: plan.image.clone(),
        digest: None,
        pull: snap.pull_policy(row)?,
      }),
      Duration::from_secs(pull_timeout),
      None,
      &cancel,
    )
    .await?;
  let move_id = random()?;
  let fence_token = cutover::proof(&s, &move_id)?;
  let previous_routes = plan
    .core_routes
    .iter()
    .filter_map(|host| {
      snap
        .world
        .routes
        .get(host)?
        .spec
        .upstream
        .as_ref()
        .map(|upstream| (host.clone(), upstream.clone()))
    })
    .collect();
  let required =
    preflight::route_agents(&snap.world, &plan.core_routes);
  let participants = snap
    .world
    .servers
    .keys()
    .filter(|name| {
      s.hub.is_online(name) || required.contains(name.as_str())
    })
    .cloned()
    .collect();
  let pending = PendingCoreMove {
    status: CoreMoveStatus {
      move_id: move_id.clone(),
      from: plan.from.clone(),
      to,
      phase: "freezing".into(),
      started_at: db::now_ms(),
      transfer_progress: None,
      warnings: Vec::new(),
    },
    fence_hash: hash(&fence_token.0),
    plan,
    image_id: prepared.image_id,
    image: prepared.image,
    old_container_id: container_id,
    bundle_sha256: None,
    bundle_size: None,
    previously_safe: s.is_safe_mode(),
    staged_container: None,
    cutover_gateways_queued: false,
    cutover_target_url_started: false,
    previous_routes,
    participants,
    cutover_timeout_secs: req.cutover_timeout_secs,
    source_url: req.source_url,
    force_fenced: false,
    normal_recreated: false,
  };
  cutover::validate_gateways(&s, &snap, &pending).await?;
  let needs_gate = snap
    .world
    .routes
    .values()
    .any(|row| row.spec.uses_gate() || row.spec.uses_inject_auth());
  let status = pending.status.clone();
  let request_source = crate::login::source(peer.ip(), &headers);
  let detail = format!(
    "控制面搬迁 {} 从 {} 到 {} 已冻结",
    status.move_id, status.from, status.to
  );
  crate::security_receipt::send(
    &s,
    &auth.name,
    &request_source,
    format!("开始控制面搬迁 {} → {}", status.from, status.to),
  )
  .await;
  let _drain = s.core_move.start_drain();
  let writes = s.core_move.drain_writes().await?;
  let latest = crate::snapshot::load_inner(&s.db).await?;
  let latest_backup =
    s.db.call(|c| crate::core_backup::target(c)).await?;
  if latest.world != snap.world
    || latest.core_server != snap.core_server
    || latest.secrets != snap.secrets
    || latest_backup != backup_target
    || crate::login::admin(&s.db)
      .await?
      .is_none_or(|(_, hash)| hash != password_hash)
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "排空写请求后搬迁前提已变化，请重新预检",
      )
      .into(),
    );
  }
  let lock = s.locks.acquire(LockSpec::Global, "控制面搬迁")?;
  let state = s.clone();
  s.db
    .call_credentials(move |c, cred_key| {
      // 即使 CLI 断线，状态查询也要等围栏事务结束才能确认结果。
      let _guards = (operation, writes);
      let tx = c.transaction().map_err(db::sql_err)?;
      if needs_gate {
        crate::gate::revocations::ensure_config_key(&tx, cred_key)?;
      }
      db::set_setting(&tx, FENCE, Some(&move_id))?;
      let deadline =
        pending.status.started_at.saturating_add(FENCE_TTL_MS);
      db::set_setting(
        &tx,
        FENCE_EXPIRY,
        Some(&deadline.to_string()),
      )?;
      crate::pending::put_core_move(&tx, &move_id, &pending)?;
      record_move(
        &tx,
        auth.name,
        "freeze",
        detail,
        Some(request_source),
      )?;
      tx.commit().map_err(db::sql_err)?;
      query_only(c, true)?;
      state.safe_mode.store(true, Ordering::Release);
      *state
        .core_move
        .lock
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(lock);
      state.core_move.frozen.store(true, Ordering::Release);
      Ok(())
    })
    .await?;
  Ok(Json(Frozen {
    status,
    fence_token,
  }))
}

fn confirm_required(to: &str) -> ApiError {
  ApiError::new(ErrorCode::ConfirmRequired, "控制面搬迁需要明确确认")
    .with_hint(format!("加 --confirm core-move/{to} 后重试"))
}

#[derive(Deserialize)]
pub struct FenceRequest {
  move_id: String,
  fence_token: OneTimeSecret,
  confirm: String,
}

#[derive(Deserialize)]
pub struct PasswordRequest {
  #[serde(flatten)]
  fence: FenceRequest,
  password: OneTimeSecret,
}

async fn source_fence(
  s: &AppState,
  req: &FenceRequest,
) -> Result<PendingCoreMove, ApiError> {
  if !s.core_move.frozen() || s.core_move.takeover {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "此接口只能在冻结的旧控制面使用",
    ));
  }
  checked_fence(s, req).await
}

async fn checked_fence(
  s: &AppState,
  req: &FenceRequest,
) -> Result<PendingCoreMove, ApiError> {
  let pending = s
    .db
    .call(|c| cutover::load(c))
    .await?
    .filter(|p| {
      p.status.move_id == req.move_id
        && p.fence_hash == hash(&req.fence_token.0)
    })
    .ok_or_else(|| {
      ApiError::new(ErrorCode::Forbidden, "控制面搬迁围栏校验失败")
    })?;
  if req.confirm != format!("core-move/{}", pending.status.to) {
    return Err(confirm_required(&pending.status.to));
  }
  Ok(pending)
}

async fn persist_phase(
  s: &AppState,
  pending: &PendingCoreMove,
) -> Result<(), ApiError> {
  let pending = pending.clone();
  s.db
    .call(move |c| {
      with_fence_write(c, |c| {
        crate::pending::put_core_move(
          c,
          &pending.status.move_id,
          &pending,
        )
      })
    })
    .await
}

#[derive(Serialize)]
pub struct Exported {
  sha256: String,
  size_bytes: u64,
}

async fn verify_move_password(
  s: &AppState,
  auth: &Auth,
  audit: &AuditSlot,
  peer: SocketAddr,
  headers: &HeaderMap,
  password: String,
) -> Result<String, ApiError> {
  if password.is_empty()
    || password.len() > 64 * 1024
    || password.contains(['\r', '\n', '\0'])
  {
    return Err(ApiError::invalid("登录密码格式不适用于控制面搬迁"));
  }
  let source = crate::core_backup::password_source(peer, headers)?;
  let (_, password_hash) = crate::login::admin(&s.db)
    .await?
    .ok_or_else(|| ApiError::invalid("尚未设置管理员密码"))?;
  crate::core_backup::verify_backup_password(
    s,
    auth,
    audit,
    &source,
    crate::login::source(peer.ip(), headers),
    password,
    password_hash.clone(),
  )
  .await?;
  Ok(password_hash)
}

pub async fn export_bundle(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Extension(audit): Extension<AuditSlot>,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<PasswordRequest>,
) -> ApiResult<Exported> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  let _operation = s.core_move.operation.lock().await;
  reject_if_rekey_blocked(&s)?;
  let mut pending = source_fence(&s, &req.fence).await?;
  if let Some(bundle) =
    bundle(&s).filter(|b| b.move_id == pending.status.move_id)
  {
    return Ok(Json(Exported {
      sha256: bundle.sha256.clone(),
      size_bytes: bundle.size,
    }));
  }
  verify_move_password(
    &s,
    &auth,
    &audit,
    peer,
    &headers,
    req.password.0.clone(),
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();

  s.core_move
    .progress
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .take();
  if pending.status.phase != "cutting_over" {
    pending.status.phase = "exporting".into();
  }
  pending.bundle_sha256 = None;
  pending.bundle_size = None;
  persist_phase(&s, &pending).await?;
  let state = s.clone();
  let (directory, path, size, sha256) = tokio::spawn(async move {
    crate::core_export::build_locked(
      state,
      req.password.0,
      true,
      cancel,
    )
    .await
  })
  .await
  .map_err(|_| ApiError::internal("搬迁加密包导出异常结束"))??;
  if pending.status.phase != "cutting_over" {
    pending.status.phase = "exported".into();
  }
  pending.bundle_sha256 = Some(sha256.clone());
  pending.bundle_size = Some(size);
  let move_id = pending.status.move_id.clone();
  s.db
    .call(move |c| {
      with_fence_write(c, |c| {
        let tx = c.transaction().map_err(db::sql_err)?;
        crate::pending::put_core_move(
          &tx,
          &pending.status.move_id,
          &pending,
        )?;
        record_move(
          &tx,
          auth.name,
          "export",
          format!(
            "导出控制面搬迁 {} 加密包（{size} 字节）",
            pending.status.move_id
          ),
          None,
        )?;
        tx.commit().map_err(db::sql_err)
      })
    })
    .await?;
  let token = OneTimeSecret(format!("{}{}", random()?, random()?));
  let bundle = Arc::new(Bundle {
    _directory: directory,
    path,
    sha256: sha256.clone(),
    size,
    token_hash: hash(&token.0),
    token,
    move_id,
    expires: Instant::now()
      + Duration::from_millis(FENCE_TTL_MS as u64),
  });
  *s.core_move
    .download
    .lock()
    .unwrap_or_else(|e| e.into_inner()) = Some(bundle);
  Ok(Json(Exported {
    sha256,
    size_bytes: size,
  }))
}

fn bundle(s: &AppState) -> Option<Arc<Bundle>> {
  let mut slot = s
    .core_move
    .download
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  if slot.as_ref().is_some_and(|b| b.expires <= Instant::now()) {
    slot.take();
  }
  slot.clone()
}

pub async fn download_bundle(
  s: &AppState,
  move_id: &str,
  sha256: &str,
  headers: &HeaderMap,
) -> Result<Response, AppError> {
  let provided = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "));
  let bundle = bundle(s)
    .filter(|b| {
      b.move_id == move_id
        && b.sha256 == sha256
        && provided.is_some_and(|token| hash(token) == b.token_hash)
    })
    .ok_or_else(|| {
      ApiError::not_found("搬迁包不存在或下载凭据已失效")
    })?;
  let Some(offset) = range_start(headers, bundle.size) else {
    return Ok(
      (
        StatusCode::RANGE_NOT_SATISFIABLE,
        [(header::CONTENT_RANGE, format!("bytes */{}", bundle.size))],
      )
        .into_response(),
    );
  };
  let mut file = tokio::fs::File::open(&bundle.path)
    .await
    .map_err(crate::core_export::io_error)?;
  file
    .seek(std::io::SeekFrom::Start(offset))
    .await
    .map_err(crate::core_export::io_error)?;
  let size = bundle.size;
  let stream =
    ReaderStream::new(file.take(size - offset)).map(move |chunk| {
      let _keep = &bundle;
      chunk
    });
  let mut response = Response::new(Body::from_stream(stream));
  let headers_out = response.headers_mut();
  headers_out.insert(
    header::CONTENT_TYPE,
    header::HeaderValue::from_static("application/octet-stream"),
  );
  headers_out.insert(
    header::ACCEPT_RANGES,
    header::HeaderValue::from_static("bytes"),
  );
  headers_out.insert(
    header::CACHE_CONTROL,
    header::HeaderValue::from_static("no-store"),
  );
  headers_out.insert(header::CONTENT_LENGTH, (size - offset).into());
  if headers.contains_key(header::RANGE) {
    headers_out.insert(
      header::CONTENT_RANGE,
      format!("bytes {offset}-{}/{size}", size - 1)
        .parse()
        .expect("合法字节范围"),
    );
    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
  }
  Ok(response)
}

fn range_start(headers: &HeaderMap, size: u64) -> Option<u64> {
  let Some(range) = headers.get(header::RANGE) else {
    return Some(0);
  };
  let offset = range
    .to_str()
    .ok()?
    .strip_prefix("bytes=")?
    .strip_suffix('-')?
    .parse()
    .ok()?;
  (offset < size).then_some(offset)
}

async fn staged_container(
  s: &AppState,
  pending: &PendingCoreMove,
) -> Result<Option<String>, ApiError> {
  let listen = pending
    .plan
    .listen
    .parse()
    .map_err(|_| ApiError::internal("搬迁计划的监听地址无效"))?;
  let result = cutover::control(
    s,
    pending,
    &pending.status.to,
    wharf_api_types::agent::CoreMoveAction::CheckStaged { listen },
    Duration::from_secs(70),
    &CancellationToken::new(),
  )
  .await?;
  Ok(result.container_id)
}

pub async fn stage(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<PasswordRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  let _operation = s.core_move.operation.lock().await;
  reject_if_rekey_blocked(&s)?;
  let mut pending = source_fence(&s, &req.fence).await?;
  if let Some(container) = staged_container(&s, &pending).await? {
    if pending.status.phase == "cutting_over" {
      return Ok(Json(pending.status));
    }
    pending.staged_container = Some(container);
    pending.status.phase = "staged".into();
    persist_phase(&s, &pending).await?;
    return Ok(Json(pending.status));
  }
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let listen = pending
    .plan
    .listen
    .parse()
    .map_err(|_| ApiError::internal("搬迁计划的监听地址无效"))?;
  let bundle = bundle(&s)
    .filter(|b| b.move_id == pending.status.move_id)
    .ok_or_else(|| {
      ApiError::not_found("加密包未导出或已过期，请重新导出")
    })?;
  let to = &pending.status.to;
  let (conn, _) = s
    .hub
    .connected_identity(to)
    .ok_or_else(|| crate::hub::offline(to))?;
  let switched = pending.status.phase == "cutting_over";
  if !switched {
    pending.status.phase = "transferring".into();
  }
  persist_phase(&s, &pending).await?;
  transfer::fetch(&s, &pending, &bundle, conn, &cancel).await?;
  if !switched {
    pending.status.phase = "restoring".into();
  }
  persist_phase(&s, &pending).await?;
  let result: CoreMoveStageResult = s
    .hub
    .call_bound(
      (to, conn),
      AgentOp::CoreMoveStage(CoreMoveStageJob {
        move_id: bundle.move_id.clone(),
        sha256: bundle.sha256.clone(),
        size_bytes: bundle.size,
        image: pending.image.clone(),
        image_id: pending.image_id.clone(),
        listen,
        memory_bytes: pending.plan.memory_bytes,
        memory_swap_bytes: pending.plan.memory_swap_bytes,
        archive_existing: pending.plan.archive_existing,
        password: req.password,
        container_env: [
          "WHARF_AGENT_IMAGE",
          "WHARF_PUBLIC_URL",
          "WHARF_TRUSTED_PROXIES",
          "TZ",
        ]
        .into_iter()
        .filter_map(|k| {
          if k == "WHARF_PUBLIC_URL" {
            Some((k.to_string(), pending.plan.core_url.clone()))
          } else {
            std::env::var(k).ok().map(|v| (k.to_string(), v))
          }
        })
        .collect(),
      }),
      Duration::from_secs(720),
      None,
      &cancel,
    )
    .await?;
  pending.staged_container = Some(result.container_id);
  if !switched {
    pending.status.phase = "staged".into();
  }
  let status = pending.status.clone();
  s.db
    .call(move |c| {
      with_fence_write(c, |c| {
        let tx = c.transaction().map_err(db::sql_err)?;
        crate::pending::put_core_move(
          &tx,
          &bundle.move_id,
          &pending,
        )?;
        record_move(
          &tx,
          auth.name,
          "stage",
          format!(
            "控制面搬迁 {} 已在 {} 还原",
            pending.status.move_id, pending.status.to
          ),
          None,
        )?;
        tx.commit().map_err(db::sql_err)
      })
    })
    .await?;
  Ok(Json(status))
}

#[cfg(test)]
mod tests;
