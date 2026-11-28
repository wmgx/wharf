mod preflight;
mod transfer;
pub use preflight::plan;

use preflight::{PlanQuery, make_plan};

use std::{
  net::SocketAddr,
  path::PathBuf,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

use axum::{
  Extension, Json,
  body::Body,
  extract::{ConnectInfo, Path, Request, State},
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
    AgentOp, CoreMoveCheckJob, CoreMoveCheckResult,
    CoreMovePrepareJob, CoreMovePrepareResult, CoreMoveStageJob,
    CoreMoveStageResult, OneTimeSecret,
  },
  view::{CoreMovePlan, CoreMoveStatus, Perm},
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

const FENCE: &str = "core_move.fence";
pub(crate) const KIND: &str = "core_move";
const TARGET: &str = "wharf-core";

#[derive(Default)]
pub(crate) struct CoreMove {
  frozen: AtomicBool,
  takeover: bool,
  listen: Option<SocketAddr>,
  writes: tokio::sync::RwLock<()>,
  operation: tokio::sync::Mutex<()>,
  lock: Mutex<Option<OpLockGuard>>,
  download: Mutex<Option<Arc<Bundle>>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct PendingCoreMove {
  status: CoreMoveStatus,
  fence_hash: String,
  plan: CoreMovePlan,
  image_id: String,
  previously_safe: bool,
  #[serde(default)]
  staged_container: Option<String>,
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

impl CoreMove {
  pub fn frozen(&self) -> bool {
    self.frozen.load(Ordering::Acquire)
  }

  pub(crate) async fn load_fence_on_boot(
    db: &db::Db,
    locks: &crate::locks::OpLocks,
    takeover: Option<&str>,
    listen: Option<SocketAddr>,
  ) -> anyhow::Result<Self> {
    let persisted = db.call(|c| db::setting(c, FENCE)).await?;
    if let Some(takeover) = takeover {
      anyhow::ensure!(
        persisted.as_deref() == Some(takeover),
        "搬迁接管标识和数据库围栏不匹配"
      );
    }
    let lock = persisted
      .as_ref()
      .map(|_| locks.acquire(LockSpec::Global, "控制面搬迁"))
      .transpose()?;
    Ok(Self {
      frozen: AtomicBool::new(persisted.is_some()),
      takeover: takeover.is_some(),
      listen,
      lock: Mutex::new(lock),
      ..Self::default()
    })
  }
}

fn busy() -> ApiError {
  ApiError::new(ErrorCode::Busy, "控制面正在搬迁（只读冻结中）")
    .suggest("wharf ops core move --status")
    .suggest("wharf ops core move --rollback")
}

pub async fn freeze_guard(
  State(s): State<Arc<AppState>>,
  mut req: Request,
  next: Next,
) -> Response {
  let read = matches!(
    *req.method(),
    Method::GET | Method::HEAD | Method::OPTIONS
  ) && !req.uri().path().starts_with("/hook/")
    && !req.uri().path().starts_with("/ping/")
    && !req.uri().path().ends_with("/terminal")
    && !req.uri().path().ends_with("/connect");
  if read
    || (req.method() == Method::POST
      && matches!(
        req.uri().path(),
        "/api/core/move/freeze"
          | "/api/core/move/unfreeze"
          | "/api/core/move/export"
          | "/api/core/move/stage"
      ))
  {
    if s.core_move.frozen() {
      req.extensions_mut().insert(SkipAuthActivity);
    }
    return next.run(req).await;
  }
  let _write = s.core_move.writes.read().await;
  if s.core_move.frozen() {
    AppError(busy()).into_response()
  } else {
    next.run(req).await
  }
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

pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Option<CoreMoveStatus>> {
  require_move(&auth)?;
  let pending = s
    .db
    .call(|c| Ok(crate::pending::load(c)?.core_move))
    .await?;
  Ok(Json(pending.map(|p| p.status)))
}

#[derive(Deserialize)]
pub struct FreezeRequest {
  #[serde(flatten)]
  plan: PlanQuery,
  confirm: String,
  image: Option<String>,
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
  Extension(audit): Extension<AuditSlot>,
  _: Extension<crate::cli_tunnel::Sealed>,
  Json(req): Json<FreezeRequest>,
) -> ApiResult<Frozen> {
  require_move(&auth)?;
  if req.confirm != format!("core-move/{}", req.plan.to) {
    return Err(confirm_required(&req.plan.to).into());
  }
  let _operation = s.core_move.operation.lock().await;
  if s.core_move.frozen() {
    return Err(busy().into());
  }
  let to = req.plan.to.clone();
  let plan = make_plan(&s, req.plan).await?;
  let snap = crate::snapshot::load(&s.db).await?;
  let row = snap
    .world
    .servers
    .get(&to)
    .ok_or_else(|| crate::world::server_not_found(&to))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let source =
    crate::core_node::require_verified_readonly(&s, &cancel).await?;
  let Some(container_id) = source
    .container_id
    .clone()
    .filter(|_| source.server == plan.from)
  else {
    return Err(
      ApiError::invalid("无法确认旧控制面的容器所在服务器").into(),
    );
  };
  let (image, expected) = if let Some(image) = req.image {
    (image, None)
  } else {
    let listen = plan
      .listen
      .parse()
      .map_err(|_| ApiError::internal("搬迁计划的监听地址无效"))?;
    let info: CoreMoveCheckResult = source
      .call(
        &s,
        AgentOp::CoreMoveCheck(CoreMoveCheckJob {
          listen,
          source_container: Some(container_id),
        }),
        Duration::from_secs(20),
        None,
        &cancel,
      )
      .await?;
    (
      info.source_image.ok_or_else(|| {
        ApiError::invalid("无法确认旧控制面镜像，请显式指定 --image")
      })?,
      info.source_image_id,
    )
  };
  let prepared: CoreMovePrepareResult = s
    .hub
    .call(
      &to,
      AgentOp::CoreMovePrepare(CoreMovePrepareJob {
        image,
        pull: crate::snapshot::pull_policy(row),
      }),
      Duration::from_secs(540),
      None,
      &cancel,
    )
    .await?;
  if expected.is_some_and(|expected| expected != prepared.image_id) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "目标机拉取的镜像与旧控制面不一致",
      )
      .with_hint("指定与旧控制面同版本的镜像 digest")
      .into(),
    );
  }

  let _writes = s.core_move.writes.try_write().map_err(|_| {
    ApiError::new(ErrorCode::Busy, "仍有写请求在处理，请稍后重新冻结")
  })?;
  let lock = s.locks.acquire(LockSpec::Global, "控制面搬迁")?;
  let move_id = random()?;
  let fence_token = OneTimeSecret(random()?);
  let pending = PendingCoreMove {
    status: CoreMoveStatus {
      move_id: move_id.clone(),
      from: plan.from.clone(),
      to,
      phase: "freezing".into(),
      started_at: db::now_ms(),
    },
    fence_hash: hash(&fence_token.0),
    plan,
    image_id: prepared.image_id,
    previously_safe: s.is_safe_mode(),
    staged_container: None,
  };
  let status = pending.status.clone();
  let state = s.clone();
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(db::sql_err)?;
      db::set_setting(&tx, FENCE, Some(&move_id))?;
      crate::pending::put_core_move(&tx, &move_id, &pending)?;
      tx.commit().map_err(db::sql_err)?;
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
  audit.require_record(format!(
    "控制面搬迁 {} 从 {} 到 {} 已冻结",
    status.move_id, status.from, status.to
  ));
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
  let pending = s
    .db
    .call(|c| Ok(crate::pending::load(c)?.core_move))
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

pub async fn unfreeze(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  _: Extension<crate::cli_tunnel::Sealed>,
  Json(req): Json<FenceRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  let _operation = s.core_move.operation.lock().await;
  let mut pending = source_fence(&s, &req).await?;
  let state = s.clone();
  let previously_safe = pending.previously_safe;
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(db::sql_err)?;
      db::set_setting(&tx, FENCE, None)?;
      crate::pending::clear(&tx, KIND, TARGET)?;
      tx.commit().map_err(db::sql_err)?;
      state
        .core_move
        .download
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
      state
        .core_move
        .lock
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
      state.safe_mode.store(previously_safe, Ordering::Release);
      state.core_move.frozen.store(false, Ordering::Release);
      Ok(())
    })
    .await?;
  pending.status.phase = "unfrozen".into();
  audit.require_record(format!(
    "控制面搬迁 {} 已解冻",
    pending.status.move_id
  ));
  Ok(Json(pending.status))
}

#[derive(Serialize)]
pub struct Exported {
  sha256: String,
  size_bytes: u64,
}

pub async fn export_bundle(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Extension(audit): Extension<AuditSlot>,
  _: Extension<crate::cli_tunnel::Sealed>,
  Json(req): Json<PasswordRequest>,
) -> ApiResult<Exported> {
  require_move(&auth)?;
  let _operation = s.core_move.operation.lock().await;
  let pending = source_fence(&s, &req.fence).await?;
  let source = crate::core_backup::password_source(peer, &headers)?;
  let (_, password_hash) = crate::login::admin(&s.db)
    .await?
    .ok_or_else(|| ApiError::invalid("尚未设置管理员密码"))?;
  crate::core_backup::verify_backup_password(
    &s,
    &auth,
    &audit,
    &source,
    crate::login::source(peer.ip(), &headers),
    req.password.0.clone(),
    password_hash,
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let state = s.clone();
  let (directory, path, size, sha256) = tokio::spawn(async move {
    crate::core_export::build_locked(state, req.password.0, cancel)
      .await
  })
  .await
  .map_err(|_| ApiError::internal("搬迁加密包导出异常结束"))??;
  let token = OneTimeSecret(format!("{}{}", random()?, random()?));
  let bundle = Arc::new(Bundle {
    _directory: directory,
    path,
    sha256: sha256.clone(),
    size,
    token_hash: hash(&token.0),
    token,
    move_id: pending.status.move_id.clone(),
    expires: Instant::now() + Duration::from_secs(1800),
  });
  *s.core_move
    .download
    .lock()
    .unwrap_or_else(|e| e.into_inner()) = Some(bundle);
  audit.require_record(format!(
    "导出控制面搬迁 {} 加密包 {sha256}（{size} 字节）",
    pending.status.move_id
  ));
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
  State(s): State<Arc<AppState>>,
  Path((move_id, sha256)): Path<(String, String)>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let provided = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "));
  let bundle = bundle(&s)
    .filter(|b| {
      b.move_id == move_id
        && b.sha256 == sha256
        && provided.is_some_and(|token| hash(token) == b.token_hash)
    })
    .ok_or_else(|| {
      ApiError::not_found("搬迁包不存在或下载凭据已失效")
    })?;
  let Some(offset) = range_start(&headers, bundle.size) else {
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

pub async fn stage(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  _: Extension<crate::cli_tunnel::Sealed>,
  Json(req): Json<PasswordRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  let _operation = s.core_move.operation.lock().await;
  let mut pending = source_fence(&s, &req.fence).await?;
  if pending.status.phase == "staged" {
    return Ok(Json(pending.status));
  }
  let bundle = bundle(&s)
    .filter(|b| b.move_id == pending.status.move_id)
    .ok_or_else(|| {
      ApiError::not_found("加密包未导出或已过期，请重新导出")
    })?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let to = &pending.status.to;
  let (conn, _) = s
    .hub
    .connected_identity(to)
    .ok_or_else(|| crate::hub::offline(to))?;
  transfer::fetch(&s, &pending, &bundle, conn, &cancel).await?;
  let listen = pending
    .plan
    .listen
    .parse()
    .map_err(|_| ApiError::internal("搬迁计划的监听地址无效"))?;
  let result: CoreMoveStageResult = s
    .hub
    .call_bound(
      (to, conn),
      AgentOp::CoreMoveStage(CoreMoveStageJob {
        move_id: bundle.move_id.clone(),
        sha256: bundle.sha256.clone(),
        size_bytes: bundle.size,
        image: pending.image_id.clone(),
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
          std::env::var(k).ok().map(|v| (k.to_string(), v))
        })
        .collect(),
      }),
      Duration::from_secs(720),
      None,
      &cancel,
    )
    .await?;
  pending.staged_container = Some(result.container_id);
  pending.status.phase = "staged".into();
  let status = pending.status.clone();
  s.db
    .call(move |c| {
      crate::pending::put_core_move(c, &bundle.move_id, &pending)
    })
    .await?;
  audit.require_record(format!(
    "控制面搬迁 {} 已在 {} 还原",
    status.move_id, status.to
  ));
  Ok(Json(status))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn persisted_fence_reopens_frozen_and_blocks_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.db");
    let database = db::Db::open(&path).unwrap();
    database
      .call(|c| {
        db::set_setting(c, FENCE, Some("move"))?;
        crate::pending::put_core_move(
          c,
          "move",
          &PendingCoreMove {
            status: CoreMoveStatus {
              move_id: "move".into(),
              to: "s2".into(),
              ..Default::default()
            },
            fence_hash: hash("fixture"),
            plan: Default::default(),
            image_id: String::new(),
            previously_safe: false,
            staged_container: None,
          },
        )
      })
      .await
      .unwrap();
    drop(database);
    let mut state = crate::rules::tests::test_state();
    let s = Arc::get_mut(&mut state).unwrap();
    s.db = db::Db::open(&path).unwrap();
    s.core_move =
      CoreMove::load_fence_on_boot(&s.db, &s.locks, None, None)
        .await
        .unwrap();
    assert!(s.core_move.frozen());
    let mut request = FenceRequest {
      move_id: "move".into(),
      confirm: "core-move/s2".into(),
      fence_token: OneTimeSecret(String::new()),
    };
    assert!(source_fence(&state, &request).await.is_err());
    request.fence_token = OneTimeSecret("fixture".into());
    assert!(source_fence(&state, &request).await.is_ok());

    let router = axum::Router::new()
      .route(
        "/probe",
        axum::routing::any(|| async { StatusCode::OK }),
      )
      .layer(axum::middleware::from_fn_with_state(
        state.clone(),
        freeze_guard,
      ))
      .with_state(());
    for (method, status) in [
      (Method::GET, StatusCode::OK),
      (Method::POST, StatusCode::CONFLICT),
      (Method::PUT, StatusCode::CONFLICT),
      (Method::DELETE, StatusCode::CONFLICT),
    ] {
      use tower::ServiceExt;
      let request = Request::builder()
        .method(method)
        .uri("/probe")
        .body(Body::empty())
        .unwrap();
      assert_eq!(
        router.clone().oneshot(request).await.unwrap().status(),
        status
      );
    }
  }
}
