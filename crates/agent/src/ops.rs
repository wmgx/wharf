//! 请求分发。修改同一个 project 的请求串行执行。

use std::{
  collections::{BTreeMap, HashMap},
  path::Path,
  sync::{Arc, Mutex},
  time::Duration,
};

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, BUILD_IMAGE_PREFIX, ProjectUp, ProjectUpResult,
    TRIAL_PROJECT_PREFIX,
  },
};

use crate::{
  docker::{Docker, Previous},
  exec::Ctx,
  host_shell::HostShell,
  report::Reporter,
};

mod core_move;
mod gateway;
mod gateway_probe;
mod host_binds;
mod link;
mod named_networks;
mod project_files;
mod validation;
mod volume_owner;
use validation::{
  check_own_container, check_project, data_dir_relative,
};

pub struct Ops {
  pub docker: Docker,
  pub(crate) file_workers: crate::host_dir::Workers,
  pub reporter: Reporter,
  /// 控制面地址：构建时从这里下载上传的代码包。
  core_url: std::sync::RwLock<String>,
  pub host_shell: HostShell,
  /// 数据目录：打包宿主机目录时的临时文件放在它下面的 `tmp/`。
  pub data_dir: std::path::PathBuf,
  locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
  extracts: crate::restic::ExtractStore,
  core_move: tokio::sync::Mutex<()>,
  pub(crate) move_reconnect: tokio::sync::Notify,
  restic_locks: Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>,
  pub(crate) shutdown: tokio_util::sync::CancellationToken,
}

/// caddy 的管理接口用 unix socket，不占端口，也就不会和机器上已有的 Caddy 冲突。
pub const CADDY_ADMIN: &str = "unix//config/caddy-admin.sock";

impl Ops {
  pub fn new(
    docker: Docker,
    reporter: Reporter,
    core_url: String,
    host_shell: HostShell,
    data_dir: std::path::PathBuf,
  ) -> Self {
    Self {
      docker,
      file_workers: Default::default(),
      reporter,
      core_url: core_url.into(),
      core_move: Default::default(),
      move_reconnect: Default::default(),
      host_shell,
      extracts: crate::restic::ExtractStore::new(&data_dir),
      data_dir,
      locks: Default::default(),
      restic_locks: Default::default(),
      shutdown: tokio_util::sync::CancellationToken::new(),
    }
  }

  pub fn with_shutdown(
    mut self,
    shutdown: tokio_util::sync::CancellationToken,
  ) -> Self {
    self.shutdown = shutdown;
    self
  }
  pub(crate) fn update_core_url(&self, url: &str) {
    *self.core_url.write().unwrap_or_else(|e| e.into_inner()) =
      url.into();
  }

  fn core_url(&self) -> String {
    self
      .core_url
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  fn lock_for(&self, project: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks =
      self.locks.lock().unwrap_or_else(|p| p.into_inner());
    locks.entry(project.to_string()).or_default().clone()
  }

  pub(crate) fn reserve_removal(
    &self,
    service: &str,
  ) -> Result<tokio::sync::OwnedMutexGuard<()>, ApiError> {
    check_project(service)?;
    let guard =
      self.lock_for(service).try_lock_owned().map_err(|_| {
        ApiError::new(
          ErrorCode::Busy,
          format!("服务 {service} 正在执行其他操作"),
        )
      })?;
    crate::live_limits::require_clear(&self.docker, service)?;
    Ok(guard)
  }

  pub(crate) async fn lock_data(
    &self,
    service: &str,
    ctx: &Ctx,
  ) -> Result<tokio::sync::OwnedMutexGuard<()>, ApiError> {
    tokio::select! {
      biased;
      _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      guard = self.lock_for(service).lock_owned() => Ok(guard),
    }
  }
  pub(crate) fn rotate_identity(
    &self,
    op: AgentOp,
  ) -> Result<(Value, bool), ApiError> {
    match op {
      AgentOp::RotateAgentKey(job) => {
        crate::identity::rotate_key(&self.data_dir, job)
      }
      AgentOp::TrustCoreKey(job) => {
        crate::identity::trust_core_key(&self.data_dir, job)
      }
      _ => return Err(ApiError::invalid("不是密钥轮换请求")),
    }
    .map_err(|e| ApiError::internal(format!("更新通信身份失败：{e}")))
  }

  async fn acquire_core_move(
    &self,
    ctx: &Ctx,
  ) -> Result<tokio::sync::MutexGuard<'_, ()>, ApiError> {
    tokio::select! {
      biased;
      _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "控制面搬迁操作已取消")),
      guard = self.core_move.lock() => Ok(guard),
    }
  }

  pub async fn handle(
    &self,
    op: AgentOp,
    ctx: &Ctx,
  ) -> Result<Value, ApiError> {
    match op {
      AgentOp::RotateAgentKey(_) | AgentOp::TrustCoreKey(_) => {
        Err(ApiError::invalid("密钥轮换须通过当前连接处理"))
      }
      AgentOp::AccessLogs(job) => {
        to_value(crate::access_logs::read(job, ctx).await?)
      }
      AgentOp::ProbeCoreHost(probe) => to_value(
        crate::core_probe::run(&self.docker, &probe, ctx).await?,
      ),
      AgentOp::SetCoreUrl(job) => {
        self.set_core_url(job, ctx).await?;
        Ok(Value::Null)
      }
      AgentOp::CoreMoveControl(job) => {
        to_value(self.control_core_move(job, ctx).await?)
      }
      AgentOp::CoreMoveCheck(job) => to_value(
        crate::core_move::check(&self.docker, job, ctx).await?,
      ),
      AgentOp::CoreMovePrepare(job) => to_value(
        crate::core_move::prepare(&self.docker, job, ctx).await?,
      ),
      AgentOp::CoreMoveFetch(job) => {
        let _guard = self.acquire_core_move(ctx).await?;
        to_value(
          crate::core_move::fetch(
            &self.data_dir,
            &self.core_url(),
            job,
            ctx,
          )
          .await?,
        )
      }

      AgentOp::CoreMoveStage(job) => {
        let _guard = self.acquire_core_move(ctx).await?;
        to_value(
          crate::core_move::stage(
            &self.docker,
            &self.data_dir,
            job,
            ctx,
          )
          .await?,
        )
      }

      AgentOp::Report => tokio::select! {
        report = self.reporter.report(true) => to_value(report),
        _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      },
      AgentOp::ListImages => {
        to_value(crate::images::list(&self.docker, ctx).await?)
      }
      AgentOp::RemoveImage { target } => to_value(
        crate::images::remove(&self.docker, &target, ctx).await?,
      ),
      AgentOp::ResolveCommit(job) => to_value(
        crate::build::resolve_commit(&self.docker, &job, ctx).await?,
      ),
      AgentOp::ReadHostGroups { groups } => {
        to_value(read_host_groups(&groups).await?)
      }
      AgentOp::InspectLocalImages { images } => {
        if images.iter().any(|image| image.starts_with('-')) {
          return Err(ApiError::invalid("镜像引用不合法"));
        }
        to_value(self.docker.image_info(&images, ctx).await)
      }
      AgentOp::ResolveImages(job) => {
        to_value(crate::registry::resolve(&job, ctx).await?)
      }
      AgentOp::ProjectStatus {
        projects,
        include_links,
      } => {
        for p in &projects {
          check_project(p)?;
        }
        to_value(
          self.docker.status(&projects, include_links, ctx).await?,
        )
      }
      AgentOp::DiagnoseContainer { project, ports } => {
        check_project(&project)?;
        to_value(
          crate::diagnose::run(&self.docker, &project, &ports, ctx)
            .await?,
        )
      }
      AgentOp::EnsureDirs { dirs } => {
        for dir in &dirs {
          let relative = data_dir_relative(dir)?;
          let project = relative
            .iter()
            .next()
            .and_then(|p| p.to_str())
            .unwrap_or_default();
          let _guard = self.lock_data(project, ctx).await?;
          crate::dirfd::ensure_beneath(Path::new("/srv"), relative)?;
        }
        Ok(Value::Null)
      }
      AgentOp::GatewayRuntime { project, caddy } => {
        check_project(&project)?;
        to_value(self.gateway_runtime(&project, caddy, ctx).await?)
      }
      AgentOp::GatewayProbe(job) => {
        to_value(gateway_probe::run(&job, ctx).await?)
      }
      AgentOp::LinkApply(apply) => {
        check_project(&apply.up.project)?;
        let lock = self.lock_for(&apply.up.project);
        let _guard = tokio::select! {
          guard = lock.lock() => guard,
          _ = ctx.cancel.cancelled() => {
            return Err(ApiError::new(ErrorCode::Cancelled, "隧道配置操作已取消"));
          }
        };
        to_value(self.link_apply(&apply, ctx).await?)
      }
      AgentOp::ComposeEnvCheck {
        project,
        compose,
        project_env,
      } => {
        check_project(&project)?;
        self
          .docker
          .check_project_env(&project, &compose, &project_env, ctx)
          .await?;
        Ok(Value::Null)
      }
      AgentOp::WorkloadEgressStatus => {
        Ok(Value::Bool(crate::egress::workload_ready()))
      }
      AgentOp::HostBindCheck { binds } => {
        host_binds::validate_sources(&self.docker, &binds, ctx)
          .await?;
        Ok(Value::Null)
      }
      AgentOp::NamedNetworksCheck { networks } => {
        named_networks::ensure(&self.docker, &networks, false, ctx)
          .await?;
        Ok(Value::Null)
      }
      AgentOp::ProjectCheckLimits(job) => {
        check_project(&job.project)?;
        let _guard = self.lock_data(&job.project, ctx).await?;
        crate::live_limits::check(&self.docker, &job, ctx).await?;
        Ok(Value::Null)
      }
      AgentOp::ProjectUpdateLimits(job) => {
        check_project(&job.project)?;
        let _guard = self.lock_data(&job.project, ctx).await?;
        crate::live_limits::update(&self.docker, &job, ctx).await?;
        Ok(Value::Null)
      }
      AgentOp::ProjectUp(up) => {
        check_project(&up.project)?;
        let lock = self.lock_for(&up.project);
        let _guard = lock.lock().await;
        to_value(self.project_up(&up, ctx).await?)
      }
      AgentOp::ProjectDown { project, purge } => {
        check_project(&project)?;
        let lock = self.lock_for(&project);
        let _guard = lock.lock().await;
        crate::live_limits::require_clear(&self.docker, &project)?;
        if !purge {
          crate::prev_logs::capture(
            &self.docker,
            &project,
            "remove",
            ctx,
          )
          .await;
        }
        self.docker.down(&project, purge, ctx).await?;
        if purge {
          crate::prev_logs::purge(&self.data_dir, &project);
        }
        Ok(Value::Null)
      }
      AgentOp::PreviousLogs {
        project,
        index,
        tail,
        since,
        list,
        until,
      } => {
        check_project(&project)?;
        let lock = self.lock_for(&project);
        let _guard = lock.lock().await;
        let data = self.data_dir.clone();
        tokio::task::spawn_blocking(move || {
          if list {
            to_value(crate::prev_logs::list(&data, &project)?)
          } else {
            to_value(crate::prev_logs::read(
              &data,
              &project,
              index,
              tail,
              since.as_deref(),
              until.as_deref(),
            )?)
          }
        })
        .await
        .map_err(|e| {
          ApiError::internal(format!("读取旧日志失败：{e}"))
        })?
      }
      AgentOp::Logs {
        project,
        container,
        tail,
        follow,
        since,
        until,
      } => {
        check_project(&project)?;
        if follow {
          self
            .docker
            .follow_logs(&project, tail, container.as_deref(), ctx)
            .await?;
          to_value(String::new())
        } else {
          to_value(
            self
              .docker
              .logs(
                &project,
                tail,
                since.as_deref(),
                container.as_deref(),
                until.as_deref(),
                ctx,
              )
              .await?,
          )
        }
      }
      AgentOp::GatewayApply(apply) => {
        check_project(&apply.up.project)?;
        let lock = self.lock_for(&apply.up.project);
        let _guard = lock.lock().await;
        to_value(self.gateway_apply(&apply, ctx).await?)
      }
      AgentOp::GatewayReload { project } => {
        check_project(&project)?;
        let lock = self.lock_for(&project);
        let _guard = lock.lock().await;
        ctx.say("强制热重载 Caddy");
        self.caddy_reload(&project, true, ctx).await?;
        to_value(String::new())
      }
      AgentOp::ProjectRestart { project, container } => {
        check_project(&project)?;
        let lock = self.lock_for(&project);
        let _guard = lock.lock().await;
        crate::live_limits::require_clear(&self.docker, &project)?;
        to_value(
          self
            .docker
            .restart(&project, container.as_deref(), ctx)
            .await?,
        )
      }
      AgentOp::ProjectRecover { project } => {
        check_project(&project)?;
        let lock = self.lock_for(&project);
        let _guard = tokio::select! {
          guard = lock.lock() => guard,
          _ = ctx.cancel.cancelled() => {
            return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
          }
        };
        crate::live_limits::require_clear(&self.docker, &project)?;
        to_value(self.docker.recover(&project, ctx).await?)
      }
      AgentOp::ProjectStop { project } => {
        self.stop_start(&project, false, ctx).await
      }
      AgentOp::ProjectStart {
        project,
        containers,
      } => {
        if containers.is_empty() {
          self.stop_start(&project, true, ctx).await
        } else {
          let _guard = self.lock_data(&project, ctx).await?;
          self
            .docker
            .start_containers(&project, &containers, ctx)
            .await?;
          to_value(true)
        }
      }
      AgentOp::ServiceStopForData { project } => {
        let _guard = self.lock_data(&project, ctx).await?;
        to_value(
          self.docker.stop_running_for_data(&project, ctx).await?,
        )
      }
      AgentOp::CleanupScan(req) => {
        let retired = req.retired_core_move.clone();
        let sizes = req.compute_sizes;
        let mut scan =
          crate::cleanup::scan(&self.docker, req, ctx).await?;
        if let Some(move_id) = retired {
          match self.scan_retired_core(&move_id, sizes, ctx).await {
            Ok(stat) => {
              scan
                .path_stats
                .insert("/var/lib/wharf-core".into(), stat);
            }
            Err(_) => {
              scan.warnings.push("无法扫描旧控制面数据目录".into())
            }
          }
        }
        to_value(scan)
      }
      AgentOp::CleanupDelete(req) => {
        to_value(crate::cleanup::delete(self, req, ctx).await?)
      }
      AgentOp::PruneRestore { older_than_days } => {
        let ctx = ctx.clone();
        let result = tokio::task::spawn_blocking(move || {
          crate::restic::prune_restore_kept(
            Path::new("/srv"),
            older_than_days,
            &ctx,
          )
        })
        .await
        .map_err(|_| {
          ApiError::internal("恢复目录清理任务异常结束")
        })??;
        to_value(result)
      }
      AgentOp::ProjectMounts { projects } => to_value(
        self.docker.project_mounts(&projects, false, ctx).await?,
      ),
      AgentOp::SyncServe(s) => {
        check_project(&s.service)?;
        if s.kind == wharf_api_types::agent::SyncKind::CoreMovePackage
        {
          let _guard = self.acquire_core_move(ctx).await?;
          crate::sync::serve(&s, &self.data_dir, ctx).await
        } else if s.kind.is_task_data() {
          let _guard = self
            .lock_data(
              &format!(
                "{}{}",
                wharf_api_types::agent::TASK_DATA_PREFIX,
                s.service
              ),
              ctx,
            )
            .await?;
          crate::sync::serve(&s, &self.data_dir, ctx).await
        } else if s.kind.is_service_data() {
          let _guard = self.lock_data(&s.service, ctx).await?;
          crate::sync::serve(&s, &self.data_dir, ctx).await
        } else {
          let _guard = self.lock_backup_repo(&s.service, ctx).await?;
          crate::sync::serve(&s, &self.data_dir, ctx).await
        }
      }
      AgentOp::SyncPush(p) => {
        if p.kind == wharf_api_types::agent::SyncKind::CoreMovePackage
        {
          let _guard = self.acquire_core_move(ctx).await?;
          return crate::sync::push(&p, &self.data_dir, ctx).await;
        }
        if p.kind.is_task_data() {
          let _guard = self
            .lock_data(
              &format!(
                "{}{}",
                wharf_api_types::agent::TASK_DATA_PREFIX,
                p.service
              ),
              ctx,
            )
            .await?;
          return crate::sync::push(&p, &self.data_dir, ctx).await;
        }
        let _guard = if p.kind.is_service_data() {
          None
        } else {
          Some(self.lock_backup_repo(&p.service, ctx).await?)
        };
        crate::sync::push(&p, &self.data_dir, ctx).await
      }
      AgentOp::AdoptDataInspect(job) => to_value(
        crate::adopt_data::inspect(
          &self.docker,
          &self.data_dir,
          &job,
          true,
          ctx,
        )
        .await?,
      ),
      AgentOp::AdoptDataCopy(job) => {
        let _guard = self.lock_data(&job.service, ctx).await?;
        crate::adopt_data::copy(
          &self.docker,
          &self.data_dir,
          &job,
          ctx,
        )
        .await?;
        Ok(Value::Null)
      }
      AgentOp::DataManifest { service, request } => {
        let cancel = ctx.cancel.clone();
        to_value(
          tokio::task::spawn_blocking(move || {
            crate::data_sync::manifest(&service, request, &cancel)
          })
          .await
          .map_err(|_| ApiError::internal("数据清单任务失败"))??,
        )
      }
      AgentOp::DataSqliteSnap { service, path } => to_value(
        crate::data_sync::sqlite_snap(
          service,
          path,
          ctx.cancel.clone(),
        )
        .await?,
      ),
      AgentOp::DataSqliteRead { snap_id, offset } => {
        to_value(crate::data_sync::sqlite_read(&snap_id, offset)?)
      }
      AgentOp::DataSqliteClose { snap_id } => {
        crate::data_sync::sqlite_close(&snap_id);
        Ok(Value::Null)
      }
      AgentOp::ServiceRepair(job) => {
        crate::service_repair::run(&self.docker, job, ctx).await
      }
      AgentOp::CrashGuard(job) => {
        crate::crash_guard::run(&self.docker, job, ctx).await
      }
      AgentOp::ServiceCopy(job) => {
        crate::sync::service_copy(&self.docker, job, ctx).await
      }
      AgentOp::DirSpace {
        service,
        measure_data,
        kind,
      } => {
        let cancel = ctx.cancel.clone();
        to_value(
          tokio::task::spawn_blocking(move || {
            crate::sync::dir_space(
              Path::new("/srv"),
              &service,
              measure_data,
              kind,
              &cancel,
            )
          })
          .await
          .map_err(|_| ApiError::internal("磁盘预检任务失败"))??,
        )
      }
      AgentOp::RemoveData { service } => {
        self.remove_data(&service, ctx).await
      }
      AgentOp::BindMountUsers(query) => {
        data_dir_relative(&query.path)?;
        to_value(
          self.docker.inspect_bind_mount_users(&query, ctx).await?,
        )
      }
      AgentOp::Restic(job) => self.restic(&job, ctx).await,
      AgentOp::Build(job) => {
        check_project(&job.service)?;
        if !job.image.starts_with(&format!(
          "{BUILD_IMAGE_PREFIX}{}:",
          job.service
        )) {
          return Err(ApiError::invalid(format!(
            "构建镜像名必须是 {BUILD_IMAGE_PREFIX}{}:<指纹>",
            job.service
          )));
        }
        let lock = self.lock_for(&job.service);
        let _guard = lock.lock().await;
        crate::build::run(&self.docker, &self.core_url(), &job, ctx)
          .await
      }
      AgentOp::Probe { targets } => tokio::select! {
        result = crate::probe::check(targets) => to_value(result),
        _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      },
      AgentOp::Quality { targets, count } => tokio::select! {
        result = crate::probe::quality(targets, count) => to_value(result),
        _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      },
      AgentOp::NetProbe(mut job) => {
        if let Some(scope) = job.container.take() {
          check_project(&scope.project)?;
          return to_value(
            crate::container_probe::run(
              &self.docker,
              scope,
              &job,
              ctx,
            )
            .await?,
          );
        }
        to_value(crate::net_probe::run(&job, ctx).await)
      }
      AgentOp::AlpineSecDb { release, proxy } => tokio::select! {
        result = crate::probe::alpine_secdb(&release, proxy.as_deref()) => to_value(result?),
        _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      },
      AgentOp::HttpStream(_) => {
        Err(ApiError::internal("文件动作须通过当前连接处理"))
      }
      AgentOp::HttpFetch(job) => {
        tokio::select! {
          result = crate::probe::fetch(job) => to_value(result),
          _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
        }
      }
      AgentOp::HttpCheck(job) => tokio::select! {
        result = crate::probe::http(job) => to_value(result),
        _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      },
      AgentOp::PortChecks { checks } => {
        to_value(crate::port_checks::run(checks, ctx).await)
      }
      AgentOp::Discover => {
        to_value(crate::adopt::discover(&self.docker, ctx).await?)
      }
      AgentOp::RemoveContainers {
        containers,
        volumes,
      } => to_value(
        crate::adopt::remove(&self.docker, &containers, volumes, ctx)
          .await?,
      ),
      AgentOp::ImportRead(target) => to_value(
        crate::adopt::read(&self.docker, &target, ctx).await?,
      ),
      AgentOp::Unretire { items } => {
        crate::adopt::unretire(&self.docker, &items, ctx).await?;
        Ok(Value::Null)
      }
      AgentOp::EdgeBuild(job) => {
        let lock = self.lock_for(&format!("edge/{}", job.app));
        let _guard = lock.lock().await;
        crate::edge::run(&self.docker, &self.core_url(), &job, ctx)
          .await
      }
      AgentOp::Upgrade(job) => to_value(
        crate::upgrade::start(&self.docker, &job, ctx).await?,
      ),
      AgentOp::UpgradePrepare(job) => to_value(
        crate::upgrade::prepare(&self.docker, &job, ctx).await?,
      ),
      AgentOp::Prune => to_value(self.docker.prune(ctx).await?),
      AgentOp::PruneV2(job) => self.docker.prune_v2(&job, ctx).await,
      // 文件 IO 不长，但还是放到阻塞线程，不卡住连接。
      AgentOp::Files(op) => {
        if matches!(
          op,
          wharf_api_types::agent::FilesOp::HostInspect { .. }
            | wharf_api_types::agent::FilesOp::HostMkdir { .. }
            | wharf_api_types::agent::FilesOp::HostRead { .. }
            | wharf_api_types::agent::FilesOp::HostWrite { .. }
            | wharf_api_types::agent::FilesOp::HostAbort { .. }
        ) {
          return crate::host_dir::file(
            &self.file_workers,
            &self.docker,
            op,
            ctx,
          )
          .await;
        }
        let _guard = match &op {
          wharf_api_types::agent::FilesOp::DataWrite {
            service,
            ..
          }
          | wharf_api_types::agent::FilesOp::AbortWrite {
            service,
            ..
          } => Some(self.lock_data(service, ctx).await?),
          _ => None,
        };
        let cancel = ctx.cancel.clone();
        tokio::task::spawn_blocking(move || {
          crate::files::handle(op, &cancel)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
      }
      AgentOp::TaskFiles { task, file_op: op } => {
        let _guard = match &op {
          wharf_api_types::agent::TaskFilesOp::Write { .. }
          | wharf_api_types::agent::TaskFilesOp::AbortWrite {
            ..
          }
          | wharf_api_types::agent::TaskFilesOp::Rm { .. }
          | wharf_api_types::agent::TaskFilesOp::Mv { .. }
          | wharf_api_types::agent::TaskFilesOp::Mkdir { .. } => {
            Some(
              self
                .lock_data(
                  &format!(
                    "{}{task}",
                    wharf_api_types::agent::TASK_DATA_PREFIX
                  ),
                  ctx,
                )
                .await?,
            )
          }
          _ => None,
        };
        let cancel = ctx.cancel.clone();
        tokio::task::spawn_blocking(move || {
          crate::files::handle_task(&task, op, &cancel)
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
      }
      AgentOp::UpgradeLog => {
        to_value(crate::upgrade::helper_log(&self.docker, ctx).await)
      }
      AgentOp::Exposure => {
        to_value(crate::exposure::collect(&self.docker, ctx).await?)
      }
      AgentOp::HostPorts => to_value(
        crate::exposure::collect_ports(&self.docker, ctx).await?,
      ),
      AgentOp::HostUnits => {
        to_value(crate::host_units::list(&self.docker, ctx).await?)
      }
      AgentOp::HostUnitsWith { watched } => to_value(
        crate::host_units::list_with(
          &self.docker,
          &watched.into_iter().collect(),
          ctx,
        )
        .await?,
      ),
      AgentOp::HostUnitLogs { unit, lines } => to_value(
        crate::host_units::logs(&self.docker, &unit, lines, ctx)
          .await?,
      ),
      AgentOp::HostUnitAction { unit, action } => to_value(
        crate::host_units::action(
          &self.host_shell,
          &unit,
          action,
          ctx,
        )
        .await?,
      ),
      AgentOp::ContainerLogs {
        container,
        tail,
        since,
        until,
      } => {
        check_own_container(&container)?;
        let target =
          if container.is_empty() || container == "wharf-agent" {
            crate::upgrade::self_container()
              .unwrap_or_else(|_| "wharf-agent".into())
          } else {
            container
          };
        to_value(
          self
            .docker
            .container_logs(
              &target,
              tail,
              since.as_deref(),
              until.as_deref(),
              ctx,
            )
            .await?,
        )
      }
      AgentOp::DiskUsage { services } => {
        for s in &services {
          check_project(s)?;
        }
        to_value(
          crate::host::disk_usage(&self.docker, &services, ctx)
            .await?,
        )
      }
      AgentOp::SshLogins => {
        to_value(crate::host::ssh_logins(&self.docker, ctx).await?)
      }
      AgentOp::HostInfo => {
        to_value(crate::host::info(&self.docker, ctx).await?)
      }
      AgentOp::HostListDir { path } => to_value(
        crate::host_dir::list(&self.docker, &path, ctx).await?,
      ),
      AgentOp::HostPack(job) => to_value(
        crate::host_dir::pack(
          &self.docker,
          &self.data_dir,
          &self.core_url(),
          &job,
          ctx,
        )
        .await?,
      ),
      AgentOp::HostSessions => {
        to_value(self.host_shell.sessions(ctx).await?)
      }
      AgentOp::HostSessionKill { session } => {
        to_value(self.host_shell.kill_session(&session, ctx).await?)
      }
      AgentOp::HostSessionRename { session, to } => to_value(
        self.host_shell.rename_session(&session, &to, ctx).await?,
      ),
      AgentOp::ServiceSessions { project } => {
        check_project(&project)?;
        to_value(crate::terminal::sessions(&project))
      }
      AgentOp::ServiceSessionKill { project, container } => {
        check_project(&project)?;
        to_value(
          crate::terminal::kill_session(
            &self.docker,
            &project,
            container.as_deref(),
          )
          .await?,
        )
      }
      AgentOp::ServiceExec(job) => to_value(
        crate::service_exec::run(&self.docker, job, ctx).await,
      ),
      AgentOp::ShellSession(action) => {
        self.host_shell.session(action, ctx).await
      }
      AgentOp::HostExec(job) => {
        to_value(self.host_shell.exec(job, ctx).await)
      }
      AgentOp::Egress(cfg) => {
        crate::egress::apply(
          self.data_dir.clone(),
          &self.core_url(),
          cfg,
        )
        .await?;
        Ok(Value::Null)
      }
      AgentOp::TaskArtifactRead {
        task,
        run_id,
        path,
        offset,
        len,
        expect,
      } => to_value(crate::task_artifacts::read(
        &task,
        run_id,
        &path,
        offset,
        len,
        expect.as_ref(),
      )?),
      AgentOp::TaskArtifactPrune { task, keep_run_ids } => {
        let cancel = ctx.cancel.clone();
        tokio::task::spawn_blocking(move || {
          crate::task_artifacts::prune(&task, &keep_run_ids, &cancel)
        })
        .await
        .map_err(|_| ApiError::internal("清理任务产物失败"))??;
        Ok(Value::Null)
      }
      AgentOp::TaskRuntime(job) => to_value(
        crate::task_runtime::run(&self.docker, &job, ctx).await?,
      ),
      AgentOp::TaskRun(job) => to_value(
        crate::task::run(&self.docker, &job, ctx, &self.shutdown)
          .await?,
      ),
      AgentOp::SsoCleanup { domains, runners } => {
        crate::task::cleanup_sso(
          &self.docker,
          &domains,
          &runners,
          ctx,
        )
        .await?;
        Ok(Value::Null)
      }
      AgentOp::ServiceTop { project, limit } => {
        check_project(&project)?;
        to_value(
          crate::top_snapshot::collect(
            &self.docker,
            &project,
            limit,
            ctx,
          )
          .await?,
        )
      }
      AgentOp::DiskGhostFiles { min_bytes, limit } => to_value(
        crate::ghost_files::collect(
          &self.docker,
          min_bytes,
          limit,
          ctx,
        )
        .await?,
      ),
      AgentOp::EgressLog { limit, filter, top } => to_value(
        crate::egress::query_log(limit, filter.as_deref(), top),
      ),
      AgentOp::ServiceInspect { project, container } => {
        check_project(&project)?;
        to_value(
          crate::service_inspect::collect_inspect(
            &self.docker,
            &project,
            container.as_deref(),
            ctx,
          )
          .await?,
        )
      }
      AgentOp::ServiceEnvLive { project, container } => {
        check_project(&project)?;
        to_value(
          crate::service_inspect::collect_env_live(
            &self.docker,
            &project,
            container.as_deref(),
            ctx,
          )
          .await?,
        )
      }
      AgentOp::ServiceDebug(job) => {
        check_project(&job.project)?;
        to_value(
          crate::service_debug::run(&self.docker, job, ctx).await?,
        )
      }
      AgentOp::PlanPreflight(job) => to_value(
        crate::preflight::run(&self.docker, &job, ctx).await?,
      ),
      // 要接收输入，由连接那边直接处理。
      AgentOp::Terminal(_)
      | AgentOp::HostTerminal { .. }
      | AgentOp::Forward(_) => {
        Err(ApiError::internal("终端请求没有输入通道"))
      }
    }
  }
  /// 只删迁移留下的旧数据：这台机器上还部署着这个服务就拒绝。
  async fn remove_data(
    &self,
    service: &str,
    ctx: &Ctx,
  ) -> Result<Value, ApiError> {
    if self
      .docker
      .project_dir(service)
      .join("compose.yaml")
      .exists()
    {
      return Err(ApiError::invalid(format!(
        "服务 {service} 还部署在这台机器上，不删除它的数据"
      )));
    }
    let root = Path::new("/srv");
    let blockers = self
      .docker
      .bind_mount_blockers(&root.join(service), ctx)
      .await?;
    let removed = blockers.is_empty();
    let blocked_by: Vec<String> = blockers
      .iter()
      .map(crate::docker::MountBlocker::display)
      .collect();
    if removed {
      crate::dirfd::remove_service(root, service, ctx).await?;
      ctx.say(format!("清理 /srv/{service}"));
    } else {
      ctx.say(format!(
        "保留 /srv/{service}：仍有容器挂载该目录（{}）",
        crate::docker::format_mount_blockers(&blockers)
      ));
    }
    Ok(serde_json::json!(
      wharf_api_types::agent::RemoveDataResult {
        removed,
        blocked_by
      }
    ))
  }

  fn restic_lock(&self, key: String) -> Arc<tokio::sync::RwLock<()>> {
    self
      .restic_locks
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .entry(key)
      .or_default()
      .clone()
  }

  async fn lock_backup_repo(
    &self,
    service: &str,
    ctx: &Ctx,
  ) -> Result<tokio::sync::OwnedRwLockWriteGuard<()>, ApiError> {
    check_project(service)?;
    let busy = || {
      ApiError::new(
        ErrorCode::Busy,
        format!("{service} 的备份仓库正在使用"),
      )
    };
    let guard = self
      .restic_lock(format!("local:{service}"))
      .try_write_owned()
      .map_err(|_| busy())?;
    let output = self
      .docker
      .cmd()
      .args([
        "ps",
        "-q",
        "--filter",
        &format!("label=wharf.restic.service={service}"),
      ])
      .timeout(Duration::from_secs(30))
      .run(ctx)
      .await?
      .check("docker ps")?;
    if !output.stdout.trim().is_empty() {
      return Err(busy());
    }
    Ok(guard)
  }

  pub(crate) fn cleanup_repo_lock(
    &self,
    key: &str,
  ) -> Result<tokio::sync::OwnedRwLockWriteGuard<()>, ApiError> {
    self
      .restic_lock(format!("local:{key}"))
      .try_write_owned()
      .map_err(|_| ApiError::new(ErrorCode::Busy, "备份仓库正在使用"))
  }

  async fn restic(
    &self,
    job: &wharf_api_types::agent::ResticJob,
    ctx: &Ctx,
  ) -> Result<Value, ApiError> {
    use wharf_api_types::agent::{ResticAction, ResticRepo};
    let kind = if job.target.is_task_data() {
      "任务"
    } else {
      "service"
    };
    wharf_api_types::validate_name(kind, &job.service)?;
    let repo_key = job.repo_name();
    match &job.action {
      ResticAction::ExtractRead { token, offset, len } => {
        return to_value(
          self.extracts.read(&repo_key, token, *offset, *len)?,
        );
      }
      ResticAction::ExtractClose { token } => {
        self.extracts.close(&repo_key, token);
        return Ok(Value::Null);
      }
      _ => {}
    }
    let scope = match &job.repo {
      ResticRepo::Local | ResticRepo::LocalCore => "local",
      ResticRepo::Rest { .. } => "rest",
    };
    let lock = self.restic_lock(format!("{scope}:{repo_key}"));
    let busy = || {
      ApiError::new(
        ErrorCode::Busy,
        format!(
          "{}{} 的备份仓库正在使用，请稍后再试",
          if job.target.is_task_data() {
            "任务 "
          } else {
            "服务 "
          },
          job.service
        ),
      )
    };
    if matches!(
      &job.action,
      ResticAction::Snapshots
        | ResticAction::ListKeys
        | ResticAction::RepoNonempty
        | ResticAction::Preflight(_)
        | ResticAction::Ls { .. }
        | ResticAction::ExtractPrepare { .. }
        | ResticAction::DiffLocal { .. }
        | ResticAction::DiffSnapshots { .. }
    ) {
      let _guard = tokio::select! {
        biased;
        _ = ctx.cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
        guard = tokio::time::timeout(Duration::from_secs(5), lock.read()) => guard.map_err(|_| busy())?,
      };
      crate::restic::run(&self.docker, job, &self.extracts, ctx).await
    } else {
      let _guard = lock.try_write().map_err(|_| busy())?;
      let _data = if matches!(
        job.action,
        ResticAction::Backup { .. } | ResticAction::Restore { .. }
      ) && job.core_marker.is_none()
      {
        Some(self.lock_data(&repo_key, ctx).await?)
      } else {
        None
      };
      crate::restic::run(&self.docker, job, &self.extracts, ctx).await
    }
  }

  async fn stop_start(
    &self,
    project: &str,
    start: bool,
    ctx: &Ctx,
  ) -> Result<Value, ApiError> {
    check_project(project)?;
    let lock = self.lock_for(project);
    let _guard = lock.lock().await;
    crate::live_limits::require_clear(&self.docker, project)?;
    to_value(self.docker.stop_start(project, start, ctx).await?)
  }

  async fn pull_all(
    &self,
    up: &ProjectUp,
    ctx: &Ctx,
    warnings: &mut Vec<String>,
  ) -> Result<
    (Vec<String>, BTreeMap<String, crate::docker::VerifiedPin>),
    ApiError,
  > {
    let images = self
      .docker
      .images_for_compose(
        &up.project,
        &up.compose,
        up.project_env
          .as_ref()
          .map(crate::docker::dotenv)
          .transpose()?
          .as_deref(),
        ctx,
      )
      .await?;
    let mut verified_pins = BTreeMap::new();
    for image in &images {
      if up.expected_images.contains_key(image) {
        continue;
      }
      if up.pull_missing_only
        && self.docker.image_exists(image, ctx).await
      {
        continue;
      }
      // 本机构建的镜像不拉取，必须已经构建好。
      if image.starts_with(BUILD_IMAGE_PREFIX) {
        if !self.docker.image_exists(image, ctx).await {
          return Err(ApiError::new(
            ErrorCode::AgentFailed,
            format!("镜像 {image} 还没有构建"),
          ));
        }
        continue;
      }
      if !image.contains('@')
        && let Some(digest) = up.pins.get(image)
      {
        let mirror_id =
          if self.docker.has_digest(image, digest, ctx).await {
            None
          } else {
            self
              .docker
              .pull_pinned(image, digest, &up.pull, ctx)
              .await?
          };
        verified_pins.insert(
          image.clone(),
          crate::docker::VerifiedPin {
            digest: digest.clone(),
            mirror_id,
          },
        );
        continue;
      }
      self.docker.pull(image, &up.pull, ctx, warnings).await?;
    }
    Ok((images, verified_pins))
  }

  async fn verify_local_images(
    &self,
    up: &ProjectUp,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    if up.local_images.keys().any(|image| image.starts_with('-')) {
      return Err(ApiError::invalid("镜像引用不合法"));
    }
    let refs = up.local_images.keys().cloned().collect::<Vec<_>>();
    for info in self.docker.image_info(&refs, ctx).await {
      if up.local_images.get(&info.image) != Some(&info.id) {
        return Err(
          ApiError::new(
            ErrorCode::PlanStale,
            format!("镜像 {} 自 plan 后已变化", info.image),
          )
          .suggest("wharf plan"),
        );
      }
    }
    Ok(())
  }

  async fn pull_explicit(
    &self,
    up: &ProjectUp,
    mode: wharf_api_types::spec::ImagePullMode,
    ctx: &Ctx,
    warnings: &mut Vec<String>,
  ) -> Result<
    (Vec<String>, BTreeMap<String, crate::docker::VerifiedPin>),
    ApiError,
  > {
    use wharf_api_types::spec::ImagePullMode;
    let doc = wharf_api_types::compose::parse_compose(&up.compose)?;
    let images =
      wharf_api_types::compose::static_project_images(&doc)?;
    self.verify_local_images(up, ctx).await?;
    let mut verified_pins = BTreeMap::new();
    for image in &images {
      if up.local_images.contains_key(image) {
        continue;
      }
      let digest = up
        .pins
        .get(image)
        .filter(|_| mode != ImagePullMode::Never)
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::PlanStale,
            format!("镜像 {image} 缺少计划版本"),
          )
          .suggest("wharf plan")
        })?;
      if mode == ImagePullMode::IfMissing
        && self.docker.has_digest(image, digest, ctx).await
      {
        if !image.contains('@') {
          verified_pins.insert(
            image.clone(),
            crate::docker::VerifiedPin {
              digest: digest.clone(),
              mirror_id: None,
            },
          );
        }
        continue;
      }
      if image.contains('@') {
        self.docker.pull(image, &up.pull, ctx, warnings).await?;
      } else {
        let mirror_id = self
          .docker
          .pull_pinned(image, digest, &up.pull, ctx)
          .await?;
        verified_pins.insert(
          image.clone(),
          crate::docker::VerifiedPin {
            digest: digest.clone(),
            mirror_id,
          },
        );
      }
    }
    Ok((images, verified_pins))
  }

  async fn up_with_crash_logs(
    &self,
    project: &str,
    no_start: bool,
    previous_grace: u64,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let result =
      self.docker.up(project, no_start, previous_grace, ctx).await;
    if result
      .as_ref()
      .is_err_and(|e| e.code != ErrorCode::Cancelled)
    {
      crate::settle::emit_crash_logs(
        &self.docker,
        project,
        None,
        &[],
        ctx,
      )
      .await;
    }
    result
  }

  async fn finish_up(
    &self,
    up: &ProjectUp,
    images: &[String],
    verified_pins: &BTreeMap<String, crate::docker::VerifiedPin>,
    warnings: Vec<String>,
    previous_grace: u64,
    ctx: &Ctx,
  ) -> Result<ProjectUpResult, ApiError> {
    crate::prev_logs::capture(
      &self.docker,
      &up.project,
      "recreate",
      ctx,
    )
    .await;
    let before_restarts = if up.no_start {
      None
    } else {
      crate::settle::snapshot_restarts(&self.docker, &up.project, ctx)
        .await
    };
    let state = async {
      self.docker.write_compose(&up.project, &up.compose)?;
      self.docker.write_project_env(
        &up.project,
        up.project_env
          .as_ref()
          .map(crate::docker::dotenv)
          .transpose()?
          .as_deref(),
      )?;
      let verify_files =
        up.project_files.iter().any(|f| f.directory.is_none());
      self
        .up_with_crash_logs(
          &up.project,
          up.no_start
            || verify_files
            || up.workload_egress
            || !up.host_binds.is_empty(),
          previous_grace,
          ctx,
        )
        .await?;
      if !up.host_binds.is_empty() {
        host_binds::verify_mounted(
          &self.docker,
          &up.project,
          &up.host_binds,
          ctx,
        )
        .await?;
      }
      if verify_files {
        project_files::verify_metadata(&self.docker, up, ctx).await?;
      }
      if up.workload_egress {
        crate::workload_egress::verify_service(&self.docker, up, ctx)
          .await?;
      }
      if !up.no_start
        && (verify_files
          || up.workload_egress
          || !up.host_binds.is_empty())
      {
        self.docker.stop_start(&up.project, true, ctx).await?;
      }
      let state = if up.no_start {
        let mut state =
          self.docker.one_status(&up.project, ctx).await?;
        // --no-start leaves unchanged containers running.
        if !up.pull_missing_only
          && state.containers.iter().any(|c| c.state == "running")
        {
          self.docker.stop_start(&up.project, false, ctx).await?;
          state = self.docker.one_status(&up.project, ctx).await?;
        }
        if state.containers.is_empty()
          || state.containers.iter().any(|c| c.state == "running")
        {
          return Err(ApiError::new(
            ErrorCode::AgentFailed,
            "创建后没有容器或容器仍在运行",
          ));
        }
        state
      } else {
        crate::settle::watch(
          &self.docker,
          &up.project,
          crate::settle::WatchOptions {
            max_watch: crate::settle::max_watch(
              up.start_timeout_secs,
            ),
            readiness: up.readiness.as_ref(),
            before_restarts,
          },
          ctx,
        )
        .await?
      };
      self.docker.write_hash(&up.project, &up.hash)?;
      Ok::<_, ApiError>(state)
    }
    .await?;
    Ok(ProjectUpResult {
      containers: state.containers,
      images: self
        .docker
        .image_info_with_pins(images, verified_pins, ctx)
        .await,
      warnings,
      retired: vec![],
    })
  }

  async fn previous_for_rollback(
    &self,
    project: &str,
    ctx: &Ctx,
    warnings: &mut Vec<String>,
  ) -> Result<Option<Previous>, ApiError> {
    let Some(mut previous) = self.docker.previous(project) else {
      return Ok(None);
    };
    let images = async {
      let names = self.docker.images(project, ctx).await?;
      self.docker.running_images(project, &names, ctx).await
    }
    .await;
    match images {
      Ok(images) => previous.images = images,
      Err(error) if error.code == ErrorCode::Cancelled => {
        return Err(error);
      }
      Err(error) => {
        let warning = format!(
          "无法记录 {project} 的旧镜像，失败时可能无法恢复原镜像：{}",
          error.message
        );
        ctx.say(warning.clone());
        warnings.push(warning);
      }
    }
    Ok(Some(previous))
  }

  async fn project_up(
    &self,
    up: &ProjectUp,
    ctx: &Ctx,
  ) -> Result<ProjectUpResult, ApiError> {
    crate::live_limits::require_clear(&self.docker, &up.project)?;
    let mut warnings = Vec::new();
    if up.image_pull_mode.is_some() {
      self.verify_local_images(up, ctx).await?;
    }
    if up.workload_egress {
      crate::workload_egress::require_running()?;
    }
    if let Some(from) = &up.refresh_files_from {
      return project_files::refresh(&self.docker, up, from, ctx)
        .await;
    }
    host_binds::validate_sources(&self.docker, &up.host_binds, ctx)
      .await?;
    named_networks::ensure(&self.docker, &up.networks, true, ctx)
      .await?;
    if up.trial.is_some()
      && let Err(e) = self
        .docker
        .down_trial(
          &format!("{TRIAL_PROJECT_PREFIX}{}", up.project),
          &Ctx::detached(),
        )
        .await
    {
      ctx.say(format!("清理上次试跑失败：{}", e.message));
    }
    let mut previous = if up.rollback {
      self
        .previous_for_rollback(&up.project, ctx, &mut warnings)
        .await?
    } else {
      None
    };
    let had_compose =
      self.docker.read_compose(&up.project).map_err(|e| {
        ApiError::internal(format!("读取原 compose 失败：{e}"))
      })?;
    let previous_grace = had_compose.as_deref().map_or(
      10,
      wharf_api_types::compose::parse_compose_max_grace_secs,
    );
    let saved_images = if up.init.is_some() && had_compose.is_some() {
      let images = self.docker.images(&up.project, ctx).await?;
      let mut saved: BTreeMap<_, _> = self
        .docker
        .image_info(&images, ctx)
        .await
        .into_iter()
        .filter(|i| !i.id.is_empty())
        .map(|i| (i.image, i.id))
        .collect();
      if let Ok(running) =
        self.docker.running_images(&up.project, &images, ctx).await
      {
        saved.extend(running);
      }
      saved
    } else {
      BTreeMap::new()
    };
    let prepared = async {
      let (images, verified_pins) = match up.image_pull_mode {
        Some(mode) => {
          self.pull_explicit(up, mode, ctx, &mut warnings).await?
        }
        None => self.pull_all(up, ctx, &mut warnings).await?,
      };
      volume_owner::prepare(&self.docker, up, ctx).await?;
      if up.trial.is_some() {
        self.trial_run(up, &mut warnings, ctx).await?;
      }
      // 镜像拉好之后再停原来的容器，中断只有切换的那几秒。
      crate::adopt::verify_expected_images(
        &self.docker,
        &up.expected_images,
        ctx,
      )
      .await?;
      Ok::<_, ApiError>((images, verified_pins))
    }
    .await;
    let (images, verified_pins) = match prepared {
      Ok(prepared) => prepared,
      Err(error) => {
        if let Err(back) = self
          .restore_images(
            &saved_images,
            &ctx.detached_with_progress(),
          )
          .await
        {
          ctx.say(format!("恢复原镜像标签失败：{}", back.message));
        }
        return Err(
          self.restore_before_up(previous.as_ref(), ctx, error).await,
        );
      }
    };
    if let Some(prev) = &previous {
      let old: Vec<_> = prev.images.keys().cloned().collect();
      let now = self
        .docker
        .image_info(&old, ctx)
        .await
        .into_iter()
        .filter(|i| !i.id.is_empty())
        .map(|i| (i.image, i.id))
        .collect();
      if !has_previous(&prev.hash, &up.hash, &prev.images, &now)
        && !ctx.cancel.is_cancelled()
      {
        previous = None;
      }
    }
    if ctx.cancel.is_cancelled() {
      let error = ApiError::new(ErrorCode::Cancelled, "已取消");
      return Err(
        self.restore_before_up(previous.as_ref(), ctx, error).await,
      );
    }
    let mut files =
      project_files::prepare(&self.docker, up, ctx).await?;
    if let Some(init) = &up.init {
      let old_env = self.docker.read_project_env(&up.project)?;
      self.docker.write_compose(&up.project, &up.compose)?;
      let env = up
        .project_env
        .as_ref()
        .map(crate::docker::dotenv)
        .transpose()?;
      self.docker.write_project_env(&up.project, env.as_deref())?;
      if let Err(error) =
        self.docker.run_init(&up.project, init, ctx).await
      {
        let restored = match had_compose.as_deref() {
          Some(compose) => {
            self.docker.write_compose(&up.project, compose)
          }
          None => {
            let file = self
              .docker
              .project_dir(&up.project)
              .join("compose.yaml");
            std::fs::remove_file(&file)
              .map_err(crate::docker::io_err(&file))
          }
        };
        if let Err(back) = restored {
          ctx.say(format!("恢复原 compose 失败：{}", back.message));
        }
        if let Err(back) = self
          .docker
          .write_project_env(&up.project, old_env.as_deref())
        {
          ctx.say(format!("恢复原项目变量失败：{}", back.message));
        }
        if let Err(back) = self
          .restore_images(
            &saved_images,
            &ctx.detached_with_progress(),
          )
          .await
        {
          ctx.say(format!("恢复原镜像标签失败：{}", back.message));
        }
        return Err(error);
      }
    }
    let retired = match &up.retire {
      Some(r) if r.service == up.project => {
        crate::adopt::retire(&self.docker, r, ctx).await?
      }
      _ => vec![],
    };
    match self
      .finish_up(
        up,
        &images,
        &verified_pins,
        warnings,
        previous_grace,
        ctx,
      )
      .await
    {
      Ok(result) => {
        files.commit();
        Ok(ProjectUpResult { retired, ..result })
      }
      Err(mut error) => {
        let recover = ctx.detached_with_progress();
        error = self
          .restore_deployment(
            up,
            previous.as_ref(),
            &mut files,
            &recover,
            error,
          )
          .await;
        if !retired.is_empty() {
          ctx.say("启动失败，恢复原来的容器");
          if let Err(down) =
            self.docker.down(&up.project, false, &recover).await
          {
            recover.say(format!("清理新容器失败：{}", down.message));
          }
          if let Err(back) =
            crate::adopt::unretire(&self.docker, &retired, &recover)
              .await
          {
            ctx.say(format!(
              "恢复失败，需要手动处理：{}",
              back.message
            ));
          }
        }
        Err(error)
      }
    }
  }

  async fn restore_deployment(
    &self,
    up: &ProjectUp,
    previous: Option<&Previous>,
    files: &mut project_files::Writes,
    ctx: &Ctx,
    error: ApiError,
  ) -> ApiError {
    if !files.rollback() {
      return recovery_error(
        error,
        ApiError::internal("恢复热重载配置文件失败"),
        "上一版",
      );
    }
    let Some(previous) = previous else {
      return error;
    };
    crate::prev_logs::capture(
      &self.docker,
      &up.project,
      "rollback",
      ctx,
    )
    .await;
    ctx.say(format!("{}，换回上一版", error.message));
    self
      .restore_project(
        &up.project,
        previous,
        ctx,
        error,
        "上一版",
        wharf_api_types::compose::parse_compose_max_grace_secs(
          &up.compose,
        ),
      )
      .await
  }

  async fn restore_images(
    &self,
    previous: &BTreeMap<String, String>,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let images: Vec<_> = previous.keys().cloned().collect();
    let mut errors = Vec::new();
    for info in self.docker.image_info(&images, ctx).await {
      let id = &previous[&info.image];
      if info.id == *id || info.image.contains('@') {
        continue;
      }
      let tagged = self
        .docker
        .cmd()
        .args(["tag", id, &info.image])
        .timeout(Duration::from_secs(15))
        .run(ctx)
        .await
        .and_then(|out| out.check("docker tag"));
      if let Err(error) = tagged {
        errors.push(error.message);
      }
    }
    if errors.is_empty() {
      Ok(())
    } else {
      Err(ApiError::new(ErrorCode::AgentFailed, errors.join("；")))
    }
  }

  async fn restore_before_up(
    &self,
    previous: Option<&Previous>,
    ctx: &Ctx,
    error: ApiError,
  ) -> ApiError {
    if let Some(previous) = previous
      && let Err(back) = self
        .restore_images(
          &previous.images,
          &ctx.detached_with_progress(),
        )
        .await
    {
      return recovery_error(error, back, "镜像标签");
    }
    error
  }

  async fn restore_project(
    &self,
    project: &str,
    previous: &Previous,
    ctx: &Ctx,
    error: ApiError,
    target: &str,
    previous_grace: u64,
  ) -> ApiError {
    let restored = async {
      self.restore_images(&previous.images, ctx).await?;
      self.docker.write_compose(project, &previous.compose)?;
      self.docker.write_project_env(
        project,
        previous.project_env.as_deref(),
      )?;
      self.docker.write_hash(project, &previous.hash)?;
      self.docker.up(project, false, previous_grace, ctx).await?;
      let status = self.docker.one_status(project, ctx).await?;
      if !status.all_running() {
        return Err(ApiError::new(
          ErrorCode::AgentFailed,
          "恢复后容器未正常运行",
        ));
      }
      Ok(())
    }
    .await;
    match restored {
      Ok(()) => {
        let done = if target == "上一版" {
          "已换回上一版".into()
        } else {
          format!("已恢复{target}")
        };
        ctx.say(&done);
        ApiError::new(
          error.code,
          format!("{}，{done}", error.message),
        )
        .with_hint("期望配置还是新版本，修好后重新部署；先看日志")
      }
      Err(back) => recovery_error(error, back, target),
    }
  }

  async fn trial_run(
    &self,
    up: &ProjectUp,
    warnings: &mut Vec<String>,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let project = format!("{TRIAL_PROJECT_PREFIX}{}", up.project);
    let trial = up.trial.as_ref().unwrap();
    ctx.say("试跑新版本");
    let result: Result<(), ApiError> = async {
      self.docker.write_compose(&project, trial)?;
      self.up_with_crash_logs(&project, false, 10, ctx).await?;
      crate::settle::watch(
        &self.docker,
        &project,
        crate::settle::WatchOptions {
          max_watch: crate::settle::max_watch(up.start_timeout_secs),
          readiness: None,
          before_restarts: Some(std::collections::HashMap::new()),
        },
        ctx,
      )
      .await?;
      Ok(())
    }
    .await;
    let recover = ctx.detached_with_progress();
    if let Err(e) = self.docker.down_trial(&project, &recover).await {
      let warning = format!("清理试跑失败：{}", e.message);
      recover.say(&warning);
      warnings.push(warning);
    }
    match result {
      Ok(()) => {
        ctx.say("试跑通过，替换线上的容器");
        Ok(())
      }
      Err(e) => {
        if e.code == ErrorCode::Cancelled {
          return Err(e);
        }
        let prefix = format!("{project} 没起来：");
        let why =
          e.message.strip_prefix(&prefix).unwrap_or(&e.message);
        Err(
          ApiError::new(
            ErrorCode::AgentFailed,
            format!("新版本试跑没通过：{why}，线上的容器没有动"),
          )
          .with_hint(
            "配置还是新版本，修好后重新部署；试跑的日志在上面",
          ),
        )
      }
    }
  }
}

fn recovery_error(
  error: ApiError,
  back: ApiError,
  target: &str,
) -> ApiError {
  ApiError::new(
    error.code,
    format!("{}；恢复{target}失败：{}", error.message, back.message),
  )
  .with_hint("请检查容器和镜像，手动恢复上一版")
}

async fn read_host_groups(
  groups: &[String],
) -> Result<BTreeMap<String, u32>, ApiError> {
  if groups.iter().any(|group| {
    !wharf_api_types::spec::HOST_GROUPS.contains(&group.as_str())
  }) {
    return Err(ApiError::invalid("请求了不支持的宿主机组"));
  }
  if Path::new("/.dockerenv").exists()
    || Path::new("/run/.containerenv").exists()
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "容器化 agent 没有宿主机组的只读通道",
      )
      .with_hint("指定数值 GID，或使用直接运行在宿主机上的 agent"),
    );
  }
  let contents =
    tokio::fs::read_to_string("/etc/group").await.map_err(|_| {
      ApiError::new(ErrorCode::Conflict, "agent 无法读取宿主机组")
        .with_hint("升级 agent 或确认已挂载宿主机组数据库")
    })?;
  Ok(
    contents
      .lines()
      .filter_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        if !groups.iter().any(|group| group == name) {
          return None;
        }
        let gid = fields.nth(1)?.parse::<u32>().ok()?;
        Some((name.into(), gid))
      })
      .collect(),
  )
}

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, ApiError> {
  serde_json::to_value(v)
    .map_err(|e| ApiError::internal(e.to_string()))
}

/// 配置变了，或者配置没变但同一个标签现在指向了别的镜像。
fn has_previous(
  old_hash: &str,
  new_hash: &str,
  old_images: &BTreeMap<String, String>,
  now_images: &BTreeMap<String, String>,
) -> bool {
  old_hash != new_hash
    || old_images.iter().any(|(image, old_id)| {
      now_images.get(image).is_some_and(|id| id != old_id)
    })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn core_move_fallback_restores_persisted_agent_url() {
    use wharf_api_types::agent::{
      CoreMoveAction, CoreMoveControlJob, SetCoreUrlJob,
    };

    let (dir, docker) = crate::docker::fake_docker("exit 1");
    let old = "https://core.example.test";
    crate::identity::Joined {
      core_url: old.into(),
      server: "s2".into(),
      core_public_key: String::new(),
      core_public_key_alt: None,
    }
    .save(dir.path())
    .unwrap();
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      old.into(),
      HostShell::prepare(docker, "s2".into()).await,
      dir.path().into(),
    );
    ops
      .handle(
        AgentOp::SetCoreUrl(SetCoreUrlJob {
          move_id: "a".repeat(32),
          url: "http://127.0.0.1:7700".into(),
          watchdog_secs: 90,
          only_private: false,
        }),
        &Ctx::detached(),
      )
      .await
      .unwrap();
    let current = || {
      crate::identity::Joined::load(dir.path())
        .unwrap()
        .unwrap()
        .core_url
    };
    assert_eq!(current(), "http://127.0.0.1:7700");
    assert!(ops.fallback_core_url().await.unwrap());
    assert_eq!(current(), old);
    assert!(!ops.fallback_core_url().await.unwrap());

    let move_id = "b".repeat(32);
    let ctx = Ctx::detached();
    ops
      .handle(
        AgentOp::SetCoreUrl(SetCoreUrlJob {
          move_id: move_id.clone(),
          url: "http://127.0.0.1:7700".into(),
          watchdog_secs: 90,
          only_private: false,
        }),
        &ctx,
      )
      .await
      .unwrap();
    let control = |action| {
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        move_id: move_id.clone(),
        action,
      })
    };
    ops
      .handle(control(CoreMoveAction::Ack), &ctx)
      .await
      .unwrap();
    let rollback = |confirmed_loss| {
      control(CoreMoveAction::Rollback {
        stop_new: false,
        confirmed_loss,
      })
    };
    assert_eq!(
      ops.handle(rollback(false), &ctx).await.unwrap_err().code,
      ErrorCode::Conflict
    );
    ops.handle(rollback(true), &ctx).await.unwrap();
    assert_eq!(current(), old);
  }

  #[tokio::test]
  async fn init_cmd_failure_restores_compose_and_keeps_old_container()
  {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$6" in
  compose:config) echo fixture:1;;
  compose:run) touch init; exit 42;;
  compose:up) touch replaced;;
  rm:*) touch removed;;
  image:*) case "$4" in
    '{{.Id}}') echo 'sha256:old';;
    *) echo 'sha256:old|[]';;
  esac;;
  ps:*) echo id;;
  inspect:*) echo 'sha256:old';;
  *) exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    let old = "services: {app: {image: 'fixture:1'}}";
    docker.write_compose("app", old).unwrap();
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project": "app", "compose": "services: {app: {image: 'fixture:1', environment: {A: new}}}",
      "hash": "new", "pull": {"mirrors": {}, "mirrors_only": false, "attempt_timeout_secs": 1},
      "expected_images": {"fixture:1": "sha256:old"},
      "init": {"service": "app", "command": "exit 42"}
    })).unwrap();
    let error =
      ops.project_up(&up, &Ctx::detached()).await.unwrap_err();
    assert!(error.message.contains("退出码 42"));
    assert_eq!(
      docker.read_compose("app").unwrap().as_deref(),
      Some(old)
    );
    assert!(dir.path().join("init").exists());
    assert!(dir.path().join("removed").exists());
    assert!(!dir.path().join("replaced").exists());
  }

  #[tokio::test]
  async fn stopped_update_stops_unchanged_running_container() {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$6" in
  compose:up) [ "$7" = --no-start ] && touch updated;;
  compose:stop) [ -f updated ] && touch stopped;;
  ps:*)
    [ -f updated ] || exit 2
    state=running
    [ ! -f stopped ] || state=exited
    echo '{"Names":"app-web-1","Labels":"com.docker.compose.project=app","State":"created"}'
    printf '{"Names":"app-db-1","Labels":"com.docker.compose.project=app","State":"%s"}\n' "$state";;
  *) exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project": "app",
      "compose": "services: {web: {image: web:2}, db: {image: db:1}}",
      "hash": "new",
      "pull": {"mirrors": {}, "mirrors_only": false, "attempt_timeout_secs": 1},
      "no_start": true
    })).unwrap();
    docker.write_compose("app", &up.compose).unwrap();
    let result = ops
      .finish_up(
        &up,
        &[],
        &Default::default(),
        vec![],
        10,
        &Ctx::detached(),
      )
      .await
      .unwrap();
    assert_eq!(
      result
        .containers
        .iter()
        .map(|c| c.state.as_str())
        .collect::<Vec<_>>(),
      ["exited", "created"]
    );
    assert_eq!(
      std::fs::read_to_string(
        docker.project_dir("app").join(crate::docker::HASH_FILE)
      )
      .unwrap(),
      "new"
    );
  }

  #[tokio::test]
  async fn failed_formal_compose_up_prints_container_logs() {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$6" in
  compose:up) touch failed; echo unhealthy-dependency >&2; exit 1;;
  ps:*) if [ -f failed ]; then
    echo '{"Names":"app-db-1","Labels":"com.docker.compose.project=app","State":"exited"}'
  fi;;
  logs:*) echo 'migration failed';;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project": "app", "compose": "services: {db: {image: db:1}}", "hash": "new",
      "pull": {"mirrors": {}, "mirrors_only": false, "attempt_timeout_secs": 1}
    })).unwrap();
    docker.write_compose("app", &up.compose).unwrap();
    let lines =
      std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = lines.clone();
    let ctx = Ctx {
      progress: Some(std::sync::Arc::new(move |line| {
        output.lock().unwrap().push(line)
      })),
      ..Ctx::detached()
    };
    let error = ops
      .finish_up(&up, &[], &Default::default(), vec![], 10, &ctx)
      .await
      .unwrap_err();
    assert!(error.message.contains("unhealthy-dependency"));
    assert!(
      lines
        .lock()
        .unwrap()
        .iter()
        .any(|line| line == "migration failed")
    );
  }

  #[tokio::test]
  async fn restic_repo_conflicts_do_not_run_docker() {
    let dir = tempfile::tempdir().unwrap();
    let docker = Docker {
      bin: dir.path().join("no-docker").display().to_string(),
      data_dir: dir.path().into(),
    };
    let shell = HostShell::prepare(docker.clone(), "s1".into()).await;
    let reporter = Reporter::new(docker.clone(), None);
    let ops = Ops::new(
      docker,
      reporter,
      String::new(),
      shell,
      dir.path().into(),
    );
    let lock = Arc::new(tokio::sync::RwLock::new(()));
    ops
      .restic_locks
      .lock()
      .unwrap()
      .insert("local:s1".into(), lock.clone());
    let _held = lock.write().await;
    let mut request: wharf_api_types::agent::ResticJob = serde_json::from_value(serde_json::json!({
      "service": "s1", "repo": "local", "password": "", "action": "prune",
      "pull": {"mirrors": {}, "mirrors_only": false, "attempt_timeout_secs": 1},
    })).unwrap();
    let ctx = Ctx::detached();
    assert_eq!(
      ops.restic(&request, &ctx).await.unwrap_err().code,
      ErrorCode::Busy
    );
    request.action = wharf_api_types::agent::ResticAction::Snapshots;
    ctx.cancel.cancel();
    assert_eq!(
      ops.restic(&request, &ctx).await.unwrap_err().code,
      ErrorCode::Cancelled
    );
  }

  #[tokio::test]
  async fn deploy_continues_when_previous_images_cannot_be_collected()
  {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$2:$6" in
  compose:-p:config)
    if grep -q BROKEN "$5"; then echo 'invalid old compose' >&2; exit 1; fi
    echo app:1;;
  ps:-aq:*) echo gone-container;;
  inspect:--format:*) echo 'no such container' >&2; exit 1;;
  ps:-a:*) echo '{"Names":"app-1","Labels":"com.docker.compose.project=app","State":"created"}';;
  compose:-p:up) grep -q NEW "$5";;
  pull:*|compose:-p:logs) ;;
  image:inspect:*) echo 'new-image|[]';;
  *) exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project":"app", "compose":"NEW", "hash":"new",
      "rollback":true, "no_start":true,
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":1}
    })).unwrap();
    for (old, failure) in [
      ("BROKEN", "invalid old compose"),
      ("OLD", "no such container"),
    ] {
      docker.write_compose("app", old).unwrap();
      docker.write_hash("app", "old").unwrap();
      let result =
        ops.project_up(&up, &Ctx::detached()).await.unwrap();
      assert!(result.warnings.iter().any(|w| w.contains(failure)));
      let current = docker.previous("app").unwrap();
      assert_eq!((&*current.compose, &*current.hash), ("NEW", "new"));
    }
  }

  #[tokio::test]
  async fn never_uses_only_the_planned_local_image() {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$2" in
  image:inspect) echo 'fixture-id|[]';;
  *) exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    let mut up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project":"app", "compose":"services: {app: {image: fixture:1}}", "hash":"new",
      "image_pull_mode":"never", "local_images":{"fixture:1":"fixture-id"},
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":1}
    })).unwrap();
    let ctx = Ctx::detached();
    let mode = wharf_api_types::spec::ImagePullMode::Never;
    let (images, verified_pins) = ops
      .pull_explicit(&up, mode, &ctx, &mut Vec::new())
      .await
      .unwrap();
    assert_eq!(images, ["fixture:1"]);
    assert!(verified_pins.is_empty());
    up.local_images
      .insert("fixture:1".into(), "previous-id".into());
    assert_eq!(
      ops
        .pull_explicit(&up, mode, &ctx, &mut Vec::new())
        .await
        .unwrap_err()
        .code,
      ErrorCode::PlanStale
    );
    assert!(!docker.project_dir("app").exists());
  }

  #[tokio::test]
  async fn pull_failure_keeps_live_compose_and_cancel_does_not_abort_recovery()
   {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$6" in
  compose:config) if grep -q NEW "$5"; then exit 1; fi; echo app:1;;
  ps:*) echo container-id;;
  inspect:*) echo 'app:1|old-image';;
  image:*) echo 'new-image|[]';;
  tag:*) [ "$2" = old-image ] && [ "$3" = app:1 ] && touch restored;;
  *) exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    docker.write_compose("app", "OLD").unwrap();
    docker.write_hash("app", "old").unwrap();
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project":"app", "compose":"NEW", "hash":"new", "rollback":true,
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":1}
    })).unwrap();
    let ctx = Ctx::detached();
    assert!(ops.project_up(&up, &ctx).await.is_err());
    let mut previous = docker.previous("app").unwrap();
    assert_eq!((&*previous.compose, &*previous.hash), ("OLD", "old"));
    assert!(
      !docker.project_dir("app").join("compose.yaml.next").exists()
    );
    std::fs::remove_file(dir.path().join("restored")).unwrap();
    previous.images.insert("app:1".into(), "old-image".into());
    ctx.cancel.cancel();
    let error = ApiError::new(ErrorCode::Cancelled, "已取消");
    assert_eq!(
      ops
        .restore_before_up(Some(&previous), &ctx, error)
        .await
        .code,
      ErrorCode::Cancelled
    );
    assert!(dir.path().join("restored").is_file());
  }

  #[tokio::test]
  async fn successful_trial_retains_result_when_cleanup_fails() {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$6" in
  compose:up) ;;
  compose:down) echo 'cleanup failed' >&2; exit 1;;
  ps:*) echo '{"Names":"trial-app-1","Labels":"com.docker.compose.project=wharf-try-app","State":"running"}';;
  inspect:*) echo '/trial-app-1 0';;
  logs:*) touch logged;;
  *) exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker, "s1".into()).await,
      dir.path().into(),
    );
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project":"app","compose":"","hash":"h","trial":"services: {}","start_timeout_secs":1,
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":1}
    })).unwrap();
    let mut warnings = Vec::new();
    ops
      .trial_run(&up, &mut warnings, &Ctx::detached())
      .await
      .unwrap();
    assert!(warnings[0].contains("cleanup failed"));
    assert!(!dir.path().join("logged").exists());
  }

  #[tokio::test]
  async fn pull_all_skips_pins_for_digest_ref() {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1:$6" in
  compose:config) echo 'app@sha256:fixed';;
  pull:*) [ "$2" = 'app@sha256:fixed' ] && touch pulled;;
  *) touch unexpected; exit 2;;
esac
"#,
    );
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker, "s1".into()).await,
      dir.path().into(),
    );
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project":"app", "compose":"services: {}", "hash":"h",
      "pins":{"app@sha256:fixed":"sha256:old"},
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":1}
    })).unwrap();
    let (images, verified_pins) = ops
      .pull_all(&up, &Ctx::detached(), &mut vec![])
      .await
      .unwrap();
    assert_eq!(images, ["app@sha256:fixed"]);
    assert!(verified_pins.is_empty());
    assert!(dir.path().join("pulled").is_file());
    assert!(!dir.path().join("unexpected").exists());
  }

  #[tokio::test]
  async fn pull_all_reports_pinned_digest_with_multiple_repo_digests_and_mirror()
   {
    let old = format!("sha256:{}", "2".repeat(64));
    let new = format!("sha256:{}", "7".repeat(64));
    let mirror_new = format!("sha256:{}", "8".repeat(64));
    let script = format!(
      r#"
case "$1:$2:$4" in
  compose:*:*) printf 'redis:8-alpine\npostgres:18-alpine\n' ;;
  'image:inspect:{{{{json .RepoDigests}}}}')
    if [ "$5" = "redis:8-alpine" ]; then
      printf '["redis@{old}","redis@{new}"]\n'
    else
      printf '["postgres@{old}"]\n'
    fi
    ;;
  'image:inspect:{{{{.Id}}}}')
    if [ "$5" = "postgres:18-alpine" ]; then
      printf 'sha256:pg-id\n'
    else
      printf 'sha256:redis-id\n'
    fi
    ;;
  'image:inspect:{{{{.Id}}}}|{{{{json .RepoDigests}}}}')
    if [ "$5" = "redis:8-alpine" ]; then
      printf 'sha256:redis-id|["redis@{old}","redis@{new}"]\n'
    else
      printf 'sha256:pg-id|["postgres@{old}"]\n'
    fi
    ;;
  pull:*) exit 0 ;;
  tag:*) exit 0 ;;
  image:rm:*) exit 0 ;;
  *) exit 2 ;;
esac
"#
    );
    let (dir, docker) = crate::docker::fake_docker(&script);
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker.clone(), "s1".into()).await,
      dir.path().into(),
    );
    let up: ProjectUp = serde_json::from_value(serde_json::json!({
      "project":"app", "compose":"services: {}", "hash":"h",
      "pins":{
        "redis:8-alpine": new,
        "postgres:18-alpine": mirror_new
      },
      "pull":{
        "mirrors":{"docker.io":["mirror.example.test"]},
        "mirrors_only":true,
        "attempt_timeout_secs":1
      }
    }))
    .unwrap();
    let (images, verified_pins) = ops
      .pull_all(&up, &Ctx::detached(), &mut vec![])
      .await
      .unwrap();
    let infos = docker
      .image_info_with_pins(&images, &verified_pins, &Ctx::detached())
      .await;
    assert_eq!(infos.len(), 2);
    let by_image: BTreeMap<_, _> =
      infos.into_iter().map(|i| (i.image, i.digest)).collect();
    assert_eq!(
      by_image.get("redis:8-alpine"),
      Some(&Some(format!("redis@{new}")))
    );
    assert_eq!(
      by_image.get("postgres:18-alpine"),
      Some(&Some(format!("postgres@{mirror_new}")))
    );
    // 若本地镜像 ID 已变化，不能继续沿用旧的镜像源拉取摘要。
    let mut mismatched = verified_pins.clone();
    mismatched.get_mut("postgres:18-alpine").unwrap().mirror_id =
      Some("sha256:other-id".into());
    let infos = docker
      .image_info_with_pins(
        &["postgres:18-alpine".into()],
        &mismatched,
        &Ctx::detached(),
      )
      .await;
    assert_eq!(infos[0].digest, Some(format!("postgres@{old}")));
  }

  #[test]
  fn has_previous_detects_any_changed_image_in_compose() {
    let old = BTreeMap::from([
      ("web:1".into(), "old-web".into()),
      ("worker:1".into(), "worker".into()),
    ]);
    let mut now = old.clone();
    assert!(!has_previous("a", "a", &old, &now));
    assert!(has_previous("a", "b", &old, &now));
    now.insert("web:1".into(), "new-web".into());
    assert!(has_previous("a", "a", &old, &now));
  }

  #[tokio::test]
  async fn probe_and_http_check_honor_cancel_token() {
    let (dir, docker) = crate::docker::fake_docker("exit 0");
    let ops = Ops::new(
      docker.clone(),
      Reporter::new(docker.clone(), None),
      String::new(),
      HostShell::prepare(docker, "s1".into()).await,
      dir.path().into(),
    );
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // 接收连接但永远不回包，模拟慢目标。
    let _hold = tokio::spawn(async move {
      let mut kept = Vec::new();
      while let Ok((stream, _)) = listener.accept().await {
        kept.push(stream);
      }
    });
    let target = wharf_api_types::agent::ProbeTarget {
      server: "s2".into(),
      addr: addr.to_string(),
      plain: false,
      ..Default::default()
    };
    let ops_to_cancel = [
      AgentOp::Probe {
        targets: vec![target.clone()],
      },
      AgentOp::Quality {
        targets: vec![target],
        count: 10,
      },
      AgentOp::HttpCheck(wharf_api_types::agent::HttpCheck {
        url: format!("http://{addr}/slow"),
        headers: Default::default(),
        keyword: None,
        timeout_secs: 30,
      }),
    ];
    for op in ops_to_cancel {
      let cancel = tokio_util::sync::CancellationToken::new();
      let ctx = Ctx {
        cancel: cancel.clone(),
        progress: None,
      };
      let trigger = cancel.clone();
      tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        trigger.cancel();
      });
      let started = std::time::Instant::now();
      let err = ops.handle(op, &ctx).await.unwrap_err();
      assert_eq!(err.code, ErrorCode::Cancelled);
      assert!(
        started.elapsed() < Duration::from_secs(2),
        "取消后应立即退出而非等待超时"
      );
    }
  }
}
