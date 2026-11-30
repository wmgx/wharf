use std::{
  collections::BTreeMap,
  fs,
  path::{Path, PathBuf},
  sync::Arc,
  time::Duration,
};

use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    CleanupDeleteRequest, CoreMoveAction, CoreMoveControlJob,
    CoreMoveControlResult, PathCleanupStat, SetCoreUrlJob,
  },
};

use super::{Ops, check_project};
use crate::{
  backfill::unix_ms,
  docker::{CONFIG_HASH_FILE, write_private},
  exec::Ctx,
  identity::Joined,
};

#[derive(Default, Deserialize, Serialize)]
struct Watchdog {
  deadline: Option<i64>,
  old: Option<String>,
  #[serde(default)]
  stop_at: Option<i64>,
  #[serde(default)]
  next_url: Option<String>,
  previous_url: Option<String>,
  gateways: BTreeMap<String, Gateway>,
  #[serde(default)]
  next_gateways: BTreeMap<String, Gateway>,
  #[serde(default)]
  reload_at: Option<i64>,
  #[serde(default)]
  rolled_back: bool,
  #[serde(default)]
  acknowledged: bool,
  #[serde(default)]
  rollback_authorized: bool,
  #[serde(default)]
  retire_at: Option<i64>,
  #[serde(default)]
  retired_inode: Option<String>,
  #[serde(default)]
  url_reverted: bool,
  #[serde(default)]
  recreate: Option<Recreate>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Gateway {
  config: String,
  hash: String,
}

#[derive(Deserialize, Serialize)]
struct Recreate {
  container_id: String,
  listen: std::net::SocketAddr,
}

fn invalid() -> ApiError {
  ApiError::invalid("控制面搬迁操作参数无效")
}

fn journal_error() -> ApiError {
  ApiError::internal("无法读写控制面搬迁看门狗记录")
}

fn deadline(secs: u64) -> Result<i64, ApiError> {
  if !(1..=600).contains(&secs) {
    return Err(invalid());
  }
  Ok(unix_ms().saturating_add(secs as i64 * 1000))
}

fn valid_id(id: &str, len: usize) -> bool {
  id.len() == len && id.bytes().all(|c| c.is_ascii_hexdigit())
}

fn core_image(core: &serde_json::Value) -> Result<&str, ApiError> {
  core["Image"]
    .as_str()
    .filter(|id| {
      id.strip_prefix("sha256:")
        .is_some_and(|digest| valid_id(digest, 64))
    })
    .ok_or_else(invalid)
}

fn uses_core_data(core: &serde_json::Value) -> bool {
  core["Mounts"].as_array().is_some_and(|mounts| {
    mounts.iter().any(|m| {
      m["Type"] == "bind"
        && m["Source"] == "/var/lib/wharf-core"
        && m["Destination"] == "/var/lib/wharf-core"
    })
  })
}

fn move_journal_id(path: &Path) -> Option<&str> {
  path
    .file_name()?
    .to_str()?
    .strip_prefix("core-move-")?
    .strip_suffix(".json")
    .filter(|id| valid_id(id, 32))
}

fn load(path: &Path) -> Result<Watchdog, ApiError> {
  match fs::read_to_string(path) {
    Ok(raw) => {
      serde_json::from_str(&raw).map_err(|_| journal_error())
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      Ok(Watchdog::default())
    }
    Err(_) => Err(journal_error()),
  }
}

fn save(path: &Path, watchdog: &Watchdog) -> Result<(), ApiError> {
  let raw =
    serde_json::to_string(watchdog).map_err(|_| journal_error())?;
  write_private(path, &raw)
}

impl Ops {
  fn journal(&self, id: &str) -> Result<PathBuf, ApiError> {
    if !valid_id(id, 32) {
      return Err(invalid());
    }
    Ok(self.data_dir.join(format!("core-move-{id}.json")))
  }

  pub(super) async fn set_core_url(
    &self,
    job: SetCoreUrlJob,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let _guard = self.acquire_core_move(ctx).await?;
    let path = self.journal(&job.move_id)?;
    let url = reqwest::Url::parse(&job.url).map_err(|_| invalid())?;
    if !matches!(url.scheme(), "http" | "https")
      || url.host().is_none()
      || !url.username().is_empty()
      || url.password().is_some()
      || url.query().is_some()
      || url.fragment().is_some()
    {
      return Err(invalid());
    }
    let mut joined = self.move_identity()?;
    if joined.core_url == job.url {
      return Ok(());
    }
    if job.only_private {
      let previous = reqwest::Url::parse(&joined.core_url)
        .map_err(|_| invalid())?;
      if previous.host_str().is_some_and(|host| {
        host != "localhost"
          && host.parse::<std::net::IpAddr>().is_err()
          && !host.starts_with('[')
      }) {
        return Ok(());
      }
    }
    let mut watch = load(&path)?;
    if watch.rolled_back || watch.rollback_authorized {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "本次搬迁已回退",
      ));
    }
    watch.url_reverted = false;
    watch.deadline.get_or_insert(deadline(job.watchdog_secs)?);
    watch
      .previous_url
      .get_or_insert_with(|| joined.core_url.clone());
    save(&path, &watch)?;
    joined.core_url = job.url;
    joined.save(&self.data_dir).map_err(|_| journal_error())
  }

  fn move_identity(&self) -> Result<Joined, ApiError> {
    Joined::load(&self.data_dir)
      .map_err(|_| journal_error())?
      .ok_or_else(|| ApiError::not_found("agent 尚未加入控制面"))
  }

  async fn core_container(
    &self,
    id: &str,
    ctx: &Ctx,
  ) -> Result<serde_json::Value, ApiError> {
    if !valid_id(id, 64) {
      return Err(invalid());
    }
    let core = crate::upgrade::inspect(&self.docker, id, ctx).await?;
    let image = core["Config"]["Image"].as_str().unwrap_or_default();
    let repo = crate::upgrade::repository(image).rsplit('/').next();
    let label = core["Config"]["Labels"]["wharf.system"].as_str();
    if core["Id"] != id
      || core["Name"] != "/wharf-core"
      || repo != Some("wharf-core")
      || !matches!(label, Some("core" | "1"))
    {
      return Err(invalid());
    }
    Ok(core)
  }

  async fn core_docker(
    &self,
    args: &[&str],
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let result = self
      .docker
      .cmd()
      .args(args.iter().copied())
      .timeout(Duration::from_secs(20))
      .run(ctx)
      .await?;
    if !result.success {
      return Err(ApiError::new(
        ErrorCode::AgentFailed,
        "控制面容器操作失败",
      ));
    }
    Ok(())
  }

  pub(super) async fn control_core_move(
    &self,
    job: CoreMoveControlJob,
    ctx: &Ctx,
  ) -> Result<CoreMoveControlResult, ApiError> {
    let _guard = self.acquire_core_move(ctx).await?;
    let path = self.journal(&job.move_id)?;
    let mut watch = load(&path)?;
    let mut result = CoreMoveControlResult::default();
    match job.action {
      CoreMoveAction::CheckStaged { listen } => {
        if crate::core_move::container_exists(&self.docker, ctx)
          .await?
        {
          let core =
            crate::upgrade::inspect(&self.docker, "wharf-core", ctx)
              .await?;
          if core["Config"]["Labels"]["wharf.core-move"]
            == job.move_id
            && crate::upgrade::is_staged_core(&core)
            && core["State"]["Running"] == true
          {
            crate::core_move::wait_healthy(listen, ctx).await?;
            result.container_id = core["Id"]
              .as_str()
              .filter(|id| valid_id(id, 64))
              .map(str::to_owned);
          }
        }
      }
      CoreMoveAction::CleanupStage => {
        self.cleanup_move_stage(&job.move_id, ctx).await?;
      }
      CoreMoveAction::CheckOld { container_id } => {
        result.stop_scheduled = watch.old.as_deref()
          == Some(&container_id)
          && watch.stop_at.is_some()
          && !watch.rolled_back
          && !watch.rollback_authorized;
        result.stopped = watch.old.as_deref() == Some(&container_id)
          && !watch.rolled_back
          && !watch.rollback_authorized
          && self.core_container(&container_id, ctx).await?["State"]
            ["Running"]
            == false;
        result.rolled_back =
          watch.rolled_back || watch.rollback_authorized;
        return Ok(result);
      }
      CoreMoveAction::StartOld {
        container_id,
        authorize,
        post_commit,
      } => {
        let core = self.core_container(&container_id, ctx).await?;
        watch.acknowledged |= post_commit;
        watch.stop_at = None;
        save(&path, &watch)?;
        if core["State"]["Running"] != true {
          self.core_docker(&["start", &container_id], ctx).await?;
        }
        if authorize {
          watch.rollback_authorized = true;
          save(&path, &watch)?;
        }
      }
      CoreMoveAction::CheckRollback { container_id } => {
        if (!watch.acknowledged || watch.rollback_authorized)
          && self.core_container(&container_id, ctx).await?["State"]["Running"]
            == true
        {
          // 持久禁止后续 ACK，避免旧核与目标核同时提交。
          watch.rollback_authorized = true;
          watch.stop_at = None;
          save(&path, &watch)?;
          result.rolled_back = true;
        }
        return Ok(result);
      }
      CoreMoveAction::Retire {
        container_id,
        expires_at,
      } => {
        let core = self.core_container(&container_id, ctx).await?;
        if watch.old.as_deref() != Some(&container_id)
          || watch.rolled_back
          || core["State"]["Running"] != false
        {
          return Err(invalid());
        }
        if uses_core_data(&core) && watch.retired_inode.is_none() {
          watch.retired_inode =
            Some(self.retired_inode(&core, ctx).await?);
        }
        watch.retire_at = Some(
          expires_at.max(unix_ms().saturating_add(7 * 86_400_000)),
        );
        save(&path, &watch)?;
      }
      CoreMoveAction::StopOld {
        container_id,
        watchdog_secs,
        url,
      } => {
        // 切换入口会断开原 WebSocket。已接收的停机计划要先写入本机看门狗。
        let recovery = Ctx::detached();
        let ctx = &recovery;
        let core = self.core_container(&container_id, ctx).await?;
        if watch.acknowledged
          || watch.rollback_authorized
          || watch.rolled_back
        {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "旧控制面已经确认退役",
          ));
        }
        let joined = self.move_identity()?;
        if joined.core_url != url {
          watch.previous_url.get_or_insert(joined.core_url);
          watch.next_url = Some(url);
        }
        if uses_core_data(&core) && watch.retired_inode.is_none() {
          watch.retired_inode =
            Some(self.retired_inode(&core, ctx).await?);
        }
        watch
          .retire_at
          .get_or_insert(unix_ms().saturating_add(7 * 86_400_000));
        watch.old = Some(container_id);
        if core["State"]["Running"] == true {
          watch
            .stop_at
            .get_or_insert(unix_ms().saturating_add(7_000));
        }
        watch.deadline = Some(
          watch
            .deadline
            .unwrap_or_default()
            .max(deadline(watchdog_secs)?),
        );
        save(&path, &watch)?;
        result.stopped = core["State"]["Running"] == false;
      }
      CoreMoveAction::SwitchGateway {
        project,
        config,
        hash,
        watchdog_secs,
      } => {
        check_project(&project)?;
        if !project.starts_with("wharf-gw-")
          || !valid_id(&hash, 64)
          || watch.acknowledged
          || watch.rolled_back
          || watch.rollback_authorized
        {
          return Err(invalid());
        }
        let lock = self.lock_for(&project);
        let _gateway = tokio::select! {
          biased;
          _ = ctx.cancel.cancelled() => {
            return Err(ApiError::new(
              ErrorCode::Cancelled,
              "控制面搬迁操作已取消",
            ));
          }
          guard = lock.lock() => guard,
        };
        let conf = self.docker.project_dir(&project).join("conf");
        if watch.next_gateways.get(&project).map_or_else(
          || {
            watch.gateways.contains_key(&project)
              && fs::read_to_string(conf.join(CONFIG_HASH_FILE))
                .is_ok_and(|current| current == hash)
          },
          |pending| pending.hash == hash,
        ) {
          return Ok(result);
        }
        if !watch.gateways.contains_key(&project) {
          watch.gateways.insert(
            project.clone(),
            Gateway {
              config: fs::read_to_string(conf.join("Caddyfile"))
                .map_err(|_| journal_error())?,
              hash: fs::read_to_string(conf.join(CONFIG_HASH_FILE))
                .map_err(|_| journal_error())?,
            },
          );
        }
        watch.deadline.get_or_insert(deadline(watchdog_secs)?);
        // 先确认已持久化，避免 reload 关闭承载 RPC 的 WebSocket。
        watch
          .reload_at
          .get_or_insert(unix_ms().saturating_add(4_000));
        watch
          .next_gateways
          .insert(project, Gateway { config, hash });
        save(&path, &watch)?;
      }
      CoreMoveAction::Ack => {
        if watch.reload_at.is_some() || watch.stop_at.is_some() {
          return Err(ApiError::new(
            ErrorCode::Busy,
            "本机切流尚未完成",
          ));
        }
        if watch.rolled_back
          || watch.url_reverted
          || watch.rollback_authorized
        {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "本次搬迁已回退",
          ));
        }
        watch.deadline = None;
        watch.stop_at = None;
        watch.acknowledged = true;
        save(&path, &watch)?;
      }
      CoreMoveAction::Rollback {
        stop_new,
        confirmed_loss,
      } => {
        if watch.acknowledged && !confirmed_loss {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "切流已确认，需要显式确认回退",
          ));
        }
        let recovery = Ctx::detached();
        let ctx = &recovery;
        self.restore_move(&path, &mut watch, ctx).await?;
        if stop_new
          && crate::core_move::container_exists(&self.docker, ctx)
            .await?
        {
          let core =
            crate::upgrade::inspect(&self.docker, "wharf-core", ctx)
              .await?;
          if core["Config"]["Labels"]["wharf.core-move"]
            != job.move_id
          {
            return Err(ApiError::new(
              ErrorCode::Conflict,
              "目标控制面容器的搬迁标识已变化",
            ));
          }
          let id = core["Id"]
            .as_str()
            .filter(|id| valid_id(id, 64))
            .ok_or_else(invalid)?;
          // 仅清理本次还原的容器和加密包。还原的数据目录留作取证或归档。
          self.core_docker(&["rm", "-f", id], ctx).await?;
        }
        self.cleanup_move_stage(&job.move_id, ctx).await?;
      }
      CoreMoveAction::RecreateNormal {
        container_id,
        listen,
      } => {
        let core =
          crate::upgrade::inspect(&self.docker, "wharf-core", ctx)
            .await?;
        if core["Config"]["Labels"]["wharf.core-move"] != job.move_id
        {
          return Err(invalid());
        }
        if crate::upgrade::is_staged_core(&core) {
          if core["Id"] != container_id {
            return Err(invalid());
          }
          watch.recreate.get_or_insert(Recreate {
            container_id,
            listen,
          });
          save(&path, &watch)?;
          return Err(ApiError::new(
            ErrorCode::Busy,
            "正在重建正常模式的控制面",
          ));
        }
        if watch.recreate.is_some() {
          return Err(ApiError::new(
            ErrorCode::Busy,
            "正在确认新控制面的健康状态",
          ));
        }
      }
    }
    result.rolled_back = watch.rolled_back;
    Ok(result)
  }

  async fn cleanup_move_stage(
    &self,
    id: &str,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    crate::dirfd::remove_tree_under(
      &self.data_dir.join("core-move"),
      Path::new(id),
      ctx,
    )
    .await
  }

  async fn write_move_gateway(
    &self,
    project: &str,
    gateway: &Gateway,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let lock = self.lock_for(project);
    let _gateway = lock.lock().await;
    let conf = self.docker.project_dir(project).join("conf");
    write_private(&conf.join("Caddyfile"), &gateway.config)?;
    self.caddy_reload(project, false, ctx).await.map_err(|_| {
      ApiError::new(ErrorCode::AgentFailed, "控制面入口配置重载失败")
    })?;
    write_private(&conf.join(CONFIG_HASH_FILE), &gateway.hash)
  }

  async fn restore_move(
    &self,
    path: &Path,
    watch: &mut Watchdog,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    if let Some(id) = &watch.old {
      let core = self.core_container(id, ctx).await?;
      if core["State"]["Running"] != true {
        self.core_docker(&["start", id], ctx).await?;
      }
    }
    for (project, gateway) in &watch.gateways {
      check_project(project)?;
      self.write_move_gateway(project, gateway, ctx).await?;
    }
    if let Some(url) = &watch.previous_url {
      let mut joined = self.move_identity()?;
      joined.core_url = url.clone();
      joined.save(&self.data_dir).map_err(|_| journal_error())?;
    }
    watch.deadline = None;
    watch.old = None;
    watch.retire_at = None;
    watch.retired_inode = None;
    watch.stop_at = None;
    watch.next_url = None;
    watch.reload_at = None;
    watch.next_gateways.clear();
    watch.recreate = None;
    watch.rolled_back = true;
    save(path, watch)
  }

  async fn retired_inode(
    &self,
    core: &serde_json::Value,
    ctx: &Ctx,
  ) -> Result<String, ApiError> {
    let image = core_image(core)?;
    let name = crate::helper::name("core-retention");
    let cmd = crate::helper::run_cmd(&self.docker, &name)
      .args([
        "--pull=never",
        "--network",
        "none",
        "--mount",
        "type=bind,src=/var/lib/wharf-core,dst=/retired,readonly,bind-recursive=disabled",
        "--entrypoint",
        "/usr/bin/stat",
        image,
        "-c",
        "%d:%i",
        "/retired",
      ])
      .timeout(Duration::from_secs(45));
    let result =
      crate::helper::run_and_cleanup(&self.docker, &name, cmd, ctx)
        .await;
    match result {
      Ok(out)
        if out.success
          && out.stdout.trim().split_once(':').is_some_and(
            |(dev, inode)| {
              dev.parse::<u64>().is_ok()
                && inode.parse::<u64>().is_ok()
            },
          ) =>
      {
        Ok(out.stdout.trim().to_owned())
      }
      _ => Err(journal_error()),
    }
  }

  pub(super) async fn scan_retired_core(
    &self,
    move_id: &str,
    sizes: bool,
    ctx: &Ctx,
  ) -> Result<PathCleanupStat, ApiError> {
    let _guard = self.acquire_core_move(ctx).await?;
    let watch = load(&self.journal(move_id)?)?;
    let id = watch.old.as_deref().ok_or_else(invalid)?;
    let core = self.core_container(id, ctx).await?;
    if !uses_core_data(&core) {
      return Err(invalid());
    }
    let mut blockers = self
      .docker
      .bind_mount_blockers(Path::new("/var/lib/wharf-core"), ctx)
      .await?;
    if core["State"]["Status"] == "exited" {
      blockers.retain(|b| b.container != "wharf-core");
    }
    let blocked_by = blockers
      .iter()
      .map(crate::docker::MountBlocker::display)
      .collect();
    let mut stat = PathCleanupStat {
      exists: true,
      blocked_by,
      ..Default::default()
    };
    if sizes {
      let name = crate::helper::name("core-scan");
      let cmd = crate::helper::run_cmd(&self.docker, &name)
        .args([
          "--pull=never",
          "--network",
          "none",
          "--mount",
          "type=bind,src=/var/lib/wharf-core,dst=/retired,readonly,bind-recursive=disabled",
          "--entrypoint",
          "/usr/bin/du",
          core_image(&core)?,
          "-sbx",
          "/retired",
        ])
        .timeout(Duration::from_secs(45));
      if let Ok(out) =
        crate::helper::run_and_cleanup(&self.docker, &name, cmd, ctx)
          .await
        && out.success
      {
        stat.size_bytes = out
          .stdout
          .split_whitespace()
          .next()
          .and_then(|bytes| bytes.parse().ok());
      }
    }
    Ok(stat)
  }

  pub(crate) async fn cleanup_retired_core(
    &self,
    req: &CleanupDeleteRequest,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let _guard = self.acquire_core_move(ctx).await?;
    const DATA: &str = "/var/lib/wharf-core";
    if req.target != DATA
      || req.service.as_deref() != Some("wharf-core")
      || !req.is_core
    {
      return Err(invalid());
    }
    let path = self
      .journal(req.extra_project.as_deref().ok_or_else(invalid)?)?;
    let watch = load(&path)?;
    if watch.rolled_back
      || watch.retire_at.is_none_or(|at| at > unix_ms())
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "旧控制面仍在保留期内，或保留记录已变化",
      ));
    }
    let id = watch.old.as_deref().ok_or_else(invalid)?;
    let core = self.core_container(id, ctx).await?;
    if core["State"]["Status"] != "exited"
      || !uses_core_data(&core)
      || !self
        .docker
        .bind_mount_blockers(Path::new(DATA), ctx)
        .await?
        .iter()
        .any(|b| b.container != "wharf-core")
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "旧容器未停止，或数据目录仍在使用",
      ));
    }
    // 挂载列表按容器名返回，确认排除的名字仍引用同一个已停止容器。
    if self.core_container(id, ctx).await?["State"]["Status"]
      != "exited"
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "旧容器状态已变化",
      ));
    }
    let image = core_image(&core)?;
    let inode = watch.retired_inode.as_deref().ok_or_else(|| {
      ApiError::new(
        ErrorCode::Conflict,
        "旧数据目录没有可验证的保留记录",
      )
    })?;
    let name = crate::helper::name("core-cleanup");
    let cmd = crate::helper::run_cmd(&self.docker, &name)
      .args([
        "--pull=never",
        "--network",
        "none",
        "--mount",
        "type=bind,src=/var/lib/wharf-core,dst=/retired,bind-recursive=disabled",
        "--entrypoint",
        "/bin/sh",
        image,
        "-ec",
        "test \"$(stat -c '%d:%i' /retired)\" = \"$1\" && exec find /retired -xdev -mindepth 1 -delete",
        "cleanup",
        inode,
      ])
      .timeout(Duration::from_secs(60));
    let out =
      crate::helper::run_and_cleanup(&self.docker, &name, cmd, ctx)
        .await?;
    if !out.success {
      return Err(ApiError::new(
        ErrorCode::AgentFailed,
        "控制面容器操作失败",
      ));
    }
    self.core_docker(&["rm", id], ctx).await?;
    Ok(())
  }

  async fn apply_move_gateways(
    &self,
    path: &Path,
    watch: &mut Watchdog,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    for (project, gateway) in &watch.next_gateways {
      check_project(project)?;
      self.write_move_gateway(project, gateway, ctx).await?;
    }
    watch.next_gateways.clear();
    watch.reload_at = None;
    save(path, watch)
  }

  pub(crate) async fn fallback_core_url(
    &self,
  ) -> Result<bool, ApiError> {
    self.fallback_core_url_within(Duration::from_secs(5)).await
  }

  async fn fallback_core_url_within(
    &self,
    wait: Duration,
  ) -> Result<bool, ApiError> {
    let Ok(_guard) =
      tokio::time::timeout(wait, self.core_move.lock()).await
    else {
      return Ok(false);
    };
    let paths =
      fs::read_dir(&self.data_dir).map_err(|_| journal_error())?;
    for entry in paths.flatten() {
      let path = entry.path();
      if move_journal_id(&path).is_none() {
        continue;
      }
      let mut watch = load(&path)?;
      if watch.deadline.is_some()
        && watch.old.is_none()
        && !watch.url_reverted
        && let Some(url) = &watch.previous_url
      {
        let mut joined = self.move_identity()?;
        if joined.core_url != *url {
          watch.url_reverted = true;
          save(&path, &watch)?;
          joined.core_url = url.clone();
          joined.save(&self.data_dir).map_err(|_| journal_error())?;
          return Ok(true);
        }
      }
    }
    Ok(false)
  }

  pub(crate) fn spawn_core_move_watchdog(self: &Arc<Self>) {
    let ops = self.clone();
    tokio::spawn(async move {
      let mut tick = tokio::time::interval(Duration::from_secs(2));
      loop {
        tick.tick().await;
        let Ok(_guard) = ops.core_move.try_lock() else {
          continue;
        };
        let Ok(paths) = fs::read_dir(&ops.data_dir) else {
          continue;
        };
        let ctx = Ctx::detached();
        for entry in paths.flatten() {
          let path = entry.path();
          let Some(move_id) = move_journal_id(&path) else {
            continue;
          };
          let Ok(mut watch) = load(&path) else { continue };
          if let Some(recreate) = &watch.recreate {
            match crate::upgrade::resume_core_recreate(
              &ops.docker,
              move_id,
              &recreate.container_id,
              recreate.listen,
            )
            .await
            {
              Ok(()) => {
                watch.recreate = None;
                if save(&path, &watch).is_err() {
                  tracing::warn!("保存控制面重建结果失败");
                }
              }
              Err(error) => {
                tracing::warn!("恢复控制面重建失败：{:?}", error.code)
              }
            }
            continue;
          }
          let Some(at) = watch.deadline else { continue };
          if at <= unix_ms() {
            if let Err(error) =
              ops.restore_move(&path, &mut watch, &ctx).await
            {
              tracing::warn!(
                "控制面搬迁看门狗恢复失败：{:?}",
                error.code
              );
            } else {
              ops.move_reconnect.notify_one();
            }
          } else if watch.reload_at.is_some_and(|at| at <= unix_ms())
          {
            if let Err(error) =
              ops.apply_move_gateways(&path, &mut watch, &ctx).await
            {
              tracing::warn!("控制面入口切流失败：{:?}", error.code);
              if let Err(error) =
                ops.restore_move(&path, &mut watch, &ctx).await
              {
                tracing::warn!(
                  "恢复控制面入口失败：{:?}",
                  error.code
                );
              } else {
                ops.move_reconnect.notify_one();
              }
            }
          } else if let Some(id) = watch.old.clone()
            && watch.stop_at.is_some_and(|at| at <= unix_ms())
          {
            let stop = async {
              ops.core_container(&id, &ctx).await?;
              ops
                .core_docker(&["stop", "-t", "3", &id], &ctx)
                .await?;
              if let Some(url) = watch.next_url.take() {
                let mut joined = ops.move_identity()?;
                joined.core_url = url;
                joined
                  .save(&ops.data_dir)
                  .map_err(|_| journal_error())?;
                ops.move_reconnect.notify_one();
              }
              watch.stop_at = None;
              save(&path, &watch)
            }
            .await;
            if let Err(error) = stop {
              tracing::warn!(
                "控制面搬迁看门狗停止旧容器失败：{:?}",
                error.code
              );
            }
          }
        }
      }
    });
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn stop_old_preserves_watchdog_when_cutover_disconnects() {
    let id = "a".repeat(64);
    let move_id = "b".repeat(32);
    let (dir, docker) = crate::docker::fake_docker(&format!(
      r#"
case "$1:$2" in
  inspect:{id})
    touch inspect-started
    while [ ! -e inspect-ready ]; do sleep 0.02; done
    cat <<'JSON'
[{{"Id":"{id}","Name":"/wharf-core","Config":{{"Image":"example.test/wharf-core:move","Labels":{{"wharf.system":"core"}}}},"State":{{"Running":true}}}}]
JSON
    ;;
  *) exit 1 ;;
esac
"#
    ));
    let url = "https://core.example.test";
    Joined {
      core_url: url.into(),
      server: "s1".into(),
      core_public_key: String::new(),
      core_public_key_alt: None,
    }
    .save(dir.path())
    .unwrap();
    let ops = Ops::new(
      docker.clone(),
      crate::report::Reporter::new(docker.clone(), None),
      url.into(),
      crate::host_shell::HostShell::prepare(docker, "s1".into())
        .await,
      dir.path().into(),
    );
    let ctx = Ctx::detached();
    let schedule = ops.control_core_move(
      CoreMoveControlJob {
        move_id: move_id.clone(),
        action: CoreMoveAction::StopOld {
          container_id: id.clone(),
          watchdog_secs: 540,
          url: url.into(),
        },
      },
      &ctx,
    );
    let disconnect = async {
      while !dir.path().join("inspect-started").exists() {
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
      ctx.cancel.cancel();
      tokio::time::sleep(Duration::from_millis(50)).await;
      fs::write(dir.path().join("inspect-ready"), "").unwrap();
    };
    let (result, ()) =
      tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(schedule, disconnect)
      })
      .await
      .unwrap();
    result.unwrap();
    let watch = load(&ops.journal(&move_id).unwrap()).unwrap();
    assert_eq!(watch.old, Some(id));
    assert!(
      watch.stop_at < watch.deadline && watch.stop_at.is_some()
    );
  }

  #[tokio::test]
  async fn fallback_core_url_returns_when_core_move_lock_is_busy() {
    let (dir, docker) = crate::docker::fake_docker("exit 1");
    let ops = Ops::new(
      docker.clone(),
      crate::report::Reporter::new(docker.clone(), None),
      "https://core.example.test".into(),
      crate::host_shell::HostShell::prepare(docker, "s2".into())
        .await,
      dir.path().into(),
    );
    let _held = ops.core_move.lock().await;
    let reverted = tokio::time::timeout(
      Duration::from_secs(2),
      ops.fallback_core_url_within(Duration::from_millis(50)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!reverted);
  }
}
