//! 高风险操作共用计划、审计和带保险执行。

use std::{collections::BTreeSet, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  exec_guard::ArmedRollbackHook,
  plan::{Action, Impact, Layer},
  protection::{Protection, ProtectionPlan},
  view::Perm,
};

use crate::{
  auth::Auth,
  planner::{self, Builder, Planned, Step},
  snapshot::{self, Snapshot},
  state::AppState,
};

mod emergency;
mod host;

pub(crate) const HOSTS_KEY: &str = "protection.hosts";
pub(crate) const ACL_SECRET: &str = "TAILSCALE_ACL_OAUTH";
const ACL_HINT: &str = "请 Admin 用独立 OAuth 客户端配置 TAILSCALE_ACL_OAUTH。需要 policy_file、devices:posture_attributes 和 devices:core:read";
const HOST_TIMEOUT: u64 = 35;
const POLICY_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProtectedOperation {
  Host {
    server: String,
    command: HostChange,
  },
  TailnetAcl {
    before: String,
    after: String,
    etag: String,
    credential_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applied_etag: Option<String>,
  },
  ClosePublic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostChange {
  Ssh {
    user: String,
    public_keys: Vec<String>,
    disable_password: bool,
  },
  Firewall {
    networks: Vec<ipnet::IpNet>,
  },
  Isolate {
    service: String,
    instance: String,
    isolate: bool,
  },
}

pub fn require_admin(auth: &Auth) -> Result<(), ApiError> {
  auth.require(Perm::Admin).map_err(|e| e.0)?;
  if auth.services.is_some() {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "高危运维需要不受服务范围限制的管理员权限",
    ));
  }
  Ok(())
}

async fn require_host(
  state: &AppState,
  snap: &Snapshot,
  server: &str,
  perms: &BTreeSet<Perm>,
  system: bool,
) -> Result<(), ApiError> {
  let settings = &snap
    .world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?
    .settings;
  let (enabled, field) = if system {
    (settings.host_system, "host_system")
  } else {
    (settings.host_docker, "host_docker")
  };
  if !perms.contains(&Perm::Host) || !enabled {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      format!("目标机需要开启 {field}，操作者需要 host 权限"),
    ));
  }
  if system {
    let allowed =
      state.db.call(|c| crate::db::setting(c, HOSTS_KEY)).await?;
    if !allowed.as_deref().is_some_and(|value| {
      value.split(',').any(|item| item.trim() == server)
    }) {
      return Err(
        ApiError::new(
          ErrorCode::Forbidden,
          "目标机未加入 SSH 与防火墙纳管名单",
        )
        .with_hint(
          "由 Admin 设置 protection.hosts，只加入允许纳管的机器",
        ),
      );
    }
  }
  if !state.hub.is_online(server)
    || !state.hub.supports_host_shell(server)
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("{server} 未连接或 agent 不支持宿主机操作"),
      )
      .suggest(format!("wharf server upgrade {server}")),
    );
  }
  Ok(())
}

fn ssh_input(
  user: &str,
  keys: &[String],
  disable_password: bool,
) -> Result<(), ApiError> {
  if user.is_empty()
    || user.len() > 32
    || !user.as_bytes()[0].is_ascii_lowercase()
    || !user.bytes().all(|b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || b == b'_'
        || b == b'-'
    })
  {
    return Err(ApiError::invalid("SSH 用户名无效"));
  }
  if keys.len() > 20
    || keys.join("\n").len() > 12_000
    || (disable_password && keys.is_empty())
    || keys.iter().any(|key| {
      let mut words = key.split_whitespace();
      !matches!(
        words.next(),
        Some(
          "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
        )
      ) || words.next().is_none_or(|data| {
        !data
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
      }) || key.bytes().any(|b| b.is_ascii_control())
    })
  {
    return Err(ApiError::invalid(
      "需要无前置选项的 OpenSSH 公钥，关闭密码登录时至少保留一把纳管公钥",
    ));
  }
  Ok(())
}

fn protected_item(
  builder: &mut Builder,
  address: String,
  operation: ProtectedOperation,
  previous: serde_json::Value,
  desired: serde_json::Value,
  title: &str,
) {
  let id = builder.item(
    address,
    Layer::Gateway,
    Action::Update,
    Some(previous),
    Some(desired),
    vec![Impact::Privilege],
    title,
  );
  builder.step(
    vec![id],
    title,
    Step::Protected {
      operation: Box::new(operation),
    },
  );
}

pub(crate) async fn plan(
  state: &AppState,
  auth: &Auth,
  req: ProtectionPlan,
) -> Result<Planned, ApiError> {
  require_admin(auth)?;
  let snap = snapshot::load(&state.db).await?;
  let mut builder = Builder::default();
  match req.protection {
    Protection::TailnetAcl { policy } => {
      let credential = acl_credential(&snap)?;
      if policy.is_empty()
        || policy.len() > POLICY_LIMIT
        || !policy.contains('{')
      {
        return Err(ApiError::invalid("策略文件为空或超过 256 KiB"));
      }
      let token = acl_token(credential).await?;
      let (before, etag) =
        wharf_providers::tailscale::policy_versioned(&token)
          .await
          .map_err(acl_error)?;
      if before != policy {
        wharf_providers::tailscale::validate_policy(&token, &policy)
          .await
          .map_err(acl_error)?;
        let old_hash = crate::render::hash(&before);
        let new_hash = crate::render::hash(&policy);
        protected_item(
          &mut builder,
          "network/tailnet-acl".into(),
          ProtectedOperation::TailnetAcl {
            before,
            after: policy,
            etag,
            credential_hash: crate::render::hash(credential),
            applied_etag: None,
          },
          json!({"sha256": old_hash}),
          json!({"sha256": new_hash}),
          "更新 Tailscale 策略，未确认则恢复原版本",
        );
      }
    }
    Protection::ClosePublic => {
      return emergency::plan(state, snap, req.note).await;
    }
    Protection::Ssh {
      server,
      user,
      public_keys,
      disable_password,
    } => {
      require_host(state, &snap, &server, &auth.perms, true).await?;
      ssh_input(&user, &public_keys, disable_password)?;
      let address = format!("host-security/{server}/ssh");
      let after = json!({"user": user, "keys": public_keys.len(), "disable_password": disable_password});
      protected_item(
        &mut builder,
        address,
        ProtectedOperation::Host {
          server,
          command: HostChange::Ssh {
            user,
            public_keys,
            disable_password,
          },
        },
        json!(null),
        after,
        "更新纳管 SSH 公钥和密码登录设置",
      );
    }
    Protection::Firewall { server, deny } => {
      require_host(state, &snap, &server, &auth.perms, true).await?;
      if deny.len() > 64 {
        return Err(ApiError::invalid("防火墙封禁最多 64 条"));
      }
      let mut networks = deny
        .iter()
        .map(|net| {
          net
            .parse::<ipnet::IpNet>()
            .ok()
            .filter(|net| net.prefix_len() != 0)
            .map(|net| net.trunc())
            .ok_or_else(|| {
              ApiError::invalid("防火墙只接受非默认路由的 CIDR")
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
      networks.sort();
      networks.dedup();
      let after = json!({"deny":networks});
      protected_item(
        &mut builder,
        format!("host-security/{server}/firewall"),
        ProtectedOperation::Host {
          server,
          command: HostChange::Firewall { networks },
        },
        json!(null),
        after,
        "替换 Wharf 管理的宿主机入站封禁规则",
      );
    }
    action @ (Protection::Isolate { .. }
    | Protection::Unisolate { .. }) => {
      let (service, isolate) = match action {
        Protection::Isolate { service } => (service, true),
        Protection::Unisolate { service } => (service, false),
        _ => unreachable!(),
      };
      let service_row = snap
        .world
        .services
        .get(&service)
        .ok_or_else(|| crate::api::service_not_found(&service))?;
      let server = &service_row.spec.server;
      require_host(state, &snap, server, &auth.perms, false).await?;
      protected_item(
        &mut builder,
        format!("service-network/{service}"),
        ProtectedOperation::Host {
          server: server.clone(),
          command: HostChange::Isolate {
            service,
            instance: service_row.instance_id.clone(),
            isolate,
          },
        },
        json!(null),
        json!({"isolated":isolate}),
        "切换单服务进出流量隔离，保留容器和数据",
      );
    }
  }
  Ok(require_armed(planner::finish_plan(
    &snap,
    &snap.world,
    builder,
    vec![],
    BTreeSet::new(),
    req.note.as_deref(),
  )))
}

fn require_armed(mut planned: Planned) -> Planned {
  let active = !planned.plan.items.is_empty();
  planned.plan.can_arm = active;
  planned.plan.require_armed = active;
  for cmd in &mut planned.plan.suggest {
    cmd.push_str(" --confirm-within 3m");
  }
  planned
}

fn acl_credential(snap: &Snapshot) -> Result<&str, ApiError> {
  snap
    .secrets
    .get(ACL_SECRET)
    .map(String::as_str)
    .filter(|value| !value.trim().is_empty())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Conflict,
        "未设置 Tailscale ACL 写入凭据",
      )
      .with_hint(ACL_HINT)
    })
}

fn acl_error(
  error: wharf_providers::tailscale::ReadError,
) -> ApiError {
  if matches!(error, wharf_providers::tailscale::ReadError::Http(status, _) if status.as_u16() == 412)
  {
    return ApiError::new(
      ErrorCode::PlanStale,
      "Tailscale 策略版本已变化",
    );
  }
  ApiError::new(ErrorCode::Provider, error.message())
    .with_hint(ACL_HINT)
}

async fn acl_token(credential: &str) -> Result<String, ApiError> {
  wharf_providers::tailscale::access_token(credential)
    .await
    .map_err(acl_error)
}

impl ProtectedOperation {
  pub(crate) fn server(&self) -> Option<&str> {
    match self {
      Self::Host { server, .. } => Some(server),
      _ => None,
    }
  }

  pub(crate) fn hook(&self) -> Result<ArmedRollbackHook, ApiError> {
    Ok(ArmedRollbackHook {
      kind: "protection".into(),
      server: self.server().map(str::to_string),
      payload: serde_json::to_value(self)
        .map_err(crate::db::json_err)?,
    })
  }

  pub(crate) async fn recheck(
    &self,
    state: &AppState,
    snap: &Snapshot,
    perms: &BTreeSet<Perm>,
  ) -> Result<(), ApiError> {
    match self {
      Self::Host { server, command } => {
        require_host(
          state,
          snap,
          server,
          perms,
          !matches!(command, HostChange::Isolate { .. }),
        )
        .await
      }
      Self::TailnetAcl {
        credential_hash, ..
      } => self.checked_credential(snap, credential_hash).map(|_| ()),
      Self::ClosePublic => Ok(()),
    }
  }

  fn checked_credential<'a>(
    &self,
    snap: &'a Snapshot,
    expected: &str,
  ) -> Result<&'a str, ApiError> {
    let credential = acl_credential(snap)?;
    if crate::render::hash(credential) != expected {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "ACL 写入凭据已变更",
      ));
    }
    Ok(credential)
  }
}

pub(crate) async fn execute(
  state: &AppState,
  snap: &Snapshot,
  run_id: &str,
  operation: &ProtectedOperation,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  if matches!(operation, ProtectedOperation::ClosePublic) {
    return Ok(());
  }
  let run_id_owned = run_id.to_owned();
  let record = state
    .db
    .call(move |c| {
      crate::armed_apply::load_from_conn(c)?
        .filter(|record| {
          record.run_id == run_id_owned
            && record.status
              == wharf_api_types::exec_guard::ArmedStatus::Running
        })
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::Conflict,
            "缺少当前执行对应的保险记录",
          )
        })
    })
    .await?;
  match operation {
    ProtectedOperation::Host { server, command } => {
      let mut args = vec![
        (record.confirm_within_secs + HOST_TIMEOUT + 10).to_string(),
      ];
      match command {
        HostChange::Ssh {
          user,
          public_keys,
          disable_password,
        } => {
          args.extend([
            "ssh".into(),
            user.clone(),
            u8::from(*disable_password).to_string(),
            public_keys.join("\n"),
          ]);
        }
        HostChange::Firewall { networks } => {
          args.push("firewall".into());
          args.extend(networks.iter().map(|net| {
            format!(
              "{} {}",
              if net.addr().is_ipv4() { "ip" } else { "ip6" },
              net
            )
          }));
        }
        HostChange::Isolate {
          service,
          instance,
          isolate,
        } => {
          if !snap.world.services.get(service).is_some_and(|row| {
            row.instance_id == *instance && row.spec.server == *server
          }) {
            return Err(ApiError::new(
              ErrorCode::PlanStale,
              "隔离目标已变化，请重新计划",
            ));
          }
          let projects: Vec<wharf_api_types::agent::ProjectState> =
            state
              .hub
              .call(
                server,
                AgentOp::ProjectStatus {
                  projects: vec![service.clone()],
                  include_links: false,
                },
                Duration::from_secs(8),
                None,
                cancel,
              )
              .await?;
          let mut containers = projects
            .iter()
            .filter(|project| {
              project.project == *service && project.hash.is_some()
            })
            .flat_map(|project| project.containers.iter())
            .filter(|c| c.is_running());
          let container = containers
            .next()
            .filter(|_| containers.next().is_none())
            .ok_or_else(|| {
              ApiError::new(
                ErrorCode::Conflict,
                "只支持有一个独立运行容器的纳管服务",
              )
            })?;
          args.extend([
            "isolate".into(),
            container.name.clone(),
            u8::from(*isolate).to_string(),
            service.clone(),
          ]);
        }
      }
      host::call(
        state,
        server,
        host::command(run_id, "apply", &args),
        cancel,
      )
      .await
    }
    ProtectedOperation::TailnetAcl {
      after,
      etag,
      credential_hash,
      ..
    } => {
      let _write = state
        .core_move
        .background_write("写入 Tailscale 策略")
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::Conflict,
            "控制面正在迁移，暂停 ACL 写入",
          )
        })?;
      let token = acl_token(
        operation.checked_credential(snap, credential_hash)?,
      )
      .await?;
      let applied_etag = wharf_providers::tailscale::replace_policy(
        &token, after, etag,
      )
      .await
      .map_err(acl_error)?;
      if let Some(etag) = applied_etag {
        let run_id = run_id.to_string();
        state
          .db
          .call(move |c| {
            let mut record = crate::armed_apply::load_from_conn(c)?
              .filter(|record| record.run_id == run_id)
              .ok_or_else(|| {
                ApiError::internal("ACL 变更后找不到保险记录")
              })?;
            let hook = record
              .rollback_hooks
              .iter_mut()
              .find(|hook| hook.payload["kind"] == "tailnet_acl")
              .ok_or_else(|| {
                ApiError::internal("ACL 变更后找不到回滚钩子")
              })?;
            hook.payload["applied_etag"] = json!(etag);
            crate::armed_apply::save_in_tx(c, &record)
          })
          .await?;
      }
      Ok(())
    }
    ProtectedOperation::ClosePublic => Ok(()),
  }
}

pub(crate) async fn complete_hooks(
  state: &AppState,
  record: &crate::armed_apply::ArmedRecord,
  confirm: bool,
) -> Result<(), ApiError> {
  for hook in &record.rollback_hooks {
    if hook.kind != "protection" {
      return Err(ApiError::internal("未知的保险回滚钩子"));
    }
    let operation: ProtectedOperation =
      serde_json::from_value(hook.payload.clone())
        .map_err(crate::db::json_err)?;
    match &operation {
      ProtectedOperation::Host { server, .. } => {
        let phase = if confirm { "confirm" } else { "rollback" };
        host::call(
          state,
          server,
          host::command(&record.run_id, phase, &[]),
          &CancellationToken::new(),
        )
        .await?;
      }
      ProtectedOperation::TailnetAcl {
        before,
        after,
        credential_hash,
        applied_etag,
        ..
      } if !confirm => {
        let snap = snapshot::load(&state.db).await?;
        let token = acl_token(
          operation.checked_credential(&snap, credential_hash)?,
        )
        .await?;
        let (current, etag) =
          wharf_providers::tailscale::policy_versioned(&token)
            .await
            .map_err(acl_error)?;
        if rollback_policy(
          &current,
          before,
          after,
          applied_etag.as_deref().map(|applied| applied == etag),
        )? {
          let _ = wharf_providers::tailscale::replace_policy(
            &token, before, &etag,
          )
          .await
          .map_err(acl_error)?;
        }
      }
      _ => {}
    }
  }
  Ok(())
}

fn rollback_policy(
  current: &str,
  before: &str,
  after: &str,
  etag_matches: Option<bool>,
) -> Result<bool, ApiError> {
  if current == before {
    return Ok(false);
  }
  if etag_matches.unwrap_or(current == after) {
    return Ok(true);
  }
  Err(ApiError::new(
    ErrorCode::Conflict,
    "Tailscale 策略存在后续修改，自动回滚停止以保留这些修改",
  ))
}

#[cfg(test)]
mod tests;

pub(crate) fn guard_acl_secret_change(
  c: &rusqlite::Connection,
  name: &str,
) -> Result<(), ApiError> {
  if name == ACL_SECRET
    && crate::armed_apply::load_from_conn(c)?.is_some_and(|record| {
      record.status.is_active()
        && record.rollback_hooks.iter().any(|hook| {
          hook.payload.get("kind").and_then(|kind| kind.as_str())
            == Some("tailnet_acl")
        })
    })
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "ACL 带保险执行尚未结束，暂不能更改写入凭据",
    ));
  }
  Ok(())
}
