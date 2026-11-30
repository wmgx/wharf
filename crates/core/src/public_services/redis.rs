//! 共享 Redis 公共服务适配器：通过 `ServiceExec` 管理 Redis 6+ ACL 用户、键前缀隔离与用量采集。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  public_service::{
    BindPublicServiceRequest, RedisProviderConfig,
    pubsvc_secret_name, validate_env_prefix,
    validate_redis_acl_rules, validate_redis_key_prefix,
    validate_redis_user,
  },
};

use super::{
  PublicServiceRow,
  exec::{
    ExecTarget, ProvisionCtx, RevokeCtx, random_hex_password,
    run_service_exec, service_ref_target, shell_quote,
  },
};
use crate::{snapshot::Snapshot, state::AppState};

const EXEC_TIMEOUT_SECS: u64 = 20;
const USAGE_SCAN_CAP: u64 = 10_000;

/// 持久化在 `public_service_bindings.config` 中的 Redis 绑定元数据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RedisBindingData {
  pub env_prefix: String,
  pub acl_user: String,
  pub key_prefix: String,
  #[serde(default)]
  pub db: u8,
  pub credential_mode: String,
  #[serde(default)]
  pub env_vars: BTreeMap<String, String>,
}

pub struct RedisPreparedBind {
  pub data: RedisBindingData,
  pub secrets_to_store: Vec<(String, String)>,
  pub warnings: Vec<String>,
  pub created_acl_user: Option<String>,
}

pub struct RedisUsage {
  pub used_memory_bytes: Option<u64>,
  pub key_count: u64,
  pub connections: Option<u64>,
  pub truncated: bool,
}

fn admin_password<'a>(
  cfg: &RedisProviderConfig,
  snap: &'a Snapshot,
) -> Result<Option<&'a str>, ApiError> {
  match &cfg.admin_password_secret {
    Some(name) => {
      let val = snap.secrets.get(name).ok_or_else(|| {
        ApiError::invalid(format!(
          "Redis 管理员密钥 {name} 不存在，请先用 wharf secret set 创建"
        ))
      })?;
      Ok(Some(val.as_str()))
    }
    None => Ok(None),
  }
}

fn redis_cli_base(
  cfg: &RedisProviderConfig,
  admin_pass: Option<&str>,
  db: Option<u8>,
) -> String {
  let mut parts = Vec::new();
  if let Some(pass) = admin_pass {
    parts.push(format!("REDISCLI_AUTH={}", shell_quote(pass)));
  }
  parts.push("redis-cli --raw --no-auth-warning".into());
  if let Some(user) = &cfg.admin_user {
    parts.push(format!("--user {}", shell_quote(user)));
  }
  if let Some(n) = db {
    parts.push(format!("-n {n}"));
  }
  parts.join(" ")
}

async fn run_redis(
  state: &AppState,
  snap: &Snapshot,
  target: ExecTarget<'_>,
  cmd: String,
  redact: &[String],
  cancel: &CancellationToken,
) -> Result<String, ApiError> {
  let res =
    run_service_exec(state, snap, target, cmd, redact, cancel)
      .await?;
  if res.exit_code != 0 {
    let detail = if res.stderr.trim().is_empty() {
      res.stdout.trim()
    } else {
      res.stderr.trim()
    };
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "Redis 容器执行失败（退出码 {}）：{}",
        res.exit_code,
        detail.chars().take(320).collect::<String>()
      ),
    ));
  }
  Ok(res.stdout)
}

/// 准备 Redis 绑定：创建按前缀隔离的 Redis 6+ ACL 用户并生成注入环境变量。
pub(super) async fn prepare_bind(
  ctx: &ProvisionCtx<'_>,
  provider: &PublicServiceRow,
  cfg: &RedisProviderConfig,
  req: &BindPublicServiceRequest,
) -> Result<RedisPreparedBind, ApiError> {
  let (svc_name, target) =
    service_ref_target(&provider.source, ctx.snap, "Redis")?;
  let env_prefix = match &req.env_prefix {
    Some(raw) => validate_env_prefix(raw)?,
    None => "REDIS_".into(),
  };
  let default_user =
    format!("wharf_{}", req.service.replace('-', "_"));
  let acl_user = match &req.username {
    Some(raw) => validate_redis_user(raw)?,
    None => validate_redis_user(&default_user)?,
  };
  if acl_user.eq_ignore_ascii_case("default")
    || cfg
      .admin_user
      .as_deref()
      .is_some_and(|u| u.eq_ignore_ascii_case(&acl_user))
  {
    return Err(ApiError::invalid(format!(
      "Redis 消费应用 ACL 用户名不能为 {acl_user}"
    )));
  }
  let key_prefix = match &req.key_prefix {
    Some(raw) => validate_redis_key_prefix(raw)?,
    None => validate_redis_key_prefix(&format!("{}:", req.service))?,
  };
  let db = req.redis_db.unwrap_or(cfg.default_db);
  if db > 15 {
    return Err(ApiError::invalid(
      "Redis 逻辑库编号须在 0 到 15 之间",
    ));
  }
  let acl_rules = validate_redis_acl_rules(&cfg.acl_rules)?;

  let pass_secret =
    pubsvc_secret_name(&provider.name, &req.service, "REDIS_PASS");
  let scheme = if cfg.tls { "rediss" } else { "redis" };
  let url = format!(
    "{scheme}://{acl_user}:[[url:{pass_secret}]]@[[@{target}]]/{db}"
  );

  let mut env_vars = BTreeMap::new();
  env_vars.insert(format!("{env_prefix}URL"), url);
  env_vars.insert(
    format!("{env_prefix}HOST"),
    format!("[[@{target}:host]]"),
  );
  env_vars.insert(
    format!("{env_prefix}PORT"),
    format!("[[@{target}:port]]"),
  );
  env_vars.insert(format!("{env_prefix}USERNAME"), acl_user.clone());
  env_vars.insert(
    format!("{env_prefix}PASSWORD"),
    format!("[[{pass_secret}]]"),
  );
  env_vars
    .insert(format!("{env_prefix}KEY_PREFIX"), key_prefix.clone());

  let data = RedisBindingData {
    env_prefix,
    acl_user: acl_user.clone(),
    key_prefix: key_prefix.clone(),
    db,
    credential_mode: "acl_user".into(),
    env_vars,
  };

  if ctx.dry_run {
    return Ok(RedisPreparedBind {
      data,
      secrets_to_store: vec![],
      warnings: vec![],
      created_acl_user: None,
    });
  }

  let admin_pass = admin_password(cfg, ctx.snap)?;
  let app_pass = random_hex_password()?;
  let mut redact = vec![app_pass.clone()];
  if let Some(p) = admin_pass {
    redact.push(p.to_string());
  }

  let cli = redis_cli_base(cfg, admin_pass, None);
  let quoted_rules = acl_rules
    .split_whitespace()
    .map(shell_quote)
    .collect::<Vec<_>>()
    .join(" ");
  let setuser_cmd = format!(
    "{cli} ACL SETUSER {} on {} {} '&*' {quoted_rules}",
    shell_quote(&acl_user),
    shell_quote(&format!(">{app_pass}")),
    shell_quote(&format!("~{key_prefix}*")),
  );
  run_redis(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: &svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: EXEC_TIMEOUT_SECS,
      label: "公共服务 Redis ACL 创建",
    },
    setuser_cmd,
    &redact,
    ctx.cancel,
  )
  .await?;

  // 若 Redis 配置了 aclfile 则持久化，未配置 aclfile 时仅记录提醒而不阻断开通。
  let mut warnings = Vec::new();
  let save_res = run_service_exec(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: &svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: 10,
      label: "公共服务 Redis ACL 持久化",
    },
    format!("{cli} ACL SAVE"),
    &redact,
    ctx.cancel,
  )
  .await;
  if let Ok(r) = save_res
    && (r.exit_code != 0
      || r.stdout.contains("ERR ")
      || r.stderr.contains("ERR "))
  {
    warnings.push(
      "Redis 未配置 aclfile，当前 ACL 用户仅保存在内存中；重启 Redis 容器后需重新绑定或配置 aclfile".into(),
    );
  }

  Ok(RedisPreparedBind {
    data,
    secrets_to_store: vec![(pass_secret, app_pass)],
    warnings,
    created_acl_user: Some(acl_user),
  })
}

/// 回收 Redis 绑定：默认删除 ACL 用户并保留键数据；`purge_data = true` 时按前缀扫描 UNLINK 清键。
pub(super) async fn revoke_remote(
  ctx: &RevokeCtx<'_>,
  provider: &PublicServiceRow,
  cfg: &RedisProviderConfig,
  data: &RedisBindingData,
) -> Result<(), ApiError> {
  let Some(svc_name) = provider.service_name() else {
    return Ok(());
  };
  let acl_user = validate_redis_user(&data.acl_user)?;
  let key_prefix = validate_redis_key_prefix(&data.key_prefix)?;
  let admin_pass = admin_password(cfg, ctx.snap)?;
  let redact: Vec<String> =
    admin_pass.map(|p| vec![p.to_string()]).unwrap_or_default();

  if ctx.purge_data {
    let cli_db = redis_cli_base(cfg, admin_pass, Some(data.db));
    let pattern = shell_quote(&format!("{key_prefix}*"));
    let purge_cmd = format!(
      "{cli_db} --scan --pattern {pattern} | while IFS= read -r k; do \
       [ -n \"$k\" ] && {cli_db} UNLINK \"$k\" >/dev/null; \
       done"
    );
    run_redis(
      ctx.state,
      ctx.snap,
      ExecTarget {
        service: svc_name,
        container: cfg.container.as_deref(),
        timeout_secs: 30,
        label: "公共服务 Redis 前缀清键",
      },
      purge_cmd,
      &redact,
      ctx.cancel,
    )
    .await?;
  }

  let cli = redis_cli_base(cfg, admin_pass, None);
  let del_cmd =
    format!("{cli} ACL DELUSER {}", shell_quote(&acl_user));
  run_redis(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: EXEC_TIMEOUT_SECS,
      label: "公共服务 Redis ACL 删除",
    },
    del_cmd,
    &redact,
    ctx.cancel,
  )
  .await?;
  let _ = run_service_exec(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: 10,
      label: "公共服务 Redis ACL 持久化",
    },
    format!("{cli} ACL SAVE"),
    &redact,
    ctx.cancel,
  )
  .await;
  Ok(())
}

fn parse_info_u64(text: &str, key: &str) -> Option<u64> {
  let prefix = format!("{key}:");
  text.lines().find_map(|line| {
    line
      .trim()
      .strip_prefix(&prefix)
      .and_then(|v| v.trim().parse::<u64>().ok())
  })
}

/// 采集 Redis 实例内存、客户端数及该绑定前缀下的键数量（上限 10,000 防止阻塞）。
pub(super) async fn collect_usage(
  state: &AppState,
  snap: &Snapshot,
  provider: &PublicServiceRow,
  cfg: &RedisProviderConfig,
  data: &RedisBindingData,
  cancel: &CancellationToken,
) -> Result<RedisUsage, ApiError> {
  let svc_name = provider
    .service_name()
    .ok_or_else(|| ApiError::invalid("Redis 提供方缺少关联服务名"))?;
  let key_prefix = validate_redis_key_prefix(&data.key_prefix)?;
  let admin_pass = admin_password(cfg, snap)?;
  let redact: Vec<String> =
    admin_pass.map(|p| vec![p.to_string()]).unwrap_or_default();

  let cli = redis_cli_base(cfg, admin_pass, None);
  let cli_db = redis_cli_base(cfg, admin_pass, Some(data.db));
  let pattern = shell_quote(&format!("{key_prefix}*"));
  let limit = USAGE_SCAN_CAP + 1;
  let cmd = format!(
    "{cli} INFO memory; {cli} INFO clients; \
     printf 'WHARF_KEYS:'; \
     {cli_db} --scan --pattern {pattern} | head -n {limit} | wc -l"
  );
  let out = run_redis(
    state,
    snap,
    ExecTarget {
      service: svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: 15,
      label: "公共服务 Redis 用量采集",
    },
    cmd,
    &redact,
    cancel,
  )
  .await?;

  let used_memory_bytes = parse_info_u64(&out, "used_memory");
  let connections = parse_info_u64(&out, "connected_clients");
  let raw_keys = parse_info_u64(&out, "WHARF_KEYS").unwrap_or(0);
  let truncated = raw_keys > USAGE_SCAN_CAP;
  let key_count = raw_keys.min(USAGE_SCAN_CAP);

  Ok(RedisUsage {
    used_memory_bytes,
    key_count,
    connections,
    truncated,
  })
}
