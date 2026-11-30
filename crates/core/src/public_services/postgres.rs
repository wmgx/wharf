//! 共享 Postgres 公共服务适配器：通过 `ServiceExec` 建库建角色、安全回收与用量采集。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  public_service::{
    BindPublicServiceRequest, PostgresProviderConfig,
    derive_pg_ident, pubsvc_secret_name, validate_env_prefix,
    validate_pg_ident,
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

/// 持久化在 `public_service_bindings.config` 中的 Postgres 绑定元数据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PostgresBindingData {
  #[serde(default)]
  pub env_prefix: String,
  pub database: String,
  pub username: String,
  pub credential_mode: String,
  #[serde(default)]
  pub env_vars: BTreeMap<String, String>,
}

pub struct PostgresPreparedBind {
  pub data: PostgresBindingData,
  pub secrets_to_store: Vec<(String, String)>,
  pub warnings: Vec<String>,
  pub created_role: Option<String>,
}

pub struct PostgresUsage {
  pub bytes: u64,
  pub connections: u64,
  pub tables: Option<u64>,
}

fn admin_password<'a>(
  cfg: &PostgresProviderConfig,
  snap: &'a Snapshot,
) -> Result<Option<&'a str>, ApiError> {
  match &cfg.admin_password_secret {
    Some(name) => {
      let val = snap.secrets.get(name).ok_or_else(|| {
        ApiError::invalid(format!(
          "Postgres 管理员密钥 {name} 不存在，请先用 wharf secret set 创建"
        ))
      })?;
      Ok(Some(val.as_str()))
    }
    None => Ok(None),
  }
}

fn build_psql_command(
  admin_user: &str,
  db_name: &str,
  admin_pass: Option<&str>,
  sql: &str,
) -> String {
  let mut prefix = String::new();
  if let Some(pass) = admin_pass {
    prefix.push_str("PGPASSWORD=");
    prefix.push_str(&shell_quote(pass));
    prefix.push(' ');
  }
  format!(
    "{prefix}psql -X -v ON_ERROR_STOP=1 -At -U {} -d {} -c {}",
    shell_quote(admin_user),
    shell_quote(db_name),
    shell_quote(sql),
  )
}

async fn run_psql(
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
        "Postgres 容器执行失败（退出码 {}）：{}",
        res.exit_code,
        detail.chars().take(320).collect::<String>()
      ),
    ));
  }
  Ok(res.stdout)
}

/// 准备 Postgres 绑定：验证标识符、通过 `ServiceExec` 幂等建角色与库并构造注入环境变量。
pub(super) async fn prepare_bind(
  ctx: &ProvisionCtx<'_>,
  provider: &PublicServiceRow,
  cfg: &PostgresProviderConfig,
  req: &BindPublicServiceRequest,
) -> Result<PostgresPreparedBind, ApiError> {
  let (svc_name, target) =
    service_ref_target(&provider.source, ctx.snap, "Postgres")?;
  let env_prefix = match &req.env_prefix {
    Some(raw) => validate_env_prefix(raw)?,
    None => String::new(),
  };
  let database = match &req.database {
    Some(raw) => validate_pg_ident("Postgres 库名", raw)?,
    None => derive_pg_ident(&cfg.db_prefix, &req.service),
  };
  let username = match &req.db_user {
    Some(raw) => validate_pg_ident("Postgres 角色名", raw)?,
    None => database.clone(),
  };
  if username == cfg.admin_user {
    return Err(ApiError::invalid(format!(
      "消费应用角色名不能与管理员角色 {} 相同",
      cfg.admin_user
    )));
  }
  if database == cfg.admin_db {
    return Err(ApiError::invalid(format!(
      "消费应用库名不能与维护库 {} 相同",
      cfg.admin_db
    )));
  }

  let pass_secret =
    pubsvc_secret_name(&provider.name, &req.service, "PG_PASS");
  let ssl_suffix = cfg
    .ssl_mode
    .as_deref()
    .map_or_else(String::new, |m| format!("?sslmode={m}"));
  let db_url = format!(
    "postgres://{username}:[[url:{pass_secret}]]@[[@{target}]]/{database}{ssl_suffix}"
  );

  let mut env_vars = BTreeMap::new();
  env_vars.insert(format!("{env_prefix}DATABASE_URL"), db_url);
  env_vars.insert(
    format!("{env_prefix}PGHOST"),
    format!("[[@{target}:host]]"),
  );
  env_vars.insert(
    format!("{env_prefix}PGPORT"),
    format!("[[@{target}:port]]"),
  );
  env_vars
    .insert(format!("{env_prefix}PGDATABASE"), database.clone());
  env_vars.insert(format!("{env_prefix}PGUSER"), username.clone());
  env_vars.insert(
    format!("{env_prefix}PGPASSWORD"),
    format!("[[{pass_secret}]]"),
  );

  let data = PostgresBindingData {
    env_prefix,
    database: database.clone(),
    username: username.clone(),
    credential_mode: "dedicated_role".into(),
    env_vars,
  };

  if ctx.dry_run {
    return Ok(PostgresPreparedBind {
      data,
      secrets_to_store: vec![],
      warnings: vec![],
      created_role: None,
    });
  }

  let admin_pass = admin_password(cfg, ctx.snap)?;
  let app_pass = random_hex_password()?;
  let mut redact = vec![app_pass.clone()];
  if let Some(p) = admin_pass {
    redact.push(p.to_string());
  }

  // 1. 幂等创建或更新独立角色（标识符均经 ^[a-z_][a-z0-9_]{0,62}$ 校验，密码为 48 位十六进制）
  let role_sql = format!(
    "DO $$ BEGIN \
     IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{username}') THEN \
       CREATE ROLE \"{username}\" LOGIN PASSWORD '{app_pass}'; \
     ELSE \
       ALTER ROLE \"{username}\" LOGIN PASSWORD '{app_pass}'; \
     END IF; \
     END $$;"
  );
  run_psql(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: &svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: EXEC_TIMEOUT_SECS,
      label: "公共服务 Postgres 角色创建",
    },
    build_psql_command(
      &cfg.admin_user,
      &cfg.admin_db,
      admin_pass,
      &role_sql,
    ),
    &redact,
    ctx.cancel,
  )
  .await?;

  // 2. 检查库是否存在；CREATE DATABASE 必须作为独立单条语句运行（不能放在事务块内）
  let check_sql =
    format!("SELECT 1 FROM pg_database WHERE datname = '{database}'");
  let exists_out = run_psql(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: &svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: EXEC_TIMEOUT_SECS,
      label: "公共服务 Postgres 库检查",
    },
    build_psql_command(
      &cfg.admin_user,
      &cfg.admin_db,
      admin_pass,
      &check_sql,
    ),
    &redact,
    ctx.cancel,
  )
  .await?;
  let mut warnings = Vec::new();
  if exists_out.trim().is_empty() {
    let create_sql =
      format!("CREATE DATABASE \"{database}\" OWNER \"{username}\"");
    run_psql(
      ctx.state,
      ctx.snap,
      ExecTarget {
        service: &svc_name,
        container: cfg.container.as_deref(),
        timeout_secs: EXEC_TIMEOUT_SECS,
        label: "公共服务 Postgres 建库",
      },
      build_psql_command(
        &cfg.admin_user,
        &cfg.admin_db,
        admin_pass,
        &create_sql,
      ),
      &redact,
      ctx.cancel,
    )
    .await?;
  } else {
    warnings.push(format!(
      "Postgres 数据库 {database} 已存在，已复用该库并授予角色 {username} 权限"
    ));
  }

  let grant_sql = format!(
    "ALTER DATABASE \"{database}\" OWNER TO \"{username}\"; \
     REVOKE ALL ON DATABASE \"{database}\" FROM PUBLIC; \
     GRANT ALL PRIVILEGES ON DATABASE \"{database}\" TO \"{username}\";"
  );
  run_psql(
    ctx.state,
    ctx.snap,
    ExecTarget {
      service: &svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: EXEC_TIMEOUT_SECS,
      label: "公共服务 Postgres 授权",
    },
    build_psql_command(
      &cfg.admin_user,
      &cfg.admin_db,
      admin_pass,
      &grant_sql,
    ),
    &redact,
    ctx.cancel,
  )
  .await?;

  Ok(PostgresPreparedBind {
    data,
    secrets_to_store: vec![(pass_secret, app_pass)],
    warnings,
    created_role: Some(username),
  })
}

/// 回收 Postgres 绑定：默认移交属主并删除角色保留库；`purge_data = true` 时断开连接并删库删角色。
pub(super) async fn revoke_remote(
  ctx: &RevokeCtx<'_>,
  provider: &PublicServiceRow,
  cfg: &PostgresProviderConfig,
  data: &PostgresBindingData,
) -> Result<(), ApiError> {
  let Some(svc_name) = provider.service_name() else {
    return Ok(());
  };
  let database = validate_pg_ident("Postgres 库名", &data.database)?;
  let username =
    validate_pg_ident("Postgres 角色名", &data.username)?;
  let admin_pass = admin_password(cfg, ctx.snap)?;
  let redact: Vec<String> =
    admin_pass.map(|p| vec![p.to_string()]).unwrap_or_default();

  let target = |label| ExecTarget {
    service: svc_name,
    container: cfg.container.as_deref(),
    timeout_secs: EXEC_TIMEOUT_SECS,
    label,
  };

  if ctx.purge_data {
    let term_sql = format!(
      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
       WHERE (datname = '{database}' OR usename = '{username}') \
       AND pid <> pg_backend_pid();"
    );
    run_psql(
      ctx.state,
      ctx.snap,
      target("公共服务 Postgres 断开会话"),
      build_psql_command(
        &cfg.admin_user,
        &cfg.admin_db,
        admin_pass,
        &term_sql,
      ),
      &redact,
      ctx.cancel,
    )
    .await?;

    let drop_db_sql =
      format!("DROP DATABASE IF EXISTS \"{database}\"");
    run_psql(
      ctx.state,
      ctx.snap,
      target("公共服务 Postgres 删库"),
      build_psql_command(
        &cfg.admin_user,
        &cfg.admin_db,
        admin_pass,
        &drop_db_sql,
      ),
      &redact,
      ctx.cancel,
    )
    .await?;
  } else {
    let term_sql = format!(
      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
       WHERE usename = '{username}' AND pid <> pg_backend_pid();"
    );
    run_psql(
      ctx.state,
      ctx.snap,
      target("公共服务 Postgres 断开角色会话"),
      build_psql_command(
        &cfg.admin_user,
        &cfg.admin_db,
        admin_pass,
        &term_sql,
      ),
      &redact,
      ctx.cancel,
    )
    .await?;

    // 保留数据库时，先把目标库及库内对象归属权移交回管理员角色，否则 DROP ROLE 会报依赖错误。
    let check_sql = format!(
      "SELECT 1 FROM pg_database WHERE datname = '{database}'"
    );
    let db_exists = run_psql(
      ctx.state,
      ctx.snap,
      target("公共服务 Postgres 库检查"),
      build_psql_command(
        &cfg.admin_user,
        &cfg.admin_db,
        admin_pass,
        &check_sql,
      ),
      &redact,
      ctx.cancel,
    )
    .await?;
    if !db_exists.trim().is_empty() {
      let reassign_sql = format!(
        "DO $$ BEGIN \
         IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{username}') THEN \
           REASSIGN OWNED BY \"{username}\" TO \"{}\"; \
           DROP OWNED BY \"{username}\"; \
         END IF; \
         END $$;",
        cfg.admin_user
      );
      run_psql(
        ctx.state,
        ctx.snap,
        target("公共服务 Postgres 移交库内对象属主"),
        build_psql_command(
          &cfg.admin_user,
          &database,
          admin_pass,
          &reassign_sql,
        ),
        &redact,
        ctx.cancel,
      )
      .await?;

      let transfer_db_sql = format!(
        "ALTER DATABASE \"{database}\" OWNER TO \"{}\"; \
         REVOKE ALL ON DATABASE \"{database}\" FROM \"{username}\";",
        cfg.admin_user
      );
      let _ = run_psql(
        ctx.state,
        ctx.snap,
        target("公共服务 Postgres 移交库属主"),
        build_psql_command(
          &cfg.admin_user,
          &cfg.admin_db,
          admin_pass,
          &transfer_db_sql,
        ),
        &redact,
        ctx.cancel,
      )
      .await;
    }
  }

  let drop_role_sql = format!("DROP ROLE IF EXISTS \"{username}\"");
  run_psql(
    ctx.state,
    ctx.snap,
    target("公共服务 Postgres 删角色"),
    build_psql_command(
      &cfg.admin_user,
      &cfg.admin_db,
      admin_pass,
      &drop_role_sql,
    ),
    &redact,
    ctx.cancel,
  )
  .await?;
  Ok(())
}

/// 采集单个 Postgres 绑定的库大小、活跃连接数与用户表数。
pub(super) async fn collect_usage(
  state: &AppState,
  snap: &Snapshot,
  provider: &PublicServiceRow,
  cfg: &PostgresProviderConfig,
  data: &PostgresBindingData,
  cancel: &CancellationToken,
) -> Result<PostgresUsage, ApiError> {
  let svc_name = provider.service_name().ok_or_else(|| {
    ApiError::invalid("Postgres 提供方缺少关联服务名")
  })?;
  let database = validate_pg_ident("Postgres 库名", &data.database)?;
  let admin_pass = admin_password(cfg, snap)?;
  let redact: Vec<String> =
    admin_pass.map(|p| vec![p.to_string()]).unwrap_or_default();

  let sql = format!(
    "SELECT COALESCE(pg_database_size('{database}'), 0), \
     (SELECT count(*) FROM pg_stat_activity WHERE datname = '{database}')"
  );
  let out = run_psql(
    state,
    snap,
    ExecTarget {
      service: svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: 15,
      label: "公共服务 Postgres 用量采集",
    },
    build_psql_command(
      &cfg.admin_user,
      &cfg.admin_db,
      admin_pass,
      &sql,
    ),
    &redact,
    cancel,
  )
  .await?;
  let line = out.lines().next().unwrap_or_default().trim();
  let mut parts = line.split('|');
  let bytes = parts
    .next()
    .and_then(|s| s.trim().parse::<u64>().ok())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Provider,
        format!("解析 Postgres 库大小失败：{line}"),
      )
    })?;
  let connections = parts
    .next()
    .and_then(|s| s.trim().parse::<u64>().ok())
    .unwrap_or(0);

  let tables_sql = "SELECT count(*) FROM information_schema.tables \
     WHERE table_schema NOT IN ('pg_catalog', 'information_schema')";
  let tables = run_psql(
    state,
    snap,
    ExecTarget {
      service: svc_name,
      container: cfg.container.as_deref(),
      timeout_secs: 10,
      label: "公共服务 Postgres 表数统计",
    },
    build_psql_command(
      &cfg.admin_user,
      &database,
      admin_pass,
      tables_sql,
    ),
    &redact,
    cancel,
  )
  .await
  .ok()
  .and_then(|s| s.trim().parse::<u64>().ok());

  Ok(PostgresUsage {
    bytes,
    connections,
    tables,
  })
}
