//! SQLite：唯一事实来源。
//!
//! 服务器设置、服务、网关、路由统一存在 `resources` 表，每行有自己的
//! `version`，plan/apply 用它做乐观锁。其他表是运行数据。

use std::{
  collections::BTreeSet,
  fs::{self, OpenOptions},
  io::Write as _,
  os::unix::fs::OpenOptionsExt,
  path::Path,
  sync::{Arc, Mutex},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
  ChaCha20Poly1305, KeyInit, Nonce,
  aead::{Aead, Payload},
};
use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError,
  spec::AdoptSpec,
  view::{Applied, ImportRecord, LastOp, OpStatus},
};

pub const SCHEMA_VERSION: usize = MIGRATIONS.len();

const MIGRATIONS: &[&str] = &[
  r#"
CREATE TABLE resources (
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  spec TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}',
  version INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (kind, name)
);
CREATE TABLE agents (
  server TEXT PRIMARY KEY,
  public_key TEXT,
  join_token_hash TEXT UNIQUE,
  join_expires_at INTEGER,
  report TEXT,
  last_seen INTEGER
);
CREATE TABLE accounts (
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  token TEXT NOT NULL,
  zones TEXT NOT NULL,
  warnings TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL
);
CREATE TABLE secrets (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE owned_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  route_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  account TEXT NOT NULL,
  scope TEXT NOT NULL,
  remote_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (account, scope, remote_id)
);
CREATE TABLE plans (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  body TEXT NOT NULL,
  steps TEXT NOT NULL,
  writes TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE runs (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL,
  status TEXT NOT NULL,
  body TEXT NOT NULL,
  started_at INTEGER NOT NULL
);
CREATE TABLE deployments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service TEXT NOT NULL,
  server TEXT NOT NULL,
  run_id TEXT NOT NULL,
  hash TEXT NOT NULL,
  compose TEXT NOT NULL,
  images TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX deployments_service ON deployments (service, id);
CREATE TABLE api_tokens (
  name TEXT PRIMARY KEY,
  hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
"#,
  // 部署历史记下当时的服务配置，用于回滚。
  r#"
ALTER TABLE deployments ADD COLUMN spec TEXT;
"#,
  // 备份记录（含失败，用于定时备份的退避）和迁移后待删除的旧数据。
  r#"
CREATE TABLE backups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service TEXT NOT NULL,
  server TEXT NOT NULL,
  target TEXT NOT NULL,
  run_id TEXT NOT NULL,
  ok INTEGER NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX backups_service ON backups (service, id);
CREATE TABLE cleanups (
  service TEXT NOT NULL,
  server TEXT NOT NULL,
  due_at INTEGER NOT NULL,
  PRIMARY KEY (service, server)
);
"#,
  // cloudflare_tunnel 网关创建的隧道，和最近一次写入的入口规则哈希。
  r#"
CREATE TABLE tunnels (
  gateway TEXT PRIMARY KEY,
  account TEXT NOT NULL,
  scope TEXT NOT NULL,
  tunnel_id TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
"#,
  // 构建来源的部署记下实际构建的 git commit，回滚和迁移时固定到它。
  r#"
ALTER TABLE deployments ADD COLUMN commit_sha TEXT;
"#,
  // 页面登录：唯一的管理员账号和浏览器会话。
  r#"
CREATE TABLE admin (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  username TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE sessions (
  hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
"#,
  // 绑定到边缘应用（Workers / Pages）的自定义域名，记下绑在厂商哪个项目上，解绑时用。
  r#"
CREATE TABLE edge_domains (
  hostname TEXT PRIMARY KEY,
  app TEXT NOT NULL,
  account TEXT NOT NULL,
  kind TEXT NOT NULL,
  project TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
"#,
  // 边缘应用的同步结果（key 是 `app:<名字>` / `account:<账号>`），页面直接读它；
  // 以及 Wharf 记录的线上版本，用来发现别处改过。
  r#"
CREATE TABLE edge_cache (
  key TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  checked_at INTEGER NOT NULL
);
CREATE TABLE edge_expected (
  app TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  versions TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
"#,
  // 连通性探测结果：from 机器能不能直连 to 机器的内网地址。
  r#"
CREATE TABLE reach (
  from_server TEXT NOT NULL,
  to_server TEXT NOT NULL,
  ok INTEGER NOT NULL,
  checked_at INTEGER NOT NULL,
  PRIMARY KEY (from_server, to_server)
);
"#,
  // 零散的单值设置，例如控制面自身备份到哪台服务器。
  r#"
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"#,
  // 打点：资源曲线和部署、备份等事件，见 metrics.rs。
  r#"
CREATE TABLE points (
  name TEXT NOT NULL,
  subject TEXT NOT NULL,
  at INTEGER NOT NULL,
  value REAL NOT NULL,
  PRIMARY KEY (subject, name, at)
) WITHOUT ROWID;
CREATE INDEX points_at ON points (at);
"#,
  PORTS_MIGRATION,
  // 每个服务最近一次部署、启停、重启、迁移、恢复，服务状态的"执行"一层。
  r#"
CREATE TABLE service_ops (
  service TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  run_id TEXT NOT NULL,
  status TEXT NOT NULL,
  at INTEGER NOT NULL,
  error TEXT
);
"#,
  ADOPT_MIGRATION,
  EDGE_DOMAINS_MIGRATION,
  PINS_MIGRATION,
  COMMIT_MIGRATION,
  // 宿主机终端和命令执行审计；只记命令与统计，不保存终端输入和输出。
  r#"
CREATE TABLE shell_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  server TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('terminal', 'exec')),
  command TEXT,
  exit_code INTEGER,
  duration_ms INTEGER,
  output_bytes INTEGER,
  error TEXT
);
CREATE INDEX shell_log_at_id ON shell_log(at DESC, id DESC);
CREATE INDEX shell_log_server_at_id ON shell_log(server, at DESC, id DESC);
"#,
  // 服务备注：给人看的说明，不影响部署，直接改不走计划。
  r#"
CREATE TABLE service_notes (
  service TEXT PRIMARY KEY,
  note TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
"#,
  // 定时任务（直接改，不走计划）和运行记录，见 tasks.rs。
  r#"
CREATE TABLE tasks (
  name TEXT PRIMARY KEY,
  spec TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE task_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task TEXT NOT NULL,
  status TEXT NOT NULL,
  trigger TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  exit_code INTEGER,
  output TEXT NOT NULL DEFAULT ''
);
CREATE INDEX task_runs_task ON task_runs (task, id);
"#,
  // 告警：正在触发的和推送记录（保留 14 天），见 rules.rs。
  r#"
CREATE TABLE alert_firing (
  rule TEXT NOT NULL,
  subject TEXT NOT NULL,
  since INTEGER NOT NULL,
  title TEXT NOT NULL,
  PRIMARY KEY (rule, subject)
);
CREATE TABLE alert_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  source TEXT NOT NULL,
  title TEXT NOT NULL,
  ok INTEGER NOT NULL,
  skipped TEXT
);
CREATE INDEX alert_history_at ON alert_history (at);
"#,
  // 登录保护账号改为按域名：旧的全局账号复制给开了登录保护的域名，然后删掉。
  r#"
INSERT OR IGNORE INTO secrets (name, value, updated_at)
SELECT 'BASIC_AUTH_' || replace(r.name, '.', '_'), s.value, s.updated_at
FROM resources r, secrets s
WHERE r.kind = 'route' AND json_extract(r.spec, '$.auth') = 1 AND s.name = 'BASIC_AUTH';
DELETE FROM secrets WHERE name = 'BASIC_AUTH';
"#,
  r#"
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('api', 'login')),
  actor TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER,
  duration_ms INTEGER,
  detail TEXT,
  source TEXT
);
CREATE INDEX audit_log_actor ON audit_log (actor, id);
CREATE INDEX audit_log_at ON audit_log (at);
"#,
  r#"
ALTER TABLE alert_history ADD COLUMN subject TEXT;
"#,
  "ALTER TABLE task_runs ADD COLUMN mem_peak INTEGER;",
  "ALTER TABLE admin ADD COLUMN totp_secret TEXT;
   ALTER TABLE admin ADD COLUMN totp_pending TEXT;
   ALTER TABLE admin ADD COLUMN totp_last_step INTEGER;
   CREATE TABLE recovery_codes (hash TEXT PRIMARY KEY, used_at INTEGER);",
  "ALTER TABLE sessions ADD COLUMN source TEXT;
   ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER;",
  "CREATE TABLE gate_keys (
    name TEXT PRIMARY KEY,
    hash TEXT NOT NULL UNIQUE,
    hosts TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
  );",

  COMPOSE_PINS_MIGRATION,
  "CREATE TABLE app_accounts (
    name TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE app_account_domains (
    account TEXT NOT NULL REFERENCES app_accounts(name),
    hostname TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (account, hostname)
  );
  CREATE UNIQUE INDEX app_account_default ON app_account_domains (hostname) WHERE is_default = 1;",
  "CREATE TABLE notify_keys (
    name TEXT PRIMARY KEY,
    hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
  );",
  "ALTER TABLE api_tokens ADD COLUMN expires_at INTEGER;
   ALTER TABLE api_tokens ADD COLUMN allowed_from TEXT;
   ALTER TABLE api_tokens ADD COLUMN services TEXT;",
  "CREATE TABLE resource_notes (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    note TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (kind, name),
    FOREIGN KEY (kind, name) REFERENCES resources(kind, name) ON DELETE CASCADE
  );",
  crate::service_monitor::heartbeat::MIGRATION,
  crate::service_monitor::unmanaged::MIGRATION,
  crate::rules::MIGRATION,
  crate::rules::CUSTOM_MIGRATION,
  crate::host_access::MIGRATION,
  "ALTER TABLE secrets ADD COLUMN prev_value TEXT;
   ALTER TABLE secrets ADD COLUMN prev_expires_at INTEGER;",
  "ALTER TABLE agents ADD COLUMN next_public_key TEXT;
   ALTER TABLE agents ADD COLUMN next_key_expires_at INTEGER;
   ALTER TABLE agents ADD COLUMN key_rotation INTEGER NOT NULL DEFAULT 0;",
  crate::secret_restrictions::MIGRATION,
  SERVICE_INSTANCE_ID_MIGRATION,
  "DELETE FROM plans WHERE status = 'pending';",
  PENDING_STEPS_MIGRATION,
  "CREATE INDEX IF NOT EXISTS backups_service_target ON backups (service, target, id);",
  crate::notify::RETRY_MIGRATION,
  r#"
ALTER TABLE task_runs ADD COLUMN service TEXT;
ALTER TABLE task_runs ADD COLUMN service_instance_id TEXT;
CREATE INDEX task_runs_service_started ON task_runs (service, started_at DESC);
"#,
  crate::service_monitor::heartbeat::ROTATE_MIGRATION,
  "ALTER TABLE task_runs ADD COLUMN artifacts TEXT;",
  "ALTER TABLE cleanups ADD COLUMN created_at INTEGER;
   UPDATE cleanups SET created_at = due_at - 604800000 WHERE created_at IS NULL;
   ALTER TABLE cleanups ADD COLUMN blocked_reason TEXT;
   ALTER TABLE cleanups ADD COLUMN next_retry_at INTEGER;",
  "ALTER TABLE deployments ADD COLUMN original_service TEXT;",
  crate::crash_guard::MIGRATION,
  crate::knowledge::MIGRATION,
  SHELL_LOG_KIND_MIGRATION,
  crate::gate::ACCESS_MIGRATION,
  crate::deploy_hook::MIGRATION,
  crate::notify::P28_1_MIGRATION,
  crate::registry_creds::MIGRATION,
  RESOURCE_SNAPSHOTS_MIGRATION,
  crate::recipes::MIGRATION,
  crate::ip_acl::MIGRATION,
  EDGE_ROUTES_MIGRATION,
  crate::uptime::MIGRATION,
  crate::public_services::MIGRATION,
  P24_4_MIGRATION,
  crate::public_services::USAGE_MIGRATION,
  P24_5_MIGRATION,
  crate::events::MIGRATION,
  crate::oidc::standalone::MIGRATION,
  crate::auto_ban::MIGRATION,
  crate::sso_users::MIGRATION,
  crate::ip_acl::SOFT_DISABLE_MIGRATION,
  crate::notify_targets::MIGRATION,
  "CREATE TABLE ip_acl_pending (gateway TEXT PRIMARY KEY, revision TEXT NOT NULL);",
  r#"
CREATE TABLE undo_records (
  run_id TEXT PRIMARY KEY NOT NULL,
  plan_id TEXT NOT NULL,
  actor TEXT,
  at_ms INTEGER NOT NULL,
  seq INTEGER NOT NULL UNIQUE,
  undo_of TEXT,
  undone_by TEXT,
  record TEXT NOT NULL
);
CREATE INDEX undo_records_plan ON undo_records(plan_id);
CREATE INDEX undo_records_pending ON undo_records(seq)
  WHERE undo_of IS NULL AND undone_by IS NULL;
"#,
  "ALTER TABLE accounts ADD COLUMN display_name TEXT;",
  crate::passkey::MIGRATION,
  "ALTER TABLE tasks ADD COLUMN version INTEGER NOT NULL DEFAULT 1;",
];

const P24_5_MIGRATION: &str = r#"
ALTER TABLE api_tokens ADD COLUMN prev_hash TEXT;
ALTER TABLE api_tokens ADD COLUMN prev_expires_at INTEGER;
ALTER TABLE api_tokens ADD COLUMN max_uses INTEGER;
ALTER TABLE api_tokens ADD COLUMN used_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX api_tokens_prev_hash ON api_tokens (prev_hash) WHERE prev_hash IS NOT NULL;
"#;

const EDGE_ROUTES_MIGRATION: &str = r#"
CREATE TABLE edge_routes (
  pattern TEXT PRIMARY KEY,
  app TEXT NOT NULL,
  account TEXT NOT NULL,
  project TEXT NOT NULL,
  remote_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
"#;

const P24_4_MIGRATION: &str = r#"
ALTER TABLE sessions ADD COLUMN step_up_at INTEGER;
CREATE TABLE oidc_client_secrets (
  client_id TEXT PRIMARY KEY,
  version INTEGER NOT NULL DEFAULT 0,
  rotated_at INTEGER NOT NULL,
  prev_version INTEGER,
  prev_expires_at INTEGER
);
CREATE TABLE oidc_refresh_tokens (
  hash TEXT PRIMARY KEY,
  family TEXT NOT NULL,
  client_id TEXT NOT NULL,
  session_hash TEXT NOT NULL,
  scope TEXT NOT NULL,
  auth_time INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX oidc_refresh_tokens_client ON oidc_refresh_tokens (client_id, revoked_at, expires_at);
CREATE INDEX oidc_refresh_tokens_family ON oidc_refresh_tokens (family);
"#;

const RESOURCE_SNAPSHOTS_MIGRATION: &str = r#"
CREATE TABLE resource_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  service TEXT NOT NULL,
  rule TEXT NOT NULL,
  title TEXT NOT NULL,
  snapshot TEXT NOT NULL
);
CREATE INDEX resource_snapshots_svc_at ON resource_snapshots (service, at DESC);
"#;

/// 放开 shell_log.kind 的旧 CHECK 约束，允许记录服务终端、宿主机打包、会话结束、apt 等审计类型。
const SHELL_LOG_KIND_MIGRATION: &str = r#"
CREATE TABLE shell_log_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  server TEXT NOT NULL,
  kind TEXT NOT NULL,
  command TEXT,
  exit_code INTEGER,
  duration_ms INTEGER,
  output_bytes INTEGER,
  error TEXT
);
INSERT INTO shell_log_new (
  id, at, actor, server, kind, command, exit_code, duration_ms, output_bytes, error
)
SELECT
  id, at, actor, server, kind, command, exit_code, duration_ms, output_bytes, error
FROM shell_log;
DROP TABLE shell_log;
ALTER TABLE shell_log_new RENAME TO shell_log;
CREATE INDEX shell_log_at_id ON shell_log(at DESC, id DESC);
CREATE INDEX shell_log_server_at_id ON shell_log(server, at DESC, id DESC);
"#;

const PENDING_STEPS_MIGRATION: &str = r#"
-- 1. 统一未完成步骤进度表（服务迁移状态、E5 计划续做、合并 17-1 pending_deletes）
CREATE TABLE pending_steps (
  kind TEXT NOT NULL,           -- 'migrate' | 'service_delete' | 'edge_deploy' | 'docker_proxy' | 'egress' | 'baseline' | 'ensure_dirs'
  target_key TEXT NOT NULL,     -- 'migrate': <svc>; 'service_delete': <svc>@<server>; 'edge_deploy': <app>; 'docker_proxy'|'egress'|'baseline': <server>; 'ensure_dirs': <svc>@<server>
  run_id TEXT NOT NULL,
  plan_id TEXT NOT NULL DEFAULT '',
  instance_id TEXT,             -- 服务类步骤绑定实例 ID，同名重建自动隔离
  phase TEXT NOT NULL DEFAULT 'pending', -- 常规步骤固定 'pending'；迁移为 'pending' | 'synced' | 'up_done'
  payload TEXT NOT NULL,        -- JSON
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (kind, target_key)
);
CREATE INDEX pending_steps_run ON pending_steps (run_id);

-- 2. 无损合并 17-1 的 pending_deletes 并下线旧表
INSERT OR IGNORE INTO pending_steps (kind, target_key, run_id, plan_id, instance_id, phase, payload, updated_at)
SELECT
  'service_delete',
  service || '@' || server,
  '',
  '',
  instance_id,
  'pending',
  json_object(
    'service', service,
    'server', server,
    'instance_id', instance_id,
    'purge_data', CASE WHEN purge_data != 0 THEN json('true') ELSE json('false') END,
    'has_relative_mounts', CASE WHEN has_relative_mounts != 0 THEN json('true') ELSE json('false') END
  ),
  created_at
FROM pending_deletes;
DROP TABLE pending_deletes;

-- 3. 部署记录标明是否真正启动成功（对齐 17-5 回滚选源）
ALTER TABLE deployments ADD COLUMN started INTEGER NOT NULL DEFAULT 1;

-- 4. 执行记录补充发起人、续跑来源与续跑基线快照（8.56）
ALTER TABLE runs ADD COLUMN actor TEXT;
ALTER TABLE runs ADD COLUMN retry_of TEXT;
ALTER TABLE runs ADD COLUMN retry_meta TEXT;
CREATE INDEX runs_status_started ON runs (status, started_at DESC);
"#;

const SERVICE_INSTANCE_ID_MIGRATION: &str = r#"
UPDATE resources
SET meta = json_set(COALESCE(meta, '{}'), '$.instance_id', 'svc_' || lower(hex(randomblob(8))))
WHERE kind = 'service' AND COALESCE(json_extract(meta, '$.instance_id'), '') = '';

ALTER TABLE deployments ADD COLUMN instance_id TEXT;
UPDATE deployments
SET instance_id = (
  SELECT json_extract(r.meta, '$.instance_id') FROM resources r
  WHERE r.kind = 'service' AND r.name = deployments.service
    AND deployments.created_at >= r.created_at
)
WHERE instance_id IS NULL;
CREATE INDEX deployments_service_instance ON deployments (service, instance_id, id);

ALTER TABLE cleanups ADD COLUMN instance_id TEXT;
UPDATE cleanups
SET instance_id = (
  SELECT json_extract(r.meta, '$.instance_id') FROM resources r
  WHERE r.kind = 'service' AND r.name = cleanups.service
)
WHERE instance_id IS NULL;

CREATE TABLE pending_deletes (
  service TEXT NOT NULL,
  server TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  purge_data INTEGER NOT NULL DEFAULT 0,
  has_relative_mounts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (service, server)
);

DELETE FROM plans WHERE status = 'pending';
"#;

/// git 构建来源固定到上次部署构建的 commit（仓库和分支没换过的）。当时没记下 commit 的留给 plan 提醒。
const COMMIT_MIGRATION: &str = r#"
UPDATE resources
SET meta = json_set(meta, '$.commit', (
  SELECT d.commit_sha FROM deployments d
  WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1))
WHERE kind = 'service' AND json_type(spec, '$.source.build.git') = 'object'
  AND (SELECT d.commit_sha FROM deployments d
       WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1) IS NOT NULL
  AND (SELECT json_extract(d.spec, '$.source.build.git.repo') || '#' || json_extract(d.spec, '$.source.build.git.ref')
       FROM deployments d WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1)
    = json_extract(spec, '$.source.build.git.repo') || '#' || json_extract(spec, '$.source.build.git.ref');
DELETE FROM plans WHERE status = 'pending';
"#;

/// image 来源固定到上次部署实际用的 digest，升级后不会因为补查版本而重新部署。
/// 部署记录里没有 digest 的（经镜像源拉取的旧部署）留给第一次 plan 去查。
const PINS_MIGRATION: &str = r#"
UPDATE resources
SET meta = json_set(meta, '$.pins', json_object(
  json_extract(spec, '$.source.image'),
  (SELECT substr(dg, instr(dg, '@') + 1) FROM (
    SELECT json_extract(d.images, '$[0].digest') AS dg FROM deployments d
    WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1))))
WHERE kind = 'service' AND json_type(spec, '$.source.image') = 'text'
  AND (SELECT json_extract(d.images, '$[0].digest') FROM deployments d
       WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1) LIKE '%@sha256:%';
DELETE FROM plans WHERE status = 'pending';
"#;

/// compose 来源固定到上次部署实际用的各个镜像 digest，和 image 来源一样，升级后不用再执行一次“固定镜像版本”。
const COMPOSE_PINS_MIGRATION: &str = r#"
UPDATE resources
SET meta = json_set(COALESCE(meta, '{}'), '$.pins', (
  SELECT json_group_object(json_extract(j.value, '$.image'),
    substr(json_extract(j.value, '$.digest'), instr(json_extract(j.value, '$.digest'), '@') + 1))
  FROM json_each((SELECT d.images FROM deployments d
    WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1)) j
  WHERE json_extract(j.value, '$.digest') LIKE '%@sha256:%'))
WHERE kind = 'service' AND json_type(spec, '$.source.compose') = 'object'
  AND json_extract(COALESCE(meta, '{}'), '$.pins') IS NULL
  AND EXISTS (SELECT 1 FROM json_each((SELECT d.images FROM deployments d
    WHERE d.service = resources.name ORDER BY d.id DESC LIMIT 1)) j
    WHERE json_extract(j.value, '$.digest') LIKE '%@sha256:%');
DELETE FROM plans WHERE status = 'pending';
"#;

/// 指向边缘应用的路由挪进边缘应用的 `domains`。Pages 域名的 DNS 记录所有者从路由 id 改成 `edge:<域名>`。
const EDGE_DOMAINS_MIGRATION: &str = r#"
UPDATE resources
SET spec = json_set(spec, '$.domains', (
  SELECT json_group_array(name) FROM (
    SELECT r.name FROM resources r
    WHERE r.kind = 'route' AND json_extract(r.spec, '$.service') = resources.name
    ORDER BY r.name)))
WHERE kind = 'edge' AND EXISTS (
  SELECT 1 FROM resources r
  WHERE r.kind = 'route' AND json_extract(r.spec, '$.service') = resources.name);
UPDATE owned_records SET route_id = 'edge:' || hostname
WHERE route_id IN (
  SELECT json_extract(r.meta, '$.id') FROM resources r
  WHERE r.kind = 'route'
    AND json_extract(r.spec, '$.service') IN (SELECT name FROM resources WHERE kind = 'edge'));
DELETE FROM resources
WHERE kind = 'route'
  AND json_extract(spec, '$.service') IN (SELECT name FROM resources WHERE kind = 'edge');
DELETE FROM plans WHERE status = 'pending';
"#;

/// adopt 从服务配置移到导入记录：部署过的记为已完成，还没部署的挪到 meta 里等第一次部署；
/// 部署历史里的也去掉，免得回滚时又带回配置。未执行的计划里还是旧格式，删掉。
const ADOPT_MIGRATION: &str = r#"
CREATE TABLE imports (
  service TEXT PRIMARY KEY,
  server TEXT NOT NULL,
  project TEXT,
  containers TEXT,
  retired TEXT,
  done_at INTEGER
);
INSERT INTO imports (service, server, project, containers, done_at)
SELECT r.name, json_extract(r.spec, '$.server'),
       json_extract(r.spec, '$.adopt.project'),
       json_extract(r.spec, '$.adopt.containers'),
       (SELECT MIN(created_at) FROM deployments d WHERE d.service = r.name)
FROM resources r
WHERE r.kind = 'service' AND json_type(r.spec, '$.adopt') IS NOT NULL
  AND EXISTS (SELECT 1 FROM deployments d WHERE d.service = r.name);
UPDATE resources
SET meta = json_set(COALESCE(meta, '{}'), '$.import', json(json_extract(spec, '$.adopt')))
WHERE kind = 'service' AND json_type(spec, '$.adopt') IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM deployments d WHERE d.service = resources.name);
UPDATE resources SET spec = json_remove(spec, '$.adopt')
WHERE kind = 'service' AND json_type(spec, '$.adopt') IS NOT NULL;
UPDATE deployments SET spec = json_remove(spec, '$.adopt')
WHERE spec IS NOT NULL AND json_type(spec, '$.adopt') IS NOT NULL;
DELETE FROM plans WHERE status = 'pending';
"#;

/// 端口字段 `{port, host_port}` 改成 `{container, host}`：旧的 `port` 在 compose 来源里
/// 是宿主机端口，其余来源是容器端口。服务配置和部署历史（回滚用）都转换；
/// 没执行的计划里是旧格式，直接删掉，用户重新 plan。
const PORTS_MIGRATION: &str = r#"
UPDATE resources SET spec = json_set(spec, '$.ports', (
  SELECT json_group_array(json(x)) FROM (
    SELECT CASE
      WHEN json_type(resources.spec, '$.source.compose') IS NOT NULL
        THEN json_object('name', json_extract(p.value, '$.name'),
                         'host', json_extract(p.value, '$.port'))
      WHEN json_extract(p.value, '$.host_port') IS NOT NULL
        THEN json_object('name', json_extract(p.value, '$.name'),
                         'container', json_extract(p.value, '$.port'),
                         'host', json_extract(p.value, '$.host_port'))
      ELSE json_object('name', json_extract(p.value, '$.name'),
                       'container', json_extract(p.value, '$.port'))
    END AS x
    FROM json_each(resources.spec, '$.ports') p ORDER BY p.key)))
WHERE kind = 'service' AND json_array_length(spec, '$.ports') > 0;

UPDATE deployments SET spec = json_set(spec, '$.ports', (
  SELECT json_group_array(json(x)) FROM (
    SELECT CASE
      WHEN json_type(deployments.spec, '$.source.compose') IS NOT NULL
        THEN json_object('name', json_extract(p.value, '$.name'),
                         'host', json_extract(p.value, '$.port'))
      WHEN json_extract(p.value, '$.host_port') IS NOT NULL
        THEN json_object('name', json_extract(p.value, '$.name'),
                         'container', json_extract(p.value, '$.port'),
                         'host', json_extract(p.value, '$.host_port'))
      ELSE json_object('name', json_extract(p.value, '$.name'),
                       'container', json_extract(p.value, '$.port'))
    END AS x
    FROM json_each(deployments.spec, '$.ports') p ORDER BY p.key)))
WHERE spec IS NOT NULL AND json_array_length(spec, '$.ports') > 0;

DELETE FROM plans WHERE status = 'pending';
"#;

pub fn setting(
  c: &Connection,
  key: &str,
) -> Result<Option<String>, ApiError> {
  c.query_row(
    "SELECT value FROM settings WHERE key = ?1",
    params![key],
    |r| r.get(0),
  )
  .optional()
  .map_err(sql_err)
}

/// `None` 删除。
/// 键以 `prefix` 开头的设置，返回时去掉前缀。
pub fn settings_with_prefix(
  c: &Connection,
  prefix: &str,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT key, value FROM settings WHERE substr(key, 1, length(?1)) = ?1",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map(params![prefix], |r| {
      let key: String = r.get(0)?;
      Ok((key[prefix.len()..].to_string(), r.get(1)?))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn set_setting(
  c: &Connection,
  key: &str,
  value: Option<&str>,
) -> Result<(), ApiError> {
  match value {
    Some(v) => c.execute(
      "INSERT INTO settings (key, value) VALUES (?1, ?2)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value",
      params![key, v],
    ),
    None => {
      c.execute("DELETE FROM settings WHERE key = ?1", params![key])
    }
  }
  .map_err(sql_err)?;
  Ok(())
}

fn restrict_db_file(path: &Path) {
  use std::os::unix::fs::PermissionsExt;
  if let Err(e) =
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    && e.kind() != std::io::ErrorKind::NotFound
  {
    tracing::warn!("收紧数据库文件权限失败：{}", e.kind());
  }
}

#[derive(Clone)]
pub struct Db {
  conn: Arc<Mutex<Connection>>,
  credentials: Arc<CredentialsKey>,
}

impl Db {
  pub fn open(path: &Path) -> anyhow::Result<Self> {
    let conn = Connection::open(path)?;
    restrict_db_file(path);
    let db = Self::init(
      conn,
      Some(&path.with_file_name(CREDENTIALS_KEY_FILE)),
    )?;
    for suffix in ["-wal", "-shm"] {
      let mut name = path.as_os_str().to_os_string();
      name.push(suffix);
      restrict_db_file(Path::new(&name));
    }
    Ok(db)
  }

  #[cfg(test)]
  pub fn memory() -> Self {
    Self::init(Connection::open_in_memory().unwrap(), None).unwrap()
  }

  fn init(
    mut conn: Connection,
    key_path: Option<&Path>,
  ) -> anyhow::Result<Self> {
    let page_count: i64 =
      conn.pragma_query_value(None, "page_count", |r| r.get(0))?;
    if page_count == 0 {
      conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    }
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let current: usize =
      conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current) {
      let tx = conn.transaction()?;
      tx.execute_batch(sql)?;
      tx.pragma_update(None, "user_version", i + 1)?;
      tx.commit()?;
    }
    let credentials = match key_path {
      Some(path) => CredentialsKey::load(&conn, path)?,
      None => CredentialsKey::new(&[0; 32]),
    };
    let fenced = setting(&conn, "core_move.fence")
      .map_err(|e| anyhow::anyhow!(e.message))?
      .is_some();
    if !fenced
      && credentials
        .migrate(&mut conn)
        .map_err(|e| anyhow::anyhow!(e.message))?
    {
      conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
    }
    Ok(Self {
      conn: Arc::new(Mutex::new(conn)),
      credentials: Arc::new(credentials),
    })
  }

  /// 解冻或恢复后补跑静态凭据迁移，将遗留明文就地加密。
  pub async fn migrate_credentials(&self) -> Result<bool, ApiError> {
    self
      .call_credentials(|c, key| {
        let changed = key.migrate(c)?;
        if changed {
          c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .map_err(sql_err)?;
        }
        Ok(changed)
      })
      .await
  }

  /// 在阻塞线程里执行一段数据库操作。
  pub async fn call<R, F>(&self, f: F) -> Result<R, ApiError>
  where
    R: Send + 'static,
    F:
      FnOnce(&mut Connection) -> Result<R, ApiError> + Send + 'static,
  {
    let conn = self.conn.clone();
    tokio::task::spawn_blocking(move || {
      let mut conn = conn.lock().unwrap_or_else(|p| p.into_inner());
      f(&mut conn)
    })
    .await
    .map_err(|e| ApiError::internal(format!("数据库任务失败：{e}")))?
  }

  pub async fn call_credentials<R, F>(
    &self,
    f: F,
  ) -> Result<R, ApiError>
  where
    R: Send + 'static,
    F: FnOnce(&mut Connection, &CredentialsKey) -> Result<R, ApiError>
      + Send
      + 'static,
  {
    let key = self.credentials.clone();
    self.call(move |c| f(c, &key)).await
  }

  /// 将 WAL 刷回主库并截断，供优雅停机调用。
  pub async fn checkpoint_truncate(&self) -> Result<(), ApiError> {
    self
      .call(|c| {
        c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
          .map_err(sql_err)
      })
      .await
  }
}

pub fn sql_err(e: rusqlite::Error) -> ApiError {
  tracing::error!("sqlite: {e}");
  ApiError::internal("数据库错误，详见控制面日志")
}

pub fn json_err(e: serde_json::Error) -> ApiError {
  ApiError::internal(format!("数据格式错误：{e}"))
}

pub fn now_ms() -> i64 {
  Utc::now().timestamp_millis()
}

pub fn to_time(ms: i64) -> DateTime<Utc> {
  Utc.timestamp_millis_opt(ms).single().unwrap_or_default()
}

// RESOURCES

#[derive(Debug, Clone)]
pub struct ResourceRow {
  pub kind: String,
  pub name: String,
  pub spec: Value,
  pub meta: Value,
  pub version: u64,
}

pub fn all_resources(
  conn: &Connection,
) -> Result<Vec<ResourceRow>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT kind, name, spec, meta, version FROM resources ORDER BY kind, name",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, i64>(4)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (kind, name, spec, meta, version) = row.map_err(sql_err)?;
    out.push(ResourceRow {
      kind,
      name,
      spec: serde_json::from_str(&spec).map_err(json_err)?,
      meta: serde_json::from_str(&meta).map_err(json_err)?,
      version: version as u64,
    });
  }
  Ok(out)
}

/// 配置写入，在 apply 的事务里执行。
#[derive(
  Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Write {
  Upsert {
    kind: String,
    name: String,
    spec: Value,
    meta: Value,
  },
  Delete {
    kind: String,
    name: String,
  },
  /// 原子写入单条密钥（例如路由计划携带的已哈希 Basic Auth 凭据）。
  UpsertSecret {
    name: String,
    value: String,
  },
  /// 原子绑定域名代登录默认应用账号。
  SetRouteSsoAccount {
    hostname: String,
    account: String,
  },
}

pub fn apply_write(
  conn: &Connection,
  write: &Write,
) -> Result<(), ApiError> {
  apply_write_with_key(conn, None, write)
}

pub fn apply_write_with_key(
  conn: &Connection,
  key: Option<&CredentialsKey>,
  write: &Write,
) -> Result<(), ApiError> {
  let now = now_ms();
  match write {
    Write::Upsert {
      kind,
      name,
      spec,
      meta,
    } => conn
      .execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES (?1, ?2, ?3,
           CASE WHEN ?1 = 'service' THEN json_patch(
             json_set(?4, '$.instance_id', COALESCE(NULLIF(json_extract(?4, '$.instance_id'), ''),
               'svc_' || lower(hex(randomblob(8))))),
             CASE WHEN json_type(?3, '$.restart_schedule') = 'object' THEN
               json_object('restart_revision', lower(hex(randomblob(16))), 'restart_since', ?5)
             ELSE '{}' END)
           ELSE ?4 END,
           1, ?5, ?5)
         ON CONFLICT (kind, name) DO UPDATE SET
           spec = excluded.spec, meta = CASE WHEN excluded.kind = 'service' THEN
             json_set(
               CASE WHEN json_type(?3, '$.restart_schedule') = 'object'
                 AND json_extract(resources.spec, '$.restart_schedule') = json_extract(?3, '$.restart_schedule')
                 AND json_extract(resources.meta, '$.restart_revision') IS NOT NULL
                 AND COALESCE(NULLIF(json_extract(?4, '$.instance_id'), ''), json_extract(resources.meta, '$.instance_id'))
                   = json_extract(resources.meta, '$.instance_id')
               THEN json_set(excluded.meta,
                 '$.restart_revision', json_extract(resources.meta, '$.restart_revision'),
                 '$.restart_since', json_extract(resources.meta, '$.restart_since'))
               ELSE excluded.meta END,
               '$.instance_id', COALESCE(
                 NULLIF(json_extract(?4, '$.instance_id'), ''),
                 NULLIF(json_extract(resources.meta, '$.instance_id'), ''),
                 json_extract(excluded.meta, '$.instance_id')
               )
             )
             ELSE excluded.meta END,
           version = resources.version + 1, updated_at = excluded.updated_at",
        params![kind, name, spec.to_string(), meta.to_string(), now],
      )
      .map(|_| ())
      .map_err(sql_err),
    Write::Delete { kind, name } => {
      conn
        .execute(
          "DELETE FROM resources WHERE kind = ?1 AND name = ?2",
          params![kind, name],
        )
        .map_err(sql_err)?;
      if kind == crate::world::KIND_SERVICE {
        crate::rules::delete_service_rows(conn, name)?;
        delete_scoped_secrets(conn, &[crate::backup::HTTP_PREFIX, crate::backup::HTTP_HASH_PREFIX], name)?;
        conn
          .execute(
            "DELETE FROM settings WHERE key IN (?1, ?2, ?3)",
            params![
              format!("pack.origin.{name}"),
              format!("autoupdate.failed.{name}"),
              format!("autoupdate.pending.{name}"),
            ],
          )
          .map_err(sql_err)?;
        conn
          .execute(
            "DELETE FROM deploy_hooks WHERE service = ?1",
            params![name],
          )
          .map_err(sql_err)?;
        conn
          .execute(
            "DELETE FROM service_notes WHERE service = ?1",
            params![name],
          )
          .map_err(sql_err)?;
        conn
          .execute(
            "DELETE FROM service_ops WHERE service = ?1",
            params![name],
          )
          .map_err(sql_err)?;
        conn
          .execute(
            "DELETE FROM imports WHERE service = ?1",
            params![name],
          )
          .map_err(sql_err)?;
        conn
          .execute(
            "DELETE FROM cleanups WHERE service = ?1",
            params![name],
          )
          .map_err(sql_err)?;
        crate::deploy_hook::clear_debounce(name);
      }
      if kind == crate::world::KIND_EDGE {
        set_setting(conn, &crate::edge_plan::env_key(name), None)?;
        set_setting(conn, &crate::edge_plan::crons_key(name), None)?;
        set_setting(
          conn,
          &crate::edge_plan::deployed_key(name),
          None,
        )?;
      }
      if kind == crate::world::KIND_GATEWAY {
        delete_scoped_secrets(
          conn,
          crate::link::GATEWAY_SECRET_PREFIXES,
          name,
        )?;
        delete_scoped_secrets(
          conn,
          &[crate::acme_dns::SECRET_PREFIX],
          name,
        )?;
      }
      if kind == crate::world::KIND_ROUTE {
        let auth_secret = crate::render::route_auth_secret(name);
        conn
          .execute(
            "DELETE FROM secrets WHERE name = ?1",
            params![auth_secret],
          )
          .map_err(sql_err)?;
      }
      if kind == crate::world::KIND_EDGE {
        conn
          .execute(
            "DELETE FROM edge_cache WHERE key = ?1",
            params![format!("app:{name}")],
          )
          .map_err(sql_err)?;
        conn
          .execute("DELETE FROM edge_expected WHERE app = ?1", params![name])
          .map_err(sql_err)?;
      }
      Ok(())
    }
    Write::UpsertSecret { name, value } => {
      let key = key.ok_or_else(|| {
        ApiError::internal("缺少主密钥，无法写入密钥")
      })?;
      key.put_secret(conn, name, value, now, true)
    }
    Write::SetRouteSsoAccount { hostname, account } => {
      crate::app_accounts::set_default_link(conn, hostname, account)
    }
  }
}

/// 边缘应用同步结果：key → （JSON，同步时间毫秒）。
pub fn edge_cache(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, (String, i64)>, ApiError>
{
  let mut stmt = c
    .prepare("SELECT key, data, checked_at FROM edge_cache")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn put_edge_cache(
  c: &Connection,
  key: &str,
  data: &str,
) -> Result<(), ApiError> {
  c.execute(
    "INSERT INTO edge_cache (key, data, checked_at) VALUES (?1, ?2, ?3)
     ON CONFLICT (key) DO UPDATE SET data = ?2, checked_at = ?3",
    params![key, data, now_ms()],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// Wharf 记录的线上版本：应用 → （厂商项目，版本 id 用逗号连起来）。
#[derive(Debug, Clone, PartialEq)]
pub struct EdgeExpected {
  pub target: String,
  pub versions: String,
}

pub fn edge_expected(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, EdgeExpected>, ApiError>
{
  let mut stmt = c
    .prepare("SELECT app, target, versions FROM edge_expected")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get(0)?,
        EdgeExpected {
          target: r.get(1)?,
          versions: r.get(2)?,
        },
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn put_edge_expected(
  c: &Connection,
  app: &str,
  e: &EdgeExpected,
) -> Result<(), ApiError> {
  c.execute(
    "INSERT INTO edge_expected (app, target, versions, updated_at) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT (app) DO UPDATE SET target = ?2, versions = ?3, updated_at = ?4",
    params![app, e.target, e.versions, now_ms()],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub fn service_instances(
  conn: &Connection,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  let mut stmt = conn.prepare(
    "SELECT name, COALESCE(json_extract(meta, '$.instance_id'), '') FROM resources WHERE kind = 'service'"
  ).map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((format!("service/{}", r.get::<_, String>(0)?), r.get(1)?))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn versions(
  conn: &Connection,
) -> Result<std::collections::BTreeMap<String, u64>, ApiError> {
  let mut stmt = conn
    .prepare("SELECT kind, name, version FROM resources")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        format!(
          "{}/{}",
          r.get::<_, String>(0)?,
          r.get::<_, String>(1)?
        ),
        r.get::<_, i64>(2)? as u64,
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn task_version(
  conn: &Connection,
  name: &str,
) -> Result<Option<u64>, ApiError> {
  conn
    .query_row(
      "SELECT version FROM tasks WHERE name = ?1",
      [name],
      |r| r.get::<_, i64>(0).map(|v| v as u64),
    )
    .optional()
    .map_err(sql_err)
}

// AGENTS

#[derive(Debug, Clone)]
pub struct AgentRow {
  pub server: String,
  pub public_key: Option<String>,
  pub report: Option<wharf_api_types::agent::AgentReport>,
  pub last_seen: Option<i64>,
}

pub fn agents(conn: &Connection) -> Result<Vec<AgentRow>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT server, public_key, report, last_seen FROM agents",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, Option<String>>(1)?,
        r.get::<_, Option<String>>(2)?,
        r.get::<_, Option<i64>>(3)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (server, public_key, report, last_seen) =
      row.map_err(sql_err)?;
    out.push(AgentRow {
      server,
      public_key,
      report: report.and_then(|r| serde_json::from_str(&r).ok()),
      last_seen,
    });
  }
  Ok(out)
}

pub fn agent(
  conn: &Connection,
  server: &str,
) -> Result<Option<AgentRow>, ApiError> {
  let row = conn
    .query_row(
      "SELECT server, public_key, report, last_seen FROM agents WHERE server = ?1",
      params![server],
      |r| {
        Ok((
          r.get::<_, String>(0)?,
          r.get::<_, Option<String>>(1)?,
          r.get::<_, Option<String>>(2)?,
          r.get::<_, Option<i64>>(3)?,
        ))
      },
    )
    .optional()
    .map_err(sql_err)?;
  Ok(row.map(|(server, public_key, report, last_seen)| AgentRow {
    server,
    public_key,
    report: report.and_then(|r| serde_json::from_str(&r).ok()),
    last_seen,
  }))
}

// SECRETS

pub const CREDENTIALS_KEY_FILE: &str = "secrets.key";
const ENCRYPTED: &str = "enc:v1:";
const CREDENTIAL_COLUMNS: [(&str, &str); 3] = [
  ("secrets", "value"),
  ("app_accounts", "password"),
  ("accounts", "token"),
];
const ENCRYPTED_SETTINGS: &[&str] = &[
  "gate.key",
  "gate.key.prev",
  "gate.rt_key",
  "gate.revocation_seed",
  "oidc.rsa",
  "oidc.rsa.prev",
  "oidc.client_key",
  "oidc.refresh_key",
  "oidc.sub_seed",
];
const ADMIN_TOTP_COLUMNS: [&str; 2] = ["totp_secret", "totp_pending"];

pub struct CredentialsKey(ChaCha20Poly1305);

fn table_has_column(
  c: &Connection,
  table: &str,
  column: &str,
) -> bool {
  let Ok(mut stmt) =
    c.prepare(&format!("PRAGMA table_info({table})"))
  else {
    return false;
  };
  stmt
    .query_map([], |r| r.get::<_, String>(1))
    .ok()
    .is_some_and(|rows| rows.flatten().any(|name| name == column))
}

pub fn verify_snapshot_decryptable(
  c: &Connection,
  path: &Path,
) -> Result<(), ApiError> {
  let invalid = || {
    ApiError::new(
      wharf_api_types::ErrorCode::Conflict,
      "快照中的加密凭据无法用当前主密钥解密",
    )
    .with_hint("核对数据目录中的 secrets.key")
  };
  let load_key = || -> Result<CredentialsKey, ApiError> {
    let bytes = fs::read(path).map_err(|_| invalid())?;
    let bytes = bytes.as_slice().try_into().map_err(|_| invalid())?;
    Ok(CredentialsKey::new(bytes))
  };
  let has_table = |table: &str| -> Result<bool, ApiError> {
    c.query_row(
      "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
      [table],
      |r| r.get(0),
    )
    .map_err(|_| invalid())
  };
  for (table, column) in CREDENTIAL_COLUMNS {
    if !has_table(table)? {
      continue;
    }
    let row: Option<(String, String)> = c
      .query_row(
        &format!(
          "SELECT name, {column} FROM {table} WHERE instr({column}, ?1) = 1 LIMIT 1"
        ),
        [ENCRYPTED],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .map_err(|_| invalid())?;
    if let Some((name, value)) = row {
      load_key()?
        .decrypt(table, &name, &value)
        .map_err(|_| invalid())?;
    }
  }
  if has_table("settings")? {
    for key_name in ENCRYPTED_SETTINGS {
      let row: Option<String> = c
        .query_row(
          "SELECT value FROM settings WHERE key = ?1 AND instr(value, ?2) = 1 LIMIT 1",
          params![key_name, ENCRYPTED],
          |r| r.get(0),
        )
        .optional()
        .map_err(|_| invalid())?;
      if let Some(value) = row {
        load_key()?
          .decrypt("settings", key_name, &value)
          .map_err(|_| invalid())?;
      }
    }
  }
  if has_table("admin")? {
    for col in ADMIN_TOTP_COLUMNS {
      if !table_has_column(c, "admin", col) {
        continue;
      }
      let row: Option<String> = c
        .query_row(
          &format!(
            "SELECT {col} FROM admin WHERE id = 1 AND instr({col}, ?1) = 1 LIMIT 1"
          ),
          [ENCRYPTED],
          |r| r.get(0),
        )
        .optional()
        .map_err(|_| invalid())?;
      if let Some(value) = row {
        load_key()?
          .decrypt("admin", col, &value)
          .map_err(|_| invalid())?;
      }
    }
  }
  if has_table("sso_users")? {
    let row: Option<(String, String)> = c
      .query_row(
        "SELECT username, totp_secret FROM sso_users WHERE totp_secret IS NOT NULL AND instr(totp_secret, ?1) = 1 LIMIT 1",
        [ENCRYPTED],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .map_err(|_| invalid())?;
    if let Some((username, value)) = row {
      load_key()?
        .decrypt("sso_users", &username, &value)
        .map_err(|_| invalid())?;
    }
  }
  Ok(())
}

impl CredentialsKey {
  fn new(bytes: &[u8; 32]) -> Self {
    Self(ChaCha20Poly1305::new(bytes.into()))
  }

  fn load(conn: &Connection, path: &Path) -> anyhow::Result<Self> {
    use anyhow::Context;
    let read = fs::read(path);
    if let Ok(bytes) = &read
      && let Ok(bytes) = <&[u8; 32]>::try_from(bytes.as_slice())
    {
      return Ok(Self::new(bytes));
    }
    let missing = read
      .as_ref()
      .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if !missing && let Err(e) = read {
      return Err(e)
        .with_context(|| format!("读取主密钥 {}", path.display()));
    }
    for (table, column) in CREDENTIAL_COLUMNS {
      let name: Option<String> = conn
        .query_row(
          &format!(
            "SELECT name FROM {table} WHERE instr({column}, ?1) = 1 LIMIT 1"
          ),
          [ENCRYPTED],
          |r| r.get(0),
        )
        .optional()?;
      if let Some(name) = name {
        anyhow::bail!("{}", Self::decrypt_error(&name).message);
      }
    }
    for key_name in ENCRYPTED_SETTINGS {
      let found: Option<String> = conn
        .query_row(
          "SELECT key FROM settings WHERE key = ?1 AND instr(value, ?2) = 1 LIMIT 1",
          params![key_name, ENCRYPTED],
          |r| r.get(0),
        )
        .optional()?;
      if let Some(name) = found {
        anyhow::bail!("{}", Self::decrypt_error(&name).message);
      }
    }
    for col in ADMIN_TOTP_COLUMNS {
      let found: Option<String> = conn
        .query_row(
          &format!(
            "SELECT {col} FROM admin WHERE id = 1 AND instr({col}, ?1) = 1 LIMIT 1"
          ),
          [ENCRYPTED],
          |r| r.get(0),
        )
        .optional()?;
      if found.is_some() {
        anyhow::bail!("{}", Self::decrypt_error(col).message);
      }
    }
    anyhow::ensure!(
      missing,
      "主密钥文件长度不对：{}",
      path.display()
    );
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)
      .map_err(|_| anyhow::anyhow!("随机数不可用"))?;
    let mut file = OpenOptions::new()
      .create_new(true)
      .write(true)
      .mode(0o600)
      .open(path)
      .with_context(|| format!("创建主密钥 {}", path.display()))?;
    if let Err(e) =
      file.write_all(&bytes).and_then(|()| file.sync_all())
    {
      let _ = fs::remove_file(path);
      return Err(e)
        .with_context(|| format!("写入主密钥 {}", path.display()));
    }
    Ok(Self::new(&bytes))
  }

  fn decrypt_error(name: &str) -> ApiError {
    ApiError::internal(format!("主密钥不匹配，无法解密密钥 {name}"))
  }

  fn encrypt(
    &self,
    table: &str,
    name: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce)
      .map_err(|_| ApiError::internal("随机数不可用"))?;
    let aad = format!("{table}:{name}");
    let ciphertext = self
      .0
      .encrypt(
        Nonce::from_slice(&nonce),
        Payload {
          msg: value.as_bytes(),
          aad: aad.as_bytes(),
        },
      )
      .map_err(|_| {
        ApiError::internal(format!("无法加密密钥 {name}"))
      })?;
    let mut record = nonce.to_vec();
    record.extend(ciphertext);
    Ok(format!("{ENCRYPTED}{}", STANDARD.encode(record)))
  }

  fn decrypt(
    &self,
    table: &str,
    name: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    let err = || Self::decrypt_error(name);
    let bytes = STANDARD
      .decode(value.strip_prefix(ENCRYPTED).ok_or_else(err)?)
      .map_err(|_| err())?;
    let (nonce, ciphertext) =
      bytes.split_at_checked(12).ok_or_else(err)?;
    let aad = format!("{table}:{name}");
    let plaintext = self
      .0
      .decrypt(
        Nonce::from_slice(nonce),
        Payload {
          msg: ciphertext,
          aad: aad.as_bytes(),
        },
      )
      .map_err(|_| err())?;
    String::from_utf8(plaintext).map_err(|_| err())
  }

  fn decrypt_compat(
    &self,
    table: &str,
    name: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    if value.starts_with(ENCRYPTED) {
      self.decrypt(table, name, value)
    } else {
      Ok(value.to_string())
    }
  }

  fn migrate(&self, conn: &mut Connection) -> Result<bool, ApiError> {
    let tx = conn.transaction().map_err(sql_err)?;
    let mut changed = false;
    for (table, column) in CREDENTIAL_COLUMNS {
      let mut read = tx
        .prepare(&format!("SELECT name, {column} FROM {table}"))
        .map_err(sql_err)?;
      let rows = read
        .query_map([], |row| {
          Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
      let mut write = tx
        .prepare(&format!(
          "UPDATE {table} SET {column} = ?2 WHERE name = ?1"
        ))
        .map_err(sql_err)?;
      for (name, value) in rows {
        if value.starts_with(ENCRYPTED) {
          self.decrypt(table, &name, &value)?;
        } else {
          write
            .execute(params![
              name,
              self.encrypt(table, &name, &value)?
            ])
            .map_err(sql_err)?;
          changed = true;
        }
      }
    }
    for key_name in ENCRYPTED_SETTINGS {
      let value: Option<String> = tx
        .query_row(
          "SELECT value FROM settings WHERE key = ?1",
          [key_name],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      if let Some(value) = value {
        if value.starts_with(ENCRYPTED) {
          self.decrypt("settings", key_name, &value)?;
        } else {
          tx.execute(
            "UPDATE settings SET value = ?2 WHERE key = ?1",
            params![
              key_name,
              self.encrypt("settings", key_name, &value)?
            ],
          )
          .map_err(sql_err)?;
          changed = true;
        }
      }
    }
    for col in ADMIN_TOTP_COLUMNS {
      let value: Option<Option<String>> = tx
        .query_row(
          &format!("SELECT {col} FROM admin WHERE id = 1"),
          [],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      if let Some(Some(value)) = value {
        if value.starts_with(ENCRYPTED) {
          self.decrypt("admin", col, &value)?;
        } else {
          tx.execute(
            &format!("UPDATE admin SET {col} = ?1 WHERE id = 1"),
            [self.encrypt("admin", col, &value)?],
          )
          .map_err(sql_err)?;
          changed = true;
        }
      }
    }
    tx.commit().map_err(sql_err)?;
    Ok(changed)
  }

  pub fn setting(
    &self,
    conn: &Connection,
    name: &str,
  ) -> Result<Option<String>, ApiError> {
    setting(conn, name)?
      .map(|value| self.decrypt_compat("settings", name, &value))
      .transpose()
  }

  pub fn set_setting(
    &self,
    conn: &Connection,
    name: &str,
    value: Option<&str>,
  ) -> Result<(), ApiError> {
    let encrypted = value
      .map(|v| self.encrypt("settings", name, v))
      .transpose()?;
    set_setting(conn, name, encrypted.as_deref())
  }

  pub fn put_account(
    &self,
    conn: &Connection,
    mut row: AccountRow,
  ) -> Result<AccountRow, ApiError> {
    let token = self.encrypt("accounts", &row.name, &row.token)?;
    row.display_name = conn
      .query_row(
        "INSERT INTO accounts (name, kind, token, zones, warnings, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (name) DO UPDATE SET token = excluded.token,
           zones = excluded.zones, warnings = excluded.warnings, updated_at = excluded.updated_at
         WHERE accounts.kind = excluded.kind RETURNING display_name",
        params![
          row.name,
          row.kind,
          token,
          serde_json::to_string(&row.zones).map_err(json_err)?,
          serde_json::to_string(&row.warnings).map_err(json_err)?,
          row.updated_at
        ],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| {
        ApiError::invalid("同名账号已属于其他厂商，请换一个名字")
      })?;
    Ok(row)
  }

  pub fn encrypt_admin_field(
    &self,
    field: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    self.encrypt("admin", field, value)
  }

  pub fn decrypt_admin_field(
    &self,
    field: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    self.decrypt_compat("admin", field, value)
  }

  pub fn secret(
    &self,
    conn: &Connection,
    name: &str,
  ) -> Result<Option<String>, ApiError> {
    let value: Option<String> = conn
      .query_row(
        "SELECT value FROM secrets WHERE name = ?1",
        [name],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?;
    value
      .map(|value| self.decrypt("secrets", name, &value))
      .transpose()
  }

  pub fn rotate_secret(
    &self,
    conn: &Connection,
    name: &str,
    value: &str,
    now: i64,
    keep_until: Option<i64>,
    create: bool,
  ) -> Result<(), ApiError> {
    let tx = conn.unchecked_transaction().map_err(sql_err)?;
    self
      .rotate_secret_in(&tx, name, value, now, keep_until, create)?;
    tx.commit().map_err(sql_err)
  }

  pub(crate) fn rotate_secret_in(
    &self,
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    value: &str,
    now: i64,
    keep_until: Option<i64>,
    create: bool,
  ) -> Result<(), ApiError> {
    match self.secret(tx, name)? {
      None if create => {
        self.put_secret(tx, name, value, now, false)?
      }
      None => return Err(secret_not_found(name)),
      Some(old) if old != value => {
        crate::pending::egress_secret_changed(tx, name, value)?;
        let previous = keep_until
          .map(|_| self.encrypt("secrets:prev", name, &old))
          .transpose()?;
        tx.execute(
          "UPDATE secrets SET value = ?2, updated_at = ?3, prev_value = ?4,
           prev_expires_at = ?5 WHERE name = ?1",
          params![name, self.encrypt("secrets", name, value)?, now, previous, keep_until],
        ).map_err(sql_err)?;
      }
      Some(_) if keep_until.is_none() => {
        clear_secret_prev(tx, name)?;
      }
      Some(_) => {}
    }
    Ok(())
  }

  pub fn rollback_secret(
    &self,
    conn: &Connection,
    name: &str,
    now: i64,
  ) -> Result<(), ApiError> {
    let tx = conn.unchecked_transaction().map_err(sql_err)?;
    let previous: Option<String> = tx
      .query_row(
        "SELECT CASE WHEN prev_expires_at > ?2 THEN prev_value END FROM secrets WHERE name = ?1",
        params![name, now],
        |row| row.get(0),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| secret_not_found(name))?;
    clear_secret_prev(&tx, name)?;
    if let Some(previous) = previous {
      let value = self.decrypt("secrets:prev", name, &previous)?;
      crate::pending::egress_secret_changed(&tx, name, &value)?;
      self.put_secret(&tx, name, &value, now, true)?;
      return tx.commit().map_err(sql_err);
    }
    tx.commit().map_err(sql_err)?;
    Err(
      ApiError::invalid(format!(
        "密钥 {name} 没有可回退的旧值（未保留或已过期）"
      ))
      .with_hint("用 wharf secret set 重新写入需要的值"),
    )
  }

  pub fn put_secret(
    &self,
    conn: &Connection,
    name: &str,
    value: &str,
    now: i64,
    replace: bool,
  ) -> Result<(), ApiError> {
    let value = self.encrypt("secrets", name, value)?;
    conn.execute(
      "INSERT INTO secrets (name, value, updated_at) VALUES (?1, ?2, ?3)
       ON CONFLICT (name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at WHERE ?4",
      params![name, value, now, replace],
    ).map_err(sql_err)?;
    Ok(())
  }

  pub fn app_password(
    &self,
    conn: &Connection,
    name: &str,
  ) -> Result<Option<String>, ApiError> {
    let value: Option<String> = conn
      .query_row(
        "SELECT password FROM app_accounts WHERE name = ?1",
        [name],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?;
    value
      .map(|value| self.decrypt("app_accounts", name, &value))
      .transpose()
  }

  pub fn encrypt_sso_user_totp(
    &self,
    username: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    self.encrypt("sso_users", username, value)
  }

  pub fn decrypt_sso_user_totp(
    &self,
    username: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    self.decrypt("sso_users", username, value)
  }

  pub fn put_app_account(
    &self,
    conn: &Connection,
    name: &str,
    username: &str,
    password: &str,
    note: Option<&str>,
    now: i64,
  ) -> Result<(), ApiError> {
    let password = self.encrypt("app_accounts", name, password)?;
    conn.execute(
      "INSERT INTO app_accounts (name, username, password, note, updated_at) VALUES (?1, ?2, ?3, COALESCE(?4, ''), ?5)
       ON CONFLICT (name) DO UPDATE SET username = excluded.username, password = excluded.password,
       note = COALESCE(?4, app_accounts.note), updated_at = excluded.updated_at",
      params![name, username, password, note, now],
    ).map_err(sql_err)?;
    Ok(())
  }
}

pub const DEFAULT_SECRET_KEEP_DAYS: u16 = 7;

fn secret_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("密钥 {name} 不存在"))
    .suggest(format!("wharf secret set {name}"))
}

pub fn secret_fingerprint(value: &str) -> String {
  hex::encode(&Sha256::digest(value.as_bytes())[..4])
}

pub fn clear_secret_prev(
  conn: &Connection,
  name: &str,
) -> Result<bool, ApiError> {
  let changed = conn.execute(
    "UPDATE secrets SET prev_value = NULL, prev_expires_at = NULL
     WHERE name = ?1 AND (prev_value IS NOT NULL OR prev_expires_at IS NOT NULL)",
    [name],
  ).map_err(sql_err)?;
  if changed == 0 {
    conn
      .query_row(
        "SELECT 1 FROM secrets WHERE name = ?1",
        [name],
        |_| Ok(()),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| secret_not_found(name))?;
  }
  Ok(changed > 0)
}

pub fn cleanup_expired_secret_prevs(
  conn: &Connection,
  now: i64,
) -> Result<usize, ApiError> {
  conn.execute(
    "UPDATE secrets SET prev_value = NULL, prev_expires_at = NULL WHERE prev_expires_at <= ?1",
    [now],
  ).map_err(sql_err)
}

pub fn previous_secrets(
  conn: &Connection,
  key: &CredentialsKey,
  now: i64,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  let mut stmt = conn.prepare(
    "SELECT name, prev_value FROM secrets WHERE prev_value IS NOT NULL AND prev_expires_at > ?1",
  ).map_err(sql_err)?;
  let rows = stmt
    .query_map([now], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  rows
    .map(|row| {
      let (name, value) = row.map_err(sql_err)?;
      let value = key.decrypt("secrets:prev", &name, &value)?;
      Ok((name, value))
    })
    .collect()
}

pub fn secrets(
  conn: &Connection,
  key: &CredentialsKey,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  let mut stmt = conn
    .prepare("SELECT name, value FROM secrets")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  rows
    .map(|row| {
      let (name, value) = row.map_err(sql_err)?;
      let value = key.decrypt("secrets", &name, &value)?;
      Ok((name, value))
    })
    .collect()
}

pub fn service_values(
  conn: &Connection,
  key: &CredentialsKey,
  mut values: std::collections::BTreeMap<String, String>,
  account_refs: Option<&BTreeSet<String>>,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  if account_refs.is_some_and(BTreeSet::is_empty) {
    return Ok(values);
  }
  let mut stmt = conn
    .prepare("SELECT name, username, password FROM app_accounts")
    .map_err(sql_err)?;
  let mut rows = stmt.query([]).map_err(sql_err)?;
  while let Some(row) = rows.next().map_err(sql_err)? {
    let name: String = row.get(0).map_err(sql_err)?;
    let username = format!("account.{name}.username");
    if account_refs.is_none_or(|refs| refs.contains(&username)) {
      values.insert(username, row.get(1).map_err(sql_err)?);
    }
    let password = format!("account.{name}.password");
    if account_refs.is_none_or(|refs| refs.contains(&password)) {
      values.insert(
        password,
        key.decrypt(
          "app_accounts",
          &name,
          &row.get::<_, String>(2).map_err(sql_err)?,
        )?,
      );
    }
  }
  Ok(values)
}

/// 计划依赖、又不在资源版本里的输入的指纹：连通性结果、密钥、渲染要用的机器地址。
pub fn inputs_fingerprint(
  reach: &Reach,
  secrets: &std::collections::BTreeMap<String, String>,
  addresses: &crate::render::Addresses,
) -> String {
  let reach: Vec<_> = reach.iter().collect();
  crate::render::hash(
    &serde_json::json!({
      "reach": reach,
      "secrets": secrets,
      "addresses": addresses,
    })
    .to_string(),
  )
}

pub fn inputs(
  conn: &Connection,
  key: &CredentialsKey,
  account_refs: Option<&BTreeSet<String>>,
) -> Result<String, ApiError> {
  let world = crate::world::World::from_rows(all_resources(conn)?)?;
  let net =
    crate::render::Net::derive(&world.servers, &agents(conn)?);
  Ok(inputs_fingerprint(
    &reach(conn)?,
    &service_values(
      conn,
      key,
      crate::oidc::with_client_secrets(&world, &secrets(conn, key)?),
      account_refs,
    )?,
    &net.addresses(),
  ))
}

pub(crate) fn inputs_scoped(
  conn: &Connection,
  key: &CredentialsKey,
  world: &crate::world::World,
  net: &crate::render::Net,
  account_refs: Option<&BTreeSet<String>>,
  scope: &crate::plan_baseline::InputsScope,
) -> Result<String, ApiError> {
  let mut secrets =
    crate::oidc::with_client_secrets(world, &secrets(conn, key)?);
  secrets.retain(|name, _| scope.secrets.contains(name));
  let values = service_values(conn, key, secrets, account_refs)?;
  Ok(crate::plan_baseline::filter_inputs(
    &reach(conn)?,
    &values,
    net.addresses(),
    scope,
    account_refs,
  ))
}

// REACH

pub type Reach = std::collections::BTreeMap<(String, String), bool>;

/// 探测结果超过这个时间就当作不知道：网络会变，旧结果不能拿来下结论。
pub const REACH_TTL_MS: i64 = 24 * 3600 * 1000;

pub fn reach(conn: &Connection) -> Result<Reach, ApiError> {
  let mut stmt = conn
    .prepare("SELECT from_server, to_server, ok FROM reach WHERE checked_at >= ?1")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([now_ms() - REACH_TTL_MS], |r| {
      Ok((
        (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
        r.get(2)?,
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

/// 连通性探测结果和探测时间（毫秒）。
pub fn reach_rows(
  conn: &Connection,
) -> Result<Vec<(String, String, bool, i64)>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT from_server, to_server, ok, checked_at FROM reach ORDER BY from_server, to_server",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn set_reach(
  conn: &Connection,
  results: &[(String, String, bool)],
  now: i64,
) -> Result<(), ApiError> {
  for (from, to, ok) in results {
    conn
      .execute(
        "INSERT INTO reach (from_server, to_server, ok, checked_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (from_server, to_server) DO UPDATE SET ok = excluded.ok, checked_at = excluded.checked_at",
        params![from, to, ok, now],
      )
      .map_err(sql_err)?;
  }
  Ok(())
}

/// 没有就生成一个随机值存进去，返回它。
pub fn ensure_secret(
  conn: &Connection,
  key: &CredentialsKey,
  name: &str,
  now: i64,
) -> Result<String, ApiError> {
  ensure_secret_with(conn, key, name, now, random_secret)
}

fn random_secret() -> Result<String, ApiError> {
  let mut bytes = [0u8; 24];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(hex::encode(bytes))
}

fn ensure_secret_with(
  conn: &Connection,
  key: &CredentialsKey,
  name: &str,
  now: i64,
  generate: impl FnOnce() -> Result<String, ApiError>,
) -> Result<String, ApiError> {
  if let Some(value) = key.secret(conn, name)? {
    return Ok(value);
  }
  key.put_secret(conn, name, &generate()?, now, false)?;
  key
    .secret(conn, name)?
    .ok_or_else(|| ApiError::internal("密钥写入后不存在"))
}

pub fn scoped_secret_name(
  prefix: &str,
  entity: &str,
) -> Result<String, ApiError> {
  if !prefix.starts_with("WHARF_") || !prefix.ends_with('_') {
    return Err(ApiError::invalid(
      "实体密钥前缀必须以 WHARF_ 开头并以下划线结尾",
    ));
  }
  wharf_api_types::validate_name("密钥所属实体", entity)?;
  Ok(format!("{prefix}{entity}"))
}

pub fn ensure_scoped_secret(
  conn: &Connection,
  key: &CredentialsKey,
  prefix: &str,
  entity: &str,
  now: i64,
) -> Result<String, ApiError> {
  ensure_scoped_secret_with(
    conn,
    key,
    prefix,
    entity,
    now,
    random_secret,
  )
}

pub fn ensure_scoped_secret_with(
  conn: &Connection,
  key: &CredentialsKey,
  prefix: &str,
  entity: &str,
  now: i64,
  generate: impl FnOnce() -> Result<String, ApiError>,
) -> Result<String, ApiError> {
  let name = scoped_secret_name(prefix, entity)?;
  ensure_secret_with(conn, key, &name, now, generate)
}

pub fn rotate_scoped_secret(
  conn: &Connection,
  key: &CredentialsKey,
  prefix: &str,
  entity: &str,
  now: i64,
) -> Result<String, ApiError> {
  let name = scoped_secret_name(prefix, entity)?;
  let value = random_secret()?;
  key.put_secret(conn, &name, &value, now, true)?;
  Ok(value)
}

pub fn delete_scoped_secrets(
  conn: &Connection,
  prefixes: &[&str],
  entity: &str,
) -> Result<usize, ApiError> {
  prefixes.iter().try_fold(0, |count, prefix| {
    let name = scoped_secret_name(prefix, entity)?;
    let deleted = conn
      .execute("DELETE FROM secrets WHERE name = ?1", [name])
      .map_err(sql_err)?;
    Ok(count + deleted)
  })
}

// ACCOUNTS

#[derive(Clone)]
pub struct AccountRow {
  pub display_name: Option<String>,
  pub name: String,
  pub kind: String,
  pub token: String,
  pub zones: Vec<String>,
  pub warnings: Vec<String>,
  pub updated_at: i64,
}

pub fn accounts(
  conn: &Connection,
  key: &CredentialsKey,
) -> Result<Vec<AccountRow>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT name, kind, token, zones, warnings, updated_at, display_name FROM accounts ORDER BY name",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, String>(4)?,
        r.get::<_, i64>(5)?,
        r.get::<_, Option<String>>(6)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (
      name,
      kind,
      token,
      zones,
      warnings,
      updated_at,
      display_name,
    ) = row.map_err(sql_err)?;
    let token = key.decrypt_compat("accounts", &name, &token)?;
    out.push(AccountRow {
      display_name,
      name,
      kind,
      token,
      zones: serde_json::from_str(&zones).map_err(json_err)?,
      warnings: serde_json::from_str(&warnings).map_err(json_err)?,
      updated_at,
    });
  }
  Ok(out)
}

// OWNED DNS RECORDS

#[derive(
  Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize,
)]
pub struct OwnedRecord {
  pub route_id: String,
  pub hostname: String,
  pub account: String,
  pub scope: String,
  pub remote_id: String,
}

pub fn owned_records(
  conn: &Connection,
) -> Result<Vec<OwnedRecord>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT route_id, hostname, account, scope, remote_id FROM owned_records ORDER BY id",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok(OwnedRecord {
        route_id: r.get(0)?,
        hostname: r.get(1)?,
        account: r.get(2)?,
        scope: r.get(3)?,
        remote_id: r.get(4)?,
      })
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn add_owned(
  conn: &Connection,
  r: &OwnedRecord,
) -> Result<(), ApiError> {
  conn
    .execute(
      "INSERT OR REPLACE INTO owned_records (route_id, hostname, account, scope, remote_id, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
      params![r.route_id, r.hostname, r.account, r.scope, r.remote_id, now_ms()],
    )
    .map(|_| ())
    .map_err(sql_err)
}

pub fn remove_owned(
  conn: &Connection,
  account: &str,
  scope: &str,
  remote_id: &str,
) -> Result<(), ApiError> {
  conn
    .execute(
      "DELETE FROM owned_records WHERE account = ?1 AND scope = ?2 AND remote_id = ?3",
      params![account, scope, remote_id],
    )
    .map(|_| ())
    .map_err(sql_err)
}

// TOKENS

pub struct TokenRow {
  pub name: String,
  pub perms: String,
  pub expires_at: Option<i64>,
  pub allowed_from: Option<String>,
  pub services: Option<String>,
  pub max_uses: Option<u32>,
  pub used_count: u32,
  pub prev_expires_at: Option<i64>,
}

impl TokenRow {
  pub fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
    Ok(Self {
      name: r.get(0)?,
      perms: r.get(1)?,
      expires_at: r.get(2)?,
      allowed_from: r.get(3)?,
      services: r.get(4)?,
      max_uses: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u32),
      used_count: r.get::<_, Option<i64>>(6)?.unwrap_or(0).max(0)
        as u32,
      prev_expires_at: r.get(7)?,
    })
  }
}

pub fn find_token_row(
  conn: &Connection,
  hash: &str,
  now: i64,
) -> Result<Option<TokenRow>, ApiError> {
  conn
    .query_row(
      "SELECT name, scope, expires_at, allowed_from, services, max_uses, used_count, prev_expires_at \
       FROM api_tokens WHERE hash = ?1 OR (prev_hash = ?1 AND prev_expires_at > ?2)",
      params![hash, now],
      TokenRow::read,
    )
    .optional()
    .map_err(sql_err)
}

pub fn touch_token_used(
  conn: &Connection,
  name: &str,
  now: i64,
) -> Result<(), ApiError> {
  conn
    .execute(
      // 每个请求都要过这里；一分钟内用过就不再写，磁盘忙时不拖慢请求。
      "UPDATE api_tokens SET last_used_at = ?1 WHERE name = ?2 \
       AND (last_used_at IS NULL OR last_used_at < ?1 - 60000)",
      params![now, name],
    )
    .map_err(sql_err)?;
  Ok(())
}

/// 原子扣减限次令牌的可用次数；用完最后一次后立即删除令牌行。
pub fn consume_token_use(
  conn: &mut Connection,
  name: &str,
  hash: &str,
  now: i64,
) -> Result<bool, ApiError> {
  let tx = conn.transaction().map_err(sql_err)?;
  let updated = tx
    .execute(
      "UPDATE api_tokens SET used_count = used_count + 1, last_used_at = ?2 \
       WHERE name = ?1 \
         AND (hash = ?3 OR (prev_hash = ?3 AND prev_expires_at > ?2)) \
         AND max_uses IS NOT NULL \
         AND used_count < max_uses",
      params![name, now, hash],
    )
    .map_err(sql_err)?;
  if updated == 0 {
    return Ok(false);
  }
  tx.execute(
    "DELETE FROM api_tokens WHERE name = ?1 AND max_uses IS NOT NULL AND used_count >= max_uses",
    params![name],
  )
  .map_err(sql_err)?;
  tx.commit().map_err(sql_err)?;
  Ok(true)
}

/// 清理已过过渡宽限期的旧令牌哈希。
pub fn cleanup_expired_token_prevs(
  conn: &Connection,
  now: i64,
) -> Result<usize, ApiError> {
  conn
    .execute(
      "UPDATE api_tokens SET prev_hash = NULL, prev_expires_at = NULL \
       WHERE prev_expires_at IS NOT NULL AND prev_expires_at <= ?1",
      params![now],
    )
    .map_err(sql_err)
}

pub fn token_count(conn: &Connection) -> Result<i64, ApiError> {
  conn
    .query_row("SELECT COUNT(*) FROM api_tokens", [], |r| r.get(0))
    .map_err(sql_err)
}

#[derive(Debug, Clone)]
pub struct TunnelRow {
  pub account: String,
  pub scope: String,
  pub tunnel_id: String,
  /// 最近一次写到厂商那边的入口规则的哈希，空表示还没写过。
  pub config_hash: String,
}

pub fn tunnels(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, TunnelRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT gateway, account, scope, tunnel_id, config_hash FROM tunnels",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get(0)?,
        TunnelRow {
          account: r.get(1)?,
          scope: r.get(2)?,
          tunnel_id: r.get(3)?,
          config_hash: r.get(4)?,
        },
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

/// 已绑定到边缘应用的自定义域名。
#[derive(
  Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize,
)]
pub struct EdgeDomainRow {
  pub hostname: String,
  pub app: String,
  pub account: String,
  /// `worker` / `pages`
  pub kind: String,
  pub project: String,
}

pub fn edge_domains(
  c: &Connection,
) -> Result<Vec<EdgeDomainRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT hostname, app, account, kind, project FROM edge_domains ORDER BY hostname",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok(EdgeDomainRow {
        hostname: r.get(0)?,
        app: r.get(1)?,
        account: r.get(2)?,
        kind: r.get(3)?,
        project: r.get(4)?,
      })
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn put_edge_domain(
  c: &Connection,
  row: &EdgeDomainRow,
) -> Result<(), ApiError> {
  c.execute(
    "INSERT INTO edge_domains (hostname, app, account, kind, project, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
     ON CONFLICT (hostname) DO UPDATE SET app = ?2, account = ?3, kind = ?4, project = ?5",
    params![row.hostname, row.app, row.account, row.kind, row.project, now_ms()],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub fn delete_edge_domain(
  c: &Connection,
  hostname: &str,
) -> Result<(), ApiError> {
  c.execute(
    "DELETE FROM edge_domains WHERE hostname = ?1",
    params![hostname],
  )
  .map_err(sql_err)?;
  Ok(())
}

#[derive(
  Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize,
)]
pub struct EdgeRouteRow {
  pub pattern: String,
  pub app: String,
  pub account: String,
  pub project: String,
  #[serde(default)]
  pub remote_id: String,
}

pub fn edge_routes(
  c: &Connection,
) -> Result<Vec<EdgeRouteRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT pattern, app, account, project, remote_id FROM edge_routes ORDER BY pattern",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok(EdgeRouteRow {
        pattern: r.get(0)?,
        app: r.get(1)?,
        account: r.get(2)?,
        project: r.get(3)?,
        remote_id: r.get(4)?,
      })
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn put_edge_route(
  c: &Connection,
  row: &EdgeRouteRow,
) -> Result<(), ApiError> {
  c.execute(
    "INSERT INTO edge_routes (pattern, app, account, project, remote_id, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
     ON CONFLICT (pattern) DO UPDATE SET app = ?2, account = ?3, project = ?4, remote_id = ?5",
    params![
      row.pattern,
      row.app,
      row.account,
      row.project,
      row.remote_id,
      now_ms(),
    ],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub fn delete_edge_route(
  c: &Connection,
  pattern: &str,
) -> Result<(), ApiError> {
  c.execute(
    "DELETE FROM edge_routes WHERE pattern = ?1",
    params![pattern],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// 每个服务最近一次部署所在的服务器。
pub fn deployed_servers(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  Ok(
    latest_deployments(c, false)?
      .into_iter()
      .map(|(name, (server, _))| (name, server))
      .collect(),
  )
}

pub(crate) fn latest_deployments(
  c: &Connection,
  after_removal: bool,
) -> Result<std::collections::BTreeMap<String, (String, i64)>, ApiError>
{
  let mut stmt = c
    .prepare(
      "SELECT d.service, d.server, MAX(d.id) FROM deployments d
       LEFT JOIN resources r ON NOT ?1 AND r.kind = 'service' AND r.name = d.service
       WHERE (r.name IS NULL AND d.id > COALESCE(
         (SELECT CAST(value AS INTEGER) FROM settings WHERE key = 'forgotten_deployment.' || d.service), 0))
         OR d.instance_id = json_extract(r.meta, '$.instance_id')
       GROUP BY d.service",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([after_removal], |r| {
      Ok((r.get(0)?, (r.get(1)?, r.get(2)?)))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

/// 导入后第一次部署成功：记进导入记录，清掉服务上的待办导入，之后部署不再接管。
pub fn finish_import(
  tx: &rusqlite::Transaction<'_>,
  service: &str,
  server: &str,
  adopt: &AdoptSpec,
  retired: &[String],
) -> Result<(), ApiError> {
  tx.execute(
    "INSERT OR REPLACE INTO imports (service, server, project, containers, retired, done_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    params![
      service,
      server,
      adopt.project,
      serde_json::to_string(&adopt.containers).map_err(json_err)?,
      serde_json::to_string(retired).map_err(json_err)?,
      now_ms()
    ],
  )
  .map_err(sql_err)?;
  tx.execute(
    "UPDATE resources SET meta = json_remove(meta, '$.import'), version = version + 1
     WHERE kind = 'service' AND name = ?1",
    params![service],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub fn imports(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, ImportRecord>, ApiError>
{
  let mut stmt = c
    .prepare("SELECT service, server, project, containers, retired, done_at FROM imports")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      let list = |s: Option<String>| -> Vec<String> {
        s.and_then(|s| serde_json::from_str(&s).ok())
          .unwrap_or_default()
      };
      Ok((
        r.get::<_, String>(0)?,
        ImportRecord {
          server: r.get(1)?,
          project: r.get(2)?,
          containers: list(r.get(3)?),
          retired: list(r.get(4)?),
          done_at: r.get::<_, Option<i64>>(5)?.map(to_time),
        },
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

/// 每个服务最近一次成功部署的哈希和时间。
pub fn applied(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, Applied>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT service, hash, created_at, images, commit_sha, json_extract(spec, '$.source.build.git.repo') || '#' || json_extract(spec, '$.source.build.git.ref'), spec, compose FROM deployments
       WHERE id IN (
         SELECT MAX(d.id) FROM deployments d JOIN resources r
           ON r.kind = 'service' AND r.name = d.service AND d.instance_id = json_extract(r.meta, '$.instance_id')
         GROUP BY d.service
       )",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      let images: Vec<wharf_api_types::agent::ImageInfo> =
        serde_json::from_str(&r.get::<_, String>(3)?)
          .unwrap_or_default();
      Ok((
        r.get::<_, String>(0)?,
        Applied {
          hash: r.get(1)?,
          at: to_time(r.get(2)?),
          // 和 image、image_id 一样只看第一个镜像；取别的镜像的 digest 会把它钉到第一个镜像上。
          digest: images
            .first()
            .and_then(|i| i.digest.as_deref()?.split_once('@'))
            .map(|(_, d)| d.to_string()),
          image: images.first().map(|i| i.image.clone()),
          image_id: images
            .first()
            .map(|i| i.id.clone())
            .filter(|i| !i.is_empty()),
          digests: images
            .iter()
            .filter_map(|i| {
              let (_, d) = i.digest.as_deref()?.split_once('@')?;
              Some((i.image.clone(), d.to_string()))
            })
            .collect(),
          image_ids: images
            .iter()
            .filter(|i| !i.id.is_empty())
            .map(|i| (i.image.clone(), i.id.clone()))
            .collect(),
          commit: r.get(4)?,
          git: r.get(5)?,
          spec: r
            .get::<_, Option<String>>(6)?
            .and_then(|s| serde_json::from_str(&s).ok()),
          compose: r.get(7)?,
        },
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub(crate) fn mark_deployment_started(
  c: &Connection,
  service: &str,
  server: &str,
  instance_id: &str,
  hash: &str,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE deployments SET started = 1
     WHERE id = (SELECT MAX(id) FROM deployments WHERE service = ?1 AND instance_id = ?2)
       AND server = ?3 AND hash = ?4",
    params![service, instance_id, server, hash],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub fn service_notes(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, String>, ApiError> {
  let mut stmt = c
    .prepare("SELECT service, note FROM service_notes")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

/// 写入或清空（空字符串）服务备注。
pub fn set_service_note(
  c: &Connection,
  service: &str,
  note: &str,
) -> Result<(), ApiError> {
  if note.is_empty() {
    c.execute("DELETE FROM service_notes WHERE service = ?1", params![service])
  } else {
    c.execute(
      "INSERT INTO service_notes (service, note, updated_at) VALUES (?1, ?2, ?3)
       ON CONFLICT (service) DO UPDATE SET note = excluded.note, updated_at = excluded.updated_at",
      params![service, note, Utc::now().timestamp_millis()],
    )
  }
  .map_err(sql_err)?;
  Ok(())
}

pub fn service_ops(
  c: &Connection,
) -> Result<std::collections::BTreeMap<String, LastOp>, ApiError> {
  let mut stmt = c
    .prepare("SELECT service, action, run_id, status, at, error FROM service_ops")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      let status = match r.get::<_, String>(3)?.as_str() {
        "running" => OpStatus::Running,
        "succeeded" => OpStatus::Succeeded,
        _ => OpStatus::Failed,
      };
      Ok((
        r.get::<_, String>(0)?,
        LastOp {
          action: r.get(1)?,
          run_id: r.get(2)?,
          status,
          at: to_time(r.get(4)?),
          error: r.get(5)?,
        },
      ))
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub fn set_service_op(
  c: &Connection,
  service: &str,
  op: &LastOp,
) -> Result<(), ApiError> {
  let status = match op.status {
    OpStatus::Running => "running",
    OpStatus::Succeeded => "succeeded",
    OpStatus::Failed => "failed",
  };
  c.execute(
    "INSERT OR REPLACE INTO service_ops (service, action, run_id, status, at, error)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    params![service, op.action, op.run_id, status, op.at.timestamp_millis(), op.error],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// 控制面重启时执行中的操作都断了。
pub fn interrupt_service_ops(c: &Connection) -> Result<(), ApiError> {
  c.execute(
    "UPDATE service_ops SET status = 'failed', error = '控制面重启，执行中断' WHERE status = 'running'",
    [],
  )
  .map_err(sql_err)?;
  Ok(())
}

#[cfg(test)]
mod tests {
  #[test]
  fn migration_moves_pending_deletes_into_pending_steps() {
    let c = Connection::open_in_memory().unwrap();
    for sql in MIGRATIONS
      .iter()
      .take_while(|&&sql| sql != PENDING_STEPS_MIGRATION)
    {
      c.execute_batch(sql).unwrap();
    }
    c.execute_batch("INSERT INTO pending_deletes VALUES ('notes', 's1', 'svc_old', 1, 1, 1);
      INSERT INTO deployments (service,server,run_id,hash,compose,images,created_at)
      VALUES ('notes','s1','r1','v1','','[]',1);").unwrap();
    c.execute_batch(PENDING_STEPS_MIGRATION).unwrap();
    assert!(c.prepare("SELECT * FROM pending_deletes").is_err());
    let pending = crate::pending::load(&c).unwrap();
    let deletion = &pending.service_deletes[0];
    assert_eq!(deletion.instance_id, "svc_old");
    assert!(deletion.purge_data && deletion.has_relative_mounts);
    assert!(
      c.query_row("SELECT started FROM deployments", [], |r| r
        .get::<_, bool>(0))
        .unwrap()
    );
  }

  #[test]
  fn instance_id_migration_splits_pre_and_post_recreate_deployments()
  {
    let c = Connection::open_in_memory().unwrap();
    for sql in MIGRATIONS
      .iter()
      .take_while(|&&sql| sql != SERVICE_INSTANCE_ID_MIGRATION)
    {
      c.execute_batch(sql).unwrap();
    }
    c.execute_batch("INSERT INTO resources (kind, name, spec, version, created_at, updated_at)
      VALUES ('service', 'reader', '{}', 1, 2000, 2000);
      INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at)
      VALUES ('reader', 's1', 'r1', 'new', '', '[]', 2500), ('reader', 's2', 'r2', 'old', '', '[]', 1000);").unwrap();
    c.execute_batch(SERVICE_INSTANCE_ID_MIGRATION).unwrap();
    let instance = &service_instances(&c).unwrap()["service/reader"];
    assert!(instance.starts_with("svc_"));
    for (hash, expected) in
      [("new", Some(instance.clone())), ("old", None)]
    {
      let actual: Option<String> = c
        .query_row(
          "SELECT instance_id FROM deployments WHERE hash = ?1",
          [hash],
          |r| r.get(0),
        )
        .unwrap();
      assert_eq!(actual, expected);
    }
    assert_eq!(deployed_servers(&c).unwrap()["reader"], "s1");
    assert_eq!(applied(&c).unwrap()["reader"].hash, "new");
  }

  #[test]
  fn commit_migration() {
    let c = Connection::open_in_memory().unwrap();
    let git = |r: &str| {
      format!(
        r#"{{"source":{{"build":{{"git":{{"repo":"https://g/x","ref":"{r}"}}}}}}}}"#
      )
    };
    c.execute_batch(
      "CREATE TABLE resources (kind TEXT, name TEXT, spec TEXT, meta TEXT NOT NULL DEFAULT '{}');
       CREATE TABLE deployments (id INTEGER, service TEXT, spec TEXT, commit_sha TEXT);
       CREATE TABLE plans (status TEXT);",
    )
    .unwrap();
    for (name, now, deployed, commit) in [
      ("same", "main", "main", Some("c1")),
      ("moved", "dev", "main", Some("c2")),
      ("unknown", "main", "main", None),
    ] {
      c.execute("INSERT INTO resources (kind, name, spec) VALUES ('service', ?1, ?2)", params![name, git(now)]).unwrap();
      c.execute(
        "INSERT INTO deployments VALUES (1, ?1, ?2, ?3)",
        params![name, git(deployed), commit],
      )
      .unwrap();
    }
    c.execute_batch(COMMIT_MIGRATION).unwrap();
    let meta: Vec<String> = c
      .prepare("SELECT meta FROM resources ORDER BY name")
      .unwrap()
      .query_map([], |r| r.get(0))
      .unwrap()
      .map(Result::unwrap)
      .collect();
    assert_eq!(meta, ["{}", r#"{"commit":"c1"}"#, "{}"]);
  }

  #[test]
  fn pins_migration() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
      r#"CREATE TABLE resources (kind TEXT, name TEXT, spec TEXT, meta TEXT NOT NULL DEFAULT '{}');
       CREATE TABLE deployments (id INTEGER, service TEXT, images TEXT);
       CREATE TABLE plans (status TEXT);
       INSERT INTO resources VALUES
         ('service', 'web', '{"source":{"image":"nginx:1"}}', '{"host_ports":{"http":20000}}'),
         ('service', 'old', '{"source":{"image":"x:latest"}}', '{}'),
         ('service', 'blog', '{"source":{"compose":{"content":"x"}}}', '{}');
       INSERT INTO deployments VALUES
         (1, 'web', '[{"image":"nginx:1","id":"sha256:i1","digest":"nginx@sha256:aa"}]'),
         (2, 'web', '[{"image":"nginx:1","id":"sha256:i2","digest":"docker.io/library/nginx@sha256:bb"}]'),
         (3, 'old', '[{"image":"x:latest","id":"sha256:i3"}]'),
         (4, 'blog', '[{"image":"y","id":"sha256:i4","digest":"y@sha256:cc"}]');"#,
    )
    .unwrap();
    c.execute_batch(PINS_MIGRATION).unwrap();
    let meta: Vec<String> = c
      .prepare("SELECT meta FROM resources ORDER BY name")
      .unwrap()
      .query_map([], |r| r.get(0))
      .unwrap()
      .map(Result::unwrap)
      .collect();
    assert_eq!(
      meta,
      [
        "{}",
        "{}",
        r#"{"host_ports":{"http":20000},"pins":{"nginx:1":"sha256:bb"}}"#
      ]
    );
  }
  #[test]
  fn compose_pins_migration() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
      r#"CREATE TABLE resources (kind TEXT, name TEXT, spec TEXT, meta TEXT);
       CREATE TABLE deployments (id INTEGER PRIMARY KEY, service TEXT, images TEXT);
       CREATE TABLE plans (status TEXT);
       INSERT INTO resources VALUES
         ('service', 'halo', '{"source":{"compose":{"content":"x"}}}', '{}'),
         ('service', 'local', '{"source":{"compose":{"content":"x"}}}', NULL);
       INSERT INTO deployments (service, images) VALUES
         ('halo', '[{"image":"db:8","id":"i","digest":"db@sha256:aa"},{"image":"app:2","id":"j","digest":"app@sha256:bb"},{"image":"wharf-build/x","id":"k"}]'),
         ('local', '[{"image":"wharf-build/x","id":"k"}]');"#,
    )
    .unwrap();
    c.execute_batch(COMPOSE_PINS_MIGRATION).unwrap();
    let meta = |n: &str| -> Option<String> {
      c.query_row(
        "SELECT meta FROM resources WHERE name=?1",
        [n],
        |r| r.get(0),
      )
      .unwrap()
    };
    assert_eq!(
      meta("halo").as_deref(),
      Some(r#"{"pins":{"db:8":"sha256:aa","app:2":"sha256:bb"}}"#)
    );
    assert_eq!(meta("local"), None);
  }

  #[test]
  fn edge_domains_migration() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
      r#"CREATE TABLE resources (kind TEXT, name TEXT, spec TEXT, meta TEXT NOT NULL DEFAULT '{}');
       CREATE TABLE owned_records (route_id TEXT, hostname TEXT);
       CREATE TABLE plans (status TEXT);
       INSERT INTO resources VALUES
         ('edge', 'site', '{"account":"cf","kind":"pages"}', '{}'),
         ('edge', 'idle', '{"account":"cf","kind":"worker"}', '{}'),
         ('service', 'web', '{"server":"a"}', '{}'),
         ('route', 'b.example.com', '{"hostname":"b.example.com","service":"site"}', '{"id":"rt_b"}'),
         ('route', 'a.example.com', '{"hostname":"a.example.com","service":"site"}', '{"id":"rt_a"}'),
         ('route', 'w.example.com', '{"hostname":"w.example.com","service":"web"}', '{"id":"rt_w"}');
       INSERT INTO owned_records VALUES ('rt_a', 'a.example.com'), ('rt_w', 'w.example.com');"#,
    )
    .unwrap();
    c.execute_batch(EDGE_DOMAINS_MIGRATION).unwrap();
    let get = |sql: &str| -> Vec<String> {
      c.prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };
    assert_eq!(
      get(
        "SELECT spec FROM resources WHERE kind = 'edge' ORDER BY name"
      ),
      [
        r#"{"account":"cf","kind":"worker"}"#,
        r#"{"account":"cf","kind":"pages","domains":["a.example.com","b.example.com"]}"#,
      ]
    );
    assert_eq!(
      get("SELECT name FROM resources WHERE kind = 'route'"),
      ["w.example.com"]
    );
    assert_eq!(
      get("SELECT route_id FROM owned_records ORDER BY hostname"),
      ["edge:a.example.com", "rt_w"]
    );
  }

  #[test]
  fn adopt_migration() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
      r#"CREATE TABLE resources (kind TEXT, name TEXT, spec TEXT, meta TEXT NOT NULL DEFAULT '{}');
       CREATE TABLE deployments (service TEXT, spec TEXT, created_at INTEGER);
       CREATE TABLE plans (status TEXT);
       INSERT INTO resources (kind, name, spec) VALUES
         ('service', 'done', '{"server":"a","adopt":{"containers":["done"]}}'),
         ('service', 'todo', '{"server":"a","adopt":{"project":"blog"}}'),
         ('service', 'plain', '{"server":"a"}');
       INSERT INTO deployments VALUES ('done', '{"server":"a","adopt":{"containers":["done"]}}', 5);"#,
    )
    .unwrap();
    c.execute_batch(ADOPT_MIGRATION).unwrap();
    let rows: Vec<(String, String, String)> = c
      .prepare("SELECT name, spec, meta FROM resources ORDER BY name")
      .unwrap()
      .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
      .unwrap()
      .map(Result::unwrap)
      .collect();
    let meta =
      |n: &str| rows.iter().find(|r| r.0 == n).unwrap().2.clone();
    assert!(rows.iter().all(|r| !r.1.contains("adopt")));
    assert_eq!(meta("done"), "{}");
    assert_eq!(meta("todo"), r#"{"import":{"project":"blog"}}"#);
    let imports = imports(&c).unwrap();
    assert_eq!(imports.keys().collect::<Vec<_>>(), ["done"]);
    assert_eq!(imports["done"].containers, ["done"]);
    assert!(imports["done"].done_at.is_some());
    let spec: String = c
      .query_row("SELECT spec FROM deployments", [], |r| r.get(0))
      .unwrap();
    assert!(!spec.contains("adopt"));
  }

  #[test]
  fn ports_migration() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
      "CREATE TABLE resources (kind TEXT, name TEXT, spec TEXT);
       CREATE TABLE deployments (spec TEXT);
       CREATE TABLE plans (status TEXT);
       INSERT INTO plans VALUES ('pending'), ('applied');",
    )
    .unwrap();
    let old = [
      r#"{"server":"a","source":{"compose":{"content":"x"}},"ports":[{"name":"http","port":41773}]}"#,
      r#"{"server":"a","source":{"image":"nginx"},"ports":[{"name":"http","port":80,"host_port":20080},{"name":"admin","port":81}]}"#,
      r#"{"server":"a","source":{"image":"nginx"}}"#,
    ];
    for spec in old {
      c.execute(
        "INSERT INTO resources VALUES ('service', 'x', ?1)",
        [spec],
      )
      .unwrap();
      c.execute("INSERT INTO deployments VALUES (?1)", [spec])
        .unwrap();
    }
    c.execute("INSERT INTO deployments VALUES (NULL)", [])
      .unwrap();
    c.execute_batch(PORTS_MIGRATION).unwrap();
    for table in ["resources", "deployments"] {
      let specs: Vec<Option<String>> = c
        .prepare(&format!("SELECT spec FROM {table} ORDER BY rowid"))
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
      let ports = |i: usize| {
        let v: serde_json::Value =
          serde_json::from_str(specs[i].as_deref().unwrap()).unwrap();
        v["ports"].clone()
      };
      assert_eq!(
        ports(0),
        serde_json::json!([{"name": "http", "host": 41773}])
      );
      assert_eq!(
        ports(1),
        serde_json::json!([
          {"name": "http", "container": 80, "host": 20080},
          {"name": "admin", "container": 81}
        ])
      );
      assert!(ports(2).is_null());
      // 转换后能按新格式读出来。
      for spec in specs.iter().flatten() {
        serde_json::from_str::<wharf_api_types::spec::ServiceSpec>(
          spec,
        )
        .unwrap();
      }
    }
    let plans: i64 = c
      .query_row("SELECT COUNT(*) FROM plans", [], |r| r.get(0))
      .unwrap();
    assert_eq!(plans, 1);
  }

  use super::*;

  #[tokio::test]
  async fn plan_inputs_ignore_unreferenced_app_account_fields() {
    Db::memory()
      .call_credentials(|c, key| {
        let refs =
          BTreeSet::from(["account.used.username".to_string()]);
        let put = |name, user, pass| {
          key.put_app_account(c, name, user, pass, None, 0)
        };
        put("used", "fixture-user", "old")?;
        put("unused", "fixture-user", "old")?;
        let before = inputs(c, key, Some(&refs))?;
        put("unused", "other-user", "new")?;
        put("used", "fixture-user", "new")?;
        assert_eq!(before, inputs(c, key, Some(&refs))?);
        put("used", "other-user", "new")?;
        assert_ne!(before, inputs(c, key, Some(&refs))?);
        Ok(())
      })
      .await
      .unwrap();
  }

  #[test]
  fn credentials_round_trip_and_reject_tampering() {
    let key = CredentialsKey::new(&[5; 32]);
    let stored =
      key.encrypt("secrets", "example", "fixture-value").unwrap();
    assert_eq!(
      key.decrypt("secrets", "example", &stored).unwrap(),
      "fixture-value"
    );
    let mut raw = STANDARD
      .decode(stored.strip_prefix(ENCRYPTED).unwrap())
      .unwrap();
    *raw.last_mut().unwrap() ^= 1;
    let tampered = format!("{ENCRYPTED}{}", STANDARD.encode(raw));
    assert!(key.decrypt("secrets", "example", &tampered).is_err());
  }

  #[tokio::test]
  async fn credential_migration_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wharf.db");
    let db = Db::open(&path).unwrap();
    db.call(|c| {
      c.execute_batch(
        "INSERT INTO secrets (name, value, updated_at) VALUES ('example', 'fixture-secret', 0);
       INSERT INTO app_accounts (name, username, password, updated_at)
       VALUES ('example', 'fixture-user', 'fixture-value', 0);",
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
    drop(db);
    let read = |c: &mut Connection| {
      c.query_row(
        "SELECT value, password FROM secrets, app_accounts WHERE secrets.name = app_accounts.name",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
      ).map_err(sql_err)
    };
    let db = Db::open(&path).unwrap();
    let first = db.call(read).await.unwrap();
    assert!(
      first.0.starts_with(ENCRYPTED)
        && first.1.starts_with(ENCRYPTED)
    );
    drop(db);
    let db = Db::open(&path).unwrap();
    assert_eq!(db.call(read).await.unwrap(), first);
    db.call_credentials(|c, key| {
      assert_eq!(
        key.secret(c, "example")?.as_deref(),
        Some("fixture-secret")
      );
      assert_eq!(
        key.app_password(c, "example")?.as_deref(),
        Some("fixture-value")
      );
      Ok(())
    })
    .await
    .unwrap();
  }
  use serde_json::json;

  #[tokio::test]
  async fn upsert_bumps_version() {
    let db = Db::memory();
    let w = Write::Upsert {
      kind: "service".into(),
      name: "a".into(),
      spec: json!({"x": 1}),
      meta: json!({}),
    };
    let w2 = w.clone();
    db.call(move |c| {
      apply_write(c, &w)?;
      apply_write(c, &w2)
    })
    .await
    .unwrap();
    let v = db.call(|c| versions(c)).await.unwrap();
    assert_eq!(v["service/a"], 2);
  }

  #[tokio::test]
  async fn checkpoint_truncate_truncates_wal_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wharf.db");
    let db = Db::open(&path).unwrap();
    db.call(|c| set_setting(c, "probe", Some("value")))
      .await
      .unwrap();
    db.checkpoint_truncate().await.unwrap();
    let wal = dir.path().join("wharf.db-wal");
    if wal.exists() {
      assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    }
  }

  #[tokio::test]
  async fn delete_service_clears_pack_origin_setting() {
    let db = Db::memory();
    db.call(|c| {
      apply_write(
        c,
        &Write::Upsert {
          kind: "service".into(),
          name: "app".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      set_setting(
        c,
        "pack.origin.app",
        Some(r#"{"server":"s1","path":"/opt/app"}"#),
      )?;
      apply_write(
        c,
        &Write::Delete {
          kind: "service".into(),
          name: "app".into(),
        },
      )?;
      assert!(setting(c, "pack.origin.app")?.is_none());
      Ok(())
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn static_encryption_covers_all_targets_and_skips_fenced_migrate()
   {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wharf.db");
    let key_path = dir.path().join(CREDENTIALS_KEY_FILE);
    let db = Db::open(&path).unwrap();
    db.call(|c| {
      c.execute_batch(
        "INSERT INTO accounts (name, kind, token, zones, warnings, updated_at)
         VALUES ('cf', 'cloudflare', 'fixture-cf-token', '[\"example.test\"]', '[]', 0);
         INSERT INTO admin (id, username, password_hash, created_at, totp_secret, totp_pending)
         VALUES (1, 'admin', 'hash', 0, 'MZXW6', 'JBSWY3DP');",
      )
      .map_err(sql_err)?;
      set_setting(c, "gate.key", Some(&"11".repeat(32)))?;
      set_setting(c, "oidc.rsa", Some("deadbeef"))?;
      set_setting(c, "core_move.fence", Some("move-1"))?;
      Ok(())
    })
    .await
    .unwrap();
    drop(db);

    // 冻结态重启必须跳过 migrate（不改写明文），但读接口仍可兼容读取。
    let db = Db::open(&path).unwrap();
    db.call_credentials(|c, key| {
      let raw_token: String = c
        .query_row(
          "SELECT token FROM accounts WHERE name = 'cf'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(raw_token, "fixture-cf-token");
      assert_eq!(
        setting(c, "gate.key")?.as_deref(),
        Some("11".repeat(32).as_str())
      );
      assert_eq!(accounts(c, key)?[0].token, "fixture-cf-token");
      assert_eq!(
        key.setting(c, "oidc.rsa")?.as_deref(),
        Some("deadbeef")
      );
      let raw_totp: String = c
        .query_row(
          "SELECT totp_secret FROM admin WHERE id = 1",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(raw_totp, "MZXW6");
      assert_eq!(
        key.decrypt_admin_field("totp_secret", &raw_totp)?,
        "MZXW6"
      );
      set_setting(c, "core_move.fence", None)?;
      Ok(())
    })
    .await
    .unwrap();

    // 解冻后补跑 migrate_credentials，全部目标转为密文且快照解密校验生效。
    assert!(db.migrate_credentials().await.unwrap());
    let wrong_key = dir.path().join("wrong.key");
    std::fs::write(&wrong_key, [9u8; 32]).unwrap();
    db.call_credentials(move |c, key| {
      let raw_token: String = c
        .query_row(
          "SELECT token FROM accounts WHERE name = 'cf'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert!(raw_token.starts_with(ENCRYPTED));
      assert_eq!(accounts(c, key)?[0].token, "fixture-cf-token");
      assert!(
        setting(c, "gate.key")?.unwrap().starts_with(ENCRYPTED)
      );
      assert!(
        setting(c, "oidc.rsa")?.unwrap().starts_with(ENCRYPTED)
      );
      assert_eq!(
        key.setting(c, "gate.key")?.as_deref(),
        Some("11".repeat(32).as_str())
      );
      assert_eq!(
        key.setting(c, "oidc.rsa")?.as_deref(),
        Some("deadbeef")
      );
      let (s_raw, p_raw): (String, String) = c
        .query_row(
          "SELECT totp_secret, totp_pending FROM admin WHERE id = 1",
          [],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql_err)?;
      assert!(
        s_raw.starts_with(ENCRYPTED) && p_raw.starts_with(ENCRYPTED)
      );
      assert_eq!(
        key.decrypt_admin_field("totp_secret", &s_raw)?,
        "MZXW6"
      );
      assert_eq!(
        key.decrypt_admin_field("totp_pending", &p_raw)?,
        "JBSWY3DP"
      );
      verify_snapshot_decryptable(c, &key_path)?;
      assert!(verify_snapshot_decryptable(c, &wrong_key).is_err());
      Ok(())
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn delete_service_cleans_auxiliary_tables_and_point_queries_match()
   {
    let db = Db::memory();
    db.call(|c| {
      apply_write(
        c,
        &Write::Upsert {
          kind: "service".into(),
          name: "app".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      c.execute(
        "INSERT INTO service_notes (service, note, updated_at) VALUES ('app', 'n', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO service_ops (service, action, run_id, status, at) VALUES ('app', 'deploy', 'r1', 'succeeded', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO imports (service, server) VALUES ('app', 's1')",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO cleanups (service, server, due_at) VALUES ('app', 's1', 1)",
        [],
      )
      .map_err(sql_err)?;
      set_setting(c, "autoupdate.failed.app", Some("sha256:abc"))?;
      c.execute(
        "INSERT INTO agents (server, public_key, last_seen) VALUES ('s1', 'pk1', 10), ('s2', 'pk2', 20)",
        [],
      )
      .map_err(sql_err)?;
      let vers = versions(c)?;
      assert_eq!(vers.get("service/app"), Some(&1));
      let a1 = agent(c, "s1")?.unwrap();
      assert_eq!(a1.public_key.as_deref(), Some("pk1"));
      assert!(agent(c, "missing")?.is_none());

      apply_write(
        c,
        &Write::Delete {
          kind: "service".into(),
          name: "app".into(),
        },
      )?;
      for table in ["service_notes", "service_ops", "imports", "cleanups"] {
        let count: i64 = c
          .query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE service = 'app'"),
            [],
            |r| r.get(0),
          )
          .map_err(sql_err)?;
        assert_eq!(count, 0, "{table} 应已清理");
      }
      assert!(setting(c, "autoupdate.failed.app")?.is_none());
      Ok(())
    })
    .await
    .unwrap();
  }
}
