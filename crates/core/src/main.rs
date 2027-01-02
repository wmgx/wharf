//! wharf-core：控制面。API、plan/apply、agent 连接，数据在一个 SQLite 文件里。

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::Context;
use clap::Parser;
use ed25519_dalek::SigningKey;

mod access_logs;
mod acme_dns;
mod adopt_data;
mod agent_upgrade;
mod alert_context;
mod alerts;
mod api;
mod app_accounts;
mod apply;
mod apt;
mod armed_apply;
mod audit;
mod auth;
mod auto_ban;
mod auto_update;
mod backup;
mod backup_move;
mod baseline;
mod brief;
mod build;
mod bundle;
mod caddy_validate;
mod capacity;
mod catalog;
mod cert;
mod cert_board;
mod cert_status;
mod cli_dist;
mod cli_tunnel;
mod clock;
mod cloud;
mod cloud_firewall;
mod cloudflare_ips;
mod compose_env;
mod config_api;
mod config_diff;
mod connect;
mod core_backup;
mod core_export;
mod core_move;
mod core_node;
mod core_rekey;
mod core_restore;
mod core_status;
mod crash_guard;
mod cron;
mod data;
mod data_cleanup;
mod data_sync_api;
mod db;
mod db_maint;
mod db_snapshot;
mod deadman;
mod dependent_confirm;
mod deploy_hook;
mod device_auth;
mod disk;
mod disk_forecast;
mod dns_check;
#[cfg(test)]
mod dns_decouple_tests;
mod dns_records;
mod docker_proxy;
mod docker_run;
mod doctor;
mod doctor_diagnose;
mod edge;
mod edge_api;
mod edge_plan;
mod edge_quota;
mod edge_sync;
mod edge_tail;
mod egress;
mod entry_protection;
mod error_hints;
mod events;
mod exec_stream;
mod exposure;
mod external_checks;
mod external_status;
mod failover;
mod favicon;
mod files_api;
mod force_remove;
mod gate;
mod gateway_probe;
mod heal;
mod host_access;
mod host_dir;
mod host_units;
mod http_stats;
mod hub;
mod import;
mod import_api;
mod ip_acl;
mod jobs;
mod join;
mod key_rotation;
mod knowledge;
mod link;
mod link_cert;
mod lint;
mod lint_report;
mod live_limits;
mod lockout;
mod locks;
mod log_redact;
mod log_search;
mod login;
mod logs_stream;
mod mem_forecast;
mod metrics;
mod migrate;
mod missing_refs;
mod monitor;
mod multi_logs;
mod named_networks;
mod net_conflict;
mod net_probe;
mod network;
mod notes;
mod notify;
mod notify_keys;
mod notify_targets;
mod oidc;
mod oom;
mod passkey;
mod pending;
mod ping;
mod pins;
mod plan_baseline;
mod plan_preflight;
mod planner;
mod probe;
mod project_files;
mod prometheus;
mod protection;
mod prune;
mod public_ip_follow;
mod public_services;
mod quality;
mod rdap;
mod recipes;
mod redact;
mod refs;
mod registry_creds;
mod render;
mod report;
mod report_guard;
mod resource_top;
mod rollback;
mod route_explain;
mod rules;
mod run_logs;
mod schedule;
mod scope_filter;
mod secret_import;
mod secret_leak;
mod secret_policy;
#[cfg(test)]
mod secret_policy_tests;
mod secret_restrictions;
mod security_receipt;
mod server_images;
mod server_lifecycle;
mod server_ports;
mod service_actions;
mod service_container;
mod service_debug;
mod service_defaults;
mod service_exec;
mod service_inspect;
mod service_links;
mod service_monitor;
mod service_render;
mod sessions;
mod share;
mod shared_volumes;
mod shell;
mod snapshot;
mod source_trust;
mod ssh_login;
mod sso_keys;
mod sso_login;
mod sso_users;
mod state;
mod status;
mod summary;
mod syntax_check;
mod tailnet_ips;
mod tailnet_probe;
mod tailscale;
mod task_runtimes;
mod tasks;
mod terminal;
mod timeline;
mod token_explain;
mod token_scope;
mod tokens;
mod totp;
mod traffic;
mod tunnel;
mod undo;
mod updates;
mod upgrade_guard;
mod uploads;
mod uptime;
mod variables;
mod vendor_checks;
mod verify;
mod views;
mod wait_for;
mod waste;
mod web;
mod workload_egress;
mod world;

#[derive(Parser)]
#[command(name = "wharf-core", version, about = "Wharf 控制面")]
struct Cli {
  #[arg(long, env = "WHARF_LISTEN", default_value = "0.0.0.0:7700")]
  listen: SocketAddr,
  /// 数据目录：数据库、控制面密钥、首次启动生成的管理员 token。
  #[arg(long, env = "WHARF_DATA_DIR", default_value = "./data")]
  data_dir: PathBuf,
  /// agent 连接控制面用的地址，例如 `http://100.x.y.z:7700`。
  /// 不设置时用 CLI 请求里的 Host。
  #[arg(long, env = "WHARF_PUBLIC_URL")]
  public_url: Option<String>,
  /// `wharf server add` 给出的 docker 命令里用的 agent 镜像。
  #[arg(
    long,
    env = "WHARF_AGENT_IMAGE",
    default_value = "ghcr.io/wmgx/wharf-agent:latest"
  )]
  agent_image: String,
  /// 控制面前置自建反代的可信 IP 或 CIDR，逗号分隔。
  #[arg(long, env = "WHARF_TRUSTED_PROXIES", value_delimiter = ',')]
  trusted_proxies: Vec<String>,
  #[command(subcommand)]
  command: Option<Command>,
  #[arg(long, env = "WHARF_SAFE_MODE", value_parser = clap::builder::BoolishValueParser::new())]
  safe_mode: bool,
}

#[derive(clap::Subcommand)]
enum Command {
  /// 从异地仓库或离线加密灾备包恢复控制面。
  Restore(core_restore::Args),
  /// 控制面已停止时查看或恢复本机数据库热快照。
  #[command(subcommand)]
  Snapshot(db_snapshot::OfflineCommand),
  /// 重置页面登录的管理员密码：`docker exec -it wharf-core wharf-core reset-password`。
  ResetPassword {
    /// 同时改账号名。不给时沿用现在的账号（没有账号时用 admin）。
    #[arg(long)]
    username: Option<String>,
  },
}

fn load_or_create_key(
  path: &std::path::Path,
) -> anyhow::Result<SigningKey> {
  use std::{io::Write, os::unix::fs::OpenOptionsExt};
  if let Ok(text) = std::fs::read_to_string(path) {
    let seed: [u8; 32] = hex::decode(text.trim())
      .ok()
      .and_then(|b| b.try_into().ok())
      .with_context(|| format!("{} 格式不对", path.display()))?;
    return Ok(SigningKey::from_bytes(&seed));
  }
  let mut seed = [0u8; 32];
  getrandom::fill(&mut seed)
    .map_err(|e| anyhow::anyhow!("随机数不可用：{e}"))?;
  let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(path)
    .with_context(|| format!("写入 {}", path.display()))?;
  file.write_all(hex::encode(seed).as_bytes())?;
  Ok(SigningKey::from_bytes(&seed))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
  tracing_subscriber::fmt()
    .with_env_filter(
      tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".into()),
    )
    .init();
  let cli = Cli::parse();
  if let Some(Command::Restore(args)) = &cli.command {
    return match core_restore::run(&cli.data_dir, args).await {
      Ok(()) => Ok(()),
      Err(e)
        if e.code == wharf_api_types::ErrorCode::ConfirmRequired =>
      {
        eprintln!("{e}");
        std::process::exit(2);
      }
      Err(e) => Err(anyhow::anyhow!("{e}")),
    };
  }
  if let Some(Command::Snapshot(cmd)) = cli.command {
    match db_snapshot::offline(&cli.data_dir, cmd) {
      Ok(()) => return Ok(()),
      Err(e)
        if e.code == wharf_api_types::ErrorCode::ConfirmRequired =>
      {
        eprintln!("{e}");
        std::process::exit(2);
      }
      Err(e) => return Err(anyhow::anyhow!("{e}")),
    }
  }
  caddy_validate::validate_public_url(cli.public_url.as_deref())?;
  std::fs::create_dir_all(&cli.data_dir)
    .with_context(|| format!("创建 {}", cli.data_dir.display()))?;
  let _restore_lock =
    db_snapshot::process_lock(&cli.data_dir, false)?;
  let db = db::Db::open(&cli.data_dir.join("wharf.db"))?;
  if let Some(Command::ResetPassword { username }) = cli.command {
    drop(db);
    return login::reset_password(&cli.data_dir, username);
  }
  source_trust::init_extra_proxies(&cli.trusted_proxies)
    .map_err(|e| anyhow::anyhow!(e.message))?;
  let locks = locks::OpLocks::default();
  let takeover = std::env::var("WHARF_CORE_MOVE_TAKEOVER").ok();
  let takeover_bundle = std::env::var("WHARF_CORE_MOVE_BUNDLE").ok();
  let core_move = core_move::CoreMove::load_fence_on_boot(
    &db,
    &locks,
    takeover.as_deref(),
    takeover_bundle.as_deref(),
    Some(cli.listen),
  )
  .await?;
  let frozen = core_move.frozen();
  let key = key_rotation::CoreKeyRing::load(
    &db,
    &cli.data_dir,
    load_or_create_key(&cli.data_dir.join("core.key"))?,
  )
  .await
  .map_err(|e| anyhow::anyhow!(e.message))?;
  if !frozen {
    auth::bootstrap(&db, &cli.data_dir).await?;
    login::bootstrap_setup_code(&db, &cli.data_dir).await?;
  }

  let state = Arc::new(state::AppState {
    db,
    hub: Default::default(),
    key,
    runs: Default::default(),
    locks,
    core_move,
    public_url: cli
      .public_url
      .map(|u| u.trim_end_matches('/').to_string()),
    agent_image: cli.agent_image,
    listen_port: cli.listen.port(),
    data_dir: cli.data_dir.clone(),
    downloads: Default::default(),
    edge_syncing: Default::default(),
    cleanup_cache: Default::default(),
    armed: Default::default(),
    safe_mode: (cli.safe_mode || frozen).into(),
    resumed_at: Default::default(),
  });
  core_status::mark_started();
  if state.is_safe_mode() {
    tracing::warn!(
      "控制面处于安全接管模式，后台自动操作和告警外发已暂停。确认后执行 wharf ops core resume"
    );
  }
  gate::init(&state, cli.listen.ip().is_loopback())
    .await
    .map_err(|e| anyhow::anyhow!(e.message))?;
  oidc::init(&state)
    .await
    .map_err(|e| anyhow::anyhow!(e.message))?;
  cloudflare_ips::init(&state.db).await;
  tailnet_ips::init(&state.db).await;
  ip_acl::init(&state.db).await;
  error_hints::init(&state.db)
    .await
    .map_err(|e| anyhow::anyhow!(e.message))?;
  tasks::load_hooks(&state.db)
    .await
    .map_err(|e| anyhow::anyhow!(e.message))?;
  snapshot::sync_runtime(&state.db)
    .await
    .map_err(|e| anyhow::anyhow!(e.message))?;
  cloudflare_ips::spawn(state.clone());
  tailnet_ips::spawn(state.clone());
  ip_acl::spawn(state.clone());
  auto_ban::spawn(state.clone());
  core_backup::cleanup_staged(&state.data_dir);
  core_export::cleanup_stale(&state.data_dir);
  if !frozen {
    apply::recover(&state).await?;
    shell::recover(&state).await?;
    tasks::recover(&state).await?;
    armed_apply::spawn_recovery(state.clone());
  }
  apply::recover_cloud(&state).await?;
  core_move::spawn_expiry(state.clone());
  jobs::spawn(state.clone());
  agent_upgrade::spawn_upgrade_recovery(state.clone());
  agent_upgrade::spawn_agents_after(state.clone());
  heal::spawn(state.clone());
  doctor::spawn(state.clone());
  rdap::spawn(state.clone());
  updates::spawn(state.clone());
  alerts::spawn(state.clone());
  rules::spawn(state.clone());
  notify::spawn_retry(state.clone());
  events::spawn(state.clone());
  external_checks::spawn(state.clone());
  agent_upgrade::spawn_check(state.clone());
  monitor::spawn(state.clone());
  service_monitor::spawn(state.clone());
  service_monitor::unmanaged::spawn(state.clone());
  quality::spawn(state.clone());
  baseline::spawn(state.clone());
  disk::spawn(state.clone());
  disk_forecast::spawn(state.clone());
  mem_forecast::spawn(state.clone());
  traffic::spawn(state.clone());
  edge_quota::spawn(state.clone());
  http_stats::spawn(state.clone());
  host_units::spawn(state.clone());
  ssh_login::spawn(state.clone());
  exposure::spawn(state.clone());
  failover::spawn(state.clone());
  tasks::spawn(state.clone());
  db_maint::spawn(state.clone());
  deadman::spawn(state.clone());
  views::spawn_live(state.clone());

  let shutdown_state = state.clone();
  let listener = tokio::net::TcpListener::bind(cli.listen)
    .await
    .with_context(|| format!("监听 {}", cli.listen))?;
  tracing::info!(
    "wharf-core {} 监听 {}",
    wharf_api_types::VERSION,
    cli.listen
  );
  axum::serve(
    listener,
    api::router(state)
      .into_make_service_with_connect_info::<SocketAddr>(),
  )
  .with_graceful_shutdown(shutdown_signal())
  .await?;
  if let Some(_write) =
    shutdown_state.core_move.background_write("停机 WAL 落盘")
  {
    if let Err(e) = shutdown_state.db.checkpoint_truncate().await {
      tracing::warn!("停机 WAL 落盘失败：{e}");
    }
  } else {
    tracing::info!("控制面处于搬迁冻结或排空状态，跳过停机 WAL 落盘");
  }
  Ok(())
}

async fn shutdown_signal() {
  #[cfg(unix)]
  {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).ok();
    tokio::select! {
      _ = tokio::signal::ctrl_c() => {
        tracing::info!("收到 SIGINT，开始优雅退出");
      }
      _ = async {
        match term.as_mut() {
          Some(sig) => {
            sig.recv().await;
          }
          None => std::future::pending::<()>().await,
        }
      } => {
        tracing::info!("收到 SIGTERM，开始优雅退出");
      }
    }
  }
  #[cfg(not(unix))]
  {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("收到退出信号，开始优雅退出");
  }
}
