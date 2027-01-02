//! wharf-agent：每台服务器一个，主动连接控制面。
//!
//! ```text
//! wharf-agent join http://100.101.102.103:7700 <join_token>   # 只需一次
//! wharf-agent run
//! ```
//! 容器里运行时，可以直接 `run` 并设置 `WHARF_CORE_URL`、`WHARF_JOIN_TOKEN`，
//! 第一次启动会自动加入。

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};

mod access_logs;
mod adopt;
mod adopt_data;
mod agent_memory;
mod backfill;
mod build;
mod cleanup;
mod conn;
mod container_probe;
mod core_move;
mod core_probe;
mod crash_guard;
mod data_sync;
mod diagnose;
mod dirfd;
mod docker;
mod docker_observation;
mod edge;
mod egress;
mod exec;
mod exposure;
mod external;
mod files;
mod forward;
mod ghost_files;
mod gw_stats;
mod helper;
mod host;
mod host_dir;
mod host_shell;
mod host_units;
mod http_stream;
mod icmp;
mod identity;
mod images;
mod live_limits;
mod log_watches;
mod metrics;
mod mirror;
mod net_probe;
mod network_subnets;
mod ops;
mod outbound;
mod port_checks;
mod preflight;
mod prev_logs;
mod probe;
mod registry;
mod report;
mod restic;
mod service_debug;
mod service_exec;
mod service_inspect;
mod service_repair;
mod settle;
mod sync;
mod task;
mod task_artifacts;
mod task_runtime;
mod terminal;
mod top_snapshot;
mod upgrade;
mod workload_egress;

#[derive(Parser)]
#[command(name = "wharf-agent", version, about = "Wharf agent")]
struct Cli {
  /// 存放密钥、compose 文件的目录。容器里运行时要以相同路径挂载宿主机目录。
  #[arg(
    long,
    env = "WHARF_DATA_DIR",
    default_value = "/var/lib/wharf",
    global = true
  )]
  data_dir: PathBuf,
  #[arg(
    long,
    env = "WHARF_DOCKER",
    default_value = "docker",
    global = true
  )]
  docker: String,
  /// 覆盖自动探测的公网 IP。
  #[arg(long, env = "WHARF_PUBLIC_IP", global = true)]
  public_ip: Option<String>,
  /// 连通性探测端口，控制面用它判断网关能不能直连这台机器。
  #[arg(
    long,
    env = "WHARF_PROBE_PORT",
    default_value_t = wharf_api_types::agent::PROBE_PORT,
    global = true
  )]
  probe_port: u16,
  #[command(subcommand)]
  command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
  /// 用一次性凭据加入控制面（`wharf server add` 会给出完整命令）。
  Join {
    core_url: String,
    #[arg(env = "WHARF_JOIN_TOKEN", hide_env_values = true)]
    join_token: Option<String>,
    /// 控制面公钥（加入命令里带着）。填了就核对控制面返回的公钥，防止加入时被中间人冒充。
    #[arg(long, env = "WHARF_CORE_KEY")]
    core_key: Option<String>,
  },
  /// 连接控制面并处理请求（默认）。
  Run {
    /// 还没加入时，用它和 `--join-token` 自动加入。
    #[arg(long, env = "WHARF_CORE_URL")]
    core_url: Option<String>,
    #[arg(long, env = "WHARF_JOIN_TOKEN", hide_env_values = true)]
    join_token: Option<String>,
    #[arg(long, env = "WHARF_CORE_KEY")]
    core_key: Option<String>,
  },
  /// 打包目录（在只读挂载宿主机根目录的临时容器里执行，见 host_dir）。
  #[command(hide = true)]
  Pack {
    dir: PathBuf,
    #[arg(long)]
    out: PathBuf,
  },
  /// 在可终止的子进程中校验并解包。
  #[command(hide = true)]
  Unpack { archive: PathBuf, to: PathBuf },
  /// 在辅助容器中处理宿主机文件请求。
  #[command(hide = true)]
  HostFileChunk {
    #[arg(long)]
    read_only: bool,
  },
  /// 在只读挂载的缓存中提取实例身份。
  #[command(hide = true)]
  CloudInitIdentity,
  /// 在临时容器里执行网络探测。
  #[command(hide = true)]
  NetProbe { job: String },
  /// 镜像仓库和 GitHub 的反向代理（见 mirror 模块），口令从环境变量 `MIRROR_TOKEN` 读。
  Mirror {
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: String,
  },
  /// 升级用：在接班容器里换掉旧 agent 或控制面容器（由 agent 启动）。
  #[command(hide = true)]
  Replace {
    container: String,
    image: String,
    old_image: String,
    /// 新容器日志里出现这段文字才算起来了。
    #[arg(long, default_value = upgrade::CONNECTED)]
    ready: String,
    /// 控制面健康检查地址（例如 http://127.0.0.1:7700/healthz）。
    #[arg(long)]
    health_url: Option<String>,
    /// 换容器与就绪检查的总超时秒数。
    #[arg(long, default_value_t = upgrade::REPLACE_TOTAL_SECS)]
    total_timeout_secs: u64,
    /// 保留旧镜像不自动清理（控制面自身回滚使用）。
    #[arg(long)]
    keep_old: bool,
    /// 停掉旧控制面后、启动回滚容器前恢复指定的本机热快照。
    #[arg(long)]
    restore_snapshot: Option<String>,
  },
}

fn main() -> anyhow::Result<()> {
  let cli = Cli::parse();
  if let Some(Command::NetProbe { job }) = &cli.command {
    return container_probe::probe_cli(job);
  }
  if let Some(Command::HostFileChunk { read_only }) = &cli.command {
    return host_dir::file_cli(*read_only);
  }
  if matches!(cli.command, Some(Command::CloudInitIdentity)) {
    if let Some(id) = report::cloud_init_identity() {
      println!("{}", serde_json::to_string(&id)?);
    }
    return Ok(());
  }
  if let Some(Command::Unpack { archive, to }) = &cli.command {
    let result = wharf_pack::unpack_validated(archive, to);
    println!("{}", serde_json::to_string(&result)?);
    return Ok(());
  }
  run(cli)
}

#[tokio::main]
async fn run(cli: Cli) -> anyhow::Result<()> {
  tracing_subscriber::fmt()
    .with_env_filter(
      tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".into()),
    )
    .init();
  if let Some(Command::Pack { dir, out }) = &cli.command {
    return host_dir::pack_cli(dir, out);
  }
  if let Some(Command::Mirror { listen }) = &cli.command {
    return mirror::run(listen).await;
  }
  std::fs::create_dir_all(&cli.data_dir)
    .with_context(|| format!("创建 {}", cli.data_dir.display()))?;

  let command = cli.command.unwrap_or(Command::Run {
    core_url: std::env::var("WHARF_CORE_URL").ok(),
    join_token: std::env::var("WHARF_JOIN_TOKEN").ok(),
    core_key: std::env::var("WHARF_CORE_KEY").ok(),
  });
  let joined = match command {
    Command::Pack { .. }
    | Command::Mirror { .. }
    | Command::NetProbe { .. }
    | Command::HostFileChunk { .. }
    | Command::CloudInitIdentity
    | Command::Unpack { .. } => {
      unreachable!("前面已经处理")
    }
    Command::Replace {
      container,
      image,
      old_image,
      ready,
      health_url,
      total_timeout_secs,
      keep_old,
      restore_snapshot,
    } => {
      let docker = docker::Docker {
        bin: cli.docker,
        data_dir: cli.data_dir,
      };
      return upgrade::replace_with(
        &docker,
        &container,
        &image,
        &old_image,
        &ready,
        upgrade::ReplaceConfig {
          keep_old,
          restore_snapshot,
          ..upgrade::ReplaceConfig::production(
            health_url,
            total_timeout_secs,
          )
        },
      )
      .await;
    }
    Command::Join {
      core_url,
      join_token,
      core_key,
    } => {
      let joined = identity::join(
        &cli.data_dir,
        &core_url,
        join_token
          .as_deref()
          .filter(|t| !t.is_empty())
          .ok_or_else(|| anyhow::anyhow!("缺少加入凭据"))?,
        core_key.as_deref(),
      )
      .await?;
      println!(
        "已加入 {}，服务器名 {}。现在运行：wharf-agent run",
        joined.core_url, joined.server
      );
      return Ok(());
    }
    Command::Run {
      core_url,
      join_token,
      core_key,
    } => match identity::Joined::load(&cli.data_dir)? {
      Some(joined) => joined,
      None => match (core_url, join_token) {
        (Some(url), Some(token)) if !token.is_empty() => {
          identity::join(
            &cli.data_dir,
            &url,
            &token,
            core_key.as_deref(),
          )
          .await?
        }
        _ => bail!(
          "还没有加入控制面。先在控制面执行 `wharf server add <name>`，再按提示运行 join"
        ),
      },
    },
  };
  #[cfg(unix)]
  if std::process::id() == 1 {
    tracing::warn!(
      "wharf-agent 是 1 号进程，被杀命令留下的孙进程不会被回收。请用带 tini 的新镜像，或给容器加 --init"
    );
  }
  upgrade::sweep_helper();
  task::cleanup(&cli.data_dir)?;
  restic::cleanup_temp_keys(&cli.data_dir);
  restic::cleanup_stale_restore_work(std::path::Path::new("/srv"));
  host_dir::cleanup_tmp(&cli.data_dir);
  build::cleanup_stale_dirs(&cli.data_dir);
  tokio::task::spawn_blocking(|| {
    files::cleanup_stale_uploads(
      std::path::Path::new("/srv"),
      std::time::Duration::from_secs(60),
    );
  });

  identity::load_or_create_key(&cli.data_dir)?;
  egress::restore(&cli.data_dir, &joined.core_url);
  tokio::spawn(probe::serve(joined.server.clone(), cli.probe_port));
  let docker = docker::Docker {
    bin: cli.docker,
    data_dir: cli.data_dir.clone(),
  };
  tokio::spawn(service_repair::sweep(docker.clone()));
  tokio::spawn(helper::sweep_loop(docker.clone()));
  // 必须在接收文件请求之前完成，不能误删这次启动的新助手。
  host_dir::cleanup_temp_containers(&docker).await;
  let cleanup_docker = docker.clone();
  tokio::spawn(async move {
    restic::cleanup_containers(&cleanup_docker).await;
    build::cleanup_temp_containers(&cleanup_docker).await;
  });
  let reporter = report::Reporter::new(docker.clone(), cli.public_ip);
  let host_shell = host_shell::HostShell::prepare(
    docker.clone(),
    joined.server.clone(),
  )
  .await;
  let shutdown = tokio_util::sync::CancellationToken::new();
  tokio::spawn({
    let shutdown = shutdown.clone();
    async move {
      shutdown_signal().await;
      shutdown.cancel();
    }
  });
  let ops = Arc::new(
    ops::Ops::new(
      docker,
      reporter,
      joined.core_url.clone(),
      host_shell,
      cli.data_dir.clone(),
    )
    .with_shutdown(shutdown.clone()),
  );
  conn::run_forever(ops, shutdown).await;
  Ok(())
}

async fn shutdown_signal() {
  let ctrl_c = async {
    let _ = tokio::signal::ctrl_c().await;
  };
  #[cfg(unix)]
  let terminate = async {
    if let Ok(mut sig) = tokio::signal::unix::signal(
      tokio::signal::unix::SignalKind::terminate(),
    ) {
      sig.recv().await;
    } else {
      std::future::pending::<()>().await;
    }
  };
  #[cfg(not(unix))]
  let terminate = std::future::pending::<()>();
  tokio::select! {
    () = ctrl_c => tracing::info!("收到 SIGINT，准备退出"),
    () = terminate => tracing::info!("收到 SIGTERM，准备退出"),
  }
}
