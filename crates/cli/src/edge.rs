//! `wharf edge`：Cloudflare Workers / Pages。
//!
//! - `import` 纳管账号里已有的项目，Worker 顺便把线上脚本下载到 `./<名字>/`；
//! - 之后改本地文件再 `deploy`：单文件 Worker 直接上传（保留面板里的变量和绑定），
//!   有 wrangler 配置的目录和 Pages 交给服务器执行 wrangler；
//! - 回滚用 Cloudflare 自己的版本。

use std::path::{Path, PathBuf};

use clap::Subcommand;
use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::ApplyResponse,
  spec::{Change, EdgeAppSpec, EdgeKind, EdgeSource},
  view::{
    AccountView, EdgeAppView, EdgeProjectView, EdgeQuotaView,
    EdgeScript, EdgeVersionView,
  },
};

use crate::{
  ApplyFlags,
  client::{CliError, CliResult, Client, seg},
  commands::{changes, finish_task, follow_logs, out, pretty},
  deploy::{merge_git, upload, upload_file},
};

const WRANGLER_CONFIGS: [&str; 3] =
  ["wrangler.toml", "wrangler.json", "wrangler.jsonc"];
/// 单文件 Worker 找脚本的顺序。
const SCRIPT_NAMES: [&str; 5] = [
  "worker.js",
  "index.js",
  "worker.mjs",
  "src/index.js",
  "src/worker.js",
];

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum EdgeCmd {
  /// 已纳管的边缘应用。
  List,
  /// 详情（实时读取厂商那边的状态）。
  Show { name: String },
  /// 列出厂商账号里的 Workers 和 Pages 项目，标出已导入的。
  Discover {
    /// 厂商账号，只有一个时可以不写。
    #[arg(long)]
    account: Option<String>,
  },
  /// 导入账号里已有的项目。Worker 执行后把线上脚本下载到 `./<名字>/`。
  Import {
    /// 厂商那边的项目名。
    project: String,
    /// Wharf 里的名字，默认和项目名相同。
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    account: Option<String>,
    /// 下载脚本的目录，默认 `./<名字>/`。
    #[arg(long)]
    dir: Option<PathBuf>,
    /// 不下载脚本。
    #[arg(long)]
    no_pull: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 把 Worker 线上的脚本下载到本地。
  Pull {
    name: String,
    /// 默认 `./<名字>/`。
    #[arg(long)]
    dir: Option<PathBuf>,
    /// 覆盖本地已改过的文件。
    #[arg(long)]
    force: bool,
  },
  /// 发布。不给来源时用 `./<名字>/`（或当前目录）：有 wrangler 配置就用 wrangler，
  /// 否则找 worker.js / index.js 当单文件 Worker 上传。
  Deploy {
    name: String,
    /// 单文件 Worker 的脚本（.mjs 指定模块格式，.cjs 指定旧式格式）。
    #[arg(long, conflicts_with_all = ["dir", "git"])]
    script: Option<PathBuf>,
    /// 代码目录（wrangler 项目或 Pages）。
    #[arg(long, conflicts_with = "git")]
    dir: Option<PathBuf>,
    /// git 仓库（https）。
    #[arg(long)]
    git: Option<String>,
    #[arg(long = "ref")]
    git_ref: Option<String>,
    /// 私有仓库的 token 存成密钥后写密钥名。
    #[arg(long)]
    git_token_secret: Option<String>,
    #[arg(long)]
    git_user: Option<String>,
    /// 代码里的子目录。
    #[arg(long)]
    path: Option<String>,
    /// 新建时的类型，默认 Worker；给了 --build / --output 时是 Pages。
    #[arg(long, value_parser = ["worker", "pages"])]
    kind: Option<String>,
    /// Pages 的构建命令，例如 `npm run build`。
    #[arg(long)]
    build: Option<String>,
    /// Pages 发布的目录，默认有构建命令时 `dist`，没有时代码目录本身。
    #[arg(long)]
    output: Option<String>,
    /// 覆盖默认构建镜像（空串恢复默认；bun 项目默认 `oven/bun:1-slim`）。
    #[arg(long)]
    build_image: Option<String>,
    /// 环境变量 `K=V`（支持 `[[密钥]]`），可重复传。
    #[arg(long = "env")]
    env: Vec<String>,
    /// 移除指定的环境变量键，可重复传。
    #[arg(long)]
    rm_env: Vec<String>,
    /// Pages：发布到指定预览分支（不动生产环境，直接执行）。
    #[arg(long, conflicts_with = "upload_only")]
    branch: Option<String>,
    /// Worker：只上传新版本不切线上流量（配合 `wharf network edge split` 灰度，直接执行）。
    #[arg(long, conflicts_with = "branch")]
    upload_only: bool,
    /// Worker `--upload-only` 时的版本备注。
    #[arg(long)]
    message: Option<String>,
    /// `--branch` / `--upload-only` 直接执行时不等待完成。
    #[arg(long)]
    no_wait: bool,
    /// 执行 wrangler 的服务器，默认挑一台在线的海外服务器。
    #[arg(long)]
    server: Option<String>,
    /// 厂商那边的项目名，默认和名字相同。
    #[arg(long)]
    project: Option<String>,
    #[arg(long)]
    account: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 按现在的代码来源再发布一次（git 来源取最新）；支持 `--branch` 与 `--upload-only`。
  Redeploy {
    name: String,
    /// Pages：发布到指定预览分支，不动生产环境。
    #[arg(long, conflicts_with = "upload_only")]
    branch: Option<String>,
    /// Worker：只上传新版本不切线上流量。
    #[arg(long, conflicts_with = "branch")]
    upload_only: bool,
    /// Worker `--upload-only` 时的版本备注。
    #[arg(long)]
    message: Option<String>,
    #[arg(long)]
    no_wait: bool,
  },
  /// 厂商那边的版本，新的在前。
  Versions {
    name: String,
    /// Pages 版本范围：`production`（默认）、`preview` 或 `all`。
    #[arg(long, value_parser = ["production", "preview", "all"])]
    env: Option<String>,
  },
  /// 以线上为准：线上版本被别处改过时，把现在的线上版本记为 Wharf 期望的版本。
  Accept { name: String },
  /// 回滚到上一个版本，或 `--to` 指定的版本。
  Rollback {
    name: String,
    #[arg(long)]
    to: Option<String>,
    #[arg(long)]
    no_wait: bool,
  },
  /// Worker 按比例灰度分流，例如 `wharf network edge split api <旧版>=90 <新版>=10`；切回全量传 `<版本>=100`。
  Split {
    name: String,
    /// `<版本ID或前缀>=<整数百分比>`，总和须为 100。
    #[arg(required = true)]
    weights: Vec<String>,
    /// 本次灰度分流说明。
    #[arg(long)]
    message: Option<String>,
    #[arg(long)]
    no_wait: bool,
  },
  /// 实时查看 Worker Tail 日志（仅 Worker 支持，Ctrl-C 或达到 `--duration` 结束）。
  Logs {
    name: String,
    /// 按结果过滤：`ok`、`error`、`canceled`。
    #[arg(long, value_parser = ["ok", "error", "canceled"])]
    status: Option<String>,
    /// 按 HTTP 方法过滤，例如 `GET`、`POST`。
    #[arg(long)]
    method: Option<String>,
    /// 按关键词搜索日志。
    #[arg(long)]
    search: Option<String>,
    /// 最长跟随秒数（1–1800），到点自动结束。
    #[arg(long)]
    duration: Option<u64>,
  },
  /// 查看 Cloudflare 账号当天（UTC）Workers 请求数与免费额度占比。
  Quota {
    /// 只看指定 Cloudflare 账号（默认全部含托管 Worker 的账号）。
    #[arg(long)]
    account: Option<String>,
  },
  /// 不再纳管（厂商那边的项目保留，Wharf 绑定的域名和路由会解绑）。
  Rm {
    name: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 自定义域名：不经过网关，直接绑定到 Worker / Pages。
  #[command(subcommand)]
  Domain(DomainCmd),
  /// Worker 子路径路由（Route Pattern，如 `example.test/api/*`）。
  #[command(subcommand)]
  Route(EdgeRouteCmd),
  /// 边缘应用环境变量与 `[[密钥]]` 引用（同步到 Cloudflare）。
  #[command(subcommand)]
  Env(EdgeEnvCmd),
  /// Worker 定时触发器（Cloudflare Cron Triggers，按 UTC 触发）。
  #[command(subcommand)]
  Cron(EdgeCronCmd),
}

#[derive(Subcommand)]
pub enum DomainCmd {
  /// 绑定域名。
  Add {
    name: String,
    hostname: String,
    /// 将此域名设为该边缘应用的主域名。
    #[arg(long, conflicts_with = "no_primary")]
    primary: bool,
    /// 取消此域名的主域名标记。
    #[arg(long)]
    no_primary: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 解绑域名。
  Remove {
    name: String,
    hostname: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Subcommand)]
pub enum EdgeRouteCmd {
  /// 列出已配置的 Worker 子路径路由。
  List { name: String },
  /// 绑定 Worker 子路径路由，例如 `example.test/api/*`。
  Add {
    name: String,
    pattern: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 解绑 Worker 子路径路由。
  Remove {
    name: String,
    pattern: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Subcommand)]
pub enum EdgeEnvCmd {
  /// 查看边缘应用已配置的环境变量（密钥显示为 `[[密钥名]]` 引用）。
  List { name: String },
  /// 设置一个或多个环境变量 `K=V`（支持 `[[密钥名]]`）。生成计划。
  Set {
    name: String,
    #[arg(required = true)]
    pairs: Vec<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 移除一个或多个环境变量。生成计划。
  Rm {
    name: String,
    #[arg(required = true)]
    keys: Vec<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Subcommand)]
pub enum EdgeCronCmd {
  /// 列出已配置的 Worker 定时触发器（UTC）。
  List { name: String },
  /// 新增一条 Worker 定时触发器（标准 5 段 UTC cron，如 `"*/5 * * * *"`）。生成计划。
  Add {
    name: String,
    expr: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 移除一条 Worker 定时触发器。生成计划。
  Remove {
    name: String,
    expr: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

pub async fn edge(
  c: &Client,
  cmd: EdgeCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    EdgeCmd::List => {
      let v: Vec<EdgeAppView> = c.get("/api/edge").await?;
      out(j, &v, |v| {
        for a in v {
          println!("{}", line(a));
        }
        if v.is_empty() {
          println!(
            "还没有边缘应用，导入已有项目：wharf network edge discover"
          );
        }
      });
      Ok(())
    }
    EdgeCmd::Show { name } => {
      let v: EdgeAppView =
        c.get(&format!("/api/edge/{}?sync=1", seg(&name))).await?;
      out(j, &v, pretty);
      Ok(())
    }
    EdgeCmd::Discover { account } => {
      let account = pick_account(c, account).await?;
      let v = discover(c, &account).await?;
      out(j, &v, |v| {
        for p in v {
          println!(
            "{:<6} {:<30} {}{}",
            p.kind.as_str(),
            p.project,
            p.url.as_deref().unwrap_or("-"),
            p.managed_as
              .as_ref()
              .map(|n| format!("  已导入为 {n}"))
              .unwrap_or_default()
          );
        }
        if v.is_empty() {
          println!(
            "账号 {account} 里没有 Workers / Pages 项目（token 没有 Workers / Pages 读权限时也是空的）"
          );
        } else {
          println!(
            "\n导入：wharf network edge import <项目> --apply"
          );
        }
      });
      Ok(())
    }
    EdgeCmd::Import {
      project,
      name,
      account,
      dir,
      no_pull,
      apply,
    } => {
      let account = pick_account(c, account).await?;
      let found = discover(c, &account)
        .await?
        .into_iter()
        .find(|p| p.project == project)
        .ok_or_else(|| {
          ApiError::not_found(format!(
            "账号 {account} 里没有项目 {project}"
          ))
          .suggest(format!(
            "wharf network edge discover --account {account}"
          ))
        })?;
      let name = name.unwrap_or_else(|| project.clone());
      let spec = EdgeAppSpec {
        account,
        kind: found.kind,
        project: (name != project).then_some(project),
        source: None,
        builder: None,
        domains: Vec::new(),
        primary_domain: None,
        routes: Vec::new(),
        env: Default::default(),
        crons: Vec::new(),
      };
      let applied = apply.apply;
      changes(
        c,
        vec![Change::ImportEdgeApp {
          name: name.clone(),
          spec,
        }],
        apply,
        j,
      )
      .await?;
      if applied && found.kind == EdgeKind::Worker && !no_pull {
        let dir = dir.unwrap_or_else(|| PathBuf::from(&name));
        match pull(c, &name, &dir, false).await {
          Ok(file) => eprintln!(
            "已下载 {}，修改后执行 wharf network edge deploy {name} --apply",
            file.display()
          ),
          Err(CliError::Api(e)) => {
            eprintln!("下载脚本失败：{}", e.message)
          }
          Err(e) => return Err(e),
        }
      }
      Ok(())
    }
    EdgeCmd::Pull { name, dir, force } => {
      let dir = dir.unwrap_or_else(|| PathBuf::from(&name));
      let file = pull(c, &name, &dir, force).await?;
      out(j, &json!({ "written": file }), |_| {
        println!("已写入 {}", file.display())
      });
      Ok(())
    }
    EdgeCmd::Deploy {
      name,
      script,
      dir,
      git,
      git_ref,
      git_token_secret,
      git_user,
      path,
      kind,
      build,
      output,
      build_image,
      env,
      rm_env,
      branch,
      upload_only,
      message,
      no_wait,
      server,
      project,
      account,
      apply,
    } => {
      let existing = existing(c, &name).await?;
      if branch.is_some() || upload_only {
        if !env.is_empty() || !rm_env.is_empty() {
          return Err(
            ApiError::invalid(
              "--branch / --upload-only 是一次性发布，请用 wharf network edge env set/rm 修改环境变量",
            )
            .into(),
          );
        }
        let app = existing.ok_or_else(|| {
          ApiError::not_found(format!(
            "边缘应用 {name} 尚未纳管，无法直接发布预览分支或上传版本"
          ))
          .with_hint(format!(
            "请先执行 wharf network edge deploy {name} --apply 创建或 wharf network edge import 导入"
          ))
        })?;
        let app_kind = app.spec.kind;
        if branch.is_some() && app_kind != EdgeKind::Pages {
          return Err(
            ApiError::invalid(format!(
              "{name} 是 Worker，不支持 --branch 预览分支"
            ))
            .with_hint("Worker 请使用 --upload-only 上传新版本并用 wharf network edge split 灰度")
            .into(),
          );
        }
        if upload_only && app_kind != EdgeKind::Worker {
          return Err(
            ApiError::invalid(format!(
              "{name} 是 Pages，不支持 --upload-only"
            ))
            .with_hint("Pages 请使用 --branch <分支> 发布预览分支")
            .into(),
          );
        }
        let old = app.spec.source;
        let git_options = git_ref.is_some()
          || git_token_secret.is_some()
          || git_user.is_some();
        let has_override = script.is_some()
          || dir.is_some()
          || git.is_some()
          || git_options
          || path.is_some()
          || build.is_some()
          || output.is_some()
          || build_image.is_some();
        let source = if has_override {
          let effective_path = edge_path(path, old.as_ref());
          let old_git = old.as_ref().and_then(|o| o.git.as_ref());
          let mut src = match (script, dir, git) {
            (Some(file), _, _) => script_source(c, &file).await?,
            (None, _, Some(repo)) => EdgeSource {
              git: Some(merge_git(
                old_git,
                &repo,
                git_ref,
                git_token_secret,
                git_user,
              )),
              path: effective_path,
              ..EdgeSource::default()
            },
            (None, Some(dir), None) => {
              local_source(
                c,
                app_kind,
                &dir,
                old.as_ref(),
                effective_path.as_deref(),
              )
              .await?
            }
            (None, None, None) => {
              let mut src = old.clone().ok_or_else(|| {
                ApiError::invalid(format!(
                  "边缘应用 {name} 没有代码来源，请传 --dir / --script / --git"
                ))
              })?;
              if src.script.is_none() {
                src.path = effective_path;
              }
              if let Some(git) = old_git
                && git_options
              {
                src.git = Some(merge_git(
                  Some(git),
                  &git.repo,
                  git_ref,
                  git_token_secret,
                  git_user,
                ));
              }
              src
            }
          };
          src.build = build
            .or_else(|| old.as_ref().and_then(|o| o.build.clone()));
          src.output = output
            .or_else(|| old.as_ref().and_then(|o| o.output.clone()));
          src.build_image =
            edge_build_image(build_image, old.as_ref());
          Some(src)
        } else {
          None
        };
        let r: ApplyResponse = c
          .post(
            &format!("/api/edge/{}/redeploy", seg(&name)),
            &json!({
              "branch": branch,
              "upload_only": upload_only,
              "source": source,
              "message": message,
            }),
          )
          .await?;
        return finish_task(c, &r.run_id, !no_wait, j).await;
      }

      let kind = match (kind.as_deref(), &existing) {
        (Some("pages"), _) => EdgeKind::Pages,
        (Some(_), _) => EdgeKind::Worker,
        (None, Some(e)) => e.spec.kind,
        (None, None) if build.is_some() || output.is_some() => {
          EdgeKind::Pages
        }
        (None, None) => EdgeKind::Worker,
      };
      if existing.as_ref().is_some_and(|e| e.spec.kind != kind) {
        return Err(
          ApiError::invalid(format!(
            "{name} 已经是 {}，不能改类型",
            kind_name(
              existing.as_ref().map(|e| e.spec.kind).unwrap_or(kind)
            )
          ))
          .into(),
        );
      }
      let old = existing.as_ref().and_then(|e| e.spec.source.clone());
      let git_options = git_ref.is_some()
        || git_token_secret.is_some()
        || git_user.is_some();
      let adjust = git_options
        || path.is_some()
        || build.is_some()
        || output.is_some()
        || build_image.is_some()
        || !env.is_empty()
        || !rm_env.is_empty()
        || server.is_some()
        || account.is_some()
        || project.is_some();
      let effective_path = edge_path(path, old.as_ref());
      let old_git = old.as_ref().and_then(|o| o.git.as_ref());
      if git_options
        && git.is_none()
        && (old_git.is_none() || dir.is_some() || script.is_some())
      {
        return Err(ApiError::invalid("--ref / --git-token-secret / --git-user 只能用于 Git 来源的边缘应用").into());
      }
      let mut source = match (script, dir, git) {
        (Some(file), _, _) => script_source(c, &file).await?,
        (None, _, Some(repo)) => EdgeSource {
          git: Some(merge_git(
            old_git,
            &repo,
            git_ref,
            git_token_secret,
            git_user,
          )),
          path: effective_path,
          ..EdgeSource::default()
        },
        (None, Some(dir), None) => {
          local_source(
            c,
            kind,
            &dir,
            old.as_ref(),
            effective_path.as_deref(),
          )
          .await?
        }
        (None, None, None) => {
          if let Some(mut source) =
            reusable_edge_source(old.as_ref(), adjust)
          {
            if source.script.is_none() {
              source.path = effective_path;
            }
            if let Some(git) = old_git
              && git_options
            {
              source.git = Some(merge_git(
                Some(git),
                &git.repo,
                git_ref,
                git_token_secret,
                git_user,
              ));
            }
            source
          } else {
            let named = PathBuf::from(&name);
            let dir = if named.is_dir() {
              named
            } else {
              PathBuf::from(".")
            };
            local_source(
              c,
              kind,
              &dir,
              old.as_ref(),
              effective_path.as_deref(),
            )
            .await?
          }
        }
      };
      // 没给的选项沿用现有配置。
      source.build =
        build.or_else(|| old.as_ref().and_then(|o| o.build.clone()));
      source.output = output
        .or_else(|| old.as_ref().and_then(|o| o.output.clone()));
      source.build_image =
        edge_build_image(build_image, old.as_ref());
      let base = existing.map(|e| e.spec);
      let account = match (account, &base) {
        (Some(a), _) => a,
        (None, Some(b)) => b.account.clone(),
        (None, None) => pick_account(c, None).await?,
      };
      let mut env_map =
        base.as_ref().map(|b| b.env.clone()).unwrap_or_default();
      for pair in &env {
        let (k, v) = parse_env_pair(pair)?;
        env_map.insert(k, v);
      }
      for key in &rm_env {
        env_map.remove(key.trim());
      }
      let spec = EdgeAppSpec {
        account,
        kind,
        project: project
          .filter(|p| p != &name)
          .or_else(|| base.as_ref().and_then(|b| b.project.clone())),
        source: Some(source),
        builder: server
          .or_else(|| base.as_ref().and_then(|b| b.builder.clone())),
        domains: base
          .as_ref()
          .map(|b| b.domains.clone())
          .unwrap_or_default(),
        primary_domain: base
          .as_ref()
          .and_then(|b| b.primary_domain.clone()),
        routes: base
          .as_ref()
          .map(|b| b.routes.clone())
          .unwrap_or_default(),
        env: env_map,
        crons: base.map(|b| b.crons).unwrap_or_default(),
      };
      changes(c, vec![Change::UpsertEdgeApp { name, spec }], apply, j)
        .await
    }
    EdgeCmd::Redeploy {
      name,
      branch,
      upload_only,
      message,
      no_wait,
    } => {
      let r: ApplyResponse = c
        .post(
          &format!("/api/edge/{}/redeploy", seg(&name)),
          &json!({
            "branch": branch,
            "upload_only": upload_only,
            "message": message,
          }),
        )
        .await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    EdgeCmd::Versions { name, env } => {
      let query = match env.as_deref() {
        Some(e) => format!("sync=1&env={e}"),
        None => "sync=1".to_string(),
      };
      let v: Vec<EdgeVersionView> = c
        .get(&format!("/api/edge/{}/versions?{query}", seg(&name)))
        .await?;
      out(j, &v, |v| {
        for x in v {
          let pct = x
            .percentage
            .map(|p| format!("{p:.0}%"))
            .unwrap_or_default();
          let env_tag = match (x.env.as_deref(), x.branch.as_deref())
          {
            (Some(e), Some(b)) => format!("[{e}/{b}] "),
            (Some(e), None) => format!("[{e}] "),
            (None, Some(b)) => format!("[{b}] "),
            (None, None) => String::new(),
          };
          let extra_url = if x.env.as_deref() == Some("preview") {
            x.url
              .as_deref()
              .map(|u| format!("  {u}"))
              .unwrap_or_default()
          } else {
            String::new()
          };
          println!(
            "{} {:<12} {:<5} {:<20} {:<10} {env_tag}{}{extra_url}",
            if x.active {
              "*"
            } else if x.last_deployed_at.is_none() {
              "~"
            } else {
              " "
            },
            &x.id[..12.min(x.id.len())],
            pct,
            x.created_at.get(..19).unwrap_or(&x.created_at),
            x.source.as_deref().unwrap_or("-"),
            x.message.as_deref().unwrap_or("")
          );
        }
        if v.iter().any(|x| !x.active && x.last_deployed_at.is_none())
        {
          println!("~ 未上线");
        }
      });
      Ok(())
    }
    EdgeCmd::Rollback { name, to, no_wait } => {
      let r: ApplyResponse = c
        .post(
          &format!("/api/edge/{}/rollback", seg(&name)),
          &json!({ "version": to }),
        )
        .await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    EdgeCmd::Split {
      name,
      weights,
      message,
      no_wait,
    } => {
      let parsed = parse_split_weights(&weights)?;
      let versions: Vec<_> = parsed
        .into_iter()
        .map(|(version, percentage)| {
          json!({ "version": version, "percentage": percentage })
        })
        .collect();
      let r: ApplyResponse = c
        .post(
          &format!("/api/edge/{}/split", seg(&name)),
          &json!({ "versions": versions, "message": message }),
        )
        .await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    EdgeCmd::Accept { name } => {
      let v: EdgeAppView = c
        .post(&format!("/api/edge/{}/accept", seg(&name)), &json!({}))
        .await?;
      out(j, &v, |v| println!("{}", line(v)));
      Ok(())
    }
    EdgeCmd::Rm { name, apply } => {
      changes(c, vec![Change::RemoveEdgeApp { name }], apply, j).await
    }
    EdgeCmd::Domain(cmd) => {
      let (name, hostname, add, primary, no_primary, apply) =
        match cmd {
          DomainCmd::Add {
            name,
            hostname,
            primary,
            no_primary,
            apply,
          } => (name, hostname, true, primary, no_primary, apply),
          DomainCmd::Remove {
            name,
            hostname,
            apply,
          } => (name, hostname, false, false, false, apply),
        };
      let v: EdgeAppView =
        c.get(&format!("/api/edge/{}", seg(&name))).await?;
      let hostname = hostname.trim().to_lowercase();
      let mut spec = v.spec;
      let has = spec.domains.contains(&hostname);
      let mut changed = false;
      if add {
        if !has {
          spec.domains.push(hostname.clone());
          changed = true;
        }
        if primary
          && spec.primary_domain.as_deref() != Some(hostname.as_str())
        {
          spec.primary_domain = Some(hostname);
          changed = true;
        } else if no_primary
          && spec.primary_domain.as_deref() == Some(hostname.as_str())
        {
          spec.primary_domain = None;
          changed = true;
        }
      } else if has {
        spec.domains.retain(|d| *d != hostname);
        if spec.primary_domain.as_deref() == Some(hostname.as_str()) {
          spec.primary_domain = None;
        }
        changed = true;
      }
      if !changed && !j {
        println!("没有变化");
        return Ok(());
      }
      changes(c, vec![Change::UpsertEdgeApp { name, spec }], apply, j)
        .await
    }
    EdgeCmd::Route(cmd) => match cmd {
      EdgeRouteCmd::List { name } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        out(
          j,
          &json!({ "edge": name, "routes": v.spec.routes }),
          |_| {
            if v.spec.routes.is_empty() {
              println!("{name} 没有配置 Worker 子路径路由");
            } else {
              for r in &v.spec.routes {
                println!("{r}");
              }
            }
          },
        );
        Ok(())
      }
      EdgeRouteCmd::Add {
        name,
        pattern,
        apply,
      } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        let pattern = pattern.trim().to_string();
        let mut spec = v.spec;
        if !spec.routes.contains(&pattern) {
          spec.routes.push(pattern);
        } else if !j {
          println!("没有变化");
          return Ok(());
        }
        changes(
          c,
          vec![Change::UpsertEdgeApp { name, spec }],
          apply,
          j,
        )
        .await
      }
      EdgeRouteCmd::Remove {
        name,
        pattern,
        apply,
      } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        let pattern = pattern.trim();
        let mut spec = v.spec;
        let before = spec.routes.len();
        spec.routes.retain(|r| r != pattern);
        if spec.routes.len() == before && !j {
          println!("没有变化");
          return Ok(());
        }
        changes(
          c,
          vec![Change::UpsertEdgeApp { name, spec }],
          apply,
          j,
        )
        .await
      }
    },
    EdgeCmd::Env(cmd) => match cmd {
      EdgeEnvCmd::List { name } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        out(j, &json!({ "edge": name, "env": v.spec.env }), |_| {
          if v.spec.env.is_empty() {
            println!("{name} 没有配置环境变量");
          } else {
            for (k, val) in &v.spec.env {
              println!("{k}={val}");
            }
          }
        });
        Ok(())
      }
      EdgeEnvCmd::Set { name, pairs, apply } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        let mut spec = v.spec;
        for pair in &pairs {
          let (k, val) = parse_env_pair(pair)?;
          spec.env.insert(k, val);
        }
        changes(
          c,
          vec![Change::UpsertEdgeApp { name, spec }],
          apply,
          j,
        )
        .await
      }
      EdgeEnvCmd::Rm { name, keys, apply } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        let mut spec = v.spec;
        let before = spec.env.len();
        for key in &keys {
          spec.env.remove(key.trim());
        }
        if spec.env.len() == before && !j {
          println!("没有变化");
          return Ok(());
        }
        changes(
          c,
          vec![Change::UpsertEdgeApp { name, spec }],
          apply,
          j,
        )
        .await
      }
    },
    EdgeCmd::Logs {
      name,
      status,
      method,
      search,
      duration,
    } => {
      let path = edge_logs_path(
        &name,
        status.as_deref(),
        method.as_deref(),
        search.as_deref(),
        duration,
        j,
      );
      follow_logs(c, &path).await
    }
    EdgeCmd::Quota { account } => {
      let path = match account
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
      {
        Some(a) => {
          format!("/api/edge/quota?sync=1&account={}", seg(a))
        }
        None => "/api/edge/quota?sync=1".to_string(),
      };
      let list: Vec<EdgeQuotaView> = c.get(&path).await?;
      out(j, &list, |list| {
        if list.is_empty() {
          println!("当前没有已纳管的 Worker，不需要统计免费额度");
          return;
        }
        for q in list {
          if let Some(err) = &q.error {
            println!("{:<16} 读取失败：{err}", q.account);
            continue;
          }
          println!(
            "{:<16} {} UTC  {:>8} / {} ({:.1}%)",
            q.account,
            q.date_utc,
            q.requests,
            q.daily_limit,
            q.used_pct
          );
          for s in q.by_script.iter().take(5) {
            println!(
              "  - {:<24} {:>8} 次（错误 {}）",
              s.script, s.requests, s.errors
            );
          }
        }
      });
      Ok(())
    }
    EdgeCmd::Cron(cmd) => match cmd {
      EdgeCronCmd::List { name } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        out(
          j,
          &json!({ "edge": name, "crons": v.spec.crons }),
          |_| {
            if v.spec.crons.is_empty() {
              println!("{name} 没有配置 Worker 定时触发器");
            } else {
              for expr in &v.spec.crons {
                println!("{expr}  (UTC)");
              }
            }
          },
        );
        Ok(())
      }
      EdgeCronCmd::Add { name, expr, apply } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        let expr =
          expr.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut spec = v.spec;
        if !spec.crons.contains(&expr) {
          spec.crons.push(expr);
        } else if !j {
          println!("没有变化");
          return Ok(());
        }
        changes(
          c,
          vec![Change::UpsertEdgeApp { name, spec }],
          apply,
          j,
        )
        .await
      }
      EdgeCronCmd::Remove { name, expr, apply } => {
        let v: EdgeAppView =
          c.get(&format!("/api/edge/{}", seg(&name))).await?;
        let expr =
          expr.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut spec = v.spec;
        let before = spec.crons.len();
        spec.crons.retain(|c| c != &expr);
        if spec.crons.len() == before && !j {
          println!("没有变化");
          return Ok(());
        }
        changes(
          c,
          vec![Change::UpsertEdgeApp { name, spec }],
          apply,
          j,
        )
        .await
      }
    },
  }
}

fn edge_logs_path(
  name: &str,
  status: Option<&str>,
  method: Option<&str>,
  search: Option<&str>,
  duration: Option<u64>,
  json_mode: bool,
) -> String {
  let mut params = Vec::new();
  if let Some(s) = status {
    params.push(format!("status={}", seg(s)));
  }
  if let Some(m) = method {
    params.push(format!("method={}", seg(m)));
  }
  if let Some(q) = search {
    params.push(format!("search={}", seg(q)));
  }
  if let Some(d) = duration {
    params.push(format!("duration={d}"));
  }
  if json_mode {
    params.push("format=json".to_string());
  }
  let base = format!("/api/edge/{}/logs/stream", seg(name));
  if params.is_empty() {
    base
  } else {
    format!("{base}?{}", params.join("&"))
  }
}

fn kind_name(kind: EdgeKind) -> &'static str {
  match kind {
    EdgeKind::Worker => "Worker",
    EdgeKind::Pages => "Pages",
  }
}

fn line(a: &EdgeAppView) -> String {
  let state = match &a.live {
    _ if a.drift.is_some() => {
      format!("有差异：{}", a.drift.as_deref().unwrap_or_default())
    }
    None => "还没同步".to_string(),
    Some(l) => match (&l.error, l.exists) {
      (Some(e), _) => format!("读取失败：{e}"),
      (None, false) => "厂商那边不存在".to_string(),
      (None, true) => a
        .spec
        .primary_domain
        .as_ref()
        .or_else(|| a.spec.domains.first())
        .map(|d| format!("https://{d}"))
        .or_else(|| l.url.clone())
        .unwrap_or_else(|| "在线".into()),
    },
  };
  format!(
    "{:<20} {:<6} {:<20} {}",
    a.name,
    a.spec.kind.as_str(),
    a.spec.project_name(&a.name),
    state
  )
}

async fn existing(
  c: &Client,
  name: &str,
) -> CliResult<Option<EdgeAppView>> {
  match c.get(&format!("/api/edge/{}", seg(name))).await {
    Ok(v) => Ok(Some(v)),
    Err(CliError::Api(e)) if e.code == ErrorCode::NotFound => {
      Ok(None)
    }
    Err(e) => Err(e),
  }
}

async fn discover(
  c: &Client,
  account: &str,
) -> CliResult<Vec<EdgeProjectView>> {
  c.get(&format!("/api/accounts/{}/edge?sync=1", seg(account)))
    .await
}

/// 没写 `--account` 时用唯一的 Cloudflare 账号。
async fn pick_account(
  c: &Client,
  account: Option<String>,
) -> CliResult<String> {
  if let Some(a) = account {
    return Ok(a);
  }
  let all: Vec<AccountView> = c.get("/api/accounts").await?;
  let cf: Vec<&AccountView> =
    all.iter().filter(|a| a.kind == "cloudflare").collect();
  match cf.as_slice() {
    [one] => Ok(one.name.clone()),
    [] => Err(
      ApiError::invalid("还没有 Cloudflare 账号")
        .suggest("wharf ops account add <名字> --kind cloudflare")
        .into(),
    ),
    _ => Err(
      ApiError::invalid(format!(
        "有多个 Cloudflare 账号，用 --account 指定：{}",
        cf.iter()
          .map(|a| a.name.as_str())
          .collect::<Vec<_>>()
          .join("、")
      ))
      .into(),
    ),
  }
}

/// 下载 Worker 脚本到 `dir`，返回写入的文件。本地文件和线上不同时不覆盖，除非 `force`。
async fn pull(
  c: &Client,
  name: &str,
  dir: &Path,
  force: bool,
) -> CliResult<PathBuf> {
  let s: EdgeScript =
    c.get(&format!("/api/edge/{}/script", seg(name))).await?;
  let file = dir.join(&s.filename);
  if !force
    && let Ok(local) = std::fs::read_to_string(&file)
    && local != s.content
  {
    return Err(
      ApiError::invalid(format!(
        "{} 和线上不一样，没有覆盖",
        file.display()
      ))
      .with_hint("确定要用线上版本覆盖本地修改时加 --force")
      .into(),
    );
  }
  let write = || -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(&file, &s.content)
  };
  write().map_err(|e| {
    ApiError::invalid(format!("写入 {}：{e}", file.display()))
  })?;
  Ok(file)
}

fn edge_path(
  path: Option<String>,
  old: Option<&EdgeSource>,
) -> Option<String> {
  match path {
    Some(p) => (!matches!(p.as_str(), "" | "." | "./")).then_some(p),
    None => old.and_then(|o| o.path.clone()),
  }
}

fn edge_build_image(
  image: Option<String>,
  old: Option<&EdgeSource>,
) -> Option<String> {
  match image {
    Some(img) => (!img.trim().is_empty()).then_some(img),
    None => old.and_then(|o| o.build_image.clone()),
  }
}

fn parse_env_pair(pair: &str) -> Result<(String, String), ApiError> {
  let Some((k, v)) = pair.split_once('=') else {
    return Err(ApiError::invalid(format!(
      "环境变量参数 {pair} 格式不对，需要 K=V"
    )));
  };
  let key = k.trim();
  if key.is_empty() {
    return Err(ApiError::invalid("环境变量名不能为空"));
  }
  Ok((key.to_string(), v.to_string()))
}

fn parse_split_weights(
  weights: &[String],
) -> Result<Vec<(String, u8)>, ApiError> {
  if weights.is_empty() {
    return Err(ApiError::invalid(
      "至少需要提供一个 <版本>=<比例>，例如 abc123=90 def456=10",
    ));
  }
  let mut total: u32 = 0;
  let mut out = Vec::with_capacity(weights.len());
  for raw in weights {
    let Some((ver, pct_str)) = raw.split_once('=') else {
      return Err(ApiError::invalid(format!(
        "分流参数 {raw} 格式不对，需要 <版本>=<百分比>"
      )));
    };
    let ver = ver.trim();
    if ver.is_empty() {
      return Err(ApiError::invalid(format!(
        "分流参数 {raw} 缺少版本 ID"
      )));
    }
    let pct: u8 = pct_str.trim().parse().map_err(|_| {
      ApiError::invalid(format!(
        "分流比例 {pct_str} 不是有效的整数百分比（1–100）"
      ))
    })?;
    if pct == 0 || pct > 100 {
      return Err(ApiError::invalid(format!(
        "版本 {ver} 的比例 {pct} 不合法，须在 1 到 100 之间"
      )));
    }
    total += u32::from(pct);
    out.push((ver.to_string(), pct));
  }
  if total != 100 {
    return Err(ApiError::invalid(format!(
      "灰度分流比例总和须为 100，当前为 {total}"
    )));
  }
  Ok(out)
}

fn reusable_edge_source(
  old: Option<&EdgeSource>,
  adjust: bool,
) -> Option<EdgeSource> {
  old.filter(|s| s.git.is_some() || adjust).cloned()
}

/// `--script 文件`：只上传脚本，记下文件名。
async fn script_source(
  c: &Client,
  file: &Path,
) -> CliResult<EdgeSource> {
  if !file.is_file() {
    return Err(
      ApiError::invalid(format!("{} 不存在", file.display())).into(),
    );
  }
  let filename = file
    .file_name()
    .map(|f| f.to_string_lossy().to_string())
    .unwrap_or_default();
  eprintln!("上传 {}（单文件 Worker）", file.display());
  Ok(EdgeSource {
    upload: Some(upload_file(c, file).await?),
    script: Some(filename),
    ..EdgeSource::default()
  })
}

/// 本机目录：Pages 和有 wrangler 配置的 Worker 整个目录交给 wrangler，
/// 其他 Worker 找一个脚本当单文件上传。
async fn local_source(
  c: &Client,
  kind: EdgeKind,
  dir: &Path,
  old: Option<&EdgeSource>,
  path: Option<&str>,
) -> CliResult<EdgeSource> {
  let root = match path {
    Some(p) => dir.join(
      wharf_api_types::symlink::check_relative_entry(Path::new(p))?,
    ),
    None => dir.to_path_buf(),
  };
  if !root.is_dir() {
    return Err(
      ApiError::invalid(format!("目录 {} 不存在", root.display()))
        .into(),
    );
  }
  if !root
    .canonicalize()
    .ok()
    .zip(dir.canonicalize().ok())
    .is_some_and(|(root, dir)| root.starts_with(dir))
  {
    return Err(
      ApiError::invalid("构建子目录指向上传目录之外").into(),
    );
  }
  let wrangler =
    WRANGLER_CONFIGS.iter().any(|f| root.join(f).is_file());
  if kind == EdgeKind::Pages || wrangler {
    eprintln!(
      "上传 {}（{}）",
      dir.display(),
      if kind == EdgeKind::Pages {
        "Pages"
      } else {
        "wrangler 项目"
      }
    );
    return Ok(EdgeSource {
      upload: Some(upload(c, dir).await?),
      path: path.map(str::to_string),
      ..EdgeSource::default()
    });
  }
  let previous = old.and_then(|o| o.script.as_deref());
  let script = previous
    .into_iter()
    .chain(SCRIPT_NAMES)
    .find(|f| root.join(f).is_file())
    .ok_or_else(|| {
      ApiError::invalid(format!(
        "{} 里没有 wrangler 配置，也没有 worker.js / index.js",
        root.display()
      ))
      .with_hint("单文件 Worker 用 --script <文件> 指定")
    })?;
  eprintln!("上传 {}（单文件 Worker）", root.join(script).display());
  Ok(EdgeSource {
    upload: Some(upload_file(c, &root.join(script)).await?),
    script: Some(script.to_string()),
    ..EdgeSource::default()
  })
}

#[cfg(test)]
mod source_tests {
  use super::*;

  #[test]
  fn git_edge_settings_keep_source_and_inherit_path_until_cleared() {
    let old: EdgeSource = serde_json::from_value(json!({
      "git":{"repo":"https://example.test/site","ref":"prod","token_secret":"git-test"},
      "path":"docs"
    })).unwrap();
    assert_eq!(
      reusable_edge_source(Some(&old), true).unwrap().git,
      old.git
    );
    assert_eq!(edge_path(None, Some(&old)).as_deref(), Some("docs"));
    assert_eq!(edge_path(Some(".".into()), Some(&old)), None);
  }

  #[test]
  fn edge_p26_5_cli_parsing_and_split_weights() {
    use clap::Parser;

    for argv in [
      &["wharf", "edge", "env", "list", "api"][..],
      &[
        "wharf",
        "edge",
        "env",
        "set",
        "api",
        "MODE=prod",
        "KEY=[[S]]",
      ],
      &["wharf", "edge", "env", "rm", "api", "MODE"],
      &["wharf", "edge", "route", "list", "api"],
      &["wharf", "edge", "route", "add", "api", "example.test/api/*"],
      &[
        "wharf",
        "edge",
        "route",
        "remove",
        "api",
        "example.test/api/*",
      ],
      &["wharf", "edge", "deploy", "site", "--branch", "feat-1"],
      &[
        "wharf",
        "edge",
        "deploy",
        "api",
        "--upload-only",
        "--message",
        "canary",
      ],
      &[
        "wharf",
        "edge",
        "deploy",
        "site",
        "--build-image",
        "oven/bun:1-slim",
      ],
      &["wharf", "edge", "versions", "site", "--env", "all"],
      &["wharf", "edge", "split", "api", "aaa=90", "bbb=10"],
    ] {
      assert!(
        crate::Cli::try_parse_from(argv).is_ok(),
        "failed to parse: {argv:?}"
      );
    }

    // --branch 与 --upload-only 互斥
    assert!(
      crate::Cli::try_parse_from([
        "wharf",
        "edge",
        "deploy",
        "api",
        "--branch",
        "feat-1",
        "--upload-only",
      ])
      .is_err()
    );

    assert_eq!(
      parse_split_weights(&["aaa=90".into(), "bbb=10".into()])
        .unwrap(),
      vec![("aaa".into(), 90), ("bbb".into(), 10)]
    );
    assert!(
      parse_split_weights(&["aaa=80".into(), "bbb=10".into()])
        .is_err()
    );
    assert!(
      parse_split_weights(&["aaa=0".into(), "bbb=100".into()])
        .is_err()
    );
    assert!(parse_split_weights(&["aaa".into()]).is_err());
    assert_eq!(edge_build_image(Some("".into()), None), None);
  }

  #[test]
  fn edge_p26_6_cli_parsing_and_query_building() {
    use clap::Parser;

    for argv in [
      &["wharf", "edge", "logs", "api"][..],
      &[
        "wharf",
        "edge",
        "logs",
        "api",
        "--status",
        "error",
        "--method",
        "POST",
        "--search",
        "timeout",
        "--duration",
        "30",
      ],
      &["wharf", "edge", "cron", "list", "api"],
      &["wharf", "edge", "cron", "add", "api", "*/5 * * * *"],
      &["wharf", "edge", "cron", "remove", "api", "*/5 * * * *"],
      &["wharf", "edge", "quota"],
      &["wharf", "edge", "quota", "--account", "cf"],
    ] {
      assert!(
        crate::Cli::try_parse_from(argv).is_ok(),
        "failed to parse: {argv:?}"
      );
    }

    assert!(
      crate::Cli::try_parse_from([
        "wharf", "edge", "logs", "api", "--status", "bogus",
      ])
      .is_err()
    );

    assert_eq!(
      edge_logs_path(
        "api",
        Some("error"),
        Some("POST"),
        Some("a b"),
        Some(15),
        true
      ),
      "/api/edge/api/logs/stream?status=error&method=POST&search=a%20b&duration=15&format=json"
    );
    assert_eq!(
      edge_logs_path("api", None, None, None, None, false),
      "/api/edge/api/logs/stream"
    );
  }
}
