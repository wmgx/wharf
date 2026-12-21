//! `wharf gate`：门禁访问凭证（`key`）与一次性/限次临时通行链接（`pass`）。

use chrono::{DateTime, Local, Utc};
use clap::Subcommand;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  view::{
    GateKeyRequest, GateKeyView, GatePassCreateRequest,
    GatePassCreated, GatePassView,
  },
};

use crate::{
  client::{CliResult, Client, seg},
  commands::{list_edits::remove_named, out, pretty},
  share::parse_duration_range,
  token::{expiry, expiry_label, parse_non_empty_csv},
};

#[derive(Subcommand)]
pub enum GateCmd {
  /// 门禁访问凭证（给脚本或监控带 `X-Wharf-Key` 访问门禁站点）。
  #[command(subcommand)]
  Key(GateKeyCmd),
  /// 一次性/限次临时通行链接（免管理员登录临时打开单个门禁站点，可随时撤销）。
  #[command(subcommand)]
  Pass(GatePassCmd),
}

#[derive(Subcommand)]
pub enum GateKeyCmd {
  /// 创建门禁访问凭证（密钥只显示一次）。
  Add {
    name: String,
    /// 允许访问的域名，可重复传多个。
    #[arg(long = "host", required = true)]
    hosts: Vec<String>,
    /// 有效期，例如 30m、12h、7d 或 2026-12-31。
    #[arg(long)]
    expires: Option<String>,
    /// 允许访问的路径规则，逗号分隔，例如 `/api/*,/metrics`。
    #[arg(long)]
    paths: Option<String>,
    /// 允许的来源 IP/CIDR，逗号分隔，例如 `10.0.0.0/8,203.0.113.7`。
    #[arg(long)]
    from: Option<String>,
    /// 最大使用次数（1～1000000），用完最后一次后立即自动销毁。
    #[arg(long)]
    max_uses: Option<u32>,
  },
  /// 查看或修改门禁访问凭证；不带修改参数时只读查看。
  Set {
    name: String,
    /// 替换允许访问的域名列表，可重复传多个。
    #[arg(long = "host", conflicts_with_all = ["add_host", "rm_host"])]
    hosts: Vec<String>,
    /// 追加一个允许访问的域名。
    #[arg(long = "add-host")]
    add_host: Vec<String>,
    /// 移除一个允许访问的域名。
    #[arg(long = "rm-host")]
    rm_host: Vec<String>,
    /// 设置有效期（30m、12h、7d、2026-12-31 或 never）。
    #[arg(long, conflicts_with = "unset_expires")]
    expires: Option<String>,
    /// 清除有效期限制（改为永不过期）。
    #[arg(long, conflicts_with = "expires")]
    unset_expires: bool,
    /// 替换允许的路径规则（逗号分隔，传 `all` 清除路径限制）。
    #[arg(long, conflicts_with_all = ["add_path", "rm_path", "clear_paths"])]
    paths: Option<String>,
    /// 追加一条允许的路径规则。
    #[arg(long = "add-path")]
    add_path: Vec<String>,
    /// 移除一条路径规则。
    #[arg(long = "rm-path")]
    rm_path: Vec<String>,
    /// 清空路径限制（恢复全部路径）。
    #[arg(long)]
    clear_paths: bool,
    /// 替换来源 IP/CIDR 白名单（逗号分隔，传 `any` 清除来源限制）。
    #[arg(long, conflicts_with_all = ["add_from", "rm_from", "clear_from"])]
    from: Option<String>,
    /// 追加一个来源 IP/CIDR。
    #[arg(long = "add-from")]
    add_from: Vec<String>,
    /// 移除一个来源 IP/CIDR。
    #[arg(long = "rm-from")]
    rm_from: Vec<String>,
    /// 清空来源 IP 限制。
    #[arg(long)]
    clear_from: bool,
    /// 设置最大使用次数（1～1000000）。
    #[arg(long, conflicts_with = "unset_max_uses")]
    max_uses: Option<u32>,
    /// 取消使用次数上限。
    #[arg(long, conflicts_with = "max_uses")]
    unset_max_uses: bool,
    /// 只预览修改前后差异，不提交。
    #[arg(long)]
    dry_run: bool,
  },
  /// 列出全部门禁访问凭证。
  List,
  /// 删除门禁访问凭证。
  Rm { name: String },
}

#[derive(Subcommand)]
pub enum GatePassCmd {
  /// 为指定门禁域名生成一次性/限次临时通行链接（链接只显示一次）。
  Add {
    /// 目标门禁域名。
    host: String,
    /// 通行链接的有效期，例如 30m、2h、1d，最长 7d。
    #[arg(long, default_value = "2h")]
    ttl: String,
    /// 链接最多可核销次数（1～1000）。
    #[arg(long, default_value_t = 1)]
    uses: u32,
    /// 核销后临时登录态的持续时长（5m～7d），默认等于 `--ttl`。
    #[arg(long)]
    session_ttl: Option<String>,
    /// 备注，例如使用人或用途。
    #[arg(long, default_value = "")]
    note: String,
  },
  /// 列出尚未撤销的临时通行证。
  List,
  /// 立即撤销指定临时通行证（同时失效已签发的临时会话）。
  Rm { id: String },
}

fn format_ts_left(ms: i64) -> String {
  let Some(dt) = DateTime::from_timestamp_millis(ms) else {
    return ms.to_string();
  };
  let at = dt.with_timezone(&Local).format("%m-%d %H:%M");
  format!("{at}（{}）", expiry_label(dt - Utc::now()))
}

fn push_unique(items: &mut Vec<String>, values: &[String]) {
  for v in values {
    let trimmed = v.trim();
    if !trimmed.is_empty() && !items.iter().any(|x| x == trimmed) {
      items.push(trimmed.to_string());
    }
  }
}

pub async fn run(c: &Client, cmd: GateCmd, j: bool) -> CliResult<()> {
  match cmd {
    GateCmd::Key(cmd) => run_key(c, cmd, j).await,
    GateCmd::Pass(cmd) => run_pass(c, cmd, j).await,
  }
}

async fn run_key(
  c: &Client,
  cmd: GateKeyCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    GateKeyCmd::List => {
      let rows: Vec<GateKeyView> = c.get("/api/gate/keys").await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有门禁访问凭证");
          return;
        }
        for row in rows {
          let mut limits = Vec::new();
          if let Some(exp) = row.expires_at {
            limits.push(format!("有效期 {}", format_ts_left(exp)));
          }
          if !row.paths.is_empty() {
            limits.push(format!("路径 {}", row.paths.join(",")));
          }
          if !row.allowed_from.is_empty() {
            limits
              .push(format!("来源 {}", row.allowed_from.join(",")));
          }
          if let Some(max) = row.max_uses {
            limits.push(format!("次数 {}/{max}", row.used_count));
          }
          let limit_text = if limits.is_empty() {
            "-".into()
          } else {
            limits.join(" · ")
          };
          let last_used = row
            .last_used_at
            .and_then(DateTime::from_timestamp_millis)
            .map(|t| {
              t.with_timezone(&Local)
                .format("%m-%d %H:%M")
                .to_string()
            })
            .unwrap_or_else(|| "没用过".into());
          println!(
            "{}\t{}\t{}\t{}",
            row.name,
            row.hosts.join("、"),
            limit_text,
            last_used,
          );
        }
      });
    }
    GateKeyCmd::Add {
      name,
      hosts,
      expires,
      paths,
      from,
      max_uses,
    } => {
      let expires_at = expires
        .as_deref()
        .map(|v| expiry(v, false))
        .transpose()?
        .flatten()
        .map(|t| t.timestamp_millis());
      let paths = paths
        .as_deref()
        .map(|v| parse_non_empty_csv("--paths", v, None))
        .transpose()?
        .unwrap_or_default();
      let allowed_from = from
        .as_deref()
        .map(|v| parse_non_empty_csv("--from", v, None))
        .transpose()?
        .unwrap_or_default();
      let req = GateKeyRequest {
        hosts,
        expires_at,
        paths,
        allowed_from,
        max_uses,
      };
      let result: Value = c
        .put(&format!("/api/gate/keys/{}", seg(&name)), &req)
        .await?;
      out(j, &result, |v| {
        if let Some(w) = v["warning"].as_str() {
          eprintln!("注意：{w}");
        }
        if let Some(key) = v["key"].as_str() {
          println!("{key}");
        } else {
          println!("已更新门禁访问凭证 {name}");
        }
      });
    }
    GateKeyCmd::Set {
      name,
      hosts,
      add_host,
      rm_host,
      expires,
      unset_expires,
      paths,
      add_path,
      rm_path,
      clear_paths,
      from,
      add_from,
      rm_from,
      clear_from,
      max_uses,
      unset_max_uses,
      dry_run,
    } => {
      let rows: Vec<GateKeyView> = c.get("/api/gate/keys").await?;
      let row = rows
        .into_iter()
        .find(|r| r.name == name)
        .ok_or_else(|| {
          ApiError::not_found(format!("门禁访问凭证 {name} 不存在"))
            .suggest("wharf network gate key list")
        })?;
      let editing = !hosts.is_empty()
        || !add_host.is_empty()
        || !rm_host.is_empty()
        || expires.is_some()
        || unset_expires
        || paths.is_some()
        || !add_path.is_empty()
        || !rm_path.is_empty()
        || clear_paths
        || from.is_some()
        || !add_from.is_empty()
        || !rm_from.is_empty()
        || clear_from
        || max_uses.is_some()
        || unset_max_uses;
      if !editing {
        if dry_run {
          return Err(
            ApiError::invalid("--dry-run 需要指定修改项").into(),
          );
        }
        out(j, &row, pretty);
        return Ok(());
      }
      let before = GateKeyRequest {
        hosts: row.hosts,
        expires_at: row.expires_at,
        paths: row.paths,
        allowed_from: row.allowed_from,
        max_uses: row.max_uses,
      };
      let mut after = before.clone();
      if !hosts.is_empty() {
        after.hosts = hosts;
      } else {
        for h in &rm_host {
          remove_named(&mut after.hosts, h, "域名", String::as_str)?;
        }
        push_unique(&mut after.hosts, &add_host);
      }
      if unset_expires {
        after.expires_at = None;
      } else if let Some(raw) = expires {
        after.expires_at =
          expiry(&raw, true)?.map(|t| t.timestamp_millis());
      }
      if clear_paths {
        after.paths.clear();
      } else if let Some(raw) = paths {
        after.paths =
          parse_non_empty_csv("--paths", &raw, Some("all"))?;
      } else {
        for p in &rm_path {
          remove_named(&mut after.paths, p, "路径", String::as_str)?;
        }
        push_unique(&mut after.paths, &add_path);
      }
      if clear_from {
        after.allowed_from.clear();
      } else if let Some(raw) = from {
        after.allowed_from =
          parse_non_empty_csv("--from", &raw, Some("any"))?;
      } else {
        for f in &rm_from {
          remove_named(
            &mut after.allowed_from,
            f,
            "来源",
            String::as_str,
          )?;
        }
        push_unique(&mut after.allowed_from, &add_from);
      }
      if unset_max_uses {
        after.max_uses = None;
      } else if let Some(n) = max_uses {
        after.max_uses = Some(n);
      }
      if dry_run {
        return crate::preview::show(
          j,
          &format!("gate-key/{name}"),
          &json!(before),
          &json!(after),
        );
      }
      let result: Value = c
        .put(&format!("/api/gate/keys/{}", seg(&name)), &after)
        .await?;
      out(j, &result, |v| {
        if let Some(w) = v["warning"].as_str() {
          eprintln!("注意：{w}");
        }
        println!("已修改门禁访问凭证 {name}");
      });
    }
    GateKeyCmd::Rm { name } => {
      let result: Value =
        c.delete(&format!("/api/gate/keys/{}", seg(&name))).await?;
      out(j, &result, |_| println!("已删除"));
    }
  }
  Ok(())
}

async fn run_pass(
  c: &Client,
  cmd: GatePassCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    GatePassCmd::Add {
      host,
      ttl,
      uses,
      session_ttl,
      note,
    } => {
      let ttl_dur = parse_duration_range(
        &ttl,
        60,
        7 * 86400,
        "链接有效期须在 1 分钟到 7 天之间",
      )
      .map_err(ApiError::invalid)?;
      let session_ttl_secs = session_ttl
        .as_deref()
        .map(|s| {
          parse_duration_range(
            s,
            5 * 60,
            7 * 86400,
            "临时会话时长须在 5 分钟到 7 天之间",
          )
          .map(|d| d.as_secs())
        })
        .transpose()
        .map_err(ApiError::invalid)?;
      let req = GatePassCreateRequest {
        host,
        ttl_secs: ttl_dur.as_secs(),
        max_uses: uses,
        session_ttl_secs,
        note,
      };
      let created: GatePassCreated =
        c.post("/api/gate/passes", &req).await?;
      out(j, &created, |v| {
        println!(
          "临时通行链接（只显示这一次）：\n{}\n编号：{}\t域名：{}\t次数：0/{}\t链接到期：{}\t会话时长：{}s",
          v.url,
          v.pass.id,
          v.pass.host,
          v.pass.max_uses,
          format_ts_left(v.pass.expires_at),
          v.pass.session_ttl_secs,
        );
      });
    }
    GatePassCmd::List => {
      let rows: Vec<GatePassView> = c.get("/api/gate/passes").await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有临时通行证");
          return;
        }
        for row in rows {
          let state = if row.expired {
            "已过期"
          } else if row.exhausted {
            "已用完"
          } else {
            "有效"
          };
          let note = if row.note.is_empty() {
            "-"
          } else {
            row.note.as_str()
          };
          println!(
            "{}\t{}\t{}/{}\t{}\t活跃会话:{}\t{}\t{}",
            row.id,
            row.host,
            row.used_count,
            row.max_uses,
            state,
            row.active_sessions,
            format_ts_left(row.expires_at),
            note,
          );
        }
      });
    }
    GatePassCmd::Rm { id } => {
      let result: Value =
        c.delete(&format!("/api/gate/passes/{}", seg(&id))).await?;
      out(j, &result, |v| {
        if v["removed"].as_bool() == Some(true) {
          println!(
            "已撤销临时通行证 {id}（已签发的临时会话将在 15 秒内失效）"
          );
        } else {
          println!("临时通行证 {id} 不存在或已撤销");
        }
      });
    }
  }
  Ok(())
}
