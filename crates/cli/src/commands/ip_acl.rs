//! 24-2 来源 IP 封禁（`route ban`）与临时敲门放行（`allow-me`）CLI。

use clap::{Args, Subcommand};
use wharf_api_types::{
  ApiError,
  view::{
    AllowLeaseView, AllowMeRequest, AllowMeResult, AutoBanConfig,
    AutoBanMode, AutoBanScopePolicy, AutoBanView,
    AutoBanWhitelistRequest, IpAclSyncResult, IpBanCreateResult,
    IpBanEnableRequest, IpBanRequest, IpBanScopeKind, IpBanView,
  },
};

use super::{CliResult, Client, out, out_quiet, seg};

pub(super) fn parse_ttl_secs(raw: &str) -> Result<u64, ApiError> {
  let s = raw.trim().to_ascii_lowercase();
  if s.len() < 2 {
    return Err(ApiError::invalid(format!(
      "时长 {raw} 格式不对，例如 30m、4h、7d"
    )));
  }
  let (num, unit) = s.split_at(s.len() - 1);
  let n: u64 = num.parse().map_err(|_| {
    ApiError::invalid(format!(
      "时长 {raw} 格式不对，例如 30m、4h、7d"
    ))
  })?;
  let mult = match unit {
    "s" => 1,
    "m" => 60,
    "h" => 3600,
    "d" => 86400,
    _ => {
      return Err(ApiError::invalid(format!(
        "时长 {raw} 单位不支持，用 s、m、h 或 d"
      )));
    }
  };
  n.checked_mul(mult).filter(|v| *v > 0).ok_or_else(|| {
    ApiError::invalid(format!("时长 {raw} 太大或为 0"))
  })
}

#[derive(Subcommand)]
pub enum RouteBanCmd {
  /// 列出全部来源 IP/CIDR 封禁记录。
  List,
  /// 立即封禁来源 IP 或 CIDR（自动热重载受影响在线 Caddy 网关）。
  Add {
    cidr: String,
    /// 仅在指定 Caddy 入口生效（不填且不指定 --route 时全局生效）。
    #[arg(long, conflicts_with = "route")]
    gateway: Option<String>,
    /// 仅在指定域名路由生效。
    #[arg(long, conflicts_with = "gateway")]
    route: Option<String>,
    /// 临时封禁时长，例如 30m、24h、7d；不填为永久封禁。
    #[arg(long)]
    ttl: Option<String>,
    /// 封禁原因说明。
    #[arg(long, default_value = "")]
    reason: String,
    /// 允许封禁受管服务器公网 IP、可信代理或当前调用方来源 IP。
    #[arg(long)]
    force: bool,
  },
  /// 停用或彻底删除指定编号的封禁记录（默认软停用保留，加 --purge 彻底删除）。
  Rm {
    id: String,
    /// 彻底删除该记录（默认仅软停用保留，可随时用 enable 按原时长恢复）。
    #[arg(long)]
    purge: bool,
  },
  /// 按原时长重新启用已停用或已过期的封禁记录。
  Enable {
    id: String,
    /// 允许封禁受管服务器公网 IP、可信代理或当前调用方来源 IP。
    #[arg(long)]
    force: bool,
  },
  /// 查看或配置自动封禁策略与白名单。
  #[command(subcommand)]
  Auto(AutoBanCmd),
}

#[derive(Subcommand)]
pub enum AutoBanCmd {
  /// 查看当前自动封禁策略、受保护范围和最近记录。
  Show,
  /// 修改自动封禁策略参数（只改传入的选项）。
  Set {
    /// 目标规则：401（401/403 异常）、scanner（扫描器拦截）、lockout（登录/门禁防爆破）。
    #[arg(long, value_parser = ["401", "scanner", "lockout"])]
    rule: Option<String>,
    /// 运行模式：off（关闭）、suggest（仅建议）、auto（自动封禁）。
    #[arg(long, value_parser = ["off", "suggest", "auto"])]
    mode: Option<String>,
    /// 单 IP 窗口内最少命中次数。
    #[arg(long)]
    min_hits: Option<u32>,
    /// 单 IP 异常请求占比下限（0..=100）。
    #[arg(long)]
    min_error_pct: Option<u8>,
    /// 统计窗口（分钟）。
    #[arg(long)]
    window: Option<u32>,
    /// 首次封禁时长（如 1h、24h）。
    #[arg(long)]
    ttl: Option<String>,
    /// 24 小时内重复触发升级后的封禁时长（如 24h、7d）。
    #[arg(long)]
    repeat_ttl: Option<String>,
    /// 作用域策略：adaptive（单域封单域、多域全局封）、route、global。
    #[arg(long, value_parser = ["adaptive", "route", "global"])]
    scope: Option<String>,
    /// 生效自动封禁条数上限（1..=2000）。
    #[arg(long)]
    max_active: Option<u32>,
  },
  /// 将 IP/CIDR 或 `@server:<机>` 加入自动封禁白名单，可选顺手解除一条封禁。
  WhitelistAdd {
    entry: String,
    #[arg(long)]
    unban: Option<String>,
  },
  /// 从自动封禁白名单移除条目。
  WhitelistRm { entry: String },
  /// 立即执行一轮自动封禁评估。
  Run {
    /// 只记录观察建议，不下发封禁。
    #[arg(long)]
    dry_run: bool,
  },
}

pub(super) async fn run_ban(
  c: &Client,
  cmd: RouteBanCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    RouteBanCmd::List => {
      let rows: Vec<IpBanView> = c.get("/api/ip-acl/bans").await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有来源 IP 封禁记录");
          return;
        }
        for row in rows {
          let scope = match row.scope_kind {
            IpBanScopeKind::Global => "global".to_string(),
            IpBanScopeKind::Gateway => {
              format!("gateway:{}", row.scope_target)
            }
            IpBanScopeKind::Route => {
              format!("route:{}", row.scope_target)
            }
          };
          let exp = row
            .expires_at
            .map(|ms| format!("{ms}"))
            .unwrap_or_else(|| "永久".into());
          let state = if row.disabled {
            "已停用"
          } else if row.expired {
            "已过期"
          } else {
            "生效中"
          };
          println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            row.id,
            row.cidr,
            scope,
            state,
            exp,
            if row.reason.is_empty() {
              "-"
            } else {
              &row.reason
            }
          );
        }
      });
    }
    RouteBanCmd::Add {
      cidr,
      gateway,
      route,
      ttl,
      reason,
      force,
    } => {
      let ttl_secs =
        ttl.as_deref().map(parse_ttl_secs).transpose()?;
      let (scope_kind, scope_target) = match (gateway, route) {
        (Some(gw), None) => (IpBanScopeKind::Gateway, gw),
        (None, Some(host)) => (IpBanScopeKind::Route, host),
        (None, None) => (IpBanScopeKind::Global, String::new()),
        _ => unreachable!(),
      };
      let req = IpBanRequest {
        cidr,
        scope_kind,
        scope_target,
        ttl_secs,
        reason,
        force,
      };
      let res: IpBanCreateResult =
        c.post("/api/ip-acl/bans", &req).await?;
      out(j, &res, |r| {
        println!(
          "已封禁 {}（编号 {}），已同步网关：{}",
          r.ban.cidr,
          r.ban.id,
          if r.synced_gateways.is_empty() {
            "无".into()
          } else {
            r.synced_gateways.join("、")
          }
        );
        for w in &r.sync_warnings {
          eprintln!("注意：{w}");
        }
      });
    }
    RouteBanCmd::Rm { id, purge } => {
      let path = if purge {
        format!("/api/ip-acl/bans/{}?purge=true", seg(&id))
      } else {
        format!("/api/ip-acl/bans/{}", seg(&id))
      };
      let res: IpAclSyncResult = c.delete(&path).await?;
      out(j, &res, |r| {
        println!(
          "{} {id}，已同步网关：{}",
          if purge {
            "已彻底删除封禁"
          } else {
            "已停用封禁"
          },
          if r.synced_gateways.is_empty() {
            "无".into()
          } else {
            r.synced_gateways.join("、")
          }
        );
        for w in &r.sync_warnings {
          eprintln!("注意：{w}");
        }
      });
    }
    RouteBanCmd::Enable { id, force } => {
      let req = IpBanEnableRequest { force };
      let res: IpBanCreateResult = c
        .post(&format!("/api/ip-acl/bans/{}/enable", seg(&id)), &req)
        .await?;
      out(j, &res, |r| {
        println!(
          "已重新启用封禁 {}（编号 {}），已同步网关：{}",
          r.ban.cidr,
          r.ban.id,
          if r.synced_gateways.is_empty() {
            "无".into()
          } else {
            r.synced_gateways.join("、")
          }
        );
        for w in &r.sync_warnings {
          eprintln!("注意：{w}");
        }
      });
    }
    RouteBanCmd::Auto(sub) => run_auto_ban(c, sub, j).await?,
  }
  Ok(())
}

fn mode_text(mode: AutoBanMode) -> &'static str {
  match mode {
    AutoBanMode::Off => "关闭",
    AutoBanMode::Suggest => "仅建议",
    AutoBanMode::Auto => "自动封禁",
  }
}

fn scope_policy_text(scope: AutoBanScopePolicy) -> &'static str {
  match scope {
    AutoBanScopePolicy::Adaptive => "智能（单域/多域全局）",
    AutoBanScopePolicy::Route => "仅单域名",
    AutoBanScopePolicy::Global => "全局",
  }
}

fn print_auto_ban(v: &AutoBanView) {
  let rows = [
    ("401/403 异常", &v.config.http_401_403),
    ("扫描器拦截", &v.config.scanner),
    ("登录/门禁防爆破", &v.config.login_lockout),
  ];
  for (name, r) in rows {
    println!(
      "{name}\t{}\t命中>={} / {}m\t占比>={}%\t作用域:{}\t首次 {}s / 重复 {}s",
      mode_text(r.mode),
      r.min_hits,
      r.window_mins,
      r.min_error_pct,
      scope_policy_text(r.scope),
      r.ban_ttl_secs,
      r.repeat_ttl_secs,
    );
  }
  println!(
    "当前生效自动封禁：{}/{}",
    v.active_auto_bans, v.config.max_active_bans
  );
  if !v.config.whitelist.is_empty() {
    println!("手动白名单：{}", v.config.whitelist.join("、"));
  }
  if !v.recent_events.is_empty() {
    println!("最近记录（最多显示 10 条）：");
    for ev in v.recent_events.iter().take(10) {
      let scope = match ev.scope_kind {
        IpBanScopeKind::Global => "全局".to_string(),
        IpBanScopeKind::Gateway => {
          format!("gateway:{}", ev.scope_target)
        }
        IpBanScopeKind::Route => format!("route:{}", ev.scope_target),
      };
      println!(
        "  {}\t{}\t{}\t{}\t{}",
        ev.rule_id, ev.action, ev.ip, scope, ev.reason
      );
    }
  }
}

async fn run_auto_ban(
  c: &Client,
  cmd: AutoBanCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    AutoBanCmd::Show => {
      let view: AutoBanView = c.get("/api/ip-acl/auto-ban").await?;
      out(j, &view, print_auto_ban);
    }
    AutoBanCmd::Set {
      rule,
      mode,
      min_hits,
      min_error_pct,
      window,
      ttl,
      repeat_ttl,
      scope,
      max_active,
    } => {
      let view: AutoBanView = c.get("/api/ip-acl/auto-ban").await?;
      let mut cfg: AutoBanConfig = view.config;
      if let Some(max) = max_active {
        cfg.max_active_bans = max;
      }
      let rule_opts_set = mode.is_some()
        || min_hits.is_some()
        || min_error_pct.is_some()
        || window.is_some()
        || ttl.is_some()
        || repeat_ttl.is_some()
        || scope.is_some();
      if rule_opts_set {
        let Some(rule_name) = rule.as_deref() else {
          return Err(
            ApiError::invalid(
              "修改规则参数时请指定 --rule（401、scanner 或 lockout）",
            )
            .into(),
          );
        };
        let target = match rule_name {
          "401" => &mut cfg.http_401_403,
          "scanner" => &mut cfg.scanner,
          "lockout" => &mut cfg.login_lockout,
          _ => unreachable!(),
        };
        if let Some(m) = mode.as_deref() {
          target.mode = match m {
            "off" => AutoBanMode::Off,
            "suggest" => AutoBanMode::Suggest,
            "auto" => AutoBanMode::Auto,
            _ => unreachable!(),
          };
        }
        if let Some(n) = min_hits {
          target.min_hits = n;
        }
        if let Some(p) = min_error_pct {
          target.min_error_pct = p;
        }
        if let Some(w) = window {
          target.window_mins = w;
        }
        if let Some(t) = ttl.as_deref() {
          target.ban_ttl_secs = parse_ttl_secs(t)?;
        }
        if let Some(t) = repeat_ttl.as_deref() {
          target.repeat_ttl_secs = parse_ttl_secs(t)?;
        }
        if let Some(s) = scope.as_deref() {
          target.scope = match s {
            "adaptive" => AutoBanScopePolicy::Adaptive,
            "route" => AutoBanScopePolicy::Route,
            "global" => AutoBanScopePolicy::Global,
            _ => unreachable!(),
          };
        }
      }
      let updated: AutoBanView =
        c.put("/api/ip-acl/auto-ban", &cfg).await?;
      out(j, &updated, print_auto_ban);
    }
    AutoBanCmd::WhitelistAdd { entry, unban } => {
      let req = AutoBanWhitelistRequest {
        entry,
        unban_id: unban,
      };
      let updated: AutoBanView =
        c.post("/api/ip-acl/auto-ban/whitelist", &req).await?;
      out(j, &updated, print_auto_ban);
    }
    AutoBanCmd::WhitelistRm { entry } => {
      let view: AutoBanView = c.get("/api/ip-acl/auto-ban").await?;
      let mut cfg = view.config;
      let target = entry.trim();
      cfg.whitelist.retain(|e| e != target);
      let updated: AutoBanView =
        c.put("/api/ip-acl/auto-ban", &cfg).await?;
      out(j, &updated, print_auto_ban);
    }
    AutoBanCmd::Run { dry_run } => {
      let path = if dry_run {
        "/api/ip-acl/auto-ban/run?dry_run=true"
      } else {
        "/api/ip-acl/auto-ban/run"
      };
      let updated: AutoBanView =
        c.post(path, &serde_json::json!({})).await?;
      out(j, &updated, print_auto_ban);
    }
  }
  Ok(())
}

#[derive(Subcommand)]
pub enum AllowMeCmd {
  /// 列出全部临时敲门放行租约。
  List,
  /// 停用或彻底删除指定编号的临时放行租约（默认软停用保留，加 --purge 彻底删除）。
  Rm {
    id: String,
    /// 彻底删除该记录（默认仅软停用保留，可随时用 enable 按原时长恢复）。
    #[arg(long)]
    purge: bool,
  },
  /// 按原时长重新启用已停用或已过期的临时放行租约。
  Enable { id: String },
}

#[derive(Args, Default)]
pub struct AllowMeArgs {
  /// 要临时放行的路由域名（需已启用 allow_ips）。
  #[arg(long, conflicts_with = "forward")]
  pub route: Option<String>,
  /// 要临时放行的四层转发，格式 `<网关>:<端口>` 或 `<网关>:udp/<端口>`。
  #[arg(long, conflicts_with = "route")]
  pub forward: Option<String>,
  /// 放行时长，例如 30m、4h、1d（默认 4h，最长 7d）。
  #[arg(long)]
  pub ttl: Option<String>,
  /// 显式指定放行 IP/CIDR（不填自动取当前调用方公网 IP）。
  #[arg(long)]
  pub ip: Option<String>,
  /// 备注说明。
  #[arg(long, default_value = "")]
  pub note: String,
}

pub(super) async fn run_allow_me(
  c: &Client,
  cmd: Option<AllowMeCmd>,
  args: AllowMeArgs,
  j: bool,
) -> CliResult<()> {
  if let Some(cmd) = cmd {
    match cmd {
      AllowMeCmd::List => return list_leases(c, j).await,
      AllowMeCmd::Rm { id, purge } => {
        let path = if purge {
          format!("/api/ip-acl/leases/{}?purge=true", seg(&id))
        } else {
          format!("/api/ip-acl/leases/{}", seg(&id))
        };
        let res: IpAclSyncResult = c.delete(&path).await?;
        out(j, &res, |r| {
          println!(
            "{} {id}，已同步网关：{}",
            if purge {
              "已彻底删除临时放行"
            } else {
              "已停用临时放行"
            },
            if r.synced_gateways.is_empty() {
              "无".into()
            } else {
              r.synced_gateways.join("、")
            }
          );
          for w in &r.sync_warnings {
            eprintln!("注意：{w}");
          }
        });
        return Ok(());
      }
      AllowMeCmd::Enable { id } => {
        let res: AllowMeResult = c
          .post(
            &format!("/api/ip-acl/leases/{}/enable", seg(&id)),
            &serde_json::json!({}),
          )
          .await?;
        out(j, &res, |r| {
          println!(
            "已重新启用临时放行 {} 到 {}（编号 {}），已同步网关：{}",
            r.lease.cidr,
            r.lease.target_key,
            r.lease.id,
            if r.synced_gateways.is_empty() {
              "无".into()
            } else {
              r.synced_gateways.join("、")
            }
          );
          for w in &r.sync_warnings {
            eprintln!("注意：{w}");
          }
        });
        return Ok(());
      }
    }
  }
  if args.route.is_none()
    && args.forward.is_none()
    && args.ttl.is_none()
    && args.ip.is_none()
    && args.note.is_empty()
  {
    return list_leases(c, j).await;
  }
  let ttl_secs =
    args.ttl.as_deref().map(parse_ttl_secs).transpose()?;
  let req = AllowMeRequest {
    route: args.route,
    forward: args.forward,
    ttl_secs,
    ip: args.ip,
    note: args.note,
  };
  let res: AllowMeResult =
    c.post("/api/ip-acl/allow-me", &req).await?;
  out_quiet(
    j,
    &res,
    |r| vec![r.lease.id.clone()],
    |r| {
      println!(
        "已临时放行 {} 到 {}（编号 {}），已同步网关：{}",
        r.lease.cidr,
        r.lease.target_key,
        r.lease.id,
        if r.synced_gateways.is_empty() {
          "无".into()
        } else {
          r.synced_gateways.join("、")
        }
      );
      for w in &r.sync_warnings {
        eprintln!("注意：{w}");
      }
    },
  );
  Ok(())
}

async fn list_leases(c: &Client, j: bool) -> CliResult<()> {
  let rows: Vec<AllowLeaseView> = c.get("/api/ip-acl/leases").await?;
  out(j, &rows, |rows| {
    if rows.is_empty() {
      println!("没有临时敲门放行记录");
      return;
    }
    for row in rows {
      println!(
        "{}\t{}\t{}\t{}\t{}",
        row.id,
        row.cidr,
        row.target_key,
        if row.disabled {
          "已停用"
        } else if row.expired {
          "已过期"
        } else {
          "生效中"
        },
        if row.note.is_empty() { "-" } else { &row.note }
      );
    }
  });
  Ok(())
}
