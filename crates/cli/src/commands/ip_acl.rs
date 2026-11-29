//! 24-2 来源 IP 封禁（`route ban`）与临时敲门放行（`allow-me`）CLI。

use clap::{Args, Subcommand};
use wharf_api_types::{
  ApiError,
  view::{
    AllowLeaseView, AllowMeRequest, AllowMeResult, IpAclSyncResult,
    IpBanCreateResult, IpBanRequest, IpBanScopeKind, IpBanView,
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
    /// 允许封禁包含当前调用方来源 IP 的网段。
    #[arg(long)]
    force: bool,
  },
  /// 解除指定编号的封禁记录（自动热重载受影响在线网关）。
  Rm { id: String },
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
          println!(
            "{}\t{}\t{}\t{}\t{}",
            row.id,
            row.cidr,
            scope,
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
    RouteBanCmd::Rm { id } => {
      let res: IpAclSyncResult =
        c.delete(&format!("/api/ip-acl/bans/{}", seg(&id))).await?;
      out(j, &res, |r| {
        println!(
          "已解除封禁 {id}，已同步网关：{}",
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
  }
  Ok(())
}

#[derive(Subcommand)]
pub enum AllowMeCmd {
  /// 列出全部临时敲门放行租约。
  List,
  /// 立即撤销指定编号的临时放行租约。
  Rm { id: String },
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
      AllowMeCmd::Rm { id } => {
        let res: IpAclSyncResult = c
          .delete(&format!("/api/ip-acl/leases/{}", seg(&id)))
          .await?;
        out(j, &res, |r| {
          println!(
            "已撤销临时放行 {id}，已同步网关：{}",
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
        if row.expired {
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
