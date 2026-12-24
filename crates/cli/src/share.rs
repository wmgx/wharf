//! `wharf share`：临时分享列表、创建（支持 --gate/--auth/--pin/--max-uses/--keep）、续期与一键清理。

use std::time::Duration;

use chrono::{DateTime, Local, Utc};
use clap::{Args, Subcommand};
use serde_json::json;
use wharf_api_types::{
  ApiError, normalize_host, share_pin,
  spec::{
    Change, GatewayKind, RouteSpec, SsoMode, SsoSpec, route_url,
  },
  view::{GatewayView, RouteView, ShareProtection, ShareView},
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client},
  commands::{changes, out},
};

#[derive(Subcommand)]
pub enum ShareCmd {
  /// 列出全部临时分享。
  List,
  /// 延长已有临时分享的有效期（可选调整次数上限或到期保留）。例：`wharf route share renew <host> --ttl 4h --apply`。
  Renew {
    /// 临时分享域名。
    host: String,
    /// 新的剩余有效期，例如 30m、2h、1d，最长 7d。
    #[arg(long)]
    ttl: String,
    /// 调整最大访问次数（1～100000）。续期后计数自动归零。
    #[arg(long, conflicts_with = "unset_max_uses")]
    max_uses: Option<u32>,
    /// 取消访问次数上限。
    #[arg(long, conflicts_with = "max_uses")]
    unset_max_uses: bool,
    /// 到期后保留路由和 DNS，不自动清理。
    #[arg(long, conflicts_with = "no_keep")]
    keep: bool,
    /// 恢复到期后自动清理路由和 DNS。
    #[arg(long, conflicts_with = "keep")]
    no_keep: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 一键清理全部已过期的临时分享（删除路由与 DNS）。
  Prune {
    /// 同时清理尚未过期但访问次数已用完的分享。
    #[arg(long)]
    exhausted: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Args, Default)]
pub struct ShareCreateArgs {
  /// 要分享的服务名；不填任何参数时列出全部临时分享。
  pub name: Option<String>,
  /// 多久后失效，例如 30m、2h、1d，最长 7d。
  #[arg(long)]
  pub ttl: Option<String>,
  /// 端口名，服务只有一个端口时可以不填。
  #[arg(long)]
  pub port: Option<String>,
  /// 入口，不填用默认入口。
  #[arg(long)]
  pub gateway: Option<String>,
  /// 入口开了多个泛域名证书时选一个 zone。
  #[arg(long)]
  pub zone: Option<String>,
  /// 启用门禁保护（需 Wharf 管理员登录、门禁密钥或临时通行证）。
  #[arg(long, conflicts_with_all = ["auth", "pin", "max_uses"])]
  pub gate: bool,
  /// 启用基础认证保护。
  #[arg(long, conflicts_with_all = ["gate", "pin", "max_uses"])]
  pub auth: bool,
  /// 设置分享访问密码：传 `auto` 自动生成 6 位数字密码，或传入 4～64 位自定义密码。
  #[arg(long, conflicts_with_all = ["gate", "auth"])]
  pub pin: Option<String>,
  /// 限制允许解锁/访问的最大次数（1～100000）。
  #[arg(long, conflicts_with_all = ["gate", "auth"])]
  pub max_uses: Option<u32>,
  /// 到期后保留路由和 DNS，不自动清理（默认到期后自动清理）。
  #[arg(long)]
  pub keep: bool,
  #[command(flatten)]
  pub apply: ApplyFlags,
}

impl ShareCreateArgs {
  fn has_create_flags(&self) -> bool {
    self.ttl.is_some()
      || self.port.is_some()
      || self.gateway.is_some()
      || self.zone.is_some()
      || self.gate
      || self.auth
      || self.pin.is_some()
      || self.max_uses.is_some()
      || self.keep
      || self.apply.apply
  }
}

pub(crate) fn parse_duration_range(
  s: &str,
  min_secs: u64,
  max_secs: u64,
  range_hint: &str,
) -> Result<Duration, String> {
  let s = s.trim();
  let (num, unit) = s.split_at(
    s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()),
  );
  let n: u64 = num.parse().map_err(|_| format!("时长写错了：{s}"))?;
  let factor = match unit {
    "s" => 1,
    "" | "m" => 60,
    "h" => 3600,
    "d" => 86400,
    _ => return Err(format!("时长单位只能是 s、m、h、d：{s}")),
  };
  let secs = n
    .checked_mul(factor)
    .filter(|n| (min_secs..=max_secs).contains(n))
    .ok_or_else(|| range_hint.to_string())?;
  Ok(Duration::from_secs(secs))
}

pub(crate) fn share_ttl(s: &str) -> Result<Duration, String> {
  parse_duration_range(s, 60, 7 * 86400, "时长要在 1 分钟到 7 天之间")
}

fn protection_label(p: ShareProtection) -> &'static str {
  match p {
    ShareProtection::Public => "公开",
    ShareProtection::Gate => "门禁",
    ShareProtection::Auth => "基础认证",
    ShareProtection::Pin => "访问密码",
  }
}

fn format_expiry(ms: i64, expired: bool) -> String {
  let Some(dt) = DateTime::from_timestamp_millis(ms) else {
    return ms.to_string();
  };
  let at = dt.with_timezone(&Local).format("%m-%d %H:%M");
  if expired {
    format!("{at}（已过期）")
  } else {
    let left = dt - Utc::now();
    format!("{at}（{}）", crate::token::expiry_label(left))
  }
}

async fn list(c: &Client, j: bool) -> CliResult<()> {
  let rows: Vec<ShareView> = c.get("/api/shares").await?;
  out(j, &rows, |rows| {
    if rows.is_empty() {
      println!("没有临时分享");
      return;
    }
    for row in rows {
      let uses = match row.max_uses {
        Some(max) if row.exhausted => {
          format!("{}/{max}（已用完）", row.used_count)
        }
        Some(max) => format!("{}/{max}", row.used_count),
        None => "-".into(),
      };
      let policy = if row.keep {
        "到期保留"
      } else {
        "自动清理"
      };
      println!(
        "{}\t{}\t{}\t{}\t{}\t{}",
        row.url,
        row.service,
        protection_label(row.protection),
        uses,
        policy,
        format_expiry(row.expires_at, row.expired),
      );
    }
  });
  Ok(())
}

pub async fn run(
  c: &Client,
  cmd: Option<ShareCmd>,
  create: ShareCreateArgs,
  j: bool,
) -> CliResult<()> {
  match cmd {
    Some(ShareCmd::List) => return list(c, j).await,
    Some(ShareCmd::Renew {
      host,
      ttl,
      max_uses,
      unset_max_uses,
      keep,
      no_keep,
      apply,
    }) => {
      let ttl = share_ttl(&ttl).map_err(ApiError::invalid)?;
      if let Some(n) = max_uses
        && !(1..=100_000).contains(&n)
      {
        return Err(
          ApiError::invalid("访问次数上限须在 1 到 100000 之间")
            .into(),
        );
      }
      let host = normalize_host(&host);
      let routes: Vec<RouteView> = c.get("/api/routes").await?;
      let route = routes
        .into_iter()
        .find(|r| r.spec.hostname == host)
        .ok_or_else(|| {
          ApiError::not_found(format!("路由 {host} 不存在"))
            .suggest("wharf route share list")
        })?;
      if route.spec.expires_at.is_none() {
        return Err(
          ApiError::invalid(format!(
            "域名 {host} 不是临时分享，不能用 share renew"
          ))
          .into(),
        );
      }
      let mut spec = route.spec;
      let expires =
        Utc::now() + chrono::Duration::seconds(ttl.as_secs() as i64);
      spec.expires_at = Some(expires.timestamp_millis());
      if unset_max_uses {
        spec.share_max_uses = None;
      } else if let Some(n) = max_uses {
        spec.share_max_uses = Some(n);
      }
      if keep {
        spec.share_keep = true;
      } else if no_keep {
        spec.share_keep = false;
      }
      if !j {
        println!(
          "续期分享 {host}，新到期时间 {}",
          expires.with_timezone(&Local).format("%m-%d %H:%M")
        );
      }
      return changes(
        c,
        vec![Change::UpsertRoute {
          spec,
          basic_auth: None,
          sso_account: None,
        }],
        apply,
        j,
      )
      .await;
    }
    Some(ShareCmd::Prune { exhausted, apply }) => {
      let rows: Vec<ShareView> = c.get("/api/shares").await?;
      let targets: Vec<String> = rows
        .into_iter()
        .filter(|r| r.expired || (exhausted && r.exhausted))
        .map(|r| r.hostname)
        .collect();
      if targets.is_empty() {
        let empty = json!({"removed": []});
        out(j, &empty, |_| println!("没有需要清理的过期分享"));
        return Ok(());
      }
      let list_changes = targets
        .into_iter()
        .map(|hostname| Change::RemoveRoute { hostname })
        .collect();
      return changes(c, list_changes, apply, j).await;
    }
    None => {}
  }

  let Some(name) = create.name else {
    if create.has_create_flags() {
      return Err(
        ApiError::invalid("创建临时分享需要指定服务名")
          .with_hint("例如 wharf route share blog --ttl 2h --apply")
          .into(),
      );
    }
    return list(c, j).await;
  };
  let ttl_raw = create.ttl.ok_or_else(|| {
    ApiError::invalid("创建临时分享需要指定 --ttl")
      .with_hint("例如 wharf route share blog --ttl 2h --apply")
  })?;
  let ttl = share_ttl(&ttl_raw).map_err(ApiError::invalid)?;
  if let Some(n) = create.max_uses
    && !(1..=100_000).contains(&n)
  {
    return Err(
      ApiError::invalid("访问次数上限须在 1 到 100000 之间").into(),
    );
  }
  let (share_pin_hash, generated_pin) = match create.pin.as_deref() {
    Some(raw) if raw.eq_ignore_ascii_case("auto") => {
      let pin = share_pin::generate_pin()?;
      let hash = share_pin::hash_pin(&pin)?;
      (Some(hash), Some(pin))
    }
    Some(raw) => (Some(share_pin::hash_pin(raw)?), None),
    None => (None, None),
  };

  let gateways: Vec<GatewayView> = c.get("/api/gateways").await?;
  let gw = if let Some(gw_name) = create.gateway {
    gateways.iter().find(|g| g.name == gw_name).ok_or_else(|| {
      ApiError::not_found(format!("入口 {gw_name} 不存在"))
    })?
  } else {
    gateways.iter().find(|g| g.spec.default).ok_or_else(|| {
      ApiError::invalid("没有默认入口，用 --gateway 指定")
    })?
  };
  if gw.spec.kind != GatewayKind::Caddy || gw.spec.wildcard.is_empty()
  {
    return Err(
      ApiError::invalid(format!(
        "入口 {} 没开泛域名证书，临时分享要用它",
        gw.name
      ))
      .suggest(format!(
        "wharf gateway wildcard {} --zone <zone> --apply",
        gw.name
      ))
      .into(),
    );
  }
  let zone = match create.zone {
    Some(zone) if gw.spec.wildcard.contains(&zone) => zone,
    Some(zone) => {
      return Err(
        ApiError::invalid(format!(
          "入口 {} 没开 {zone} 的泛域名证书",
          gw.name
        ))
        .into(),
      );
    }
    None if gw.spec.wildcard.len() == 1 => {
      gw.spec.wildcard[0].clone()
    }
    None => {
      return Err(
        ApiError::invalid(format!(
          "入口 {} 开了多个泛域名证书，用 --zone 选一个：{}",
          gw.name,
          gw.spec.wildcard.join("、")
        ))
        .into(),
      );
    }
  };
  let mut bytes = [0u8; 10];
  getrandom::fill(&mut bytes).map_err(|e| {
    ApiError::internal(format!("生成分享域名失败：{e}"))
  })?;
  let label: String = bytes
    .iter()
    .map(|b| {
      b"0123456789abcdefghijklmnopqrstuvwxyz"[(b % 36) as usize]
        as char
    })
    .collect();
  let hostname = format!("{label}.{zone}");
  let url = route_url(&hostname, Some(&gw.spec));
  let expires =
    Utc::now() + chrono::Duration::seconds(ttl.as_secs() as i64);
  if !j {
    println!(
      "分享地址 {url}，{} 到期",
      expires.with_timezone(&Local).format("%m-%d %H:%M")
    );
    if let Some(pin) = &generated_pin {
      println!("访问密码：{pin}（只显示这一次）");
    }
  } else if let Some(pin) = &generated_pin {
    // 保持 stdout 为合法 JSON，自动生成的 PIN 写到 stderr 供调用方查看。
    eprintln!("访问密码：{pin}（只显示这一次）");
  }
  let sso = create.gate.then(|| SsoSpec {
    login: None,
    header: None,
    trust_internal: false,
    mode: SsoMode::Gate,
    skip_paths: vec![],
    public: false,
    oidc: None,
    session_max_age_secs: None,
    step_up: false,
    step_up_max_age_secs: None,
  });
  let spec = RouteSpec {
    sso,
    hostname,
    service: name,
    port: create.port,
    gateway: Some(gw.name.clone()),
    expires_at: Some(expires.timestamp_millis()),
    share_keep: create.keep,
    share_pin_hash,
    share_max_uses: create.max_uses,
    auth: create.auth,
    ..Default::default()
  };
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    create.apply,
    j,
  )
  .await
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::spec::GatewaySpec;

  #[test]
  fn share_url_formats_custom_ports_and_http() {
    let gw = |raw: &str| -> GatewaySpec {
      serde_json::from_str(raw).unwrap()
    };
    assert_eq!(
      route_url(
        "s.example.test",
        Some(&gw(r#"{"kind":"caddy","server":"s1"}"#))
      ),
      "https://s.example.test"
    );
    assert_eq!(
      route_url(
        "s.example.test",
        Some(&gw(
          r#"{"kind":"caddy","server":"s1","https_port":8443}"#
        ))
      ),
      "https://s.example.test:8443"
    );
    assert_eq!(
      route_url(
        "s.example.test",
        Some(&gw(r#"{"kind":"caddy","server":"s1","tls":"off"}"#))
      ),
      "http://s.example.test"
    );
    assert_eq!(
      route_url(
        "s.example.test",
        Some(&gw(
          r#"{"kind":"caddy","server":"s1","tls":"off","http_port":8080}"#
        ))
      ),
      "http://s.example.test:8080"
    );
  }
}
