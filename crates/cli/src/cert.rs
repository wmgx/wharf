//! 证书看板（`wharf cert` / `wharf network cert`）与网关 ACME / 自带 / Origin CA 子命令。

use clap::{Args, Subcommand};
use serde_json::json;
use wharf_api_types::{
  ApiError,
  spec::{
    AcmeCaProvider, AcmeCaSpec, AcmeChallenge, Change, GatewayKind,
  },
  view::{
    CertBoardItem, CertBoardView, CertHealth, CertSource, CertStatus,
    GatewayView, OriginCertRequest, OriginCertResponse,
  },
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  commands::{apply_prepared_plan, changes, out, out_quiet, pretty},
  print,
};

#[cfg(test)]
mod tests;

#[derive(Subcommand)]
pub enum CertCmd {
  /// 全集群证书看板：按紧急度列出所有域名、泛域名与自带证书状态。
  #[command(visible_alias = "ls")]
  List {
    /// 只看某个网关下的证书。
    #[arg(long)]
    gateway: Option<String>,
    /// 只看剩余天数不超过此值（或已过期/异常）的证书。
    #[arg(long, value_name = "DAYS")]
    expiring: Option<i64>,
    /// 同时显示集群内部反向隧道叶证书与 CA 证书。
    #[arg(long)]
    all: bool,
    /// 对缺少新鲜元数据的公网站点并发做只读 TLS 握手补齐颁发者与到期日。
    #[arg(long)]
    probe: bool,
  },
  /// 查看单个证书（按域名、*.zone、gateway:<名> 或证书 ID 匹配）的详情。
  Show {
    target: String,
    /// 实时做一次只读 TLS 握手刷新颁发者与到期日。
    #[arg(long)]
    probe: bool,
  },
  /// 立即触发指定域名的 ACME 证书重新申请/续签。
  Renew { hostname: String },
}

#[derive(Args)]
pub struct GatewayAcmeArgs {
  name: String,
  /// ACME 验证方式：http（默认 HTTP-01）或 dns（强制 DNS-01，走控制面 acme-dns 代理）。
  #[arg(long, value_parser = ["http", "dns"])]
  challenge: Option<String>,
  /// ACME CA 提供方：letsencrypt、zerossl、google 或 custom。
  #[arg(long, value_parser = ["letsencrypt", "zerossl", "google", "custom"])]
  ca: Option<String>,
  /// 自定义 ACME directory 地址（仅 --ca custom 时有效，须为 https://）。
  #[arg(long)]
  directory: Option<String>,
  /// ACME EAB Key ID 所在的密钥名。
  #[arg(
    long,
    requires = "eab_hmac_secret",
    conflicts_with = "unset_eab"
  )]
  eab_kid_secret: Option<String>,
  /// ACME EAB HMAC Key 所在的密钥名。
  #[arg(
    long,
    requires = "eab_kid_secret",
    conflicts_with = "unset_eab"
  )]
  eab_hmac_secret: Option<String>,
  /// 清除 ACME EAB 密钥引用。
  #[arg(long)]
  unset_eab: bool,
  /// 恢复默认 ACME 策略（HTTP-01 + 默认 Let's Encrypt）。
  #[arg(
    long,
    visible_alias = "off",
    conflicts_with_all = [
      "challenge",
      "ca",
      "directory",
      "eab_kid_secret",
      "eab_hmac_secret",
      "unset_eab"
    ]
  )]
  default: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

#[derive(Args)]
pub struct GatewayCertArgs {
  name: String,
  /// 存放 PEM 证书链的 Wharf 密钥名。
  #[arg(long, requires = "key_secret", conflicts_with = "off")]
  cert_secret: Option<String>,
  /// 存放 PEM 私钥的 Wharf 密钥名。
  #[arg(long, requires = "cert_secret", conflicts_with = "off")]
  key_secret: Option<String>,
  /// 清除网关默认自带证书，恢复自动 ACME 签发。
  #[arg(long)]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

#[derive(Args)]
pub struct GatewayOriginCertArgs {
  name: String,
  /// 覆盖的域名（支持 *.example.com），可多次传入；省略时自动取该网关当前全部路由域名。
  #[arg(long = "host", value_name = "HOSTNAME")]
  hosts: Vec<String>,
  /// 使用的 Cloudflare 厂商账号名；只有一个账号或能按域名自动匹配时可省略。
  #[arg(long)]
  account: Option<String>,
  /// 存放 Cloudflare Origin CA Key（v1.0-...）的 Wharf 密钥名（走 X-Auth-User-Service-Key）。
  #[arg(long)]
  ca_key_secret: Option<String>,
  /// 有效期天数：7、30、90、365、730、1095 或 5475（默认 5475 = 15 年）。
  #[arg(long, value_parser = parse_origin_days)]
  days: Option<u32>,
  /// 保存证书 PEM 的密钥名，默认 ORIGIN_CERT_<网关名>。
  #[arg(long)]
  cert_secret: Option<String>,
  /// 保存私钥 PEM 的密钥名，默认 ORIGIN_KEY_<网关名>。
  #[arg(long)]
  key_secret: Option<String>,
  /// 签发完成后生成一份标准计划，将证书绑定到该网关的 tls_cert / tls_key。
  #[arg(long)]
  bind: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

fn parse_origin_days(raw: &str) -> Result<u32, String> {
  let days: u32 = raw
    .parse()
    .map_err(|_| format!("有效期必须是数字，收到 {raw}"))?;
  if matches!(days, 7 | 30 | 90 | 365 | 730 | 1095 | 5475) {
    Ok(days)
  } else {
    Err(format!(
      "有效期只支持 7、30、90、365、730、1095 或 5475 天，收到 {days}"
    ))
  }
}

pub async fn run(c: &Client, cmd: CertCmd, j: bool) -> CliResult<()> {
  match cmd {
    CertCmd::List {
      gateway,
      expiring,
      all,
      probe,
    } => {
      let path =
        cert_list_path(gateway.as_deref(), expiring, all, probe);
      let view: CertBoardView = c.get(&path).await?;
      out_quiet(
        j,
        &view,
        |v| v.items.iter().map(|i| i.name.clone()).collect(),
        print_board,
      );
      Ok(())
    }
    CertCmd::Show { target, probe } => {
      let path = cert_list_path(None, None, true, probe);
      let view: CertBoardView = c.get(&path).await?;
      let needle = target.trim().to_ascii_lowercase();
      let matched = view
        .items
        .into_iter()
        .find(|item| {
          item.id.eq_ignore_ascii_case(&needle)
            || item.name.eq_ignore_ascii_case(&needle)
            || item
              .covered_hosts
              .iter()
              .any(|h| h.eq_ignore_ascii_case(&needle))
        })
        .ok_or_else(|| {
          ApiError::not_found(format!("找不到证书 {target}"))
            .suggest("wharf network cert list")
        })?;
      let acme_status = if matches!(
        matched.source,
        CertSource::Acme | CertSource::Wildcard
      ) {
        let host = if matched
          .covered_hosts
          .iter()
          .any(|h| h.eq_ignore_ascii_case(&needle))
        {
          Some(needle.as_str())
        } else {
          matched.covered_hosts.first().map(String::as_str)
        };
        if let Some(host) = host {
          c.get::<CertStatus>(&format!(
            "/api/routes/{}/cert",
            seg(host)
          ))
          .await
          .ok()
        } else {
          None
        }
      } else {
        None
      };
      if j {
        let mut payload = serde_json::to_value(&matched)
          .map_err(anyhow::Error::from)?;
        if let Some(status) = &acme_status {
          payload["acme_status"] = serde_json::to_value(status)
            .map_err(anyhow::Error::from)?;
        }
        print::json(&payload);
      } else {
        print_item_detail(&matched, acme_status.as_ref());
      }
      Ok(())
    }
    CertCmd::Renew { hostname } => {
      let host = wharf_api_types::normalize_host(&hostname);
      let resp: serde_json::Value = c
        .post(
          &format!("/api/routes/{}/cert/retry", seg(&host)),
          &json!({}),
        )
        .await?;
      out(j, &resp, |v| {
        println!(
          "已触发网关 {} 重新申请 {} 的证书；稍后用 wharf network cert show {} 查看状态。",
          v["gateway"].as_str().unwrap_or("-"),
          host,
          host,
        );
      });
      Ok(())
    }
  }
}

pub(crate) fn cert_list_path(
  gateway: Option<&str>,
  expiring: Option<i64>,
  include_internal: bool,
  probe: bool,
) -> String {
  let mut out = "/api/certs".to_string();
  let mut sep = '?';
  let mut push = |key: &str, value: &str| {
    out.push(sep);
    out.push_str(key);
    out.push('=');
    out.push_str(&seg(value));
    sep = '&';
  };
  if let Some(gw) = gateway {
    push("gateway", gw);
  }
  if let Some(days) = expiring {
    push("expiring_days", &days.to_string());
  }
  if include_internal {
    push("include_internal", "true");
  }
  if probe {
    push("probe", "true");
  }
  out
}

pub async fn gateway_acme(
  c: &Client,
  args: GatewayAcmeArgs,
  j: bool,
) -> CliResult<()> {
  let GatewayAcmeArgs {
    name,
    challenge,
    ca,
    directory,
    eab_kid_secret,
    eab_hmac_secret,
    unset_eab,
    default,
    apply,
  } = args;
  let mut spec = c
    .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
    .await?
    .spec;
  if spec.kind != GatewayKind::Caddy {
    return Err(
      ApiError::invalid("ACME 策略只适用于 caddy 网关").into(),
    );
  }
  let has_edits = default
    || challenge.is_some()
    || ca.is_some()
    || directory.is_some()
    || eab_kid_secret.is_some()
    || eab_hmac_secret.is_some()
    || unset_eab;
  if !has_edits {
    apply.check_read_only()?;
    out(
      j,
      &json!({
        "gateway": name,
        "acme_challenge": spec.acme_challenge,
        "acme_ca": spec.acme_ca,
      }),
      pretty,
    );
    return Ok(());
  }
  if default {
    spec.acme_challenge = AcmeChallenge::Http;
    spec.acme_ca = None;
  } else {
    if let Some(ch) = challenge {
      spec.acme_challenge = match ch.as_str() {
        "dns" => AcmeChallenge::Dns,
        _ => AcmeChallenge::Http,
      };
    }
    if ca.is_some()
      || directory.is_some()
      || eab_kid_secret.is_some()
      || (unset_eab && spec.acme_ca.is_some())
    {
      let mut next = spec.acme_ca.take().unwrap_or(AcmeCaSpec {
        provider: AcmeCaProvider::Letsencrypt,
        directory: None,
        eab_kid_secret: None,
        eab_hmac_secret: None,
      });
      if let Some(provider) = ca {
        next.provider = match provider.as_str() {
          "zerossl" => AcmeCaProvider::Zerossl,
          "google" => AcmeCaProvider::Google,
          "custom" => AcmeCaProvider::Custom,
          _ => AcmeCaProvider::Letsencrypt,
        };
        if next.provider != AcmeCaProvider::Custom {
          next.directory = None;
        }
      }
      if let Some(dir) = directory {
        next.directory = Some(dir);
      }
      if unset_eab {
        next.eab_kid_secret = None;
        next.eab_hmac_secret = None;
      } else if let (Some(kid), Some(hmac)) =
        (eab_kid_secret, eab_hmac_secret)
      {
        next.eab_kid_secret = Some(kid);
        next.eab_hmac_secret = Some(hmac);
      }
      spec.acme_ca = Some(next);
    }
  }
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}

pub async fn gateway_cert(
  c: &Client,
  args: GatewayCertArgs,
  j: bool,
) -> CliResult<()> {
  let GatewayCertArgs {
    name,
    cert_secret,
    key_secret,
    off,
    apply,
  } = args;
  let mut spec = c
    .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
    .await?
    .spec;
  if spec.kind != GatewayKind::Caddy {
    return Err(
      ApiError::invalid("自带证书只适用于 caddy 网关").into(),
    );
  }
  if !off && cert_secret.is_none() && key_secret.is_none() {
    apply.check_read_only()?;
    out(
      j,
      &json!({
        "gateway": name,
        "tls_cert": spec.tls_cert,
        "tls_key": spec.tls_key,
      }),
      pretty,
    );
    return Ok(());
  }
  if off {
    spec.tls_cert = None;
    spec.tls_key = None;
  } else {
    spec.tls_cert = cert_secret;
    spec.tls_key = key_secret;
  }
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}

pub async fn gateway_origin_cert(
  c: &Client,
  args: GatewayOriginCertArgs,
  j: bool,
) -> CliResult<()> {
  let GatewayOriginCertArgs {
    name,
    hosts,
    account,
    ca_key_secret,
    days,
    cert_secret,
    key_secret,
    bind,
    apply,
  } = args;
  let do_bind = bind || apply.apply;
  if !do_bind {
    apply.check_read_only()?;
  }
  let req = OriginCertRequest {
    hostnames: hosts,
    account,
    ca_key_secret,
    validity_days: days,
    cert_secret,
    key_secret,
    bind: do_bind,
  };
  let mut resp: OriginCertResponse = c
    .post(&format!("/api/gateways/{}/origin-cert", seg(&name)), &req)
    .await?;
  if apply.apply
    && let Some(plan) = resp.plan.take()
  {
    if !j && !print::is_quiet() {
      print_origin_cert(&resp);
    }
    let summary =
      serde_json::to_value(&resp).map_err(anyhow::Error::from)?;
    return apply_prepared_plan(
      c,
      plan,
      apply,
      j,
      Some(("origin_cert", summary)),
    )
    .await;
  }
  out(j, &resp, print_origin_cert);
  Ok(())
}

fn source_label(source: CertSource) -> &'static str {
  match source {
    CertSource::Acme => "ACME",
    CertSource::Wildcard => "泛域名",
    CertSource::Custom => "自带",
    CertSource::Internal => "自签",
    CertSource::CloudflareEdge => "CF边缘",
    CertSource::Link => "隧道叶",
    CertSource::LinkCa => "隧道CA",
  }
}

fn health_label(status: CertHealth) -> &'static str {
  match status {
    CertHealth::Ok => "正常",
    CertHealth::Expiring => "快到期",
    CertHealth::Expired => "已过期",
    CertHealth::Error => "异常",
    CertHealth::Unknown => "待探测",
  }
}

fn print_board(view: &CertBoardView) {
  if view.items.is_empty() {
    println!("暂无证书记录。");
    return;
  }
  println!(
    "{:<28} {:<6} {:<10} {:<8} {:<22} {:>7}  状态",
    "名称", "来源", "网关", "方式", "颁发机构", "剩余天"
  );
  for item in &view.items {
    let days = item
      .days_left
      .map(|d| format!("{d}d"))
      .unwrap_or_else(|| "-".into());
    let issuer = item.issuer.as_deref().unwrap_or("-");
    let issuer_short: String = issuer.chars().take(20).collect();
    println!(
      "{:<28} {:<6} {:<10} {:<8} {:<22} {:>7}  {}",
      item.name,
      source_label(item.source),
      item.gateway.as_deref().unwrap_or("-"),
      item.challenge.as_deref().unwrap_or("-"),
      issuer_short,
      days,
      health_label(item.status),
    );
  }
  let s = &view.summary;
  println!(
    "\n共 {} 张：正常 {}，快到期 {}，已过期 {}，异常 {}，待探测 {}",
    s.total, s.ok, s.expiring, s.expired, s.error, s.unknown
  );
}

fn print_item_detail(
  item: &CertBoardItem,
  acme: Option<&CertStatus>,
) {
  println!("名称：{}", item.name);
  println!("来源：{}", source_label(item.source));
  println!("状态：{}", health_label(item.status));
  if let Some(gw) = &item.gateway {
    println!("网关：{gw}");
  }
  if let Some(ch) = &item.challenge {
    println!("方式：{ch}");
  }
  if let Some(ca) = &item.ca {
    println!("CA：{ca}");
  }
  if let Some(issuer) = &item.issuer {
    println!("颁发机构：{issuer}");
  }
  if let Some(at) = &item.expires_at {
    let days = item
      .days_left
      .map(|d| format!("（剩余 {d} 天）"))
      .unwrap_or_default();
    println!("到期：{}{days}", at.format("%Y-%m-%d %H:%M UTC"));
  }
  if let Some(secret) = &item.secret_name {
    println!("密钥：{secret}");
  }
  if !item.covered_hosts.is_empty() {
    println!("覆盖域名：{}", item.covered_hosts.join(", "));
  }
  if let Some(detail) = &item.detail {
    println!("说明：{detail}");
  }
  if let Some(st) = acme {
    println!("ACME 状态：{:?}（尝试 {} 次）", st.state, st.attempts);
    if let Some(reason) = &st.reason {
      println!("原因：{reason}");
    }
  }
}

fn print_origin_cert(r: &OriginCertResponse) {
  println!(
    "已签发 Cloudflare Origin CA 证书（ID：{}，账号：{}）",
    r.certificate_id, r.account
  );
  println!("  覆盖域名：{}", r.hostnames.join(", "));
  println!("  有效期：{} 天", r.validity_days);
  if let Some(at) = &r.expires_at {
    println!("  到期时间：{}", at.format("%Y-%m-%d %H:%M UTC"));
  }
  println!(
    "  已保存密钥：证书 {} / 私钥 {}",
    r.cert_secret, r.key_secret
  );
  if let Some(plan_id) = &r.plan_id {
    println!(
      "  已生成绑定计划：{plan_id}（执行 wharf apply {plan_id} 下发到网关 {}）",
      r.gateway
    );
  } else {
    println!(
      "  下一步：wharf gateway cert {} --cert-secret {} --key-secret {} --apply",
      r.gateway, r.cert_secret, r.key_secret
    );
  }
}
