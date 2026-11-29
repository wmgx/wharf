//! 自带证书（BYO Cert）的 agent 能力门控、到期遍历、状态页问题和体检项。

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use wharf_api_types::{
  ApiError, ErrorCode,
  spec::{GatewayKind, GatewayTls},
  view::{CheckStatus, DoctorCheck, Issue, IssueLevel, IssueSubject},
};

use crate::{
  hub::Hub, link_cert::days_left, snapshot::Snapshot, state::AppState,
};

/// 自带证书少于等于这么多天告警并进状态页问题列表。
pub const CUSTOM_CERT_ALERT_DAYS: i64 = 30;

#[derive(Debug, Clone)]
pub struct CustomCertExpiry {
  pub subject: String,
  pub kind: &'static str,
  pub name: String,
  pub secret: String,
  pub expires_at: DateTime<Utc>,
}

pub fn require_gateway_certs_agent(
  hub: &Hub,
  server: &str,
  gateway: &str,
) -> Result<(), ApiError> {
  if hub
    .gateway_certs(server)
    .ok_or_else(|| crate::hub::offline(server))?
  {
    return Ok(());
  }
  Err(
    ApiError::new(
      ErrorCode::Conflict,
      format!(
        "服务器 {server} 的 agent 版本旧，不支持下发自带证书（网关 {gateway} 配置了 tls_cert / tls_key）"
      ),
    )
    .with_hint("先升级这台机器的 agent，再重新 plan / apply")
    .suggest(format!("wharf server upgrade {server}")),
  )
}

/// 枚举全集群网关与路由绑定的自带证书及其解析出的到期时间。
pub fn custom_cert_expiries(
  snap: &Snapshot,
) -> Vec<CustomCertExpiry> {
  let mut out = Vec::new();
  for (name, gw) in &snap.world.gateways {
    if gw.spec.kind != GatewayKind::Caddy
      || gw.spec.tls == GatewayTls::Off
    {
      continue;
    }
    if let Some(secret) = &gw.spec.tls_cert
      && let Some(pem) = snap.secrets.get(secret)
      && let Some(expires_at) = crate::cert::pem_not_after(pem)
    {
      out.push(CustomCertExpiry {
        subject: format!("gateway:{name}"),
        kind: "gateway",
        name: name.clone(),
        secret: secret.clone(),
        expires_at,
      });
    }
  }
  for (host, route) in &snap.world.routes {
    if let Some(secret) = &route.spec.tls_cert
      && let Some(pem) = snap.secrets.get(secret)
      && let Some(expires_at) = crate::cert::pem_not_after(pem)
    {
      out.push(CustomCertExpiry {
        subject: format!("route:{host}"),
        kind: "route",
        name: host.clone(),
        secret: secret.clone(),
        expires_at,
      });
    }
  }
  out
}

/// 由 `alerts::round`（已持有 M4 写闸门）每分钟调用，写入 `custom_cert_expiring` 规则观测。
pub(crate) async fn observe_custom_certificates(
  state: &AppState,
  snap: &Snapshot,
) {
  let now = Utc::now();
  let mut active = BTreeSet::new();
  for item in custom_cert_expiries(snap) {
    active.insert(item.subject.clone());
    let days =
      (item.expires_at - now).num_seconds() as f64 / 86_400.0;
    crate::rules::observe(
      state,
      "custom_cert.days",
      &item.subject,
      days,
      "",
    )
    .await;
  }
  crate::rules::retain_subjects(
    state,
    "custom_cert_expiring",
    &active,
  )
  .await;
}

pub fn issues(snap: &Snapshot) -> Vec<Issue> {
  issues_at(snap, Utc::now())
}

pub(crate) fn issues_at(
  snap: &Snapshot,
  now: DateTime<Utc>,
) -> Vec<Issue> {
  custom_cert_expiries(snap)
    .into_iter()
    .filter_map(|item| {
      let days = days_left(item.expires_at, now);
      (days <= CUSTOM_CERT_ALERT_DAYS).then(|| {
        let (alert, ack) = crate::rules::issue_alert(
          "custom_cert_expiring",
          &item.subject,
        );
        let target = if item.kind == "gateway" {
          format!("网关 {}", item.name)
        } else {
          format!("域名 {}", item.name)
        };
        Issue {
          code: "custom_cert_expiring".into(),
          level: if days <= 0 {
            IssueLevel::Fault
          } else {
            IssueLevel::Warn
          },
          subject: Some(IssueSubject {
            kind: item.kind.into(),
            name: item.name,
          }),
          title: if days <= 0 {
            format!("{target} 的自带证书（{}）已过期", item.secret)
          } else {
            format!(
              "{target} 的自带证书（{}）{days} 天后到期",
              item.secret
            )
          },
          hint: Some(
            "更新对应证书密钥后执行 wharf plan && wharf apply 热重载"
              .into(),
          ),
          ack,
          alert,
        }
      })
    })
    .collect()
}

pub fn doctor_checks(
  snap: &Snapshot,
  selected_gateways: &BTreeSet<String>,
  selected_hosts: &[String],
  now: DateTime<Utc>,
) -> Vec<DoctorCheck> {
  let host_set: BTreeSet<&str> =
    selected_hosts.iter().map(String::as_str).collect();
  custom_cert_expiries(snap)
    .into_iter()
    .filter(|item| match item.kind {
      "gateway" => selected_gateways.contains(&item.name),
      "route" => host_set.contains(item.name.as_str()),
      _ => false,
    })
    .map(|item| {
      let days = days_left(item.expires_at, now);
      let (status, detail) = if days <= 0 {
        (
          CheckStatus::Bad,
          format!("自带证书（{}）已过期", item.secret),
        )
      } else if days <= CUSTOM_CERT_ALERT_DAYS {
        (
          CheckStatus::Warn,
          format!("自带证书（{}）{days} 天后到期", item.secret),
        )
      } else {
        (
          CheckStatus::Ok,
          format!("自带证书（{}）{days} 天后到期", item.secret),
        )
      };
      let subject = if item.kind == "gateway" {
        format!("网关 {}", item.name)
      } else {
        format!("路由 {}", item.name)
      };
      crate::doctor::check(item.kind, subject, status, detail)
    })
    .collect()
}
