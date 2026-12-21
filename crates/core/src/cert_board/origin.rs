//! Cloudflare 15 年 Origin CA 证书签发：本地生成 ECDSA P-256 私钥与 CSR，
//! 调用 Cloudflare Origin CA API 签发并写入 Wharf 密钥库，可选生成标准绑定计划。

use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, State},
};
use rcgen::{
  CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::PlanRequest,
  spec::{Change, GatewayKind, GatewayTls},
  view::{OriginCertRequest, OriginCertResponse, Perm},
};
use wharf_providers::{ORIGIN_CERT_VALIDITY_DAYS, error::code};

use crate::{
  api::{ApiResult, check_secret_name},
  auth::Auth,
  db::{self, AccountRow},
  planner,
  snapshot::{self, Snapshot},
  state::AppState,
};

pub const DEFAULT_ORIGIN_VALIDITY_DAYS: u32 = 5475;

pub(crate) fn normalize_origin_host(
  raw: &str,
) -> Result<String, ApiError> {
  let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
  if let Some(zone) = trimmed.strip_prefix("*.") {
    let zone = crate::world::normalize_hostname(zone)?;
    Ok(format!("*.{zone}"))
  } else {
    crate::world::normalize_hostname(&trimmed)
  }
}

pub(crate) fn default_secret_name(
  prefix: &str,
  gateway: &str,
) -> String {
  let suffix: String = gateway
    .chars()
    .map(|c| {
      if c.is_ascii_alphanumeric() {
        c.to_ascii_uppercase()
      } else {
        '_'
      }
    })
    .collect();
  let mut name = format!("{prefix}{suffix}");
  if name.len() > 64 {
    name.truncate(64);
  }
  name
}

pub(crate) fn generate_origin_csr(
  hostnames: &[String],
) -> Result<(String, String), ApiError> {
  if hostnames.is_empty() {
    return Err(ApiError::invalid("至少需要一个域名来签发源站证书"));
  }
  let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
    .map_err(|_| ApiError::internal("无法生成源站证书私钥"))?;
  let mut params = CertificateParams::new(hostnames.to_vec())
    .map_err(|_| ApiError::invalid("源站证书域名列表不合法"))?;
  if let Some(first) = hostnames.first() {
    params
      .distinguished_name
      .push(DnType::CommonName, first.clone());
  }
  let csr = params
    .serialize_request(&key_pair)
    .and_then(|req| req.pem())
    .map_err(|_| ApiError::internal("无法生成源站证书 CSR"))?;
  Ok((csr, key_pair.serialize_pem()))
}

fn resolve_cloudflare_account<'a>(
  snap: &'a Snapshot,
  requested: Option<&str>,
  hostnames: &[String],
) -> Result<&'a AccountRow, ApiError> {
  if let Some(name) = requested {
    let acc =
      snap.accounts.iter().find(|a| a.name == name).ok_or_else(
        || {
          ApiError::not_found(format!("厂商账号 {name} 不存在"))
            .suggest("wharf ops account list")
        },
      )?;
    if acc.kind != "cloudflare" {
      return Err(ApiError::invalid(format!(
        "账号 {name} 不是 cloudflare 账号，不能签发 Origin CA 证书"
      )));
    }
    return Ok(acc);
  }
  for host in hostnames {
    let bare = host.strip_prefix("*.").unwrap_or(host);
    if let Some((acc, _)) = snap.account_for(bare)
      && acc.kind == "cloudflare"
    {
      return Ok(acc);
    }
  }
  let cf_accounts: Vec<&AccountRow> = snap
    .accounts
    .iter()
    .filter(|a| a.kind == "cloudflare")
    .collect();
  match cf_accounts.as_slice() {
    [only] => Ok(*only),
    [] => Err(
      ApiError::invalid("还没有 Cloudflare 厂商账号，无法签发 Origin CA 证书")
        .suggest("wharf ops account add cf --kind cloudflare"),
    ),
    _ => Err(
      ApiError::invalid(
        "有多个 Cloudflare 厂商账号且未自动匹配到域名，请用 --account 指定",
      )
      .suggest("wharf ops account list"),
    ),
  }
}

/// `POST /api/gateways/{name}/origin-cert`
pub async fn issue_origin_cert(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<OriginCertRequest>,
) -> ApiResult<OriginCertResponse> {
  auth.require(Perm::Admin)?;
  if req.bind {
    auth.require(Perm::Plan)?;
  }
  if auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "限定服务的令牌不能签发网关源站证书",
      )
      .into(),
    );
  }

  let snap = snapshot::load(&state.db).await?;
  let gw = snap.world.gateways.get(&name).ok_or_else(|| {
    ApiError::not_found(format!("网关 {name} 不存在"))
      .suggest("wharf gateway list")
  })?;
  if gw.spec.kind != GatewayKind::Caddy {
    return Err(
      ApiError::invalid(format!(
        "网关 {name} 不是 caddy 网关，不需要签发源站证书"
      ))
      .into(),
    );
  }
  if gw.spec.tls != GatewayTls::Auto {
    return Err(
      ApiError::invalid(format!(
        "网关 {name} 的 tls 不是 auto，不能使用源站证书"
      ))
      .into(),
    );
  }

  let validity_days =
    req.validity_days.unwrap_or(DEFAULT_ORIGIN_VALIDITY_DAYS);
  if !ORIGIN_CERT_VALIDITY_DAYS.contains(&validity_days) {
    return Err(
      ApiError::invalid(format!(
        "有效期只支持 7、30、90、365、730、1095 或 5475 天，收到 {validity_days}"
      ))
      .into(),
    );
  }

  let mut hostnames = Vec::new();
  if req.hostnames.is_empty() {
    for (host, route) in &snap.world.routes {
      if snap
        .world
        .route_gateways(&route.spec)
        .contains(&name.as_str())
      {
        hostnames.push(host.clone());
      }
    }
    if hostnames.is_empty() {
      return Err(
        ApiError::invalid(
          "请用 --host 指定至少一个域名（例如 example.com 和 *.example.com）",
        )
        .into(),
      );
    }
  } else {
    for raw in &req.hostnames {
      let normalized = normalize_origin_host(raw)?;
      if !hostnames.contains(&normalized) {
        hostnames.push(normalized);
      }
    }
  }
  if hostnames.len() > 100 {
    return Err(
      ApiError::invalid("单张 Origin CA 证书最多覆盖 100 个域名")
        .into(),
    );
  }

  let cert_secret = req
    .cert_secret
    .unwrap_or_else(|| default_secret_name("ORIGIN_CERT_", &name));
  let key_secret = req
    .key_secret
    .unwrap_or_else(|| default_secret_name("ORIGIN_KEY_", &name));
  if cert_secret == key_secret {
    return Err(
      ApiError::invalid("证书密钥名与私钥密钥名不能相同").into(),
    );
  }
  for secret in [&cert_secret, &key_secret] {
    check_secret_name(secret)?;
    crate::secret_policy::refuse_managed(secret)?;
    crate::secret_policy::reject_system_secret(secret, "源站证书")?;
  }

  let ca_key_value = match &req.ca_key_secret {
    Some(secret) => {
      check_secret_name(secret)?;
      crate::secret_policy::refuse_managed(secret)?;
      crate::secret_policy::reject_system_secret(
        secret,
        "Cloudflare Origin CA Key",
      )?;
      let val = snap.secrets.get(secret).ok_or_else(|| {
        ApiError::invalid(format!(
          "找不到 Cloudflare Origin CA Key 密钥 {secret}"
        ))
        .suggest(format!("wharf secret set {secret}"))
      })?;
      Some(val.clone())
    }
    None => None,
  };

  let account = resolve_cloudflare_account(
    &snap,
    req.account.as_deref(),
    &hostnames,
  )?;
  let account_name = account.name.clone();
  let account_token = account.token.clone();

  let (csr, key_pem) = generate_origin_csr(&hostnames)?;
  let issued = wharf_providers::cloudflare_create_origin_cert(
    &account_token,
    ca_key_value.as_deref(),
    &csr,
    &hostnames,
    validity_days,
  )
  .await
  .map_err(|e| {
    let auth_failed = e.code == code::AUTH_FAILED;
    let mut err = snapshot::provider_error(e);
    if auth_failed && ca_key_value.is_none() {
      err = err.with_hint(
        "Cloudflare Origin CA 接口通常需要账号级 Origin CA Key（v1.0-...）：先用 wharf secret set CF_ORIGIN_CA_KEY 存入，再加 --ca-key-secret CF_ORIGIN_CA_KEY",
      );
    }
    err
  })?;

  let info =
    crate::cert::pem_info(&issued.certificate).ok_or_else(|| {
      ApiError::internal("Cloudflare 返回的 Origin CA 证书无法解析")
    })?;

  let cert_name_db = cert_secret.clone();
  let key_name_db = key_secret.clone();
  let cert_pem_db = issued.certificate.clone();
  let key_pem_db = key_pem;
  state
    .db
    .call_credentials(move |c, key| {
      let now = db::now_ms();
      let tx = c.transaction().map_err(db::sql_err)?;
      key.put_secret(&tx, &cert_name_db, &cert_pem_db, now, true)?;
      key.put_secret(&tx, &key_name_db, &key_pem_db, now, true)?;
      tx.commit().map_err(db::sql_err)?;
      Ok(())
    })
    .await?;

  let (plan_id, plan) = if req.bind {
    let snap = snapshot::load(&state.db).await?;
    let mut spec = snap
      .world
      .gateways
      .get(&name)
      .ok_or_else(|| {
        ApiError::not_found(format!("网关 {name} 不存在"))
      })?
      .spec
      .clone();
    spec.wildcard.clear();
    spec.tls_cert = Some(cert_secret.clone());
    spec.tls_key = Some(key_secret.clone());
    let plan_req = PlanRequest {
      changes: vec![Change::UpsertGateway {
        name: name.clone(),
        spec,
      }],
      note: Some(format!(
        "绑定 Cloudflare Origin CA 证书到网关 {name}"
      )),
      ..Default::default()
    };
    let planned =
      planner::make_plan_inner(&state, plan_req, snap, true, true)
        .await?;
    planner::save(&state, &planned).await?;
    (Some(planned.plan.plan_id.clone()), Some(planned.plan))
  } else {
    (None, None)
  };

  Ok(Json(OriginCertResponse {
    gateway: name,
    account: account_name,
    certificate_id: issued.id,
    hostnames: issued.hostnames,
    validity_days,
    expires_at: Some(info.not_after),
    cert_secret,
    key_secret,
    plan_id,
    plan,
  }))
}
