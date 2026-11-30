//! 组网策略、密钥到期和厂商凭据检查。只读厂商 API。
use std::{
  collections::BTreeMap,
  sync::{Arc, RwLock},
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError,
  external::{AclView, TailnetKey},
  view::{CheckStatus, DoctorCheck, Perm},
};
use wharf_providers::{
  http::Http,
  tailscale::{self, ReadError},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::AccountRow,
  rules,
  snapshot::{self, Snapshot},
  state::AppState,
};

const POLICY_SCOPE: &str = "在 Tailscale 后台给这个 OAuth 客户端加 policy_file:read、devices:posture_attributes:read 和 devices:core:read；加完后不用重启 Wharf，可运行 wharf network acl --refresh。";
const OAUTH_SETUP: &str = "在 Tailscale 后台创建 OAuth 客户端，再运行 wharf secret set TAILSCALE_OAUTH，按 client_id:client_secret 输入。";
const DEVICE_SCOPE: &str =
  "在 Tailscale 后台给这个 OAuth 客户端加 devices:core:read。";
const CF_PERMISSIONS: &str = "在 Cloudflare 后台检查 Token 有效期和 Zone → Zone → Read、Zone → DNS → Edit，更新 Wharf 的厂商账号凭据。";
const CF_API: &str = "https://api.cloudflare.com/client/v4";
const ACL_TTL: Duration = Duration::from_secs(600);
const ACL_ERROR_TTL: Duration = Duration::from_secs(30);
type CachedAcl = ([u8; 32], Instant, Duration, AclView);
static ACL: tokio::sync::Mutex<Option<CachedAcl>> =
  tokio::sync::Mutex::const_new(None);
static KEYS: RwLock<BTreeMap<String, (String, TailnetKey)>> =
  RwLock::new(BTreeMap::new());

pub(crate) fn forget_server(server: &str) {
  if let Ok(mut keys) = KEYS.write() {
    keys.remove(server);
  }
}

fn credential(snap: &Snapshot) -> Option<&str> {
  snap
    .secrets
    .get(crate::tailscale::OAUTH_SECRET)
    .map(String::as_str)
    .filter(|v| !v.is_empty())
}

fn acl_status(status: &str, hint: Option<&str>) -> AclView {
  AclView {
    status: status.into(),
    hint: hint.map(str::to_string),
    raw: None,
    groups: BTreeMap::new(),
    tag_owners: BTreeMap::new(),
    acls: 0,
    grants: 0,
    modified_at: None,
  }
}

fn policy_error(error: ReadError) -> AclView {
  if error.missing_scope() {
    acl_status(
      "OAuth 客户端缺少读取策略文件的权限",
      Some(POLICY_SCOPE),
    )
  } else {
    acl_status(&error.message(), None)
  }
}

fn devices_check(
  name: &str,
  result: Result<Value, ReadError>,
) -> DoctorCheck {
  match result {
    Ok(_) => item("设备", name, CheckStatus::Ok, "能列设备"),
    Err(e) if e.missing_scope() => item(
      "设备",
      name,
      CheckStatus::Bad,
      format!("OAuth 客户端缺少读取设备的权限。{DEVICE_SCOPE}"),
    ),
    Err(e) => item(
      "设备",
      name,
      if e.denied() {
        CheckStatus::Bad
      } else {
        CheckStatus::Warn
      },
      e.message(),
    ),
  }
}

fn policy_check(
  name: &str,
  result: Result<(String, Option<String>), ReadError>,
) -> DoctorCheck {
  match result {
    Ok(_) => item("策略", name, CheckStatus::Ok, "能读策略文件"),
    Err(e) => {
      let v = policy_error(e);
      let status = if v.hint.is_some() {
        CheckStatus::Skip
      } else {
        CheckStatus::Warn
      };
      let detail = match v.hint {
        Some(hint) => format!("{}。{hint}", v.status),
        None => v.status,
      };
      item("策略", name, status, detail)
    }
  }
}

// HuJSON 只增加注释和尾逗号。保留字符串中的斜线、逗号和转义。
fn parse_policy(raw: &str) -> serde_json::Result<Value> {
  let mut clean = Vec::with_capacity(raw.len());
  let mut input = raw.bytes().peekable();
  while let Some(c) = input.next() {
    match (c, input.peek().copied()) {
      (b'"', _) => {
        clean.push(c);
        while let Some(c) = input.next() {
          clean.push(c);
          if c == b'"' {
            break;
          }
          if c == b'\\' {
            clean.extend(input.next());
          }
        }
      }
      (b'/', Some(b'/')) => {
        for c in input.by_ref() {
          if c == b'\n' {
            break;
          }
        }
        clean.push(b' ');
      }
      (b'/', Some(b'*')) => {
        input.next();
        while let Some(c) = input.next() {
          if c == b'*' && input.peek() == Some(&b'/') {
            input.next();
            break;
          }
        }
        clean.push(b' ');
      }
      (b'}' | b']', _) => {
        if let Some(i) =
          clean.iter().rposition(|c| !c.is_ascii_whitespace())
          && clean[i] == b','
        {
          clean.truncate(i);
        }
        clean.push(c);
      }
      _ => clean.push(c),
    }
  }
  serde_json::from_slice(&clean)
}

fn access_token_acl_view(error: ReadError) -> (AclView, Duration) {
  if error.denied() {
    (acl_status(&error.message(), Some(OAUTH_SETUP)), ACL_TTL)
  } else {
    (acl_status(&error.message(), None), ACL_ERROR_TTL)
  }
}

fn policy_acl_result(
  result: Result<(String, Option<String>), ReadError>,
) -> (AclView, Duration) {
  let (raw, modified_at) = match result {
    Ok(data) => data,
    Err(e) => {
      let ttl = if e.missing_scope() || e.denied() {
        ACL_TTL
      } else {
        ACL_ERROR_TTL
      };
      return (policy_error(e), ttl);
    }
  };
  let Some(policy) = parse_policy(&raw).ok().filter(Value::is_object)
  else {
    return (
      AclView {
        raw: Some(raw),
        modified_at,
        ..acl_status("策略文件无法解析", None)
      },
      ACL_TTL,
    );
  };
  let entries =
    |key: &str| policy[key].as_array().map_or(0, Vec::len);
  let groups = |key: &str| {
    serde_json::from_value(policy[key].clone()).unwrap_or_default()
  };
  (
    AclView {
      raw: Some(raw),
      groups: groups("groups"),
      tag_owners: groups("tagOwners"),
      acls: entries("acls"),
      grants: entries("grants"),
      modified_at,
      ..acl_status("正常", None)
    },
    ACL_TTL,
  )
}

async fn read_acl(token: &str) -> (AclView, Duration) {
  policy_acl_result(tailscale::policy(token).await)
}

#[derive(Deserialize)]
pub struct AclQuery {
  #[serde(default)]
  refresh: bool,
}

pub async fn acl(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<AclQuery>,
) -> ApiResult<AclView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let Some(secret) = credential(&snap) else {
    return Ok(Json(acl_status(
      "没配 Tailscale OAuth 客户端",
      Some(OAUTH_SETUP),
    )));
  };
  let hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
  if !q.refresh {
    let cache = ACL.lock().await;
    if let Some((prev, at, ttl, value)) = cache.as_ref()
      && *prev == hash
      && at.elapsed() < *ttl
    {
      return Ok(Json(value.clone()));
    }
  }
  let (value, ttl) = match tailscale::access_token(secret).await {
    Ok(token) => read_acl(&token).await,
    Err(e) => access_token_acl_view(e),
  };
  *ACL.lock().await =
    Some((hash, Instant::now(), ttl, value.clone()));
  Ok(Json(value))
}

pub fn key(name: &str, ip: Option<&str>) -> Option<TailnetKey> {
  let keys = KEYS.read().ok()?;
  let (recorded_ip, key) = keys.get(name)?;
  (ip.unwrap_or_default() == recorded_ip).then(|| key.clone())
}

fn days_left(key: &TailnetKey, now: DateTime<Utc>) -> Option<f64> {
  if key.never_expires {
    return Some(f64::MAX);
  }
  Some((key.expires? - now).num_seconds() as f64 / 86_400.0)
}

async fn record_keys(s: &AppState, snap: &Snapshot, devices: &Value) {
  let Some(devices) = devices["devices"].as_array() else {
    return;
  };
  let mut keys = BTreeMap::new();
  for name in snap.world.servers.keys() {
    let ip =
      crate::tailnet_probe::address(snap, name).unwrap_or_default();
    let hostname = snap
      .agent(name)
      .and_then(|a| a.report.as_ref())
      .map(|r| r.hostname.as_str());
    let candidates = devices
      .iter()
      .filter(|d| {
        !ip.is_empty()
          && d["addresses"].as_array().is_some_and(|addrs| {
            addrs.iter().any(|a| a.as_str() == Some(ip))
          })
      })
      .collect::<Vec<_>>();
    let device = match candidates.as_slice() {
      [d] => Some(*d),
      [] => {
        let mut matches = devices.iter().filter(|d| {
          d["hostname"].as_str().is_some_and(|host| {
            host == name || hostname == Some(host)
          })
        });
        let first = matches.next();
        first.filter(|_| matches.next().is_none())
      }
      _ => None,
    };
    if let Some(device) = device {
      let key = TailnetKey {
        expires: device["expires"]
          .as_str()
          .and_then(|v| v.parse().ok()),
        never_expires: device["keyExpiryDisabled"].as_bool()
          == Some(true),
      };
      let Some(days) = days_left(&key, Utc::now()) else {
        continue;
      };
      let detail = if key.never_expires {
        "组网密钥不过期".to_string()
      } else {
        format!(
          "{} UTC 到期，剩余 {:.1} 天。在 Tailscale 后台对这台机器续期或关闭到期",
          key.expires.unwrap_or_default().format("%Y-%m-%d %H:%M"),
          days.max(0.0)
        )
      };
      rules::observe(s, "tailnet.key_days", name, days, &detail)
        .await;
      keys.insert(name.clone(), (ip.to_string(), key));
    }
  }
  rules::retain_subjects(
    s,
    "tailnet_key_expiring",
    &keys.keys().cloned().collect(),
  )
  .await;
  if let Ok(mut cache) = KEYS.write() {
    *cache = keys;
  }
}

pub(crate) async fn forget_oauth(s: &AppState) {
  if let Ok(mut cache) = KEYS.write() {
    cache.clear();
  }
  rules::lifecycle::clear_matching(s, |rule, subject| {
    rule == "tailnet_key_expiring"
      || (rule == "vendor_token_invalid"
        && subject == "Tailscale OAuth")
  })
  .await;
}

pub async fn refresh_keys(s: &AppState) -> Result<(), ApiError> {
  if s.core_move.frozen() {
    return Ok(());
  }
  let snap = snapshot::load(&s.db).await?;
  if let Some(secret) = credential(&snap) {
    if let Ok(token) = tailscale::access_token(secret).await
      && let Ok(devices) = tailscale::devices(&token).await
    {
      let Some(_write) =
        s.core_move.background_write("刷新供应商密钥")
      else {
        return Ok(());
      };
      let latest = snapshot::load(&s.db).await?;
      if credential(&latest) == Some(secret) {
        record_keys(s, &latest, &devices).await;
      }
    }
  } else {
    let Some(_write) = s.core_move.background_write("刷新供应商密钥")
    else {
      return Ok(());
    };
    forget_oauth(s).await;
  }
  Ok(())
}

fn item(
  layer: &str,
  subject: &str,
  status: CheckStatus,
  detail: impl Into<String>,
) -> DoctorCheck {
  DoctorCheck {
    layer: layer.into(),
    subject: subject.into(),
    status,
    detail: detail.into(),
    at: Utc::now(),
  }
}

async fn cf_get_base(
  http: &Http,
  base: &str,
  token: &str,
  path: &str,
  query: &[(&str, &str)],
) -> Result<Value, CheckStatus> {
  let response = http
    .send(|c| {
      c.get(format!("{base}{path}"))
        .bearer_auth(token)
        .query(query)
    })
    .await
    .map_err(|_| CheckStatus::Warn)?;
  if matches!(response.status().as_u16(), 400 | 401 | 403 | 404) {
    return Err(CheckStatus::Bad);
  }
  let value: Value = response
    .error_for_status()
    .map_err(|_| CheckStatus::Warn)?
    .json()
    .await
    .map_err(|_| CheckStatus::Warn)?;
  if value["success"] != true {
    return Err(CheckStatus::Warn);
  }
  Ok(value["result"].clone())
}

fn valid_id(id: &str) -> bool {
  id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

fn cloudflare_subject(name: &str) -> String {
  format!("Cloudflare {name}")
}

pub(crate) async fn forget_cloudflare(s: &AppState, name: &str) {
  rules::lifecycle::clear(
    s,
    "vendor_token_invalid",
    &cloudflare_subject(name),
  )
  .await;
}

fn known_cloudflare_account_ids(
  snap: &Snapshot,
  account_name: &str,
) -> std::collections::BTreeSet<String> {
  let mut ids = std::collections::BTreeSet::new();
  for t in snap.tunnels.values() {
    if t.account == account_name && valid_id(&t.scope) {
      ids.insert(t.scope.clone());
    }
  }
  for p in &snap.pending.tunnel_deletes {
    if p.account == account_name && valid_id(&p.scope) {
      ids.insert(p.scope.clone());
    }
  }
  for (app, row) in &snap.world.edge_apps {
    if row.spec.account == account_name
      && let Some(id) = snap
        .edge_cache
        .get(app)
        .and_then(|c| c.account_id.as_deref())
      && valid_id(id)
    {
      ids.insert(id.to_string());
    }
  }
  ids
}

async fn discover_account_ids(
  http: &Http,
  base: &str,
  token: &str,
  ids: &mut std::collections::BTreeSet<String>,
  auth_observed: &mut bool,
) {
  if ids.is_empty()
    && let Ok(zones) =
      cf_get_base(http, base, token, "/zones", &[("per_page", "5")])
        .await
  {
    *auth_observed = true;
    if let Some(list) = zones.as_array() {
      ids.extend(
        list
          .iter()
          .filter_map(|z| z["account"]["id"].as_str())
          .filter(|id| valid_id(id))
          .map(str::to_string),
      );
    }
  }
  if ids.is_empty()
    && let Ok(accounts) = cf_get_base(
      http,
      base,
      token,
      "/accounts",
      &[("per_page", "5")],
    )
    .await
  {
    *auth_observed = true;
    if let Some(list) = accounts.as_array() {
      ids.extend(
        list
          .iter()
          .filter_map(|a| a["id"].as_str())
          .filter(|id| valid_id(id))
          .map(str::to_string),
      );
    }
  }
}

async fn cloudflare(
  snap: &Snapshot,
  account: &AccountRow,
) -> Vec<DoctorCheck> {
  cloudflare_with_base(snap, account, CF_API).await
}

async fn cloudflare_with_base(
  snap: &Snapshot,
  account: &AccountRow,
  base: &str,
) -> Vec<DoctorCheck> {
  let name = &cloudflare_subject(&account.name);
  let Ok(http) = Http::new(Duration::from_secs(10)) else {
    return vec![item(
      "令牌",
      name,
      CheckStatus::Warn,
      "Cloudflare API 查不到",
    )];
  };
  let mut zones = vec![];
  for zone in &account.zones {
    let result = cf_get_base(
      &http,
      base,
      &account.token,
      "/zones",
      &[("name", zone)],
    )
    .await;
    zones.push((
      zone,
      result.and_then(|v| {
        v.as_array()
          .ok_or(CheckStatus::Warn)?
          .iter()
          .find(|z| z["name"].as_str() == Some(zone))
          .cloned()
          .ok_or(CheckStatus::Bad)
      }),
    ));
  }
  let mut ids = known_cloudflare_account_ids(snap, &account.name);
  ids.extend(
    zones
      .iter()
      .filter_map(|(_, z)| {
        z.as_ref().ok()?.get("account")?["id"].as_str()
      })
      .filter(|id| valid_id(id))
      .map(str::to_string),
  );
  let mut auth_observed = zones.iter().any(|(_, z)| z.is_ok());
  let mut verified_account_id: Option<String> = None;
  let mut token = cf_get_base(
    &http,
    base,
    &account.token,
    "/user/tokens/verify",
    &[],
  )
  .await;
  if token == Err(CheckStatus::Bad) {
    discover_account_ids(
      &http,
      base,
      &account.token,
      &mut ids,
      &mut auth_observed,
    )
    .await;
    if !ids.is_empty() {
      for id in &ids {
        token = cf_get_base(
          &http,
          base,
          &account.token,
          &format!("/accounts/{id}/tokens/verify"),
          &[],
        )
        .await;
        if token.is_ok() {
          verified_account_id = Some(id.clone());
          break;
        }
      }
    } else if auth_observed {
      // 至少一个只读接口已认证通过，只是缺账户 ID 无法调用 Account Token 校验接口；降级 Warn 防误报 Urgent。
      token = Err(CheckStatus::Warn);
    }
  }
  let token_status = match &token {
    Ok(v)
      if v["status"] == "active"
        && v["expires_on"]
          .as_str()
          .and_then(|date| date.parse::<DateTime<Utc>>().ok())
          .is_none_or(|at| at > Utc::now()) =>
    {
      CheckStatus::Ok
    }
    Ok(_) => CheckStatus::Bad,
    Err(status) => *status,
  };
  let mut out = vec![item(
    "令牌",
    name,
    token_status,
    match token_status {
      CheckStatus::Ok => "Cloudflare 令牌有效".into(),
      CheckStatus::Bad => {
        format!("Cloudflare 令牌校验失败或已过期。{CF_PERMISSIONS}")
      }
      _ if auth_observed && ids.is_empty() => {
        "Cloudflare 账号令牌缺少账户 ID，未能自动校验令牌状态".into()
      }
      _ => "Cloudflare 令牌状态查不到".into(),
    },
  )];
  for (zone, data) in zones {
    let status = match data {
      Ok(data) => match data["id"].as_str().filter(|id| valid_id(id))
      {
        Some(id) => match cf_get_base(
          &http,
          base,
          &account.token,
          &format!("/zones/{id}/dns_records"),
          &[("per_page", "1")],
        )
        .await
        {
          Ok(v) if v.is_array() => CheckStatus::Ok,
          Ok(_) => CheckStatus::Warn,
          Err(status) => status,
        },
        None => CheckStatus::Warn,
      },
      Err(status) => status,
    };
    let detail = match status {
      CheckStatus::Ok => {
        format!("{zone} 能读 DNS 记录，编辑权限未确认")
      }
      CheckStatus::Bad => {
        format!("{zone} 缺少 Zone 或 DNS 读取权限。{CF_PERMISSIONS}")
      }
      _ => format!("{zone} 的 DNS 权限查不到"),
    };
    out.push(item("DNS", name, status, detail));
  }
  let uses_tunnel =
    snap.world.gateways.values().any(|g| {
      g.spec.kind
        == wharf_api_types::spec::GatewayKind::CloudflareTunnel
        && g.spec.account.as_deref() == Some(account.name.as_str())
    }) || snap.tunnels.values().any(|t| t.account == account.name);
  let uses_worker = snap.world.edge_apps.values().any(|e| {
    e.spec.account == account.name
      && e.spec.kind == wharf_api_types::spec::EdgeKind::Worker
  });
  let uses_pages = snap.world.edge_apps.values().any(|e| {
    e.spec.account == account.name
      && e.spec.kind == wharf_api_types::spec::EdgeKind::Pages
  });
  if (uses_tunnel || uses_worker || uses_pages) && ids.is_empty() {
    discover_account_ids(
      &http,
      base,
      &account.token,
      &mut ids,
      &mut auth_observed,
    )
    .await;
  }
  let account_id =
    verified_account_id.or_else(|| ids.iter().next().cloned());
  if uses_tunnel {
    let (status, detail) = match account_id.as_deref() {
      Some(id) => match cf_get_base(
        &http,
        base,
        &account.token,
        &format!("/accounts/{id}/cfd_tunnel"),
        &[("is_deleted", "false"), ("per_page", "1")],
      )
      .await
      {
        Ok(v) if v.is_array() => (
          CheckStatus::Ok,
          "能读 Cloudflare Tunnel，编辑权限未确认".into(),
        ),
        Err(CheckStatus::Bad) => (
          CheckStatus::Bad,
          "缺少 Cloudflare Tunnel 权限。在 Cloudflare 后台添加 Account → Cloudflare Tunnel → Edit"
            .into(),
        ),
        _ => (CheckStatus::Warn, "Cloudflare Tunnel 权限查不到".into()),
      },
      None => (
        CheckStatus::Warn,
        "无法确定 Cloudflare 账户 ID，未能检查隧道权限".into(),
      ),
    };
    out.push(item("隧道", name, status, detail));
  }
  if uses_worker {
    let (status, detail) = match account_id.as_deref() {
      Some(id) => match cf_get_base(
        &http,
        base,
        &account.token,
        &format!("/accounts/{id}/workers/scripts"),
        &[("per_page", "1")],
      )
      .await
      {
        Ok(v) if v.is_array() => {
          (CheckStatus::Ok, "能读 Workers 脚本，编辑权限未确认".into())
        }
        Err(CheckStatus::Bad) => (
          CheckStatus::Bad,
          "缺少 Workers 权限。在 Cloudflare 后台添加 Account → Workers Scripts → Edit"
            .into(),
        ),
        _ => (CheckStatus::Warn, "Workers 权限查不到".into()),
      },
      None => (
        CheckStatus::Warn,
        "无法确定 Cloudflare 账户 ID，未能检查 Workers 权限".into(),
      ),
    };
    out.push(item("Workers", name, status, detail));
  }
  if uses_pages {
    let (status, detail) = match account_id.as_deref() {
      Some(id) => match cf_get_base(
        &http,
        base,
        &account.token,
        &format!("/accounts/{id}/pages/projects"),
        &[("per_page", "1")],
      )
      .await
      {
        Ok(v) if v.is_array() => (
          CheckStatus::Ok,
          "能读 Cloudflare Pages，编辑权限未确认".into(),
        ),
        Err(CheckStatus::Bad) => (
          CheckStatus::Bad,
          "缺少 Cloudflare Pages 权限。在 Cloudflare 后台添加 Account → Cloudflare Pages → Edit"
            .into(),
        ),
        _ => (CheckStatus::Warn, "Cloudflare Pages 权限查不到".into()),
      },
      None => (
        CheckStatus::Warn,
        "无法确定 Cloudflare 账户 ID，未能检查 Pages 权限".into(),
      ),
    };
    out.push(item("Pages", name, status, detail));
  }
  if let Some(hint) =
    crate::external_status::incident_hint("Cloudflare")
  {
    for check in &mut out {
      if matches!(check.status, CheckStatus::Bad | CheckStatus::Warn)
      {
        if !check.detail.ends_with('。') {
          check.detail.push('。');
        }
        check.detail.push_str(&hint);
      }
    }
  }
  out
}

async fn oauth(secret: Option<&str>) -> Vec<DoctorCheck> {
  let name = "Tailscale OAuth";
  let Some(secret) = secret else {
    return vec![item(
      "令牌",
      name,
      CheckStatus::Skip,
      format!("没配 Tailscale OAuth 客户端。{OAUTH_SETUP}"),
    )];
  };
  let token = match tailscale::access_token(secret).await {
    Ok(token) => token,
    Err(e) => {
      let detail = if e.denied() {
        format!("{}。{OAUTH_SETUP}", e.message())
      } else {
        e.message()
      };
      return vec![item(
        "令牌",
        name,
        if e.denied() {
          CheckStatus::Bad
        } else {
          CheckStatus::Warn
        },
        detail,
      )];
    }
  };
  let mut out =
    vec![item("令牌", name, CheckStatus::Ok, "能换取访问令牌")];
  let (devices, policy) = tokio::join!(
    tailscale::devices(&token),
    tailscale::policy(&token)
  );
  out.push(devices_check(name, devices));
  out.push(policy_check(name, policy));
  out
}

pub async fn checks(
  s: &AppState,
) -> Result<Vec<DoctorCheck>, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let cf = futures_util::future::join_all(
    snap
      .accounts
      .iter()
      .filter(|a| a.kind == "cloudflare")
      .map(|account| cloudflare(&snap, account)),
  );
  let (cf, ts) = tokio::join!(cf, oauth(credential(&snap)));
  Ok(cf.into_iter().flatten().chain(ts).collect())
}

pub async fn refresh(s: &AppState) -> Result<(), ApiError> {
  if s.core_move.frozen() {
    return Ok(());
  }
  let checks = checks(s).await?;
  let Some(_write) = s.core_move.background_write("检查供应商")
  else {
    return Ok(());
  };
  record(s, &checks).await;
  Ok(())
}

/// 按检查结果更新“厂商账号不可用”告警：有失败就触发，全部通过就恢复。
pub(crate) fn active_account(snap: &Snapshot, name: &str) -> bool {
  if name == "Tailscale OAuth" {
    return credential(snap).is_some();
  }
  snap.accounts.iter().any(|account| {
    account.kind == "cloudflare"
      && name.strip_prefix("Cloudflare ")
        == Some(account.name.as_str())
  })
}

pub async fn record(s: &AppState, checks: &[DoctorCheck]) {
  let mut grouped: BTreeMap<&str, Vec<&DoctorCheck>> =
    BTreeMap::new();
  for check in checks {
    grouped.entry(&check.subject).or_default().push(check);
  }
  let Ok(snap) = snapshot::load(&s.db).await else {
    return;
  };
  let mut active = std::collections::BTreeSet::new();
  for (name, checks) in grouped {
    if !active_account(&snap, name)
      || checks.iter().all(|c| c.status == CheckStatus::Skip)
    {
      continue;
    }
    active.insert(name.to_string());
    let bad = checks
      .iter()
      .filter(|c| c.status == CheckStatus::Bad)
      .map(|c| c.detail.as_str())
      .collect::<Vec<_>>();
    if !bad.is_empty() {
      rules::observe(s, "vendor.invalid", name, 1.0, &bad.join("\n"))
        .await;
    } else if !checks.iter().any(|c| c.status == CheckStatus::Warn) {
      rules::observe(
        s,
        "vendor.invalid",
        name,
        0.0,
        "必需权限检查通过",
      )
      .await;
    }
  }
  rules::retain_subjects(s, "vendor_token_invalid", &active).await;
}

#[cfg(test)]
mod tests {
  use super::*;
  use chrono::TimeDelta;

  #[test]
  fn tailnet_key_days() {
    let now = Utc::now();
    for (days, never, fires) in
      [(13, false, true), (15, false, false), (13, true, false)]
    {
      let key = TailnetKey {
        expires: Some(now + TimeDelta::days(days)),
        never_expires: never,
      };
      assert_eq!(days_left(&key, now).unwrap() < 14.0, fires);
    }
  }

  #[test]
  fn hujson_comments_and_trailing_commas() {
    let raw = r#"{
      // comment
      "groups": {"group:test": ["a@example.com",],},
      /* comment */
      "grants": [{"src": ["https://example.com"],}],
    }"#;
    let value = parse_policy(raw).unwrap();
    assert_eq!(value["groups"]["group:test"][0], "a@example.com");
    assert_eq!(value["grants"][0]["src"][0], "https://example.com");
  }

  #[test]
  fn tailscale_404_treated_as_missing_scope() {
    for code in [
      reqwest::StatusCode::UNAUTHORIZED,
      reqwest::StatusCode::FORBIDDEN,
      reqwest::StatusCode::NOT_FOUND,
    ] {
      let acl = policy_error(ReadError::Http(code));
      assert_eq!(acl.status, "OAuth 客户端缺少读取策略文件的权限");
      assert_eq!(acl.hint.as_deref(), Some(POLICY_SCOPE));

      let policy =
        policy_check("Tailscale OAuth", Err(ReadError::Http(code)));
      assert_eq!(policy.status, CheckStatus::Skip);
      assert!(policy.detail.contains("缺少读取策略文件的权限"));
      assert!(policy.detail.contains(POLICY_SCOPE));

      let devices =
        devices_check("Tailscale OAuth", Err(ReadError::Http(code)));
      assert_eq!(devices.status, CheckStatus::Bad);
      assert!(devices.detail.contains("缺少读取设备的权限"));
      assert!(devices.detail.contains(DEVICE_SCOPE));
    }

    let acl_500 = policy_error(ReadError::Http(
      reqwest::StatusCode::INTERNAL_SERVER_ERROR,
    ));
    assert_eq!(acl_500.status, "Tailscale API 返回 HTTP 500");
    assert!(acl_500.hint.is_none());

    let policy_500 = policy_check(
      "Tailscale OAuth",
      Err(ReadError::Http(
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
      )),
    );
    assert_eq!(policy_500.status, CheckStatus::Warn);
    assert_eq!(policy_500.detail, "Tailscale API 返回 HTTP 500");

    let devices_down =
      devices_check("Tailscale OAuth", Err(ReadError::Unavailable));
    assert_eq!(devices_down.status, CheckStatus::Warn);
    assert_eq!(devices_down.detail, "Tailscale API 查不到");
  }

  #[test]
  fn tailscale_acl_transient_error_uses_short_ttl_without_setup_hint()
  {
    let (transient_view, transient_ttl) =
      access_token_acl_view(ReadError::Unavailable);
    assert_eq!(transient_ttl, ACL_ERROR_TTL);
    assert!(transient_view.hint.is_none());

    let (denied_view, denied_ttl) = access_token_acl_view(
      ReadError::Http(reqwest::StatusCode::UNAUTHORIZED),
    );
    assert_eq!(denied_ttl, ACL_TTL);
    assert_eq!(denied_view.hint.as_deref(), Some(OAUTH_SETUP));

    let (_, policy_500_ttl) = policy_acl_result(Err(
      ReadError::Http(reqwest::StatusCode::INTERNAL_SERVER_ERROR),
    ));
    assert_eq!(policy_500_ttl, ACL_ERROR_TTL);

    let (_, policy_scope_ttl) = policy_acl_result(Err(
      ReadError::Http(reqwest::StatusCode::FORBIDDEN),
    ));
    assert_eq!(policy_scope_ttl, ACL_TTL);
  }

  #[tokio::test]
  async fn cloudflare_account_token_derives_id_from_tunnels_and_checks_permissions()
   {
    use tokio::{
      io::{AsyncReadExt, AsyncWriteExt},
      net::TcpListener,
    };
    let acc_id = "0123456789abcdef0123456789abcdef";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let acc = acc_id.to_string();
    let server = tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let acc = acc.clone();
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let n = stream.read(&mut buf).await.unwrap_or(0);
          let head = String::from_utf8_lossy(&buf[..n]);
          let path = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
          let path_only = path.split('?').next().unwrap_or(path);
          let (status, body) = match path_only {
            "/user/tokens/verify" => {
              (401, r#"{"success":false,"errors":[]}"#.to_string())
            }
            p if p == format!("/accounts/{acc}/tokens/verify") => (
              200,
              r#"{"success":true,"result":{"status":"active"}}"#
                .to_string(),
            ),
            p if p == format!("/accounts/{acc}/cfd_tunnel") => {
              (200, r#"{"success":true,"result":[]}"#.to_string())
            }
            p if p == format!("/accounts/{acc}/workers/scripts") => {
              (403, r#"{"success":false,"errors":[]}"#.to_string())
            }
            _ => {
              (404, r#"{"success":false,"errors":[]}"#.to_string())
            }
          };
          let reply = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
          );
          let _ = stream.write_all(reply.as_bytes()).await;
        });
      }
    });

    let mut snap = Snapshot::default();
    snap.tunnels.insert(
      "gw".into(),
      crate::db::TunnelRow {
        account: "cf-acct".into(),
        scope: acc_id.into(),
        tunnel_id: "tun1".into(),
        config_hash: "h".into(),
      },
    );
    snap.world.edge_apps.insert(
      "api".into(),
      crate::world::EdgeRow {
        spec: serde_json::from_value(serde_json::json!({
          "account": "cf-acct",
          "kind": "worker",
        }))
        .unwrap(),
        version: 1,
      },
    );
    let account = AccountRow {
      name: "cf-acct".into(),
      kind: "cloudflare".into(),
      token: "acct-token".into(),
      zones: vec![],
      warnings: vec![],
      updated_at: 0,
    };
    let checks = cloudflare_with_base(&snap, &account, &base).await;
    server.abort();

    let token_check =
      checks.iter().find(|c| c.layer == "令牌").unwrap();
    assert_eq!(token_check.status, CheckStatus::Ok, "{checks:?}");
    let tunnel_check =
      checks.iter().find(|c| c.layer == "隧道").unwrap();
    assert_eq!(tunnel_check.status, CheckStatus::Ok, "{checks:?}");
    let worker_check =
      checks.iter().find(|c| c.layer == "Workers").unwrap();
    assert_eq!(worker_check.status, CheckStatus::Bad, "{checks:?}");
  }
}
