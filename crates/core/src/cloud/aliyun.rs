//! 先在云端核对角色权限和上报的实例，成功后才保存账号。
use super::*;
use crate::{api::account_view, audit::AuditSlot, oidc};
use axum::Extension;
use serde_json::Value;
use std::collections::BTreeMap;
use wharf_api_types::cloud::AliyunIdentity;
use wharf_providers::aliyun::{Inventory, inspect as inspect_cloud};

const SHELL: &str = "https://shell.aliyun.com/";
const LIMIT: Duration = Duration::from_secs(90);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectQuery {
  server: String,
  #[serde(default)]
  allow: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectBody {
  server: String,
  #[serde(default)]
  allow: Option<Vec<String>>,
  #[serde(default)]
  name: Option<String>,
}

async fn identity(
  s: &AppState,
  server: &str,
) -> Result<AliyunIdentity, ApiError> {
  let server = server.to_owned();
  s.db
    .call(move |c| db::agent(c, &server))
    .await?
    .filter(|a| a.public_key.is_some())
    .and_then(|a| a.report?.aliyun)
    .filter(AliyunIdentity::valid)
    .ok_or_else(|| {
      ApiError::invalid(
        "这台服务器未识别为阿里云实例，请先升级 Agent",
      )
    })
}

pub(crate) fn account(
  token: &str,
) -> Result<(String, String), ApiError> {
  #[derive(Deserialize)]
  #[serde(tag = "type", rename_all = "snake_case")]
  enum Token {
    WharfFederation { account_id: String, region: String },
  }
  let invalid =
    || ApiError::invalid("阿里云账号信息无效，请重新关联");
  let Token::WharfFederation { account_id, region } =
    serde_json::from_str(token).map_err(|_| invalid())?;
  if !AliyunIdentity::valid_account(&account_id, &region) {
    return Err(invalid());
  }
  Ok((account_id, region))
}

fn sign(
  issuer: &str,
  account: &str,
  now: i64,
) -> Result<String, ApiError> {
  oidc::sign(
    &json!({
      "iss":issuer, "sub":"wharf-cloud", "aud":format!("wharf-aliyun-{account}"),
      "wharf_use":"aliyun", "iat":now, "exp":now+300
    }),
    "JWT",
  )
}

pub(crate) async fn subject(
  s: &AppState,
  account: &str,
) -> Result<String, ApiError> {
  sign(&connect::issuer(s).await?, account, db::now_ms() / 1000)
}

fn timeout() -> ApiError {
  ApiError::new(ErrorCode::Timeout, "阿里云响应超时，请重试")
}

pub(crate) async fn inspect(
  s: &AppState,
  token: &str,
) -> Result<Inventory, ApiError> {
  let (account, region) = account(token)?;
  tokio::time::timeout(LIMIT, async {
    let subject = subject(s, &account).await?;
    inspect_cloud(&account, &region, &subject)
      .await
      .map_err(provider)
  })
  .await
  .map_err(|_| timeout())?
}

async fn find_account(
  s: &AppState,
  account_id: &str,
) -> Result<Option<db::AccountRow>, ApiError> {
  let account_id = account_id.to_owned();
  s.db
    .call_credentials(move |c, key| {
      let accounts = db::accounts(c, key)?;
      Ok(accounts.into_iter().find(|a| {
        a.kind == "aliyun"
          && account(&a.token).is_ok_and(|(n, _)| n == account_id)
      }))
    })
    .await
}

pub(super) async fn open_cloud(
  s: &AppState,
  token: &str,
) -> Result<wharf_providers::aliyun::Session, ApiError> {
  let (account, region) = account(token)?;
  tokio::time::timeout(LIMIT, async {
    let subject = subject(s, &account).await?;
    wharf_providers::aliyun::open(&account, &region, &subject)
      .await
      .map_err(provider)
  })
  .await
  .map_err(|_| timeout())?
}

async fn resolve_command_allow(
  s: &AppState,
  account_id: &str,
  requested: Option<BTreeSet<CloudPoint>>,
) -> Result<(Vec<CloudPoint>, Option<Vec<CloudPoint>>), ApiError> {
  let existing = find_account(s, account_id).await?;
  match (existing, requested) {
    (None, None) => Ok((Vec::new(), Some(Vec::new()))),
    (None, Some(wanted)) => {
      Ok((wanted.into_iter().collect(), Some(Vec::new())))
    }
    (Some(row), None) => {
      let session = open_cloud(s, &row.token).await.map_err(|e| {
        e.with_hint(
          "无法读取云端现有点位，请显式传 --allow 指定所需点位",
        )
      })?;
      Ok((session.granted.clone(), Some(session.granted)))
    }
    (Some(row), Some(wanted)) => {
      let cur =
        open_cloud(s, &row.token).await.ok().map(|c| c.granted);
      Ok((wanted.into_iter().collect(), cur))
    }
  }
}

pub(crate) async fn command(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Query(req): Query<ConnectQuery>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let requested =
    points::parse_allow_query(req.allow.as_deref(), "aliyun")?;
  let id = identity(&s, &req.server).await?;
  let (target, cur) =
    resolve_command_allow(&s, &id.account_id, requested).await?;
  let issuer = connect::public_issuer(&s).await?;
  let command =
    aliyun_command::generate(&id.account_id, &issuer, Some(&target))?;
  let current_known = cur.is_some();
  let (added, removed) =
    points::compute_diff(&target, cur.as_deref());
  audit.require_record(format!(
    "生成阿里云授权命令 {} {}",
    id.account_id,
    points::format_points_audit(&target)
  ));
  Ok(Json(json!({
    "account_id": id.account_id,
    "allow": target,
    "current_known": current_known,
    "added": added,
    "removed": removed,
    "command": command,
    "shell_url": SHELL,
  })))
}

pub(super) async fn revoke(
  s: &AppState,
  token: &str,
) -> ApiResult<Value> {
  let (id, _) = account(token)?;
  let command =
    aliyun_command::generate(&id, &connect::issuer(s).await?, None)?;
  Ok(Json(json!({"command":command, "shell_url":SHELL})))
}

// 有多台服务器上报同一实例时，无法唯一关联。
async fn linked(
  s: &AppState,
  account: &str,
  region: &str,
  instances: &[String],
) -> Result<BTreeMap<String, String>, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let ids: BTreeSet<_> = instances.iter().collect();
  let mut matches = BTreeMap::new();
  for agent in snap.agents {
    if agent.public_key.is_some()
      && snap.world.servers.contains_key(&agent.server)
      && let Some(id) = agent.report.and_then(|r| r.aliyun)
      && id.account_id == account
      && id.region == region
      && ids.contains(&id.instance_id)
    {
      matches
        .entry(id.instance_id)
        .and_modify(|server| *server = None)
        .or_insert(Some(agent.server));
    }
  }
  Ok(
    matches
      .into_iter()
      .filter_map(|(id, server)| Some((id, server?)))
      .collect(),
  )
}

pub(crate) async fn check(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  audit.require_record(format!("核对阿里云账号 {name}"));
  let row = account_row(&s, &name).await?;
  if row.kind != "aliyun" {
    return Err(ApiError::invalid("请选择阿里云账号").into());
  }
  let (id, region) = account(&row.token)?;
  let inventory = inspect(&s, &row.token).await?;
  let mut servers = linked(&s, &id, &region, &inventory.instances)
    .await?
    .into_values()
    .collect::<Vec<_>>();
  servers.sort();
  Ok(Json(json!({
    "granted": inventory.granted,
    "available": CloudPoint::ALIYUN,
    "instances": inventory.instances.len(),
    "servers": servers,
    "extra_policies": inventory.extra_policies,
  })))
}

async fn save(
  s: &AppState,
  req: ConnectBody,
  id: AliyunIdentity,
  token: String,
  matches: &BTreeMap<String, String>,
  deadline: tokio::time::Instant,
) -> Result<db::AccountRow, ApiError> {
  if matches.get(&id.instance_id) != Some(&req.server) {
    return Err(ApiError::invalid(
      "云端未匹配到这台服务器，请核对账号、地域和实例身份",
    ));
  }
  let _lock = s
    .locks
    .acquire(crate::locks::LockSpec::apply([]), "关联云账号")?;
  s.db
    .call_credentials(move |c, key| {
      let accounts = db::accounts(c, key)?;
      let name = if let Some(row) = accounts.iter().find(|a| {
        a.kind == "aliyun"
          && account(&a.token).is_ok_and(|(n, _)| n == id.account_id)
      }) {
        row.name.clone()
      } else {
        let name = req
          .name
          .unwrap_or_else(|| format!("aliyun-{}", id.account_id));
        if accounts.iter().any(|a| a.name == name) {
          return Err(ApiError::new(
            ErrorCode::AlreadyExists,
            "同名账号已存在，请更换账号名",
          ));
        }
        name
      };
      // 数据库等待期间请求可能已超时，禁止排队的写入事后覆盖旧账号。
      if tokio::time::Instant::now() >= deadline {
        return Err(timeout());
      }
      key.put_account(
        c,
        db::AccountRow {
          display_name: None,
          name,
          kind: "aliyun".into(),
          token,
          zones: vec![],
          warnings: vec![],
          updated_at: db::now_ms(),
        },
      )
    })
    .await
}

pub(crate) async fn connect(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(req): Json<ConnectBody>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  if let Some(name) = &req.name {
    wharf_api_types::validate_name("账号", name)?;
  }
  let requested =
    points::parse_allow_list(req.allow.as_deref(), "aliyun")?;
  let deadline = tokio::time::Instant::now() + LIMIT;
  tokio::time::timeout_at(deadline, async {
    let id = identity(&s, &req.server).await?;
    let target = match requested {
      Some(wanted) => Some(wanted),
      None => {
        let exists = find_account(&s, &id.account_id).await?.is_some();
        (!exists).then(BTreeSet::new)
      }
    };
    audit.set_detail(format!("检测阿里云授权 {}", id.account_id));
    let token = json!({
      "type":"wharf_federation", "account_id":id.account_id, "region":id.region
    }).to_string();
    let inventory = match inspect(&s, &token).await {
      Ok(inventory) => inventory,
      Err(e) => {
        let mut wait = connect::waiting(e)?;
        let reason = wait.0["reason"].as_str().unwrap_or_default();
        wait.0["reason"] = json!(format!("正在等待授权：{reason}"));
        return Ok(wait);
      }
    };
    if let Err(e) =
      points::check_target_points(&inventory.granted, target.as_ref())
    {
      return connect::waiting(e);
    }
    let matches = linked(
      &s, &id.account_id, &id.region, &inventory.instances,
    ).await?;
    let row = save(&s, req, id, token, &matches, deadline).await?;
    audit.set_detail(format!(
      "关联阿里云账号 {} {}",
      row.name,
      points::format_points_audit(&inventory.granted)
    ));
    let mut result = json!(account_view(&row));
    result["connected"] = json!(true);
    result["granted"] = json!(inventory.granted);
    result["linked"] = json!(matches.len());
    result["extra_policies"] = json!(inventory.extra_policies);
    tokio::spawn(async move {
      crate::log_redact::refresh(&s.db).await;
      if let Ok(snap) = snapshot::load(&s.db).await {
        crate::cloud_firewall::refresh(&s, &snap, None).await;
      }
    });
    Ok(Json(result))
  }).await.map_err(|_| timeout())?
}

#[cfg(test)]
mod tests {
  use super::*;
  use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

  const ID: &str = "1234567890123456";

  #[tokio::test]
  async fn cloud_token_is_only_for_aliyun() {
    use axum::{extract::FromRequestParts, http::Request};
    let _lock = oidc::extra_tests::OIDC_TEST_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    oidc::ensure_ring(&state.db).await.unwrap();
    let issuer = "https://s1.example.com";
    let token = sign(issuer, ID, 100).unwrap();
    let mut parts = token.split('.');
    let mut decode = || {
      serde_json::from_slice::<Value>(
        &URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap(),
      )
      .unwrap()
    };
    assert_eq!(decode()["typ"], "JWT");
    let claims = decode();
    assert_eq!(
      claims,
      json!({
        "iss":issuer, "sub":"wharf-cloud", "iat":100, "exp":400, "wharf_use":"aliyun",
        "aud":"wharf-aliyun-1234567890123456"
      })
    );
    assert!(
      oidc::standalone::validate_client_id(
        claims["aud"].as_str().unwrap()
      )
      .is_err()
    );
    for typ in ["JWT", "at+jwt"] {
      assert!(oidc::verify(&token, issuer, 101, typ).is_none());
    }
    let raw = json!({
      "OIDCToken":token, "AccessKeyId":"fixture-id",
      "AccessKeySecret":"fixture-secret", "SecurityToken":"fixture-sts"
    }).to_string();
    let masked = crate::log_redact::redact_text(&raw);
    assert!(!masked.contains("fixture-") && !masked.contains(&token));
    let (mut parts, _) = Request::builder()
      .uri("/api/accounts")
      .header("authorization", format!("Bearer {token}"))
      .extension(crate::cli_tunnel::Sealed)
      .body(())
      .unwrap()
      .into_parts();
    assert!(
      Auth::from_request_parts(&mut parts, &state).await.is_err()
    );
  }

  #[tokio::test]
  async fn missing_instance_preserves_account() {
    let state = crate::rules::tests::test_state();
    let old = json!({"type":"wharf_federation","account_id":ID,"region":"cn-test"}).to_string();
    let row = db::AccountRow {
      name: "original".into(),
      kind: "aliyun".into(),
      display_name: None,
      token: old.clone(),
      zones: vec![],
      warnings: vec![],
      updated_at: 1,
    };
    state
      .db
      .call_credentials(move |c, key| key.put_account(c, row))
      .await
      .unwrap();
    let id = AliyunIdentity {
      account_id: ID.into(),
      region: "cn-test2".into(),
      instance_id: "i-s1".into(),
    };
    let req = ConnectBody {
      server: "s1".into(),
      allow: None,
      name: None,
    };
    let next = json!({"type":"wharf_federation","account_id":ID,"region":id.region}).to_string();
    assert!(
      save(
        &state,
        req,
        id,
        next,
        &BTreeMap::new(),
        tokio::time::Instant::now() + LIMIT
      )
      .await
      .is_err()
    );
    let row = account_row(&state, "original").await.unwrap();
    assert_eq!(row.token, old);
    assert_eq!(row.updated_at, 1);
  }
}
