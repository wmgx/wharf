//! 统一登录（SSO / OIDC / 代登录）运维命令与 `wharf route sso` 增强参数。

use std::{collections::BTreeMap, time::Duration};

use clap::{Args, Subcommand};
use serde_json::json;
use wharf_api_types::{
  ApiError,
  spec::{
    LoginSpec, OidcClaimScalar, OidcClaimValue, SsoMode, SsoSpec,
  },
  view::{
    OidcClientView, OidcLogEntry, OidcRevokeResult,
    OidcRotateRequest, OidcRotateResult, OidcStandaloneClientRequest,
    OidcView, SsoRefreshResult, SsoTestAllResult, SsoTestRequest,
    SsoTestResult, SsoUserCreateRequest, SsoUserRevokeResult,
    SsoUserTotpConfirmRequest, SsoUserTotpSetup,
    SsoUserUpdateRequest, SsoUserView,
  },
};

use crate::{
  client::{CliError, CliResult, Client, seg},
  commands::{beijing_time, out, print_sso_test},
  share::parse_duration_range,
};

const MIN_SESSION_MAX_AGE_SECS: u64 = 60;
const MAX_SESSION_MAX_AGE_SECS: u64 = 30 * 86_400;
const MIN_STEP_UP_MAX_AGE_SECS: u64 = 60;
const MAX_STEP_UP_MAX_AGE_SECS: u64 = 86_400;
const MIN_ACCESS_TOKEN_TTL_SECS: u64 = 60;
const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 3600;
const MAX_ROTATE_GRACE_SECS: u64 = 7 * 86_400;

#[derive(Subcommand)]
pub enum SsoOidcCmd {
  /// 新增不绑定域名的独立 OIDC 客户端（默认公开客户端 PKCE，access_token 有效期 5 分钟）。
  Add {
    client_id: String,
    /// 允许的回调地址（可重复，支持自定义协议、https 或本机回环 http）。
    #[arg(long = "redirect", required = true)]
    redirect: Vec<String>,
    /// 可选备注名。
    #[arg(long)]
    name: Option<String>,
    /// access_token 有效期（如 5m、10m、1h，范围 60 秒到 1 小时，默认 5m）。
    #[arg(long)]
    ttl: Option<String>,
    /// 改为机密客户端（派生 client_secret，不强制 PKCE）。
    #[arg(long)]
    confidential: bool,
    /// 自定义 claim（KEY=VALUE，可重复）。
    #[arg(long = "claim", value_name = "KEY=VALUE")]
    claim: Vec<String>,
  },
  /// 修改独立 OIDC 客户端配置。
  Edit {
    client_id: String,
    /// 替换回调地址（可重复；不传则保持原回调）。
    #[arg(long = "redirect")]
    redirect: Vec<String>,
    /// 设置备注名。
    #[arg(long, conflicts_with = "clear_name")]
    name: Option<String>,
    /// 清除备注名。
    #[arg(long)]
    clear_name: bool,
    /// access_token 有效期（如 5m、10m、1h，范围 60 秒到 1 小时）。
    #[arg(long)]
    ttl: Option<String>,
    /// 改为公开客户端（PKCE，无密钥）。
    #[arg(long, conflicts_with = "confidential")]
    public_client: bool,
    /// 改为机密客户端（有密钥）。
    #[arg(long)]
    confidential: bool,
    /// 追加或覆盖自定义 claim（KEY=VALUE，可重复）。
    #[arg(long = "claim", value_name = "KEY=VALUE")]
    claim: Vec<String>,
    /// 清空全部自定义 claims。
    #[arg(long)]
    clear_claims: bool,
  },
  /// 删除独立 OIDC 客户端并吊销其现有令牌。
  Rm { client_id: String },
  /// 查看最近 20 条脱敏的 OIDC 失败调试日志（不含密钥、令牌和授权码）。
  Logs {
    /// 只查看该域名的 OIDC 失败日志。
    hostname: Option<String>,
  },
  /// 轮换单个 OIDC 应用的 client_secret（不影响其他应用）。
  Rotate {
    hostname: String,
    /// 旧密钥保留宽限期（如 1h、24h，最长 7d）；不设则旧密钥立即失效。
    #[arg(long)]
    grace: Option<String>,
  },
  /// 撤销单个 OIDC 应用的离线刷新令牌与待换授权码（不退出 Wharf 管理员会话）。
  Revoke { hostname: String },
}

#[derive(Subcommand)]
pub enum SsoUserCmd {
  /// 列出所有普通登录账号（仅用于门禁 / OIDC，不能访问后台）。
  List,
  /// 新建普通登录账号，密码从标准输入读取，不回显。
  Add {
    username: String,
    /// 可选显示名称。
    #[arg(long)]
    name: Option<String>,
    /// 可选邮箱（写入 OIDC email claim）。
    #[arg(long)]
    email: Option<String>,
    /// 允许登录的 OIDC 客户端 ID（可重复）。
    #[arg(long = "oidc", value_name = "CLIENT_ID")]
    oidc: Vec<String>,
    /// 允许通过门禁的域名（可重复）。
    #[arg(long = "route", value_name = "HOST")]
    route: Vec<String>,
    /// 创建时先设为停用状态。
    #[arg(long)]
    disabled: bool,
  },
  /// 修改普通登录账号的密码、状态或授权白名单。
  Set {
    username: String,
    /// 重置密码（从标准输入读取，不回显；同时踢下线现有会话）。
    #[arg(long)]
    password: bool,
    /// 更新显示名称。
    #[arg(long)]
    name: Option<String>,
    /// 更新邮箱。
    #[arg(long, conflicts_with = "unset_email")]
    email: Option<String>,
    /// 清空邮箱。
    #[arg(long)]
    unset_email: bool,
    /// 启用账号。
    #[arg(long, conflicts_with = "disable")]
    enable: bool,
    /// 停用账号（同时踢下线现有会话与刷新令牌）。
    #[arg(long)]
    disable: bool,
    /// 替换允许的 OIDC 客户端列表（可重复）。
    #[arg(long = "oidc", value_name = "CLIENT_ID", conflicts_with_all = ["add_oidc", "rm_oidc", "clear_oidc"])]
    oidc: Vec<String>,
    /// 追加允许的 OIDC 客户端（可重复）。
    #[arg(
      long = "add-oidc",
      value_name = "CLIENT_ID",
      conflicts_with = "clear_oidc"
    )]
    add_oidc: Vec<String>,
    /// 移除允许的 OIDC 客户端（可重复）。
    #[arg(
      long = "rm-oidc",
      value_name = "CLIENT_ID",
      conflicts_with = "clear_oidc"
    )]
    rm_oidc: Vec<String>,
    /// 清空全部 OIDC 客户端授权。
    #[arg(long)]
    clear_oidc: bool,
    /// 替换允许的门禁域名列表（可重复）。
    #[arg(long = "route", value_name = "HOST", conflicts_with_all = ["add_route", "rm_route", "clear_routes"])]
    route: Vec<String>,
    /// 追加允许的门禁域名（可重复）。
    #[arg(
      long = "add-route",
      value_name = "HOST",
      conflicts_with = "clear_routes"
    )]
    add_route: Vec<String>,
    /// 移除允许的门禁域名（可重复）。
    #[arg(
      long = "rm-route",
      value_name = "HOST",
      conflicts_with = "clear_routes"
    )]
    rm_route: Vec<String>,
    /// 清空全部门禁域名授权。
    #[arg(long)]
    clear_routes: bool,
  },
  /// 删除普通登录账号并吊销其全部会话与令牌。
  Rm { username: String },
  /// 强制踢下线该账号的全部浏览器会话并撤销其 OIDC 刷新令牌。
  Revoke { username: String },
  /// 管理该账号的两步验证（TOTP）：`--begin` 生成密钥、`--enable <验证码>` 确认绑定、`--disable` 关闭。
  Totp {
    username: String,
    /// 生成绑定密钥与 otpauth URI。
    #[arg(long, conflicts_with_all = ["enable", "disable"])]
    begin: bool,
    /// 输入 6 位验证码确认开启两步验证。
    #[arg(long, value_name = "CODE", conflicts_with = "disable")]
    enable: Option<String>,
    /// 关闭该账号的两步验证。
    #[arg(long)]
    disable: bool,
  },
  /// 查看或应急删除普通登录账号的通行密钥（Passkey）。
  #[command(subcommand)]
  Passkey(crate::commands::passkeys::SsoUserPasskeyCmd),
}

#[derive(Args, Default)]
pub struct RouteSsoExtraArgs {
  /// 按域名覆写门禁会话时长（如 1h、30m、7d，范围 60 秒到 30 天）。
  #[arg(long, conflicts_with = "unset_session_max_age")]
  pub session_max_age: Option<String>,
  /// 清除域名会话时长覆写，恢复沿用主会话时长。
  #[arg(long)]
  pub unset_session_max_age: bool,
  /// 开启敏感后台二次认证（进入前再验一次 TOTP 或密码）。
  #[arg(long, conflicts_with = "no_step_up")]
  pub step_up: bool,
  /// 关闭敏感后台二次认证。
  #[arg(long)]
  pub no_step_up: bool,
  /// 二次认证有效窗口（如 15m、1h，范围 60 秒到 24 小时，默认 15m）。
  #[arg(long, conflicts_with = "unset_step_up_max_age")]
  pub step_up_max_age: Option<String>,
  /// 恢复二次认证默认有效窗口（15 分钟）。
  #[arg(long)]
  pub unset_step_up_max_age: bool,
  /// 将 OIDC 应用设为公开客户端（无 client_secret，强制 PKCE S256）。
  #[arg(long, conflicts_with = "no_public_client")]
  pub public_client: bool,
  /// 取消 OIDC 公开客户端标记（恢复机密客户端）。
  #[arg(long)]
  pub no_public_client: bool,
  /// 添加或覆盖 OIDC 自定义 claim（KEY=VALUE，支持 JSON 标量或数组，可重复）。
  #[arg(long = "add-claim", value_name = "KEY=VALUE")]
  pub add_claim: Vec<String>,
  /// 删除 OIDC 自定义 claim（可重复）。
  #[arg(long = "rm-claim", value_name = "KEY")]
  pub rm_claim: Vec<String>,
  /// 清空该 OIDC 应用的全部自定义 claims。
  #[arg(long, conflicts_with_all = ["add_claim", "rm_claim"])]
  pub clear_claims: bool,
  /// 按域名覆写 OIDC access_token 有效期（如 5m、15m、1h，范围 60 秒到 1 小时）。
  #[arg(long, conflicts_with = "unset_access_token_ttl")]
  pub access_token_ttl: Option<String>,
  /// 清除 OIDC access_token 有效期覆写，恢复默认 1 小时。
  #[arg(long)]
  pub unset_access_token_ttl: bool,
  /// 代登录定期巡检间隔（整小时，如 6h、1d、7d，范围 1h 到 168h）。
  #[arg(long, conflicts_with = "unset_check_every")]
  pub check_every: Option<String>,
  /// 关闭代登录定期巡检。
  #[arg(long)]
  pub unset_check_every: bool,
}

impl RouteSsoExtraArgs {
  pub fn has_edits(&self) -> bool {
    self.session_max_age.is_some()
      || self.unset_session_max_age
      || self.step_up
      || self.no_step_up
      || self.step_up_max_age.is_some()
      || self.unset_step_up_max_age
      || self.public_client
      || self.no_public_client
      || !self.add_claim.is_empty()
      || !self.rm_claim.is_empty()
      || self.clear_claims
      || self.access_token_ttl.is_some()
      || self.unset_access_token_ttl
      || self.check_every.is_some()
      || self.unset_check_every
  }

  pub fn has_oidc_edits(&self) -> bool {
    self.public_client
      || self.no_public_client
      || !self.add_claim.is_empty()
      || !self.rm_claim.is_empty()
      || self.clear_claims
      || self.access_token_ttl.is_some()
      || self.unset_access_token_ttl
  }

  pub fn has_login_edits(&self) -> bool {
    self.check_every.is_some() || self.unset_check_every
  }
}

pub fn load_login_file(path: &str) -> Result<LoginSpec, ApiError> {
  let text = if path == "-" {
    std::io::read_to_string(std::io::stdin())
      .map_err(|_| ApiError::invalid("读取登录配置失败"))?
  } else {
    std::fs::read_to_string(path)
      .map_err(|_| ApiError::invalid("读取登录配置失败"))?
  };
  let value: serde_json::Value = serde_yaml_ng::from_str(&text)
    .map_err(|_| {
      ApiError::invalid("登录配置不是有效的 YAML 或 JSON")
    })?;
  serde_json::from_value(value)
    .map_err(|_| ApiError::invalid("登录配置字段不符合要求"))
}

pub fn parse_claim_kv(
  raw: &str,
) -> Result<(String, OidcClaimValue), ApiError> {
  let Some((key, val)) = raw.split_once('=') else {
    return Err(ApiError::invalid(format!(
      "claim 参数格式应为 KEY=VALUE：{raw}"
    )));
  };
  let key = key.trim();
  if key.is_empty() {
    return Err(ApiError::invalid("claim 键名不能为空"));
  }
  let trimmed = val.trim();
  let parsed =
    if let Ok(v) = serde_json::from_str::<OidcClaimValue>(trimmed) {
      v
    } else if trimmed.starts_with('[') || trimmed.starts_with('{') {
      return Err(ApiError::invalid(format!(
        "claim {key} 的值不是合法的标量或标量数组：{trimmed}"
      )));
    } else {
      OidcClaimValue::Scalar(OidcClaimScalar::Text(val.to_string()))
    };
  Ok((key.to_string(), parsed))
}

pub fn parse_check_every_hours(raw: &str) -> Result<u16, ApiError> {
  let dur = parse_duration_range(
    raw,
    3600,
    168 * 3600,
    "代登录巡检间隔须在 1h 到 168h（7 天）之间",
  )
  .map_err(ApiError::invalid)?;
  let secs = dur.as_secs();
  if !secs.is_multiple_of(3600) {
    return Err(ApiError::invalid(
      "代登录巡检间隔须为整小时，例如 6h、12h、1d",
    ));
  }
  Ok((secs / 3600) as u16)
}

fn parse_access_token_ttl(raw: &str) -> Result<u64, ApiError> {
  parse_duration_range(
    raw,
    MIN_ACCESS_TOKEN_TTL_SECS,
    MAX_ACCESS_TOKEN_TTL_SECS,
    "access_token 有效期须在 1 分钟到 1 小时之间",
  )
  .map(|d| d.as_secs())
  .map_err(ApiError::invalid)
}

pub fn apply_route_sso_extra(
  sso: &mut SsoSpec,
  extra: &RouteSsoExtraArgs,
) -> Result<(), ApiError> {
  if extra.unset_session_max_age {
    sso.session_max_age_secs = None;
  } else if let Some(raw) = &extra.session_max_age {
    let dur = parse_duration_range(
      raw,
      MIN_SESSION_MAX_AGE_SECS,
      MAX_SESSION_MAX_AGE_SECS,
      "域名会话时长须在 1 分钟到 30 天之间",
    )
    .map_err(ApiError::invalid)?;
    sso.session_max_age_secs = Some(dur.as_secs());
  }
  if extra.step_up {
    sso.step_up = true;
  } else if extra.no_step_up {
    sso.step_up = false;
    sso.step_up_max_age_secs = None;
  }
  if extra.unset_step_up_max_age {
    sso.step_up_max_age_secs = None;
  } else if let Some(raw) = &extra.step_up_max_age {
    let dur = parse_duration_range(
      raw,
      MIN_STEP_UP_MAX_AGE_SECS,
      MAX_STEP_UP_MAX_AGE_SECS,
      "二次认证有效期须在 1 分钟到 24 小时之间",
    )
    .map_err(ApiError::invalid)?;
    sso.step_up_max_age_secs = Some(dur.as_secs());
  }
  if extra.has_oidc_edits() {
    let Some(oidc) =
      sso.oidc.as_mut().filter(|_| sso.mode == SsoMode::Oidc)
    else {
      return Err(ApiError::invalid(
        "只有 oidc 方式才能设置 --public-client 或自定义 claims",
      ));
    };
    if extra.public_client {
      oidc.public_client = true;
    } else if extra.no_public_client {
      oidc.public_client = false;
    }
    if extra.clear_claims {
      oidc.claims.clear();
    }
    for key in &extra.rm_claim {
      oidc.claims.remove(key.trim());
    }
    for raw in &extra.add_claim {
      let (k, v) = parse_claim_kv(raw)?;
      oidc.claims.insert(k, v);
    }
    if extra.unset_access_token_ttl {
      oidc.access_token_ttl_secs = None;
    } else if let Some(raw) = &extra.access_token_ttl {
      oidc.access_token_ttl_secs = Some(parse_access_token_ttl(raw)?);
    }
  }
  if extra.has_login_edits() {
    let Some(login) =
      sso.login.as_mut().filter(|_| sso.mode == SsoMode::Login)
    else {
      return Err(ApiError::invalid(
        "只有 login 方式才能设置 --check-every",
      ));
    };
    if extra.unset_check_every {
      login.check_every_hours = None;
    } else if let Some(raw) = &extra.check_every {
      login.check_every_hours = Some(parse_check_every_hours(raw)?);
    }
  }
  Ok(())
}

pub fn format_secs_short(secs: u64) -> String {
  if secs.is_multiple_of(86_400) {
    format!("{} 天", secs / 86_400)
  } else if secs.is_multiple_of(3600) {
    format!("{} 小时", secs / 3600)
  } else if secs.is_multiple_of(60) {
    format!("{} 分钟", secs / 60)
  } else {
    format!("{secs} 秒")
  }
}

pub async fn run_oidc(
  c: &Client,
  action: Option<SsoOidcCmd>,
  hostname: Option<String>,
  j: bool,
) -> CliResult<()> {
  match action {
    None => {
      let mut view: OidcView = c.get("/api/oidc").await?;
      if let Some(host) = hostname {
        let host = wharf_api_types::normalize_host(&host);
        view.clients.retain(|item| item.client_id == host);
        if view.clients.is_empty() {
          return Err(
            ApiError::not_found(format!("域名 {host} 没有用 oidc 方式"))
              .suggest(format!(
                "wharf route sso {host} --mode oidc --redirect <回调路径>"
              ))
              .into(),
          );
        }
      }
      out(j, &view, |v| {
        println!(
          "issuer：{}",
          v.issuer
            .as_deref()
            .unwrap_or("不可用（控制面没有对外 https 地址）")
        );
        if let Some(d) = &v.discovery {
          println!("发现地址：{d}");
        }
        println!(
          "用户：{}  邮箱：{}",
          v.username,
          v.email.as_deref().unwrap_or("没设")
        );
        for client in &v.clients {
          let secret_text = if client.public_client {
            "公开客户端（PKCE，无密钥）".to_string()
          } else if client.secret_ref.is_empty() {
            if client.secret_version > 0 {
              format!(
                "机密客户端（v{}，页面查看密钥）",
                client.secret_version
              )
            } else {
              "机密客户端（页面查看密钥）".to_string()
            }
          } else if client.secret_version > 0 {
            format!(
              "密钥 {}（v{}）",
              client.secret_ref, client.secret_version
            )
          } else {
            format!("密钥 {}", client.secret_ref)
          };
          let ttl_text = client
            .access_token_ttl_secs
            .map(|s| format!("  令牌 {}", format_secs_short(s)))
            .unwrap_or_default();
          let kind_text =
            if client.standalone { "  独立" } else { "" };
          let name_text = client
            .name
            .as_deref()
            .map(|n| format!("（{n}）"))
            .unwrap_or_default();
          println!(
            "{}{}  {}{}{}{}{}",
            client.client_id,
            name_text,
            secret_text,
            kind_text,
            if client.public { "  公开站点" } else { "" },
            ttl_text,
            if client.active_refresh_tokens > 0 {
              format!(
                "  离线令牌 {} 个",
                client.active_refresh_tokens
              )
            } else {
              String::new()
            }
          );
          if let Some(exp) = client.secret_prev_expires_at
            && let Some(dt) =
              chrono::DateTime::from_timestamp_millis(exp)
          {
            println!("    旧密钥宽限期至 {}", beijing_time(dt));
          }
          for uri in &client.redirect_uris {
            println!("    回调 {uri}");
          }
          if !client.claims.is_empty() {
            let pairs: Vec<String> = client
              .claims
              .iter()
              .map(|(k, v)| format!("{k}={}", v.to_json_value()))
              .collect();
            println!("    自定义 claims：{}", pairs.join("，"));
          }
        }
      });
      Ok(())
    }
    Some(SsoOidcCmd::Add {
      client_id,
      redirect,
      name,
      ttl,
      confidential,
      claim,
    }) => {
      let id = wharf_api_types::normalize_host(&client_id);
      let ttl_secs =
        ttl.as_deref().map(parse_access_token_ttl).transpose()?;
      let mut claims = BTreeMap::new();
      for raw in &claim {
        let (k, v) = parse_claim_kv(raw)?;
        claims.insert(k, v);
      }
      let req = OidcStandaloneClientRequest {
        client_id: Some(id),
        name,
        redirect_uris: redirect,
        public_client: Some(!confidential),
        access_token_ttl_secs: ttl_secs,
        claims,
      };
      let res: OidcClientView =
        c.post("/api/oidc/clients", &req).await?;
      out(j, &res, |item| {
        let ttl_text = item
          .access_token_ttl_secs
          .map(format_secs_short)
          .unwrap_or_else(|| "5 分钟".into());
        println!(
          "已创建独立 OIDC 客户端 {}（{}，access_token 有效期 {}）",
          item.client_id,
          if item.public_client {
            "公开 PKCE"
          } else {
            "机密"
          },
          ttl_text
        );
        for uri in &item.redirect_uris {
          println!("  回调 {uri}");
        }
      });
      Ok(())
    }
    Some(SsoOidcCmd::Edit {
      client_id,
      redirect,
      name,
      clear_name,
      ttl,
      public_client,
      confidential,
      claim,
      clear_claims,
    }) => {
      let id = wharf_api_types::normalize_host(&client_id);
      let view: OidcView = c.get("/api/oidc").await?;
      let Some(cur) =
        view.clients.into_iter().find(|item| item.client_id == id)
      else {
        return Err(
          ApiError::not_found(format!(
            "独立 OIDC 客户端 {id} 不存在"
          ))
          .into(),
        );
      };
      if !cur.standalone {
        return Err(
          ApiError::invalid(format!(
            "{id} 是域名路由客户端，请用 wharf route sso {id} 修改"
          ))
          .into(),
        );
      }
      let next_name =
        if clear_name { None } else { name.or(cur.name) };
      let next_redirects = if redirect.is_empty() {
        cur.redirect_uris
      } else {
        redirect
      };
      let next_public = if public_client {
        true
      } else if confidential {
        false
      } else {
        cur.public_client
      };
      let next_ttl = match ttl {
        Some(raw) => Some(parse_access_token_ttl(&raw)?),
        None => cur.access_token_ttl_secs,
      };
      let mut next_claims = if clear_claims {
        BTreeMap::new()
      } else {
        cur.claims
      };
      for raw in &claim {
        let (k, v) = parse_claim_kv(raw)?;
        next_claims.insert(k, v);
      }
      let req = OidcStandaloneClientRequest {
        client_id: None,
        name: next_name,
        redirect_uris: next_redirects,
        public_client: Some(next_public),
        access_token_ttl_secs: next_ttl,
        claims: next_claims,
      };
      let res: OidcClientView = c
        .put(&format!("/api/oidc/clients/{}", seg(&id)), &req)
        .await?;
      out(j, &res, |item| {
        let ttl_text = item
          .access_token_ttl_secs
          .map(format_secs_short)
          .unwrap_or_else(|| "5 分钟".into());
        println!(
          "已更新独立 OIDC 客户端 {}（{}，access_token 有效期 {}）",
          item.client_id,
          if item.public_client {
            "公开 PKCE"
          } else {
            "机密"
          },
          ttl_text
        );
      });
      Ok(())
    }
    Some(SsoOidcCmd::Rm { client_id }) => {
      let id = wharf_api_types::normalize_host(&client_id);
      let res: OidcRevokeResult =
        c.delete(&format!("/api/oidc/clients/{}", seg(&id))).await?;
      out(j, &res, |r| {
        println!(
          "已删除独立 OIDC 客户端 {}（吊销刷新令牌 {} 个，待换授权码 {} 个）",
          r.client_id, r.revoked_tokens, r.revoked_codes
        );
      });
      Ok(())
    }
    Some(SsoOidcCmd::Logs { hostname }) => {
      let path = match hostname {
        Some(h) => format!(
          "/api/oidc/logs?client_id={}",
          seg(&wharf_api_types::normalize_host(&h))
        ),
        None => "/api/oidc/logs".into(),
      };
      let logs: Vec<OidcLogEntry> = c.get(&path).await?;
      out(j, &logs, |entries| {
        if entries.is_empty() {
          println!("暂无 OIDC 失败记录");
          return;
        }
        for entry in entries {
          let ts = chrono::DateTime::from_timestamp_millis(entry.at)
            .map(beijing_time)
            .unwrap_or_else(|| entry.at.to_string());
          let client = entry.client_id.as_deref().unwrap_or("-");
          println!(
            "{ts}  [{}]  {client}  {}：{}",
            entry.endpoint, entry.error, entry.detail
          );
        }
      });
      Ok(())
    }
    Some(SsoOidcCmd::Rotate { hostname, grace }) => {
      let host = wharf_api_types::normalize_host(&hostname);
      let grace_secs = match grace {
        Some(raw) => Some(
          parse_duration_range(
            &raw,
            60,
            MAX_ROTATE_GRACE_SECS,
            "旧密钥宽限期须在 1 分钟到 7 天之间",
          )
          .map_err(ApiError::invalid)?
          .as_secs(),
        ),
        None => None,
      };
      let res: OidcRotateResult = c
        .post(
          &format!("/api/oidc/clients/{}/rotate", seg(&host)),
          &OidcRotateRequest { grace_secs },
        )
        .await?;
      out(j, &res, |r| {
        println!(
          "已轮换 {} 的 OIDC 密钥至 v{}（引用 {}）",
          r.client_id, r.version, r.secret_ref
        );
        if let Some(exp) = r.prev_expires_at
          && let Some(dt) =
            chrono::DateTime::from_timestamp_millis(exp)
        {
          println!("旧密钥宽限期至：{}", beijing_time(dt));
        }
        println!("下一步：{}", r.next);
      });
      Ok(())
    }
    Some(SsoOidcCmd::Revoke { hostname }) => {
      let host = wharf_api_types::normalize_host(&hostname);
      let res: OidcRevokeResult = c
        .post(
          &format!("/api/oidc/clients/{}/revoke", seg(&host)),
          &json!({}),
        )
        .await?;
      out(j, &res, |r| {
        println!(
          "已撤销 {} 的 OIDC 令牌：刷新令牌 {} 个，待换授权码 {} 个（不影响管理员浏览器会话）",
          r.client_id, r.revoked_tokens, r.revoked_codes
        );
      });
      Ok(())
    }
  }
}

pub async fn run_test(
  c: &Client,
  hostname: Option<String>,
  file: Option<String>,
  all: bool,
  j: bool,
) -> CliResult<()> {
  if all {
    let result: SsoTestAllResult = c
      .post_timeout(
        "/api/sso/test-all",
        &json!({}),
        Duration::from_secs(14 * 60),
      )
      .await?;
    out(j, &result, |r| {
      println!(
        "共 {} 个代登录域名：成功 {}，失败 {}，跳过 {}",
        r.total, r.ok, r.failed, r.skipped
      );
      for item in &r.results {
        if item.skipped {
          println!(
            "  跳过  {}（{}）",
            item.hostname,
            item.skip_reason.as_deref().unwrap_or("已跳过")
          );
        } else if item.ok {
          println!("  正常  {}", item.hostname);
        } else {
          println!(
            "  失败  {}：{}",
            item.hostname,
            item.error.as_deref().unwrap_or("登录失败")
          );
        }
      }
    });
    if result.failed > 0 {
      return Err(CliError::Exit(1));
    }
    return Ok(());
  }
  let Some(hostname) = hostname else {
    return Err(
      ApiError::invalid(
        "请提供域名，或使用 --all 测试全部代登录域名",
      )
      .into(),
    );
  };
  let body = match file.as_deref() {
    Some(path) => SsoTestRequest {
      login: Some(load_login_file(path)?),
    },
    None => SsoTestRequest::default(),
  };
  let is_draft = body.login.is_some();
  let result: SsoTestResult = match c
    .post_timeout(
      &format!(
        "/api/routes/{}/sso/test",
        seg(&wharf_api_types::normalize_host(&hostname))
      ),
      &body,
      Duration::from_secs(14 * 60),
    )
    .await
  {
    Err(CliError::Api(e)) if !j => {
      if let Some(hint) = e.hint {
        eprintln!("提示：{hint}");
      }
      for suggestion in e.suggest {
        eprintln!("可以试试：{suggestion}");
      }
      eprintln!("登录失败：{}", e.message);
      return Err(CliError::Exit(e.code.exit_code()));
    }
    result => result?,
  };
  out(j, &result, |r| {
    if is_draft {
      println!("（本地草稿试跑，未修改线上路由配置或登录状态）");
    }
    print_sso_test(r);
  });
  if !result.ok {
    return Err(CliError::Exit(1));
  }
  Ok(())
}

pub async fn run_refresh(
  c: &Client,
  hostname: String,
  j: bool,
) -> CliResult<()> {
  let host = wharf_api_types::normalize_host(&hostname);
  let res: SsoRefreshResult = c
    .post(
      &format!("/api/routes/{}/sso/refresh", seg(&host)),
      &json!({}),
    )
    .await?;
  out(j, &res, |r| {
    if r.public {
      println!(
        "已标记 {} 重新执行代登录（公开站点请直接访问 {}）",
        r.hostname, r.login_url
      );
    } else {
      println!(
        "已使 {} 的代登录缓存失效：网关最多 15 秒内生效，下次打开页面将自动重跑代登录（也可直接访问 {}）",
        r.hostname, r.login_url
      );
    }
  });
  Ok(())
}

pub async fn run_user(
  c: &Client,
  cmd: SsoUserCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    SsoUserCmd::List => {
      let users: Vec<SsoUserView> = c.get("/api/sso/users").await?;
      out(j, &users, |items| {
        if items.is_empty() {
          println!(
            "还没有普通登录账号，用 wharf network sso user add <用户名> 添加"
          );
          return;
        }
        for u in items {
          let state = if u.enabled { "正常" } else { "已停用" };
          let totp = if u.totp_enabled { "2FA" } else { "无2FA" };
          let pk = if u.passkey_count > 0 {
            format!("\tPasskey:{}", u.passkey_count)
          } else {
            String::new()
          };
          println!(
            "{}\t{state}\t{totp}{pk}\tOIDC:{}\t门禁:{}\t会话:{}",
            u.username,
            u.allowed_oidc_clients.len(),
            u.allowed_routes.len(),
            u.active_sessions
          );
          if !u.allowed_oidc_clients.is_empty() {
            println!("  OIDC：{}", u.allowed_oidc_clients.join("、"));
          }
          if !u.allowed_routes.is_empty() {
            println!("  门禁：{}", u.allowed_routes.join("、"));
          }
        }
      });
      Ok(())
    }
    SsoUserCmd::Add {
      username,
      name,
      email,
      oidc,
      route,
      disabled,
    } => {
      let password = crate::client::read_secret("登录密码：")?;
      let req = SsoUserCreateRequest {
        username: username.trim().to_ascii_lowercase(),
        password,
        display_name: name,
        email,
        enabled: !disabled,
        allowed_oidc_clients: oidc,
        allowed_routes: route,
      };
      let created: SsoUserView =
        c.post("/api/sso/users", &req).await?;
      out(j, &created, |u| {
        println!(
          "已创建普通登录账号 {}（OIDC {} 个，门禁 {} 个）",
          u.username,
          u.allowed_oidc_clients.len(),
          u.allowed_routes.len()
        );
      });
      Ok(())
    }
    SsoUserCmd::Set {
      username,
      password,
      name,
      email,
      unset_email,
      enable,
      disable,
      oidc,
      add_oidc,
      rm_oidc,
      clear_oidc,
      route,
      add_route,
      rm_route,
      clear_routes,
    } => {
      let u = username.trim().to_ascii_lowercase();
      let need_cur = !add_oidc.is_empty()
        || !rm_oidc.is_empty()
        || !add_route.is_empty()
        || !rm_route.is_empty();
      let cur = if need_cur {
        let all: Vec<SsoUserView> = c.get("/api/sso/users").await?;
        let found = all.into_iter().find(|item| item.username == u);
        Some(found.ok_or_else(|| {
          ApiError::not_found(format!("登录账号 {u} 不存在"))
        })?)
      } else {
        None
      };
      let next_oidc = if clear_oidc {
        Some(Vec::new())
      } else if !oidc.is_empty() {
        Some(oidc)
      } else if !add_oidc.is_empty() || !rm_oidc.is_empty() {
        let mut set: std::collections::BTreeSet<String> = cur
          .as_ref()
          .unwrap()
          .allowed_oidc_clients
          .iter()
          .cloned()
          .collect();
        for rm in rm_oidc {
          set.remove(&rm.trim().to_ascii_lowercase());
        }
        for add in add_oidc {
          let v = add.trim().to_ascii_lowercase();
          if !v.is_empty() {
            set.insert(v);
          }
        }
        Some(set.into_iter().collect())
      } else {
        None
      };
      let next_routes = if clear_routes {
        Some(Vec::new())
      } else if !route.is_empty() {
        Some(route)
      } else if !add_route.is_empty() || !rm_route.is_empty() {
        let mut set: std::collections::BTreeSet<String> = cur
          .as_ref()
          .unwrap()
          .allowed_routes
          .iter()
          .cloned()
          .collect();
        for rm in rm_route {
          set.remove(&wharf_api_types::normalize_host(&rm));
        }
        for add in add_route {
          let v = wharf_api_types::normalize_host(&add);
          if !v.is_empty() {
            set.insert(v);
          }
        }
        Some(set.into_iter().collect())
      } else {
        None
      };
      let next_pw = if password {
        Some(crate::client::read_secret("新登录密码：")?)
      } else {
        None
      };
      let req = SsoUserUpdateRequest {
        password: next_pw,
        display_name: name,
        email: if unset_email {
          Some(String::new())
        } else {
          email
        },
        enabled: if enable {
          Some(true)
        } else if disable {
          Some(false)
        } else {
          None
        },
        allowed_oidc_clients: next_oidc,
        allowed_routes: next_routes,
      };
      let updated: SsoUserView =
        c.put(&format!("/api/sso/users/{}", seg(&u)), &req).await?;
      out(j, &updated, |item| {
        println!(
          "已更新登录账号 {}（{}，OIDC {} 个，门禁 {} 个）",
          item.username,
          if item.enabled { "正常" } else { "已停用" },
          item.allowed_oidc_clients.len(),
          item.allowed_routes.len()
        );
      });
      Ok(())
    }
    SsoUserCmd::Rm { username } => {
      let u = username.trim().to_ascii_lowercase();
      let res: SsoUserRevokeResult =
        c.delete(&format!("/api/sso/users/{}", seg(&u))).await?;
      out(j, &res, |r| {
        println!(
          "已删除登录账号 {}（清理 {} 个会话、{} 个刷新令牌）",
          r.username, r.sessions_revoked, r.refresh_tokens_revoked
        );
      });
      Ok(())
    }
    SsoUserCmd::Revoke { username } => {
      let u = username.trim().to_ascii_lowercase();
      let res: SsoUserRevokeResult = c
        .post(
          &format!("/api/sso/users/{}/revoke", seg(&u)),
          &json!({}),
        )
        .await?;
      out(j, &res, |r| {
        println!(
          "已踢下线 {}（撤销 {} 个会话、{} 个刷新令牌）",
          r.username, r.sessions_revoked, r.refresh_tokens_revoked
        );
      });
      Ok(())
    }
    SsoUserCmd::Totp {
      username,
      begin,
      enable,
      disable,
    } => {
      let u = username.trim().to_ascii_lowercase();
      if begin {
        let setup: SsoUserTotpSetup = c
          .post(
            &format!("/api/sso/users/{}/totp/begin", seg(&u)),
            &json!({}),
          )
          .await?;
        out(j, &setup, |item| {
          println!(
            "账号 {} 的两步验证密钥（仅显示本次）：",
            item.username
          );
          println!("  secret: {}", item.secret);
          println!("  uri:    {}", item.uri);
          println!(
            "导入认证器后执行：wharf network sso user totp {} --enable <6位验证码>",
            item.username
          );
        });
        return Ok(());
      }
      if let Some(code) = enable {
        let updated: SsoUserView = c
          .post(
            &format!("/api/sso/users/{}/totp/enable", seg(&u)),
            &SsoUserTotpConfirmRequest { code },
          )
          .await?;
        out(j, &updated, |item| {
          println!("已为登录账号 {} 开启两步验证", item.username);
        });
        return Ok(());
      }
      if disable {
        let updated: SsoUserView = c
          .delete(&format!("/api/sso/users/{}/totp", seg(&u)))
          .await?;
        out(j, &updated, |item| {
          println!("已为登录账号 {} 关闭两步验证", item.username);
        });
        return Ok(());
      }
      Err(
        ApiError::invalid(
          "请指定 --begin、--enable <验证码> 或 --disable",
        )
        .into(),
      )
    }
    SsoUserCmd::Passkey(sub) => {
      crate::commands::passkeys::run(c, sub, j).await
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use clap::Parser;

  #[test]
  fn parse_sso_oidc_and_login_ops_subcommands() {
    // 兼容旧用法：wharf sso oidc [host]
    let c1 =
      crate::Cli::try_parse_from(["wharf", "sso", "oidc"]).unwrap();
    assert!(matches!(
      c1.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: None,
        hostname: None
      })
    ));
    let c2 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "oidc",
      "app.example.test",
    ])
    .unwrap();
    assert!(matches!(
      c2.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: None,
        hostname: Some(ref h)
      }) if h == "app.example.test"
    ));
    let c3 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "oidc",
      "logs",
      "app.example.test",
    ])
    .unwrap();
    assert!(matches!(
      c3.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: Some(SsoOidcCmd::Logs { hostname: Some(ref h) }),
        hostname: None
      }) if h == "app.example.test"
    ));
    let c4 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "oidc",
      "rotate",
      "app.example.test",
      "--grace",
      "24h",
    ])
    .unwrap();
    assert!(matches!(
      c4.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: Some(SsoOidcCmd::Rotate {
          ref hostname,
          grace: Some(ref g),
        }),
        ..
      }) if hostname == "app.example.test" && g == "24h"
    ));
    let c5 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "oidc",
      "revoke",
      "app.example.test",
    ])
    .unwrap();
    assert!(matches!(
      c5.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: Some(SsoOidcCmd::Revoke { ref hostname }),
        ..
      }) if hostname == "app.example.test"
    ));
    let c_add = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "oidc",
      "add",
      "notes-app",
      "--redirect",
      "notesapp://oauth/callback",
      "--name",
      "笔记",
      "--ttl",
      "5m",
    ])
    .unwrap();
    assert!(matches!(
      c_add.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: Some(SsoOidcCmd::Add {
          ref client_id,
          ref redirect,
          name: Some(ref n),
          ttl: Some(ref t),
          confidential: false,
          ..
        }),
        ..
      }) if client_id == "notes-app"
        && redirect.as_slice() == ["notesapp://oauth/callback"]
        && n == "笔记"
        && t == "5m"
    ));
    let c_rm = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "oidc",
      "rm",
      "notes-app",
    ])
    .unwrap();
    assert!(matches!(
      c_rm.command,
      crate::Command::Sso(crate::SsoCmd::Oidc {
        action: Some(SsoOidcCmd::Rm { ref client_id }),
        ..
      }) if client_id == "notes-app"
    ));
    let c6 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "test",
      "blog.example.test",
      "--file",
      "draft.yaml",
    ])
    .unwrap();
    assert!(matches!(
      c6.command,
      crate::Command::Sso(crate::SsoCmd::Test {
        hostname: Some(ref h),
        file: Some(ref f),
        all: false
      }) if h == "blog.example.test" && f == "draft.yaml"
    ));
    let c7 =
      crate::Cli::try_parse_from(["wharf", "sso", "test", "--all"])
        .unwrap();
    assert!(matches!(
      c7.command,
      crate::Command::Sso(crate::SsoCmd::Test {
        hostname: None,
        file: None,
        all: true
      })
    ));
    let c8 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "refresh",
      "blog.example.test",
    ])
    .unwrap();
    assert!(matches!(
      c8.command,
      crate::Command::Sso(crate::SsoCmd::Refresh { ref hostname })
        if hostname == "blog.example.test"
    ));
  }

  #[test]
  fn apply_route_sso_extra_parses_session_claims_and_check_every() {
    let mut oidc_sso: SsoSpec = serde_json::from_value(json!({
      "mode": "oidc",
      "oidc": {"redirect_uris": ["/cb"]}
    }))
    .unwrap();
    let extra = RouteSsoExtraArgs {
      session_max_age: Some("1h".into()),
      step_up: true,
      step_up_max_age: Some("15m".into()),
      public_client: true,
      access_token_ttl: Some("5m".into()),
      add_claim: vec![
        "role=admin".into(),
        r#"groups=["ops","dev"]"#.into(),
        "is_admin=true".into(),
      ],
      ..Default::default()
    };
    apply_route_sso_extra(&mut oidc_sso, &extra).unwrap();
    assert_eq!(oidc_sso.session_max_age_secs, Some(3600));
    assert!(oidc_sso.step_up);
    assert_eq!(oidc_sso.step_up_max_age_secs, Some(900));
    let oidc = oidc_sso.oidc.as_ref().unwrap();
    assert!(oidc.public_client);
    assert_eq!(oidc.access_token_ttl_secs, Some(300));
    assert_eq!(
      oidc.claims["role"],
      OidcClaimValue::Scalar(OidcClaimScalar::Text("admin".into()))
    );
    assert_eq!(
      oidc.claims["is_admin"],
      OidcClaimValue::Scalar(OidcClaimScalar::Bool(true))
    );
    assert_eq!(
      oidc.claims["groups"],
      OidcClaimValue::List(vec![
        OidcClaimScalar::Text("ops".into()),
        OidcClaimScalar::Text("dev".into()),
      ])
    );

    // 代登录定期巡检间隔校验（必须整小时）
    let mut login_sso: SsoSpec = serde_json::from_value(json!({
      "mode": "login",
      "login": {"steps": [{"path": "/login"}], "write": [{"cookies": "all"}]}
    }))
    .unwrap();
    apply_route_sso_extra(
      &mut login_sso,
      &RouteSsoExtraArgs {
        check_every: Some("6h".into()),
        ..Default::default()
      },
    )
    .unwrap();
    assert_eq!(
      login_sso.login.as_ref().unwrap().check_every_hours,
      Some(6)
    );
    assert!(parse_check_every_hours("90m").is_err());
    assert!(parse_check_every_hours("8d").is_err());
  }
}
