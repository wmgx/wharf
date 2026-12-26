//! `wharf login --browser`：浏览器一键授权登录（Device Auth + X25519 密文回传，`R17.1`）。

use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{TimeDelta, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError, ErrorCode,
  seal::{KeyShare, Role},
  view::{
    DeviceAuthPollRequest, DeviceAuthPollResponse,
    DeviceAuthStartRequest, DeviceAuthStartResponse,
    DeviceAuthStatus, Perm, TokenScope,
  },
};

use crate::{
  client::{CliResult, Client, Config},
  commands::out,
  token::{expiry, parse_non_empty_csv},
};

const DEFAULT_EXPIRES_DAYS: i64 = 90;

pub(crate) struct BrowserLoginArgs {
  pub url: String,
  pub core_key: Option<String>,
  pub name: Option<String>,
  pub perms: Option<String>,
  pub scope: Option<String>,
  pub expires: Option<String>,
  pub from: Option<String>,
  pub services: Option<String>,
  pub max_uses: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct SealedCredentials {
  token: String,
  core_key: String,
  token_name: String,
  #[serde(default)]
  perms: Vec<Perm>,
}

pub(crate) fn core_key_fingerprint(public_hex: &str) -> String {
  hex::encode(&Sha256::digest(public_hex.trim().as_bytes())[..6])
}

fn parse_requested_perms(
  perms: Option<&str>,
  scope: Option<&str>,
) -> Result<Vec<Perm>, ApiError> {
  match (perms, scope) {
    (Some(raw), None) => parse_non_empty_csv("--perms", raw, None)?
      .into_iter()
      .map(|p| {
        Perm::parse(&p).ok_or_else(|| {
          ApiError::invalid(format!("未知权限 {p}")).with_hint(
            "可选权限点：summary、use、read、plan、apply、confirm、exec、host、admin",
          )
        })
      })
      .collect(),
    (None, Some(s)) => {
      let parsed = match s {
        "read" => TokenScope::Read,
        "plan" => TokenScope::Plan,
        "apply_safe" => TokenScope::ApplySafe,
        "apply_all" => TokenScope::ApplyAll,
        _ => return Err(ApiError::invalid(format!("未知档位 {s}"))),
      };
      Ok(Perm::of_scope(parsed))
    }
    (None, None) => Ok(vec![Perm::Read, Perm::Plan, Perm::Apply]),
    (Some(_), Some(_)) => {
      Err(ApiError::invalid("--perms 和 --scope 不能同时指定"))
    }
  }
}

fn local_hostname() -> Option<String> {
  std::env::var("HOSTNAME")
    .ok()
    .filter(|s| !s.trim().is_empty())
    .or_else(|| {
      std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    })
}

pub(crate) fn try_open_browser(url: &str) {
  if std::env::var_os("WHARF_NO_BROWSER").is_some()
    || std::env::var_os("SSH_CONNECTION").is_some()
  {
    return;
  }
  #[cfg(target_os = "macos")]
  let cmd = ("open", vec![url]);
  #[cfg(target_os = "linux")]
  let cmd = ("xdg-open", vec![url]);
  #[cfg(not(any(target_os = "macos", target_os = "linux")))]
  let cmd: (&str, Vec<&str>) = ("", vec![]);
  if !cmd.0.is_empty() {
    let _ = std::process::Command::new(cmd.0)
      .args(&cmd.1)
      .stdin(std::process::Stdio::null())
      .stdout(std::process::Stdio::null())
      .stderr(std::process::Stdio::null())
      .spawn();
  }
}

fn unseal_and_verify(
  share: KeyShare,
  device_code: &str,
  server_public_key: &str,
  sealed_payload: &str,
  expected_fingerprint: &str,
  pinned_core_key: Option<&str>,
) -> CliResult<SealedCredentials> {
  let ct = URL_SAFE_NO_PAD
    .decode(sealed_payload.trim())
    .map_err(|_| ApiError::internal("授权密文编码无效"))?;
  let (_, mut opener) = share
    .finish(server_public_key, device_code, Role::Agent)
    .map_err(|_| ApiError::internal("无法建立解密通道"))?;
  let plain = opener.open(&ct).map_err(|_| {
    ApiError::internal("授权密文解密失败（可能已被篡改）")
  })?;
  let creds: SealedCredentials = serde_json::from_slice(&plain)
    .map_err(|_| ApiError::internal("授权载荷格式不对"))?;
  crate::tunnel::parse_core_key(&creds.core_key)?;
  let actual_fp = core_key_fingerprint(&creds.core_key);
  if actual_fp != expected_fingerprint {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        format!(
          "回传的控制面公钥指纹（{actual_fp}）与发起阶段（{expected_fingerprint}）不一致，已中止登录"
        ),
      )
      .into(),
    );
  }
  if let Some(pinned) = pinned_core_key
    && !creds.core_key.eq_ignore_ascii_case(pinned.trim())
  {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        "回传的控制面公钥与 --core-key 不一致，已中止登录",
      )
      .into(),
    );
  }
  Ok(creds)
}

async fn post_json<
  Req: serde::Serialize,
  Resp: serde::de::DeserializeOwned,
>(
  http: &reqwest::Client,
  url: &str,
  body: &Req,
) -> CliResult<Resp> {
  let resp = http
    .post(url)
    .json(body)
    .send()
    .await
    .map_err(|e| anyhow::anyhow!("请求控制面失败：{e}"))?;
  let status = resp.status();
  let bytes = resp
    .bytes()
    .await
    .map_err(|e| anyhow::anyhow!("读取控制面响应失败：{e}"))?;
  if status.is_success() {
    serde_json::from_slice(&bytes)
      .map_err(|e| anyhow::anyhow!("解析响应失败：{e}").into())
  } else if let Ok(api) = serde_json::from_slice::<ApiError>(&bytes) {
    Err(api.into())
  } else {
    Err(
      anyhow::anyhow!(
        "控制面返回 HTTP {}：{}",
        status.as_u16(),
        String::from_utf8_lossy(&bytes)
      )
      .into(),
    )
  }
}

pub(crate) async fn run(
  args: BrowserLoginArgs,
  j: bool,
) -> CliResult<()> {
  let base = args.url.trim().trim_end_matches('/').to_string();
  if !(base.starts_with("http://") || base.starts_with("https://")) {
    return Err(
      ApiError::invalid("--url 必须以 http:// 或 https:// 开头")
        .into(),
    );
  }
  if let Some(key) = args.core_key.as_deref() {
    crate::tunnel::parse_core_key(key)?;
  }
  if args.max_uses == Some(0) {
    return Err(ApiError::invalid("--max-uses 必须大于 0").into());
  }
  let perms = parse_requested_perms(
    args.perms.as_deref(),
    args.scope.as_deref(),
  )?;
  let expires_at = match args.expires.as_deref() {
    Some(raw) => expiry(raw, true)?,
    None => Some(Utc::now() + TimeDelta::days(DEFAULT_EXPIRES_DAYS)),
  };
  let allowed_from = args
    .from
    .as_deref()
    .map(|v| parse_non_empty_csv("--from", v, None))
    .transpose()?
    .unwrap_or_default();
  let services = args
    .services
    .as_deref()
    .map(|v| parse_non_empty_csv("--services", v, None))
    .transpose()?
    .unwrap_or_default();

  let http = reqwest::Client::builder()
    .timeout(Duration::from_secs(15))
    .build()
    .map_err(|e| anyhow::anyhow!("初始化 HTTP 客户端失败：{e}"))?;
  let share = KeyShare::generate();
  let start: DeviceAuthStartResponse = post_json(
    &http,
    &format!("{base}/api/device-auth/start"),
    &DeviceAuthStartRequest {
      cli_public_key: share.public.clone(),
      name: args.name,
      perms,
      expires_at,
      allowed_from,
      services,
      max_uses: args.max_uses,
      hostname: local_hostname(),
    },
  )
  .await?;

  if let Some(pinned) = args.core_key.as_deref() {
    let expected_fp = core_key_fingerprint(pinned);
    if start.core_key_fingerprint != expected_fp {
      return Err(
        ApiError::new(
          ErrorCode::Unauthorized,
          format!(
            "控制面公钥指纹不匹配：--core-key 为 {expected_fp}，远端返回 {}",
            start.core_key_fingerprint
          ),
        )
        .into(),
      );
    }
  }

  let verify_url = if start.verification_url_complete.starts_with('/')
  {
    format!("{base}{}", start.verification_url_complete)
  } else {
    start.verification_url_complete.clone()
  };

  eprintln!("请在浏览器打开以下链接完成授权登录：");
  eprintln!("  {verify_url}");
  eprintln!("授权码：{}", start.user_code);
  eprintln!(
    "控制面公钥指纹：{}（请在页面上核对一致）",
    start.core_key_fingerprint
  );
  try_open_browser(&verify_url);

  let interval = Duration::from_secs(start.interval.clamp(1, 10));
  let deadline =
    Instant::now() + Duration::from_secs(start.expires_in + 10);
  let poll_url = format!("{base}/api/device-auth/poll");
  let approved = loop {
    if Instant::now() >= deadline {
      return Err(
        ApiError::new(ErrorCode::Timeout, "等待浏览器授权超时")
          .into(),
      );
    }
    tokio::time::sleep(interval).await;
    let resp: DeviceAuthPollResponse = post_json(
      &http,
      &poll_url,
      &DeviceAuthPollRequest {
        device_code: start.device_code.clone(),
      },
    )
    .await?;
    match resp.status {
      DeviceAuthStatus::Pending => continue,
      DeviceAuthStatus::Denied => {
        return Err(
          ApiError::new(
            ErrorCode::Forbidden,
            "浏览器端已拒绝此次 CLI 登录请求",
          )
          .into(),
        );
      }
      DeviceAuthStatus::Expired => {
        return Err(
          ApiError::new(
            ErrorCode::Timeout,
            "授权码已过期，请重新执行 wharf login --browser",
          )
          .into(),
        );
      }
      DeviceAuthStatus::Approved => break resp,
    }
  };

  let server_pub = approved.server_public_key.ok_or_else(|| {
    ApiError::internal("授权响应缺少服务端临时公钥")
  })?;
  let sealed = approved
    .sealed_payload
    .ok_or_else(|| ApiError::internal("授权响应缺少密文载荷"))?;
  let creds = unseal_and_verify(
    share,
    &start.device_code,
    &server_pub,
    &sealed,
    &start.core_key_fingerprint,
    args.core_key.as_deref(),
  )?;

  // 未限制次数时通过加密通道验收连通性；限次令牌跳过探测避免消耗用户额度。
  if args.max_uses.is_none() {
    let client = Client::with_key(
      Some(base.clone()),
      Some(creds.token.clone()),
      Some(creds.core_key.clone()),
    )
    .await?;
    let _: Value = client.get("/api/whoami").await?;
  }

  let config = Config {
    url: Some(base),
    token: Some(creds.token),
    core_key: Some(creds.core_key),
    ..Default::default()
  };
  let path = config.save()?;
  let perm_names: Vec<&str> =
    creds.perms.iter().map(|p| p.as_str()).collect();
  out(
    j,
    &json!({
      "saved": path,
      "token_name": creds.token_name,
      "perms": perm_names,
      "core_key_fingerprint": start.core_key_fingerprint,
    }),
    |_| {
      println!(
        "登录成功（令牌 {}，权限 {}），已保存到 {}",
        creds.token_name,
        perm_names.join(","),
        path.display()
      );
    },
  );
  Ok(())
}

#[cfg(test)]
mod tests {
  use clap::Parser;

  use super::*;
  use crate::{Cli, Command};

  #[test]
  fn browser_login_flags_and_unseal_roundtrip() {
    // 1) --browser 允许省略 --core-key，并支持权限/次数/来源限制。
    let cli = Cli::try_parse_from([
      "wharf",
      "login",
      "--url",
      "https://core.example.test",
      "--browser",
      "--name",
      "dev-mac",
      "--perms",
      "summary",
      "--max-uses",
      "5",
    ])
    .unwrap();
    let Command::Login {
      url,
      core_key,
      browser,
      name,
      perms,
      max_uses,
      ..
    } = cli.command
    else {
      panic!("应解析为 Login");
    };
    assert_eq!(url, "https://core.example.test");
    assert!(core_key.is_none());
    assert!(browser);
    assert_eq!(name.as_deref(), Some("dev-mac"));
    assert_eq!(perms.as_deref(), Some("summary"));
    assert_eq!(max_uses, Some(5));

    // 非 --browser 模式缺少 --core-key 仍被拒绝。
    assert!(
      Cli::try_parse_from([
        "wharf",
        "login",
        "--url",
        "https://core.example.test",
      ])
      .is_err()
    );

    // 2) X25519 加解密闭环 + 公钥指纹防篡改验证。
    let valid_core_key = hex::encode(
      ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
        .verifying_key()
        .to_bytes(),
    );
    let fp = core_key_fingerprint(&valid_core_key);
    let cli_share = KeyShare::generate();
    let server_share = KeyShare::generate();
    let server_pub = server_share.public.clone();
    let (mut sealer, _) = server_share
      .finish(&cli_share.public, "devcode123", Role::Core)
      .unwrap();
    let ct = URL_SAFE_NO_PAD.encode(
      sealer.seal(
        &serde_json::to_vec(&json!({
          "token": "wh_demo",
          "core_key": valid_core_key,
          "token_name": "dev-mac",
          "perms": ["summary"],
        }))
        .unwrap(),
      ),
    );
    let opened = unseal_and_verify(
      cli_share,
      "devcode123",
      &server_pub,
      &ct,
      &fp,
      Some(&valid_core_key),
    )
    .unwrap();
    assert_eq!(opened.token, "wh_demo");
    assert_eq!(opened.perms, vec![Perm::Summary]);

    // 指纹不匹配必须拒绝。
    let cli_share2 = KeyShare::generate();
    let server_share2 = KeyShare::generate();
    let server_pub2 = server_share2.public.clone();
    let (mut sealer2, _) = server_share2
      .finish(&cli_share2.public, "devcode456", Role::Core)
      .unwrap();
    let ct2 = URL_SAFE_NO_PAD.encode(
      sealer2.seal(
        &serde_json::to_vec(&json!({
          "token": "wh_demo",
          "core_key": valid_core_key,
          "token_name": "dev-mac",
          "perms": ["read"],
        }))
        .unwrap(),
      ),
    );
    assert!(
      unseal_and_verify(
        cli_share2,
        "devcode456",
        &server_pub2,
        &ct2,
        "000000000000",
        None,
      )
      .is_err()
    );
  }
}
