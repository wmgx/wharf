use serde_json::{Value, json};
use wharf_api_types::ApiError;

use super::output::{out, pretty};
use crate::{
  client::{CliResult, Client, Config, read_secret},
  print,
};

pub(super) async fn rotate_core_key(
  c: &Client,
  window_hours: Option<u16>,
  force: bool,
  commit: bool,
  rollback: bool,
  j: bool,
) -> CliResult<()> {
  use wharf_api_types::view::CoreKeyView;

  let mut config = crate::client::Config::load_checked()?;
  let env_key = std::env::var_os("WHARF_CORE_KEY").is_some();
  let same_server =
    config.primary_url().is_some_and(|url| c.is_for(url));
  if !commit && !env_key {
    if !same_server {
      return Err(
        ApiError::invalid("当前 CLI 配置不属于目标控制面")
          .with_hint("先执行 wharf login 保存目标控制面的配置")
          .into(),
      );
    }
    config.check_writable().map_err(|_| {
      ApiError::invalid("无法写入本机 config.toml")
        .with_hint("检查配置文件及目录权限后重试")
    })?;
  }
  let view: CoreKeyView = if commit {
    c.post("/api/core/key/commit", &json!({})).await?
  } else if rollback {
    c.post("/api/core/key/rollback", &json!({})).await?
  } else {
    c.post("/api/core/key/rotate", &json!({
      "window_hours": window_hours, "force": force, "client_ready": true,
    })).await?
  };
  if !commit {
    if env_key {
      eprintln!("请把 WHARF_CORE_KEY 更新为 {}", view.public_key);
    } else {
      config.core_key = Some(view.public_key.clone());
      config.save().map_err(|_| {
        ApiError::internal("控制面已切换公钥，本机配置保存失败")
          .with_hint(format!(
            "把 config.toml 的 core_key 更新为 {}",
            view.public_key
          ))
      })?;
      eprintln!("已更新本机控制面公钥");
    }
  }
  if !view.pending_agents.is_empty() {
    eprintln!(
      "警告：以下 agent 尚未用新公钥上线：{}",
      view.pending_agents.join("、"),
    );
  }
  out(j, &view, pretty);
  Ok(())
}

pub(super) async fn login(
  url: String,
  core_key: String,
  token_file: Option<String>,
  token_cmd: Option<String>,
  j: bool,
) -> CliResult<()> {
  crate::tunnel::parse_core_key(&core_key)?;
  let (config, token) =
    login_credentials(&url, &core_key, token_file, token_cmd).await?;
  let c =
    Client::with_key(Some(url), Some(token), Some(core_key)).await?;
  let _: Value = c.get("/api/whoami").await?;
  let path = config.save()?;
  if j {
    print::json(&json!({ "saved": path }));
  } else {
    println!("已保存到 {}", path.display());
  }
  Ok(())
}

async fn login_credentials(
  url: &str,
  core_key: &str,
  token_file: Option<String>,
  token_cmd: Option<String>,
) -> CliResult<(Config, String)> {
  let mut config = Config {
    url: Some(url.trim_end_matches('/').to_string()),
    core_key: Some(core_key.trim().to_string()),
    token_file,
    token_cmd,
    ..Default::default()
  };
  let token =
    match crate::client::resolve_token(None, &config).await? {
      Some(token) => token,
      None => {
        let token = read_secret("API token：")?;
        config.token = Some(token.clone());
        token
      }
    };
  Ok((config, token))
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
