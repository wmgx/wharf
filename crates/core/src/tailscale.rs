//! Wharf 管理的 Tailscale（design 2.10）：接入方式设为 `tailscale`、机器上又没检测到
//! Tailscale 时，在那台机器上起 Tailscale 容器加入网络。系统里已经装好的不碰。
//!
//! 加入密钥由 OAuth 客户端（密钥 `TAILSCALE_OAUTH`）现开，只能用一次；部署时才填进去，
//! compose 模板和哈希里只有占位。容器的状态目录在宿主机上，重建不会重新加入。

use wharf_api_types::{
  ApiError,
  spec::{NetworkMode, PrivateNetwork},
};

use crate::{
  render, snapshot::Snapshot, state::AppState, world::World,
};

pub const PROJECT: &str = "wharf-tailscale";
pub const OAUTH_SECRET: &str = "TAILSCALE_OAUTH";
/// Wharf 加入的机器都打这个标签，OAuth 开的密钥必须带标签。
pub const TAG: &str = "tag:wharf";
pub const IMAGE: &str = "tailscale/tailscale:v1.104.2";
const KEY: &str = "[[WHARF_TAILSCALE_KEY]]";
pub(crate) const HEADSCALE_PREFIX: &str = "HEADSCALE_";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Headscale {
  login_server: String,
  pub auth_key: String,
}

pub(crate) fn parse_headscale(
  text: &str,
) -> Result<Headscale, ApiError> {
  let invalid = || {
    ApiError::invalid(
      "Headscale 配置须为绑定 login_server 和 auth_key 的 JSON",
    )
  };
  let value: Headscale =
    serde_json::from_str(text).map_err(|_| invalid())?;
  let url = reqwest::Url::parse(&value.login_server)
    .map_err(|_| invalid())?;
  if url.scheme() != "https"
    || url.host().is_none()
    || !url.username().is_empty()
    || url.password().is_some()
    || url.fragment().is_some()
    || url.query().is_some()
    || value.login_server.contains(['$', '\\'])
    || value.login_server.bytes().any(|b| !b.is_ascii_graphic())
    || value.auth_key.len() < 6
    || !value
      .auth_key
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
  {
    return Err(invalid());
  }
  Ok(value)
}

pub(crate) fn validate_routes(
  routes: &[String],
) -> Result<(), ApiError> {
  if routes.len() > 32
    || routes
      .iter()
      .any(|route| route.parse::<ipnet::IpNet>().is_err())
  {
    return Err(ApiError::invalid(
      "Tailscale 子网须为有效的 CIDR，最多 32 个",
    ));
  }
  Ok(())
}

fn headscale(
  snap: &Snapshot,
  server: &str,
) -> Result<Option<Headscale>, ApiError> {
  snap
    .secrets
    .get(&format!("{HEADSCALE_PREFIX}{server}"))
    .map(|text| parse_headscale(text))
    .transpose()
}

fn template(
  server: &str,
  routes: Option<&[String]>,
  custom: Option<&Headscale>,
) -> String {
  let mut text = compose(server);
  if let Some(custom) = custom {
    let args = format!("--login-server={}", custom.login_server);
    text = text.replace(
      &format!("TS_EXTRA_ARGS: --advertise-tags={TAG}"),
      &format!("TS_EXTRA_ARGS: {}", serde_json::json!(args)),
    );
    let id = render::hash(&custom.login_server);
    text = text.replace(
      "/var/lib/wharf/tailscale:/var/lib/tailscale",
      &format!(
        "/var/lib/wharf/headscale-{}:/var/lib/tailscale",
        &id[..16]
      ),
    );
  }
  if let Some(routes) = routes {
    text = text.replace(
      "    labels:\n",
      &format!(
        "      TS_ROUTES: {}\n    labels:\n",
        serde_json::json!(routes.join(","))
      ),
    );
  }
  text
}

pub fn compose(server: &str) -> String {
  format!(
    r#"# 由 Wharf 生成，不要手改。
name: {PROJECT}
services:
  tailscale:
    image: {IMAGE}
    restart: unless-stopped
    network_mode: host
    cap_add: [NET_ADMIN, NET_RAW]
    devices: ["/dev/net/tun:/dev/net/tun"]
    volumes: ["/var/lib/wharf/tailscale:/var/lib/tailscale"]
    environment:
      TS_AUTHKEY: "{KEY}"
      TS_AUTH_ONCE: "true"
      TS_STATE_DIR: /var/lib/tailscale
      TS_USERSPACE: "false"
      TS_HOSTNAME: {server}
      TS_EXTRA_ARGS: --advertise-tags={TAG}
    labels:
      wharf.network: tailscale
"#
  )
}

pub(crate) fn planned_hash(
  snap: &Snapshot,
  world: &World,
  server: &str,
) -> Result<String, ApiError> {
  let custom = headscale(snap, server)?;
  let routes =
    world.servers[server].settings.tailscale_routes.as_deref();
  Ok(render::hash(&template(server, routes, custom.as_ref())))
}

/// 这台机器要不要 Wharf 的 Tailscale 容器。`deployed`：容器已经在了
/// （它起来后 agent 也会检测到 Tailscale，不能据此再删掉）。
pub fn wanted(
  snap: &Snapshot,
  world: &World,
  server: &str,
  deployed: bool,
) -> bool {
  let Some(row) = world.servers.get(server) else {
    return false;
  };
  if row.settings.network_mode != Some(NetworkMode::Tailscale) {
    return false;
  }
  let detected = snap
    .agent(server)
    .and_then(|a| a.report.as_ref())
    .and_then(|r| r.private_addr.as_ref())
    .is_some_and(|a| a.network == PrivateNetwork::Tailscale);
  deployed || !detected
}

/// 部署用的 compose：首次入网现开一次性加入密钥；已有容器重建时沿用宿主机状态目录不新开 OAuth 密钥。
pub async fn deploy_compose(
  state: &AppState,
  snap: &Snapshot,
  server: &str,
  reuse_state: bool,
) -> Result<(String, String), ApiError> {
  let custom = headscale(snap, server)?;
  let template = template(
    server,
    snap.world.servers[server]
      .settings
      .tailscale_routes
      .as_deref(),
    custom.as_ref(),
  );
  let hash = render::hash(&template);
  if reuse_state {
    return Ok((template.replace(KEY, ""), hash));
  }
  if let Some(custom) = custom {
    return Ok((template.replace(KEY, &custom.auth_key), hash));
  }
  let secret = OAUTH_SECRET.to_string();
  let credential = state
    .db
    .call_credentials(move |c, key| key.secret(c, &secret))
    .await?
    .ok_or_else(|| {
      ApiError::invalid("还没有设置 Tailscale 的 OAuth 客户端")
        .with_hint(format!(
          "在 Tailscale 后台建一个有 Auth Keys 写权限、标签 {TAG} 的 OAuth 客户端，再执行 wharf secret set {OAUTH_SECRET}（值为 client_id:client_secret）"
        ))
    })?;
  let key = wharf_providers::tailscale::auth_key(
    &credential,
    TAG,
    &format!("wharf {server}"),
  )
  .await
  .map_err(|e| {
    ApiError::new(wharf_api_types::ErrorCode::Provider, e.message)
  })?;
  Ok((template.replace(KEY, &key), hash))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn headscale_login_and_key_are_bound_without_changing_default_template()
   {
    let config = parse_headscale(r#"{"login_server":"https://headscale.example.test","auth_key":"example-key"}"#).unwrap();
    let default = template("s1", None, None);
    assert_eq!(default, compose("s1"));
    let headscale =
      template("s1", Some(&["10.0.0.0/24".into()]), Some(&config));
    assert!(
      headscale
        .contains("--login-server=https://headscale.example.test")
    );
    assert!(headscale.contains("TS_ROUTES: \"10.0.0.0/24\""));
    assert!(!headscale.contains("example-key"));
    assert!(
      parse_headscale(
        r#"{"login_server":"https://headscale.example.test"}"#
      )
      .is_err()
    );
  }

  #[tokio::test]
  async fn rebuild_reuses_state_without_oauth_and_keeps_hash_stable()
  {
    let state = crate::rules::tests::test_state();
    let mut snap = Snapshot::default();
    snap.world.servers.insert(
      "s1".into(),
      crate::world::ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    // 未设置 TAILSCALE_OAUTH 时，首次入网报错，已有容器重建成功且不写占位符。
    assert!(
      deploy_compose(&state, &snap, "s1", false).await.is_err()
    );
    let (rendered, hash) =
      deploy_compose(&state, &snap, "s1", true).await.unwrap();
    assert!(rendered.contains("TS_AUTHKEY: \"\""));
    assert!(rendered.contains("TS_AUTH_ONCE: \"true\""));
    assert!(!rendered.contains(KEY));
    assert_eq!(hash, planned_hash(&snap, &snap.world, "s1").unwrap());
  }
}
