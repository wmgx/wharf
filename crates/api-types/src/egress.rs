//! 出口的分流规则（p8）：哪些域名经出口机器出去，其余直连。控制面和 agent 共用。

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// 出口机器上的 HTTP 代理端口（只听内网地址，要口令）。
pub const SERVE_PORT: u16 = 8118;
/// 使用出口的机器上，本地分流代理的端口（只听 127.0.0.1 和 docker 网桥地址）。
pub const LOCAL_PORT: u16 = 8119;

pub const WORKLOAD_PROXY_HOST: &str = "host.docker.internal";

pub fn workload_env(
  host: &str,
  bypass: &str,
  env: &mut std::collections::BTreeMap<String, String>,
) -> Result<(), crate::ApiError> {
  if env.keys().any(|key| {
    matches!(
      key.to_ascii_uppercase().as_str(),
      "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY"
    )
  }) {
    return Err(
      crate::ApiError::invalid("已有代理变量与 use_egress 冲突")
        .with_hint("移除自定义代理设置，或关闭 use_egress"),
    );
  }
  let mut parts: std::collections::BTreeSet<String> = bypass
    .split(',')
    .filter(|part| !part.is_empty())
    .map(str::to_string)
    .collect();
  env.retain(|key, value| {
    if key.eq_ignore_ascii_case("no_proxy") {
      parts.extend(
        value
          .split(',')
          .map(str::trim)
          .filter(|part| !part.is_empty())
          .map(str::to_string),
      );
      false
    } else {
      true
    }
  });
  let no_proxy = parts.into_iter().collect::<Vec<_>>().join(",");
  let proxy = format!("http://{host}:{LOCAL_PORT}");
  for key in
    ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
  {
    env.insert(key.into(), proxy.clone());
  }
  for key in ["NO_PROXY", "no_proxy"] {
    env.insert(key.into(), no_proxy.clone());
  }
  Ok(())
}

/// 服务器设置 `egress`：这台提供出口，以及经它出去的规则。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EgressSpec {
  /// `true`：除内网外全部经出口；`false`：只有命中预置分组和自定义域名的经出口。
  #[serde(default)]
  pub all: bool,
  /// 预置分组，见 [PRESETS]。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub presets: Vec<String>,
  /// 自定义域名：`example.com` 只匹配它自己，`*.example.com` 匹配所有子域名（不含自己）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub domains: Vec<String>,
  /// 自定义命名分组及其匹配的域名。
  #[serde(
    default,
    skip_serializing_if = "std::collections::BTreeMap::is_empty"
  )]
  pub groups: std::collections::BTreeMap<String, Vec<String>>,
}

/// 可被多台服务器复用的外部出口，认证信息只保存密钥名称。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EgressProxy {
  pub address: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auth_secret: Option<String>,
  #[serde(default)]
  pub rules: EgressSpec,
}

impl EgressProxy {
  pub fn validate(&self) -> Result<(), crate::ApiError> {
    upstream_url(&self.address)
      .filter(|url| {
        !self.address.contains([',', '@', '\\', '\r', '\n'])
          && !self
            .address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
          && self.address.split_once("://").is_some_and(|(_, hp)| {
            !hp.trim_end_matches('/').contains('/')
              && !hp.starts_with('/')
          })
          && url.host_str().is_some_and(|h| {
            let host = h.trim_matches(['[', ']']);
            crate::net_probe::dns_target(host)
              && !host
                .parse()
                .is_ok_and(crate::net_probe::blocked_host_target)
          })
      })
      .ok_or_else(|| {
        crate::ApiError::invalid(
          "出口须为不含凭据的 HTTP 或 SOCKS5 地址",
        )
      })?;
    self.rules.validate().map_err(crate::ApiError::invalid)?;
    if !self.rules.all && self.rules.domains().is_empty() {
      return Err(crate::ApiError::invalid(
        "出口未选分流规则或自定义域名",
      ));
    }
    Ok(())
  }
}

/// 预置分组：(名字, 说明, 域名)。
pub const PRESETS: &[(&str, &str, &[&str])] = &[
  (
    "github",
    "GitHub（代码、release、ghcr）",
    &[
      "github.com",
      "*.github.com",
      "*.githubusercontent.com",
      "ghcr.io",
      "*.ghcr.io",
      "www.githubstatus.com",
    ],
  ),
  (
    "dockerhub",
    "Docker Hub",
    &[
      "docker.io",
      "*.docker.io",
      "*.docker.com",
      "production.cloudflare.docker.com",
      "dockerstatus.com",
      "*.dockerstatus.com",
    ],
  ),
  (
    "cloudflare",
    "Cloudflare API",
    &["api.cloudflare.com", "www.cloudflarestatus.com"],
  ),
  (
    "gcp",
    "Google Cloud API",
    &[
      "oauth2.googleapis.com",
      "compute.googleapis.com",
      "sts.googleapis.com",
      "iamcredentials.googleapis.com",
      "cloudresourcemanager.googleapis.com",
    ],
  ),
  ("tailscale", "Tailscale", &["*.tailscale.com"]),
  (
    "go",
    "Go 模块",
    &[
      "proxy.golang.org",
      "sum.golang.org",
      "go.dev",
      "dl.google.com",
    ],
  ),
  (
    "ai",
    "AI API",
    &[
      "api.openai.com",
      "api.anthropic.com",
      "generativelanguage.googleapis.com",
    ],
  ),
  ("npm", "npm", &["registry.npmjs.org", "*.npmjs.org"]),
  ("pypi", "PyPI", &["pypi.org", "files.pythonhosted.org"]),
];

impl EgressSpec {
  /// 展开成域名清单（预置分组 + 自定义），未知的分组名忽略。
  pub fn domains(&self) -> Vec<String> {
    let mut out: Vec<String> = PRESETS
      .iter()
      .filter(|(n, _, _)| self.presets.iter().any(|p| p == n))
      .flat_map(|(_, _, d)| d.iter().map(|s| s.to_string()))
      .chain(
        self
          .domains
          .iter()
          .chain(self.groups.values().flatten())
          .map(|d| d.trim().to_lowercase()),
      )
      .filter(|d| !d.is_empty())
      .collect();
    out.sort();
    out.dedup();
    out
  }

  /// 不认识的分组名和写错的域名。
  pub fn validate(&self) -> Result<(), String> {
    if let Some(p) = self
      .presets
      .iter()
      .find(|p| !PRESETS.iter().any(|(n, _, _)| n == p))
    {
      let names: Vec<&str> =
        PRESETS.iter().map(|(n, _, _)| *n).collect();
      return Err(format!(
        "没有预置分组 {p}（可选：{}）",
        names.join("、")
      ));
    }
    for (name, domains) in &self.groups {
      if domains.is_empty()
        || crate::validate_name("egress group", name).is_err()
        || PRESETS.iter().any(|(preset, _, _)| preset == name)
      {
        return Err(format!(
          "出口分组 {name} 无效、为空或与预置分组重名"
        ));
      }
    }
    for d in self.domains.iter().chain(self.groups.values().flatten())
    {
      let bare = d.trim().trim_start_matches("*.");
      let ok = bare.contains('.')
        && bare.bytes().all(|c| {
          c.is_ascii_alphanumeric() || c == b'.' || c == b'-'
        });
      if !ok {
        return Err(format!(
          "域名 {d} 写法不对，例如 example.com 或 *.example.com"
        ));
      }
    }
    Ok(())
  }
}

/// 这台主机要不要经出口：内网和本机地址永远直连。
pub fn upstream_url(value: &str) -> Option<reqwest::Url> {
  let url = reqwest::Url::parse(value).ok()?;
  (matches!(url.scheme(), "http" | "socks5")
    && url.host().is_some()
    && url.port_or_known_default().is_some_and(|p| p != 0)
    && url.username().is_empty()
    && url.password().is_none()
    && matches!(url.path(), "" | "/")
    && url.query().is_none()
    && url.fragment().is_none())
  .then_some(url)
}

pub fn via_exit(host: &str, all: bool, domains: &[String]) -> bool {
  let host = host.trim_end_matches('.').to_lowercase();
  if is_local(&host) {
    return false;
  }
  if all {
    return true;
  }
  domains.iter().any(|d| match d.strip_prefix("*.") {
    Some(base) => host.ends_with(&format!(".{base}")),
    None => host == *d,
  })
}

/// 本机、内网、组网地址和不带点的主机名（容器名等）。
fn is_local(host: &str) -> bool {
  if host == "localhost" || !host.contains('.') && !host.contains(':')
  {
    return true;
  }
  match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
    Ok(std::net::IpAddr::V4(ip)) => {
      let o = ip.octets();
      ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (o[0] == 100 && (64..128).contains(&o[1]))
    }
    Ok(std::net::IpAddr::V6(ip)) => {
      let o = ip.octets();
      ip.is_loopback()
        || o[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]
    }
    Err(_) => false,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ai_and_custom_group_match_without_changing_legacy_config() {
    let spec = EgressSpec {
      presets: vec!["ai".into()],
      groups: [("internal".into(), vec!["*.example.test".into()])]
        .into(),
      ..Default::default()
    };
    assert!(spec.validate().is_ok());
    for host in ["api.openai.com", "edge.example.test"] {
      assert!(via_exit(host, false, &spec.domains()));
    }
    let legacy: EgressSpec = serde_json::from_value(
      serde_json::json!({"all":false,"presets":["ai"]}),
    )
    .unwrap();
    assert!(legacy.groups.is_empty());
    assert!(
      serde_json::to_value(legacy)
        .unwrap()
        .get("groups")
        .is_none()
    );
  }

  #[test]
  fn routes_by_rules() {
    let spec = EgressSpec {
      all: false,
      presets: vec![
        "github".into(),
        "dockerhub".into(),
        "cloudflare".into(),
      ],
      domains: vec!["*.example.com".into()],
      groups: Default::default(),
    };
    let d = spec.domains();
    assert!(via_exit("github.com", false, &d));
    assert!(via_exit("www.githubstatus.com", false, &d));
    assert!(via_exit("www.dockerstatus.com", false, &d));
    assert!(via_exit("dockerstatus.com", false, &d));
    assert!(via_exit("www.cloudflarestatus.com", false, &d));
    assert!(via_exit("objects.githubusercontent.com", false, &d));
    assert!(via_exit("a.example.com", false, &d));
    assert!(!via_exit("example.com", false, &d));
    assert!(!via_exit("registry.npmmirror.com", false, &d));
    assert!(via_exit("registry.npmmirror.com", true, &d));
    assert!(!via_exit("100.64.0.3", true, &d));
    assert!(!via_exit("[fd7a:115c:a1e0::7]", true, &d));
    assert!(!via_exit("192.168.1.2", true, &d));
    assert!(!via_exit("db", true, &d));
    assert!(spec.validate().is_ok());
    assert!(
      EgressSpec {
        presets: vec!["nope".into()],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
    assert!(
      EgressSpec {
        domains: vec!["bad host".into()],
        ..Default::default()
      }
      .validate()
      .is_err()
    );
  }
}
