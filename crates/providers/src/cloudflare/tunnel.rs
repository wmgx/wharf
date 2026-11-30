//! Cloudflare Tunnel：远程管理配置的隧道，由 Wharf 创建并独占。

use std::sync::Arc;

use serde_json::{Value, json};

use crate::{
  BoxFut, DnsRecordSpec, DnsRecordType, TunnelProvider, TunnelRef,
  TunnelRule, error::ProviderError,
};

use super::client::CloudflareClient;

pub(super) struct CloudflareTunnel {
  pub(super) client: Arc<CloudflareClient>,
}

impl CloudflareTunnel {
  async fn account_id(&self) -> Result<String, ProviderError> {
    self
      .client
      .single_account("Account → Cloudflare Tunnel → Edit")
      .await
  }
}

/// 整份入口配置：给出的规则，最后一条 404 兜底。
pub fn ingress_config(rules: &[TunnelRule]) -> Value {
  let mut ingress = rules.to_vec();
  ingress.push(TunnelRule {
    service: "http_status:404".into(),
    ..Default::default()
  });
  json!({ "ingress": ingress })
}

fn parse_ingress_rules(config: &Value) -> Vec<TunnelRule> {
  const MANAGED_ORIGIN_FIELDS: [&str; 7] = [
    "connectTimeout",
    "http2Origin",
    "httpHostHeader",
    "keepAliveTimeout",
    "noTLSVerify",
    "originServerName",
    "tlsTimeout",
  ];
  let Some(ingress) = config["ingress"].as_array() else {
    return Vec::new();
  };
  ingress
    .iter()
    .enumerate()
    .filter_map(|(index, item)| {
      let match_field = |field| {
        item[field]
          .as_str()
          .filter(|s| !s.is_empty())
          .map(str::to_string)
      };
      let rule = TunnelRule {
        hostname: match_field("hostname")
          .filter(|host| !host.trim().is_empty())
          .map(|host| host.trim().to_ascii_lowercase()),
        path: match_field("path"),
        service: item["service"].as_str().unwrap_or_default().into(),
        origin_request: MANAGED_ORIGIN_FIELDS
          .into_iter()
          .filter_map(|key| {
            let value = item["originRequest"].get(key)?;
            (!value.is_null())
              .then(|| (key.to_owned(), value.clone()))
          })
          .collect(),
      };
      let default_catch_all = index + 1 == ingress.len()
        && rule.hostname.is_none()
        && rule.path.is_none()
        && rule.origin_request.is_empty()
        && rule.service == "http_status:404";
      (!default_catch_all).then_some(rule)
    })
    .collect()
}

impl TunnelProvider for CloudflareTunnel {
  fn find<'a>(
    &'a self,
    name: &'a str,
  ) -> BoxFut<'a, Option<TunnelRef>> {
    Box::pin(async move {
      let account = self.account_id().await?;
      let tunnels = self.client.list_tunnels(&account).await?;
      Ok(
        tunnels
          .iter()
          .find(|t| t["name"].as_str() == Some(name))
          .and_then(|t| t["id"].as_str())
          .map(|id| TunnelRef {
            scope: account.clone(),
            id: id.to_string(),
          }),
      )
    })
  }

  fn create<'a>(&'a self, name: &'a str) -> BoxFut<'a, TunnelRef> {
    Box::pin(async move {
      let account = self.account_id().await?;
      let id = self.client.create_tunnel(&account, name).await?;
      Ok(TunnelRef { scope: account, id })
    })
  }

  fn put_rules<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
    rules: &'a [TunnelRule],
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      self
        .client
        .put_tunnel_config(
          &tunnel.scope,
          &tunnel.id,
          &ingress_config(rules),
        )
        .await
    })
  }

  fn get_rules<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
  ) -> BoxFut<'a, Option<Vec<TunnelRule>>> {
    Box::pin(async move {
      let Some(config) = self
        .client
        .get_tunnel_config(&tunnel.scope, &tunnel.id)
        .await?
      else {
        return Ok(None);
      };
      Ok(Some(parse_ingress_rules(&config)))
    })
  }

  fn token<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
  ) -> BoxFut<'a, String> {
    Box::pin(async move {
      self.client.tunnel_token(&tunnel.scope, &tunnel.id).await
    })
  }

  fn status<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
  ) -> BoxFut<'a, String> {
    Box::pin(async move {
      self.client.tunnel_status(&tunnel.scope, &tunnel.id).await
    })
  }

  fn delete<'a>(&'a self, tunnel: &'a TunnelRef) -> BoxFut<'a, ()> {
    Box::pin(async move {
      self.client.delete_tunnel(&tunnel.scope, &tunnel.id).await
    })
  }

  fn dns_target(&self, tunnel: &TunnelRef) -> DnsRecordSpec {
    DnsRecordSpec {
      record_type: DnsRecordType::CNAME,
      content: format!("{}.cfargotunnel.com", tunnel.id),
      ttl: 1,
      proxied: true,
      priority: None,
      weight: None,
      port: None,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn config_ends_with_catch_all() {
    let cfg = ingress_config(&[TunnelRule {
      hostname: Some("blog.example.com".into()),
      service: "http://127.0.0.1:20000".into(),
      ..Default::default()
    }]);
    assert_eq!(
      cfg,
      json!({ "ingress": [
        { "hostname": "blog.example.com", "service": "http://127.0.0.1:20000" },
        { "service": "http_status:404" }
      ]})
    );
    assert_eq!(
      ingress_config(&[])["ingress"].as_array().unwrap().len(),
      1
    );
  }
}
