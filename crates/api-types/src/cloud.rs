//! 云服务器与公网地址。快照只含展示和计划需要的字段。
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct GcpIdentity {
  pub project: String,
  pub zone: String,
  pub id: String,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct AliyunIdentity {
  pub account_id: String,
  pub region: String,
  pub instance_id: String,
}

impl AliyunIdentity {
  pub fn valid_account(account: &str, region: &str) -> bool {
    (1..=32).contains(&account.len())
      && account.bytes().all(|b| b.is_ascii_digit())
      && (1..=63).contains(&region.len())
      && !region.starts_with('-')
      && !region.ends_with('-')
      && region.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
      })
  }

  pub fn valid(&self) -> bool {
    Self::valid_account(&self.account_id, &self.region)
      && self.instance_id.strip_prefix("i-").is_some_and(|id| {
        (1..=64).contains(&id.len())
          && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
      })
  }
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct CloudInstance {
  pub id: String,
  pub name: String,
  pub zone: String,
  pub machine_type: String,
  pub status: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ip: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tier: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub static_name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub blocked: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct CloudAddress {
  pub name: String,
  pub region: String,
  pub ip: String,
  pub tier: String,
  pub status: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CloudInventory {
  pub project: String,
  pub instances: Vec<CloudInstance>,
  pub addresses: Vec<CloudAddress>,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct CloudOptions {
  pub zones: Vec<String>,
  pub machine_types: Vec<String>,
  pub subnets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudPlan {
  pub cloud: CloudAction,
  #[serde(default)]
  pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
  tag = "action",
  rename_all = "snake_case",
  deny_unknown_fields
)]
pub enum CloudAction {
  Power {
    server: String,
    operation: PowerAction,
  },
  Firewall {
    server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<FirewallRule>,
  },
  Create {
    account: String,
    zone: String,
    name: String,
    machine_type: String,
    subnet: String,
  },
  RotateIp {
    account: String,
    zone: String,
    instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
  },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
  pub proto: String,
  pub ports: String,
  pub source: String,
  pub policy: String,
  #[serde(default)]
  pub description: String,
  pub priority: u16,
}

#[derive(
  Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
  Start,
  Stop,
  Reboot,
}
