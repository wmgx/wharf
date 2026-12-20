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
