//! 必须带保险执行的运维操作。

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectionPlan {
  pub protection: Protection,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(
  tag = "action",
  rename_all = "snake_case",
  deny_unknown_fields
)]
pub enum Protection {
  Ssh {
    server: String,
    user: String,
    public_keys: Vec<String>,
    #[serde(default)]
    disable_password: bool,
  },
  Firewall {
    server: String,
    /// 替换 Wharf 管理的入站来源封禁列表，空列表清除这些封禁。
    deny: Vec<String>,
  },
  TailnetAcl {
    policy: String,
  },
  ClosePublic,
  Isolate {
    service: String,
  },
  Unisolate {
    service: String,
  },
}
