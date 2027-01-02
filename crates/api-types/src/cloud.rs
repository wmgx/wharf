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

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Hash,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CloudPoint {
  Power,
  Firewall,
  Ip,
  Create,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct CloudPermissions {
  pub granted: Vec<CloudPoint>,
  pub available: Vec<CloudPoint>,
  #[serde(default)]
  pub extra_policies: Vec<String>,
}

impl CloudPoint {
  pub const ALL: &'static [Self] =
    &[Self::Power, Self::Firewall, Self::Ip, Self::Create];
  pub const GCP: &'static [Self] = Self::ALL;
  pub const ALIYUN: &'static [Self] = &[Self::Power, Self::Firewall];
  pub const ALIYUN_LEGACY_MANAGE_POLICY: &'static str =
    "wharf-cloud-manage";
  pub const ALIYUN_LEGACY_MANAGE_ACTIONS: &'static [&'static str] = &[
    "ecs:AuthorizeSecurityGroup",
    "ecs:RevokeSecurityGroup",
    "ecs:ModifySecurityGroupRule",
    "ecs:StartInstance",
    "ecs:StopInstance",
    "ecs:RebootInstance",
  ];
  pub const GCP_VIEW_PERMISSIONS: &'static [&'static str] = &[
    "compute.instances.list",
    "compute.instances.get",
    "compute.instances.getEffectiveFirewalls",
    "compute.instances.getGuestAttributes",
    "compute.addresses.list",
    "compute.addresses.get",
    "compute.machineTypes.list",
    "compute.subnetworks.list",
    "compute.zones.list",
    "compute.zoneOperations.get",
    "compute.regionOperations.get",
  ];

  pub fn id(self) -> &'static str {
    match self {
      Self::Power => "power",
      Self::Firewall => "firewall",
      Self::Ip => "ip",
      Self::Create => "create",
    }
  }

  pub fn label(self) -> &'static str {
    match self {
      Self::Power => "开关机",
      Self::Firewall => "改防火墙",
      Self::Ip => "换公网 IP",
      Self::Create => "买机器",
    }
  }

  pub fn parse(raw: &str) -> Option<Self> {
    match raw {
      "power" => Some(Self::Power),
      "firewall" => Some(Self::Firewall),
      "ip" => Some(Self::Ip),
      "create" => Some(Self::Create),
      _ => None,
    }
  }

  pub fn available_for(kind: &str) -> &'static [Self] {
    match kind {
      "gcp" => Self::GCP,
      "aliyun" => Self::ALIYUN,
      _ => &[],
    }
  }

  pub fn supported_by(self, kind: &str) -> bool {
    Self::available_for(kind).contains(&self)
  }

  /// Google 自定义角色 wharfCloud 授予的写权限（不重复授予 compute.viewer 已含权限）。
  pub fn gcp_grant_permissions(self) -> &'static [&'static str] {
    match self {
      Self::Power => &[
        "compute.instances.start",
        "compute.instances.stop",
        "compute.instances.reset",
      ],
      Self::Firewall => &[
        "compute.firewalls.create",
        "compute.firewalls.update",
        "compute.firewalls.delete",
        "compute.networks.updatePolicy",
      ],
      Self::Ip => &[
        "compute.addresses.create",
        "compute.addresses.use",
        "compute.instances.update",
        "compute.instances.deleteAccessConfig",
        "compute.instances.addAccessConfig",
        "compute.subnetworks.useExternalIp",
        "compute.networks.useExternalIp",
      ],
      Self::Create => &[
        "compute.instances.create",
        "compute.instances.setMetadata",
        "compute.instances.setLabels",
        "compute.disks.create",
        "compute.subnetworks.use",
        "compute.subnetworks.useExternalIp",
        "compute.networks.useExternalIp",
      ],
    }
  }

  /// Google 权限自检清单（含轮询 operation 与关键读权限）。
  pub fn gcp_check_permissions(self) -> &'static [&'static str] {
    match self {
      Self::Power => &[
        "compute.instances.start",
        "compute.instances.stop",
        "compute.instances.reset",
        "compute.instances.get",
        "compute.zoneOperations.get",
      ],
      Self::Firewall => &[
        "compute.firewalls.create",
        "compute.firewalls.update",
        "compute.firewalls.delete",
        "compute.firewalls.get",
        "compute.networks.updatePolicy",
        "compute.globalOperations.get",
      ],
      Self::Ip => &[
        "compute.addresses.create",
        "compute.addresses.use",
        "compute.instances.update",
        "compute.instances.deleteAccessConfig",
        "compute.instances.addAccessConfig",
        "compute.subnetworks.useExternalIp",
        "compute.networks.useExternalIp",
        "compute.zoneOperations.get",
        "compute.regionOperations.get",
      ],
      Self::Create => &[
        "compute.instances.create",
        "compute.instances.setMetadata",
        "compute.instances.setLabels",
        "compute.disks.create",
        "compute.subnetworks.use",
        "compute.subnetworks.useExternalIp",
        "compute.networks.useExternalIp",
        "compute.zoneOperations.get",
      ],
    }
  }

  pub fn gcp_all_check_permissions() -> Vec<&'static str> {
    let mut out = Vec::new();
    for perm in Self::GCP_VIEW_PERMISSIONS.iter().copied().chain(
      Self::GCP
        .iter()
        .flat_map(|p| p.gcp_check_permissions().iter().copied()),
    ) {
      if !out.contains(&perm) {
        out.push(perm);
      }
    }
    out
  }

  pub fn aliyun_policy(self) -> Option<&'static str> {
    match self {
      Self::Power => Some("wharf-cloud-power"),
      Self::Firewall => Some("wharf-cloud-firewall"),
      Self::Ip | Self::Create => None,
    }
  }

  pub fn from_aliyun_policy(name: &str) -> Option<Self> {
    Self::ALIYUN
      .iter()
      .copied()
      .find(|p| p.aliyun_policy() == Some(name))
  }

  pub fn aliyun_actions(self) -> &'static [&'static str] {
    match self {
      Self::Power => &[
        "ecs:StartInstance",
        "ecs:StopInstance",
        "ecs:RebootInstance",
      ],
      Self::Firewall => &[
        "ecs:AuthorizeSecurityGroup",
        "ecs:RevokeSecurityGroup",
        "ecs:ModifySecurityGroupRule",
      ],
      Self::Ip | Self::Create => &[],
    }
  }
}

impl std::fmt::Display for CloudPoint {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.id())
  }
}

impl std::str::FromStr for CloudPoint {
  type Err = ();

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s).ok_or(())
  }
}
