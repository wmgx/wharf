use super::{
  Error, Method, Result, Session, Value, field, malformed, name,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use wharf_api_types::cloud::GcpIdentity;

const FIELDS: &str = "id,name,networkInterfaces(name,accessConfigs(natIP),ipv6AccessConfigs(externalIpv6))";

pub struct InterfaceFirewall {
  pub ipv4: bool,
  pub ipv6: bool,
  pub effective: Value,
}

fn interfaces<'a>(
  vm: &'a Value,
  id: &str,
) -> Result<Vec<(&'a str, bool, bool)>> {
  let nics =
    vm["networkInterfaces"].as_array().ok_or_else(malformed)?;
  if field(vm, "id")? != id || nics.is_empty() {
    return Err(malformed());
  }
  let mut public = vec![];
  for nic in nics {
    let key = name(field(nic, "name")?).map_err(|_| malformed())?;
    let configs = |k: &str| -> Result<&[Value]> {
      match nic.get(k) {
        None => Ok(&[]),
        Some(v) => {
          v.as_array().map(Vec::as_slice).ok_or_else(malformed)
        }
      }
    };
    let v4 = configs("accessConfigs")?;
    let v6 = configs("ipv6AccessConfigs")?;
    for c in v4 {
      field(c, "natIP")?
        .parse::<Ipv4Addr>()
        .map_err(|_| malformed())?;
    }
    for c in v6 {
      field(c, "externalIpv6")?
        .parse::<Ipv6Addr>()
        .map_err(|_| malformed())?;
    }
    if !v4.is_empty() || !v6.is_empty() {
      public.push((key, !v4.is_empty(), !v6.is_empty()));
    }
  }
  Ok(public)
}

impl Session {
  pub async fn effective_firewalls(
    &self,
    vm: &GcpIdentity,
  ) -> Result<Vec<InterfaceFirewall>> {
    if vm.project != self.project
      || vm.id.is_empty()
      || !vm.id.bytes().all(|b| b.is_ascii_digit())
    {
      return Err(Error::invalid("Google Cloud 实例标识无效"));
    }
    let path =
      format!("zones/{}/instances/{}", name(&vm.zone)?, vm.id);
    let instance = self
      .request(Method::GET, &path, &[("fields", FIELDS)], None)
      .await?
      .ok_or_else(malformed)?;
    // 查询防火墙的接口只接受实例名称，传数字 ID 会返回 400。
    let path = format!(
      "zones/{}/instances/{}/getEffectiveFirewalls",
      name(&vm.zone)?,
      name(field(&instance, "name")?).map_err(|_| malformed())?
    );
    let mut result = vec![];
    for (nic, ipv4, ipv6) in interfaces(&instance, &vm.id)? {
      let effective = self
        .request(
          Method::GET,
          &path,
          &[("networkInterface", nic)],
          None,
        )
        .await?
        .ok_or_else(malformed)?;
      result.push(InterfaceFirewall {
        ipv4,
        ipv6,
        effective,
      });
    }
    Ok(result)
  }
}

#[test]
fn only_public_interfaces_of_the_requested_instance() {
  let vm = serde_json::json!({"id":"123","networkInterfaces":[
    {"name":"nic0"},
    {"name":"nic1","accessConfigs":[{"natIP":"203.0.113.1"}]},
    {"name":"nic2","ipv6AccessConfigs":[{"externalIpv6":"2001:db8::1"}]}
  ]});
  assert_eq!(
    interfaces(&vm, "123").unwrap(),
    [("nic1", true, false), ("nic2", false, true)]
  );
  assert!(interfaces(&vm, "456").is_err());
}
