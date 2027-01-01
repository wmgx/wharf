use super::{
  Error, Method, Result, Session, Value, field, malformed, name,
  operation_name,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use wharf_api_types::cloud::GcpIdentity;

const FIELDS: &str = "id,name,networkInterfaces(name,accessConfigs(natIP),ipv6AccessConfigs(externalIpv6))";

pub struct InterfaceFirewall {
  pub ipv4: bool,
  pub ipv6: bool,
  pub effective: Value,
}

pub struct NetworkFirewall {
  pub nic: String,
  pub network: String,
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

  pub async fn instance_firewalls(
    &self,
    vm: &GcpIdentity,
  ) -> Result<(Value, Vec<NetworkFirewall>)> {
    let instance = self.instance_detail(vm).await?;
    let nics = instance["networkInterfaces"]
      .as_array()
      .filter(|v| !v.is_empty())
      .ok_or_else(malformed)?;
    let vm_name =
      name(field(&instance, "name")?).map_err(|_| malformed())?;
    let path = format!(
      "zones/{}/instances/{vm_name}/getEffectiveFirewalls",
      name(&vm.zone)?,
    );
    let mut result = Vec::with_capacity(nics.len());
    for nic in nics {
      let nic_name =
        name(field(nic, "name")?).map_err(|_| malformed())?;
      let network = field(nic, "network")?;
      let v4 = match nic.get("accessConfigs") {
        None => &[][..],
        Some(v) => {
          v.as_array().map(Vec::as_slice).ok_or_else(malformed)?
        }
      };
      let v6 = match nic.get("ipv6AccessConfigs") {
        None => &[][..],
        Some(v) => {
          v.as_array().map(Vec::as_slice).ok_or_else(malformed)?
        }
      };
      let mut has_v4 = false;
      for c in v4 {
        if let Some(ip) =
          c["natIP"].as_str().filter(|s| !s.is_empty())
        {
          ip.parse::<Ipv4Addr>().map_err(|_| malformed())?;
          has_v4 = true;
        }
      }
      let mut has_v6 = false;
      for c in v6 {
        if let Some(ip) =
          c["externalIpv6"].as_str().filter(|s| !s.is_empty())
        {
          ip.parse::<Ipv6Addr>().map_err(|_| malformed())?;
          has_v6 = true;
        }
      }
      let effective = self
        .request(
          Method::GET,
          &path,
          &[("networkInterface", nic_name)],
          None,
        )
        .await?
        .ok_or_else(malformed)?;
      result.push(NetworkFirewall {
        nic: nic_name.into(),
        network: network.into(),
        ipv4: has_v4,
        ipv6: has_v6,
        effective,
      });
    }
    Ok((instance, result))
  }

  pub async fn list_instances_for_firewall(
    &self,
  ) -> Result<Vec<Value>> {
    self
      .list(
        "aggregated/instances",
        super::power::DETAIL_FIELDS,
        Some("instances"),
      )
      .await
  }

  pub async fn get_firewall(
    &self,
    rule_name: &str,
  ) -> Result<Option<Value>> {
    let rule_name = name(rule_name)?;
    self
      .request(
        Method::GET,
        &format!("global/firewalls/{rule_name}"),
        &[],
        None,
      )
      .await
  }

  pub async fn create_firewall(
    &self,
    body: &Value,
    request_id: &str,
  ) -> Result<Value> {
    name(field(body, "name")?)?;
    let op = self
      .request(
        Method::POST,
        "global/firewalls",
        &[("requestId", request_id)],
        Some(body),
      )
      .await?
      .ok_or_else(malformed)?;
    operation_name(&op)?;
    Ok(op)
  }

  pub async fn patch_firewall(
    &self,
    rule_name: &str,
    body: &Value,
    request_id: &str,
  ) -> Result<Value> {
    let rule_name = name(rule_name)?;
    let op = self
      .request(
        Method::PATCH,
        &format!("global/firewalls/{rule_name}"),
        &[("requestId", request_id)],
        Some(body),
      )
      .await?
      .ok_or_else(malformed)?;
    operation_name(&op)?;
    Ok(op)
  }

  pub async fn delete_firewall(
    &self,
    rule_name: &str,
    request_id: &str,
  ) -> Result<Value> {
    let rule_name = name(rule_name)?;
    let op = self
      .request(
        Method::DELETE,
        &format!("global/firewalls/{rule_name}"),
        &[("requestId", request_id)],
        None,
      )
      .await?
      .ok_or_else(malformed)?;
    operation_name(&op)?;
    Ok(op)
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

#[cfg(test)]
mod http_tests {
  use super::*;
  use crate::error::code;
  use serde_json::json;
  use std::{
    sync::{Arc, Mutex},
    time::Duration,
  };
  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  #[tokio::test]
  async fn firewall_crud_uses_global_operations_and_handles_403() {
    let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_srv = seen.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let seen_srv = seen_srv.clone();
        tokio::spawn(async move {
          let mut bytes = Vec::new();
          let mut buf = [0u8; 4096];
          let end = loop {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
              return;
            }
            bytes.extend_from_slice(&buf[..n]);
            if let Some(p) =
              bytes.windows(4).position(|w| w == b"\r\n\r\n")
            {
              break p + 4;
            }
          };
          let headers =
            String::from_utf8_lossy(&bytes[..end]).into_owned();
          let len = headers
            .lines()
            .find_map(|l| {
              let (k, v) = l.split_once(':')?;
              k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().unwrap_or(0))
            })
            .unwrap_or(0);
          while bytes.len() < end + len {
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
              return;
            }
            bytes.extend_from_slice(&buf[..n]);
          }
          let mut first =
            headers.lines().next().unwrap().split_whitespace();
          let method = first.next().unwrap_or_default().to_string();
          let path = first.next().unwrap_or_default().to_string();
          seen_srv
            .lock()
            .unwrap()
            .push((method.clone(), path.clone()));
          let (status, body) = match (method.as_str(), path.as_str())
          {
            ("POST", p)
              if p.contains("/global/firewalls?requestId=r1") =>
            {
              (200, json!({"name": "op-add", "status": "DONE"}))
            }
            ("PATCH", p)
              if p
                .contains("/global/firewalls/fw-1?requestId=r2") =>
            {
              (200, json!({"name": "op-patch", "status": "RUNNING"}))
            }
            ("GET", p)
              if p.ends_with("/global/operations/op-patch") =>
            {
              (200, json!({"name": "op-patch", "status": "DONE"}))
            }
            ("DELETE", p)
              if p
                .contains("/global/firewalls/fw-1?requestId=r3") =>
            {
              (403, json!({"error": {"message": "forbidden"}}))
            }
            ("GET", p)
              if p.ends_with("/global/firewalls/missing") =>
            {
              (404, json!({}))
            }
            _ => (500, json!({})),
          };
          let text = body.to_string();
          let res = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
          );
          let _ = stream.write_all(res.as_bytes()).await;
        });
      }
    });

    let session =
      Session::loopback_for_test("proj-a", &base, "tok").unwrap();
    let op = session
      .create_firewall(&json!({"name": "fw-1"}), "r1")
      .await
      .unwrap();
    session
      .wait_operation(
        "global",
        operation_name(&op).unwrap(),
        Some(op.clone()),
        Duration::from_secs(5),
        &|_| {},
      )
      .await
      .unwrap();

    let op = session
      .patch_firewall("fw-1", &json!({"priority": 500}), "r2")
      .await
      .unwrap();
    session
      .wait_operation(
        "global",
        operation_name(&op).unwrap(),
        Some(op.clone()),
        Duration::from_secs(5),
        &|_| {},
      )
      .await
      .unwrap();

    let err =
      session.delete_firewall("fw-1", "r3").await.unwrap_err();
    assert_eq!(err.code, code::AUTH_FAILED);
    assert!(session.get_firewall("missing").await.unwrap().is_none());
    assert!(seen.lock().unwrap().len() >= 5);

    task.abort();
  }
}
