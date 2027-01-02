//! 按组查询实例、写一条入方向规则。写入结果由调用方回读核实。
use super::*;

impl Session {
  /// 入口规则可能已经阻断了 STS 对签发者的访问。沿用写前的临时凭据，绕开出口。
  pub fn into_direct(mut self) -> Result<Self> {
    self.http = Http::direct(TIMEOUT).map_err(|_| {
      Error::new(code::INTERNAL, "无法初始化阿里云连接")
    })?;
    Ok(self)
  }

  pub async fn group_instances(
    &self,
    region: &str,
    group: &str,
  ) -> Result<Vec<Value>> {
    if !AliyunIdentity::valid_account(&self.account, region)
      || group.is_empty()
    {
      return Err(Error::invalid("阿里云地域或安全组无效"));
    }
    let host = format!("ecs.{region}.aliyuncs.com");
    let mut instances = BTreeMap::new();
    let mut next = String::new();
    for _ in 0..100 {
      let mut query = BTreeMap::from([
        ("RegionId", region),
        ("SecurityGroupId", group),
        ("MaxResults", "100"),
        ("AdditionalAttributes.1", "NETWORK_PRIMARY_ENI_IP"),
      ]);
      if !next.is_empty() {
        query.insert("NextToken", &next);
      }
      let mut page = rpc(
        &self.http,
        &self.credentials,
        &host,
        "DescribeInstances",
        "2014-05-26",
        query,
      )
      .await?;
      for vm in page
        .pointer_mut("/Instances/Instance")
        .and_then(Value::as_array_mut)
        .ok_or_else(malformed)?
      {
        let id = field(vm, "InstanceId")?.to_owned();
        if field(vm, "RegionId")? != region
          || instances.insert(id, vm.take()).is_some()
        {
          return Err(malformed());
        }
      }
      match &page["NextToken"] {
        Value::String(token) if !token.is_empty() => {
          next.clone_from(token)
        }
        Value::Null | Value::String(_) => {
          return Ok(instances.into_values().collect());
        }
        _ => return Err(malformed()),
      }
    }
    Err(Error::invalid("安全组实例超过分页上限，未能完整读取"))
  }

  /// 有 ID 时只改或删该 ID，绝不用模糊匹配撤销规则。
  pub async fn write_ingress(
    &self,
    region: &str,
    group: &str,
    token: &str,
    id: Option<&str>,
    fields: Option<&BTreeMap<&'static str, String>>,
  ) -> Result<()> {
    if !AliyunIdentity::valid_account(&self.account, region)
      || group.is_empty()
      || id.is_some_and(str::is_empty)
    {
      return Err(Error::invalid("阿里云地域、安全组或规则无效"));
    }
    let mut query = BTreeMap::from([
      ("RegionId".into(), region),
      ("SecurityGroupId".into(), group),
      ("ClientToken".into(), token),
    ]);
    let action = match (id, fields) {
      (None, Some(fields)) => {
        for (name, value) in fields {
          query.insert(format!("Permissions.1.{name}"), value);
        }
        "AuthorizeSecurityGroup"
      }
      (Some(id), Some(fields)) => {
        query.insert("SecurityGroupRuleId".into(), id);
        // 修改接口收到 NicType 就报 InvalidOperation.ModifyNicType，值没变也一样。
        for (name, value) in
          fields.iter().filter(|(name, _)| **name != "NicType")
        {
          query.insert((*name).into(), value);
        }
        "ModifySecurityGroupRule"
      }
      (Some(id), None) => {
        query.insert("SecurityGroupRuleId.1".into(), id);
        "RevokeSecurityGroup"
      }
      (None, None) => {
        return Err(Error::invalid("未指定要删除的规则"));
      }
    };
    rpc(
      &self.http,
      &self.credentials,
      &format!("ecs.{region}.aliyuncs.com"),
      action,
      "2014-05-26",
      query.iter().map(|(k, &v)| (k.as_str(), v)).collect(),
    )
    .await?;
    Ok(())
  }
}
