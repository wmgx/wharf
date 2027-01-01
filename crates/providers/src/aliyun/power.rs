//! 单实例电源接口没有 ClientToken，提交一次后由控制面轮询确认。
use super::*;
use wharf_api_types::cloud::PowerAction;

impl Session {
  pub async fn power(
    &self,
    id: &AliyunIdentity,
    action: PowerAction,
  ) -> Result<()> {
    if !id.valid() || self.account != id.account_id {
      return Err(Error::invalid("阿里云实例标识无效"));
    }
    let mut query =
      BTreeMap::from([("InstanceId", id.instance_id.as_str())]);
    let method = match action {
      PowerAction::Start => "StartInstance",
      PowerAction::Stop => {
        query.insert("StoppedMode", "KeepCharging");
        query.insert("ForceStop", "false");
        "StopInstance"
      }
      PowerAction::Reboot => {
        query.insert("ForceStop", "false");
        "RebootInstance"
      }
    };
    let response = rpc(
      &self.http,
      &self.credentials,
      &format!("ecs.{}.aliyuncs.com", id.region),
      method,
      "2014-05-26",
      query,
    )
    .await?;
    field(&response, "RequestId")?;
    Ok(())
  }
}
