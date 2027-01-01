use super::*;

fn pubsvc_revoke_meta(
  binding: &crate::public_services::PublicServiceBindingRow,
  purge_data: bool,
) -> (Vec<Impact>, String, String, Option<String>) {
  let purge_entity = purge_data && binding.kind.has_data_entity();
  let impacts = if purge_entity {
    vec![Impact::Remove, Impact::DataLoss]
  } else {
    vec![Impact::Remove]
  };
  let resource = binding.resource_label();
  let (reason, warning) = match binding.kind {
    wharf_api_types::public_service::PublicServiceKind::Smtp => (
      format!(
        "回收公共服务 {} 为 {} 分配的 SMTP 凭据与受控密钥",
        binding.provider, binding.service
      ),
      None,
    ),
    wharf_api_types::public_service::PublicServiceKind::S3 => {
      let bucket = resource.as_deref().unwrap_or("(未记录)");
      if purge_entity {
        (
          format!(
            "回收公共服务 {} 为 {} 分配的 S3 凭据与受控密钥，并清空永久删除存储桶 {bucket}",
            binding.provider, binding.service
          ),
          Some(format!(
            "公共服务 {} 的 S3 存储桶 {bucket} 将被清空并永久删除，不可恢复",
            binding.provider
          )),
        )
      } else {
        (
          format!(
            "回收公共服务 {} 为 {} 分配的 S3 凭据与受控密钥（存储桶 {bucket} 默认保留）",
            binding.provider, binding.service
          ),
          Some(format!(
            "公共服务 {} 的存储桶 {bucket} 默认保留；如需连桶一起删除，请加 --purge-public-data 并确认",
            binding.provider
          )),
        )
      }
    }
    wharf_api_types::public_service::PublicServiceKind::Postgres => {
      let db = resource.as_deref().unwrap_or("(未记录)");
      if purge_entity {
        (
          format!(
            "吊销公共服务 {} 为 {} 分配的 Postgres 角色与受控密钥，并永久删除数据库 {db}",
            binding.provider, binding.service
          ),
          Some(format!(
            "公共服务 {} 的 Postgres 数据库 {db} 将被永久删除（DROP DATABASE），不可恢复",
            binding.provider
          )),
        )
      } else {
        (
          format!(
            "吊销公共服务 {} 为 {} 分配的 Postgres 角色与受控密钥（数据库 {db} 默认保留）",
            binding.provider, binding.service
          ),
          Some(format!(
            "公共服务 {} 的 Postgres 数据库 {db} 默认保留；如需连库一起删除，请加 --purge-public-data 并确认",
            binding.provider
          )),
        )
      }
    }
    wharf_api_types::public_service::PublicServiceKind::Redis => {
      let prefix = resource.as_deref().unwrap_or("(未记录)");
      if purge_entity {
        (
          format!(
            "删除公共服务 {} 为 {} 分配的 Redis ACL 用户与受控密钥，并清空前缀 {prefix}* 键数据",
            binding.provider, binding.service
          ),
          Some(format!(
            "公共服务 {} 下匹配前缀 {prefix}* 的 Redis 键将被清空（UNLINK），不可恢复",
            binding.provider
          )),
        )
      } else {
        (
          format!(
            "删除公共服务 {} 为 {} 分配的 Redis ACL 用户与受控密钥（前缀 {prefix}* 数据默认保留）",
            binding.provider, binding.service
          ),
          Some(format!(
            "公共服务 {} 前缀 {prefix}* 的 Redis 数据默认保留；如需一并清空，请加 --purge-public-data 并确认",
            binding.provider
          )),
        )
      }
    }
    wharf_api_types::public_service::PublicServiceKind::Llm => {
      let alias = resource.as_deref().unwrap_or("(未记录)");
      (
        format!(
          "吊销公共服务 {} 为 {} 签发的 LLM 虚拟 key（{alias}）与受控密钥",
          binding.provider, binding.service
        ),
        None,
      )
    }
  };
  let title = if purge_entity {
    format!(
      "回收公共服务 {} ({}) 凭据并删除数据",
      binding.provider, binding.service
    )
  } else {
    format!(
      "回收公共服务 {} ({}) 凭据与受控密钥",
      binding.provider, binding.service
    )
  };
  (impacts, reason, title, warning)
}

pub(super) fn pubsvc_revoke_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
) {
  for name in current.services.keys() {
    if desired.services.contains_key(name) {
      continue;
    }
    let purge = b.purge_public_data.contains(name);
    for binding in &snap.public_service_bindings {
      if binding.service != *name {
        continue;
      }
      let (impacts, reason, title, warning) =
        pubsvc_revoke_meta(binding, purge);
      let id = b.item(
        format!("pubsvc/{}/{}", binding.provider, binding.service),
        Layer::Config,
        Action::Delete,
        Some(json!({
          "provider": binding.provider,
          "service": binding.service,
          "resource": binding.resource_label(),
          "secrets": binding.secrets,
          "purge_public_data": purge && binding.kind.has_data_entity(),
        })),
        None,
        impacts,
        reason,
      );
      if let Some(w) = warning
        && !b.warnings.contains(&w)
      {
        b.warnings.push(w);
      }
      b.step(
        vec![id],
        title,
        Step::PubSvcRevoke {
          provider: binding.provider.clone(),
          service: binding.service.clone(),
          binding_id: binding.id.clone(),
          purge_data: purge && binding.kind.has_data_entity(),
        },
      );
    }
    for ps in snap.public_services.values() {
      if ps.service_name() == Some(name.as_str()) {
        b.warnings.push(format!(
          "服务 {name} 是公共服务 {} 的提供方；删服后请用 wharf pubsvc rm/edit 清理或迁移提供方登记",
          ps.name
        ));
      }
    }
  }
}

pub(crate) fn append_pubsvc_revoke(
  planned: &mut Planned,
  binding: &crate::public_services::PublicServiceBindingRow,
  purge_data: bool,
) {
  let (impacts, reason, title, warning) =
    pubsvc_revoke_meta(binding, purge_data);
  let next_id =
    planned.plan.items.iter().map(|i| i.id).max().unwrap_or(0) + 1;
  let address =
    format!("pubsvc/{}/{}", binding.provider, binding.service);
  let item = PlanItem {
    id: next_id,
    address: address.clone(),
    layer: Layer::Config,
    action: Action::Delete,
    before: Some(json!({
      "provider": binding.provider,
      "service": binding.service,
      "resource": binding.resource_label(),
      "secrets": binding.secrets,
      "purge_public_data": purge_data && binding.kind.has_data_entity(),
    })),
    after: None,
    impacts,
    reason,
    changes: vec![],
    host_access: vec![],
    dependents: vec![],
    hidden_dependents: 0,
    stopping_service: false,
    auto_included_reason: None,
    hint: None,
  };
  let needs_confirm = item.needs_confirm();
  planned.plan.items.push(item);
  if let Some(w) = warning
    && !planned.plan.warnings.contains(&w)
  {
    planned.plan.warnings.push(w);
  }
  planned.steps.push(StepPlan {
    items: vec![next_id],
    title,
    step: Step::PubSvcRevoke {
      provider: binding.provider.clone(),
      service: binding.service.clone(),
      binding_id: binding.id.clone(),
      purge_data: purge_data && binding.kind.has_data_entity(),
    },
  });
  planned.plan.can_arm = false;
  if needs_confirm && !planned.plan.needs_confirm.contains(&address) {
    planned.plan.needs_confirm.push(address);
    planned.plan.needs_confirm.sort();
    planned.plan.needs_confirm.dedup();
  }
  let confirms: String = planned
    .plan
    .needs_confirm
    .iter()
    .map(|a| format!(" --confirm {a}"))
    .collect();
  planned.plan.suggest =
    vec![format!("wharf apply {}{confirms}", planned.plan.plan_id)];
}
