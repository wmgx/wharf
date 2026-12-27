use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, Impact, Layer},
};
use wharf_providers::{DnsCapabilities, DnsRecordType, RemoteRecord};

use crate::{
  db,
  planner::{Builder, RemoteRef, Step},
  render::Net,
  snapshot::{self, Snapshot},
  world::{KIND_DNS, World},
};

use super::{OWNER_PREFIX, owner_id, resolve_for_caps};

fn same_record_value(a: &Value, b: &Value) -> bool {
  ["type", "content", "priority", "weight", "port"]
    .iter()
    .all(|k| a[*k] == b[*k])
}

fn to_remote_ref(r: &RemoteRecord) -> RemoteRef {
  RemoteRef {
    scope: r.scope.clone(),
    remote_id: r.remote_id.clone(),
    record_type: r.canonical["type"].as_str().map(str::to_string),
  }
}

#[cfg(test)]
pub(crate) fn plan_records_from_remote(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  scoped_ids: Option<&BTreeSet<String>>,
  include_cleanup: bool,
  remote_by_host: &BTreeMap<String, Vec<RemoteRecord>>,
) -> Result<(), ApiError> {
  plan_records_from_remote_with_caps(
    b,
    snap,
    desired,
    net,
    scoped_ids,
    include_cleanup,
    remote_by_host,
    &snap
      .accounts
      .iter()
      .map(|a| (a.name.clone(), DnsCapabilities::CLOUDFLARE))
      .collect(),
  )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_records_from_remote_with_caps(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  scoped_ids: Option<&BTreeSet<String>>,
  include_cleanup: bool,
  remote_by_host: &BTreeMap<String, Vec<RemoteRecord>>,
  caps_by_account: &BTreeMap<String, DnsCapabilities>,
) -> Result<(), ApiError> {
  let live_owners: BTreeSet<String> =
    desired.dns_records.keys().map(|id| owner_id(id)).collect();
  let deleting_owned: Vec<&db::OwnedRecord> = snap
    .owned
    .iter()
    .filter(|o| {
      include_cleanup
        && o.route_id.starts_with(OWNER_PREFIX)
        && !live_owners.contains(&o.route_id)
    })
    .collect();
  let deleting_ids: BTreeSet<_> =
    deleting_owned.iter().map(|o| o.route_id.as_str()).collect();

  for (id, row) in &desired.dns_records {
    if scoped_ids.is_some_and(|s| !s.contains(id)) {
      continue;
    }
    let host = &row.spec.hostname;
    let Some((account, _)) = snap.account_for(host) else {
      return Err(
        ApiError::invalid(format!(
          "没有厂商账号管理 {host} 所在的域名"
        ))
        .suggest("wharf ops account list"),
      );
    };
    let caps = caps_by_account[&account.name];
    let resolved =
      resolve_for_caps(id, &account.name, &row.spec, net, caps)?;
    let want = resolved.to_provider();
    let canonical = want.canonical();
    let records =
      remote_by_host.get(host).map(Vec::as_slice).unwrap_or(&[]);
    let owner = owner_id(id);
    let (mut ours, mut other_wharf, mut unowned) =
      (Vec::new(), Vec::new(), Vec::new());
    if !caps.supports_comment {
      b.observe_dns(snap, &account.name, host, records);
    }
    for record in records {
      match super::remote_owner(
        record,
        &account.name,
        caps.supports_comment,
        &snap.owned,
      ) {
        Some(id) if id == owner => ours.push(record),
        Some(id) if deleting_ids.contains(id) => {}
        Some(_) => other_wharf.push(record),
        None => unowned.push(record),
      }
    }
    if want.record_type == DnsRecordType::CNAME
      && !other_wharf.is_empty()
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!(
          "域名 {host} 已有其他 Wharf 纳管记录，不能创建 CNAME"
        ),
      ));
    }
    if other_wharf
      .iter()
      .any(|r| r.canonical["type"].as_str() == Some("CNAME"))
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!("域名 {host} 已有 Wharf 纳管的 CNAME 记录"),
      ));
    }
    let address = format!("{KIND_DNS}/{id}");
    let after = Some(canonical.clone());
    let title = format!(
      "写入 {host} 的 {} 记录",
      resolved.record_type.as_str()
    );
    if !ours.is_empty() {
      if let Some(pos) =
        ours.iter().position(|r| r.canonical == canonical)
      {
        ours.swap(0, pos);
      }
      if ours.len() == 1 && ours[0].canonical == canonical {
        continue;
      }
      let first = ours[0];
      let extra: Vec<RemoteRef> =
        ours[1..].iter().copied().map(to_remote_ref).collect();
      let reason = if first.canonical == canonical {
        "删除重复的 DNS 记录"
      } else {
        "DNS 记录内容变化"
      };
      let item_id = b.item(
        address,
        Layer::Dns,
        Action::Update,
        Some(first.canonical.clone()),
        after,
        vec![],
        reason,
      );
      b.step(
        vec![item_id],
        title,
        Step::DnsRecordUpsert {
          id: id.clone(),
          hostname: host.clone(),
          account: account.name.clone(),
          spec: resolved,
          existing: Some(to_remote_ref(first)),
          extra,
        },
      );
      continue;
    }
    if want.record_type == DnsRecordType::CNAME && !unowned.is_empty()
    {
      let first = unowned[0];
      let extra: Vec<RemoteRef> =
        unowned[1..].iter().copied().map(to_remote_ref).collect();
      let item_id = b.item(
        address,
        Layer::Dns,
        Action::Adopt,
        Some(json!(
          unowned.iter().map(|r| &r.canonical).collect::<Vec<_>>()
        )),
        after,
        vec![Impact::Overwrite],
        format!(
          "{host} 已有 {} 条未纳管记录，CNAME 接管会覆盖并清理冲突记录",
          unowned.len()
        ),
      );
      b.step(
        vec![item_id],
        title,
        Step::DnsRecordUpsert {
          id: id.clone(),
          hostname: host.clone(),
          account: account.name.clone(),
          spec: resolved,
          existing: Some(to_remote_ref(first)),
          extra,
        },
      );
      continue;
    }
    if let Some(cname) = unowned
      .iter()
      .find(|r| r.canonical["type"].as_str() == Some("CNAME"))
    {
      let item_id = b.item(
        address,
        Layer::Dns,
        Action::Adopt,
        Some(cname.canonical.clone()),
        after,
        vec![Impact::Overwrite],
        format!("{host} 已有未纳管 CNAME 记录，接管会替换它"),
      );
      b.step(
        vec![item_id],
        title,
        Step::DnsRecordUpsert {
          id: id.clone(),
          hostname: host.clone(),
          account: account.name.clone(),
          spec: resolved,
          existing: Some(to_remote_ref(cname)),
          extra: vec![],
        },
      );
      continue;
    }
    if let Some(same) = unowned
      .iter()
      .find(|r| same_record_value(&r.canonical, &canonical))
    {
      let item_id = b.item(
        address,
        Layer::Dns,
        Action::Adopt,
        Some(same.canonical.clone()),
        after,
        vec![Impact::Overwrite],
        if caps.supports_comment {
          "远端已有相同未纳管记录，接管仅写入 Wharf 所有权标记"
        } else {
          "远端已有相同未纳管记录，接管并记入 Wharf 所有权账本"
        },
      );
      b.step(
        vec![item_id],
        title,
        Step::DnsRecordUpsert {
          id: id.clone(),
          hostname: host.clone(),
          account: account.name.clone(),
          spec: resolved,
          existing: Some(to_remote_ref(same)),
          extra: vec![],
        },
      );
      continue;
    }
    let item_id = b.item(
      address,
      Layer::Dns,
      Action::Create,
      None,
      after,
      vec![],
      format!("新建 {} 记录", resolved.record_type.as_str()),
    );
    b.step(
      vec![item_id],
      title,
      Step::DnsRecordUpsert {
        id: id.clone(),
        hostname: host.clone(),
        account: account.name.clone(),
        spec: resolved,
        existing: None,
        extra: vec![],
      },
    );
  }

  for owned in deleting_owned {
    let id = owned
      .route_id
      .strip_prefix(OWNER_PREFIX)
      .unwrap_or(&owned.route_id);
    let item_id = b.item(
      format!("{KIND_DNS}/{id}"),
      Layer::Dns,
      Action::Delete,
      Some(json!({
        "account": owned.account,
        "remote_id": owned.remote_id,
      })),
      None,
      vec![Impact::Remove],
      "删除已移除的纯 DNS 记录",
    );
    b.step(
      vec![item_id],
      format!("删除 {} 的 DNS 记录", owned.hostname),
      Step::DnsRecordDelete {
        id: id.to_string(),
        hostname: owned.hostname.clone(),
        account: owned.account.clone(),
        remote: RemoteRef {
          scope: owned.scope.clone(),
          remote_id: owned.remote_id.clone(),
          record_type: None,
        },
        owner: owned.route_id.clone(),
      },
    );
  }
  Ok(())
}

pub(crate) async fn plan_items(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  scoped_ids: Option<&BTreeSet<String>>,
  include_cleanup: bool,
) -> Result<(), ApiError> {
  let mut hosts = BTreeSet::new();
  let mut caps_by_account = BTreeMap::new();
  for (id, row) in &desired.dns_records {
    if scoped_ids.is_some_and(|s| !s.contains(id)) {
      continue;
    }
    let host = &row.spec.hostname;
    let Some((account, zone)) = snap.account_for(host) else {
      return Err(
        ApiError::invalid(format!(
          "没有厂商账号管理 {host} 所在的域名"
        ))
        .suggest("wharf ops account list"),
      );
    };
    let provider = snapshot::dns_provider(account)?;
    let caps = provider.capabilities();
    caps_by_account.insert(account.name.clone(), caps);
    let resolved =
      resolve_for_caps(id, &account.name, &row.spec, net, caps)?;
    let want = resolved.to_provider();
    wharf_providers::check_dns_capabilities(
      &account.name,
      host,
      Some(&zone),
      &want,
      &caps,
    )
    .map_err(|e| ApiError::invalid(e.message))?;
    provider
      .validate(host, &want)
      .map_err(|e| snapshot::provider_error_for(&account.kind, e))?;
    hosts.insert((host.clone(), account.name.clone()));
  }
  let fetched: Vec<(String, Result<Vec<RemoteRecord>, ApiError>)> =
    futures_util::future::join_all(hosts.into_iter().map(
      |(host, account_name)| async move {
        let Some(account) =
          snap.accounts.iter().find(|a| a.name == account_name)
        else {
          return (
            host,
            Err(ApiError::not_found(format!(
              "厂商账号 {account_name} 不存在"
            ))),
          );
        };
        let provider = match snapshot::dns_provider(account) {
          Ok(p) => p,
          Err(e) => return (host, Err(e)),
        };
        let records = snapshot::with_timeout_for(
          &account.kind,
          &format!("读取 {host} 的 DNS 记录"),
          provider.list_records(&host, None),
        )
        .await;
        (host, records)
      },
    ))
    .await;
  let mut remote_by_host = BTreeMap::new();
  for (host, res) in fetched {
    remote_by_host.insert(host, res?);
  }
  plan_records_from_remote_with_caps(
    b,
    snap,
    desired,
    net,
    scoped_ids,
    include_cleanup,
    &remote_by_host,
    &caps_by_account,
  )
}
