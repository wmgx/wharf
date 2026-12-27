//! 无备注服务商只按远端主键写入。计划时见过的外来记录可以共存，但不等于允许接管。
use std::collections::BTreeSet;

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, Layer, PlanItem},
};
use wharf_providers::{DnsProvider, Owner, RemoteRecord};

use crate::{
  db::{self, AccountRow},
  planner::{Builder, RemoteRef, Step},
  snapshot::{self, Snapshot},
  state::AppState,
};

#[derive(
  Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
pub(crate) struct ForeignRecord {
  account: String,
  hostname: String,
  scope: String,
  remote_id: String,
}

impl Builder {
  pub(crate) fn observe_dns(
    &mut self,
    snap: &Snapshot,
    account: &str,
    host: &str,
    records: &[RemoteRecord],
  ) {
    for r in records {
      if super::remote_owner(r, account, false, &snap.owned).is_none()
      {
        self.dns_foreign.insert(ForeignRecord {
          account: account.into(),
          hostname: host.into(),
          scope: r.scope.clone(),
          remote_id: r.remote_id.clone(),
        });
      }
    }
  }
}

// 删除计划原来只查账本。额外读取无备注账号，区分计划之前和之后出现的同名记录。
pub(crate) async fn observe_deletions(
  b: &mut Builder,
  snap: &Snapshot,
) -> Result<(), ApiError> {
  let mut hosts = BTreeSet::new();
  for s in &b.steps {
    if let Step::DnsDelete {
      account, hostname, ..
    }
    | Step::DnsRecordDelete {
      account, hostname, ..
    } = &s.step
    {
      hosts.insert((account.clone(), hostname.clone()));
    }
  }
  for (name, host) in hosts {
    let Some(account) = snap.accounts.iter().find(|a| a.name == name)
    else {
      continue;
    };
    let Ok(provider) = snapshot::dns_provider(account) else {
      continue;
    };
    if !provider.capabilities().supports_comment {
      let records = snapshot::with_timeout_for(
        &account.kind,
        "读取待删除的 DNS 记录",
        provider.list_records(&host, None),
      )
      .await?;
      b.observe_dns(snap, &name, &host, &records);
    }
  }
  Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct WriteGuard<'a> {
  pub run_id: &'a str,
  pub account: &'a str,
  pub kind: &'a str,
  pub hostname: &'a str,
}

impl<'a> WriteGuard<'a> {
  pub fn new(
    run_id: &'a str,
    account: &'a AccountRow,
    hostname: &'a str,
  ) -> Self {
    Self {
      run_id,
      account: &account.name,
      kind: &account.kind,
      hostname,
    }
  }

  pub async fn delete(
    &self,
    state: &AppState,
    provider: &dyn DnsProvider,
    owner: Option<&Owner>,
    remote: &RemoteRef,
    cleanup: bool,
  ) -> Result<(), ApiError> {
    let id = owner.map_or("", |o| o.id.as_str());
    if !self
      .check(state, provider, id, Some(remote), &[], !cleanup)
      .await?
    {
      return Ok(());
    }
    snapshot::with_timeout_for(
      self.kind,
      if cleanup {
        "删除计划内的 DNS 记录"
      } else {
        "删除 DNS 记录"
      },
      provider.delete(
        &remote.scope,
        &remote.remote_id,
        if cleanup { None } else { owner },
      ),
    )
    .await
  }

  pub async fn before_upsert(
    &self,
    state: &AppState,
    provider: &dyn DnsProvider,
    owner: &Owner,
    target: Option<&RemoteRef>,
    extra: &[RemoteRef],
  ) -> Result<(), ApiError> {
    if !self
      .check(state, provider, &owner.id, target, extra, false)
      .await?
    {
      return Err(
        ApiError::new(
          ErrorCode::PlanStale,
          format!("{} 的目标记录已不存在", self.hostname),
        )
        .suggest("wharf plan"),
      );
    }
    Ok(())
  }

  // 只允许当前步骤明确列出的接管对象。自动切换没有确认记录，不能接管。
  async fn check(
    &self,
    state: &AppState,
    provider: &dyn DnsProvider,
    owner: &str,
    target: Option<&RemoteRef>,
    extra: &[RemoteRef],
    deleting: bool,
  ) -> Result<bool, ApiError> {
    if provider.capabilities().supports_comment {
      return Ok(true);
    }
    let host = self.hostname;
    let records = snapshot::with_timeout_for(
      self.kind,
      "写入前核对 DNS 记录",
      provider.list_records(host, None),
    )
    .await?;
    let run = self.run_id.to_owned();
    let (owned, seen, confirmed, items) = state.db.call(move |c| {
      let row: Option<(String,String,String)> = c.query_row(
        "SELECT coalesce(json_extract(p.body,'$.dns_foreign'),'[]'),
                coalesce(json_extract(r.retry_meta,'$.confirmed'),'[]'), json_extract(p.body,'$.items')
         FROM runs r JOIN plans p ON r.plan_id=p.id WHERE r.id=?1",
        [run], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
      ).optional().map_err(db::sql_err)?;
      let (seen, confirmed, items) = match row {
        Some((seen, confirmed, items)) => (
          serde_json::from_str::<Vec<ForeignRecord>>(&seen).map_err(db::json_err)?,
          serde_json::from_str::<Vec<String>>(&confirmed).map_err(db::json_err)?,
          serde_json::from_str::<Vec<PlanItem>>(&items).map_err(db::json_err)?,
        ),
        None => Default::default(),
      };
      Ok((db::owned_records(c)?,seen,confirmed,items))
    }).await?;
    let address =
      owner.strip_prefix(super::OWNER_PREFIX).map_or_else(
        || format!("route/{host}"),
        |id| format!("dns/{id}"),
      );
    let adopt = confirmed.contains(&address)
      && items.iter().any(|i| {
        i.layer == Layer::Dns
          && i.action == Action::Adopt
          && i.address == address
      });
    let stale = || {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("{host} 的 DNS 记录或归属已变化，已停止写入"),
      )
      .suggest("wharf plan")
    };
    let matches = |r: &RemoteRecord, t: &RemoteRef| {
      r.scope == t.scope && r.remote_id == t.remote_id
    };
    for r in &records {
      let targeted =
        target.into_iter().chain(extra).any(|t| matches(r, t));
      if let Some(id) =
        super::remote_owner(r, self.account, false, &owned)
      {
        if targeted && deleting && id != owner {
          return Err(stale());
        }
        continue;
      }
      if targeted
        && (!seen.iter().any(|s| {
          s.account == self.account
            && s.hostname == host
            && s.scope == r.scope
            && s.remote_id == r.remote_id
        }) || deleting
          || !adopt)
      {
        return Err(stale());
      }
    }
    Ok(target.is_none_or(|t| records.iter().any(|r| matches(r, t))))
  }
}
