//! 只用于解耦测试。两种账号共用内存实现，分别声明能力并独立记账。
use std::{
  collections::BTreeMap,
  sync::{Arc, Mutex},
};
use wharf_providers::{
  BoxFut, DnsCapabilities, DnsProvider, DnsRecordSpec, DnsRecordType,
  Owner, ProviderError, RemoteRecord, ZoneRemoteRecord,
  check_dns_capabilities,
};

pub(super) const BASIC: DnsCapabilities = DnsCapabilities {
  supports_proxy: false,
  supports_comment: false,
  supports_auto_ttl: false,
  default_ttl: 300,
  min_ttl: 60,
  max_ttl: 86400,
  supports_apex_cname: false,
  supports_acme_txt: false,
  supports_zone_list: true,
};

#[derive(Default)]
pub(super) struct Memory {
  pub rows: BTreeMap<String, ZoneRemoteRecord>,
  pub writes: Vec<String>,
  pub fail_once: Option<String>,
  next: u64,
}

#[derive(Clone)]
pub(super) struct FakeDnsProvider {
  pub zone: &'static str,
  caps: DnsCapabilities,
  state: Arc<Mutex<Memory>>,
}

impl FakeDnsProvider {
  pub fn new(zone: &'static str, caps: DnsCapabilities) -> Self {
    Self {
      zone,
      caps,
      state: Default::default(),
    }
  }

  pub fn memory(&self) -> std::sync::MutexGuard<'_, Memory> {
    self.state.lock().unwrap()
  }

  pub fn rows(&self) -> BTreeMap<String, ZoneRemoteRecord> {
    self.memory().rows.clone()
  }

  pub fn seed(&self, host: &str, id: &str, ty: &str, content: &str) {
    self.memory().rows.insert(
      id.into(),
      ZoneRemoteRecord {
        hostname: host.into(),
        record: RemoteRecord {
          scope: self.zone.into(),
          remote_id: id.into(),
          canonical: wharf_providers::dns_canonical(
            ty,
            content,
            self.caps.default_ttl,
            false,
          ),
          marker: None,
        },
      },
    );
  }
}

impl DnsProvider for FakeDnsProvider {
  fn capabilities(&self) -> DnsCapabilities {
    self.caps
  }

  fn validate(
    &self,
    host: &str,
    spec: &DnsRecordSpec,
  ) -> Result<(), ProviderError> {
    check_dns_capabilities(
      self.zone,
      host,
      Some(self.zone),
      spec,
      &self.caps,
    )
  }

  fn list<'a>(
    &'a self,
    host: &'a str,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      let mut records = self.list_records(host, None).await?;
      records.retain(|r| {
        matches!(
          r.canonical["type"].as_str(),
          Some("A" | "AAAA" | "CNAME")
        )
      });
      Ok(records)
    })
  }

  fn list_records<'a>(
    &'a self,
    host: &'a str,
    ty: Option<DnsRecordType>,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      Ok(
        self
          .memory()
          .rows
          .values()
          .filter(|r| {
            r.hostname == host
              && ty.is_none_or(|t| {
                r.record.canonical["type"] == t.as_str()
              })
          })
          .map(|r| r.record.clone())
          .collect(),
      )
    })
  }

  fn list_zone_records<'a>(
    &'a self,
    zone: &'a str,
  ) -> BoxFut<'a, Vec<ZoneRemoteRecord>> {
    Box::pin(async move {
      assert_eq!(zone, self.zone);
      Ok(self.memory().rows.values().cloned().collect())
    })
  }

  fn upsert<'a>(
    &'a self,
    host: &'a str,
    spec: &'a DnsRecordSpec,
    owner: &'a Owner,
    existing: Option<&'a RemoteRecord>,
  ) -> BoxFut<'a, RemoteRecord> {
    Box::pin(async move {
      let mut m = self.memory();
      m.writes.push(host.into());
      self.validate(host, spec)?;
      if m.fail_once.as_deref() == Some(host) {
        m.fail_once = None;
        return Err(ProviderError::new(
          wharf_providers::error::code::TIMEOUT,
          "DNS 请求超时",
        ));
      }
      let remote_id = match existing {
        Some(r) => {
          assert_eq!(r.scope, self.zone);
          assert_eq!(m.rows[&r.remote_id].hostname, host);
          r.remote_id.clone()
        }
        None => {
          m.next += 1;
          format!("fake_{}", m.next)
        }
      };
      let record = RemoteRecord {
        scope: self.zone.into(),
        remote_id: remote_id.clone(),
        canonical: spec.canonical(),
        marker: self.caps.supports_comment.then(|| owner.marker()),
      };
      m.rows.insert(
        remote_id,
        ZoneRemoteRecord {
          hostname: host.into(),
          record: record.clone(),
        },
      );
      Ok(record)
    })
  }

  fn delete<'a>(
    &'a self,
    scope: &'a str,
    id: &'a str,
    owner: Option<&'a Owner>,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      assert_eq!(scope, self.zone);
      let mut m = self.memory();
      m.writes.push(format!("delete {id}"));
      if self.caps.supports_comment
        && let (Some(o), Some(row)) = (owner, m.rows.get(id))
        && !self.is_owned(&row.record, o)
      {
        return Ok(());
      }
      m.rows.remove(id);
      Ok(())
    })
  }
}
