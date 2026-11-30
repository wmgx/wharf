use std::{collections::BTreeMap, net::IpAddr};

use wharf_api_types::view::{AllowLeaseTargetKind, IpBanScopeKind};

use super::*;
use crate::db::Db;

#[test]
fn ban_and_allow_me_lifecycle_and_fail_closed() {
  let db = Db::memory();
  let rt = tokio::runtime::Runtime::new().unwrap();
  rt.block_on(async {
    // 1. 封禁防自锁校验：拒绝 /0、回环和未带 force 的调用方 IP。
    let caller: IpAddr = "203.0.113.9".parse().unwrap();
    assert!(parse_ban_cidr("0.0.0.0/0", Some(caller), true).is_err());
    assert!(
      parse_ban_cidr("127.0.0.1/32", Some(caller), true).is_err()
    );
    assert!(
      parse_ban_cidr("203.0.113.0/24", Some(caller), false).is_err()
    );
    assert_eq!(
      parse_ban_cidr("203.0.113.0/24", Some(caller), true).unwrap(),
      "203.0.113.0/24"
    );

    // 2. DB 写入、冲突续期与到期自动回收。
    let t0 = 1_700_000_000_000_i64;
    let (ban1, ban2, lease1) = db
      .call(move |c| {
        let b1 = upsert_ban_row(
          c,
          BanWrite {
            cidr: "198.51.100.7/32",
            scope_kind: IpBanScopeKind::Global,
            scope_target: "",
            reason: "scan",
            actor: "admin",
            now: t0,
            expires_at: Some(t0 + 60_000),
          },
        )?;
        let b2 = upsert_ban_row(
          c,
          BanWrite {
            cidr: "198.51.100.7/32",
            scope_kind: IpBanScopeKind::Global,
            scope_target: "",
            reason: "repeat scan",
            actor: "admin",
            now: t0 + 1_000,
            expires_at: Some(t0 + 120_000),
          },
        )?;
        let l1 = upsert_lease_row(
          c,
          LeaseWrite {
            cidr: "203.0.113.9/32",
            target_kind: AllowLeaseTargetKind::Route,
            target_key: "admin.example.test",
            actor: "admin",
            note: "hotel",
            now: t0,
            expires_at: t0 + 30_000,
          },
        )?;
        let l2 = upsert_lease_row(
          c,
          LeaseWrite {
            cidr: "203.0.113.10/32",
            target_kind: AllowLeaseTargetKind::Layer4,
            target_key: "edge:udp/5432",
            actor: "admin",
            note: "db",
            now: t0,
            expires_at: t0 + 300_000,
          },
        )?;
        assert_eq!(l2.target_key, "edge:udp/5432");
        Ok((b1, b2, l1))
      })
      .await
      .unwrap();
    assert_eq!(ban1.id, ban2.id, "重复封禁同一网段和范围应原地续期");
    assert_eq!(lease1.cidr, "203.0.113.9/32");

    // 过期前快照应能匹配到封禁与放行租约。
    let snap = db
      .call(move |c| load_snapshot_from_conn(c, t0 + 10_000))
      .await
      .unwrap();
    assert_eq!(
      snap.banned_for_route("edge", "admin.example.test"),
      vec!["198.51.100.7/32"]
    );
    assert_eq!(
      snap.leases_for_route("admin.example.test"),
      vec!["203.0.113.9/32"]
    );
    assert_eq!(
      snap.leases_for_layer4("edge", true, 5432),
      vec!["203.0.113.10/32"]
    );

    // 过期回收应删除到期行并保留未过期行。
    let reaped = db
      .call(move |c| reap_expired_rows(c, t0 + 150_000))
      .await
      .unwrap();
    assert_eq!(reaped.bans.len(), 1);
    assert_eq!(reaped.leases.len(), 1);
    let after = db
      .call(move |c| load_snapshot_from_conn(c, t0 + 150_000))
      .await
      .unwrap();
    assert!(after.bans.is_empty());
    assert_eq!(after.leases.len(), 1);
    assert_eq!(after.leases[0].target_key, "edge:udp/5432");
  });

  // 3. @server:<机> 动态解析与无 IP 时 fail-closed（返回空列表）。
  let configured = vec!["@server:home".to_string()];
  let empty_ips = BTreeMap::new();
  assert!(resolve_allow_ips(&configured, &empty_ips, &[]).is_empty());

  let home_ips = BTreeMap::from([(
    "home".to_string(),
    "198.51.100.42".to_string(),
  )]);
  assert_eq!(
    resolve_allow_ips(
      &configured,
      &home_ips,
      &["203.0.113.9/32".to_string()],
    ),
    vec!["198.51.100.42/32", "203.0.113.9/32"]
  );

  // 4. 四层目标键解析。
  assert_eq!(
    parse_layer4_key("edge:5432").unwrap(),
    ("edge".into(), false, 5432)
  );
  assert_eq!(
    parse_layer4_key("edge:udp/51820").unwrap(),
    ("edge".into(), true, 51820)
  );
  assert!(parse_layer4_key("edge:0").is_err());
}
