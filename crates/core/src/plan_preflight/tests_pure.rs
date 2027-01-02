use std::collections::BTreeSet;

use wharf_api_types::{
  agent::{
    Disk, PreflightMountKind, PreflightMountResult,
    PreflightMountState,
  },
  plan::PreflightLevel,
};

use super::{
  eval::{AddrConflict, addr_conflict, platform_matches},
  eval_host::{evaluate_disk, evaluate_mounts},
  targets::compose_published_ports,
};

#[test]
fn pure_evaluators_cover_disk_mounts_ports_and_arch() {
  // 磁盘：低于 100 MiB 会失败；低于 2 GiB 与低于 10%（2~5 GiB）按实际原因提示可能失败；充足时通过
  let low_hard = evaluate_disk(
    "s1",
    Some(Disk {
      total: 20 << 30,
      free: 50 << 20,
    }),
    None,
    "无",
  );
  assert_eq!(low_hard.len(), 1);
  assert_eq!(low_hard[0].level, PreflightLevel::WillFail);
  assert!(low_hard[0].message.contains("100 MiB"));

  let low_warn = evaluate_disk(
    "s1",
    Some(Disk {
      total: 20 << 30,
      free: 500 << 20,
    }),
    None,
    "无",
  );
  assert_eq!(low_warn.len(), 1);
  assert_eq!(low_warn[0].level, PreflightLevel::MayFail);
  assert!(low_warn[0].message.contains("2 GiB"));

  let low_pct = evaluate_disk(
    "s1",
    Some(Disk {
      total: 40 << 30,
      free: 3 << 30,
    }),
    None,
    "无",
  );
  assert_eq!(low_pct.len(), 1);
  assert_eq!(low_pct[0].level, PreflightLevel::MayFail);
  assert!(low_pct[0].message.contains("不足 10%"));
  assert!(!low_pct[0].message.contains("2 GiB"));

  assert!(
    evaluate_disk(
      "s1",
      Some(Disk {
        total: 40 << 30,
        free: 20 << 30,
      }),
      None,
      "无",
    )
    .is_empty()
  );

  // 挂载：外部缺失 -> 会失败；容器内不可达 -> 未检查；EnsureDirs 待建受管目录 -> 通过
  let ensure =
    BTreeSet::from([("s1".into(), "/srv/app/data".into())]);
  let mounts = evaluate_mounts(
    "s1",
    &[
      PreflightMountResult {
        address: "service/app".into(),
        path: "/mnt/missing".into(),
        kind: PreflightMountKind::ExternalDir,
        must_exist: true,
        state: PreflightMountState::Missing,
        detail: None,
      },
      PreflightMountResult {
        address: "service/app".into(),
        path: "/opt/unmounted".into(),
        kind: PreflightMountKind::ExternalDir,
        must_exist: true,
        state: PreflightMountState::Unreachable,
        detail: None,
      },
      PreflightMountResult {
        address: "service/app".into(),
        path: "/srv/app/data".into(),
        kind: PreflightMountKind::ManagedDir,
        must_exist: false,
        state: PreflightMountState::Missing,
        detail: None,
      },
    ],
    &ensure,
  );
  assert_eq!(mounts.len(), 2);
  assert_eq!(mounts[0].level, PreflightLevel::WillFail);
  assert_eq!(mounts[1].level, PreflightLevel::Unchecked);

  // 架构与端口绑定地址冲突（:: 与 IPv4 降为 Uncertain -> MayFail）
  assert!(platform_matches("linux/arm64/v8", "linux/aarch64"));
  assert!(!platform_matches("linux/arm64", "linux/amd64"));
  assert_eq!(
    addr_conflict("127.0.0.1", "0.0.0.0"),
    AddrConflict::Definite
  );
  assert_eq!(
    addr_conflict("127.0.0.1", "::"),
    AddrConflict::Uncertain
  );
  assert_eq!(
    addr_conflict("127.0.0.1", "100.64.0.2"),
    AddrConflict::None
  );

  // Compose 端口提取
  let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(
    "services:\n  web:\n    image: nginx\n    ports:\n      - '127.0.0.1:8080:80'\n      - '5353:53/udp'\n      - target: 443\n        published: 8443\n        host_ip: '100.64.0.1'\n",
  )
  .unwrap();
  let binds = compose_published_ports(&doc);
  assert_eq!(binds.len(), 3);
  assert_eq!(
    (
      binds[0].proto.as_str(),
      binds[0].addr.as_str(),
      binds[0].port
    ),
    ("tcp", "127.0.0.1", 8080)
  );
  assert_eq!(
    (
      binds[1].proto.as_str(),
      binds[1].addr.as_str(),
      binds[1].port
    ),
    ("udp", "0.0.0.0", 5353)
  );
  assert_eq!(
    (
      binds[2].proto.as_str(),
      binds[2].addr.as_str(),
      binds[2].port
    ),
    ("tcp", "100.64.0.1", 8443)
  );
}
