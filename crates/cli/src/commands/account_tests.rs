use super::*;
use crate::{AllowPoints, Command, command_paths};

#[test]
fn connect_allow_and_permissions_cli_validation() {
  let app = command_paths::app();
  let parse = |args: &[&str]| command_paths::parse(&app, args);

  let (cli, _) = parse(&[
    "wharf",
    "ops",
    "account",
    "connect",
    "gcp",
    "--server",
    "s1",
    "--allow",
    "power,firewall",
    "--wait",
  ])
  .unwrap();
  match cli.command {
    Command::Account(AccountCmd::Connect(
      crate::AccountConnectCmd::Gcp {
        server,
        allow,
        wait,
        ..
      },
    )) => {
      assert_eq!(server, "s1");
      assert_eq!(
        allow,
        Some(AllowPoints(vec!["power".into(), "firewall".into()]))
      );
      assert!(wait);
    }
    _ => panic!("expected gcp connect"),
  }

  let (omitted, _) = parse(&[
    "wharf", "ops", "account", "connect", "aliyun", "--server", "s1",
  ])
  .unwrap();
  match omitted.command {
    Command::Account(AccountCmd::Connect(
      crate::AccountConnectCmd::Aliyun { allow, .. },
    )) => assert_eq!(allow, None),
    _ => panic!("expected aliyun connect"),
  }

  // --allow、--allow ""、--allow= 都解析为仅保留查看（Some([])）。
  for argv in [
    &[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--allow", "--wait",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--allow", "", "--wait",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--allow=", "--wait",
    ][..],
  ] {
    let (empty, _) = parse(argv).unwrap();
    match empty.command {
      Command::Account(AccountCmd::Connect(
        crate::AccountConnectCmd::Gcp { allow, wait, .. },
      )) => {
        assert_eq!(allow, Some(AllowPoints(vec![])), "{argv:?}");
        assert!(wait, "{argv:?}");
      }
      _ => panic!("expected gcp connect for {argv:?}"),
    }
  }
  for argv in [
    &[
      "wharf", "ops", "account", "connect", "aliyun", "--server",
      "s1", "--allow",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "aliyun", "--server",
      "s1", "--allow", "",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "aliyun", "--server",
      "s1", "--allow=",
    ][..],
  ] {
    let (empty, _) = parse(argv).unwrap();
    match empty.command {
      Command::Account(AccountCmd::Connect(
        crate::AccountConnectCmd::Aliyun { allow, .. },
      )) => {
        assert_eq!(allow, Some(AllowPoints(vec![])), "{argv:?}");
      }
      _ => panic!("expected aliyun connect for {argv:?}"),
    }
  }

  for bad in [
    &[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--level", "manage",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "aliyun", "--server",
      "s1", "--allow", "ip",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--allow", "manage",
    ][..],
    &[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--allow", "power,",
    ][..],
  ] {
    assert!(parse(bad).is_err(), "{bad:?}");
  }

  assert!(
    parse(&["wharf", "ops", "account", "permissions", "acc1"])
      .is_ok()
  );
  assert!(
    parse(&["wharf", "ops", "account", "level", "acc1"]).is_err()
  );

  // describe 保留 --allow 的 choices 枚举。
  let desc =
    crate::describe::commands(&["ops".into(), "account".into()]);
  let cmds = desc["commands"].as_array().unwrap();
  let choices = |name: &str| {
    cmds.iter().find(|c| c["command"] == name).unwrap()["args"]
      .as_array()
      .unwrap()
      .iter()
      .find(|a| a["arg"] == "--allow")
      .unwrap()["choices"]
      .clone()
  };
  assert_eq!(
    choices("wharf ops account connect aliyun"),
    json!(["power", "firewall"])
  );
  assert_eq!(
    choices("wharf ops account connect gcp"),
    json!(["power", "firewall", "ip", "create"])
  );

  // current_known: false 时不再误报“无”。
  let unknown =
    connect_summary_lines(&[CloudPoint::Power], false, &[], &[]);
  assert_eq!(
    unknown,
    vec![
      "将具备点位：查看、开关机（power）",
      "新增/收回：未知，没选的点位会被收回",
    ]
  );
}
