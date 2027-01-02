use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  cloud::{CloudPermissions, CloudPoint},
  view::{AccountView, AppAccountView, SsoStepResult, SsoTestResult},
};

use super::output::{beijing_time, out};
use crate::{
  AccountCmd, AppAccountCmd,
  client::{CliError, CliResult, Client, read_secret, seg},
  print,
};

fn print_account(a: &AccountView) {
  let label = a.display_name.as_deref().unwrap_or(&a.name);
  if a.kind == "aliyun" {
    println!(
      "{}（{}，{}）",
      label,
      a.name,
      a.region.as_deref().unwrap_or("未知地域")
    );
    return;
  }
  if a.kind == "gcp" {
    println!(
      "{}（Google Cloud，项目 {}）",
      label,
      a.project.as_deref().unwrap_or("未知")
    );
    return;
  }
  println!("{}（{}，token {}）", label, a.kind, a.token);
  println!(
    "  zone：{}",
    if a.zones.is_empty() {
      "无".into()
    } else {
      a.zones.join("、")
    }
  );
  for w in &a.warnings {
    println!("  提醒：{w}");
  }
}

#[derive(
  serde::Deserialize, serde::Serialize, schemars::JsonSchema,
)]
pub(crate) struct CloudShellCommand {
  command: String,
  shell_url: String,
}

#[derive(
  serde::Deserialize, serde::Serialize, schemars::JsonSchema,
)]
pub(crate) struct CloudConnectCommand {
  project: String,
  allow: Vec<CloudPoint>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  added: Vec<CloudPoint>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  removed: Vec<CloudPoint>,
  #[serde(flatten)]
  shell: CloudShellCommand,
}

#[derive(
  serde::Deserialize, serde::Serialize, schemars::JsonSchema,
)]
pub(crate) struct AliyunConnectCommand {
  account_id: String,
  allow: Vec<CloudPoint>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  added: Vec<CloudPoint>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  removed: Vec<CloudPoint>,
  #[serde(flatten)]
  shell: CloudShellCommand,
}

#[derive(
  serde::Deserialize, serde::Serialize, schemars::JsonSchema,
)]
pub(crate) struct CloudCheck {
  granted: Vec<CloudPoint>,
  #[serde(default)]
  available: Vec<CloudPoint>,
  instances: usize,
  servers: Vec<String>,
  #[serde(default)]
  extra_policies: Vec<String>,
}

#[derive(
  serde::Deserialize, serde::Serialize, schemars::JsonSchema,
)]
pub(crate) struct CloudConnected {
  #[serde(flatten)]
  account: AccountView,
  connected: bool,
  granted: Vec<CloudPoint>,
  linked: usize,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  extra_policies: Vec<String>,
}

fn format_points_detail(points: &[CloudPoint]) -> String {
  points
    .iter()
    .map(|p| format!("{}（{}）", p.label(), p.id()))
    .collect::<Vec<_>>()
    .join("、")
}

fn format_granted_text(points: &[CloudPoint]) -> String {
  if points.is_empty() {
    "查看".into()
  } else {
    format!("查看、{}", format_points_detail(points))
  }
}

fn print_connect_summary(
  allow: &[CloudPoint],
  added: &[CloudPoint],
  removed: &[CloudPoint],
  to_stderr: bool,
) {
  let added_text = if added.is_empty() {
    "无".into()
  } else {
    format_points_detail(added)
  };
  let removed_text = if removed.is_empty() {
    "无".into()
  } else {
    format_points_detail(removed)
  };
  let lines = [
    format!("将具备点位：{}", format_granted_text(allow)),
    format!("新增点位：{added_text}"),
    format!("收回点位：{removed_text}"),
  ];
  for line in lines {
    if to_stderr {
      eprintln!("{line}");
    } else {
      println!("{line}");
    }
  }
}

fn connect_url(
  base: &str,
  server: &str,
  allow: Option<&[String]>,
) -> String {
  let mut url = format!("{base}?server={}", seg(server));
  if let Some(items) = allow {
    url.push_str("&allow=");
    url.push_str(&items.join(","));
  }
  url
}

fn print_extra_policies(policies: &[String]) {
  if !policies.is_empty() {
    println!("提醒：角色还挂有其他策略 {}", policies.join("、"));
  }
}

async fn connect_aliyun(
  c: &Client,
  server: &str,
  allow: Option<&[String]>,
  wait: bool,
  j: bool,
) -> CliResult<()> {
  let command: AliyunConnectCommand = c
    .get(&connect_url("/api/cloud/aliyun/connect", server, allow))
    .await?;
  if !wait {
    out(j, &command, |v| {
      print_connect_summary(&v.allow, &v.added, &v.removed, false);
      println!("{}", v.shell.command);
    });
    return Ok(());
  }
  print_connect_summary(
    &command.allow,
    &command.added,
    &command.removed,
    true,
  );
  wait_for_cloud(
    c,
    "阿里云",
    &command.shell,
    "/api/cloud/aliyun/connect",
    json!({"server": server, "allow": command.allow}),
    j,
  )
  .await
}

async fn connect_gcp(
  c: &Client,
  server: &str,
  allow: Option<&[String]>,
  wait: bool,
  refresh: bool,
  j: bool,
) -> CliResult<()> {
  // 只有明确不通才拦住授权，旧控制面没有预检接口。
  if let Err(CliError::Api(e)) = c
    .get::<Value>(&format!(
      "/api/cloud/gcp/preflight?refresh={refresh}"
    ))
    .await
    && e.code == ErrorCode::EgressBlocked
  {
    return Err(e.into());
  }
  let command: CloudConnectCommand = c
    .get(&connect_url("/api/cloud/gcp/connect", server, allow))
    .await?;
  if !wait {
    out(j, &command, |v| {
      print_connect_summary(&v.allow, &v.added, &v.removed, false);
      println!("{}", v.shell.command);
    });
    return Ok(());
  }
  print_connect_summary(
    &command.allow,
    &command.added,
    &command.removed,
    true,
  );
  wait_for_cloud(
    c,
    "Google",
    &command.shell,
    "/api/cloud/gcp/connect",
    json!({"server": server, "allow": command.allow}),
    j,
  )
  .await
}

async fn wait_for_cloud(
  c: &Client,
  vendor: &str,
  shell: &CloudShellCommand,
  path: &str,
  body: Value,
  j: bool,
) -> CliResult<()> {
  // 等待时标准输出只留给最终结果，避免 --json 输出两份。
  eprintln!(
    "请在 {vendor} Cloud Shell 运行以下命令\n{}\n{}",
    shell.shell_url, shell.command
  );
  let label = if vendor == "Google" {
    "Google Cloud"
  } else {
    vendor
  };
  let mut reason = "请核对 Cloud Shell 的执行结果后重试".to_string();
  tokio::time::timeout(Duration::from_secs(600), async {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(
      tokio::time::MissedTickBehavior::Skip,
    );
    loop {
      interval.tick().await;
      let v: Value = c
        .post_timeout(path, &body, Duration::from_secs(120))
        .await?;
      if v["connected"] == false {
        if let Some(msg) = v["reason"].as_str()
          && msg != reason
        {
          eprintln!("{msg}");
          reason = msg.to_string();
        }
        continue;
      }
      let result: CloudConnected = serde_json::from_value(v)
        .map_err(|_| ApiError::internal("无法读取云账号关联结果"))?;
      out(j, &result, |v| {
        println!(
          "{label} 已连接，当前权限：{}，关联 {} 台服务器",
          format_granted_text(&v.granted),
          v.linked
        );
        print_extra_policies(&v.extra_policies);
      });
      return Ok(());
    }
  })
  .await
  .map_err(|_| {
    ApiError::new(
      ErrorCode::Timeout,
      format!("等待 {label} 授权超时"),
    )
    .with_hint(reason)
  })?
}

pub(super) async fn account(
  c: &Client,
  cmd: AccountCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    AccountCmd::List => {
      let v: Vec<AccountView> =
        c.get("/api/accounts?all=true").await?;
      out(j, &v, |v| v.iter().for_each(print_account));
      Ok(())
    }
    AccountCmd::Rename { name, display_name } => {
      let v: Value = c
        .post(
          &format!("/api/accounts/{}/rename", seg(&name)),
          &json!({ "display_name": display_name }),
        )
        .await?;
      out(j, &v, |_| println!("已更新账号显示名"));
      Ok(())
    }
    AccountCmd::Connect(crate::AccountConnectCmd::Aliyun {
      server,
      allow,
      wait,
    }) => connect_aliyun(c, &server, allow.as_deref(), wait, j).await,
    AccountCmd::Connect(crate::AccountConnectCmd::Gcp {
      server,
      allow,
      wait,
      refresh,
    }) => {
      connect_gcp(c, &server, allow.as_deref(), wait, refresh, j)
        .await
    }
    AccountCmd::Check { name } => {
      let v: CloudCheck = c
        .get_timeout(
          &format!("/api/accounts/{}/check", seg(&name)),
          Duration::from_secs(120),
        )
        .await?;
      out(j, &v, |v| {
        println!(
          "权限 {}，地域内 {} 台实例，关联服务器 {}",
          format_granted_text(&v.granted),
          v.instances,
          if v.servers.is_empty() {
            "无".into()
          } else {
            v.servers.join("、")
          }
        );
        print_extra_policies(&v.extra_policies);
      });
      Ok(())
    }
    AccountCmd::Permissions { name } => {
      let v: CloudPermissions = c
        .get_timeout(
          &format!("/api/accounts/{}/permissions", seg(&name)),
          Duration::from_secs(120),
        )
        .await?;
      out(j, &v, |v| {
        let missing: Vec<_> = v
          .available
          .iter()
          .copied()
          .filter(|p| !v.granted.contains(p))
          .collect();
        println!("已有权限：{}", format_granted_text(&v.granted));
        println!(
          "未授予：{}",
          if missing.is_empty() {
            "无".into()
          } else {
            format_points_detail(&missing)
          }
        );
        print_extra_policies(&v.extra_policies);
      });
      Ok(())
    }
    AccountCmd::RevokeCommand { name } => {
      let v: CloudShellCommand = c
        .get(&format!("/api/accounts/{}/revoke-command", seg(&name)))
        .await?;
      out(j, &v, |v| println!("{}", v.command));
      Ok(())
    }
    AccountCmd::Add { name, kind } => {
      let token = if kind == "gcp" {
        use std::io::{IsTerminal, Read};
        if std::io::stdin().is_terminal() {
          return Err(
            ApiError::invalid(
              "请将已有的服务账号密钥文件重定向到标准输入",
            )
            .with_hint("免密钥接入可用 wharf ops account connect gcp --server <名> --wait")
            .into(),
          );
        }
        let mut raw = String::new();
        std::io::stdin()
          .take(32769)
          .read_to_string(&mut raw)
          .map_err(|_| ApiError::invalid("读取密钥文件失败"))?;
        if raw.len() > 32768 {
          return Err(ApiError::invalid("密钥文件过大").into());
        }
        raw
      } else if kind == "cloudflare" {
        read_secret("Cloudflare API token：")?
      } else {
        read_secret("API token：")?
      };
      let v: AccountView = c
        .post(
          "/api/accounts",
          &json!({ "name": name, "kind": kind, "token": token }),
        )
        .await?;
      out(j, &v, print_account);
      Ok(())
    }
    AccountCmd::Discover { name } => {
      let v: AccountView = c
        .post(
          &format!("/api/accounts/{}/discover", seg(&name)),
          &json!({}),
        )
        .await?;
      out(j, &v, print_account);
      Ok(())
    }
    AccountCmd::Rm { name } => {
      let v: Value =
        c.delete(&format!("/api/accounts/{}", seg(&name))).await?;
      out(j, &v, |v| {
        println!("已删除账号 {name}");
        if let Some(warning) = v["warning"].as_str() {
          println!("{warning}");
        }
      });
      Ok(())
    }
  }
}

pub(crate) fn print_sso_test(result: &SsoTestResult) {
  for step in &result.steps {
    print_sso_step(&format!("第 {} 步", step.number), step);
  }
  if let Some(check) = &result.check {
    print_sso_step("检查  ", check);
  }
  if result.ok {
    println!("登录成功");
  }
  if !result.would_write.is_empty() {
    println!("会写入浏览器：");
    for summary in &result.would_write {
      println!("  {summary}");
    }
  }
  if let Some(log) = &result.script_log
    && !log.trim().is_empty()
  {
    println!("脚本输出：");
    for line in log.lines() {
      println!("  {line}");
    }
  }
  if !result.ok {
    let error = result
      .steps
      .iter()
      .chain(result.check.iter())
      .find_map(|step| step.error.as_deref());
    if let Some(error) = error {
      println!("登录失败：{error}");
    } else {
      println!("登录失败");
    }
  }
}

fn print_sso_step(label: &str, step: &SsoStepResult) {
  let heading = match step.name.as_deref().filter(|s| !s.is_empty()) {
    Some(name) => format!("{label}（{name}）"),
    None => label.to_string(),
  };
  if step.method == "SCRIPT" {
    let status = if step.error.is_some() {
      "失败"
    } else {
      "成功"
    };
    println!("{heading}  脚本  {status}  {}ms", step.ms);
  } else {
    let status = step
      .status
      .map_or_else(|| "未响应".into(), |code| code.to_string());
    print!(
      "{heading}  {} {}  {status}  {}ms",
      step.method, step.path, step.ms
    );
    if !step.extracted.is_empty() {
      let extracted = step
        .extracted
        .iter()
        .map(|(name, n)| format!("{name}（{n} 个字符）"))
        .collect::<Vec<_>>();
      print!("  取到：{}", extracted.join("、"));
    }
    println!();
  }
}

fn app_account_domains(account: &AppAccountView) -> String {
  account
    .domains
    .iter()
    .map(|d| {
      format!(
        "{}{}{}",
        d.hostname,
        if d.is_default { "（默认）" } else { "" },
        if d.exists {
          ""
        } else {
          "（域名不存在）"
        }
      )
    })
    .collect::<Vec<_>>()
    .join("、")
}

fn print_app_account(
  account: &AppAccountView,
  name_width: usize,
  username_width: usize,
) {
  let domains = app_account_domains(account);
  let domains = if domains.is_empty() {
    "没有关联域名"
  } else {
    &domains
  };
  println!(
    "{:<name_width$}  {:<username_width$}  {domains}  {}",
    account.name,
    account.username,
    beijing_time(account.updated_at)
  );
  let mut lines = account.note.lines();
  if let Some(first) = lines.next() {
    let indent = " ".repeat(name_width + 2);
    println!("{indent}备注：{first}");
    for line in lines {
      println!("{indent}      {line}");
    }
  }
}

pub(super) async fn app_account(
  c: &Client,
  cmd: AppAccountCmd,
  j: bool,
) -> CliResult<()> {
  let path = |name: &str| format!("/api/sso/accounts/{}", seg(name));
  let domains = |name: &str, hostname: &str| {
    format!(
      "{}/domains/{}",
      path(name),
      seg(&wharf_api_types::normalize_host(hostname))
    )
  };
  let print_single = |a: &AppAccountView| {
    print_app_account(a, a.name.len(), a.username.chars().count())
  };
  match cmd {
    AppAccountCmd::List => {
      let accounts: Vec<AppAccountView> =
        c.get("/api/sso/accounts").await?;
      out(j, &accounts, |accounts| {
        if accounts.is_empty() {
          println!(
            "还没有应用账号，用 wharf network sso account set <名称> 添加"
          );
          return;
        }
        let name_width = accounts
          .iter()
          .map(|a| a.name.len())
          .max()
          .unwrap_or_default();
        let username_width = accounts
          .iter()
          .map(|a| a.username.chars().count())
          .max()
          .unwrap_or_default();
        for account in accounts {
          print_app_account(account, name_width, username_width);
        }
      });
    }
    AppAccountCmd::Set {
      name,
      user,
      note,
      keep_password,
    } => {
      let password = if keep_password {
        None
      } else {
        Some(read_secret("应用账号密码：")?)
      };
      let account: AppAccountView = c.put(&path(&name), &json!({"username": user, "password": password, "note": note})).await?;
      out(j, &account, |account| {
        println!("已保存应用账号 {}", account.name)
      });
    }
    AppAccountCmd::Show { name, reveal } => {
      let account: AppAccountView = c.get(&path(&name)).await?;
      if reveal {
        #[derive(serde::Deserialize)]
        struct Password {
          password: String,
        }
        let wharf_password =
          rpassword::prompt_password("Wharf 登录密码：").map_err(
            |_| ApiError::invalid("需要在终端输入 Wharf 登录密码"),
          )?;
        let Password { password } = c
          .post(
            &format!("{}/password", path(&name)),
            &json!({"password": wharf_password}),
          )
          .await?;
        if j {
          #[derive(serde::Serialize)]
          struct Revealed<'a> {
            #[serde(flatten)]
            account: &'a AppAccountView,
            password: String,
          }
          print::json(&Revealed {
            account: &account,
            password,
          });
        } else {
          print_single(&account);
          println!("{password}");
        }
      } else {
        out(j, &account, print_single);
      }
    }
    AppAccountCmd::Rm { name } => {
      let result: Value = c.delete(&path(&name)).await?;
      out(j, &result, |_| println!("已删除应用账号 {name}"));
    }
    AppAccountCmd::Link {
      name,
      hostname,
      default,
    } => {
      let account: AppAccountView = c
        .put(
          &domains(&name, &hostname),
          &json!({"is_default": default}),
        )
        .await?;
      out(j, &account, print_single);
    }
    AppAccountCmd::Unlink { name, hostname } => {
      let account: AppAccountView =
        c.delete(&domains(&name, &hostname)).await?;
      out(j, &account, print_single);
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{Command, command_paths};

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
          Some(vec!["power".into(), "firewall".into()])
        );
        assert!(wait);
      }
      _ => panic!("expected gcp connect"),
    }

    let (omitted, _) = parse(&[
      "wharf", "ops", "account", "connect", "aliyun", "--server",
      "s1",
    ])
    .unwrap();
    match omitted.command {
      Command::Account(AccountCmd::Connect(
        crate::AccountConnectCmd::Aliyun { allow, .. },
      )) => assert_eq!(allow, None),
      _ => panic!("expected aliyun connect"),
    }

    let (empty, _) = parse(&[
      "wharf", "ops", "account", "connect", "gcp", "--server", "s1",
      "--allow", "--wait",
    ])
    .unwrap();
    match empty.command {
      Command::Account(AccountCmd::Connect(
        crate::AccountConnectCmd::Gcp { allow, wait, .. },
      )) => {
        assert_eq!(allow, Some(vec![]));
        assert!(wait);
      }
      _ => panic!("expected gcp connect"),
    }

    assert!(
      parse(&[
        "wharf", "ops", "account", "connect", "gcp", "--server",
        "s1", "--level", "manage",
      ])
      .is_err()
    );
    assert!(
      parse(&[
        "wharf", "ops", "account", "connect", "aliyun", "--server",
        "s1", "--allow", "ip",
      ])
      .is_err()
    );
    assert!(
      parse(&["wharf", "ops", "account", "permissions", "acc1"])
        .is_ok()
    );
    assert!(
      parse(&["wharf", "ops", "account", "level", "acc1"]).is_err()
    );
  }
}
