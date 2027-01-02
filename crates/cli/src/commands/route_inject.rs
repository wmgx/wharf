//! 路由级网页脚本注入（网关油猴能力）CLI。

use clap::Args;
use serde_json::json;
use wharf_api_types::{
  ApiError,
  spec::{RouteInjectSpec, RouteSpec},
};

use super::{
  ApplyFlags, Change, CliResult, Client, changes, out,
  route_rules::{find_route, read_text_or_stdin},
};

#[derive(Args)]
pub struct RouteInjectArgs {
  /// 路由域名。
  name: String,
  /// JavaScript 脚本文件；`-` 从标准输入读。给出后替换脚本内容。
  #[arg(long, conflicts_with_all = ["js", "off"])]
  file: Option<String>,
  /// 直接传入 JavaScript 脚本内容。
  #[arg(long, conflicts_with_all = ["file", "off"])]
  js: Option<String>,
  /// 生效的路径前缀，可传多次（替换整个列表）；不填则全站生效。
  #[arg(
    long,
    value_name = "PATH",
    conflicts_with_all = ["clear_paths", "off"]
  )]
  path: Vec<String>,
  /// 清空路径前缀限制（改为全站生效）。
  #[arg(long, conflicts_with = "off")]
  clear_paths: bool,
  /// 仅对已过门禁（持有有效 wharf_gate / wharf_gate_rt）的用户注入，脚本端点未登录返回 404。
  #[arg(long, conflicts_with_all = ["no_auth_only", "off"])]
  auth_only: bool,
  /// 对所有访问者注入（关闭 auth_only）。
  #[arg(long, conflicts_with = "off")]
  no_auth_only: bool,
  /// 删除网页脚本注入配置。
  #[arg(long, alias = "disable")]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteInjectArgs {
  fn has_edits(&self) -> bool {
    self.file.is_some()
      || self.js.is_some()
      || !self.path.is_empty()
      || self.clear_paths
      || self.auth_only
      || self.no_auth_only
      || self.off
  }
}

pub(super) async fn run_inject(
  c: &Client,
  args: RouteInjectArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({ "route": spec.hostname, "inject": spec.inject }),
      |_| match &spec.inject {
        None => println!("没有配置网页脚本注入"),
        Some(inject) => {
          let scope = if inject.paths.is_empty() {
            "全站".to_string()
          } else {
            inject.paths.join("、")
          };
          let audience = if inject.auth_only {
            "仅已过门禁用户"
          } else {
            "全部访问者"
          };
          println!("路径：{scope} | 受众：{audience}");
          print!("{}", inject.js);
          if !inject.js.ends_with('\n') {
            println!();
          }
        }
      },
    );
    return Ok(());
  }
  let js_override = match (&args.file, &args.js) {
    (Some(path), None) => Some(read_text_or_stdin(path)?),
    (None, Some(code)) => Some(code.clone()),
    _ => None,
  };
  apply_inject_edits(&mut spec, &args, js_override)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_inject_edits(
  spec: &mut RouteSpec,
  args: &RouteInjectArgs,
  js_override: Option<String>,
) -> CliResult<()> {
  if args.off {
    spec.inject = None;
    return Ok(());
  }
  if let Some(js) = js_override {
    if js.trim().is_empty() {
      return Err(
        ApiError::invalid("网页注入脚本不能为空")
          .with_hint("去掉脚本注入请使用 --off")
          .into(),
      );
    }
    let inject =
      spec.inject.get_or_insert_with(RouteInjectSpec::default);
    inject.js = js;
  } else if spec.inject.is_none() {
    return Err(
      ApiError::invalid(
        "尚未配置网页脚本注入，请先通过 --file 或 --js 提供脚本内容",
      )
      .with_hint(format!(
        "wharf route inject {} --file script.js --apply",
        spec.hostname
      ))
      .into(),
    );
  }
  let Some(inject) = spec.inject.as_mut() else {
    return Ok(());
  };
  if args.clear_paths {
    inject.paths.clear();
  } else if !args.path.is_empty() {
    inject.paths = args.path.clone();
  }
  if args.auth_only {
    inject.auth_only = true;
  } else if args.no_auth_only {
    inject.auth_only = false;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use clap::Parser;

  use super::*;
  use crate::{Cli, Command, RouteCmd};

  fn sample_route() -> RouteSpec {
    RouteSpec {
      hostname: "app.example.test".into(),
      upstream: Some("127.0.0.1:8080".into()),
      ..Default::default()
    }
  }

  fn parse_inject(argv: &[&str]) -> RouteInjectArgs {
    let Command::Route(RouteCmd::Inject(args)) =
      Cli::try_parse_from(argv).unwrap().command
    else {
      panic!("不是 route inject");
    };
    *args
  }

  #[test]
  fn route_inject_cli_set_update_and_off() {
    let mut spec = sample_route();

    // 未配置脚本时只传 --auth-only 应报错
    let only_flag = parse_inject(&[
      "wharf",
      "route",
      "inject",
      "app.example.test",
      "--auth-only",
    ]);
    assert!(apply_inject_edits(&mut spec, &only_flag, None).is_err());

    // 首次设置脚本、路径前缀与受众
    let set_args = parse_inject(&[
      "wharf",
      "route",
      "inject",
      "app.example.test",
      "--js",
      "console.log('hi');",
      "--path",
      "/login",
      "--path",
      "/management.html",
      "--auth-only",
    ]);
    assert!(set_args.has_edits());
    apply_inject_edits(&mut spec, &set_args, set_args.js.clone())
      .unwrap();
    let inject = spec.inject.as_ref().unwrap();
    assert_eq!(inject.js, "console.log('hi');");
    assert_eq!(inject.paths, vec!["/login", "/management.html"]);
    assert!(inject.auth_only);

    // 仅更新选项时保留脚本内容
    let update_args = parse_inject(&[
      "wharf",
      "route",
      "inject",
      "app.example.test",
      "--clear-paths",
      "--no-auth-only",
    ]);
    apply_inject_edits(&mut spec, &update_args, None).unwrap();
    let inject = spec.inject.as_ref().unwrap();
    assert_eq!(inject.js, "console.log('hi');");
    assert!(inject.paths.is_empty());
    assert!(!inject.auth_only);

    // 查看模式无改动参数
    let show_args =
      parse_inject(&["wharf", "route", "inject", "app.example.test"]);
    assert!(!show_args.has_edits());

    // 关闭删除
    let off_args = parse_inject(&[
      "wharf",
      "route",
      "inject",
      "app.example.test",
      "--off",
    ]);
    apply_inject_edits(&mut spec, &off_args, None).unwrap();
    assert!(spec.inject.is_none());
  }
}
