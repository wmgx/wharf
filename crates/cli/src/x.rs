//! 服务动作。CLI 只按清单收集原始参数，默认值和类型转换由控制面处理。

use std::{collections::BTreeMap, ffi::OsString};

use clap::Args;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  service_actions::{
    ActionBinding, ActionCatalog, ActionInfo, ActionListItem,
    ActionResult, ArgType, Effect, ResponseKind,
  },
  spec::Change,
  view::ServiceView,
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  commands::{changes, out, pretty},
  print,
};

#[derive(Args)]
pub struct XArgs {
  /// 省略时列出有动作的服务。
  service: Option<String>,
  /// 省略时列出服务的动作。加 --help 只看指定动作的参数。
  action: Option<String>,
  /// 位置参数或 --参数名 值，支持 --参数名=值。
  #[arg(last = true)]
  args: Vec<String>,
}

// 把全局参数交给原来的 Clap 解析器，动作名后的其余参数原样保留。
pub fn prepare(
  app: &clap::Command,
  argv: Vec<OsString>,
) -> Vec<OsString> {
  if !argv.iter().any(|s| s == "x") {
    return argv;
  }
  let mut global = vec![argv[0].clone()];
  let mut words = Vec::new();
  let mut iter = argv.iter().skip(1);
  while let Some(word) = iter.next() {
    let raw = word.to_string_lossy();
    let flag = raw.split('=').next().unwrap_or_default();
    if let Some(arg) = app.get_arguments().find(|a| {
      a.is_global_set()
        && (flag
          .strip_prefix("--")
          .is_some_and(|s| a.get_long() == Some(s))
          || (flag == "-q" && a.get_short() == Some('q')))
    }) {
      global.push(word.clone());
      if arg.get_action().takes_values()
        && !arg.is_require_equals_set()
        && !raw.contains('=')
        && let Some(value) = iter.next()
      {
        global.push(value.clone());
      }
    } else if words.is_empty() && word != "x" {
      return argv;
    } else {
      words.push(word.clone());
    }
  }
  if words.len() > 3 && words[3] != "--" {
    words.insert(3, "--".into());
  }
  global.extend(words);
  global
}

fn show(name: &str, info: &ActionInfo) {
  let effect = match info.effect {
    Effect::Read => "查询",
    Effect::Write => "修改",
  };
  let response = if info.response == ResponseKind::File {
    "，返回文件"
  } else {
    ""
  };
  println!("{name}  {effect}{response}  {}", info.about);
  let mut args: Vec<_> = info.args.iter().collect();
  args.sort_by_key(|(_, a)| a.position.unwrap_or(u8::MAX));
  for (key, arg) in args {
    let label = match arg.position {
      Some(n) => format!("<{key}>（位置 {n}）"),
      None => format!("--{key}"),
    };
    let kind = match arg.kind {
      ArgType::String => "string",
      ArgType::Int => "int",
      ArgType::Bytes => "bytes",
      ArgType::TimeMs => "time_ms",
      ArgType::File => "file",
      ArgType::Missing => "未知",
    };
    print!("  {label}  {kind}");
    if arg.required {
      print!(" 必填");
    }
    if arg.repeat {
      print!(" 可重复");
    }
    if let Some(default) = &arg.default {
      print!(" 默认 {default}");
    }
    println!("  {}", arg.about);
  }
}

fn parse_args(
  info: &ActionInfo,
  words: &[String],
) -> Result<BTreeMap<String, Value>, ApiError> {
  let mut args = BTreeMap::new();
  let mut position = 1;
  let last = info.args.values().filter_map(|a| a.position).max();
  let mut iter = words.iter();
  let invalid = |message: String| {
    let keys = info.args.keys().cloned().collect::<Vec<_>>();
    ApiError::invalid(message)
      .with_hint(format!("可用参数：{}", keys.join("、")))
  };
  while let Some(word) = iter.next() {
    let (name, arg, value) =
      if let Some(flag) = word.strip_prefix("--") {
        let (key, inline) = flag
          .split_once('=')
          .map_or((flag, None), |(k, v)| (k, Some(v)));
        let (name, arg) = info
          .args
          .get_key_value(key)
          .ok_or_else(|| invalid(format!("未知参数 --{key}")))?;
        if let Some(n) = arg.position {
          return Err(invalid(format!("{key} 是第 {n} 个位置参数")));
        }
        let value = inline
          .or_else(|| iter.next().map(String::as_str))
          .filter(|v| inline.is_some() || !v.starts_with("--"))
          .ok_or_else(|| invalid(format!("--{key} 缺少值")))?;
        (name, arg, value)
      } else {
        let (name, arg) = info
          .args
          .iter()
          .find(|(_, a)| a.position == Some(position))
          .ok_or_else(|| invalid("位置参数过多".into()))?;
        if !arg.repeat || Some(position) != last {
          position += 1;
        }
        (name, arg, word.as_str())
      };
    if arg.repeat {
      let values =
        args.entry(name.clone()).or_insert_with(|| json!([]));
      values.as_array_mut().unwrap().push(value.into());
    } else if args.insert(name.clone(), value.into()).is_some() {
      return Err(invalid(format!("参数 {name} 不可重复")));
    }
  }
  Ok(args)
}

pub async fn run(c: &Client, cmd: XArgs, j: bool) -> CliResult<()> {
  let Some(service) = cmd.service else {
    let rows: Vec<ActionListItem> = c.get("/api/actions").await?;
    out(j, &rows, |rows| {
      for row in rows {
        println!(
          "{}  {}  {}  {}",
          row.name,
          row.set,
          row.about,
          row.actions.join("、"),
        );
      }
    });
    return Ok(());
  };
  let path = format!("/api/services/{}/actions", seg(&service));
  let catalog: ActionCatalog = c.get(&path).await?;
  let Some(action) = cmd.action else {
    out(j, &catalog, |catalog| {
      println!(
        "{}  {}  {}",
        catalog.name, catalog.set, catalog.about
      );
      for (name, info) in &catalog.actions {
        show(name, info);
      }
    });
    return Ok(());
  };
  let info = catalog.actions.get(&action).ok_or_else(|| {
    ApiError::invalid(format!("服务 {service} 没有动作 {action}"))
      .suggest(format!("wharf x {service}"))
  })?;
  if cmd.args.iter().any(|s| s == "--help" || s == "-h") {
    out(j, info, |info| show(&action, info));
    return Ok(());
  }
  // 文件调用统一由控制面返回 NotImplemented，不发送本机路径。
  let args = if info.response == ResponseKind::File
    || info.args.values().any(|a| a.kind == ArgType::File)
  {
    BTreeMap::new()
  } else {
    parse_args(info, &cmd.args)?
  };
  let reply: ActionResult = c
    .post(&format!("{path}/{}", seg(&action)), &json!({"args": args}))
    .await?;
  if let Some(warning) = reply.warning {
    eprintln!("提醒：{warning}");
  }
  print::json(&reply.result);
  Ok(())
}

#[derive(Args)]
pub struct BindingArgs {
  name: String,
  /// 要绑定的动作定义名。
  #[arg(long)]
  set: Option<String>,
  /// TCP 端口名，只有一个 TCP 端口时可以省略。
  #[arg(long, requires = "set")]
  port: Option<String>,
  /// 认证密钥名。
  #[arg(long, requires = "set")]
  secret: Option<String>,
  /// 设置默认参数，写成 名=值，可重复。
  #[arg(long = "default", requires = "set")]
  defaults: Vec<String>,
  /// 解除绑定。
  #[arg(long, conflicts_with_all = ["set", "port", "secret", "defaults"])]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

pub async fn bind(
  c: &Client,
  cmd: BindingArgs,
  j: bool,
) -> CliResult<()> {
  let name = cmd.name;
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  spec.actions = if let Some(set) = cmd.set {
    let mut defaults = BTreeMap::new();
    for raw in cmd.defaults {
      let (key, val) = raw
        .split_once('=')
        .ok_or_else(|| ApiError::invalid("--default 要写成 名=值"))?;
      let value =
        defaults.entry(key.to_string()).or_insert(Value::Null);
      match value {
        Value::Null => *value = val.into(),
        Value::Array(items) => items.push(val.into()),
        _ => *value = json!([value, val]),
      }
    }
    Some(ActionBinding {
      set,
      port: cmd.port,
      secret: cmd.secret.unwrap_or_default(),
      defaults,
    })
  } else if cmd.off {
    None
  } else {
    cmd.apply.check_read_only()?;
    out(j, &spec.actions, pretty);
    return Ok(());
  };
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    cmd.apply,
    j,
  )
  .await
}

#[test]
fn action_args_reserve_global_flags() {
  use wharf_api_types::service_actions::RESERVED_ARGS;

  for flag in crate::command_paths::app().get_arguments() {
    if flag.is_global_set() {
      let name = flag.get_long().unwrap();
      assert!(RESERVED_ARGS.contains(&name), "--{name}");
    }
  }
}
