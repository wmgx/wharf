//! 服务动作。CLI 只按清单收集原始参数，默认值和类型转换由控制面处理。

use std::{
  collections::BTreeMap, ffi::OsString, io::Write, path::Path,
};

use futures_util::TryStreamExt;
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;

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
  files, print,
  progress::Progress,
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
  if info.response == ResponseKind::File {
    println!(
      "  -o, --output <路径>  默认使用应用文件名，- 写到标准输出"
    );
    println!("  -f, --force  允许覆盖已有文件");
  }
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

#[derive(Default)]
struct Download {
  output: Option<String>,
  force: bool,
}

fn parse_args(
  info: &ActionInfo,
  words: &[String],
  download: &mut Download,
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
    if info.response == ResponseKind::File {
      if matches!(word.as_str(), "-f" | "--force") {
        download.force = true;
        continue;
      }
      if matches!(word.as_str(), "-o" | "--output")
        || word.starts_with("--output=")
      {
        let path = word
          .strip_prefix("--output=")
          .or_else(|| iter.next().map(String::as_str))
          .filter(|s| !s.is_empty() && !s.starts_with("--"))
          .ok_or_else(|| ApiError::invalid("-o 需要输出路径"))?;
        if download.output.replace(path.into()).is_some() {
          return Err(ApiError::invalid("-o 不可重复"));
        }
        continue;
      }
    }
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
  let mut download = Download::default();
  let mut args = parse_args(info, &cmd.args, &mut download)?;
  // 限次下载发出请求就可能扣次数，能在本地拒绝的先拒绝。
  if let Some(path) = &download.output
    && path != "-"
  {
    files::resolve_download_target(
      "",
      Some(path.clone()),
      download.force,
    )?;
  }
  let file = info
    .args
    .iter()
    .find(|(_, a)| a.kind == ArgType::File)
    .and_then(|(key, _)| args.remove(key));
  let mut params = json!({"args":args});
  let upload = if let Some(file) = file {
    let local = Path::new(file.as_str().unwrap_or_default());
    let filename = local
      .file_name()
      .and_then(|n| n.to_str())
      .ok_or_else(|| ApiError::invalid("需要普通文件路径"))?;
    params["filename"] = filename.into();
    Some(upload_body(local).await?)
  } else {
    None
  };
  let path = if upload.is_some() {
    format!("{path}/{}/upload", seg(&action))
  } else {
    format!("{path}/{}", seg(&action))
  };
  let resp = c.action(&path, &params, upload).await?;
  let is_file = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .is_some_and(|v| v == "application/octet-stream");
  if is_file != (info.response == ResponseKind::File) {
    return Err(
      ApiError::invalid("动作返回类型已变化，请重新查看动作清单")
        .into(),
    );
  }
  if is_file {
    return download.save(resp, j).await;
  }
  let reply: ActionResult = resp.json().await.map_err(|_| {
    if info.effect == Effect::Write {
      ApiError::internal("写动作应答不完整，结果未知")
        .with_details(json!({"uncertain": true}))
    } else {
      ApiError::internal("无法解析动作结果")
    }
  })?;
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

async fn upload_body(path: &Path) -> CliResult<(reqwest::Body, u64)> {
  let invalid =
    || ApiError::invalid("只能上传普通文件，不能上传目录或特殊文件");
  let failed = |e| {
    ApiError::invalid(format!("无法读取 {}：{e}", path.display()))
  };
  if !std::fs::metadata(path).map_err(failed)?.is_file() {
    return Err(invalid().into());
  }
  let file = tokio::fs::OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NONBLOCK)
    .open(path)
    .await
    .map_err(failed)?;
  let meta = file.metadata().await.map_err(failed)?;
  if !meta.is_file() {
    return Err(invalid().into());
  }
  let len = meta.len();
  if len > wharf_api_types::data_sync::MAX_BYTES {
    return Err(ApiError::invalid("文件超过 1 GiB").into());
  }
  let progress = Progress::new("上传文件", Some(len));
  let stream = ReaderStream::with_capacity(file.take(len), 64 * 1024)
    .inspect_ok(move |chunk| progress.add(chunk.len() as u64));
  Ok((reqwest::Body::wrap_stream(stream), len))
}

impl Download {
  async fn save(
    self,
    resp: reqwest::Response,
    j: bool,
  ) -> CliResult<()> {
    if self.output.as_deref() == Some("-") {
      let mut stdout = std::io::stdout();
      Client::receive_download(resp, Some("下载文件"), |chunk| {
        stdout.write_all(chunk)
      })
      .await?;
      stdout
        .flush()
        .map_err(|e| ApiError::internal(format!("写入失败：{e}")))?;
      return Ok(());
    }
    let name = resp
      .headers()
      .get(reqwest::header::CONTENT_DISPOSITION)
      .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
      .and_then(filename)
      .unwrap_or_default();
    let target =
      files::resolve_download_target(&name, self.output, self.force)?;
    let size =
      files::save_download(resp, &target, self.force).await?;
    let path = target.display().to_string();
    out(j, &json!({"path":path,"size":size}), |_| {
      println!(
        "已下载到 {path}（{}）",
        crate::progress::human_bytes(size)
      )
    });
    Ok(())
  }
}

fn extended_filename(value: &str) -> Option<String> {
  let mut parts = value.splitn(3, '\'');
  if !parts.next()?.eq_ignore_ascii_case("utf-8") {
    return None;
  }
  let mut bytes = parts.nth(1)?.bytes();
  let mut decoded = Vec::new();
  while let Some(b) = bytes.next() {
    if b == b'%' {
      let pair = [bytes.next()?, bytes.next()?];
      decoded.push(
        u8::from_str_radix(std::str::from_utf8(&pair).ok()?, 16)
          .ok()?,
      );
    } else {
      decoded.push(b);
    }
  }
  String::from_utf8(decoded).ok()
}

// 优先采用 RFC 5987 的 UTF-8 文件名。路径分隔符要在解码之后再处理。
fn filename(disposition: &str) -> Option<String> {
  let mut quoted = false;
  let fields = disposition.split(|c| {
    if c == '"' {
      quoted = !quoted;
    }
    c == ';' && !quoted
  });
  let mut name = None;
  for field in fields.skip(1) {
    let Some((key, value)) = field.trim().split_once('=') else {
      continue;
    };
    let value = value.trim().trim_matches('"');
    if key.trim().eq_ignore_ascii_case("filename*")
      && let Some(decoded) =
        extended_filename(value).filter(|s| !s.is_empty())
    {
      name = Some(decoded);
      break;
    }
    if key.trim().eq_ignore_ascii_case("filename") {
      name = Some(value.to_owned());
    }
  }
  let name = name?;
  let last = name.rsplit(['/', '\\']).next()?;
  (!last.chars().any(char::is_control)).then(|| last.to_owned())
}

#[tokio::test]
async fn reject_partial_download() {
  assert_eq!(
    filename(r#"attachment; filename="目录/报告;附件.zip"; filename*=UTF-8''%FF"#).as_deref(),
    Some("报告;附件.zip")
  );
  let dir = tempfile::tempdir().unwrap();
  let target = dir.path().join("result");

  use tokio::{io::AsyncWriteExt, net::TcpListener};
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let client = Client::test_endpoint(format!(
    "http://{}",
    listener.local_addr().unwrap()
  ));
  let server = async {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
      request.push(socket.read_u8().await.unwrap());
    }
    socket
      .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhalf")
      .await
      .unwrap();
  };
  let download = async {
    let resp = client
      .download_response("/", std::time::Duration::from_secs(5))
      .await
      .unwrap();
    files::save_download(resp, &target, false).await
  };
  let ((), result) = tokio::join!(server, download);
  assert!(result.is_err());
  assert!(!target.exists());
  assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
