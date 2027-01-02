//! 给人看的输出。AI 用 `--json`，结构由 api-types 决定。

use std::io::IsTerminal;

use wharf_api_types::{
  ApiError,
  plan::{Action, Plan, Run, RunStatus, RunStep, StepStatus},
  service_actions::pick,
  spec::NetworkMode,
  view::{
    BackupsView, DataKind, DataMount, DataStatus, DataView,
    NetworkView, OpStatus, ServiceView, Status,
  },
};

static QUIET: std::sync::atomic::AtomicBool =
  std::sync::atomic::AtomicBool::new(false);
static JSON_MODE: std::sync::atomic::AtomicBool =
  std::sync::atomic::AtomicBool::new(false);

pub fn set_quiet(quiet: bool) {
  QUIET.store(quiet, std::sync::atomic::Ordering::Relaxed);
}

pub fn is_quiet() -> bool {
  QUIET.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_json(json: bool) {
  JSON_MODE.store(json, std::sync::atomic::Ordering::Relaxed);
}

pub fn is_json() -> bool {
  JSON_MODE.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn quiet_unsupported() -> ApiError {
  ApiError::invalid("当前命令不支持 -q/--quiet")
    .with_hint("列表、plan、apply、wait 命令支持 -q")
}

pub fn quiet_lines(
  value: &serde_json::Value,
) -> Result<Vec<String>, ApiError> {
  use serde_json::Value;
  let id = |v: &Value, keys: &[&str]| {
    keys.iter().filter_map(|key| v.get(key)).find_map(|value| {
      match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
      }
    })
  };
  match value {
    Value::Array(rows) => rows
      .iter()
      .map(|v| {
        id(v, &["plan_id", "run_id", "name", "hostname", "id"])
          .ok_or_else(quiet_unsupported)
      })
      .collect(),
    Value::Object(_)
      if value.get("plan_id").is_some()
        && value["items"].as_array().is_some_and(Vec::is_empty) =>
    {
      Ok(vec![])
    }
    Value::Object(_) => id(value, &["run_id", "plan_id"])
      .map(|v| vec![v])
      .ok_or_else(quiet_unsupported),
    _ => Err(quiet_unsupported()),
  }
}

pub fn quiet_output<T: serde::Serialize>(value: &T) {
  let lines = serde_json::to_value(value)
    .map_err(|_| quiet_unsupported())
    .and_then(|value| quiet_lines(&value));
  match lines {
    Ok(lines) => {
      for line in lines {
        println!("{line}");
      }
    }
    Err(err) => {
      error(&err, false);
      std::process::exit(err.code.exit_code());
    }
  }
}

/// `--fields`：JSON 只输出这些字段（`a.b` 取嵌套字段），列表按每一项取。
static FIELDS: std::sync::OnceLock<Vec<String>> =
  std::sync::OnceLock::new();

pub fn set_fields(fields: &str) {
  let list = fields
    .split(',')
    .map(|f| f.trim().to_string())
    .filter(|f| !f.is_empty())
    .collect();
  let _ = FIELDS.set(list);
}

use serde_json::{Map, Value};

fn check_path(
  value: &Value,
  path: &[&str],
) -> Result<(), Vec<String>> {
  let Some((head, rest)) = path.split_first() else {
    return Ok(());
  };
  match value {
    Value::Object(map) => check_path(
      map
        .get(*head)
        .ok_or_else(|| map.keys().cloned().collect::<Vec<_>>())?,
      rest,
    ),
    Value::Array(items) => {
      let mut available = Vec::new();
      for item in items {
        match check_path(item, path) {
          Ok(()) => return Ok(()),
          Err(keys) if available.is_empty() => available = keys,
          Err(_) => {}
        }
      }
      if items.is_empty() {
        Ok(())
      } else {
        Err(available)
      }
    }
    _ => Err(Vec::new()),
  }
}

fn pick_strict(
  value: &Value,
  fields: &[String],
) -> Result<Value, ApiError> {
  let mut paths = Vec::new();
  for field in fields {
    let optional = field.ends_with('?');
    let path =
      field.strip_suffix('?').unwrap_or(field).replace("[]", "");
    match check_path(value, &path.split('.').collect::<Vec<_>>()) {
      Ok(()) => paths.push(path),
      Err(_) if optional => {}
      Err(keys) => {
        return Err(
          ApiError::invalid(format!(
            "字段 {path} 不存在或无法取子字段"
          ))
          .with_hint(format!(
            "可用字段：{}。允许缺失的字段可加 ? 后缀",
            keys.join("、")
          )),
        );
      }
    }
  }
  let paths: Vec<_> = paths.iter().map(String::as_str).collect();
  Ok(pick(value, &paths).unwrap_or_else(|| Value::Object(Map::new())))
}

fn stdout_is_tty() -> bool {
  std::io::stdout().is_terminal()
}

fn format_json<T: serde::Serialize>(
  value: &T,
  pretty: bool,
) -> Result<String, serde_json::Error> {
  if pretty {
    serde_json::to_string_pretty(value)
  } else {
    serde_json::to_string(value)
  }
}

fn render_json_with_pretty<T: serde::Serialize>(
  value: &T,
  pretty: bool,
) -> Result<String, ApiError> {
  let encode_error = |_| ApiError::internal("无法序列化命令结果");
  let mut value =
    serde_json::to_value(value).map_err(encode_error)?;
  if let Some(fields) = FIELDS.get().filter(|f| !f.is_empty()) {
    value = pick_strict(&value, fields)?;
  }
  format_json(&crate::view::apply(value)?, pretty)
    .map_err(encode_error)
}

fn render_json<T: serde::Serialize>(
  value: &T,
) -> Result<String, ApiError> {
  render_json_with_pretty(value, stdout_is_tty())
}

pub fn json<T: serde::Serialize>(value: &T) {
  match render_json(value) {
    Ok(text) => println!("{text}"),
    Err(e) => {
      error(&e, true);
      std::process::exit(e.code.exit_code());
    }
  }
}

pub(crate) fn json_raw<T: serde::Serialize>(value: &T) {
  println!(
    "{}",
    format_json(value, stdout_is_tty())
      .unwrap_or_else(|_| "null".into())
  );
}

pub fn error(e: &ApiError, as_json: bool) {
  if as_json {
    // 错误原样输出，不挑字段也不分页。
    json_raw(e);
    return;
  }
  eprintln!("错误 [{}]：{}", e.code.as_str(), e.message);
  if let Some(hint) = &e.hint {
    eprintln!("提示：{hint}");
  }
  for s in &e.suggest {
    eprintln!("可以试试：{s}");
  }
}

fn symbol(action: Action) -> &'static str {
  match action {
    Action::Create => "+",
    Action::Update => "~",
    Action::Delete => "-",
    Action::Adopt => "!",
  }
}

fn layer(l: wharf_api_types::plan::Layer) -> String {
  serde_json::to_value(l)
    .ok()
    .and_then(|v| v.as_str().map(str::to_string))
    .unwrap_or_default()
}

/// `next_step`：是否打印"下一步"（加了 --apply 时不打印）。
pub fn plan_with(p: &Plan, next_step: bool) {
  if let Some(note) = &p.note {
    println!("备注：{note}");
  }
  if p.items.is_empty() {
    println!("没有变化，现实和配置一致。");
  } else {
    let expires =
      p.expires_at.with_timezone(&chrono::Local).format("%H:%M");
    if p.targets.is_empty() {
      println!(
        "计划 {}（{} 项，{} 前有效）",
        p.plan_id,
        p.items.len(),
        expires
      );
    } else {
      println!(
        "计划 {}（目标：{}，{} 项，{} 前有效）",
        p.plan_id,
        p.targets.join("、"),
        p.items.len(),
        expires
      );
    }
    let width = p
      .items
      .iter()
      .map(|i| i.address.chars().count())
      .max()
      .unwrap_or(0);
    for item in &p.items {
      let mut risk: String = item
        .impacts
        .iter()
        .map(|i| format!("[{}]", i.label()))
        .collect();
      if p.needs_confirm.contains(&item.address) {
        risk.push_str("[需确认]");
      }
      if item.needs_host() {
        risk.push_str("[需 host]");
      }
      if !risk.is_empty() {
        risk.insert_str(0, "  ");
      }
      println!(
        "  {} {:<width$}  {:<9}  {}{risk}",
        symbol(item.action),
        item.address,
        layer(item.layer),
        item.reason,
      );
      if let Some(why) = &item.auto_included_reason {
        println!("      自动包含：{why}");
      }
      if let Some(hint) = &item.hint {
        println!("      提示：{hint}");
      }
      for c in &item.changes {
        change(c);
      }
      for dep in &item.dependents {
        use wharf_api_types::plan::DependentDisposition::*;
        let disposition = match dep.disposition {
          Retained => "仍在引用",
          Detached => "本次解除",
          Removed => "本次删除",
          Stopping => "本次停止",
        };
        let note = dep
          .note
          .as_deref()
          .filter(|n| !n.is_empty())
          .map_or_else(String::new, |n| format!("（{n}）"));
        println!(
          "      {} {} · {disposition}{note}",
          dep.address, dep.field
        );
      }
      if item.hidden_dependents > 0 {
        println!("      {} 项不可见", item.hidden_dependents);
      }
    }
  }
  if let Some(scope) = &p.impact_scope {
    crate::commands::plan_target::print_impact_scope(scope);
  }
  if !p.notes.is_empty() {
    println!("相关备注：");
    for entry in &p.notes {
      let mut lines = entry.note.lines();
      if let Some(first) = lines.next() {
        println!("  {}：{first}", entry.address);
        for line in lines {
          println!("    {line}");
        }
      }
    }
  }
  if !p.preflight.is_empty() || p.preflight_timed_out {
    let suffix = if p.preflight_timed_out {
      "（总超时，返回已完成部分）"
    } else {
      ""
    };
    println!("空跑校验{suffix}：");
    for item in &p.preflight {
      let loc = item
        .server
        .as_deref()
        .map(|s| format!(" @{s}"))
        .unwrap_or_default();
      println!(
        "  [{}][{}] {}{loc}  {}",
        item.level.label(),
        item.check.label(),
        item.address,
        item.message,
      );
      if let Some(hint) = &item.hint {
        println!("      提示：{hint}");
      }
    }
    if p.has_preflight_blockers() {
      println!("存在确定会失败的校验项，已阻止执行。");
    }
  }
  for w in &p.warnings {
    println!("提醒：{w}");
  }
  if next_step {
    for s in &p.suggest {
      println!("下一步：{s}");
    }
  }
}

/// 计划里改动的一个字段，缩进在条目下面。
fn change(c: &wharf_api_types::plan::FieldChange) {
  if !c.lines.is_empty() {
    println!("      {}:", c.path);
    for l in &c.lines {
      println!("        {l}");
    }
    return;
  }
  let show = |v: &Option<serde_json::Value>| match v {
    None => "（无）".to_string(),
    Some(serde_json::Value::String(s)) => short(s),
    Some(v) => short(&v.to_string()),
  };
  println!(
    "      {}: {} → {}",
    c.path,
    show(&c.before),
    show(&c.after)
  );
}

/// 太长的值截到 80 个字符。
fn short(s: &str) -> String {
  const MAX: usize = 80;
  if s.chars().count() <= MAX {
    s.to_string()
  } else {
    let head: String = s.chars().take(MAX).collect();
    format!("{head}…")
  }
}

pub fn plan(p: &Plan) {
  plan_with(p, true);
}

fn step_mark(s: StepStatus) -> &'static str {
  match s {
    StepStatus::Pending => "…",
    StepStatus::Running => "▶",
    StepStatus::Done => "✓",
    StepStatus::Failed => "✗",
    StepStatus::Skipped => "·",
  }
}

pub fn step_line(step: &RunStep) {
  println!("{} {}", step_mark(step.status), step.title);
  if let Some(e) = &step.error {
    println!("    错误：{}", e.message);
    if let Some(h) = &e.hint {
      println!("    提示：{h}");
    }
    for s in &e.suggest {
      println!("    可以试试：{s}");
    }
  }
}

pub fn run_summary(run: &Run) {
  let status = match run.status {
    RunStatus::Running => "执行中",
    RunStatus::Succeeded => "成功",
    // 备份、恢复这类执行不来自计划，没有写入配置。
    RunStatus::Failed if run.plan_id.is_empty() => "失败",
    RunStatus::Failed => {
      println!(
        "执行 {}：失败（配置已写入；修复原因后可 wharf run retry {} 续跑，或 wharf plan 查看剩余差异）",
        run.run_id, run.run_id
      );
      return;
    }
    RunStatus::Cancelled => "已取消",
  };
  println!("执行 {}：{status}", run.run_id);
}

/// 列表里的一行：编号、状态、开始时间、做了什么；在跑的带上进度和当前步骤。
pub fn run_line(run: &Run) {
  use wharf_api_types::plan::StepStatus;
  let status = match run.status {
    RunStatus::Running => "执行中",
    RunStatus::Succeeded => "成功",
    RunStatus::Failed => "失败",
    RunStatus::Cancelled => "已取消",
  };
  let at = run
    .started_at
    .with_timezone(&chrono::Local)
    .format("%m-%d %H:%M");
  let titles: Vec<&str> =
    run.steps.iter().map(|s| s.title.as_str()).collect();
  let what = match titles.len() {
    0 => "空执行".to_string(),
    1 | 2 => titles.join("、"),
    n => format!("{} 等 {n} 步", titles[..2].join("、")),
  };
  let actor = run
    .actor
    .as_deref()
    .map(|name| format!("[{name}]  "))
    .unwrap_or_default();
  let retry = run
    .retry_of
    .as_deref()
    .map(|id| format!("（续跑 {id}）"))
    .unwrap_or_default();
  println!("{}  {status}  {at}  {actor}{what}{retry}", run.run_id);
  if run.status == RunStatus::Running {
    let done = run
      .steps
      .iter()
      .filter(|s| {
        !matches!(s.status, StepStatus::Running | StepStatus::Pending)
      })
      .count();
    let doing = run
      .steps
      .iter()
      .find(|s| s.status == StepStatus::Running)
      .map(|s| s.title.as_str())
      .unwrap_or("-");
    println!(
      "    进度 {done}/{}，正在：{doing}。取消：wharf run cancel {}",
      run.steps.len(),
      run.run_id
    );
  }
  if let Some(e) = run.steps.iter().find_map(|s| s.error.as_ref()) {
    println!("    失败原因：{}", e.message);
  }
  if matches!(run.status, RunStatus::Failed | RunStatus::Cancelled) {
    println!("    续跑：wharf run retry {}", run.run_id);
  }
}

pub fn run(run: &Run) {
  run_summary(run);
  for (index, step) in run.steps.iter().enumerate() {
    step_line(step);
    for line in &step.log {
      println!("    {line}");
    }
    if step.log_truncated {
      println!(
        "    … 共 {} 行，这里只显示最后 {} 行。查看完整日志运行 wharf run logs {} --step {}",
        step.log_lines,
        step.log.len(),
        run.run_id,
        index + 1
      );
    }
  }
}

/// 控制面挑出的一句话；最近一次操作失败时带上原因。
pub fn service_state(s: &ServiceView) -> String {
  let Some(st) = &s.status else {
    return "-".into();
  };
  match &st.last_op {
    Some(op) if op.status == OpStatus::Failed => format!(
      "{}（{}）",
      st.summary,
      op.error.as_deref().unwrap_or(&op.run_id)
    ),
    _ => st.summary.clone(),
  }
}

pub fn status(s: &Status) {
  if s.safe_mode {
    println!("安全接管模式开启，后台自动操作已暂停");
  }
  println!("服务器");
  for srv in &s.servers {
    let state = if !srv.joined {
      "未加入"
    } else if srv.online {
      "在线"
    } else {
      "离线"
    };
    let report = srv.report.as_ref();
    let private = srv
      .private_addr
      .as_ref()
      .map(|a| format!("{}（{}）", a.ip, a.network.as_str()))
      .unwrap_or_else(|| "-".into());
    let disk = report
      .and_then(|r| r.disk)
      .map(|d| format!("{} / {}", gb(d.free), gb(d.total)))
      .unwrap_or_else(|| "-".into());
    println!(
      "  {:<10} {:<4}  内网 {:<24}  公网 {:<15}  docker {:<8}  磁盘剩 {disk}",
      srv.name,
      state,
      private,
      srv.public_ip.as_deref().unwrap_or("-"),
      report
        .and_then(|r| r.docker_version.as_deref())
        .unwrap_or("-"),
    );
  }
  if !s.services.is_empty() {
    println!("服务");
    for svc in &s.services {
      let addrs: Vec<String> = svc
        .addresses
        .iter()
        .map(|(p, a)| format!("{p}→{a}"))
        .collect();
      println!(
        "  {:<14} {:<8} {:<10} {}",
        svc.name,
        svc.spec.server,
        service_state(svc),
        addrs.join(" ")
      );
    }
  }
  if !s.gateways.is_empty() {
    println!("网关");
    for gw in &s.gateways {
      println!(
        "  {:<14} {:<8} {}{}  {}  路由 {}",
        gw.name,
        gw.spec.server,
        gw.spec.kind.as_str(),
        if gw.spec.default { "（默认）" } else { "" },
        gw.live.as_ref().map(|l| l.state.as_str()).unwrap_or("-"),
        gw.routes.len()
      );
    }
  }
  if !s.routes.is_empty() {
    println!("路由");
    for r in &s.routes {
      if let Some(target) = &r.spec.redirect {
        println!(
          "  {}  →  跳转 {}  经 {}",
          r.url,
          target,
          r.live_gateway
            .as_deref()
            .or(r.gateway.as_deref())
            .unwrap_or("-")
        );
        continue;
      }
      if r.spec.service.is_empty() {
        println!("{}", external_upstream_line(r));
        continue;
      }
      println!(
        "  {}{}  →  {}:{}  经 {}（上游 {}）",
        r.url,
        if r.primary { "（主域名）" } else { "" },
        r.spec.service,
        r.spec.port.as_deref().unwrap_or("默认端口"),
        r.live_gateway
          .as_deref()
          .or(r.gateway.as_deref())
          .unwrap_or("-"),
        r.upstream.as_deref().unwrap_or("-")
      );
    }
  }
  if !s.problems.is_empty() {
    println!("需要注意");
    for p in &s.problems {
      println!("  - {p}");
    }
  }
}

fn gb(bytes: u64) -> String {
  format!("{:.1}G", bytes as f64 / (1u64 << 30) as f64)
}

pub fn core_snapshots(v: &wharf_api_types::view::CoreSnapshotsView) {
  println!("ID  触发  大小  原因");
  for s in &v.snapshots {
    println!(
      "{}  {}  {} B  {}",
      s.id, s.trigger, s.size_bytes, s.reason
    );
  }
  println!(
    "{} / {} B，最多 {} 份",
    v.dir_bytes, v.max_total_bytes, v.max_count
  );
  println!("{}", v.restore_hint);
}

pub fn backup_policy(
  r: wharf_api_types::backup::BackupRetention,
  excludes: &[String],
) {
  println!(
    "保留 {} 日 / {} 周 / {} 月",
    r.daily, r.weekly, r.monthly
  );
  if !excludes.is_empty() {
    println!("排除：{}", excludes.join("、"));
  }
}

pub fn backup_ls(v: &wharf_api_types::backup::BackupLsView) {
  for e in &v.entries {
    let suffix = match e.kind.as_str() {
      "dir" => "/",
      "symlink" => "@",
      _ => "",
    };
    println!("{:>12}  {}{suffix}", e.size, e.path);
  }
  if v.truncated {
    println!("结果已截断");
  }
}

pub fn backup_diff(v: &wharf_api_types::backup::BackupDiffView) {
  let s = &v.summary;
  println!(
    "新增 {} 项（{} 字节），移除 {} 项（{} 字节），覆盖 {} 项（{} → {} 字节）",
    s.added,
    s.added_bytes,
    s.removed,
    s.removed_bytes,
    s.modified,
    s.modified_before_bytes,
    s.modified_after_bytes
  );
  if s.removed_excluded_bytes > 0 {
    println!(
      "其中 {} 字节命中备份排除规则，恢复后不会保留",
      s.removed_excluded_bytes
    );
  }
  for e in &v.entries {
    let sign = match e.status.as_str() {
      "added" => '+',
      "removed" => '-',
      _ => '~',
    };
    println!("{sign} {}", e.path);
  }
  if v.truncated {
    println!("结果已截断");
  }
  if let Some(note) = &v.note {
    println!("{note}");
  }
}

pub fn backups(v: &BackupsView) {
  let local = |t: &chrono::DateTime<chrono::Utc>| {
    t.with_timezone(&chrono::Local)
      .format("%m-%d %H:%M")
      .to_string()
  };
  match &v.target {
    Some(t) => {
      println!("{}：每天备份到 {t}", v.service);
      backup_policy(v.retention.unwrap_or_default(), &v.exclude);
    }
    None => {
      println!("{}：没有开启自动备份", v.service);
      if let Some(t) = &v.snapshot_target {
        println!("快照仓库：{t}");
      }
    }
  }
  if let Some(p) = &v.pending_move {
    println!(
      "仓库迁移待续传：{} → {}（{} 份快照，{}）",
      p.from, p.to, p.source_snapshots, p.phase
    );
  }
  if let Some(e) = &v.snapshots_error {
    println!("读取快照失败：{e}");
  }
  if !v.snapshots.is_empty() {
    println!("快照：");
    for s in &v.snapshots {
      println!(
        "  {}  {}  来自 {}{}{}",
        s.short_id,
        local(&s.time),
        s.hostname,
        if s.keep { "  [留底]" } else { "" },
        s.note
          .as_ref()
          .map(|n| format!("  {n}"))
          .unwrap_or_default()
      );
    }
  }
  if !v.records.is_empty() {
    println!("最近的备份：");
    for r in v.records.iter().take(5) {
      let detail = match (&r.summary, &r.error) {
        (Some(s), _) => format!(
          "成功  {} 个文件，新增 {} 字节",
          s.files, s.added_bytes
        ),
        (None, Some(e)) => format!("失败  {e}"),
        _ => if r.ok { "成功" } else { "失败" }.to_string(),
      };
      println!(
        "  {}  {} → {}  {detail}",
        local(&r.created_at),
        r.server,
        r.target
      );
    }
  }
}

fn external_upstream_line(
  r: &wharf_api_types::view::RouteView,
) -> String {
  format!(
    "  {}  →  上游 {}  经 {}",
    r.url,
    r.upstream
      .as_deref()
      .or(r.spec.upstream.as_deref())
      .unwrap_or("-"),
    r.live_gateway
      .as_deref()
      .or(r.gateway.as_deref())
      .unwrap_or("-")
  )
}

#[test]
fn status_prints_external_upstream_cleanly() {
  let route = serde_json::from_value(serde_json::json!({
    "id":"fixture","url":"https://app.example.test","version":1,"gateway":"entry",
    "spec":{"hostname":"app.example.test","upstream":"127.0.0.1:7700"},
  })).unwrap();
  assert_eq!(
    external_upstream_line(&route),
    "  https://app.example.test  →  上游 127.0.0.1:7700  经 entry"
  );
}

pub fn doctor(v: &wharf_api_types::view::DoctorReport) {
  use wharf_api_types::view::{CheckStatus, DoctorCheck};
  let line = |c: &DoctorCheck| {
    let mark = match c.status {
      CheckStatus::Ok => "✓",
      CheckStatus::Warn => "!",
      CheckStatus::Bad => "✗",
      CheckStatus::Skip => "-",
    };
    println!("  {mark} {:<9} {}  {}", c.layer, c.subject, c.detail);
  };
  if !v.servers.is_empty() {
    println!("服务器");
    v.servers.iter().for_each(line);
  }
  if !v.checks.is_empty() {
    println!("专项检查");
    v.checks.iter().for_each(line);
  }
  if !v.vendors.is_empty() {
    println!("\n厂商账号");
    v.vendors.iter().for_each(line);
  }
  if !v.config.is_empty() {
    println!("\n配置自查");
    v.config.iter().for_each(line);
  }
  for r in &v.routes {
    let first_bad =
      r.checks.iter().find(|c| c.status == CheckStatus::Bad);
    match first_bad {
      Some(c) => println!("\n{}  ✗ 先看 {}", r.hostname, c.layer),
      None => println!("\n{}", r.hostname),
    }
    r.checks.iter().for_each(line);
  }
  println!(
    "\n检查于 {}",
    v.checked_at
      .with_timezone(&chrono::Local)
      .format("%m-%d %H:%M:%S")
  );
}

pub fn host(v: &wharf_api_types::agent::HostInfo) {
  let mb = |b: u64| format!("{:.0}M", b as f64 / (1u64 << 20) as f64);
  println!("系统  {}", v.os.as_deref().unwrap_or("未知"));
  println!("内核  {}", v.kernel);
  println!(
    "运行  {} 天，负载 {:.2} {:.2} {:.2}（{} 核）",
    v.uptime_secs / 86400,
    v.load[0],
    v.load[1],
    v.load[2],
    v.cpus
  );
  println!(
    "内存  可用 {} / {}",
    gb(v.mem_available),
    gb(v.mem_total)
  );
  if let Some(total) = v.swap_total.filter(|&t| t > 0) {
    let used = v.swap_used.unwrap_or(0).min(total);
    let pct = used as f64 / total as f64 * 100.0;
    let sz = |b: u64| if b >= (1u64 << 30) { gb(b) } else { mb(b) };
    println!("Swap  已用 {} / {}（{pct:.0}%）", sz(used), sz(total));
  }
  if v.reboot_required {
    println!("需要重启");
  }
  match &v.updates {
    None => println!("待装更新  不是 apt 系统，没查"),
    Some(u) if u.is_empty() => println!("待装更新  没有"),
    Some(u) => {
      let security = u.iter().filter(|p| p.security).count();
      println!(
        "待装更新  {} 个，其中安全更新 {security} 个",
        u.len()
      );
      for p in u {
        let mark = if p.security { "!" } else { " " };
        println!("  {mark} {}  {} → {}", p.name, p.from, p.to);
      }
    }
  }
  println!("docker");
  for d in &v.docker {
    println!(
      "  {:<14} {:>3} 个，{} 在用，占 {}，可回收 {}",
      d.kind, d.total, d.active, d.size, d.reclaimable
    );
  }
  let opt = |b: Option<u64>| b.map_or("-".into(), mb);
  println!(
    "日志  容器 {}，journal {}，/var/log {}",
    opt(v.container_logs),
    opt(v.journal),
    opt(v.var_log)
  );
  if !v.ssh_logins.is_empty() {
    println!("SSH 登录（近 30 天 sshd）");
    for l in &v.ssh_logins {
      println!(
        "  {}  {:<10} {:<16} {}",
        l.at
          .with_timezone(
            &chrono::FixedOffset::east_opt(8 * 3600).unwrap()
          )
          .format("%m-%d %H:%M"),
        l.user,
        l.from,
        l.method
      );
    }
  }
}

/// 每条序列一行：最新、平均、最大。
pub fn metrics(v: &serde_json::Value) {
  let Some(series) =
    v["series"].as_object().filter(|s| !s.is_empty())
  else {
    println!(
      "{} 这段时间没有数据",
      v["subject"].as_str().unwrap_or("")
    );
    return;
  };
  for (name, points) in series {
    let values: Vec<f64> = points
      .as_array()
      .into_iter()
      .flatten()
      .filter_map(|p| p[1].as_f64())
      .collect();
    let Some(last) = values.last() else { continue };
    let avg = values.iter().sum::<f64>() / values.len() as f64;
    let max = values.iter().cloned().fold(f64::MIN, f64::max);
    let fmt = |x: f64| metric_value(name, x);
    println!(
      "{name:<16} 最新 {:<10} 平均 {:<10} 最大 {:<10} {} 个点",
      fmt(*last),
      fmt(avg),
      fmt(max),
      values.len()
    );
  }
}

fn metric_value(name: &str, x: f64) -> String {
  if name.ends_with(".cpu") || name.ends_with("_pct") {
    format!("{x:.1}%")
  } else if name.ends_with(".secs") {
    format!("{x:.0}s")
  } else if name.contains(".net_") {
    format!("{:.1}K/s", x / 1024.0)
  } else if name.ends_with(".swap_io")
    || name.ends_with(".pgmajfault")
  {
    format!("{x:.1} 页/秒")
  } else if name.contains("mem")
    || name.contains("swap")
    || name.contains("disk")
    || name.ends_with(".added")
  {
    format!("{:.0}M", x / (1u64 << 20) as f64)
  } else {
    format!("{x}")
  }
}

mod link;
pub use link::rotate_link;

pub fn core_backup(v: &serde_json::Value) {
  if let (Some(from), Some(to)) = (
    v["pending_move"]["from"].as_str(),
    v["pending_move"]["to"].as_str(),
  ) {
    println!("控制面仓库迁移待续传：{from} → {to}");
  }
  if let Some(to) = v["to"].as_str() {
    println!("控制面每天备份到 {to}");
    backup_policy(
      serde_json::from_value(v["retention"].clone())
        .unwrap_or_default(),
      &[],
    );
    if v["repo_empty"].as_bool() == Some(true) {
      println!("目标仓库无快照");
    }
    if !v["user_key_current"].as_bool().unwrap_or(false) {
      println!(
        "恢复口令尚未设置或登录密码已变更：wharf data backup core --to {to} 重新输入一次"
      );
    }
  } else {
    println!(
      "控制面备份没有开启：wharf data backup core --to <server>"
    );
  }
  for r in v["records"].as_array().into_iter().flatten().take(5) {
    let at = r["created_at"].as_str().unwrap_or("-");
    let detail = if r["ok"].as_bool().unwrap_or(false) {
      "成功".to_string()
    } else {
      format!("失败  {}", r["error"].as_str().unwrap_or(""))
    };
    let target = r["target"].as_str().unwrap_or("-");
    println!("  {at}  {target}  {detail}");
  }
  if let Some(cmd) = v["restore_command"].as_str() {
    println!(
      "\n控制面整个丢了时：新机器先加入同一个内网，执行下面的命令并输入登录密码，文件会恢复到 /var/lib/wharf-core，再用 --safe-mode 启动控制面："
    );
    println!("{cmd}");
  }
}

fn data_status(s: DataStatus) -> &'static str {
  match s {
    DataStatus::Ok => "正常",
    DataStatus::Stale => "过期",
    DataStatus::Off => "未备份",
    DataStatus::Uncovered => "未覆盖",
    DataStatus::None => "没有数据",
  }
}

fn mount_label(m: &DataMount) -> String {
  let kind = match m.kind {
    DataKind::Managed => "目录",
    DataKind::Shared => "共享卷",
    DataKind::ExternalDir => "外部目录",
    DataKind::NamedVolume if m.source.is_empty() => "匿名卷",
    DataKind::NamedVolume => "卷",
  };
  let source = match &m.resolved {
    Some(resolved) => format!("{}（软链指向 {resolved}）", m.source),
    None => m.source.clone(),
  };
  let source = if m.kind == DataKind::Shared {
    let access = if m.read_only { "只读" } else { "可写" };
    match &m.from_service {
      Some(owner) => format!("{owner}（{access}） {source}"),
      None => format!("（{access}） {source}"),
    }
  } else {
    source
  };
  match (source.is_empty(), m.target.is_empty()) {
    (true, _) => format!("{kind} → {}", m.target),
    (_, true) => format!("{kind} {source}"),
    _ => format!("{kind} {source} → {}", m.target),
  }
}

pub fn data(v: &DataView) {
  if v.services.is_empty() {
    println!("还没有服务。");
    return;
  }
  let local = |t: &chrono::DateTime<chrono::Utc>| {
    t.with_timezone(&chrono::Local)
      .format("%m-%d %H:%M")
      .to_string()
  };
  let width = v
    .services
    .iter()
    .map(|s| s.name.chars().count())
    .max()
    .unwrap_or(0);
  for s in &v.services {
    let backup = match &s.target {
      Some(t) => format!("备份到 {t}"),
      None => "没有备份".to_string(),
    };
    let last = s
      .last_ok
      .map(|t| format!("  最近成功 {}", local(&t)))
      .unwrap_or_default();
    let repo = if s.repo_empty {
      "  目标仓库无快照"
    } else {
      ""
    };
    println!(
      "{:<width$}  {:<8}  {:<4}  {backup}{last}{repo}",
      s.name,
      s.server,
      data_status(s.status),
    );
    for m in &s.mounts {
      println!("  {}", mount_label(m));
    }
  }
}

pub fn network(v: &NetworkView) {
  for s in &v.servers {
    let mode = match s.mode {
      NetworkMode::Tailscale => "tailscale",
      NetworkMode::Lan => "lan",
      NetworkMode::Public => "public",
    };
    println!(
      "{:<10} {:<9}{} 内网 {:<16} 公网 {:<16} {}",
      s.name,
      mode,
      if s.configured { "*" } else { " " },
      s.private_ip.as_deref().unwrap_or("-"),
      s.public_ip.as_deref().unwrap_or("-"),
      if s.online { "在线" } else { "离线" }
    );
  }
  let public_links: Vec<_> = v
    .links
    .iter()
    .filter(|l| l.path == wharf_api_types::view::LinkPath::Public)
    .collect();
  if v.reach.is_empty() && public_links.is_empty() {
    println!("\n还没有探测过，wharf network --probe");
    crate::external::network(v);
    return;
  }
  if !v.reach.is_empty() {
    println!("\n谁能连谁的内网地址：");
    for r in &v.reach {
      let quality = v
        .links
        .iter()
        .find(|l| l.from == r.from && l.to == r.to)
        .map(|l| {
          let ms = l
            .ms
            .map(|m| format!("{m:.0}ms"))
            .unwrap_or_else(|| "-".into());
          format!("  延迟 {ms:<6} 丢包 {:.0}%", l.loss)
        })
        .unwrap_or_default();
      println!(
        "  {} → {}  {}{}  ({})",
        r.from,
        r.to,
        if r.ok { "通" } else { "不通" },
        quality,
        r.checked_at
          .with_timezone(&chrono::Local)
          .format("%m-%d %H:%M")
      );
    }
  }
  if !public_links.is_empty() {
    println!("\n公网链路延迟：");
    for l in public_links {
      let ms = l
        .ms
        .map(|m| format!("{m:.0}ms"))
        .unwrap_or_else(|| "-".into());
      let via = l
        .via
        .as_deref()
        .map(|v| format!("  ({v})"))
        .unwrap_or_default();
      println!(
        "  {} → {}  延迟 {:<6} 丢包 {:.0}%{}",
        l.from, l.to, ms, l.loss, via
      );
    }
  }
  for h in &v.relays {
    println!(
      "\n建议：{} → {} 直连丢包 {:.0}%，经 {} 中转约 {:.0}%",
      h.from, h.to, h.direct_loss, h.via, h.via_loss
    );
  }
  crate::external::network(v);
}

pub fn monitor_settings(
  monitor: Option<&wharf_api_types::spec::MonitorSpec>,
) {
  if let Some(m) = monitor {
    println!(
      "监控：间隔 {} 秒 · 重试 {} 次",
      m.interval_secs.unwrap_or(60),
      m.retries.unwrap_or_default()
    );
    if !m.headers.is_empty() {
      println!(
        "请求头：{}",
        m.headers
          .keys()
          .map(String::as_str)
          .collect::<Vec<_>>()
          .join("、")
      );
    }
  }
}

pub fn container_diagnostic_lines(
  containers: &[wharf_api_types::agent::ContainerInfo],
) -> Vec<String> {
  let has_running = containers
    .iter()
    .any(wharf_api_types::agent::ContainerInfo::is_running);
  let mut lines = Vec::new();
  for c in containers.iter().filter(|c| !c.foreign) {
    let abnormal = !c.is_healthy_state(has_running)
      || c.health.as_deref() == Some("unhealthy")
      || !c.health_log.is_empty()
      || c.restart_count.is_some_and(|n| n > 0);
    if !abnormal {
      continue;
    }
    let mut parts = Vec::new();
    if let Some(code) = c.exit_code
      && (c.state != "running" || code != 0)
    {
      parts.push(format!("退出码 {code}"));
    }
    if let Some(restarts) = c.restart_count
      && restarts > 0
    {
      parts.push(format!("重启 {restarts} 次"));
    }
    if let Some(last) = c.health_log.last()
      && (c.health.as_deref() == Some("unhealthy")
        || last.exit_code != 0)
    {
      let text = last.output.trim();
      if text.is_empty() {
        parts.push(format!("健康检查退出码 {}", last.exit_code));
      } else {
        parts.push(format!("健康检查({})：{text}", last.exit_code));
      }
    }
    if !parts.is_empty() {
      lines.push(format!(
        "容器异常 [{}]：{}",
        c.service,
        parts.join("；")
      ));
    }
  }
  lines
}

pub fn container_diagnostics(
  containers: &[wharf_api_types::agent::ContainerInfo],
) {
  for line in container_diagnostic_lines(containers) {
    println!("{line}");
  }
}

#[cfg(test)]
mod obs_print_tests {
  use super::{container_diagnostic_lines, metric_value};

  #[test]
  fn swap_metrics_and_container_diagnostics_format_cleanly() {
    assert_eq!(metric_value("host.swap_pct", 82.4), "82.4%");
    assert_eq!(
      metric_value("host.swap_used", 512.0 * 1024.0 * 1024.0),
      "512M"
    );
    assert_eq!(metric_value("host.swap_io", 64.5), "64.5 页/秒");
    assert_eq!(metric_value("host.pgmajfault", 12.0), "12.0 页/秒");

    let ok: wharf_api_types::agent::ContainerInfo =
      serde_json::from_value(serde_json::json!({
        "service": "ok", "name": "ok-1", "state": "running",
        "status": "Up", "health": "healthy", "image": "x",
      }))
      .unwrap();
    let bad: wharf_api_types::agent::ContainerInfo =
      serde_json::from_value(serde_json::json!({
        "service": "api", "name": "api-1", "state": "exited",
        "status": "Exited (137)", "health": "unhealthy", "image": "x",
        "exit_code": 137, "restart_count": 3,
        "health_log": [{"exit_code": 1, "output": "dial tcp refused"}],
      }))
      .unwrap();
    let lines = container_diagnostic_lines(&[ok, bad]);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("api"));
    assert!(lines[0].contains("退出码 137"));
    assert!(lines[0].contains("重启 3 次"));
    assert!(lines[0].contains("健康检查(1)：dial tcp refused"));
  }
}

#[cfg(test)]
mod pick_tests {
  #[test]
  fn shared_mount_label_shows_owner_and_access() {
    for (read_only, access) in [(true, "只读"), (false, "可写")] {
      let mount = serde_json::from_value(serde_json::json!({
        "kind":"shared", "source":"/srv/photos/data", "target":"/data",
        "from_service":"photos:data", "read_only":read_only
      })).unwrap();
      assert_eq!(
        super::mount_label(&mount),
        format!(
          "共享卷 photos:data（{access}） /srv/photos/data → /data"
        )
      );
    }
  }

  #[test]
  fn picks_nested_fields_per_item() {
    let v =
      serde_json::json!([{"name":"a"}, {"name":"b","note":"hi"}]);
    assert_eq!(
      super::pick_strict(&v, &["name".into(), "note?".into()])
        .unwrap(),
      v
    );
    assert!(super::pick_strict(&v, &["name.typo".into()]).is_err());
    let v = serde_json::json!([{"name":"a","status":{"summary":"运行中","tone":"ok"},"spec":{}}]);
    let out = super::pick_strict(
      &v,
      &["name".into(), "status.summary".into()],
    )
    .unwrap();
    assert_eq!(
      out,
      serde_json::json!([{"name":"a","status":{"summary":"运行中"}}])
    );
    let v = serde_json::json!({"servers":[{"name":"s1","online":true,"x":1}]});
    let out = super::pick_strict(
      &v,
      &["servers.name".into(), "servers.online".into()],
    )
    .unwrap();
    assert_eq!(
      out,
      serde_json::json!({"servers":[{"name":"s1","online":true}]})
    );
  }
}

#[cfg(test)]
mod quiet_tests {
  #[test]
  fn lists_and_plans_emit_only_ids() {
    use super::quiet_lines;
    use serde_json::json;
    assert_eq!(
      quiet_lines(&json!([{"name":"a"},{"name":"b"}])).unwrap(),
      ["a", "b"]
    );
    assert_eq!(
      quiet_lines(&json!({"plan_id":"p_1","items":[{}]})).unwrap(),
      ["p_1"]
    );
    assert!(
      quiet_lines(&json!({"plan_id":"p_1","items":[]}))
        .unwrap()
        .is_empty()
    );
    assert!(quiet_lines(&json!({"services":[]})).is_err());
  }

  #[test]
  fn json_format_switches_between_compact_and_pretty() {
    use serde_json::json;
    let payload = json!({"name": "app", "ports": [80, 443]});
    let compact =
      super::render_json_with_pretty(&payload, false).unwrap();
    let pretty =
      super::render_json_with_pretty(&payload, true).unwrap();
    assert!(!compact.contains('\n'));
    assert!(pretty.contains("\n  "));
    assert_eq!(
      serde_json::from_str::<serde_json::Value>(&compact).unwrap(),
      serde_json::from_str::<serde_json::Value>(&pretty).unwrap(),
    );
  }
}
