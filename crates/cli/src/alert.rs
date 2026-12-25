use clap::Subcommand;
use serde_json::json;
use wharf_api_types::{
  ApiError,
  view::{
    AlertAckRequest, AlertAckView, AlertDigestPreview,
    AlertHistoryView, AlertLevel, AlertOptions, AlertPatch,
    AlertSuppressionRequest, AlertSuppressionView, AlertTestRequest,
    AlertTestResult, AlertUnackRequest, AlertsView,
    CustomAlertRuleRequest, CustomAlertRuleView,
  },
};

use crate::{
  client::{CliResult, Client, seg},
  commands::{fmt_ms, out},
};

#[derive(Subcommand)]
pub enum AlertCmd {
  /// 告警里附带服务最近的日志：`wharf ops alert options --include-logs on`。
  Options {
    #[arg(long, value_parser = ["on", "off"])]
    include_logs: Option<String>,
  },
  /// 规则、事件通知、内置抑制、正在触发的告警、最近的推送。
  List,
  /// 改一条规则、事件通知或内置抑制（id 见 list）。加 `--service` 只覆盖单个服务。只改给了的选项。
  Set {
    id: String,
    /// 只覆盖指定服务（仅对对象是服务的内置规则有效）。
    #[arg(long)]
    service: Option<String>,
    /// 打开
    #[arg(long, conflicts_with = "off")]
    on: bool,
    /// 关闭
    #[arg(long)]
    off: bool,
    #[arg(long)]
    threshold: Option<f64>,
    /// 连续多少次（窗口规则是窗口里多少次）才触发。
    #[arg(long = "for")]
    for_n: Option<u32>,
    /// 通知级别：urgent（立即推）或 digest（并入每日汇总）。
    #[arg(long, value_parser = ["urgent", "digest"])]
    level: Option<String>,
    /// 静默多少分钟，0 取消。
    #[arg(long)]
    mute: Option<u32>,
    #[arg(long, conflicts_with = "mute")]
    unset_mute: bool,
    /// 绑定通知对象 ID（可重复；如 `--target ops-feishu --target default`）。
    #[arg(long = "target", conflicts_with = "clear_targets")]
    target: Vec<String>,
    /// 清空通知对象绑定（恢复发往全部启用对象）。
    #[arg(long)]
    clear_targets: bool,
    /// 恢复默认值。
    #[arg(long)]
    reset: bool,
    /// 只预览会改什么，不执行。
    #[arg(long)]
    dry_run: bool,
  },
  /// 新增按服务的自定义告警规则（名称全局唯一，最多 50 条）。
  Add {
    /// 规则名称（全局唯一，小写字母、数字、-、_）。
    name: String,
    /// 目标服务名。
    #[arg(long)]
    service: String,
    /// 指标：cpu（%）、mem（MB，与 wharf inspect top 一致）、mem_pct（%）、err（%）、p95（ms）。
    #[arg(long, value_parser = ["cpu", "mem", "mem_pct", "err", "p95"])]
    metric: String,
    /// 比较符：> 或 <。
    #[arg(long, value_parser = [">", "<"])]
    op: String,
    /// 阈值（cpu/mem_pct/err 为 %，mem 为 MB，p95 为 ms）。
    #[arg(long)]
    threshold: f64,
    /// 连续触发次数（按该指标每分钟一次的上报频率计算）。
    #[arg(long = "for")]
    for_n: u32,
    /// 通知级别：urgent（立即推，默认）或 digest（并入每日汇总）。
    #[arg(long, default_value = "urgent", value_parser = ["urgent", "digest"])]
    level: String,
  },
  /// 删除一条自定义告警规则。
  Rm { name: String },
  /// 列出正在触发的告警和确认状态。
  Firing,
  /// 确认一条正在触发的告警（连续 1 小时不触发后自动失效）。
  Ack {
    rule: String,
    subject: String,
    /// 备注，最多 200 字。
    #[arg(long)]
    note: Option<String>,
  },
  /// 取消一条告警的确认状态。
  Unack { rule: String, subject: String },
  /// 查看告警推送历史（默认最近 50 条，支持按对象、规则、状态、时间筛选）。
  History {
    /// 按对象筛选（如服务名、服务器名或域名）。
    #[arg(long)]
    subject: Option<String>,
    /// 按规则或通知源 id 筛选（如 http_5xx、notify）。
    #[arg(long)]
    rule: Option<String>,
    /// 关键词筛选（匹配标题、对象、正文或来源 IP）。
    #[arg(long)]
    q: Option<String>,
    /// 只看未发出/被抑制/失败的记录。
    #[arg(long, conflicts_with = "sent")]
    skipped: bool,
    /// 只看实际发出的记录。
    #[arg(long)]
    sent: bool,
    /// 只看触发（非恢复）记录。
    #[arg(long, conflicts_with = "ok")]
    firing_only: bool,
    /// 只看恢复记录。
    #[arg(long)]
    ok: bool,
    /// 起始时间（如 24h、2026-11-28 或 RFC3339）。
    #[arg(long)]
    since: Option<String>,
    /// 截止时间（如 2026-11-28 或 RFC3339）。
    #[arg(long)]
    until: Option<String>,
    /// 返回条数（1..=200，默认 50）。
    #[arg(long, default_value_t = 50, value_parser = clap::value_parser!(u32).range(1..=200))]
    limit: u32,
  },
  /// 只读试跑告警规则或日志关键字（回放历史数据并模拟抑制，不写状态、不发通知）。
  Test {
    /// 内置规则 id、自定义规则名，或 log_keyword。
    #[arg(long)]
    rule: Option<String>,
    /// 对象（服务名、服务器名或链路 `<from>><to>`）。
    #[arg(long)]
    subject: Option<String>,
    /// 临时试跑指标（cpu/mem/mem_pct/err/p95 或完整指标名）。
    #[arg(long)]
    metric: Option<String>,
    /// 比较符（>、<、>=，或 gt、lt、ge）。
    #[arg(long)]
    op: Option<String>,
    /// 临时覆盖阈值。
    #[arg(long)]
    threshold: Option<f64>,
    /// 临时覆盖连续次数。
    #[arg(long = "for")]
    for_n: Option<u32>,
    /// 临时日志关键字或正则（自动进入日志试跑）。
    #[arg(long)]
    pattern: Option<String>,
    /// 按正则解释 `--pattern`。
    #[arg(long)]
    regex: bool,
    /// 日志滑窗分钟数（默认 5）。
    #[arg(long = "window")]
    window_mins: Option<u32>,
    /// 日志窗口内最少命中次数（默认 1）。
    #[arg(long)]
    min_count: Option<u32>,
    /// 指定子容器名（用于多容器 compose 日志试跑）。
    #[arg(long)]
    container: Option<String>,
    /// 起始时间（默认 24h，最长 7d）。
    #[arg(long)]
    since: Option<String>,
    /// 截止时间（默认当前时间）。
    #[arg(long)]
    until: Option<String>,
    /// 模拟某条告警正在触发（格式 `<rule>:<subject>`，可重复）。
    #[arg(long)]
    assume_firing: Vec<String>,
    /// 候选抑制上游（格式 `<rule>[:<subject>]`，与 `--ignore` 同用）。
    #[arg(long, requires = "ignore")]
    suppress: Option<String>,
    /// 候选抑制下游（格式 `<rule>[:<subject>]`，与 `--suppress` 同用）。
    #[arg(long, requires = "suppress")]
    ignore: Option<String>,
  },
  /// 预览当前待发送的每日汇总内容（不发送）。
  Digest {
    #[arg(long, hide = true)]
    preview: bool,
  },
  /// 自定义告警抑制规则。
  #[command(subcommand)]
  Suppress(SuppressCmd),
}

#[derive(Subcommand)]
pub enum SuppressCmd {
  /// 新增自定义抑制：`wharf ops alert suppress add <A规则>[:<对象>] --ignore <B规则>[:<对象>]`。
  Add {
    /// 触发中的上游告警，例如 `server_offline:s1` 或 `server_offline`。
    source: String,
    /// 要忽略的告警，例如 `domain_down` 或 `monitor_failed:app`。
    #[arg(long)]
    ignore: String,
  },
  /// 列出自定义抑制规则。
  List,
  /// 按序号删除一条自定义抑制规则。
  Rm { id: i64 },
}

fn level_text(level: AlertLevel) -> &'static str {
  match level {
    AlertLevel::Urgent => "urgent",
    AlertLevel::Digest => "digest",
  }
}

fn ack_text(ack: &AlertAckView) -> String {
  match &ack.note {
    Some(n) if !n.is_empty() => {
      format!("已确认 · {} · {} · {n}", ack.by, fmt_ms(ack.at))
    }
    _ => format!("已确认 · {} · {}", ack.by, fmt_ms(ack.at)),
  }
}

fn parse_rule_subject(
  raw: &str,
) -> Result<(String, Option<String>), ApiError> {
  if let Some((rule, subject)) = raw.split_once(':') {
    let rule = rule.trim();
    let subject = subject.trim();
    if rule.is_empty() || subject.is_empty() {
      return Err(ApiError::invalid(format!(
        "格式不对：{raw}，应为 <规则> 或 <规则>:<对象>"
      )));
    }
    Ok((rule.to_string(), Some(subject.to_string())))
  } else {
    let rule = raw.trim();
    if rule.is_empty() {
      return Err(ApiError::invalid("规则名不能为空"));
    }
    Ok((rule.to_string(), None))
  }
}

fn fmt_target(rule: &str, subject: Option<&str>) -> String {
  match subject {
    Some(s) => format!("{rule}:{s}"),
    None => rule.to_string(),
  }
}

fn preview(
  now: &AlertsView,
  id: &str,
  service: Option<&str>,
  patch: Option<&AlertPatch>,
  j: bool,
) -> CliResult<()> {
  let inherited_mute = service.and_then(|_| {
    now
      .rules
      .iter()
      .find(|r| r.id == id)
      .and_then(|r| r.muted_until)
  });
  let (label, before) = if let Some(svc) = service {
    let Some(r) = now.rules.iter().find(|r| r.id == id) else {
      return Err(
        ApiError::not_found(format!("没有告警规则 {id}"))
          .suggest("wharf ops alert list")
          .into(),
      );
    };
    let o = now
      .service_overrides
      .iter()
      .find(|o| o.rule == id && o.service == svc);
    (
      format!("alert/{id}/service/{svc}"),
      json!({
        "enabled": o.and_then(|o| o.enabled).unwrap_or(r.enabled),
        "level": level_text(o.and_then(|o| o.level).unwrap_or(r.level)),
        "threshold": o.and_then(|o| o.threshold).unwrap_or(r.threshold),
        "for": o.and_then(|o| o.for_n).unwrap_or(r.for_n),
        "muted_until": o.and_then(|o| o.muted_until).max(inherited_mute).map(fmt_ms),
      }),
    )
  } else if let Some(r) = now.rules.iter().find(|r| r.id == id) {
    (
      format!("alert/{id}"),
      json!({
        "enabled": r.enabled,
        "level": level_text(r.level),
        "threshold": r.threshold,
        "for": r.for_n,
        "muted_until": r.muted_until.map(fmt_ms),
        "targets": r.targets,
      }),
    )
  } else if let Some(c) =
    now.custom_rules.iter().find(|c| c.name == id)
  {
    (
      format!("alert/{id}"),
      json!({
        "enabled": c.enabled,
        "level": level_text(c.level),
        "threshold": c.threshold,
        "for": c.for_n,
        "muted_until": c.muted_until.map(fmt_ms),
      }),
    )
  } else if let Some(n) = now.notices.iter().find(|n| n.id == id) {
    (
      format!("alert/{id}"),
      json!({
        "enabled": n.enabled,
        "level": level_text(n.level),
        "muted_until": n.muted_until.map(fmt_ms),
        "targets": n.targets,
      }),
    )
  } else if let Some(s) =
    now.builtin_suppressions.iter().find(|s| s.id == id)
  {
    (format!("alert/{id}"), json!({ "enabled": s.enabled }))
  } else {
    return Err(
      ApiError::not_found(format!("没有告警规则或事件通知 {id}"))
        .suggest("wharf ops alert list")
        .into(),
    );
  };
  let Some(patch) = patch else {
    out(j, &before, crate::commands::pretty);
    return Ok(());
  };
  let mut after = before.clone();
  if patch.reset {
    if let Some(reset) =
      reset_values(now, id, service, inherited_mute)
    {
      after = reset;
    } else {
      after["reset"] = json!("恢复默认值");
    }
  }
  if let Some(v) = patch.enabled {
    after["enabled"] = json!(v);
  }
  if let Some(v) = patch.level {
    after["level"] = json!(level_text(v));
  }
  if let Some(v) = patch.threshold {
    after["threshold"] = json!(v);
  }
  if let Some(v) = patch.for_n {
    after["for"] = json!(v);
  }
  if let Some(m) = patch.mute_minutes {
    let proposed = (m > 0).then(|| {
      chrono::Utc::now().timestamp_millis() + i64::from(m) * 60_000
    });
    after["muted_until"] =
      json!(proposed.max(inherited_mute).map(fmt_ms));
  } else if patch.reset {
    after["muted_until"] = json!(inherited_mute.map(fmt_ms));
  }
  if let Some(targets) = &patch.targets {
    after["targets"] = json!(targets);
  }
  crate::preview::show(j, &label, &before, &after)
}

fn reset_values(
  now: &AlertsView,
  id: &str,
  service: Option<&str>,
  inherited_mute: Option<i64>,
) -> Option<serde_json::Value> {
  if let Some(rule) = now.rules.iter().find(|rule| rule.id == id) {
    if service.is_some() {
      return Some(
        json!({"enabled": rule.enabled, "level": level_text(rule.level), "threshold": rule.threshold,
        "for": rule.for_n, "muted_until": inherited_mute.map(fmt_ms)}),
      );
    }
    let defaults = rule.defaults.as_ref()?;
    return Some(
      json!({"enabled": defaults.enabled, "level": level_text(defaults.level),
      "threshold": defaults.threshold, "for": defaults.for_n, "muted_until": null, "targets": []}),
    );
  }
  let level = now
    .notices
    .iter()
    .find(|notice| notice.id == id)?
    .default_level?;
  Some(
    json!({"enabled": true, "level": level_text(level), "muted_until": null, "targets": []}),
  )
}

#[test]
fn alert_reset_preview_uses_rule_default_or_parent() {
  let now: AlertsView = serde_json::from_value(json!({
    "rules":[{"id":"high_cpu","name":"CPU","metric":"cpu","condition":"test","op":">",
      "threshold":95,"for_n":5,"threshold_editable":true,"enabled":false,
      "customized":true,"defaults":{"enabled":true,"threshold":80,"for_n":3,"level":"urgent"}}],
    "notices": [], "firing": [], "history": []
  })).unwrap();
  assert_eq!(
    reset_values(&now, "high_cpu", None, None).unwrap()["threshold"],
    80.0
  );
  assert_eq!(
    reset_values(&now, "high_cpu", Some("app"), None).unwrap()["threshold"],
    95.0
  );
}

fn print_view(v: &AlertsView) {
  let state = |on: bool, muted: Option<i64>| match (on, muted) {
    (false, _) => "关".to_string(),
    (true, Some(t)) => format!("静默到 {}", fmt_ms(t)),
    (true, None) => "开".to_string(),
  };
  println!("告警规则：");
  for r in &v.rules {
    let tgt = if r.targets.is_empty() {
      String::new()
    } else {
      format!("  [对象：{}]", r.targets.join(", "))
    };
    println!(
      "  {:<22} {:<8} {:<7} {}  {}{tgt}",
      r.id,
      state(r.enabled, r.muted_until),
      level_text(r.level),
      r.name,
      r.condition
    );
    for o in v.service_overrides.iter().filter(|o| o.rule == r.id) {
      let mut parts = Vec::new();
      if let Some(en) = o.enabled {
        parts.push(if en { "开".into() } else { "关".into() });
      }
      if let Some(lvl) = o.level {
        parts.push(format!("level={}", level_text(lvl)));
      }
      if let Some(t) = o.threshold {
        parts.push(format!("threshold={t}"));
      }
      if let Some(n) = o.for_n {
        parts.push(format!("for={n}"));
      }
      if let Some(m) = o.muted_until {
        parts.push(format!("静默到 {}", fmt_ms(m)));
      }
      println!("    └ 服务 {:<16} {}", o.service, parts.join("  "));
    }
  }
  if !v.custom_rules.is_empty() {
    println!("自定义规则：");
    for c in &v.custom_rules {
      println!(
        "  {:<22} {:<8} {:<7} 服务 {}  {}",
        c.name,
        state(c.enabled, c.muted_until),
        level_text(c.level),
        c.service,
        c.condition
      );
    }
  }
  println!("事件通知：");
  for n in &v.notices {
    let tgt = if n.targets.is_empty() {
      String::new()
    } else {
      format!("  [对象：{}]", n.targets.join(", "))
    };
    println!(
      "  {:<22} {:<8} {:<7} {}{tgt}",
      n.id,
      state(n.enabled, n.muted_until),
      level_text(n.level),
      n.name
    );
  }
  if !v.builtin_suppressions.is_empty() {
    println!("内置抑制：");
    for s in &v.builtin_suppressions {
      println!(
        "  {:<22} {:<8} {}",
        s.id,
        if s.enabled { "开" } else { "关" },
        s.name
      );
    }
  }
  if !v.suppressions.is_empty() {
    println!("自定义抑制：");
    for s in &v.suppressions {
      println!(
        "  #{:<3} {} -> 忽略 {}",
        s.id,
        fmt_target(&s.source_rule, s.source_subject.as_deref()),
        fmt_target(&s.target_rule, s.target_subject.as_deref()),
      );
    }
  }
  if !v.firing.is_empty() {
    println!("正在触发：");
    for f in &v.firing {
      let ack = f
        .ack
        .as_ref()
        .map(|a| format!("  [{}]", ack_text(a)))
        .unwrap_or_default();
      println!(
        "  {}/{}  {}（{} 起）{ack}",
        f.rule,
        f.subject,
        f.title,
        fmt_ms(f.since)
      );
    }
  }
  if !v.history.is_empty() {
    println!(
      "最近推送（最多 10 条，完整记录见 wharf ops alert history）："
    );
    for h in v.history.iter().take(10) {
      println!("  {}", format_history_line(h));
    }
  }
  println!(
    "告警附带日志：{}",
    if v.include_logs { "开" } else { "关" }
  );
}

fn format_history_line(h: &AlertHistoryView) -> String {
  let subj = h
    .subject
    .as_deref()
    .map(|s| format!(" [{s}]"))
    .unwrap_or_default();
  let state = if h.ok { "恢复" } else { "触发" };
  let skipped = match &h.skipped {
    Some(reason) => format!("  （{reason}）"),
    None => String::new(),
  };
  let extra = h
    .meta
    .as_ref()
    .map(|m| {
      let mut parts = Vec::new();
      if !m.offenders.is_empty() {
        let ips: Vec<&str> =
          m.offenders.iter().take(3).map(|o| o.ip.as_str()).collect();
        parts.push(format!("IP: {}", ips.join(", ")));
      }
      if !m.auto_actions.is_empty() {
        parts.push(format!("自动处置 {} 项", m.auto_actions.len()));
      }
      if parts.is_empty() {
        String::new()
      } else {
        format!("  [{}]", parts.join("；"))
      }
    })
    .unwrap_or_default();
  format!(
    "{}  {:<18} {state}{subj}  {}{extra}{skipped}",
    fmt_ms(h.at),
    h.source,
    h.title
  )
}

fn print_test_result(r: &AlertTestResult) {
  let subj = r
    .subject
    .as_deref()
    .map(|s| format!(" / {s}"))
    .unwrap_or_default();
  println!("告警试跑（{}）：{}{subj}", r.mode, r.rule);
  println!("条件：{}", r.condition);
  println!(
    "窗口：{} ～ {}",
    fmt_ms(r.window_start),
    fmt_ms(r.window_end)
  );
  if !r.replayable {
    println!(
      "回放：不支持（{}）",
      r.reason.as_deref().unwrap_or("无历史数据")
    );
  } else {
    println!(
      "采样：{} 条  触发：{} 次  其中被抑制：{} 次",
      r.sampled_points, r.fire_count, r.suppressed_count
    );
    if r.events.is_empty() {
      println!("事件：（窗口内无触发记录）");
    } else {
      println!("事件：");
      for ev in &r.events {
        let val = ev
          .value
          .map(|v| format!("  值={v:.2}"))
          .unwrap_or_default();
        let supp = ev
          .suppressed_by
          .as_deref()
          .map(|s| format!("  [被抑制：{s}]"))
          .unwrap_or_default();
        let sample = ev
          .sample
          .as_deref()
          .map(|s| format!("  | {s}"))
          .unwrap_or_default();
        println!(
          "  {}  {:<7} {}{val}{supp}{sample}",
          fmt_ms(ev.at),
          ev.kind,
          ev.subject
        );
      }
    }
  }
  if let Some(check) = &r.suppression_check {
    if check.suppressed {
      let via = check
        .matched_suppression
        .as_deref()
        .map(|s| format!("（{s}）"))
        .unwrap_or_default();
      println!(
        "抑制判定：会被抑制{via}，原因：{}",
        check.suppressed_by.as_deref().unwrap_or("-")
      );
    } else {
      println!("抑制判定：不会被抑制");
    }
  }
  for w in &r.warnings {
    println!("提示：{w}");
  }
}

pub async fn run(
  c: &Client,
  cmd: AlertCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    AlertCmd::Firing => {
      let v: AlertsView = c.get("/api/alerts").await?;
      out(j, &v.firing, |firing| {
        if firing.is_empty() {
          println!("现在没有正在触发的告警");
          return;
        }
        for f in firing {
          let ack = f
            .ack
            .as_ref()
            .map(ack_text)
            .unwrap_or_else(|| "未确认".into());
          println!(
            "{:<22} {:<20} {}（{} 起）  {ack}",
            f.rule,
            f.subject,
            f.title,
            fmt_ms(f.since)
          );
        }
      });
      return Ok(());
    }
    AlertCmd::Ack {
      rule,
      subject,
      note,
    } => {
      let v: AlertsView = c
        .post(
          "/api/alerts/ack",
          &AlertAckRequest {
            rule: rule.clone(),
            subject: subject.clone(),
            note,
          },
        )
        .await?;
      out(j, &v, |_| {
        println!("已确认告警 {rule} / {subject}");
      });
      return Ok(());
    }
    AlertCmd::Unack { rule, subject } => {
      let v: AlertsView = c
        .post(
          "/api/alerts/unack",
          &AlertUnackRequest {
            rule: rule.clone(),
            subject: subject.clone(),
          },
        )
        .await?;
      out(j, &v, |_| {
        println!("已取消确认 {rule} / {subject}");
      });
      return Ok(());
    }
    AlertCmd::Digest { preview: _ } => {
      let d: AlertDigestPreview = c.get("/api/alerts/digest").await?;
      out(j, &d, |d| match (&d.title, &d.body) {
        (Some(title), Some(body)) => {
          println!("{title}\n\n{body}");
        }
        _ => println!("当前没有待汇总的内容"),
      });
      return Ok(());
    }
    AlertCmd::Suppress(sub) => {
      match sub {
        SuppressCmd::List => {
          let list: Vec<AlertSuppressionView> =
            c.get("/api/alerts/suppress").await?;
          out(j, &list, |list| {
            if list.is_empty() {
              println!("没有自定义抑制规则");
              return;
            }
            for s in list {
              println!(
                "#{:<3} {} -> 忽略 {}",
                s.id,
                fmt_target(
                  &s.source_rule,
                  s.source_subject.as_deref()
                ),
                fmt_target(
                  &s.target_rule,
                  s.target_subject.as_deref()
                ),
              );
            }
          });
        }
        SuppressCmd::Add { source, ignore } => {
          let (source_rule, source_subject) =
            parse_rule_subject(&source)?;
          let (target_rule, target_subject) =
            parse_rule_subject(&ignore)?;
          let row: AlertSuppressionView = c
            .post(
              "/api/alerts/suppress",
              &AlertSuppressionRequest {
                source_rule,
                source_subject,
                target_rule,
                target_subject,
              },
            )
            .await?;
          out(j, &row, |s| {
            println!(
              "已添加抑制规则 #{}：{} -> 忽略 {}",
              s.id,
              fmt_target(&s.source_rule, s.source_subject.as_deref()),
              fmt_target(&s.target_rule, s.target_subject.as_deref()),
            );
          });
        }
        SuppressCmd::Rm { id } => {
          let v: AlertsView =
            c.delete(&format!("/api/alerts/suppress/{id}")).await?;
          out(j, &v, |_| {
            println!("已删除抑制规则 #{id}");
          });
        }
      }
      return Ok(());
    }
    AlertCmd::List => {
      let v: AlertsView = c.get("/api/alerts").await?;
      out(j, &v, print_view);
      return Ok(());
    }
    AlertCmd::Options { include_logs } => {
      let Some(include_logs) = include_logs else {
        let alerts: AlertsView = c.get("/api/alerts").await?;
        out(
          j,
          &AlertOptions {
            include_logs: alerts.include_logs,
          },
          crate::commands::pretty,
        );
        return Ok(());
      };
      let v: AlertsView = c
        .put(
          "/api/alerts/options",
          &AlertOptions {
            include_logs: include_logs == "on",
          },
        )
        .await?;
      out(j, &v, print_view);
      return Ok(());
    }
    AlertCmd::Set {
      id,
      service,
      on,
      off,
      threshold,
      for_n,
      level,
      mute,
      unset_mute,
      target,
      clear_targets,
      reset,
      dry_run,
    } => {
      let targets_patch = if clear_targets {
        Some(Vec::new())
      } else if !target.is_empty() {
        Some(target)
      } else {
        None
      };
      if !on
        && !off
        && threshold.is_none()
        && for_n.is_none()
        && level.is_none()
        && mute.is_none()
        && !unset_mute
        && targets_patch.is_none()
        && !reset
      {
        if dry_run {
          return Err(
            ApiError::invalid("--dry-run 需要指定修改项").into(),
          );
        }
        let now: AlertsView = c.get("/api/alerts").await?;
        return preview(&now, &id, service.as_deref(), None, j);
      }
      let level = level.map(|l| match l.as_str() {
        "digest" => AlertLevel::Digest,
        _ => AlertLevel::Urgent,
      });
      let patch = AlertPatch {
        enabled: (on || off).then_some(on),
        threshold,
        for_n,
        level,
        mute_minutes: mute.or(unset_mute.then_some(0)),
        targets: targets_patch,
        reset,
      };
      if dry_run {
        let now: AlertsView = c.get("/api/alerts").await?;
        return preview(
          &now,
          &id,
          service.as_deref(),
          Some(&patch),
          j,
        );
      }
      let path = match &service {
        Some(svc) => {
          format!("/api/alerts/{}/services/{}", seg(&id), seg(svc))
        }
        None => format!("/api/alerts/{}", seg(&id)),
      };
      let v: AlertsView = c.put(&path, &patch).await?;
      out(j, &v, print_view);
    }
    AlertCmd::Add {
      name,
      service,
      metric,
      op,
      threshold,
      for_n,
      level,
    } => {
      let level = match level.as_str() {
        "digest" => AlertLevel::Digest,
        _ => AlertLevel::Urgent,
      };
      let row: CustomAlertRuleView = c
        .post(
          "/api/alerts/custom",
          &CustomAlertRuleRequest {
            name,
            service,
            metric,
            op,
            threshold,
            for_n,
            level,
          },
        )
        .await?;
      out(j, &row, |r| {
        println!(
          "已添加自定义规则 {}（服务 {}，{}，{}）",
          r.name,
          r.service,
          level_text(r.level),
          r.condition
        );
      });
    }
    AlertCmd::History {
      subject,
      rule,
      q,
      skipped,
      sent,
      firing_only,
      ok,
      since,
      until,
      limit,
    } => {
      let mut qs = vec![format!("limit={limit}")];
      if let Some(s) = subject {
        qs.push(format!("subject={}", seg(&s)));
      }
      if let Some(r) = rule {
        qs.push(format!("rule={}", seg(&r)));
      }
      if let Some(kw) = q {
        qs.push(format!("q={}", seg(&kw)));
      }
      if skipped {
        qs.push("skipped=true".into());
      } else if sent {
        qs.push("skipped=false".into());
      }
      if ok {
        qs.push("ok=true".into());
      } else if firing_only {
        qs.push("ok=false".into());
      }
      if let Some(s) = since {
        qs.push(format!("since={}", seg(&s)));
      }
      if let Some(u) = until {
        qs.push(format!("until={}", seg(&u)));
      }
      let rows: Vec<AlertHistoryView> = c
        .get(&format!("/api/alerts/history?{}", qs.join("&")))
        .await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有匹配的告警推送记录");
          return;
        }
        for h in rows {
          println!("{}", format_history_line(h));
        }
      });
    }
    AlertCmd::Test {
      rule,
      subject,
      metric,
      op,
      threshold,
      for_n,
      pattern,
      regex,
      window_mins,
      min_count,
      container,
      since,
      until,
      assume_firing,
      suppress,
      ignore,
    } => {
      let res: AlertTestResult = c
        .post(
          "/api/alerts/test",
          &AlertTestRequest {
            rule,
            subject,
            metric,
            op,
            threshold,
            for_n,
            pattern,
            regex,
            window_mins,
            min_count,
            container,
            since,
            until,
            assume_firing,
            test_suppress_source: suppress,
            test_suppress_target: ignore,
          },
        )
        .await?;
      out(j, &res, print_test_result);
    }
    AlertCmd::Rm { name } => {
      let v: AlertsView = c
        .delete(&format!("/api/alerts/custom/{}", seg(&name)))
        .await?;
      out(j, &v, |_| {
        println!("已删除自定义规则 {name}");
      });
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn alert_history_line_includes_subject_and_skipped_reason() {
    let line = format_history_line(&AlertHistoryView {
      id: 1,
      at: 1_700_000_000_000,
      source: "http_5xx".into(),
      subject: Some("web".into()),
      title: "服务 web 的 5xx 变多".into(),
      body: String::new(),
      ok: false,
      skipped: Some("被抑制：服务器离线".into()),
      meta: None,
    });
    assert!(line.contains("[web]"));
    assert!(line.contains("触发"));
    assert!(line.contains("被抑制：服务器离线"));
  }

  #[test]
  fn cli_parses_alert_history_test_notify_and_webhook_commands() {
    let app = crate::command_paths::app();
    for argv in [
      &[
        "wharf",
        "ops",
        "alert",
        "history",
        "--subject",
        "web",
        "--limit",
        "20",
      ][..],
      &[
        "wharf",
        "ops",
        "alert",
        "test",
        "--rule",
        "host_cpu_high",
        "--threshold",
        "80",
        "--assume-firing",
        "server_offline:s1",
      ][..],
      &["wharf", "ops", "notify", "test", "--channel", "webhook"][..],
      &["wharf", "ops", "notify", "list"][..],
      &["wharf", "ops", "webhook", "test", "--dry-run"][..],
      &["wharf", "webhook", "test", "--dry-run"][..],
    ] {
      assert!(
        crate::command_paths::parse(&app, argv).is_ok(),
        "{argv:?}"
      );
    }
  }
}
