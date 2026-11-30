use chrono::Local;
use clap::{Args, Subcommand};
use wharf_api_types::view::{
  EventListResponse, EventWebhookUpsertRequest, EventWebhookView,
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

#[derive(Args)]
#[command(
  long_about = "按游标补拉控制面结构化事件（部署、告警、到期、定时任务），或管理事件出站 Webhook 订阅。"
)]
pub struct EventsArgs {
  /// 只返回该游标之后的事件（上一次调用返回的 next_cursor）。
  #[arg(long, default_value_t = 0)]
  pub since: u64,
  /// 按事件类型筛选（支持精确名或前缀通配，如 deploy.*、alert.firing）。
  #[arg(long)]
  pub kind: Option<String>,
  /// 按对象名筛选（服务名、域名、任务名等）。
  #[arg(long)]
  pub subject: Option<String>,
  /// 最多返回条数（1-200，默认 50）。
  #[arg(long)]
  pub limit: Option<u32>,
  #[command(subcommand)]
  pub cmd: Option<EventsCmd>,
}

#[derive(Subcommand)]
pub enum EventsCmd {
  /// 管理事件出站 Webhook 订阅。
  #[command(subcommand)]
  Webhook(EventWebhookCmd),
}

#[derive(Subcommand)]
pub enum EventWebhookCmd {
  /// 列出全部事件出站 Webhook 订阅。
  List,
  /// 新增或更新事件出站 Webhook 订阅。
  Set {
    /// 订阅名（字母、数字、连字符或下划线）。
    name: String,
    /// 接收事件的 HTTP(S) Webhook 地址。
    #[arg(long)]
    url: String,
    /// HMAC-SHA256 签名密钥（加密存入控制面 secrets 表）。
    #[arg(long, conflicts_with = "clear_secret")]
    secret: Option<String>,
    /// 清除已有签名密钥。
    #[arg(long)]
    clear_secret: bool,
    /// 订阅的事件类型（可重复或逗号分隔，留空或 * 表示全部事件）。
    #[arg(long = "kind")]
    kinds: Vec<String>,
    /// 暂停该订阅（不主动投递新事件）。
    #[arg(long)]
    disabled: bool,
  },
  /// 删除事件出站 Webhook 订阅（连同签名密钥与待投递队列一并清理）。
  Rm { name: String },
}

pub async fn run(
  c: &Client,
  args: EventsArgs,
  json: bool,
) -> CliResult<()> {
  if let Some(EventsCmd::Webhook(sub)) = args.cmd {
    return run_webhook(c, sub, json).await;
  }
  let mut path = format!("/api/events?since={}", args.since);
  if let Some(k) = &args.kind {
    path.push_str(&format!("&kind={}", seg(k)));
  }
  if let Some(s) = &args.subject {
    path.push_str(&format!("&subject={}", seg(s)));
  }
  if let Some(n) = args.limit {
    path.push_str(&format!("&limit={n}"));
  }
  let resp: EventListResponse = c.get(&path).await?;
  out(json, &resp, print_events);
  Ok(())
}

async fn run_webhook(
  c: &Client,
  cmd: EventWebhookCmd,
  json: bool,
) -> CliResult<()> {
  match cmd {
    EventWebhookCmd::List => {
      let rows: Vec<EventWebhookView> =
        c.get("/api/events/webhooks").await?;
      out(json, &rows, |rows| print_webhooks(rows));
    }
    EventWebhookCmd::Set {
      name,
      url,
      secret,
      clear_secret,
      kinds,
      disabled,
    } => {
      let req = EventWebhookUpsertRequest {
        name,
        url,
        secret,
        clear_secret,
        kinds,
        enabled: Some(!disabled),
      };
      let view: EventWebhookView =
        c.post("/api/events/webhooks", &req).await?;
      out(json, &view, print_webhook_one);
    }
    EventWebhookCmd::Rm { name } => {
      let v: serde_json::Value = c
        .delete(&format!("/api/events/webhooks/{}", seg(&name)))
        .await?;
      out(json, &v, |_| println!("已删除事件订阅 {name}"));
    }
  }
  Ok(())
}

fn print_events(resp: &EventListResponse) {
  if resp.events.is_empty() {
    println!(
      "没有新事件（next_cursor={}，latest_cursor={}）",
      resp.next_cursor, resp.latest_cursor
    );
    return;
  }
  for ev in &resp.events {
    let at = ev.at.with_timezone(&Local).format("%m-%d %H:%M:%S");
    let subject = if ev.subject.is_empty() {
      "-"
    } else {
      ev.subject.as_str()
    };
    println!(
      "#{}  {at}  [{}]  {}  {}  {}",
      ev.id, ev.severity, ev.kind, subject, ev.title
    );
    if !ev.summary.is_empty() {
      println!("    {}", ev.summary.replace('\n', " "));
    }
  }
  let more = if resp.has_more {
    "（还有更多）"
  } else {
    ""
  };
  println!(
    "游标：next_cursor={}  latest_cursor={}{more}",
    resp.next_cursor, resp.latest_cursor
  );
}

fn print_webhooks(rows: &[EventWebhookView]) {
  if rows.is_empty() {
    println!("暂无事件出站 Webhook 订阅");
    return;
  }
  for w in rows {
    print_webhook_one(w);
  }
}

fn print_webhook_one(w: &EventWebhookView) {
  let state = if w.enabled { "启用" } else { "暂停" };
  let sign = if w.signed { "已签名" } else { "未签名" };
  let kinds = if w.kinds.is_empty() {
    "*".to_string()
  } else {
    w.kinds.join(",")
  };
  println!(
    "{}  [{state} / {sign}]  {}  类型={kinds}  游标={}  待发={}",
    w.name, w.url, w.last_cursor, w.pending_deliveries
  );
  if let Some(err) = &w.last_error {
    println!("    最近失败：{err}");
  }
}
