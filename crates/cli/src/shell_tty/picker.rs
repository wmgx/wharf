//! 选择器只产生连接目标，终端和分屏仍由 shell_tty 打开。
use std::{
  cmp::Reverse,
  collections::BTreeMap,
  io::{self, Write},
  time::SystemTime,
};

use crossterm::{
  cursor::{Hide, Show},
  event::{
    Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
  },
  execute,
  terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures_util::{
  StreamExt,
  stream::{self, BoxStream},
};
use serde::de::DeserializeOwned;
use tokio::time::{self, Duration};
use unicode_width::UnicodeWidthChar;
use wharf_api_types::{
  ApiError,
  agent::HostSession,
  knowledge::{BriefServer, BriefView},
  resources::{UsageKind, UsageRow},
  session::validate_session,
  view::{Actual, ServerView, ServiceView},
};

use super::{
  Args, CONNECT_TIMEOUT, Choice, CliError, CliResult, Client,
  History, history, seg, service_key, size,
};

pub(super) fn clean(text: &str) -> String {
  text.chars().filter(|c| !c.is_control()).collect()
}

fn ago(last: Option<SystemTime>) -> String {
  let Some(elapsed) = last.and_then(|t| t.elapsed().ok()) else {
    return "—".into();
  };
  match elapsed.as_secs() {
    0..60 => "刚刚".into(),
    t @ 60..3600 => format!("{}分前", t / 60),
    t @ 3600..86400 => format!("{}时前", t / 3600),
    t => format!("{}天前", t / 86400),
  }
}

struct Screen;

impl Drop for Screen {
  fn drop(&mut self) {
    let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
    let _ = terminal::disable_raw_mode();
  }
}

fn terminal_error(e: io::Error) -> CliError {
  ApiError::invalid(format!("选择界面不可用：{e}"))
    .with_hint("请检查本机终端，或用 wharf shell <名字> 直接连接")
    .into()
}

// 每条数据流独立刷新，慢请求未完成时不叠加。收起会话或退出直接丢弃请求。
fn poll<T: DeserializeOwned + Send + 'static>(
  c: &Client,
  path: String,
) -> BoxStream<'_, CliResult<T>> {
  let mut ticks = time::interval(Duration::from_secs(5));
  ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
  stream::unfold((ticks, path), move |(mut ticks, path)| async move {
    ticks.tick().await;
    Some((c.get_timeout(&path, CONNECT_TIMEOUT).await, (ticks, path)))
  })
  .boxed()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
  Server,
  Service(String, Option<String>),
  Session(i64),
  New,
}

struct Row {
  kind: Kind,
  name: String,
  online: Option<bool>,
  last: Option<SystemTime>,
}

impl Row {
  fn label(&self) -> String {
    match &self.kind {
      Kind::Service(_, Some(part)) => format!("{}/{part}", self.name),
      _ => self.name.clone(),
    }
  }
}

struct Picker<'a> {
  client: &'a Client,
  single: bool,
  sync: bool,
  history: History,
  servers: Vec<Row>,
  services: Vec<Row>,
  metrics: Vec<BriefServer>,
  usage: Vec<UsageRow>,
  expanded: Option<String>,
  sessions: Vec<Row>,
  updates: BoxStream<'a, CliResult<Vec<HostSession>>>,
  loading: bool,
  deleting: bool,
  checked: Vec<String>,
  cursor: usize,
  scroll: usize,
  filter: String,
  editing: Option<String>,
  confirm: bool,
  hint: &'static str,
}

impl<'a> Picker<'a> {
  fn new(
    client: &'a Client,
    single: bool,
    sync: bool,
    history: History,
  ) -> Self {
    Self {
      client,
      single,
      sync,
      history,
      servers: vec![],
      services: vec![],
      metrics: vec![],
      usage: vec![],
      expanded: None,
      sessions: vec![],
      updates: stream::pending().boxed(),
      loading: false,
      deleting: false,
      checked: vec![],
      cursor: 0,
      scroll: 0,
      filter: String::new(),
      editing: None,
      confirm: false,
      hint: "",
    }
  }

  fn set_servers(&mut self, servers: Vec<ServerView>) {
    self.servers = servers
      .into_iter()
      .map(|s| Row {
        last: self.history.get(&s.name).copied(),
        kind: Kind::Server,
        name: s.name,
        online: Some(s.online),
      })
      .collect();
    self.servers.sort_by_key(|r| Reverse(r.last));
    let online = |name: &String| {
      self
        .servers
        .iter()
        .any(|r| &r.name == name && r.online == Some(true))
    };
    let before = self.checked.len();
    self.checked.retain(online);
    if before != self.checked.len() {
      self.hint = "有服务器离线，已取消其勾选";
    }
    if self.expanded.as_ref().is_some_and(|s| !online(s)) {
      self.collapse();
    }
  }

  fn set_services(&mut self, services: Vec<ServiceView>) {
    self.services.clear();
    for s in services {
      // 终端接口按 Compose 组件寻址，和 agent 一样排除外来的容器。
      let mut parts = BTreeMap::new();
      for c in s.containers.iter().filter(|c| !c.foreign) {
        *parts.entry(c.service.as_str()).or_insert(false) |=
          c.is_running();
      }
      let actual = s.status.as_ref().map(|st| st.actual);
      let unknown = parts.is_empty()
        && matches!(actual, None | Some(Actual::Unknown));
      if parts.is_empty() {
        parts.insert("", actual == Some(Actual::Running));
      }
      let multi = parts.len() > 1;
      for (part, running) in parts {
        let component =
          (multi && !part.is_empty()).then(|| part.to_string());
        let key = service_key(&s.name, component.as_deref());
        self.services.push(Row {
          kind: Kind::Service(s.spec.server.clone(), component),
          name: s.name.clone(),
          online: (!unknown).then_some(running),
          last: self.history.get(&key).copied(),
        });
      }
    }
    self.services.sort_by_key(|r| Reverse(r.last));
  }

  // 容器现状来自缓存。宿主机已离线时，不能用旧的 running 状态放行。
  fn online(&self, row: &Row) -> Option<bool> {
    if let Kind::Service(server, _) = &row.kind
      && !self
        .servers
        .iter()
        .any(|r| r.name == *server && r.online == Some(true))
    {
      return Some(false);
    }
    row.online
  }

  fn rows(&self) -> Vec<&Row> {
    let filter = self.filter.to_lowercase();
    let mut rows = vec![];
    for row in self.servers.iter().chain(&self.services) {
      if !row.label().to_lowercase().contains(&filter) {
        continue;
      }
      rows.push(row);
      if row.kind == Kind::Server
        && self.expanded.as_ref() == Some(&row.name)
      {
        rows.extend(&self.sessions);
      }
    }
    rows
  }

  fn collapse(&mut self) {
    self.expanded = None;
    self.sessions.clear();
    self.updates = stream::pending().boxed();
    self.loading = false;
    self.deleting = false;
    self.editing = None;
    self.confirm = false;
  }

  fn expand(&mut self, server: String, end: Option<String>) {
    self.collapse();
    self.loading = true;
    let path = format!("/api/servers/{}/sessions", seg(&server));
    self.expanded = Some(server);
    let updates = poll(self.client, path.clone());
    if let Some(session) = end {
      self.deleting = true;
      let client = self.client;
      let request = stream::once(async move {
        let url = format!("{path}/{}", seg(&session));
        time::timeout(CONNECT_TIMEOUT, client.delete::<()>(&url))
          .await
          .map_err(|_| ApiError::invalid("结束会话超时"))??;
        Ok(vec![])
      });
      self.updates = request.chain(updates).boxed();
    } else {
      self.updates = updates;
    }
  }

  fn set_sessions(&mut self, result: CliResult<Vec<HostSession>>) {
    if std::mem::take(&mut self.deleting) {
      if result.is_err() {
        self.hint = "结束结果未知，请核对刷新后的会话列表";
      }
      return;
    }
    self.loading = false;
    self.sessions.clear();
    match result {
      Ok(list) => self.sessions.extend(
        list
          .into_iter()
          .filter(|s| validate_session(&s.name).is_ok())
          .map(|s| Row {
            kind: Kind::Session(s.created),
            name: s.name,
            online: Some(true),
            last: None,
          }),
      ),
      Err(_) => {
        self.hint = "会话读取失败，请检查权限或按 → 重试";
        return;
      }
    }
    self.sessions.push(Row {
      kind: Kind::New,
      name: "新建会话".into(),
      online: Some(true),
      last: None,
    });
  }

  fn key(&mut self, key: KeyEvent) -> CliResult<Option<Choice>> {
    use KeyCode::*;
    if key.kind == KeyEventKind::Release {
      return Ok(None);
    }
    if key.modifiers.contains(KeyModifiers::CONTROL)
      && key.code == Char('c')
    {
      return Err(CliError::Exit(130));
    }
    if key
      .modifiers
      .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
    {
      return Ok(None);
    }
    self.hint = "";
    if let Some(input) = &mut self.editing {
      match key.code {
        Esc => self.editing = None,
        Backspace => {
          input.pop();
        }
        Enter if !input.is_empty() => {
          if input.starts_with("ai-")
            || validate_session(input).is_err()
          {
            self.hint = "新会话名不能以 - 或 ai- 开头";
          } else if self.sessions.iter().any(|s| s.name == *input) {
            self.hint = "会话已存在，请换名或按 Esc 返回接入";
          } else if let Some(server) = &self.expanded {
            return Ok(Some(Choice::Servers(
              vec![server.clone()],
              Some(input.clone()),
            )));
          }
        }
        Char(c)
          if input.len() < 64
            && (c.is_ascii_alphanumeric()
              || matches!(c, '_' | '-')) =>
        {
          input.push(c)
        }
        _ => self.hint = "名字限 1～64 个英文字母、数字、_ 或 -",
      }
      return Ok(None);
    }
    let confirm = std::mem::take(&mut self.confirm);
    let rows = self.rows();
    let current = rows.get(self.cursor).copied();
    let count = rows.len();
    let server_index = |name: &str| {
      rows
        .iter()
        .filter(|r| r.kind == Kind::Server)
        .position(|r| r.name == name)
        .unwrap_or(0)
    };
    match key.code {
      Esc if confirm => {}
      Esc if self.filter.is_empty() => return Err(CliError::Exit(0)),
      Esc | Backspace => {
        if key.code == Esc {
          self.filter.clear();
        } else {
          self.filter.pop();
        }
        self.cursor = 0;
      }
      Up => self.cursor = self.cursor.saturating_sub(1),
      Down => {
        self.cursor = (self.cursor + 1).min(count.saturating_sub(1))
      }
      Left => {
        if let Some(host) = &self.expanded {
          self.cursor = server_index(host);
          self.collapse();
        }
      }
      Enter if !self.checked.is_empty() || self.sync => {
        if self.sync && self.checked.len() < 2 {
          self.hint = "同步分屏请勾选 2～6 台服务器";
        } else {
          return Ok(Some(Choice::Servers(
            self.checked.clone(),
            None,
          )));
        }
      }
      Char('d')
        if self.filter.is_empty()
          && current
            .is_some_and(|r| matches!(r.kind, Kind::Session(_))) =>
      {
        if confirm && key.kind == KeyEventKind::Press {
          let name = current.unwrap().name.clone();
          let host = self.expanded.clone().unwrap();
          self.cursor = server_index(&host);
          self.expand(host, Some(name));
        } else {
          self.confirm = true;
        }
      }
      Char(c) if c != ' ' && !c.is_control() => {
        self.filter.push(c);
        self.cursor = 0;
      }
      Char(' ') | Right | Enter => {
        let Some(row) = current else { return Ok(None) };
        if self.online(row) != Some(true) {
          self.hint = "当前不可连接，请选择在线目标";
        } else if key.code == Char(' ') {
          if self.single || row.kind != Kind::Server {
            self.hint = "只能在多选模式下勾选服务器";
          } else if let Some(i) =
            self.checked.iter().position(|s| s == &row.name)
          {
            self.checked.remove(i);
          } else if self.checked.len() >= 6 {
            self.hint = "最多勾选 6 台服务器";
          } else {
            let name = row.name.clone();
            self.cursor = server_index(&name);
            self.collapse();
            self.checked.push(name);
          }
        } else if key.code == Right {
          if row.kind == Kind::Server
            && !self.single
            && !self.sync
            && self.checked.is_empty()
          {
            let name = row.name.clone();
            self.cursor = server_index(&name);
            self.expand(name, None);
          } else {
            self.hint = "请在单台服务器上展开会话";
          }
        } else {
          let name = row.name.clone();
          return Ok(match &row.kind {
            Kind::Server => Some(Choice::Servers(vec![name], None)),
            Kind::Service(_, part) => {
              Some(Choice::Service(name, part.clone()))
            }
            Kind::Session(_) => Some(Choice::Servers(
              vec![self.expanded.clone().unwrap()],
              Some(name),
            )),
            Kind::New => {
              self.editing = Some(String::new());
              None
            }
          });
        }
      }
      _ => {}
    }
    Ok(None)
  }

  fn stats(&self, row: &Row) -> Option<[String; 3]> {
    let missing = || "—".to_string();
    let pct =
      |v: Option<f64>| v.map_or_else(missing, |v| format!("{v:.1}%"));
    match &row.kind {
      Kind::Server => {
        let m = self
          .metrics
          .iter()
          .find(|m| m.name == row.name && m.online)?;
        Some([
          pct(m.cpu_pct.map(f64::from)),
          pct(m.mem_pct.map(f64::from)),
          m.disk_free_gb.map_or_else(missing, |v| format!("{v:.1}G")),
        ])
      }
      // top 只提供服务总量，不能把它当成单个组件的用量。
      Kind::Service(server, None) => {
        let m = self.usage.iter().find(|m| {
          m.kind == UsageKind::Service
            && m.name == row.name
            && m.server == *server
        })?;
        let bytes = |b| {
          crate::files::format_size(b, &["B", "K", "M", "G", "T"])
        };
        Some([
          pct(m.cpu),
          m.mem.map_or_else(missing, bytes),
          missing(),
        ])
      }
      _ => None,
    }
  }

  fn draw(&mut self) -> io::Result<()> {
    let (w, h) = size();
    let width = usize::from(w);
    let height = usize::from(h).saturating_sub(4);
    self.scroll = self
      .scroll
      .min(self.cursor)
      .max((self.cursor + 1).saturating_sub(height));
    let color = std::env::var_os("NO_COLOR").is_none();
    let rows = self.rows();
    let mut out = String::from("\x1b[H");
    let mut line = |text: &str, style: &str| {
      if color {
        out.push_str(style);
      }
      out.push_str(&fit(text, width.saturating_sub(1)));
      if color {
        out.push_str("\x1b[0m");
      }
      out.push_str("\x1b[K\r\n");
    };
    let current = rows
      .get(self.cursor)
      .map(|r| clean(&r.label()))
      .unwrap_or_default();
    line(
      &format!(
        "Wharf   筛选 {}_   已选 {}/6   {current}",
        self.filter,
        self.checked.len()
      ),
      "\x1b[1;36m",
    );
    let columns = |[name, state, cpu, mem, disk, last]: [&str; 6]| {
      format!(
        "{}{}{}{}{}{}",
        fit(name, width.saturating_sub(41)),
        fit(state, 6),
        fit(cpu, 8),
        fit(mem, 8),
        fit(disk, 9),
        last
      )
    };
    let titles =
      ["名称", "状态", "CPU", "内存", "磁盘余", "上次使用"];
    line(&columns(titles), "\x1b[1m");
    let empty = if rows.is_empty() {
      "  暂无匹配"
    } else {
      ""
    };
    for i in self.scroll..self.scroll + height {
      let Some(row) = rows.get(i) else {
        line(if i == 0 { empty } else { "" }, "");
        continue;
      };
      let selected = self.cursor == i;
      let mark = if selected { "> " } else { "  " };
      let label = clean(&row.label());
      let online = self.online(row);
      let text = match row.kind {
        Kind::Session(_) | Kind::New => {
          format!("{mark}    └ {label}")
        }
        _ => {
          let kind = match row.kind {
            Kind::Service(..) => "服务",
            _ if self.checked.contains(&row.name) => "[x] ",
            _ if self.expanded.as_ref() == Some(&row.name) => "[-] ",
            _ => "[ ] ",
          };
          let state = match online {
            Some(true) => "在线",
            Some(false) => "离线",
            None => "—",
          };
          let stats = if online == Some(true) {
            self.stats(row)
          } else {
            None
          };
          let [cpu, mem, disk] = stats
            .unwrap_or_else(|| ["—".into(), "—".into(), "—".into()]);
          columns([
            &format!("{mark}{kind} {label}"),
            state,
            &cpu,
            &mem,
            &disk,
            &ago(row.last),
          ])
        }
      };
      line(
        &text,
        if online != Some(true) {
          "\x1b[90m"
        } else if selected {
          "\x1b[7m"
        } else {
          ""
        },
      );
    }
    let help = if !self.hint.is_empty() {
      self.hint.into()
    } else if self.confirm {
      format!("再按 d 结束 {current}，Esc 取消")
    } else if let Some(name) = &self.editing {
      format!("新会话 {name}_  回车创建  Esc 取消")
    } else if self.loading {
      format!(
        "{} {}…  ← 取消",
        clean(self.expanded.as_deref().unwrap_or_default()),
        if self.deleting {
          "结束中"
        } else {
          "加载中"
        }
      )
    } else if self.single {
      "回车选择服务器".into()
    } else if self.sync {
      "空格勾选服务器  回车同步分屏".into()
    } else if self.filter.is_empty() {
      "→ 展开  ← 收起  空格勾选  d 结束会话".into()
    } else {
      "→ 展开  ← 收起  空格勾选  Esc 清除筛选".into()
    };
    line(&help, "\x1b[33m");
    out.push_str(&fit(
      "↑↓ 选择  输入筛选  回车进入  Esc 返回  Ctrl-C 退出",
      width.saturating_sub(1),
    ));
    out.push_str("\x1b[J");
    let mut stdout = io::stdout().lock();
    stdout.write_all(out.as_bytes())?;
    stdout.flush()
  }
}

fn fit(text: &str, width: usize) -> String {
  let mut used = 0;
  let mut s = String::new();
  for ch in text.chars() {
    let n = ch.width().unwrap_or(0);
    if used + n > width {
      break;
    }
    used += n;
    s.push(ch);
  }
  s.push_str(&" ".repeat(width - used));
  s
}

pub(super) async fn pick(
  c: &Client,
  args: &Args,
) -> CliResult<Choice> {
  terminal::enable_raw_mode().map_err(terminal_error)?;
  let _screen = Screen;
  execute!(io::stdout(), EnterAlternateScreen, Hide)
    .map_err(terminal_error)?;
  let mut keys = EventStream::new();
  let mut servers = poll(c, "/api/servers".into());
  let mut services = poll(c, "/api/services?brief=1".into());
  let mut metrics =
    poll::<BriefView>(c, "/api/brief?runs=1&issues=1".into());
  let mut usage = poll::<Vec<UsageRow>>(c, "/api/metrics/top".into());
  let single = args.browser || args.session.is_some();
  let mut p = Picker::new(c, single, args.sync, history());
  p.hint = "加载中…";
  let mut ready = false;
  loop {
    p.draw().map_err(terminal_error)?;
    let focus = p
      .rows()
      .get(p.cursor)
      .map(|r| (r.kind.clone(), r.name.clone()));
    tokio::select! {
      event = keys.next() => {
        let event = event.ok_or(CliError::Exit(130))?.map_err(terminal_error)?;
        if let Event::Key(key) = event && let Some(choice) = p.key(key)? {
          return Ok(choice);
        }
        continue;
      }
      Some(result) = servers.next() => {
        match result {
          Ok(list) => {
            if !ready { p.hint = ""; }
            ready = true;
            p.set_servers(list);
          }
          Err(e) if !ready => return Err(e),
          Err(_) => p.hint = "服务器刷新失败，稍后自动重试",
        }
      }
      Some(result) = services.next(), if ready && !p.single && !args.sync => match result {
        Ok(list) => p.set_services(list),
        Err(_) => p.hint = "容器刷新失败，稍后自动重试",
      },
      Some(result) = metrics.next() => p.metrics = result.map(|s| s.servers).unwrap_or_default(),
      Some(result) = usage.next(), if !p.single && !args.sync => p.usage = result.unwrap_or_default(),
      Some(result) = p.updates.next() => p.set_sessions(result),
    }
    if let Some((kind, name)) = focus {
      let rows = p.rows();
      if let Some(i) =
        rows.iter().position(|r| r.kind == kind && r.name == name)
      {
        p.cursor = i;
      } else {
        p.cursor = p.cursor.min(rows.len().saturating_sub(1));
        p.confirm = false;
        p.editing = None;
      }
    }
  }
}

#[tokio::test]
async fn picks_host_session_panes_and_service_by_keyboard() {
  use KeyCode::*;
  let c = Client::test_endpoint("http://127.0.0.1".into());
  let recent = History::from([("s2".into(), SystemTime::now())]);
  let mut p = Picker::new(&c, false, false, recent);
  p.set_servers(serde_json::from_value(serde_json::json!([
    {"name":"s1","online":true,"settings":{},"joined":true,"version":1},
    {"name":"s2","online":true,"settings":{},"joined":true,"version":1}
  ])).unwrap());
  p.set_services(serde_json::from_value(serde_json::json!([{
    "name":"demo","spec":{"server":"s2","source":{"image":"nginx"}},
    "host_ports":{},"addresses":{},"version":1,
    "containers":[{"service":"web","name":"demo-web","state":"running"}]
  }])).unwrap());
  let press =
    |p: &mut Picker<'_>, k: KeyCode| p.key(k.into()).unwrap();
  let single = |s| Some(Choice::Servers(vec!["s2".into()], s));
  assert_eq!(press(&mut p, Enter), single(None));
  press(&mut p, Right);
  assert!(p.loading);
  p.set_sessions(Ok(vec![HostSession {
    name: "ai-work".into(),
    attached: 0,
    created: 1,
  }]));
  press(&mut p, Down);
  assert_eq!(press(&mut p, Enter), single(Some("ai-work".into())));
  press(&mut p, Down);
  press(&mut p, Enter);
  press(&mut p, Char('-'));
  assert_eq!(press(&mut p, Enter), None);
  for k in [Backspace, Char('a'), Char('i'), Char('-')] {
    press(&mut p, k);
  }
  assert_eq!(press(&mut p, Enter), None);
  p.editing = Some(String::new());
  press(&mut p, Char('d'));
  assert_eq!(press(&mut p, Enter), single(Some("d".into())));
  press(&mut p, Esc);
  press(&mut p, Up);
  press(&mut p, Char('d'));
  assert!(p.confirm && !p.deleting);
  press(&mut p, Char('d'));
  assert!(p.deleting);
  press(&mut p, Left);
  press(&mut p, Char('D'));
  press(&mut p, Char(' '));
  assert!(p.checked.is_empty());
  assert_eq!(
    press(&mut p, Enter),
    Some(Choice::Service("demo".into(), None))
  );
  for k in [Esc, Char(' '), Down, Char(' ')] {
    press(&mut p, k);
  }
  assert_eq!(
    press(&mut p, Enter),
    Some(Choice::Servers(vec!["s2".into(), "s1".into()], None))
  );
  p.set_servers(vec![]);
  assert!(p.checked.is_empty());
  p.cursor = 0;
  assert_eq!(press(&mut p, Enter), None);
}
