use crate::print;

/// 输出：JSON 模式原样输出，否则用 `human`。
pub(crate) fn out<T: serde::Serialize>(
  j: bool,
  value: &T,
  human: impl FnOnce(&T),
) {
  if j {
    print::json(value);
  } else if print::is_quiet() {
    print::quiet_output(value);
  } else {
    human(value);
  }
}

pub(crate) fn pretty<T: serde::Serialize>(value: &T) {
  if print::is_quiet() {
    print::quiet_output(value);
  } else {
    print::json(value);
  }
}

pub(crate) fn out_quiet<T: serde::Serialize>(
  j: bool,
  value: &T,
  keys: impl FnOnce(&T) -> Vec<String>,
  human: impl FnOnce(&T),
) {
  if print::is_quiet() {
    for key in keys(value) {
      println!("{key}");
    }
  } else {
    out(j, value, human);
  }
}

pub(crate) fn fmt_ms(ms: i64) -> String {
  chrono::DateTime::from_timestamp_millis(ms)
    .map(|t| {
      t.with_timezone(&chrono::Local)
        .format("%m-%d %H:%M")
        .to_string()
    })
    .unwrap_or_default()
}

fn fmt_size_bytes(bytes: u64) -> String {
  let mut v = bytes as f64;
  let units = [" B", " KiB", " MiB", " GiB", " TiB"];
  let mut i = 0;
  while v >= 1024.0 && i + 1 < units.len() {
    v /= 1024.0;
    i += 1;
  }
  if i == 0 {
    format!("{bytes}{}", units[i])
  } else {
    format!("{v:.1}{}", units[i])
  }
}

fn fmt_uptime_secs(secs: u64) -> String {
  let days = secs / 86_400;
  let hours = (secs % 86_400) / 3_600;
  let mins = (secs % 3_600) / 60;
  let rem = secs % 60;
  if days > 0 {
    format!("{days}d {hours}h {mins}m")
  } else if hours > 0 {
    format!("{hours}h {mins}m")
  } else if mins > 0 {
    format!("{mins}m {rem}s")
  } else {
    format!("{rem}s")
  }
}

pub(super) fn print_core_status(
  v: &wharf_api_types::view::CoreStatusView,
) {
  let mut flags = String::new();
  if v.safe_mode {
    flags.push_str("  [安全接管模式]");
  }
  if v.core_move_frozen {
    flags.push_str("  [搬迁已冻结]");
  }
  println!(
    "控制面 {}  PID {}  已运行 {}{flags}",
    v.version,
    v.pid,
    fmt_uptime_secs(v.uptime_secs)
  );
  let rss = v.process.rss_bytes.map_or("-".into(), fmt_size_bytes);
  let cpu = v
    .process
    .cpu_secs
    .map_or("-".into(), |s| format!("{s:.1}s"));
  let fds = v.process.open_fds.map_or("-".into(), |n| n.to_string());
  println!("进程：RSS {rss}  累计 CPU {cpu}  打开句柄 {fds}");
  println!(
    "存储：DB {}  WAL {}  上传包 {}  热快照 {}（{} 份）  空闲页 {}/{}（auto_vacuum={}）",
    fmt_size_bytes(v.storage.db_bytes),
    fmt_size_bytes(v.storage.wal_bytes),
    fmt_size_bytes(v.storage.uploads_bytes),
    fmt_size_bytes(v.storage.snapshots_bytes),
    v.storage.snapshots_count,
    v.storage.freelist_count,
    v.storage.page_count,
    v.storage.auto_vacuum,
  );
  println!(
    "连接：在线服务器 {}/{}  执行中计划 {}  活动锁 {}  活动写 {}",
    v.connections.agents_online,
    v.connections.agents_total,
    v.connections.active_runs,
    v.connections.active_locks.len(),
    v.connections.active_writes.len(),
  );
  if !v.connections.active_locks.is_empty() {
    println!("  活动锁：{}", v.connections.active_locks.join("、"));
  }
  if !v.connections.active_writes.is_empty() {
    println!("  活动写：{}", v.connections.active_writes.join("、"));
  }
  let vac_at =
    v.db_maint.last_vacuum_at.map_or("尚未运行".into(), fmt_ms);
  let vac_detail = match (
    v.db_maint.last_vacuum_error.as_deref(),
    v.db_maint.last_vacuum_at,
  ) {
    (Some(e), _) => format!("失败：{e}"),
    (None, Some(_)) => {
      format!("释放 {} 页", v.db_maint.last_vacuum_freed_pages)
    }
    (None, None) => "-".into(),
  };
  let chk_at = v
    .db_maint
    .last_quick_check_at
    .map_or("尚未运行".into(), fmt_ms);
  let chk_detail = match v.db_maint.last_quick_check_ok {
    Some(true) => "正常".into(),
    Some(false) => format!(
      "异常：{}",
      v.db_maint
        .last_quick_check_detail
        .as_deref()
        .unwrap_or("未知")
    ),
    None => "-".into(),
  };
  println!(
    "库维护：最近回收 {vac_at}（{vac_detail}）  最近巡检 {chk_at}（{chk_detail}）"
  );
  if v.deadman.configured {
    let target = v.deadman.target_host.as_deref().unwrap_or("-");
    let ping_at =
      v.deadman.last_ping_at.map_or("尚未发送".into(), fmt_ms);
    let ping_res = match v.deadman.last_ok {
      Some(true) => v
        .deadman
        .last_status
        .map_or("正常".into(), |s| format!("HTTP {s}")),
      Some(false) => v
        .deadman
        .last_error
        .clone()
        .unwrap_or_else(|| "失败".into()),
      None => "-".into(),
    };
    println!(
      "外部心跳：目标 {target}，每 {} 分钟，最近 {ping_at}（{ping_res}）",
      v.deadman.interval_mins
    );
  } else {
    println!("外部心跳：未配置");
  }
  if !v.loops.is_empty() {
    println!("后台循环：");
    for l in &v.loops {
      let last = l.last_run_at.map_or("-".into(), fmt_ms);
      let err = l
        .last_error
        .as_deref()
        .map_or(String::new(), |e| format!("  最近报错：{e}"));
      println!(
        "  {:<12} 运行 {} 次  失败 {} 次  最近 {last}{err}",
        l.name, l.run_count, l.error_count
      );
    }
  }
}

pub(crate) fn beijing_time(
  at: chrono::DateTime<chrono::Utc>,
) -> String {
  at.with_timezone(&chrono::FixedOffset::east_opt(8 * 3600).unwrap())
    .format("%m-%d %H:%M")
    .to_string()
}
