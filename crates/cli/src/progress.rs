//! 交互式终端进度条：只写到 stderr，开 `--json`、`-q` 或非终端时静默。

use std::{
  io::{IsTerminal, Write},
  sync::{Arc, Mutex},
  time::{Duration, Instant},
};

const REFRESH: Duration = Duration::from_millis(100);
const BAR_WIDTH: usize = 20;

struct Inner {
  label: String,
  done: u64,
  total: Option<u64>,
  started: Instant,
  last_draw: Option<Instant>,
  drawn: bool,
}

impl Inner {
  fn draw(&mut self, force: bool) {
    if !force
      && let Some(last) = self.last_draw
      && last.elapsed() < REFRESH
    {
      return;
    }
    let line = format_line(
      &self.label,
      self.done,
      self.total,
      self.started.elapsed(),
    );
    let mut err = std::io::stderr();
    let _ = write!(err, "\r\x1b[K{line}");
    let _ = err.flush();
    self.last_draw = Some(Instant::now());
    self.drawn = true;
  }

  fn clear(&mut self) {
    if !self.drawn {
      return;
    }
    let mut err = std::io::stderr();
    let _ = write!(err, "\r\x1b[K");
    let _ = err.flush();
    self.drawn = false;
  }
}

impl Drop for Inner {
  fn drop(&mut self) {
    self.clear();
  }
}

#[derive(Clone)]
pub struct Progress(Option<Arc<Mutex<Inner>>>);

impl Progress {
  pub fn new(label: impl Into<String>, total: Option<u64>) -> Self {
    if crate::print::is_json()
      || crate::print::is_quiet()
      || !std::io::stderr().is_terminal()
    {
      return Self(None);
    }
    let mut inner = Inner {
      label: label.into(),
      done: 0,
      total,
      started: Instant::now(),
      last_draw: None,
      drawn: false,
    };
    inner.draw(true);
    Self(Some(Arc::new(Mutex::new(inner))))
  }

  pub fn disabled() -> Self {
    Self(None)
  }

  pub fn is_enabled(&self) -> bool {
    self.0.is_some()
  }

  pub fn set_label(&self, label: impl Into<String>) {
    if let Some(inner) = &self.0 {
      let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
      g.label = label.into();
      g.started = Instant::now();
      g.draw(true);
    }
  }

  pub fn set_total(&self, total: Option<u64>) {
    if let Some(inner) = &self.0 {
      let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
      g.total = total;
      g.draw(true);
    }
  }

  pub fn set(&self, done: u64) {
    if let Some(inner) = &self.0 {
      let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
      g.done = done;
      g.draw(false);
    }
  }

  pub fn add(&self, delta: u64) {
    if delta == 0 {
      return;
    }
    if let Some(inner) = &self.0 {
      let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
      g.done = g.done.saturating_add(delta);
      let at_end = g.total.is_some_and(|t| g.done >= t);
      g.draw(at_end);
    }
  }

  pub fn clear(&self) {
    if let Some(inner) = &self.0 {
      let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
      g.clear();
    }
  }

  pub fn finish(&self) {
    self.clear();
  }
}

pub fn human_bytes(bytes: u64) -> String {
  const KIB: f64 = 1024.0;
  const MIB: f64 = 1024.0 * 1024.0;
  const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
  let b = bytes as f64;
  if b >= GIB {
    format!("{:.2} GiB", b / GIB)
  } else if b >= MIB {
    format!("{:.1} MiB", b / MIB)
  } else if b >= KIB {
    format!("{:.1} KiB", b / KIB)
  } else {
    format!("{bytes} B")
  }
}

fn format_duration(secs: u64) -> String {
  if secs >= 3600 {
    format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
  } else if secs >= 60 {
    format!("{}m{:02}s", secs / 60, secs % 60)
  } else {
    format!("{secs}s")
  }
}

fn format_line(
  label: &str,
  done: u64,
  total: Option<u64>,
  elapsed: Duration,
) -> String {
  let secs = elapsed.as_secs_f64();
  let speed =
    (secs >= 0.2 && done > 0).then(|| (done as f64 / secs) as u64);
  if let Some(total) = total.filter(|&t| t > 0) {
    let clamped = done.min(total);
    let pct = ((clamped as u128 * 100) / total as u128) as u64;
    let filled = ((clamped as u128 * BAR_WIDTH as u128)
      / total as u128) as usize;
    let bar = format!(
      "{}{}",
      "█".repeat(filled),
      "░".repeat(BAR_WIDTH - filled)
    );
    let mut out = format!(
      "{label} [{bar}] {pct:>3}%  {}/{}",
      human_bytes(clamped),
      human_bytes(total)
    );
    if let Some(bps) = speed {
      out.push_str(&format!("  {}/s", human_bytes(bps)));
      if bps > 0 && total > clamped {
        let eta = (total - clamped) / bps;
        out.push_str(&format!("  剩余 {}", format_duration(eta)));
      }
    }
    return out;
  }
  let mut out = format!("{label}  {}", human_bytes(done));
  if let Some(bps) = speed {
    out.push_str(&format!("  {}/s", human_bytes(bps)));
  }
  out.push_str(&format!(
    "  已用 {}",
    format_duration(elapsed.as_secs())
  ));
  out
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn formats_known_and_unknown_progress_lines() {
    let known = format_line(
      "下载 wharf",
      5 * 1024 * 1024,
      Some(10 * 1024 * 1024),
      Duration::from_secs(5),
    );
    assert!(known.contains("50%"));
    assert!(known.contains("5.0 MiB/10.0 MiB"));
    assert!(known.contains("1.0 MiB/s"));
    assert!(known.contains("剩余 5s"));

    let unknown =
      format_line("下载文件", 2048, None, Duration::from_secs(2));
    assert!(unknown.contains("2.0 KiB"));
    assert!(unknown.contains("1.0 KiB/s"));
    assert!(unknown.contains("已用 2s"));
  }
}
