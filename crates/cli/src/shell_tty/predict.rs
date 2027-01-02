//! 只有远端字节进入屏幕模型。每次绘制前先备好撤销字节。
use std::{
  borrow::Cow,
  collections::VecDeque,
  num::NonZeroU16,
  panic::{AssertUnwindSafe, catch_unwind},
  time::Duration,
};

use tokio::time::Instant;
use vt100::{Parser, Screen};

// vt100 不公开解析器状态。控制串一直等到终止符，不能把正文当作 CSI。
#[derive(Default, Clone, Copy, PartialEq)]
enum Boundary {
  #[default]
  Ready,
  Utf8(u8),
  Escape,
  Intermediate,
  Csi,
  Private,
  Disabled,
  Osc,
  String,
}

impl Boundary {
  fn feed(&mut self, bytes: &[u8]) -> bool {
    let mut reset = false;
    use Boundary::*;
    for &b in bytes {
      reset |= matches!(
        (*self, b),
        (Ready, 9..=13)
          | (Escape, b'c' | b'D' | b'E' | b'M' | b'8')
          | (Csi | Private, b'A'..=b'J' | b'S' | b'T' | b'd' | b'f')
      );
      *self = match (*self, b) {
        // 普通 SM 可能开启插入模式，vt100 无法还原被挤动的行。
        (Disabled, _) | (Csi, b'h') => Disabled,
        (Csi, b'?') => Private,
        (_, 0x1b) => Escape,
        (_, 0x18 | 0x1a) | (Osc, 7) => Ready,
        (Escape, b'[') => Csi,
        (Escape, b']') => Osc,
        (Escape, b'P' | b'X' | b'^' | b'_') => String,
        (Escape | Intermediate, 0x20..=0x2f) => Intermediate,
        (Escape | Intermediate, 0x30..=0x7e) => Ready,
        (Csi | Private, 0x40..=0x7e) => Ready,
        (Ready, 0xc2..=0xdf) => Utf8(1),
        (Ready, 0xe0..=0xef) => Utf8(2),
        (Ready, 0xf0..=0xf4) => Utf8(3),
        (Utf8(1), 0x80..=0xbf) => Ready,
        (Utf8(n), 0x80..=0xbf) => Utf8(n - 1),
        _ => *self,
      };
    }
    reset || *self == Disabled
  }
}

#[derive(Default)]
struct Epoch {
  owned: Vec<u8>,
  pending: VecDeque<(u8, Instant)>,
  // 同轮内远端静默关闭回显无法识别，已确认后仍可能短暂显示密码。
  confirmed: bool,
  shown: Option<(Instant, usize)>,
}

#[derive(Default)]
pub(super) struct Predict {
  parser: Option<Parser>,
  boundary: Boundary,
  epoch: Epoch,
  undo: Vec<u8>,
  rtt: Option<Duration>,
  slow: bool,
  paste: bool,
  marker: usize,
}

fn matches_key(s: &Screen, y: u16, x: u16, key: u8) -> Option<bool> {
  Some(s.cell(y, x)?.contents().as_bytes() == [key])
}

fn blank(s: &Screen, row: u16, col: u16) -> bool {
  s.cell(row, col).is_some_and(|c| {
    !c.is_wide_continuation() && matches!(c.contents(), "" | " ")
  })
}

impl Predict {
  pub(super) fn active(&self) -> bool {
    self.parser.is_some() && self.boundary != Boundary::Disabled
  }

  pub(super) fn resize(&mut self, (cols, rows): (u16, u16)) {
    self.rtt = None;
    self.slow = false;
    self.parser = catch_unwind(AssertUnwindSafe(|| {
      if u32::from(rows) * u32::from(cols) > 1_000_000 {
        return None;
      }
      let (r, c) = (NonZeroU16::new(rows)?, NonZeroU16::new(cols)?);
      let mut p = self.parser.take().unwrap_or_default();
      p.set_size(r, c);
      Some(p)
    }))
    .unwrap_or_default();
  }

  pub(super) fn deadline(&self) -> Option<Instant> {
    let rtt = self.rtt.unwrap_or_default();
    let limit = rtt.saturating_mul(4).max(Duration::from_secs(1));
    self.epoch.pending.front()?.1.checked_add(limit)
  }

  pub(super) fn clear(&mut self) -> Vec<u8> {
    self.epoch = Epoch::default();
    std::mem::take(&mut self.undo)
  }

  pub(super) fn update<'a>(
    &mut self,
    keys: &[u8],
    data: &'a [u8],
    now: Instant,
  ) -> Cow<'a, [u8]> {
    if !self.active() {
      return Cow::Borrowed(data);
    }
    let mut out = std::mem::take(&mut self.undo);
    let result = catch_unwind(AssertUnwindSafe(|| {
      if self.deadline().is_some_and(|d| now >= d) {
        self.clear();
      }
      if !data.is_empty() {
        self.reconcile(data, now)?;
      }
      if self.skip(keys) {
        return None;
      }
      self.epoch.pending.extend(keys.iter().map(|&k| (k, now)));
      self.draw(now)
    }));
    if result.is_err() {
      self.parser = None;
    }
    let draw =
      result.unwrap_or_default().unwrap_or_else(|| self.clear());
    if out.is_empty() && draw.is_empty() {
      return Cow::Borrowed(data);
    }
    out.extend_from_slice(data);
    out.extend(draw);
    Cow::Owned(out)
  }

  // 起止标记也可能被分到几次 read。
  fn skip(&mut self, keys: &[u8]) -> bool {
    let mut skip = self.paste || self.marker != 0 || keys.len() > 8;
    for &b in keys {
      skip |= !(0x20..=0x7f).contains(&b);
      let mut end = *b"\x1b[200~";
      end[4] += u8::from(self.paste);
      if b == end[self.marker] {
        self.marker += 1;
        if self.marker == end.len() {
          self.paste = !self.paste;
          self.marker = 0;
        }
      } else {
        self.marker = usize::from(b == 27);
      }
    }
    skip
  }

  fn reconcile(&mut self, data: &[u8], now: Instant) -> Option<()> {
    let p = self.parser.as_mut()?;
    let (row, mut col) = p.screen().cursor_position();
    let alt = p.screen().alternate_screen();
    let mut reset = self.boundary.feed(data);
    p.process(data);
    let s = p.screen();
    let (y, x) = s.cursor_position();
    reset |= data.contains(&8) && x >= col;
    if reset || row != y || alt != s.alternate_screen() {
      return None;
    }

    let e = &mut self.epoch;
    while col != x {
      let (key, sent) = e.pending.pop_front()?;
      if key == 127 && x < col && blank(s, row, col - 1) {
        col -= 1;
        e.owned.pop()?;
      } else if x > col && matches_key(s, row, col, key)? {
        col += 1;
        e.owned.push(key);
        e.confirmed = true;
      } else {
        return None;
      }
      e.shown = None;
      let t = now.saturating_duration_since(sent);
      let rtt = self.rtt.map_or(t, |old| old * 3 / 4 + t / 4);
      self.rtt = Some(rtt);
      self.slow =
        rtt >= Duration::from_millis(if self.slow { 40 } else { 60 });
    }
    // 输出还移动了光标或替换了本轮输入，不能再沿用原来的退格范围。
    for (&key, i) in e.owned.iter().rev().zip((0..col).rev()) {
      if !matches_key(s, row, i, key)? {
        return None;
      }
    }
    Some(())
  }

  fn draw(&mut self, now: Instant) -> Option<Vec<u8>> {
    let s = self.parser.as_ref()?.screen();
    let (row, col) = s.cursor_position();
    let e = &mut self.epoch;
    // 没有新证实时冻结可见前缀，仍在后台核对后续按键。
    let wait = (self.rtt.unwrap_or_default() * 2)
      .max(Duration::from_millis(300));
    let (since, count) = e.shown.unwrap_or((now, 0));
    let mut visible = e.pending.len();
    if now - since >= wait {
      visible = count;
    }
    let mut start = col;
    let mut text = vec![];
    let clear =
      |x: u16| (x..=x.saturating_add(2)).all(|i| blank(s, row, i));
    if s.hide_cursor() || !clear(col) {
      return None;
    }
    for &(key, _) in e.pending.iter().take(visible) {
      if key == 127 && text.pop().is_none() {
        start = start.checked_sub(1)?;
        if usize::from(col - start) > e.owned.len() {
          return None;
        }
      } else if key != 127 {
        let x = start.checked_add(u16::try_from(text.len()).ok()?)?;
        if !clear(x) {
          return None;
        }
        text.push(key);
      }
    }
    let width = (col - start).max(u16::try_from(text.len()).ok()?);
    let ready = self.boundary == Boundary::Ready && e.confirmed;
    if !self.slow || !ready || width == 0 {
      return Some(vec![]);
    }

    // 限定擦除范围保留右提示符。最后重画已确认字符，防止 REP 重复预测。
    let mut undo = String::new();
    let last = col
      .checked_sub(1)
      .filter(|_| start == col && !e.owned.is_empty());
    for i in (start..start.checked_add(width)?).chain(last) {
      let cell = s.rows_formatted(i, 1).nth(row.into())?;
      undo.push_str(&format!("\x1b[{}G\x1b[m", i + 1));
      undo.push_str(cell.trim_end_matches("\x1b[K"));
      if !s.cell(row, i)?.has_contents() {
        undo.push_str("\x1b[X");
      }
    }
    undo.push_str(&format!("\x1b[{}G", col + 1));
    undo.push_str(&s.attributes_formatted());
    self.undo = undo.into_bytes();
    e.shown = Some((since, visible));
    if start < col {
      let erase = format!("\x1b[{}G\x1b[{width}X", start + 1);
      return Some(erase.into_bytes());
    }
    let mut bytes = b"\x1b[4m".to_vec();
    bytes.extend(text);
    if !s.underline() {
      bytes.extend(b"\x1b[24m");
    }
    Some(bytes)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  struct Tty {
    local: Parser,
    remote: Parser,
    predict: Predict,
    now: Instant,
  }

  impl Tty {
    fn ready() -> Self {
      let mut t = Self {
        predict: Predict::default(),
        local: Parser::default(),
        remote: Parser::default(),
        now: Instant::now(),
      };
      t.predict.resize((80, 24));
      t.send(b"", b"\x1b[32;44m$ \x1b[12G>\x1b[3G");
      assert!(t.send(b"a", b"").is_empty());
      t.now += Duration::from_millis(90);
      t.send(b"", b"a");
      t
    }

    fn send(&mut self, keys: &[u8], data: &[u8]) -> Vec<u8> {
      let output = self.predict.update(keys, data, self.now);
      self.remote.process(data);
      self.local.process(&output);
      output.into_owned()
    }

    fn same(&self) {
      let (a, b) = (self.local.screen(), self.remote.screen());
      assert_eq!(a.cursor_position(), b.cursor_position());
      assert_eq!(a.attributes_formatted(), b.attributes_formatted());
      for y in 0..24 {
        for x in 0..80 {
          assert_eq!(a.cell(y, x), b.cell(y, x));
        }
      }
    }
  }

  #[test]
  fn echo() {
    let mut t = Tty::ready();
    t.send(b"b", b"");
    assert!(t.local.screen().cell(0, 3).unwrap().underline());
    t.now += Duration::from_millis(310);
    t.send(b"c", b"");
    assert_eq!(t.local.screen().cursor_position(), (0, 4));
    t.send(b"", b"b");
    assert!(t.local.screen().cell(0, 4).unwrap().underline());
    t.send(b"", b"c");
    t.same();
  }

  #[test]
  fn password() {
    let enter = (b"\r".as_slice(), b"".as_slice());
    for (keys, data) in [enter, (b"", b"Password: ")] {
      let mut t = Tty::ready();
      t.send(keys, data);
      for b in b"secret\x7f42" {
        assert!(t.send(&[*b], b"").is_empty());
      }
      t.same();
    }
  }

  #[test]
  fn mismatch() {
    let mut t = Tty::ready();
    t.send(b"bc", b"");
    t.send(b"", b"\x1b[3b");
    t.same();
    assert!(t.send(b"d", b"").is_empty());
  }

  #[test]
  fn fragments() {
    let data = "\x1b[35m\x1b]0;标题\x07中文\x1b[4G".as_bytes();
    for i in 0..=data.len() {
      let mut t = Tty::ready();
      t.send(b"b", b"");
      t.send(b"", &data[..i]);
      t.send(b"c", b"");
      t.send(b"", &data[i..]);
      t.send(b"", b"bc");
      t.same();
    }
  }

  #[test]
  fn backspace() {
    let mut t = Tty::ready();
    t.send(b"b", b"");
    t.send(b"\x7f", b"");
    t.same();
    t.send(b"\x7f", b"");
    assert_eq!(t.local.screen().cursor_position(), (0, 2));
    t.send(b"", b"\x08 \x08");
    t.same();
    assert!(t.send(b"\x7f", b"").is_empty());
  }
}
