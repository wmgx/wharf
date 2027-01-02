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

const GRACE: Duration = Duration::from_millis(50);

// vt100 不公开解析器状态。控制串一直等到终止符，不能把正文当作 CSI。
#[derive(Default, Clone, Copy, PartialEq)]
enum Boundary {
  #[default]
  Ready,
  Utf8(u8),
  Escape,
  Intermediate,
  Csi,
  Osc,
  String,
}

impl Boundary {
  fn feed(&mut self, bytes: &[u8]) {
    use Boundary::*;
    for &b in bytes {
      *self = match (*self, b) {
        (_, 0x1b) => Escape,
        (_, 0x18 | 0x1a) | (Osc, 7) => Ready,
        (Escape, b'[') => Csi,
        (Escape, b']') => Osc,
        (Escape, b'P' | b'X' | b'^' | b'_') => String,
        (Escape | Intermediate, 0x20..=0x2f) => Intermediate,
        (Escape | Intermediate, 0x30..=0x7e) => Ready,
        (Csi, 0x40..=0x7e) => Ready,
        (Ready, 0xc2..=0xdf) => Utf8(1),
        (Ready, 0xe0..=0xef) => Utf8(2),
        (Ready, 0xf0..=0xf4) => Utf8(3),
        (Utf8(1), 0x80..=0xbf) => Ready,
        (Utf8(n), 0x80..=0xbf) => Utf8(n - 1),
        _ => *self,
      };
    }
  }
}

// vt100 不模拟插入模式。仅解析普通 SM/RM 的参数 4，私有模式不受影响。
struct Modes {
  insert: bool,
}

impl vt100::Callbacks for Modes {
  fn unhandled_csi(
    &mut self,
    _: &mut Screen,
    prefix: Option<u8>,
    _: Option<u8>,
    params: &[&[u16]],
    op: char,
  ) {
    if prefix.is_none()
      && matches!(op, 'h' | 'l')
      && params.iter().any(|p| p.first() == Some(&4))
    {
      self.insert = op == 'h';
    }
  }
}

#[derive(Default)]
struct Epoch {
  // 保持最后一次核对成功的位置，不跟随重画中的临时光标。
  cursor: Option<(u16, u16)>,
  grace: Option<Instant>,
  owned: Vec<u8>,
  pending: VecDeque<(u8, Instant)>,
  // 同轮内远端静默关闭回显无法识别，已确认后仍可能短暂显示密码。
  confirmed: bool,
  shown: Option<(Instant, usize)>,
}

#[derive(Default)]
pub(super) struct Predict {
  parser: Option<Parser<Modes>>,
  boundary: Boundary,
  epoch: Epoch,
  undo: Vec<u8>,
  rtt: Option<Duration>,
  slow: bool,
  paste: bool,
  marker: usize,
}

impl Epoch {
  // 整段匹配后才取出待确认按键，避免分片吞掉一半队列。
  fn matches(&self, s: &Screen, row: u16, col: u16) -> bool {
    let (y, x) = s.cursor_position();
    let n = usize::from(col.abs_diff(x));
    if y != row || n > self.pending.len() {
      return false;
    }
    let matches = |i, key| {
      s.cell(row, i)
        .is_some_and(|c| c.contents().as_bytes() == [key])
    };
    let mut owned = self.owned.as_slice();
    if x < col {
      if n > owned.len()
        || self.pending.iter().take(n).any(|k| k.0 != 127)
      {
        return false;
      }
      owned = &owned[..owned.len() - n];
    } else if !(col..x)
      .zip(&self.pending)
      .all(|(i, k)| matches(i, k.0))
    {
      return false;
    }
    (0..x.min(col))
      .rev()
      .zip(owned.iter().rev())
      .all(|(i, &k)| matches(i, k))
  }
}

fn writable(s: &Screen, row: u16, col: u16) -> bool {
  s.cell(row, col).is_some_and(|c| {
    matches!(c.contents(), "" | " ")
      || c.dim()
      || c.fgcolor() == vt100::Color::Idx(8)
  })
}

impl Predict {
  pub(super) fn active(&self) -> bool {
    self.parser.is_some()
  }

  pub(super) fn resize(&mut self, (cols, rows): (u16, u16)) {
    self.rtt = None;
    self.slow = false;
    self.parser = catch_unwind(AssertUnwindSafe(|| {
      if u32::from(rows) * u32::from(cols) > 1_000_000 {
        return None;
      }
      let (r, c) = (NonZeroU16::new(rows)?, NonZeroU16::new(cols)?);
      if let Some(mut p) = self.parser.take() {
        p.set_size(r, c);
        return Some(p);
      }
      let modes = Modes { insert: false };
      Some(Parser::new_with_callbacks(r, c, 0, modes))
    }))
    .unwrap_or_default();
  }

  fn timeout(&self) -> Option<Instant> {
    let rtt = self.rtt.unwrap_or_default();
    let limit = rtt.saturating_mul(4).max(Duration::from_secs(1));
    self.epoch.pending.front()?.1.checked_add(limit)
  }

  pub(super) fn deadline(&self) -> Option<Instant> {
    self.timeout().into_iter().chain(self.epoch.grace).min()
  }

  // 宽限期间已经撤掉了绘制，只需换轮。整体超时还需写出撤销字节。
  pub(super) fn expire(&mut self, now: Instant) -> bool {
    if self.timeout().is_some_and(|d| now >= d) {
      return true;
    }
    if self.epoch.grace.is_some_and(|d| now >= d) {
      self.epoch = Epoch::default();
    }
    false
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
      if self.expire(now) {
        self.clear();
      }
      let grace = self.epoch.grace;
      if !data.is_empty() {
        self.reconcile(data, now)?;
      }
      if self.skip(keys) {
        return None;
      }
      if !keys.is_empty() {
        let p = self.parser.as_ref()?;
        if p.callbacks().insert {
          return None;
        }
        let e = &mut self.epoch;
        e.cursor.get_or_insert(p.screen().cursor_position());
        e.pending.extend(keys.iter().map(|&k| (k, now)));
      }
      if self.epoch.grace.is_some() || self.epoch.pending.is_empty() {
        return Some(vec![]);
      }
      let draw = self.draw(now);
      if draw.is_none() && !data.is_empty() {
        self.epoch.grace = Some(grace.unwrap_or(now + GRACE));
        return Some(vec![]);
      }
      draw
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
    let alt = p.screen().alternate_screen();
    self.boundary.feed(data);
    p.process(data);
    let s = p.screen();
    if alt != s.alternate_screen() || p.callbacks().insert {
      return None;
    }
    let e = &mut self.epoch;
    let (row, col) = e.cursor?;
    if s.hide_cursor()
      || self.boundary != Boundary::Ready
      || !e.matches(s, row, col)
    {
      e.grace.get_or_insert(now + GRACE);
      return Some(());
    }
    e.grace = None;
    e.cursor = Some(s.cursor_position());
    for _ in 0..col.abs_diff(s.cursor_position().1) {
      let (key, sent) = e.pending.pop_front()?;
      if key == 127 {
        e.owned.pop()?;
      } else {
        e.owned.push(key);
        e.confirmed = true;
      }
      e.shown = None;
      let t = now.saturating_duration_since(sent);
      let rtt = self.rtt.map_or(t, |old| old * 3 / 4 + t / 4);
      self.rtt = Some(rtt);
      self.slow =
        rtt >= Duration::from_millis(if self.slow { 40 } else { 60 });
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
      |x: u16| (x..=x.saturating_add(2)).all(|i| writable(s, row, i));
    if s.hide_cursor()
      || !clear(col)
      || s.cell(row, col)?.is_wide_continuation()
    {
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
      if s.cell(row, i)?.is_wide_continuation() {
        continue;
      }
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

  // 两个录制按相同的键序播放。空帧和最后未回显的按键都原样保留。
  const KEYS: &[u8] = b"ls -la /tmp\x7fp";
  const ZSH: [&[u8]; 13] = [
    b"\x1b[?25l\x1b[37m\x1b[48;5;44m\x1b[30;1H test \xc2\xb7 dv 0:zsh*                                                                     Ctrl-b d \xe7\xa6\xbb\xe5\xbc\x80 \x1b(B\x1b[m\x1b[?12l\x1b[?25h\x1b[2;3Hl\x08\x1b[32ml\x1b(B\x1b[m\x08\x1b[32ml\x1b[90ms\x08\x1b(B\x1b[m",
    b"\x08\x1b[32mls\x1b(B\x1b[m\x1b[?7727h\x1b(B\x1b[m\x1b[?12l\x1b[?25h\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[1;1H\x1b[1;30r\x1b[2;5H\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006h\x1b[?1000h\x1b[?1002h\x1b[?25l\x1b[38;5;39m\x1b[1m\x1b[H~\x1b(B\x1b[m\x1b[30m \x1b[38;5;244m........................................................................................\x1b[30m \x1b[38;5;66m16:30:02\x1b[39m\x1b[K\x1b[38;5;76m\r\n>\x1b[39m \x1b[32mls\x1b[39m\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\x1b[37m\x1b[48;5;44m\r\n test \xc2\xb7 dv 0:zsh*                                                                     Ctrl-b d \xe7\xa6\xbb\xe5\xbc\x80 \x1b(B\x1b[m\x1b[?12l\x1b[?25h\x1b[2;5H",
    b"\x08\x08\x1b[32mls \x1b(B\x1b[m\x1b[3G\x1b[32mls\x1b[39m \x1b[90m| wc\x1b[4D\x1b(B\x1b[m",
    b"-   \x1b[3D\x1b[90mal\x08\x08\x1b(B\x1b[m",
    b"l \x08",
    b"\x1b[90m /opt/samples\x1b[8G\x1b(B\x1b[m",
    b"a            \x1b[9G",
    b" ",
    b"",
    b"/\x08\x1b[4m/\x1b(B\x1b[m",
    b"",
    b"",
    b"",
  ];
  const BASH: [&[u8]; 13] = [
    b"l",
    b"s\x1b[?7727h\x1b(B\x1b[m\x1b[?12l\x1b[?25h\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[1;1H\x1b[1;30r\x1b[1;14H\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006h\x1b[?1000h\x1b[?1002h\x1b[?25l\x1b[Hroot@vm:~# ls\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\r\n\x1b[K\x1b[37m\x1b[48;5;44m\r\n test \xc2\xb7 root 0:bash*                                                                  Ctrl-b d \xe7\xa6\xbb\xe5\xbc\x80 \x1b(B\x1b[m\x1b[?12l\x1b[?25h\x1b[1;14H",
    b" ",
    b"-",
    b"l",
    b"",
    b"a",
    b" ",
    b"",
    b"/",
    b"",
    b"",
    b"",
  ];

  struct Tty {
    local: Parser,
    remote: Parser,
    predict: Predict,
    now: Instant,
  }

  impl Tty {
    fn new(prompt: &[u8]) -> Self {
      let mut t = Self {
        predict: Predict::default(),
        local: Parser::default(),
        remote: Parser::default(),
        now: Instant::now(),
      };
      t.predict.resize((100, 30));
      let (r, c) = t.predict.parser.as_ref().unwrap().screen().size();
      t.local.set_size(r, c);
      t.remote.set_size(r, c);
      t.send(b"", prompt);
      t
    }

    fn ready() -> Self {
      let mut t = Self::new(b"\x1b[32;44m$ \x1b[12G>\x1b[3G");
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
      assert!(self.predict.undo.is_empty());
      self.restored();
    }

    fn restored(&self) {
      let mut copy = Parser::default();
      *copy.screen_mut() = self.local.screen().clone();
      copy.process(&self.predict.undo);
      let (a, b) = (copy.screen(), self.remote.screen());
      assert_eq!(a.cursor_position(), b.cursor_position());
      assert_eq!(a.attributes_formatted(), b.attributes_formatted());
      for y in 0..30 {
        for x in 0..100 {
          assert_eq!(a.cell(y, x), b.cell(y, x));
        }
      }
    }
  }

  fn replay(prompt: &[u8], frames: &[&[u8]], split: bool) {
    let mut t = Tty::new(prompt);
    let start = t.now;
    let (row, mut col) = t.local.screen().cursor_position();
    let mut early = 0;
    let visible = |s: &Screen, x, k| {
      let c = s.cell(row, x).unwrap();
      c.underline() && c.contents().as_bytes() == [k]
    };
    // 第 i 帧到达时已经发出了第 i+3 键。前四键中只有首键要等回显。
    for i in 0..KEYS.len() + 3 {
      if let Some(&key) = KEYS.get(i) {
        t.now = start + Duration::from_millis(i as u64 * 80);
        let out = t.send(&[key], b"");
        if key == 127 {
          col -= 1;
        } else {
          let hit = visible(t.local.screen(), col, key);
          if i < 4 {
            assert!(!hit);
          } else if i >= 5 {
            assert!(!out.is_empty() && hit, "第 {} 键", i + 1);
          }
          early += usize::from(hit);
          col += 1;
        }
      }
      let Some(j) = i.checked_sub(3) else { continue };
      let frame = frames[j];
      if frame.is_empty() {
        continue;
      }
      t.now = start + Duration::from_millis(250 + j as u64 * 80);
      let mut cut = 0;
      if split && frame.len() > 1 {
        cut = frame.len() / 2;
        t.send(b"", &frame[..cut]);
        t.restored();
        t.now += Duration::from_millis(10);
      }
      t.send(b"", &frame[cut..]);
      t.restored();
      if j == 0 {
        for (x, &k) in (col - 3..col).zip(&KEYS[1..4]) {
          early += usize::from(visible(t.local.screen(), x, k));
        }
      }
    }
    assert_eq!(early, 11);
    // 录制末尾没有后续回显，让未证实的字符按期撤销。
    t.now += Duration::from_secs(3);
    t.send(b"", b"");
    t.same();
  }

  #[test]
  fn echo() {
    replay(b"\x1b[2;3H", &ZSH, false);
    replay(b"root@vm:~# ", &BASH, false);
    replay(b"\x1b[2;3H", &ZSH, true);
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
      t.now += Duration::from_millis(51);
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
    t.now += Duration::from_millis(50);
    assert_eq!(t.predict.deadline(), Some(t.now));
    assert!(!t.predict.expire(t.now));
    assert!(t.send(b"e", b"").is_empty());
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
    let mut t = Tty::ready();
    t.send(b"\x7f", b"");
    assert_eq!(t.local.screen().cursor_position(), (0, 2));
    t.send(b"", b"\x08\x1b[2ma\x08\x1b[m");
    t.same();
    assert_eq!(t.predict.deadline(), None);
    assert!(t.send(b"\x7f", b"").is_empty());
  }
}
