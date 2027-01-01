//! 托管配置文件与多行文本的统一 diff 纯函数（带脱敏、隐藏变更标注与上限截断）。

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use wharf_api_types::{
  ApiError,
  diff::{DiffStatus, ServiceFileDiffEntry},
  spec::FileSpec,
};

use super::redact::{HIDDEN_CHANGE_NOTE, diff_values, redact_lines};

/// 字段级多行文本差异最多输出行数。
const MAX_FIELD_DIFF_LINES: usize = 120;
/// 单文件对比最大字节数（64 KiB，与 FileSpec 上限一致）。
pub(crate) const MAX_FILE_BYTES: usize = 64 * 1024;
/// 单文件对比每侧最大行数。
pub(crate) const MAX_FILE_LINES: usize = 1500;
/// 单文件统一 diff 最多输出行数（不含文件头）。
const MAX_HUNK_LINES_PER_FILE: usize = 400;
/// 一次 `service file diff` 请求全部文件合计最大输出行数。
const MAX_TOTAL_FILE_DIFF_LINES: usize = 1000;
/// 一次 `service file diff` 最多返回的文件条目数。
const MAX_FILES_PER_DIFF: usize = 50;
/// LCS DP 矩阵最大元素数（超过时降级避免大内存占用）。
const MAX_DP_CELLS: usize = 1_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RawOp {
  Equal(usize, usize),
  Delete(usize),
  Insert(usize),
}

pub(super) struct LineDiffOutcome {
  pub(super) lines: Vec<String>,
  pub(super) redacted: bool,
  pub(super) hidden_changes: usize,
  pub(super) truncated: bool,
  pub(super) truncated_reason: Option<String>,
}

/// 带公共前后缀裁剪和 DP 内存上限的行级操作序列。
fn compute_raw_ops(
  old_lines: &[&str],
  new_lines: &[&str],
) -> (Vec<RawOp>, bool) {
  let mut prefix = 0;
  let min_len = old_lines.len().min(new_lines.len());
  while prefix < min_len && old_lines[prefix] == new_lines[prefix] {
    prefix += 1;
  }
  let mut suffix = 0;
  while suffix < (min_len - prefix)
    && old_lines[old_lines.len() - 1 - suffix]
      == new_lines[new_lines.len() - 1 - suffix]
  {
    suffix += 1;
  }

  let old_mid_end = old_lines.len() - suffix;
  let new_mid_end = new_lines.len() - suffix;
  let old_mid = &old_lines[prefix..old_mid_end];
  let new_mid = &new_lines[prefix..new_mid_end];

  let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
  for i in 0..prefix {
    ops.push(RawOp::Equal(i, i));
  }

  let mut truncated = false;
  if old_mid.is_empty() {
    for j in prefix..new_mid_end {
      ops.push(RawOp::Insert(j));
    }
  } else if new_mid.is_empty() {
    for i in prefix..old_mid_end {
      ops.push(RawOp::Delete(i));
    }
  } else if old_mid.len().saturating_mul(new_mid.len()) > MAX_DP_CELLS
  {
    truncated = true;
    let pairs = old_mid.len().min(new_mid.len());
    for k in 0..pairs {
      if old_mid[k] == new_mid[k] {
        ops.push(RawOp::Equal(prefix + k, prefix + k));
      } else {
        ops.push(RawOp::Delete(prefix + k));
        ops.push(RawOp::Insert(prefix + k));
      }
    }
    for i in (prefix + pairs)..old_mid_end {
      ops.push(RawOp::Delete(i));
    }
    for j in (prefix + pairs)..new_mid_end {
      ops.push(RawOp::Insert(j));
    }
  } else {
    let n = old_mid.len();
    let m = new_mid.len();
    let stride = m + 1;
    let mut lcs = vec![0u32; (n + 1) * stride];
    for i in (0..n).rev() {
      for j in (0..m).rev() {
        lcs[i * stride + j] = if old_mid[i] == new_mid[j] {
          lcs[(i + 1) * stride + (j + 1)] + 1
        } else {
          lcs[(i + 1) * stride + j].max(lcs[i * stride + (j + 1)])
        };
      }
    }
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
      if i < n && j < m && old_mid[i] == new_mid[j] {
        ops.push(RawOp::Equal(prefix + i, prefix + j));
        i += 1;
        j += 1;
      } else if i < n
        && (j == m
          || lcs[(i + 1) * stride + j] >= lcs[i * stride + (j + 1)])
      {
        ops.push(RawOp::Delete(prefix + i));
        i += 1;
      } else {
        ops.push(RawOp::Insert(prefix + j));
        j += 1;
      }
    }
  }

  for k in 0..suffix {
    ops.push(RawOp::Equal(old_mid_end + k, new_mid_end + k));
  }
  (ops, truncated)
}

/// 标记相邻删增块里“原值不同且经脱敏后相同”的行。
fn annotate_hidden_ops(
  ops: &[RawOp],
  old_lines: &[&str],
  new_lines: &[&str],
  masked_old: &[String],
  masked_new: &[String],
) -> (Vec<bool>, usize) {
  let mut hidden_flags = vec![false; ops.len()];
  let mut hidden_count = 0;
  let mut i = 0;
  while i < ops.len() {
    if matches!(ops[i], RawOp::Equal(_, _)) {
      i += 1;
      continue;
    }
    let block_start = i;
    while i < ops.len() && !matches!(ops[i], RawOp::Equal(_, _)) {
      i += 1;
    }
    let mut del_indices = Vec::new();
    let mut ins_indices = Vec::new();
    for (offset, op) in ops[block_start..i].iter().enumerate() {
      match op {
        RawOp::Delete(oi) => {
          del_indices.push((block_start + offset, *oi))
        }
        RawOp::Insert(ni) => {
          ins_indices.push((block_start + offset, *ni))
        }
        RawOp::Equal(_, _) => {}
      }
    }
    let mut used_del = vec![false; del_indices.len()];
    for &(ins_op_idx, ni) in &ins_indices {
      let target = &masked_new[ni];
      let new_raw = new_lines[ni];
      if let Some(pos) =
        del_indices.iter().enumerate().position(|(k, &(_, oi))| {
          !used_del[k]
            && old_lines[oi] != new_raw
            && (masked_old[oi] != old_lines[oi]
              || target.as_str() != new_raw)
            && &masked_old[oi] == target
        })
      {
        used_del[pos] = true;
        hidden_flags[ins_op_idx] = true;
        hidden_count += 1;
      }
    }
  }
  (hidden_flags, hidden_count)
}

pub(super) fn multiline_field_diff(
  before: &str,
  after: &str,
) -> LineDiffOutcome {
  let mut old_lines: Vec<&str> = before.lines().collect();
  let mut new_lines: Vec<&str> = after.lines().collect();
  let mut truncated = false;
  if old_lines.len() > MAX_FILE_LINES {
    old_lines.truncate(MAX_FILE_LINES);
    truncated = true;
  }
  if new_lines.len() > MAX_FILE_LINES {
    new_lines.truncate(MAX_FILE_LINES);
    truncated = true;
  }
  let (masked_old, red_old) = redact_lines(&old_lines);
  let (masked_new, red_new) = redact_lines(&new_lines);
  let (ops, dp_trunc) = compute_raw_ops(&old_lines, &new_lines);
  truncated |= dp_trunc;
  let (hidden_flags, hidden_changes) = annotate_hidden_ops(
    &ops,
    &old_lines,
    &new_lines,
    &masked_old,
    &masked_new,
  );

  const CONTEXT: usize = 2;
  let near = |k: usize| {
    let lo = k.saturating_sub(CONTEXT);
    let hi = (k + CONTEXT + 1).min(ops.len());
    ops[lo..hi]
      .iter()
      .any(|op| !matches!(op, RawOp::Equal(_, _)))
  };
  let mut out = Vec::new();
  let mut skipped = false;
  for (k, op) in ops.iter().enumerate() {
    if near(k) {
      if skipped {
        out.push("…".to_string());
        skipped = false;
      }
      if out.len() >= MAX_FIELD_DIFF_LINES {
        truncated = true;
        out.push("…（已达行数上限截断）".to_string());
        break;
      }
      match *op {
        RawOp::Equal(oi, _) => {
          out.push(format!(" {}", masked_old[oi]))
        }
        RawOp::Delete(oi) => {
          out.push(format!("- {}", masked_old[oi]))
        }
        RawOp::Insert(ni) => {
          if hidden_flags[k] {
            out.push(format!(
              "+ {}  [{HIDDEN_CHANGE_NOTE}]",
              masked_new[ni]
            ));
          } else {
            out.push(format!("+ {}", masked_new[ni]));
          }
        }
      }
    } else {
      skipped = true;
    }
  }
  if skipped && !truncated && !out.is_empty() {
    out.push("…".to_string());
  }
  LineDiffOutcome {
    lines: out,
    redacted: red_old || red_new,
    hidden_changes,
    truncated,
    truncated_reason: truncated
      .then(|| "多行内容超过对比上限，已截断".into()),
  }
}

fn clip_bytes(raw: &str) -> (&str, bool) {
  if raw.len() <= MAX_FILE_BYTES {
    (raw, false)
  } else {
    let end = raw.floor_char_boundary(MAX_FILE_BYTES);
    (&raw[..end], true)
  }
}

/// 生成标准统一 diff（`---` / `+++` / `@@ -a,b +c,d @@`），带脱敏、隐藏变更标注与大小上限。
fn unified_file_diff(
  path: &str,
  from_label: &str,
  to_label: &str,
  before: Option<&str>,
  after: Option<&str>,
  max_output_lines: usize,
) -> LineDiffOutcome {
  let old_raw = before.unwrap_or("");
  let new_raw = after.unwrap_or("");
  let mut truncated = false;
  let mut reasons = Vec::new();

  let (old_clipped, old_byte_trunc) = clip_bytes(old_raw);
  let (new_clipped, new_byte_trunc) = clip_bytes(new_raw);
  if old_byte_trunc || new_byte_trunc {
    truncated = true;
    reasons.push("文件内容超过 64 KB 上限，仅对比前段内容".into());
  }

  let mut old_lines: Vec<&str> = old_clipped.lines().collect();
  let mut new_lines: Vec<&str> = new_clipped.lines().collect();
  if old_lines.len() > MAX_FILE_LINES {
    old_lines.truncate(MAX_FILE_LINES);
    truncated = true;
    reasons.push(format!(
      "旧版文件超过 {MAX_FILE_LINES} 行上限，仅对比前 {MAX_FILE_LINES} 行"
    ));
  }
  if new_lines.len() > MAX_FILE_LINES {
    new_lines.truncate(MAX_FILE_LINES);
    truncated = true;
    reasons.push(format!(
      "新版文件超过 {MAX_FILE_LINES} 行上限，仅对比前 {MAX_FILE_LINES} 行"
    ));
  }

  let (masked_old, red_old) = redact_lines(&old_lines);
  let (masked_new, red_new) = redact_lines(&new_lines);
  let (ops, dp_trunc) = compute_raw_ops(&old_lines, &new_lines);
  if dp_trunc {
    truncated = true;
    reasons.push("差异区域过大，已启用轻量逐行比对".into());
  }
  let (hidden_flags, hidden_changes) = annotate_hidden_ops(
    &ops,
    &old_lines,
    &new_lines,
    &masked_old,
    &masked_new,
  );

  let has_diff =
    ops.iter().any(|op| !matches!(op, RawOp::Equal(_, _)));
  if !has_diff && !truncated {
    return LineDiffOutcome {
      lines: Vec::new(),
      redacted: red_old || red_new,
      hidden_changes: 0,
      truncated: false,
      truncated_reason: None,
    };
  }

  let old_header = match before {
    Some(_) => format!("--- a{path} ({from_label})"),
    None => "--- /dev/null".to_string(),
  };
  let new_header = match after {
    Some(_) => format!("+++ b{path} ({to_label})"),
    None => "+++ /dev/null".to_string(),
  };
  let mut out = vec![old_header, new_header];
  let limit = max_output_lines.min(MAX_HUNK_LINES_PER_FILE);
  let mut emitted_body = 0usize;

  const CONTEXT: usize = 3;
  let mut hunks: Vec<(usize, usize)> = Vec::new();
  for (idx, op) in ops.iter().enumerate() {
    if matches!(op, RawOp::Equal(_, _)) {
      continue;
    }
    let start = idx.saturating_sub(CONTEXT);
    let end = (idx + CONTEXT + 1).min(ops.len());
    if let Some(last) = hunks.last_mut()
      && start <= last.1
    {
      last.1 = last.1.max(end);
    } else {
      hunks.push((start, end));
    }
  }

  'hunks: for (h_start, h_end) in hunks {
    let (mut old_pos, mut new_pos) = (0usize, 0usize);
    for op in &ops[..h_start] {
      match op {
        RawOp::Equal(_, _) => {
          old_pos += 1;
          new_pos += 1;
        }
        RawOp::Delete(_) => old_pos += 1,
        RawOp::Insert(_) => new_pos += 1,
      }
    }
    let (mut old_start, mut new_start) = (None, None);
    let (mut old_count, mut new_count) = (0usize, 0usize);
    for op in &ops[h_start..h_end] {
      match op {
        RawOp::Equal(oi, ni) => {
          old_start.get_or_insert(*oi + 1);
          new_start.get_or_insert(*ni + 1);
          old_count += 1;
          new_count += 1;
        }
        RawOp::Delete(oi) => {
          old_start.get_or_insert(*oi + 1);
          old_count += 1;
        }
        RawOp::Insert(ni) => {
          new_start.get_or_insert(*ni + 1);
          new_count += 1;
        }
      }
    }
    let os = if old_count == 0 {
      old_pos
    } else {
      old_start.unwrap_or(old_pos + 1)
    };
    let ns = if new_count == 0 {
      new_pos
    } else {
      new_start.unwrap_or(new_pos + 1)
    };
    out.push(format!("@@ -{os},{old_count} +{ns},{new_count} @@"));

    for (k, op) in ops.iter().enumerate().take(h_end).skip(h_start) {
      if emitted_body >= limit {
        truncated = true;
        reasons.push(format!("diff 输出已达 {limit} 行上限，已截断"));
        break 'hunks;
      }
      emitted_body += 1;
      match *op {
        RawOp::Equal(oi, _) => {
          out.push(format!(" {}", masked_old[oi]))
        }
        RawOp::Delete(oi) => out.push(format!("-{}", masked_old[oi])),
        RawOp::Insert(ni) => {
          if hidden_flags[k] {
            out.push(format!(
              "+{}  [{HIDDEN_CHANGE_NOTE}]",
              masked_new[ni]
            ));
          } else {
            out.push(format!("+{}", masked_new[ni]));
          }
        }
      }
    }
  }

  let truncated_reason = if truncated {
    reasons.dedup();
    Some(if reasons.is_empty() {
      "diff 输出已达上限，已截断".into()
    } else {
      reasons.join("；")
    })
  } else {
    None
  };
  LineDiffOutcome {
    lines: out,
    redacted: red_old || red_new,
    hidden_changes,
    truncated,
    truncated_reason,
  }
}

fn file_metadata_value(file: &FileSpec) -> Value {
  let mut map = Map::new();
  if file.raw {
    map.insert("raw".into(), Value::Bool(true));
  }
  if file.init_only {
    map.insert("init_only".into(), Value::Bool(true));
  }
  if let Some(mode) = &file.mode {
    map.insert("mode".into(), Value::String(mode.clone()));
  }
  if let Some(owner) = &file.owner {
    map.insert("owner".into(), Value::String(owner.clone()));
  }
  if let Some(on_change) = &file.on_change {
    map.insert("on_change".into(), Value::String(on_change.clone()));
  }
  Value::Object(map)
}

/// 比较两次部署的托管配置文件列表，按 `path` 升序稳定输出。
pub(crate) fn diff_managed_files(
  from_label: &str,
  to_label: &str,
  from_files: &[FileSpec],
  to_files: &[FileSpec],
  only_path: Option<&str>,
) -> Result<(Vec<ServiceFileDiffEntry>, bool, Option<String>), ApiError>
{
  let from_map: BTreeMap<&str, &FileSpec> =
    from_files.iter().map(|f| (f.path.as_str(), f)).collect();
  let to_map: BTreeMap<&str, &FileSpec> =
    to_files.iter().map(|f| (f.path.as_str(), f)).collect();

  let paths: Vec<&str> = if let Some(target) = only_path {
    if !from_map.contains_key(target) && !to_map.contains_key(target)
    {
      return Err(ApiError::not_found(format!(
        "两次部署中都不存在托管配置文件 {target}"
      )));
    }
    vec![target]
  } else {
    from_map
      .keys()
      .chain(to_map.keys())
      .copied()
      .collect::<BTreeSet<_>>()
      .into_iter()
      .collect()
  };

  let mut entries = Vec::new();
  let mut remaining_lines = MAX_TOTAL_FILE_DIFF_LINES;
  let mut any_truncated = false;
  let mut trunc_reason: Option<String> = None;

  for path in paths {
    let before = from_map.get(path).copied();
    let after = to_map.get(path).copied();
    let (status, metadata_changes) = match (before, after) {
      (None, Some(_)) => (DiffStatus::Added, Vec::new()),
      (Some(_), None) => (DiffStatus::Removed, Vec::new()),
      (Some(b), Some(a)) => {
        let (meta, _) = diff_values(
          "file_meta",
          "",
          &file_metadata_value(b),
          &file_metadata_value(a),
        );
        if b.content == a.content && meta.is_empty() {
          continue;
        }
        (DiffStatus::Modified, meta)
      }
      (None, None) => continue,
    };

    if entries.len() >= MAX_FILES_PER_DIFF {
      any_truncated = true;
      trunc_reason = Some(format!(
        "变更文件数超过 {MAX_FILES_PER_DIFF} 个上限，已截断；请指定具体文件路径缩小范围"
      ));
      break;
    }

    let content_changed = match (before, after) {
      (Some(b), Some(a)) => b.content != a.content,
      _ => true,
    };
    if remaining_lines == 0 && content_changed {
      any_truncated = true;
      trunc_reason = Some(format!(
        "总 diff 输出超过 {MAX_TOTAL_FILE_DIFF_LINES} 行上限，已截断；请指定具体文件路径查看"
      ));
      entries.push(ServiceFileDiffEntry {
        path: path.to_string(),
        status,
        diff: String::new(),
        metadata_changes,
        redacted: false,
        hidden_changes: 0,
        truncated: true,
        truncated_reason: trunc_reason.clone(),
      });
      continue;
    }

    let outcome = if content_changed {
      unified_file_diff(
        path,
        from_label,
        to_label,
        before.map(|f| f.content.as_str()),
        after.map(|f| f.content.as_str()),
        remaining_lines,
      )
    } else {
      LineDiffOutcome {
        lines: Vec::new(),
        redacted: false,
        hidden_changes: 0,
        truncated: false,
        truncated_reason: None,
      }
    };

    let body_lines = outcome.lines.len().saturating_sub(2);
    remaining_lines = remaining_lines.saturating_sub(body_lines);
    if outcome.truncated {
      any_truncated = true;
      if trunc_reason.is_none() {
        trunc_reason = outcome.truncated_reason.clone();
      }
    }

    entries.push(ServiceFileDiffEntry {
      path: path.to_string(),
      status,
      diff: outcome.lines.join("\n"),
      metadata_changes,
      redacted: outcome.redacted,
      hidden_changes: outcome.hidden_changes,
      truncated: outcome.truncated,
      truncated_reason: outcome.truncated_reason,
    });
  }

  Ok((entries, any_truncated, trunc_reason))
}
