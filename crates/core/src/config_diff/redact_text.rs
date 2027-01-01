//! 配置文本、多行字段、Caddy 指令、JSON/KV 与托管配置文件的统一行块脱敏引擎。
//!
//! 脱敏策略：宁可多打码。仅显式 `[[...]]` 与 `${...}` 引用在受控上下文中保留，
//! 其余敏感键、凭据块、Caddy 凭据指令、紧凑 JSON 与已知明文密钥格式一律打码。

use wharf_api_types::secret_detect;

use super::{
  redact::{
    is_exempt_sensitive_value, is_pure_ref_value, is_sensitive_key,
  },
  redact_cli::{
    mask_authorization_header, mask_cli_flags, mask_query_secrets,
    mask_url_credentials, unwrap_quotes,
  },
};

pub(super) struct LineMaskResult {
  pub(super) line: String,
  pub(super) changed: bool,
  pub(super) next_indent: Option<(usize, bool)>,
  pub(super) open_braces: usize,
}

pub(super) fn is_pem_begin(trimmed: &str) -> bool {
  trimmed.contains("-----BEGIN ")
    && (trimmed.contains("PRIVATE KEY")
      || trimmed.contains("SECRET KEY")
      || trimmed.contains("OPENSSH PRIVATE")
      || trimmed.contains("PGP PRIVATE"))
}

fn is_pem_end(trimmed: &str) -> bool {
  trimmed.starts_with("-----END ")
    && (trimmed.contains("PRIVATE KEY")
      || trimmed.contains("SECRET KEY")
      || trimmed.contains("PGP PRIVATE"))
}

/// 脱敏单行内所有 JSON/引号键值（支持紧凑 JSON 与同行多键值，如 `{"a":1,"password":"plain"}`）。
fn mask_quoted_json_kvs(text: &str) -> (String, bool) {
  let bytes = text.as_bytes();
  let mut spans: Vec<(usize, usize)> = Vec::new();
  let mut i = 0;
  while i < bytes.len() {
    let q = bytes[i];
    if q != b'"' && q != b'\'' {
      i += 1;
      continue;
    }
    let key_start = i + 1;
    let mut j = key_start;
    while j < bytes.len() {
      if bytes[j] == b'\\' && j + 1 < bytes.len() {
        j += 2;
        continue;
      }
      if bytes[j] == q {
        break;
      }
      j += 1;
    }
    if j >= bytes.len() {
      break;
    }
    let key = &text[key_start..j];
    let mut k = j + 1;
    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
      k += 1;
    }
    if k < bytes.len()
      && bytes[k] == b':'
      && !text[k..].starts_with("://")
    {
      k += 1;
      while k < bytes.len() && bytes[k].is_ascii_whitespace() {
        k += 1;
      }
      if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
        let vq = bytes[k];
        let val_start = k + 1;
        let mut v_end = val_start;
        while v_end < bytes.len() {
          if bytes[v_end] == b'\\' && v_end + 1 < bytes.len() {
            v_end += 2;
            continue;
          }
          if bytes[v_end] == vq {
            break;
          }
          v_end += 1;
        }
        if v_end < bytes.len() {
          let val = &text[val_start..v_end];
          if is_sensitive_key(key) && !is_exempt_sensitive_value(val)
          {
            spans.push((val_start, v_end));
          }
          i = v_end + 1;
          continue;
        }
      }
    }
    i = j + 1;
  }
  if spans.is_empty() {
    return (text.to_string(), false);
  }
  let mut out = text.to_string();
  for (start, end) in spans.into_iter().rev() {
    out.replace_range(start..end, "***");
  }
  (out, true)
}

/// 脱敏空白分隔的 Caddy/Nginx/Redis 等配置指令：
/// `basic_auth`、`dns <provider> <token|{>`、`header_up`/`header`、行内 `{ ... }` 块
/// 与任意 `<敏感键> <明文值>` 指令。返回 `(结果, 是否脱敏, 新开凭据块深度)`。
fn mask_caddy_directive(
  line: &str,
  depth: usize,
) -> (String, bool, usize) {
  let trimmed = line.trim_start();
  let leading = line.len() - trimmed.len();
  if trimmed.is_empty()
    || trimmed.starts_with('#')
    || trimmed.starts_with("//")
    || trimmed.starts_with('{')
  {
    return (line.to_string(), false, 0);
  }
  let first_end =
    trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
  let raw_first = &trimmed[..first_end];
  let directive = raw_first.to_ascii_lowercase();
  let rest = trimmed[first_end..].trim_start();

  // `basic_auth` / `basicauth`：整块或单行凭据全部打码。
  if matches!(directive.as_str(), "basic_auth" | "basicauth") {
    let opens = trimmed.matches('{').count();
    let closes = trimmed.matches('}').count();
    if opens > closes && trimmed.trim_end().ends_with('{') {
      return (line.to_string(), false, opens - closes);
    }
    if !rest.is_empty() && !is_exempt_sensitive_value(rest) {
      return (
        format!("{}{} ***", &line[..leading], raw_first),
        true,
        opens.saturating_sub(closes),
      );
    }
    return (line.to_string(), false, 0);
  }

  // 行内 `{ ... }` 块（如 `tls { dns cloudflare plain }`、`header { Authorization "Bearer plain" }`）。
  if depth < 2
    && let Some(open_idx) = line.find('{')
    && (open_idx == 0 || line.as_bytes()[open_idx - 1] != b'$')
    && let Some(close_idx) = line.rfind('}')
    && close_idx > open_idx
  {
    let inner = &line[open_idx + 1..close_idx];
    let trailing_space = inner.ends_with(char::is_whitespace);
    let (masked_inner, changed, _) =
      mask_caddy_directive(inner, depth + 1);
    if changed {
      let mut out = String::with_capacity(line.len());
      out.push_str(&line[..=open_idx]);
      out.push_str(&masked_inner);
      if trailing_space
        && !masked_inner.ends_with(char::is_whitespace)
      {
        out.push(' ');
      }
      out.push_str(&line[close_idx..]);
      return (out, true, 0);
    }
  }

  // `dns <provider> <token>` 或 `dns <provider> {`（如 Caddy `tls` DNS 验证块）。
  if directive == "dns" && !rest.is_empty() {
    let prov_end =
      rest.find(char::is_whitespace).unwrap_or(rest.len());
    let arg = rest[prov_end..].trim();
    if arg == "{" {
      return (line.to_string(), false, 1);
    }
    let arg_clean =
      arg.trim_end_matches(';').trim().trim_matches(['"', '\'']);
    if !arg_clean.is_empty() && !is_exempt_sensitive_value(arg_clean)
    {
      let prefix_len = line.len() - rest.len() + prov_end;
      return (format!("{} ***", &line[..prefix_len]), true, 0);
    }
  }

  // `header_up` / `header_down` / `header` / `request_header` / `proxy_set_header`。
  if matches!(
    directive.as_str(),
    "header_up"
      | "header_down"
      | "header"
      | "request_header"
      | "proxy_set_header"
  ) && !rest.is_empty()
  {
    let name_end =
      rest.find(char::is_whitespace).unwrap_or(rest.len());
    let header_name = rest[..name_end]
      .trim_matches(['"', '\''])
      .trim_start_matches(['+', '-', '>']);
    let value_part = rest[name_end..].trim();
    let value_inner = value_part
      .trim_end_matches(';')
      .trim()
      .trim_matches(['"', '\'']);
    if is_sensitive_key(header_name)
      && !value_inner.is_empty()
      && !matches!(value_inner, "{" | "}")
      && !is_exempt_sensitive_value(value_inner)
    {
      let prefix_len = line.len() - rest.len() + name_end;
      return (format!("{} ***", &line[..prefix_len]), true, 0);
    }
  }

  // 通用空白分隔 `<敏感键> <值>`（如 Caddy 块内 `Authorization "Bearer plain"`、`api_token plain`、`requirepass plain`）。
  if !rest.is_empty()
    && !raw_first.ends_with(':')
    && !raw_first.contains('=')
  {
    let key_clean = raw_first
      .trim_matches(['"', '\''])
      .trim_start_matches(['+', '-', '>']);
    let val_clean = rest
      .trim()
      .trim_end_matches(';')
      .trim()
      .trim_matches(['"', '\'']);
    if is_sensitive_key(key_clean)
      && !val_clean.is_empty()
      && !matches!(val_clean, "{" | "}")
      && !val_clean.starts_with('#')
      && !is_exempt_sensitive_value(val_clean)
    {
      return (
        format!("{}{} ***", &line[..leading], raw_first),
        true,
        0,
      );
    }
  }

  (line.to_string(), false, 0)
}

fn strip_inline_hash_comment(s: &str) -> &str {
  if s.starts_with('#') {
    return "";
  }
  for (idx, _) in s.match_indices('#') {
    if idx > 0
      && s[..idx]
        .chars()
        .next_back()
        .is_some_and(char::is_whitespace)
    {
      return s[..idx].trim_end();
    }
  }
  s
}

fn is_yaml_block_scalar_header(s: &str) -> bool {
  let Some(rest) = s.strip_prefix(['|', '>']) else {
    return false;
  };
  rest
    .bytes()
    .all(|b| matches!(b, b'+' | b'-') || b.is_ascii_digit())
}

/// 脱敏单行 `KEY=val` / `key: val` / `- "KEY=val"`；
/// 若值为空或 YAML 块标量（`|`/`>`）则返回 `(基准缩进, 是否允许同缩进列表项)` 以便跟踪后续缩进块。
fn mask_kv_line(line: &str) -> (String, bool, Option<(usize, bool)>) {
  let trimmed = line.trim_start();
  if trimmed.is_empty()
    || trimmed.starts_with('#')
    || trimmed.starts_with("//")
    || trimmed.starts_with('{')
  {
    return (line.to_string(), false, None);
  }
  let leading = line.len() - trimmed.len();
  let (is_seq_item, item_prefix_len, body) =
    match trimmed.strip_prefix("- ") {
      Some(rest) => (true, leading + 2, rest),
      None => (false, leading, trimmed),
    };
  let (body_offset, body) = match body.strip_prefix("export ") {
    Some(rest) => (item_prefix_len + 7, rest),
    None => (item_prefix_len, body),
  };
  // 处理 compose `environment:` 中整段加引号的 `- "DB_PASSWORD=plain"`。
  let body_trim_end = body.trim_end();
  let (outer_quote, work_body, work_offset) =
    match unwrap_quotes(body_trim_end) {
      Some((q, inner)) if !inner.contains(q) => {
        (Some(q), inner, body_offset + 1)
      }
      _ => (None, body, body_offset),
    };

  let eq_pos = work_body.find('=');
  let colon_pos = work_body.find(':').filter(|&idx| {
    !work_body[idx..].starts_with("://")
      && work_body[idx + 1..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\''))
  });
  let sep_idx = match (eq_pos, colon_pos) {
    (Some(e), Some(c)) => e.min(c),
    (Some(e), None) => e,
    (None, Some(c)) => c,
    (None, None) => return (line.to_string(), false, None),
  };
  let raw_key = &work_body[..sep_idx];
  if raw_key.contains(char::is_whitespace)
    && !raw_key.trim().starts_with(['"', '\''])
  {
    return (line.to_string(), false, None);
  }
  let clean_key = raw_key.trim().trim_matches(['"', '\'']);
  if !is_sensitive_key(clean_key) {
    return (line.to_string(), false, None);
  }
  let val_start = sep_idx + 1;
  let after_sep = &work_body[val_start..];
  let ws_len = after_sep.len() - after_sep.trim_start().len();
  let val_trim_end = after_sep[ws_len..].trim_end();
  let (val_no_comma, suffix_comma) =
    match val_trim_end.strip_suffix(',') {
      Some(rest) if outer_quote.is_none() => (rest.trim_end(), ","),
      _ => (val_trim_end, ""),
    };
  let (quote, inner) = if outer_quote.is_none()
    && let Some((q, inner)) = unwrap_quotes(val_no_comma)
  {
    (Some(q), inner)
  } else {
    (None, val_no_comma)
  };
  let inner_trimmed = inner.trim();
  let unquoted_no_comment =
    if quote.is_none() && outer_quote.is_none() {
      strip_inline_hash_comment(inner_trimmed)
    } else {
      inner_trimmed
    };
  // YAML 块标量或下一行缩进值：通知行块扫描器对后续缩进块整块打码。
  if quote.is_none()
    && outer_quote.is_none()
    && (unquoted_no_comment.is_empty()
      || is_yaml_block_scalar_header(unquoted_no_comment))
  {
    return (line.to_string(), false, Some((leading, !is_seq_item)));
  }
  if is_exempt_sensitive_value(inner_trimmed)
    || matches!(inner_trimmed, "{" | "[")
  {
    return (line.to_string(), false, None);
  }
  let prefix_end = work_offset + val_start + ws_len;
  let mut out = String::with_capacity(line.len());
  out.push_str(&line[..prefix_end]);
  match quote {
    Some(q) => {
      out.push_str(q);
      out.push_str("***");
      out.push_str(q);
    }
    None => out.push_str("***"),
  }
  if let Some(oq) = outer_quote {
    out.push_str(oq);
  }
  out.push_str(suffix_comma);
  (out, true, None)
}

/// 替换文本中已知格式的明文密钥 token（含 `/`、`@`、`?`、`&` 分词）。
fn mask_known_tokens(text: &str) -> (String, bool) {
  let mut out = String::with_capacity(text.len());
  let mut changed = false;
  let mut pos = 0;
  let bytes = text.as_bytes();
  let is_delim = |b: u8| {
    b.is_ascii_whitespace()
      || matches!(
        b,
        b'"'
          | b'\''
          | b','
          | b';'
          | b'('
          | b')'
          | b'['
          | b']'
          | b'{'
          | b'}'
          | b'='
          | b':'
          | b'<'
          | b'>'
          | b'/'
          | b'@'
          | b'?'
          | b'&'
      )
  };
  while pos < bytes.len() {
    if is_delim(bytes[pos]) {
      let start = pos;
      while pos < bytes.len() && is_delim(bytes[pos]) {
        pos += 1;
      }
      out.push_str(&text[start..pos]);
    } else {
      let start = pos;
      while pos < bytes.len() && !is_delim(bytes[pos]) {
        pos += 1;
      }
      let token = &text[start..pos];
      if !is_pure_ref_value(token)
        && secret_detect::known_format(token).is_some()
      {
        out.push_str("***");
        changed = true;
      } else {
        out.push_str(token);
      }
    }
  }
  (out, changed)
}

/// 单行统一脱敏入口：依次处理已知密钥、URL 凭据、查询串、Auth 头、命令行、Caddy、JSON/KV 与已知 token 格式。
pub(super) fn redact_single_line(line: &str) -> LineMaskResult {
  let mut cur = crate::log_redact::redact_text(line);
  let mut changed = cur != line;
  let (next, c) = mask_url_credentials(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_query_secrets(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_authorization_header(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_cli_flags(&cur, 0);
  cur = next;
  changed |= c;
  let (next, c, open_braces) = mask_caddy_directive(&cur, 0);
  cur = next;
  changed |= c;
  let (next, c) = mask_quoted_json_kvs(&cur);
  cur = next;
  changed |= c;
  let (next, c, next_indent) = mask_kv_line(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_known_tokens(&cur);
  cur = next;
  changed |= c;
  LineMaskResult {
    line: cur,
    changed,
    next_indent,
    open_braces,
  }
}

/// 逐行脱敏任意配置文本/文件/Caddy/compose：统一跟踪 PEM/PGP 私钥块、敏感键缩进块、Caddy 凭据块。
pub(crate) fn redact_lines(lines: &[&str]) -> (Vec<String>, bool) {
  let mut out = Vec::with_capacity(lines.len());
  let mut any_redacted = false;
  let mut in_pem_key = false;
  let mut secret_indent: Option<(usize, bool)> = None;
  let mut brace_depth: usize = 0;

  for &line in lines {
    let trimmed = line.trim();
    if in_pem_key {
      out.push("***".to_string());
      any_redacted = true;
      if is_pem_end(trimmed) {
        in_pem_key = false;
      }
      continue;
    }
    if is_pem_begin(trimmed) {
      out.push("***".to_string());
      any_redacted = true;
      if !trimmed.contains("-----END ") {
        in_pem_key = true;
      }
      continue;
    }
    if brace_depth > 0 {
      let opens = line.matches('{').count();
      let closes = line.matches('}').count();
      if trimmed == "}"
        || trimmed.starts_with("} ")
        || trimmed.is_empty()
        || trimmed.starts_with('#')
        || is_pure_ref_value(trimmed)
      {
        out.push(line.to_string());
      } else {
        let leading = line.len() - line.trim_start().len();
        out.push(format!("{}***", &line[..leading]));
        any_redacted = true;
      }
      brace_depth =
        brace_depth.saturating_add(opens).saturating_sub(closes);
      continue;
    }
    if let Some((base_indent, allow_same_seq)) = secret_indent {
      if trimmed.is_empty() {
        out.push(line.to_string());
        continue;
      }
      let cur_indent = line.len() - line.trim_start().len();
      let in_block = cur_indent > base_indent
        || (allow_same_seq
          && cur_indent == base_indent
          && trimmed.starts_with("- "));
      if in_block {
        if is_pure_ref_value(trimmed) {
          out.push(line.to_string());
        } else {
          out.push(format!("{}***", &line[..cur_indent]));
          any_redacted = true;
        }
        continue;
      }
      secret_indent = None;
    }

    let res = redact_single_line(line);
    any_redacted |= res.changed;
    if let Some(indent) = res.next_indent {
      secret_indent = Some(indent);
    }
    brace_depth = brace_depth.saturating_add(res.open_braces);
    out.push(res.line);
  }
  (out, any_redacted)
}
