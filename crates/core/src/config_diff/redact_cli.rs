//! URL 凭据、查询参数、Authorization 头与命令行参数的统一脱敏。

use super::redact::{is_exempt_sensitive_value, is_sensitive_key};

/// 统一判断命令行选项是否为凭据参数（含按可执行文件名识别的短参数）。
pub(super) fn is_sensitive_cli_flag(
  flag: &str,
  cmd_bin: Option<&str>,
) -> bool {
  if !flag.starts_with('-') {
    return false;
  }
  let name = flag.trim_start_matches('-');
  if is_sensitive_key(name) {
    return true;
  }
  (flag == "-p"
    && matches!(
      cmd_bin,
      Some("mysql" | "mariadb" | "mysqldump" | "redis-cli" | "pass")
    ))
    || (flag == "-a" && matches!(cmd_bin, Some("redis-cli")))
    || (matches!(flag, "-u" | "--user")
      && matches!(cmd_bin, Some("curl")))
}

/// 拆解最外层成对双引号或单引号，返回 `(引号字符, 去引号内部切片)`。
pub(super) fn unwrap_quotes(s: &str) -> Option<(&'static str, &str)> {
  if let Some(inner) =
    s.strip_prefix('"').and_then(|r| r.strip_suffix('"'))
  {
    Some(("\"", inner))
  } else if let Some(inner) =
    s.strip_prefix('\'').and_then(|r| r.strip_suffix('\''))
  {
    Some(("'", inner))
  } else {
    None
  }
}

/// 脱敏 HTTP 请求头参数（如 `curl -H "X-Api-Key: plain"`），保留显式引用。
pub(super) fn mask_header_kv(word: &str) -> Option<String> {
  let (quote, inner) = match unwrap_quotes(word) {
    Some((q, inner)) => (Some(q), inner),
    None => (None, word),
  };
  let (name, val) = inner.split_once(':')?;
  if !is_sensitive_key(name) {
    return None;
  }
  let val_trimmed = val.trim();
  if is_exempt_sensitive_value(val_trimmed) {
    return None;
  }
  let masked_inner = format!("{}: ***", name.trim());
  Some(match quote {
    Some(q) => format!("{q}{masked_inner}{q}"),
    None => masked_inner,
  })
}

/// 统一脱敏 URL 凭据：覆盖 `scheme://user:pass@host` 与无冒号 `scheme://token@host`。
pub(super) fn mask_url_credentials(text: &str) -> (String, bool) {
  let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
  for (idx, _) in text.match_indices("://") {
    let scheme_start = text[..idx]
      .rfind(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
      })
      .map(|p| p + 1)
      .unwrap_or(0);
    let scheme = text[scheme_start..idx].to_ascii_lowercase();
    let start = idx + 3;
    let authority = text[start..]
      .split(|c: char| {
        c.is_whitespace()
          || matches!(
            c,
            '/'
              | '?'
              | '#'
              | '\''
              | '"'
              | '<'
              | '>'
              | ','
              | ';'
              | ')'
              | ']'
              | '}'
          )
      })
      .next()
      .unwrap_or("");
    let Some((userinfo, _)) = authority.rsplit_once('@') else {
      continue;
    };
    if userinfo.is_empty() {
      continue;
    }
    if let Some((_, pass)) = userinfo.split_once(':') {
      if !pass.is_empty() && !is_exempt_sensitive_value(pass) {
        spans.push((start, start + userinfo.len(), "***:***"));
      }
    } else if !is_exempt_sensitive_value(userinfo)
      && !(matches!(scheme.as_str(), "ssh" | "git")
        && userinfo.eq_ignore_ascii_case("git"))
    {
      spans.push((start, start + userinfo.len(), "***"));
    }
  }
  if spans.is_empty() {
    return (text.to_string(), false);
  }
  let mut out = text.to_string();
  for (start, end, repl) in spans.into_iter().rev() {
    out.replace_range(start..end, repl);
  }
  (out, true)
}

/// 脱敏 URL 查询参数里的敏感键值（如 `?token=xxx&api_key=yyy`）。
pub(super) fn mask_query_secrets(text: &str) -> (String, bool) {
  let bytes = text.as_bytes();
  let mut spans: Vec<(usize, usize)> = Vec::new();
  let mut i = 0;
  while i < bytes.len() {
    if matches!(bytes[i], b'?' | b'&') {
      let key_start = i + 1;
      let rest = &text[key_start..];
      let end_rel = rest
        .find(|c: char| {
          c.is_whitespace()
            || matches!(
              c,
              '&'
                | '#'
                | '\''
                | '"'
                | '<'
                | '>'
                | ','
                | ';'
                | ')'
                | '}'
            )
        })
        .unwrap_or(rest.len());
      let pair = &rest[..end_rel];
      if let Some((k, v)) = pair.split_once('=')
        && is_sensitive_key(k)
        && !is_exempt_sensitive_value(v)
      {
        let val_start = key_start + k.len() + 1;
        spans.push((val_start, val_start + v.len()));
      }
      i = key_start + end_rel;
    } else {
      i += 1;
    }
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

/// 脱敏 `Authorization:` 头中的明文凭据。
pub(super) fn mask_authorization_header(
  text: &str,
) -> (String, bool) {
  let lower = text.to_ascii_lowercase();
  let mut out = text.to_string();
  let mut changed = false;
  let mut next = text.len();
  for (index, key) in lower
    .match_indices("authorization:")
    .collect::<Vec<_>>()
    .into_iter()
    .rev()
  {
    let after = &text[index + key.len()..];
    let trimmed = after.trim_start();
    let delimiter = |c: char| {
      c.is_whitespace()
        || matches!(c, '\'' | '"' | ';' | '|' | ',' | '}')
    };
    let scheme_end = trimmed.find(delimiter).unwrap_or(trimmed.len());
    let known_scheme = matches!(
      trimmed[..scheme_end].to_ascii_lowercase().as_str(),
      "bearer" | "basic" | "token"
    );
    let cred = if known_scheme {
      trimmed[scheme_end..].trim_start()
    } else {
      trimmed
    };
    let cred_len = cred.find(delimiter).unwrap_or(cred.len());
    let cred_val = &cred[..cred_len];
    if is_exempt_sensitive_value(cred_val) {
      continue;
    }
    let start = text.len() - cred.len();
    let end = (start + cred_len).min(next);
    if start < end {
      out.replace_range(start..end, "***");
      next = start;
      changed = true;
    }
  }
  (out, changed)
}

fn split_shell_words(text: &str) -> Vec<(usize, &str)> {
  let mut words = Vec::new();
  let mut start = None;
  let mut quote = None;
  let mut escaped = false;
  for (idx, c) in text.char_indices() {
    if !escaped
      && quote.is_none()
      && (c.is_whitespace() || matches!(c, ';' | '|' | '&'))
    {
      if let Some(s) = start.take() {
        words.push((s, &text[s..idx]));
      }
      continue;
    }
    start.get_or_insert(idx);
    if escaped {
      escaped = false;
    } else if c == '\\' && quote != Some('\'') {
      escaped = true;
    } else if quote == Some(c) {
      quote = None;
    } else if quote.is_none() && matches!(c, '\'' | '"') {
      quote = Some(c);
    }
  }
  if let Some(s) = start {
    words.push((s, &text[s..]));
  }
  words
}

/// 脱敏命令行参数里的凭据（`--token`/`--password`/`mysql -p`/`redis-cli -a`/`curl -u`/`-H`），
/// 保留显式引用，支持 `sh -c "..."` 嵌套一层展开。
pub(super) fn mask_cli_flags(
  text: &str,
  depth: usize,
) -> (String, bool) {
  let words = split_shell_words(text);
  let mut out = String::with_capacity(text.len());
  let mut end = 0;
  let mut cmd_bin: Option<&str> = None;
  let mut mask_next = false;
  let mut next_is_header = false;
  let mut next_is_shell_script = false;
  let mut changed = false;

  for (w_start, word) in words {
    let gap = &text[end..w_start];
    out.push_str(gap);
    if gap.contains([';', '|', '&']) {
      cmd_bin = None;
      mask_next = false;
      next_is_header = false;
      next_is_shell_script = false;
    }
    let bare = word.trim_matches(['\'', '"']);
    let (key, val) = bare
      .split_once('=')
      .map_or((bare, None), |(k, v)| (k, Some(v)));

    if cmd_bin.is_none()
      && val.is_none()
      && !bare.starts_with('-')
      && !matches!(bare, "sudo" | "env" | "exec" | "command")
    {
      cmd_bin = bare.rsplit('/').next();
    }

    let sensitive_flag = is_sensitive_cli_flag(key, cmd_bin);
    let upper_env = !key.is_empty()
      && key.bytes().all(|c| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_'
      })
      && is_sensitive_key(key);

    if next_is_shell_script {
      next_is_shell_script = false;
      if depth < 2
        && let Some((q, inner)) = unwrap_quotes(word)
      {
        let (inner_masked, c) = mask_cli_flags(inner, depth + 1);
        if c {
          out.push_str(q);
          out.push_str(&inner_masked);
          out.push_str(q);
          changed = true;
        } else {
          out.push_str(word);
        }
      } else {
        out.push_str(word);
      }
    } else if next_is_header {
      next_is_header = false;
      if let Some(masked) = mask_header_kv(word) {
        out.push_str(&masked);
        changed = true;
      } else {
        out.push_str(word);
      }
    } else if mask_next && !bare.starts_with('-') {
      if is_exempt_sensitive_value(bare) {
        out.push_str(word);
      } else {
        out.push_str("***");
        changed = true;
      }
      mask_next = false;
    } else if let Some(v) = val
      && matches!(key, "--header" | "-H")
    {
      if let Some(masked) = mask_header_kv(v) {
        out.push_str(key);
        out.push('=');
        out.push_str(&masked);
        changed = true;
      } else {
        out.push_str(word);
      }
      mask_next = false;
    } else if let Some(v) = val
      && (sensitive_flag || upper_env)
      && !is_exempt_sensitive_value(v)
    {
      out.push_str(key);
      out.push_str("=***");
      changed = true;
      mask_next = false;
    } else if let Some(pass) = key.strip_prefix("-p")
      && !pass.is_empty()
      && matches!(
        cmd_bin,
        Some("mysql" | "mariadb" | "mysqldump" | "redis-cli")
      )
      && !is_exempt_sensitive_value(pass)
    {
      out.push_str("-p***");
      changed = true;
      mask_next = false;
    } else {
      out.push_str(word);
      mask_next = sensitive_flag && val.is_none();
      next_is_header = matches!(bare, "-H" | "--header");
      next_is_shell_script = bare == "-c"
        && matches!(cmd_bin, Some("sh" | "bash" | "ash" | "zsh"));
    }
    end = w_start + word.len();
  }
  out.push_str(&text[end..]);
  (out, changed)
}
