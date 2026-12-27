//! 定时动作只保留选中的字段。摘要也是事件和通知唯一可用的结果文本。

use std::sync::LazyLock;

use regex::Regex;
use reqwest::Url;
use serde_json::Value;
use wharf_api_types::{
  mask_values, secret_detect, service_actions::pick,
};

use crate::log_redact;

const OUTPUT_LIMIT: usize = 2048;
static URL: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"([a-zA-Z][a-zA-Z0-9+.-]*)://[^\s"'<>]*"#).unwrap()
});
static SECRET_QUERY: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"(?i)[?&#](?:access_token|refresh_token|id_token|token|api_key|apikey|secret|password|passwd|auth|signature|sig|session|jwt)=",
  )
  .unwrap()
});
static JWT: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"[a-zA-Z0-9_-]{10,}(?:\.[a-zA-Z0-9_-]{10,}){2}")
    .unwrap()
});
// 返回值中的 UUID 和 JWT（含两个点至少 32 字符）也会命中。
static LONG_TOKEN: LazyLock<Regex> =
  LazyLock::new(|| Regex::new(r"[^\s\p{Han}]{32,}").unwrap());

fn proxy(scheme: &str) -> bool {
  matches!(
    scheme.to_ascii_lowercase().as_str(),
    "vless"
      | "vmess"
      | "trojan"
      | "ss"
      | "ssr"
      | "hysteria"
      | "hysteria2"
      | "hy2"
      | "tuic"
      | "wireguard"
      | "wg"
      | "socks"
      | "socks5"
      | "socks4"
      | "anytls"
      | "juicity"
      | "naive"
      | "snell"
  )
}

pub(super) fn sensitive_value(s: &str) -> bool {
  secret_detect::detect_secret_value(s).is_some()
    || secret_detect::url_credentials(s).next().is_some()
    || SECRET_QUERY.is_match(s)
    || JWT.is_match(s)
    || URL.captures_iter(s).any(|cap| {
      proxy(&cap[1])
        || Url::parse(&cap[0]).is_ok_and(|u| !u.username().is_empty())
    })
    || s
      .split_whitespace()
      .any(|word| secret_detect::known_format(word).is_some())
}

fn sensitive_key(key: &str) -> bool {
  key.split('.').any(|part| {
    matches!(
      part.to_ascii_lowercase().as_str(),
      "password"
        | "passwd"
        | "pass"
        | "secret"
        | "token"
        | "key"
        | "apikey"
        | "api_key"
        | "auth"
        | "authorization"
        | "cookie"
        | "credential"
        | "credentials"
        | "uuid"
        | "subid"
        | "sub_id"
        | "link"
        | "links"
        | "uri"
        | "dsn"
        | "webhook"
        | "private"
        | "private_key"
        | "access_key"
    )
  })
}

fn mask_url(raw: &str, scheme: &str) -> String {
  if proxy(scheme) {
    return format!("{}://***", scheme.to_ascii_lowercase());
  }
  let Ok(url) = Url::parse(raw) else {
    return "***".into();
  };
  let Some(host) = url.host_str() else {
    return "***".into();
  };
  let mut out = format!("{}://{host}", url.scheme());
  if let Some(port) = url.port() {
    out.push_str(&format!(":{port}"));
  }
  if !matches!(url.path(), "" | "/") {
    out.push_str("/***");
  }
  out
}

fn text(s: &str, sensitive: bool, masks: &[String]) -> String {
  let s = log_redact::redact_text(&mask_values(s, masks));
  let trimmed = s.trim();
  let mut out = if let Some((scheme, _)) = trimmed.split_once("://")
    && (proxy(scheme)
      || scheme.eq_ignore_ascii_case("http")
      || scheme.eq_ignore_ascii_case("https"))
  {
    mask_url(trimmed, scheme)
  } else {
    let masked = URL.replace_all(&s, |cap: &regex::Captures| {
      mask_url(&cap[0], &cap[1])
    });
    if sensitive
      || secret_detect::detect_secret_value(&masked).is_some()
      || secret_detect::private_key_header(masked.trim())
      || LONG_TOKEN.is_match(&masked)
    {
      return "***".into();
    }
    masked.replace(char::is_control, " ")
  };
  if let Some((end, _)) = out.char_indices().nth(120) {
    out.truncate(end);
    out.push('…');
  }
  out
}

fn mask_action_output(
  value: &Value,
  masks: &[String],
  path: &str,
  sensitive: bool,
  out: &mut String,
) {
  match value {
    Value::Object(map) => {
      for (key, item) in map {
        if out.len() > OUTPUT_LIMIT {
          break;
        }
        let name = text(key, false, masks);
        let sep = if path.is_empty() { "" } else { "." };
        mask_action_output(
          item,
          masks,
          &format!("{path}{sep}{name}"),
          sensitive || sensitive_key(key),
          out,
        );
      }
    }
    Value::Array(items) => {
      for (index, item) in items.iter().enumerate() {
        if out.len() > OUTPUT_LIMIT {
          break;
        }
        mask_action_output(
          item,
          masks,
          &format!("{path}[{index}]"),
          sensitive,
          out,
        );
      }
    }
    _ => {
      let shown = match value {
        Value::String(s) => text(s, sensitive, masks),
        Value::Number(n) => text(&n.to_string(), sensitive, masks),
        _ => value.to_string(),
      };
      out.push_str(&format!("\n{path}: {shown}"));
    }
  }
}

pub(super) fn summary(
  result: Value,
  fields: &[String],
  masks: &[String],
  elapsed_ms: u128,
) -> String {
  let mut out = format!("状态：成功\n耗时：{elapsed_ms} ms");
  if fields.is_empty() {
    return out;
  }
  let paths: Vec<_> = fields.iter().map(String::as_str).collect();
  let picked = pick(&result, &paths);
  drop(result);
  if let Some(picked) = picked {
    mask_action_output(&picked, masks, "", false, &mut out);
  }
  if out.len() > OUTPUT_LIMIT {
    out.truncate(
      out.floor_char_boundary(OUTPUT_LIMIT - '…'.len_utf8()),
    );
    out.push('…');
  }
  out
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;

  #[test]
  fn masks_selected_fields_before_summary() {
    let data = json!({"items": [{
      "ignore": "WHARF_CANARY_LINK_9f3a7c",
      "selected": {
        "links": [" VLeSs://hidden@host ", "vmess://hidden",
          "https://user:pass@host:8080/d/hidden?token=hidden#hidden"],
        "message": "查看 https://host/?token=hidden 和 http://host/d/hidden",
        "nested": [{"Password":"hidden","uuid":"hidden","TOKEN":12}],
        "id": "12345678-1234-1234-1234-123456789abc",
        "ticket": "abcdefghij.abcdefghij.abcdefghij",
        "pem": "-----BEGIN PRIVATE KEY-----\nhidden",
        "known": {"another-value": "已有 fixture-value 和 another-value"},
        "state": [42, true, null, "正常"]
      }
    }]});
    assert_eq!(
      summary(data.clone(), &[], &[], 7),
      "状态：成功\n耗时：7 ms"
    );
    let out = log_redact::TEST_VALUES.sync_scope(
      vec!["fixture-value".into()].into(),
      || {
        summary(
          data,
          &["items.selected".into()],
          &["another-value".into()],
          7,
        )
      },
    );
    assert!(!out.contains("WHARF_CANARY_LINK_9f3a7c"));
    assert!(!out.contains("hidden"));
    assert!(out.contains("links[0]: vless://***"));
    assert!(out.contains("links[1]: vmess://***"));
    assert!(out.contains("links[2]: https://host:8080/***"));
    assert!(out.contains("查看 https://host 和 http://host/***"));
    assert!(out.contains("nested[0].Password: ***"));
    assert!(out.contains("uuid: ***"));
    assert!(out.contains("TOKEN: ***"));
    assert!(out.contains("selected.id: ***"));
    assert!(out.contains("ticket: ***"));
    assert!(out.contains("pem: ***"));
    assert!(out.contains("known.***: 已有 *** 和 ***"));
    assert!(out.contains("state[0]: 42"));
    assert!(out.contains("state[1]: true"));
    assert!(out.contains("state[2]: null"));
    assert!(out.contains("state[3]: 正常"));
  }

  #[test]
  fn limits_masked_output_on_utf8_boundaries() {
    let data = json!({"info": vec!["好".repeat(121); 8]});
    let out = log_redact::TEST_VALUES
      .sync_scope(Default::default(), || {
        summary(data, &["info".into()], &[], 10)
      });
    assert!(out.contains(&format!("info[0]: {}…", "好".repeat(120))));
    assert!(out.len() <= OUTPUT_LIMIT && out.ends_with('…'));
  }
}
