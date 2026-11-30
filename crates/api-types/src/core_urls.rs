//! 同一控制面可从多个入口访问，调用方仍必须验证同一控制面公钥。

use crate::ApiError;

pub fn candidates(
  primary: &str,
  alternatives: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Vec<String>, ApiError> {
  let mut out = vec![primary.trim_end_matches('/').to_string()];
  for raw in alternatives {
    let raw = raw.as_ref().trim().trim_end_matches('/');
    if raw.is_empty() {
      continue;
    }
    let parsed = reqwest::Url::parse(raw)
      .map_err(|_| ApiError::invalid("备用控制面地址格式无效"))?;
    if !matches!(parsed.scheme(), "https" | "http")
      || parsed.host().is_none()
      || !parsed.username().is_empty()
      || parsed.password().is_some()
      || parsed.query().is_some()
      || parsed.fragment().is_some()
    {
      return Err(ApiError::invalid(
        "最多配置八个控制面入口，备用入口须为不带凭据、查询和片段的 HTTP(S) URL",
      ));
    }
    if out.iter().any(|url| url == raw) {
      continue;
    }
    if out.len() >= 8 {
      return Err(ApiError::invalid("最多配置八个控制面入口"));
    }
    out.push(raw.into());
  }
  Ok(out)
}

#[test]
fn core_candidates_deduplicate_and_reject_embedded_credentials() {
  let urls = candidates(
    "https://core.test/",
    ["https://core.test", "http://backup.test/subpath/"],
  )
  .unwrap();
  assert_eq!(
    urls,
    ["https://core.test", "http://backup.test/subpath"]
  );
  assert!(
    candidates("https://core.test", ["https://user@backup.test"])
      .is_err()
  );
}
