//! AWS Signature Version 4 签名与通用 S3 存储桶操作（HEAD / PUT / ListObjectsV2 / DELETE）。

use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::Method;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{ApiError, ErrorCode};

type HmacSha256 = Hmac<Sha256>;
const MAX_LIST_PAGES: usize = 200;

#[derive(Clone, Copy)]
pub(super) struct SigV4Target<'a> {
  pub endpoint: &'a str,
  pub region: &'a str,
  pub access_key: &'a str,
  pub secret_key: &'a str,
}

fn sha256_hex(data: &[u8]) -> String {
  hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ApiError> {
  let mut mac = HmacSha256::new_from_slice(key)
    .map_err(|_| ApiError::internal("HMAC 密钥初始化失败"))?;
  mac.update(data);
  Ok(mac.finalize().into_bytes().to_vec())
}

fn percent_encode_path(path: &str) -> String {
  let mut out = String::with_capacity(path.len());
  for b in path.bytes() {
    if b.is_ascii_alphanumeric()
      || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/')
    {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

fn percent_encode_query(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for b in raw.bytes() {
    if b.is_ascii_alphanumeric()
      || matches!(b, b'-' | b'_' | b'.' | b'~')
    {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

/// 发起带标准 AWS Signature Version 4 签名的 S3 HTTP 请求（path-style）。
pub(super) async fn sigv4_request(
  client: &reqwest::Client,
  target: SigV4Target<'_>,
  method: Method,
  path: &str,
  query: &[(&str, &str)],
  body: Vec<u8>,
  cancel: &CancellationToken,
) -> Result<(reqwest::StatusCode, String), ApiError> {
  let SigV4Target {
    endpoint,
    region,
    access_key,
    secret_key,
  } = target;
  let parsed = reqwest::Url::parse(endpoint).map_err(|_| {
    ApiError::invalid(format!("S3 endpoint 不是合法 URL：{endpoint}"))
  })?;
  let host_header = match parsed.port() {
    Some(p) => {
      format!("{}:{p}", parsed.host_str().unwrap_or_default())
    }
    None => parsed.host_str().unwrap_or_default().to_string(),
  };
  let base_path = parsed.path().trim_end_matches('/');
  let full_path = if base_path.is_empty() {
    path.to_string()
  } else {
    format!("{base_path}{path}")
  };
  let canonical_uri = percent_encode_path(&full_path);

  let mut sorted_q: Vec<(String, String)> = query
    .iter()
    .map(|(k, v)| (percent_encode_query(k), percent_encode_query(v)))
    .collect();
  sorted_q.sort();
  let canonical_query = sorted_q
    .iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect::<Vec<_>>()
    .join("&");

  let now = Utc::now();
  let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
  let date_stamp = now.format("%Y%m%d").to_string();
  let payload_hash = sha256_hex(&body);

  let canonical_headers = format!(
    "host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
  );
  let signed_headers = "host;x-amz-content-sha256;x-amz-date";
  let canonical_request = format!(
    "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
    method.as_str()
  );

  let scope = format!("{date_stamp}/{region}/s3/aws4_request");
  let string_to_sign = format!(
    "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
    sha256_hex(canonical_request.as_bytes())
  );

  let k_date = hmac_sha256(
    format!("AWS4{secret_key}").as_bytes(),
    date_stamp.as_bytes(),
  )?;
  let k_region = hmac_sha256(&k_date, region.as_bytes())?;
  let k_service = hmac_sha256(&k_region, b"s3")?;
  let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
  let signature =
    hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

  let authorization = format!(
    "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
  );

  let origin = format!("{}://{host_header}", parsed.scheme());
  let url = if canonical_query.is_empty() {
    format!("{origin}{canonical_uri}")
  } else {
    format!("{origin}{canonical_uri}?{canonical_query}")
  };
  let req = client
    .request(method, &url)
    .header("host", host_header)
    .header("x-amz-date", amz_date)
    .header("x-amz-content-sha256", payload_hash)
    .header("authorization", authorization)
    .body(body);

  let resp = tokio::select! {
    _ = cancel.cancelled() => {
      return Err(ApiError::new(ErrorCode::Cancelled, "S3 请求已取消"));
    }
    res = req.send() => res.map_err(|e| {
      ApiError::new(ErrorCode::Provider, format!("连接 S3 接口失败：{e}"))
    })?,
  };
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  Ok((status, text))
}

pub(super) async fn ensure_bucket(
  client: &reqwest::Client,
  target: SigV4Target<'_>,
  bucket: &str,
  cancel: &CancellationToken,
) -> Result<bool, ApiError> {
  let path = format!("/{bucket}");
  let (status, _) = sigv4_request(
    client,
    target,
    Method::HEAD,
    &path,
    &[],
    vec![],
    cancel,
  )
  .await?;
  if status.is_success() {
    return Ok(false);
  }
  if status.as_u16() != 404 {
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "检查 S3 存储桶 {bucket} 返回 HTTP {}",
        status.as_u16()
      ),
    ));
  }
  let body = if target.region == "us-east-1"
    || target.region == "auto"
  {
    vec![]
  } else {
    format!(
        "<CreateBucketConfiguration><LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>",
        target.region
      )
      .into_bytes()
  };
  let (put_status, put_body) = sigv4_request(
    client,
    target,
    Method::PUT,
    &path,
    &[],
    body,
    cancel,
  )
  .await?;
  if put_status.is_success() || put_status.as_u16() == 409 {
    return Ok(put_status.is_success());
  }
  Err(ApiError::new(
    ErrorCode::Provider,
    format!(
      "创建 S3 存储桶 {bucket} 失败（HTTP {}）：{}",
      put_status.as_u16(),
      put_body.chars().take(240).collect::<String>()
    ),
  ))
}

fn xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
  let open = format!("<{tag}>");
  let close = format!("</{tag}>");
  let mut out = Vec::new();
  let mut rest = xml;
  while let Some(start) = rest.find(&open) {
    let after = &rest[start + open.len()..];
    let Some(end) = after.find(&close) else {
      break;
    };
    out.push(xml_unescape(&after[..end]));
    rest = &after[end + close.len()..];
  }
  out
}

fn xml_unescape(raw: &str) -> String {
  raw
    .replace("&amp;", "&")
    .replace("&lt;", "<")
    .replace("&gt;", ">")
    .replace("&quot;", "\"")
    .replace("&apos;", "'")
}

/// 分页清空 S3 桶内对象并删除桶（404 视为已删，幂等）。
pub(super) async fn empty_and_delete_bucket(
  client: &reqwest::Client,
  target: SigV4Target<'_>,
  bucket: &str,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let bucket_path = format!("/{bucket}");
  let mut continuation: Option<String> = None;
  for _ in 0..MAX_LIST_PAGES {
    let mut q: Vec<(&str, &str)> = vec![("list-type", "2")];
    if let Some(tok) = continuation.as_deref() {
      q.push(("continuation-token", tok));
    }
    let (status, body) = sigv4_request(
      client,
      target,
      Method::GET,
      &bucket_path,
      &q,
      vec![],
      cancel,
    )
    .await?;
    if status.as_u16() == 404 {
      return Ok(());
    }
    if !status.is_success() {
      return Err(ApiError::new(
        ErrorCode::Provider,
        format!(
          "列出 S3 存储桶 {bucket} 对象失败（HTTP {}）",
          status.as_u16()
        ),
      ));
    }
    for key in xml_tag_values(&body, "Key") {
      let obj_path = format!("/{bucket}/{key}");
      let (del_status, _) = sigv4_request(
        client,
        target,
        Method::DELETE,
        &obj_path,
        &[],
        vec![],
        cancel,
      )
      .await?;
      if !del_status.is_success() && del_status.as_u16() != 404 {
        return Err(ApiError::new(
          ErrorCode::Provider,
          format!(
            "删除 S3 对象 {bucket}/{key} 失败（HTTP {}）",
            del_status.as_u16()
          ),
        ));
      }
    }
    let truncated = xml_tag_values(&body, "IsTruncated")
      .first()
      .is_some_and(|v| v == "true");
    if !truncated {
      break;
    }
    continuation = xml_tag_values(&body, "NextContinuationToken")
      .into_iter()
      .next();
    if continuation.is_none() {
      break;
    }
  }
  let (status, body) = sigv4_request(
    client,
    target,
    Method::DELETE,
    &bucket_path,
    &[],
    vec![],
    cancel,
  )
  .await?;
  if status.is_success() || status.as_u16() == 404 {
    return Ok(());
  }
  Err(ApiError::new(
    ErrorCode::Provider,
    format!(
      "删除 S3 存储桶 {bucket} 失败（HTTP {}）：{}",
      status.as_u16(),
      body.chars().take(240).collect::<String>()
    ),
  ))
}

pub(super) struct BucketUsage {
  pub bytes: u64,
  pub objects: u64,
  pub truncated: bool,
}

/// 分页统计 S3 存储桶的对象总数与占用字节数（受 `MAX_LIST_PAGES` 保护避免超时）。
pub(super) async fn bucket_usage(
  client: &reqwest::Client,
  target: SigV4Target<'_>,
  bucket: &str,
  cancel: &CancellationToken,
) -> Result<BucketUsage, ApiError> {
  let bucket_path = format!("/{bucket}");
  let mut continuation: Option<String> = None;
  let mut bytes: u64 = 0;
  let mut objects: u64 = 0;
  let mut truncated = false;
  for page in 0..MAX_LIST_PAGES {
    let mut q: Vec<(&str, &str)> = vec![("list-type", "2")];
    if let Some(tok) = continuation.as_deref() {
      q.push(("continuation-token", tok));
    }
    let (status, body) = sigv4_request(
      client,
      target,
      Method::GET,
      &bucket_path,
      &q,
      vec![],
      cancel,
    )
    .await?;
    if status.as_u16() == 404 {
      return Err(ApiError::not_found(format!(
        "S3 存储桶 {bucket} 不存在"
      )));
    }
    if !status.is_success() {
      return Err(ApiError::new(
        ErrorCode::Provider,
        format!(
          "统计 S3 存储桶 {bucket} 占用失败（HTTP {}）",
          status.as_u16()
        ),
      ));
    }
    let sizes = xml_tag_values(&body, "Size");
    let keys = xml_tag_values(&body, "Key");
    objects = objects.saturating_add(keys.len() as u64);
    for s in sizes {
      if let Ok(n) = s.trim().parse::<u64>() {
        bytes = bytes.saturating_add(n);
      }
    }
    let is_more = xml_tag_values(&body, "IsTruncated")
      .first()
      .is_some_and(|v| v == "true");
    if !is_more {
      break;
    }
    if page + 1 == MAX_LIST_PAGES {
      truncated = true;
      break;
    }
    continuation = xml_tag_values(&body, "NextContinuationToken")
      .into_iter()
      .next();
    if continuation.is_none() {
      break;
    }
  }
  Ok(BucketUsage {
    bytes,
    objects,
    truncated,
  })
}
