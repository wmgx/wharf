//! 发布验收（`wharf verify`）的请求、结构化报告与输入校验。

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{ApiError, validate_name};

/// 默认验收总时长上限（秒）。
pub const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 60;
/// 允许配置的最大验收总时长上限（秒）。
pub const MAX_VERIFY_TIMEOUT_SECS: u64 = 300;
/// 单次验收最多允许的指定路径检查项数量。
pub const MAX_VERIFY_PATHS: usize = 20;
/// 路径最大字节长度。
pub const MAX_VERIFY_PATH_LEN: usize = 1024;
/// 关键字最大字节长度。
pub const MAX_VERIFY_KEYWORD_LEN: usize = 256;
/// HTTP 探测读取响应体的字节上限（与 `gateway_http::inspect` 保持一致）。
pub const MAX_VERIFY_BODY_BYTES: usize = 64 * 1024;

/// 单条指定路径验收条件（`--path /x [--status 200] [--keyword ok]` 或 `wharf.toml` 的 `[verify]`）。
#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct VerifyPathCheck {
  /// 要探测的 HTTP 路径，必须以 `/` 开头，禁止协议、主机、`//` 或 `..`。
  pub path: String,
  /// 期望的 HTTP 状态码（100–599）；省略时要求 2xx/3xx 且不得被门禁拦截。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<u16>,
  /// 期望响应体前 64 KiB 内包含的关键字；仅返回是否命中，绝不输出响应正文。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keyword: Option<String>,
  /// 可选端口名（无域名路由或需定向到特定服务端口时使用）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
}

/// `POST /api/verify` 请求体。
#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct VerifyRequest {
  /// 验收目标：服务名或已登记域名。
  pub target: String,
  /// 额外的指定路径检查列表。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub checks: Vec<VerifyPathCheck>,
  /// 验收总时长上限（秒），默认 60，范围 1–300。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timeout_secs: Option<u64>,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VerifyTargetKind {
  Service,
  Route,
  EdgeApp,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VerifyItemStatus {
  Pass,
  Fail,
  Skip,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct VerifyItem {
  /// 检查层：`container`、`port`、`monitor`、`gateway`、`link`、`dns`、`https`、`gate`、`path`、`timeout`。
  pub layer: String,
  /// 检查对象（如服务名、域名、网关→上游、路径等，不含查询参数与凭据）。
  pub subject: String,
  pub status: VerifyItemStatus,
  /// 人类可读的原因说明（绝不含响应正文或凭据）。
  pub detail: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub elapsed_ms: Option<u64>,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct VerifySummary {
  pub passed: usize,
  pub failed: usize,
  pub skipped: usize,
}

impl VerifySummary {
  pub fn from_items(items: &[VerifyItem]) -> Self {
    let mut summary = Self::default();
    for item in items {
      match item.status {
        VerifyItemStatus::Pass => summary.passed += 1,
        VerifyItemStatus::Fail => summary.failed += 1,
        VerifyItemStatus::Skip => summary.skipped += 1,
      }
    }
    summary
  }
}

/// `POST /api/verify` 与 `wharf verify --json` 的结构化验收报告。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct VerifyReport {
  pub ok: bool,
  pub target: String,
  pub target_kind: VerifyTargetKind,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub routes: Vec<String>,
  pub checked_at: DateTime<Utc>,
  pub elapsed_ms: u64,
  pub timeout_secs: u64,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub timed_out: bool,
  pub summary: VerifySummary,
  pub items: Vec<VerifyItem>,
  /// 验收失败且服务存在可回滚历史版本时给出可直接运行的回滚命令（绝不自动回滚）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_command: Option<String>,
  /// 无法直接回滚（如首次部署或外部上游）时的排查与止损提示。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_hint: Option<String>,
}

/// 展示或记录路径时去掉查询参数与锚点，避免泄露 URL 中的敏感参数。
pub fn sanitize_path_for_display(path: &str) -> &str {
  path.split(['?', '#']).next().unwrap_or(path)
}

/// 校验验收路径：只允许相对站内路径（`/` 开头），拒绝绝对 URL、协议相对主机、路径穿越与控制字符。
pub fn validate_verify_path(raw: &str) -> Result<(), ApiError> {
  if raw.is_empty() || raw.len() > MAX_VERIFY_PATH_LEN {
    return Err(ApiError::invalid(format!(
      "验收路径长度须在 1 到 {MAX_VERIFY_PATH_LEN} 字节之间"
    )));
  }
  if !raw.starts_with('/') {
    return Err(
      ApiError::invalid("验收路径必须以 / 开头")
        .with_hint("例如 --path /health 或 --path /api/ready"),
    );
  }
  if raw.starts_with("//")
    || raw.contains("://")
    || raw.contains(['\\', '@', '#'])
    || raw.chars().any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(
      ApiError::invalid("验收路径不能包含主机、协议、空白或特殊分隔字符")
        .with_hint("探测只能发往目标服务自己的端口或已登记域名，请只填以 / 开头的站内路径"),
    );
  }
  let path_only = sanitize_path_for_display(raw);
  if path_only.split('/').any(|seg| {
    let lower = seg.to_ascii_lowercase();
    seg == ".."
      || lower == "%2e%2e"
      || lower == ".%2e"
      || lower == "%2e."
  }) {
    return Err(ApiError::invalid("验收路径不能包含 .. 路径穿越"));
  }
  Ok(())
}

/// 校验单条路径验收条件。
pub fn validate_path_check(
  check: &VerifyPathCheck,
) -> Result<(), ApiError> {
  validate_verify_path(&check.path)?;
  if let Some(code) = check.status
    && !(100..=599).contains(&code)
  {
    return Err(ApiError::invalid(format!(
      "验收期望状态码 {code} 无效，应为 100 到 599"
    )));
  }
  if let Some(keyword) = &check.keyword {
    if keyword.is_empty() || keyword.len() > MAX_VERIFY_KEYWORD_LEN {
      return Err(ApiError::invalid(format!(
        "验收关键字长度须在 1 到 {MAX_VERIFY_KEYWORD_LEN} 字节之间"
      )));
    }
    if keyword.contains('\0') {
      return Err(ApiError::invalid("验收关键字不能包含空字符"));
    }
  }
  if let Some(port) = &check.port {
    validate_name("端口", port)?;
  }
  Ok(())
}

/// 校验 `VerifyRequest` 并返回规范化后的总超时时长（秒）。
pub fn validate_verify_request(
  req: &VerifyRequest,
) -> Result<u64, ApiError> {
  let target = req.target.trim();
  if target.is_empty()
    || target.len() > 253
    || target.contains("://")
    || target.contains(['/', '\\', '@', '?', '#'])
    || target.chars().any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(
      ApiError::invalid("验收目标无效，请填写服务名或已登记域名")
        .with_hint("例如 wharf verify app 或 wharf verify app.example.test --path /health"),
    );
  }
  if req.checks.len() > MAX_VERIFY_PATHS {
    return Err(ApiError::invalid(format!(
      "单次验收最多支持 {MAX_VERIFY_PATHS} 条路径检查"
    )));
  }
  for check in &req.checks {
    validate_path_check(check)?;
  }
  let timeout_secs =
    req.timeout_secs.unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS);
  if !(1..=MAX_VERIFY_TIMEOUT_SECS).contains(&timeout_secs) {
    return Err(ApiError::invalid(format!(
      "验收总超时须在 1 到 {MAX_VERIFY_TIMEOUT_SECS} 秒之间"
    )));
  }
  Ok(timeout_secs)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn validates_paths_and_rejects_ssrf_or_traversal_inputs() {
    for ok in ["/", "/health", "/api/v1/ready?deep=1", "/status.json"]
    {
      assert!(validate_verify_path(ok).is_ok(), "{ok}");
    }
    assert_eq!(
      sanitize_path_for_display("/health?token=secret"),
      "/health"
    );
    for bad in [
      "",
      "health",
      "//evil.example.test/health",
      "http://169.254.169.254/latest/meta-data/",
      "https://evil.example.test/",
      "/a/../../etc/passwd",
      "/%2e%2e/secret",
      "/health@evil.test",
      "/health\\evil",
      "/health #frag",
      "/health\r\nX-Inject: 1",
    ] {
      assert!(validate_verify_path(bad).is_err(), "{bad}");
    }
  }

  #[test]
  fn validates_verify_request_bounds() {
    let req = VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![VerifyPathCheck {
        path: "/health".into(),
        status: Some(200),
        keyword: Some("ok".into()),
        port: None,
      }],
      timeout_secs: None,
    };
    assert_eq!(
      validate_verify_request(&req).unwrap(),
      DEFAULT_VERIFY_TIMEOUT_SECS
    );

    let bad_target = VerifyRequest {
      target: "https://app.example.test/health".into(),
      ..Default::default()
    };
    assert!(validate_verify_request(&bad_target).is_err());

    let bad_timeout = VerifyRequest {
      target: "app".into(),
      timeout_secs: Some(0),
      ..Default::default()
    };
    assert!(validate_verify_request(&bad_timeout).is_err());

    let bad_status = VerifyRequest {
      target: "app".into(),
      checks: vec![VerifyPathCheck {
        path: "/health".into(),
        status: Some(999),
        ..Default::default()
      }],
      timeout_secs: Some(30),
    };
    assert!(validate_verify_request(&bad_status).is_err());
  }
}
