//! `wharf route explain`：只读推演单条 HTTP 请求命中的路由规则与最终去向。

use clap::Args;
use wharf_api_types::{
  ApiError,
  route_explain::{
    RouteExplainHeader, RouteExplainRequest, RouteExplainStatus,
    RouteExplainView,
  },
};

use super::{CliResult, Client, out};

#[derive(Args)]
pub struct RouteExplainArgs {
  /// 要推演的完整 URL 或 域名/路径，例如 https://app.example.test/api/v1。
  pub url: String,
  /// HTTP 方法，默认 GET。
  #[arg(long, default_value = "GET")]
  pub method: String,
  /// 模拟来源 IP（IPv4 或 IPv6）。
  #[arg(long, value_name = "IP")]
  pub ip: Option<String>,
  /// 模拟来源请求头（格式 名:值），可重复传入；敏感头值不回显、不写日志。
  #[arg(long = "header", value_name = "NAME:VALUE")]
  pub headers: Vec<String>,
}

fn parse_header_arg(
  raw: &str,
) -> Result<RouteExplainHeader, ApiError> {
  let Some((name, value)) = raw.split_once(':') else {
    return Err(
      ApiError::invalid("请求头格式不对，应为 名:值")
        .with_hint("例如：--header Origin:https://app.example.test"),
    );
  };
  let name = name.trim();
  if name.is_empty() {
    return Err(
      ApiError::invalid("请求头名称不能为空")
        .with_hint("例如：--header Origin:https://app.example.test"),
    );
  }
  if value.contains('\r') || value.contains('\n') {
    return Err(ApiError::invalid(format!(
      "请求头 {name} 的值不能包含换行符"
    )));
  }
  Ok(RouteExplainHeader {
    name: name.to_string(),
    value: value.trim().to_string(),
  })
}

fn build_request(
  args: RouteExplainArgs,
) -> Result<RouteExplainRequest, ApiError> {
  let headers = args
    .headers
    .iter()
    .map(String::as_str)
    .map(parse_header_arg)
    .collect::<Result<Vec<_>, _>>()?;
  Ok(RouteExplainRequest {
    url: args.url,
    method: Some(args.method),
    ip: args.ip,
    headers,
  })
}

pub(super) async fn run_explain(
  c: &Client,
  args: RouteExplainArgs,
  j: bool,
) -> CliResult<()> {
  let req = build_request(args)?;
  let view: RouteExplainView =
    c.post("/api/routes/explain", &req).await?;
  out(j, &view, |v| print!("{}", format_explain(v)));
  Ok(())
}

fn format_explain(v: &RouteExplainView) -> String {
  use std::fmt::Write;
  let mut out = String::new();
  let query_mark = if v.request.has_query { "?…" } else { "" };
  let _ = write!(
    out,
    "请求：{} {}://{}{}{query_mark}",
    v.request.method,
    v.request.scheme,
    v.request.hostname,
    v.request.path
  );
  if let Some(ip) = &v.request.ip {
    let _ = write!(out, " · 来源 {ip}");
  }
  if !v.request.header_names.is_empty() {
    let _ =
      write!(out, " · 请求头 {}", v.request.header_names.join(", "));
  }
  out.push('\n');
  match &v.gateway {
    Some(gw) => {
      let _ = writeln!(
        out,
        "路由：{} · 入口：{gw}（{}）",
        v.matched_route, v.gateway_kind
      );
    }
    None => {
      let _ = writeln!(
        out,
        "路由：{} · 类型：{}",
        v.matched_route, v.gateway_kind
      );
    }
  }
  for (idx, step) in v.steps.iter().enumerate() {
    let tag = match step.status {
      RouteExplainStatus::Hit => "命中",
      RouteExplainStatus::Miss => "未命中",
      RouteExplainStatus::Unknown => "无法判断",
    };
    let fields = if step.fields.is_empty() {
      String::new()
    } else {
      format!(" [{}]", step.fields.join(", "))
    };
    let _ = writeln!(
      out,
      "  {}. [{tag}] {}{fields}：{}",
      idx + 1,
      step.label,
      step.detail
    );
  }
  if !v.modifiers.is_empty() {
    out.push_str("附加改写：\n");
    for m in &v.modifiers {
      let fields = if m.fields.is_empty() {
        String::new()
      } else {
        format!("[{}] ", m.fields.join(", "))
      };
      let _ = writeln!(out, "  - {fields}{}", m.detail);
    }
  }
  let _ = writeln!(out, "结论：{}", v.conclusion);
  out
}

#[cfg(test)]
mod tests {
  use wharf_api_types::route_explain::{
    RouteExplainDestination, RouteExplainInput,
    RouteExplainOutcomeKind, RouteExplainStep,
  };

  use super::*;
  use crate::{Command, RouteCmd, command_paths};

  #[test]
  fn parses_route_explain_cli_flags() {
    let app = command_paths::app();
    let (cli, _) = command_paths::parse(
      &app,
      &[
        "wharf",
        "route",
        "explain",
        "https://app.example.test/api/v1?k=v",
        "--method",
        "POST",
        "--ip",
        "203.0.113.10",
        "--header",
        "Origin: https://ok.example.test",
        "--header",
        "Authorization: Bearer tok",
      ],
    )
    .unwrap();
    let Command::Route(RouteCmd::Explain(args)) = cli.command else {
      panic!("期望 RouteCmd::Explain");
    };
    let req = build_request(args).unwrap();
    assert_eq!(req.url, "https://app.example.test/api/v1?k=v");
    assert_eq!(req.method.as_deref(), Some("POST"));
    assert_eq!(req.ip.as_deref(), Some("203.0.113.10"));
    assert_eq!(req.headers.len(), 2);
    assert_eq!(req.headers[0].name, "Origin");
    assert_eq!(req.headers[0].value, "https://ok.example.test");
    assert_eq!(req.headers[1].name, "Authorization");
    assert_eq!(req.headers[1].value, "Bearer tok");
  }

  #[test]
  fn invalid_header_error_never_echoes_secret_value() {
    let err = parse_header_arg("super-secret-value-without-colon")
      .unwrap_err();
    assert!(
      !err.message.contains("super-secret-value-without-colon")
    );
  }

  #[test]
  fn format_explain_includes_statuses_fields_and_conclusion() {
    let view = RouteExplainView {
      request: RouteExplainInput {
        scheme: "https".into(),
        hostname: "app.example.test".into(),
        path: "/api/v1".into(),
        has_query: true,
        method: "GET".into(),
        ip: Some("203.0.113.10".into()),
        header_names: vec!["Authorization".into()],
      },
      matched_route: "app.example.test".into(),
      gateway: Some("gw1".into()),
      gateway_kind: "caddy".into(),
      failover: None,
      steps: vec![
        RouteExplainStep {
          rule: "deny_paths".into(),
          label: "屏蔽路径".into(),
          status: RouteExplainStatus::Miss,
          fields: vec!["deny_paths".into()],
          detail: "路径 /api/v1 未命中屏蔽规则".into(),
          http_status: None,
          target: None,
          terminal: false,
        },
        RouteExplainStep {
          rule: "rate_limit".into(),
          label: "来源限速".into(),
          status: RouteExplainStatus::Unknown,
          fields: vec!["rate_limit".into()],
          detail: "每分钟上限 60 次".into(),
          http_status: Some(429),
          target: None,
          terminal: false,
        },
        RouteExplainStep {
          rule: "primary_upstream".into(),
          label: "主上游转发".into(),
          status: RouteExplainStatus::Hit,
          fields: vec!["service".into()],
          detail: "转发至服务 app:http".into(),
          http_status: None,
          target: Some("127.0.0.1:20001".into()),
          terminal: true,
        },
      ],
      modifiers: vec![],
      has_unknown: true,
      destination: RouteExplainDestination {
        kind: RouteExplainOutcomeKind::Upstream,
        http_status: None,
        target: Some("127.0.0.1:20001".into()),
        service: Some("app".into()),
        port: Some("http".into()),
        link: Some("local".into()),
        upstream_path: Some("/api/v1".into()),
        upstream_host: None,
        backup_upstreams: vec![],
        upstream_protocol: None,
        preserves_query: false,
      },
      conclusion: "经入口 gw1 转发至服务 app:http（127.0.0.1:20001） 路径 /api/v1（前提：通过无法静态判断的 来源限速）".into(),
    };
    let text = format_explain(&view);
    assert!(text.contains("[未命中] 屏蔽路径 [deny_paths]"));
    assert!(text.contains("[无法判断] 来源限速 [rate_limit]"));
    assert!(text.contains("[命中] 主上游转发 [service]"));
    assert!(text.contains("结论：经入口 gw1"));
    assert!(text.contains("/api/v1?…"));
  }
}
