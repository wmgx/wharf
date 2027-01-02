//! `wharf plan --target` 请求构造与计划影响范围文本渲染。

use std::path::PathBuf;

use wharf_api_types::{
  ApiError,
  plan::{PlanImpactScope, PlanRequest},
};

use crate::{client::CliResult, fleet};

pub(crate) fn build_request(
  file: Option<PathBuf>,
  partial: bool,
  no_defaults: bool,
  targets: Vec<String>,
) -> CliResult<PlanRequest> {
  let req = match file {
    Some(path) => {
      let fleet = fleet::load(&path)?;
      // 完整状态里一定有服务器；没有多半是局部导出的文件，按完整状态会删掉其余一切。
      if !partial && fleet.servers.is_empty() {
        return Err(
          ApiError::invalid(format!(
            "{} 里没有服务器，像是局部的意图文件；按完整期望状态计划会删掉文件里没写的服务、网关和路由",
            path.display()
          ))
          .with_hint("只改文件里写到的对象：加 --partial")
          .suggest(format!("wharf plan -f {} --partial", path.display()))
          .into(),
        );
      }
      if partial {
        PlanRequest {
          partial: Some(fleet),
          no_defaults,
          targets,
          ..Default::default()
        }
      } else {
        PlanRequest {
          fleet: Some(fleet),
          no_defaults,
          targets,
          ..Default::default()
        }
      }
    }
    None => PlanRequest {
      targets,
      ..Default::default()
    },
  };
  Ok(req)
}

pub(crate) fn format_impact_scope_lines(
  scope: &PlanImpactScope,
) -> Vec<String> {
  if let Some(summary) = &scope.summary {
    return vec![format!("影响范围：{summary}")];
  }
  if scope.is_empty() {
    return Vec::new();
  }
  let mut lines = vec!["影响范围：".to_string()];
  if !scope.disrupted_services.is_empty() {
    lines.push(format!(
      "  重建/中断服务：{}",
      scope.disrupted_services.join("、")
    ));
  }
  if !scope.affected_domains.is_empty() {
    lines.push(format!(
      "  受影响域名：{}",
      scope.affected_domains.join("、")
    ));
  }
  if !scope.downstream_services.is_empty()
    || scope.hidden_downstream_services > 0
  {
    let mut desc = scope.downstream_services.join("、");
    if scope.hidden_downstream_services > 0 {
      if !desc.is_empty() {
        desc.push('，');
      }
      desc.push_str(&format!(
        "另有 {} 个不可见",
        scope.hidden_downstream_services
      ));
    }
    lines.push(format!("  下游关联服务：{desc}"));
  }
  lines
}

pub(crate) fn print_impact_scope(scope: &PlanImpactScope) {
  for line in format_impact_scope_lines(scope) {
    println!("{line}");
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{Command, command_paths, describe};

  #[test]
  fn plan_cli_parses_repeatable_target_and_describe_exposes_it() {
    let app = command_paths::app();
    let (cli, _) = command_paths::parse(
      &app,
      &[
        "wharf",
        "plan",
        "-f",
        "fleet.toml",
        "--partial",
        "--target",
        "service/app",
        "--target",
        "route/app.example.test",
        "--brief",
      ],
    )
    .unwrap();
    match cli.command {
      Command::Plan {
        cmd,
        file,
        partial,
        target,
        apply,
        ..
      } => {
        assert!(cmd.is_none());
        assert_eq!(file, Some(PathBuf::from("fleet.toml")));
        assert!(partial);
        assert_eq!(
          target,
          vec!["service/app", "route/app.example.test"]
        );
        assert!(apply.brief);
      }
      _ => panic!("应解析为 Command::Plan"),
    }

    let catalog = describe::commands(&["plan".into()]);
    let commands = catalog["commands"].as_array().unwrap();
    let plan_entry = commands
      .iter()
      .find(|entry| entry["command"] == "wharf plan")
      .expect("应包含 wharf plan 命令描述");
    assert_eq!(plan_entry["effect"], "plan");
    assert_eq!(plan_entry["returns"], "plan");
    let args = plan_entry["args"].as_array().unwrap();
    let target_arg = args
      .iter()
      .find(|arg| arg["arg"] == "--target")
      .expect("wharf plan 描述应暴露 --target 参数");
    assert_eq!(target_arg["repeat"], true);
  }

  #[test]
  fn impact_scope_formats_multiline_and_brief_single_line() {
    let mut scope = PlanImpactScope {
      disrupted_services: vec!["api".into(), "db".into()],
      affected_domains: vec!["app.example.test".into()],
      downstream_services: vec!["worker".into()],
      hidden_downstream_services: 1,
      summary: None,
    };
    let full = format_impact_scope_lines(&scope);
    assert_eq!(
      full,
      vec![
        "影响范围：",
        "  重建/中断服务：api、db",
        "  受影响域名：app.example.test",
        "  下游关联服务：worker，另有 1 个不可见",
      ]
    );
    scope.summary = Some(scope.one_line_summary());
    let brief = format_impact_scope_lines(&scope);
    assert_eq!(brief.len(), 1);
    assert!(brief[0].starts_with("影响范围："));
    assert!(brief[0].contains("api、db"));
    assert!(brief[0].contains("app.example.test"));
    assert!(brief[0].contains("worker"));
  }
}
