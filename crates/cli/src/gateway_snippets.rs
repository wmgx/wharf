use clap::Args;
use wharf_api_types::{
  ApiError,
  spec::{Change, GatewayScannerSpec},
  view::GatewayView,
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  commands::{changes, out, pretty},
};

#[derive(Args)]
pub struct SnippetArgs {
  gateway: String,
  name: Option<String>,
  /// 管理 extra.d 的文件。
  #[arg(long)]
  extra: bool,
  /// 从文件或标准输入（-）读取片段。
  #[arg(long, requires = "name", conflicts_with = "remove")]
  file: Option<String>,
  #[arg(long, requires = "name")]
  remove: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

pub async fn snippet(
  c: &Client,
  args: SnippetArgs,
  json: bool,
) -> CliResult<()> {
  let GatewayView { mut spec, .. } = c
    .get(&format!("/api/gateways/{}", seg(&args.gateway)))
    .await?;
  let entries = if args.extra {
    &mut spec.extra_d
  } else {
    &mut spec.snippets
  };
  if args.file.is_none() && !args.remove {
    args.apply.check_read_only()?;
    if let Some(name) = &args.name {
      let content = entries.get(name).ok_or_else(|| {
        ApiError::not_found(format!("片段 {name} 不存在"))
      })?;
      out(
        json,
        &serde_json::json!({"name": name, "content": content}),
        |_| println!("{content}"),
      );
    } else {
      out(json, &entries.keys().collect::<Vec<_>>(), |names| {
        for name in names {
          println!("{name}");
        }
      });
    }
    return Ok(());
  }
  let name =
    args.name.ok_or_else(|| ApiError::invalid("缺少片段名称"))?;
  if let Some(file) = args.file {
    let content = (if file == "-" {
      std::io::read_to_string(std::io::stdin())
    } else {
      std::fs::read_to_string(&file)
    })
    .map_err(|error| {
      ApiError::invalid(format!("无法读取文件 {file}：{error}"))
    })?;
    entries.insert(name, content);
  } else {
    entries.remove(&name);
  }
  changes(
    c,
    vec![Change::UpsertGateway {
      name: args.gateway,
      spec,
    }],
    args.apply,
    json,
  )
  .await
}

#[derive(Args)]
pub struct ScannerArgs {
  gateway: String,
  /// 拦截路径（可多次指定）。给出后替换已有的自定义路径。
  #[arg(long, conflicts_with = "off")]
  path: Vec<String>,
  /// 按字面子串匹配且忽略大小写。给出后替换已有的自定义 UA。
  #[arg(long, conflicts_with = "off")]
  user_agent: Vec<String>,
  /// 开关扫描统计。
  #[arg(long, value_parser = ["on", "off"], conflicts_with = "off")]
  stats: Option<String>,
  /// 恢复默认扫描规则并关闭统计。
  #[arg(long)]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

pub async fn scanners(
  c: &Client,
  args: ScannerArgs,
  json: bool,
) -> CliResult<()> {
  let GatewayView { mut spec, .. } = c
    .get(&format!("/api/gateways/{}", seg(&args.gateway)))
    .await?;
  if args.path.is_empty()
    && args.user_agent.is_empty()
    && args.stats.is_none()
    && !args.off
  {
    args.apply.check_read_only()?;
    out(json, &spec.scanner, pretty);
    return Ok(());
  }
  if args.off {
    spec.scanner = None;
  } else {
    let old = spec.scanner.unwrap_or_default();
    spec.scanner = Some(GatewayScannerSpec {
      paths: if args.path.is_empty() {
        old.paths
      } else {
        args.path
      },
      user_agents: if args.user_agent.is_empty() {
        old.user_agents
      } else {
        args.user_agent
      },
      stats: args.stats.map_or(old.stats, |stats| stats == "on"),
    });
  }
  changes(
    c,
    vec![Change::UpsertGateway {
      name: args.gateway,
      spec,
    }],
    args.apply,
    json,
  )
  .await
}

#[cfg(test)]
mod tests {
  use clap::Parser;

  use crate::{Cli, Command, GatewayCmd, RouteCmd};

  #[test]
  fn gateway_snippet_cli_parses() {
    let cli = Cli::try_parse_from([
      "wharf", "gateway", "snippet", "edge", "site", "--extra",
      "--file", "-",
    ])
    .unwrap();
    let Command::Gateway(GatewayCmd::Snippet(args)) = cli.command
    else {
      panic!("应解析为 gateway snippet");
    };
    assert!(args.extra);
    assert_eq!(args.file.as_deref(), Some("-"));

    let route = Cli::try_parse_from([
      "wharf",
      "route",
      "caddy",
      "app.example.test",
      "--snippet",
      "headers",
    ])
    .unwrap();
    assert!(matches!(
      route.command,
      Command::Route(RouteCmd::Caddy { snippet, .. }) if snippet == ["headers"]
    ));
    assert!(
      Cli::try_parse_from([
        "wharf",
        "gateway",
        "logs",
        "edge",
        "--scanners"
      ])
      .is_err()
    );
  }
}
