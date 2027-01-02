use super::output::fmt_ms;
use super::output::out;
use crate::EgressCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::Value;
use serde_json::json;

pub(super) async fn egress(
  c: &Client,
  cmd: Option<EgressCmd>,
  j: bool,
) -> CliResult<()> {
  let v: Value = match cmd {
    Some(EgressCmd::Api {
      server: None,
      off: false,
    }) => c.get("/api/egress").await?,
    Some(EgressCmd::Api { server, .. }) => {
      let server = server.unwrap_or_default();
      c.put("/api/egress", &json!({ "via": server })).await?
    }
    Some(EgressCmd::Check { server, url }) => {
      return crate::probe::egress_check(c, server, url, j).await;
    }
    Some(EgressCmd::Presets) => {
      let v = json!(wharf_api_types::egress::PRESETS
            .iter()
            .map(|(n, d, hosts)| json!({ "name": n, "label": d, "domains": hosts }))
            .collect::<Vec<_>>());
      out(j, &v, |_| {
        for (n, d, hosts) in wharf_api_types::egress::PRESETS {
          println!("{n:<11}{d}：{}", hosts.join(" "));
        }
      });
      return Ok(());
    }
    Some(EgressCmd::Log {
      server,
      limit,
      failed,
      direct,
      via,
      top,
    }) => {
      let mut path =
        format!("/api/egress/log?server={}", seg(&server));
      if let Some(limit) = limit {
        path.push_str(&format!("&limit={limit}"));
      }
      if let Some(filter) = if failed {
        Some("failed")
      } else if direct {
        Some("direct")
      } else if via {
        Some("via")
      } else {
        None
      } {
        path.push_str(&format!("&filter={filter}"));
      }
      if top {
        path.push_str("&top=true");
      }
      let res: wharf_api_types::agent::EgressLogResult =
        c.get(&path).await?;
      out(j, &res, |r| {
        if top {
          if r.top_hosts.is_empty() {
            println!(
              "{} 暂无出口代理记录（累计 {} 条）",
              r.server, r.total_recorded
            );
            return;
          }
          println!(
            "{:<32} {:>6} {:>6} {:>6} {:>6} {:>6} {:>10} {:>10}",
            "目标域名",
            "总计",
            "失败",
            "出口",
            "回退",
            "直连",
            "上传B",
            "下载B"
          );
          for h in &r.top_hosts {
            println!(
              "{:<32} {:>6} {:>6} {:>6} {:>6} {:>6} {:>10} {:>10}",
              h.host,
              h.requests,
              h.failed,
              h.via_exit,
              h.fallback,
              h.direct,
              h.bytes_tx,
              h.bytes_rx
            );
          }
        } else {
          if r.entries.is_empty() {
            println!(
              "{} 暂无匹配的出口代理日志（缓冲容量 {}，累计 {} 条）",
              r.server, r.capacity, r.total_recorded
            );
            return;
          }
          for e in &r.entries {
            let status = e
              .status
              .map(|s| s.to_string())
              .unwrap_or_else(|| "-".into());
            let err = e
              .error
              .as_deref()
              .map(|s| format!("  err={s}"))
              .unwrap_or_default();
            println!(
              "{}  {:<5} {:<8} {:<3} {:>5}ms  tx={}B rx={}B  {}{}",
              fmt_ms(e.at_ms),
              e.mode,
              e.path,
              status,
              e.duration_ms,
              e.bytes_tx,
              e.bytes_rx,
              e.target,
              err
            );
          }
        }
      });
      return Ok(());
    }
    None => c.get("/api/egress").await?,
  };
  out(j, &v, |v| match v["via"].as_str() {
    Some(s) => println!("调厂商 API：按 {s} 出口的规则分流"),
    None => println!("调厂商 API：直连"),
  });
  Ok(())
}
