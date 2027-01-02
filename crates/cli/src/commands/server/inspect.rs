use super::super::output::out;
use crate::ServerCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::json;

pub(super) async fn exposure(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Exposure {
    name,
    refresh,
    ack,
    unack,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::view::{ExposureView, risk_text};
  let base = format!("/api/servers/{}/exposure", seg(&name));
  if refresh {
    let _: ExposureView =
      c.post(&format!("{base}/refresh"), &json!({})).await?;
  }
  if let Some(raw) = ack.as_ref().or(unack.as_ref()) {
    let ports: Vec<_> = raw.split(',').map(str::trim).collect();
    let _: ExposureView = c
      .post(
        &format!("{base}/ack"),
        &json!({"ports":ports,"acked":ack.is_some()}),
      )
      .await?;
  }
  let v: ExposureView = c.get(&base).await?;
  out(j, &v, |v| {
    if v.outdated {
      println!("agent 版本太旧，没有数据");
      return;
    }
    if let Some(error) =
      v.cloud.as_ref().and_then(|c| c.error.as_ref())
    {
      println!("云防火墙核对失败，{error}");
    }
    if v.checked_at.is_none() {
      println!("还没有检查过");
      return;
    }
    let extra = if v.ports.iter().any(|p| p.reach.is_some()) {
      "  公网可达性"
    } else {
      ""
    };
    println!("本机监听\n协议/端口  地址  归属  名字  状态{extra}");
    for p in &v.ports {
      let address = p.family.as_ref().map_or_else(
        || p.addr.clone(),
        |family| format!("{} ({family})", p.addr),
      );
      let reach = match p.reach.as_deref() {
        Some("open") => "  公网可达",
        Some("limited") => "  部分来源可达",
        Some("closed") => "  公网连不到",
        Some(_) => "  未知",
        None => "",
      };
      println!(
        "{}/{}  {}  {}  {}  {}{reach}",
        p.proto,
        p.port,
        address,
        p.owner,
        p.name,
        if p.expected {
          "预期"
        } else if p.acked {
          "已确认"
        } else if p.reach.as_deref() == Some("closed") {
          "无需确认"
        } else {
          "未确认"
        }
      );
    }
    if let Some(cloud) = &v.cloud
      && !cloud.unused.is_empty()
    {
      println!("放行了但没有程序在用\n规则  协议/端口  来源");
      for r in &cloud.unused {
        let ports = if r.ports.is_empty() {
          "全部"
        } else {
          &r.ports
        };
        println!("{}  {}/{}  {}", r.rule, r.proto, ports, r.source);
      }
    }
    println!("权限较大的容器\n容器  所属  风险");
    for r in &v.risks {
      println!(
        "{}  {}  {}",
        r.container,
        if r.own {
          "Wharf 自身"
        } else {
          r.service.as_deref().unwrap_or("未纳管")
        },
        r.risks
          .iter()
          .map(|c| risk_text(c))
          .collect::<Vec<_>>()
          .join("、")
      );
    }
  });
  Ok(())
}

pub(super) async fn disk(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Disk { name, measure } = cmd else {
    unreachable!()
  };
  let path = format!("/api/servers/{}/disk", seg(&name));
  let mut v: wharf_api_types::view::DiskView = if measure {
    c.post(&format!("{path}/measure"), &json!({})).await?
  } else {
    c.get(&path).await?
  };
  v.rows.sort_by_key(|r| std::cmp::Reverse(r.total));
  out(j, &v, |v| {
    if v.rows.is_empty() && v.ghost_files.is_empty() {
      println!("还没有测量结果，用 --measure 现在测一次");
      return;
    }
    let sz = |b: u64| {
      let b = b as f64;
      if b >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1}G", b / 1024.0 / 1024.0 / 1024.0)
      } else {
        format!("{:.0}M", b / 1024.0 / 1024.0)
      }
    };
    if !v.rows.is_empty() {
      println!(
        "{:<24}{:>8}{:>8}{:>8}{:>8}{:>8}{:>10}",
        "服务",
        "合计",
        "数据",
        "日志",
        "数据卷",
        "可写层",
        "7 天增长"
      );
      for r in &v.rows {
        let name = if r.shared {
          format!("{}（共用卷）", r.name)
        } else {
          r.name.clone()
        };
        let week = match r.week {
          Some(w) if w >= 0 => format!("+{}", sz(w as u64)),
          Some(w) => format!("-{}", sz(w.unsigned_abs())),
          None => "-".into(),
        };
        println!(
          "{name:<24}{:>8}{:>8}{:>8}{:>8}{:>8}{week:>10}",
          sz(r.total),
          sz(r.data),
          sz(r.logs),
          sz(r.vols),
          sz(r.writable)
        );
      }
      for r in &v.rows {
        if let Some(hint) = &r.writable_hint {
          println!("提示 [{}]：{hint}", r.name);
        }
      }
    }
    if !v.ghost_files.is_empty() {
      println!(
        "\n未释放的已删除大文件（合计 {}，重启对应容器/进程可释放）：",
        sz(v.ghost_bytes)
      );
      for f in &v.ghost_files {
        let owner = match (&f.service, &f.container_name) {
          (Some(svc), Some(cname)) => format!("{svc}/{cname}"),
          (Some(svc), None) => svc.clone(),
          (None, Some(cname)) => cname.clone(),
          (None, None) => {
            format!("宿主机 pid={} {}", f.pid, f.process)
          }
        };
        println!("  {:>8}  {:<28}  {}", sz(f.bytes), owner, f.path);
      }
    }
  });
  Ok(())
}
