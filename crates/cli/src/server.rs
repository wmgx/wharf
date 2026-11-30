//! 服务器的直接查询和操作。

use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use wharf_api_types::{
  host_ops::{
    HostUnitAction, HostUnitActionRequest, HostUnitActionResult,
    ImageRemoveRequest, ImageRemoveResult, PlacementRecommendation,
    PortScope, PortStatus, PrunePreview, PruneScope,
    ServerImagesView, ServerPortsView, is_protected_host_unit,
    normalize_host_unit_name, parse_workload_bytes,
  },
  plan::ApplyResponse,
  spec::Region,
};

use crate::{
  client::{CliResult, Client, seg},
  commands::{finish_task, out, pretty},
  files::format_size,
};

#[derive(Subcommand)]
pub enum HostUnitCmd {
  /// 查看单个宿主机程序的当前状态。
  Status { unit: String },
  /// 启动非关键系统宿主机程序。
  Start { unit: String },
  /// 停止非关键系统宿主机程序。
  Stop { unit: String },
  /// 重启非关键系统宿主机程序。
  Restart { unit: String },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PruneOnly {
  Images,
  BuildCache,
}

impl PruneOnly {
  pub fn as_scope(self) -> PruneScope {
    match self {
      Self::Images => PruneScope::Images,
      Self::BuildCache => PruneScope::BuildCache,
    }
  }
}

pub struct PruneOpts {
  pub dry_run: bool,
  pub keep_days: Option<u32>,
  pub only: Option<PruneOnly>,
  pub restore_days: Option<u32>,
}

#[derive(Subcommand)]
pub enum ServerImageCmd {
  /// 列出单台服务器上的本地镜像（按镜像 ID 去重）。
  #[command(visible_alias = "list")]
  Ls {
    name: String,
    /// 只看未占用且未受保护的可删镜像。
    #[arg(long)]
    unused: bool,
  },
  /// 安全点删单个未使用的本地镜像（支持标签、完整 ID 或唯一短 ID）。
  Rm { name: String, image: String },
}

#[derive(Args)]
pub struct PortsArgs {
  pub name: String,
  /// 按监听范围筛选：all / public / private / loopback。
  #[arg(long, value_parser = ["all", "public", "private", "loopback"])]
  pub scope: Option<String>,
  /// 按协议筛选：tcp / udp。
  #[arg(long, value_parser = ["tcp", "udp"])]
  pub proto: Option<String>,
  /// 只看指定端口号。
  #[arg(long)]
  pub port: Option<u16>,
}

#[derive(Args)]
pub struct RecommendArgs {
  /// 预估内存需求，例如 `512m`、`2g`。
  #[arg(long)]
  pub memory: Option<String>,
  /// 预估磁盘需求，例如 `2g`、`10g`。
  #[arg(long)]
  pub disk: Option<String>,
  /// 偏好的地域：cn / overseas。
  #[arg(long, value_parser = ["cn", "overseas"])]
  pub region: Option<String>,
}

pub async fn apt(
  c: &Client,
  name: &str,
  apply: bool,
  security_only: bool,
  j: bool,
) -> CliResult<()> {
  let path = format!("/api/servers/{}/apt", seg(name));
  if security_only {
    if apply {
      let value: String = c
        .put_timeout(&path, &json!({}), Duration::from_secs(900))
        .await?;
      out(j, &value, |v| println!("{v}"));
    } else {
      let value: Value = c
        .get_timeout(
          &format!("{path}?security_only=true"),
          Duration::from_secs(300),
        )
        .await?;
      if !value["security_plan"].is_object() {
        return Err(
          wharf_api_types::ApiError::invalid(
            "控制面不支持 --security-only 预览",
          )
          .into(),
        );
      }
      out(j, &value["security_plan"], |v| {
        println!(
          "{}，读取时间 {}",
          v["source"].as_str().unwrap_or_default(),
          v["checked_at"].as_str().unwrap_or_default(),
        );
        let color =
          std::io::IsTerminal::is_terminal(&std::io::stdout());
        if let Some(packages) = v["packages"].as_array() {
          for pkg in packages {
            let impact = if pkg["high_impact"] == true {
              if color {
                "\x1b[31m高影响\x1b[0m "
              } else {
                "高影响 "
              }
            } else {
              ""
            };
            println!(
              "{impact}{} {} → {}",
              pkg["name"].as_str().unwrap_or_default(),
              pkg["installed"].as_str().unwrap_or_default(),
              pkg["target"].as_str().unwrap_or_default(),
            );
          }
          if packages.is_empty() {
            println!("没有可安装的安全更新");
          }
        }
      });
    }
  } else if apply {
    let value: String = c.post(&path, &json!({})).await?;
    out(j, &value, |v| println!("已开始安装系统更新 {v}"));
  } else {
    let value: Value = c.get(&path).await?;
    out(j, &value, pretty);
  }
  Ok(())
}

pub async fn dirs(
  c: &Client,
  name: &str,
  path: &str,
  j: bool,
) -> CliResult<()> {
  let values: Vec<String> = c
    .get(&format!(
      "/api/servers/{}/dirs?path={}",
      seg(name),
      seg(path)
    ))
    .await?;
  out(j, &values, |dirs| {
    for dir in dirs {
      println!("{dir}");
    }
  });
  Ok(())
}

pub async fn pack(
  c: &Client,
  name: &str,
  path: &str,
  service: Option<&str>,
  j: bool,
) -> CliResult<()> {
  let value: Value = c
    .post_timeout(
      &format!("/api/servers/{}/pack", seg(name)),
      &json!({"path": path, "service": service}),
      Duration::from_secs(16 * 60),
    )
    .await?;
  out(j, &value, pretty);
  Ok(())
}

pub async fn host_units(
  c: &Client,
  name: &str,
  j: bool,
) -> CliResult<()> {
  let units: Value = c
    .get(&format!("/api/servers/{}/host-units", seg(name)))
    .await?;
  out(j, &units, pretty);
  Ok(())
}

pub async fn host_logs(
  c: &Client,
  name: &str,
  unit: &str,
  lines: u32,
  j: bool,
) -> CliResult<()> {
  let logs: String = c
    .get(&format!(
      "/api/servers/{}/host-units/{}/logs?lines={lines}",
      seg(name),
      seg(unit)
    ))
    .await?;
  out(j, &logs, |logs| print!("{logs}"));
  Ok(())
}

pub async fn show_watch_unit(
  c: &Client,
  name: &str,
  unit: &str,
  j: bool,
) -> CliResult<()> {
  let units: Vec<Value> = c
    .get(&format!("/api/servers/{}/host-units", seg(name)))
    .await?;
  let value = units.into_iter().find(|value| value["unit"] == unit);
  let hint = "不带参数现为只读查看；开启请加 --on，关闭请加 --off";
  let status = value
    .as_ref()
    .and_then(|value| value["state"].as_str())
    .unwrap_or("没有在运行");
  let watched = value
    .as_ref()
    .and_then(|value| value["watched"].as_bool())
    .unwrap_or(false);
  out(
    j,
    &json!({"server": name, "unit": unit, "state": status, "watched": watched, "hint": hint}),
    |_| {
      println!(
        "{unit}  {status}  {}\n{hint}",
        if watched { "已监视" } else { "未监视" }
      );
    },
  );
  Ok(())
}

pub async fn watch_unit(
  c: &Client,
  name: &str,
  unit: &str,
  watch: bool,
  j: bool,
) -> CliResult<()> {
  let value: Value = c
    .put(
      &format!(
        "/api/servers/{}/host-units/{}/watch",
        seg(name),
        seg(unit)
      ),
      &json!({"watch": watch}),
    )
    .await?;
  out(j, &value, pretty);
  Ok(())
}

pub async fn usage(c: &Client, name: &str, j: bool) -> CliResult<()> {
  let value: Value = c
    .get(&format!("/api/metrics/usage?server={}", seg(name)))
    .await?;
  out(j, &value, pretty);
  Ok(())
}

pub async fn traffic(
  c: &Client,
  name: &str,
  j: bool,
) -> CliResult<()> {
  let value: Value = c
    .get(&format!("/api/servers/{}/traffic", seg(name)))
    .await?;
  out(j, &value, pretty);
  Ok(())
}

pub async fn sessions(
  c: &Client,
  name: &str,
  end: Option<String>,
  rename: Option<Vec<String>>,
  j: bool,
) -> CliResult<()> {
  let name = seg(name);
  if let Some(session) = end {
    let value: Value = c
      .delete(&format!(
        "/api/servers/{name}/sessions/{}",
        seg(&session)
      ))
      .await?;
    out(j, &value, |_| println!("已结束会话 {session}"));
  } else if let Some(names) = rename {
    let [from, to] = names.as_slice() else {
      return Err(
        wharf_api_types::ApiError::invalid("改名需要旧名和新名")
          .into(),
      );
    };
    let value: Value = c
      .put(
        &format!("/api/servers/{name}/sessions/{}", seg(from)),
        &json!({"to": to}),
      )
      .await?;
    out(j, &value, |_| println!("已将会话 {from} 改名为 {to}"));
  } else {
    let value: Value =
      c.get(&format!("/api/servers/{name}/sessions")).await?;
    out(j, &value, pretty);
  }
  Ok(())
}

fn fmt_bytes(bytes: u64) -> String {
  format_size(bytes, &[" B", " KiB", " MiB", " GiB", " TiB"])
}

pub async fn host_unit(
  c: &Client,
  name: &str,
  cmd: HostUnitCmd,
  j: bool,
) -> CliResult<()> {
  let (action, unit) = match cmd {
    HostUnitCmd::Status { unit } => {
      let normalized = normalize_host_unit_name(&unit)?;
      let units: Vec<Value> = c
        .get(&format!("/api/servers/{}/host-units", seg(name)))
        .await?;
      let found = units.into_iter().find(|u| {
        u["unit"].as_str() == Some(normalized.as_str())
          || u["unit"].as_str() == Some(unit.as_str())
      });
      let value = found.unwrap_or_else(|| {
        json!({
          "server": name,
          "unit": normalized,
          "state": "inactive",
          "watched": false,
          "protected": is_protected_host_unit(&normalized),
        })
      });
      out(j, &value, |v| {
        let u = v["unit"].as_str().unwrap_or(&normalized);
        let st = v["state"].as_str().unwrap_or("inactive");
        let watched = v["watched"].as_bool().unwrap_or(false);
        let protected = v["protected"].as_bool().unwrap_or(false);
        println!(
          "{u}  {st}{}{}",
          if watched { "  已监视" } else { "" },
          if protected { "  受保护" } else { "" }
        );
      });
      return Ok(());
    }
    HostUnitCmd::Start { unit } => (HostUnitAction::Start, unit),
    HostUnitCmd::Stop { unit } => (HostUnitAction::Stop, unit),
    HostUnitCmd::Restart { unit } => (HostUnitAction::Restart, unit),
  };
  let normalized = normalize_host_unit_name(&unit)?;
  let res: HostUnitActionResult = c
    .post_timeout(
      &format!(
        "/api/servers/{}/host-units/{}/action",
        seg(name),
        seg(&normalized)
      ),
      &HostUnitActionRequest { action },
      Duration::from_secs(90),
    )
    .await?;
  out(j, &res, |r| {
    println!(
      "{} {}：{} -> {}（{}ms）",
      r.unit,
      r.action.as_str(),
      r.before_state,
      r.after_state,
      r.duration_ms
    );
  });
  Ok(())
}

pub async fn prune(
  c: &Client,
  name: &str,
  opts: PruneOpts,
  j: bool,
) -> CliResult<()> {
  if opts.dry_run {
    let mut params = Vec::new();
    if let Some(only) = opts.only {
      params.push(format!("only={}", only.as_scope().as_str()));
    }
    if let Some(days) = opts.keep_days {
      params.push(format!("keep_days={days}"));
    }
    if let Some(days) = opts.restore_days {
      params.push(format!("restore_days={days}"));
    }
    let base = format!("/api/servers/{}/prune/preview", seg(name));
    let path = if params.is_empty() {
      base
    } else {
      format!("{base}?{}", params.join("&"))
    };
    let preview: PrunePreview =
      c.get_timeout(&path, Duration::from_secs(100)).await?;
    out(j, &preview, |p| {
      println!(
        "清理预览（{}，范围 {}，保留天数 {}）：预计共释放 {}",
        p.server,
        p.scope.as_str(),
        p.keep_days
          .map_or_else(|| "不限".into(), |d| format!("{d} 天")),
        fmt_bytes(p.total_bytes)
      );
      println!(
        "  可删镜像：{} 个（{}）",
        p.images.len(),
        fmt_bytes(p.image_bytes)
      );
      for img in &p.images {
        let label = if img.tags.is_empty() {
          img.id.clone()
        } else {
          img.tags.join(", ")
        };
        println!("    {}  {}", fmt_bytes(img.size), label);
      }
      println!(
        "  构建缓存：{} 项（{}）",
        p.build_cache_count,
        fmt_bytes(p.build_cache_bytes)
      );
      if p.restore_count > 0 || p.restore_bytes > 0 {
        println!(
          "  恢复留底：{} 份（{}）",
          p.restore_count,
          fmt_bytes(p.restore_bytes)
        );
      }
      for w in &p.warnings {
        println!("  [提示] {w}");
      }
    });
    return Ok(());
  }
  let r: ApplyResponse = c
    .post(
      &format!("/api/servers/{}/prune", seg(name)),
      &json!({
        "restore_days": opts.restore_days,
        "keep_days": opts.keep_days,
        "only": opts.only.map(PruneOnly::as_scope),
      }),
    )
    .await?;
  finish_task(c, &r.run_id, true, j).await
}

pub async fn image(
  c: &Client,
  cmd: ServerImageCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    ServerImageCmd::Ls { name, unused } => {
      let path = if unused {
        format!("/api/servers/{}/images?unused=true", seg(&name))
      } else {
        format!("/api/servers/{}/images", seg(&name))
      };
      let view: ServerImagesView =
        c.get_timeout(&path, Duration::from_secs(30)).await?;
      out(j, &view, |v| {
        println!(
          "{} 镜像：共 {} 个，总计 {}，未占用 {}",
          v.server,
          v.rows.len(),
          fmt_bytes(v.total_bytes),
          fmt_bytes(v.unused_bytes)
        );
        for row in &v.rows {
          let label = if row.tags.is_empty() {
            "<untagged>".to_string()
          } else {
            row.tags.join(", ")
          };
          let state = if row.in_use {
            format!("在用({})", row.used_by_containers.join(","))
          } else if let Some(reason) = &row.protected_reason {
            format!("受保护({reason})")
          } else {
            "未用".into()
          };
          println!(
            "  {}  {:>10}  {}  [{}]",
            row.short_id,
            fmt_bytes(row.size),
            label,
            state
          );
        }
      });
      Ok(())
    }
    ServerImageCmd::Rm { name, image } => {
      let res: ImageRemoveResult = c
        .post_timeout(
          &format!("/api/servers/{}/images/rm", seg(&name)),
          &ImageRemoveRequest { image },
          Duration::from_secs(90),
        )
        .await?;
      out(j, &res, |r| {
        println!(
          "已删除 {} 上的 {}（{}），取消标签 {} 个，删除层 {} 个，预计释放 {}",
          r.server,
          r.target,
          r.image_id,
          r.untagged.len(),
          r.deleted_layers,
          fmt_bytes(r.reclaimed_bytes_estimate)
        );
      });
      Ok(())
    }
  }
}

pub async fn ports(
  c: &Client,
  args: PortsArgs,
  j: bool,
) -> CliResult<()> {
  let mut params = Vec::new();
  if let Some(scope) = args.scope.as_deref() {
    params.push(format!("scope={}", seg(scope)));
  }
  if let Some(proto) = args.proto.as_deref() {
    params.push(format!("proto={}", seg(proto)));
  }
  if let Some(port) = args.port {
    params.push(format!("port={port}"));
  }
  let base = format!("/api/servers/{}/ports", seg(&args.name));
  let path = if params.is_empty() {
    base
  } else {
    format!("{base}?{}", params.join("&"))
  };
  let view: ServerPortsView =
    c.get_timeout(&path, Duration::from_secs(45)).await?;
  out(j, &view, |v| {
    let s = &v.summary;
    println!(
      "{} 监听端口：共 {} 条（监听 {}，正常 {}，未监听 {}，冲突 {}，意外公网 {}，未纳管 {}）",
      v.server,
      s.total,
      s.listening,
      s.ok,
      s.not_listening,
      s.conflict,
      s.unexpected_public,
      s.unmanaged
    );
    for row in &v.ports {
      let scope = match row.scope {
        PortScope::Public => "public",
        PortScope::Private => "private",
        PortScope::Loopback => "loopback",
      };
      let status = match row.status {
        PortStatus::Ok => "ok",
        PortStatus::NotListening => "not_listening",
        PortStatus::Conflict => "conflict",
        PortStatus::UnexpectedPublic => "unexpected_public",
        PortStatus::Unmanaged => "unmanaged",
      };
      let unit = row
        .unit
        .as_deref()
        .map(|u| format!(" ({u})"))
        .unwrap_or_default();
      println!(
        "  {:<4} {:>5}  {:<16} {:<8} {:<17} {}/{}{}",
        row.proto,
        row.port,
        row.addr,
        scope,
        status,
        row.owner_kind,
        row.owner_name,
        unit
      );
    }
  });
  Ok(())
}

pub async fn recommend(
  c: &Client,
  args: RecommendArgs,
  j: bool,
) -> CliResult<()> {
  let mut params = Vec::new();
  if let Some(mem) = args.memory.as_deref() {
    let bytes = parse_workload_bytes(mem)?;
    params.push(format!("memory_mb={}", bytes.div_ceil(1 << 20)));
  }
  if let Some(disk) = args.disk.as_deref() {
    let bytes = parse_workload_bytes(disk)?;
    params.push(format!("disk_mb={}", bytes.div_ceil(1 << 20)));
  }
  if let Some(region) = args.region.as_deref() {
    params.push(format!("region={}", seg(region)));
  }
  let path = if params.is_empty() {
    "/api/servers/recommend".to_string()
  } else {
    format!("/api/servers/recommend?{}", params.join("&"))
  };
  let recs: Vec<PlacementRecommendation> = c.get(&path).await?;
  out(j, &recs, |list| {
    if list.is_empty() {
      println!("暂无候选服务器");
      return;
    }
    for (idx, rec) in list.iter().enumerate() {
      let region = match rec.region {
        Some(Region::Cn) => "cn",
        Some(Region::Overseas) => "overseas",
        None => "-",
      };
      let tag = if !rec.eligible {
        "不可用"
      } else if idx == 0 {
        "推荐"
      } else {
        "候选"
      };
      println!(
        "{:<16} {:<8} {:<6} 评分 {:>5.1}  {}",
        rec.server, region, tag, rec.score, rec.reason
      );
    }
  });
  Ok(())
}
