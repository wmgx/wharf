//! 纯 DNS 记录纳管、解析发现导入与换根域名子命令。

use clap::Subcommand;
use wharf_api_types::{
  ApiError, ErrorCode,
  external::{
    DnsDiscoverItem, DnsDiscoverMode, DnsDiscoverResponse,
    MigrateZoneRequest,
  },
  plan::Plan,
  spec::{
    Change, LinkMode, ManagedDnsSpec, ManagedDnsType, RouteDnsMode,
    RouteSpec,
  },
  view::DnsRecordView,
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  commands::{apply_prepared_plan, changes, out},
  print,
};

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum DnsCmd {
  /// 列出所有 Wharf 纳管的纯 DNS 记录。
  List {
    #[arg(long)]
    host: Option<String>,
    #[arg(long = "type", value_name = "TYPE")]
    record_type: Option<String>,
    #[arg(long)]
    zone: Option<String>,
  },
  /// 查看单条纯 DNS 记录详情。
  Show { id: String },
  /// 新增一条纯 DNS 记录（支持 A、AAAA、CNAME、TXT、MX、SRV，A/AAAA 支持 @server:<服务器>）。
  Add {
    hostname: String,
    #[arg(long = "type", value_name = "TYPE")]
    record_type: String,
    #[arg(long, value_name = "CONTENT")]
    value: String,
    /// 自定义记录 ID；不传时默认为 <hostname>-<type>。
    #[arg(long)]
    id: Option<String>,
    /// TTL（秒），1 表示自动。
    #[arg(long)]
    ttl: Option<u32>,
    /// 开启 Cloudflare 代理（仅 A、AAAA、CNAME 支持）。
    #[arg(long)]
    proxied: bool,
    /// MX / SRV 优先级。
    #[arg(long)]
    priority: Option<u16>,
    /// SRV 权重。
    #[arg(long)]
    weight: Option<u16>,
    /// SRV 端口。
    #[arg(long)]
    port: Option<u16>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看或修改已有纯 DNS 记录；不传修改参数时只读输出当前配置。
  Set {
    id: String,
    #[arg(long, value_name = "CONTENT")]
    value: Option<String>,
    #[arg(long, conflicts_with = "unset_ttl")]
    ttl: Option<u32>,
    /// 清除自定义 TTL（恢复自动）。
    #[arg(long)]
    unset_ttl: bool,
    #[arg(long, conflicts_with = "no_proxied")]
    proxied: bool,
    #[arg(long)]
    no_proxied: bool,
    #[arg(long)]
    priority: Option<u16>,
    #[arg(long)]
    weight: Option<u16>,
    #[arg(long)]
    port: Option<u16>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 删除一条已纳管的纯 DNS 记录。
  Rm {
    id: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 扫描 Cloudflare 账号下尚未被 Wharf 纳管的 DNS 解析记录。
  Discover {
    #[arg(long)]
    account: Option<String>,
    #[arg(long)]
    zone: Option<String>,
    /// 只显示指向已知 Wharf 服务器或隧道的记录。
    #[arg(long)]
    only_servers: bool,
  },
  /// 将远端已有 DNS 记录导入为纯 DNS 记录或路由（通过 plan 接管所有权）。
  Import {
    hostname: String,
    #[arg(long = "type", value_name = "TYPE")]
    record_type: Option<String>,
    /// 同域名同类型多条记录时按记录值精确筛选。
    #[arg(long, value_name = "CONTENT")]
    value: Option<String>,
    #[arg(long)]
    account: Option<String>,
    #[arg(long)]
    zone: Option<String>,
    /// 导入为纯 DNS 记录时的自定义 ID。
    #[arg(long)]
    id: Option<String>,
    /// 若记录指向某台 Wharf 服务器公网 IP，导入为 @server:<服务器> 动态跟随。
    #[arg(long, conflicts_with = "to_route")]
    follow_server: bool,
    /// 导入为路由（要求记录指向已知服务器或隧道）。
    #[arg(long)]
    to_route: bool,
    #[arg(long, requires = "to_route", conflicts_with = "upstream")]
    service: Option<String>,
    #[arg(long, requires = "to_route", conflicts_with = "service")]
    upstream: Option<String>,
    #[arg(long, requires = "to_route")]
    gateway: Option<String>,
    #[arg(long, requires = "to_route")]
    port: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 将旧根域名下的路由（及可选纯 DNS 记录）整体迁移到新根域名，默认在旧域名保留 301 跳转。
  MigrateZone {
    #[arg(long)]
    from: String,
    #[arg(long)]
    to: String,
    /// 只迁移指定子域名或完整域名，可重复传参。
    #[arg(long)]
    only: Vec<String>,
    /// 排除指定子域名或完整域名，可重复传参。
    #[arg(long)]
    exclude: Vec<String>,
    /// 直接删除旧域名路由，不保留 301 跳转。
    #[arg(long)]
    no_redirect: bool,
    /// 同步迁移旧根域下纳管的纯 DNS 记录。
    #[arg(long)]
    include_dns: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

fn parse_dns_type(raw: &str) -> Result<ManagedDnsType, ApiError> {
  ManagedDnsType::parse(raw).ok_or_else(|| {
    ApiError::invalid(format!("不支持的 DNS 记录类型 '{raw}'"))
      .with_hint("可选：A、AAAA、CNAME、TXT、MX、SRV")
  })
}

fn default_id(hostname: &str, ty: ManagedDnsType) -> String {
  format!("{hostname}-{}", ty.as_str().to_ascii_lowercase())
}

fn normalize_host(raw: &str) -> String {
  raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn check_add_id_free(
  existing: &[DnsRecordView],
  id: &str,
  ty: ManagedDnsType,
) -> Result<(), ApiError> {
  if existing.iter().any(|r| r.id == id) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("DNS 记录 {id} 已存在"),
      )
      .with_hint(format!(
        "修改请用 wharf network dns set {id}；同域名多条 {} 记录请传 --id <自定义ID>",
        ty.as_str()
      )),
    );
  }
  Ok(())
}

struct SetEdits {
  value: Option<String>,
  ttl: Option<u32>,
  unset_ttl: bool,
  proxied: bool,
  no_proxied: bool,
  priority: Option<u16>,
  weight: Option<u16>,
  port: Option<u16>,
}

impl SetEdits {
  fn has_edits(&self) -> bool {
    self.value.is_some()
      || self.ttl.is_some()
      || self.unset_ttl
      || self.proxied
      || self.no_proxied
      || self.priority.is_some()
      || self.weight.is_some()
      || self.port.is_some()
  }

  fn apply_to(self, spec: &mut ManagedDnsSpec) {
    if let Some(v) = self.value {
      spec.content = v;
    }
    if self.unset_ttl {
      spec.ttl = None;
    } else if let Some(t) = self.ttl {
      spec.ttl = Some(t);
    }
    if self.proxied {
      spec.proxied = true;
    } else if self.no_proxied {
      spec.proxied = false;
    }
    if let Some(p) = self.priority {
      spec.priority = Some(p);
    }
    if let Some(w) = self.weight {
      spec.weight = Some(w);
    }
    if let Some(p) = self.port {
      spec.port = Some(p);
    }
  }
}

fn select_import_item(
  items: &[DnsDiscoverItem],
  host: &str,
  record_type: Option<ManagedDnsType>,
  value: Option<&str>,
) -> Result<DnsDiscoverItem, ApiError> {
  let matched: Vec<&DnsDiscoverItem> = items
    .iter()
    .filter(|i| {
      i.hostname == host
        && record_type.is_none_or(|ty| i.record_type == ty)
        && value.is_none_or(|v| i.content == v)
    })
    .collect();
  match matched.as_slice() {
    [] => Err(
      ApiError::not_found(format!(
        "在远端未找到可导入的未纳管记录 {host}"
      ))
      .suggest("wharf network dns discover"),
    ),
    [one] => Ok((*one).clone()),
    many => {
      let summary = many
        .iter()
        .map(|i| format!("{} {}", i.record_type.as_str(), i.content))
        .collect::<Vec<_>>()
        .join("；");
      Err(
        ApiError::invalid(format!(
          "{host} 匹配到 {} 条记录：{summary}",
          many.len()
        ))
        .with_hint("请补充 --type 和/或 --value 指定要导入的那一条"),
      )
    }
  }
}

struct RouteImportOpts {
  service: Option<String>,
  upstream: Option<String>,
  gateway: Option<String>,
  port: Option<String>,
}

fn build_import_change(
  item: &DnsDiscoverItem,
  existing_dns: &[DnsRecordView],
  custom_id: Option<String>,
  follow_server: bool,
  to_route: Option<RouteImportOpts>,
) -> Result<Change, ApiError> {
  if let Some(opts) = to_route {
    if let Some(conflict) = &item.conflict_with {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!(
          "{} 已被 {conflict} 占用，不能导入为路由",
          item.hostname
        ),
      ));
    }
    if item.suggested_mode != DnsDiscoverMode::Route {
      return Err(
        ApiError::invalid(format!(
          "{} ({} {}) 指向外部目标，不能按路由导入",
          item.hostname,
          item.record_type.as_str(),
          item.content
        ))
        .with_hint("去掉 --to-route 按纯 DNS 记录导入"),
      );
    }
    if opts.service.is_none() && opts.upstream.is_none() {
      return Err(
        ApiError::invalid(
          "导入为路由必须指定 --service 或 --upstream",
        )
        .suggest(format!(
          "wharf network dns import {} --to-route --service <服务>",
          item.hostname
        )),
      );
    }
    let spec = RouteSpec {
      hostname: item.hostname.clone(),
      service: opts.service.unwrap_or_default(),
      upstream: opts.upstream,
      port: opts.port,
      gateway: opts.gateway.or_else(|| item.matched_gateway.clone()),
      backup_gateway: None,
      failover_minutes: None,
      dns_ttl: (!item.proxied && item.ttl > 1).then_some(item.ttl),
      dns: RouteDnsMode::Auto,
      sso: None,
      auth: false,
      paths: vec![],
      caddy: None,
      caddy_file: None,
      link: LinkMode::Auto,
      redirect: None,
      rate_limit: None,
      block_scanners: false,
      internal: false,
      core_mesh_only: false,
      cf_origin_only: false,
      expires_at: None,
      ..Default::default()
    };
    return Ok(Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    });
  }
  let content = if follow_server {
    let Some(srv) = &item.matched_server else {
      return Err(
        ApiError::invalid(format!(
          "{} 未匹配到已知 Wharf 服务器公网 IP，不能使用 --follow-server",
          item.hostname
        ))
        .with_hint("去掉 --follow-server 按静态记录值导入"),
      );
    };
    format!("@server:{srv}")
  } else {
    item.content.clone()
  };
  let id = match custom_id {
    Some(raw) => raw.trim().to_ascii_lowercase(),
    None => default_id(&item.hostname, item.record_type),
  };
  check_add_id_free(existing_dns, &id, item.record_type)?;
  let spec = ManagedDnsSpec {
    hostname: item.hostname.clone(),
    record_type: item.record_type,
    content,
    ttl: (!item.proxied && item.ttl > 1).then_some(item.ttl),
    proxied: item.proxied,
    priority: item.priority,
    weight: item.weight,
    port: item.port,
  };
  Ok(Change::UpsertDnsRecord { id, spec })
}

fn format_extras(spec: &ManagedDnsSpec) -> String {
  let mut parts = Vec::new();
  if let Some(p) = spec.priority {
    parts.push(format!("priority={p}"));
  }
  if let Some(w) = spec.weight {
    parts.push(format!("weight={w}"));
  }
  if let Some(p) = spec.port {
    parts.push(format!("port={p}"));
  }
  if spec.proxied {
    parts.push("proxied".into());
  } else if let Some(ttl) = spec.ttl.filter(|t| *t != 1) {
    parts.push(format!("ttl={ttl}"));
  }
  if parts.is_empty() {
    String::new()
  } else {
    format!(" ({})", parts.join(", "))
  }
}

fn print_one(v: &DnsRecordView) {
  let target = match &v.resolved_content {
    Some(r) if r != &v.spec.content => {
      format!("{} → {r}", v.spec.content)
    }
    _ => v.spec.content.clone(),
  };
  println!(
    "{}  {:<5}  {}  →  {}{}",
    v.id,
    v.spec.record_type.as_str(),
    v.spec.hostname,
    target,
    format_extras(&v.spec)
  );
  if let Some(err) = &v.resolve_error {
    println!("    解析异常：{err}");
  }
  if let Some(account) = &v.account {
    println!(
      "    账号：{account}  zone：{}",
      v.zone.as_deref().unwrap_or("-")
    );
  }
}

fn print_discover(resp: &DnsDiscoverResponse) {
  if resp.items.is_empty() {
    println!("没有发现未纳管的 DNS 记录");
  }
  for item in &resp.items {
    let mode = match item.suggested_mode {
      DnsDiscoverMode::Route => "建议导入为路由",
      DnsDiscoverMode::Dns => "建议导入为纯 DNS",
    };
    let mut notes = vec![mode.to_string()];
    if let Some(srv) = &item.matched_server {
      notes.push(format!("服务器={srv}"));
    }
    if let Some(gw) = &item.matched_gateway {
      notes.push(format!("网关={gw}"));
    }
    if let Some(c) = &item.conflict_with {
      notes.push(format!("冲突={c}"));
    }
    println!(
      "{:<5}  {}  →  {}  [{}]",
      item.record_type.as_str(),
      item.hostname,
      item.content,
      notes.join("，")
    );
  }
  for w in &resp.warnings {
    println!("提醒：{w}");
  }
}

pub async fn run(c: &Client, cmd: DnsCmd, j: bool) -> CliResult<()> {
  match cmd {
    DnsCmd::List {
      host,
      record_type,
      zone,
    } => {
      let mut qs = Vec::new();
      if let Some(h) = host {
        qs.push(format!("host={}", seg(&h)));
      }
      if let Some(ty) = record_type {
        parse_dns_type(&ty)?;
        qs.push(format!("type={}", seg(&ty)));
      }
      if let Some(z) = zone {
        qs.push(format!("zone={}", seg(&z)));
      }
      let path = if qs.is_empty() {
        "/api/dns".to_string()
      } else {
        format!("/api/dns?{}", qs.join("&"))
      };
      let list: Vec<DnsRecordView> = c.get(&path).await?;
      if print::is_quiet() {
        for item in &list {
          println!("{}", item.id);
        }
        return Ok(());
      }
      out(j, &list, |items| {
        if items.is_empty() {
          println!("还没有纳管的纯 DNS 记录");
        }
        for item in items {
          print_one(item);
        }
      });
      Ok(())
    }
    DnsCmd::Show { id } => {
      let view: DnsRecordView =
        c.get(&format!("/api/dns/{}", seg(&id))).await?;
      out(j, &view, print_one);
      Ok(())
    }
    DnsCmd::Add {
      hostname,
      record_type,
      value,
      id,
      ttl,
      proxied,
      priority,
      weight,
      port,
      apply,
    } => {
      let host = normalize_host(&hostname);
      let ty = parse_dns_type(&record_type)?;
      let id = match id {
        Some(raw) => raw.trim().to_ascii_lowercase(),
        None => default_id(&host, ty),
      };
      let existing: Vec<DnsRecordView> = c.get("/api/dns").await?;
      check_add_id_free(&existing, &id, ty)?;
      let spec = ManagedDnsSpec {
        hostname: host,
        record_type: ty,
        content: value,
        ttl,
        proxied,
        priority,
        weight,
        port,
      };
      changes(c, vec![Change::UpsertDnsRecord { id, spec }], apply, j)
        .await
    }
    DnsCmd::Set {
      id,
      value,
      ttl,
      unset_ttl,
      proxied,
      no_proxied,
      priority,
      weight,
      port,
      apply,
    } => {
      let edits = SetEdits {
        value,
        ttl,
        unset_ttl,
        proxied,
        no_proxied,
        priority,
        weight,
        port,
      };
      let mut view: DnsRecordView =
        c.get(&format!("/api/dns/{}", seg(&id))).await?;
      if !edits.has_edits() {
        apply.check_read_only()?;
        out(j, &view, print_one);
        return Ok(());
      }
      edits.apply_to(&mut view.spec);
      changes(
        c,
        vec![Change::UpsertDnsRecord {
          id: view.id,
          spec: view.spec,
        }],
        apply,
        j,
      )
      .await
    }
    DnsCmd::Rm { id, apply } => {
      let id = id.trim().to_ascii_lowercase();
      changes(c, vec![Change::RemoveDnsRecord { id }], apply, j).await
    }
    DnsCmd::Discover {
      account,
      zone,
      only_servers,
    } => {
      let mut qs = Vec::new();
      if let Some(a) = account {
        qs.push(format!("account={}", seg(&a)));
      }
      if let Some(z) = zone {
        qs.push(format!("zone={}", seg(&z)));
      }
      if only_servers {
        qs.push("only_servers=true".into());
      }
      let path = if qs.is_empty() {
        "/api/dns/discover".to_string()
      } else {
        format!("/api/dns/discover?{}", qs.join("&"))
      };
      let resp: DnsDiscoverResponse = c.get(&path).await?;
      out(j, &resp, print_discover);
      Ok(())
    }
    DnsCmd::Import {
      hostname,
      record_type,
      value,
      account,
      zone,
      id,
      follow_server,
      to_route,
      service,
      upstream,
      gateway,
      port,
      apply,
    } => {
      let host = normalize_host(&hostname);
      let ty =
        record_type.as_deref().map(parse_dns_type).transpose()?;
      let mut qs = Vec::new();
      if let Some(a) = account {
        qs.push(format!("account={}", seg(&a)));
      }
      if let Some(z) = zone {
        qs.push(format!("zone={}", seg(&z)));
      }
      let path = if qs.is_empty() {
        "/api/dns/discover".to_string()
      } else {
        format!("/api/dns/discover?{}", qs.join("&"))
      };
      let resp: DnsDiscoverResponse = c.get(&path).await?;
      let item =
        select_import_item(&resp.items, &host, ty, value.as_deref())?;
      let existing: Vec<DnsRecordView> = if to_route {
        vec![]
      } else {
        c.get("/api/dns").await?
      };
      let change = build_import_change(
        &item,
        &existing,
        id,
        follow_server,
        to_route.then_some(RouteImportOpts {
          service,
          upstream,
          gateway,
          port,
        }),
      )?;
      changes(c, vec![change], apply, j).await
    }
    DnsCmd::MigrateZone {
      from,
      to,
      only,
      exclude,
      no_redirect,
      include_dns,
      apply,
    } => {
      let req = MigrateZoneRequest {
        from,
        to,
        only,
        exclude,
        no_redirect,
        include_dns,
        note: apply.note.clone(),
      };
      let plan: Plan = c.post("/api/dns/migrate-zone", &req).await?;
      apply_prepared_plan(c, plan, apply, j, None).await
    }
  }
}

#[cfg(test)]
mod tests;
