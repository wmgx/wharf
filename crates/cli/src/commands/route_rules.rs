use std::collections::{BTreeMap, BTreeSet};

use clap::Args;
use serde_json::json;
use wharf_api_types::{
  ApiError, normalize_host,
  spec::{PathRedirect, RouteSpec},
};

use super::{
  ApplyFlags, Change, CliResult, Client, RouteView, changes,
  list_edits::remove_named, out, pretty,
};

#[derive(Args)]
pub struct RouteGuardArgs {
  name: String,
  /// 每个来源 IP 每分钟最多多少次请求，超过返回 429。
  #[arg(long, conflicts_with = "no_rate")]
  rate: Option<u32>,
  /// 关闭限速。
  #[arg(long)]
  no_rate: bool,
  /// 拦截常见扫描路径和扫描器，返回 404。
  #[arg(long, conflicts_with = "no_block")]
  block: bool,
  /// 关闭拦截。
  #[arg(long)]
  no_block: bool,
  /// 追加允许访问的来源 IP、CIDR 或 `@server:<机>`，可多次使用。
  #[arg(long, value_name = "IP|CIDR|@server:NAME")]
  add_allow_ip: Vec<String>,
  /// 移除允许访问的来源 IP、CIDR 或 `@server:<机>`，可多次使用。
  #[arg(
    long,
    value_name = "IP|CIDR|@server:NAME",
    conflicts_with = "clear_allow_ips"
  )]
  rm_allow_ip: Vec<String>,
  /// 清空来源 IP 白名单。
  #[arg(long)]
  clear_allow_ips: bool,
  /// 追加仅限内网访问的路径，可多次使用。
  #[arg(long, value_name = "PATH")]
  add_internal_path: Vec<String>,
  /// 移除仅限内网访问的路径，可多次使用。
  #[arg(
    long,
    value_name = "PATH",
    conflicts_with = "clear_internal_paths"
  )]
  rm_internal_path: Vec<String>,
  /// 清空仅限内网访问的路径。
  #[arg(long)]
  clear_internal_paths: bool,
  /// 追加直接屏蔽的路径，可多次使用。
  #[arg(long, value_name = "PATH")]
  add_deny_path: Vec<String>,
  /// 移除屏蔽路径，可多次使用。
  #[arg(
    long,
    value_name = "PATH",
    conflicts_with = "clear_deny_paths"
  )]
  rm_deny_path: Vec<String>,
  /// 清空屏蔽路径。
  #[arg(long)]
  clear_deny_paths: bool,
  /// 屏蔽路径返回的状态码（403 或 404），默认 404。
  #[arg(long, conflicts_with = "unset_deny_status")]
  deny_status: Option<u16>,
  /// 屏蔽路径状态码恢复默认 404。
  #[arg(long)]
  unset_deny_status: bool,
  /// 只读模式：只放行 GET、HEAD、OPTIONS。
  #[arg(
    long,
    conflicts_with_all = [
      "add_allow_method",
      "rm_allow_method",
      "clear_allow_methods"
    ]
  )]
  read_only: bool,
  /// 追加允许的 HTTP 方法，可多次使用。
  #[arg(long, value_name = "METHOD")]
  add_allow_method: Vec<String>,
  /// 移除允许的 HTTP 方法，可多次使用。
  #[arg(
    long,
    value_name = "METHOD",
    conflicts_with = "clear_allow_methods"
  )]
  rm_allow_method: Vec<String>,
  /// 清空方法白名单。
  #[arg(long)]
  clear_allow_methods: bool,
  /// 追加允许嵌入的来源域名（支持 self 指代本域名），可多次使用。
  #[arg(long, value_name = "DOMAIN")]
  add_allow_referer: Vec<String>,
  /// 移除防盗链白名单域名，可多次使用。
  #[arg(
    long,
    value_name = "DOMAIN",
    conflicts_with = "clear_allow_referers"
  )]
  rm_allow_referer: Vec<String>,
  /// 清空防盗链白名单。
  #[arg(long)]
  clear_allow_referers: bool,
  /// 开启常用安全响应头。
  #[arg(long, conflicts_with = "no_security_headers")]
  security_headers: bool,
  /// 关闭安全响应头。
  #[arg(long)]
  no_security_headers: bool,
  /// 禁止搜索引擎收录（X-Robots-Tag）。
  #[arg(long, conflicts_with = "no_noindex")]
  noindex: bool,
  /// 允许搜索引擎收录。
  #[arg(long)]
  no_noindex: bool,
  /// 清空全部防护和访问控制规则。
  #[arg(
    long,
    conflicts_with_all = [
      "rate",
      "no_rate",
      "block",
      "no_block",
      "add_allow_ip",
      "rm_allow_ip",
      "clear_allow_ips",
      "add_internal_path",
      "rm_internal_path",
      "clear_internal_paths",
      "add_deny_path",
      "rm_deny_path",
      "clear_deny_paths",
      "deny_status",
      "unset_deny_status",
      "read_only",
      "add_allow_method",
      "rm_allow_method",
      "clear_allow_methods",
      "add_allow_referer",
      "rm_allow_referer",
      "clear_allow_referers",
      "security_headers",
      "no_security_headers",
      "noindex",
      "no_noindex"
    ]
  )]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteGuardArgs {
  fn has_edits(&self) -> bool {
    self.rate.is_some()
      || self.no_rate
      || self.block
      || self.no_block
      || !self.add_allow_ip.is_empty()
      || !self.rm_allow_ip.is_empty()
      || self.clear_allow_ips
      || !self.add_internal_path.is_empty()
      || !self.rm_internal_path.is_empty()
      || self.clear_internal_paths
      || !self.add_deny_path.is_empty()
      || !self.rm_deny_path.is_empty()
      || self.clear_deny_paths
      || self.deny_status.is_some()
      || self.unset_deny_status
      || self.read_only
      || !self.add_allow_method.is_empty()
      || !self.rm_allow_method.is_empty()
      || self.clear_allow_methods
      || !self.add_allow_referer.is_empty()
      || !self.rm_allow_referer.is_empty()
      || self.clear_allow_referers
      || self.security_headers
      || self.no_security_headers
      || self.noindex
      || self.no_noindex
      || self.off
  }
}

#[derive(Args)]
pub struct RouteHeadersArgs {
  name: String,
  /// 追加或覆盖发往上游的请求头：Name=Value 或 -Name。
  #[arg(
    long,
    value_name = "NAME=VALUE|-NAME",
    allow_hyphen_values = true
  )]
  add_req: Vec<String>,
  /// 移除指定请求头规则。
  #[arg(long, value_name = "NAME", conflicts_with = "clear_req")]
  rm_req: Vec<String>,
  /// 清空全部请求头规则。
  #[arg(long)]
  clear_req: bool,
  /// 追加或覆盖返回给客户端的响应头：Name=Value 或 -Name。
  #[arg(
    long,
    value_name = "NAME=VALUE|-NAME",
    allow_hyphen_values = true
  )]
  add_resp: Vec<String>,
  /// 移除指定响应头规则。
  #[arg(long, value_name = "NAME", conflicts_with = "clear_resp")]
  rm_resp: Vec<String>,
  /// 清空全部响应头规则。
  #[arg(long)]
  clear_resp: bool,
  /// 清空全部请求头和响应头规则。
  #[arg(
    long,
    conflicts_with_all = [
      "add_req",
      "rm_req",
      "clear_req",
      "add_resp",
      "rm_resp",
      "clear_resp"
    ]
  )]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteHeadersArgs {
  fn has_edits(&self) -> bool {
    !self.add_req.is_empty()
      || !self.rm_req.is_empty()
      || self.clear_req
      || !self.add_resp.is_empty()
      || !self.rm_resp.is_empty()
      || self.clear_resp
      || self.off
  }
}

#[derive(Args)]
pub struct RouteErrorPageArgs {
  name: String,
  /// 502/503/504 错误页 HTML 文件；`-` 从标准输入读。
  #[arg(long, conflicts_with_all = ["unset_5xx", "default"])]
  file: Option<String>,
  /// 上游 404 错误页 HTML 文件；`-` 从标准输入读。
  #[arg(
    long = "file-404",
    conflicts_with_all = ["unset_404", "default"]
  )]
  file_404: Option<String>,
  /// 清除 502/503/504 错误页，改回继承网关设置。
  #[arg(long = "unset-5xx", conflicts_with = "default")]
  unset_5xx: bool,
  /// 清除 404 错误页。
  #[arg(long = "unset-404", conflicts_with = "default")]
  unset_404: bool,
  /// 两个错误页都恢复默认。
  #[arg(long, visible_alias = "off")]
  default: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

pub(super) async fn find_route(
  c: &Client,
  name: &str,
) -> CliResult<RouteSpec> {
  let host = normalize_host(name);
  c.get::<Vec<RouteView>>("/api/routes")
    .await?
    .into_iter()
    .find(|r| r.spec.hostname == host)
    .ok_or_else(|| {
      ApiError::not_found(format!("路由 {name} 不存在"))
        .suggest("wharf route list")
        .into()
    })
    .map(|r| r.spec)
}

pub(super) async fn run_guard(
  c: &Client,
  args: RouteGuardArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({
        "rate_limit": spec.rate_limit,
        "block_scanners": spec.block_scanners,
        "allow_ips": spec.allow_ips,
        "internal_paths": spec.internal_paths,
        "deny_paths": spec.deny_paths,
        "deny_status": spec.deny_status,
        "allow_methods": spec.allow_methods,
        "read_only": spec.is_read_only(),
        "allow_referers": spec.allow_referers,
        "security_headers": spec.security_headers,
        "noindex": spec.noindex,
      }),
      pretty,
    );
    return Ok(());
  }
  apply_guard_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_guard_edits(
  spec: &mut RouteSpec,
  args: &RouteGuardArgs,
) -> CliResult<()> {
  if args.off {
    spec.rate_limit = None;
    spec.block_scanners = false;
    spec.allow_ips.clear();
    spec.internal_paths.clear();
    spec.deny_paths.clear();
    spec.deny_status = None;
    spec.allow_methods.clear();
    spec.allow_referers.clear();
    spec.security_headers = false;
    spec.noindex = false;
    return Ok(());
  }
  if args.rate.is_some() || args.no_rate {
    spec.rate_limit = args.rate;
  }
  if args.block || args.no_block {
    spec.block_scanners = args.block;
  }
  if args.clear_allow_ips {
    spec.allow_ips.clear();
  }
  for raw in &args.rm_allow_ip {
    let entry = super::route_advanced::parse_allow_ip_arg(raw)?;
    remove_named(
      &mut spec.allow_ips,
      &entry,
      "允许来源 IP",
      String::as_str,
    )?;
  }
  for raw in &args.add_allow_ip {
    let entry = super::route_advanced::parse_allow_ip_arg(raw)?;
    if !spec.allow_ips.contains(&entry) {
      spec.allow_ips.push(entry);
    }
  }
  if args.clear_internal_paths {
    spec.internal_paths.clear();
  }
  for path in &args.rm_internal_path {
    remove_named(
      &mut spec.internal_paths,
      path,
      "内网路径",
      String::as_str,
    )?;
  }
  for path in &args.add_internal_path {
    if !spec.internal_paths.contains(path) {
      spec.internal_paths.push(path.clone());
    }
  }
  if args.clear_deny_paths {
    spec.deny_paths.clear();
  }
  for path in &args.rm_deny_path {
    remove_named(
      &mut spec.deny_paths,
      path,
      "屏蔽路径",
      String::as_str,
    )?;
  }
  for path in &args.add_deny_path {
    if !spec.deny_paths.contains(path) {
      spec.deny_paths.push(path.clone());
    }
  }
  if let Some(code) = args.deny_status {
    if !matches!(code, 403 | 404) {
      return Err(
        ApiError::invalid(format!(
          "屏蔽路径状态码 {code} 不支持，只能是 403 或 404"
        ))
        .into(),
      );
    }
    spec.deny_status = Some(code);
  } else if args.unset_deny_status || spec.deny_paths.is_empty() {
    spec.deny_status = None;
  }
  if args.read_only {
    spec.allow_methods =
      vec!["GET".into(), "HEAD".into(), "OPTIONS".into()];
  } else {
    if args.clear_allow_methods {
      spec.allow_methods.clear();
    }
    for raw in &args.rm_allow_method {
      let method = raw.trim().to_ascii_uppercase();
      remove_named(
        &mut spec.allow_methods,
        &method,
        "允许方法",
        String::as_str,
      )?;
    }
    for raw in &args.add_allow_method {
      let method = raw.trim().to_ascii_uppercase();
      if !spec.allow_methods.contains(&method) {
        spec.allow_methods.push(method);
      }
    }
  }
  if args.clear_allow_referers {
    spec.allow_referers.clear();
  }
  let host = spec.hostname.clone();
  let norm_ref = |raw: &str| {
    let t = raw.trim().to_ascii_lowercase();
    if t == "self" {
      host.clone()
    } else {
      t.trim_end_matches('.').to_string()
    }
  };
  for raw in &args.rm_allow_referer {
    let pat = norm_ref(raw);
    remove_named(
      &mut spec.allow_referers,
      &pat,
      "防盗链白名单",
      String::as_str,
    )?;
  }
  for raw in &args.add_allow_referer {
    let pat = norm_ref(raw);
    if !spec.allow_referers.contains(&pat) {
      spec.allow_referers.push(pat);
    }
  }
  if args.security_headers || args.no_security_headers {
    spec.security_headers = args.security_headers;
  }
  if args.noindex || args.no_noindex {
    spec.noindex = args.noindex;
  }
  Ok(())
}

pub(super) async fn run_headers(
  c: &Client,
  args: RouteHeadersArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({ "route": spec.hostname, "headers": spec.headers }),
      pretty,
    );
    return Ok(());
  }
  apply_header_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_header_edits(
  spec: &mut RouteSpec,
  args: &RouteHeadersArgs,
) -> CliResult<()> {
  if args.off {
    spec.headers = Default::default();
    return Ok(());
  }
  apply_header_side(
    &mut spec.headers.request_set,
    &mut spec.headers.request_remove,
    &args.add_req,
    &args.rm_req,
    args.clear_req,
    "请求头",
  )?;
  apply_header_side(
    &mut spec.headers.response_set,
    &mut spec.headers.response_remove,
    &args.add_resp,
    &args.rm_resp,
    args.clear_resp,
    "响应头",
  )
}

fn apply_header_side(
  set: &mut BTreeMap<String, String>,
  remove: &mut BTreeSet<String>,
  add: &[String],
  rm: &[String],
  clear: bool,
  label: &str,
) -> CliResult<()> {
  if clear {
    set.clear();
    remove.clear();
  }
  for raw in rm {
    let name = raw.trim();
    let had_set = set.keys().any(|k| k.eq_ignore_ascii_case(name));
    let had_rm = remove.iter().any(|k| k.eq_ignore_ascii_case(name));
    if !had_set && !had_rm {
      let existing = set
        .keys()
        .chain(remove.iter())
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("、");
      return Err(
        ApiError::invalid(format!("{label} {name} 不存在"))
          .with_hint(format!("现有{label}：{existing}"))
          .into(),
      );
    }
    set.retain(|k, _| !k.eq_ignore_ascii_case(name));
    remove.retain(|k| !k.eq_ignore_ascii_case(name));
  }
  for raw in add {
    if let Some(name) = raw.strip_prefix('-') {
      let name = name.trim();
      if name.is_empty() {
        return Err(
          ApiError::invalid(format!("{label} {raw} 缺少头名")).into(),
        );
      }
      set.retain(|k, _| !k.eq_ignore_ascii_case(name));
      remove.retain(|k| !k.eq_ignore_ascii_case(name));
      remove.insert(name.to_string());
    } else if let Some((name, value)) = raw.split_once('=') {
      let name = name.trim();
      if name.is_empty() {
        return Err(
          ApiError::invalid(format!("{label} {raw} 缺少头名")).into(),
        );
      }
      set.retain(|k, _| !k.eq_ignore_ascii_case(name));
      remove.retain(|k| !k.eq_ignore_ascii_case(name));
      set.insert(name.to_string(), value.to_string());
    } else {
      return Err(
        ApiError::invalid(format!(
          "{label} {raw} 格式不对，要写成 Name=Value 或 -Name"
        ))
        .into(),
      );
    }
  }
  Ok(())
}

pub(super) fn read_text_or_stdin(path: &str) -> CliResult<String> {
  (if path == "-" {
    std::io::read_to_string(std::io::stdin())
  } else {
    std::fs::read_to_string(path)
  })
  .map_err(|e| {
    ApiError::invalid(format!("读不了文件 {path}：{e}"))
      .with_hint("检查路径；从标准输入读用 -")
      .into()
  })
}

pub(super) async fn run_error_page(
  c: &Client,
  args: RouteErrorPageArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if args.file.is_none()
    && args.file_404.is_none()
    && !args.unset_5xx
    && !args.unset_404
    && !args.default
  {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({
        "route": spec.hostname,
        "error_page": spec.error_page,
        "error_page_404": spec.error_page_404,
      }),
      pretty,
    );
    return Ok(());
  }
  if args.file.as_deref() == Some("-")
    && args.file_404.as_deref() == Some("-")
  {
    return Err(
      ApiError::invalid(
        "--file 和 --file-404 不能同时从标准输入 - 读取",
      )
      .into(),
    );
  }
  if args.default {
    spec.error_page = None;
    spec.error_page_404 = None;
  } else {
    if args.unset_5xx {
      spec.error_page = None;
    } else if let Some(path) = args.file.as_deref() {
      spec.error_page = Some(read_text_or_stdin(path)?);
    }
    if args.unset_404 {
      spec.error_page_404 = None;
    } else if let Some(path) = args.file_404.as_deref() {
      spec.error_page_404 = Some(read_text_or_stdin(path)?);
    }
  }
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

pub(super) async fn run_set_disabled(
  c: &Client,
  hostname: String,
  disabled: bool,
  apply: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &hostname).await?;
  spec.disabled = disabled;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) fn parse_path_redirect(
  arg: &str,
) -> CliResult<PathRedirect> {
  let (from, rhs) = arg.split_once('=').ok_or_else(|| {
    ApiError::invalid(format!(
      "--add-path-redirect {arg} 要写成 原路径=目标[,状态码]"
    ))
  })?;
  let (to, status) = match rhs.rsplit_once(',') {
    Some((to, tail)) => {
      let code_str = tail.strip_prefix("status=").unwrap_or(tail);
      let code = code_str.parse::<u16>().map_err(|_| {
        ApiError::invalid(format!(
          "--add-path-redirect {arg} 状态码无效，只支持 301、302、307、308"
        ))
      })?;
      if !matches!(code, 301 | 302 | 307 | 308) {
        return Err(
          ApiError::invalid(format!(
            "--add-path-redirect {arg} 状态码 {code} 不支持，只支持 301、302、307、308"
          ))
          .into(),
        );
      }
      (to, Some(code))
    }
    None => (rhs, None),
  };
  if from.is_empty() || to.is_empty() {
    return Err(
      ApiError::invalid(format!(
        "--add-path-redirect {arg} 缺少原路径或目标"
      ))
      .into(),
    );
  }
  Ok(PathRedirect {
    from: from.to_string(),
    to: to.to_string(),
    status,
  })
}

pub(super) fn apply_path_redirect_edits(
  list: &mut Vec<PathRedirect>,
  add: &[String],
  rm: &[String],
  clear: bool,
) -> CliResult<()> {
  if clear {
    list.clear();
  }
  for from in rm {
    remove_named(list, from, "子路径跳转", |r| &r.from)?;
  }
  for arg in add {
    let rule = parse_path_redirect(arg)?;
    if let Some(existing) =
      list.iter_mut().find(|r| r.from == rule.from)
    {
      *existing = rule;
    } else {
      list.push(rule);
    }
  }
  Ok(())
}

#[cfg(test)]
#[path = "route_rules_tests.rs"]
mod tests;
