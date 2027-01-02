use super::*;

/// 站点内的一条路径转发。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SitePath {
  pub path: String,
  pub upstream: String,
  pub upstream_host: Option<String>,
  pub strip_prefix: bool,
  pub rewrite: Option<String>,
}

#[cfg(test)]
impl SitePath {
  pub fn simple(
    path: impl Into<String>,
    upstream: impl Into<String>,
  ) -> Self {
    Self {
      path: path.into(),
      upstream: upstream.into(),
      upstream_host: None,
      strip_prefix: false,
      rewrite: None,
    }
  }
}

/// 网关级 API 令牌代换（`wharf_bearer` 插件）渲染参数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BearerGate {
  pub issuer: String,
  pub resource: String,
  pub jwks_file: String,
  pub keys_file: String,
  pub passthrough: bool,
}

/// 一条 Caddy 站点：hostname → 上游。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Site {
  pub core_route: bool,
  pub gate: Option<Gate>,
  pub bearer: Option<BearerGate>,
  pub inject: Option<SiteInject>,
  pub hostname: String,
  pub upstream: String,
  /// 登录保护的账号，没开是 `None`。
  pub auth: Option<BasicAuth>,
  /// 按路径转发。
  pub paths: Vec<SitePath>,
  /// 跳转目标。有值时这个站点只做跳转，`upstream`、`auth`、`paths` 不用。
  pub redirect: Option<String>,
  /// 整域名跳转状态码（默认 301 / permanent）。
  pub redirect_status: Option<u16>,
  /// 根路径默认跳转目标。
  pub default_path: Option<String>,
  /// 子路径跳转规则。
  pub path_redirects: Vec<PathRedirect>,
  /// 显式屏蔽的路径。
  pub deny_paths: Vec<String>,
  /// 屏蔽路径返回的状态码（默认 404）。
  pub deny_status: Option<u16>,
  /// 上下游请求/响应头改写。
  pub headers: RouteHeadersSpec,
  /// 来源 IP / CIDR 白名单（展开 `@server:` 与 `allow-me` 租约后）。
  pub allow_ips: Vec<String>,
  /// 路由是否显式配置了 `allow_ips`（用于解析为空时 fail-closed 拒绝全部）。
  pub allow_ips_configured: bool,
  /// 生效的手动封禁来源 IP / CIDR 列表。
  pub banned_ips: Vec<String>,
  /// 仅允许内网/组网来源访问的路径。
  pub internal_paths: Vec<String>,
  /// 允许的 HTTP 方法白名单。
  pub allow_methods: Vec<String>,
  /// 防盗链 Referer 域名白名单。
  pub allow_referers: Vec<String>,
  /// 一键安全响应头。
  pub security_headers: bool,
  /// 禁止搜索引擎收录。
  pub noindex: bool,
  /// 按域名的 502/503/504 错误页 HTML。
  pub error_page: Option<String>,
  /// 按域名的 404 错误页 HTML。
  pub error_page_404: Option<String>,
  /// 临时停用：入口不再转发流量（503）。
  pub disabled: bool,
  /// 服务已下线：入口返回 410 已下线页。
  pub offline: bool,
  /// 自定义 410 已下线页 HTML。
  pub offline_page: Option<String>,
  /// 显式上游传输协议。
  pub upstream_protocol: Option<UpstreamProtocol>,
  /// 上游自签 HTTPS/gRPCS 忽略校验。
  pub upstream_tls_insecure: bool,
  /// 外部备用上游地址列表。
  pub upstream_backups: Vec<String>,
  /// 上游失败重试与非幂等防重放策略。
  pub upstream_retry: Option<UpstreamRetrySpec>,
  /// 单路由最大并发在途请求数。
  pub max_in_flight: Option<u32>,
  /// 流量场景预设。
  pub profile: Option<RouteProfile>,
  /// 请求体上限（MB）。
  pub max_body_mb: Option<u32>,
  /// 上游读写与响应头超时（秒）。
  pub upstream_timeout_secs: Option<u32>,
  /// 实时响应压缩。
  pub compress: bool,
  /// 浏览器端静态缓存头预设。
  pub cache_static: bool,
  /// 公网隐藏上游 5xx 错误堆栈。
  pub mask_5xx: bool,
  /// `/.well-known/` 静态验证文件。
  pub well_known: BTreeMap<String, String>,
  /// 路由级 CORS 跨域策略。
  pub cors: Option<RouteCorsSpec>,
  /// 每分钟限速次数，没开是 `None`。
  pub rate_limit: Option<u32>,
  /// 拦截常见扫描。
  pub block_scanners: bool,
  /// 自定义 Caddy 配置，原样插进站点块。
  pub custom: Option<String>,
  /// 只放行内网来源。
  pub internal: bool,
  pub internal_ranges: Vec<String>,
  pub protection: crate::entry_protection::SiteProtection,
  /// 临时分享的到期时间（毫秒），过了就断开。
  pub expires_at: Option<i64>,
  /// 泛域名站点：只签证书，未匹配具体域名的请求直接断开。
  pub wildcard: bool,
  /// DNS 验证的 subdomain（zone 或域名本身）。
  pub dns: Option<String>,
  /// 自带证书（容器内路径：cert_path, key_path）。
  pub tls_cert: Option<(String, String)>,
}

/// 渲染四层转发时的单条规则（含已解析的来源 IP 白名单与封禁列表）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Layer4Render {
  pub udp: bool,
  pub listen: u16,
  pub upstream: String,
  pub allow_ips_configured: bool,
  pub allow_ips: Vec<String>,
  pub banned_ips: Vec<String>,
  pub proxy_protocol: Option<wharf_api_types::spec::ProxyProtocol>,
  pub tls_host: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareGateMode {
  Pin,
  Count,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Gate {
  /// 公开站点只处理代登录入口和配置了接管的路径。
  pub public: bool,
  pub site_endpoints: bool,
  pub app_login: bool,
  pub user_header: Option<String>,
  pub trusted: Vec<String>,
  pub login: String,
  pub core: String,
  pub skip_paths: Vec<String>,
  pub takeover: Option<(LoginTakeover, String)>,
  /// 临时分享自带的密码或次数保护模式（`share_mode pin|count`）。
  pub share_mode: Option<ShareGateMode>,
}
