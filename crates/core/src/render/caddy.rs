use super::*;

mod image;
mod site;

pub use image::DEFAULT_CADDY_IMAGE;
pub(crate) use image::{
  caddy_image_supports_24_2, caddy_image_supports_24_3,
  caddy_image_supports_bearer, caddy_image_supports_inject,
};
pub use site::{
  BearerGate, Gate, Layer4Render, ShareGateMode, Site, SitePath,
};

/// 和 agent 里的 `CADDY_ADMIN` 一致：管理接口走 unix socket，不占端口。
pub(super) const CADDY_ADMIN: &str = "unix//config/caddy-admin.sock";
const UPSTREAM_TRY_DURATION: &str = "8s";
const UPSTREAM_TRY_INTERVAL: &str = "250ms";
pub const SCANNER_PATHS: &str = "/.env /.env.* /.git/* /.svn/* /.aws/* /.DS_Store /wp-login.php /wp-admin /wp-admin/* /xmlrpc.php /phpmyadmin/* /vendor/phpunit/* /cgi-bin/* /boaform/* /HNAP1";
pub const SCANNER_UA: &str = "(?i)(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|feroxbuster|acunetix|netsparker)";

/// 内置的错误页。
const DEFAULT_ERROR_PAGE: &str = include_str!("../error_page.html");
/// 错误页在 Caddyfile 里的结束标记；内容里不能出现它。
pub const ERROR_PAGE_END: &str = "WHARF_ERROR_PAGE";

/// 错误页的 snippet：网关自己产生的 502、503、504 返回这张页面。没填或是空的用内置的默认页。
fn error_snippet(spec: &GatewaySpec) -> String {
  let page = spec
    .error_page
    .as_deref()
    .filter(|p| !p.trim().is_empty())
    .unwrap_or(DEFAULT_ERROR_PAGE);
  let mut out = format!(
    "\n(wharf_errors) {{\n\thandle_errors 502 503 504 {{\n\t\theader Content-Type \"text/html; charset=utf-8\"\n\t\trespond <<{ERROR_PAGE_END}\n"
  );
  for line in page.lines() {
    if !line.is_empty() {
      out.push_str("\t\t");
      out.push_str(line);
    }
    out.push('\n');
  }
  out.push_str(&format!(
    "\t\t{ERROR_PAGE_END} {{err.status_code}}\n\t}}\n}}\n"
  ));
  out
}

#[derive(Clone, Copy)]
pub struct AcmeDnsFill<'a> {
  pub key: &'a str,
  pub url: &'a str,
}

#[derive(Clone, Copy)]
pub struct AcmeEabFill<'a> {
  pub key_id: &'a str,
  pub mac_key: &'a str,
}

#[derive(Clone, Copy, Default)]
pub struct CaddyFill<'a> {
  pub acme_dns_url: Option<&'a str>,
  pub acme_dns: Option<AcmeDnsFill<'a>>,
  pub acme_eab: Option<AcmeEabFill<'a>>,
  pub gate_revocation_key: Option<&'a str>,
  pub gate_prev_public: Option<&'a str>,
}

fn dns_tls(
  gateway: &str,
  subdomain: &str,
  fill: CaddyFill<'_>,
) -> String {
  let url =
    fill
      .acme_dns
      .map(|f| f.url)
      .or(fill.acme_dns_url)
      .map(|url| {
        format!("{}/agent/acme-dns", url.trim_end_matches('/'))
      });
  let url = url.as_deref().unwrap_or(ACME_DNS_URL);
  let key = fill.acme_dns.map_or(ACME_DNS_KEY, |f| f.key);
  format!(
    "\ttls {{\n\t\tdns acmedns {{\n\t\t\tusername {gateway}\n\t\t\tpassword {key}\n\t\t\tsubdomain {subdomain}\n\t\t\tserver_url {url}\n\t\t}}\n\t}}\n"
  )
}

fn render_site_tls(
  out: &mut String,
  gateway: &str,
  site: &Site,
  fill: CaddyFill<'_>,
) {
  if let Some((cert, key)) = &site.tls_cert {
    out.push_str(&format!("\ttls {cert} {key}\n"));
  } else if let Some(subdomain) = &site.dns {
    out.push_str(&dns_tls(gateway, subdomain, fill));
  }
}

const ACCESS_LOG_SNIPPET: &str = r#"
(wharf_access) {
	log {
		output file /data/access.log {
			roll_size 5MiB
			roll_keep 3
			roll_keep_for 168h
			roll_uncompressed
		}
		format filter {
			request>headers delete
			resp_headers delete
			request>tls delete
			request>uri query {
				replace token REDACTED
				replace access_token REDACTED
				replace refresh_token REDACTED
				replace id_token REDACTED
				replace key REDACTED
				replace api_key REDACTED
				replace apikey REDACTED
				replace secret REDACTED
				replace password REDACTED
				replace passwd REDACTED
				replace pwd REDACTED
				replace auth REDACTED
				replace code REDACTED
				replace sign REDACTED
				replace signature REDACTED
				replace sig REDACTED
				replace session REDACTED
				replace ticket REDACTED
				replace jwt REDACTED
				replace rd REDACTED
				replace state REDACTED
			}
		}
	}
}
"#;

#[cfg(test)]
pub(super) fn caddyfile(
  name: &str,
  spec: &GatewaySpec,
  sites: &[Site],
  forwards: &[(bool, u16, String)],
  link: bool,
  gate_public: Option<&str>,
) -> String {
  caddyfile_with_fill(
    name,
    spec,
    sites,
    forwards,
    link,
    gate_public,
    &[],
    CaddyFill::default(),
  )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn caddyfile_with_fill(
  name: &str,
  spec: &GatewaySpec,
  sites: &[Site],
  forwards: &[(bool, u16, String)],
  link: bool,
  gate_public: Option<&str>,
  trusted_proxies: &[String],
  fill: CaddyFill<'_>,
) -> String {
  let forwards: Vec<Layer4Render> = forwards
    .iter()
    .map(|(udp, listen, upstream)| Layer4Render {
      udp: *udp,
      listen: *listen,
      upstream: upstream.clone(),
      ..Default::default()
    })
    .collect();
  caddyfile_with_layer4(
    name,
    spec,
    sites,
    &forwards,
    link,
    gate_public,
    trusted_proxies,
    fill,
  )
}

#[allow(clippy::too_many_arguments)]
pub fn caddyfile_with_layer4(
  name: &str,
  spec: &GatewaySpec,
  sites: &[Site],
  forwards: &[Layer4Render],
  link: bool,
  gate_public: Option<&str>,
  trusted_proxies: &[String],
  fill: CaddyFill<'_>,
) -> String {
  let mut out = format!(
    "# 由 Wharf 生成，不要手改。网关：{name}\n# 手写的站点放到 conf/extra.d/*.caddy\n{{\n\tadmin {CADDY_ADMIN}\n\tmetrics {{\n\t\tper_host\n\t}}\n"
  );
  if let Some(port) = spec.http_port.filter(|p| *p != 80) {
    out.push_str(&format!("\thttp_port {port}\n"));
  }
  if let Some(port) = spec.https_port.filter(|p| *p != 443) {
    out.push_str(&format!("\thttps_port {port}\n"));
  }
  if let Some(email) = &spec.email {
    out.push_str(&format!("\temail {email}\n"));
  }
  match spec.tls {
    GatewayTls::Auto => {
      if let Some(ca) = &spec.acme_ca {
        if let Some(dir) = ca.directory_url() {
          out.push_str(&format!("\tacme_ca {dir}\n"));
        }
        if ca.has_eab() {
          let (kid, hmac) = fill
            .acme_eab
            .map_or((ACME_EAB_KID, ACME_EAB_HMAC), |e| {
              (e.key_id, e.mac_key)
            });
          out.push_str(&format!(
            "\tacme_eab {{\n\t\tkey_id {kid}\n\t\tmac_key {hmac}\n\t}}\n"
          ));
        }
      }
    }
    GatewayTls::Internal => out.push_str("\tlocal_certs\n"),
    GatewayTls::Off => out.push_str("\tauto_https off\n"),
  }
  crate::entry_protection::render_abort_order(&mut out, sites);
  if sites.iter().any(route_rules::needs_respond_order) {
    out.push_str("\torder respond before basic_auth\n");
  }
  if spec.scanner.as_ref().is_some_and(|scanner| scanner.stats)
    && sites.iter().any(|site| {
      site.block_scanners && !site.disabled && !site.offline
    })
  {
    out.push_str("\torder log_append before respond\n");
  }
  if sites.iter().any(|s| {
    !s.disabled
      && !s.offline
      && s.redirect.is_none()
      && s.rate_limit.is_some()
  }) {
    out.push_str("\torder rate_limit before basic_auth\n");
  }
  if sites
    .iter()
    .any(|s| !s.disabled && !s.offline && s.gate.is_some())
  {
    out.push_str("\torder wharf_sso before basic_auth\n");
  }
  if sites.iter().any(|s| {
    !s.disabled
      && !s.offline
      && s.redirect.is_none()
      && s.bearer.is_some()
  }) {
    out.push_str("\torder wharf_bearer before basic_auth\n");
  }
  if sites.iter().any(|s| {
    !s.disabled
      && !s.offline
      && s.redirect.is_none()
      && s.inject.is_some()
  }) {
    out.push_str("\torder wharf_inject before handle\n");
  }
  if sites.iter().any(|s| {
    !s.disabled
      && !s.offline
      && s.redirect.is_none()
      && s.max_in_flight.is_some()
  }) {
    out.push_str("\torder wharf_inflight before reverse_proxy\n");
  }
  crate::entry_protection::render_servers(
    &mut out,
    spec,
    trusted_proxies,
  );
  if !forwards.is_empty() {
    out.push_str("\tlayer4 {\n");
    let mut forwards = forwards.to_vec();
    forwards.sort_by_key(|f| (f.udp, f.listen));
    for f in forwards {
      let protocol = if f.udp { "udp/" } else { "" };
      out.push_str(&format!("\t\t{protocol}:{} {{\n", f.listen));
      if !f.banned_ips.is_empty() {
        out.push_str(&format!(
          "\t\t\t@wharf_ban remote_ip {}\n\t\t\troute @wharf_ban {{\n\t\t\t\tclose\n\t\t\t}}\n",
          f.banned_ips.join(" ")
        ));
      }
      let gated = f.allow_ips_configured || f.tls_host.is_some();
      if !f.allow_ips_configured || !f.allow_ips.is_empty() {
        if f.tls_host.is_none() && f.allow_ips_configured {
          out.push_str(&format!("\t\t\t@wharf_allow remote_ip {}\n\t\t\troute @wharf_allow {{\n", f.allow_ips.join(" ")));
        } else if gated {
          out.push_str("\t\t\t@wharf_allow {\n");
          if f.allow_ips_configured {
            out.push_str(&format!(
              "\t\t\t\tremote_ip {}\n",
              f.allow_ips.join(" ")
            ));
          }
          if let Some(host) = &f.tls_host {
            out.push_str(&format!("\t\t\t\ttls sni {host}\n"));
          }
          out.push_str("\t\t\t}\n\t\t\troute @wharf_allow {\n");
        } else {
          out.push_str("\t\t\troute {\n");
        }
        if f.tls_host.is_some() {
          out.push_str("\t\t\t\ttls\n");
        }
        out.push_str(&format!(
          "\t\t\t\tproxy {protocol}{}",
          f.upstream
        ));
        if let Some(version) = f.proxy_protocol {
          out.push_str(&format!(
            " {{\n\t\t\t\t\tproxy_protocol {}\n\t\t\t\t}}",
            version.as_str()
          ));
        }
        out.push_str("\n\t\t\t}\n");
      }
      if gated {
        out.push_str("\t\t\troute {\n\t\t\t\tclose\n\t\t\t}\n");
      }
      out.push_str("\t\t}\n");
    }
    out.push_str("\t}\n");
  }
  out.push_str("}\n");
  out.push_str(ACCESS_LOG_SNIPPET);
  out.push_str(&error_snippet(spec));
  out.push_str(&format!(
    "\n(wharf_upstream) {{\n\tlb_try_duration {UPSTREAM_TRY_DURATION}\n\tlb_try_interval {UPSTREAM_TRY_INTERVAL}\n}}\n"
  ));
  crate::source_trust::render_proxy_headers(
    &mut out,
    trusted_proxies,
  );
  if sites
    .iter()
    .any(|s| !s.disabled && !s.offline && s.block_scanners)
  {
    out.push_str(&format!("\n(wharf_scanners) {{\n\t@wharf_scanner_path path {SCANNER_PATHS}"));
    if let Some(scanner) = &spec.scanner {
      for path in &scanner.paths {
        out.push(' ');
        out.push_str(path);
      }
    }
    out.push_str(&format!("\n\t@wharf_scanner_ua header_regexp User-Agent \"{SCANNER_UA}\"\n"));
    if let Some(scanner) = &spec.scanner {
      for (index, ua) in scanner.user_agents.iter().enumerate() {
        let pattern = regex::escape(ua);
        out.push_str(&format!("\t@wharf_scanner_ua_{index} header_regexp User-Agent \"(?i){pattern}\"\n"));
      }
    }
    let stats = spec.scanner.as_ref().is_some_and(|s| s.stats);
    let ua_count =
      spec.scanner.as_ref().map_or(0, |s| s.user_agents.len());
    for matcher in [
      "wharf_scanner_path".to_owned(),
      "wharf_scanner_ua".to_owned(),
    ]
    .into_iter()
    .chain(
      (0..ua_count).map(|index| format!("wharf_scanner_ua_{index}")),
    ) {
      if stats {
        out.push_str(&format!(
          "\tlog_append @{matcher} {matcher} 1\n"
        ));
      }
      out.push_str(&format!("\trespond @{matcher} 404\n"));
    }
    out.push_str("}\n");
  }
  route_rules::render_global_snippets(&mut out, sites);
  for (key, body) in &spec.snippets {
    out.push_str(&format!("\n(wharf_user_{key}) {{\n{body}\n}}\n"));
  }
  out.push_str("\nimport /etc/caddy/extra.d/*.caddy\n");
  for (key, content) in &spec.extra_d {
    out.push_str(&format!(
      "import /etc/caddy/extra.d/wharf-managed/{key}.caddy # {}\n",
      hash(content)
    ));
  }
  let scheme = match spec.tls {
    GatewayTls::Off => "http://",
    _ => "",
  };
  let mut sites = sites.to_vec();
  sites.sort_by(|a, b| a.hostname.cmp(&b.hostname));
  for site in sites {
    site.protection.render_http_redirect(
      &mut out,
      spec,
      &site.hostname,
    );
    out.push_str(&format!("\n{scheme}{} {{\n", site.hostname));
    site.protection.render_matchers(&mut out);
    if site.wildcard {
      if let Some(subdomain) = &site.dns {
        out.push_str(&dns_tls(name, subdomain, fill));
      }
      out.push_str("\tabort\n}\n");
      continue;
    }
    route_rules::render_bans(&mut out, &site, trusted_proxies);
    if !site.internal {
      out.push_str("\timport wharf_access\n");
    }
    if site.disabled {
      render_site_tls(&mut out, name, &site, fill);
      if site.internal {
        let ranges = if site.internal_ranges.is_empty() {
          "127.0.0.0/8 ::1/128".to_string()
        } else {
          site.internal_ranges.join(" ")
        };
        out.push_str(&format!(
          "\t@wharf_outside not remote_ip {ranges}\n\tabort @wharf_outside\n"
        ));
      }
      out.push_str("\timport wharf_disabled\n}\n");
      continue;
    }
    if site.offline {
      render_site_tls(&mut out, name, &site, fill);
      if site.internal {
        let ranges = if site.internal_ranges.is_empty() {
          "127.0.0.0/8 ::1/128".to_string()
        } else {
          site.internal_ranges.join(" ")
        };
        out.push_str(&format!(
          "\t@wharf_outside not remote_ip {ranges}\n\tabort @wharf_outside\n"
        ));
      }
      route_rules::render_site_offline_page(
        &mut out,
        site.offline_page.as_deref(),
      );
      out.push_str("}\n");
      continue;
    }
    if let Some(target) = &site.redirect {
      render_site_tls(&mut out, name, &site, fill);
      let code =
        route_rules::redirect_code_token(site.redirect_status);
      out.push_str(&format!("\tredir {target}{{uri}} {code}\n}}\n"));
      continue;
    }
    route_rules::render_site_error_page(
      &mut out,
      site.error_page.as_deref(),
    );
    if !trusted_proxies.is_empty() {
      out.push_str("\timport wharf_strip_forwarded\n");
    }
    if let Some(ms) = site.expires_at {
      out.push_str(&format!(
        "\t@wharf_expired expression `int({{time.now.unix}}) >= {}`\n\tabort @wharf_expired\n",
        ms / 1000
      ));
    }
    render_site_tls(&mut out, name, &site, fill);
    if site.internal {
      let ranges = if site.internal_ranges.is_empty() {
        "127.0.0.0/8 ::1/128".to_string()
      } else {
        site.internal_ranges.join(" ")
      };
      out.push_str(&format!("\t@wharf_outside not remote_ip {ranges}\n\tabort @wharf_outside\n"));
    }
    route_rules::render_access_controls(
      &mut out,
      &site,
      trusted_proxies,
    );
    route_rules::render_well_known(&mut out, &site);
    route_rules::render_cors(&mut out, &site);
    if site.block_scanners {
      out.push_str("\timport wharf_scanners\n");
    }
    if let Some(n) = site.rate_limit {
      let zone = site.hostname.replace(['.', '*'], "_");
      let key = if trusted_proxies.is_empty() {
        "{remote_host}"
      } else {
        "{client_ip}"
      };
      out.push_str(&format!(
        "\trate_limit {{\n\t\tzone wharf_{zone} {{\n\t\t\tkey {key}\n\t\t\tevents {n}\n\t\t\twindow 1m\n\t\t}}\n\t}}\n"
      ));
    }
    route_rules::render_response_headers(&mut out, spec, &site);
    route_rules::render_traffic_controls(&mut out, &site);
    if let Some(custom) = &site.custom {
      for line in custom.lines() {
        let line = line.trim_end();
        if !line.is_empty() {
          out.push('\t');
          out.push_str(line);
        }
        out.push('\n');
      }
    }
    if let Some(gate) = &site.gate {
      gate::render_gate(
        &mut out,
        gate,
        gate_public,
        fill.gate_prev_public,
        fill.gate_revocation_key,
      );
    }
    if let Some(bearer) = &site.bearer {
      out.push_str(&format!(
        "\twharf_bearer {{\n\t\tissuer {}\n\t\tresource {}\n\t\tjwks_file {}\n\t\tkeys_file {}\n",
        bearer.issuer,
        bearer.resource,
        bearer.jwks_file,
        bearer.keys_file,
      ));
      if bearer.passthrough {
        out.push_str("\t\tpassthrough on\n");
      }
      out.push_str("\t}\n");
    }
    if let Some(a) = &site.auth {
      out.push_str(&format!(
        "\tbasic_auth {{\n\t\t{} {}\n\t}}\n",
        a.user, a.hash
      ));
    }
    if let Some(inject) = &site.inject {
      inject::render_inject(
        &mut out,
        inject,
        gate_public,
        fill.gate_prev_public,
        fill.gate_revocation_key,
      );
    }
    route_rules::render_paths_and_upstreams(
      &mut out,
      &site,
      trusted_proxies,
    );
  }
  crate::entry_protection::render_http_fallback(&mut out, spec);
  // frpc 按 IP 连进来，用固定 SNI 校验集群 CA 签发的证书。
  if link {
    out.push_str(&format!(
      "\n{} {{\n\ttls /etc/caddy/link.crt /etc/caddy/link.key\n\treverse_proxy {} 127.0.0.1:{}\n}}\n",
      crate::link::LINK_HOST,
      crate::link::FRP_PATH,
      crate::link::FRPS_PORT
    ));
  }
  out
}
