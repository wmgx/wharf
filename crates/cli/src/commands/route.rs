use wharf_api_types::{
  ApiError, ErrorCode,
  spec::{Change, PathRoute, RouteSpec, SsoMode},
  view::{AppAccountView, RouteView, ScriptRuntime, ServiceView},
};

use super::{
  ip_acl, list_edits,
  output::{beijing_time, out, pretty},
  route_advanced, route_explain, route_inject, route_rules,
  run::changes,
};
use crate::{
  RouteCmd,
  client::{CliError, CliResult, Client, seg},
  print,
};

fn failover_label(r: &RouteView) -> &'static str {
  match (r.on_backup, r.failover_pinned) {
    (true, Some(_)) => "（备用 · 手动锁定）",
    (true, None) => "（备用）",
    _ => "",
  }
}

pub(super) fn print_failover_pending(r: &RouteView) {
  if let Some(p) = &r.failover_pending {
    let target = if p.target_backup {
      "备用入口"
    } else {
      "主网关"
    };
    println!("    待切换到{target}（已尝试 {} 次）", p.attempts);
    if let Some(error) = &p.last_error {
      println!("    {error}");
    }
  }
}

pub(super) async fn route(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    RouteCmd::Failover {
      hostname,
      to,
      no_verify,
      force,
      reason,
    } => {
      use wharf_api_types::view::{
        FailoverTarget, RouteFailoverRequest, RouteFailoverView,
      };
      let path =
        format!("/api/routes/{}/failover", seg(hostname.trim()));
      let value: RouteFailoverView = if let Some(to) = to {
        let target = match to.as_str() {
          "backup" => FailoverTarget::Backup,
          "primary" => FailoverTarget::Primary,
          "auto" => FailoverTarget::Auto,
          _ => {
            return Err(
              ApiError::invalid(
                "主备切换目标须为 backup、primary 或 auto",
              )
              .into(),
            );
          }
        };
        c.post_timeout(
          &path,
          &RouteFailoverRequest {
            target,
            verify_before_dns: !no_verify,
            force,
            reason,
          },
          std::time::Duration::from_secs(120),
        )
        .await?
      } else {
        c.get(&path).await?
      };
      out(j, &value, |v| {
        let current = if v.on_backup {
          &v.backup_gateway
        } else {
          &v.primary_gateway
        };
        let pin = if v.pinned.is_some() {
          "（手动锁定）"
        } else {
          ""
        };
        println!(
          "{}  当前：{current}{pin}  主：{}  备：{}",
          v.hostname, v.primary_gateway, v.backup_gateway
        );
        if let Some(checked) = &v.verification {
          println!("  预验：{checked}");
        }
        if let Some(run) = &v.run_id {
          println!("  执行记录：{run}");
        }
      });
      Ok(())
    }
    RouteCmd::Logs(args) => {
      crate::access_logs::route(c, args, j).await
    }
    RouteCmd::Explain(args) => {
      route_explain::run_explain(c, args, j).await
    }
    RouteCmd::DnsCheck { hostname } => {
      crate::external::dns(
        c,
        &wharf_api_types::normalize_host(&hostname),
        j,
      )
      .await
    }
    RouteCmd::Note { host, args } => {
      crate::note::run(c, "route", &host, args, j).await
    }
    RouteCmd::List(filters) => {
      let mut v: Vec<RouteView> = c.get(&filters.path()).await?;
      if print::is_quiet() {
        for route in &v {
          println!("{}", route.spec.hostname);
        }
        return Ok(());
      }
      for route in &mut v {
        wharf_api_types::filter_note(
          &mut route.note,
          &mut route.has_sealed_note,
          false,
        );
      }
      out(j, &v, |v| {
        for r in v {
          println!(
            "{}  →  {}  经 {}{}{}",
            r.url,
            r.spec
              .redirect
              .as_deref()
              .or(r.spec.upstream.as_deref())
              .unwrap_or(&r.spec.service),
            r.live_gateway
              .as_deref()
              .or(r.gateway.as_deref())
              .unwrap_or("-"),
            failover_label(r),
            r.spec
              .expires_at
              .map(|ms| {
                if ms <= chrono::Utc::now().timestamp_millis() {
                  "（临时分享，已失效）".to_string()
                } else {
                  format!(
                    "（临时分享，{} 到期）",
                    chrono::DateTime::from_timestamp_millis(ms)
                      .unwrap()
                      .with_timezone(&chrono::Local)
                      .format("%m-%d %H:%M")
                  )
                }
              })
              .unwrap_or_default()
              + if r
                .spec
                .sso
                .as_ref()
                .is_some_and(|s| s.mode
                  == wharf_api_types::spec::SsoMode::Header)
              {
                "（门禁 · 传用户名）"
              } else if r.spec.sso.as_ref().is_some_and(|s| {
                s.mode == wharf_api_types::spec::SsoMode::Oidc
              }) {
                "（OIDC 登录）"
              } else if r.spec.sso.as_ref().is_some_and(|s| s.public)
              {
                "（公开 · 代登录入口）"
              } else if r.spec.sso.is_some() {
                "（门禁）"
              } else {
                ""
              }
              + if r.primary { "（主域名）" } else { "" }
              + if r.spec.disabled {
                "（已停用）"
              } else {
                ""
              }
          );
          if let Some(note) = &r.note {
            println!("    备注：{note}");
          }
          print_failover_pending(r);
          if r.spec.dns == wharf_api_types::spec::RouteDnsMode::Manual
          {
            println!("    DNS：手动 DNS");
          }
          if let Some(ttl) = r.spec.dns_ttl {
            println!("    DNS TTL：{ttl}");
          }
          for p in &r.spec.paths {
            let suffix = if p.strip_prefix {
              "（剥前缀）".to_string()
            } else if let Some(rw) = &p.rewrite {
              format!("（改写 → {rw}）")
            } else {
              String::new()
            };
            let host = p
              .upstream_host
              .as_deref()
              .map_or_else(String::new, |host| {
                format!(",host={host}")
              });
            println!(
              "    {}  →  {}{suffix}{host}",
              p.path,
              p.upstream
                .as_deref()
                .or(p.service.as_deref())
                .unwrap_or("-")
            );
          }
        }
      });
      Ok(())
    }
    RouteCmd::Add {
      hostname,
      service,
      upstream,
      redirect,
      redirect_status,
      unset_redirect_status,
      default_path,
      unset_default_path,
      port,
      gateway,
      backup_gateway,
      failover_minutes,
      no_failover_minutes,
      dns_ttl,
      no_dns_ttl,
      dns,
      auth,
      no_auth,
      tunnel_origin,
      unset_tunnel_origin,
      paths,
      no_paths,
      add_path,
      rm_path,
      add_path_redirect,
      rm_path_redirect,
      clear_path_redirects,
      tunnel,
      no_tunnel,
      internal,
      no_internal,
      protection,
      unset_port,
      unset_backup_gateway,
      tls_cert,
      tls_key,
      unset_tls_cert,
      primary,
      no_primary,
      apply,
    } => {
      let host = wharf_api_types::normalize_host(&hostname);
      let mut old = c
        .get::<Vec<RouteView>>("/api/routes")
        .await?
        .into_iter()
        .find(|r| r.spec.hostname == host);
      let has_route_edits = service.is_some()
        || upstream.is_some()
        || redirect.is_some()
        || redirect_status.is_some()
        || unset_redirect_status
        || default_path.is_some()
        || unset_default_path
        || port.is_some()
        || unset_port
        || gateway.is_some()
        || backup_gateway.is_some()
        || unset_backup_gateway
        || failover_minutes.is_some()
        || no_failover_minutes
        || dns_ttl.is_some()
        || no_dns_ttl
        || dns.is_some()
        || auth
        || no_auth
        || tunnel_origin.is_some()
        || unset_tunnel_origin
        || !paths.is_empty()
        || !add_path.is_empty()
        || !rm_path.is_empty()
        || no_paths
        || !add_path_redirect.is_empty()
        || !rm_path_redirect.is_empty()
        || clear_path_redirects
        || tunnel
        || no_tunnel
        || internal
        || no_internal
        || protection.has_edits()
        || tls_cert.is_some()
        || tls_key.is_some()
        || unset_tls_cert;
      if let Some(old) = &mut old
        && !has_route_edits
      {
        if primary || no_primary {
          if old.spec.service.is_empty() {
            return Err(
              ApiError::invalid("只有指向服务的路由才能设为主域名")
                .into(),
            );
          }
          let target_service = old.spec.service.clone();
          let mut svc_spec = c
            .get::<ServiceView>(&format!(
              "/api/services/{}",
              seg(&target_service)
            ))
            .await?
            .spec;
          if primary {
            svc_spec.primary_domain = Some(host);
          } else if svc_spec.primary_domain.as_deref()
            == Some(host.as_str())
          {
            svc_spec.primary_domain = None;
          }
          return changes(
            c,
            vec![Change::UpsertService {
              no_defaults: false,
              name: target_service,
              spec: svc_spec,
              adopt: None,
              pins: None,
              commit: None,
              migrate: None,
            }],
            apply,
            j,
          )
          .await;
        }
        apply.check_read_only()?;
        wharf_api_types::filter_note(
          &mut old.note,
          &mut old.has_sealed_note,
          false,
        );
        out(j, old, pretty);
        return Ok(());
      }
      let old = old.map(|r| r.spec);
      let args = RouteAddArgs {
        hostname: host,
        service,
        upstream,
        redirect,
        redirect_status: redirect_status
          .map(Some)
          .or(unset_redirect_status.then_some(None)),
        default_path: default_path
          .map(Some)
          .or(unset_default_path.then_some(None)),
        port,
        gateway,
        backup_gateway: backup_gateway
          .or_else(|| unset_backup_gateway.then(String::new)),
        dns_ttl: dns_ttl.map(Some).or(no_dns_ttl.then_some(None)),
        dns: dns
          .as_deref()
          .map(|v| match v {
            "manual" => {
              Ok(wharf_api_types::spec::RouteDnsMode::Manual)
            }
            "auto" => Ok(wharf_api_types::spec::RouteDnsMode::Auto),
            _ => Err(ApiError::invalid(format!(
              "不支持的 DNS 模式 '{v}'，可选 auto 或 manual"
            ))),
          })
          .transpose()?,
        failover_minutes: failover_minutes
          .map(Some)
          .or(no_failover_minutes.then_some(None)),
        auth: flag(auth, no_auth),
        paths: if no_paths {
          Some(vec![])
        } else if paths.is_empty() {
          None
        } else {
          Some(
            paths
              .iter()
              .map(|p| parse_path_route(p))
              .collect::<Result<_, _>>()?,
          )
        },
        tunnel: flag(tunnel, no_tunnel),
        internal: flag(internal, no_internal),
      };
      let mut spec = route_add_spec(old, args)?;
      list_edits::apply_path_edits(
        &mut spec.paths,
        &add_path,
        &rm_path,
      )?;
      route_rules::apply_path_redirect_edits(
        &mut spec.path_redirects,
        &add_path_redirect,
        &rm_path_redirect,
        clear_path_redirects,
      )?;
      if unset_port {
        spec.port = None;
      }
      if unset_tls_cert {
        spec.tls_cert = None;
        spec.tls_key = None;
      } else if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        spec.tls_cert = Some(cert);
        spec.tls_key = Some(key);
      }
      if unset_tunnel_origin || tunnel_origin.is_some() {
        spec.tunnel_origin = tunnel_origin;
      }
      protection.set(&mut spec);
      let target_service = spec.service.clone();
      let target_host = spec.hostname.clone();
      let mut plan_changes = vec![Change::UpsertRoute {
        spec,
        basic_auth: None,
        sso_account: None,
      }];
      if primary || no_primary {
        if target_service.is_empty() {
          return Err(
            ApiError::invalid("只有指向服务的路由才能设为主域名")
              .into(),
          );
        }
        let mut svc_spec = c
          .get::<ServiceView>(&format!(
            "/api/services/{}",
            seg(&target_service)
          ))
          .await?
          .spec;
        if primary {
          svc_spec.primary_domain = Some(target_host);
        } else if svc_spec.primary_domain.as_deref()
          == Some(target_host.as_str())
        {
          svc_spec.primary_domain = None;
        }
        plan_changes.push(Change::UpsertService {
          no_defaults: false,
          name: target_service,
          spec: svc_spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        });
      }
      changes(c, plan_changes, apply, j).await
    }
    RouteCmd::Sso {
      name,
      mode,
      skip,
      add_skip,
      rm_skip,
      add_redirect,
      rm_redirect,
      trust_internal,
      no_trust_internal,
      header,
      file,
      account,
      public,
      redirect,
      off,
      unset_skip,
      unset_header,
      extra,
      apply,
    } => {
      let route = c
        .get::<Vec<RouteView>>("/api/routes")
        .await?
        .into_iter()
        .find(|r| {
          r.spec.hostname == wharf_api_types::normalize_host(&name)
        })
        .ok_or_else(|| {
          ApiError::not_found(format!("域名 {name} 不存在"))
        })?;
      let mut spec = route.spec;
      let has_list_edits =
        [&add_skip, &rm_skip, &add_redirect, &rm_redirect]
          .iter()
          .any(|values| !values.is_empty());
      let has_extra_edits = extra.has_edits();
      let Some(mode) =
        mode.or_else(|| off.then(|| "off".to_string()))
      else {
        if has_list_edits || has_extra_edits || account.is_some() {
          let sso = spec.sso.as_mut().ok_or_else(|| {
            ApiError::invalid("请先用 --mode 设置门禁方式")
          })?;
          if account.is_some() && sso.mode != SsoMode::Login {
            return Err(
              ApiError::invalid("只有 login 方式才能用 --account")
                .into(),
            );
          }
          list_edits::apply_sso_list_edits(
            sso,
            &add_skip,
            &rm_skip,
            &add_redirect,
            &rm_redirect,
          )?;
          crate::sso_ops::apply_route_sso_extra(sso, &extra)?;
          return changes(
            c,
            vec![Change::UpsertRoute {
              spec,
              basic_auth: None,
              sso_account: account,
            }],
            apply,
            j,
          )
          .await;
        }
        apply.check_read_only()?;
        if !j
          && let Some(sso) = &spec.sso
          && sso.mode == SsoMode::Login
          && let Some(login) = &sso.login
        {
          let accounts = if login.use_account {
            match c
              .get::<Vec<AppAccountView>>("/api/sso/accounts")
              .await
            {
              Ok(accounts) => Some(accounts),
              Err(CliError::Api(e))
                if e.code == ErrorCode::Forbidden =>
              {
                None
              }
              Err(e) => return Err(e),
            }
          } else {
            None
          };
          println!(
            "方式：代登录（{}）",
            if sso.public { "公开站点" } else { "门禁" }
          );
          println!(
            "入口：https://{}/_wharf/login → {}",
            spec.hostname,
            login.entry.as_deref().unwrap_or("/")
          );
          if let Some(script) = &login.script {
            let runtime = match script.runtime {
              ScriptRuntime::Python => "python",
              ScriptRuntime::Node => "node",
              ScriptRuntime::Shell => "shell",
            };
            println!(
              "登录：脚本（{runtime}，超时 {} 秒）",
              script.timeout_secs
            );
          } else {
            println!("登录：{} 步", login.steps.len());
          }
          if let Some(accounts) = accounts {
            if let Some(a) = accounts.iter().find(|a| {
              a.domains
                .iter()
                .any(|d| d.is_default && d.hostname == spec.hostname)
            }) {
              println!(
                "账号：使用默认账号 {}（{}）",
                a.name, a.username
              );
            } else {
              println!("账号：没有默认账号，代登录会失败");
            }
          }
          if let Some(takeover) = &login.takeover {
            let skip = if takeover.skip_query.is_empty() {
              String::new()
            } else {
              format!(
                "带 {} 参数时不接管，",
                takeover.skip_query.join("、")
              )
            };
            println!(
              "接管：{}（{skip}回退原生页 {} 分钟）",
              takeover.paths.join("、"),
              takeover.native_minutes
            );
          }
          if let Some(hours) = login.check_every_hours {
            println!("巡检：每 {hours} 小时自动检查一次");
          }
          if let Some(secs) = sso.session_max_age_secs {
            println!(
              "会话时长：{}",
              crate::sso_ops::format_secs_short(secs)
            );
          }
          if sso.step_up {
            println!(
              "二次认证：已开启（有效 {}）",
              crate::sso_ops::format_secs_short(
                sso.step_up_max_age_secs.unwrap_or(900)
              )
            );
          }
          if let Some(last) = &route.sso_login
            && let Some(at) =
              chrono::DateTime::from_timestamp_millis(last.at)
          {
            println!(
              "上次登录：{} {}",
              beijing_time(at),
              if last.ok { "成功" } else { "失败" }
            );
          }
          return Ok(());
        }
        out(j, &spec.sso, |sso| {
          println!(
            "{}",
            sso
              .as_ref()
              .map(|s| {
                let mut base = if s.mode == wharf_api_types::spec::SsoMode::Oidc {
                  format!(
                    "用 Wharf 账号登录（OIDC）{}{}，看接入信息：wharf network sso oidc {}",
                    if s.public { "，公开站点" } else { "，加门禁" },
                    if s.oidc.as_ref().is_some_and(|o| o.public_client) {
                      "，公开客户端（PKCE）"
                    } else {
                      ""
                    },
                    spec.hostname
                  )
                } else if s.public {
                  format!(
                    "公开站点，代登录入口：https://{}/_wharf/login",
                    spec.hostname
                  )
                } else {
                  format!(
                    "门禁：已开启{}",
                    if s.skip_paths.is_empty() {
                      String::new()
                    } else {
                      format!("，排除 {}", s.skip_paths.join("、"))
                    }
                  )
                };
                if let Some(secs) = s.session_max_age_secs {
                  base.push_str(&format!(
                    "，会话时长 {}",
                    crate::sso_ops::format_secs_short(secs)
                  ));
                }
                if s.step_up {
                  base.push_str(&format!(
                    "，二次认证（有效 {}）",
                    crate::sso_ops::format_secs_short(
                      s.step_up_max_age_secs.unwrap_or(900)
                    )
                  ));
                }
                base
              })
              .unwrap_or_else(|| "门禁：没开".into())
          )
        });
        return Ok(());
      };
      if mode == "off" {
        if file.is_some()
          || account.is_some()
          || !redirect.is_empty()
          || has_list_edits
          || has_extra_edits
        {
          return Err(
            ApiError::invalid("关闭门禁时不能增删门禁设置").into(),
          );
        }
        spec.sso = None;
        return changes(
          c,
          vec![Change::UpsertRoute {
            spec,
            basic_auth: None,
            sso_account: None,
          }],
          apply,
          j,
        )
        .await;
      }
      let old = spec.sso.as_ref();
      let skip = if skip.is_empty() && !unset_skip {
        old.map(|s| s.skip_paths.clone()).unwrap_or_default()
      } else {
        skip
      };
      let header = if !unset_header && mode == "header" {
        header.or_else(|| old.and_then(|s| s.header.clone()))
      } else {
        header
      };
      let redirect = if redirect.is_empty() && mode == "oidc" {
        old
          .and_then(|s| s.oidc.as_ref())
          .map(|oidc| oidc.redirect_uris.clone())
          .unwrap_or_default()
      } else {
        redirect
      };
      let old_oidc = old.and_then(|s| s.oidc.as_ref());
      let old_session_max_age =
        old.and_then(|s| s.session_max_age_secs);
      let old_step_up = old.is_some_and(|s| s.step_up);
      let old_step_up_max_age =
        old.and_then(|s| s.step_up_max_age_secs);
      spec.sso = Some(wharf_api_types::spec::SsoSpec {
        login: if mode == "login" {
          if let Some(file) = file {
            Some(crate::sso_ops::load_login_file(&file)?)
          } else {
            Some(old.and_then(|s| s.login.clone()).ok_or_else(
              || ApiError::invalid("login 方式需要 --file"),
            )?)
          }
        } else {
          if file.is_some() {
            return Err(
              ApiError::invalid("只有 login 方式才能用 --file")
                .into(),
            );
          }
          None
        },
        oidc: if mode == "oidc" {
          if redirect.is_empty() && add_redirect.is_empty() {
            return Err(
                ApiError::invalid("oidc 方式至少要一个 --redirect")
                  .with_hint("回调路径看应用的 OIDC 文档，例如 Grafana 是 /login/generic_oauth")
                  .into(),
              );
          }
          Some(wharf_api_types::spec::OidcClientSpec {
            redirect_uris: redirect,
            public_client: old_oidc.is_some_and(|o| o.public_client),
            claims: old_oidc
              .map(|o| o.claims.clone())
              .unwrap_or_default(),
            access_token_ttl_secs: old_oidc
              .and_then(|o| o.access_token_ttl_secs),
          })
        } else if !redirect.is_empty() {
          return Err(
            ApiError::invalid("只有 oidc 方式才能用 --redirect")
              .into(),
          );
        } else {
          None
        },
        mode: if mode == "oidc" {
          wharf_api_types::spec::SsoMode::Oidc
        } else if mode == "login" {
          wharf_api_types::spec::SsoMode::Login
        } else if mode == "header" {
          wharf_api_types::spec::SsoMode::Header
        } else {
          wharf_api_types::spec::SsoMode::Gate
        },
        header,
        trust_internal: !public
          && !no_trust_internal
          && (trust_internal
            || spec.sso.as_ref().is_some_and(|s| s.trust_internal)),
        skip_paths: skip,
        public,
        session_max_age_secs: if public {
          None
        } else {
          old_session_max_age
        },
        step_up: old_step_up,
        step_up_max_age_secs: old_step_up_max_age,
      });
      if let Some(sso) = spec.sso.as_mut() {
        list_edits::apply_sso_list_edits(
          sso,
          &add_skip,
          &rm_skip,
          &add_redirect,
          &rm_redirect,
        )?;
        crate::sso_ops::apply_route_sso_extra(sso, &extra)?;
      }
      if mode != "login" && account.is_some() {
        return Err(
          ApiError::invalid("只有 login 方式才能用 --account").into(),
        );
      }
      changes(
        c,
        vec![Change::UpsertRoute {
          spec,
          basic_auth: None,
          sso_account: account,
        }],
        apply,
        j,
      )
      .await
    }
    RouteCmd::Guard(args) => route_rules::run_guard(c, args, j).await,
    RouteCmd::Headers(args) => {
      route_rules::run_headers(c, args, j).await
    }
    RouteCmd::ErrorPage(args) => {
      route_rules::run_error_page(c, args, j).await
    }
    RouteCmd::Upstream(args) => {
      route_advanced::run_upstream(c, *args, j).await
    }
    RouteCmd::Traffic(args) => {
      route_advanced::run_traffic(c, *args, j).await
    }
    RouteCmd::Cors(args) => {
      route_advanced::run_cors(c, *args, j).await
    }
    RouteCmd::WellKnown(args) => {
      route_advanced::run_well_known(c, *args, j).await
    }
    RouteCmd::Bearer(args) => {
      route_advanced::run_bearer(c, *args, j).await
    }
    RouteCmd::Inject(args) => {
      route_inject::run_inject(c, *args, j).await
    }
    RouteCmd::Ban(cmd) => ip_acl::run_ban(c, cmd, j).await,
    RouteCmd::Disable { hostname, apply } => {
      route_rules::run_set_disabled(c, hostname, true, apply, j).await
    }
    RouteCmd::Enable { hostname, apply } => {
      route_rules::run_set_disabled(c, hostname, false, apply, j)
        .await
    }
    RouteCmd::Cert { name, retry } => {
      use wharf_api_types::view::{CertState, CertStatus};
      let host = seg(&wharf_api_types::normalize_host(&name));
      let path = format!("/api/routes/{host}/cert");
      if retry {
        let v: serde_json::Value = c
          .post_timeout(
            &format!("{path}/retry"),
            &serde_json::json!({}),
            std::time::Duration::from_secs(120),
          )
          .await?;
        out(j, &v, |v| {
          println!(
            "已让入口 {} 重新申请证书，1 到 3 分钟后执行 wharf route cert {name} 查看",
            v["gateway"].as_str().unwrap_or_default()
          );
        });
        return Ok(());
      }
      let st: CertStatus = c.get(&path).await?;
      let at = |ms: i64| {
        chrono::DateTime::from_timestamp_millis(ms)
          .map(|t| {
            t.with_timezone(&chrono::Local)
              .format("%m-%d %H:%M:%S")
              .to_string()
          })
          .unwrap_or_default()
      };
      out(j, &st, |st| {
        let state = match st.state {
          CertState::Ok => "已签好",
          CertState::Obtaining => "申请中",
          CertState::Failed => "申请失败，网关会自动重试",
          CertState::Unknown => "最近的日志里没有申请记录",
        };
        println!("{}（入口 {}）：{state}", st.hostname, st.gateway);
        if let Some(t) = st.since {
          println!("  开始申请：{}", at(t));
        }
        if st.state == CertState::Failed || st.error.is_some() {
          if let Some(t) = st.failed_at {
            println!(
              "  上次失败：{}，已失败 {} 次",
              at(t),
              st.attempts
            );
          }
          if let Some(r) = &st.reason {
            println!("  原因：{r}");
          }
          if let Some(e) = &st.error {
            println!("  报错：{e}");
          }
        }
        if let Some(t) = st.next_retry_at {
          println!("  下次自动重试：{}", at(t));
        }
        if matches!(st.state, CertState::Failed | CertState::Unknown)
        {
          println!(
            "  立刻重试：wharf route cert {} --retry",
            st.hostname
          );
        }
      });
      Ok(())
    }
    RouteCmd::Caddy {
      name,
      file,
      snippet,
      clear_snippets,
      off,
      apply,
    } => {
      let mut spec = c
        .get::<Vec<RouteView>>("/api/routes")
        .await?
        .into_iter()
        .find(|r| {
          r.spec.hostname == wharf_api_types::normalize_host(&name)
        })
        .ok_or_else(|| {
          ApiError::not_found(format!("路由 {name} 不存在"))
            .suggest("wharf route list")
        })?
        .spec;
      if file.is_none()
        && !off
        && snippet.is_empty()
        && !clear_snippets
      {
        apply.check_read_only()?;
        out(
          j,
          &serde_json::json!({ "caddy": spec.caddy, "snippets": spec.snippets }),
          |_| {
            for name in &spec.snippets {
              println!("引用片段 {name}");
            }
            match &spec.caddy {
              Some(text) => print!("{text}"),
              None => println!("没有自定义配置"),
            }
          },
        );
        return Ok(());
      }
      if clear_snippets {
        spec.snippets.clear();
      } else if !snippet.is_empty() {
        spec.snippets = snippet;
      }
      if file.is_some() || off {
        spec.caddy = match file {
          None => None,
          Some(path) => {
            let text = (if path == "-" {
              std::io::read_to_string(std::io::stdin())
            } else {
              std::fs::read_to_string(&path)
            })
            .map_err(|e| {
              ApiError::invalid(format!("读不了文件 {path}：{e}"))
                .with_hint("检查路径；从标准输入读用 --file -")
            })?;
            (!text.trim().is_empty()).then_some(text)
          }
        };
      }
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
    RouteCmd::Rm { hostname, apply } => {
      let hostname = wharf_api_types::normalize_host(&hostname);
      changes(c, vec![Change::RemoveRoute { hostname }], apply, j)
        .await
    }
  }
}

/// `/ws=svc`、`/ws=svc:port`、`/ws=127.0.0.1:17891`。目标的主机部分带 `.`、`:` 或是
/// `localhost` 时当作上游地址（服务名里不会有这些）。
/// 一对开关参数：给了 `--x` 是 true，给了 `--no-x` 是 false，都没给是 None。
fn flag(on: bool, off: bool) -> Option<bool> {
  (on || off).then_some(on)
}

/// `wharf route add` 的参数；`None` 表示没给。
struct RouteAddArgs {
  hostname: String,
  service: Option<String>,
  upstream: Option<String>,
  redirect: Option<String>,
  redirect_status: Option<Option<u16>>,
  default_path: Option<Option<String>>,
  port: Option<String>,
  gateway: Option<String>,
  backup_gateway: Option<String>,
  dns_ttl: Option<Option<u32>>,
  dns: Option<wharf_api_types::spec::RouteDnsMode>,
  failover_minutes: Option<Option<u32>>,
  auth: Option<bool>,
  paths: Option<Vec<PathRoute>>,
  tunnel: Option<bool>,
  internal: Option<bool>,
}

/// 新建或修改路由：修改已有域名时只改给出的参数。
fn route_add_spec(
  old: Option<RouteSpec>,
  a: RouteAddArgs,
) -> CliResult<RouteSpec> {
  let retarget = a.service.is_some()
    || a.upstream.is_some()
    || a.redirect.is_some();
  let mut spec = match old {
    Some(old) => old,
    None if !retarget => {
      return Err(
        ApiError::invalid(
          "新域名要给 --service、--upstream 或 --redirect 之一",
        )
        .suggest(format!(
          "wharf route add {} --service <服务>",
          a.hostname
        ))
        .into(),
      );
    }
    None => RouteSpec {
      hostname: a.hostname.clone(),
      ..Default::default()
    },
  };
  spec.hostname = a.hostname;
  if retarget {
    let same_service =
      a.service.as_deref().is_some_and(|s| s == spec.service);
    if !same_service {
      spec.port = None;
    }
    spec.service = a.service.unwrap_or_default();
    spec.upstream = a.upstream;
    spec.redirect = a.redirect;
  }
  if spec.redirect.is_some() {
    // 跳转不允许这些。
    spec.paths.clear();
    spec.sso = None;
    spec.auth = false;
    spec.internal = false;
    spec.rate_limit = None;
    spec.block_scanners = false;
    spec.default_path = None;
    spec.path_redirects.clear();
    spec.deny_paths.clear();
    spec.deny_status = None;
    spec.headers = Default::default();
    spec.allow_ips.clear();
    spec.internal_paths.clear();
    spec.allow_methods.clear();
    spec.allow_referers.clear();
    spec.security_headers = false;
    spec.noindex = false;
    spec.error_page = None;
    spec.error_page_404 = None;
  } else {
    spec.redirect_status = None;
  }
  if let Some(status) = a.redirect_status {
    if let Some(code) = status
      && !matches!(code, 301 | 302 | 307 | 308)
    {
      return Err(
        ApiError::invalid(format!(
          "跳转状态码 {code} 不支持，只能是 301、302、307 或 308"
        ))
        .into(),
      );
    }
    spec.redirect_status = status;
  }
  if let Some(path) = a.default_path {
    spec.default_path = path;
  }
  if a.port.is_some() {
    spec.port = a.port;
  }
  if a.gateway.is_some() {
    spec.gateway = a.gateway;
  }
  if let Some(b) = a.backup_gateway {
    spec.backup_gateway = (!b.is_empty()).then_some(b);
  }
  if let Some(minutes) = a.failover_minutes {
    spec.failover_minutes = minutes;
  } else if spec.backup_gateway.is_none() {
    spec.failover_minutes = None;
  }
  if let Some(ttl) = a.dns_ttl {
    spec.dns_ttl = ttl;
  }
  if let Some(mode) = a.dns {
    spec.dns = mode;
  }
  if let Some(v) = a.auth {
    spec.auth = v;
  }
  if let Some(v) = a.paths {
    spec.paths = v;
  }
  if let Some(v) = a.tunnel {
    spec.link = if v {
      wharf_api_types::spec::LinkMode::Tunnel
    } else {
      wharf_api_types::spec::LinkMode::Auto
    };
  }
  if let Some(v) = a.internal {
    spec.internal = v;
  }
  Ok(spec)
}

pub(crate) fn parse_path_route(arg: &str) -> CliResult<PathRoute> {
  let (path, rhs) = arg.split_once('=').ok_or_else(|| {
    ApiError::invalid(format!(
      "--path {arg} 要写成 路径=目标，例如 /ws=relay"
    ))
  })?;
  let mut parts = rhs.split(',');
  let target = parts.next().unwrap_or_default();
  let mut strip_prefix = false;
  let mut rewrite = None;
  let mut upstream_host = None;
  for opt in parts {
    match opt.split_once('=') {
      None
        if matches!(opt, "strip" | "strip_prefix")
          && !strip_prefix
          && rewrite.is_none() =>
      {
        strip_prefix = true;
      }
      Some(("rewrite", value))
        if !value.is_empty()
          && !strip_prefix
          && rewrite.is_none() =>
      {
        rewrite = Some(value.to_string());
      }
      Some(("host", value))
        if !value.is_empty() && upstream_host.is_none() =>
      {
        upstream_host = Some(value.to_string());
      }
      _ => {
        return Err(ApiError::invalid(format!(
          "--path {arg} 后缀无效，只支持 ,strip 或 ,rewrite=<路径>，以及 ,host=<主机>"
        )).into());
      }
    }
  }
  if target.is_empty() {
    return Err(
      ApiError::invalid(format!("--path {arg} 缺少目标")).into(),
    );
  }
  let (host, port) = match target.rsplit_once(':') {
    Some((h, p)) => (h, Some(p)),
    None => (target, None),
  };
  let address =
    host.contains('.') || host.contains(':') || host == "localhost";
  Ok(PathRoute {
    path: path.to_string(),
    service: (!address).then(|| host.to_string()),
    port: if address {
      None
    } else {
      port.map(str::to_string)
    },
    upstream: address.then(|| target.to_string()),
    upstream_host,
    strip_prefix,
    rewrite,
  })
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
