use super::super::list_edits;
use super::super::output::beijing_time;
use super::super::output::out;
use super::super::run::changes;
use crate::RouteCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use wharf_api_types::ApiError;
use wharf_api_types::ErrorCode;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::SsoMode;
use wharf_api_types::view::AppAccountView;
use wharf_api_types::view::RouteView;
use wharf_api_types::view::ScriptRuntime;

pub(super) async fn sso(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  let RouteCmd::Sso {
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
  } = cmd
  else {
    unreachable!()
  };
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
  let Some(mode) = mode.or_else(|| off.then(|| "off".to_string()))
  else {
    if has_list_edits || has_extra_edits || account.is_some() {
      let sso = spec.sso.as_mut().ok_or_else(|| {
        ApiError::invalid("请先用 --mode 设置门禁方式")
      })?;
      if account.is_some() && sso.mode != SsoMode::Login {
        return Err(
          ApiError::invalid("只有 login 方式才能用 --account").into(),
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
        match c.get::<Vec<AppAccountView>>("/api/sso/accounts").await
        {
          Ok(accounts) => Some(accounts),
          Err(CliError::Api(e)) if e.code == ErrorCode::Forbidden => {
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
          println!("账号：使用默认账号 {}（{}）", a.name, a.username);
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
  let old_session_max_age = old.and_then(|s| s.session_max_age_secs);
  let old_step_up = old.is_some_and(|s| s.step_up);
  let old_step_up_max_age = old.and_then(|s| s.step_up_max_age_secs);
  spec.sso = Some(wharf_api_types::spec::SsoSpec {
    login: if mode == "login" {
      if let Some(file) = file {
        Some(crate::sso_ops::load_login_file(&file)?)
      } else {
        Some(old.and_then(|s| s.login.clone()).ok_or_else(|| {
          ApiError::invalid("login 方式需要 --file")
        })?)
      }
    } else {
      if file.is_some() {
        return Err(
          ApiError::invalid("只有 login 方式才能用 --file").into(),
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
        ApiError::invalid("只有 oidc 方式才能用 --redirect").into(),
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
