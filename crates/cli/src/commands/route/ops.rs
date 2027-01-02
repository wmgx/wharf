use super::super::output::out;
use super::super::run::changes;
use super::failover_label;
use super::print_failover_pending;
use crate::RouteCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use wharf_api_types::ApiError;
use wharf_api_types::spec::Change;
use wharf_api_types::view::RouteView;

pub(super) async fn failover(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  let RouteCmd::Failover {
    hostname,
    to,
    no_verify,
    force,
    reason,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::view::{
    FailoverTarget, RouteFailoverRequest, RouteFailoverView,
  };
  let path = format!("/api/routes/{}/failover", seg(hostname.trim()));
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

pub(super) async fn list(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  let RouteCmd::List(filters) = cmd else {
    unreachable!()
  };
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
          + if r.spec.sso.as_ref().is_some_and(
            |s| s.mode == wharf_api_types::spec::SsoMode::Header
          ) {
            "（门禁 · 传用户名）"
          } else if r.spec.sso.as_ref().is_some_and(|s| {
            s.mode == wharf_api_types::spec::SsoMode::Oidc
          }) {
            "（OIDC 登录）"
          } else if r.spec.sso.as_ref().is_some_and(|s| s.public) {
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
      if r.spec.dns == wharf_api_types::spec::RouteDnsMode::Manual {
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
          .map_or_else(String::new, |host| format!(",host={host}"));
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

pub(super) async fn cert(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  let RouteCmd::Cert { name, retry } = cmd else {
    unreachable!()
  };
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
        println!("  上次失败：{}，已失败 {} 次", at(t), st.attempts);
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
    if matches!(st.state, CertState::Failed | CertState::Unknown) {
      println!(
        "  立刻重试：wharf route cert {} --retry",
        st.hostname
      );
    }
  });
  Ok(())
}

pub(super) async fn caddy(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  let RouteCmd::Caddy {
    name,
    file,
    snippet,
    clear_snippets,
    off,
    apply,
  } = cmd
  else {
    unreachable!()
  };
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
  if file.is_none() && !off && snippet.is_empty() && !clear_snippets {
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
