//! 公共服务管理命令（`wharf pubsvc`）。
//!
//! 用于登记共享提供方（SMTP / S3）、将消费服务绑定到公共服务（创建独立受控密钥与桶/账号
//! 并生成环境变量注入计划），以及解绑回收。

mod args;

use serde_json::Value;
use wharf_api_types::{
  plan::Plan,
  public_service::{
    BindPublicServiceRequest, BindPublicServiceResult,
    PublicServiceBindingView, PublicServiceConfig,
    PublicServiceSource, PublicServiceSummary, PublicServiceView,
    UnbindPublicServiceRequest,
  },
};

pub use args::PubSvcCmd;
use args::{build_add_request, merge_edit_request};

use crate::{
  client::{CliResult, Client, seg},
  commands::{apply_prepared_plan, out},
  plan_cmd::brief_path,
  print,
};

fn source_label(source: &PublicServiceSource) -> String {
  match source {
    PublicServiceSource::Service { service, port } => match port {
      Some(p) => format!("service/{service}:{p}"),
      None => format!("service/{service}"),
    },
    PublicServiceSource::External => "external".into(),
  }
}

fn print_list(rows: &[PublicServiceSummary]) {
  if rows.is_empty() {
    println!("还没有登记公共服务");
    return;
  }
  for row in rows {
    let note = if row.note.is_empty() {
      String::new()
    } else {
      format!("  ({})", row.note)
    };
    println!(
      "{}  [{}]  {}  已绑定={}{note}",
      row.name,
      row.kind.as_str(),
      source_label(&row.source),
      row.binding_count
    );
  }
}

fn print_binding_row(b: &PublicServiceBindingView) {
  let res = b
    .resource
    .as_deref()
    .map_or_else(String::new, |r| format!("  resource={r}"));
  let secrets = if b.secrets.is_empty() {
    String::new()
  } else {
    format!("  secrets={}", b.secrets.join(","))
  };
  println!(
    "{}  {} -> {}  [{}]  mode={}{res}{secrets}",
    b.id,
    b.provider,
    b.service,
    b.kind.as_str(),
    b.credential_mode
  );
}

fn print_view(v: &PublicServiceView) {
  let tag = if v.dry_run { " [预览]" } else { "" };
  println!(
    "{}  [{}]  {}{tag}",
    v.name,
    v.kind.as_str(),
    source_label(&v.source)
  );
  if !v.note.is_empty() {
    println!("备注：{}", v.note);
  }
  match &v.config {
    PublicServiceConfig::Smtp(cfg) => {
      println!(
        "SMTP：tls={}  mode={:?}",
        cfg.tls.as_str(),
        cfg.relay_mode
      );
      if let Some(host) = &cfg.host {
        println!(
          "地址：{host}:{}",
          cfg.port.map_or_else(|| "auto".into(), |p| p.to_string())
        );
      }
      if let Some(domain) = &cfg.from_domain {
        println!("发件域：{domain}");
      }
      if let Some(from) = &cfg.default_from {
        println!("默认发件人：{from}");
      }
      if let Some(secret) = &cfg.password_secret {
        println!("密码密钥：{secret}");
      }
    }
    PublicServiceConfig::S3(cfg) => {
      println!(
        "S3：region={}  path_style={}  prefix={}  admin={:?}",
        cfg.region, cfg.path_style, cfg.bucket_prefix, cfg.admin_mode
      );
      if let Some(ep) = &cfg.endpoint {
        println!("端点：{ep}");
      }
      if let Some(ep) = &cfg.admin_endpoint {
        println!("Admin 端点：{ep}");
      }
    }
  }
  if v.bindings.is_empty() {
    println!("绑定应用：无");
  } else {
    println!("绑定应用（{}）：", v.bindings.len());
    for b in &v.bindings {
      print!("  ");
      print_binding_row(b);
    }
  }
}

fn print_bind_summary(res: &BindPublicServiceResult) {
  let prefix = if res.dry_run {
    "[预览] 将绑定"
  } else {
    "已绑定"
  };
  println!(
    "{prefix} {} -> {} [{}]",
    res.binding.provider,
    res.binding.service,
    res.binding.kind.as_str()
  );
  if let Some(r) = &res.binding.resource {
    println!("  资源：{r}");
  }
  if !res.binding.secrets.is_empty() {
    println!("  受控密钥：{}", res.binding.secrets.join("、"));
  }
  if !res.binding.env_vars.is_empty() {
    println!("  注入环境变量：");
    for (k, v) in &res.binding.env_vars {
      println!("    {k}={v}");
    }
  }
  for w in &res.warnings {
    println!("  提醒：{w}");
  }
}

fn print_bind_result(res: &BindPublicServiceResult) {
  print_bind_summary(res);
  if let Some(plan) = &res.plan {
    print::plan(plan);
  }
}

pub async fn run(
  c: &Client,
  cmd: PubSvcCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    PubSvcCmd::List { kind } => {
      let path = match kind {
        Some(k) => format!("/api/public-services?kind={}", seg(&k)),
        None => "/api/public-services".into(),
      };
      let rows: Vec<PublicServiceSummary> = c.get(&path).await?;
      out(j, &rows, |rows| print_list(rows));
      Ok(())
    }
    PubSvcCmd::Show { name } => {
      let view: PublicServiceView = c
        .get(&format!("/api/public-services/{}", seg(&name)))
        .await?;
      out(j, &view, print_view);
      Ok(())
    }
    PubSvcCmd::Add(args) => {
      let req = build_add_request(&args)?;
      let view: PublicServiceView =
        c.post("/api/public-services", &req).await?;
      out(j, &view, print_view);
      Ok(())
    }
    PubSvcCmd::Edit(args) => {
      let path = format!("/api/public-services/{}", seg(&args.name));
      let mut current: PublicServiceView = c.get(&path).await?;
      if !args.has_changes() {
        current.dry_run = args.dry_run;
        out(j, &current, print_view);
        return Ok(());
      }
      let req = merge_edit_request(&current, *args)?;
      let view: PublicServiceView = c.put(&path, &req).await?;
      out(j, &view, print_view);
      Ok(())
    }
    PubSvcCmd::Rm { name, dry_run } => {
      let path = if dry_run {
        format!("/api/public-services/{}?dry_run=true", seg(&name))
      } else {
        format!("/api/public-services/{}", seg(&name))
      };
      let res: Value = c.delete(&path).await?;
      out(j, &res, |res| {
        if res["dry_run"].as_bool().unwrap_or(false) {
          println!("[预览] 可以删除公共服务 {name}");
        } else {
          println!("已删除公共服务 {name}");
        }
      });
      Ok(())
    }
    PubSvcCmd::Bindings { provider, service } => {
      let mut qs = Vec::new();
      if let Some(p) = provider {
        qs.push(format!("provider={}", seg(&p)));
      }
      if let Some(s) = service {
        qs.push(format!("service={}", seg(&s)));
      }
      let path = if qs.is_empty() {
        "/api/public-services/bindings".into()
      } else {
        format!("/api/public-services/bindings?{}", qs.join("&"))
      };
      let rows: Vec<PublicServiceBindingView> = c.get(&path).await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("当前没有公共服务绑定");
          return;
        }
        for row in rows {
          print_binding_row(row);
        }
      });
      Ok(())
    }
    PubSvcCmd::Bind(args) => {
      let args = *args;
      let req = BindPublicServiceRequest {
        service: args.service,
        env_prefix: args.env_prefix,
        from: args.from,
        username: args.user,
        password_secret: args.password_secret,
        bucket: args.bucket,
        access_key_secret: args.access_key_secret,
        secret_key_secret: args.secret_key_secret,
        overwrite_env: args.overwrite_env,
        dry_run: args.dry_run,
        note: args.apply.note.clone(),
      };
      let raw_path =
        format!("/api/public-services/{}/bind", seg(&args.provider));
      let path = brief_path(&raw_path, args.apply.brief);
      let res: BindPublicServiceResult =
        c.post(path.as_ref(), &req).await?;
      if res.dry_run || !args.apply.apply {
        if !res.dry_run && print::is_quiet() {
          if let Some(plan) = &res.plan {
            print::quiet_output(plan);
          }
        } else {
          out(j, &res, print_bind_result);
        }
        return Ok(());
      }
      let Some(plan) = res.plan.clone() else {
        out(j, &res, print_bind_result);
        return Ok(());
      };
      if !j && !print::is_quiet() {
        print_bind_summary(&res);
      }
      let ctx = serde_json::to_value(&res.binding)
        .map_err(anyhow::Error::from)?;
      apply_prepared_plan(
        c,
        plan,
        args.apply,
        j,
        Some(("binding", ctx)),
      )
      .await
    }
    PubSvcCmd::Unbind {
      provider,
      service,
      purge_public_data,
      apply,
    } => {
      let req = UnbindPublicServiceRequest {
        service,
        purge_public_data,
        note: apply.note.clone(),
      };
      let raw_path =
        format!("/api/public-services/{}/unbind", seg(&provider));
      let path = brief_path(&raw_path, apply.brief);
      let plan: Plan = c.post(path.as_ref(), &req).await?;
      apply_prepared_plan(c, plan, apply, j, None).await
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{Command, ServiceCmd, command_paths};

  fn parse_cli(argv: &[&str]) -> crate::Cli {
    let app = command_paths::app();
    command_paths::parse(&app, argv).unwrap().0
  }

  #[test]
  fn pubsvc_cli_parses_all_subcommands_and_service_rm_purge_public_data()
   {
    let cli = parse_cli(&[
      "wharf",
      "pubsvc",
      "add",
      "mail",
      "--kind",
      "smtp",
      "--service",
      "mail-relay",
      "--from-domain",
      "example.com",
      "--password-secret",
      "SMTP_PASS",
      "--dry-run",
    ]);
    let Command::PubSvc(PubSvcCmd::Add(args)) = cli.command else {
      panic!("expected pubsvc add");
    };
    let req = build_add_request(&args).unwrap();
    assert_eq!(req.name, "mail");
    assert!(req.dry_run);
    assert!(matches!(
      req.source,
      PublicServiceSource::Service { ref service, .. } if service == "mail-relay"
    ));

    let bad = parse_cli(&[
      "wharf",
      "pubsvc",
      "add",
      "mail",
      "--kind",
      "smtp",
      "--external",
      "--endpoint",
      "https://s3.example.com",
    ]);
    let Command::PubSvc(PubSvcCmd::Add(bad_args)) = bad.command
    else {
      panic!("expected pubsvc add");
    };
    assert!(build_add_request(&bad_args).is_err());

    let bind = parse_cli(&[
      "wharf",
      "pubsvc",
      "bind",
      "s3",
      "blog",
      "--env-prefix",
      "MEDIA_",
      "--bucket",
      "blog-media",
      "--overwrite-env",
      "--apply",
    ]);
    assert!(matches!(
      bind.command,
      Command::PubSvc(PubSvcCmd::Bind(b))
        if b.provider == "s3"
          && b.service == "blog"
          && b.env_prefix.as_deref() == Some("MEDIA_")
          && b.bucket.as_deref() == Some("blog-media")
          && b.overwrite_env
          && b.apply.apply
    ));

    let unbind = parse_cli(&[
      "wharf",
      "pubsvc",
      "unbind",
      "s3",
      "blog",
      "--purge-public-data",
      "--apply",
      "--confirm",
      "pubsvc/s3/blog",
    ]);
    assert!(matches!(
      unbind.command,
      Command::PubSvc(PubSvcCmd::Unbind {
        provider,
        service,
        purge_public_data: true,
        apply,
      }) if provider == "s3"
        && service == "blog"
        && apply.apply
        && apply.confirm == vec!["pubsvc/s3/blog".to_string()]
    ));

    let rm = parse_cli(&[
      "wharf",
      "service",
      "rm",
      "blog",
      "--purge-public-data",
    ]);
    assert!(matches!(
      rm.command,
      Command::Service(ServiceCmd::Rm {
        name,
        purge_data: false,
        purge_public_data: true,
        ..
      }) if name == "blog"
    ));
  }
}
