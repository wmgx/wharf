use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  backup::{
    BackupDiffView, BackupKeepResult, BackupLsView, BackupPolicy,
    BackupRetention, BackupRunRequest, validate_backup_excludes,
  },
  plan::{ApplyResponse, RunStatus},
  spec::{BackupSpec, Change},
  view::{
    BackupUnlockResult, BackupsView, RestoreRequest, ServiceView,
  },
};

use super::{
  output::{out, out_quiet, pretty},
  plan_apply::{wait_run, wait_run_with_interrupt},
  run::changes,
};
use crate::{
  BackupCmd,
  client::{CliError, CliResult, Client, read_secret, seg},
  print,
};

fn backup_url(
  service: &str,
  suffix: &str,
  pairs: &[(&str, Option<&str>)],
) -> String {
  let base = format!("/api/services/{}/backups", seg(service));
  let base = format!("{base}{suffix}");
  let query = pairs
    .iter()
    .filter_map(|(k, v)| v.map(|v| format!("{k}={}", seg(v))))
    .collect::<Vec<_>>()
    .join("&");
  if query.is_empty() {
    base
  } else {
    format!("{base}?{query}")
  }
}

pub(super) async fn backup(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let get_service = |name: &str| {
    let url = format!("/api/services/{}", seg(name));
    async move { c.get::<ServiceView>(&url).await }
  };
  let change = |name, spec| Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name,
    spec,
    adopt: None,
  };
  let repo_timeout = Duration::from_secs(30 * 60);
  match cmd {
    BackupCmd::Maintenance => {
      let v: Value = c.get("/api/backups/maintenance").await?;
      out(j, &v, pretty);
      Ok(())
    }
    BackupCmd::Check | BackupCmd::Migrate => {
      let path = if matches!(cmd, BackupCmd::Check) {
        "/api/backups/check"
      } else {
        "/api/backups/migrate"
      };
      let v: Value =
        c.post_timeout(path, &json!({}), repo_timeout).await?;
      out(j, &v, |v| {
        if let Some(repos) = v["repositories"].as_array() {
          for r in repos {
            println!(
              "{} / {}：{}",
              r["target"].as_str().unwrap_or_default(),
              r["service"].as_str().unwrap_or_default(),
              r["status"].as_str().unwrap_or_default()
            );
            if let Some(message) = r["error"]["message"].as_str() {
              println!("  {message}");
            }
          }
        }
      });
      if matches!(cmd, BackupCmd::Check)
        && v["repositories"].as_array().is_some_and(|repos| {
          repos.iter().any(|r| {
            matches!(
              r["status"].as_str(),
              Some("failed" | "skipped_offline")
            )
          })
        })
      {
        return Err(CliError::Exit(4));
      }
      Ok(())
    }
    BackupCmd::CleanupLegacy {
      confirm,
      skip_snapshot,
    } => {
      let body = if skip_snapshot {
        json!({"confirm": confirm, "skip_snapshot": true})
      } else {
        json!({"confirm": confirm})
      };
      let v: Value = c
        .post_timeout(
          "/api/backups/cleanup-legacy",
          &body,
          repo_timeout,
        )
        .await?;
      out(j, &v, |v| {
        println!(
          "已摘除 {} 把旧钥匙，清理 {} 条旧凭据",
          v["removed_keys"], v["deleted_secrets"]
        );
      });
      Ok(())
    }
    BackupCmd::Move {
      service,
      core,
      to,
      from,
      dry_run,
      abort,
      confirm,
      no_wait,
    } => {
      let path = if core {
        "/api/core-backup/move".into()
      } else {
        let name = service
          .ok_or_else(|| ApiError::invalid("请指定服务或 --core"))?;
        format!("/api/services/{}/backups/move", seg(&name))
      };
      let body = json!({"from": from, "to": to, "dry_run": dry_run, "abort": abort, "confirm": confirm});
      let timeout = Duration::from_secs(if core { 600 } else { 480 });
      if dry_run {
        let view: wharf_api_types::view::BackupMovePreview =
          c.post_timeout(&path, &body, timeout).await?;
        out(j, &view, |v| {
          println!(
            "{}：{} → {}，源快照 {} 份",
            v.service, v.from, v.to, v.source_snapshots
          );
          if v.resuming {
            println!("将从上次进度续传");
          }
          if let Some(confirm) = &v.confirm {
            println!(
              "{}，请添加 --confirm {confirm}",
              v.hint.as_deref().unwrap_or_default()
            );
          }
        });
      } else if abort {
        let view: wharf_api_types::view::BackupMoveAbort =
          c.post(&path, &body).await?;
        out(j, &view, |v| {
          println!("已放弃 {} 的续传进度，两端仓库已保留", v.service)
        });
      } else {
        let result: ApplyResponse =
          c.post_timeout(&path, &body, timeout).await?;
        if no_wait {
          finish_task(c, &result.run_id, false, j).await?;
        } else {
          let run = match wait_run_with_interrupt(
            c,
            &result.run_id,
            j,
            &[],
            true,
          )
          .await
          {
            Err(CliError::Exit(130)) => {
              let path =
                format!("/api/runs/{}/cancel", seg(&result.run_id));
              c.post_timeout::<_, Value>(
                &path,
                &json!({}),
                Duration::from_secs(15),
              )
              .await?;
              return Err(
                ApiError::new(
                  ErrorCode::Cancelled,
                  "已请求取消备份迁移",
                )
                .with_hint("取消结束后重跑原命令续传")
                .into(),
              );
            }
            result => result?,
          };
          out(j, &run, print::run_summary);
          if run.status != RunStatus::Succeeded {
            return Err(CliError::Exit(4));
          }
        }
      }
      Ok(())
    }
    BackupCmd::Enable {
      service,
      to,
      exclude,
      retention,
      apply,
    } => {
      let mut spec = get_service(&service).await?.spec;
      let mut policy = spec.backup.take().unwrap_or(BackupSpec {
        to: to.clone(),
        exclude: vec![],
        retention: None,
      });
      policy.to = to;
      policy.exclude.extend(exclude);
      policy.exclude = validate_backup_excludes(&policy.exclude)?;
      policy.retention = retention.merge(policy.retention)?;
      spec.backup = Some(policy);
      changes(c, vec![change(service, spec)], apply, j).await
    }
    BackupCmd::Set {
      service,
      to,
      exclude,
      unset_exclude,
      clear_exclude,
      retention,
      apply,
    } => {
      let mut spec = get_service(&service).await?.spec;
      let edited = to.is_some()
        || !exclude.is_empty()
        || !unset_exclude.is_empty()
        || clear_exclude
        || retention.edited();
      if !edited {
        if apply.apply
          || apply.note.is_some()
          || !apply.confirm.is_empty()
          || apply.dns_verify.mode().is_some()
        {
          return Err(
            ApiError::invalid("没有指定要修改的备份配置项")
              .with_hint("不带 --apply 可只读查看当前配置")
              .into(),
          );
        }
        let policy = spec.backup.as_ref();
        let result = BackupPolicy {
          service,
          enabled: policy.is_some(),
          to: policy.map(|p| p.to.clone()),
          exclude: policy
            .map(|p| p.exclude.clone())
            .unwrap_or_default(),
          retention: policy.and_then(|p| p.retention),
          effective_retention: policy
            .and_then(|p| p.retention)
            .unwrap_or_default(),
        };
        out(j, &result, |value| {
          if let Some(to) = &value.to {
            println!("{}：备份到 {to}", value.service);
            print::backup_policy(
              value.effective_retention,
              &value.exclude,
            );
          } else {
            println!("{}：没有开启备份", value.service);
          }
        });
        return Ok(());
      }
      let mut policy = match (spec.backup.take(), to.as_ref()) {
        (Some(policy), _) => policy,
        (None, Some(to)) => BackupSpec {
          to: to.clone(),
          exclude: vec![],
          retention: None,
        },
        (None, None) => return Err(
          ApiError::invalid("服务尚未开启备份")
            .with_hint(format!(
              "开启请运行 wharf data backup enable {service} --to <server>"
            ))
            .into(),
        ),
      };
      if let Some(to) = to {
        policy.to = to;
      }
      let removed = validate_backup_excludes(&unset_exclude)?;
      policy
        .exclude
        .retain(|r| !clear_exclude && !removed.contains(r));
      policy.exclude.extend(exclude);
      policy.exclude = validate_backup_excludes(&policy.exclude)?;
      policy.retention = retention.merge(policy.retention)?;
      spec.backup = Some(policy);
      changes(c, vec![change(service, spec)], apply, j).await
    }
    BackupCmd::Disable { service, apply } => {
      let mut spec = get_service(&service).await?.spec;
      spec.backup = None;
      changes(c, vec![change(service, spec)], apply, j).await
    }
    BackupCmd::Run {
      service,
      no_wait,
      keep,
      note,
    } => {
      let options = BackupRunRequest { keep, note };
      options.validate()?;
      let r: ApplyResponse =
        c.post(&backup_url(&service, "", &[]), &options).await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    BackupCmd::Ls {
      service,
      path,
      lookup,
      recursive,
      limit,
    } => {
      let url = backup_url(
        &service,
        "/ls",
        &[
          ("path", Some(&path)),
          ("snapshot", Some(&lookup.snapshot)),
          ("from", lookup.from.as_deref()),
          (
            "recursive",
            Some(if recursive { "true" } else { "false" }),
          ),
          ("limit", Some(&limit.to_string())),
        ],
      );
      let v: BackupLsView =
        c.get_timeout(&url, Duration::from_secs(7 * 60)).await?;
      out(j, &v, print::backup_ls);
      Ok(())
    }
    BackupCmd::Extract {
      service,
      path,
      lookup,
      output,
      force,
    } => {
      let url = backup_url(
        &service,
        "/extract",
        &[
          ("path", Some(&path)),
          ("snapshot", Some(&lookup.snapshot)),
          ("from", lookup.from.as_deref()),
        ],
      );
      crate::backup_extract::run(
        c,
        &url,
        &service,
        &path,
        output.as_deref(),
        force,
        j,
      )
      .await
    }
    BackupCmd::Diff {
      service,
      lookup,
      base,
      limit,
    } => {
      let url = backup_url(
        &service,
        "/diff",
        &[
          ("snapshot", Some(&lookup.snapshot)),
          ("from", lookup.from.as_deref()),
          ("base", base.as_deref()),
          ("limit", Some(&limit.to_string())),
        ],
      );
      let v: BackupDiffView =
        c.get_timeout(&url, Duration::from_secs(35 * 60)).await?;
      out(j, &v, print::backup_diff);
      Ok(())
    }
    BackupCmd::Keep {
      service,
      snapshot,
      from,
      off,
      note,
      unset_note,
    } => {
      let v: BackupKeepResult = c.post(&backup_url(&service, "/keep", &[]), &json!({
        "snapshot": snapshot, "keep": !off, "note": note, "clear_note": unset_note, "target": from,
      })).await?;
      out(j, &v, |v| {
        println!(
          "{}：{}",
          v.snapshot.short_id,
          if v.snapshot.keep {
            "已留底"
          } else {
            "已撤销留底"
          }
        )
      });
      Ok(())
    }
    BackupCmd::Unlock {
      service,
      from,
      stale_only,
    } => {
      let value: BackupUnlockResult = c
        .post(
          &format!("/api/services/{}/backups/unlock", seg(&service)),
          &json!({ "target": from, "stale_only": stale_only }),
        )
        .await?;
      out(j, &value, |v| {
        println!("已解锁 {} 上的备份仓库", v.target)
      });
      Ok(())
    }
    BackupCmd::Core {
      ref retention,
      ref to,
      run,
      unlock,
      verify_password,
      export,
      ..
    } if retention.edited()
      && (to.is_some()
        || run
        || unlock
        || verify_password
        || export) =>
    {
      Err(ApiError::invalid("修改保留策略需单独执行").into())
    }
    BackupCmd::Core {
      unlock: true,
      stale_only,
      ..
    } => {
      let value: BackupUnlockResult = c
        .post_timeout(
          "/api/core-backup/unlock",
          &json!({ "stale_only": stale_only }),
          Duration::from_secs(360),
        )
        .await?;
      out(j, &value, |v| {
        println!("已解锁 {} 上的控制面备份仓库", v.target)
      });
      Ok(())
    }
    BackupCmd::Core {
      verify_password: true,
      ..
    } => {
      let password = read_secret("控制面登录密码：")?;
      let v: wharf_api_types::view::CoreBackupVerifyView = c
        .post_timeout(
          "/api/core-backup/verify-password",
          &json!({"password": password}),
          Duration::from_secs(540),
        )
        .await?;
      out(j, &v, |v| {
        let status = |ok| if ok { "✓" } else { "✗" };
        println!(
          "{} ({})  登录密码 {}  HTTP 认证 {}  仓库解密 {}  快照 {} 份",
          v.target,
          v.username,
          status(v.login_password_ok),
          status(v.htpasswd_ok),
          status(v.repo_decrypt_ok),
          v.snapshot_count
        );
        if let Some(latest) = &v.latest_snapshot {
          println!("最新快照 {}  {}", latest.short_id, latest.time);
        }
        if let Some(error) = &v.error {
          println!("{error}");
        }
        if let Some(hint) = &v.hint {
          println!("{hint}");
        }
      });
      if v.ok { Ok(()) } else { Err(CliError::Exit(1)) }
    }
    BackupCmd::Core {
      export: true,
      output,
      force,
      ..
    } => crate::core_export::download(c, output, force, j).await,
    BackupCmd::Core { to: Some(to), .. } => {
      let password = read_secret("登录密码（会成为恢复口令）：")?;
      let r: ApplyResponse = c
        .post(
          "/api/core-backup",
          &json!({ "to": to, "password": password }),
        )
        .await?;
      finish_task(c, &r.run_id, true, j).await
    }
    BackupCmd::Core {
      run: true,
      keep,
      note,
      ..
    } => {
      let options = BackupRunRequest { keep, note };
      options.validate()?;
      let r: ApplyResponse =
        c.post("/api/core-backup/run", &options).await?;
      finish_task(c, &r.run_id, true, j).await
    }
    BackupCmd::Core { retention, .. } if retention.edited() => {
      let v: Value = c.get("/api/core-backup").await?;
      let previous: Option<BackupRetention> =
        serde_json::from_value(v["retention"].clone())
          .map_err(|_| ApiError::internal("无法读取现有保留策略"))?;
      let retention = retention.merge(previous)?;
      let v: Value = c
        .put(
          "/api/core-backup/retention",
          &json!({"retention": retention}),
        )
        .await?;
      out(j, &v, |_| {
        print::backup_policy(retention.unwrap_or_default(), &[])
      });
      Ok(())
    }
    BackupCmd::Core { .. } => {
      let v: Value = c.get("/api/core-backup").await?;
      out(j, &v, print::core_backup);
      Ok(())
    }
    BackupCmd::List { service, from } => {
      let v: BackupsView = c
        .get(&backup_url(&service, "", &[("from", from.as_deref())]))
        .await?;
      out_quiet(
        j,
        &v,
        |v| {
          v.snapshots
            .iter()
            .map(|s| s.short_id.clone())
            .collect::<Vec<_>>()
        },
        print::backups,
      );
      Ok(())
    }
    BackupCmd::Restore {
      service,
      from,
      skip_snapshot,
      snapshot,
      confirm,
      no_wait,
    } => {
      let r: ApplyResponse = c
        .post(
          &format!("/api/services/{}/restore", seg(&service)),
          &RestoreRequest {
            target: from,
            snapshot,
            confirm: confirm.unwrap_or_default(),
            skip_snapshot,
          },
        )
        .await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
  }
}

/// 单独发起的执行（备份、恢复）：等它结束，或者只给出 run_id。
pub(crate) async fn finish_task(
  c: &Client,
  run_id: &str,
  wait: bool,
  j: bool,
) -> CliResult<()> {
  if !wait {
    out(j, &json!({ "run_id": run_id }), |_| {
      println!(
        "已开始执行 {run_id}，查看进度：wharf run wait {run_id}"
      )
    });
    return Ok(());
  }
  let run = wait_run(c, run_id, j, &[]).await?;
  out(j, &run, print::run_summary);
  match run.status {
    RunStatus::Succeeded => Ok(()),
    _ => Err(CliError::Exit(4)),
  }
}
