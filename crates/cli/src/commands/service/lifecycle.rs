use super::super::backup::finish_task;
use super::super::output::out;
use super::super::output::pretty;
use super::super::plan_apply::apply_prepared_plan;
use super::super::plan_apply::plan_batch;
use super::super::route_advanced;
use super::super::run::changes;
use crate::ServiceCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::collections::BTreeSet;
use std::time::Duration;
use wharf_api_types::ApiError;
use wharf_api_types::plan::ApplyResponse;
use wharf_api_types::plan::Plan;
use wharf_api_types::plan::PlanRequest;
use wharf_api_types::plan::ServiceAction;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::ServiceSpec;
use wharf_api_types::spec::Source;
use wharf_api_types::view::AutoUpdateResult;
use wharf_api_types::view::ImportPreview;
use wharf_api_types::view::ImportRequest;
use wharf_api_types::view::RollbackTarget;
use wharf_api_types::view::ServiceView;

pub(super) async fn import(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Import {
    server,
    project,
    container,
    name,
    print,
    extract_secrets,
    secret_prefix,
    only_missing_secrets,
    overwrite_secrets,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::view::SecretImportMode;
  let v: ImportPreview = c
    .post(
      "/api/import",
      &ImportRequest {
        server,
        project,
        container,
        name,
        extract_secrets,
        commit_secrets: extract_secrets && apply.apply,
        secret_prefix,
        secret_conflict: if only_missing_secrets {
          SecretImportMode::OnlyMissing
        } else if overwrite_secrets {
          SecretImportMode::Overwrite
        } else {
          SecretImportMode::FailOnConflict
        },
      },
    )
    .await?;
  if !apply.apply && !v.extracted_secrets.is_empty() {
    out(
      j,
      &wharf_api_types::view::ServiceImportPreview {
        import: v,
        hint: "确认后加 --apply 写入密钥并生成计划".into(),
      },
      |preview| {
        for item in &preview.import.extracted_secrets {
          println!("{}  {}", item.secret_name, item.action);
        }
        println!("{}", preview.hint);
      },
    );
    return Ok(());
  }
  if !j && !print::is_quiet() {
    println!("导入为服务 {}", v.name);
    for w in &v.warnings {
      println!("  提醒：{w}");
    }
    if print
      && let Source::Compose {
        content: Some(c), ..
      } = &v.spec.source
    {
      println!("{c}");
    }
  }
  let context = extract_secrets.then(|| ("import", json!(&v)));
  let req = PlanRequest {
    changes: vec![Change::UpsertService {
      no_defaults: true,
      pins: None,
      commit: None,
      migrate: None,
      name: v.name,
      spec: v.spec,
      adopt: v.adopt,
    }],
    note: apply.note.clone(),
    ..Default::default()
  };
  let plan: Plan = c
    .post(
      crate::plan_cmd::brief_path("/api/plan", apply.brief).as_ref(),
      &req,
    )
    .await?;
  apply_prepared_plan(c, plan, apply, j, context).await
}

pub(super) async fn auto_update(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::AutoUpdate {
    name,
    on,
    off,
    policy,
    allow_stateful,
    disallow_stateful,
    backup_before_update,
    no_backup_before_update,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  let opts = crate::service_checks::AutoUpdateEdit {
    on,
    off,
    policy,
    allow_stateful,
    disallow_stateful,
    backup_before_update,
    no_backup_before_update,
  };
  if !opts.has_edits() {
    apply.check_read_only()?;
    return crate::service_checks::show_auto_update(&name, &spec, j);
  }
  crate::service_checks::apply_auto_update_opts(&mut spec, &opts)?;
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn auto_update_run(
  c: &Client,
  j: bool,
) -> CliResult<()> {
  let results: Vec<AutoUpdateResult> = c
    .post_timeout(
      "/api/updates/auto",
      &json!({}),
      Duration::from_secs(90 * 60),
    )
    .await?;
  out(j, &results, |results| {
    if results.is_empty() {
      println!("没有要自动更新的服务");
    }
    for result in results {
      let status = match result.status.as_str() {
        "updated" => "已更新",
        "failed" => "失败",
        _ => "跳过",
      };
      println!(
        "{}  {status}  {}",
        result.service,
        result.reason.as_deref().unwrap_or_default()
      );
    }
  });
  if results.iter().any(|r| r.status == "failed") {
    Err(CliError::Exit(1))
  } else {
    Ok(())
  }
}

pub(super) async fn rollback(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Rollback {
    name,
    to,
    apply,
    allow_unpinned,
  } = cmd
  else {
    unreachable!()
  };
  let path = format!(
    "/api/services/{}/rollback?{}allow_unpinned={}",
    seg(&name),
    to.map(|id| format!("to={id}&")).unwrap_or_default(),
    u8::from(allow_unpinned)
  );
  let target: RollbackTarget = c.get(&path).await?;
  if !j && !print::is_quiet() {
    println!(
      "回滚 {name} 到部署 #{}（{}）",
      target.deployment_id,
      target
        .deployed_at
        .with_timezone(&chrono::Local)
        .format("%m-%d %H:%M")
    );
    for warning in &target.warnings {
      eprintln!("提醒：{warning}");
    }
  }
  let refresh = allow_unpinned
    && target.commit.is_none()
    && matches!(&target.spec.source, Source::Build(build) if build.git.is_some());
  let mut edits = vec![Change::UpsertService {
    no_defaults: false,
    migrate: None,
    name: name.clone(),
    spec: target.spec,
    adopt: None,
    pins: target.pins,
    commit: target.commit,
  }];
  if refresh {
    edits.push(Change::RefreshImages { name, image: None });
  }
  changes(c, edits, apply, j).await
}

pub(super) async fn restart_schedule(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::RestartSchedule {
    name,
    cron,
    skip_if_stopped,
    catch_up,
    unset_catch_up,
    off,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::{
    spec::RestartSchedule, view::RestartScheduleView,
  };
  let base = format!("/api/services/{}", seg(&name));
  if !(off
    || cron.is_some()
    || skip_if_stopped.is_some()
    || catch_up.is_some()
    || unset_catch_up)
  {
    apply.check_read_only()?;
    let view: RestartScheduleView =
      c.get(&format!("{base}/restart-schedule")).await?;
    out(j, &view, pretty);
    return Ok(());
  }
  let mut spec = c.get::<ServiceView>(&base).await?.spec;
  if off {
    spec.restart_schedule = None;
  } else {
    let mut schedule =
      spec.restart_schedule.take().unwrap_or(RestartSchedule {
        cron: String::new(),
        skip_if_stopped: true,
        catch_up_mins: None,
      });
    if let Some(cron) = cron {
      schedule.cron = cron;
    }
    if schedule.cron.is_empty() {
      return Err(
        ApiError::invalid("用 --cron 设置重启时间表").into(),
      );
    }
    if let Some(skip) = skip_if_stopped {
      schedule.skip_if_stopped = skip;
    }
    if catch_up.is_some() || unset_catch_up {
      schedule.catch_up_mins = catch_up;
    }
    spec.restart_schedule = Some(schedule);
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      name,
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn sessions(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Sessions { name, end } = cmd else {
    unreachable!()
  };
  let encoded = seg(&name);
  if let Some(target) = end {
    let path = if target.is_empty() {
      format!("/api/services/{encoded}/sessions")
    } else {
      format!("/api/services/{encoded}/sessions/{}", seg(&target))
    };
    let value: Value = c.delete(&path).await?;
    let killed = value["killed"].as_u64().unwrap_or(0);
    out(j, &value, |_| {
      if target.is_empty() {
        println!("已结束服务 {name} 的 {killed} 个终端会话");
      } else {
        println!(
          "已结束服务 {name} 的终端会话 {target}（{killed} 个）"
        );
      }
    });
  } else {
    let rows: Vec<wharf_api_types::agent::ServiceSession> =
      c.get(&format!("/api/services/{encoded}/sessions")).await?;
    out(j, &rows, |rows| {
      if rows.is_empty() {
        println!("服务 {name} 当前没有活跃的容器终端会话");
        return;
      }
      for row in rows {
        let comp = row.service.as_deref().unwrap_or("-");
        let state = match row.idle_secs {
          Some(secs) => format!("无人连接，已闲置 {secs}s"),
          None => format!("{} 个终端连接中", row.attached),
        };
        println!("{}  ({comp})  {state}", row.container);
      }
    });
  }
  Ok(())
}

pub(super) async fn repair(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Repair {
    name,
    status,
    exit,
    timeout,
    command,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::view::{RepairView, ServiceRepairRequest};
  let path = format!("/api/services/{}/repair", seg(&name));
  let response: RepairView = if status {
    c.get(&path).await?
  } else {
    let request = if exit {
      ServiceRepairRequest::Exit
    } else if command.is_empty() {
      ServiceRepairRequest::Start
    } else {
      ServiceRepairRequest::Exec {
        command: crate::exec_command::read_exec_source(
          command, None,
        )?,
        timeout_secs: timeout,
      }
    };
    c.post(&path, &request).await?
  };
  out(j, &response, |view| {
    if let Some(execution) = &view.execution {
      print!("{}", execution.stdout);
      eprint!("{}", execution.stderr);
    } else {
      pretty(view);
    }
  });
  if let Some(execution) = response.execution
    && execution.exit_code != 0
  {
    return Err(CliError::Exit(if j {
      1
    } else {
      execution.exit_code
    }));
  }
  Ok(())
}

pub(super) async fn stop_start(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let (name, apply, stopped) = match cmd {
    ServiceCmd::Stop { name, apply, .. } => {
      let name = name
        .ok_or_else(|| ApiError::invalid("请指定服务名或 --tag"))?;
      (name, apply, true)
    }
    ServiceCmd::Start { name, apply } => (name, apply, false),
    _ => unreachable!(),
  };
  let v: ServiceView =
    c.get(&format!("/api/services/{}", seg(&name))).await?;
  if !stopped
    && v
      .status
      .as_ref()
      .is_some_and(|status| status.recovery.is_some())
  {
    return plan_batch(
      c,
      ServiceAction::ResumeProtected { service: name },
      apply,
      j,
    )
    .await;
  }
  let spec = ServiceSpec { stopped, ..v.spec };
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn restart(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Restart {
    name, container, ..
  } = cmd
  else {
    unreachable!()
  };
  let name =
    name.ok_or_else(|| ApiError::invalid("请指定服务名或 --tag"))?;
  if container.is_some() {
    c.require_exec_v2_core().await?;
  }
  let r: ApplyResponse = c
    .post(
      &format!("/api/services/{}/restart", seg(&name)),
      &container
        .map_or_else(|| json!({}), |c| json!({"container": c})),
    )
    .await?;
  finish_task(c, &r.run_id, true, j).await
}

pub(super) async fn adopt_data(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::AdoptData {
    name,
    mount,
    rename,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::adopt_data::AdoptMountSpec;
  let mut renames = BTreeSet::new();
  for (path, _) in &rename {
    if !renames.insert(path) {
      return Err(ApiError::invalid("重复的 --rename").into());
    }
  }
  let mounts = mount
    .into_iter()
    .map(|path| (path, None))
    .chain(
      rename
        .into_iter()
        .map(|(path, volume)| (path, Some(volume))),
    )
    .map(|(path, volume_name)| AdoptMountSpec {
      target: path.starts_with('/').then(|| path.clone()),
      source: Some(path),
      rename_only: volume_name.is_some(),
      volume_name,
    })
    .collect();
  changes(
    c,
    vec![Change::AdoptData {
      service: name,
      mounts,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn move_service(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Move {
    name,
    to,
    abort,
    bwlimit,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let view = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?;
  let mut spec = view.spec;
  let to = if abort {
    let migration = view.migration.ok_or_else(|| {
      ApiError::invalid(format!("服务 {name} 当前没有进行中的迁移"))
    })?;
    if migration.phase == "up_done" {
      return Err(ApiError::invalid(format!("服务 {name} 已在 {} 启动成功，不能直接撤销；如需迁回请执行 wharf service move {name} --to {}", migration.to, migration.from)).into());
    }
    migration.from
  } else {
    to.ok_or_else(|| ApiError::invalid("需要指定 --to 或 --abort"))?
  };
  if spec.server == to {
    return Err(
      ApiError::invalid(format!("服务 {name} 已经在 {to} 上")).into(),
    );
  }
  spec.server = to;
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: bwlimit.map(|value| {
        wharf_api_types::spec::MigrateOptions {
          bwlimit: Some(value),
        }
      }),
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn rm(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Rm {
    name,
    purge_data,
    routes,
    redirect_status,
    offline_page,
    purge_public_data,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let routes = routes
    .as_deref()
    .map(|raw| {
      route_advanced::parse_remove_service_routes(
        raw,
        redirect_status,
        offline_page,
      )
    })
    .transpose()?;
  changes(
    c,
    vec![Change::RemoveService {
      name,
      purge_data,
      routes,
      purge_public_data,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn rebuild(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Rebuild {
    name,
    no_cache,
    no_wait,
    sync_gh_token,
  } = cmd
  else {
    unreachable!()
  };
  if sync_gh_token {
    let v: ServiceView =
      c.get(&format!("/api/services/{}", seg(&name))).await?;
    if !matches!(&v.spec.source, Source::Build(b) if b.git.as_ref().and_then(|g| g.token_secret.as_deref()) == Some(crate::gh::SECRET))
    {
      return Err(
        ApiError::invalid("该服务没有使用 GITHUB_TOKEN").into(),
      );
    }
    crate::gh::refresh(c).await?;
  }
  let body = if no_cache {
    json!({ "no_cache": true })
  } else {
    json!({})
  };
  let r: ApplyResponse = c
    .post(&format!("/api/services/{}/rebuild", seg(&name)), &body)
    .await?;
  finish_task(c, &r.run_id, !no_wait, j).await
}
