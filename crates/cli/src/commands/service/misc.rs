use super::super::output::out;
use super::super::output::pretty;
use super::super::plan_apply::plan_batch;
use super::super::run::changes;
use crate::ApplyFlags;
use crate::ServiceCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::Value;
use serde_json::json;
use wharf_api_types::ApiError;
use wharf_api_types::plan::ServiceAction;
use wharf_api_types::spec::Change;

pub(super) async fn log_alert(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::LogAlert {
    name,
    action,
    off,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  if off && action.is_some() {
    return Err(ApiError::invalid("--off 和 add/rm 二选一").into());
  }
  crate::service_checks::log(c, name, action, off, apply, j).await
}

pub(super) async fn unmanaged_ignore(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::UnmanagedIgnore {
    server,
    project,
    container,
    undo,
  } = cmd
  else {
    unreachable!()
  };
  crate::service_checks::ignore(
    c, &server, project, container, undo, j,
  )
  .await
}

pub(super) async fn unmanaged_remove(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::UnmanagedRemove {
    server,
    project,
    container,
    volumes,
  } = cmd
  else {
    unreachable!()
  };
  let value: Value = c.post(
        &format!("/api/servers/{}/unmanaged/remove", seg(&server)),
        &json!({ "project": project, "container": container, "volumes": volumes }),
      ).await?;
  out(j, &value, pretty);
  Ok(())
}

pub(super) async fn clone_service(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Clone {
    source,
    target,
    server,
    copy_data,
  } = cmd
  else {
    unreachable!()
  };
  plan_batch(
    c,
    ServiceAction::Clone {
      source,
      target,
      server,
      copy_data,
    },
    ApplyFlags::default(),
    j,
  )
  .await
}

pub(super) async fn update(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Update {
    name, image, apply, ..
  } = cmd
  else {
    unreachable!()
  };
  let name =
    name.ok_or_else(|| ApiError::invalid("请指定服务名或 --tag"))?;
  changes(c, vec![Change::RefreshImages { name, image }], apply, j)
    .await
}

pub(super) async fn retag(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Retag {
    name,
    image,
    tag,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  changes(c, vec![Change::RetagImage { name, image, tag }], apply, j)
    .await
}

pub(super) async fn crash_guard(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::CrashGuard { name, on, off } = cmd else {
    unreachable!()
  };
  if on || off {
    return changes(
      c,
      vec![Change::SetCrashGuard { name, enabled: on }],
      ApplyFlags::default(),
      j,
    )
    .await;
  }
  let view: wharf_api_types::view::CrashGuardView = c
    .get(&format!("/api/services/{}/crash-guard", seg(&name)))
    .await?;
  out(j, &view, pretty);
  Ok(())
}

pub(super) async fn pull_code(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::PullCode {
    name,
    to,
    deployment,
    archive,
    force,
  } = cmd
  else {
    unreachable!()
  };
  crate::deploy::pull_code(
    c, &name, to, deployment, archive, force, j,
  )
  .await
}

pub(super) async fn deploy_hook(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::DeployHook {
    name,
    on,
    off,
    rotate,
    secret,
    unset_secret,
    rm,
  } = cmd
  else {
    unreachable!()
  };
  let path = format!("/api/services/{}/deploy-hook", seg(&name));
  if rm {
    let v: Value = c.delete(&path).await?;
    out(j, &v, |v| {
      if v["removed"] == true {
        println!("已删除服务 {name} 的部署钩子");
      } else {
        println!("服务 {name} 未配置部署钩子");
      }
    });
    return Ok(());
  }
  let has_edits =
    on || off || rotate || secret.is_some() || unset_secret;
  let v: wharf_api_types::view::DeployHookView = if has_edits {
    let req = wharf_api_types::view::DeployHookRequest {
      enabled: if on {
        Some(true)
      } else if off {
        Some(false)
      } else {
        None
      },
      rotate,
      secret: if unset_secret {
        Some(String::new())
      } else {
        secret
      },
    };
    c.put(&path, &req).await?
  } else {
    c.get(&path).await?
  };
  out(j, &v, |v| {
    if !v.configured {
      println!("服务 {} 尚未配置部署钩子", v.service);
      if let Some(branch) = &v.branch {
        println!("当前跟踪引用：{branch}");
      }
      println!(
        "运行 `wharf service deploy-hook {} --on` 启用。",
        v.service
      );
      return;
    }
    let state = if v.enabled { "已启用" } else { "已暂停" };
    println!("服务 {} 部署钩子：{state}", v.service);
    if let Some(url) = &v.url {
      println!("Webhook 地址（仅此一次显示，请妥善保存）：");
      println!("  {url}");
    } else if let Some(preview) = &v.url_preview {
      println!("地址预览：{preview}");
    }
    if let Some(branch) = &v.branch {
      println!("匹配分支：{branch}");
    }
    match &v.secret {
      Some(sec) => println!("签名密钥：{sec}"),
      None => println!("签名密钥：未配置"),
    }
    if let Some(at) = &v.last_triggered_at {
      let status = v.last_status.as_deref().unwrap_or("unknown");
      println!(
        "最近触发：{}（状态：{status}）",
        at.format("%Y-%m-%d %H:%M:%S UTC")
      );
    }
    if let Some(run_id) = &v.last_run_id {
      println!("最近执行：{run_id}");
    }
    if let Some(err) = &v.last_error {
      println!("最近错误：{err}");
    }
    if let Some(hint) = &v.hint {
      println!("提示：{hint}");
    }
  });
  Ok(())
}
