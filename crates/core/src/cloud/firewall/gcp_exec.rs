//! Google Cloud VPC 防火墙写入、异步 globalOperation 轮询、回读确认与回滚。
use super::{gcp_rules, rules};
use crate::{
  cloud::{points, provider, read, request_id, unknown_result},
  hub::ProgressFn,
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{ApiError, ErrorCode, cloud::CloudPoint};
use wharf_providers::{
  ProviderError,
  error::code,
  gcp::{self, Session},
};

pub(super) const OP_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) enum OpOutcome {
  Done,
  NotFound(String),
  Denied(String),
  Rejected(String),
  Cancelled,
  Unconfirmed(String),
}

pub(super) enum ApplyErr {
  Denied,
  Cancelled,
  Uncertain(String),
  Failed(ApiError),
}

pub(super) enum LiveState {
  After,
  Before,
  Manual(String),
}

fn conflict() -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    "规则已被改动，未覆盖其他人的变更",
  )
  .with_hint("请在 Google Cloud 控制台核对防火墙规则")
}

pub(super) async fn wait_op(
  client: &Session,
  op_name: &str,
  initial: Option<Value>,
  limit: Duration,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> OpOutcome {
  let waited = tokio::select! {
    _ = cancel.cancelled() => {
      return OpOutcome::Cancelled;
    }
    res = client.wait_operation_status(
      "global",
      op_name,
      initial,
      limit,
      progress.as_ref(),
    ) => res,
  };
  match waited {
    Ok(gcp::OperationWait::Done) => OpOutcome::Done,
    Ok(gcp::OperationWait::NotFound) => OpOutcome::NotFound(format!(
      "无法查询 Google Cloud 操作 {op_name}（HTTP 404），请核对云端状态"
    )),
    Err(e) if e.code == code::AUTH_FAILED => {
      OpOutcome::Denied(e.message)
    }
    Err(e) if e.code == code::PROVIDER_REJECTED => {
      OpOutcome::Rejected(e.message)
    }
    Err(e) => OpOutcome::Unconfirmed(e.message),
  }
}

#[allow(clippy::too_many_arguments)]
async fn submit_and_wait<F>(
  client: &Session,
  op_result: Result<Value, ProviderError>,
  m: &rules::Mutation,
  pending_op: &mut Option<String>,
  progress: &ProgressFn,
  cancel: &CancellationToken,
  checkpoint: &impl Fn(rules::Mutation, Option<String>) -> F,
) -> Result<(), ApplyErr>
where
  F: Future<Output = Result<(), ApiError>>,
{
  let op = match op_result {
    Ok(op) => op,
    Err(e) if e.code == code::AUTH_FAILED => {
      return Err(ApplyErr::Denied);
    }
    Err(e) if unknown_result(&e) => {
      return Err(ApplyErr::Uncertain(e.message));
    }
    Err(e) => {
      return Err(ApplyErr::Failed(
        provider(e)
          .with_hint("请在 Google Cloud 控制台核对防火墙规则"),
      ));
    }
  };
  let op_name = gcp::operation_name(&op)
    .map_err(|e| ApplyErr::Uncertain(e.message))?
    .to_owned();
  *pending_op = Some(op_name.clone());
  if let Err(e) = checkpoint(m.clone(), Some(op_name.clone())).await {
    if e.code == ErrorCode::Cancelled {
      return Err(ApplyErr::Cancelled);
    }
    return Err(ApplyErr::Uncertain(format!(
      "已提交云端操作 {op_name}，{}",
      e.message
    )));
  }
  match wait_op(
    client,
    &op_name,
    Some(op),
    OP_TIMEOUT,
    progress,
    cancel,
  )
  .await
  {
    OpOutcome::Done => {
      *pending_op = None;
      if let Err(e) = checkpoint(m.clone(), None).await
        && e.code == ErrorCode::Cancelled
      {
        return Err(ApplyErr::Cancelled);
      }
      Ok(())
    }
    OpOutcome::Rejected(msg) => {
      *pending_op = None;
      let _ = checkpoint(m.clone(), None).await;
      Err(ApplyErr::Failed(
        ApiError::new(ErrorCode::Provider, msg)
          .with_hint("请在 Google Cloud 控制台核对防火墙规则"),
      ))
    }
    OpOutcome::Cancelled => Err(ApplyErr::Cancelled),
    OpOutcome::NotFound(msg)
    | OpOutcome::Denied(msg)
    | OpOutcome::Unconfirmed(msg) => Err(ApplyErr::Uncertain(msg)),
  }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_mutation<F>(
  client: &Session,
  m: &mut rules::Mutation,
  pending_op: &mut Option<String>,
  seed: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
  checkpoint: impl Fn(rules::Mutation, Option<String>) -> F,
) -> Result<(), ApplyErr>
where
  F: Future<Output = Result<(), ApiError>>,
{
  let project = &client.project;
  if let Some(new) = &m.after {
    if let Some(old) = &m.before
      && !m.replace
    {
      let name = old["name"]
        .as_str()
        .ok_or_else(|| ApplyErr::Failed(conflict()))?;
      let patch = gcp_rules::patch_body(new);
      submit_and_wait(
        client,
        client
          .patch_firewall(name, &patch, &request_id(seed, "edit"))
          .await,
        m,
        pending_op,
        progress,
        cancel,
        &checkpoint,
      )
      .await?;
      let live = read(client.get_firewall(name))
        .await
        .map_err(|e| ApplyErr::Uncertain(e.message))?
        .ok_or_else(|| ApplyErr::Failed(conflict()))?;
      if !gcp_rules::same_content(&live, new, project) {
        return Err(ApplyErr::Failed(conflict()));
      }
      return Ok(());
    }
    let new_name = new["name"]
      .as_str()
      .ok_or_else(|| ApplyErr::Failed(conflict()))?
      .to_owned();
    m.new_id = Some(new_name.clone());
    checkpoint(m.clone(), None).await.map_err(|e| {
      if e.code == ErrorCode::Cancelled {
        ApplyErr::Cancelled
      } else {
        ApplyErr::Failed(e)
      }
    })?;
    submit_and_wait(
      client,
      client.create_firewall(new, &request_id(seed, "add")).await,
      m,
      pending_op,
      progress,
      cancel,
      &checkpoint,
    )
    .await?;
    let live = read(client.get_firewall(&new_name))
      .await
      .map_err(|e| ApplyErr::Uncertain(e.message))?
      .ok_or_else(|| ApplyErr::Failed(conflict()))?;
    if !gcp_rules::same_content(&live, new, project) {
      return Err(ApplyErr::Failed(conflict()));
    }
  }
  if let Some(old) = &m.before {
    let old_name = old["name"]
      .as_str()
      .ok_or_else(|| ApplyErr::Failed(conflict()))?;
    if m.replace {
      let live_old = read(client.get_firewall(old_name))
        .await
        .map_err(ApplyErr::Failed)?;
      let new_name = m
        .new_id
        .as_deref()
        .ok_or_else(|| ApplyErr::Failed(conflict()))?;
      let live_new = read(client.get_firewall(new_name))
        .await
        .map_err(ApplyErr::Failed)?;
      if live_old
        .as_ref()
        .is_none_or(|v| !gcp_rules::same_content(v, old, project))
        || live_new.is_none()
      {
        return Err(ApplyErr::Failed(conflict()));
      }
    }
    m.removing = true;
    checkpoint(m.clone(), None).await.map_err(|e| {
      if e.code == ErrorCode::Cancelled {
        ApplyErr::Cancelled
      } else {
        ApplyErr::Failed(e)
      }
    })?;
    submit_and_wait(
      client,
      client
        .delete_firewall(old_name, &request_id(seed, "remove"))
        .await,
      m,
      pending_op,
      progress,
      cancel,
      &checkpoint,
    )
    .await?;
    if read(client.get_firewall(old_name))
      .await
      .map_err(|e| ApplyErr::Uncertain(e.message))?
      .is_some()
    {
      return Err(ApplyErr::Failed(conflict()));
    }
  }
  Ok(())
}

pub(super) async fn applied(
  client: &Session,
  m: &rules::Mutation,
) -> Result<bool, ApiError> {
  let project = &client.project;
  if let Some(old) = &m.before {
    let old_name = old["name"].as_str().ok_or_else(conflict)?;
    let live_old = read(client.get_firewall(old_name)).await?;
    if !m.replace
      && let Some(new) = &m.after
    {
      return Ok(
        live_old
          .as_ref()
          .is_some_and(|v| gcp_rules::same_content(v, new, project)),
      );
    }
    if !m.removing || live_old.is_some() {
      return Ok(false);
    }
  }
  if let Some(new) = &m.after {
    let Some(new_name) =
      m.new_id.as_deref().or_else(|| new["name"].as_str())
    else {
      return Ok(false);
    };
    let live_new = read(client.get_firewall(new_name)).await?;
    return Ok(
      live_new
        .as_ref()
        .is_some_and(|v| gcp_rules::same_content(v, new, project)),
    );
  }
  Ok(true)
}

pub(super) async fn inspect_state(
  client: &Session,
  m: &rules::Mutation,
) -> Result<LiveState, ApiError> {
  let project = &client.project;
  match (&m.before, &m.after, m.replace) {
    (None, Some(new), _) => {
      let new_name = m
        .new_id
        .as_deref()
        .or_else(|| new["name"].as_str())
        .ok_or_else(conflict)?;
      let live = read(client.get_firewall(new_name)).await?;
      Ok(match live {
        Some(v) if gcp_rules::same_content(&v, new, project) => {
          LiveState::After
        }
        None => LiveState::Before,
        Some(_) => LiveState::Manual(format!(
          "规则 {new_name} 的内容与变更前和本次变更均不一致"
        )),
      })
    }
    (Some(old), None, _) => {
      let old_name = old["name"].as_str().ok_or_else(conflict)?;
      let restore = gcp_rules::clean_restore_body(old, project);
      let live = read(client.get_firewall(old_name)).await?;
      Ok(match live {
        None => LiveState::After,
        Some(v)
          if restore.as_ref().is_some_and(|r| {
            gcp_rules::same_content(&v, r, project)
          }) =>
        {
          LiveState::Before
        }
        Some(_) => {
          LiveState::Manual(format!("规则 {old_name} 的内容已被修改"))
        }
      })
    }
    (Some(old), Some(new), false) => {
      let old_name = old["name"].as_str().ok_or_else(conflict)?;
      let restore = gcp_rules::clean_restore_body(old, project);
      let live = read(client.get_firewall(old_name)).await?;
      Ok(match live {
        Some(v) if gcp_rules::same_content(&v, new, project) => {
          LiveState::After
        }
        Some(v)
          if restore.as_ref().is_some_and(|r| {
            gcp_rules::same_content(&v, r, project)
          }) =>
        {
          LiveState::Before
        }
        None => {
          LiveState::Manual(format!("规则 {old_name} 已不存在"))
        }
        Some(_) => LiveState::Manual(format!(
          "规则 {old_name} 的内容与变更前和本次变更均不一致"
        )),
      })
    }
    (Some(old), Some(new), true) => {
      let old_name = old["name"].as_str().ok_or_else(conflict)?;
      let new_name = m
        .new_id
        .as_deref()
        .or_else(|| new["name"].as_str())
        .ok_or_else(conflict)?;
      let restore = gcp_rules::clean_restore_body(old, project);
      let live_old = read(client.get_firewall(old_name)).await?;
      let live_new = read(client.get_firewall(new_name)).await?;
      let old_before = live_old.as_ref().is_some_and(|v| {
        restore
          .as_ref()
          .is_some_and(|r| gcp_rules::same_content(v, r, project))
      });
      let new_after = live_new
        .as_ref()
        .is_some_and(|v| gcp_rules::same_content(v, new, project));
      Ok(if live_old.is_none() && new_after {
        LiveState::After
      } else if old_before && live_new.is_none() {
        LiveState::Before
      } else {
        LiveState::Manual(format!(
          "替换涉及的旧规则 {old_name} 与新规则 {new_name} 处于人工调整或中间状态"
        ))
      })
    }
    (None, None, _) => Ok(LiveState::Before),
  }
}

async fn rollback_write_err(
  client: &Session,
  server: &str,
  e: ProviderError,
) -> ApiError {
  if e.code == code::AUTH_FAILED {
    let mut err = points::gcp_point_denied(
      client,
      Some(server),
      CloudPoint::Firewall,
    )
    .await;
    if let Some(d) = err.details.as_mut() {
      d["provider_code"] = json!(e.code);
    }
    err
  } else {
    provider(e)
  }
}

async fn finish_rollback_write(
  client: &Session,
  server: &str,
  res: Result<Value, ProviderError>,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let op = match res {
    Ok(op) => op,
    Err(e) => {
      return Err(rollback_write_err(client, server, e).await);
    }
  };
  let op_name =
    gcp::operation_name(&op).map_err(provider)?.to_owned();
  if let Err(e) = client
    .wait_operation(
      "global",
      &op_name,
      Some(op),
      OP_TIMEOUT,
      progress.as_ref(),
    )
    .await
  {
    return Err(rollback_write_err(client, server, e).await);
  }
  Ok(())
}

pub(super) async fn rollback_mutation(
  client: &Session,
  server: &str,
  m: &rules::Mutation,
  seed: &str,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let project = &client.project;
  if let Some(old) = &m.before {
    let old_name = old["name"].as_str().ok_or_else(conflict)?;
    let restore = gcp_rules::clean_restore_body(old, project)
      .ok_or_else(|| ApiError::invalid(gcp_rules::CONSOLE))?;
    let live_old = read(client.get_firewall(old_name)).await?;
    if !m.replace
      && let Some(new) = &m.after
    {
      if live_old.as_ref().is_some_and(|v| {
        gcp_rules::same_content(v, &restore, project)
      }) {
        return Ok(());
      }
      if live_old
        .as_ref()
        .is_none_or(|v| !gcp_rules::same_content(v, new, project))
      {
        return Err(conflict());
      }
      finish_rollback_write(
        client,
        server,
        client
          .patch_firewall(
            old_name,
            &gcp_rules::patch_body(&restore),
            &request_id(seed, "undo-edit"),
          )
          .await,
        progress,
      )
      .await?;
      let live = read(client.get_firewall(old_name))
        .await?
        .ok_or_else(conflict)?;
      if !gcp_rules::same_content(&live, &restore, project) {
        return Err(conflict());
      }
      return Ok(());
    }
    if m.removing {
      match live_old {
        Some(v) if gcp_rules::same_content(&v, &restore, project) => {
        }
        Some(_) => return Err(conflict()),
        None => {
          finish_rollback_write(
            client,
            server,
            client
              .create_firewall(
                &restore,
                &request_id(seed, "undo-remove"),
              )
              .await,
            progress,
          )
          .await?;
          let live = read(client.get_firewall(old_name))
            .await?
            .ok_or_else(conflict)?;
          if !gcp_rules::same_content(&live, &restore, project) {
            return Err(conflict());
          }
        }
      }
    }
  }
  if let Some(new) = &m.after
    && (m.before.is_none() || m.replace)
    && let Some(new_name) =
      m.new_id.as_deref().or_else(|| new["name"].as_str())
    && let Some(live_new) =
      read(client.get_firewall(new_name)).await?
  {
    if !gcp_rules::same_content(&live_new, new, project) {
      return Err(conflict());
    }
    finish_rollback_write(
      client,
      server,
      client
        .delete_firewall(new_name, &request_id(seed, "undo-add"))
        .await,
      progress,
    )
    .await?;
    if read(client.get_firewall(new_name)).await?.is_some() {
      return Err(conflict());
    }
  }
  Ok(())
}
