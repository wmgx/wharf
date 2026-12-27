//! 定时动作只把状态和已选字段的脱敏摘要交回调度器。

use std::{collections::BTreeMap, time::Instant};

use serde_json::Value;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  references::{
    PublicRef, SecretMode, next_placeholder, parse_placeholder,
    parse_public_ref,
  },
  service_actions::{
    ActionAuth, ActionBinding, ActionSet, ActionSpec, Effect,
    check_field,
  },
  view::{TaskKind, TaskSpec, TaskStatus},
};

use super::{
  action_port, auth_header, binding, fetch, mask, request, response,
};
use crate::{
  db, render, secret_policy,
  snapshot::{self, Snapshot},
  state::AppState,
  world::{ServiceRow, World},
};

pub(crate) fn effect(
  world: &World,
  how: &TaskKind,
) -> Option<Effect> {
  let TaskKind::Action {
    service, action, ..
  } = how
  else {
    return None;
  };
  binding(world, service).ok()?.2.actions.get(action)?.effect
}

pub(crate) struct Checked<'a> {
  row: &'a ServiceRow,
  binding: &'a ActionBinding,
  set: &'a ActionSet,
  action: &'a ActionSpec,
  header: Option<(&'a ActionAuth, &'a str)>,
  args: BTreeMap<String, Value>,
  used: Vec<String>,
}

// 一次只替换一处已校验的引用。变量或密钥的内容不再作为模板解释。
fn resolve(
  text: &str,
  snap: &Snapshot,
  used: &mut Vec<String>,
) -> Result<String, ApiError> {
  let mut rest = text;
  let mut out = String::new();
  let invalid =
    || ApiError::invalid("参数中的密钥或变量引用格式不正确");
  while let Some((at, inner)) = next_placeholder(rest) {
    let prefix = &rest[..at];
    if prefix.contains("[[") || prefix.contains("]]") {
      return Err(invalid());
    }
    out.push_str(prefix);
    let end = at + inner.len() + 4;
    if let Some(PublicRef::Var(name)) = parse_public_ref(inner, false)
    {
      let var = snap
        .world
        .vars
        .get(name)
        .ok_or_else(|| ApiError::invalid("参数引用的变量不存在"))?;
      out.push_str(&var.value);
    } else {
      let p = parse_placeholder(inner, false)
        .ok()
        .flatten()
        .filter(|p| p.mode == SecretMode::Plain)
        .ok_or_else(invalid)?;
      if secret_policy::is_system_secret(p.name) {
        return Err(ApiError::invalid("任务不能引用系统密钥"));
      }
      let value =
        render::substitute(&rest[at..end], Some(&snap.secrets))
          .map_err(|_| ApiError::invalid("参数引用的密钥不存在"))?;
      out.push_str(&value);
      if !value.is_empty() {
        used.push(value);
      }
    }
    rest = &rest[end..];
  }
  if rest.contains("[[") || rest.contains("]]") {
    return Err(invalid());
  }
  out.push_str(rest);
  Ok(out)
}

fn sensitive(key: &str, v: &Value, known: &[String]) -> bool {
  let s = v.as_str().unwrap_or_default();
  if let Some((0, inner)) = next_placeholder(s)
    && inner.len() + 4 == s.len()
    && parse_placeholder(inner, false)
      .ok()
      .flatten()
      .is_some_and(|p| p.mode == SecretMode::Plain)
  {
    return false;
  }
  let lower = key.to_ascii_lowercase();
  crate::redact::is_sensitive_env_key(key)
    || [
      "pass",
      "secret",
      "token",
      "key",
      "cookie",
      "auth",
      "credential",
      "pin",
    ]
    .iter()
    .any(|part| lower.contains(part))
    || known.iter().any(|secret| s.contains(secret))
    || mask::sensitive_value(s)
}

pub(crate) fn validate<'a>(
  name: &str,
  spec: &TaskSpec,
  snap: &'a Snapshot,
  admin: bool,
) -> Result<Checked<'a>, ApiError> {
  let TaskKind::Action {
    service,
    action,
    args,
    notify_fields,
  } = &spec.how
  else {
    return Err(ApiError::invalid("不是服务动作任务"));
  };
  let (row, binding, set) = binding(&snap.world, service)?;
  let action = set
    .actions
    .get(action)
    .ok_or_else(|| ApiError::invalid("服务没有此动作"))?;
  if action.uses_file() {
    return Err(ApiError::invalid(
      "定时任务不支持带文件上传或下载的服务动作",
    ));
  }
  if action.effect.is_none() {
    return Err(ApiError::invalid("动作缺少读写性质"));
  }
  if action.effect == Some(Effect::Write) {
    if spec.catch_up_mins.is_some() {
      return Err(ApiError::invalid("写动作定时任务不支持错过补跑"));
    }
    if !admin {
      return Err(ApiError::invalid("写动作任务需由管理员重新保存"));
    }
  }
  if !(1..=30).contains(&spec.timeout_secs) {
    return Err(ApiError::invalid("超时要在 1 到 30 秒之间"));
  }
  if spec.use_egress
    || spec.artifacts_keep.is_some()
    || spec.artifacts_max_mb.is_some()
    || spec.expect_output.is_some()
    || spec.expect_regex
    || spec.warn_if_empty
    || spec.notify_on_change
    || spec.limits.is_some()
    || spec.inherit_server_limits
  {
    return Err(ApiError::invalid(
      "服务动作不支持分流代理、产物、输出检测或容器资源限制",
    ));
  }
  if notify_fields.len() > 20
    || notify_fields.iter().any(|field| {
      check_field(field).is_err()
        || !action.returns.iter().any(|declared| {
          field == declared
            || field
              .strip_prefix(declared)
              .is_some_and(|rest| rest.starts_with('.'))
        })
    })
  {
    return Err(ApiError::invalid(
      "最多选 20 个已声明的返回字段或其子字段",
    ));
  }
  let mut args = args.clone();
  let mut used = Vec::new();
  for (key, raw) in &mut args {
    if !action.args.contains_key(key) {
      return Err(ApiError::invalid("存在动作未声明的参数"));
    }
    let items = match raw {
      Value::Array(items) => items.as_mut_slice(),
      _ => std::slice::from_mut(raw),
    };
    for item in items {
      if sensitive(key, item, &snap.log_values) {
        return Err(ApiError::invalid(format!(
          "参数 {key} 疑似敏感值，请先存入密钥库再写成 [[密钥名]] 引用"
        )));
      }
      if let Value::String(s) = item {
        *s = resolve(s, snap, &mut used)?;
      }
    }
  }
  secret_policy::validate_task(name, &spec.how)?;
  secret_policy::validate_task_restrictions(
    name,
    &spec.how,
    &snap.secret_restrictions,
  )?;
  let header = auth_header(snap, service, binding, set)?;
  if let Some((_, secret)) = header {
    used.push(secret.to_string());
  }
  for (key, arg) in &action.args {
    if let Some(v) = args
      .get(key)
      .or_else(|| binding.defaults.get(key))
      .or(arg.default.as_ref())
    {
      arg.convert(key, v, db::now_ms())?;
    } else if arg.required {
      return Err(ApiError::invalid(format!("缺少必填参数 {key}")));
    }
  }
  Ok(Checked {
    row,
    binding,
    set,
    action,
    header,
    args,
    used,
  })
}

pub(crate) fn issue(error: ApiError) -> String {
  format!("动作定义已变更：{}", error.message)
}

pub(crate) async fn invoke_scheduled(
  state: &AppState,
  name: &str,
  spec: &TaskSpec,
  snap: &Snapshot,
  admin: bool,
  cancel: &CancellationToken,
) -> (TaskStatus, String) {
  let TaskKind::Action {
    service,
    notify_fields,
    ..
  } = &spec.how
  else {
    unreachable!()
  };
  let checked = match validate(name, spec, snap, admin) {
    Ok(checked) => checked,
    Err(e) => return (TaskStatus::Failed, issue(e)),
  };
  let Checked {
    row,
    binding,
    set,
    action,
    header,
    args,
    mut used,
  } = checked;
  let (server, runtime, ports) =
    snapshot::service_runtime_ports(snap, service, row);
  if row.spec.stopped
    || runtime.stopped
    || !snap.applied.contains_key(service)
  {
    return (TaskStatus::Failed, "服务已停止或尚未部署".into());
  }
  if state.is_service_busy(service)
    || crate::tasks::exec_target(snap, service).is_err()
  {
    return (TaskStatus::Failed, "服务正在变更或尚未部署".into());
  }
  let build = || {
    request::build(
      action,
      header,
      action_port(binding, runtime, &ports)?,
      &binding.defaults,
      &args,
      db::now_ms(),
      false,
    )
  };
  let (mut job, _) = match build() {
    Ok(job) => job,
    Err(e) => return (TaskStatus::Failed, issue(e)),
  };
  job.timeout_secs = spec.timeout_secs;
  used.extend(secret_policy::redact_values(&snap.secrets));
  crate::log_redact::add_encoded_values(&mut used);
  let start = Instant::now();
  let mut status = None;
  let result = fetch(state, server, action, job, cancel)
    .await
    .and_then(|reply| {
      status = reply.status;
      response::filter(set, action, reply, &used)
    });
  match result {
    Ok(result) => {
      let mut output = mask::summary(
        result.result,
        notify_fields,
        &used,
        start.elapsed().as_millis(),
      );
      if result.warning.is_some() {
        output.push_str("\n提醒：未找到声明的返回字段");
      }
      (TaskStatus::Succeeded, output)
    }
    Err(e) => {
      // filter 的错误可能含应用报文。只取不确定标记、错误分类和数字状态码。
      let http = status
        .map(|code| format!("（HTTP {code}）"))
        .unwrap_or_default();
      if e.details.as_ref().is_some_and(|d| d["uncertain"] == true) {
        (
          TaskStatus::TimedOut,
          format!(
            "结果未知：请求超时、连接中断或应答无效，修改可能已生效，未自动重试{http}"
          ),
        )
      } else if e.code == ErrorCode::Timeout {
        (TaskStatus::TimedOut, "请求超时".into())
      } else {
        (TaskStatus::Failed, format!("服务动作执行失败{http}"))
      }
    }
  }
}
