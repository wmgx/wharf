use super::{
  ApiError, Args, CliResult, Client, ScriptRuntime, TaskKind,
  TaskSpec, TaskView, kind, out, seg,
};
use std::{collections::BTreeMap, io::Read};

#[derive(Args, Default)]
pub struct SetArgs {
  #[command(flatten)]
  resources: crate::runtime_options::TaskLimitEdits,
  name: String,
  #[arg(long)]
  dry_run: bool,
  #[arg(long)]
  schedule: Option<String>,
  #[arg(long, conflicts_with = "schedule")]
  clear_schedule: bool,
  /// 修改执行服务器；脚本任务换服务器会直接执行迁移，加 `--dry-run` 只看计划（跳过迁移 `/data` 需加 `--no-migrate-data --confirm task/<名>`）。
  #[arg(long)]
  server: Option<String>,
  #[arg(long)]
  timeout: Option<u64>,
  #[arg(long)]
  notify: Option<bool>,
  /// 连续失败几次后通知（1～10）。
  #[arg(long, value_parser = clap::value_parser!(u8).range(1..=10))]
  notify_after: Option<u8>,
  #[arg(long)]
  skip_if_stopped: Option<bool>,
  #[arg(long)]
  catch_up: Option<u32>,
  #[arg(long, conflicts_with = "catch_up")]
  no_catch_up: bool,
  #[arg(long)]
  service: Option<String>,
  /// 新增或替换动作参数 名=值，同名可重复。
  #[arg(long)]
  arg: Vec<String>,
  /// 清空现有动作参数，再应用 --arg。
  #[arg(long)]
  clear_args: bool,
  /// 替换推送字段列表，可重复。
  #[arg(long)]
  notify_field: Vec<String>,
  /// 清空推送字段列表。
  #[arg(long, conflicts_with = "notify_field")]
  clear_notify_fields: bool,
  #[arg(long)]
  container: Option<String>,
  #[arg(long, conflicts_with = "container")]
  clear_container: bool,
  #[arg(last = true)]
  command: Vec<String>,
  #[arg(long, conflicts_with = "command")]
  clear_command: bool,
  #[arg(long)]
  image: Option<String>,
  #[arg(long, visible_alias = "env")]
  add_env: Vec<String>,
  #[arg(long, visible_alias = "unset-env")]
  rm_env: Vec<String>,
  #[arg(long, conflicts_with_all = ["add_env", "rm_env"])]
  clear_env: bool,
  #[arg(long, visible_alias = "mount")]
  add_mount: Vec<String>,
  #[arg(long, visible_alias = "unset-mount")]
  rm_mount: Vec<String>,
  #[arg(long, conflicts_with_all = ["add_mount", "rm_mount"])]
  clear_mounts: bool,
  #[arg(long)]
  script: Option<String>,
  #[arg(long, value_parser = ["python", "node", "shell"])]
  runtime: Option<String>,
  /// 切换到自定义运行环境，清除单任务镜像和依赖。
  #[arg(long, conflicts_with_all = ["runtime", "script_image", "deps"])]
  runtime_env: Option<String>,
  #[arg(long)]
  script_image: Option<String>,
  #[arg(long, conflicts_with = "script_image")]
  clear_script_image: bool,
  #[arg(long)]
  deps: Option<String>,
  #[arg(long, conflicts_with = "deps")]
  clear_deps: bool,
  #[arg(long)]
  hook: bool,
  #[arg(long, conflicts_with = "hook")]
  no_hook: bool,
  #[arg(long)]
  grace: Option<u32>,
  #[arg(long)]
  artifacts_max_mb: Option<u32>,
  #[arg(long)]
  artifacts_keep: Option<u32>,
  #[arg(long, conflicts_with = "no_use_egress")]
  use_egress: bool,
  #[arg(long)]
  no_use_egress: bool,
  /// 假成功检测：输出必须包含该子串（配合 `--expect-regex` 按正则匹配）。
  #[arg(long)]
  expect_output: Option<String>,
  /// 清除 `--expect-output` 规则（同时关闭正则模式）。
  #[arg(long, conflicts_with = "expect_output")]
  clear_expect_output: bool,
  /// 将 `--expect-output` 视为正则表达式。
  #[arg(long, conflicts_with_all = ["no_expect_regex", "clear_expect_output"])]
  expect_regex: bool,
  /// 将 `--expect-output` 改为普通子串匹配。
  #[arg(long)]
  no_expect_regex: bool,
  /// 假成功检测：输出去空白后为空是否判定失败。
  #[arg(long)]
  warn_if_empty: Option<bool>,
  /// 成功输出相对上次发生变化时是否发送通知。
  #[arg(long)]
  notify_on_change: Option<bool>,
  /// 脚本任务更换服务器时不迁移 /data 持久目录（旧机数据按保留期清理）。
  #[arg(long)]
  no_migrate_data: bool,
  /// 脚本任务换机迁移 /data 时的限速，例如 5M、500K、none。
  #[arg(long)]
  bwlimit: Option<String>,
  /// 脚本任务换机计划备注。
  #[arg(long)]
  note: Option<String>,
  /// 确认脚本任务换机中的高风险计划项（例如 `--confirm task/<name>`）。
  #[arg(long)]
  confirm: Vec<String>,
  /// 输出精简计划或执行结果。
  #[arg(long)]
  brief: bool,
  /// 为脚本任务开启或修改 `/data` 自动备份目标服务器。
  #[arg(long)]
  pub(super) backup_to: Option<String>,
  /// 脚本任务 `/data` 备份排除规则，可重复传入。
  #[arg(long)]
  pub(super) backup_exclude: Vec<String>,
  /// 清空脚本任务 `/data` 备份排除规则。
  #[arg(long, conflicts_with = "backup_exclude")]
  clear_backup_exclude: bool,
  /// 脚本任务 `/data` 备份保留策略：`日,周,月`（例如 `7,4,6`）。
  #[arg(long)]
  pub(super) backup_retention: Option<String>,
  /// 恢复脚本任务 `/data` 备份默认保留策略。
  #[arg(long, conflicts_with = "backup_retention")]
  clear_backup_retention: bool,
  /// 关闭脚本任务 `/data` 自动备份（保留历史快照）。
  #[arg(long, conflicts_with_all = ["backup_to", "backup_exclude", "clear_backup_exclude", "backup_retention", "clear_backup_retention"])]
  no_backup: bool,
}

impl SetArgs {
  fn edits(
    &self,
  ) -> [(bool, &'static str, &'static [&'static str]); 38] {
    [
      (self.schedule.is_some(), "--schedule", &[]),
      (self.use_egress || self.no_use_egress, "--use-egress", &[]),
      (
        self.clear_schedule,
        "--clear-schedule",
        &["脚本", "容器内", "一次性容器", "宿主机", "服务动作"],
      ),
      (self.server.is_some(), "--server", &[]),
      (self.timeout.is_some(), "--timeout", &[]),
      (self.notify.is_some(), "--notify", &[]),
      (self.notify_after.is_some(), "--notify-after", &[]),
      (
        self.skip_if_stopped.is_some(),
        "--skip-if-stopped",
        &["容器内", "服务动作"],
      ),
      (
        self.catch_up.is_some() || self.no_catch_up,
        "--catch-up/--no-catch-up",
        &[],
      ),
      (self.service.is_some(), "--service", &["容器内"]),
      (
        !self.arg.is_empty() || self.clear_args,
        "--arg/--clear-args",
        &["服务动作"],
      ),
      (
        !self.notify_field.is_empty() || self.clear_notify_fields,
        "--notify-field/--clear-notify-fields",
        &["服务动作"],
      ),
      (
        self.container.is_some() || self.clear_container,
        "--container/--clear-container",
        &["容器内"],
      ),
      (
        !self.command.is_empty(),
        "-- <命令>",
        &["容器内", "宿主机", "一次性容器"],
      ),
      (self.clear_command, "--clear-command", &["一次性容器"]),
      (self.image.is_some(), "--image", &["一次性容器"]),
      (
        !self.add_env.is_empty()
          || !self.rm_env.is_empty()
          || self.clear_env,
        "--add-env/--rm-env/--clear-env",
        &["一次性容器", "脚本"],
      ),
      (
        !self.add_mount.is_empty()
          || !self.rm_mount.is_empty()
          || self.clear_mounts,
        "--add-mount/--rm-mount/--clear-mounts",
        &["一次性容器"],
      ),
      (self.script.is_some(), "--script", &["脚本"]),
      (self.runtime.is_some(), "--runtime", &["脚本"]),
      (self.runtime_env.is_some(), "--runtime-env", &["脚本"]),
      (self.script_image.is_some(), "--script-image", &["脚本"]),
      (self.clear_script_image, "--clear-script-image", &["脚本"]),
      (self.deps.is_some(), "--deps", &["脚本"]),
      (self.clear_deps, "--clear-deps", &["脚本"]),
      (self.hook, "--hook", &["脚本"]),
      (self.no_hook, "--no-hook", &["脚本"]),
      (self.grace.is_some(), "--grace", &["外部报到"]),
      (
        self.artifacts_max_mb.is_some(),
        "--artifacts-max-mb",
        &["脚本", "一次性容器"],
      ),
      (
        self.artifacts_keep.is_some(),
        "--artifacts-keep",
        &["脚本", "一次性容器"],
      ),
      (
        self.expect_output.is_some() || self.clear_expect_output,
        "--expect-output/--clear-expect-output",
        &[],
      ),
      (
        self.expect_regex || self.no_expect_regex,
        "--expect-regex/--no-expect-regex",
        &[],
      ),
      (self.warn_if_empty.is_some(), "--warn-if-empty", &[]),
      (self.notify_on_change.is_some(), "--notify-on-change", &[]),
      (self.backup_to.is_some(), "--backup-to", &["脚本"]),
      (
        !self.backup_exclude.is_empty() || self.clear_backup_exclude,
        "--backup-exclude/--clear-backup-exclude",
        &["脚本"],
      ),
      (
        self.backup_retention.is_some()
          || self.clear_backup_retention,
        "--backup-retention/--clear-backup-retention",
        &["脚本"],
      ),
      (self.no_backup, "--no-backup", &["脚本"]),
    ]
  }

  fn has_edits(&self) -> bool {
    self.resources.has_edits()
      || self.edits().iter().any(|(present, _, _)| *present)
  }
}

pub(super) fn parse_env(
  args: &[String],
) -> Result<BTreeMap<String, String>, ApiError> {
  args
    .iter()
    .map(|item| {
      item
        .split_once('=')
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .ok_or_else(|| ApiError::invalid("环境变量要写成 KEY=VALUE"))
    })
    .collect()
}

fn edit_env(
  env: &mut BTreeMap<String, String>,
  args: &SetArgs,
) -> Result<(), ApiError> {
  if args.clear_env {
    env.clear();
  }
  for key in &args.rm_env {
    env.remove(key);
  }
  env.extend(parse_env(&args.add_env)?);
  Ok(())
}

fn script_text(path: &str) -> Result<String, ApiError> {
  let text = if path == "-" {
    let mut code = String::new();
    std::io::stdin().read_to_string(&mut code).map(|_| code)
  } else {
    std::fs::read_to_string(path)
  };
  text.map_err(|_| ApiError::invalid("读取脚本失败"))
}

fn apply_task_set(
  spec: &mut TaskSpec,
  args: &SetArgs,
) -> Result<(), ApiError> {
  args.resources.apply(spec)?;
  let current = kind(&spec.how);
  for (present, flag, allowed) in args.edits() {
    if present && !allowed.is_empty() && !allowed.contains(&current) {
      return Err(
        ApiError::invalid(format!(
          "当前任务是 {current}，不支持 {flag}"
        ))
        .with_hint("更换任务形式请用 wharf ops task add"),
      );
    }
  }
  if args.use_egress || args.no_use_egress {
    spec.use_egress = args.use_egress;
  }
  if let Some(server) = &args.server {
    spec.server.clone_from(server);
  }
  if let Some(schedule) = &args.schedule {
    spec.schedule.clone_from(schedule);
  }
  if args.clear_schedule {
    spec.schedule.clear();
  }
  if let Some(timeout) = args.timeout {
    spec.timeout_secs = timeout;
  }
  if let Some(notify) = args.notify {
    spec.notify = notify;
  }
  if args.notify_after.is_some() {
    spec.notify_after = args.notify_after;
  }
  if let Some(skip) = args.skip_if_stopped {
    spec.skip_if_stopped = skip;
  }
  if args.no_catch_up || args.catch_up.is_some() {
    spec.catch_up_mins = args.catch_up;
  }
  if args.artifacts_max_mb.is_some() {
    spec.artifacts_max_mb = args.artifacts_max_mb;
  }
  if args.artifacts_keep.is_some() {
    spec.artifacts_keep = args.artifacts_keep;
  }
  if let Some(pattern) = &args.expect_output {
    spec.expect_output = Some(pattern.clone());
  }
  if args.clear_expect_output {
    spec.expect_output = None;
    spec.expect_regex = false;
  }
  if args.expect_regex {
    spec.expect_regex = true;
  }
  if args.no_expect_regex {
    spec.expect_regex = false;
  }
  if let Some(warn) = args.warn_if_empty {
    spec.warn_if_empty = warn;
  }
  if let Some(notify) = args.notify_on_change {
    spec.notify_on_change = notify;
  }
  let new_command = (!args.command.is_empty())
    .then(|| super::shell_join(&args.command));
  match &mut spec.how {
    TaskKind::Action {
      args: current,
      notify_fields,
      ..
    } => {
      if args.clear_args {
        current.clear();
      }
      current.extend(super::action_args(&args.arg, args.dry_run)?);
      if args.clear_notify_fields || !args.notify_field.is_empty() {
        notify_fields.clone_from(&args.notify_field);
      }
    }
    TaskKind::Exec {
      service,
      container,
      command,
    } => {
      if let Some(value) = &args.service {
        service.clone_from(value);
      }
      if args.clear_container || args.container.is_some() {
        container.clone_from(&args.container);
      }
      if let Some(value) = new_command {
        *command = value;
      }
    }
    TaskKind::Host { command } => {
      if let Some(value) = new_command {
        *command = value;
      }
    }
    TaskKind::Container {
      image,
      command,
      env,
      mounts,
    } => {
      if let Some(value) = &args.image {
        image.clone_from(value);
      }
      if args.clear_command || new_command.is_some() {
        *command = new_command;
      }
      edit_env(env, args)?;
      if args.clear_mounts {
        mounts.clear();
      }
      mounts.retain(|m| !args.rm_mount.contains(m));
      for mount in &args.add_mount {
        if !mounts.contains(mount) {
          mounts.push(mount.clone());
        }
      }
    }
    TaskKind::Script {
      runtime,
      runtime_env,
      code,
      deps,
      image,
      env,
      hook,
      backup,
    } => {
      if let Some(path) = &args.script {
        *code = script_text(path)?;
      }
      if let Some(value) = &args.runtime {
        *runtime_env = None;
        *runtime = match value.as_str() {
          "python" => ScriptRuntime::Python,
          "node" => ScriptRuntime::Node,
          _ => ScriptRuntime::Shell,
        };
      }
      if args.clear_script_image || args.script_image.is_some() {
        image.clone_from(&args.script_image);
      }
      if let Some(path) = &args.deps {
        *deps = std::fs::read_to_string(path)
          .map_err(|_| ApiError::invalid("读取依赖清单失败"))?;
      }
      if args.clear_deps {
        deps.clear();
      }
      if args.no_hook {
        *hook = None;
      }
      if args.hook {
        hook.get_or_insert_with(String::new);
      }
      super::backup::apply_backup_set(
        backup,
        args.no_backup,
        args.backup_to.as_deref(),
        &args.backup_exclude,
        args.clear_backup_exclude,
        args.backup_retention.as_deref(),
        args.clear_backup_retention,
      )?;
      edit_env(env, args)?;
    }
    TaskKind::Ping { grace_mins, .. } => {
      if let Some(grace) = args.grace {
        *grace_mins = grace;
      }
    }
  }
  Ok(())
}

pub(super) async fn set(
  c: &Client,
  args: SetArgs,
  j: bool,
) -> CliResult<()> {
  let has_move_flags = args.no_migrate_data
    || args.bwlimit.is_some()
    || !args.confirm.is_empty()
    || args.note.is_some();
  let has_edits = args.has_edits();
  if !has_edits && args.dry_run {
    return Err(ApiError::invalid("--dry-run 需要修改参数").into());
  }
  if !has_edits && has_move_flags {
    return Err(
      ApiError::invalid(
        "--no-migrate-data、--bwlimit、--confirm、--note 需要与 --server 一起使用",
      )
      .into(),
    );
  }
  let path = format!("/api/tasks/{}", seg(&args.name));
  let task: TaskView = c.get(&path).await?;
  if !has_edits {
    super::show(&task, false, j);
    if !j {
      let timeout =
        if matches!(task.spec.how, TaskKind::Action { .. }) {
          30
        } else {
          300
        };
      println!(
        "提示：不带参数为只读查看。修改示例：wharf ops task set {} --timeout {timeout}",
        args.name
      );
    }
    return Ok(());
  }
  let mut spec = task.spec.clone();
  apply_task_set(&mut spec, &args)?;
  if let Some(name) = &args.runtime_env
    && let TaskKind::Script {
      runtime,
      runtime_env,
      deps,
      image,
      ..
    } = &mut spec.how
  {
    *runtime = super::runtime::language(c, name).await?;
    *runtime_env = Some(name.clone());
    deps.clear();
    *image = None;
  }
  let moving_script =
    matches!(task.spec.how, TaskKind::Script { .. })
      && spec.server != task.spec.server;
  if !moving_script && has_move_flags {
    return Err(
      ApiError::invalid(
        "--no-migrate-data、--bwlimit、--confirm、--note 仅在脚本任务更换 --server 时使用",
      )
      .into(),
    );
  }
  if moving_script {
    let other_edits = {
      let mut probe = task.spec.clone();
      probe.server.clone_from(&spec.server);
      probe != spec
    };
    let req = wharf_api_types::plan::TaskMovePlan {
      task: args.name.clone(),
      to: spec.server.clone(),
      migrate_data: !args.no_migrate_data,
      bwlimit: args.bwlimit.clone(),
      spec: other_edits.then_some(spec),
      note: args.note.clone(),
    };
    let plan: wharf_api_types::plan::Plan = c
      .post(
        crate::plan_cmd::brief_path("/api/plan", args.brief).as_ref(),
        &req,
      )
      .await?;
    let flags = crate::ApplyFlags {
      apply: !args.dry_run,
      brief: args.brief,
      confirm: args.confirm,
      note: args.note,
      ..Default::default()
    };
    return crate::commands::apply_prepared_plan(
      c, plan, flags, j, None,
    )
    .await;
  }
  save(c, &path, &args.name, &task.spec, &spec, args.dry_run, j).await
}

pub(super) async fn toggle(
  c: &Client,
  name: &str,
  enabled: bool,
  dry_run: bool,
  j: bool,
) -> CliResult<()> {
  let path = format!("/api/tasks/{}", seg(name));
  let task: TaskView = c.get(&path).await?;
  let spec = TaskSpec {
    enabled,
    ..task.spec.clone()
  };
  if spec.enabled == task.spec.enabled && !dry_run {
    out(j, &spec, |_| {
      println!(
        "定时任务 {name} 已{}",
        if enabled { "启用" } else { "停用" }
      )
    });
    return Ok(());
  }
  save(c, &path, name, &task.spec, &spec, dry_run, j).await
}

async fn save(
  c: &Client,
  path: &str,
  name: &str,
  before: &TaskSpec,
  after: &TaskSpec,
  dry_run: bool,
  j: bool,
) -> CliResult<()> {
  let explicit_clear_backup =
    matches!(
      before.how,
      TaskKind::Script {
        backup: Some(_),
        ..
      }
    ) && matches!(after.how, TaskKind::Script { backup: None, .. });
  super::backup::put_task_spec(
    c,
    path,
    name,
    before,
    after,
    explicit_clear_backup,
    dry_run,
    j,
  )
  .await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn task_set_preserves_hook_and_catch_up() {
    let mut spec: TaskSpec = serde_json::from_value(serde_json::json!({
      "kind":"script", "runtime":"shell", "code":"true", "server":"s1", "schedule":"0 4 * * *",
      "env":{"A":"1","B":"2"}, "catch_up_mins":30, "hook":""
    })).unwrap();
    assert!(!SetArgs::default().has_edits());
    apply_task_set(
      &mut spec,
      &SetArgs {
        timeout: Some(120),
        add_env: vec!["C=3".into()],
        rm_env: vec!["A".into()],
        ..Default::default()
      },
    )
    .unwrap();
    assert_eq!(spec.timeout_secs, 120);
    assert_eq!(spec.catch_up_mins, Some(30));
    let TaskKind::Script { env, hook, .. } = spec.how else {
      panic!("任务类型变了")
    };
    assert_eq!(
      env,
      parse_env(&["B=2".into(), "C=3".into()]).unwrap()
    );
    assert_eq!(hook.as_deref(), Some(""));
  }

  #[test]
  fn task_set_updates_and_clears_28_2_detection_flags() {
    let mut spec: TaskSpec = serde_json::from_value(serde_json::json!({
      "kind": "host", "command": "echo ok", "server": "s1", "schedule": "0 * * * *"
    }))
    .unwrap();
    let app = crate::command_paths::app();
    let (cli, _) = crate::command_paths::parse(
      &app,
      &[
        "wharf",
        "task",
        "set",
        "chk",
        "--expect-output",
        "OK",
        "--expect-regex",
        "--warn-if-empty",
        "true",
        "--notify-on-change",
        "true",
      ],
    )
    .unwrap();
    let crate::Command::Task(crate::task::TaskCmd::Set(args)) =
      cli.command
    else {
      panic!("未解析到 TaskCmd::Set");
    };
    assert!(args.has_edits());
    apply_task_set(&mut spec, &args).unwrap();
    assert_eq!(spec.expect_output.as_deref(), Some("OK"));
    assert!(spec.expect_regex);
    assert!(spec.warn_if_empty);
    assert!(spec.notify_on_change);

    let (cli2, _) = crate::command_paths::parse(
      &app,
      &[
        "wharf",
        "task",
        "set",
        "chk",
        "--clear-expect-output",
        "--warn-if-empty",
        "false",
        "--notify-on-change",
        "false",
      ],
    )
    .unwrap();
    let crate::Command::Task(crate::task::TaskCmd::Set(args2)) =
      cli2.command
    else {
      panic!("未解析到 TaskCmd::Set");
    };
    apply_task_set(&mut spec, &args2).unwrap();
    assert_eq!(spec.expect_output, None);
    assert!(!spec.expect_regex);
    assert!(!spec.warn_if_empty);
    assert!(!spec.notify_on_change);
  }

  #[test]
  fn task_set_parses_move_flags() {
    let app = crate::command_paths::app();
    let (cli, _) = crate::command_paths::parse(
      &app,
      &[
        "wharf",
        "ops",
        "task",
        "set",
        "nightly",
        "--server",
        "s2",
        "--no-migrate-data",
        "--bwlimit",
        "3M",
        "--confirm",
        "task/nightly",
        "--dry-run",
      ],
    )
    .unwrap();
    let crate::Command::Task(crate::task::TaskCmd::Set(args)) =
      cli.command
    else {
      panic!("未解析到 TaskCmd::Set");
    };
    assert_eq!(args.server.as_deref(), Some("s2"));
    assert!(args.no_migrate_data);
    assert_eq!(args.bwlimit.as_deref(), Some("3M"));
    assert_eq!(args.confirm, vec!["task/nightly"]);
    assert!(args.dry_run);
  }
}
