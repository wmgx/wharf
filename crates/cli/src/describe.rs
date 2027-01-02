//! `wharf commands`：全部命令的机器可读说明，AI 一次读完，不用反复试 `--help`。

use clap::{Args, CommandFactory};
use serde_json::{Value, json};

use crate::command_paths;

/// 只留有内容的字段，省 AI 的上下文。
fn compact(v: Value) -> Value {
  match v {
    Value::Object(m) => Value::Object(
      m.into_iter()
        .filter(|(_, v)| match v {
          Value::Null | Value::Bool(false) => false,
          Value::Array(a) => !a.is_empty(),
          _ => true,
        })
        .collect(),
    ),
    other => other,
  }
}

fn arg(a: &clap::Arg) -> Value {
  let flag = match (a.get_long(), a.get_short()) {
    _ if a.is_positional() => format!("<{}>", a.get_id()),
    (Some(l), _) => format!("--{l}"),
    (None, Some(c)) => format!("-{c}"),
    (None, None) => a.get_id().to_string(),
  };
  let takes_value =
    !a.is_positional() && a.get_action().takes_values();
  let default: Vec<String> = a
    .get_default_values()
    .iter()
    .map(|v| v.to_string_lossy().into_owned())
    .collect();
  // 不带值的开关默认即 false，省略冗余默认值以减少上下文开销。
  let default = if !takes_value && default.as_slice() == ["false"] {
    Vec::new()
  } else {
    default
  };
  compact(json!({
    "arg": flag,
    "required": a.is_required_set(),
    "value": takes_value,
    "repeat": matches!(a.get_action(), clap::ArgAction::Append) || a.get_num_args().is_some_and(|r| r.max_values() > 1),
    "default": default,
    "choices": a.get_possible_values().iter().map(|v| v.get_name().to_string()).collect::<Vec<_>>(),
    "help": a.get_long_help().or(a.get_help()).map(|h| h.to_string()),
  }))
}

fn apply_arg_defs() -> Vec<Value> {
  let mut cmd = crate::ApplyFlags::augment_args(clap::Command::new(
    "apply_flags",
  ));
  cmd.build();
  cmd
    .get_arguments()
    .filter(|a| !matches!(a.get_id().as_str(), "help" | "version"))
    .map(arg)
    .collect()
}

/// 将完整包含公共 `ApplyFlags` 的命令抽离出重复参数，改为 `apply_args: true`。
fn factor_apply_args(
  entries: &mut [Value],
  apply_defs: &[Value],
) -> bool {
  if apply_defs.is_empty() {
    return false;
  }
  let mut used = false;
  for entry in entries {
    let matches_all = entry["args"].as_array().is_some_and(|args| {
      apply_defs.iter().all(|def| args.contains(def))
    });
    if !matches_all {
      continue;
    }
    if let Some(args) = entry["args"].as_array_mut() {
      args.retain(|item| !apply_defs.contains(item));
    }
    if entry["args"].as_array().is_some_and(Vec::is_empty)
      && let Some(obj) = entry.as_object_mut()
    {
      obj.remove("args");
    }
    entry["apply_args"] = json!(true);
    used = true;
  }
  used
}

fn children(
  cmd: &clap::Command,
) -> impl Iterator<Item = &clap::Command> {
  cmd.get_subcommands().filter(|sub| sub.get_name() != "help")
}

fn walk<'a>(
  cmd: &'a clap::Command,
  path: &mut Vec<&'a str>,
  out: &mut Vec<Value>,
  legacy: bool,
) {
  if let Some(entry) = entry(cmd, path) {
    out.push(entry);
  }
  for sub in children(cmd) {
    if path.is_empty()
      && !legacy
      && command_paths::group(sub.get_name()).is_some()
    {
      continue;
    }
    path.push(sub.get_name());
    walk(sub, path, out, legacy);
    path.pop();
  }
}

fn entry(cmd: &clap::Command, path: &[&str]) -> Option<Value> {
  if children(cmd).next().is_none()
    || !path.is_empty() && !cmd.is_subcommand_required_set()
  {
    let args: Vec<Value> = cmd
      .get_arguments()
      .filter(|a| {
        !a.is_global_set()
          && !matches!(a.get_id().as_str(), "help" | "version")
      })
      .map(arg)
      .collect();
    let command = command_paths::business_path(path).join(" ");
    let mut entry = compact(json!({
      "command": format!("wharf {}", path.join(" ")),
      "about": cmd.get_about().map(|h| h.to_string()),
      "details": cmd.get_long_about().map(|h| h.to_string()),
      "args": args,
    }));
    let (effect, perms) = effect(&command, cmd);
    entry["effect"] = json!(effect);
    entry["perms"] = json!(perms);
    entry["returns"] = json!(returns(&command));
    if matches!(
      command.as_str(),
      "exec" | "service exec" | "service debug" | "session run"
    ) {
      entry["exit_code"] = json!("remote");
    }
    if perms.is_empty() {
      entry["offline"] = json!(true);
    }
    if read_when_no_args(&command) {
      entry["read_when_no_args"] = json!(true);
    }
    if command == "data cleanup policy" {
      entry["write_perms"] = json!(["admin"]);
    }
    if matches!(
      command.as_str(),
      "data push" | "data cleanup" | "import" | "core move"
    ) || cmd
      .get_arguments()
      .any(|a| a.get_long() == Some("dry-run"))
    {
      entry["dry_run"] = json!(true);
    }
    if cmd.get_arguments().any(|a| a.get_long() == Some("apply")) {
      entry["apply_perms"] = match command.as_str() {
        "data cleanup" | "forget" => json!(["apply", "confirm"]),
        "core move" => json!(["admin", "host", "confirm"]),
        "data push" => json!(["exec"]),
        "server rm" => json!(["admin"]),
        "route inject" => json!(["admin", "apply"]),
        "service env sync" => json!(["plan", "apply"]),
        _ => json!(["apply"]),
      };
    }
    match command.as_str() {
      "shell" => entry["service_perms"] = json!(["exec"]),
      "session list" => {
        entry["flag_variants"] = json!({
          "<server>": {"returns": "server_shell_sessions"}
        });
      }
      "ssh setup" => {
        entry["flag_variants"] = json!({
          "--authorize": {"effect": "direct", "perms": ["read", "host"]}
        });
      }
      "account connect gcp" | "account connect aliyun" => {
        entry["flag_variants"] = json!({
          "--wait": {"effect": "direct", "perms": ["admin"], "returns": "cloud_connected"}
        });
      }
      "task add" | "task set" | "task enable" | "task disable"
      | "task run" | "task cancel" | "task rm" => {
        entry["action_perms"] = json!({
          "read": ["apply", "use"],
          "write": if matches!(command.as_str(), "task cancel" | "task rm") {
            json!(["apply", "use"])
          } else {
            json!(["apply", "use", "admin"])
          }
        });
        if command == "task set" {
          entry["returns_without_value"] = json!("task");
          entry["flag_variants"] = json!({
            "--server": {
              "returns": "plan_run",
              "when": "脚本任务换服务器会直接执行迁移，加 --dry-run 只看计划（跳过迁移 /data 需 --no-migrate-data --confirm task/<name>）",
              "otherwise": "task_put"
            },
            "--dry-run": {
              "effect": "plan",
              "returns": "plan",
              "when": "脚本任务换服务器时只看计划不执行",
              "otherwise": "task_put"
            }
          });
        }
      }
      "task restore" => {
        entry["flag_variants"] = json!({
          "--dry-run": {
            "effect": "plan",
            "returns": "plan",
            "when": "只预览恢复计划，不执行"
          },
          "--skip-snapshot": {
            "perms": ["plan", "apply", "exec", "confirm", "admin"]
          }
        });
      }
      "core move" => {
        entry["flag_variants"] = json!({
          "--apply": {"returns":"core_move_status"},
          "--resume": {"perms":["admin","host","confirm"],"returns":"core_move_status"},
          "--rollback": {"perms":["admin","host","confirm"],"returns":"core_move_status"},
          "--status": {"effect":"read","perms":["admin","host"],"returns":"core_move_status"}
        });
      }
      "core rekey" => {
        entry["flag_variants"] = json!({
          "--status": {"effect":"read","perms":["read"],"returns":"core_rekey_status"},
          "--purge-prev": {"effect":"direct","perms":["admin","confirm"],"returns":"core_rekey_purge"}
        });
      }
      "service repair" => {
        entry["flag_variants"] = json!({
          "--status": {"effect": "read", "perms": ["read"], "returns": "service-repair"},
          "command": {"perms": ["admin", "apply", "confirm", "exec"]}
        });
      }
      "service crash-guard" => {
        entry["flag_variants"] = json!({
          "--on": {"effect": "plan", "perms": ["plan"], "returns": "plan"},
          "--off": {"effect": "plan", "perms": ["plan"], "returns": "plan"}
        });
      }
      "top" => {
        entry["flag_variants"] = json!({
          "--suggest-limits": {"effect": "read", "perms": ["read"], "returns": "limits-suggest"},
          "--routes": {"effect": "read", "perms": ["read"], "returns": "route_top"}
        });
      }
      "uptime" => {
        entry["flag_variants"] = json!({
          "--noisy": {"effect": "read", "perms": ["read"], "returns": "uptime_noisy"}
        });
      }
      "service restart" | "service stop" | "service update" => {
        entry["flag_variants"] = json!({
          "--tag": {"effect": "plan", "perms": ["plan"], "returns": "plan"}
        });
      }
      "var set" => {
        entry["returns_without_value"] = json!("var");
      }
      "dns set" => {
        entry["returns_without_value"] = json!("dns_record_view");
      }
      "data push" => {
        entry["flag_variants"] = json!({
          "--delete": {"apply_perms": ["exec", "confirm"]},
          "--apply": {"returns": "data-push-summary"}
        });
      }
      "export" => {
        entry["flag_variants"] = json!({
          "--with-secrets": {"perms": ["admin"], "returns": "bundle-export-summary"}
        });
      }
      "edge deploy" => {
        entry["flag_variants"] = json!({
          "--branch": {"effect": "direct", "perms": ["apply"], "returns": "run"},
          "--upload-only": {"effect": "direct", "perms": ["apply"], "returns": "run"}
        });
      }
      "service import" => {
        entry["flag_variants"] = json!({
          "--extract-secrets": {"returns": "service-import-preview", "when": "无 --apply 且提取到密钥"}
        });
      }
      "defaults" => {
        entry["write_perms"] = json!(["admin"]);
        entry["flag_variants"] = json!({
          "--server": {
            "returns": "plan_run",
            "write_perms": ["plan"],
            "when": "同时提供修改参数",
            "otherwise": "config"
          }
        });
      }
      "service restart-schedule" => {
        entry["write_perms"] = json!(["plan"]);
        entry["returns_by_flag"] = json!({
          "--cron": "plan", "--skip-if-stopped": "plan", "--catch-up": "plan",
          "--unset-catch-up": "plan", "--off": "plan", "--apply": "run"
        });
      }
      "service limits" => {
        entry["returns_by_flag"] = json!({
          "--memory": "plan", "--cpus": "plan", "--pids": "plan",
          "--unset-memory": "plan", "--unset-cpus": "plan",
          "--unset-pids": "plan", "--off": "plan", "--apply": "plan_run"
        });
        entry["flag_variants"] = json!({
          "--apply": {
            "returns": "plan_run",
            "when": "带修改参数且计划有变更项，优先于修改参数的返回类型",
            "otherwise": "plan"
          }
        });
      }
      "service env sync" => {
        entry["import_perms"] = json!(["admin"]);
      }
      "backup core" => {
        entry["returns_by_flag"] = json!({
          "--verify-password":"core_backup_verify", "--export":"core_backup_export"
        });
        entry["perms_by_flag"] = json!({
          "--verify-password":["admin"], "--export":["admin"], "--to":["admin"],
          "--unlock":["admin"], "--run":["apply"]
        });
      }
      "backup move" => {
        entry["returns_by_flag"] = json!({
          "--dry-run":"backup_move_preview", "--abort":"backup_move_abort", "--no-wait":"apply_response"
        });
        entry["perms_by_flag"] =
          json!({"--core":["admin"], "--confirm":["confirm"]});
      }
      "note" | "kb incident add" | "kb incident edit"
      | "kb incident rm" | "kb decision add" | "kb decision edit"
      | "kb decision rm" | "kb handoff add" | "kb handoff edit"
      | "kb handoff rm" | "kb hint add" | "kb hint edit"
      | "kb hint rm" | "pubsvc add" | "pubsvc edit" | "pubsvc rm" => {
        entry["perms_by_flag"] = json!({"--dry-run": ["read"]});
      }
      "pubsvc bind" => {
        entry["perms_by_flag"] = json!({"--dry-run": ["read"]});
        entry["flag_variants"] = json!({
          "--dry-run": {"effect": "read", "perms": ["read"], "returns": "public_service_bind_result"},
          "--apply": {"returns": "plan_run"}
        });
      }
      "server prune" => {
        entry["flag_variants"] = json!({
          "--dry-run": {"effect": "read", "perms": ["read"], "returns": "prune_preview"}
        });
      }
      "webhook test" => {
        entry["flag_variants"] = json!({
          "--dry-run": {"effect": "read", "perms": ["admin"], "returns": "webhook_test"}
        });
      }
      "service sessions" => {
        entry["flag_variants"] = json!({
          "--end": {"effect": "direct", "perms": ["exec"]}
        });
      }
      "recipe extract" | "recipe edit" | "recipe rm"
      | "recipe import" => {
        entry["perms_by_flag"] = json!({"--dry-run": ["read"]});
      }
      "undo" => {
        entry["flag_variants"] = json!({
          "--status": {"effect": "read", "perms": ["read"], "returns": "undo_status"},
          "--list": {"effect": "read", "perms": ["read"], "returns": "undo_list"},
          "--apply": {"returns": "plan_run"}
        });
      }
      "core rollback" => {
        entry["flag_variants"] = json!({
          "--dry-run": {"effect": "read", "perms": ["read"], "returns": "core_rollback_preview"}
        });
      }
      "upgrade" => {
        entry["flag_variants"] = json!({
          "--dry-run": {"effect": "read", "perms": ["read"], "returns": "upgrade_preflight"},
          "--rollback": {"effect": "direct", "perms": ["admin"], "returns": "core_rollback_result"}
        });
      }
      "up" => {
        entry["flag_variants"] = json!({
          "--init": {"effect": "direct", "perms": [], "returns": "up_init"},
          "--from": {"effect": "direct", "perms": ["read"], "returns": "up_init"},
          "--apply": {"returns": "up_run"}
        });
      }
      _ => {}
    }
    Some(entry)
  } else {
    None
  }
}

pub fn lookup(words: &[String]) -> Option<Value> {
  let mut root = command_paths::app();
  root.build();
  let mut cmd = &root;
  let mut path = Vec::new();
  if let Some(group) =
    words.first().and_then(|name| command_paths::group(name))
  {
    cmd = root.find_subcommand(group)?;
    path.push(group);
  }
  for word in words {
    cmd = children(cmd).find(|sub| {
      sub.get_name() == word.as_str()
        || sub.get_all_aliases().any(|alias| alias == word.as_str())
    })?;
    path.push(cmd.get_name());
  }
  let mut description = entry(cmd, &path).unwrap_or_else(|| {
    let mut group = compact(json!({
      "command": format!("wharf {}", path.join(" ")),
      "about": cmd.get_about().map(|h| h.to_string()),
      "details": cmd.get_long_about().map(|h| h.to_string()),
    }));
    group["returns"] = Value::Null;
    group
  });
  let subcommands: Vec<_> =
    children(cmd).map(clap::Command::get_name).collect();
  if !subcommands.is_empty() {
    description["subcommands"] = json!(subcommands);
  }
  Some(description)
}

fn read_when_no_args(command: &str) -> bool {
  matches!(
    command,
    "defaults"
      | "service auto-update"
      | "service actions"
      | "service monitor"
      | "x"
      | "service limits"
      | "service port-check"
      | "service heartbeat"
      | "service note"
      | "service log-alert"
      | "service restart-schedule"
      | "service update-ignore"
      | "service file"
      | "service deploy"
      | "service set"
      | "service deploy-hook"
      | "server note"
      | "server set"
      | "server watch-unit"
      | "server baseline"
      | "gateway add"
      | "gateway forward"
      | "gateway wildcard"
      | "gateway acme"
      | "gateway cert"
      | "gateway snippet"
      | "gateway scanners"
      | "gateway error-page"
      | "gateway trusted-proxies"
      | "gateway timeouts"
      | "route note"
      | "route sso"
      | "route caddy"
      | "route guard"
      | "route headers"
      | "route error-page"
      | "route upstream"
      | "route traffic"
      | "route cors"
      | "route well-known"
      | "route bearer"
      | "route inject"
      | "route add"
      | "alert set"
      | "alert options"
      | "token set"
      | "gate key set"
      | "share"
      | "allow-me"
      | "sso email"
      | "secret restrict"
      | "external set"
      | "egress api"
      | "backup core"
      | "data cleanup"
      | "data cleanup policy"
      | "backup set"
      | "task set"
      | "var set"
      | "note"
      | "dns set"
      | "recipe edit"
      | "pubsvc edit"
  )
}

fn effect(
  command: &str,
  cmd: &clap::Command,
) -> (&'static str, &'static [&'static str]) {
  match command {
    "ssh" | "ssh proxy" => return ("direct", &["exec", "host"]),
    "ssh setup" => return ("direct", &["read"]),
    "x" => return ("direct", &["use"]),
    "service actions" | "route inject" => {
      return ("plan", &["plan", "admin"]);
    }
    "backup maintenance" => return ("read", &["read"]),
    "backup check" => return ("direct", &["read", "plan"]),
    "backup migrate" => return ("direct", &["admin"]),
    "backup cleanup-legacy" | "core rekey" => {
      return ("direct", &["admin", "confirm"]);
    }
    "task runtime set" | "task runtime build" => {
      return ("direct", &["apply", "exec"]);
    }
    "task runtime rm" => {
      return ("direct", &["apply", "exec", "confirm"]);
    }
    "cp" | "edit" => return ("direct", &["exec", "host"]),
    "session list" | "session read" => {
      return ("read", &["exec", "host"]);
    }
    "session start" | "session run" | "session send"
    | "session stop" => {
      return ("direct", &["exec", "host"]);
    }
    "shell" => return ("direct", &["host", "admin"]),
    "service shell" => return ("direct", &["exec"]),
    "server rename" | "server rm" => return ("direct", &["admin"]),
    "server onboard" => return ("plan", &["admin", "read", "plan"]),
    _ => {}
  }
  if command == "defaults" {
    return ("direct", &["read"]);
  }
  if matches!(command, "var set" | "var rm") {
    return ("plan", &["plan", "admin"]);
  }
  if command == "var get" {
    return ("read", &["read"]);
  }
  if matches!(command, "schema" | "commands" | "validate" | "login") {
    return ("read", &[]);
  }
  if matches!(
    command,
    "audit"
      | "token list"
      | "token explain"
      | "gate key list"
      | "gate pass list"
      | "route ban list"
      | "allow-me list"
      | "core snapshot list"
  ) {
    return ("read", &["admin"]);
  }
  if matches!(
    command,
    "sso account list" | "sso account show" | "sso oidc logs"
  ) {
    return ("read", &["admin"]);
  }
  if matches!(
    command,
    "exec"
      | "server apt"
      | "server watch-unit"
      | "server host-units"
      | "server host-logs"
      | "server host-unit status"
  ) {
    let effect = if matches!(
      command,
      "exec" | "server apt" | "server watch-unit"
    ) {
      "direct"
    } else {
      "read"
    };
    return (effect, &["host"]);
  }
  if matches!(
    command,
    "server host-unit start"
      | "server host-unit stop"
      | "server host-unit restart"
  ) {
    return ("direct", &["apply", "host"]);
  }
  match command {
    "core move" => return ("plan", &["admin", "host"]),
    "account rename" => return ("direct", &["admin"]),
    "server cloud list"
    | "server cloud options"
    | "server firewall list"
    | "server power status"
    | "account connect gcp"
    | "account connect aliyun"
    | "account check"
    | "account permissions"
    | "account revoke-command" => {
      return ("read", &["admin"]);
    }
    "server firewall confirm" | "server firewall rollback" => {
      return ("direct", &["admin", "apply"]);
    }
    "server cloud create"
    | "server cloud rotate-ip"
    | "server firewall add"
    | "server firewall edit"
    | "server firewall rm"
    | "server power start"
    | "server power stop"
    | "server power reboot" => {
      return ("plan", &["plan", "admin"]);
    }
    "protect ssh" | "protect firewall" | "protect isolate"
    | "protect unisolate" => {
      return ("plan", &["plan", "admin", "host"]);
    }
    "protect close-public" | "protect tailnet-acl" => {
      return ("plan", &["plan", "admin"]);
    }
    "data pull" => return ("read", &["read"]),
    "data push" => return ("direct", &["read"]),
    "service adopt-data" => {
      return ("plan", &["plan", "host", "admin"]);
    }
    "service import" => return ("plan", &["plan", "host"]),
    "service export-compose"
    | "service crash-guard"
    | "service pull-code" => {
      return ("read", &["read"]);
    }
    "service clone" => return ("plan", &["plan"]),
    "service rename" | "forget" => {
      return ("plan", &["plan", "admin"]);
    }
    "service repair" => {
      return ("direct", &["admin", "apply", "confirm"]);
    }
    "import" | "pubsvc bind" | "pubsvc unbind" => {
      return ("plan", &["admin", "plan"]);
    }
    _ => {}
  }
  if matches!(
    command,
    "service files rm"
      | "service files mv"
      | "service files mkdir"
      | "task files rm"
      | "task files mv"
      | "task files mkdir"
      | "task upload"
  ) {
    return ("direct", &["exec"]);
  }
  if matches!(
    command,
    "service files tail"
      | "service files grep"
      | "task files tail"
      | "task files grep"
      | "task download"
      | "task backup list"
      | "task backup ls"
      | "task backup extract"
      | "task backup diff"
  ) {
    return ("read", &["read"]);
  }
  if matches!(command, "task backup enable" | "task backup disable") {
    return ("direct", &["apply", "exec"]);
  }
  if matches!(
    command,
    "task backup run" | "task backup keep" | "task backup unlock"
  ) {
    return ("direct", &["apply"]);
  }
  if command == "task restore" {
    return ("direct", &["plan", "apply", "exec", "confirm"]);
  }
  if command == "gateway rotate-link" {
    return ("direct", &["apply"]);
  }
  if command == "gateway origin-cert" {
    return ("direct", &["admin"]);
  }
  if command == "egress presets" {
    return ("read", &[]);
  }
  if matches!(command, "data cleanup" | "data cleanup policy") {
    return ("direct", &["read"]);
  }
  if command == "service env sync" {
    return ("read", &["read"]);
  }
  if command == "plan"
    || cmd.get_arguments().any(|a| a.get_long() == Some("apply"))
  {
    return ("plan", &["plan"]);
  }
  if matches!(command, "config set" | "config unset") {
    return ("direct", &["admin"]);
  }
  if command == "events webhook list" {
    return ("read", &["admin"]);
  }
  if command.starts_with("events webhook ") {
    return ("direct", &["admin"]);
  }
  let leaf = cmd.get_name();
  if matches!(command, "task run" | "task cancel") {
    return ("direct", &["apply", "exec"]);
  }
  if matches!(command, "network punch" | "egress check") {
    return ("direct", &["plan"]);
  }
  if command == "proxy" {
    return ("direct", &["exec", "host"]);
  }
  if matches!(command, "connect" | "service exec" | "service debug") {
    return ("direct", &["exec"]);
  }
  if matches!(
    command,
    "status"
      | "brief"
      | "top"
      | "report"
      | "schedule"
      | "whoami"
      | "doctor"
      | "verify"
      | "metrics"
      | "data"
      | "egress"
      | "egress log"
      | "network"
      | "export"
      | "audit"
      | "shell-log"
      | "self-update"
      | "core addresses"
      | "core key"
      | "core logs"
      | "core status"
      | "alert digest"
      | "route cert"
      | "route dns-check"
      | "route explain"
      | "dns discover"
      | "edge quota"
      | "gateway config"
      | "service origin"
      | "service render"
      | "service inspect"
      | "service env live"
      | "service link"
      | "service history"
      | "service timeline"
      | "server exposure"
      | "server dirs"
      | "server usage"
      | "server traffic"
      | "server sessions"
      | "service sessions"
      | "server host"
      | "server disk"
      | "server host-units"
      | "server ports"
      | "server recommend"
      | "capacity"
      | "uptime"
      | "events"
      | "secret explain"
      | "sso oidc"
      | "network acl"
      | "service files"
      | "alert firing"
      | "alert history"
      | "alert test"
      | "refs"
      | "tree"
      | "search"
      | "lint"
      | "waste"
      | "config"
      | "config get"
      | "secret refs"
      | "secret unused"
      | "task artifacts"
      | "task files"
      | "backup diff"
      | "backup extract"
      | "recipe export"
      | "pubsvc bindings"
      | "pubsvc usage"
      | "run armed"
      | "run queue"
      | "diff"
      | "service file diff"
  ) || command.starts_with("wait ")
    || matches!(
      leaf,
      "list" | "ls" | "show" | "logs" | "host-logs" | "versions"
    )
  {
    return ("read", &["read"]);
  }
  if command.starts_with("token ")
    || command.starts_with("secret ")
    || command.starts_with("registry ")
    || command.starts_with("pubsvc ")
    || command.starts_with("sso account ")
    || command.starts_with("sso user ")
    || command.starts_with("core ")
    || command.starts_with("external ")
    || command.starts_with("gate ")
    || command.starts_with("notify ")
    || command.starts_with("webhook ")
    || matches!(
      command,
      "upgrade"
        | "egress api"
        | "sso email"
        | "sso oidc"
        | "sso oidc add"
        | "sso oidc edit"
        | "sso oidc rm"
        | "sso oidc rotate"
        | "sso oidc revoke"
        | "sso refresh"
        | "sso test"
        | "sso rotate-keys"
        | "server prune"
        | "server image rm"
        | "route ban add"
        | "route ban rm"
        | "route ban enable"
        | "allow-me"
        | "allow-me rm"
        | "allow-me enable"
    )
  {
    return ("direct", &["admin"]);
  }
  ("direct", &["apply"])
}

fn returns(command: &str) -> Option<&'static str> {
  Some(match command {
    "x" => "action_list",
    "service actions" | "route inject" => "plan",
    "export" => "fleet",
    "data pull" => "data-pull-summary",
    "data push" => "data-push-plan",
    "import" => "bundle-import-preview",
    "service adopt-data" | "service move" | "server set"
    | "service import" | "service clone" | "service rename"
    | "server onboard" => "plan",
    "service files" | "service files ls" => "file_entry",
    "service files tail" => "file_tail",
    "service files grep" => "file_grep",
    "service files rm" => "file_rm",
    "service files mv" => "file_mv",
    "service files mkdir" => "file_mkdir",
    "task files" | "task files ls" => "file_entry",
    "task files tail" => "file_tail",
    "task files grep" => "file_grep",
    "task files rm" => "file_rm",
    "task files mv" => "file_mv",
    "task files mkdir" => "file_mkdir",
    "service sessions" => "service_session",
    "session list" => "shell_session_list",
    "wait server" | "wait dns" | "wait cert" => "wait",
    "status" => "status",
    "brief" => "brief",
    "note" => "global_note",
    "kb incident list"
    | "kb incident show"
    | "kb incident add"
    | "kb incident edit"
    | "kb incident archive" => "kb_incident",
    "kb decision list"
    | "kb decision show"
    | "kb decision add"
    | "kb decision edit"
    | "kb decision archive" => "kb_decision",
    "kb handoff list" | "kb handoff show" | "kb handoff add"
    | "kb handoff edit" | "kb handoff done" => "kb_handoff",
    "kb hint list" | "kb hint show" | "kb hint add"
    | "kb hint edit" => "kb_error_hint",
    "recipe list" => "recipe_summary",
    "recipe show" | "recipe extract" | "recipe edit"
    | "recipe import" => "recipe",
    "recipe export" => "recipe_export",
    "recipe deploy" => "plan",
    "up" => "up_preview",
    "plan" | "plan show" | "undo" | "forget" => "plan",
    "diff" => "config_diff",
    "service file diff" => "service_file_diff",
    command if command.starts_with("protect ") => "plan",
    "plan list" => "plan_summary",
    "apply" | "run list" | "run show" | "run wait" => "run",
    "run armed" | "run confirm" | "run rollback" => "armed_apply",
    "run queue" => "lock_queue",
    "server list" | "server show" => "server_view",
    "server cloud list" => "cloud_inventory",
    "server cloud options" => "cloud_options",
    "server cloud create"
    | "server cloud rotate-ip"
    | "server firewall add"
    | "server firewall edit"
    | "server firewall rm"
    | "server power start"
    | "server power stop"
    | "server power reboot" => "plan",
    "service list" | "service show" => "service_view",
    "gateway list" | "gateway show" => "gateway_view",
    "route list" => "route_view",
    "route ban list" => "ip_ban",
    "route ban add" | "route ban enable" => "ip_ban_created",
    "route ban rm" | "allow-me rm" => "ip_acl_sync",
    "allow-me list" => "allow_lease",
    "allow-me" | "allow-me enable" => "allow_me_result",
    "share list" => "share_view",
    "gate key list" => "gate_key",
    "gate pass list" => "gate_pass",
    "gate pass add" => "gate_pass_created",
    "doctor" => "doctor",
    "verify" => "verify",
    "network" => "network",
    "data" => "data",
    "data cleanup" => "data_cleanup",
    "data cleanup policy" => "data_cleanup_policy",
    "server exposure" => "exposure",
    "alert list" => "alerts",
    "alert history" => "alert_history",
    "alert test" => "alert_test",
    "notify list" => "notify_channel",
    "notify test" | "notify target test" => "notify_test",
    "notify target list" | "notify target add"
    | "notify target set" => "notify_target",
    "webhook test" => "webhook_test",
    "events" => "events",
    "events webhook list" | "events webhook set" => "event_webhook",
    "task ls" | "task show" => "task",
    "task add"
    | "task set"
    | "task backup enable"
    | "task backup disable" => "task_put",
    "task run" | "task logs" => "task_run",
    "task backup list" => "backup",
    "task backup ls" => "backup_ls",
    "task backup extract" => "backup_extract",
    "task backup diff" => "backup_diff",
    "task backup keep" => "backup_keep",
    "task backup unlock" => "backup_unlock",
    "task backup run" => "run",
    "task restore" => "plan_run",
    "backup move" => "run",
    "exec" => "host_exec",
    "service exec" => "service_exec",
    "service debug" => "service_debug",
    "service inspect" => "service_inspect",
    "service set" => "plan",
    "service render" => "service_render",
    "service restart-schedule" => "restart_schedule",
    "service crash-guard" => "crash-guard",
    "service repair" => "service-repair",
    "service export-compose" => "service_compose_export",
    "service pull-code" => "pull_code",
    "service deploy-hook" => "deploy_hook",
    "var get" | "var list" => "var",
    "var set" | "var rm" => "plan",
    "service limits" => "service_limits",
    "backup list" => "backup",
    "backup ls" => "backup_ls",
    "backup extract" => "backup_extract",
    "backup diff" => "backup_diff",
    "backup keep" => "backup_keep",
    "backup set" => "backup_policy",
    "backup unlock" => "backup_unlock",
    "core resume" => "core_safe_mode",
    "core move" => "core_move_plan",
    "core rollback" => "core_rollback_result",
    "service history" => "deployment",
    "edge list" | "edge show" => "edge",
    "edge split" => "run",
    "edge quota" => "edge_quota",
    "account list" => "account",
    "account connect gcp" => "cloud_connect_command",
    "account connect aliyun" => "aliyun_connect_command",
    "account check" => "cloud_check",
    "account revoke-command" => "cloud_shell_command",
    "account permissions" => "cloud_permissions",
    "secret list" | "secret unused" => "secret",
    "registry list" | "registry show" | "registry set" => "registry",
    "refs" | "secret refs" => "ref_report",
    "tree" => "tree",
    "search" => "search",
    "lint" => "lint",
    "waste" => "waste",
    "defaults" | "config" | "config list" | "config get"
    | "config set" | "config unset" => "config",
    "secret import" => "secret_import",
    "service env" | "service env list" => "service_env",
    "service env live" => "service_env_live",
    "service env sync" => "service_env_sync",
    "service link" | "service link list" => "service_link",
    "service link add" | "service link rm" => "plan",
    "egress log" => "egress_log",
    "task artifacts" => "task_artifacts",
    "token list" => "token",
    "token rotate" => "token_rotate",
    "token explain" => "token_explain",
    "report" => "report",
    "schedule" => "schedule",
    "top" => "top",
    "gateway logs" => "access_logs",
    "server probe" => "net_probe",
    "route cert" => "cert",
    "cert list" => "cert_board",
    "gateway origin-cert" => "origin_cert",
    "route dns-check" => "dns_check",
    "route explain" => "route_explain",
    "external list" => "external",
    "audit" => "audit",
    "core snapshot list" => "core_snapshots",
    "core key" => "core_key",
    "core rekey" => "core_rekey_result",
    "core status" => "core_status",
    "sso oidc" => "oidc",
    "sso oidc add" | "sso oidc edit" => "oidc_client",
    "sso oidc rm" => "oidc_revoke",
    "sso oidc logs" => "oidc_logs",
    "sso oidc rotate" => "oidc_rotate",
    "sso oidc revoke" => "oidc_revoke",
    "sso refresh" => "sso_refresh",
    "sso rotate-keys" => "sso_rotate_keys",
    "sso user passkey list" => "passkeys",
    "sso user passkey rm" => "passkey_delete",
    "service timeline" => "timeline",
    "capacity" => "capacity",
    "uptime" => "uptime",
    "server recommend" => "placement",
    "server disk" => "server_disk",
    "server ports" => "server_ports",
    "server image ls" => "server_images",
    "server image rm" => "image_remove",
    "server prune" => "run",
    "server host-unit start"
    | "server host-unit stop"
    | "server host-unit restart" => "host_unit_action",
    "dns list" | "dns show" => "dns_record_view",
    "dns discover" => "dns_discover",
    "dns add" | "dns set" | "dns rm" | "dns import"
    | "dns migrate-zone" => "plan",
    "pubsvc list" => "public_service_summary",
    "pubsvc show" | "pubsvc add" | "pubsvc edit" => "public_service",
    "pubsvc bindings" => "public_service_binding",
    "pubsvc usage" => "public_service_usage",
    "pubsvc bind" => "public_service_bind_result",
    "pubsvc unbind" => "plan",
    _ => return None,
  })
}

pub fn usable(prefix: &[String], me: &Value) -> Value {
  let mut result = commands(prefix);
  if let Some(commands) = result["commands"].as_array_mut() {
    commands.retain_mut(|command| {
      let path: Vec<_> = command["command"]
        .as_str()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .collect();
      let path = command_paths::business_path(&path);
      if matches!(
        path,
        ["var" | "dns" | "registry" | "pubsvc", ..]
          | [
            "account",
            "connect"
              | "check"
              | "permissions"
              | "revoke-command"
              | "rename",
            ..
          ]
          | ["server", "cloud" | "firewall" | "power", ..]
          | ["note" | "forget" | "cp" | "edit"]
          | ["session", ..]
          | ["kb", "hint", ..]
          | ["core", "status"]
          | ["events", "webhook", ..]
          | ["recipe", ..]
          | ["egress", "log"]
          | [
            "task",
            "files" | "download" | "upload" | "backup" | "restore",
            ..
          ]
      ) && me["services"]
        .as_array()
        .is_some_and(|scope| !scope.is_empty())
      {
        return false;
      }
      let has = |perm: &Value| {
        me["perms"].as_array().is_some_and(|perms| {
          perms.contains(perm)
            || (perm == "use" && perms.iter().any(|p| p == "admin"))
        })
      };
      if command["perms"]
        .as_array()
        .is_some_and(|perms| perms.iter().all(has))
        || command["service_perms"]
          .as_array()
          .is_some_and(|perms| perms.iter().all(has))
        || command["action_perms"]["read"]
          .as_array()
          .is_some_and(|perms| perms.iter().all(has))
      {
        return true;
      }
      if command["read_when_no_args"] == true
        && !matches!(
          path,
          ["token", "set"]
            | ["allow-me"]
            | ["server", "watch-unit" | "baseline"]
        )
        && has(&json!("read"))
      {
        command["usable_mode"] = json!("read_only");
        return true;
      }
      false
    });
  }
  let keep_apply = result["commands"]
    .as_array()
    .is_some_and(|list| list.iter().any(|c| c["apply_args"] == true));
  if !keep_apply && let Some(obj) = result.as_object_mut() {
    obj.remove("apply_args");
  }
  result["whoami"] = json!({"name": me["name"], "perms": me["perms"], "services": me["services"]});
  result
}

/// `prefix` 不为空时只列这一组，例如 `["service"]`。
pub fn commands(prefix: &[String]) -> Value {
  let legacy = prefix
    .first()
    .is_some_and(|name| command_paths::group(name).is_some());
  let mut root = if legacy {
    crate::Cli::command()
  } else {
    command_paths::app()
  };
  root.build();
  let mut list = Vec::new();
  walk(&root, &mut Vec::new(), &mut list, legacy);
  if !prefix.is_empty() {
    let want = format!("wharf {}", prefix.join(" "));
    let descendants = format!("{want} ");
    list.retain(|c| {
      c["command"]
        .as_str()
        .is_some_and(|n| n == want || n.starts_with(&descendants))
    });
  }
  let apply_defs = apply_arg_defs();
  let has_apply_args = factor_apply_args(&mut list, &apply_defs);
  let globals: Vec<Value> = root
    .get_arguments()
    .filter(|a| a.is_global_set())
    .map(arg)
    .collect();
  let mut out = json!({
    "build": env!("WHARF_CLI_BUILD"),
    "global_args": globals,
    "commands": list,
  });
  if has_apply_args {
    out["apply_args"] = json!(apply_defs);
  }
  out
}

#[cfg(test)]
mod tests {
  #[test]
  fn migrated_directory_preserves_every_entry_and_its_metadata() {
    use super::{command_paths::MOVES, commands, json};
    use std::collections::BTreeMap;

    let directory = commands(&[]);
    let entries = directory["commands"].as_array().unwrap();
    let canonical: BTreeMap<_, _> = entries
      .iter()
      .map(|row| (row["command"].as_str().unwrap(), row))
      .collect();
    assert_eq!(canonical.len(), entries.len());
    for &(old, group) in MOVES {
      let old_entries = commands(&[old.into()]);
      let old_entries = old_entries["commands"].as_array().unwrap();
      assert!(!old_entries.is_empty(), "{old}");
      let new_entries = commands(&[group.into(), old.into()]);
      assert_eq!(
        new_entries["commands"].as_array().unwrap().len(),
        old_entries.len(),
        "{old}"
      );
      for row in old_entries {
        let path = row["command"]
          .as_str()
          .unwrap()
          .strip_prefix("wharf ")
          .unwrap();
        assert!(
          !canonical.contains_key(row["command"].as_str().unwrap()),
          "{path}"
        );
        let new = format!("wharf {group} {path}");
        let mut expected = row.clone();
        expected["command"] = json!(new);
        assert_eq!(canonical[new.as_str()], &expected, "{path}");
      }
    }
  }

  #[test]
  fn var_commands_report_returns_and_respect_global_scope() {
    use super::{commands, json, usable};

    let prefix = ["var".into()];
    let described = commands(&prefix);
    let entries = described["commands"].as_array().unwrap();
    let entry = |name: &str| {
      entries.iter().find(|v| v["command"] == name).unwrap()
    };
    assert_eq!(entry("wharf var set")["returns"], "plan");
    assert_eq!(
      entry("wharf var set")["returns_without_value"],
      "var"
    );
    assert_eq!(entry("wharf var rm")["returns"], "plan");
    let scope = json!({"perms":["read"],"services":["app"]});
    let global = json!({"perms":["read"],"services":[]});
    for (prefix, name) in [
      (vec!["var".into()], "wharf var set"),
      (vec!["config".into(), "var".into()], "wharf config var set"),
    ] {
      assert_eq!(usable(&prefix, &scope)["commands"], json!([]));
      assert!(
        usable(&prefix, &global)["commands"]
          .as_array()
          .unwrap()
          .iter()
          .any(|cmd| cmd["command"] == name
            && cmd["usable_mode"] == "read_only")
      );
    }
  }

  #[test]
  fn commands_describe_data_and_import_flag_variants() {
    use serde_json::json;
    let index = super::commands(&[]);
    let command = |name: &str| {
      index["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["command"] == name)
        .unwrap()
    };
    let push = command("wharf data push");
    assert_eq!(
      push["flag_variants"]["--delete"]["apply_perms"],
      json!(["exec", "confirm"])
    );
    let export = command("wharf plan export");
    assert_eq!(
      export["flag_variants"]["--with-secrets"],
      json!({"perms": ["admin"], "returns": "bundle-export-summary"})
    );
    let import = command("wharf service import");
    assert_eq!(import["returns"], "plan");
    assert_eq!(
      import["flag_variants"]["--extract-secrets"]["returns"],
      "service-import-preview"
    );
  }

  #[test]
  fn service_limits_declares_read_plan_and_apply_results() {
    let v = super::commands(&["service".into(), "limits".into()]);
    let command = &v["commands"][0];
    assert_eq!(command["returns"], "service_limits");
    assert_eq!(command["returns_by_flag"]["--pids"], "plan");
    assert_eq!(command["returns_by_flag"]["--unset-pids"], "plan");
    assert_eq!(command["returns_by_flag"]["--apply"], "plan_run");
  }

  #[test]
  fn backup_move_declares_wait_and_no_wait_results() {
    let v = super::commands(&["backup".into(), "move".into()]);
    let command = &v["commands"][0];
    assert_eq!(command["returns"], "run");
    assert_eq!(
      command["returns_by_flag"]["--no-wait"],
      "apply_response"
    );
  }

  #[test]
  fn usable_keeps_ping_task_edits_with_apply_permission() {
    use serde_json::json;
    let prefix = ["task".into()];
    let apply =
      super::usable(&prefix, &json!({"perms": ["read", "apply"]}));
    let read = super::usable(&prefix, &json!({"perms": ["read"]}));
    let task = |result: &serde_json::Value, name: &str| {
      result["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["command"] == name)
        .cloned()
    };
    for name in
      ["wharf task enable", "wharf task disable", "wharf task set"]
    {
      assert!(task(&apply, name).is_some(), "{name}");
    }
    assert_eq!(
      task(&read, "wharf task set").unwrap()["usable_mode"],
      "read_only"
    );
  }

  #[test]
  fn usable_respects_host_and_baseline_permissions() {
    use serde_json::json;

    for (perms, host, baseline) in [
      (json!(["read", "exec", "apply"]), false, false),
      (json!(["read", "host"]), true, false),
      (json!(["read"]), false, false),
      (json!(["plan"]), false, true),
    ] {
      let result = super::usable(&[], &json!({"perms": perms}));
      let commands = result["commands"].as_array().unwrap();
      for (name, expected) in [
        ("wharf server exec", host),
        ("wharf server apt", host),
        ("wharf server baseline", baseline),
      ] {
        let command = commands.iter().find(|c| c["command"] == name);
        assert_eq!(command.is_some(), expected, "{name}");
        if let Some(command) = command {
          let permission = if name.ends_with("baseline") {
            "plan"
          } else {
            "host"
          };
          assert_eq!(command["perms"], json!([permission]));
        }
      }
    }
  }

  #[test]
  fn lists_leaf_commands() {
    let v = super::commands(&[]);
    let names: Vec<&str> = v["commands"]
      .as_array()
      .unwrap()
      .iter()
      .filter_map(|c| c["command"].as_str())
      .collect();
    assert!(names.contains(&"wharf service deploy"));
    assert!(names.contains(&"wharf network egress"));
    let usable =
      super::usable(&[], &serde_json::json!({"perms": ["read"]}));
    let entries = usable["commands"].as_array().unwrap();
    assert!(
      entries
        .iter()
        .any(|e| e["command"] == "wharf service monitor"
          && e["usable_mode"] == "read_only")
    );
    assert!(
      !entries.iter().any(|e| e["command"] == "wharf service rm")
    );
    for name in [
      "log-alert",
      "log-alert add",
      "log-alert rm",
      "port-check",
      "heartbeat",
      "unmanaged-ignore",
    ] {
      assert!(
        names.contains(&format!("wharf service {name}").as_str())
      );
    }
    assert!(names.contains(&"wharf wait service"));
    assert!(!names.iter().any(|n| n.ends_with(" help")));
  }

  #[test]
  fn brief_and_note_report_metadata_and_respect_scope() {
    use serde_json::json;

    let all = super::commands(&[]);
    let entries = all["commands"].as_array().unwrap();
    let find = |name: &str| {
      entries.iter().find(|e| e["command"] == name).unwrap()
    };
    let brief = find("wharf brief");
    assert_eq!(brief["effect"], "read");
    assert_eq!(brief["perms"], json!(["read"]));
    assert_eq!(brief["returns"], "brief");

    let note = find("wharf note");
    assert_eq!(note["effect"], "direct");
    assert_eq!(note["perms"], json!(["apply"]));
    assert_eq!(note["read_when_no_args"], true);
    assert_eq!(note["dry_run"], true);
    assert_eq!(note["returns"], "global_note");
    assert_eq!(note["perms_by_flag"]["--dry-run"], json!(["read"]));

    let scoped = super::usable(
      &[],
      &json!({"perms": ["read", "apply"], "services": ["app"]}),
    );
    let scoped_cmds = scoped["commands"].as_array().unwrap();
    assert!(
      scoped_cmds.iter().any(|c| c["command"] == "wharf brief")
    );
    assert!(
      !scoped_cmds.iter().any(|c| c["command"] == "wharf note")
    );

    let readonly =
      super::usable(&[], &json!({"perms": ["read"], "services": []}));
    let ro_note = readonly["commands"]
      .as_array()
      .unwrap()
      .iter()
      .find(|c| c["command"] == "wharf note")
      .unwrap();
    assert_eq!(ro_note["usable_mode"], "read_only");
  }

  #[test]
  fn kb_commands_report_metadata_and_respect_scope() {
    use serde_json::json;

    let all = super::commands(&["kb".into()]);
    let entries = all["commands"].as_array().unwrap();
    let find = |name: &str| {
      entries.iter().find(|e| e["command"] == name).unwrap()
    };
    assert_eq!(find("wharf kb incident list")["effect"], "read");
    assert_eq!(
      find("wharf kb incident list")["returns"],
      "kb_incident"
    );
    assert_eq!(find("wharf kb incident add")["effect"], "direct");
    assert_eq!(find("wharf kb incident add")["dry_run"], true);
    assert_eq!(
      find("wharf kb decision add")["returns"],
      "kb_decision"
    );
    assert_eq!(
      find("wharf kb handoff done")["returns"],
      "kb_handoff"
    );
    assert_eq!(
      find("wharf kb hint list")["returns"],
      "kb_error_hint"
    );
    assert_eq!(
      find("wharf kb hint add")["perms_by_flag"]["--dry-run"],
      json!(["read"])
    );

    let scoped = super::usable(
      &["kb".into()],
      &json!({"perms": ["read", "apply"], "services": ["app"]}),
    );
    let scoped_cmds = scoped["commands"].as_array().unwrap();
    assert!(
      scoped_cmds
        .iter()
        .any(|c| c["command"] == "wharf kb incident add")
    );
    assert!(
      !scoped_cmds
        .iter()
        .any(|c| c["command"] == "wharf kb hint list")
    );
  }
  #[test]
  fn recipe_commands_report_metadata_and_respect_scope() {
    use serde_json::json;

    let all = super::commands(&["recipe".into()]);
    let entries = all["commands"].as_array().unwrap();
    let find = |name: &str| {
      entries.iter().find(|e| e["command"] == name).unwrap()
    };
    assert_eq!(find("wharf recipe list")["effect"], "read");
    assert_eq!(
      find("wharf recipe list")["returns"],
      "recipe_summary"
    );
    assert_eq!(find("wharf recipe show")["returns"], "recipe");
    assert_eq!(find("wharf recipe export")["effect"], "read");
    assert_eq!(
      find("wharf recipe export")["returns"],
      "recipe_export"
    );
    assert_eq!(find("wharf recipe extract")["dry_run"], true);
    assert_eq!(
      find("wharf recipe extract")["perms_by_flag"]["--dry-run"],
      json!(["read"])
    );
    assert_eq!(find("wharf recipe edit")["read_when_no_args"], true);
    assert_eq!(find("wharf recipe deploy")["effect"], "plan");
    assert_eq!(find("wharf recipe deploy")["perms"], json!(["plan"]));
    assert_eq!(find("wharf recipe deploy")["returns"], "plan");

    let scoped = super::usable(
      &["recipe".into()],
      &json!({"perms": ["read", "plan", "apply"], "services": ["app"]}),
    );
    assert!(scoped["commands"].as_array().unwrap().is_empty());

    let readonly = super::usable(
      &["recipe".into()],
      &json!({"perms": ["read"], "services": []}),
    );
    let ro_edit = readonly["commands"]
      .as_array()
      .unwrap()
      .iter()
      .find(|c| c["command"] == "wharf recipe edit")
      .unwrap();
    assert_eq!(ro_edit["usable_mode"], "read_only");
  }

  #[test]
  fn pubsvc_commands_report_metadata_and_respect_scope() {
    use serde_json::json;

    let all = super::commands(&["pubsvc".into()]);
    let entries = all["commands"].as_array().unwrap();
    let find = |name: &str| {
      entries.iter().find(|e| e["command"] == name).unwrap()
    };
    assert_eq!(find("wharf pubsvc list")["effect"], "read");
    assert_eq!(
      find("wharf pubsvc list")["returns"],
      "public_service_summary"
    );
    assert_eq!(
      find("wharf pubsvc show")["returns"],
      "public_service"
    );
    assert_eq!(find("wharf pubsvc add")["effect"], "direct");
    assert_eq!(find("wharf pubsvc add")["perms"], json!(["admin"]));
    assert_eq!(
      find("wharf pubsvc add")["perms_by_flag"]["--dry-run"],
      json!(["read"])
    );
    assert_eq!(find("wharf pubsvc edit")["read_when_no_args"], true);
    assert_eq!(find("wharf pubsvc bindings")["effect"], "read");
    assert_eq!(
      find("wharf pubsvc bindings")["returns"],
      "public_service_binding"
    );
    assert_eq!(find("wharf pubsvc usage")["effect"], "read");
    assert_eq!(find("wharf pubsvc usage")["perms"], json!(["read"]));
    assert_eq!(
      find("wharf pubsvc usage")["returns"],
      "public_service_usage"
    );
    assert_eq!(find("wharf pubsvc bind")["effect"], "plan");
    assert_eq!(
      find("wharf pubsvc bind")["perms"],
      json!(["admin", "plan"])
    );
    assert_eq!(
      find("wharf pubsvc bind")["returns"],
      "public_service_bind_result"
    );
    assert_eq!(
      find("wharf pubsvc bind")["perms_by_flag"]["--dry-run"],
      json!(["read"])
    );
    assert_eq!(find("wharf pubsvc unbind")["effect"], "plan");
    assert_eq!(find("wharf pubsvc unbind")["returns"], "plan");

    let scoped = super::usable(
      &["pubsvc".into()],
      &json!({"perms": ["read", "admin", "plan", "apply"], "services": ["app"]}),
    );
    assert_eq!(scoped["commands"], json!([]));

    let global_read = super::usable(
      &["pubsvc".into()],
      &json!({"perms": ["read"], "services": []}),
    );
    let global_cmds = global_read["commands"].as_array().unwrap();
    assert!(
      global_cmds
        .iter()
        .any(|c| c["command"] == "wharf pubsvc list")
    );
    assert!(global_cmds.iter().any(|c| {
      c["command"] == "wharf pubsvc edit"
        && c["usable_mode"] == "read_only"
    }));
  }
}

#[test]
fn env_sync_advertises_preview_apply_and_import_permissions() {
  let report =
    usable(&["service".into()], &json!({"perms":["read"]}));
  let sync = report["commands"]
    .as_array()
    .unwrap()
    .iter()
    .find(|row| row["command"] == "wharf service env sync")
    .unwrap();
  assert_eq!(sync["perms"], json!(["read"]));
  assert_eq!(sync["apply_perms"], json!(["plan", "apply"]));
  assert_eq!(sync["import_perms"], json!(["admin"]));
  assert_eq!(sync["returns"], "service_env_sync");
}

#[cfg(test)]
mod view_meta_tests {
  #[test]
  fn added_view_commands_report_permissions_and_schemas() {
    let commands = super::commands(&[]);
    let commands = commands["commands"].as_array().unwrap();
    for (name, perm, schema) in [
      ("wharf service files tail", "read", "file_tail"),
      ("wharf service files rm", "exec", "file_rm"),
      ("wharf ops task files", "read", "file_entry"),
      ("wharf ops task files tail", "read", "file_tail"),
      ("wharf ops task files rm", "exec", "file_rm"),
      ("wharf wait cert", "read", "wait"),
      ("wharf ops core status", "read", "core_status"),
      ("wharf inspect schedule", "read", "schedule"),
      ("wharf service pull-code", "read", "pull_code"),
      ("wharf service deploy-hook", "apply", "deploy_hook"),
      ("wharf ops alert history", "read", "alert_history"),
      ("wharf ops alert test", "read", "alert_test"),
      ("wharf ops notify list", "read", "notify_channel"),
      ("wharf ops notify test", "admin", "notify_test"),
      ("wharf ops notify target list", "read", "notify_target"),
      ("wharf ops notify target add", "admin", "notify_target"),
      ("wharf ops notify target set", "admin", "notify_target"),
      ("wharf ops notify target test", "admin", "notify_test"),
      ("wharf route ban enable", "admin", "ip_ban_created"),
      ("wharf route allow-me enable", "admin", "allow_me_result"),
      ("wharf route explain", "read", "route_explain"),
      ("wharf ops webhook test", "admin", "webhook_test"),
      ("wharf ops registry list", "read", "registry"),
      ("wharf ops registry set", "admin", "registry"),
      ("wharf network sso oidc add", "admin", "oidc_client"),
      ("wharf network sso oidc edit", "admin", "oidc_client"),
      ("wharf network sso oidc rm", "admin", "oidc_revoke"),
      ("wharf network sso oidc logs", "admin", "oidc_logs"),
      ("wharf network sso oidc rotate", "admin", "oidc_rotate"),
      ("wharf network sso oidc revoke", "admin", "oidc_revoke"),
      ("wharf network sso refresh", "admin", "sso_refresh"),
      ("wharf network sso user passkey list", "read", "passkeys"),
      (
        "wharf network sso user passkey rm",
        "admin",
        "passkey_delete",
      ),
      ("wharf undo", "plan", "plan"),
      ("wharf run armed", "read", "armed_apply"),
      ("wharf run confirm", "apply", "armed_apply"),
      ("wharf run rollback", "apply", "armed_apply"),
      ("wharf run queue", "read", "lock_queue"),
      ("wharf ops core rollback", "admin", "core_rollback_result"),
      ("wharf ops core rekey", "admin", "core_rekey_result"),
    ] {
      let entry = commands
        .iter()
        .find(|entry| entry["command"] == name)
        .unwrap();
      assert_eq!(entry["perms"][0], perm);
      assert_eq!(entry["returns"], schema);
    }
    for (name, perm, schema) in [
      ("wharf inspect capacity", "read", "capacity"),
      ("wharf waste", "read", "waste"),
      ("wharf server disk", "read", "server_disk"),
      ("wharf inspect uptime", "read", "uptime"),
      ("wharf inspect events", "read", "events"),
      (
        "wharf inspect events webhook list",
        "admin",
        "event_webhook",
      ),
      ("wharf inspect events webhook set", "admin", "event_webhook"),
      ("wharf server recommend", "read", "placement"),
      ("wharf server ports", "read", "server_ports"),
      ("wharf server image ls", "read", "server_images"),
      ("wharf server image rm", "admin", "image_remove"),
      (
        "wharf server host-unit restart",
        "apply",
        "host_unit_action",
      ),
    ] {
      let entry = commands
        .iter()
        .find(|entry| entry["command"] == name)
        .unwrap();
      assert_eq!(entry["perms"][0], perm, "{name}");
      assert_eq!(entry["returns"], schema, "{name}");
    }
    let top = commands
      .iter()
      .find(|entry| entry["command"] == "wharf inspect top")
      .unwrap();
    assert_eq!(
      top["flag_variants"]["--routes"]["returns"],
      "route_top"
    );
    let uptime = commands
      .iter()
      .find(|entry| entry["command"] == "wharf inspect uptime")
      .unwrap();
    assert_eq!(
      uptime["flag_variants"]["--noisy"]["returns"],
      "uptime_noisy"
    );
    let prune = commands
      .iter()
      .find(|entry| entry["command"] == "wharf server prune")
      .unwrap();
    assert_eq!(prune["dry_run"], true);
    assert_eq!(
      prune["flag_variants"]["--dry-run"]["returns"],
      "prune_preview"
    );
    for (name, perm, schema) in [
      ("wharf network egress log", "read", "egress_log"),
      ("wharf service inspect", "read", "service_inspect"),
      ("wharf service env live", "read", "service_env_live"),
      ("wharf service debug", "exec", "service_debug"),
      ("wharf service set", "plan", "plan"),
      ("wharf diff", "read", "config_diff"),
      ("wharf service file diff", "read", "service_file_diff"),
    ] {
      let entry = commands
        .iter()
        .find(|entry| entry["command"] == name)
        .unwrap();
      assert_eq!(entry["perms"][0], perm, "{name}");
      assert_eq!(entry["returns"], schema, "{name}");
    }
    let debug_cmd = commands
      .iter()
      .find(|entry| entry["command"] == "wharf service debug")
      .unwrap();
    assert_eq!(debug_cmd["exit_code"], "remote");
    let set_cmd = commands
      .iter()
      .find(|entry| entry["command"] == "wharf service set")
      .unwrap();
    assert_eq!(set_cmd["read_when_no_args"], true);
    let up_cmd = commands
      .iter()
      .find(|entry| entry["command"] == "wharf up")
      .unwrap();
    assert_eq!(up_cmd["effect"], "plan");
    assert_eq!(up_cmd["perms"], serde_json::json!(["plan"]));
    assert_eq!(up_cmd["apply_perms"], serde_json::json!(["apply"]));
    assert_eq!(up_cmd["apply_args"], true);
    assert_eq!(up_cmd["returns"], "up_preview");
    assert_eq!(
      up_cmd["flag_variants"]["--init"]["returns"],
      "up_init"
    );
    assert_eq!(
      up_cmd["flag_variants"]["--apply"]["returns"],
      "up_run"
    );
    let verify_cmd = commands
      .iter()
      .find(|entry| entry["command"] == "wharf verify")
      .unwrap();
    assert_eq!(verify_cmd["effect"], "read");
    assert_eq!(verify_cmd["perms"], serde_json::json!(["read"]));
    assert_eq!(verify_cmd["returns"], "verify");
  }

  #[test]
  fn factors_apply_args_and_drops_redundant_bool_defaults() {
    let svc = super::commands(&["service".into()]);
    let apply_defs = svc["apply_args"].as_array().unwrap();
    assert!(apply_defs.iter().any(|a| a["arg"] == "--apply"));
    assert!(
      apply_defs.iter().any(|a| a["arg"] == "--confirm-within")
    );
    assert!(apply_defs.iter().all(
      |a| a.get("default") != Some(&serde_json::json!(["false"]))
    ));

    let deploy = svc["commands"]
      .as_array()
      .unwrap()
      .iter()
      .find(|c| c["command"] == "wharf service deploy")
      .unwrap();
    assert_eq!(deploy["apply_args"], true);
    assert!(
      !deploy["args"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["arg"] == "--apply")
    );

    // 单查一条命令（供 wharf schema 使用）保留完整参数列表。
    let single =
      super::lookup(&["service".into(), "deploy".into()]).unwrap();
    assert!(single.get("apply_args").is_none());
    assert!(
      single["args"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["arg"] == "--apply")
    );

    // 无计划参数的命令分组不输出顶层 apply_args。
    let brief = super::commands(&["brief".into()]);
    assert!(brief.get("apply_args").is_none());
  }

  #[test]
  fn task_files_commands_enforce_perms_and_hide_for_scoped_tokens() {
    let all = super::commands(&["ops".into(), "task".into()]);
    let cmds = all["commands"].as_array().unwrap();
    let find = |name: &str| {
      cmds
        .iter()
        .find(|entry| entry["command"] == name)
        .unwrap_or_else(|| panic!("缺少命令 {name}"))
    };
    assert_eq!(
      find("wharf ops task download")["perms"],
      serde_json::json!(["read"])
    );
    assert_eq!(
      find("wharf ops task upload")["perms"],
      serde_json::json!(["exec"])
    );

    let scoped = super::usable(
      &["ops".into(), "task".into()],
      &serde_json::json!({"perms": ["read", "exec", "apply"], "services": ["blog"]}),
    );
    let scoped_cmds = scoped["commands"].as_array().unwrap();
    for hidden in [
      "wharf ops task files",
      "wharf ops task files ls",
      "wharf ops task files rm",
      "wharf ops task download",
      "wharf ops task upload",
    ] {
      assert!(
        !scoped_cmds.iter().any(|c| c["command"] == hidden),
        "受限令牌不应看到 {hidden}"
      );
    }
  }
}
