use std::collections::BTreeMap;

use schemars::{Schema, schema_for};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, backup, knowledge, plan, public_service, recipe, spec,
  view,
};

use crate::{client::CliResult, commands::out, print};

fn entries() -> BTreeMap<&'static str, Schema> {
  BTreeMap::from([
    ("fleet", schema_for!(spec::Fleet)),
    ("server", schema_for!(spec::ServerSettings)),
    ("service", schema_for!(spec::ServiceSpec)),
    ("wait_condition", schema_for!(spec::WaitCondition)),
    ("restart_schedule", schema_for!(view::RestartScheduleView)),
    ("gateway", schema_for!(spec::GatewaySpec)),
    ("route", schema_for!(spec::RouteSpec)),
    ("change", schema_for!(spec::Change)),
    ("plan", schema_for!(plan::Plan)),
    ("plan_impact_scope", schema_for!(plan::PlanImpactScope)),
    ("plan_note", schema_for!(plan::PlanNote)),
    ("preflight_finding", schema_for!(plan::PreflightFinding)),
    ("plan_run", schema_for!(crate::commands::PlanRun<'_>)),
    ("plan_summary", schema_for!(plan::PlanSummary)),
    (
      "wharf_manifest",
      schema_for!(crate::commands::up::WharfManifest),
    ),
    ("up_preview", schema_for!(crate::commands::up::UpPreview)),
    ("up_run", schema_for!(crate::commands::up::UpRun)),
    ("up_init", schema_for!(crate::commands::up::UpInitResult)),
    ("run", schema_for!(plan::Run)),
    ("status", schema_for!(view::Status)),
    ("summary", schema_for!(view::SummaryView)),
    ("brief", schema_for!(knowledge::BriefView)),
    ("global_note", schema_for!(knowledge::GlobalNoteView)),
    ("kb_incident", schema_for!(knowledge::IncidentView)),
    ("kb_decision", schema_for!(knowledge::DecisionView)),
    ("kb_handoff", schema_for!(knowledge::HandoffView)),
    ("kb_error_hint", schema_for!(knowledge::ErrorHintView)),
    ("recipe", schema_for!(recipe::RecipeView)),
    ("recipe_summary", schema_for!(recipe::RecipeSummary)),
    ("recipe_export", schema_for!(recipe::RecipeExportView)),
    (
      "public_service",
      schema_for!(public_service::PublicServiceView),
    ),
    (
      "public_service_summary",
      schema_for!(public_service::PublicServiceSummary),
    ),
    (
      "public_service_binding",
      schema_for!(public_service::PublicServiceBindingView),
    ),
    (
      "public_service_bind_result",
      schema_for!(public_service::BindPublicServiceResult),
    ),
    (
      "public_service_usage",
      schema_for!(public_service::PublicServiceUsageReport),
    ),
    ("file_entry", schema_for!(wharf_api_types::agent::FileEntry)),
    (
      "file_tail",
      schema_for!(wharf_api_types::agent::FileTailResult),
    ),
    (
      "file_grep",
      schema_for!(wharf_api_types::agent::FileGrepResult),
    ),
    ("file_rm", schema_for!(wharf_api_types::agent::FileRmResult)),
    ("file_mv", schema_for!(wharf_api_types::agent::FileMvResult)),
    (
      "file_mkdir",
      schema_for!(wharf_api_types::agent::FileMkdirResult),
    ),
    ("wait", schema_for!(crate::wait::WaitOutput)),
    ("error", schema_for!(ApiError)),
    (
      "adopt-mount",
      schema_for!(wharf_api_types::adopt_data::AdoptMountSpec),
    ),
    (
      "data-manifest-request",
      schema_for!(wharf_api_types::data_sync::ManifestRequest),
    ),
    (
      "data-manifest",
      schema_for!(wharf_api_types::data_sync::DataManifestResult),
    ),
    (
      "data-pull-request",
      schema_for!(wharf_api_types::data_sync::PullRequest),
    ),
    (
      "data-push-options",
      schema_for!(wharf_api_types::data_sync::PushOptions),
    ),
    (
      "data-push-plan",
      schema_for!(wharf_api_types::data_sync::DataPushPlan),
    ),
    (
      "data-pull-summary",
      schema_for!(wharf_api_types::data_sync::DataSyncSummary),
    ),
    (
      "data-push-summary",
      schema_for!(wharf_api_types::data_sync::DataSyncSummary),
    ),
    (
      "bundle-export-request",
      schema_for!(wharf_api_types::bundle::ExportBundleRequest),
    ),
    (
      "bundle-export-summary",
      schema_for!(wharf_api_types::bundle::BundleExportSummary),
    ),
    (
      "bundle-export-response",
      schema_for!(wharf_api_types::bundle::ExportBundleResponse),
    ),
    (
      "bundle-import-request",
      schema_for!(wharf_api_types::bundle::ImportBundleRequest),
    ),
    (
      "bundle-import-preview",
      schema_for!(wharf_api_types::bundle::BundleImportPreview),
    ),
    (
      "bundle-import-response",
      schema_for!(wharf_api_types::bundle::BundleImportResponse),
    ),
    (
      "import-preview",
      schema_for!(wharf_api_types::view::ImportPreview),
    ),
    (
      "service-import-preview",
      schema_for!(view::ServiceImportPreview),
    ),
    (
      "import-request",
      schema_for!(wharf_api_types::view::ImportRequest),
    ),
    (
      "extracted-secret",
      schema_for!(wharf_api_types::view::ExtractedSecretItem),
    ),
    ("server_view", schema_for!(view::ServerView)),
    ("server_disk", schema_for!(view::DiskView)),
    ("service_render", schema_for!(view::ServiceRenderView)),
    ("crash-guard", schema_for!(view::CrashGuardView)),
    ("service-repair", schema_for!(view::RepairView)),
    (
      "service_compose_export",
      schema_for!(view::ServiceComposeExport),
    ),
    ("var", schema_for!(spec::VarView)),
    ("service_exec", schema_for!(view::ServiceExecResponse)),
    ("host_exec", schema_for!(view::HostExecResponse)),
    ("exec_stream_event", schema_for!(view::ExecStreamEvent)),
    ("service_view", schema_for!(view::ServiceView)),
    (
      "limits-suggest",
      schema_for!(Vec<wharf_api_types::resources::LimitSuggestion>),
    ),
    ("service_action", schema_for!(plan::ServiceAction)),
    (
      "action_list",
      schema_for!(
        Vec<wharf_api_types::service_actions::ActionListItem>
      ),
    ),
    ("gateway_view", schema_for!(view::GatewayView)),
    ("route_view", schema_for!(view::RouteView)),
    (
      "route_explain",
      schema_for!(wharf_api_types::route_explain::RouteExplainView),
    ),
    ("ip_ban", schema_for!(view::IpBanView)),
    ("ip_ban_created", schema_for!(view::IpBanCreateResult)),
    ("allow_lease", schema_for!(view::AllowLeaseView)),
    ("allow_me_result", schema_for!(view::AllowMeResult)),
    ("ip_acl_sync", schema_for!(view::IpAclSyncResult)),
    ("share_view", schema_for!(view::ShareView)),
    ("gate_key", schema_for!(view::GateKeyView)),
    ("gate_pass", schema_for!(view::GatePassView)),
    ("gate_pass_created", schema_for!(view::GatePassCreated)),
    ("doctor", schema_for!(view::DoctorReport)),
    ("verify", schema_for!(wharf_api_types::verify::VerifyReport)),
    (
      "verify_request",
      schema_for!(wharf_api_types::verify::VerifyRequest),
    ),
    ("network", schema_for!(view::NetworkView)),
    ("data", schema_for!(view::DataView)),
    ("data_cleanup", schema_for!(view::DataCleanupView)),
    ("data_cleanup_result", schema_for!(view::DataCleanupResult)),
    ("data_cleanup_policy", schema_for!(view::DataCleanupPolicy)),
    ("exposure", schema_for!(view::ExposureView)),
    ("alerts", schema_for!(view::AlertsView)),
    ("alert_history", schema_for!(view::AlertHistoryView)),
    ("alert_test", schema_for!(view::AlertTestResult)),
    ("notify_channel", schema_for!(view::NotifyChannelView)),
    ("notify_target", schema_for!(view::NotifyTargetView)),
    ("notify_test", schema_for!(view::NotifyTestResult)),
    ("webhook_test", schema_for!(view::WebhookTestResult)),
    ("events", schema_for!(view::EventListResponse)),
    ("event_webhook", schema_for!(view::EventWebhookView)),
    ("task", schema_for!(view::TaskView)),
    ("task_put", schema_for!(view::TaskPutResult)),
    ("task_run", schema_for!(view::TaskRunView)),
    ("apply_response", schema_for!(plan::ApplyResponse)),
    ("backup_move_preview", schema_for!(view::BackupMovePreview)),
    ("backup_move_abort", schema_for!(view::BackupMoveAbort)),
    (
      "core_backup_verify",
      schema_for!(view::CoreBackupVerifyView),
    ),
    (
      "core_backup_export",
      schema_for!(view::CoreBackupExportResult),
    ),
    ("backup", schema_for!(view::BackupsView)),
    ("backup_ls", schema_for!(backup::BackupLsView)),
    ("backup_extract", schema_for!(backup::BackupExtractResult)),
    ("backup_diff", schema_for!(backup::BackupDiffView)),
    ("backup_keep", schema_for!(backup::BackupKeepResult)),
    ("backup_policy", schema_for!(backup::BackupPolicy)),
    ("backup_unlock", schema_for!(view::BackupUnlockResult)),
    ("core_move_plan", schema_for!(view::CoreMovePlan)),
    ("core_move_status", schema_for!(view::CoreMoveStatus)),
    ("core_safe_mode", schema_for!(view::CoreSafeModeView)),
    ("deployment", schema_for!(view::DeploymentView)),
    ("edge", schema_for!(view::EdgeAppView)),
    ("edge_quota", schema_for!(view::EdgeQuotaView)),
    ("account", schema_for!(view::AccountView)),
    (
      "cloud_permissions",
      schema_for!(wharf_api_types::cloud::CloudPermissions),
    ),
    ("cloud_check", schema_for!(crate::commands::CloudCheck)),
    (
      "aliyun_connect_command",
      schema_for!(crate::commands::AliyunConnectCommand),
    ),
    (
      "cloud_connected",
      schema_for!(crate::commands::CloudConnected),
    ),
    (
      "cloud_shell_command",
      schema_for!(crate::commands::CloudShellCommand),
    ),
    (
      "cloud_connect_command",
      schema_for!(crate::commands::CloudConnectCommand),
    ),
    (
      "cloud_inventory",
      schema_for!(wharf_api_types::cloud::CloudInventory),
    ),
    (
      "cloud_options",
      schema_for!(wharf_api_types::cloud::CloudOptions),
    ),
    ("secret", schema_for!(view::SecretView)),
    ("secret_import", schema_for!(view::SecretImportResponse)),
    ("service_env", schema_for!(crate::env_sync::EnvList)),
    (
      "service_env_sync",
      schema_for!(crate::env_sync::SyncResponse),
    ),
    (
      "service_link",
      schema_for!(crate::commands::service_link::ServiceLinkEntry),
    ),
    ("config", schema_for!(view::ConfigItemView)),
    ("service_defaults", schema_for!(spec::ServiceDefaults)),
    ("ref_report", schema_for!(view::RefReport)),
    ("tree", schema_for!(view::TreeView)),
    ("search", schema_for!(view::SearchResponse)),
    ("lint", schema_for!(view::LintReport)),
    ("waste", schema_for!(wharf_api_types::waste::WasteReport)),
    ("task_artifacts", schema_for!(view::TaskArtifactsView)),
    (
      "missing_ref",
      schema_for!(wharf_api_types::error::MissingRef),
    ),
    ("token", schema_for!(view::TokenView)),
    ("token_rotate", schema_for!(view::RotatedToken)),
    ("token_explain", schema_for!(view::TokenExplain)),
    ("report", schema_for!(wharf_api_types::report::ReportView)),
    ("top", schema_for!(wharf_api_types::resources::UsageRow)),
    (
      "service_limits",
      schema_for!(crate::runtime_options::LimitView<'_>),
    ),
    (
      "access_logs",
      schema_for!(wharf_api_types::access_logs::AccessLogsResult),
    ),
    (
      "net_probe",
      schema_for!(wharf_api_types::net_probe::NetProbeReport),
    ),
    ("cert", schema_for!(view::CertStatus)),
    ("cert_board", schema_for!(view::CertBoardView)),
    ("origin_cert", schema_for!(view::OriginCertResponse)),
    (
      "dns_check",
      schema_for!(wharf_api_types::external::DnsCheck),
    ),
    ("dns_record", schema_for!(spec::ManagedDnsSpec)),
    ("dns_record_view", schema_for!(view::DnsRecordView)),
    (
      "dns_discover",
      schema_for!(wharf_api_types::external::DnsDiscoverResponse),
    ),
    (
      "external",
      schema_for!(wharf_api_types::external::ExternalStatus),
    ),
    ("audit", schema_for!(view::AuditEntry)),
    ("core_snapshots", schema_for!(view::CoreSnapshotsView)),
    ("core_key", schema_for!(view::CoreKeyView)),
    ("core_rekey_status", schema_for!(view::CoreRekeyStatusView)),
    ("core_rekey_result", schema_for!(view::CoreRekeyResult)),
    ("core_rekey_purge", schema_for!(view::CoreRekeyPurgeResult)),
    ("core_status", schema_for!(view::CoreStatusView)),
    ("schedule", schema_for!(view::ScheduleView)),
    ("oidc", schema_for!(view::OidcView)),
    ("oidc_client", schema_for!(view::OidcClientView)),
    ("oidc_logs", schema_for!(Vec<view::OidcLogEntry>)),
    ("oidc_rotate", schema_for!(view::OidcRotateResult)),
    ("oidc_revoke", schema_for!(view::OidcRevokeResult)),
    ("sso_refresh", schema_for!(view::SsoRefreshResult)),
    ("sso_test_all", schema_for!(view::SsoTestAllResult)),
    ("sso_keys", schema_for!(view::SsoKeysStatusView)),
    ("sso_rotate_keys", schema_for!(view::SsoRotateKeysResult)),
    ("passkeys", schema_for!(Vec<view::PasskeyView>)),
    ("passkey_delete", schema_for!(view::PasskeyDeleteResult)),
    ("timeline", schema_for!(view::Timeline)),
    ("pull_code", schema_for!(crate::deploy::PullCodeResult)),
    ("deploy_hook", schema_for!(view::DeployHookView)),
    (
      "capacity",
      schema_for!(wharf_api_types::host_ops::CapacityView),
    ),
    (
      "placement",
      schema_for!(wharf_api_types::host_ops::PlacementRecommendation),
    ),
    (
      "server_ports",
      schema_for!(wharf_api_types::host_ops::ServerPortsView),
    ),
    (
      "server_images",
      schema_for!(wharf_api_types::host_ops::ServerImagesView),
    ),
    (
      "image_remove",
      schema_for!(wharf_api_types::host_ops::ImageRemoveResult),
    ),
    (
      "prune_preview",
      schema_for!(wharf_api_types::host_ops::PrunePreview),
    ),
    (
      "host_unit_action",
      schema_for!(wharf_api_types::host_ops::HostUnitActionResult),
    ),
    (
      "service_session",
      schema_for!(wharf_api_types::agent::ServiceSession),
    ),
    (
      "shell_session_list",
      schema_for!(wharf_api_types::session::ListResult),
    ),
    (
      "server_shell_sessions",
      schema_for!(Vec<wharf_api_types::session::SessionInfo>),
    ),
    (
      "egress_log",
      schema_for!(wharf_api_types::agent::EgressLogResult),
    ),
    (
      "service_inspect",
      schema_for!(wharf_api_types::agent::ServiceInspectResult),
    ),
    (
      "service_env_live",
      schema_for!(wharf_api_types::agent::ServiceEnvLiveResult),
    ),
    ("service_debug", schema_for!(view::ServiceDebugResponse)),
    ("registry", schema_for!(view::RegistryCredView)),
    (
      "route_top",
      schema_for!(wharf_api_types::resources::RouteTopView),
    ),
    ("uptime", schema_for!(view::UptimeView)),
    ("uptime_noisy", schema_for!(view::UptimeNoisyView)),
    (
      "armed_apply",
      schema_for!(wharf_api_types::exec_guard::ArmedApplyView),
    ),
    (
      "undo_status",
      schema_for!(wharf_api_types::exec_guard::UndoStatusView),
    ),
    (
      "undo_list",
      schema_for!(Vec<wharf_api_types::exec_guard::UndoStatusView>),
    ),
    (
      "config_diff",
      schema_for!(wharf_api_types::diff::ConfigDiffView),
    ),
    (
      "service_file_diff",
      schema_for!(wharf_api_types::diff::ServiceFileDiffView),
    ),
    (
      "lock_queue",
      schema_for!(wharf_api_types::exec_guard::LockQueueView),
    ),
    (
      "upgrade_preflight",
      schema_for!(wharf_api_types::exec_guard::UpgradePreflightView),
    ),
    (
      "core_rollback_preview",
      schema_for!(wharf_api_types::exec_guard::CoreRollbackPreview),
    ),
    (
      "core_rollback_result",
      schema_for!(wharf_api_types::exec_guard::CoreRollbackResult),
    ),
  ])
}

fn paths(root: &Value) -> Vec<Value> {
  fn walk<'a>(
    root: &'a Value,
    node: &'a Value,
    path: &str,
    active: &mut Vec<&'a str>,
    rows: &mut BTreeMap<String, Value>,
  ) {
    if let Some(reference) = node["$ref"].as_str()
      && let Some(target) =
        reference.strip_prefix('#').and_then(|r| root.pointer(r))
      && !active.contains(&reference)
    {
      active.push(reference);
      walk(root, target, path, active, rows);
      active.pop();
    }
    let types: Vec<_> = match &node["type"] {
      Value::String(ty) => vec![ty.as_str()],
      Value::Array(types) => {
        types.iter().filter_map(Value::as_str).collect()
      }
      _ => Vec::new(),
    };
    if !path.is_empty() && !types.is_empty() {
      let row = rows.entry(path.to_string()).or_insert_with(|| json!({
        "path": path, "type": "", "nullable": false, "description": null,
      }));
      let ty = types
        .iter()
        .copied()
        .filter(|ty| *ty != "null")
        .collect::<Vec<_>>()
        .join(" | ");
      if !ty.is_empty() {
        row["type"] = json!(ty);
      }
      if types.contains(&"null") {
        row["nullable"] = json!(true);
      }
      if node["description"].is_string() {
        row["description"] = node["description"].clone();
      }
    }
    if let Some(properties) = node["properties"].as_object() {
      for (key, schema) in properties {
        let path = if path.is_empty() {
          key.clone()
        } else {
          format!("{path}.{key}")
        };
        walk(root, schema, &path, active, rows);
      }
    }
    if let Some(items) = node.get("items") {
      walk(root, items, &format!("{path}[]"), active, rows);
    }
    if let Some(additional) = node.get("additionalProperties") {
      walk(root, additional, &format!("{path}.*"), active, rows);
    }
    for key in ["anyOf", "oneOf"] {
      if let Some(variants) = node[key].as_array() {
        for variant in variants {
          walk(root, variant, path, active, rows);
        }
      }
    }
  }

  let mut rows = BTreeMap::new();
  walk(root, root, "", &mut Vec::new(), &mut rows);
  rows.into_values().collect()
}

fn command_output_schema(
  command: &Value,
  mut schema: Value,
) -> Value {
  if !matches!(
    command.as_str(),
    Some(
      "wharf plan list"
        | "wharf run list"
        | "wharf server list"
        | "wharf service list"
        | "wharf service files"
        | "wharf service files ls"
        | "wharf service link"
        | "wharf service link list"
        | "wharf service history"
        | "wharf service sessions"
        | "wharf gateway list"
        | "wharf route list"
        | "wharf ops account list"
        | "wharf ops alert history"
        | "wharf ops notify list"
        | "wharf ops task ls"
        | "wharf ops task logs"
        | "wharf ops task files"
        | "wharf ops task files ls"
        | "wharf ops token list"
        | "wharf network edge list"
        | "wharf network edge quota"
        | "wharf network external list"
        | "wharf config"
        | "wharf config list"
        | "wharf config var list"
        | "wharf secret list"
        | "wharf secret unused"
        | "wharf inspect audit"
        | "wharf inspect events webhook list"
        | "wharf inspect top"
        | "wharf kb incident list"
        | "wharf kb decision list"
        | "wharf kb handoff list"
        | "wharf kb hint list"
        | "wharf pubsvc list"
        | "wharf pubsvc bindings"
        | "wharf server recommend"
        | "wharf recipe list"
    )
  ) {
    return schema;
  }
  let mut array = json!({"type": "array"});
  if let Some(item) = schema.as_object_mut() {
    for key in ["$schema", "$defs"] {
      if let Some(value) = item.remove(key) {
        array[key] = value;
      }
    }
  }
  array["items"] = schema;
  array
}

pub fn run(
  resource: &[String],
  command_query: bool,
  flat: bool,
  j: bool,
) -> CliResult<()> {
  let all = entries();
  let schema = match resource {
    [] => {
      print::json(&all);
      return Ok(());
    }
    [name] if !command_query && name == "web" => {
      wharf_api_types::web_schema::web_schema()
    }
    [name] if !command_query && all.contains_key(name.as_str()) => {
      serde_json::to_value(&all[name.as_str()])
        .map_err(anyhow::Error::from)?
    }
    _ => {
      let mut description = crate::describe::lookup(resource)
        .ok_or_else(|| {
          let name = resource.join(" ");
          if resource.len() == 1 && !command_query {
            ApiError::invalid(format!(
              "没有 {name}，可选：{}、web",
              all.keys().copied().collect::<Vec<_>>().join("、")
            ))
          } else {
            ApiError::invalid(format!("没有命令 wharf {name}"))
          }
        })?;
      let schema = description["returns"]
        .as_str()
        .and_then(|name| all.get(name))
        .map(serde_json::to_value)
        .transpose()
        .map_err(anyhow::Error::from)?
        .map(|schema| {
          command_output_schema(&description["command"], schema)
        });
      if !flat {
        description["schema"] = schema.unwrap_or(Value::Null);
        print::json(&description);
        return Ok(());
      }
      schema.ok_or_else(|| {
          let command = description["command"].as_str().unwrap_or_default();
          ApiError::invalid(format!(
            "{command} 没有已登记的默认返回类型，去掉 --paths 可查看命令说明"
          ))
        })?
    }
  };
  if flat {
    out(j, &paths(&schema), |paths| {
      for row in paths {
        println!(
          "{}  {}  {}",
          row["path"].as_str().unwrap_or_default(),
          row["type"].as_str().unwrap_or_default(),
          row["description"].as_str().unwrap_or_default()
        );
      }
    });
  } else {
    print::json(&schema);
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  #[test]
  fn service_view_schema_paths() {
    let all = super::entries();
    let schema = serde_json::to_value(&all["service_view"]).unwrap();
    let paths = super::paths(&schema);
    assert!(paths.iter().any(|row| row["path"] == "status.actual"));
    let cleanup = serde_json::to_value(&all["data_cleanup"]).unwrap();
    assert!(
      super::paths(&cleanup)
        .iter()
        .any(|row| row["path"] == "items[].id")
    );
    let commands = crate::describe::commands(&[]);
    for entry in commands["commands"].as_array().unwrap() {
      if let Some(schema) = entry["returns"].as_str() {
        assert!(all.contains_key(schema));
      }
    }
    assert!(all.contains_key("brief"));
    assert!(all.contains_key("global_note"));
    assert!(all.contains_key("plan_note"));
    assert!(all.contains_key("plan_impact_scope"));
    assert!(all.contains_key("kb_incident"));
    assert!(all.contains_key("kb_decision"));
    assert!(all.contains_key("kb_handoff"));
    assert!(all.contains_key("kb_error_hint"));
    assert!(all.contains_key("public_service"));
    assert!(all.contains_key("public_service_summary"));
    assert!(all.contains_key("public_service_binding"));
    assert!(all.contains_key("public_service_bind_result"));
    assert!(all.contains_key("public_service_usage"));
    let plan_schema = serde_json::to_value(&all["plan"]).unwrap();
    assert!(
      super::paths(&plan_schema)
        .iter()
        .any(|row| row["path"] == "notes[].address")
    );
    assert!(
      super::paths(&plan_schema)
        .iter()
        .any(|row| row["path"] == "preflight[].level")
    );
    let brief_schema = serde_json::to_value(&all["brief"]).unwrap();
    assert!(
      super::paths(&brief_schema)
        .iter()
        .any(|row| row["path"] == "handoffs[].summary")
    );
    let waste_schema = serde_json::to_value(&all["waste"]).unwrap();
    let waste_paths = super::paths(&waste_schema);
    for expected in [
      "items[].command",
      "items[].evidence",
      "insufficient[].reason",
      "source_errors[].message",
    ] {
      assert!(
        waste_paths.iter().any(|row| row["path"] == expected),
        "缺少 waste schema 路径：{expected}"
      );
    }
  }

  #[test]
  fn cleanup_web_schema_matches_serialized_fields() {
    let web = wharf_api_types::web_schema::web_schema();
    for (name, fields) in [
      (
        "DataCleanupExecRequest",
        &[
          "all",
          "confirm",
          "expired_only",
          "ids",
          "include_unlabeled",
          "kind",
          "server",
          "service",
        ][..],
      ),
      ("DataCleanupPolicy", &["auto_expire", "keep_days"][..]),
      ("DataCleanupItem", &["blocked", "expired"][..]),
      ("DataCleanupActionResult", &["freed_bytes"][..]),
    ] {
      let schema = &web["$defs"][name];
      for field in fields {
        assert!(
          schema["properties"][*field].is_object(),
          "{name}.{field}"
        );
        assert!(
          schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|required| required == *field),
          "{name}.{field}"
        );
      }
    }
    assert!(
      serde_json::from_value::<
        wharf_api_types::view::DataCleanupExecRequest,
      >(serde_json::json!({}))
      .is_ok()
    );
  }
}
