//! HTTP API。错误统一为 `{ code, message, hint, suggest }`。

use std::{
  collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration,
};

mod link;

use axum::{
  Extension, Json, Router,
  extract::{ConnectInfo, Path, Query, RawQuery, State},
  http::{HeaderMap, StatusCode},
  response::{IntoResponse, Response},
  routing::{get, post, put},
};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  plan::{ApplyRequest, ApplyResponse, Plan, PlanRequest, Run},
  spec::Fleet,
  validate_name,
  view::{
    AccountView, DataView, DeploymentView, GatewayView, JoinInfo,
    JoinRequest, JoinResponse, Perm, RotateSecretResponse, RouteView,
    SecretView, ServerView, ServiceView, Status,
  },
};

use crate::secret_policy::{
  is_managed_secret as managed_secret, refuse_managed,
  system_label as system_secret,
};
use crate::{
  apply,
  auth::{self, Auth},
  db::{self, json_err, now_ms, sql_err, to_time},
  hub, planner, snapshot,
  state::AppState,
  views,
  world::{KIND_SERVER, gateway_project, server_not_found},
};

#[derive(Debug)]
pub struct AppError(pub ApiError);

impl From<ApiError> for AppError {
  fn from(e: ApiError) -> Self {
    Self(e)
  }
}

impl IntoResponse for AppError {
  fn into_response(self) -> Response {
    let status = StatusCode::from_u16(self.0.code.http_status())
      .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let error = crate::error_hints::enrich(
      crate::log_redact::redact_error(self.0),
    );
    (status, Json(error)).into_response()
  }
}

pub(crate) type ApiResult<T> = Result<Json<T>, AppError>;

pub fn router(state: Arc<AppState>) -> Router {
  Router::new()
    .route("/gate/key", get(crate::gate::check_key))
    .route("/gate/revocations", get(crate::gate::revocations::list))
    .route(
      "/api/routes/{hostname}/sso/test",
      post(crate::scope_filter::test_route_sso),
    )
    .route(
      "/api/routes/{hostname}/sso/refresh",
      post(crate::sso_login::ops::refresh_host),
    )
    .route("/api/sso/test-all", post(crate::sso_login::ops::test_all))
    .route(
      "/api/routes/{hostname}/cert",
      get(crate::cert_status::status),
    )
    .route(
      "/api/routes/{hostname}/cert/retry",
      post(crate::cert_status::retry),
    )
    .route("/api/certs", get(crate::cert_board::list))
    .route(
      "/api/routes/{hostname}/failover",
      get(crate::failover::status_api)
        .post(crate::failover::manual_api),
    )
    .route("/api/sso/accounts", get(crate::app_accounts::list))
    .route(
      "/api/sso/accounts/{name}",
      get(crate::app_accounts::show)
        .put(crate::app_accounts::set)
        .delete(crate::app_accounts::remove),
    )
    .route(
      "/api/sso/accounts/{name}/password",
      post(crate::app_accounts::reveal),
    )
    .route(
      "/api/sso/accounts/{name}/domains/{host}",
      put(crate::app_accounts::link)
        .delete(crate::app_accounts::unlink),
    )
    .route("/api/gate/keys", get(crate::gate::list_keys))
    .route(
      "/api/gate/keys/{name}",
      axum::routing::put(crate::gate::put_key)
        .delete(crate::gate::remove_key),
    )
    .route(
      "/api/gate/passes",
      get(crate::gate::passes::list_passes)
        .post(crate::gate::passes::create_pass),
    )
    .route(
      "/api/gate/passes/{id}",
      axum::routing::delete(crate::gate::passes::remove_pass),
    )
    .route(
      "/.well-known/openid-configuration",
      get(crate::oidc::discovery),
    )
    .route("/oidc/jwks", get(crate::oidc::jwks))
    .route("/oidc/authorize", get(crate::oidc::authorize))
    .route("/oidc/token", post(crate::oidc::token))
    .route(
      "/oidc/userinfo",
      get(crate::oidc::userinfo).post(crate::oidc::userinfo),
    )
    .route("/oidc/logout", get(crate::oidc::logout))
    .route("/api/oidc", get(crate::oidc::show))
    .route("/api/oidc/logs", get(crate::oidc::ops::list_logs))
    .route(
      "/api/oidc/settings",
      axum::routing::put(crate::oidc::settings),
    )
    .route("/api/oidc/clients", post(crate::oidc::standalone::create))
    .route(
      "/api/oidc/clients/{host}",
      axum::routing::put(crate::oidc::standalone::update)
        .delete(crate::oidc::standalone::remove),
    )
    .route(
      "/api/oidc/clients/{host}/secret",
      get(crate::oidc::secret),
    )
    .route(
      "/api/oidc/clients/{host}/rotate",
      post(crate::oidc::ops::rotate_secret),
    )
    .route(
      "/api/oidc/clients/{host}/revoke",
      post(crate::oidc::ops::revoke_client),
    )
    .route(
      "/api/sso/users",
      get(crate::sso_users::list).post(crate::sso_users::create),
    )
    .route(
      "/api/sso/users/{username}",
      axum::routing::put(crate::sso_users::update)
        .delete(crate::sso_users::remove),
    )
    .route(
      "/api/sso/users/{username}/revoke",
      post(crate::sso_users::revoke),
    )
    .route(
      "/api/sso/users/{username}/totp/begin",
      post(crate::sso_users::totp_begin),
    )
    .route(
      "/api/sso/users/{username}/totp/enable",
      post(crate::sso_users::totp_enable),
    )
    .route(
      "/api/sso/users/{username}/totp",
      axum::routing::delete(crate::sso_users::totp_disable),
    )
    .route("/gate/login", get(crate::gate::login))
    .route(
      "/gate/auth",
      get(crate::sso_users::auth_get)
        .post(crate::sso_users::auth_post),
    )
    .route("/gate/auth/logout", post(crate::sso_users::auth_logout))
    .route(
      "/gate/step-up",
      get(crate::gate::step_up::get).post(crate::gate::step_up::post),
    )
    .route("/gate/refresh", axum::routing::any(crate::gate::refresh))
    .route("/gate/site/login", get(crate::gate::site_login))
    .route(
      "/gate/site/gate",
      get(crate::gate::site_gate).post(crate::gate::site_gate_post),
    )
    .route("/gate/site/logout", get(crate::gate::site_logout))
    .route(
      "/gate/site/{*path}",
      get(|| async { StatusCode::NOT_FOUND }),
    )
    .route("/healthz", get(|| async { "ok" }))
    .route(
      "/ping/{token}",
      get(crate::ping::ok).post(crate::ping::ok),
    )
    .route(
      "/ping/{token}/fail",
      get(crate::ping::fail).post(crate::ping::fail),
    )
    .route(
      "/ping/{token}/start",
      get(crate::ping::start).post(crate::ping::start),
    )
    .route("/notify/{token}", post(crate::notify_keys::send))
    .route(
      "/hook/{token}",
      get(crate::tasks::hook).post(crate::tasks::hook),
    )
    .route(
      "/deploy-hook/{token}",
      post(crate::deploy_hook::trigger).layer(
        axum::extract::DefaultBodyLimit::max(
          crate::deploy_hook::MAX_BODY,
        ),
      ),
    )
    .route("/agent/ws", get(hub::agent_ws))
    .route(
      wharf_api_types::tunnel::TUNNEL_PATH,
      get(crate::cli_tunnel::open),
    )
    .route("/agent/join", post(agent_join))
    .route("/agent/acme-dns/update", post(crate::acme_dns::update))
    .route("/join.sh", get(crate::join::script))
    .route("/cli.sh", get(crate::cli_dist::script))
    .route("/cli/bin/{platform}", get(crate::cli_dist::public_bin))
    .route("/skill.md", get(crate::cli_dist::skill))
    .route("/api/core/addresses", get(crate::join::addresses))
    .route("/api/core/safe-mode", get(crate::state::safe_mode))
    .route("/api/core/status", get(crate::core_status::show))
    .route("/api/core/resume", post(crate::state::resume))
    .route(
      "/api/core/move/plan",
      get(crate::core_move::plan)
        .layer(axum::Extension(crate::auth::SkipAuthActivity)),
    )
    .route("/api/core/move/status", get(crate::core_move::status))
    .route("/api/core/move/freeze", post(crate::core_move::freeze))
    .route(
      "/api/core/move/unfreeze",
      post(crate::core_move::unfreeze),
    )
    .route(
      "/api/core/move/export",
      post(crate::core_move::export_bundle),
    )
    .route("/api/core/move/stage", post(crate::core_move::stage))
    .route("/api/core/move/session", post(crate::core_move::session))
    .route("/api/core/move/cutover", post(crate::core_move::cutover))
    .route("/api/core/move/commit", post(crate::core_move::commit))
    .route("/api/core/move/finish", post(crate::core_move::finish))
    .route(
      "/api/core/move/rollback",
      post(crate::core_move::rollback),
    )
    .route(
      "/api/core/snapshots",
      get(crate::db_snapshot::list_api)
        .post(crate::db_snapshot::create_api),
    )
    .route(
      "/api/core/snapshots/{id}",
      axum::routing::delete(crate::db_snapshot::delete_api),
    )
    .route("/api/session", get(crate::login::show))
    .route("/api/setup", post(crate::login::setup))
    .route("/api/login", post(crate::login::login))
    .route("/api/logout", post(crate::login::logout))
    .route("/api/sessions", get(crate::sessions::list))
    .route(
      "/api/sessions/{id}",
      axum::routing::delete(crate::sessions::revoke),
    )
    .route(
      "/api/sessions/revoke-others",
      post(crate::sessions::revoke_others),
    )
    .route("/api/totp", get(crate::totp::show))
    .route("/api/totp/begin", post(crate::totp::begin))
    .route("/api/totp/enable", post(crate::totp::enable))
    .route("/api/totp/disable", post(crate::totp::disable))
    .route("/api/totp/recovery", post(crate::totp::recovery))
    .route(
      "/agent/uploads/{sha256}",
      get(crate::uploads::download)
        .head(crate::uploads::agent_head)
        .put(crate::uploads::agent_put)
        .layer(axum::extract::DefaultBodyLimit::max(
          crate::uploads::MAX_UPLOAD,
        )),
    )
    .route(
      "/api/uploads/{sha256}",
      get(crate::uploads::show).put(crate::uploads::put).layer(
        axum::extract::DefaultBodyLimit::max(
          crate::uploads::MAX_UPLOAD,
        ),
      ),
    )
    .route("/api/status", get(status))
    .route("/api/summary", get(crate::summary::get))
    .route("/api/brief", get(crate::brief::show))
    .route("/api/device-auth/start", post(crate::device_auth::start))
    .route("/api/device-auth/poll", post(crate::device_auth::poll))
    .route(
      "/device-auth",
      get(crate::device_auth::page_get)
        .post(crate::device_auth::page_post),
    )
    .route("/device-auth/login", post(crate::device_auth::page_login))
    .route("/api/sso/keys", get(crate::sso_keys::status))
    .route("/api/sso/rotate-keys", post(crate::sso_keys::rotate))
    .route(
      "/api/note",
      get(crate::notes::global_get).put(crate::notes::global_put),
    )
    .route(
      "/api/kb/incidents",
      get(crate::knowledge::incidents::list)
        .post(crate::knowledge::incidents::create),
    )
    .route(
      "/api/kb/incidents/{id}",
      get(crate::knowledge::incidents::get)
        .put(crate::knowledge::incidents::update)
        .delete(crate::knowledge::incidents::delete),
    )
    .route(
      "/api/kb/decisions",
      get(crate::knowledge::decisions::list)
        .post(crate::knowledge::decisions::create),
    )
    .route(
      "/api/kb/decisions/{id}",
      get(crate::knowledge::decisions::get)
        .put(crate::knowledge::decisions::update)
        .delete(crate::knowledge::decisions::delete),
    )
    .route(
      "/api/kb/handoffs",
      get(crate::knowledge::handoffs::list)
        .post(crate::knowledge::handoffs::create),
    )
    .route(
      "/api/kb/handoffs/{id}",
      get(crate::knowledge::handoffs::get)
        .put(crate::knowledge::handoffs::update)
        .delete(crate::knowledge::handoffs::delete),
    )
    .route(
      "/api/kb/error-hints",
      get(crate::error_hints::list).post(crate::error_hints::create),
    )
    .route(
      "/api/kb/error-hints/{id}",
      get(crate::error_hints::get)
        .put(crate::error_hints::update)
        .delete(crate::error_hints::delete),
    )
    .route(
      "/api/recipes",
      get(crate::recipes::list).post(crate::recipes::create),
    )
    .route(
      "/api/recipes/from-service",
      post(crate::recipes::from_service),
    )
    .route(
      "/api/recipes/{name}",
      get(crate::recipes::show)
        .put(crate::recipes::update)
        .delete(crate::recipes::delete),
    )
    .route("/api/recipes/{name}/deploy", post(crate::recipes::deploy))
    .route(
      "/api/public-services",
      get(crate::public_services::list)
        .post(crate::public_services::create),
    )
    .route(
      "/api/public-services/bindings",
      get(crate::public_services::list_bindings),
    )
    .route(
      "/api/public-services/usage",
      get(crate::public_services::get_usage),
    )
    .route(
      "/api/public-services/{name}",
      get(crate::public_services::show)
        .put(crate::public_services::update)
        .delete(crate::public_services::delete),
    )
    .route(
      "/api/public-services/{name}/usage",
      get(crate::public_services::get_provider_usage),
    )
    .route(
      "/api/public-services/{name}/bind",
      post(crate::public_services::bind),
    )
    .route(
      "/api/public-services/{name}/unbind",
      post(crate::public_services::unbind),
    )
    .route("/api/home/favicon", get(crate::favicon::get))
    .route("/api/version", get(crate::agent_upgrade::version))
    .route("/api/version/check", post(crate::agent_upgrade::check))
    .route("/api/cli/bin/{platform}", get(crate::cli_dist::api_bin))
    .route("/api/network", get(crate::network::show))
    .route("/api/network/acl", get(crate::vendor_checks::acl))
    .route(
      "/api/routes/{host}/dns-check",
      get(crate::dns_check::show),
    )
    .route(
      "/api/external",
      get(crate::external_status::list)
        .post(crate::external_status::add),
    )
    .route(
      "/api/external/{name}",
      put(crate::external_status::set)
        .delete(crate::external_status::rm),
    )
    .route("/api/data", get(data_overview))
    .route(
      "/api/data/cleanup",
      get(crate::data_cleanup::overview)
        .post(crate::data_cleanup::execute_http),
    )
    .route(
      "/api/data/cleanup/policy",
      get(crate::data_cleanup::policy)
        .put(crate::data_cleanup::set_policy),
    )
    .route("/api/network/probe", post(crate::network::probe))
    .route("/api/upgrade", post(crate::agent_upgrade::upgrade_core))
    .route(
      "/api/upgrade/preflight",
      get(crate::upgrade_guard::preflight),
    )
    .route(
      "/api/upgrade/rollback",
      get(crate::upgrade_guard::rollback_preview)
        .post(crate::upgrade_guard::rollback),
    )
    .route(
      "/api/core-backup",
      get(crate::core_backup::show).post(crate::core_backup::enable),
    )
    .route(
      "/api/core-backup/verify-password",
      post(crate::core_backup::verify_password),
    )
    .route(
      "/api/core-backup/export",
      post(crate::core_export::export),
    )
    .route("/api/core-backup/move", post(crate::backup_move::core))
    .route("/api/core-backup/run", post(crate::core_backup::run_now))
    .route(
      "/api/core-backup/retention",
      put(crate::core_backup::set_retention),
    )
    .route(
      "/api/core-backup/unlock",
      post(crate::core_backup::unlock),
    )
    .route("/api/doctor", get(crate::doctor::doctor))
    .route("/api/metrics", get(crate::metrics::query))
    .route("/api/metrics/usage", get(crate::metrics::usage))
    .route("/api/metrics/top", get(crate::resource_top::usage))
    .route("/api/metrics/routes", get(crate::resource_top::routes))
    .route(
      "/api/metrics/limits-suggest",
      get(crate::resource_top::suggest_limits),
    )
    .route("/api/metrics/images", get(crate::resource_top::images))
    .route(
      "/api/metrics/prometheus",
      get(crate::prometheus::export)
        .layer(axum::Extension(crate::auth::SkipAuthActivity)),
    )
    .route("/api/capacity", get(crate::capacity::show))
    .route("/api/report", get(crate::report::show))
    .route("/api/schedule", get(crate::schedule::show))
    .route("/api/uptime", get(crate::uptime::show))
    .route(
      "/api/core-backup/recovery-key",
      post(crate::core_backup::recovery_key),
    )
    .route("/api/servers", get(list_servers).post(add_server))
    .route("/api/servers/recommend", get(crate::capacity::recommend))
    .route(
      "/api/servers/upgrade",
      post(crate::agent_upgrade::upgrade_outdated),
    )
    .route(
      "/api/servers/{name}",
      get(show_server)
        .delete(remove_server)
        .put(crate::server_lifecycle::rename),
    )
    .route(
      "/api/servers/{name}/upgrade",
      post(crate::agent_upgrade::upgrade_now),
    )
    .route("/api/servers/{name}/probe", post(crate::net_probe::probe))
    .route("/api/servers/{name}/prune", post(crate::prune::prune_now))
    .route(
      "/api/servers/{name}/prune/preview",
      get(crate::prune::preview),
    )
    .route(
      "/api/servers/{name}/images",
      get(crate::server_images::list),
    )
    .route(
      "/api/servers/{name}/images/rm",
      post(crate::server_images::remove),
    )
    .route(
      "/api/servers/{name}/ports",
      get(crate::server_ports::show),
    )
    .route("/api/servers/{name}/note", put(crate::notes::server))
    .route("/api/servers/{name}/disk", get(crate::disk::show))
    .route("/api/servers/{name}/exposure", get(crate::exposure::show))
    .route(
      "/api/servers/{name}/exposure/refresh",
      post(crate::exposure::refresh_now),
    )
    .route(
      "/api/servers/{name}/exposure/ack",
      post(crate::exposure::ack),
    )
    .route(
      "/api/servers/{name}/host-units",
      get(crate::host_units::list),
    )
    .route(
      "/api/servers/{name}/host-units/{unit}/watch",
      axum::routing::put(crate::host_units::set_watch),
    )
    .route(
      "/api/servers/{name}/host-units/{unit}/logs",
      get(crate::host_units::logs),
    )
    .route(
      "/api/servers/{name}/host-units/{unit}/action",
      post(crate::host_units::action),
    )
    .route(
      "/api/servers/{name}/disk/measure",
      post(crate::disk::measure_now),
    )
    .route(
      "/api/servers/{name}/baseline/check",
      post(crate::baseline::check_now),
    )
    .route("/api/servers/{name}/host", get(host_info))
    .route(
      "/api/servers/{name}/dirs",
      get(crate::host_dir::list).put(crate::host_dir::upload),
    )
    .route("/api/servers/{name}/pack", post(crate::host_dir::pack))
    .route("/api/updates/check", post(crate::updates::check_now))
    .route("/api/updates/auto", post(auto_update_now))
    .route(
      "/api/servers/{name}/apt",
      get(crate::apt::status)
        .post(crate::apt::upgrade)
        .put(crate::apt::upgrade_security),
    )
    .route(
      "/api/servers/{name}/traffic",
      get(crate::traffic::traffic),
    )
    .route(
      "/api/servers/{name}/sessions",
      get(crate::host_dir::sessions),
    )
    .route(
      "/api/servers/{name}/sessions/{session}",
      axum::routing::delete(crate::host_dir::kill_session)
        .put(crate::host_dir::rename_session),
    )
    .route("/api/servers/{name}/exec", post(crate::shell::exec))
    .route(
      "/api/servers/{name}/terminal",
      get(crate::terminal::open_host),
    )
    .route("/api/shell-log", get(crate::shell::list))
    .route(
      "/api/servers/{name}/unmanaged",
      get(crate::import_api::unmanaged),
    )
    .route(
      "/api/servers/{name}/unmanaged/ignore",
      post(crate::import_api::ignore),
    )
    .route(
      "/api/servers/{name}/unmanaged/remove",
      post(crate::import_api::remove),
    )
    .route("/api/import", post(crate::import_api::preview))
    .route(
      "/api/services/{name}/data/manifest",
      post(crate::data_sync_api::manifest),
    )
    .route(
      "/api/services/{name}/data/pull",
      post(crate::data_sync_api::pull),
    )
    .route(
      "/api/services/{name}/data/push",
      post(crate::data_sync_api::push)
        .layer(axum::extract::DefaultBodyLimit::disable()),
    )
    .route(
      "/api/convert/docker-run",
      post(crate::docker_run::convert),
    )
    .route("/api/vars", get(crate::variables::list))
    .route("/api/vars/{name}", get(crate::variables::get))
    .route("/api/services", get(list_services))
    .route("/api/actions", get(crate::service_actions::list))
    .route(
      "/api/services/{name}/actions",
      get(crate::service_actions::catalog),
    )
    .route(
      "/api/services/{name}/actions/{action}",
      post(crate::service_actions::call),
    )
    .route(
      "/api/services/{name}/actions/{action}/upload",
      post(crate::service_actions::upload)
        .layer(axum::extract::DefaultBodyLimit::disable()),
    )
    .route("/api/services/{name}", get(show_service))
    .route(
      "/api/services/{name}/exec",
      post(crate::service_exec::exec),
    )
    .route(
      "/api/services/{name}/debug",
      post(crate::service_debug::debug),
    )
    .route(
      "/api/services/{name}/inspect",
      get(crate::service_inspect::inspect),
    )
    .route(
      "/api/services/{name}/env/live",
      get(crate::service_inspect::env_live),
    )
    .route(
      "/api/services/{name}/render",
      get(crate::service_render::get),
    )
    .route(
      "/api/services/{name}/repair",
      get(crate::crash_guard::repair::get)
        .post(crate::crash_guard::repair::act),
    )
    .route(
      "/api/services/{name}/crash-guard",
      get(crate::crash_guard::get),
    )
    .route(
      "/api/services/{name}/export-compose",
      get(crate::service_render::export_compose),
    )
    .route(
      "/api/services/{name}/heartbeat/reports",
      get(heartbeat_reports),
    )
    .route("/api/services/{name}/logs", get(service_logs))
    .route(
      "/api/services/{name}/restart-schedule",
      get(crate::tasks::restart_schedule::show),
    )
    .route(
      "/api/services/{name}/probe",
      post(crate::net_probe::service_probe),
    )
    .route("/api/logs/services", get(multi_service_logs))
    .route(
      "/api/services/{name}/logs/stream",
      get(crate::logs_stream::service),
    )
    .route(
      "/api/services/{name}/rollback",
      get(crate::rollback::target),
    )
    .route("/api/services/{name}/deployments", get(deployments))
    .route(
      "/api/services/{name}/timeline",
      get(crate::timeline::show),
    )
    .route("/api/services/{name}/note", put(crate::notes::service))
    .route("/api/vault", get(show_vault).put(set_vault))
    .route(
      "/api/services/{name}/origin",
      get(crate::host_dir::origin),
    )
    .route(
      "/api/services/{name}/files",
      get(crate::files_api::list)
        .put(crate::files_api::upload)
        .delete(crate::files_api::rm)
        .layer(axum::extract::DefaultBodyLimit::max(
          crate::files_api::MAX_UPLOAD,
        )),
    )
    .route(
      "/api/services/{name}/files/download",
      get(crate::files_api::download),
    )
    .route(
      "/api/services/{name}/files/tail",
      get(crate::files_api::tail),
    )
    .route(
      "/api/services/{name}/files/grep",
      get(crate::files_api::grep),
    )
    .route(
      "/api/services/{name}/files/mkdir",
      post(crate::files_api::mkdir),
    )
    .route(
      "/api/services/{name}/files/mv",
      post(crate::files_api::mv),
    )
    .route(
      "/api/backups/maintenance",
      get(crate::backup::maintenance),
    )
    .route("/api/backups/check", post(crate::backup::check_all))
    .route("/api/backups/migrate", post(crate::backup::migrate_all))
    .route(
      "/api/backups/cleanup-legacy",
      post(crate::backup::cleanup_legacy),
    )
    .route(
      "/api/services/{name}/backups",
      get(crate::backup::list).post(crate::backup::run_now),
    )
    .route(
      "/api/services/{name}/backups/move",
      post(crate::backup_move::service),
    )
    .route(
      "/api/services/{name}/backups/ls",
      get(crate::backup::browse::ls),
    )
    .route(
      "/api/services/{name}/backups/extract",
      get(crate::backup::browse::extract),
    )
    .route(
      "/api/services/{name}/backups/diff",
      get(crate::backup::browse::diff),
    )
    .route(
      "/api/services/{name}/backups/keep",
      post(crate::backup::browse::keep),
    )
    .route(
      "/api/services/{name}/backups/unlock",
      post(crate::backup::unlock),
    )
    .route(
      "/api/services/{name}/restore",
      post(crate::backup::restore_now),
    )
    .route(
      "/api/services/{name}/rebuild",
      post(crate::build::rebuild_now),
    )
    .route(
      "/api/services/{name}/code",
      get(crate::uploads::service_code),
    )
    .route(
      "/api/services/{name}/deploy-hook",
      get(crate::deploy_hook::show)
        .put(crate::deploy_hook::set)
        .delete(crate::deploy_hook::remove),
    )
    .route(
      "/api/services/{name}/restart",
      post(crate::build::restart_now),
    )
    .route(
      "/api/services/{name}/terminal",
      get(crate::terminal::open),
    )
    .route(
      "/api/services/{name}/sessions",
      get(crate::terminal::list_sessions)
        .delete(crate::terminal::kill_all_sessions),
    )
    .route(
      "/api/services/{name}/sessions/{session}",
      axum::routing::delete(crate::terminal::kill_session),
    )
    .route("/api/services/{name}/connect", get(crate::connect::open))
    .route(
      "/api/servers/{name}/connect",
      get(crate::connect::open_host),
    )
    .route("/api/gateways", get(list_gateways))
    .route("/api/gateways/{name}", get(show_gateway))
    .route("/api/gateways/{name}/config", get(gateway_config))
    .route("/api/gateways/{name}/link/rotate", post(link::rotate))
    .route(
      "/api/gateways/{name}/origin-cert",
      post(crate::cert_board::issue_origin_cert),
    )
    .route("/api/gateways/{name}/logs", get(gateway_logs))
    .route(
      "/api/gateways/{name}/access-logs",
      get(crate::access_logs::gateway),
    )
    .route("/api/servers/{name}/agent-logs", get(agent_logs))
    .route("/api/core/logs", get(core_logs))
    .route("/api/whoami", get(crate::tokens::whoami))
    .route(
      "/api/gateways/{name}/logs/stream",
      get(crate::logs_stream::gateway),
    )
    .route("/api/routes", get(list_routes))
    .route("/api/shares", get(crate::share::list))
    .route(
      "/api/ip-acl/bans",
      get(crate::ip_acl::list_bans).post(crate::ip_acl::create_ban),
    )
    .route(
      "/api/ip-acl/bans/{id}",
      axum::routing::delete(crate::ip_acl::remove_ban),
    )
    .route(
      "/api/ip-acl/bans/{id}/enable",
      post(crate::ip_acl::enable_ban),
    )
    .route("/api/ip-acl/leases", get(crate::ip_acl::list_leases))
    .route(
      "/api/ip-acl/leases/{id}",
      axum::routing::delete(crate::ip_acl::remove_lease),
    )
    .route(
      "/api/ip-acl/leases/{id}/enable",
      post(crate::ip_acl::enable_lease),
    )
    .route("/api/ip-acl/allow-me", post(crate::ip_acl::allow_me))
    .route(
      "/api/ip-acl/auto-ban",
      get(crate::auto_ban::get_api).put(crate::auto_ban::put_api),
    )
    .route(
      "/api/ip-acl/auto-ban/whitelist",
      post(crate::auto_ban::add_whitelist_api),
    )
    .route("/api/ip-acl/auto-ban/run", post(crate::auto_ban::run_api))
    .route(
      "/api/routes/{host}/access-logs",
      get(crate::access_logs::route),
    )
    .route("/api/routes/{hostname}/note", put(crate::notes::route))
    .route("/api/dns", get(crate::dns_records::list))
    .route("/api/dns/discover", get(crate::dns_records::discover))
    .route(
      "/api/dns/migrate-zone",
      post(crate::dns_records::migrate_zone),
    )
    .route("/api/dns/{id}", get(crate::dns_records::get))
    .route("/api/accounts", get(list_accounts).post(add_account))
    .route(
      "/api/servers/{name}/power",
      get(crate::cloud::power::status),
    )
    .route(
      "/api/servers/{name}/firewall",
      get(crate::cloud::firewall::list),
    )
    .route(
      "/api/runs/{id}/firewall",
      get(crate::cloud::firewall::show)
        .post(crate::cloud::firewall::decide),
    )
    .route(
      "/api/cloud/aliyun/connect",
      get(crate::cloud::aliyun::command)
        .post(crate::cloud::aliyun::connect),
    )
    .route(
      "/api/accounts/{name}/check",
      get(crate::cloud::aliyun::check),
    )
    .route(
      "/api/cloud/gcp/preflight",
      get(crate::cloud::connect::preflight),
    )
    .route(
      "/api/cloud/gcp/connect",
      get(crate::cloud::connect::command)
        .post(crate::cloud::connect::check),
    )
    .route(
      "/api/accounts/{name}/revoke-command",
      get(crate::cloud::connect::revoke),
    )
    .route(
      "/api/accounts/{name}/level",
      get(crate::cloud::connect::level),
    )
    .route(
      "/api/accounts/{name}",
      axum::routing::delete(remove_account),
    )
    .route("/api/accounts/{name}/rename", post(rename_account))
    .route("/api/accounts/{name}/discover", post(rediscover_account))
    .route("/api/accounts/{name}/cloud", get(crate::cloud::inventory))
    .route(
      "/api/accounts/{name}/cloud/options",
      get(crate::cloud::options),
    )
    .route(
      "/api/accounts/{name}/edge",
      get(crate::edge_api::discover),
    )
    .route("/api/edge", get(crate::edge_api::list))
    .route("/api/edge/quota", get(crate::edge_quota::list))
    .route("/api/edge/{name}", get(crate::edge_api::show))
    .route(
      "/api/edge/{name}/logs/stream",
      get(crate::edge_tail::stream),
    )
    .route("/api/edge/{name}/script", get(crate::edge_api::script))
    .route(
      "/api/edge/{name}/versions",
      get(crate::edge_api::versions),
    )
    .route(
      "/api/edge/{name}/rollback",
      post(crate::edge_api::rollback),
    )
    .route("/api/edge/{name}/split", post(crate::edge_api::split))
    .route(
      "/api/edge/{name}/redeploy",
      post(crate::edge_api::redeploy),
    )
    .route("/api/edge/{name}/accept", post(crate::edge_api::accept))
    .route("/api/secrets", get(list_secrets))
    .route("/api/registries", get(crate::registry_creds::list))
    .route(
      "/api/registries/{host}",
      get(crate::registry_creds::show)
        .put(crate::registry_creds::set)
        .delete(crate::registry_creds::remove),
    )
    .route(
      "/api/secrets/import",
      post(crate::secret_import::import).layer(
        axum::extract::DefaultBodyLimit::max(80 * 1024 * 1024),
      ),
    )
    .route("/api/notify/channels", get(crate::notify::list_channels))
    .route("/api/notify/test", post(crate::notify::test))
    .route(
      "/api/notify/targets",
      get(crate::notify_targets::list)
        .post(crate::notify_targets::create),
    )
    .route(
      "/api/notify/targets/{id}",
      put(crate::notify_targets::update)
        .delete(crate::notify_targets::remove),
    )
    .route(
      "/api/notify/targets/{id}/test",
      post(crate::notify_targets::test),
    )
    .route("/api/webhooks/test", post(crate::notify::test_webhook))
    .route("/api/events", get(crate::events::list))
    .route(
      "/api/events/webhooks",
      get(crate::events::list_webhooks)
        .post(crate::events::upsert_webhook),
    )
    .route(
      "/api/events/webhooks/{name}",
      axum::routing::delete(crate::events::delete_webhook),
    )
    .route("/api/notify/keys", get(crate::notify_keys::list))
    .route(
      "/api/notify/keys/{name}",
      post(crate::notify_keys::create)
        .delete(crate::notify_keys::remove),
    )
    .route("/api/alerts", get(crate::rules::list))
    .route("/api/alerts/history", get(crate::rules::history_api))
    .route("/api/alerts/test", post(crate::rules::test_api))
    .route("/api/alerts/options", put(crate::rules::set_options))
    .route("/api/alerts/ack", post(crate::rules::ack_api))
    .route("/api/alerts/unack", post(crate::rules::unack_api))
    .route(
      "/api/alerts/digest",
      get(crate::rules::digest_preview_api),
    )
    .route(
      "/api/alerts/suppress",
      get(crate::rules::suppress_list_api)
        .post(crate::rules::suppress_add_api),
    )
    .route(
      "/api/alerts/suppress/{id}",
      axum::routing::delete(crate::rules::suppress_rm_api),
    )
    .route("/api/alerts/custom", post(crate::rules::custom_add_api))
    .route(
      "/api/alerts/custom/{name}",
      axum::routing::delete(crate::rules::custom_rm_api),
    )
    .route(
      "/api/alerts/{id}/services/{service}",
      axum::routing::put(crate::rules::patch_service),
    )
    .route(
      "/api/alerts/{id}",
      axum::routing::put(crate::rules::patch),
    )
    .route(
      "/api/egress",
      get(crate::egress::get).put(crate::egress::put),
    )
    .route("/api/egress/log", get(crate::egress::log))
    .route("/api/task-runtimes", get(crate::task_runtimes::list))
    .route(
      "/api/task-runtimes/{name}",
      put(crate::task_runtimes::save)
        .delete(crate::task_runtimes::remove),
    )
    .route(
      "/api/task-runtimes/{name}/build/{server}",
      post(crate::task_runtimes::rebuild),
    )
    .route("/api/tasks", get(crate::tasks::list))
    .route(
      "/api/tasks/{name}",
      get(crate::tasks::get)
        .put(crate::tasks::put)
        .delete(crate::tasks::remove),
    )
    .route("/api/tasks/{name}/run", post(crate::tasks::run_now))
    .route("/api/tasks/{name}/runs", get(crate::tasks::runs))
    .route(
      "/api/tasks/{name}/artifacts",
      get(crate::tasks::artifacts::list),
    )
    .route(
      "/api/tasks/{name}/runs/{run_id}/artifacts/download",
      get(crate::tasks::artifacts::download),
    )
    .route(
      "/api/tasks/{name}/runs/{id}",
      get(crate::tasks::run_detail),
    )
    .route(
      "/api/tasks/runs/{id}/cancel",
      post(crate::tasks::cancel_run),
    )
    .route(
      "/api/secrets/{name}",
      put(set_secret).delete(remove_secret),
    )
    .route("/api/secrets/{name}/rotate", post(rotate_secret))
    .route("/api/secrets/{name}/rollback", post(rollback_secret))
    .route(
      "/api/secrets/{name}/previous",
      axum::routing::delete(clear_secret_previous),
    )
    .route(
      "/api/servers/{name}/rotate-key",
      post(crate::key_rotation::rotate_agent),
    )
    .route("/api/core/key", get(crate::key_rotation::show))
    .route("/api/core/key/rotate", post(crate::key_rotation::rotate))
    .route("/api/core/key/commit", post(crate::key_rotation::commit))
    .route(
      "/api/core/key/rollback",
      post(crate::key_rotation::rollback),
    )
    .route("/api/secrets/{name}/generate", post(generate_secret))
    .route("/api/secret-leak-check", post(crate::secret_leak::check))
    .route(
      "/api/secrets/{name}/restriction",
      put(crate::secret_restrictions::put),
    )
    .route("/api/plan", post(make_plan))
    .route("/api/plans", get(list_plans))
    .route("/api/plans/{id}", get(show_plan))
    .route("/api/apply", post(apply_plan))
    .route("/api/apply/armed", get(crate::armed_apply::show))
    .route("/api/apply/confirm", post(crate::armed_apply::confirm))
    .route("/api/apply/rollback", post(crate::armed_apply::rollback))
    .route(
      "/api/undo",
      get(crate::undo::status).post(crate::undo::create_plan),
    )
    .route("/api/undo/list", get(crate::undo::list))
    .route("/api/locks", get(crate::locks::show))
    .route("/api/runs", get(list_runs))
    .route("/api/runs/{id}", get(show_run))
    .route("/api/runs/{id}/cancel", post(cancel_run))
    .route("/api/runs/{id}/retry", post(retry_run))
    .route("/api/runs/{id}/logs", get(run_logs))
    .route("/api/export", get(export))
    .route("/api/export/bundle", post(crate::bundle::export))
    .route(
      "/api/import/bundle",
      post(crate::bundle::import).layer(
        axum::extract::DefaultBodyLimit::max(
          crate::bundle::MAX_REQUEST,
        ),
      ),
    )
    .route("/api/audit", get(crate::audit::list))
    .route("/api/refs", get(crate::catalog::refs))
    .route("/api/tree", get(crate::catalog::tree))
    .route("/api/lint", get(crate::lint_report::report))
    .route("/api/search", get(crate::catalog::search))
    .route("/api/config", get(crate::config_api::list))
    .route(
      "/api/config/{key}",
      get(crate::config_api::get)
        .put(crate::config_api::set)
        .delete(crate::config_api::unset),
    )
    .route(
      "/api/credentials/revoke-all",
      post(revoke_all_credentials),
    )
    .route(
      "/api/tokens",
      get(crate::tokens::list).post(crate::tokens::create),
    )
    .route(
      "/api/tokens/{name}",
      put(crate::tokens::set).delete(crate::tokens::remove),
    )
    .route("/api/tokens/{name}/rotate", post(crate::tokens::rotate))
    .route(
      "/api/tokens/{name}/explain",
      get(crate::token_explain::get)
        .layer(axum::Extension(crate::auth::SkipAuthActivity)),
    )
    .fallback(|uri: axum::http::Uri| async move {
      let path = uri.path();
      if path.starts_with("/api/") || path.starts_with("/agent/") {
        AppError(ApiError::not_found("没有这个接口")).into_response()
      } else {
        crate::web::serve(uri).await
      }
    })
    .layer(axum::middleware::from_fn_with_state(
      state.clone(),
      crate::audit::layer,
    ))
    .layer(axum::middleware::from_fn_with_state(
      state.clone(),
      crate::core_move::freeze_guard,
    ))
    .layer(axum::middleware::from_fn(crate::ip_acl::finish_write))
    .layer(axum::middleware::from_fn(check_cli))
    .layer(axum::middleware::from_fn(security_headers))
    .with_state(state)
}

async fn security_headers(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> Response {
  use axum::http::{HeaderValue, header};

  // 放在鉴权、换机冻结和请求解析之外，拒绝请求时也不缓存。
  let path = req.uri().path();
  let action = path == "/api/actions"
    || path == "/api/tasks"
    || path.starts_with("/api/tasks/")
    || path.starts_with("/api/services/")
      && (path.ends_with("/actions") || path.contains("/actions/"));
  let mut res = next.run(req).await;
  let headers = res.headers_mut();
  if action {
    headers.insert(
      header::CACHE_CONTROL,
      HeaderValue::from_static("no-store, private"),
    );
    headers
      .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
  }
  headers
    .entry(axum::http::header::X_FRAME_OPTIONS)
    .or_insert(axum::http::HeaderValue::from_static("DENY"));
  headers
    .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
    .or_insert(axum::http::HeaderValue::from_static("nosniff"));
  headers
    .entry(axum::http::header::REFERRER_POLICY)
    .or_insert(axum::http::HeaderValue::from_static(
      "strict-origin-when-cross-origin",
    ));
  res
}

pub(crate) fn cli_api(
  headers: &axum::http::HeaderMap,
) -> Option<u32> {
  headers
    .get(wharf_api_types::CLI_API_HEADER)?
    .to_str()
    .ok()?
    .parse()
    .ok()
}

pub(crate) fn old_cli_runtime_options() -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    "当前 CLI 会丢失已启用的运行配置",
  )
  .with_hint("升级 CLI 后重新执行")
}

fn require_cli_runtime_options(
  world: &crate::world::World,
  request: &PlanRequest,
) -> Result<(), ApiError> {
  use wharf_api_types::spec::{Change, ServiceSpec};
  let changed = |name: &str, after: &ServiceSpec| {
    world.services.get(name).is_some_and(|row| {
      let old = &row.spec;
      old.image_runtime_fields().any(|field| {
        !after.image_runtime_fields().any(|key| key == field)
      }) || (old.pull_policy.is_some() && after.pull_policy.is_none())
        || (old
          .limits
          .as_ref()
          .and_then(|limits| limits.pids)
          .is_some()
          && after
            .limits
            .as_ref()
            .and_then(|limits| limits.pids)
            .is_none())
        || old
          .container_limits
          .keys()
          .any(|key| !after.container_limits.contains_key(key))
    })
  };
  let server_changed =
    |name: &str, after: &wharf_api_types::spec::ServerSettings| {
      after.task_limits.is_none()
        && world
          .servers
          .get(name)
          .is_some_and(|row| row.settings.task_limits.is_some())
    };
  if request.changes.iter().any(|change| match change {
    Change::UpsertService { name, spec, .. } => changed(name, spec),
    Change::UpdateServer { name, settings } => {
      server_changed(name, settings)
    }
    _ => false,
  }) || request.fleet.iter().chain(&request.partial).any(|fleet| {
    fleet
      .services
      .iter()
      .any(|(name, spec)| changed(name, spec))
      || fleet
        .servers
        .iter()
        .any(|(name, settings)| server_changed(name, settings))
  }) {
    return Err(old_cli_runtime_options());
  }
  Ok(())
}

/// 拦下太旧的 CLI。页面和控制面一起发布，不带这个头；更早的 CLI 也不带，放过。
async fn check_cli(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> Response {
  let api = cli_api(req.headers());
  if let Some(api) = api
    && api < wharf_api_types::MIN_CLI_API
  {
    let host = req
      .headers()
      .get("host")
      .and_then(|v| v.to_str().ok())
      .unwrap_or("<控制面地址>");
    let scheme = crate::source_trust::request_proto(&req);
    let base = format!("{scheme}://{host}");
    let hint = if crate::join::allows_script_install(&base) {
      format!(
        "更新后再试：curl -fsSL {base}/cli.sh | sh -s -- {base}"
      )
    } else {
      "请经 HTTPS 访问控制面，或从 GitHub Releases 下载最新 wharf 并核对 SHA256SUMS 后替换".into()
    };
    return AppError(
      ApiError::new(
        ErrorCode::InvalidInput,
        format!(
          "本机 wharf 太旧（接口版本 {api}，控制面至少要 {}）",
          wharf_api_types::MIN_CLI_API
        ),
      )
      .with_hint(hint),
    )
    .into_response();
  }
  let mut resp = next.run(req).await;
  resp.headers_mut().insert(
    wharf_api_types::BUILD_HEADER,
    axum::http::HeaderValue::from_static(wharf_api_types::BUILD),
  );
  resp
}

// STATUS

#[derive(Default, Deserialize)]
pub(crate) struct BriefQuery {
  brief: Option<String>,
  preview_secrets: Option<String>,
}

impl BriefQuery {
  fn brief(&self) -> bool {
    matches!(self.brief.as_deref(), Some("1" | "true"))
  }
}

async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<BriefQuery>,
) -> ApiResult<Status> {
  auth.require(Perm::Read)?;
  let mut status = views::status(&s, auth.services.as_ref()).await?;
  if !auth.has(Perm::Admin) {
    status.issues.retain(|i| i.code != "pending_server_removal");
  }
  for view in &mut status.services {
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      auth.human,
    );
  }
  for view in &mut status.servers {
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      auth.human,
    );
  }
  for view in &mut status.routes {
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      auth.human,
    );
  }
  // 刚导入、还没同步过的在后台同步，下一次轮询就有了。
  if !status.edge_apps.is_empty()
    && let Ok(snap) = snapshot::load(&s.db).await
  {
    for a in status.edge_apps.iter().filter(|a| a.live.is_none()) {
      crate::edge_sync::sync_if_stale(&s, &snap, &a.name);
    }
  }
  if query.brief() {
    views::compact_status(&mut status);
  }
  Ok(Json(status))
}

/// 每个服务的数据在哪、备份有没有在跑。
async fn data_overview(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<DataView> {
  auth.require(Perm::Read)?;
  let mut data = crate::data::overview(&s).await?;
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_data(allowed, &mut data);
  }
  Ok(Json(data))
}

// SERVERS

#[derive(Default, Deserialize)]
#[serde(default)]
struct ServerListQuery {
  online: bool,
  offline: bool,
  outdated: bool,
}

async fn list_servers(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ServerListQuery>,
) -> ApiResult<Vec<ServerView>> {
  auth.require(Perm::Read)?;
  if q.online && q.offline {
    return Err(
      ApiError::invalid("--online 和 --offline 不能同时指定").into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  Ok(Json(
    snap
      .world
      .servers
      .keys()
      .filter_map(|n| views::server_view(&s, &snap, n))
      .map(|mut view| {
        wharf_api_types::filter_note(
          &mut view.note,
          &mut view.has_sealed_note,
          auth.human,
        );
        view
      })
      .filter(|v| {
        (!q.online || v.online)
          && (!q.offline || !v.online)
          && (!q.outdated || v.agent_outdated)
      })
      .collect(),
  ))
}

async fn show_server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<ServerView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let mut view = views::server_view(&s, &snap, &name)
    .ok_or_else(|| server_not_found(&name))?;
  wharf_api_types::filter_note(
    &mut view.note,
    &mut view.has_sealed_note,
    auth.human,
  );
  Ok(Json(view))
}

/// 宿主机的系统版本、待装更新、docker 和日志占用，现查。
async fn host_info(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<wharf_api_types::agent::HostInfo> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(server_not_found(&name).into());
  }
  if !s.hub.is_online(&name) {
    return Err(crate::hub::offline(&name).into());
  }
  Ok(Json(
    s.hub
      .call(
        &name,
        AgentOp::HostInfo,
        Duration::from_secs(120),
        None,
        &tokio_util::sync::CancellationToken::new(),
      )
      .await?,
  ))
}

#[derive(Deserialize)]
struct AddServer {
  name: String,
  #[serde(default)]
  rejoin: bool,
  /// agent 连接控制面用的地址，不给时用启动配置或请求的 Host。
  #[serde(default)]
  core_url: Option<String>,
  /// agent 镜像，不给时用控制面的默认镜像。国内机器可以换成镜像站地址。
  #[serde(default)]
  agent_image: Option<String>,
}

const JOIN_TTL_HOURS: i64 = 24;

pub(crate) async fn register_join(
  s: &AppState,
  name: String,
  hash: String,
  expires_ms: i64,
  rejoin: bool,
  only_new: bool,
) -> Result<(), ApiError> {
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      if crate::server_lifecycle::reserved(&tx, &name)? {
        return Err(ApiError::new(ErrorCode::Conflict, "服务器名称已因改名或退役保留"));
      }
      let joined: Option<Option<String>> = tx
        .query_row(
          "SELECT public_key FROM agents WHERE server = ?1",
          params![name],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      if matches!(joined, Some(Some(_))) && !rejoin {
        return Err(
          ApiError::new(ErrorCode::AlreadyExists, format!("服务器 {name} 已经加入"))
            .with_hint("换机器或重装 agent 时用 --rejoin 生成新的加入命令，旧密钥会失效")
            .suggest(format!("wharf server add {name} --rejoin")),
        );
      }
      let exists: bool = tx
        .query_row(
          "SELECT 1 FROM resources WHERE kind = ?1 AND name = ?2",
          params![KIND_SERVER, name],
          |_| Ok(()),
        )
        .optional()
        .map_err(sql_err)?
        .is_some();
      if only_new && (exists || joined.is_some()) {
        return Err(ApiError::new(ErrorCode::AlreadyExists,"服务器名称已被使用，未覆盖原有加入凭据"));
      }
      if !exists {
        db::apply_write(
          &tx,
          &db::Write::Upsert {
            kind: KIND_SERVER.into(),
            name: name.clone(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
      }
      tx.execute(
        "INSERT INTO agents (server, join_token_hash, join_expires_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (server) DO UPDATE SET join_token_hash = excluded.join_token_hash,
           join_expires_at = excluded.join_expires_at",
        params![name, hash, expires_ms],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)
    })
    .await
}

async fn add_server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: HeaderMap,
  Json(req): Json<AddServer>,
) -> ApiResult<JoinInfo> {
  auth.require(Perm::Admin)?;
  validate_name("服务器", &req.name)?;
  let image = match req.agent_image.as_deref().map(str::trim) {
    Some(i) if !i.is_empty() && i != s.agent_image => {
      Some(crate::join::check_image(i)?)
    }
    _ => None,
  };
  let core_url =
    match req.core_url.as_deref().filter(|u| !u.trim().is_empty()) {
      Some(u) => Some(crate::join::check_core_url(u)?),
      None => None,
    };
  let token = auth::new_token().replacen("wh_", "wj_", 1);
  let hash = auth::hash_token(&token);
  let expires = Utc::now() + chrono::Duration::hours(JOIN_TTL_HOURS);
  register_join(
    &s,
    req.name.clone(),
    hash,
    expires.timestamp_millis(),
    req.rejoin,
    false,
  )
  .await?;

  let core_url = match core_url {
    Some(u) => Some(u),
    None => crate::join::default_url(&s).await,
  };
  let core_url = core_url.unwrap_or_else(|| {
    let host = headers
      .get(axum::http::header::HOST)
      .and_then(|h| h.to_str().ok())
      .unwrap_or("127.0.0.1:7700");
    format!("http://{host}")
  });
  let core_key = s.core_keys().public_key();
  let mut commands = BTreeMap::from([
    (
      "docker".to_string(),
      format!(
        "docker run -d --label wharf.system=agent --name wharf-agent --restart unless-stopped --network host \
         -v /var/run/docker.sock:/var/run/docker.sock -v /var/lib/wharf:/var/lib/wharf -v /srv:/srv \
         -e WHARF_CORE_URL={core_url} -e WHARF_JOIN_TOKEN={token} -e WHARF_CORE_KEY={core_key} {}",
        image.as_deref().unwrap_or(&s.agent_image)
      ),
    ),
    (
      "binary".to_string(),
      format!(
        "wharf-agent join {core_url} {token} --core-key {core_key} && wharf-agent run"
      ),
    ),
  ]);
  if crate::join::allows_script_install(&core_url) {
    commands.insert(
      "script".into(),
      crate::join::script_command(
        &core_url,
        &token,
        &core_key,
        image.as_deref(),
      ),
    );
  }
  Ok(Json(JoinInfo {
    server: req.name,
    join_token: token,
    expires_at: expires,
    commands,
    core_url,
  }))
}

static JOIN_LIMIT: std::sync::LazyLock<
  std::sync::Mutex<crate::notify_keys::RequestLimit>,
> = std::sync::LazyLock::new(Default::default);
const JOIN_PER_MINUTE: usize = 10;

async fn agent_join(
  State(s): State<Arc<AppState>>,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<JoinRequest>,
) -> ApiResult<JoinResponse> {
  let client = crate::login::client_key(peer.ip(), &headers);
  if !JOIN_LIMIT
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .record(&client, JOIN_PER_MINUTE)
  {
    return Err(
      ApiError::new(ErrorCode::Busy, "加入请求过于频繁，请稍后再试")
        .into(),
    );
  }
  if sealed.is_none()
    && !crate::source_trust::is_direct_local(peer.ip(), &headers)
  {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        "控制面已拒绝明文提交加入凭据",
      )
      .with_hint(
        "先拉取最新的 wharf-agent 镜像，再用最新的加入命令重试",
      )
      .into(),
    );
  }
  let hash = auth::hash_token(req.join_token.trim());
  let key = req.public_key.clone();
  if hex::decode(&key).map(|b| b.len()).unwrap_or(0) != 32 {
    return Err(ApiError::invalid("公钥格式不对").into());
  }
  let _rotation = s.key.operation.try_lock().map_err(|_| {
    ApiError::new(
      ErrorCode::Conflict,
      "通信密钥正在切换，稍后可用原加入命令重试",
    )
  })?;
  let hub = s.clone();
  let server = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let found: Option<(String, i64)> = tx
        .query_row(
          "SELECT server, join_expires_at FROM agents WHERE join_token_hash = ?1",
          params![hash],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
      let Some((server, expires)) = found else {
        return Err(
          ApiError::new(ErrorCode::Unauthorized, "加入凭据无效或已经用过")
            .with_hint("在控制面重新执行 wharf server add <name> --rejoin"),
        );
      };
      if expires < now_ms() {
        return Err(
          ApiError::new(ErrorCode::Unauthorized, "加入凭据已过期")
            .suggest(format!("wharf server add {server} --rejoin")),
        );
      }
      tx.execute(
        "UPDATE agents SET public_key = ?1, join_token_hash = NULL, join_expires_at = NULL,
           report = NULL, last_seen = NULL, next_public_key = NULL, next_key_expires_at = NULL, key_rotation = 0
         WHERE server = ?2",
        params![key, server],
      )
      .map_err(sql_err)?;
      crate::core_node::clear_if_server(&tx, &server)?;
      tx.commit().map_err(sql_err)?;
      hub.hub.disconnect(&server);
      Ok(server)
    })
    .await?;
  tracing::info!("服务器 {server} 完成加入");
  let keys = s.core_keys();
  Ok(Json(JoinResponse {
    server,
    core_public_key: keys.public_key(),
    previous_core_public_key: keys.previous_public_key(),
  }))
}

#[derive(Default, Deserialize)]
struct RemoveServerQuery {
  #[serde(default)]
  force: bool,
  #[serde(default)]
  confirm: Option<String>,
}

async fn remove_server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<RemoveServerQuery>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  if query.force {
    if auth.services.is_some() {
      return Err(
        ApiError::new(
          ErrorCode::Forbidden,
          "强制退役需要全局 Admin 权限",
        )
        .into(),
      );
    }
    if query
      .confirm
      .as_deref()
      .is_some_and(|confirm| confirm != name)
    {
      return Err(
        ApiError::invalid("退役确认须与服务器名一致").into(),
      );
    }
    return Ok(Json(
      crate::server_lifecycle::retire(
        &s,
        &name,
        query.confirm.is_some(),
      )
      .await?,
    ));
  }
  let _guard = s
    .locks
    .acquire(crate::locks::LockSpec::Global, "删除服务器")?;
  let state = s.clone();
  let db_name = name.clone();
  s.db
    .call(move |c| {
      let name = db_name;
      let tx = c.transaction().map_err(sql_err)?;
      let world =
        crate::world::World::from_rows(db::all_resources(&tx)?)?;
      if !world.servers.contains_key(&name) {
        return Err(server_not_found(&name));
      }
      let used = server_references(&tx, &world, &name)?;
      if !used.is_empty() {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("服务器 {name} 仍被引用：{}", used.join("、")),
          )
          .with_hint("先删除、迁移或解除这些引用后再删除服务器"),
        );
      }
      tx.execute(
        "DELETE FROM resources WHERE kind = ?1 AND name = ?2",
        params![KIND_SERVER, name],
      )
      .map_err(sql_err)?;
      clear_server(&tx, &name)?;
      tx.commit().map_err(sql_err)?;
      state.hub.disconnect(&name);
      Ok(())
    })
    .await?;
  crate::rules::lifecycle::forget_server(&name);
  crate::rules::lifecycle::clear_matching(
    &s,
    move |rule, subject| {
      crate::rules::lifecycle::server_alert(rule, subject, &name)
    },
  )
  .await;
  let _ = snapshot::sync_runtime(&s.db).await;
  Ok(Json(json!({ "removed": true })))
}

pub(crate) fn clear_server(
  tx: &rusqlite::Connection,
  name: &str,
) -> Result<(), ApiError> {
  tx.execute("DELETE FROM agents WHERE server = ?1", params![name])
    .map_err(sql_err)?;
  tx.execute("DELETE FROM cleanups WHERE server = ?1", params![name])
    .map_err(sql_err)?;
  tx.execute(
    "DELETE FROM reach WHERE from_server = ?1 OR to_server = ?1",
    params![name],
  )
  .map_err(sql_err)?;
  crate::task_runtimes::update_server(tx, name, None)?;
  crate::core_node::clear_if_server(tx, name)?;
  db::set_setting(tx, &format!("host_units.{name}"), None)?;
  Ok(())
}

pub(crate) fn server_references(
  c: &rusqlite::Connection,
  world: &crate::world::World,
  name: &str,
) -> Result<Vec<String>, ApiError> {
  let mut used = server_config_references(c, world, name)?;
  for (task_name, spec, _) in crate::tasks::load_rows(c)? {
    if spec.how.service().is_none() && spec.server == name {
      used.push(format!("定时任务 {task_name}"));
    }
  }
  Ok(used)
}

pub(crate) fn server_config_references(
  c: &rusqlite::Connection,
  world: &crate::world::World,
  name: &str,
) -> Result<Vec<String>, ApiError> {
  let mut used: Vec<String> = world
    .services
    .iter()
    .filter(|(_, r)| r.spec.server == name)
    .map(|(n, _)| format!("服务 {n}"))
    .chain(
      world
        .gateways
        .iter()
        .filter(|(_, r)| r.spec.server == name)
        .map(|(n, _)| format!("网关 {n}")),
    )
    .chain(
      world
        .services
        .iter()
        .filter(|(_, r)| {
          r.spec.backup.as_ref().is_some_and(|b| b.to == name)
        })
        .map(|(n, _)| format!("服务 {n} 的备份目标")),
    )
    .chain(
      world
        .edge_apps
        .iter()
        .filter(|(_, r)| r.spec.builder.as_deref() == Some(name))
        .map(|(n, _)| format!("边缘应用 {n} 的构建机")),
    )
    .chain(
      world
        .servers
        .iter()
        .filter(|(other, r)| {
          other.as_str() != name
            && crate::egress::via_candidates(&r.settings)
              .any(|exit| exit == name)
        })
        .map(|(other, _)| format!("服务器 {other} 的外网出口")),
    )
    .chain(
      world
        .dns_records
        .iter()
        .filter(|(_, r)| r.spec.server_ref() == Some(name))
        .map(|(host, _)| format!("DNS 记录 {host}")),
    )
    .chain(
      crate::ip_acl::gateways_referencing_server(world, name)
        .into_iter()
        .map(|gw| format!("入口 {gw} 的来源白名单")),
    )
    .collect();
  if db::setting(c, crate::egress::API_VIA)?.as_deref() == Some(name)
  {
    used.push("控制面外网出口".into());
  }
  if crate::core_backup::target(c)?.as_deref() == Some(name) {
    used.push("控制面备份目标".into());
  }
  Ok(used)
}

// SERVICES

#[derive(Default, Deserialize)]
#[serde(default)]
struct ServiceListQuery {
  server: Option<String>,
  tag: Option<String>,
  group: Option<String>,
  status: Option<String>,
  no_backup: bool,
  has_update: bool,
  #[serde(flatten)]
  brief: BriefQuery,
}

const SERVICE_LIST_STATES: &[&str] = &[
  "running",
  "stopped",
  "restarting",
  "partial",
  "missing",
  "offline",
  "unknown",
  "unhealthy",
  "abnormal",
];

fn matches_service(q: &ServiceListQuery, v: &ServiceView) -> bool {
  use wharf_api_types::view::{Actual, Health, Tone};
  q.server
    .as_ref()
    .is_none_or(|server| v.spec.server == *server)
    && q
      .tag
      .as_deref()
      .is_none_or(|tag| v.spec.tags.contains(tag.trim()))
    && q
      .group
      .as_deref()
      .map(str::trim)
      .filter(|g| !g.is_empty())
      .is_none_or(|group| v.spec.group.as_deref() == Some(group))
    && (!q.no_backup || v.spec.backup.is_none())
    && (!q.has_update || v.has_update)
    && q.status.as_deref().is_none_or(|status| {
      v.status.as_ref().is_some_and(|st| match status {
        "running" => st.actual == Actual::Running,
        "stopped" => st.actual == Actual::Stopped,
        "restarting" => st.actual == Actual::Restarting,
        "partial" => st.actual == Actual::Partial,
        "missing" => st.actual == Actual::Missing,
        "offline" => st.actual == Actual::Offline,
        "unknown" => st.actual == Actual::Unknown,
        "unhealthy" => st.health == Health::Unhealthy,
        "abnormal" => matches!(st.tone, Tone::Bad | Tone::Warn),
        _ => false,
      })
    })
}

async fn list_services(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ServiceListQuery>,
) -> ApiResult<Vec<ServiceView>> {
  auth.require(Perm::Read)?;
  if let Some(tag) = &q.tag {
    crate::world::normalize_service_tag(tag)?;
  }
  if let Some(status) = q.status.as_deref()
    && !SERVICE_LIST_STATES.contains(&status)
  {
    return Err(
      ApiError::invalid(format!("未知服务状态：{status}"))
        .with_hint(format!(
          "可选状态：{}",
          SERVICE_LIST_STATES.join("、")
        ))
        .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let updates = crate::updates::current(&snap);
  let history = crate::data::history(&s.db).await?;
  let live = views::cached_live(&s, &snap.world).await;
  let deps = views::ServiceDeps::build(&snap.world);
  Ok(Json(
    snap
      .world
      .services
      .keys()
      .filter(|n| {
        auth
          .services
          .as_ref()
          .is_none_or(|allowed| allowed.contains(*n))
      })
      .filter_map(|n| {
        let mut view = views::service_view_with_deps(
          &s,
          &snap,
          &net,
          n,
          Some(&live),
          &history,
          Some(&deps),
        )?;
        view.has_update = updates
          .as_ref()
          .and_then(|u| u.services.get(n))
          .is_some_and(|check| check.newer || !check.tags.is_empty());
        if let Some(allowed) = &auth.services {
          crate::scope_filter::filter_service_links(
            allowed, &mut view,
          );
        }
        wharf_api_types::filter_note(
          &mut view.note,
          &mut view.has_sealed_note,
          auth.human,
        );
        if q.brief.brief() {
          views::compact_service(&mut view);
        }
        Some(view)
      })
      .filter(|v| matches_service(&q, v))
      .collect(),
  ))
}

pub(crate) fn service_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("服务 {name} 不存在"))
    .suggest("wharf service list")
}

/// 备注私密内容的数据密钥，由浏览器用登录密码包好后存在这里；控制面只存不解。
const VAULT_KEY: &str = "note_vault";
const VAULT_VERSION_KEY: &str = "note_vault.version";

#[derive(Deserialize)]
struct VaultRequest {
  vault: String,
  #[serde(default)]
  expected_version: Option<i64>,
  /// 首次创建金库时附带管理员登录密码，防止空库误输入错密码建库。
  #[serde(default)]
  password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedVault {
  v: u8,
  salt: String,
  iv: String,
  key: String,
}

fn validate_vault_payload(raw: &str) -> Result<(), ApiError> {
  use base64::{Engine, engine::general_purpose::STANDARD};
  if raw.len() > 2000 {
    return Err(ApiError::invalid("vault 格式不对"));
  }
  let parsed: WrappedVault = serde_json::from_str(raw)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  if parsed.v != 1 {
    return Err(ApiError::invalid("vault 版本不支持"));
  }
  let salt = STANDARD
    .decode(&parsed.salt)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  let iv = STANDARD
    .decode(&parsed.iv)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  let key = STANDARD
    .decode(&parsed.key)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  if salt.len() != 16
    || iv.len() != 12
    || !(32..=256).contains(&key.len())
  {
    return Err(ApiError::invalid("vault 字段长度不对"));
  }
  Ok(())
}

fn vault_version(
  c: &rusqlite::Connection,
  has_vault: bool,
) -> Result<i64, ApiError> {
  if !has_vault {
    return Ok(0);
  }
  Ok(
    crate::db::setting(c, VAULT_VERSION_KEY)?
      .and_then(|v| v.parse::<i64>().ok())
      .filter(|&v| v > 0)
      .unwrap_or(1),
  )
}

async fn show_vault(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  crate::login::require_human(&auth)?;
  let (vault, version) = s
    .db
    .call(|c| {
      let vault = crate::db::setting(c, VAULT_KEY)?;
      let version = vault_version(c, vault.is_some())?;
      Ok((vault, version))
    })
    .await?;
  Ok(Json(json!({ "vault": vault, "version": version })))
}

async fn set_vault(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<VaultRequest>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  crate::login::require_human(&auth)?;
  validate_vault_payload(&req.vault)?;
  if let Some(password) = req.password {
    let ok = match crate::login::admin(&s.db).await? {
      Some((_, hash)) => {
        crate::login::verify_password_async(password, hash).await?
      }
      None => false,
    };
    if !ok {
      return Err(
        ApiError::new(ErrorCode::Forbidden, "登录密码不对").into(),
      );
    }
  }
  let version = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let existing = crate::db::setting(&tx, VAULT_KEY)?;
      let current = vault_version(&tx, existing.is_some())?;
      if let Some(expected) = req.expected_version
        && expected != current
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "私密备注密钥已被其他会话更新，请刷新后重试",
        ));
      }
      let next = current + 1;
      crate::db::set_setting(&tx, VAULT_KEY, Some(&req.vault))?;
      crate::db::set_setting(
        &tx,
        VAULT_VERSION_KEY,
        Some(&next.to_string()),
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(next)
    })
    .await?;
  Ok(Json(json!({ "ok": true, "version": version })))
}

#[derive(Default, Deserialize)]
struct ServiceQuery {
  #[serde(default)]
  reveal: bool,
}

async fn show_service(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<ServiceQuery>,
) -> ApiResult<ServiceView> {
  auth.require(Perm::Read)?;
  if query.reveal {
    auth.require(Perm::Apply)?;
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let history = crate::data::history(&s.db).await?;
  let live = views::cached_live(&s, &snap.world).await;
  let mut view = views::service_view(
    &s,
    &snap,
    &net,
    &name,
    Some(&live),
    &history,
  )
  .ok_or_else(|| service_not_found(&name))?;
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_service_links(allowed, &mut view);
  }
  if query.reveal {
    view.heartbeat = crate::service_monitor::heartbeat::view(
      &snap,
      &name,
      net.heartbeat_url.as_deref(),
      true,
    );
  }
  wharf_api_types::filter_note(
    &mut view.note,
    &mut view.has_sealed_note,
    auth.human,
  );
  Ok(Json(view))
}

#[derive(Deserialize)]
struct HeartbeatReportsQuery {
  limit: Option<u32>,
}

async fn heartbeat_reports(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<HeartbeatReportsQuery>,
) -> ApiResult<
  Vec<wharf_api_types::service_checks::HeartbeatReportView>,
> {
  auth.require(Perm::Read)?;
  let reports = s.db.call(move |c| {
    let exists: bool = c.query_row(
      "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = 'service' AND name = ?1)",
      [&name], |row| row.get(0),
    ).map_err(crate::db::sql_err)?;
    if !exists {
      return Err(service_not_found(&name));
    }
    crate::service_monitor::heartbeat::reports(c, &name, q.limit.unwrap_or(20))
  }).await?;
  Ok(Json(reports))
}

#[derive(Deserialize)]
pub(super) struct LogsQuery {
  pub(super) file: Option<String>,
  #[serde(default)]
  pub(super) container: Option<String>,
  #[serde(default = "default_tail")]
  pub(super) tail: u32,
  /// 只看这个时间之后的：`30m`、`2h`、`3d` 或 RFC 3339 时间。
  #[serde(default)]
  pub(super) since: Option<String>,
  /// 关键字，不分大小写。
  #[serde(default)]
  pub(super) grep: Option<String>,
  /// 只看报错，按内容去重计数。
  #[serde(default)]
  pub(super) errors: bool,
  /// 每行最多多少字符。
  #[serde(default)]
  pub(super) max_line: Option<usize>,
  #[serde(default)]
  pub(super) previous: Option<u32>,
  #[serde(default)]
  pub(super) previous_list: bool,
  #[serde(default)]
  pub(super) sanitize: bool,
  #[serde(skip)]
  pub(super) filters: crate::log_search::Filters,
}

impl LogsQuery {
  pub(super) fn window(
    &self,
  ) -> Result<(Option<String>, Option<String>), ApiError> {
    let now = chrono::Utc::now();
    let parse = |value: Option<&str>, flag: &str| {
      value
        .map(|value| {
          crate::log_search::anchor_time(value, now).ok_or_else(
            || {
              ApiError::invalid(format!("{flag} 时间范围不合法"))
                .with_hint("写成 30m、2h、3d 或 RFC 3339 时间")
            },
          )
        })
        .transpose()
    };
    let since = parse(
      self.since.as_deref().filter(|s| !s.trim().is_empty()),
      "--since",
    )?;
    let until = parse(self.filters.until.as_deref(), "--until")?;
    if let Some((start, end)) = since
      .as_deref()
      .and_then(crate::log_search::parse_rfc3339_utc)
      .zip(
        until
          .as_deref()
          .and_then(crate::log_search::parse_rfc3339_utc),
      )
      && start > end
    {
      return Err(ApiError::invalid("--since 必须早于 --until"));
    }
    Ok((since, until))
  }

  fn grep(&self) -> Option<&str> {
    self.grep.as_deref().filter(|g| !g.trim().is_empty())
  }

  pub(super) fn filtering(&self) -> bool {
    self.grep().is_some() || self.errors || self.filters.active()
  }

  pub(super) fn search(
    &self,
    limit: usize,
    until: Option<&str>,
  ) -> Result<Option<crate::log_search::RunSearch>, ApiError> {
    if !self.filtering() && self.max_line.is_none() {
      return Ok(None);
    }
    crate::log_search::RunSearch::new(
      &crate::log_search::Options {
        grep: self.grep(),
        errors: self.errors,
        max_line: self.max_line.unwrap_or(500).max(20),
        limit,
        filters: Some(&self.filters),
        until: until.and_then(crate::log_search::parse_rfc3339_utc),
      },
      (2 << 20) - 1024,
      true,
    )
    .map(Some)
  }
}

fn default_tail() -> u32 {
  200
}

async fn project_logs(
  s: &AppState,
  server: &str,
  project: String,
  q: &LogsQuery,
  container: Option<String>,
) -> Result<Json<Value>, AppError> {
  let conn = container
    .as_ref()
    .map(|_| s.hub.exec_v2_conn_id(server, "按子容器看日志"))
    .transpose()?;
  Ok(Json(
    fetch_logs(s, server, q, conn, |tail, since, until| {
      AgentOp::Logs {
        container: container.clone(),
        project: project.clone(),
        tail,
        follow: false,
        since,
        until,
      }
    })
    .await?,
  ))
}

const MAX_LOG_TAIL: u32 = 5000;

/// 取日志并按 `q` 筛选。`op` 由行数和时间范围生成 agent 操作。
async fn fetch_logs(
  s: &AppState,
  server: &str,
  q: &LogsQuery,
  conn: Option<u64>,
  op: impl Fn(u32, Option<String>, Option<String>) -> AgentOp,
) -> Result<Value, ApiError> {
  let (since, until) = q.window()?;
  let tail = q.tail.clamp(1, MAX_LOG_TAIL);
  let search = q.search(tail as usize, until.as_deref())?;
  let files_conn = until
    .as_ref()
    .map(|_| s.hub.files_v2_conn_id(server, "按 --until 查日志"))
    .transpose()?;
  if let (Some(exec_conn), Some(files_conn)) = (conn, files_conn)
    && exec_conn != files_conn
  {
    return Err(crate::hub::offline(server));
  }
  let fetch_limit = if q.filtering() { MAX_LOG_TAIL } else { tail };
  let op = op(fetch_limit, since, until);
  let cancel = tokio_util::sync::CancellationToken::new();
  let logs: String = s
    .hub
    .call_optional_bound(
      server,
      conn.or(files_conn),
      op,
      Duration::from_secs(40),
      None,
      &cancel,
    )
    .await?;
  let cleaned = if q.sanitize {
    let snap = snapshot::load_inner(&s.db).await?;
    let ctx =
      crate::log_redact::SanitizeContext::from_snapshot(&snap);
    crate::log_redact::sanitize_text(&logs, &ctx)
  } else {
    crate::log_redact::redact_text(&logs)
  };
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let cleaned =
    crate::log_search::convert_text_timestamps(&cleaned, offset);
  let mut v = filter_logs(server, search, &cleaned);
  mark_tail_truncated(
    &mut v,
    &cleaned,
    fetch_limit as usize,
    q.filtering(),
  );
  Ok(v)
}

fn mark_tail_truncated(
  v: &mut Value,
  logs: &str,
  fetch_limit: usize,
  filtering: bool,
) {
  if filtering
    && fetch_limit > 0
    && logs.lines().count() >= fetch_limit
  {
    v["truncated"] = json!(true);
    if v.get("hint").is_none() {
      v["hint"] = json!(format!(
        "仅扫描了最近 {fetch_limit} 行日志（已达上限截断），可用 --since / --until 缩小时间范围"
      ));
    }
  }
}

fn filter_logs(
  server: &str,
  search: Option<crate::log_search::RunSearch>,
  logs: &str,
) -> Value {
  let Some(search) = search else {
    return json!({ "server": server, "logs": logs });
  };
  let mut v =
    serde_json::to_value(search.text(logs)).unwrap_or_default();
  v["server"] = json!(server);
  if v["truncated"].as_bool() == Some(true) && v.get("hint").is_none()
  {
    v["hint"] = json!(
      "结果已截断，可用 --since / --until 或更精确的 --grep 缩小范围"
    );
  }
  v
}

/// `GET /api/servers/{name}/agent-logs`：这台机器上 agent 自己的日志。
async fn agent_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(crate::world::server_not_found(&name).into());
  }
  Ok(Json(
    fetch_logs(&s, &name, &q, None, |tail, since, until| {
      AgentOp::ContainerLogs {
        container: "wharf-agent".into(),
        tail,
        since,
        until,
      }
    })
    .await?,
  ))
}

/// `GET /api/core/logs`：控制面自己的日志。优先查已知控制面所在机，其余在线机器兜底，单机出错不打断。
async fn core_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let id = std::fs::read_to_string("/proc/self/mountinfo")
    .ok()
    .and_then(|m| wharf_api_types::agent::container_id(&m))
    .ok_or_else(|| {
      ApiError::invalid("控制面不在容器里运行，看不了它的日志")
        .with_hint("在控制面所在的机器上直接看进程的输出")
    })?;
  Ok(Json(core_logs_for_id(&s, &id, &q).await?))
}

async fn core_logs_for_id(
  s: &AppState,
  id: &str,
  q: &LogsQuery,
) -> Result<Value, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let preferred = crate::core_node::server_of(&snap);
  let mut candidates: Vec<String> = Vec::new();
  if let Some(ref host) = preferred
    && snap.world.servers.contains_key(host)
    && s.hub.is_online(host)
  {
    candidates.push(host.clone());
  }
  for name in snap.world.servers.keys() {
    if preferred.as_deref() != Some(name.as_str())
      && s.hub.is_online(name)
    {
      candidates.push(name.clone());
    }
  }
  let mut preferred_err: Option<ApiError> = None;
  let mut last_err: Option<ApiError> = None;
  for name in candidates {
    let found =
      fetch_logs(s, &name, q, None, |tail, since, until| {
        AgentOp::ContainerLogs {
          container: id.to_string(),
          tail,
          since,
          until,
        }
      })
      .await;
    match found {
      Ok(v) => return Ok(v),
      // 不在这台机器上：问下一台。
      Err(e) if matches!(e.code, ErrorCode::NotFound) => continue,
      Err(e)
        if e.code == ErrorCode::Conflict
          && q.filters.until.is_some() =>
      {
        // 先用旧协议确认控制面容器在这台机器上，避免无关旧 agent 挡住查询。
        let present = s
          .hub
          .call::<String>(
            &name,
            AgentOp::ContainerLogs {
              container: id.to_string(),
              tail: 0,
              since: None,
              until: None,
            },
            Duration::from_secs(10),
            None,
            &tokio_util::sync::CancellationToken::new(),
          )
          .await;
        match present {
          Ok(_) => return Err(e),
          Err(probe) if probe.code == ErrorCode::NotFound => continue,
          Err(probe) => {
            tracing::warn!(
              "探测服务器 {name} 控制面容器失败：{}",
              probe.message
            );
            if preferred.as_deref() == Some(name.as_str()) {
              preferred_err = Some(e);
            } else {
              last_err = Some(probe);
            }
          }
        }
      }
      Err(e) if e.code == ErrorCode::InvalidInput => return Err(e),
      Err(e) => {
        tracing::warn!(
          "查询服务器 {name} 上的控制面日志失败：{}",
          e.message
        );
        if preferred.as_deref() == Some(name.as_str()) {
          preferred_err = Some(e);
        } else {
          last_err = Some(e);
        }
      }
    }
  }
  if let Some(err) = preferred_err.or(last_err) {
    return Err(err);
  }
  Err(
    ApiError::new(
      ErrorCode::AgentFailed,
      "找不到和控制面在同一台机器上、在线的 agent",
    )
    .with_hint("控制面所在机器的 agent 要在线，并且是最新版本：wharf server upgrade --all"),
  )
}

pub(super) async fn service_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
  Extension(audit): Extension<crate::audit::AuditSlot>,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  crate::token_scope::require_service(&auth, &name)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let snap = snapshot::load(&s.db).await?;
  let (server, project) =
    crate::multi_logs::service_target(&snap, &name)?;
  if let Some(path) = &q.file {
    if q.container.is_some()
      || q.previous_list
      || q.previous.is_some()
    {
      return Err(
        ApiError::invalid(
          "--file 不能与 --container 或 --previous 同用",
        )
        .into(),
      );
    }
    wharf_api_types::spec::validate_extra_log_path(path)?;
    let spec = &snap.world.services[&name].spec;
    if !spec.extra_logs.contains(path) {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 未声明日志文件 {path}"
        ))
        .with_hint(format!("用 --add-extra-log {path} 声明后再查"))
        .into(),
      );
    }
    crate::data::validate_extra_logs(&name, spec)?;
    audit.require_record(format!("logs {name}:{path}"));
    return Ok(Json(
      file_logs(&s, &snap, &name, server, path, &q).await?,
    ));
  }
  if q.container.is_some()
    && (q.previous_list || q.previous.is_some())
  {
    return Err(
      ApiError::invalid("重建前日志不支持 --container")
        .with_hint("用 --grep 关键字筛选")
        .into(),
    );
  }
  crate::service_container::validate(
    &snap.world.services[&name],
    &name,
    q.container.as_deref(),
  )?;
  if q.previous_list || q.previous.is_some() {
    if q.previous_list && q.filters.active() {
      return Err(
        ApiError::invalid("--previous-list 不能与日志筛选同用")
          .into(),
      );
    }
    let values = crate::log_redact::service_values(
      &snap.world.services[&name].spec,
    );
    return Ok(Json(
      previous_logs(&s, server, project, &q, &values).await?,
    ));
  }
  project_logs(&s, server, project, &q, q.container.clone()).await
}

async fn file_logs(
  s: &AppState,
  snap: &snapshot::Snapshot,
  name: &str,
  server: &str,
  path: &str,
  q: &LogsQuery,
) -> Result<Value, ApiError> {
  use wharf_api_types::agent::{FileTailResult, FilesOp};

  let (since, until) = q.window()?;
  let limit = q.tail.clamp(1, 2000);
  let search = q.search(limit as usize, None)?;
  let window = since.is_some() || until.is_some();
  let lines = if search.is_some() || window {
    2000
  } else {
    limit
  };
  let (result, values): (FileTailResult, _) =
    crate::files_api::read_from_snapshot(
      s,
      snap,
      name,
      FilesOp::ExtraLog {
        service: name.into(),
        path: path.into(),
        lines,
      },
    )
    .await
    .map_err(|e| {
      if e.code == ErrorCode::NotFound {
        ApiError::not_found(format!("日志文件 {path} 尚未创建"))
          .with_hint("确认应用已在该服务的托管数据目录中写入文件")
      } else {
        e
      }
    })?;
  let text = if q.sanitize {
    let ctx = crate::log_redact::SanitizeContext::from_snapshot(snap);
    crate::log_redact::sanitize_text_with(
      &result.content,
      &values,
      &ctx,
    )
  } else {
    crate::log_redact::redact_text_with(&result.content, &values)
  };
  let (logs, has_time) = if window {
    file_log_window(
      &text,
      since.as_deref(),
      until.as_deref(),
      limit as usize,
      search.is_some(),
    )
  } else {
    (text, true)
  };
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let logs =
    crate::log_search::convert_text_timestamps(&logs, offset);
  let mut out = filter_logs(server, search, &logs);
  if !has_time {
    out["hint"] = json!("文件中没有可用于筛选的时间");
  }
  out["file"] = json!(path);
  out["truncated"] =
    json!(result.truncated || out["truncated"] == true);
  Ok(out)
}

fn file_log_window(
  text: &str,
  since: Option<&str>,
  until: Option<&str>,
  limit: usize,
  searching: bool,
) -> (String, bool) {
  use crate::log_search::parse_rfc3339_utc;
  let start = since.and_then(parse_rfc3339_utc);
  let end = until.and_then(parse_rfc3339_utc);
  let mut time = None;
  let mut included = Vec::new();
  for line in text.lines() {
    if let Some(ts) = line
      .split_ascii_whitespace()
      .next()
      .and_then(parse_rfc3339_utc)
    {
      time = Some(ts);
    }
    if time.is_some_and(|ts| {
      start.is_none_or(|start| ts >= start)
        && end.is_none_or(|end| ts <= end)
    }) {
      included.push(line);
    }
  }
  let from = if searching {
    0
  } else {
    included.len().saturating_sub(limit)
  };
  let mut text = included[from..].join("\n");
  if !text.is_empty() {
    text.push('\n');
  }
  (text, time.is_some())
}

#[test]
fn extra_log_filters_timestamps_and_context() {
  let text = "before-window\n2026-01-01T00:00:00Z before\nERROR\nafter\n2026-01-01T01:00:00Z late\n";
  let (logs, has_time) = file_log_window(
    text,
    Some("2026-01-01T00:00:00Z"),
    Some("2026-01-01T00:10:00Z"),
    200,
    true,
  );
  assert!(has_time);
  let mut q: LogsQuery =
    serde_json::from_value(json!({"grep": "ERROR"})).unwrap();
  q.filters =
    crate::log_search::Filters::query(Some("context=1")).unwrap();
  let out = filter_logs("s1", q.search(200, None).unwrap(), &logs);
  assert_eq!(
    out["logs"],
    "2026-01-01T00:00:00Z before\nERROR\nafter\n"
  );
  assert_eq!(out["scanned"], 3);
  assert_eq!(
    file_log_window("无时间\n", None, None, 200, false),
    (String::new(), false)
  );
}

async fn previous_logs(
  s: &AppState,
  server: &str,
  project: String,
  q: &LogsQuery,
  values: &[String],
) -> Result<Value, ApiError> {
  use wharf_api_types::agent::{PrevLogMeta, PrevLogOutput};

  if q.previous_list && q.previous.is_some() {
    return Err(ApiError::invalid(
      "不能同时选择旧日志列表和指定份数",
    ));
  }
  let (since, until) = q.window()?;
  let search =
    q.search(q.tail.clamp(1, 2000) as usize, until.as_deref())?;
  let conn = if until.is_some() {
    s.hub.files_v2_conn_id(server, "按 --until 查旧日志")?
  } else {
    s.hub.runtime_v2_conn_id(server)?
  };
  let fetch_limit = if q.filtering() {
    2000
  } else {
    q.tail.min(2000)
  };
  let op = AgentOp::PreviousLogs {
    project,
    index: q.previous.unwrap_or(1),
    tail: fetch_limit,
    since,
    list: q.previous_list,
    until,
  };
  let cancel = tokio_util::sync::CancellationToken::new();
  let timeout = Duration::from_secs(40);
  if q.previous_list {
    let entries: Vec<PrevLogMeta> = s
      .hub
      .call_bound((server, conn), op, timeout, None, &cancel)
      .await?;
    return Ok(json!({ "server": server, "entries": entries }));
  }
  let out: PrevLogOutput = s
    .hub
    .call_bound((server, conn), op, timeout, None, &cancel)
    .await?;
  let logs = if q.sanitize {
    let snap = snapshot::load_inner(&s.db).await?;
    let ctx =
      crate::log_redact::SanitizeContext::from_snapshot(&snap);
    crate::log_redact::sanitize_text_with(&out.logs, values, &ctx)
  } else {
    crate::log_redact::redact_text_with(&out.logs, values)
  };
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let logs =
    crate::log_search::convert_text_timestamps(&logs, offset);
  let mut v = filter_logs(server, search, &logs);
  mark_tail_truncated(
    &mut v,
    &logs,
    fetch_limit as usize,
    q.filtering(),
  );
  v["previous"] = json!({ "index": out.index, "at": out.at, "reason": out.reason, "available": out.available });
  Ok(v)
}

async fn multi_service_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(services): Query<crate::multi_logs::Services>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  if q.container.is_some() {
    return Err(
      ApiError::invalid("--container 只能用于单个服务").into(),
    );
  }
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  if q.previous_list || q.previous.is_some() {
    return Err(
      ApiError::invalid("查看重建前日志每次只能指定一个服务").into(),
    );
  }
  Ok(Json(
    crate::multi_logs::fetch(&s, &auth, services, q).await?,
  ))
}

pub(crate) async fn deployments(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Vec<DeploymentView>> {
  auth.require(Perm::Read)?;
  let rows = s
    .db
    .call(move |c| {
      let instance_id: String = c.query_row(
        "SELECT json_extract(meta, '$.instance_id') FROM resources WHERE kind = 'service' AND name = ?1",
        [&name], |r| r.get(0),
      ).optional().map_err(sql_err)?.ok_or_else(|| service_not_found(&name))?;
      let mut stmt = c
        .prepare(
          "SELECT id, service, server, run_id, compose, images, created_at, spec, hash, commit_sha, started, original_service FROM deployments
           WHERE service = ?1 AND instance_id = ?2 ORDER BY id DESC LIMIT 50",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![name, instance_id], |r| {
          Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, bool>(10)?,
            r.get::<_, Option<String>>(11)?,
          ))
        })
        .map_err(sql_err)?;
      rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  let mut out = Vec::new();
  for (
    id,
    service,
    server,
    run_id,
    compose,
    images,
    created,
    spec,
    hash,
    commit,
    started,
    original_service,
  ) in rows
  {
    let mut images: Vec<wharf_api_types::agent::ImageInfo> =
      serde_json::from_str(&images).map_err(json_err)?;
    wharf_api_types::agent::normalize_image_digests(&mut images);
    out.push(DeploymentView {
      started,
      original_service,
      id,
      service,
      server,
      run_id,
      compose: crate::log_redact::redact_text(&compose),
      images,
      spec: spec
        .and_then(|s| serde_json::from_str(&s).ok())
        .map(|spec| crate::service_monitor::heartbeat::redact(&spec)),
      hash,
      created_at: to_time(created),
      commit,
    });
  }
  Ok(Json(out))
}

// GATEWAYS

#[derive(Default, Deserialize)]
#[serde(default)]
struct GatewayListQuery {
  server: Option<String>,
  kind: Option<String>,
}

async fn list_gateways(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<GatewayListQuery>,
) -> ApiResult<Vec<GatewayView>> {
  auth.require(Perm::Read)?;
  if q.kind.as_deref().is_some_and(|kind| {
    !matches!(kind, "caddy" | "cloudflare_tunnel")
  }) {
    return Err(
      ApiError::invalid("网关类型须为 caddy 或 cloudflare_tunnel")
        .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let live = views::cached_live(&s, &snap.world).await;
  Ok(Json(
    snap
      .world
      .gateways
      .keys()
      .filter_map(|n| {
        views::gateway_view(&snap, &net, n, Some(&live))
      })
      .filter(|v| {
        q.server
          .as_ref()
          .is_none_or(|server| v.spec.server == *server)
          && q
            .kind
            .as_deref()
            .is_none_or(|kind| v.spec.kind.as_str() == kind)
      })
      .collect(),
  ))
}

pub(crate) fn gateway_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("网关 {name} 不存在"))
    .suggest("wharf gateway list")
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GatewayQuery {
  refresh: bool,
  tag: Option<String>,
}

async fn show_gateway(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<GatewayQuery>,
) -> ApiResult<GatewayView> {
  auth.require(Perm::Read)?;
  let refresh = q.refresh || q.tag.is_some();
  if refresh {
    auth.require(Perm::Plan)?;
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let live = views::cached_live(&s, &snap.world).await;
  let mut gateway =
    views::gateway_view(&snap, &net, &name, Some(&live))
      .ok_or_else(|| gateway_not_found(&name))?;
  gateway.image = Some(if refresh {
    crate::updates::gateway_version(
      &s,
      &snap,
      &name,
      q.tag.as_deref(),
    )
    .await?
  } else {
    crate::updates::gateway_image_view(&name, &gateway.spec)
  });
  Ok(Json(gateway))
}

async fn gateway_config(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.gateways.contains_key(&name) {
    return Err(gateway_not_found(&name).into());
  }
  let net = snap.net(&snap.world);
  let r = snapshot::gateway_render(&snap.world, &net, &name)?;
  let kind = snap.world.gateways[&name].spec.kind;
  Ok(Json(json!({
    "gateway": name,
    "kind": kind.as_str(),
    "config": snapshot::redacted_config(&r.config, &net),
    "compose": r.compose,
  })))
}

async fn gateway_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .gateways
    .get(&name)
    .ok_or_else(|| gateway_not_found(&name))?;
  project_logs(&s, &row.spec.server, gateway_project(&name), &q, None)
    .await
}

// ROUTES

#[derive(Default, Deserialize)]
#[serde(default)]
struct RouteListQuery {
  gateway: Option<String>,
  service: Option<String>,
  public: bool,
  internal: bool,
  unprotected: bool,
  disabled: bool,
}

fn matches_route(q: &RouteListQuery, v: &RouteView) -> bool {
  q.gateway
    .as_ref()
    .is_none_or(|gateway| v.gateway.as_ref() == Some(gateway))
    && q.service.as_deref().is_none_or(|service| {
      v.spec.service == service
        || v
          .spec
          .paths
          .iter()
          .any(|p| p.service.as_deref() == Some(service))
    })
    && (!q.public || !v.spec.internal)
    && (!q.internal || v.spec.internal)
    && (!q.disabled || v.spec.disabled)
    && (!q.unprotected
      || (!v.spec.internal
        && !v.spec.is_inactive()
        && !v.spec.auth
        && v.spec.share_pin_hash.is_none()
        && v.spec.sso.as_ref().is_none_or(|s| s.public)))
}

async fn list_routes(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RouteListQuery>,
) -> ApiResult<Vec<RouteView>> {
  auth.require(Perm::Read)?;
  if q.internal && (q.public || q.unprotected) {
    return Err(
      ApiError::invalid(
        "--internal 不能与 --public 或 --unprotected 同时指定",
      )
      .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let mut views: Vec<RouteView> = snap
    .world
    .routes
    .iter()
    .filter(|(_, route)| {
      auth.services.as_ref().is_none_or(|allowed| {
        crate::token_scope::route_spec_in_scope(allowed, &route.spec)
      })
    })
    .filter_map(|(h, _)| views::route_view(&snap, &net, h))
    .map(|mut view| {
      wharf_api_types::filter_note(
        &mut view.note,
        &mut view.has_sealed_note,
        auth.human,
      );
      view
    })
    .filter(|v| matches_route(&q, v))
    .collect();
  if q.service.is_some() {
    views.sort_by(|a, b| {
      b.primary
        .cmp(&a.primary)
        .then_with(|| a.spec.hostname.cmp(&b.spec.hostname))
    });
  }
  Ok(Json(views))
}

// ACCOUNTS

fn mask(token: &str) -> String {
  let tail: String = token
    .chars()
    .rev()
    .take(4)
    .collect::<Vec<_>>()
    .into_iter()
    .rev()
    .collect();
  format!("…{tail}")
}

pub(crate) fn account_view(a: &db::AccountRow) -> AccountView {
  use wharf_providers::gcp::Compute;
  let gcp = a.kind == "gcp";
  let aliyun = a.kind == "aliyun";
  let (account_id, region) = if aliyun {
    crate::cloud::aliyun::account(&a.token)
      .map(|(id, region)| (Some(id), Some(region)))
      .unwrap_or_default()
  } else {
    (None, None)
  };
  let (project, project_number) =
    match gcp.then(|| Compute::parse(&a.token).ok()).flatten() {
      Some(Compute::WharfFederation {
        project_id,
        project_number,
      }) => (Some(project_id), Some(project_number)),
      Some(Compute::ServiceAccount { project_id, .. }) => {
        (Some(project_id), None)
      }
      None => (None, None),
    };
  AccountView {
    account_id,
    region,
    name: a.name.clone(),
    display_name: a
      .display_name
      .clone()
      .or_else(|| aliyun.then(|| "阿里云".into())),
    kind: a.kind.clone(),
    federation: (gcp || aliyun)
      .then_some(aliyun || project_number.is_some()),
    project,
    project_number,
    token: if gcp || aliyun {
      "****".into()
    } else {
      mask(&a.token)
    },
    zones: a.zones.clone(),
    warnings: a.warnings.clone(),
    updated_at: to_time(a.updated_at),
  }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameAccount {
  display_name: String,
}

async fn rename_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<crate::audit::AuditSlot>,
  Path(name): Path<String>,
  Json(req): Json<RenameAccount>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  if req.display_name.chars().any(char::is_control) {
    return Err(ApiError::invalid("显示名不能包含控制字符").into());
  }
  let label = req.display_name.trim();
  if label.chars().count() > 48 {
    return Err(ApiError::invalid("显示名最多 48 个字符").into());
  }
  let label = (!label.is_empty()).then(|| label.to_owned());
  audit.set_detail(format!("修改厂商账号 {name} 的显示名"));
  Ok(Json(
    s.db
      .call(move |c| {
        // 只改显示名，不改变云操作计划校验的凭据版本。
        let changed = c
          .execute(
            "UPDATE accounts SET display_name = ?1 WHERE name = ?2",
            params![label, name],
          )
          .map_err(sql_err)?;
        if changed == 0 {
          return Err(ApiError::not_found("账号不存在"));
        }
        Ok(json!({"name":name, "display_name":label}))
      })
      .await?,
  ))
}

#[derive(Deserialize)]
struct AccountsQuery {
  #[serde(default)]
  all: bool,
}

async fn list_accounts(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<AccountsQuery>,
) -> ApiResult<Vec<AccountView>> {
  auth.require(Perm::Read)?;
  let accounts =
    s.db.call_credentials(|c, key| db::accounts(c, key)).await?;
  // 旧版页面和 CLI 直接取首个账号建隧道。
  let all = query.all && crate::cloud::require_admin(&auth).is_ok();
  Ok(Json(
    accounts
      .iter()
      .filter(|a| all || snapshot::is_dns_account_kind(&a.kind))
      .map(account_view)
      .collect(),
  ))
}

#[derive(Deserialize)]
struct AddAccount {
  name: String,
  #[serde(default = "default_kind")]
  kind: String,
  token: String,
}

fn default_kind() -> String {
  "cloudflare".into()
}

async fn discover(
  s: &AppState,
  kind: &str,
  token: &str,
) -> Result<wharf_providers::Discovery, ApiError> {
  if kind == "aliyun" {
    crate::cloud::aliyun::inspect(s, token).await?;
    return Ok(wharf_providers::Discovery::default());
  }
  let factory = wharf_providers::factory(kind).ok_or_else(|| {
    ApiError::invalid(format!("不支持的厂商类型 {kind}")).with_hint(
      format!(
        "支持 {}",
        wharf_providers::REGISTRY
          .iter()
          .map(|f| f.kind)
          .collect::<Vec<_>>()
          .join(" 和 ")
      ),
    )
  })?;
  if kind == "gcp" {
    let session = crate::cloud::connect::open(s, token).await?;
    crate::cloud::read(session.inventory()).await?;
    return Ok(wharf_providers::Discovery::default());
  }
  if kind == "cloudflare"
    && (token.starts_with('{') || token.contains("PRIVATE KEY"))
  {
    return Err(ApiError::invalid(
      "Cloudflare 只接受 API token，请检查厂商类型",
    ));
  }
  snapshot::with_timeout_for(
    kind,
    "发现 zone",
    (factory.discover)(token.to_string()),
  )
  .await
}

async fn save_account(
  s: &AppState,
  name: String,
  kind: String,
  token: String,
) -> Result<AccountView, ApiError> {
  let found = discover(s, &kind, &token).await?;
  let _lock = matches!(kind.as_str(), "gcp" | "aliyun")
    .then(|| {
      s.locks
        .acquire(crate::locks::LockSpec::apply([]), "更新云账号")
    })
    .transpose()?;
  let row = db::AccountRow {
    display_name: None,
    name,
    kind,
    token,
    zones: found.zones,
    warnings: found.warnings,
    updated_at: now_ms(),
  };
  let row = s
    .db
    .call_credentials(move |c, key| key.put_account(c, row))
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(account_view(&row))
}

async fn add_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<AddAccount>,
) -> ApiResult<AccountView> {
  auth.require(Perm::Admin)?;
  validate_name("账号", &req.name)?;
  if req.kind == "aliyun" {
    return Err(
      ApiError::invalid("阿里云账号只能通过授权命令关联").into(),
    );
  }
  if req.kind == "gcp" {
    crate::cloud::require_admin(&auth)?;
    if req.token.len() > 32 * 1024 {
      return Err(
        ApiError::invalid("Google Cloud 密钥文件过大").into(),
      );
    }
    if !matches!(
      wharf_providers::gcp::Compute::parse(&req.token),
      Ok(wharf_providers::gcp::Compute::ServiceAccount { .. })
    ) {
      return Err(
        ApiError::invalid(
          "这里只接受服务账号密钥文件，免密钥关联请使用授权命令",
        )
        .into(),
      );
    }
  }
  let token = req.token.trim().to_string();
  if token.is_empty() {
    return Err(ApiError::invalid("token 为空").into());
  }
  Ok(Json(save_account(&s, req.name, req.kind, token).await?))
}

async fn rediscover_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<AccountView> {
  auth.require(Perm::Admin)?;
  let accounts =
    s.db.call_credentials(|c, key| db::accounts(c, key)).await?;
  let account =
    accounts.into_iter().find(|a| a.name == name).ok_or_else(
      || ApiError::not_found(format!("账号 {name} 不存在")),
    )?;
  if matches!(account.kind.as_str(), "gcp" | "aliyun") {
    crate::cloud::require_admin(&auth)?;
  }
  Ok(Json(
    save_account(&s, account.name, account.kind, account.token)
      .await?,
  ))
}

async fn remove_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  // 还有网关、隧道或 DNS 记录靠这个账号管理时，删了就没法再改它们。
  let snap = snapshot::load(&s.db).await?;
  let mut users: Vec<String> = snap
    .world
    .gateways
    .iter()
    .filter(|(_, g)| g.spec.account.as_deref() == Some(name.as_str()))
    .map(|(g, _)| format!("网关 {g}"))
    .collect();
  users.extend(
    snap
      .tunnels
      .iter()
      .filter(|(g, t)| {
        t.account == name && !snap.world.gateways.contains_key(*g)
      })
      .map(|(g, _)| format!("网关 {g} 留下的隧道")),
  );
  users.extend(
    snap
      .pending
      .tunnel_deletes
      .iter()
      .filter(|p| p.account == name)
      .map(|p| format!("网关 {} 留下的待清理隧道", p.gateway)),
  );
  users.extend(
    snap
      .owned
      .iter()
      .filter(|r| r.account == name)
      .map(|r| format!("DNS 记录 {}", r.hostname)),
  );
  users.extend(
    snap
      .world
      .edge_apps
      .iter()
      .filter(|(_, a)| a.spec.account == name)
      .map(|(app, _)| format!("边缘应用 {app}")),
  );
  users.extend(
    snap
      .edge_domains
      .iter()
      .filter(|d| d.account == name)
      .map(|d| format!("边缘域名 {}", d.hostname)),
  );
  users.extend(
    snap
      .edge_routes
      .iter()
      .filter(|r| r.account == name)
      .map(|r| format!("边缘路由 {}", r.pattern)),
  );
  if !users.is_empty() {
    users.sort();
    users.dedup();
    return Err(
      ApiError::invalid(format!(
        "账号 {name} 还在使用：{}",
        users.join("、")
      ))
      .with_hint("先移除相关网关、边缘应用和域名并执行 wharf plan --apply 清理，再删除账号")
      .into(),
    );
  }
  let db_name = name.clone();
  let kind: Option<String> = s
    .db
    .call({
      let name = name.clone();
      move |c| {
        c.query_row(
          "SELECT kind FROM accounts WHERE name = ?1",
          [name],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)
      }
    })
    .await?;
  let Some(kind) = kind else {
    return Ok(Json(json!({ "removed": false })));
  };
  let cloud = matches!(kind.as_str(), "gcp" | "aliyun");
  let aliyun = kind == "aliyun";
  let cloudflare = kind == "cloudflare";
  let _lock = if cloud {
    crate::cloud::require_admin(&auth)?;
    Some(
      s.locks
        .acquire(crate::locks::LockSpec::apply([]), "删除云账号")?,
    )
  } else {
    None
  };
  let removed = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let removed = tx
        .execute(
          "DELETE FROM accounts WHERE name = ?1 AND kind = ?2",
          params![db_name, kind],
        )
        .map_err(sql_err)?;
      tx.execute(
        "DELETE FROM edge_cache WHERE key = ?1",
        params![format!("account:{db_name}")],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(removed)
    })
    .await?;
  if removed > 0 && cloudflare {
    crate::vendor_checks::forget_cloudflare(&s, &name).await;
  }
  let _ = snapshot::sync_runtime(&s.db).await;
  if removed > 0 && aliyun {
    crate::rules::lifecycle::clear(&s, "aliyun_auth_invalid", &name)
      .await;
    return Ok(Json(
      json!({"removed":true, "warning":"阿里云授权需另外在 Cloud Shell 运行撤销命令清除"}),
    ));
  }
  Ok(Json(json!({ "removed": removed > 0 })))
}

// SECRETS

#[derive(Default, Deserialize)]
struct SecretListQuery {
  prefix: Option<String>,
  unused: Option<String>,
  include_system: Option<String>,
}

async fn list_secrets(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<SecretListQuery>,
) -> ApiResult<Vec<SecretView>> {
  auth.require(Perm::Read)?;
  let yes = |flag| matches!(flag, Some("1" | "true"));
  let unused = yes(q.unused.as_deref());
  if unused && auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "按孤儿密钥筛选需要全局视野",
      )
      .with_hint("请改用不限服务的令牌执行 wharf secret unused")
      .into(),
    );
  }
  let mut list = read_secret_views(&s).await?;
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_secrets(allowed, &mut list);
  }
  let include_system = yes(q.include_system.as_deref());
  list.retain(|row| {
    q.prefix
      .as_ref()
      .is_none_or(|prefix| row.name.starts_with(prefix))
      && (!unused
        || (include_system || !row.managed && row.system.is_none())
          && row.used_by.is_empty()
          && row.other_refs.is_empty())
  });
  Ok(Json(list))
}

async fn read_secret_views(
  s: &AppState,
) -> Result<Vec<SecretView>, ApiError> {
  s.db.call_credentials(|c, key| {
    let world = crate::world::World::from_rows(db::all_resources(c)?)?;
    let tasks = crate::tasks::load_rows(c)?;
    let previous = db::previous_secrets(c, key, now_ms())?;
    let values = db::secrets(c, key)?;
    let restrictions = crate::secret_restrictions::load(c)?;
    let hook_refs = crate::deploy_hook::all_secret_refs(c)?;
    let registry_refs = crate::registry_creds::all_secret_refs(c)?;
    let pubsvc_refs = crate::public_services::all_secret_refs(c)?;
    let mut stmt = c.prepare("SELECT name, updated_at, prev_expires_at FROM secrets ORDER BY name")
      .map_err(sql_err)?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<i64>>(2)?))
    }).map_err(sql_err)?;
    rows.map(|row| {
      let (name, updated_at, prev_expires_at) = row.map_err(sql_err)?;
      let old = previous.get(&name);
      let mut other_refs = crate::secret_policy::other_secret_refs(
        &world,
        tasks.iter().map(|(name, spec, _)| (name.as_str(), &spec.how)),
        &name,
      );
      if let Some(services) = hook_refs.get(&name) {
        other_refs.extend(
          services.iter().map(|svc| format!("deploy_hook:{svc}")),
        );
      }
      if let Some(hosts) = registry_refs.get(&name) {
        other_refs.extend(
          hosts.iter().map(|host| format!("registry:{host}")),
        );
      }
      if let Some(providers) = pubsvc_refs.get(&name) {
        other_refs.extend(
          providers.iter().map(|p| format!("pubsvc:{p}")),
        );
      }
      if hook_refs.contains_key(&name)
        || registry_refs.contains_key(&name)
        || pubsvc_refs.contains_key(&name)
      {
        other_refs.sort();
      }
      Ok(SecretView {
        allowed_services: restrictions.get(&name)
          .map(|allowed| allowed.iter().cloned().collect()),
        fingerprint: values.get(&name).map(|value| db::secret_fingerprint(value)),
        has_previous: old.is_some(),
        prev_expires_at: old.and(prev_expires_at).map(to_time),
        prev_fingerprint: old.map(|value| db::secret_fingerprint(value)),
        other_refs,
        used_by: secret_users(&world, &name),
        managed: managed_secret(&name),
        system: system_secret(&name).map(str::to_string),
        name,
        updated_at: to_time(updated_at),
      })
    }).collect::<Result<Vec<_>, ApiError>>()
  }).await
}

fn secret_users(
  world: &crate::world::World,
  name: &str,
) -> Vec<String> {
  world
    .services
    .iter()
    .filter(|(_, row)| {
      crate::secret_policy::service_uses_secret(&row.spec, name)
    })
    .map(|(service, _)| service.clone())
    .collect()
}

#[derive(Deserialize)]
struct SetSecret {
  value: String,
  keep_days: Option<u16>,
}

pub(crate) fn check_secret_name(name: &str) -> Result<(), ApiError> {
  let ok = !name.is_empty()
    && name.len() <= 64
    && name
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
  if ok {
    Ok(())
  } else {
    Err(ApiError::invalid(format!(
      "密钥名 {name} 不合法，只能用字母、数字、_ 和 -"
    )))
  }
}

async fn set_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<SetSecret>,
) -> ApiResult<SecretView> {
  auth.require(Perm::Admin)?;
  let response = write_secret(&s, name, req, true).await?;
  Ok(Json(response.secret))
}

async fn rotate_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<SetSecret>,
) -> ApiResult<RotateSecretResponse> {
  auth.require(Perm::Admin)?;
  Ok(Json(write_secret(&s, name, req, false).await?))
}

async fn write_secret(
  s: &AppState,
  name: String,
  req: SetSecret,
  create: bool,
) -> Result<RotateSecretResponse, AppError> {
  check_secret_name(&name)?;
  refuse_managed(&name)?;
  if name == crate::protection::ACL_SECRET
    && !req.value.split_once(':').is_some_and(|(id, secret)| {
      !id.trim().is_empty()
        && !secret.trim().is_empty()
        && !req.value.contains(char::is_whitespace)
    })
  {
    return Err(
      ApiError::invalid(
        "ACL 写入凭据格式应为 client_id:client_secret",
      )
      .into(),
    );
  }
  if req.keep_days.is_some_and(|days| days > 30) {
    return Err(
      ApiError::invalid("保留天数须在 0 到 30 之间")
        .with_hint("0 表示不保留旧值，默认保留 7 天")
        .into(),
    );
  }
  if name.starts_with(crate::tailscale::HEADSCALE_PREFIX) {
    crate::tailscale::parse_headscale(&req.value)?;
  }
  let value = if crate::render::is_auth_secret(&name) {
    crate::login::hash_basic_auth(req.value).await?
  } else {
    req.value
  };
  let n = name.clone();
  s.db
    .call_credentials(move |c, key| {
      crate::protection::guard_acl_secret_change(c, &n)?;
      let now = now_ms();
      let keep_days = match req.keep_days {
        Some(days) => days,
        None => {
          crate::config_api::number(c, "retention.secret_keep_days")?
        }
      };
      let until = (keep_days > 0)
        .then(|| now + i64::from(keep_days) * 86_400_000);
      key.rotate_secret(c, &n, &value, now, until, create)
    })
    .await?;
  let _ = snapshot::sync_runtime(&s.db).await;
  secret_rotation_response(s, name).await
}

async fn rollback_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<RotateSecretResponse> {
  auth.require(Perm::Admin)?;
  refuse_managed(&name)?;
  let n = name.clone();
  let result = s
    .db
    .call_credentials(move |c, key| {
      crate::protection::guard_acl_secret_change(c, &n)?;
      key.rollback_secret(c, &n, now_ms())
    })
    .await;
  let _ = snapshot::sync_runtime(&s.db).await;
  result?;
  Ok(Json(secret_rotation_response(&s, name).await?))
}

async fn clear_secret_previous(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  refuse_managed(&name)?;
  let cleared =
    s.db.call(move |c| db::clear_secret_prev(c, &name)).await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(json!({ "cleared": cleared })))
}

async fn secret_rotation_response(
  s: &AppState,
  name: String,
) -> Result<RotateSecretResponse, AppError> {
  let secret = read_secret_view(s, &name).await?;
  let snap = snapshot::load(&s.db).await?;
  let (affected_services, affected_gateways) =
    crate::secret_import::affected(&snap.world, |secret| {
      secret == name
    });
  let affected_edge_apps =
    crate::secret_import::affected_edge_apps(&snap.world, |secret| {
      secret == name
    });
  let needs_plan = !affected_services.is_empty()
    || !affected_gateways.is_empty()
    || !affected_edge_apps.is_empty()
    || secret
      .other_refs
      .iter()
      .any(|r| r.starts_with("egress_proxy:"));
  Ok(RotateSecretResponse {
    other_refs: secret.other_refs.clone(),
    secret,
    needs_plan,
    affected_services,
    affected_gateways,
    affected_edge_apps,
    suggest: needs_plan
      .then(|| "wharf plan".into())
      .into_iter()
      .collect(),
  })
}

async fn read_secret_view(
  s: &AppState,
  name: &str,
) -> Result<SecretView, ApiError> {
  read_secret_views(s)
    .await?
    .into_iter()
    .find(|v| v.name == name)
    .ok_or_else(|| ApiError::not_found(format!("密钥 {name} 不存在")))
}

async fn generate_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<SecretView> {
  auth.require(Perm::Admin)?;
  if name.starts_with(crate::tailscale::HEADSCALE_PREFIX) {
    return Err(
      ApiError::invalid("Headscale 须同时提供登录地址和预授权密钥")
        .into(),
    );
  }
  check_secret_name(&name)?;
  refuse_managed(&name)?;
  crate::secret_policy::reject_system_secret(&name, "随机生成")?;
  let now = now_ms();
  let n = name.clone();
  s.db
    .call_credentials(move |c, key| {
      store_generated_secret(c, key, &n, now)
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(read_secret_view(&s, &name).await?))
}

fn store_generated_secret(
  c: &mut rusqlite::Connection,
  key: &db::CredentialsKey,
  name: &str,
  now: i64,
) -> Result<(), ApiError> {
  let tx = c.transaction().map_err(sql_err)?;
  let exists: bool = tx
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
      [name],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if exists {
    return Err(ApiError::invalid(format!("密钥 {name} 已存在")));
  }
  let mut bytes = [0; 32];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("无法生成随机密钥"))?;
  key.put_secret(&tx, name, &hex::encode(bytes), now, false)?;
  tx.commit().map_err(sql_err)
}

async fn remove_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  refuse_managed(&name)?;
  let db_name = name.clone();
  let removed = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      crate::protection::guard_acl_secret_change(&tx, &db_name)?;
      let world =
        crate::world::World::from_rows(db::all_resources(&tx)?)?;
      let tasks = crate::tasks::load_rows(&tx)?;
      let mut used: Vec<String> = secret_users(&world, &db_name)
        .into_iter()
        .map(|svc| format!("服务 {svc}"))
        .collect();
      used.extend(crate::secret_policy::other_secret_refs(
        &world,
        tasks.iter().map(|(n, spec, _)| (n.as_str(), &spec.how)),
        &db_name,
      ));
      for svc in crate::deploy_hook::secret_refs(&tx, &db_name)? {
        used.push(format!("deploy_hook:{svc}"));
      }
      for host in crate::registry_creds::secret_refs(&tx, &db_name)? {
        used.push(format!("registry:{host}"));
      }
      let pubsvc =
        crate::public_services::secret_refs(&tx, &db_name)?;
      for p in pubsvc.providers {
        used.push(format!("pubsvc:{p}"));
      }
      for (p, svc) in pubsvc.bindings {
        used.push(format!("pubsvc:{p}/{svc}"));
      }
      if !used.is_empty() {
        used.sort();
        used.dedup();
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("密钥 {db_name} 仍被使用：{}", used.join("、")),
          )
          .with_hint(
            "先从相关服务、任务或配置中移除该密钥引用后再删除",
          ),
        );
      }
      let removed = tx
        .execute(
          "DELETE FROM secrets WHERE name = ?1",
          params![db_name],
        )
        .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(removed)
    })
    .await?;
  if removed > 0 && name == "TAILSCALE_OAUTH" {
    crate::vendor_checks::forget_oauth(&s).await;
  }
  let _ = snapshot::sync_runtime(&s.db).await;
  Ok(Json(json!({ "removed": removed > 0 })))
}

#[derive(Deserialize)]
struct RevokeAllRequest {
  confirm: Option<String>,
}

async fn revoke_all_credentials(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<RevokeAllRequest>,
) -> Result<Response, AppError> {
  auth.require(Perm::Admin)?;
  if req.confirm.as_deref() != Some("revoke-all") {
    return Err(
      ApiError::invalid(
        r#"必须传入 confirm = "revoke-all" 以确认作废全部登录凭证"#,
      )
      .with_hint(
        "该操作会退出所有网页会话并作废全部 API 令牌和门禁凭证",
      )
      .into(),
    );
  }
  let revoked = s.db.call_credentials(revoke_credentials).await?;
  let source = crate::login::source(peer.ip(), &headers);
  crate::audit::login_event(
    &s,
    "credentials_revoke_all",
    &auth.name,
    source.clone(),
  )
  .await;
  crate::security_receipt::send(
    &s,
    &auth.name,
    &source,
    "已作废全部登录凭证（会话、令牌、门禁密钥）".into(),
  )
  .await;
  Ok((
    [(axum::http::header::SET_COOKIE, crate::login::expired_session_cookie(peer.ip(), &headers))],
    Json(json!({
      "revoked": revoked,
      "next": "网页请用管理员密码重新登录；CLI 请在页面重新生成令牌后执行 wharf login",
    })),
  ).into_response())
}

fn revoke_credentials(
  c: &mut rusqlite::Connection,
  key: &db::CredentialsKey,
) -> Result<Value, ApiError> {
  let tx = c.transaction().map_err(sql_err)?;
  let sessions =
    tx.execute("DELETE FROM sessions", []).map_err(sql_err)?;
  let api_tokens =
    tx.execute("DELETE FROM api_tokens", []).map_err(sql_err)?;
  let gate_keys =
    tx.execute("DELETE FROM gate_keys", []).map_err(sql_err)?;
  let join_tokens = tx.execute(
    "UPDATE agents SET join_token_hash = NULL, join_expires_at = NULL WHERE join_token_hash IS NOT NULL",
    [],
  ).map_err(sql_err)?;
  crate::gate::passes::revoke_all(&tx, crate::db::now_ms())?;
  crate::gate::revocations::record_all(&tx)?;
  crate::gate::revocations::rotate_refresh_seed(&tx, key)?;
  crate::oidc::rotate_refresh_seed(&tx, key)?;
  crate::oidc::revoke_all_tokens(&tx, crate::db::now_ms())?;
  tx.commit().map_err(sql_err)?;
  crate::gate::clear_tickets();
  crate::oidc::clear_codes();
  crate::device_auth::clear_pending();
  Ok(
    json!({ "sessions": sessions, "api_tokens": api_tokens, "gate_keys": gate_keys, "join_tokens": join_tokens }),
  )
}

// PLAN / APPLY / RUNS

async fn auto_update_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<wharf_api_types::view::AutoUpdateResult>> {
  auth.require(Perm::Apply)?;
  Ok(Json(crate::auto_update::run(&s).await))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PlanInput {
  Cloud(wharf_api_types::cloud::CloudPlan),
  ForceRemove(crate::force_remove::Request),
  Protected(wharf_api_types::protection::ProtectionPlan),
  Standard(Box<PlanRequest>),
}

async fn make_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<BriefQuery>,
  axum::Extension(audit): axum::Extension<crate::audit::AuditSlot>,
  headers: axum::http::HeaderMap,
  Json(input): Json<PlanInput>,
) -> ApiResult<Plan> {
  auth.require(Perm::Plan)?;
  let req = match input {
    PlanInput::Cloud(req) => {
      crate::cloud::require_admin(&auth)?;
      if query.preview_secrets.is_some() {
        return Err(ApiError::invalid("云操作不支持密钥预览").into());
      }
      let mut planned = crate::cloud::plan(&s, req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 云服务器 {}",
        planned.plan.plan_id,
        planned.plan.needs_confirm.join("、")
      ));
      if query.brief() {
        planner::compact_plan(&mut planned.plan);
      }
      return Ok(Json(planned.plan));
    }
    PlanInput::ForceRemove(req) => {
      if query.preview_secrets.is_some() {
        return Err(
          ApiError::invalid("强制移除不支持密钥预览").into(),
        );
      }
      crate::force_remove::require_admin(&auth)?;
      let mut planned = crate::force_remove::plan(&s, req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 强制移除 {}",
        planned.plan.plan_id,
        planned.plan.needs_confirm.join("、")
      ));
      if query.brief() {
        planner::compact_plan(&mut planned.plan);
      }
      return Ok(Json(planned.plan));
    }
    PlanInput::Protected(req) => {
      if query.preview_secrets.is_some() {
        return Err(
          ApiError::invalid("高危操作不支持密钥预览").into(),
        );
      }
      let planned = crate::protection::plan(&s, &auth, req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 高危运维",
        planned.plan.plan_id
      ));
      let mut plan = planned.plan;
      if query.brief() {
        planner::compact_plan(&mut plan);
      }
      return Ok(Json(plan));
    }
    PlanInput::Standard(req) => *req,
  };
  standard_plan(s, auth, query, audit, cli_api(&headers), req).await
}

/// 手动撤销与普通计划共用请求预检、范围校验和返回内容裁剪。
pub(crate) async fn standard_plan(
  s: Arc<AppState>,
  auth: Auth,
  query: BriefQuery,
  audit: crate::audit::AuditSlot,
  cli_version: Option<u32>,
  req: PlanRequest,
) -> ApiResult<Plan> {
  if let Err(error) =
    planner::require_plan_request(&s, &auth, &req).await
  {
    audit.skip_record();
    return Err(error.into());
  }
  if !auth.human {
    guard_dangerous(&s, &req).await?;
  }
  let mut snap = snapshot::load(&s.db).await?;
  if cli_version == Some(2) {
    require_cli_runtime_options(&snap.world, &req)?;
  }
  if let Some(names) = &query.preview_secrets {
    auth.require(Perm::Admin)?;
    audit.skip_record();
    let names = names.split(',').collect::<Vec<_>>();
    if names.len() > 200 {
      return Err(
        ApiError::invalid("每次最多预览 200 条密钥").into(),
      );
    }
    for name in names {
      check_secret_name(name)?;
      crate::secret_policy::refuse_managed(name)?;
      if !crate::render::is_auth_secret(name) {
        crate::secret_policy::reject_system_secret(
          name,
          "同步环境变量",
        )?;
      }
      snap
        .secrets
        .entry(name.to_string())
        .or_insert_with(|| "***".into());
    }
  }
  if let Err(error) =
    crate::token_scope::require_plan_request(&auth, &snap.world, &req)
  {
    audit.skip_record();
    return Err(error.into());
  }
  if req.changes.iter().any(|change| {
    matches!(
      change,
      wharf_api_types::spec::Change::UpsertRoute {
        basic_auth: Some(_),
        ..
      } | wharf_api_types::spec::Change::UpsertRoute {
        sso_account: Some(_),
        ..
      }
    )
  }) {
    auth.require(Perm::Admin)?;
  }
  let mut visible_routes = std::collections::BTreeSet::new();
  if let Some(services) = &auth.services {
    visible_routes.extend(
      snap
        .world
        .routes
        .iter()
        .filter(|(_, row)| {
          crate::token_scope::route_spec_in_scope(services, &row.spec)
        })
        .map(|(host, _)| host.clone()),
    );
    let submitted_routes = req
      .changes
      .iter()
      .filter_map(|change| match change {
        wharf_api_types::spec::Change::UpsertRoute {
          spec, ..
        } => Some(spec),
        _ => None,
      })
      .chain(req.partial.iter().flat_map(|fleet| &fleet.routes));
    visible_routes.extend(submitted_routes.filter_map(|spec| {
      crate::token_scope::route_spec_in_scope(services, spec)
        .then(|| {
          crate::world::normalize_route_hostname(&spec.hostname).ok()
        })
        .flatten()
    }));
  }
  let planned = if req.service_action.is_some() {
    planner::make_service_action_plan(
      &s,
      req,
      snap,
      auth.services.as_ref(),
      auth.has(Perm::Admin),
    )
    .await
  } else {
    planner::make_plan_inner(
      &s,
      req,
      snap,
      true,
      auth.has(Perm::Admin),
    )
    .await
  }
  .map_err(|error| {
    crate::missing_refs::scope_error(
      error,
      auth.services.as_ref(),
      &visible_routes,
    )
  })?;
  crate::token_scope::require_plan(
    &auth,
    &planned.plan,
    &planned.route_effects,
  )?;
  if query.preview_secrets.is_none() {
    planner::save(&s, &planned).await?;
  }
  let mut seen = std::collections::BTreeSet::new();
  let addresses = planned
    .plan
    .items
    .iter()
    .map(|item| item.address.as_str())
    .filter(|address| seen.insert(*address))
    .take(20)
    .collect::<Vec<_>>()
    .join(",");
  let note = planned
    .plan
    .note
    .as_deref()
    .map(|n| format!(" 备注：{n}"))
    .unwrap_or_default();
  audit.set_detail(format!(
    "plan={} {addresses}{note}",
    planned.plan.plan_id
  ));
  let mut plan = planned.plan;
  crate::dependent_confirm::project(
    &mut plan,
    auth.services.as_ref(),
    &visible_routes,
  );
  crate::brief::project_plan_notes(
    &mut plan,
    auth.services.as_ref(),
    &visible_routes,
  );
  crate::token_scope::redact_plan_baseline(
    &auth,
    &mut plan,
    &visible_routes,
  );
  if auth.services.is_some() {
    plan.can_arm = false;
  }
  if query.brief() {
    planner::compact_plan(&mut plan);
  }
  Ok(Json(plan))
}

/// 宿主机终端、宿主机命令执行这类危险开关：API token（CLI、AI）只能关，打开要人在页面上操作。
async fn guard_dangerous(
  s: &AppState,
  req: &PlanRequest,
) -> Result<(), ApiError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let wanted = req
    .changes
    .iter()
    .filter_map(|c| match c {
      wharf_api_types::spec::Change::UpdateServer {
        name,
        settings,
      } => Some((name, settings)),
      _ => None,
    })
    .chain(
      req
        .fleet
        .iter()
        .chain(&req.partial)
        .flat_map(|f| f.servers.iter()),
    );
  for (name, after) in wanted {
    let before = snap.world.servers.get(name).map(|r| &r.settings);
    if let Some(what) =
      crate::host_access::opened_switch(before, after)
    {
      return Err(
        ApiError::new(
          ErrorCode::Forbidden,
          format!("不能用 API token 打开 {name} 的{what}，只能关"),
        )
        .with_hint(format!(
          "请用户在页面\u{201c}服务器详情 → {name} → 设置\u{201d}里打开"
        )),
      );
    }
  }
  Ok(())
}

#[derive(Deserialize)]
struct PlanListQuery {
  limit: Option<u32>,
  #[serde(default)]
  pending: bool,
}

async fn list_plans(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<PlanListQuery>,
) -> ApiResult<Vec<wharf_api_types::plan::PlanSummary>> {
  auth.require(Perm::Read)?;
  Ok(Json(
    apply::list_plans(
      &s,
      &auth,
      query.pending,
      query.limit.unwrap_or(20),
    )
    .await?,
  ))
}

async fn show_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<BriefQuery>,
  Path(id): Path<String>,
) -> ApiResult<apply::PlanDetail> {
  auth.require(Perm::Read)?;
  let mut plan = apply::load_plan_for(&s, &auth, &id).await?;
  if query.brief() {
    planner::compact_plan(&mut plan.plan);
  }
  Ok(Json(plan))
}

async fn apply_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  axum::Extension(audit): axum::Extension<crate::audit::AuditSlot>,
  axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
    std::net::SocketAddr,
  >,
  headers: HeaderMap,
  Json(req): Json<ApplyRequest>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Apply)?;
  let plan_id = req.plan_id.clone();
  // 计划备注跟着执行记下来，操作记录里看得到为什么做。
  let note = apply::load_plan(&s, &plan_id)
    .await
    .ok()
    .and_then(|p| p.note)
    .map(|n| format!(" 备注：{n}"))
    .unwrap_or_default();
  let source = crate::login::client_key(peer.ip(), &headers);
  let resp =
    apply::start(s.clone(), req, &auth.perms, Some((&auth, source)))
      .await?;
  audit
    .set_detail(format!("plan={plan_id} run={}{note}", resp.run_id));
  Ok(Json(resp))
}

#[derive(Deserialize)]
struct RunsQuery {
  #[serde(default)]
  failed: bool,
  #[serde(default)]
  status: Option<wharf_api_types::plan::RunStatus>,
  #[serde(default = "default_limit")]
  limit: u32,
}

fn default_limit() -> u32 {
  20
}

async fn list_runs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RunsQuery>,
) -> ApiResult<Vec<Run>> {
  auth.require(Perm::Read)?;
  let status = q
    .status
    .or(q.failed.then_some(wharf_api_types::plan::RunStatus::Failed));
  Ok(Json(
    apply::list_runs(&s, &auth, q.limit.min(200), status).await?,
  ))
}

async fn show_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<Run> {
  auth.require(Perm::Read)?;
  Ok(Json(apply::load_run_for(&s, &auth, &id).await?))
}

async fn retry_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  axum::Extension(audit): axum::Extension<crate::audit::AuditSlot>,
  axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
    std::net::SocketAddr,
  >,
  headers: HeaderMap,
) -> ApiResult<ApplyResponse> {
  let source = crate::login::client_key(peer.ip(), &headers);
  let response = apply::retry_run(s, &auth, &id, source).await?;
  audit.set_detail(format!("retry_of={id} run={}", response.run_id));
  Ok(Json(response))
}

async fn run_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  Query(mut query): Query<crate::run_logs::RunLogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  query.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let run = apply::load_run_for(&s, &auth, &id).await?;
  let data = s.data_dir.clone();
  let result = tokio::task::spawn_blocking(move || {
    crate::run_logs::query(&data, run, query)
  })
  .await
  .map_err(|e| ApiError::internal(e.to_string()))??;
  Ok(Json(result))
}

async fn cancel_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  if auth.services.is_some() {
    apply::load_run_for(&s, &auth, &id).await?;
  }
  if s.runs.cancel(&id) {
    Ok(Json(json!({ "cancelling": true })))
  } else {
    let run = apply::load_run(&s, &id).await?;
    Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("执行记录 {id} 已经结束（{:?}）", run.status),
      )
      .into(),
    )
  }
}

async fn export(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: axum::http::HeaderMap,
) -> ApiResult<Fleet> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let tasks = s.db.call(|c| crate::tasks::load_rows(c)).await?;
  let mut fleet = views::export_with_tasks(&snap.world, &tasks);
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_export(allowed, &mut fleet);
  }
  crate::tasks::check_cli(&headers, fleet.tasks.values())?;
  Ok(Json(fleet))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn scoped_plan_hides_services_in_wait_cycle() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        for (name, next) in [
          ("cycle-app", None),
          ("cycle-db", Some("hidden-x")),
          ("hidden-x", Some("hidden-y")),
          ("hidden-y", Some("cycle-app")),
        ] {
          let mut spec =
            json!({"server":"s1","source":{"image":"fixture:1"}});
          if let Some(next) = next {
            spec["wait_for"] =
              json!({"upstream":{"kind":"service","service":next}});
          }
          crate::db::apply_write(
            c,
            &crate::db::Write::Upsert {
              kind: "service".into(),
              name: name.into(),
              spec,
              meta: json!({}),
            },
          )?;
        }
        Ok(())
      })
      .await
      .unwrap();
    let request: PlanRequest = serde_json::from_value(json!({"changes":[{
      "op":"upsert_service","name":"cycle-app","spec":{"server":"s1","source":{"image":"fixture:1"},
        "wait_for":{"db":{"kind":"service","service":"cycle-db"}}}
    }]})).unwrap();
    for services in
      [None, Some(["cycle-app".into(), "cycle-db".into()].into())]
    {
      let scoped = services.is_some();
      let error = make_plan(
        State(state.clone()),
        Auth {
          name: "fixture".into(),
          perms: [Perm::Plan].into(),
          services,
          expires_at: None,
          allowed_from: vec![],
          human: false,
        },
        Query(BriefQuery::default()),
        axum::Extension(crate::audit::AuditSlot::default()),
        HeaderMap::new(),
        Json(PlanInput::Standard(Box::new(request.clone()))),
      )
      .await
      .unwrap_err()
      .0;
      assert_eq!(error.code, ErrorCode::InvalidInput);
      if scoped {
        let payload = serde_json::to_string(&error).unwrap();
        assert!(
          !payload.contains("hidden-x")
            && !payload.contains("hidden-y")
        );
        assert!(payload.contains("成环"));
      } else {
        assert!(error.message.contains(
          "cycle-app → cycle-db → hidden-x → hidden-y → cycle-app"
        ));
      }
    }
  }

  #[tokio::test]
  async fn partial_plan_reports_missing_gateway_for_scoped_route() {
    let state = crate::rules::tests::test_state();
    let request = serde_json::from_value(json!({
      "partial": {"routes": [{"hostname":"A.example.test.","service":"app","gateway":"missing"}]}
    })).unwrap();
    let auth = Auth {
      name: "fixture".into(),
      perms: [Perm::Plan].into(),
      services: Some(["app".into()].into()),
      expires_at: None,
      allowed_from: vec![],
      human: false,
    };
    let error = make_plan(
      State(state),
      auth,
      Query(BriefQuery::default()),
      axum::Extension(crate::audit::AuditSlot::default()),
      Default::default(),
      Json(request),
    )
    .await
    .unwrap_err()
    .0;
    let details = error.details.unwrap();
    assert!(
      details["missing"].as_array().unwrap().iter().any(|r| {
        r["target"] == "missing"
          && r["source"] == "route/a.example.test"
      }),
      "{details}"
    );
  }

  #[tokio::test]
  async fn env_secret_preflight_uses_names_without_persisting_plan_or_secrets()
   {
    let state = crate::rules::tests::test_state();
    let auth = Auth {
      name: "fixture".into(),
      perms: [Perm::Admin, Perm::Plan].into(),
      services: None,
      expires_at: None,
      allowed_from: vec![],
      human: false,
    };
    let Json(plan) = make_plan(
      State(state.clone()),
      auth,
      Query(BriefQuery {
        preview_secrets: Some("FIXTURE_API_KEY".into()),
        ..Default::default()
      }),
      axum::Extension(crate::audit::AuditSlot::default()),
      Default::default(),
      Json(PlanInput::Standard(Box::default())),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    state.db.call(move |c| {
      let plan_count: i64 = c.query_row("SELECT count(*) FROM plans WHERE id = ?1", [&plan.plan_id], |r| r.get(0)).map_err(sql_err)?;
      let secret_count: i64 = c.query_row("SELECT count(*) FROM secrets WHERE name = 'FIXTURE_API_KEY'", [], |r| r.get(0)).map_err(sql_err)?;
      assert_eq!((plan_count, secret_count), (0, 0));
      Ok(())
    }).await.unwrap();
  }

  #[tokio::test]
  async fn service_list_and_show_filter_shared_volume_links() {
    let state = crate::rules::tests::test_state();
    state.db.call(|c| {
      for (kind, name, spec) in [
        ("server", "s1", json!({})),
        ("service", "photos", json!({
          "server":"s1", "source":{"image":"nginx:1"}, "tags":["试验"],
          "volumes":[{"name":"data","target":"/data"}]
        })),
        ("service", "secret-indexer", json!({
          "server":"s1", "source":{"image":"nginx:1"}, "tags":["试验"],
          "volumes":[{"name":"data","target":"/data","from_service":"photos:data"}]
        })),
      ] {
        db::apply_write(c, &db::Write::Upsert {
          kind: kind.into(), name: name.into(), spec, meta: json!({}),
        })?;
      }
      Ok(())
    }).await.unwrap();
    let scoped = |name: &str| Auth {
      name: "reader".into(),
      perms: [Perm::Read].into(),
      services: Some([name.into()].into()),
      allowed_from: vec![],
      expires_at: None,
      human: false,
    };
    for name in ["photos", "secret-indexer"] {
      let Json(list) = list_services(
        State(state.clone()),
        scoped(name),
        Query(ServiceListQuery {
          tag: Some(" 试验 ".into()),
          brief: BriefQuery {
            brief: Some("1".into()),
            ..Default::default()
          },
          ..Default::default()
        }),
      )
      .await
      .map_err(|e| e.0)
      .unwrap();
      assert_eq!(list.len(), 1);
      assert!(list[0].spec.tags.contains("试验"));
      let Json(show) = show_service(
        State(state.clone()),
        scoped(name),
        Path(name.into()),
        Query(ServiceQuery { reveal: false }),
      )
      .await
      .map_err(|e| e.0)
      .unwrap();
      for view in [&list[0], &show] {
        assert_eq!(view.name, name);
        assert!(view.uses.is_empty());
        assert!(view.used_by.is_empty());
      }
    }
  }

  #[tokio::test]
  async fn cli_note_preserves_sealed_and_strips_on_read() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
            meta: json!({}),
          },
        )?;
        db::set_service_note(c, "app", "公开\nwharf-enc:v1:AAAA")
      })
      .await
      .unwrap();
    let auth = |human| Auth {
      name: "fixture".into(),
      perms: [Perm::Read, Perm::Apply].into(),
      services: None,
      allowed_from: vec![],
      expires_at: None,
      human,
    };
    let request = serde_json::from_value(
      json!({"note": "新备注\nwharf-enc:v1:假的"}),
    )
    .unwrap();
    let _ = crate::notes::service(
      State(state.clone()),
      auth(false),
      Path("app".into()),
      Json(request),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    for (human, expected) in
      [(false, "新备注"), (true, "新备注\nwharf-enc:v1:AAAA")]
    {
      let Json(view) = show_service(
        State(state.clone()),
        auth(human),
        Path("app".into()),
        Query(ServiceQuery::default()),
      )
      .await
      .map_err(|e| e.0)
      .unwrap();
      assert_eq!(view.note.as_deref(), Some(expected));
      assert!(view.has_sealed_note);
    }
  }

  #[tokio::test]
  async fn until_does_not_dispatch_to_an_old_agent() {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s1", false, |_| {
      unreachable!("旧 agent 不接收截止时间")
    });
    let mut q: LogsQuery = serde_json::from_value(json!({})).unwrap();
    q.filters =
      crate::log_search::Filters::query(Some("until=1h")).unwrap();
    let err = project_logs(&state, "s1", "app".into(), &q, None)
      .await
      .err()
      .unwrap()
      .0;
    assert_eq!(err.code, ErrorCode::Conflict);
  }

  #[test]
  fn list_filters_combine_status_update_and_path_routes() {
    let mut service: ServiceView = serde_json::from_value(json!({
      "name":"app","spec":{"server":"s1","source":{"image":"fixture:1"}}, "host_ports":{}, "addresses":{}, "version":1,
      "status":{"want_running":true,"actual":"running","health":"unhealthy","tone":"warn","summary":"测试"}
    })).unwrap();
    let uri = "/api/services?server=s1&status=abnormal&no_backup=true&has_update=true&brief=1".parse().unwrap();
    let Query(filters) =
      Query::<ServiceListQuery>::try_from_uri(&uri).unwrap();
    assert!(filters.brief.brief());
    assert!(!matches_service(&filters, &service));
    service.has_update = true;
    assert!(matches_service(&filters, &service));
    let mut route: RouteView = serde_json::from_value(json!({
      "id":"uuid-1","spec":{"hostname":"a.example.test","service":"app","paths":[{"path":"/api/*","service":"api"}]},
      "gateway":"g1","url":"https://a.example.test","version":1
    })).unwrap();
    let filters = RouteListQuery {
      service: Some("api".into()),
      gateway: Some("g1".into()),
      public: true,
      unprotected: true,
      ..Default::default()
    };
    assert!(matches_route(&filters, &route));
    route.spec.auth = true;
    assert!(!matches_route(&filters, &route));
  }

  #[tokio::test]
  async fn previous_logs_rejects_old_agent() {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s1", false, |_| {
      unreachable!("不能向旧 agent 下发旧日志请求")
    });
    let q =
      serde_json::from_value::<LogsQuery>(json!({"previous": 1}))
        .unwrap();
    let error = previous_logs(&state, "s1", "app".into(), &q, &[])
      .await
      .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(
      error.hint.as_deref().unwrap().contains("wharf ops upgrade")
    );
  }

  #[tokio::test]
  async fn run_logs_respects_token_scope() {
    let state = crate::rules::tests::test_state();
    state.db.call(|c| {
      let body = json!({
        "run_id": "r_b", "plan_id": "", "status": "succeeded",
        "started_at": chrono::Utc::now(), "steps": [], "scope_services": ["b"]
      });
      c.execute("INSERT INTO runs (id, plan_id, status, body, started_at) VALUES ('r_b', '', 'succeeded', ?1, 0)", [body.to_string()]).map_err(crate::db::sql_err)?;
      Ok(())
    }).await.unwrap();
    let auth = Auth {
      name: "reader".into(),
      perms: [Perm::Read].into(),
      services: Some(["a".into()].into()),
      allowed_from: vec![],
      expires_at: None,
      human: false,
    };
    let result = run_logs(
      State(state),
      auth,
      Path("r_b".into()),
      Query(serde_json::from_value(json!({})).unwrap()),
      RawQuery(None),
    )
    .await;
    let Err(error) = result else {
      panic!("令牌不能读取其他服务的执行日志")
    };
    assert_eq!(
      axum::response::IntoResponse::into_response(error).status(),
      StatusCode::FORBIDDEN
    );
  }

  #[tokio::test]
  async fn rotate_and_list_secret_views_show_only_allowed_references()
  {
    let s = crate::rules::tests::test_state();
    s.db.call_credentials(|c, key| {
      for (kind, name, spec) in [
        ("server", "s1", json!({"github_mirror":"https://example.test/[[b64:K1]]"})),
        ("service", "app-a", json!({
          "server": "s1", "source": {"image": "nginx:1"},
          "env": {"TOKEN_FILE": "[[FILE:K1]]", "TOKEN_URL": "[[url:K1]]"}
        })),
        ("service", "app-b", json!({"server": "s1", "source": {"image": "nginx:1"}, "env": {"TOKEN": "[[K2]]"}})),
      ] {
        db::apply_write(c, &db::Write::Upsert {
          kind: kind.into(), name: name.into(), spec, meta: json!({}),
        })?;
      }
      let task = json!({"server":"s1","schedule":"","kind":"host","command":"echo [[json:K1]]"});
      c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('t1', ?1, 0, 0)", [task.to_string()]).map_err(sql_err)?;
      key.put_secret(c, "K1", "fixture-before", 1, false)?;
      key.put_secret(c, "K2", "fixture-unrelated", 1, false)
    }).await.unwrap();
    let auth =
      |services: Option<std::collections::BTreeSet<String>>| Auth {
        name: "fixture".into(),
        perms: [Perm::Read, Perm::Admin].into(),
        expires_at: None,
        allowed_from: vec![],
        services,
        human: false,
      };
    let Json(rotated) = rotate_secret(
      State(s.clone()),
      auth(None),
      Path("K1".into()),
      Json(SetSecret {
        value: "fixture-after".into(),
        keep_days: None,
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert!(rotated.needs_plan && rotated.secret.has_previous);
    assert_eq!(rotated.affected_services, ["app-a"]);
    let view = serde_json::to_string(&rotated).unwrap();
    assert!(
      !view.contains("fixture-before")
        && !view.contains("fixture-after")
    );
    let Json(all) = list_secrets(
      State(s.clone()),
      auth(None),
      Query(SecretListQuery::default()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(all[0].used_by, ["app-a"]);
    assert_eq!(all[0].other_refs, ["server:s1", "task:t1"]);
    let Json(filtered) = list_secrets(
      State(s),
      auth(Some(["app-a".into()].into())),
      Query(SecretListQuery::default()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "K1");
    assert_eq!(filtered[0].used_by, ["app-a"]);
    assert!(filtered[0].other_refs.is_empty());
  }

  #[test]
  fn encoded_and_file_secret_users_follow_service_scope() {
    let mut world = crate::world::World::default();
    for (name, reference) in [("a", "[[url:S]]"), ("b", "[[FILE:S]]")]
    {
      world.services.insert(name.into(), crate::world::ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        instance_id: "svc_fixture".into(),
        spec: serde_json::from_value(json!({
          "server": "s1", "source": {"image": "nginx:1"}, "env": {"KEY": reference}
        })).unwrap(),
        host_ports: Default::default(),
        import: None,
        pins: Default::default(),
        commit: None,
        version: 1,
      });
    }
    let used_by = secret_users(&world, "S");
    assert_eq!(used_by, ["a", "b"]);
    let mut rows = vec![SecretView {
      fingerprint: None,
      has_previous: false,
      prev_expires_at: None,
      prev_fingerprint: None,
      other_refs: vec!["task:t1".into()],
      allowed_services: Some(vec!["a".into(), "b".into()]),
      name: "S".into(),
      used_by,
      managed: false,
      system: None,
      updated_at: to_time(0),
    }];
    crate::scope_filter::filter_secrets(
      &["b".into()].into(),
      &mut rows,
    );
    assert_eq!(rows[0].used_by, ["b"]);
    assert_eq!(rows[0].allowed_services.as_ref().unwrap(), &["b"]);
    assert!(rows[0].other_refs.is_empty());
  }

  fn rotation_admin(human: bool) -> Auth {
    Auth {
      name: "admin".into(),
      perms: [Perm::Admin].into(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human,
    }
  }

  async fn rotate_core_for_test(
    s: &Arc<AppState>,
    human: bool,
  ) -> ApiResult<wharf_api_types::view::CoreKeyView> {
    crate::key_rotation::rotate(
      State(s.clone()),
      rotation_admin(human),
      ConnectInfo("203.0.113.1:3000".parse().unwrap()),
      HeaderMap::new(),
      Json(serde_json::from_value(json!({})).unwrap()),
    )
    .await
  }

  #[tokio::test]
  async fn legacy_agent_is_online_but_key_rotation_requires_capability()
   {
    let s = crate::rules::tests::test_state();
    s.db.call(|c| {
      c.execute("INSERT INTO agents (server, public_key) VALUES ('s1', 'fixture-public')", []).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    s.hub.mock_agent("s1", false, |_| {
      panic!("不应向旧 agent 下发密钥操作")
    });
    assert!(s.hub.is_online("s1"));
    let error = crate::key_rotation::rotate_agent(
      State(s.clone()),
      rotation_admin(true),
      ConnectInfo("203.0.113.1:3000".parse().unwrap()),
      HeaderMap::new(),
      Path("s1".into()),
    )
    .await
    .err()
    .unwrap()
    .0;
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(error.hint.unwrap().contains("upgrade"));
    assert_eq!(
      rotate_core_for_test(&s, true).await.err().unwrap().0.code,
      ErrorCode::Conflict
    );
    assert!(s.hub.is_online("s1"));
  }

  #[tokio::test]
  async fn core_rotation_requires_current_cli_to_confirm_config_writable()
   {
    let s = crate::rules::tests::test_state();
    let error =
      rotate_core_for_test(&s, false).await.err().unwrap().0;
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(error.hint.unwrap().contains("config.toml"));
  }

  #[tokio::test]
  async fn core_rotation_aborts_on_prepare_failure_and_all_agents_keep_trusting_old_key()
   {
    use ed25519_dalek::{Signature, Verifier};
    use std::sync::Mutex;
    let dir = tempfile::tempdir().unwrap();
    let mut s = crate::rules::tests::test_state();
    Arc::get_mut(&mut s).unwrap().data_dir = dir.path().into();
    let old = s.core_keys().verifying_key();
    let old_public = hex::encode(old.to_bytes());
    s.db
      .call(|c| {
        c.execute_batch(
          "INSERT INTO agents (server, public_key, key_rotation)
        VALUES ('s1', 'fixture-one', 1), ('s2', 'fixture-two', 1);",
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    let configurations = ["s1", "s2"].map(|name| {
      let config = Arc::new(Mutex::new((old_public.clone(), None)));
      let persisted = config.clone();
      s.hub.mock_rotation_agent(name, move |op| {
        let AgentOp::TrustCoreKey(job) = op else {
          panic!("应下发控制面公钥")
        };
        assert!(!job.reconnect);
        let fail = name == "s2" && job.alt.is_some();
        *persisted.lock().unwrap() = (job.current, job.alt);
        if fail {
          return Err(ApiError::internal("测试：推送应答丢失"));
        }
        Ok(Value::Null)
      });
      config
    });
    assert_eq!(
      rotate_core_for_test(&s, true).await.err().unwrap().0.code,
      ErrorCode::Conflict
    );
    assert!(!dir.path().join("core.key.next").exists());
    let payload = b"fixture-handshake";
    let (signature, alt) = s.core_keys().sign(payload);
    assert!(alt.is_none());
    let bytes: [u8; 64] =
      hex::decode(signature).unwrap().try_into().unwrap();
    for config in &configurations {
      assert_eq!(*config.lock().unwrap(), (old_public.clone(), None));
      assert!(
        old.verify(payload, &Signature::from_bytes(&bytes)).is_ok()
      );
    }
    assert!(s.hub.is_online("s1") && s.hub.is_online("s2"));
  }

  #[tokio::test(start_paused = true)]
  async fn core_rotation_reports_reconnect_timeout_after_switch_and_sends_receipt()
   {
    use crate::rules::tests::{
      TEST_LOCK, notice_titles, reset_memory,
    };

    let _guard = TEST_LOCK.lock().await;
    reset_memory();
    let dir = tempfile::tempdir().unwrap();
    let mut s = crate::rules::tests::test_state();
    Arc::get_mut(&mut s).unwrap().data_dir = dir.path().into();
    let old = s.core_keys().verifying_key();
    s.db.call(|c| {
      c.execute(
        "INSERT INTO agents (server, public_key, key_rotation) VALUES ('s1', 'fixture-public', 1)",
        [],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    s.hub.mock_rotation_agent("s1", |op| {
      assert!(matches!(op, AgentOp::TrustCoreKey(_)));
      Ok(Value::Null)
    });

    let Json(view) = rotate_core_for_test(&s, true)
      .await
      .map_err(|e| e.0)
      .unwrap();
    assert_eq!(view.pending_agents, ["s1"]);
    assert_ne!(s.core_keys().verifying_key(), old);
    assert_eq!(view.public_key, s.core_keys().public_key());
    assert!(view.previous_expires_at.is_some());
    assert_eq!(
      notice_titles(&s, "security_receipt").await,
      ["在线轮换控制面公钥"]
    );
  }

  #[tokio::test]
  async fn core_rotation_dual_signatures_then_rollback_and_commit() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = crate::rules::tests::test_state();
    Arc::get_mut(&mut s).unwrap().data_dir = dir.path().into();
    let old = s.core_keys().verifying_key();
    let verify = |key: VerifyingKey| {
      let payload = wharf_api_types::tunnel::tunnel_payload(
        "nonce", "core-kx", "peer-kx",
      );
      let (signature, alt) = s.core_keys().sign(&payload);
      [signature].into_iter().chain(alt).any(|signature| {
        let bytes: [u8; 64] =
          hex::decode(signature).unwrap().try_into().unwrap();
        key.verify(&payload, &Signature::from_bytes(&bytes)).is_ok()
      })
    };
    let Json(first) = rotate_core_for_test(&s, true)
      .await
      .map_err(|e| e.0)
      .unwrap();
    let new = s.core_keys().verifying_key();
    assert!(first.previous_expires_at.is_some());
    assert!(verify(old) && verify(new));
    let Json(rolled_back) = crate::key_rotation::rollback(
      State(s.clone()),
      rotation_admin(true),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert!(rolled_back.previous_expires_at.is_none());
    assert!(verify(old) && !verify(new));
    let Json(second) = rotate_core_for_test(&s, true)
      .await
      .map_err(|e| e.0)
      .unwrap();
    let new = s.core_keys().verifying_key();
    assert!(second.previous_expires_at.is_some());
    assert!(verify(old) && verify(new));
    let Json(committed) = crate::key_rotation::commit(
      State(s.clone()),
      rotation_admin(true),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert!(committed.previous_expires_at.is_none());
    assert!(!verify(old) && verify(new));
    assert!(!dir.path().join("core.key.prev").exists());
  }

  #[tokio::test]
  async fn revoke_all_revokes_login_only_and_preserves_gateway_callback()
   {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let s = crate::rules::tests::test_state();
    let (refresh_before, oidc_before) = s.db.call_credentials(|c, key| {
      crate::login::set_admin(c, "admin", "fixture-hash")?;
      c.execute_batch(
        "INSERT INTO sessions (hash, created_at, expires_at) VALUES ('h1', 0, 1), ('h2', 0, 1);
         INSERT INTO api_tokens (name, hash, scope, created_at) VALUES ('t1', 'h1', 'read', 0), ('t2', 'h2', 'read', 0);
         INSERT INTO gate_keys (name, hash, hosts, created_at) VALUES ('g1', 'h1', '[]', 0);
         INSERT INTO agents (server, public_key, join_token_hash, join_expires_at) VALUES ('s1', NULL, 'h1', 1), ('s2', 'joined', NULL, NULL);
         INSERT INTO notify_keys (name, hash, created_at) VALUES ('n1', 'h1', 0);"
      ).map_err(sql_err)?;
      key.put_secret(c, "K1", "fixture-value", 0, false)?;
      key.put_secret(c, "NOTIFY_URL_n1", "fixture-url", 0, false)?;
      Ok((
        key.setting(c, "gate.rt_key")?,
        hex::encode(crate::gate::seed(c, key, "oidc.refresh_key")?),
      ))
    }).await.unwrap();
    assert!(refresh_before.is_none());
    let callback =
      crate::gate::revocations::config_key(&s.db).await.unwrap();
    let seed = s
      .db
      .call_credentials(|c, key| key.setting(c, "gate.rt_key"))
      .await
      .unwrap();
    assert!(crate::gate::fixture_ticket(true));
    assert!(crate::oidc::fixture_code(true));
    let response = revoke_all_credentials(
      State(s.clone()),
      Auth {
        name: "admin".into(),
        perms: [Perm::Admin].into(),
        expires_at: None,
        allowed_from: vec![],
        services: None,
        human: true,
      },
      ConnectInfo("203.0.113.1:3000".parse().unwrap()),
      HeaderMap::new(),
      Json(RevokeAllRequest {
        confirm: Some("revoke-all".into()),
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 4096)
      .await
      .unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
      value["revoked"],
      json!({"sessions": 2, "api_tokens": 2, "gate_keys": 1, "join_tokens": 1})
    );
    assert!(!crate::gate::fixture_ticket(false));
    assert!(!crate::oidc::fixture_code(false));
    assert!(
      callback
        == crate::gate::revocations::config_key(&s.db).await.unwrap()
    );
    s.db.call_credentials(move |c, key| {
      assert!(db::setting(c, "gate.revocation_seed")?.unwrap().starts_with("enc:v1:"));
      assert!(db::setting(c, "gate.rt_key")?.unwrap().starts_with("enc:v1:"));
      assert!(db::setting(c, "oidc.refresh_key")?.unwrap().starts_with("enc:v1:"));
      assert!(key.setting(c, "gate.revocation_seed")? == seed);
      assert!(key.setting(c, "gate.rt_key")? != seed);
      assert!(key.setting(c, "oidc.refresh_key")? != Some(oidc_before));
      let cutoff: Value = serde_json::from_str(&db::setting(c, "gate.revocations")?.unwrap()).unwrap();
      assert!((now_ms() / 1000 - 5..=now_ms() / 1000).contains(&cutoff["admin"].as_i64().unwrap()));
      let still_present: (i64, i64, i64, i64) = c.query_row(
        "SELECT (SELECT COUNT(*) FROM agents WHERE public_key IS NOT NULL),
                (SELECT COUNT(*) FROM secrets), (SELECT COUNT(*) FROM notify_keys),
                (SELECT COUNT(*) FROM agents WHERE join_token_hash IS NOT NULL OR join_expires_at IS NOT NULL)", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
      ).map_err(sql_err)?;
      assert_eq!(still_present, (1, 2, 1, 0));
      Ok(())
    }).await.unwrap();
    assert_eq!(
      crate::rules::tests::notice_titles(&s, "security_receipt")
        .await
        .len(),
      1
    );
  }

  #[tokio::test]
  async fn generates_and_stores_encrypted_secret() {
    db::Db::memory()
      .call_credentials(|c, key| {
        store_generated_secret(c, key, "APP_KEY", 1)?;
        let value = key.secret(c, "APP_KEY")?.unwrap();
        let stored: String = c
          .query_row(
            "SELECT value FROM secrets WHERE name = 'APP_KEY'",
            [],
            |row| row.get(0),
          )
          .map_err(sql_err)?;
        assert!(stored != value);
        assert_eq!(hex::decode(value).unwrap().len(), 32);
        Ok(())
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn generating_an_existing_secret_preserves_its_value() {
    db::Db::memory()
      .call_credentials(|c, key| {
        key.put_secret(c, "APP_KEY", "fixture-original", 1, true)?;
        key.rotate_secret(
          c,
          "APP_KEY",
          "fixture-current",
          2,
          Some(100),
          false,
        )?;
        let err =
          store_generated_secret(c, key, "APP_KEY", 3).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert_eq!(
          key.secret(c, "APP_KEY")?.as_deref(),
          Some("fixture-current")
        );
        assert_eq!(
          db::previous_secrets(c, key, 3)?["APP_KEY"],
          "fixture-original"
        );
        Ok(())
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn agent_join_rejects_plaintext_non_local_and_accepts_sealed()
  {
    let state = crate::rules::tests::test_state();
    for (peer, forwarded, sealed, allowed) in [
      ("203.0.113.5:4000", false, false, false),
      ("127.0.0.1:4000", true, false, false),
      ("203.0.113.5:4000", false, true, true),
      ("127.0.0.1:4000", false, false, true),
    ] {
      let token = auth::new_token();
      let hash = auth::hash_token(&token);
      state.db.call(move |c| {
        c.execute("INSERT OR REPLACE INTO agents (server, join_token_hash, join_expires_at) VALUES ('s1', ?1, ?2)", params![hash, now_ms() + 60_000])
          .map_err(sql_err)?;
        Ok(())
      }).await.unwrap();
      let mut headers = HeaderMap::new();
      if forwarded {
        headers
          .insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
      }
      let key = state.core_keys().public_key();
      let result = agent_join(
        State(state.clone()),
        sealed.then_some(Extension(crate::cli_tunnel::Sealed)),
        ConnectInfo(peer.parse().unwrap()),
        headers,
        Json(JoinRequest {
          join_token: token,
          public_key: key,
        }),
      )
      .await;
      if allowed {
        assert!(result.is_ok());
      } else {
        let Err(error) = result else {
          panic!("明文加入被放行")
        };
        assert_eq!(error.0.code, ErrorCode::Unauthorized);
      }
      let consumed = state.db.call(|c| c.query_row("SELECT join_token_hash IS NULL FROM agents WHERE server = 's1'",
        [], |r| r.get::<_, bool>(0)).map_err(sql_err)).await.unwrap();
      assert_eq!(consumed, allowed);
    }
  }

  #[tokio::test]
  async fn remove_server_blocks_backup_edge_egress_core_backup_tasks_and_cleans_tables()
   {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    let admin =
      || crate::host_access::tests::auth([Perm::Admin], true);
    state
      .db
      .call(|c| {
        for srv in ["s1", "s2"] {
          db::apply_write(
            c,
            &db::Write::Upsert {
              kind: "server".into(),
              name: srv.into(),
              spec: json!({}),
              meta: json!({}),
            },
          )?;
        }
        // backup.to 引用 s2
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: json!({
              "server": "s1",
              "source": {"image": "nginx:1"},
              "backup": {"to": "s2"}
            }),
            meta: json!({}),
          },
        )?;
        // edge.builder 引用 s2
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: crate::world::KIND_EDGE.into(),
            name: "site".into(),
            spec: json!({
              "kind": "pages",
              "account": "cf",
              "source": {"upload": "deadbeef"},
              "builder": "s2"
            }),
            meta: json!({}),
          },
        )?;
        // settings.via / api_via / core_backup.to / tasks 引用 s2
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({"via": "s3,s2"}),
            meta: json!({}),
          },
        )?;
        db::set_setting(c, crate::egress::API_VIA, Some("s2"))?;
        db::set_setting(c, crate::core_backup::TO, Some("s2"))?;
        c.execute(
          "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('t1', ?1, 1, 1)",
          params![json!({
            "server": "s2",
            "schedule": "0 * * * *",
            "kind": "host",
            "command": "true"
          }).to_string()],
        )
        .map_err(sql_err)?;
        c.execute(
          "INSERT INTO cleanups (service, server, due_at) VALUES ('old', 's2', 1)",
          [],
        )
        .map_err(sql_err)?;
        c.execute(
          "INSERT INTO reach (from_server, to_server, ok, checked_at) VALUES ('s1', 's2', 1, 1)",
          [],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    let err = remove_server(
      State(state.clone()),
      admin(),
      Path("s2".into()),
      Query(RemoveServerQuery::default()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0.code, ErrorCode::Conflict);
    for needle in [
      "服务 app 的备份目标",
      "边缘应用 site 的构建机",
      "服务器 s1 的外网出口",
      "控制面外网出口",
      "控制面备份目标",
      "定时任务 t1",
    ] {
      assert!(
        err.0.message.contains(needle),
        "缺少引用 {needle}: {}",
        err.0.message
      );
    }

    // 解除所有引用后允许删除，并清理 cleanups / reach
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Delete {
            kind: "service".into(),
            name: "app".into(),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Delete {
            kind: crate::world::KIND_EDGE.into(),
            name: "site".into(),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        db::set_setting(c, crate::egress::API_VIA, None)?;
        db::set_setting(c, crate::core_backup::TO, None)?;
        c.execute("DELETE FROM tasks WHERE name = 't1'", [])
          .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    let _ = remove_server(
      State(state.clone()),
      admin(),
      Path("s2".into()),
      Query(RemoveServerQuery::default()),
    )
    .await
    .unwrap();
    let (cleanups_left, reach_left): (i64, i64) = state
      .db
      .call(|c| {
        Ok((
          c.query_row(
            "SELECT COUNT(*) FROM cleanups WHERE server = 's2'",
            [],
            |r| r.get(0),
          )
          .map_err(sql_err)?,
          c.query_row(
            "SELECT COUNT(*) FROM reach WHERE from_server = 's2' OR to_server = 's2'",
            [],
            |r| r.get(0),
          )
          .map_err(sql_err)?,
        ))
      })
      .await
      .unwrap();
    assert_eq!((cleanups_left, reach_left), (0, 0));
  }

  #[tokio::test]
  async fn remove_account_blocks_edge_apps_domains_and_routes() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    let admin =
      || crate::host_access::tests::auth([Perm::Admin], true);
    state
      .db
      .call(|c| {
        c.execute(
          "INSERT INTO accounts (name, kind, token, zones, warnings, updated_at) VALUES ('cf', 'cloudflare', 'tok', '[]', '[]', 1)",
          [],
        )
        .map_err(sql_err)?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: crate::world::KIND_EDGE.into(),
            name: "blog".into(),
            spec: json!({
              "kind": "pages",
              "account": "cf",
              "source": {"upload": "deadbeef"}
            }),
            meta: json!({}),
          },
        )?;
        c.execute(
          "INSERT INTO edge_domains (hostname, app, account, kind, project, created_at) VALUES ('blog.example.test', 'blog', 'cf', 'pages', 'blog', 1)",
          [],
        )
        .map_err(sql_err)?;
        c.execute(
          "INSERT INTO edge_routes (pattern, app, account, project, remote_id, created_at) VALUES ('blog.example.test/*', 'blog', 'cf', 'blog', 'r1', 1)",
          [],
        )
        .map_err(sql_err)?;
        db::put_edge_cache(c, "account:cf", "{}")?;
        Ok(())
      })
      .await
      .unwrap();

    let err = remove_account(
      State(state.clone()),
      admin(),
      Path("cf".into()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0.code, ErrorCode::InvalidInput);
    for needle in [
      "边缘应用 blog",
      "边缘域名 blog.example.test",
      "边缘路由 blog.example.test/*",
    ] {
      assert!(err.0.message.contains(needle), "{}", err.0.message);
    }

    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Delete {
            kind: crate::world::KIND_EDGE.into(),
            name: "blog".into(),
          },
        )?;
        c.execute("DELETE FROM edge_domains", []).map_err(sql_err)?;
        c.execute("DELETE FROM edge_routes", []).map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    let _ = remove_account(
      State(state.clone()),
      admin(),
      Path("cf".into()),
    )
    .await
    .unwrap();
    let cache_left: i64 = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT COUNT(*) FROM edge_cache WHERE key = 'account:cf'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(cache_left, 0);
  }

  #[tokio::test]
  async fn remove_secret_blocks_referenced_secrets_atomically() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    let admin =
      || crate::host_access::tests::auth([Perm::Admin], true);
    state
      .db
      .call_credentials(|c, key| {
        key.put_secret(c, "APP_SECRET", "fixture-val", 1, false)?;
        key.put_secret(c, "TASK_SECRET", "fixture-val", 1, false)?;
        key.put_secret(c, "FREE_SECRET", "fixture-val", 1, false)?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: json!({
              "server": "s1",
              "source": {"image": "nginx:1"},
              "env": {"K": "[[APP_SECRET]]"}
            }),
            meta: json!({}),
          },
        )?;
        c.execute(
          "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('t1', ?1, 1, 1)",
          params![json!({
            "server": "s1",
            "schedule": "0 * * * *",
            "kind": "host",
            "command": "echo [[TASK_SECRET]]"
          }).to_string()],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    let err_app = remove_secret(
      State(state.clone()),
      admin(),
      Path("APP_SECRET".into()),
    )
    .await
    .unwrap_err();
    assert_eq!(err_app.0.code, ErrorCode::Conflict);
    assert!(err_app.0.message.contains("服务 app"));

    let err_task = remove_secret(
      State(state.clone()),
      admin(),
      Path("TASK_SECRET".into()),
    )
    .await
    .unwrap_err();
    assert_eq!(err_task.0.code, ErrorCode::Conflict);
    assert!(err_task.0.message.contains("task:t1"));

    let Json(ok) = remove_secret(
      State(state),
      admin(),
      Path("FREE_SECRET".into()),
    )
    .await
    .unwrap();
    assert_eq!(ok["removed"], true);
  }

  #[tokio::test]
  async fn agent_join_rate_limits_per_ip() {
    let state = crate::rules::tests::test_state();
    let key = state.core_keys().public_key();
    let peer: SocketAddr = "198.51.100.77:4000".parse().unwrap();
    for _ in 0..JOIN_PER_MINUTE {
      let err = agent_join(
        State(state.clone()),
        Some(Extension(crate::cli_tunnel::Sealed)),
        ConnectInfo(peer),
        HeaderMap::new(),
        Json(JoinRequest {
          join_token: "invalid-token".into(),
          public_key: key.clone(),
        }),
      )
      .await
      .unwrap_err();
      assert_eq!(err.0.code, ErrorCode::Unauthorized);
    }
    let limited = agent_join(
      State(state),
      Some(Extension(crate::cli_tunnel::Sealed)),
      ConnectInfo(peer),
      HeaderMap::new(),
      Json(JoinRequest {
        join_token: "invalid-token".into(),
        public_key: key,
      }),
    )
    .await
    .unwrap_err();
    assert_eq!(limited.0.code, ErrorCode::Busy);
  }
}

#[tokio::test]
async fn unused_secrets_skip_basic_auth_and_require_global_scope() {
  let s = crate::rules::tests::test_state();
  s.db.call_credentials(|c, key| {
    db::apply_write(c, &db::Write::Upsert {
      kind: "route".into(), name: "a.example.test".into(),
      spec: json!({"hostname":"a.example.test","service":"app","auth":true}), meta: json!({}),
    })?;
    db::apply_write(c, &db::Write::Upsert {
      kind: "service".into(), name: "app".into(),
      spec: json!({"server":"s1","source":{"image":"app:1"},"env":{"K":"[[USED_ENV]]"}}), meta: json!({}),
    })?;
    for name in ["USED_ENV", "BASIC_AUTH_a_example_test", "ORPHAN_K", "WHARF_INTERNAL"] {
      key.put_secret(c, name, "fixture-value", 1, false)?;
    }
    Ok(())
  }).await.unwrap();
  let auth = |services| Auth {
    name: "reader".into(),
    perms: [Perm::Read].into(),
    services,
    allowed_from: Vec::new(),
    expires_at: None,
    human: false,
  };
  let rows = read_secret_views(&s).await.unwrap();
  let basic = rows
    .iter()
    .find(|r| r.name == "BASIC_AUTH_a_example_test")
    .unwrap();
  assert_eq!(basic.other_refs, ["route_auth:a.example.test"]);
  let query = || {
    Query(SecretListQuery {
      unused: Some("1".into()),
      ..Default::default()
    })
  };
  let Json(unused) =
    list_secrets(State(s.clone()), auth(None), query())
      .await
      .map_err(|e| e.0)
      .unwrap();
  assert_eq!(
    unused.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
    ["ORPHAN_K"]
  );
  let error = list_secrets(
    State(s),
    auth(Some(["app".into()].into())),
    query(),
  )
  .await
  .unwrap_err();
  assert_eq!(error.0.code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn core_logs_prioritizes_core_server_and_skips_other_server_errors()
 {
  let s = crate::rules::tests::test_state();
  s.db
    .call(|c| {
      for name in ["a-bad", "z-core"] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: name.into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let seen_tail = Arc::new(std::sync::atomic::AtomicU32::new(0));
  let tail_cap = seen_tail.clone();
  // 字母序排在前面的无关服务器返回超时错误，不应中断后续查询。
  s.hub.mock_agent("a-bad", false, |_| {
    Err(ApiError::new(ErrorCode::Timeout, "模拟无关服务器超时"))
  });
  s.hub.mock_agent("z-core", false, move |op| match op {
    AgentOp::ContainerLogs { tail, .. } => {
      tail_cap.store(tail, std::sync::atomic::Ordering::SeqCst);
      Ok(json!("core-ok\n"))
    }
    other => panic!("意外操作：{other:?}"),
  });
  let q: LogsQuery =
    serde_json::from_value(json!({ "tail": 999999 })).unwrap();
  let v = core_logs_for_id(&s, "0123456789ab", &q).await.unwrap();
  assert_eq!(v["server"], "z-core");
  assert_eq!(v["logs"], "core-ok\n");
  assert_eq!(
    seen_tail.load(std::sync::atomic::Ordering::SeqCst),
    MAX_LOG_TAIL
  );

  // 配置 core.server 后应优先查目标机器，不再先访问排在前面的无关服务器。
  s.db
    .call(|c| {
      db::set_setting(c, crate::core_node::SERVER_KEY, Some("z-core"))
    })
    .await
    .unwrap();
  s.hub.mock_agent("a-bad", false, |_| {
    panic!("配置 core.server 后不应先查无关服务器")
  });
  let v = core_logs_for_id(&s, "0123456789ab", &q).await.unwrap();
  assert_eq!(v["server"], "z-core");
  assert_eq!(v["logs"], "core-ok\n");
}

#[tokio::test]
async fn vault_requires_human_validates_schema_and_cas() {
  use base64::{Engine, engine::general_purpose::STANDARD};

  let s = crate::rules::tests::test_state();
  let auth = |human: bool| Auth {
    name: "admin".into(),
    perms: [Perm::Read, Perm::Admin].into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human,
  };
  let valid = serde_json::to_string(&json!({
    "v": 1,
    "salt": STANDARD.encode([1u8; 16]),
    "iv": STANDARD.encode([2u8; 12]),
    "key": STANDARD.encode([3u8; 48]),
  }))
  .unwrap();

  // 非 human（API token）不得读写 vault
  assert_eq!(
    show_vault(State(s.clone()), auth(false))
      .await
      .unwrap_err()
      .0
      .code,
    ErrorCode::Forbidden
  );
  assert_eq!(
    set_vault(
      State(s.clone()),
      auth(false),
      Json(VaultRequest {
        vault: valid.clone(),
        expected_version: None,
        password: None,
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  // 非法结构被拒
  for bad in [
    r#"{"v":2,"salt":"AA==","iv":"AA==","key":"AA=="}"#,
    r#"{"v":1,"salt":"bad","iv":"bad","key":"bad"}"#,
    r#"{"v":1,"salt":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"AAAAAAAAAAAAAAAA","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","extra":1}"#,
  ] {
    assert_eq!(
      set_vault(
        State(s.clone()),
        auth(true),
        Json(VaultRequest {
          vault: bad.into(),
          expected_version: None,
          password: None,
        }),
      )
      .await
      .unwrap_err()
      .0
      .code,
      ErrorCode::InvalidInput,
      "{bad}"
    );
  }

  let hash = crate::login::hash_password("correct-pass").unwrap();
  s.db
    .call(move |c| crate::login::set_admin(c, "admin", &hash))
    .await
    .unwrap();

  // 空库带错误登录密码时拒绝建库，不写入 vault
  assert_eq!(
    set_vault(
      State(s.clone()),
      auth(true),
      Json(VaultRequest {
        vault: valid.clone(),
        expected_version: Some(0),
        password: Some("wrong-pass".into()),
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  let Json(initial) =
    show_vault(State(s.clone()), auth(true)).await.ok().unwrap();
  assert_eq!(initial["version"], 0);

  let Json(v1) = set_vault(
    State(s.clone()),
    auth(true),
    Json(VaultRequest {
      vault: valid.clone(),
      expected_version: Some(0),
      password: Some("correct-pass".into()),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(v1["version"], 1);

  // 过期 expected_version 报 409 Conflict
  assert_eq!(
    set_vault(
      State(s.clone()),
      auth(true),
      Json(VaultRequest {
        vault: valid.clone(),
        expected_version: Some(0),
        password: None,
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Conflict
  );

  let Json(v2) = set_vault(
    State(s),
    auth(true),
    Json(VaultRequest {
      vault: valid,
      expected_version: Some(1),
      password: None,
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(v2["version"], 2);
}

#[tokio::test]
async fn security_headers_and_atomic_route_basic_auth_plan() {
  use axum::{body::Body, http::Request};
  use tower::ServiceExt;

  let s = crate::rules::tests::test_state();
  let app = router(s.clone());
  let resp = app
    .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.headers()["x-frame-options"], "DENY");
  assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
  assert_eq!(
    resp.headers()["referrer-policy"],
    "strict-origin-when-cross-origin"
  );

  s.db
    .call(|c| {
      for (kind, name, spec) in [
        ("server", "s1", json!({"public_ip": "203.0.113.10"})),
        (
          "gateway",
          "edge",
          json!({"kind": "caddy", "server": "s1", "default": true}),
        ),
      ] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: kind.into(),
            name: name.into(),
            spec,
            meta: json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let spec: wharf_api_types::spec::RouteSpec =
    serde_json::from_value(json!({
      "hostname": "protected.example.test",
      "upstream": "127.0.0.1:8080",
      "auth": true,
      "dns": "manual"
    }))
    .unwrap();
  let req = PlanRequest {
    changes: vec![wharf_api_types::spec::Change::UpsertRoute {
      spec,
      basic_auth: Some("admin:long-secret-pass".into()),
      sso_account: None,
    }],
    ..Default::default()
  };
  let snap = snapshot::load(&s.db).await.unwrap();
  // 非 admin 不可随路由写入 Basic Auth 凭据
  assert_eq!(
    planner::make_plan_inner(&s, req.clone(), snap, true, false)
      .await
      .err()
      .unwrap()
      .code,
    ErrorCode::Forbidden
  );
  let snap = snapshot::load(&s.db).await.unwrap();
  let planned = planner::make_plan_inner(&s, req, snap, true, true)
    .await
    .unwrap();
  let secret_name =
    crate::render::route_auth_secret("protected.example.test");
  assert!(planned.writes.iter().any(|w| matches!(
    w,
    db::Write::UpsertSecret { name, value }
      if name == &secret_name && value.starts_with("admin $2")
  )));
  let plan_copy = planned.plan.clone();
  let writes_copy = planned.writes.clone();
  let secret_check = secret_name.clone();
  s.db
    .call_credentials(move |c, key| {
      let tx = c.transaction().map_err(sql_err)?;
      apply::apply_writes_with_key(
        &tx,
        Some(key),
        &plan_copy,
        &writes_copy,
        true,
        None,
      )?;
      tx.commit().map_err(sql_err)?;
      assert!(key.secret(c, &secret_check)?.is_some());
      db::apply_write(
        c,
        &db::Write::Delete {
          kind: "route".into(),
          name: "protected.example.test".into(),
        },
      )?;
      assert!(key.secret(c, &secret_check)?.is_none());
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plan_and_apply_route_sso_account_atomically() {
  crate::gate::with_test_render_context(
    "test-gate-public-key",
    "https://core.example.test",
    async {
      let s = crate::rules::tests::test_state();
      s.db
        .call_credentials(|c, key| {
          for (kind, name, spec) in [
            ("server", "s1", json!({"public_ip": "203.0.113.10"})),
            (
              "gateway",
              "edge",
              json!({"kind": "caddy", "server": "s1", "default": true}),
            ),
          ] {
            db::apply_write(
              c,
              &db::Write::Upsert {
                kind: kind.into(),
                name: name.into(),
                spec,
                meta: json!({}),
              },
            )?;
          }
          key.put_app_account(
            c,
            "app-admin",
            "admin",
            "secret-pass",
            None,
            db::now_ms(),
          )?;
          Ok(())
        })
        .await
        .unwrap();
      let spec: wharf_api_types::spec::RouteSpec =
        serde_json::from_value(json!({
          "hostname": "sso-app.example.test",
          "upstream": "127.0.0.1:8080",
          "dns": "manual",
          "sso": {
            "mode": "login",
            "login": {
              "use_account": true,
              "steps": [{
                "name": "登录",
                "method": "POST",
                "path": "/login",
                "form": {"u": "{{account.username}}", "p": "{{account.password}}"},
                "extract": [{"from": "cookie", "name": "sid", "cookie": "sid"}]
              }],
              "write": [{"cookie": {"name": "sid", "value": "{{sid}}"}}]
            }
          }
        }))
        .unwrap();
      let req = PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertRoute {
          spec: spec.clone(),
          basic_auth: None,
          sso_account: Some("app-admin".into()),
        }],
        ..Default::default()
      };
      // 非 admin 不可绑定默认应用账号
      let snap = snapshot::load(&s.db).await.unwrap();
      assert_eq!(
        planner::make_plan_inner(&s, req.clone(), snap, true, false)
          .await
          .err()
          .unwrap()
          .code,
        ErrorCode::Forbidden
      );
      // 不存在的应用账号应报 NotFound
      let missing_req = PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertRoute {
          spec: spec.clone(),
          basic_auth: None,
          sso_account: Some("no-such-account".into()),
        }],
        ..Default::default()
      };
      let snap = snapshot::load(&s.db).await.unwrap();
      assert_eq!(
        planner::make_plan_inner(&s, missing_req, snap, true, true)
          .await
          .err()
          .unwrap()
          .code,
        ErrorCode::NotFound
      );
      // 合法账号随路由计划原子生成写入且消除缺账号告警
      let snap = snapshot::load(&s.db).await.unwrap();
      let planned =
        planner::make_plan_inner(&s, req.clone(), snap, true, true)
          .await
          .unwrap();
      assert!(planned.writes.iter().any(|w| matches!(
        w,
        db::Write::SetRouteSsoAccount { hostname, account }
          if hostname == "sso-app.example.test" && account == "app-admin"
      )));
      assert!(planned.plan.items.iter().any(|item| {
        item.address == "sso_account/sso-app.example.test"
      }));
      assert!(
        !planned
          .plan
          .warnings
          .iter()
          .any(|w| w.contains("没有默认应用账号"))
      );
      let plan_copy = planned.plan.clone();
      let writes_copy = planned.writes.clone();
      s.db
        .call_credentials(move |c, key| {
          let tx = c.transaction().map_err(sql_err)?;
          apply::apply_writes_with_key(
            &tx,
            Some(key),
            &plan_copy,
            &writes_copy,
            true,
            None,
          )?;
          tx.commit().map_err(sql_err)?;
          let defaults = crate::app_accounts::defaults(c)?;
          assert_eq!(
            defaults.get("sso-app.example.test").map(String::as_str),
            Some("app-admin")
          );
          Ok(())
        })
        .await
        .unwrap();
      // 再次提交相同默认账号不应重复产生 SetRouteSsoAccount 写入
      let snap = snapshot::load(&s.db).await.unwrap();
      let replay =
        planner::make_plan_inner(&s, req, snap, true, true)
          .await
          .unwrap();
      assert!(
        !replay
          .writes
          .iter()
          .any(|w| matches!(w, db::Write::SetRouteSsoAccount { .. }))
      );
    },
  )
  .await;
}
