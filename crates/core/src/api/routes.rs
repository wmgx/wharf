use std::sync::Arc;

use axum::{
  Router,
  http::StatusCode,
  response::IntoResponse,
  routing::{get, post, put},
};
use wharf_api_types::ApiError;

use crate::{hub, state::AppState};

use super::{
  AppError,
  accounts::{
    add_account, list_accounts, rediscover_account, remove_account,
    rename_account,
  },
  deployments,
  gateways::{
    gateway_config, gateway_logs, list_gateways, list_routes,
    show_gateway,
  },
  link,
  logs::{agent_logs, core_logs, multi_service_logs},
  middleware::{check_cli, security_headers},
  overview::{data_overview, export, status},
  plans::{
    apply_plan, auto_update_now, list_plans, make_plan, show_plan,
  },
  runs::{cancel_run, list_runs, retry_run, run_logs, show_run},
  secrets::{
    clear_secret_previous, generate_secret, list_secrets,
    remove_secret, revoke_all_credentials, rollback_secret,
    rotate_secret, set_secret,
  },
  servers::{
    add_server, agent_join, host_info, list_servers, remove_server,
    show_server,
  },
  service_logs,
  services::{heartbeat_reports, list_services, show_service},
  vault::{set_vault, show_vault},
};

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
    .route(
      "/api/sso/users/{username}/passkeys",
      get(crate::passkey::sso_user_admin_list),
    )
    .route(
      "/api/sso/users/{username}/passkeys/{id}",
      axum::routing::delete(crate::passkey::sso_user_admin_delete),
    )
    .route("/gate/login", get(crate::gate::login))
    .route(
      "/gate/auth",
      get(crate::sso_users::auth_get)
        .post(crate::sso_users::auth_post),
    )
    .route(
      "/gate/auth/passkey/begin",
      post(crate::passkey::gate_login_begin),
    )
    .route(
      "/gate/auth/passkey/finish",
      post(crate::passkey::gate_login_finish),
    )
    .route("/gate/auth/logout", post(crate::sso_users::auth_logout))
    .route(
      "/gate/passkeys",
      get(crate::passkey::self_service::page_get),
    )
    .route(
      "/gate/passkeys/webauthn.js",
      get(crate::passkey::self_service::script_get),
    )
    .route(
      "/gate/passkeys/list",
      get(crate::passkey::self_service::user_list),
    )
    .route(
      "/gate/passkeys/register/begin",
      post(crate::passkey::self_service::user_register_begin),
    )
    .route(
      "/gate/passkeys/register/finish",
      post(crate::passkey::self_service::user_register_finish),
    )
    .route(
      "/gate/passkeys/{id}",
      put(crate::passkey::self_service::user_rename),
    )
    .route(
      "/gate/passkeys/{id}/delete",
      post(crate::passkey::self_service::user_delete),
    )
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
    .route(
      "/api/core/rekey",
      get(crate::core_rekey::status).post(crate::core_rekey::rekey),
    )
    .route(
      "/api/core/rekey/purge-prev",
      post(crate::core_rekey::purge_prev),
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
    .route("/api/passkeys", get(crate::passkey::admin_list))
    .route(
      "/api/passkeys/register/begin",
      post(crate::passkey::admin_register_begin),
    )
    .route(
      "/api/passkeys/register/finish",
      post(crate::passkey::admin_register_finish),
    )
    .route("/api/passkeys/{id}", put(crate::passkey::admin_rename))
    .route(
      "/api/passkeys/{id}/delete",
      post(crate::passkey::admin_delete),
    )
    .route(
      "/api/passkey/login/begin",
      post(crate::passkey::admin_login_begin),
    )
    .route(
      "/api/passkey/login/finish",
      post(crate::passkey::admin_login_finish),
    )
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
    .route("/api/verify", post(crate::verify::verify))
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
      "/api/servers/{name}/session",
      post(crate::shell::session::request),
    )
    .route("/api/session/list", post(crate::shell::session::list))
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
      "/api/services/{name}/config-files/diff",
      get(crate::config_diff::service_file_diff),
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
    .route("/api/routes/explain", post(crate::route_explain::post))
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
      "/api/accounts/{name}/permissions",
      get(crate::cloud::connect::permissions),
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
      "/api/tasks/{name}/files",
      get(crate::tasks::data_files::list)
        .put(crate::tasks::data_files::upload)
        .delete(crate::tasks::data_files::rm)
        .layer(axum::extract::DefaultBodyLimit::max(
          crate::files_api::MAX_UPLOAD,
        )),
    )
    .route(
      "/api/tasks/{name}/files/download",
      get(crate::tasks::data_files::download),
    )
    .route(
      "/api/tasks/{name}/files/tail",
      get(crate::tasks::data_files::tail),
    )
    .route(
      "/api/tasks/{name}/files/grep",
      get(crate::tasks::data_files::grep),
    )
    .route(
      "/api/tasks/{name}/files/mkdir",
      post(crate::tasks::data_files::mkdir),
    )
    .route(
      "/api/tasks/{name}/files/mv",
      post(crate::tasks::data_files::mv),
    )
    .route(
      "/api/tasks/{name}/backups",
      get(crate::tasks::data_backup::list)
        .post(crate::tasks::data_backup::run_now),
    )
    .route(
      "/api/tasks/{name}/backups/ls",
      get(crate::tasks::data_backup::ls),
    )
    .route(
      "/api/tasks/{name}/backups/extract",
      get(crate::tasks::data_backup::extract),
    )
    .route(
      "/api/tasks/{name}/backups/diff",
      get(crate::tasks::data_backup::diff),
    )
    .route(
      "/api/tasks/{name}/backups/keep",
      post(crate::tasks::data_backup::keep),
    )
    .route(
      "/api/tasks/{name}/backups/unlock",
      post(crate::tasks::data_backup::unlock),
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
    .route("/api/diff", get(crate::config_diff::config_diff))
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
    .route("/api/waste", get(crate::waste::show))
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
