use super::super::list_edits;
use super::super::output::out;
use super::super::output::pretty;
use super::super::plan_apply::plan_output;
use super::super::run::changes;
use super::parse_kv;
use super::parse_port;
use super::parse_volume_arg;
use super::pick_server;
use super::reconcile_source_switch;
use super::set_host_volumes;
use super::set_network_options;
use super::set_volume_owners;
use crate::ServiceCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use std::collections::BTreeMap;
use wharf_api_types::ApiError;
use wharf_api_types::ErrorCode;
use wharf_api_types::plan::PlanRequest;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::PortSpec;
use wharf_api_types::spec::ServiceSpec;
use wharf_api_types::spec::Source;
use wharf_api_types::view::ServiceView;

pub(super) async fn deploy(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Deploy {
    name,
    container,
    image,
    compose,
    from_run,
    compose_url,
    server,
    port,
    add_port,
    rm_port,
    add_tag,
    rm_tag,
    clear_ports,
    env,
    unset_env,
    clear_env,
    start_timeout,
    health_path,
    volume,
    unset_volume,
    unset_start_timeout,
    build,
    ops,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let mut existing = match c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await
  {
    Ok(view) => Some(view),
    Err(CliError::Api(e)) if e.code == ErrorCode::NotFound => None,
    Err(e) => return Err(e),
  };
  let tags = (!add_tag.is_empty() || !rm_tag.is_empty()).then(|| {
    Change::EditServiceTags {
      name: name.clone(),
      add: add_tag,
      remove: rm_tag,
    }
  });
  if let Some(view) = &mut existing
    && !(image.is_some()
      || compose.is_some()
      || from_run.is_some()
      || compose_url.is_some()
      || container.is_some()
      || server.is_some()
      || !port.is_empty()
      || !add_port.is_empty()
      || !rm_port.is_empty()
      || clear_ports
      || clear_env
      || !env.is_empty()
      || !unset_env.is_empty()
      || start_timeout.is_some()
      || unset_start_timeout
      || health_path.is_some()
      || !volume.is_empty()
      || !unset_volume.is_empty()
      || build.has_edits()
      || ops.stop_grace.is_some()
      || ops.unset_stop_grace
      || ops.stop_signal.is_some()
      || ops.unset_stop_signal
      || ops.init_cmd.is_some()
      || ops.unset_init_cmd
      || ops.init_timeout.is_some()
      || !ops.add_extra_log.is_empty()
      || !ops.rm_extra_log.is_empty()
      || ops.clear_extra_logs
      || !ops.add_wait_for.is_empty()
      || !ops.rm_wait_for.is_empty()
      || ops.clear_wait_for
      || ops.wait_for_timeout.is_some()
      || ops.unset_wait_for_timeout
      || ops.lan
      || ops.no_lan
      || ops.inherit_lan
      || ops.self_refs
      || ops.no_self_refs
      || !ops.add_extra_host.is_empty()
      || !ops.rm_extra_host.is_empty()
      || !ops.add_network.is_empty()
      || !ops.rm_network.is_empty()
      || ops.compose_env
      || ops.no_compose_env
      || !ops.add_host_volume.is_empty()
      || !ops.rm_host_volume.is_empty()
      || ops.user.is_some()
      || ops.unset_user
      || !ops.volume_owner.is_empty()
      || !ops.unset_volume_owner.is_empty()
      || ops.use_egress
      || ops.no_use_egress
      || ops.no_defaults
      || ops.runtime.has_edits())
  {
    if let Some(tags) = tags {
      return changes(c, vec![tags], apply, j).await;
    }
    apply.check_read_only()?;
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      false,
    );
    out(j, view, pretty);
    return Ok(());
  }
  let existing = existing.map(|view| view.spec);
  let first_port = port
    .first()
    .or_else(|| add_port.first())
    .map(|p| parse_port(p))
    .transpose()?
    .and_then(|p| p.container)
    .or_else(|| existing.as_ref()?.ports.first()?.container);
  let mut built = crate::deploy::source(
    c,
    &name,
    &build,
    existing.as_ref().map(|s| &s.source),
    first_port,
    j,
  )
  .await?;
  let detected =
    built.as_mut().and_then(|built| built.detected.take());
  let default_port = built.as_ref().map(|b| b.default_port);
  let draft = match &from_run {
    Some(command) => {
      let d: wharf_api_types::view::ServiceDraft = c
        .post(
          "/api/convert/docker-run",
          &wharf_api_types::view::DockerRunRequest {
            command: command.clone(),
            name: Some(name.clone()),
          },
        )
        .await?;
      if !j && !print::is_quiet() {
        for w in &d.warnings {
          eprintln!("提醒：{w}");
        }
      }
      Some(d)
    }
    None => None,
  };
  let url_compose = match &compose_url {
    Some(url) => Some(crate::deploy::fetch_compose(url, j).await?),
    None => None,
  };
  let refresh_ports = compose.is_some();
  let source = match (image, compose, built) {
    (_, _, Some(b)) => Some(b.source),
    _ if draft.is_some() => draft.as_ref().map(|d| d.source.clone()),
    _ if url_compose.is_some() => Some(Source::Compose {
      content: url_compose,
      file: None,
    }),
    (Some(image), _, _) => Some(Source::Image(image)),
    (None, Some(path), _) => Some(Source::Compose {
      content: Some(std::fs::read_to_string(&path).map_err(|e| {
        ApiError::invalid(format!("读取 {}：{e}", path.display()))
      })?),
      file: None,
    }),
    (None, None, None) => None,
  };
  let is_new = existing.is_none();
  let mut spec = match existing {
    Some(spec) => spec,
    None => {
      let source = source.clone().ok_or_else(|| {
            ApiError::invalid(format!("服务 {name} 不存在，新建时需要 --image、--compose、--from-run、--compose-url、--dir 或 --git"))
              .suggest(format!("wharf service deploy {name} --image traefik/whoami --port http=80"))
          })?;
      let server = match server.clone() {
        Some(s) => s,
        None => pick_server(c).await?,
      };
      ServiceSpec {
        server,
        source,
        ports: vec![],
        env: BTreeMap::new(),
        volumes: vec![],
        backup: None,
        stopped: false,
        actions: None,
        monitor: None,
        start_timeout_secs: None,
        log_alerts: vec![],
        port_checks: Default::default(),
        heartbeat: None,
        limits: None,
        auto_update: false,
        auto_update_policy: None,
        auto_update_allow_stateful: false,
        auto_update_backup: false,
        update_ignore: vec![],
        container: None,
        files: vec![],
        stop_grace_secs: None,
        stop_signal: None,
        init_cmd: None,
        init_timeout_secs: None,
        tags: Default::default(),
        crash_guard: false,
        lan: None,
        extra_hosts: Default::default(),
        self_refs: false,
        compose_env: false,
        user: None,
        use_egress: false,
        networks: Default::default(),
        command: Default::default(),
        shm_size: Default::default(),
        cap_add: Default::default(),
        ulimits: Default::default(),
        init: Default::default(),
        group_add: Default::default(),
        hostname: Default::default(),
        tmpfs: Default::default(),
        timezone: Default::default(),
        pull_policy: Default::default(),
        log_max: Default::default(),
        container_limits: Default::default(),
        extra_logs: Vec::new(),
        wait_for: Default::default(),
        wait_for_timeout_secs: None,
        restart_schedule: None,
        display_name: None,
        group: None,
        hidden: false,
        primary_domain: None,
        links: Default::default(),
      }
    }
  };
  let was_compose = matches!(spec.source, Source::Compose { .. });
  if let Some(source) = source {
    reconcile_source_switch(
      &mut spec,
      source,
      refresh_ports && port.is_empty(),
    );
  }
  ops.runtime.apply(&mut spec)?;
  if unset_start_timeout || start_timeout.is_some() {
    spec.start_timeout_secs =
      start_timeout.filter(|seconds| *seconds != 0);
  }
  if let Some(path) = health_path {
    spec.monitor.get_or_insert_with(Default::default).path = path;
  }
  if let Some(server) = server {
    spec.server = server;
  }
  set_network_options(&mut spec, &ops)?;
  if ops.use_egress || ops.no_use_egress {
    spec.use_egress = ops.use_egress;
  }
  if ops.unset_user || ops.user.is_some() {
    spec.user.clone_from(&ops.user);
  }
  if ops.unset_stop_grace || ops.stop_grace.is_some() {
    spec.stop_grace_secs = ops.stop_grace.filter(|n| *n != 0);
  }
  if ops.unset_stop_signal {
    spec.stop_signal = None;
  }
  if let Some(signal) = ops.stop_signal {
    spec.stop_signal = if signal.is_empty() {
      None
    } else {
      Some(wharf_api_types::compose::normalize_stop_signal(&signal)?)
    };
  }
  spec.wait_for.retain(|key, _| {
    !ops.clear_wait_for && !ops.rm_wait_for.contains(key)
  });
  for key in &ops.rm_wait_for {
    wharf_api_types::validate_name("等待条件", key)?;
  }
  for raw in &ops.add_wait_for {
    use wharf_api_types::spec::WaitCondition;
    let invalid = || {
      ApiError::invalid(
        "等待条件须写成 KEY=service:NAME、KEY=tcp:NAME.PORT 或 KEY=dns:HOST",
      )
    };
    let (key, value) = raw.split_once('=').ok_or_else(invalid)?;
    let (kind, value) = value.split_once(':').ok_or_else(invalid)?;
    if ops.rm_wait_for.iter().any(|removed| removed == key) {
      return Err(
        ApiError::invalid(format!(
          "不能同时添加和删除等待条件 {key}"
        ))
        .into(),
      );
    }
    let condition = match kind {
      "service" => WaitCondition::Service {
        service: value.into(),
      },
      "tcp" => {
        let (service, port) =
          value.split_once('.').ok_or_else(invalid)?;
        WaitCondition::Tcp {
          service: service.into(),
          port: port.into(),
        }
      }
      "dns" => WaitCondition::Dns { host: value.into() },
      _ => return Err(invalid().into()),
    };
    spec.wait_for.insert(key.into(), condition);
  }
  if ops.unset_wait_for_timeout || ops.wait_for_timeout.is_some() {
    spec.wait_for_timeout_secs = ops.wait_for_timeout;
  }
  wharf_api_types::spec::validate_wait_for(&spec)?;
  for path in ops.add_extra_log.iter().chain(&ops.rm_extra_log) {
    wharf_api_types::spec::validate_extra_log_path(path)?;
  }
  if let Some(path) = ops
    .add_extra_log
    .iter()
    .find(|path| ops.rm_extra_log.contains(path))
  {
    return Err(
      ApiError::invalid(format!("不能同时添加和删除日志文件 {path}"))
        .into(),
    );
  }
  spec.extra_logs.retain(|path| {
    !ops.clear_extra_logs && !ops.rm_extra_log.contains(path)
  });
  for path in &ops.add_extra_log {
    if !spec.extra_logs.contains(path) {
      spec.extra_logs.push(path.clone());
    }
  }
  if let Some(secs) = ops.init_timeout {
    spec.init_timeout_secs = (secs != 0).then_some(secs);
  }
  if ops.unset_init_cmd {
    spec.init_cmd = None;
    spec.init_timeout_secs = None;
  }
  if let Some(cmd) = ops.init_cmd {
    if cmd.is_empty() {
      spec.init_cmd = None;
      spec.init_timeout_secs = None;
    } else {
      spec.init_cmd = Some(cmd);
    }
  }
  let warnings = draft
    .as_ref()
    .map(|d| d.warnings.clone())
    .unwrap_or_default();
  if let Some(d) = draft {
    spec.ports = d.ports;
    spec.env = d.env;
    spec.container = None;
    spec.volumes = d.volumes;
    spec.limits = d.limits;
  }
  if let Some(container) = container {
    spec.container = Some(container);
  }
  list_edits::apply_port_edits(
    &mut spec.ports,
    &port,
    &add_port,
    &rm_port,
    clear_ports,
  )?;
  if clear_ports || !port.is_empty() || !rm_port.is_empty() {
    spec.port_checks.retain(|name, _| {
      spec.ports.iter().any(|port| &port.name == name)
    });
  }
  if !clear_ports
    && rm_port.is_empty()
    && (is_new && default_port.is_some() || was_compose)
    && !matches!(spec.source, Source::Compose { .. })
    && spec.ports.is_empty()
    && from_run.is_none()
  {
    let p = default_port
      .unwrap_or_else(|| crate::deploy::ExposedPort::tcp(8080));
    spec.ports = vec![PortSpec {
      name: if p.udp { "udp" } else { "http" }.into(),
      container: Some(p.port),
      host: None,
      udp: p.udp,
    }];
  }
  if clear_env {
    spec.env.clear();
  }
  for k in &unset_env {
    spec.env.remove(k);
  }
  for e in &env {
    let (k, v) = parse_kv(e, "--env")?;
    spec.env.insert(k, v);
  }
  for name in unset_volume {
    let index = spec
      .volumes
      .iter()
      .position(|v| v.name == name)
      .ok_or_else(|| {
        ApiError::invalid(format!("数据卷 {name} 不存在"))
      })?;
    spec.volumes.remove(index);
  }
  for arg in &volume {
    let mut v = parse_volume_arg(arg)?;
    if let Some(old) =
      spec.volumes.iter().find(|old| old.name == v.name)
    {
      v.owner.clone_from(&old.owner);
    }
    spec.volumes.retain(|x| x.name != v.name);
    spec.volumes.push(v);
  }
  set_volume_owners(
    &mut spec,
    &ops.volume_owner,
    &ops.unset_volume_owner,
  )?;
  set_host_volumes(
    &mut spec,
    &ops.add_host_volume,
    &ops.rm_host_volume,
  )?;
  let req = PlanRequest {
    changes: std::iter::once(Change::UpsertService {
      no_defaults: ops.no_defaults || from_run.is_some(),
      name,
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    })
    .chain(tags)
    .collect(),
    ..Default::default()
  };
  plan_output(c, req, apply, j, warnings, detected).await
}
