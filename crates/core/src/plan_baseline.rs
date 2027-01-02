//! 计划实际读取的资源，以及需要在 apply 时重新展开的集合。

mod watch;

pub(crate) use watch::{
  expand_watched, filter_inputs, load_world_and_net,
};

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use wharf_api_types::{
  plan::{Layer, PlanItem},
  references::{PublicRef, parse_public_ref, placeholders},
  spec::{AcmeChallenge, GatewayKind, RouteSpec},
};

use crate::{
  db::Write,
  planner::{Step, StepPlan},
  protection::{HostChange, ProtectedOperation},
  snapshot::Snapshot,
  world::World,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BaselineMode {
  Full,
  Scoped,
}

#[derive(
  Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub(crate) struct BaselineScope {
  #[serde(default)]
  pub resources: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub gateway_routes: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub port_servers: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub tunnel_gateway_servers: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub dns_hosts: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub self_domain_services: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub dependent_services: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub watch_default_gateway: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub all_servers: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub all_gateways: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub watch_core_routes: bool,
  #[serde(default)]
  pub inputs: InputsScope,
}

#[derive(
  Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub(crate) struct InputsScope {
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub servers: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub all_servers: bool,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub secrets: BTreeSet<String>,
}

fn resource_kind(kind: &str) -> bool {
  matches!(
    kind,
    "server"
      | "service"
      | "gateway"
      | "route"
      | "edge"
      | "bookmark"
      | "var"
      | "action_set"
      | "egress_proxy"
      | "dns"
  )
}

impl BaselineScope {
  fn add(&mut self, kind: &str, name: &str) {
    self.resources.insert(format!("{kind}/{name}"));
  }

  fn domain(&mut self, host: &str) {
    self.dns_hosts.insert(host.to_ascii_lowercase());
  }

  fn pubsvc(
    &mut self,
    snap: &Snapshot,
    provider: &str,
    service: &str,
  ) {
    self.add("service", service);
    if let Some(owner) = snap
      .public_services
      .get(provider)
      .and_then(|p| p.service_name())
    {
      self.add("service", owner);
    }
  }

  fn tailscale(&mut self, server: &str) {
    self.add("server", server);
    self
      .inputs
      .secrets
      .insert(crate::tailscale::OAUTH_SECRET.into());
    self.inputs.secrets.insert(format!(
      "{}{server}",
      crate::tailscale::HEADSCALE_PREFIX
    ));
  }

  fn link(&mut self, server: &str, project: &str) -> Option<()> {
    self.add("server", server);
    let gateway_server = if project == crate::link::SERVER_PROJECT {
      server
    } else {
      project
        .strip_prefix("wharf-link-")
        .filter(|s| !s.is_empty())?
    };
    self.tunnel_gateway_servers.insert(gateway_server.into());
    Some(())
  }

  fn seed_item(
    &mut self,
    snap: &Snapshot,
    item: &PlanItem,
  ) -> Option<()> {
    let (kind, name) = item.address.split_once('/')?;
    match kind {
      "route" => {
        self.add(kind, name);
        if matches!(item.layer, Layer::Dns | Layer::Edge) {
          self.domain(name);
        }
      }
      "link" => {
        let (server, project) = name.split_once('/')?;
        self.link(server, project)?;
      }
      "egress" | "baseline" | "docker" => self.add("server", name),
      "network" if name == "tailnet-acl" => {
        self
          .inputs
          .secrets
          .insert(crate::protection::ACL_SECRET.into());
      }
      "network" => {
        self.add("server", name.strip_suffix("/tailscale")?)
      }
      "host-security" => {
        let (server, op) = name.split_once('/')?;
        if !matches!(op, "ssh" | "firewall") {
          return None;
        }
        self.add("server", server);
      }
      "service-network" => self.add("service", name),
      "pubsvc" => {
        let (provider, service) = name.split_once('/')?;
        self.pubsvc(snap, provider, service);
      }
      "task" => self.add("task", name),
      kind if resource_kind(kind) => self.add(kind, name),
      _ => return None,
    }
    Some(())
  }

  fn seed_step(
    &mut self,
    snap: &Snapshot,
    desired: &World,
    step: &Step,
  ) -> Option<()> {
    match step {
      Step::Cloud { .. } => return None,
      Step::Protected { operation } => match operation.as_ref() {
        ProtectedOperation::Host { server, command } => {
          self.add("server", server);
          match command {
            HostChange::Ssh { .. } | HostChange::Firewall { .. } => {}
            HostChange::Isolate { service, .. } => {
              self.add("service", service)
            }
          }
        }
        ProtectedOperation::TailnetAcl { .. } => {
          self
            .inputs
            .secrets
            .insert(crate::protection::ACL_SECRET.into());
        }
        ProtectedOperation::ClosePublic => return None,
      },
      Step::ServiceUp { service, .. }
      | Step::ServiceStart { service, .. }
      | Step::ServiceStop { service }
      | Step::ServiceRestart { service, .. }
      | Step::ResumeProtected { service, .. }
      | Step::CrashStop { service, .. } => {
        self.add("service", service)
      }
      Step::ServiceDown {
        server, service, ..
      } => {
        self.add("service", service);
        self.add("server", server);
      }
      Step::VolumeSync {
        service, from, to, ..
      } => {
        self.add("service", service);
        self.add("server", from);
        self.add("server", to);
      }
      Step::TaskMove { task, from, to, .. } => {
        self.add("task", task);
        self.add("server", from);
        self.add("server", to);
      }
      Step::TaskRestore {
        task,
        server,
        target,
        ..
      } => {
        self.add("task", task);
        self.add("server", server);
        self.add("server", target);
      }
      Step::ServiceLimitsUpdate { server, job, .. } => {
        self.add("server", server);
        self.add("service", &job.project);
      }
      Step::AdoptData { server, job, .. } => {
        self.add("server", server);
        self.add("service", &job.service);
      }
      Step::CloneData { job } => {
        self.add("service", &job.source);
        self.add("service", &job.target);
        self.add("server", &job.source_server);
        self.add("server", &job.target_server);
        if desired
          .services
          .get(&job.target)
          .is_some_and(|r| !r.spec.ports.is_empty())
        {
          self.port_servers.insert(job.target_server.clone());
        }
      }
      Step::PubSvcRevoke {
        provider, service, ..
      } => self.pubsvc(snap, provider, service),
      Step::GatewaySync { gateway, .. }
      | Step::TunnelDelete { gateway, .. } => {
        self.add("gateway", gateway);
        self.gateway_routes.insert(gateway.clone());
      }
      Step::GatewayDown {
        server, gateway, ..
      } => {
        self.add("server", server);
        self.add("gateway", gateway);
        self.gateway_routes.insert(gateway.clone());
      }
      Step::LinkUp {
        server, project, ..
      }
      | Step::LinkDown { server, project } => {
        if matches!(step, Step::LinkDown { .. })
          && project == crate::tailscale::PROJECT
        {
          self.tailscale(server);
        } else {
          self.link(server, project)?;
        }
      }
      Step::TailscaleUp { server, .. } => self.tailscale(server),
      Step::EnsureDirs { server, .. }
      | Step::DockerProxy { server }
      | Step::Baseline { server } => self.add("server", server),
      Step::Egress { server } => {
        self.add("server", server);
        self
          .inputs
          .secrets
          .insert(crate::egress::TOKEN_SECRET.into());
      }
      Step::DnsUpsert {
        hostname,
        expected_gateway,
        ..
      } => {
        self.domain(hostname);
        if let Some(gateway) = expected_gateway {
          self.add("gateway", gateway);
        }
      }
      Step::DnsDelete { hostname, .. } => self.domain(hostname),
      Step::DnsRecordUpsert { id, hostname, .. }
      | Step::DnsRecordDelete { id, hostname, .. } => {
        self.add("dns", id);
        self.domain(hostname);
      }
      Step::EdgeDeploy { app, .. } => {
        self.add("edge", app);
        if desired.edge_apps.get(app)?.spec.builder.is_none() {
          self.all_servers = true;
        }
      }
      Step::EdgeSyncEnv { app }
      | Step::EdgeSyncCrons { app }
      | Step::EdgeAttachRoute { app, .. } => self.add("edge", app),
      Step::EdgeAttach { hostname, app, .. } => {
        self.add("edge", app);
        self.domain(hostname);
      }
      Step::EdgeDetach { domain } => {
        self.add("edge", &domain.app);
        self.domain(&domain.hostname);
      }
      Step::EdgeDetachRoute { route } => self.add("edge", &route.app),
      Step::RenameService { .. }
      | Step::Backup { .. }
      | Step::BackupMove { .. }
      | Step::Restore { .. }
      | Step::TaskBackup { .. }
      | Step::Rebuild { .. }
      | Step::CleanupData { .. }
      | Step::CleanupArchive { .. }
      | Step::AgentUpgrade { .. }
      | Step::AgentUpgrades { .. }
      | Step::ProjectRecover { .. }
      | Step::CoreBackup { .. }
      | Step::Prune { .. }
      | Step::EdgeRollback { .. }
      | Step::EdgeSplit { .. } => return None,
    }
    Some(())
  }

  fn seed_write(
    &mut self,
    snap: &Snapshot,
    desired: &World,
    write: &Write,
  ) -> Option<()> {
    let (kind, name) = match write {
      Write::Upsert { kind, name, .. } => {
        (kind.as_str(), name.as_str())
      }
      Write::Delete { kind, name } => {
        if kind == "var" {
          return None;
        }
        (kind.as_str(), name.as_str())
      }
      Write::UpsertSecret { name, .. } => {
        self.inputs.secrets.insert(name.clone());
        return Some(());
      }
      Write::SetRouteSsoAccount { hostname, .. } => {
        self.add("route", hostname);
        return Some(());
      }
    };
    self.add(kind, name);
    let current = &snap.world;
    match kind {
      "service" => {
        let old = current.services.get(name);
        let new = desired.services.get(name);
        let port_change = new.is_some_and(|new| {
          old.map_or(!new.spec.ports.is_empty(), |old| {
            old.spec.ports != new.spec.ports
              || old.host_ports != new.host_ports
              || (old.spec.server != new.spec.server
                && !new.spec.ports.is_empty())
          })
        });
        if port_change && let Some(new) = new {
          self.port_servers.insert(new.spec.server.clone());
        }
        if let Some(new) = new
          && old.map(|o| &o.spec.links) != Some(&new.spec.links)
        {
          for target in new.spec.links.keys() {
            if !old.is_some_and(|o| o.spec.links.contains_key(target))
            {
              self.add("service", target);
            }
          }
        }
        if old.is_some_and(|old| {
          new.is_none_or(|new| {
            new.spec.server != old.spec.server
              || (!old.spec.stopped && new.spec.stopped)
              || port_change
          })
        }) {
          self.dependent_services.insert(name.into());
          for world in [current, desired] {
            self.resources.extend(
              crate::catalog::direct_dependents_with_pubsvc(
                world,
                &snap.public_services,
                &snap.public_service_bindings,
                name,
              )
              .into_iter()
              .map(|d| d.address),
            );
          }
        }
      }
      "gateway" => {
        self.gateway_routes.insert(name.into());
        let old = current.gateways.get(name).map(|r| &r.spec);
        let new = desired.gateways.get(name).map(|r| &r.spec);
        if old.is_some_and(|g| g.default)
          != new.is_some_and(|g| g.default)
        {
          self.watch_default_gateway = true;
        }
        if let Some(new) =
          new.filter(|g| g.kind == GatewayKind::Caddy)
          && old.is_none_or(|old| {
            old.server != new.server
              || old.kind != new.kind
              || old.http_port != new.http_port
              || old.https_port != new.https_port
              || old.tls != new.tls
              || old.http3 != new.http3
              || old.layer4 != new.layer4
          })
        {
          self.port_servers.insert(new.server.clone());
        }
        let domains = |g: Option<
          &wharf_api_types::spec::GatewaySpec,
        >|
         -> BTreeSet<String> {
          g.into_iter()
            .flat_map(|g| &g.layer4)
            .filter_map(|f| f.tls_host.clone())
            .collect()
        };
        for host in domains(old).symmetric_difference(&domains(new)) {
          self.domain(host);
        }
      }
      "route" => {
        self.domain(name);
        for world in [current, desired] {
          if let Some(route) = world.routes.get(name) {
            self.gateway_routes.extend(
              world
                .route_gateways(&route.spec)
                .into_iter()
                .map(str::to_owned),
            );
          }
        }
      }
      "dns" => {
        for world in [current, desired] {
          if let Some(row) = world.dns_records.get(name) {
            self.domain(&row.spec.hostname);
          }
        }
      }
      "edge" => {
        let domains = |world: &World| -> BTreeSet<String> {
          world
            .edge_apps
            .get(name)
            .into_iter()
            .flat_map(|r| r.spec.domains.iter().cloned())
            .collect()
        };
        for host in
          domains(current).symmetric_difference(&domains(desired))
        {
          self.domain(host);
        }
      }
      "egress_proxy" => self.all_servers = true,
      "server" | "bookmark" | "var" | "action_set" => {}
      _ => return None,
    }
    Some(())
  }

  fn expand_resource(
    &mut self,
    snap: &Snapshot,
    world: &World,
    kind: &str,
    name: &str,
  ) -> Option<()> {
    match kind {
      "service" => {
        if let Some(row) = world.services.get(name) {
          let spec = &row.spec;
          self.add("server", &spec.server);
          if let Some(b) = &spec.backup {
            self.add("server", &b.to);
          }
          if let Some(from) = crate::planner::moved_from(
            snap,
            &snap.world,
            name,
            &spec.server,
          ) {
            self.add("server", from);
          }
          for dep in crate::refs::uses(spec)
            .iter()
            .map(String::as_str)
            .chain(crate::shared_volumes::owners(spec))
            .chain(spec.wait_for.values().filter_map(|w| w.service()))
          {
            self.add("service", dep);
          }
          for r in crate::missing_refs::service_texts(spec)
            .flat_map(|(_, text)| placeholders(text))
            .filter_map(|raw| parse_public_ref(raw, spec.self_refs))
          {
            match r {
              PublicRef::Var(v) => self.add("var", v),
              PublicRef::Own("SELF_DOMAIN", None) => {
                self.self_domain_services.insert(name.into());
              }
              PublicRef::Own(..) => {}
            }
          }
          if let Some(binding) = &spec.actions {
            self.add("action_set", &binding.set);
          }
          self.watch_core_routes |= spec.heartbeat.is_some();
          self.all_servers |= spec.use_egress;
          self.inputs.secrets.extend(
            crate::secret_policy::service_render_refs(spec)
              .chain(crate::secret_policy::git_token(spec))
              .chain(crate::secret_policy::build_secrets(spec))
              .map(str::to_owned),
          );
          self
            .inputs
            .secrets
            .extend(crate::secret_policy::oidc_names(world, name));
        }
      }
      "route" => {
        if let Some(row) = world.routes.get(name) {
          let spec = &row.spec;
          for gateway in world.route_gateways(spec) {
            self.add("gateway", gateway);
          }
          self.watch_default_gateway |= spec.gateway.is_none();
          for service in route_services(spec) {
            self.add("service", service);
          }
          for server in spec
            .allow_ips
            .iter()
            .filter_map(|s| crate::ip_acl::parse_server_ref(s))
          {
            self.add("server", server);
          }
          self.watch_core_routes |=
            spec.uses_gate() || spec.uses_inject_auth();
          if spec.internal
            || !spec.internal_paths.is_empty()
            || spec.mask_5xx
            || spec.sso.as_ref().is_some_and(|s| s.trust_internal)
          {
            self.all_servers = true;
            self
              .inputs
              .secrets
              .insert(crate::tailscale::OAUTH_SECRET.into());
          }
          if spec.auth {
            self
              .inputs
              .secrets
              .insert(crate::render::route_auth_secret(name));
          }
          self.inputs.secrets.extend(
            spec.tls_cert.iter().chain(&spec.tls_key).cloned(),
          );
          if let Some(login) =
            spec.sso.as_ref().and_then(|s| s.login.as_ref())
          {
            self
              .inputs
              .secrets
              .extend(crate::sso_login::secret_refs(login));
          }
        }
      }
      "gateway" => {
        if let Some(row) = world.gateways.get(name) {
          let spec = &row.spec;
          self.add("server", &spec.server);
          for f in &spec.layer4 {
            if let Some(service) = &f.service {
              self.add("service", service);
            }
            for server in f
              .allow_ips
              .iter()
              .filter_map(|s| crate::ip_acl::parse_server_ref(s))
            {
              self.add("server", server);
            }
          }
          for service in
            spec.frpc.iter().flat_map(|frpc| frpc.udp_ports.keys())
          {
            self.add("service", service);
          }
          if spec.trusted_proxies.as_ref().is_some_and(|p| p.cluster)
          {
            self.all_servers = true;
            self.all_gateways = true;
          }
          self.watch_core_routes |= !spec.wildcard.is_empty()
            || spec.acme_challenge == AcmeChallenge::Dns
            || world.routes.values().any(|r| {
              (r.spec.internal || r.spec.hostname.starts_with("*."))
                && world.route_gateways(&r.spec).contains(&name)
            });
          self.inputs.secrets.extend(
            spec.tls_cert.iter().chain(&spec.tls_key).cloned(),
          );
          if let Some(ca) = &spec.acme_ca {
            self.inputs.secrets.extend(
              ca.eab_kid_secret
                .iter()
                .chain(&ca.eab_hmac_secret)
                .cloned(),
            );
          }
          if self.tunnel_gateway_servers.contains(&spec.server)
            || crate::link::link_gateway(world, &spec.server)
              .is_some_and(|(g, _)| g == name)
          {
            self
              .inputs
              .secrets
              .insert(crate::link::CA_CERT_SECRET.into());
            self
              .inputs
              .secrets
              .insert(crate::link::CA_KEY_SECRET.into());
            self.inputs.secrets.extend(
              crate::link::GATEWAY_SECRET_PREFIXES
                .iter()
                .map(|p| format!("{p}{name}")),
            );
          }
        }
      }
      "server" => {
        if let Some(row) = world.servers.get(name) {
          // 服务拉取镜像和构建也会经过这些出口。
          for exit in crate::egress::via_candidates(&row.settings) {
            if let Some(proxy) = exit.strip_prefix("proxy:") {
              self.add("egress_proxy", proxy);
            } else if wharf_api_types::egress::upstream_url(exit)
              .is_none()
            {
              self.add("server", exit);
            }
          }
          for text in row
            .settings
            .registry_mirrors
            .values()
            .flatten()
            .chain(&row.settings.github_mirror)
          {
            self.inputs.secrets.extend(
              crate::secret_policy::placeholders_checked(
                text, false, false,
              )
              .filter_map(Result::ok)
              .map(|p| p.name.to_string()),
            );
          }
        }
      }
      "dns" => {
        if let Some(server) = world
          .dns_records
          .get(name)
          .and_then(|r| r.spec.server_ref())
        {
          self.add("server", server);
        }
      }
      "edge" => {
        if let Some(row) = world.edge_apps.get(name) {
          if let Some(builder) = &row.spec.builder {
            self.add("server", builder);
          }
          self.inputs.secrets.extend(
            crate::secret_policy::edge_env_secret_refs(&row.spec)
              .chain(crate::secret_policy::edge_git_token(&row.spec))
              .map(str::to_owned),
          );
        }
      }
      "egress_proxy" => {
        if let Some(secret) = world
          .egress_proxies
          .get(name)
          .and_then(|r| r.spec.auth_secret.as_ref())
        {
          self.inputs.secrets.insert(secret.clone());
        }
      }
      "var" | "bookmark" | "action_set" | "task" => {}
      _ => return None,
    }
    Some(())
  }
}

fn route_services(spec: &RouteSpec) -> impl Iterator<Item = &str> {
  Some(spec.service.as_str())
    .filter(|s| !s.is_empty() && spec.upstream.is_none())
    .into_iter()
    .chain(spec.paths.iter().filter_map(|p| p.service.as_deref()))
}

pub(crate) fn build(
  mode: BaselineMode,
  snap: &Snapshot,
  desired: &World,
  writes: &[Write],
  items: &[PlanItem],
  steps: &[StepPlan],
  targets: Option<&BTreeSet<String>>,
) -> Option<BaselineScope> {
  if mode == BaselineMode::Full {
    return None;
  }
  let mut scope = BaselineScope::default();
  for target in targets.into_iter().flatten() {
    scope.add("service", target);
  }
  for write in writes {
    scope.seed_write(snap, desired, write)?;
  }
  for item in items {
    scope.seed_item(snap, item)?;
  }
  for step in steps {
    scope.seed_step(snap, desired, &step.step)?;
  }
  let worlds = [
    (&snap.world, snap.net(&snap.world)),
    (desired, snap.net(desired)),
  ];
  let mut tunnels = None;
  loop {
    let before = scope.clone();
    for (world, net) in &worlds {
      // 实时探测可改变隧道走法，现有快照不一定能看到这次分配。
      for name in &before.gateway_routes {
        if let Some(g) = world.gateways.get(name)
          && crate::link::link_gateway(world, &g.spec.server)
            .is_some()
        {
          scope.tunnel_gateway_servers.insert(g.spec.server.clone());
        }
      }
      scope.resources.extend(expand_watched(&before, world, net));
      for (name, g) in &world.gateways {
        if scope.tunnel_gateway_servers.contains(&g.spec.server) {
          scope.gateway_routes.insert(name.clone());
        }
      }
      for addr in scope.resources.clone() {
        let (kind, name) = addr.split_once('/')?;
        scope.expand_resource(snap, world, kind, name)?;
      }
    }
    if !scope.gateway_routes.is_empty() {
      if tunnels.is_none() {
        tunnels = Some(
          worlds
            .iter()
            .map(|(world, net)| crate::link::tunnels(world, net))
            .collect::<Result<Vec<_>, _>>()
            .ok()?,
        );
      }
      for ((world, _), links) in worlds.iter().zip(tunnels.as_ref()?)
      {
        for name in &scope.gateway_routes {
          if let Some(g) = world.gateways.get(name)
            && links
              .iter()
              .any(|link| link.gateway_server == g.spec.server)
          {
            scope
              .tunnel_gateway_servers
              .insert(g.spec.server.clone());
          }
        }
      }
    }
    if scope == before {
      break;
    }
  }
  scope.inputs.all_servers = scope.all_servers;
  scope.inputs.servers.extend(
    scope
      .resources
      .iter()
      .filter_map(|a| a.strip_prefix("server/"))
      .map(str::to_owned),
  );
  Some(scope)
}

#[cfg(test)]
#[test]
fn edge_git_token_is_in_scope() {
  let mut snap = Snapshot::default();
  snap.world.edge_apps.insert(
    "site".into(),
    crate::world::EdgeRow {
      spec: serde_json::from_value(serde_json::json!({
        "account": "edge", "kind": "pages",
        "source": {"git": {
          "repo": "https://example.test/site", "ref": "main",
          "token_secret": "EDGE_GIT_TOKEN"
        }}
      }))
      .unwrap(),
      version: 1,
    },
  );
  let mut scope = BaselineScope::default();
  scope
    .expand_resource(&snap, &snap.world, "edge", "site")
    .unwrap();
  assert!(scope.inputs.secrets.contains("EDGE_GIT_TOKEN"));
}
