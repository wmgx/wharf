use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use wharf_api_types::ApiError;

use crate::{
  db::{self, Reach},
  render::{Addresses, Net},
  world::World,
};

use super::{BaselineScope, InputsScope, route_services};

fn hosts_overlap(a: &str, b: &str) -> bool {
  fn covers(pattern: &str, host: &str) -> bool {
    pattern.strip_prefix("*.").is_some_and(|zone| {
      host
        .split_once('.')
        .is_some_and(|(_, parent)| parent.eq_ignore_ascii_case(zone))
    })
  }
  a.eq_ignore_ascii_case(b) || covers(a, b) || covers(b, a)
}

pub(crate) fn expand_watched(
  scope: &BaselineScope,
  world: &World,
  net: &Net,
) -> BTreeSet<String> {
  let mut watched = scope.resources.clone();
  for service in &scope.dependent_services {
    watched.extend(
      crate::catalog::direct_dependents_with_pubsvc(
        world,
        &BTreeMap::new(),
        &[],
        service,
      )
      .into_iter()
      .map(|dep| dep.address),
    );
  }
  let overlaps =
    |host| scope.dns_hosts.iter().any(|h| hosts_overlap(h, host));
  let on_watched_server = |server| {
    scope.port_servers.contains(server)
      || scope.tunnel_gateway_servers.contains(server)
  };
  let mut gateways: BTreeSet<&str> =
    scope.gateway_routes.iter().map(String::as_str).collect();
  for (name, g) in &world.gateways {
    let spec = &g.spec;
    if scope.tunnel_gateway_servers.contains(&spec.server) {
      gateways.insert(name);
    }
    if on_watched_server(&spec.server)
      || scope.all_gateways
      || (scope.watch_default_gateway && spec.default)
    {
      watched.insert(format!("gateway/{name}"));
    }
  }
  for (host, gateway) in world.layer4_tls_hosts() {
    if overlaps(host) {
      watched.insert(format!("gateway/{gateway}"));
    }
  }
  for (name, s) in &world.services {
    if on_watched_server(&s.spec.server)
      || s.spec.actions.as_ref().is_some_and(|a| {
        scope.resources.contains(&format!("action_set/{}", a.set))
      })
    {
      watched.insert(format!("service/{name}"));
    }
  }
  for (host, row) in &world.routes {
    let spec = &row.spec;
    let route_gateways = world.route_gateways(spec);
    let core = scope.watch_core_routes
      && net.core_listener.is_some_and(|(port, _)| {
        crate::join::is_core_route(world, net, spec, port)
      });
    if core
      || route_gateways.iter().any(|g| gateways.contains(g))
      || overlaps(host)
      || (!host.contains('*')
        && scope.self_domain_services.contains(&spec.service))
      || (scope
        .resources
        .contains(&format!("service/{}", spec.service))
        && crate::oidc::route_is_oidc(spec))
    {
      watched.insert(format!("route/{host}"));
    }
    if core {
      watched.extend(
        route_gateways.iter().map(|g| format!("gateway/{g}")),
      );
    }
    if route_gateways
      .iter()
      .filter_map(|g| world.gateways.get(*g))
      .any(|g| scope.tunnel_gateway_servers.contains(&g.spec.server))
    {
      watched
        .extend(route_services(spec).map(|s| format!("service/{s}")));
    }
  }
  for (id, row) in &world.dns_records {
    if overlaps(&row.spec.hostname) {
      watched.insert(format!("dns/{id}"));
    }
  }
  for (name, app) in &world.edge_apps {
    if app.spec.domains.iter().any(|host| overlaps(host)) {
      watched.insert(format!("edge/{name}"));
    }
  }
  if scope.all_servers {
    watched
      .extend(world.servers.keys().map(|s| format!("server/{s}")));
  }
  watched.extend(
    scope
      .tunnel_gateway_servers
      .iter()
      .map(|s| format!("server/{s}")),
  );
  if scope.watch_core_routes
    && let Some(server) = &net.core_server
  {
    watched.insert(format!("server/{server}"));
  }
  watched
}

pub(crate) fn filter_inputs(
  reach: &Reach,
  values: &BTreeMap<String, String>,
  mut addresses: Addresses,
  scope: &InputsScope,
  account_refs: Option<&BTreeSet<String>>,
) -> String {
  let mut reach = reach.clone();
  if !scope.all_servers {
    addresses.private.retain(|s, _| scope.servers.contains(s));
    addresses.public_ip.retain(|s, _| scope.servers.contains(s));
    reach.retain(|(from, to), _| {
      scope.servers.contains(from) && scope.servers.contains(to)
    });
  }
  let values = values
    .iter()
    .filter(|(name, _)| {
      if crate::render::account_ref(name).is_some() {
        account_refs.is_none_or(|refs| refs.contains(*name))
      } else {
        scope.secrets.contains(*name)
      }
    })
    .map(|(name, value)| (name.clone(), value.clone()))
    .collect();
  db::inputs_fingerprint(&reach, &values, &addresses)
}

#[test]
fn dns_watch_matches_one_label_wildcards_in_either_direction() {
  assert!(hosts_overlap("*.example.test", "A.example.test"));
  assert!(hosts_overlap("a.example.test", "*.example.test"));
  assert!(!hosts_overlap("*.example.test", "a.b.example.test"));
}

pub(crate) fn load_world_and_net(
  c: &Connection,
) -> Result<(World, Net), ApiError> {
  let world = World::from_rows(db::all_resources(c)?)?;
  let agents = db::agents(c)?;
  let mut net = Net::derive(&world.servers, &agents);
  net.core_server = crate::core_node::load_persisted(c)?
    .filter(|(server, key)| {
      world.servers.contains_key(server)
        && agents.iter().any(|a| {
          &a.server == server && a.public_key.as_ref() == Some(key)
        })
    })
    .map(|(server, _)| server);
  net.core_listener = crate::gate::core_listener();
  Ok((world, net))
}
