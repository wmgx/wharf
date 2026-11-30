use super::{Action, Impact};
use wharf_api_types::spec::{RouteSpec, SsoSpec};

fn gated(sso: Option<&SsoSpec>) -> Option<&SsoSpec> {
  sso.filter(|s| s.gated())
}

fn added_skip_paths<'a>(
  before: &[String],
  after: &'a [String],
) -> Vec<&'a str> {
  after
    .iter()
    .map(|path| path.trim_end_matches('/'))
    .filter(|path| {
      !before
        .iter()
        .map(|prefix| prefix.trim_end_matches('/'))
        .any(|prefix| {
          *path == prefix
            || path
              .strip_prefix(prefix)
              .is_some_and(|rest| rest.starts_with('/'))
        })
    })
    .collect()
}

pub(super) fn route_impact(
  before: Option<&RouteSpec>,
  after: Option<&RouteSpec>,
  action: Action,
) -> (Vec<Impact>, String) {
  if action == Action::Delete {
    return (
      vec![Impact::Downtime],
      "删除路由，域名将无法访问".into(),
    );
  }
  let Some(route) = after else {
    return (vec![], "修改配置".into());
  };
  let gate = gated(route.sso.as_ref());
  let auth =
    route.auth || gate.is_some() || route.share_pin_hash.is_some();
  let public = !auth
    && !route.internal
    && route.redirect.is_none()
    && !route.is_inactive();

  if action == Action::Create {
    if route.disabled {
      return (vec![], "新增已临时停用的路由".into());
    }
    if route.offline {
      return (vec![], "新增已下线页路由".into());
    }
    if route.redirect.is_some() {
      return (vec![], "新增跳转".into());
    }
    if gate.is_some_and(|s| !s.skip_paths.is_empty()) {
      return (vec![Impact::Public], "免登录路径对公网开放".into());
    }
    if let Some(ms) = route.expires_at {
      let time = chrono::DateTime::from_timestamp_millis(ms)
        .unwrap()
        .with_timezone(
          &chrono::FixedOffset::east_opt(8 * 3600).unwrap(),
        );
      let reason = format!(
        "新增临时分享，{} 到期失效",
        time.format("%m-%d %H:%M")
      );
      return if public {
        (vec![Impact::Public], format!("{reason}，未开启登录保护"))
      } else {
        (vec![], reason)
      };
    }
    if route.internal {
      return (vec![], "新增内网域名".into());
    }
    if auth {
      return (vec![], "新增路由".into());
    }
    return (
      vec![Impact::Public],
      "新增公网路由，未开启 auth".into(),
    );
  }

  if let Some(before) = before {
    if !before.disabled && route.disabled {
      return (
        vec![Impact::Downtime],
        "临时停用域名，停止转发流量".into(),
      );
    }
    if !before.offline && route.offline {
      return (
        vec![Impact::Downtime],
        "域名改为 410 已下线页，停止转发流量".into(),
      );
    }
    if before.is_inactive() && !route.is_inactive() {
      return if public {
        (vec![Impact::Public], "恢复公网域名，未开启 auth".into())
      } else {
        (vec![], "恢复域名转发".into())
      };
    }
    if route.is_inactive() {
      return (vec![], "修改已停用或已下线路由配置".into());
    }
    let old_gate = gated(before.sso.as_ref());
    if let Some(old_gate) = old_gate {
      if !auth {
        return (
          vec![Impact::Public],
          "去掉门禁后这个域名对公网开放".into(),
        );
      }
      if gate.is_some_and(|new_gate| {
        !added_skip_paths(&old_gate.skip_paths, &new_gate.skip_paths)
          .is_empty()
      }) {
        return (vec![Impact::Public], "免登录路径对公网开放".into());
      }
    }
    if before.share_pin_hash.is_some() && public {
      return (
        vec![Impact::Public],
        "去掉分享访问密码后这个域名对公网开放".into(),
      );
    }
    if before.internal
      && !route.internal
      && !route.auth
      && route.redirect.is_none()
    {
      return (
        vec![Impact::Public],
        "内网域名改成公网域名，未开启 auth".into(),
      );
    }
    if public {
      if !before.allow_ips.is_empty() && route.allow_ips.is_empty() {
        return (
          vec![Impact::Public],
          "清空来源 IP 白名单，域名对公网开放".into(),
        );
      }
      let removed_internal = before
        .internal_paths
        .iter()
        .any(|p| !route.internal_paths.contains(p));
      let removed_deny = before
        .deny_paths
        .iter()
        .any(|p| !route.deny_paths.contains(p));
      if removed_internal || removed_deny {
        return (
          vec![Impact::Public],
          "缩减访问限制路径，部分路径将对公网开放".into(),
        );
      }
    }
    if let Some(old_expiry) = before.expires_at {
      match route.expires_at {
        Some(expiry) if public && expiry > old_expiry => {
          return (
            vec![Impact::Public],
            "续期临时分享，未开启登录保护".into(),
          );
        }
        None if !auth && !route.internal => {
          return (
            vec![Impact::Public],
            "临时分享改成长期公网路由，未开启 auth".into(),
          );
        }
        _ => {}
      }
    }
  }
  (vec![], "修改配置".into())
}

#[cfg(test)]
mod tests {
  use super::super::{Builder, World, config_items};
  use crate::world::RouteRow;
  use serde_json::json;

  fn assert_confirm(current: &World, desired: &World, confirm: bool) {
    let mut builder = Builder::default();
    config_items(
      &mut builder,
      current,
      desired,
      &desired.writes_from(current),
    );
    assert_eq!(builder.items.len(), 1);
    assert_eq!(builder.items[0].needs_confirm(), confirm);
  }

  #[test]
  fn only_unprotected_temporary_shares_require_confirm() {
    let host = "share.example.test";
    let current = World::default();
    let pin_hash =
      wharf_api_types::share_pin::hash_pin("246810").unwrap();
    for (protection, confirm) in [
      (json!({}), true),
      (json!({"auth":true}), false),
      (json!({"sso":{"mode":"gate"}}), false),
      (json!({"share_pin_hash": pin_hash}), false),
      (json!({"share_max_uses": 3}), true),
      (json!({"internal":true}), false),
    ] {
      let mut spec = json!({"hostname":host,"service":"app","expires_at":1700000000000_i64});
      spec
        .as_object_mut()
        .unwrap()
        .extend(protection.as_object().unwrap().clone());
      let mut desired = current.clone();
      desired.routes.insert(
        host.into(),
        RouteRow {
          id: "share".into(),
          spec: serde_json::from_value(spec).unwrap(),
          version: 1,
        },
      );
      assert_confirm(&current, &desired, confirm);

      let mut renewed = desired.clone();
      renewed.routes.get_mut(host).unwrap().spec.expires_at =
        Some(1700000001000);
      assert_confirm(&desired, &renewed, confirm);
    }
  }

  #[test]
  fn broadening_skip_paths_requires_confirm() {
    let host = "app.example.test";
    let mut current = World::default();
    current.routes.insert(host.into(), RouteRow {
      id: "app".into(),
      spec: serde_json::from_value(json!({"hostname":host,"service":"app","sso":{"mode":"gate","skip_paths":["/api/health/"]}})).unwrap(),
      version: 1,
    });
    assert_confirm(&World::default(), &current, true);
    for (paths, confirm) in [
      (vec!["/api"], true),
      (vec!["/api/health/status"], false),
      (vec![], false),
    ] {
      let mut desired = current.clone();
      desired
        .routes
        .get_mut(host)
        .unwrap()
        .spec
        .sso
        .as_mut()
        .unwrap()
        .skip_paths = paths.into_iter().map(str::to_owned).collect();
      assert_confirm(&current, &desired, confirm);
    }
  }

  #[test]
  fn route_rules_impacts() {
    use wharf_api_types::plan::Impact;

    let host = "app.example.test";
    let with_route = |spec: serde_json::Value| {
      let mut w = World::default();
      w.routes.insert(
        host.into(),
        RouteRow {
          id: "r1".into(),
          spec: serde_json::from_value(spec).unwrap(),
          version: 1,
        },
      );
      w
    };
    let impacts = |current: &World, desired: &World| {
      let mut b = Builder::default();
      config_items(
        &mut b,
        current,
        desired,
        &desired.writes_from(current),
      );
      b.items[0].impacts.clone()
    };

    // 新建即停用的路由不标 Public
    let created_disabled = with_route(json!({
      "hostname": host, "service": "app", "disabled": true
    }));
    assert!(
      !impacts(&World::default(), &created_disabled)
        .contains(&Impact::Public)
    );

    // 停用正在服务的域名标 Downtime；恢复未保护公网域名标 Public
    let active =
      with_route(json!({"hostname": host, "service": "app"}));
    assert!(
      impacts(&active, &created_disabled).contains(&Impact::Downtime)
    );
    assert!(
      impacts(&created_disabled, &active).contains(&Impact::Public)
    );

    // 清空 allow_ips 或移除 internal_paths/deny_paths 标 Public
    let ip_locked = with_route(json!({
      "hostname": host, "service": "app", "allow_ips": ["203.0.113.5/32"]
    }));
    assert!(impacts(&ip_locked, &active).contains(&Impact::Public));
    assert!(!impacts(&active, &ip_locked).contains(&Impact::Public));

    let guarded = with_route(json!({
      "hostname": host, "service": "app",
      "internal_paths": ["/admin/*"],
      "deny_paths": ["/debug/*"]
    }));
    let loosened = with_route(json!({
      "hostname": host, "service": "app",
      "internal_paths": ["/admin/*"]
    }));
    assert!(impacts(&guarded, &loosened).contains(&Impact::Public));
    assert!(!impacts(&active, &guarded).contains(&Impact::Public));
  }
}
