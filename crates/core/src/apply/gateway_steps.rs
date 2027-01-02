use super::*;

pub(super) async fn gateway_down(
  state: &AppState,
  snap: &snapshot::Snapshot,
  run_id: &str,
  (server, gateway, keep_tunnel): (&str, &str, bool),
  progress: &ProgressFn,
  cancel: &CancellationToken,
  destroy: impl std::future::Future<Output = Result<(), ApiError>> + Send,
) -> Result<(), ApiError> {
  let world = &snap.world;
  let current_server =
    world.gateways.get(gateway).map(|g| g.spec.server.as_str());
  let keep_tunnel = keep_tunnel || current_server.is_some();
  let key = format!("{gateway}@{server}");
  let mut deferred = false;
  if current_server != Some(server) {
    let down = if state.hub.is_online(server) {
      state
        .hub
        .call::<serde_json::Value>(
          server,
          AgentOp::ProjectDown {
            project: gateway_project(gateway),
            purge: false,
          },
          SHORT_TIMEOUT,
          Some(progress.clone()),
          cancel,
        )
        .await
        .map(|_| ())
    } else {
      Err(ApiError::new(
        ErrorCode::AgentOffline,
        format!("服务器 {server} 不在线，无法停止旧网关容器"),
      ))
    };
    if let Err(e) = down {
      if e.code == ErrorCode::AgentOffline
        && !keep_tunnel
        && snap.tunnels.contains_key(gateway)
      {
        progress(format!("服务器 {server} 离线，继续删除远端隧道"));
        deferred = world.servers.contains_key(server);
      } else if e.code != ErrorCode::AgentOffline
        || world.servers.contains_key(server)
      {
        return Err(e.with_hint(
          "机器恢复在线后重新运行 wharf plan --apply 清理旧网关",
        ));
      }
    }
    if !keep_tunnel {
      destroy.await?;
    }
  }
  let payload = crate::pending::GatewayDownPayload {
    gateway: gateway.into(),
    server: server.into(),
    keep_tunnel: true,
  };
  let run_id = run_id.to_string();
  state
    .db
    .call(move |c| {
      if deferred {
        crate::pending::put_gateway_down(c, (&run_id, ""), &payload)
      } else {
        crate::pending::clear(c, "gateway_down", &key)
      }
    })
    .await?;
  Ok(())
}
