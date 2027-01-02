use super::*;

#[test]
fn protocol_gate() {
  // 旧 agent 只能升级
  assert!(!protocol_ok(0));
  assert!(!protocol_ok(1));
  assert!(protocol_ok(PROTOCOL));
  assert!(!protocol_ok(PROTOCOL + 1));
  assert!(!protocol_ok(u32::MAX));
}

#[test]
fn old_hello_has_no_host_shell_capability() {
  let hello: AgentMsg = serde_json::from_value(serde_json::json!({
    "type": "hello",
    "server": "s1",
    "public_key": "k",
    "signature": "s",
    "nonce": "n",
    "version": "0.1.0",
    "protocol": 2
  }))
  .unwrap();
  let AgentMsg::Hello {
    host_shell,
    http_stream,
    runtime_v2,
    backfill,
    monitor_v2,
    task_artifacts,
    service_checks,
    ssh_logins,
    core_probe,
    gateway_extra_files,
    gateway_certs,
    gateway_runtime,
    backup_isolation,
    safe_delete,
    named_networks_v1,
    compose_env_v2,
    safe_host_bind_v2,
    project_files_v2,
    workload_egress_v1,
    egress_proxy_auth,
    data_cleanup,
    exec_v2,
    shared_volumes,
    safe_gateway,
    safe_adopt,
    safe_migrate,
    service_copy,
    crash_guard,
    service_repair,
    safe_backup,
    backup_move,
    core_move_v1,
    backup_v2,
    backup_check,
    task_runtime,
    build_v2,
    build_v3,
    registry_v1,
    safe_rollback,
    key_rotation,
    extra_logs_v1,
    files_upload_v2,
    host_ops_v1,
    service_sessions,
    obs_v1,
    host_units_v2,
    safe_upgrade,
    upgrade_pull_v2,
    edge_v2,
    project_recover_v1,
    troubleshoot_v1,
    gateway_probe,
    frpc_reload,
    exec_guard_v1,
    plan_preflight_v1,
    task_data_files,
    task_data_sync,
    task_data_backup,
    ..
  } = hello
  else {
    panic!("不是 hello");
  };
  assert!(!host_shell);
  assert!(!http_stream);
  assert!(!runtime_v2);
  assert!(!backfill);
  assert!(!monitor_v2);
  assert!(!task_artifacts);
  assert!(!service_checks);
  assert!(!ssh_logins);
  assert!(!core_probe);
  assert!(!gateway_extra_files);
  assert!(!gateway_certs);
  assert!(!gateway_runtime);
  assert!(!backup_isolation);
  assert!(!safe_delete);
  assert!(!named_networks_v1);
  assert!(!compose_env_v2);
  assert!(!safe_host_bind_v2);
  assert!(!project_files_v2);
  assert!(!workload_egress_v1);
  assert!(!egress_proxy_auth);
  assert!(!data_cleanup);
  assert!(!exec_v2);
  assert!(!shared_volumes);
  assert!(!safe_gateway);
  assert!(!safe_adopt);
  assert!(!safe_migrate);
  assert!(!service_copy && !crash_guard && !service_repair);
  assert!(!safe_backup);
  assert!(!backup_move);
  assert!(!core_move_v1);
  assert!(!backup_v2);
  assert!(!backup_check);
  assert!(!task_runtime);
  assert!(!build_v2);
  assert!(!build_v3);
  assert!(!registry_v1);
  assert!(!safe_rollback);
  assert!(!key_rotation);
  assert!(!extra_logs_v1);
  assert!(!files_upload_v2);
  assert!(!host_ops_v1);
  assert!(!service_sessions);
  assert!(!obs_v1);
  assert!(!host_units_v2);
  assert!(!safe_upgrade);
  assert!(!upgrade_pull_v2);
  assert!(!edge_v2);
  assert!(!project_recover_v1);
  assert!(!troubleshoot_v1);
  assert!(!gateway_probe && !frpc_reload);
  assert!(!exec_guard_v1);
  assert!(!plan_preflight_v1);
  assert!(!task_data_files);
  assert!(!task_data_sync);
  assert!(!task_data_backup);
}

#[test]
fn core_move_m1_does_not_advertise_full_capability() {
  let hello: AgentMsg = serde_json::from_value(serde_json::json!({
    "type":"hello","server":"s1","public_key":"k","signature":"s","nonce":"n","version":"1","core_move_m1":true
  })).unwrap();
  assert!(matches!(
    hello,
    AgentMsg::Hello {
      core_move_v1: false,
      ..
    }
  ));
}

#[test]
fn old_core_ignores_new_hello_capability() {
  #[allow(dead_code)]
  #[derive(serde::Deserialize)]
  #[serde(tag = "type", rename_all = "snake_case")]
  enum OldAgentMsg {
    Hello {
      server: String,
      public_key: String,
      signature: String,
      nonce: String,
      version: String,
      #[serde(default)]
      protocol: u32,
    },
  }

  let hello = AgentMsg::Hello {
    server: "s1".into(),
    public_key: "k".into(),
    signature: "s".into(),
    nonce: "n".into(),
    kx: Some("k".into()),
    version: "0.1.0".into(),
    protocol: PROTOCOL,
    host_shell: true,
    shell_sessions: true,
    runtime_v2: false,
    monitor_v2: true,
    task_artifacts: true,
    backfill: false,
    forward: true,
    service_checks: true,
    container_diagnosis: true,
    access_logs: true,
    net_probe: true,
    container_probe: true,
    ssh_logins: true,
    gateway_extra_files: true,
    gateway_certs: true,
    gateway_snippets: true,
    gateway_runtime: true,
    core_probe: true,
    backup_isolation: true,
    safe_delete: true,
    named_networks_v1: true,
    compose_env_v2: true,
    safe_host_bind_v2: true,
    project_files_v2: true,
    workload_egress_v1: true,
    egress_proxy_auth: true,
    service_runtime_opts: true,
    live_limits_update: true,
    task_resource_limits: true,
    data_cleanup: false,
    exec_v2: true,
    shared_volumes: true,
    safe_gateway: true,
    gateway_probe: false,
    frpc_reload: false,
    safe_adopt: false,
    safe_migrate: true,
    migrate_v2: false,
    service_copy: false,
    crash_guard: false,
    service_repair: false,
    data_ops: false,
    http_stream: true,
    safe_backup: true,
    backup_move: false,
    core_move_m1: false,
    core_move_v1: false,
    backup_v2: false,
    backup_check: false,
    task_runtime: false,
    build_v2: true,
    build_v3: false,
    registry_v1: false,
    deploy_v2: false,
    safe_rollback: true,
    files_v2: true,
    extra_logs_v1: false,
    files_upload_v2: false,
    host_files_v2: false,
    host_ops_v1: false,
    service_sessions: false,
    obs_v1: false,
    host_units_v2: false,
    safe_upgrade: false,
    upgrade_pull_v2: false,
    edge_v2: false,
    project_recover_v1: false,
    troubleshoot_v1: false,
    key_rotation: true,
    exec_guard_v1: true,
    alpine_secdb_v1: false,
    forward_target_v1: false,
    egress_v2: false,
    plan_preflight_v1: false,
    task_data_files: false,
    task_data_sync: false,
    task_data_backup: false,
  };
  let json = serde_json::to_string(&hello).unwrap();
  let old = serde_json::from_str::<OldAgentMsg>(&json);
  assert!(old.is_ok());
}

impl Hub {
  pub(crate) fn mock_agent(
    &self,
    server: &str,
    gateway_extra_files: bool,
    handle: impl FnMut(AgentOp) -> Result<Value, ApiError>
    + Send
    + 'static,
  ) {
    self.mock_agent_with_backup(
      server,
      gateway_extra_files,
      false,
      false,
      handle,
    );
  }

  pub(crate) fn enable_mock_crash_guard(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().crash_guard = true;
  }

  pub(crate) fn enable_mock_gateway_runtime(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().gateway_runtime = true;
  }

  pub(crate) fn enable_mock_gateway_certs(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.gateway_extra_files = true;
    conn.gateway_certs = true;
  }

  pub(crate) fn enable_mock_service_copy(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.service_copy = true;
    conn.migrate_v2 = true;
    conn.shared_volumes = true;
  }

  pub(crate) fn disable_mock_runtime_options(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.service_runtime_opts = false;
    conn.live_limits_update = false;
    conn.task_resource_limits = false;
  }

  pub(crate) fn enable_mock_container_diagnosis(&self, server: &str) {
    lock(&self.conns)
      .get_mut(server)
      .unwrap()
      .container_diagnosis = true;
  }

  pub(crate) fn enable_mock_host_shell(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().host_shell = true;
  }

  pub(crate) fn mock_backup_move_agent(
    &self,
    server: &str,
    handle: impl FnMut(
      AgentOp,
      Option<ProgressFn>,
    ) -> Option<Result<Value, ApiError>>
    + Send
    + 'static,
  ) {
    self
      .mock_agent_options(server, false, true, false, false, handle);
    let mut all = lock(&self.conns);
    let conn = all.get_mut(server).unwrap();
    conn.safe_backup = true;
    conn.backup_move = true;
  }

  pub(crate) fn enable_mock_backup_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().backup_v2 = true;
  }

  pub(crate) fn mock_safe_backup_agent(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().safe_backup = true;
  }

  pub(crate) fn enable_mock_files_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().files_v2 = true;
  }

  pub(crate) fn enable_mock_service_checks(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().service_checks = true;
  }

  pub(crate) fn enable_mock_net_probe(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().net_probe = true;
  }

  pub(crate) fn enable_mock_extra_logs(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.files_v2 = true;
    conn.extra_logs_v1 = true;
  }

  pub(crate) fn enable_mock_files_upload_v2(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.data_ops = true;
    conn.files_upload_v2 = true;
  }

  pub(crate) fn enable_mock_task_data_files(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().task_data_files = true;
  }

  pub(crate) fn enable_mock_task_data_sync(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().task_data_sync = true;
  }

  pub(crate) fn enable_mock_task_data_backup(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.task_data_backup = true;
    conn.safe_backup = true;
    conn.backup_v2 = true;
    conn.backup_isolation = true;
    conn.backup_check = true;
  }

  pub(crate) fn enable_mock_host_ops_v1(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().host_ops_v1 = true;
  }

  pub(crate) fn enable_mock_service_sessions(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().service_sessions =
      true;
  }

  pub(crate) fn enable_mock_host_units_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().host_units_v2 = true;
  }

  pub(crate) fn enable_mock_safe_upgrade(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().safe_upgrade = true;
  }

  pub(crate) fn enable_mock_upgrade_pull_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().upgrade_pull_v2 = true;
  }

  pub(crate) fn enable_mock_plan_preflight(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().plan_preflight_v1 =
      true;
  }

  pub(crate) fn mock_agent_channel(
    &self,
    server: &str,
  ) -> (
    mpsc::UnboundedReceiver<MockRequest>,
    mpsc::UnboundedReceiver<u64>,
  ) {
    let (ctrl_tx, mut rx) = mpsc::channel(32);
    let (input_tx, mut input_rx) = mpsc::channel(16);
    let conn = Conn {
      conn_id: self.next_conn.fetch_add(1, Ordering::Relaxed),
      public_key: String::new(),
      core_probe: false,
      key_rotation: false,
      authenticated_core: None,
      ctrl_tx,
      input_tx,
      pending: Default::default(),
      closed: CancellationToken::new(),
      rtt_ms: Default::default(),
      host_shell: false,
      shell_sessions: false,
      runtime_v2: false,
      monitor_v2: false,
      task_artifacts: false,
      backfill: false,
      forward: false,
      service_checks: false,
      container_diagnosis: false,
      access_logs: false,
      net_probe: false,
      container_probe: false,
      ssh_logins: false,
      gateway_extra_files: false,
      gateway_certs: false,
      gateway_snippets: false,
      gateway_runtime: false,
      backup_isolation: false,
      safe_delete: false,
      named_networks_v1: false,
      compose_env_v2: false,
      safe_host_bind_v2: false,
      project_files_v2: false,
      workload_egress_v1: false,
      egress_proxy_auth: false,
      service_runtime_opts: true,
      live_limits_update: true,
      task_resource_limits: true,
      data_cleanup: false,
      exec_v2: false,
      shared_volumes: false,
      safe_gateway: false,
      gateway_probe: false,
      frpc_reload: false,
      safe_adopt: false,
      safe_migrate: false,
      migrate_v2: false,
      service_copy: false,
      crash_guard: false,
      service_repair: false,
      data_ops: false,
      http_stream: false,
      safe_backup: false,
      backup_move: false,
      core_move_v1: false,
      backup_v2: false,
      backup_check: false,
      task_runtime: false,
      build_v2: false,
      build_v3: false,
      registry_v1: false,
      deploy_v2: false,
      safe_rollback: false,
      files_v2: false,
      extra_logs_v1: false,
      files_upload_v2: false,
      host_files_v2: false,
      host_ops_v1: false,
      service_sessions: false,
      obs_v1: false,
      host_units_v2: false,
      safe_upgrade: false,
      upgrade_pull_v2: false,
      edge_v2: false,
      project_recover_v1: false,
      troubleshoot_v1: false,
      upgrade_only: false,
      exec_guard_v1: false,
      alpine_secdb_v1: false,
      forward_target_v1: false,
      egress_v2: false,
      plan_preflight_v1: false,
      task_data_files: false,
      task_data_sync: false,
      task_data_backup: false,
    };
    let closed = conn.closed.clone();
    self.register(server, conn.clone());
    let (req_tx, req_rx) = mpsc::unbounded_channel();
    let (cancel_tx, cancel_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
      let mut input_open = true;
      loop {
        let msg = tokio::select! {
          () = closed.cancelled() => break,
          msg = rx.recv() => msg,
          msg = input_rx.recv(), if input_open => {
            if msg.is_none() {
              input_open = false;
            }
            continue;
          }
        };
        let Some(msg) = msg else {
          break;
        };
        match msg {
          CoreMsg::Request { id, timeout_ms, op } => {
            let _ = req_tx.send(MockRequest {
              id,
              timeout_ms,
              op,
              conn: conn.clone(),
            });
          }
          CoreMsg::Cancel { id } => {
            let _ = cancel_tx.send(id);
          }
          _ => {}
        }
      }
    });
    (req_rx, cancel_rx)
  }

  pub(crate) fn enable_mock_project_recover_v1(&self, server: &str) {
    lock(&self.conns)
      .get_mut(server)
      .unwrap()
      .project_recover_v1 = true;
  }
  pub(crate) fn enable_mock_exec_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().exec_v2 = true;
  }

  pub(crate) fn enable_mock_monitor_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().monitor_v2 = true;
  }

  pub(crate) fn enable_mock_build_v2(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().build_v2 = true;
  }

  pub(crate) fn enable_mock_build_v3(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().build_v3 = true;
  }

  pub(crate) fn enable_mock_exec_guard_v1(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().exec_guard_v1 = true;
  }
  pub(crate) fn enable_mock_failover_features(&self, server: &str) {
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.gateway_probe = true;
    conn.frpc_reload = true;
  }

  pub(crate) fn mock_shared_volumes_agent(&self, server: &str) {
    lock(&self.conns).get_mut(server).unwrap().shared_volumes = true;
  }

  pub(crate) fn mock_safe_gateway_agent(
    &self,
    server: &str,
    handle: impl FnMut(AgentOp) -> Result<Value, ApiError>
    + Send
    + 'static,
  ) {
    self.mock_agent(server, false, handle);
    lock(&self.conns).get_mut(server).unwrap().safe_gateway = true;
  }

  pub(crate) fn mock_data_cleanup_agent(
    &self,
    server: &str,
    handle: impl FnMut(AgentOp) -> Result<Value, ApiError>
    + Send
    + 'static,
  ) {
    self.mock_agent(server, false, handle);
    lock(&self.conns).get_mut(server).unwrap().data_cleanup = true;
  }

  pub(crate) fn mock_safe_delete_agent(
    &self,
    server: &str,
    handle: impl FnMut(AgentOp) -> Result<Value, ApiError>
    + Send
    + 'static,
  ) {
    self.mock_agent(server, false, handle);
    lock(&self.conns).get_mut(server).unwrap().safe_delete = true;
  }

  pub(crate) fn mock_migrate_v2_agent(&self, server: &str) {
    self
      .mock_agent(server, false, |_| panic!("此测试无需 agent 调用"));
    lock(&self.conns).get_mut(server).unwrap().migrate_v2 = true;
  }

  pub(crate) fn mock_safe_migrate_agent(
    &self,
    server: &str,
    handle: impl FnMut(
      AgentOp,
      Option<ProgressFn>,
    ) -> Option<Result<Value, ApiError>>
    + Send
    + 'static,
  ) -> CancellationToken {
    self
      .mock_agent_options(server, false, false, false, false, handle);
    let mut conns = lock(&self.conns);
    let conn = conns.get_mut(server).unwrap();
    conn.safe_migrate = true;
    conn.closed.clone()
  }

  pub(crate) fn mock_core_move_agent(
    &self,
    server: &str,
    mut handle: impl FnMut(AgentOp) -> Option<Result<Value, ApiError>>
    + Send
    + 'static,
  ) {
    self.mock_agent_options(
      server,
      false,
      false,
      false,
      false,
      move |op, _| handle(op),
    );
    lock(&self.conns).get_mut(server).unwrap().core_move_v1 = true;
  }

  pub(crate) fn mock_agent_with_backup(
    &self,
    server: &str,
    gateway_extra_files: bool,
    backup_isolation: bool,
    core_probe: bool,
    mut handle: impl FnMut(AgentOp) -> Result<Value, ApiError>
    + Send
    + 'static,
  ) {
    self.mock_agent_options(
      server,
      gateway_extra_files,
      backup_isolation,
      core_probe,
      false,
      move |op, _| Some(handle(op)),
    );
  }

  pub(crate) fn mock_rotation_agent(
    &self,
    server: &str,
    mut handle: impl FnMut(AgentOp) -> Result<Value, ApiError>
    + Send
    + 'static,
  ) {
    self.mock_agent_options(
      server,
      false,
      false,
      false,
      true,
      move |op, _| Some(handle(op)),
    );
  }

  fn mock_agent_options(
    &self,
    server: &str,
    gateway_extra_files: bool,
    backup_isolation: bool,
    core_probe: bool,
    key_rotation: bool,
    mut handle: impl FnMut(
      AgentOp,
      Option<ProgressFn>,
    ) -> Option<Result<Value, ApiError>>
    + Send
    + 'static,
  ) {
    let (ctrl_tx, mut rx) = mpsc::channel(16);
    let (input_tx, mut input_rx) = mpsc::channel(16);
    let pending =
      Arc::new(Mutex::new(HashMap::<u64, Pending>::new()));
    let closed = CancellationToken::new();
    self.register(
      server,
      Conn {
        conn_id: self.next_conn.fetch_add(1, Ordering::Relaxed),
        public_key: if core_probe {
          server.into()
        } else {
          String::new()
        },
        core_probe,
        key_rotation,
        authenticated_core: None,
        ctrl_tx,
        input_tx,
        pending: pending.clone(),
        closed: closed.clone(),
        rtt_ms: Default::default(),
        host_shell: false,
        shell_sessions: false,
        runtime_v2: false,
        monitor_v2: false,
        task_artifacts: false,
        backfill: false,
        forward: false,
        service_checks: false,
        container_diagnosis: false,
        access_logs: false,
        net_probe: false,
        container_probe: false,
        ssh_logins: false,
        gateway_extra_files,
        gateway_certs: false,
        gateway_snippets: false,
        gateway_runtime: false,
        backup_isolation,
        safe_delete: false,
        named_networks_v1: false,
        compose_env_v2: false,
        safe_host_bind_v2: false,
        project_files_v2: false,
        workload_egress_v1: false,
        egress_proxy_auth: false,
        service_runtime_opts: true,
        live_limits_update: true,
        task_resource_limits: true,
        data_cleanup: false,
        exec_v2: false,
        shared_volumes: false,
        safe_gateway: false,
        gateway_probe: false,
        frpc_reload: false,
        safe_adopt: false,
        safe_migrate: false,
        migrate_v2: false,
        service_copy: false,
        crash_guard: false,
        service_repair: false,
        data_ops: false,
        http_stream: false,
        safe_backup: false,
        backup_move: false,
        core_move_v1: false,
        backup_v2: false,
        backup_check: backup_isolation,
        task_runtime: false,
        build_v2: false,
        build_v3: false,
        registry_v1: false,
        deploy_v2: false,
        safe_rollback: false,
        files_v2: false,
        extra_logs_v1: false,
        files_upload_v2: false,
        host_files_v2: false,
        host_ops_v1: false,
        service_sessions: false,
        obs_v1: false,
        host_units_v2: false,
        safe_upgrade: false,
        upgrade_pull_v2: false,
        edge_v2: false,
        project_recover_v1: false,
        troubleshoot_v1: false,
        exec_guard_v1: false,
        alpine_secdb_v1: false,
        forward_target_v1: false,
        egress_v2: false,
        plan_preflight_v1: false,
        task_data_files: false,
        task_data_sync: false,
        task_data_backup: false,
        upgrade_only: false,
      },
    );
    tokio::spawn(async move {
      let mut input_open = true;
      loop {
        let msg = tokio::select! {
          () = closed.cancelled() => break,
          msg = rx.recv() => msg,
          msg = input_rx.recv(), if input_open => {
            if msg.is_none() {
              input_open = false;
            }
            continue;
          }
        };
        let Some(msg) = msg else {
          break;
        };
        if let CoreMsg::Request { id, op, .. } = msg {
          let progress =
            lock(&pending).get(&id).map(|p| p.progress.clone());
          if let Some(progress) = progress
            && let Some(result) = handle(op, progress)
            && let Some(p) = lock(&pending).remove(&id)
          {
            let _ = p.done.send(result);
          }
        }
      }
    });
  }

  pub(crate) fn intercept_mock_tx(
    &self,
    server: &str,
  ) -> mpsc::Receiver<CoreMsg> {
    let (tx, rx) = mpsc::channel(16);
    lock(&self.conns).get_mut(server).unwrap().ctrl_tx = tx;
    rx
  }
}

#[tokio::test]
async fn dispatched_cleanup_releases_apply_lock_and_sends_cancel() {
  let state = crate::rules::tests::test_state();
  state.hub.mock_safe_delete_agent("s1", |_| unreachable!());
  let (tx, mut rx) = mpsc::channel(4);
  lock(&state.hub.conns).get_mut("s1").unwrap().ctrl_tx = tx;
  let guard = state
    .locks
    .acquire(
      crate::locks::LockSpec::apply(["s1".into(), "app".into()]),
      "测试",
    )
    .unwrap();
  let cancel = CancellationToken::new();
  let job = tokio::spawn({
    let state = state.clone();
    let cancel = cancel.clone();
    async move {
      state
        .hub
        .dispatch_cleanup(
          "s1",
          "s1",
          Arc::new(|_| {}),
          &cancel,
          guard,
        )
        .await
    }
  });
  let Some(CoreMsg::Request {
    id,
    op: AgentOp::RemoveData { .. },
    ..
  }) = rx.recv().await
  else {
    panic!("应发送清理请求");
  };
  assert!(
    state
      .locks
      .acquire(crate::locks::LockSpec::apply([]), "测试")
      .is_ok()
  );
  cancel.cancel();
  assert!(
    matches!(rx.recv().await, Some(CoreMsg::Cancel { id: cancelled }) if cancelled == id)
  );
  assert_eq!(
    job.await.unwrap().unwrap_err().code,
    ErrorCode::Cancelled
  );
}

#[tokio::test]
async fn agent_upgrade_needs_no_bound_core_server_or_probe_support() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      let db = crate::db::Write::Upsert {
        kind: "server".into(),
        name: "s1".into(),
        spec: serde_json::json!({}),
        meta: serde_json::json!({}),
      };
      crate::db::apply_write(c, &db)?;
      let report =
        serde_json::to_string(&wharf_api_types::agent::AgentReport {
          build: "old".into(),
          ..Default::default()
        })
        .map_err(crate::db::json_err)?;
      c.execute(
        "INSERT INTO agents (server, report) VALUES ('s1', ?1)",
        [report],
      )
      .map_err(sql_err)?;
      assert!(crate::core_node::load_persisted(c)?.is_none());
      Ok(())
    })
    .await
    .unwrap();
  let (ctrl_tx, mut rx) = mpsc::channel(1);
  let (input_tx, _input_rx) = mpsc::channel(1);
  let conn = Conn {
    conn_id: 1,
    public_key: String::new(),
    core_probe: false,
    key_rotation: false,
    authenticated_core: None,
    ctrl_tx,
    input_tx,
    pending: Default::default(),
    closed: CancellationToken::new(),
    rtt_ms: Arc::new(AtomicU64::new(u64::MAX)),
    host_shell: false,
    shell_sessions: false,
    runtime_v2: false,
    monitor_v2: false,
    task_artifacts: false,
    backfill: false,
    forward: false,
    service_checks: false,
    container_diagnosis: false,
    access_logs: false,
    net_probe: false,
    container_probe: false,
    ssh_logins: false,
    gateway_extra_files: false,
    gateway_certs: false,
    gateway_snippets: false,
    gateway_runtime: false,
    backup_isolation: false,
    safe_delete: false,
    named_networks_v1: false,
    compose_env_v2: false,
    safe_host_bind_v2: false,
    project_files_v2: false,
    workload_egress_v1: false,
    egress_proxy_auth: false,
    service_runtime_opts: true,
    live_limits_update: true,
    task_resource_limits: true,
    data_cleanup: false,
    exec_v2: false,
    shared_volumes: false,
    safe_gateway: false,
    gateway_probe: false,
    frpc_reload: false,
    safe_adopt: false,
    safe_migrate: false,
    migrate_v2: false,
    service_copy: false,
    crash_guard: false,
    service_repair: false,
    data_ops: false,
    http_stream: false,
    safe_backup: false,
    backup_move: false,
    core_move_v1: false,
    backup_v2: false,
    backup_check: false,
    task_runtime: false,
    build_v2: false,
    build_v3: false,
    registry_v1: false,
    deploy_v2: false,
    safe_rollback: false,
    files_v2: false,
    extra_logs_v1: false,
    files_upload_v2: false,
    host_files_v2: false,
    host_ops_v1: false,
    service_sessions: false,
    obs_v1: false,
    host_units_v2: false,
    safe_upgrade: false,
    upgrade_pull_v2: false,
    edge_v2: false,
    project_recover_v1: false,
    troubleshoot_v1: false,
    exec_guard_v1: false,
    alpine_secdb_v1: false,
    forward_target_v1: false,
    egress_v2: false,
    plan_preflight_v1: false,
    task_data_files: false,
    task_data_sync: false,
    task_data_backup: false,
    upgrade_only: true,
  };
  state.hub.register("s1", conn.clone());
  let handle = async {
    let CoreMsg::Request {
      id,
      op: AgentOp::Upgrade(job),
      ..
    } = rx.recv().await.unwrap()
    else {
      panic!("没有收到 agent 自升级请求");
    };
    assert!(job.container.is_none());
    let pending = lock(&conn.pending).remove(&id).unwrap();
    pending.done.send(Ok(serde_json::json!({"image":"example.test/agent:latest", "started":false}))).unwrap();
  };
  let cancel = CancellationToken::new();
  let progress: ProgressFn = Arc::new(|_| {});
  let (result, ()) =
    tokio::time::timeout(Duration::from_secs(5), async {
      tokio::join!(
        crate::agent_upgrade::upgrade(
          &state, "s1", progress, &cancel
        ),
        handle
      )
    })
    .await
    .unwrap();
  result.unwrap();
}

fn probe_connection(
  id: u64,
  key: &str,
) -> (Conn, mpsc::Receiver<CoreMsg>) {
  let (ctrl_tx, rx) = mpsc::channel(8);
  let (input_tx, _input_rx) = mpsc::channel(8);
  let conn = Conn {
    conn_id: id,
    public_key: key.into(),
    core_probe: true,
    key_rotation: false,
    authenticated_core: None,
    ctrl_tx,
    input_tx,
    pending: Default::default(),
    closed: CancellationToken::new(),
    rtt_ms: Arc::new(AtomicU64::new(u64::MAX)),
    host_shell: false,
    shell_sessions: false,
    runtime_v2: false,
    monitor_v2: false,
    task_artifacts: false,
    backfill: false,
    forward: false,
    service_checks: false,
    container_diagnosis: false,
    access_logs: false,
    net_probe: false,
    container_probe: false,
    ssh_logins: false,
    gateway_extra_files: false,
    gateway_certs: false,
    gateway_snippets: false,
    gateway_runtime: false,
    backup_isolation: false,
    safe_delete: false,
    named_networks_v1: false,
    compose_env_v2: false,
    safe_host_bind_v2: false,
    project_files_v2: false,
    workload_egress_v1: false,
    egress_proxy_auth: false,
    service_runtime_opts: true,
    live_limits_update: true,
    task_resource_limits: true,
    data_cleanup: false,
    exec_v2: false,
    shared_volumes: false,
    safe_gateway: false,
    gateway_probe: false,
    frpc_reload: false,
    safe_adopt: false,
    safe_migrate: false,
    migrate_v2: false,
    service_copy: false,
    crash_guard: false,
    service_repair: false,
    data_ops: false,
    http_stream: false,
    safe_backup: false,
    backup_move: false,
    core_move_v1: false,
    backup_v2: false,
    backup_check: false,
    task_runtime: false,
    build_v2: false,
    build_v3: false,
    registry_v1: false,
    deploy_v2: false,
    safe_rollback: false,
    files_v2: false,
    extra_logs_v1: false,
    files_upload_v2: false,
    host_files_v2: false,
    host_ops_v1: false,
    service_sessions: false,
    obs_v1: false,
    host_units_v2: false,
    safe_upgrade: false,
    upgrade_pull_v2: false,
    edge_v2: false,
    project_recover_v1: false,
    troubleshoot_v1: false,
    exec_guard_v1: false,
    alpine_secdb_v1: false,
    forward_target_v1: false,
    egress_v2: false,
    plan_preflight_v1: false,
    task_data_files: false,
    task_data_sync: false,
    task_data_backup: false,
    upgrade_only: false,
  };
  (conn, rx)
}

impl Hub {
  pub(crate) fn set_obs_v1(&self, server: &str, enabled: bool) {
    if let Some(conn) = lock(&self.conns).get_mut(server) {
      conn.obs_v1 = enabled;
    }
  }

  pub(crate) fn set_troubleshoot_v1(
    &self,
    server: &str,
    enabled: bool,
  ) {
    if let Some(conn) = lock(&self.conns).get_mut(server) {
      conn.troubleshoot_v1 = enabled;
    }
  }

  pub(crate) fn enable_mock_edge_v2(&self, server: &str) {
    if let Some(conn) = lock(&self.conns).get_mut(server) {
      conn.edge_v2 = true;
    }
  }
}

#[tokio::test]
async fn troubleshoot_v1_capability_defaults_false_for_old_agent() {
  let state = crate::rules::tests::test_state();
  let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let hit = called.clone();
  state.hub.mock_agent("s1", false, move |_| {
    hit.store(true, Ordering::SeqCst);
    Ok(serde_json::Value::Null)
  });
  assert!(!state.hub.supports_troubleshoot_v1("s1"));
  for op in [
    AgentOp::EgressLog {
      limit: 20,
      filter: None,
      top: false,
    },
    AgentOp::ServiceInspect {
      project: "web".into(),
      container: None,
    },
    AgentOp::ServiceEnvLive {
      project: "web".into(),
      container: None,
    },
    AgentOp::ServiceDebug(wharf_api_types::agent::ServiceDebugJob {
      project: "web".into(),
      container: None,
      image: None,
      mount_data: false,
      command: vec![],
      timeout_secs: 30,
    }),
  ] {
    let err = state
      .hub
      .call::<serde_json::Value>(
        "s1",
        op,
        Duration::from_secs(2),
        None,
        &CancellationToken::new(),
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentFailed);
  }
  assert!(!called.load(Ordering::SeqCst));
  state.hub.set_troubleshoot_v1("s1", true);
  assert!(state.hub.supports_troubleshoot_v1("s1"));
}

#[tokio::test]
async fn obs_v1_capability_defaults_false_for_old_agent() {
  let state = crate::rules::tests::test_state();
  let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let hit = called.clone();
  state.hub.mock_agent("s1", false, move |_| {
    hit.store(true, Ordering::SeqCst);
    Ok(serde_json::Value::Null)
  });
  assert!(!state.hub.can_obs("s1"));
  for op in [
    AgentOp::ServiceTop {
      project: "web".into(),
      limit: 5,
    },
    AgentOp::DiskGhostFiles {
      min_bytes: 0,
      limit: 10,
    },
  ] {
    let err = state
      .hub
      .call::<serde_json::Value>(
        "s1",
        op,
        Duration::from_secs(2),
        None,
        &CancellationToken::new(),
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentFailed);
  }
  assert!(!called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn old_agent_rejects_host_ops_v1_without_sending_rpc() {
  let state = crate::rules::tests::test_state();
  let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let hit = called.clone();
  state.hub.mock_agent("s1", false, move |_| {
    hit.store(true, Ordering::SeqCst);
    Ok(serde_json::json!({}))
  });
  let cancel = CancellationToken::new();
  for op in [
    AgentOp::HostUnitAction {
      unit: "demo.service".into(),
      action: wharf_api_types::host_ops::HostUnitAction::Restart,
    },
    AgentOp::PruneV2(wharf_api_types::host_ops::PruneJob::default()),
    AgentOp::RemoveImage {
      target: "demo:1".into(),
    },
    AgentOp::HostPorts,
  ] {
    let err = state
      .hub
      .call::<serde_json::Value>(
        "s1",
        op,
        Duration::from_secs(5),
        None,
        &cancel,
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentFailed);
    assert_eq!(err.suggest, ["wharf server upgrade s1"]);
  }
  assert!(!called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn probe_reconnects_do_not_queue_or_block_foreground_verification()
 {
  let dir = tempfile::tempdir().unwrap();
  let mut state = crate::rules::tests::test_state();
  Arc::get_mut(&mut state).unwrap().data_dir =
    dir.path().to_path_buf();
  state
    .db
    .call(|c| {
      c.execute(
        "INSERT INTO agents (server, public_key) VALUES ('s2', 's2')",
        [],
      )
      .map_err(sql_err)?;
      crate::db::set_setting(
        c,
        crate::core_node::SERVER_KEY,
        Some("s2"),
      )?;
      crate::db::set_setting(
        c,
        crate::core_node::PUBKEY_KEY,
        Some("s2"),
      )
    })
    .await
    .unwrap();
  tokio::time::timeout(Duration::from_secs(3), async {
    let mut previous = None;
    for id in 1..=5 {
      let (conn, mut rx) = probe_connection(id, "s1");
      state.hub.register("s1", conn.clone());
      let task = crate::core_node::spawn_probe_on_connect(
        state.clone(),
        "s1".into(),
        id,
        conn.closed.clone(),
      );
      if let Some((old_task, old_conn, _old_rx)) = previous.take() {
        let old_conn: Conn = old_conn;
        let old_task: tokio::task::JoinHandle<()> = old_task;
        old_task.await.unwrap();
        assert!(lock(&old_conn.pending).is_empty());
      }
      assert!(matches!(
        rx.recv().await.unwrap(),
        CoreMsg::Request {
          op: AgentOp::ProbeCoreHost(_),
          ..
        }
      ));
      previous = Some((task, conn, rx));
    }
    let (conn, mut rx) = probe_connection(6, "s2");
    state.hub.register("s2", conn.clone());
    let reply = async {
      let CoreMsg::Request {
        id,
        op: AgentOp::ProbeCoreHost(probe),
        ..
      } = rx.recv().await.unwrap()
      else {
        panic!("前台没有向绑定节点发起挑战");
      };
      let token = std::fs::read_to_string(
        state.data_dir.join(".core-probe").join(probe.challenge_id),
      )
      .unwrap();
      lock(&conn.pending)
        .remove(&id)
        .unwrap()
        .done
        .send(Ok(serde_json::json!({"token":token})))
        .unwrap();
    };
    let cancel = CancellationToken::new();
    let (verified, ()) = tokio::join!(
      crate::core_node::require_verified(&state, &cancel),
      reply
    );
    assert_eq!(verified.unwrap().server, "s2");
    let (task, conn, _rx) = previous.unwrap();
    conn.closed.cancel();
    task.await.unwrap();
    assert!(lock(&conn.pending).is_empty());
  })
  .await
  .unwrap();
}

#[tokio::test]
async fn rotated_agent_promotes_only_on_registration_and_updates_core_binding()
 {
  use crate::{core_node, db, key_rotation};
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    c.execute(
      "INSERT INTO agents (server, public_key, next_public_key, next_key_expires_at)
       VALUES ('s1', 'old', 'new', ?1)", params![now_ms() + 60_000],
    ).map_err(sql_err)?;
    db::set_setting(c, core_node::SERVER_KEY, Some("s1"))?;
    db::set_setting(c, core_node::PUBKEY_KEY, Some("old"))?;
    assert!(key_rotation::accepts_agent(c, "s1", "old", true)?);
    assert!(key_rotation::accepts_agent(c, "s1", "new", true)?);
    assert!(!key_rotation::accepts_agent(c, "s1", "new", false)?);
    assert_eq!(core_node::load_persisted(c)?, Some(("s1".into(), "old".into())));
    key_rotation::register_agent_key(c, "s1", "new", true)?;
    assert!(key_rotation::accepts_agent(c, "s1", "new", true)?);
    assert!(!key_rotation::accepts_agent(c, "s1", "old", true)?);
    assert_eq!(core_node::load_persisted(c)?, Some(("s1".into(), "new".into())));
    assert!(c.query_row(
      "SELECT next_public_key IS NULL AND next_key_expires_at IS NULL FROM agents WHERE server = 's1'",
      [], |r| r.get::<_, bool>(0),
    ).map_err(sql_err)?);
    Ok(())
  }).await.unwrap();
}

#[tokio::test]
async fn old_agent_rejects_import_and_adoption_dispatch() {
  let hub = Hub::default();
  hub.mock_safe_delete_agent("s1", |_| {
    panic!("旧 agent 不应收到接管请求")
  });
  let target = wharf_api_types::agent::ImportTarget {
    project: None,
    container: Some("app".into()),
  };
  let up = serde_json::from_value(serde_json::json!({
    "project": "app", "compose": "", "hash": "", "pull": {"mirrors": {}, "mirrors_only": false, "attempt_timeout_secs": 10},
    "pull_missing_only": true
  })).unwrap();
  for op in [AgentOp::ImportRead(target), AgentOp::ProjectUp(up)] {
    let error = hub
      .call::<Value>(
        "s1",
        op,
        Duration::from_secs(1),
        None,
        &CancellationToken::new(),
      )
      .await
      .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.suggest, ["wharf ops upgrade"]);
  }
}

#[tokio::test]
async fn init_cmd_blocked_on_old_agent() {
  let hub = Hub::default();
  let (conn, mut rx) = probe_connection(1, "s1");
  hub.register("s1", conn);
  let op: AgentOp = serde_json::from_value(serde_json::json!({
    "op": "project_up", "project": "a", "compose": "services: {}", "hash": "h",
    "pull": {"mirrors": {}, "mirrors_only": false, "attempt_timeout_secs": 1},
    "init": {"service": "a", "command": "true"}
  })).unwrap();
  let error = hub
    .call::<Value>(
      "s1",
      op,
      Duration::from_secs(1),
      None,
      &CancellationToken::new(),
    )
    .await
    .unwrap_err();
  assert_eq!(error.code, ErrorCode::Conflict);
  assert_eq!(
    error.hint.as_deref(),
    Some("先运行 wharf ops upgrade 升级 agent 后重试")
  );
  assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn slow_report_db_does_not_block_progress_and_response() {
  let state = crate::rules::tests::test_state();
  let (conn, _rx) = probe_connection(1, "s1");
  let reports = Arc::new(ReportSlot::default());
  let (entered, started) = oneshot::channel();
  let (unlock, ready) = std::sync::mpsc::channel();
  let db = state.db.clone();
  let locked = tokio::spawn(async move {
    db.call(move |_| {
      let _ = entered.send(());
      let _ = ready.recv();
      Ok(())
    })
    .await
    .unwrap();
  });
  started.await.unwrap();
  let worker = tokio::spawn(report_worker(
    state,
    "s1".into(),
    conn.clone(),
    reports.clone(),
  ));
  reports.push(1, AgentReport::default());
  tokio::task::yield_now().await;
  reports.push(2, AgentReport::default());
  reports.push(3, AgentReport::default());
  assert_eq!(lock(&reports.latest).as_ref().unwrap().0, 3);
  let (done, response) = oneshot::channel();
  let (tx, mut lines) = mpsc::channel(1);
  lock(&conn.pending).insert(
    1,
    Pending {
      done,
      progress: Some(Arc::new(move |line| {
        tx.try_send(line).unwrap();
      })),
    },
  );
  conn.deliver_reply(AgentMsg::Progress {
    id: 1,
    line: "build".into(),
  });
  conn.deliver_reply(AgentMsg::Response {
    id: 1,
    result: Ok(Value::Null),
  });
  assert_eq!(lines.try_recv().unwrap(), "build");
  assert_eq!(response.await.unwrap().unwrap(), Value::Null);
  conn.closed.cancel();
  unlock.send(()).unwrap();
  worker.await.unwrap();
  locked.await.unwrap();
}

#[tokio::test]
async fn backfill_ingests_without_clock_skew_and_rejects_duplicate_or_foreign_samples()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let state = crate::rules::tests::test_state();
  let now = now_ms();
  state.db.call(move |c| {
    c.execute("INSERT INTO agents (server, public_key) VALUES ('s1', 'fixture')", []).map_err(sql_err)?;
    c.execute("INSERT INTO points (name, subject, at, value) VALUES ('host.net_rx', 's1', ?1, 10)", [now - 6 * 60_000]).map_err(sql_err)?;
    for (kind, name, spec) in [
      ("server", "s1", serde_json::json!({})),
      ("server", "s2", serde_json::json!({})),
      ("service", "app", serde_json::json!({"server":"s1","source":{"image":"app:1"}})),
      ("service", "foreign", serde_json::json!({"server":"s2","source":{"image":"app:1"}})),
    ] {
      crate::db::apply_write(c, &crate::db::Write::Upsert { kind: kind.into(), name: name.into(), spec, meta: serde_json::json!({}) })?;
    }
    c.execute(
      "INSERT INTO deployments (service,server,run_id,hash,compose,images,created_at,instance_id) SELECT 'app','s1','fixture','fixture','','[]',?1,json_extract(meta,'$.instance_id') FROM resources WHERE kind='service' AND name='app'",
      [now - 7 * 60_000],
    ).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let alerts = crate::rules::resources::ReportQueue::default();
  let samples: Vec<_> = [
    25 * 60_000,
    0,
    -25_000,
    60_000,
    120_000,
    180_000,
    240_000,
    300_000,
  ]
  .into_iter()
  .map(|age| BufferedSample {
    at_ms: now - age,
    log_hits: vec![],
    metrics: Some(wharf_api_types::agent::Metrics {
      net_rx: 10,
      projects: std::collections::BTreeMap::from([
        ("app".into(), Default::default()),
        ("foreign".into(), Default::default()),
      ]),
      oom: (age == 300_000)
        .then(|| vec!["app".into(), "foreign".into()]),
      ..Default::default()
    }),
  })
  .collect();
  assert_eq!(
    ingest_backfill(
      &state,
      "s1",
      "fixture",
      now,
      samples.clone(),
      &alerts
    )
    .await
    .unwrap(),
    5
  );
  assert_eq!(
    ingest_backfill(&state, "s1", "fixture", now, samples, &alerts)
      .await
      .unwrap(),
    0
  );
  state.db.call(move |c| {
    let entry: (i64, i64, f64) = c.query_row(
      "SELECT COUNT(*), MAX(at), (SELECT SUM(value) FROM points WHERE name = 'traffic.rx')
       FROM points WHERE name = 'host.net_rx' AND subject = 's1'", [],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).map_err(sql_err)?;
    assert_eq!(entry, (6, now - 60_000, 3_000.0));
    let (subject, at): (String, i64) = c.query_row(
      "SELECT subject, at FROM points WHERE name = 'oom.kill'", [],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(sql_err)?;
    assert_eq!((subject.as_str(), at), ("app", now - 5 * 60_000));
    let subjects: String = c.query_row(
      "SELECT group_concat(DISTINCT subject) FROM points WHERE name = 'svc.cpu'", [], |r| r.get(0),
    ).map_err(sql_err)?;
    assert_eq!(subjects, "app");
    let stored: Option<String> = c.query_row("SELECT report FROM agents WHERE server = 's1'", [], |r| r.get(0)).map_err(sql_err)?;
    assert!(stored.is_none());
    Ok(())
  }).await.unwrap();
  assert!(crate::rules::firing_subjects("clock_skew").is_empty());
}

#[tokio::test]
async fn backup_move_blocks_old_agent_and_keeps_service_sync_compat()
{
  use wharf_api_types::agent::{
    OneTimeSecret, ResticAction, ResticJob, ResticRepo, SyncKind,
    SyncPass, SyncPush, SyncServe,
  };
  let hub = Hub::default();
  hub.mock_agent("s1", false, |_| panic!("旧 agent 不应收到新操作"));
  let serve = SyncServe {
    service: "app".into(),
    bind: "100.64.0.1".into(),
    allow: "100.64.0.2".into(),
    password: OneTimeSecret(String::new()),
    preserve_existing: false,
    require_empty: false,
    kind: SyncKind::ServiceData,
  };
  let serialized = serde_json::to_value(&serve).unwrap();
  assert!(
    serialized.get("kind").is_none()
      && serialized.get("require_empty").is_none()
  );
  let cancel = CancellationToken::new();
  for op in [
    AgentOp::SyncServe(SyncServe {
      kind: SyncKind::BackupRepo,
      ..serve
    }),
    AgentOp::SyncPush(SyncPush {
      service: "wharf-core".into(),
      host: "100.64.0.2".into(),
      port: 1000,
      password: OneTimeSecret(String::new()),
      pass: SyncPass::Final,
      kind: SyncKind::CoreBackupRepo,
      bwlimit_kbps: None,
    }),
    AgentOp::Restic(ResticJob {
      service: "wharf-core".into(),
      core_marker: None,
      repo: ResticRepo::LocalCore,
      password: OneTimeSecret(String::new()),
      action: ResticAction::Snapshots,
      bwlimit_kbps: None,
      target: wharf_api_types::agent::ResticTarget::Service,
      pull: wharf_api_types::agent::PullPolicy {
        mirrors: Default::default(),
        mirrors_only: false,
        attempt_timeout_secs: 10,
        git_proxy: None,
        github_mirror: None,
        registry_proxy: None,
        creds: Default::default(),
      },
    }),
  ] {
    let error = hub
      .call::<Value>("s1", op, Duration::from_secs(1), None, &cancel)
      .await
      .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.suggest, ["wharf ops upgrade"]);
  }
}

#[tokio::test]
async fn failed_core_probe_identifies_each_candidate_without_raw_errors()
 {
  let dir = tempfile::tempdir().unwrap();
  let mut state = crate::rules::tests::test_state();
  Arc::get_mut(&mut state).unwrap().data_dir =
    dir.path().to_path_buf();
  let mut agents = Vec::new();
  for (server, code) in
    [("s1", ErrorCode::Timeout), ("s2", ErrorCode::NotFound)]
  {
    let (conn, mut rx) = probe_connection(1, server);
    state.hub.register(server, conn.clone());
    agents.push(tokio::spawn(async move {
      let CoreMsg::Request {
        id,
        op: AgentOp::ProbeCoreHost(_),
        ..
      } = rx.recv().await.unwrap()
      else {
        panic!("应收到控制面同机挑战");
      };
      lock(&conn.pending)
        .remove(&id)
        .unwrap()
        .done
        .send(Err(ApiError::new(code, "内部探针详情")))
        .unwrap();
    }));
  }
  let error = crate::core_node::require_verified_readonly(
    &state,
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(error.code, ErrorCode::NotFound);
  let hint = error.hint.unwrap();
  assert!(hint.contains("s1：同机校验超时（控制面上限 75 秒）"));
  assert!(hint.contains("s2：不在同一台机器"));
  assert!(!hint.contains("内部探针详情"));
  for task in agents {
    task.await.unwrap();
  }
}

#[tokio::test]
async fn commit_probe_ignores_the_old_persisted_core() {
  let dir = tempfile::tempdir().unwrap();
  let mut state = crate::rules::tests::test_state();
  Arc::get_mut(&mut state).unwrap().data_dir =
    dir.path().to_path_buf();
  state
    .db
    .call(|c| {
      crate::db::set_setting(
        c,
        crate::core_node::SERVER_KEY,
        Some("s1"),
      )?;
      crate::db::set_setting(
        c,
        crate::core_node::PUBKEY_KEY,
        Some("s1"),
      )
    })
    .await
    .unwrap();
  let (old, mut old_requests) = probe_connection(1, "s1");
  state.hub.register("s1", old);
  let (target, mut requests) = probe_connection(2, "s2");
  state.hub.register("s2", target.clone());
  let answer = async {
    let CoreMsg::Request {
      id,
      op: AgentOp::ProbeCoreHost(probe),
      ..
    } = requests.recv().await.unwrap()
    else {
      panic!("应收到目标机同机挑战");
    };
    let token = std::fs::read_to_string(
      dir.path().join(".core-probe").join(probe.challenge_id),
    )
    .unwrap();
    lock(&target.pending)
      .remove(&id)
      .unwrap()
      .done
      .send(Ok(serde_json::json!({"token": token})))
      .unwrap();
  };
  let cancel = CancellationToken::new();
  let (local, ()) =
    tokio::time::timeout(Duration::from_secs(5), async {
      tokio::join!(
        crate::core_node::require_verified_target(
          &state, "s2", &cancel
        ),
        answer
      )
    })
    .await
    .unwrap();
  assert_eq!(local.unwrap().server, "s2");
  assert!(matches!(
    old_requests.try_recv(),
    Err(mpsc::error::TryRecvError::Empty)
  ));
}

#[tokio::test]
async fn old_agent_blocks_build_v3_features_and_allows_legacy() {
  use std::collections::BTreeMap;
  use wharf_api_types::agent::{
    BuildFetch, BuildJob, BuildSecret, OneTimeSecret, PullPolicy,
  };
  let hub = Hub::default();
  hub.mock_agent("s1", false, |op| {
    let AgentOp::Build(job) = op else {
      panic!("旧 agent 只应收到普通 Build");
    };
    assert!(job.build_args.is_empty());
    assert!(job.target.is_none());
    assert!(job.build_secrets.is_empty());
    assert!(!job.no_cache);
    Ok(serde_json::json!({"skipped": true}))
  });
  let base = BuildJob {
    expected_commit: None,
    service: "app".into(),
    image: "wharf-build/app:123456789012".into(),
    fetch: BuildFetch::Upload {
      sha256: "a".repeat(64),
      token: OneTimeSecret("tok".into()),
    },
    path: None,
    dockerfile: None,
    base: None,
    start: None,
    template: None,
    install: None,
    dockerfile_content: None,
    port: 8080,
    build_env: BTreeMap::new(),
    build_args: BTreeMap::new(),
    target: None,
    build_secrets: vec![],
    force: false,
    no_cache: false,
    push_to: None,
    pull: PullPolicy {
      mirrors: BTreeMap::new(),
      mirrors_only: false,
      attempt_timeout_secs: 10,
      git_proxy: None,
      github_mirror: None,
      registry_proxy: None,
      creds: BTreeMap::new(),
    },
  };
  let cancel = CancellationToken::new();
  // 旧字段构建请求在旧 agent 上照常放行。
  let _: Value = hub
    .call(
      "s1",
      AgentOp::Build(Box::new(base.clone())),
      Duration::from_secs(1),
      None,
      &cancel,
    )
    .await
    .unwrap();
  // 任一 build_v3 特性在旧 agent 上被硬拦，不发 RPC。
  let cases = [
    BuildJob {
      build_args: BTreeMap::from([("A".into(), "1".into())]),
      ..base.clone()
    },
    BuildJob {
      target: Some("prod".into()),
      ..base.clone()
    },
    BuildJob {
      build_secrets: vec![BuildSecret {
        id: "k".into(),
        value: OneTimeSecret("v".into()),
      }],
      ..base.clone()
    },
    BuildJob {
      no_cache: true,
      ..base
    },
  ];
  for job in cases {
    let err = hub
      .call::<Value>(
        "s1",
        AgentOp::Build(Box::new(job)),
        Duration::from_secs(1),
        None,
        &cancel,
      )
      .await
      .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentFailed);
    assert_eq!(err.suggest, ["wharf server upgrade s1"]);
  }
}

#[tokio::test]
async fn full_input_queue_does_not_disconnect_agent_or_block_control()
{
  let hub = Hub::default();
  let (mut conn, mut ctrl_rx) = probe_connection(1, "pk");
  let (input_tx, _input_rx) = mpsc::channel(1);
  conn.input_tx = input_tx;
  hub.register("s1", conn.clone());

  // 填满输入通道：第二条 input 超时失败，但不能断开整台 agent。
  assert!(hub.input("s1", 1, TerminalInput::default()).await);
  assert!(!hub.input("s1", 1, TerminalInput::default()).await);
  assert!(!conn.closed.is_cancelled());
  assert!(hub.is_online("s1"));

  // 控制通道完全不受输入通道积压影响。
  hub.log_watches("s1", vec![]);
  assert!(matches!(
    ctrl_rx.try_recv(),
    Ok(CoreMsg::LogWatches { .. })
  ));
  assert!(!conn.closed.is_cancelled());
}

#[tokio::test]
async fn old_agent_strips_registry_creds_and_rejects_push_to() {
  use std::collections::BTreeMap;
  use wharf_api_types::agent::{
    BuildFetch, BuildJob, OneTimeSecret, PullPolicy, RegistryCred,
    ResolveImages,
  };
  let hub = Hub::default();
  hub.mock_agent("s1", false, |op| match op {
    AgentOp::ResolveImages(job) => {
      assert!(job.pull.creds.is_empty());
      Ok(serde_json::json!([]))
    }
    AgentOp::Build(job) => {
      assert!(job.pull.creds.is_empty());
      assert!(job.push_to.is_none());
      Ok(serde_json::json!({"skipped": true}))
    }
    other => panic!("收到意外的 AgentOp: {other:?}"),
  });
  let policy_with_creds = PullPolicy {
    mirrors: BTreeMap::new(),
    mirrors_only: false,
    attempt_timeout_secs: 10,
    git_proxy: None,
    github_mirror: None,
    registry_proxy: None,
    creds: BTreeMap::from([(
      "ghcr.io".into(),
      RegistryCred {
        username: "bot".into(),
        password: OneTimeSecret("ghp_should_be_stripped".into()),
      },
    )]),
  };
  let cancel = CancellationToken::new();
  // 旧 agent 发 ResolveImages / 普通 Build 时自动剥离 creds
  let _: Value = hub
    .call(
      "s1",
      AgentOp::ResolveImages(ResolveImages {
        images: vec!["ghcr.io/team/app:1".into()],
        pull: policy_with_creds.clone(),
        tags: false,
      }),
      Duration::from_secs(1),
      None,
      &cancel,
    )
    .await
    .unwrap();
  let base_build = BuildJob {
    expected_commit: None,
    service: "app".into(),
    image: "wharf-build/app:123456789012".into(),
    fetch: BuildFetch::Upload {
      sha256: "a".repeat(64),
      token: OneTimeSecret("tok".into()),
    },
    path: None,
    dockerfile: None,
    base: None,
    start: None,
    template: None,
    install: None,
    dockerfile_content: None,
    port: 8080,
    build_env: BTreeMap::new(),
    build_args: BTreeMap::new(),
    target: None,
    build_secrets: vec![],
    force: false,
    no_cache: false,
    push_to: None,
    pull: policy_with_creds,
  };
  let _: Value = hub
    .call(
      "s1",
      AgentOp::Build(Box::new(base_build.clone())),
      Duration::from_secs(1),
      None,
      &cancel,
    )
    .await
    .unwrap();
  // 旧 agent 带 push_to 时硬拦，不发 RPC
  let err = hub
    .call::<Value>(
      "s1",
      AgentOp::Build(Box::new(BuildJob {
        push_to: Some("ghcr.io/team/app:prod".into()),
        ..base_build
      })),
      Duration::from_secs(1),
      None,
      &cancel,
    )
    .await
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentFailed);
  assert_eq!(err.suggest, ["wharf server upgrade s1"]);
}

#[test]
fn agent_memory_sync_retries_until_reported_and_caps_attempts() {
  use wharf_api_types::agent::AgentMemory;
  let mut sync = AgentMemorySync::default();
  let t0 = tokio::time::Instant::now();
  let wanted = 256 << 20;

  // 首次上报无 agent_memory，应立刻下发。
  assert!(sync.should_send(wanted, None, t0));
  sync.mark_sent(t0);

  // 失败回报但未过退避窗口，不重复发；过 60s 后自动重试。
  let failed = AgentMemory {
    limit: Some(0),
    error: Some("docker busy".into()),
  };
  assert!(!sync.should_send(
    wanted,
    Some(&failed),
    t0 + Duration::from_secs(30)
  ));
  assert!(sync.should_send(
    wanted,
    Some(&failed),
    t0 + Duration::from_secs(60)
  ));
  sync.mark_sent(t0 + Duration::from_secs(60));

  // agent 成功应用并回报一致上限后，停止下发并清零重试计数。
  let ok = AgentMemory {
    limit: Some(wanted),
    error: None,
  };
  assert!(!sync.should_send(
    wanted,
    Some(&ok),
    t0 + Duration::from_secs(90)
  ));
  assert_eq!(sync.attempts, 0);

  // 更改目标值后立刻触发新一轮下发；旧 agent 永报 None 时最多发 4 次即止。
  let next = 512 << 20;
  let mut now = t0 + Duration::from_secs(100);
  for i in 0..AGENT_MEMORY_MAX_ATTEMPTS {
    assert!(
      sync.should_send(next, None, now),
      "第 {} 次应允许下发",
      i + 1
    );
    sync.mark_sent(now);
    now += Duration::from_secs(600);
  }
  assert!(
    !sync.should_send(next, None, now),
    "达到最大尝试次数后应停止重试"
  );
}

fn test_upgrade_prepare_op() -> AgentOp {
  AgentOp::UpgradePrepare(wharf_api_types::agent::UpgradeJob {
    tag: Some("sha-test".into()),
    pull: wharf_api_types::agent::PullPolicy {
      mirrors: Default::default(),
      mirrors_only: false,
      attempt_timeout_secs: 1800,
      git_proxy: None,
      github_mirror: None,
      registry_proxy: None,
      creds: Default::default(),
    },
    container: None,
    ready: None,
    expected_image: None,
    health_url: None,
    total_timeout_secs: None,
    pull_stall_timeout_secs: Some(180),
    pull_max_timeout_secs: Some(1800),
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
  })
}

#[tokio::test(start_paused = true)]
async fn progress_timeout_allows_slow_11m_pull_with_advancing_layers()
{
  let hub = Hub::default();
  let (mut req_rx, _cancel_rx) = hub.mock_agent_channel("home");
  let start = tokio::time::Instant::now();
  let agent = tokio::spawn(async move {
    let req = req_rx.recv().await.unwrap();
    assert_eq!(req.timeout_ms, 1_800_000);
    req.progress("拉取 ghcr.io/wmgx/wharf-agent:sha-test");
    // 12 层每层 55 秒 = 11 分钟（超过旧的 600 秒固定上限，但每层间隔 < 3 分钟）。
    for step in 1..=12usize {
      tokio::time::sleep(Duration::from_secs(55)).await;
      req.progress(format!("仍在拉取，已用 {step} 分钟"));
      req.progress(format!(
        "镜像层：已下载 {step}/12，已解压 {step}/12"
      ));
    }
    req.reply(Ok(serde_json::json!({
      "image": "ghcr.io/wmgx/wharf-agent:sha-test",
      "image_id": "sha256:new"
    })));
  });
  let mut tracker =
    crate::agent_upgrade::PullProgressTracker::default();
  let cancel = CancellationToken::new();
  let prep: wharf_api_types::agent::UpgradePreparation = hub
    .call_with_progress_timeout(
      "home",
      test_upgrade_prepare_op(),
      ProgressTimeout {
        stall: Duration::from_secs(180),
        max: Duration::from_secs(30 * 60),
        on_progress: Box::new(move |line| tracker.observe(line)),
      },
      None,
      &cancel,
    )
    .await
    .unwrap();
  agent.await.unwrap();
  assert_eq!(prep.image_id.as_deref(), Some("sha256:new"));
  assert!(
    start.elapsed() >= Duration::from_secs(11 * 60),
    "应完整跑过 11 分钟慢拉取，实际 {:?}",
    start.elapsed()
  );
}

#[tokio::test(start_paused = true)]
async fn progress_timeout_aborts_after_3m_without_layer_progress() {
  let hub = Hub::default();
  let (mut req_rx, mut cancel_rx) = hub.mock_agent_channel("home");
  let start = tokio::time::Instant::now();
  let agent = tokio::spawn(async move {
    let req = req_rx.recv().await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    req.progress("镜像层：已下载 2/6，已解压 2/6");
    // 之后只发心跳行与重复层数行，不能刷新 3 分钟无进展计时器。
    for min in 1..=4u32 {
      tokio::time::sleep(Duration::from_secs(60)).await;
      req.progress(format!("仍在拉取，已用 {min} 分钟"));
      req.progress("镜像层：已下载 2/6，已解压 2/6");
    }
    let _ = req;
  });
  let mut tracker =
    crate::agent_upgrade::PullProgressTracker::default();
  let cancel = CancellationToken::new();
  let err = hub
    .call_with_progress_timeout::<wharf_api_types::agent::UpgradePreparation>(
      "home",
      test_upgrade_prepare_op(),
      ProgressTimeout {
        stall: Duration::from_secs(180),
        max: Duration::from_secs(30 * 60),
        on_progress: Box::new(move |line| tracker.observe(line)),
      },
      None,
      &cancel,
    )
    .await
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::Timeout);
  assert!(
    err.message.contains("连续 180 秒无进展"),
    "实际错误：{err}"
  );
  assert!(
    cancel_rx.recv().await.is_some(),
    "无进展超时后应向 agent 发送 Cancel"
  );
  let elapsed = start.elapsed();
  assert!(
    elapsed >= Duration::from_secs(190)
      && elapsed < Duration::from_secs(210),
    "应在最后一次进展后约 180 秒触发超时，实际 {elapsed:?}"
  );
  agent.abort();
}

#[tokio::test(start_paused = true)]
async fn progress_timeout_enforces_30m_total_cap() {
  let hub = Hub::default();
  let (mut req_rx, mut cancel_rx) = hub.mock_agent_channel("home");
  let start = tokio::time::Instant::now();
  let agent = tokio::spawn(async move {
    let req = req_rx.recv().await.unwrap();
    for step in 1..=40usize {
      tokio::time::sleep(Duration::from_secs(60)).await;
      req.progress(format!(
        "镜像层：已下载 {step}/100，已解压 {step}/100"
      ));
    }
    let _ = req;
  });
  let mut tracker =
    crate::agent_upgrade::PullProgressTracker::default();
  let cancel = CancellationToken::new();
  let err = hub
    .call_with_progress_timeout::<wharf_api_types::agent::UpgradePreparation>(
      "home",
      test_upgrade_prepare_op(),
      ProgressTimeout {
        stall: Duration::from_secs(180),
        max: Duration::from_secs(30 * 60),
        on_progress: Box::new(move |line| tracker.observe(line)),
      },
      None,
      &cancel,
    )
    .await
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::Timeout);
  assert!(cancel_rx.recv().await.is_some());
  assert!(
    start.elapsed() >= Duration::from_secs(30 * 60),
    "应在达到 30 分钟总上限后终止，实际 {:?}",
    start.elapsed()
  );
  agent.abort();
}

#[tokio::test]
async fn old_agent_rejects_exec_guard_v1_rollback_and_allows_legacy_hello()
 {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |_| {
    Ok(serde_json::json!({"image":"wharf-core-rollback:prev","started":true}))
  });
  let err = state.hub.exec_guard_v1_conn_id("s1").unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert_eq!(err.suggest, ["wharf server upgrade s1"]);

  let job = wharf_api_types::agent::UpgradeJob {
    tag: None,
    pull: wharf_api_types::agent::PullPolicy {
      mirrors: Default::default(),
      mirrors_only: false,
      attempt_timeout_secs: 60,
      git_proxy: None,
      github_mirror: None,
      registry_proxy: None,
      creds: Default::default(),
    },
    container: Some("cid".into()),
    ready: Some("http://127.0.0.1:7700/healthz".into()),
    expected_image: None,
    health_url: None,
    total_timeout_secs: None,
    pull_stall_timeout_secs: None,
    pull_max_timeout_secs: None,
    keep_old_image: false,
    rollback_image: Some("wharf-core-rollback:prev".into()),
    restore_snapshot: None,
  };
  let cancel = CancellationToken::new();
  let send_err: ApiError = state
    .hub
    .call::<wharf_api_types::agent::UpgradeResult>(
      "s1",
      AgentOp::Upgrade(job.clone()),
      Duration::from_secs(5),
      None,
      &cancel,
    )
    .await
    .unwrap_err();
  assert_eq!(send_err.code, ErrorCode::Conflict);

  state.hub.enable_mock_exec_guard_v1("s1");
  assert!(state.hub.exec_guard_v1_conn_id("s1").is_ok());
  let ok: wharf_api_types::agent::UpgradeResult = state
    .hub
    .call(
      "s1",
      AgentOp::Upgrade(job),
      Duration::from_secs(5),
      None,
      &cancel,
    )
    .await
    .unwrap();
  assert!(ok.started);
}

#[tokio::test(start_paused = true)]
async fn reconnect_replaces_old_conn_without_evicting_new_on_stale_unregister()
 {
  let hub = Hub::default();
  let (old, mut rx) = probe_connection(1, "s1");
  hub.register("s1", old.clone());
  let cancel = CancellationToken::new();
  let timeout = Duration::from_secs(5);
  let mut call = Box::pin(hub.call::<Value>(
    "s1",
    AgentOp::Report,
    timeout,
    None,
    &cancel,
  ));
  assert!(futures_util::poll!(&mut call).is_pending());
  assert!(matches!(rx.try_recv(), Ok(CoreMsg::Request { .. })));
  let (new, mut rx) = probe_connection(2, "s1");
  hub.register("s1", new.clone());
  assert!(old.closed.is_cancelled());
  let err = tokio::time::timeout(Duration::from_secs(1), call)
    .await
    .unwrap()
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentOffline);
  assert_eq!(hub.conn_id("s1"), Some(2));
  assert!(hub.is_online("s1"));

  hub.unregister("s1", &old);
  hub.disconnect_conn("s1", 1);
  assert!(hub.is_online("s1") && !new.closed.is_cancelled());
  assert_eq!(hub.conn_id("s1"), Some(2));
  let bound = |id| {
    hub.call_bound::<Value>(
      ("s1", id),
      AgentOp::Report,
      timeout,
      None,
      &cancel,
    )
  };
  assert_eq!(
    bound(1).await.unwrap_err().code,
    ErrorCode::AgentOffline
  );
  let mut call = Box::pin(bound(2));
  assert!(futures_util::poll!(&mut call).is_pending());
  let CoreMsg::Request { id, .. } = rx.try_recv().unwrap() else {
    panic!("新连接没有收到请求")
  };
  new.deliver_reply(AgentMsg::Response {
    id,
    result: Ok(Value::from("ok")),
  });
  assert_eq!(call.await.unwrap(), "ok");
  new.closed.cancel();
  assert!(!hub.is_online("s1"));
}

#[tokio::test(start_paused = true)]
async fn fixed_timeout_and_dropped_caller_send_cancel_or_close_when_ctrl_full()
 {
  let hub = Hub::default();
  let cancel = CancellationToken::new();
  let timeout = Duration::from_secs(5);
  let call = || {
    hub.call::<Value>("s1", AgentOp::Report, timeout, None, &cancel)
  };
  let (mut conn, _) = probe_connection(1, "s1");
  let (tx, mut rx) = mpsc::channel(1);
  conn.ctrl_tx = tx;
  hub.register("s1", conn.clone());
  let read_id = |rx: &mut mpsc::Receiver<CoreMsg>| {
    let CoreMsg::Request { id, .. } = rx.try_recv().unwrap() else {
      panic!("没有收到请求")
    };
    id
  };
  let begin = tokio::time::Instant::now();
  let mut request = Box::pin(call());
  assert!(futures_util::poll!(&mut request).is_pending());
  let id = read_id(&mut rx);
  let err = request.await.unwrap_err();
  assert_eq!(err.code, ErrorCode::Timeout);
  assert!(err.message.contains("超过 5 秒没有响应"));
  assert_eq!(begin.elapsed().as_secs(), (timeout + GRACE).as_secs());
  assert!(
    matches!(rx.try_recv(), Ok(CoreMsg::Cancel { id: got }) if got == id)
  );
  assert!(lock(&conn.pending).is_empty());

  let mut request = Box::pin(call());
  assert!(futures_util::poll!(&mut request).is_pending());
  let id = read_id(&mut rx);
  drop(request);
  assert!(
    matches!(rx.try_recv(), Ok(CoreMsg::Cancel { id: got }) if got == id)
  );
  assert!(lock(&conn.pending).is_empty());
  assert!(!conn.closed.is_cancelled());

  let mut request = Box::pin(call());
  assert!(futures_util::poll!(&mut request).is_pending());
  read_id(&mut rx);
  conn.ctrl_tx.try_send(CoreMsg::KeyAccepted).unwrap();
  drop(request);
  assert!(conn.closed.is_cancelled());
  assert!(lock(&conn.pending).is_empty());
}

#[tokio::test(start_paused = true)]
async fn cancel_grace_accepts_late_wrapup_reply_and_times_out_when_silent()
 {
  let hub = Hub::default();
  let (mut requests, mut cancels) = hub.mock_agent_channel("s1");
  hub.mock_safe_backup_agent("s1");
  for reply in [true, false] {
    let cancel = CancellationToken::new();
    let call = hub.call::<Value>(
      "s1",
      AgentOp::ServiceStopForData {
        project: "app".into(),
      },
      Duration::from_secs(60),
      None,
      &cancel,
    );
    let agent = async {
      let req = requests.recv().await.unwrap();
      cancel.cancel();
      assert_eq!(cancels.recv().await, Some(req.id));
      if reply {
        tokio::time::sleep(Duration::from_secs(5)).await;
        req.reply(Ok(serde_json::json!(["c1"])));
      }
    };
    let start = tokio::time::Instant::now();
    let (result, done) = tokio::join!(
      call,
      tokio::time::timeout(Duration::from_secs(10), agent)
    );
    done.unwrap();
    if reply {
      assert_eq!(result.unwrap(), serde_json::json!(["c1"]));
    } else {
      let err = result.unwrap_err();
      assert_eq!(err.code, ErrorCode::Timeout);
      assert!(err.message.contains("未收到 agent 收尾确认"));
      assert_eq!(start.elapsed().as_secs(), 250);
    }
    assert!(lock(&lock(&hub.conns)["s1"].pending).is_empty());
  }
}

async fn fresh_report_state() -> Arc<AppState> {
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    let report = serde_json::to_string(&AgentReport {
      build: "fresh-new".into(),
      ..Default::default()
    }).map_err(crate::db::json_err)?;
    c.execute(
      "INSERT INTO agents (server, public_key, report) VALUES ('s1','s1',?1)",
      [report],
    ).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  state
}

fn stale_reports() -> Arc<ReportSlot> {
  let reports = Arc::new(ReportSlot::default());
  reports.push(
    now_ms(),
    AgentReport {
      build: "stale-old".into(),
      ..Default::default()
    },
  );
  reports
}

async fn assert_fresh_report(state: &AppState) {
  let agent = state
    .db
    .call(|c| crate::db::agent(c, "s1"))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(agent.report.unwrap().build, "fresh-new");
}

#[tokio::test]
async fn stale_conn_late_replies_and_reports_do_not_corrupt_new_conn()
{
  let state = fresh_report_state().await;
  let (old, _rx) = probe_connection(1, "s1");
  let (new, mut requests) = probe_connection(2, "s1");
  state.hub.register("s1", old.clone());
  state.hub.register("s1", new.clone());
  assert!(old.closed.is_cancelled());
  let (tx, mut progress) = mpsc::unbounded_channel();
  let cancel = CancellationToken::new();
  let mut caller = Box::pin(state.hub.call::<Value>(
    "s1",
    AgentOp::Report,
    Duration::from_secs(5),
    Some(Arc::new(move |line| tx.send(line).unwrap())),
    &cancel,
  ));
  assert!(futures_util::poll!(&mut caller).is_pending());
  let CoreMsg::Request { id, .. } = requests.try_recv().unwrap()
  else {
    panic!("缺少请求")
  };
  old.deliver_reply(AgentMsg::Progress {
    id,
    line: "stale-progress".into(),
  });
  old.deliver_reply(AgentMsg::Response {
    id,
    result: Ok(Value::from("stale")),
  });
  assert!(progress.try_recv().is_err());
  assert!(futures_util::poll!(&mut caller).is_pending());
  new.deliver_reply(AgentMsg::Response {
    id,
    result: Ok(Value::from("fresh")),
  });
  assert_eq!(caller.await.unwrap(), "fresh");
  assert!(progress.try_recv().is_err());

  // 取消和上报同时就绪，旧实现的 select! 会随机选一个。
  for _ in 0..8 {
    let worker = report_worker(
      state.clone(),
      "s1".into(),
      old.clone(),
      stale_reports(),
    );
    tokio::time::timeout(Duration::from_secs(1), worker)
      .await
      .unwrap();
  }
  assert_fresh_report(&state).await;
}

#[test]
fn stale_conn_replaced_while_report_waits_for_db() {
  // 用同一个阻塞线程依次执行占库、上报和回读，避免回读抢在旧写入前面。
  tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .max_blocking_threads(1)
    .build()
    .unwrap()
    .block_on(async {
      let state = fresh_report_state().await;
      let (old, _rx) = probe_connection(1, "s1");
      state.hub.register("s1", old.clone());
      let (unlock, ready) = std::sync::mpsc::channel();
      let mut locked = Box::pin(state.db.call(move |_| {
        ready.recv().unwrap();
        Ok(())
      }));
      assert!(futures_util::poll!(&mut locked).is_pending());
      let reports = stale_reports();
      let mut worker = Box::pin(report_worker(
        state.clone(),
        "s1".into(),
        old,
        reports.clone(),
      ));
      assert!(futures_util::poll!(&mut worker).is_pending());
      assert!(lock(&reports.latest).is_none());
      state.hub.register("s1", probe_connection(2, "s1").0);
      unlock.send(()).unwrap();
      locked.await.unwrap();
      tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .unwrap();
      assert_fresh_report(&state).await;
    });
}
