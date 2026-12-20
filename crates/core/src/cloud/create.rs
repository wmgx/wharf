//! 购机只做一次。新机在本地生成一次性凭据，控制面经 Compute API 只读取摘要。
use super::*;
use crate::join;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Purchase {
  pub name: String,
  pub zone: String,
  pub machine_type: String,
  pub subnet: String,
  pub url: String,
  pub resume: Option<String>,
}

fn pending(project: &str, zone: &str, name: &str) -> String {
  format!("cloud.join.{project}.{zone}.{name}")
}

pub(super) async fn prepare(
  state: &AppState,
  snap: &Snapshot,
  client: &Session,
  name: String,
  zone: String,
  machine_type: String,
  subnet: String,
) -> Result<Purchase, ApiError> {
  wharf_api_types::validate_name("服务器", &name)?;
  if !gcp::valid_name(&name) {
    return Err(ApiError::invalid(
      "名称以小写字母开头，只含小写字母、数字和短横线，不能以短横线结尾，最长 48 字符",
    ));
  }
  if snap.world.servers.contains_key(&name)
    || snap.agents.iter().any(|a| a.server == name)
  {
    return Err(ApiError::new(
      ErrorCode::AlreadyExists,
      "Wharf 已有同名服务器，不会重复购机",
    ));
  }
  let key = pending(&client.project, &zone, &name);
  let server = name.clone();
  let previous = state
    .db
    .call(move |c| {
      if crate::server_lifecycle::reserved(c, &server)? {
        return Err(ApiError::invalid(
          "服务器名称已因改名或退役保留",
        ));
      }
      db::setting(c, &key)
    })
    .await?;
  let url = join::default_url_from(state, snap)
    .filter(|u| u.starts_with("https://"))
    .ok_or_else(|| {
      ApiError::invalid("自动接入需要新机可访问的 HTTPS 控制面地址")
    })?;
  let url = join::check_core_url(&url)?;
  join::check_image(&state.agent_image)?;
  let options = read(client.options(Some(&zone))).await?;
  if !options.machine_types.contains(&machine_type)
    || !options.subnets.contains(&subnet)
  {
    return Err(ApiError::invalid(
      "可用区、机型或子网不匹配，请刷新选项",
    ));
  }
  let inventory = read(client.inventory()).await?;
  let mut resume = None;
  for vm in inventory.instances.iter().filter(|v| v.name == name) {
    if vm.zone != zone
      || previous.as_ref() != Some(&vm.id)
      || vm.machine_type != machine_type
    {
      return Err(
        ApiError::new(
          ErrorCode::AlreadyExists,
          format!("项目已在 {} 有同名实例，不会重复购机", vm.zone),
        )
        .with_hint(
          "在云服务器列表核对实例；已购机器可用服务器加入命令接入",
        ),
      );
    }
    resume = Some(vm.id.clone());
  }
  Ok(Purchase {
    name,
    zone,
    machine_type,
    subnet,
    url,
    resume,
  })
}

fn script(url: &str, public_key: &str, image: &str) -> String {
  // 不向项目元数据写入加入凭据，也不允许重启时替换已有 Agent。
  let bootstrap = r#"#!/bin/sh
set -eu
test ! -f /var/lib/wharf/agent.json || exit 0
if ! command -v curl >/dev/null 2>&1; then
  timeout 60 apt-get update -q
  timeout 90 apt-get install -y -q --no-install-recommends curl ca-certificates
fi
umask 077
meta=http://169.254.169.254/computeMetadata/v1/instance/guest-attributes/wharf/join
token=wj_$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
test "${#token}" = 51
hash=$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)
cleanup() {
  curl --noproxy '*' -fsS --max-time 10 -X DELETE -H 'Metadata-Flavor: Google' "$meta" >/dev/null || true
}
trap cleanup EXIT
curl --noproxy '*' -fsS --max-time 10 --retry 3 -X PUT -H 'Metadata-Flavor: Google' --data "$hash" "$meta" >/dev/null
export WHARF_INSTALL_DOCKER=1
export WHARF_CLOUD_JOIN=1
"#;
  let installer = join::SCRIPT.replace("{image}", image);
  format!(
    r#"{bootstrap}
set -- '{url}' "$token" '{public_key}'
{installer}
"#
  )
}

pub(super) async fn run(
  ctx: &Context<'_>,
  snap: &Snapshot,
  p: &Purchase,
) -> Result<(), ApiError> {
  let Context {
    state,
    client,
    progress,
    ..
  } = ctx;
  let current = prepare(
    state,
    snap,
    client,
    p.name.clone(),
    p.zone.clone(),
    p.machine_type.clone(),
    p.subnet.clone(),
  )
  .await?;
  if current != *p {
    return Err(stale());
  }
  let key = pending(&client.project, &p.zone, &p.name);
  let id = if let Some(id) = &p.resume {
    (progress)(format!("继续接入已有实例 {}，不重复购机", p.name));
    id.clone()
  } else {
    let request_id = ctx.id("create");
    let script = script(
      &p.url,
      &state.key.current_public_key(),
      &state.agent_image,
    );
    let spec = gcp::Create {
      zone: &p.zone,
      name: &p.name,
      machine_type: &p.machine_type,
      subnet: &p.subnet,
      script: &script,
    };
    (progress)(format!(
      "创建实例 {}/{}，中断后请先核对云端状态",
      p.zone, p.name
    ));
    let result =
      client.create(&spec, &request_id, progress.as_ref()).await;
    if let Err(e) = &result
      && !unknown_result(e)
    {
      return Err(provider(e.clone()));
    }
    let vm = read(client.instance(&p.zone, &p.name)).await?;
    let Some(vm) =
      vm.filter(|v| v.request.as_ref() == Some(&request_id))
    else {
      result.map_err(provider)?;
      return Err(stale());
    };
    let receipt = key.clone();
    let id = vm.view.id.clone();
    state
      .db
      .call(move |c| db::set_setting(c, &receipt, Some(&id)))
      .await?;
    vm.view.id
  };
  (progress)(format!(
    "实例 {} 已创建，等待首次启动，接入失败不会销机",
    p.name
  ));
  let hash = tokio::time::timeout(Duration::from_secs(180), async {
    loop {
      if let Some(hash) =
        read(client.join_hash(&p.zone, &p.name)).await?
      {
        return Ok::<_, ApiError>(hash);
      }
      tokio::time::sleep(Duration::from_secs(3)).await;
    }
  })
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Timeout, "实例已创建，未读到加入摘要")
      .with_hint(
        "检查启动脚本和访客属性权限，可重新预览同一实例继续接入",
      )
  })??;
  let vm = read(client.instance(&p.zone, &p.name))
    .await?
    .ok_or_else(stale)?;
  if vm.view.id != id {
    return Err(stale());
  }
  crate::api::register_join(
    state,
    p.name.clone(),
    hash,
    db::now_ms() + 30 * 60 * 1000,
    false,
    true,
  )
  .await?;
  state
    .db
    .call(move |c| db::set_setting(c, &key, None))
    .await?;
  (progress)(
    "已登记一次性加入凭据，等待 Docker 和 Agent 就绪".into(),
  );
  let expected = identity(&client.project, &vm.view);
  tokio::time::timeout(Duration::from_secs(300), async {
    loop {
      if state.hub.is_online(&p.name) {
        let snapshot = snapshot::load(&state.db).await?;
        if let Some(actual) = snapshot.agents.iter()
          .find(|a| a.server == p.name)
          .and_then(|a| a.report.as_ref())
          .and_then(|r| r.gcp.as_ref())
        {
          if *actual != expected {
            return Err(stale());
          }
          (progress)(format!("{} 已上线，实例 ID 一致", p.name));
          return Ok(());
        }
      }
      tokio::time::sleep(Duration::from_secs(3)).await;
    }
  })
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Timeout, "实例已创建，Agent 尚未完成接入")
      .with_hint("检查服务器状态和启动脚本，必要时重新生成加入命令，无需再次购机")
  })?
}
