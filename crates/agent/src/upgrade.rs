//! agent 自升级，也用来升级同机的控制面。
//!
//! agent 不能停掉自己再启动，所以分两段：
//! 1. 当前 agent 拉新镜像，用新镜像起一个接班容器（`wharf-agent replace`），然后回复控制面；
//! 2. 接班容器按旧容器的参数起新 agent：旧容器改名、停止，新容器启动，
//!    日志里出现"已连接控制面"才删旧容器；否则删掉新容器、恢复旧容器。

use std::time::Duration;

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{UpgradeJob, UpgradePreparation, UpgradeResult},
};

use crate::{
  docker::Docker,
  exec::{Cmd, Ctx},
};

pub(crate) const QUICK: Duration = Duration::from_secs(30);
/// 接班容器的名字，同一时间只有一个。
const HELPER: &str = "wharf-agent-upgrade";
/// 新 agent 要在这么长时间里连上控制面。
const CONNECT_WAIT: Duration = Duration::from_secs(60);
/// agent 连上控制面时打的日志，见 conn.rs。
pub const CONNECTED: &str = "已连接控制面";
const SOCK: &str = "/var/run/docker.sock";

/// 启动一会儿后，把以前成功升级留下的接班容器删掉（正常退出的才删，失败的留着看日志）。
pub fn sweep_helper() {
  tokio::spawn(async {
    tokio::time::sleep(Duration::from_secs(120)).await;
    let ctx = Ctx::detached();
    let Ok(out) = Cmd::new("docker")
      .args([
        "inspect",
        "-f",
        "{{.State.Running}} {{.State.ExitCode}}",
        HELPER,
      ])
      .timeout(QUICK)
      .run(&ctx)
      .await
    else {
      return;
    };
    if out.success && out.stdout.trim() == "false 0" {
      docker_ok(&ctx, &["rm", HELPER]).await;
    }
  });
}

/// 当前 agent 所在的容器 id。
pub(crate) fn self_container() -> Result<String, ApiError> {
  std::fs::read_to_string("/proc/self/mountinfo")
    .ok()
    .and_then(|m| wharf_api_types::agent::container_id(&m))
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::AgentFailed,
        "agent 不在容器里运行，不能自动升级",
      )
    })
}

pub(crate) async fn inspect(
  docker: &Docker,
  target: &str,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  let out = docker
    .cmd()
    .args(["inspect", target])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("docker inspect")?;
  let mut list: Vec<Value> = serde_json::from_str(&out.stdout)
    .map_err(|e| {
      ApiError::internal(format!("解析 docker inspect：{e}"))
    })?;
  if list.is_empty() {
    return Err(ApiError::not_found(format!("找不到 {target}")));
  }
  Ok(list.swap_remove(0))
}

/// `ghcr.io/o/wharf-agent:latest` → `ghcr.io/o/wharf-agent`。
pub(crate) fn repository(image: &str) -> &str {
  let image = image.split('@').next().unwrap_or(image);
  match image.rsplit_once(':') {
    Some((repo, tag)) if !tag.contains('/') => repo,
    _ => image,
  }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
  path.iter().try_fold(v, |v, k| v.get(k))?.as_str()
}

fn strs_at(v: &Value, path: &[&str]) -> Vec<String> {
  path
    .iter()
    .try_fold(v, |v, k| v.get(k))
    .and_then(Value::as_array)
    .map(|a| {
      a.iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
    })
    .unwrap_or_default()
}

/// 宿主机上 docker socket 的路径：沿用旧容器的挂载。
fn sock_bind(container: &Value) -> String {
  strs_at(container, &["HostConfig", "Binds"])
    .into_iter()
    .find(|b| b.split(':').nth(1) == Some(SOCK))
    .unwrap_or_else(|| format!("{SOCK}:{SOCK}"))
}

async fn target(
  docker: &Docker,
  job: &UpgradeJob,
  ctx: &Ctx,
) -> Result<(String, Value), ApiError> {
  match &job.container {
    None => {
      let id = self_container()?;
      let me = inspect(docker, &id, ctx).await?;
      Ok((id, me))
    }
    Some(id) => {
      let me = inspect(docker, id, ctx).await.map_err(|_| {
        ApiError::not_found(format!("这台机器上没有容器 {id}"))
      })?;
      Ok((id.clone(), me))
    }
  }
}

async fn resolve_image(
  docker: &Docker,
  job: &UpgradeJob,
  current: &str,
  ctx: &Ctx,
) -> Result<(String, String), ApiError> {
  let pulled = match &job.tag {
    Some(tag) => format!("{}:{tag}", repository(current)),
    None => current.to_string(),
  };
  if job.expected_image.is_none() {
    docker
      .pull(&pulled, &job.pull, ctx, &mut Vec::new())
      .await?;
  }
  let new_id = str_at(&inspect(docker, &pulled, ctx).await?, &["Id"])
    .ok_or_else(|| ApiError::internal("读不到目标镜像 ID"))?
    .to_string();
  Ok((pulled, new_id))
}

pub async fn prepare(
  docker: &Docker,
  job: &UpgradeJob,
  ctx: &Ctx,
) -> Result<UpgradePreparation, ApiError> {
  let (_, me) = target(docker, job, ctx).await?;
  let current = str_at(&me, &["Config", "Image"])
    .ok_or_else(|| ApiError::internal("读不到容器的镜像名"))?;
  let (image, new_id) =
    resolve_image(docker, job, current, ctx).await?;
  Ok(UpgradePreparation {
    image,
    image_id: (str_at(&me, &["Image"]) != Some(new_id.as_str()))
      .then_some(new_id),
  })
}

/// 第一段：拉镜像、起接班容器。
pub async fn start(
  docker: &Docker,
  job: &UpgradeJob,
  ctx: &Ctx,
) -> Result<UpgradeResult, ApiError> {
  start_with_agent(docker, job, ctx, self_container).await
}

pub(crate) async fn start_with_agent(
  docker: &Docker,
  job: &UpgradeJob,
  ctx: &Ctx,
  agent_container: fn() -> Result<String, ApiError>,
) -> Result<UpgradeResult, ApiError> {
  let (id, me) = target(docker, job, ctx).await?;
  let current = str_at(&me, &["Config", "Image"])
    .ok_or_else(|| ApiError::internal("读不到容器的镜像名"))?;
  let old_id = str_at(&me, &["Image"])
    .ok_or_else(|| ApiError::internal("读不到容器的镜像 ID"))?;
  let (pulled, new_id) =
    resolve_image(docker, job, current, ctx).await?;
  if let Some(expected) = &job.expected_image
    && (expected != &new_id || new_id == old_id)
  {
    return Err(
      ApiError::new(ErrorCode::Conflict, "升级镜像已变化")
        .with_hint("重新运行 wharf upgrade"),
    );
  }
  if new_id == old_id {
    ctx.say(format!("已经是 {pulled}，不用升级"));
    return Ok(UpgradeResult {
      image: pulled,
      started: false,
    });
  }
  // 新镜像打上旧容器用的名字，新容器的配置和旧的完全一样。
  if pulled != current {
    docker
      .cmd()
      .args(["tag", &pulled, current])
      .timeout(QUICK)
      .run(ctx)
      .await?
      .check("docker tag")?;
  }
  // 上一次升级的接班容器还在跑：不能删，删了会把换到一半的容器丢下（旧的已停、新的没起）。
  let running = docker
    .cmd()
    .args(["inspect", "-f", "{{.State.Running}}", HELPER])
    .timeout(QUICK)
    .run(ctx)
    .await
    .is_ok_and(|o| o.success && o.stdout.trim() == "true");
  if running {
    return Err(
      ApiError::new(ErrorCode::Busy, "上一次升级还在进行").with_hint(
        "等一两分钟再试；docker logs wharf-agent-upgrade 可以看进度",
      ),
    );
  }
  let _ = docker
    .cmd()
    .args(["rm", "-f", HELPER])
    .timeout(QUICK)
    .run(ctx)
    .await;
  // 接班程序在 agent 镜像里：换自己时用新镜像，换别的容器（控制面）时用当前 agent 的镜像。
  // docker socket 的挂载也照 agent 自己的。
  let (helper_image, sock) = match &job.container {
    None => (new_id.clone(), sock_bind(&me)),
    Some(_) => {
      let own = inspect(docker, &agent_container()?, ctx).await?;
      let image = str_at(&own, &["Image"]).unwrap_or_default();
      (image.to_string(), sock_bind(&own))
    }
  };
  ctx.say(format!("启动接班容器，换成 {pulled}"));
  docker
    .cmd()
    // 不加 --rm：失败时留着日志给控制面看；成功时接班容器自己删掉。
    .args(["run", "-d", "--label", "wharf.temp=1", "--name", HELPER])
    .args(["-v", &sock])
    .args(["--entrypoint", "wharf-agent", &helper_image])
    .args(["replace", &id, current, old_id])
    .args(["--ready", job.ready.as_deref().unwrap_or(CONNECTED)])
    // 机器忙时（刚解压完新镜像、控制面正在重启）docker run 也可能要几十秒。
    .timeout(Duration::from_secs(120))
    .run(ctx)
    .await?
    .check("启动接班容器")?;
  Ok(UpgradeResult {
    image: pulled,
    started: true,
  })
}

/// 接班容器最后的日志；没有这个容器时是空字符串。
pub async fn helper_log(ctx: &Ctx) -> String {
  match Cmd::new("docker")
    .args(["logs", "--tail", "40", HELPER])
    .timeout(QUICK)
    .run(ctx)
    .await
  {
    Ok(o) if o.success => format!("{}{}", o.stdout, o.stderr),
    _ => String::new(),
  }
}

/// 按旧容器的配置拼 `docker run` 参数（不含镜像）。
fn run_args(
  old: &Value,
  name: &str,
) -> (Vec<String>, Vec<(String, String)>) {
  let mut env = Vec::new();
  let mut args =
    vec!["run".into(), "-d".into(), "--name".into(), name.into()];
  if old.pointer("/HostConfig/Privileged") == Some(&Value::Bool(true))
  {
    args.push("--privileged".into());
  }
  let mut flag = |f: &str, v: String| {
    args.push(f.to_string());
    args.push(v);
  };
  for (path, arg) in [
    ("/HostConfig/Memory", "--memory"),
    ("/HostConfig/MemorySwap", "--memory-swap"),
  ] {
    if let Some(bytes) = old.pointer(path).and_then(Value::as_i64)
      && (bytes > 0 || (arg == "--memory-swap" && bytes == -1))
    {
      flag(arg, bytes.to_string());
    }
  }
  for e in strs_at(old, &["Config", "Env"]) {
    if let Some((key, value)) = e.split_once('=') {
      flag("-e", key.to_string());
      env.push((key.to_string(), value.to_string()));
    } else {
      flag("-e", e);
    }
  }
  for b in strs_at(old, &["HostConfig", "Binds"]) {
    flag("-v", b);
  }
  for h in strs_at(old, &["HostConfig", "ExtraHosts"]) {
    flag("--add-host", h);
  }
  for c in strs_at(old, &["HostConfig", "CapAdd"]) {
    flag("--cap-add", c);
  }
  if let Some(n) = str_at(old, &["HostConfig", "NetworkMode"]) {
    flag("--network", n.to_string());
  }
  if let Some(r) =
    str_at(old, &["HostConfig", "RestartPolicy", "Name"])
    && !r.is_empty()
    && r != "no"
  {
    flag("--restart", r.to_string());
  }
  if let Some(p) = str_at(old, &["HostConfig", "PidMode"])
    && !p.is_empty()
  {
    flag("--pid", p.to_string());
  }
  if let Some(u) = str_at(old, &["Config", "User"])
    && !u.is_empty()
  {
    flag("--user", u.to_string());
  }
  if let Some(t) = str_at(old, &["HostConfig", "LogConfig", "Type"]) {
    flag("--log-driver", t.to_string());
  }
  if let Some(opts) = old
    .pointer("/HostConfig/LogConfig/Config")
    .and_then(Value::as_object)
  {
    for (k, v) in opts {
      if let Some(v) = v.as_str() {
        flag("--log-opt", format!("{k}={v}"));
      }
    }
  }
  if let Some(ports) = old
    .pointer("/HostConfig/PortBindings")
    .and_then(Value::as_object)
  {
    for (port, binds) in ports {
      let port = port.trim_end_matches("/tcp");
      for b in binds.as_array().into_iter().flatten() {
        let ip = b["HostIp"].as_str().unwrap_or_default();
        let host = b["HostPort"].as_str().unwrap_or_default();
        let spec = if ip.is_empty() {
          format!("{host}:{port}")
        } else {
          format!("{ip}:{host}:{port}")
        };
        flag("-p", spec);
      }
    }
  }
  (args, env)
}

async fn docker_ok(ctx: &Ctx, args: &[&str]) -> bool {
  Cmd::new("docker")
    .args(args.iter().copied())
    .timeout(QUICK)
    .run(ctx)
    .await
    .is_ok_and(|o| o.success)
}

/// 等新容器的日志里出现 `ready`。
async fn ready_in_time(ctx: &Ctx, name: &str, ready: &str) -> bool {
  let deadline = tokio::time::Instant::now() + CONNECT_WAIT;
  while tokio::time::Instant::now() < deadline {
    tokio::time::sleep(Duration::from_secs(3)).await;
    let Ok(out) = Cmd::new("docker")
      .args(["logs", name])
      .timeout(QUICK)
      .run(ctx)
      .await
    else {
      continue;
    };
    if out.stdout.contains(ready) || out.stderr.contains(ready) {
      return true;
    }
  }
  false
}

/// 第二段，在接班容器里执行：换掉旧容器，失败时恢复。
pub async fn replace(
  container: &str,
  image: &str,
  old_image: &str,
  ready: &str,
) -> anyhow::Result<()> {
  let ctx = Ctx::detached();
  // 让旧容器先把回复发出去。
  tokio::time::sleep(Duration::from_secs(3)).await;
  let docker = Docker {
    bin: "docker".into(),
    data_dir: Default::default(),
  };
  let old = inspect(&docker, container, &ctx)
    .await
    .map_err(|e| anyhow::anyhow!("{}", e.message))?;
  let name = str_at(&old, &["Name"])
    .unwrap_or_default()
    .trim_start_matches('/')
    .to_string();
  anyhow::ensure!(!name.is_empty(), "读不到旧容器的名字");
  let backup = format!("{name}-old");
  let (mut args, env) = run_args(&old, &name);
  args.extend(["--label".into(), "wharf.system=1".into()]);
  let cmd: Vec<String> = strs_at(&old, &["Config", "Cmd"]);

  docker_ok(&ctx, &["rm", "-f", &backup]).await;
  anyhow::ensure!(
    docker_ok(&ctx, &["rename", container, &backup]).await,
    "旧容器改名失败"
  );
  docker_ok(&ctx, &["stop", "-t", "10", &backup]).await;
  let mut run: Vec<&str> = args.iter().map(String::as_str).collect();
  run.push(image);
  run.extend(cmd.iter().map(String::as_str));
  let command = env
    .iter()
    .fold(Cmd::new("docker").args(run), |cmd, (key, value)| {
      cmd.env(key, value)
    });
  let started = command
    .timeout(QUICK)
    .run(&ctx)
    .await
    .is_ok_and(|out| out.success);
  if started && ready_in_time(&ctx, &name, ready).await {
    docker_ok(&ctx, &["rm", "-f", &backup]).await;
    // 旧镜像没有别的容器在用时删掉；在用就删不掉，不影响。
    docker_ok(&ctx, &["rmi", old_image]).await;
    tracing::info!("升级完成：{name} 已换成 {image}");
    // 成功就不留接班容器（自己删自己，放在最后）；失败才留着日志给人看。
    docker_ok(&ctx, &["rm", "-f", HELPER]).await;
    return Ok(());
  }
  tracing::warn!("新容器没有起来，恢复旧容器");
  if let Ok(out) = Cmd::new("docker")
    .args(["logs", "--tail", "20", &name])
    .timeout(QUICK)
    .run(&ctx)
    .await
  {
    tracing::warn!("新容器的日志：\n{}{}", out.stdout, out.stderr);
  }
  docker_ok(&ctx, &["rm", "-f", &name]).await;
  docker_ok(&ctx, &["rename", &backup, &name]).await;
  docker_ok(&ctx, &["start", &name]).await;
  anyhow::bail!("升级失败，已恢复旧容器")
}

const MOVE_ENV: [&str; 3] = [
  "WHARF_SAFE_MODE",
  "WHARF_CORE_MOVE_TAKEOVER",
  "WHARF_CORE_MOVE_BUNDLE",
];

pub(crate) fn is_staged_core(core: &Value) -> bool {
  strs_at(core, &["Config", "Env"])
    .iter()
    .any(|env| env.starts_with("WHARF_CORE_MOVE_TAKEOVER="))
}

pub(crate) async fn resume_core_recreate(
  docker: &Docker,
  move_id: &str,
  id: &str,
  listen: std::net::SocketAddr,
) -> Result<(), ApiError> {
  let ctx = Ctx::detached();
  let backup = format!("wharf-core-staged-{move_id}");
  let owned = |core: &Value| {
    core["Config"]["Labels"]["wharf.core-move"] == move_id
  };
  if let Ok(core) = inspect(docker, "wharf-core", &ctx).await {
    if !owned(&core) {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "控制面容器已变化",
      ));
    }
    if is_staged_core(&core) {
      if core["Id"] != id {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "待重建控制面的 ID 已变化",
        ));
      }
      return recreate_core_normal(docker, &core, listen).await;
    }
    let started = core["State"]["Running"] == true
      || docker_ok(&ctx, &["start", "wharf-core"]).await;
    if started
      && crate::core_move::wait_healthy(listen, &ctx).await.is_ok()
    {
      if let Ok(old) = inspect(docker, &backup, &ctx).await
        && old["Id"] == id
        && owned(&old)
      {
        docker_ok(&ctx, &["rm", id]).await;
      }
      return Ok(());
    }
    let old = inspect(docker, &backup, &ctx).await?;
    if old["Id"] != id
      || !owned(&old)
      || !docker_ok(&ctx, &["rm", "-f", "wharf-core"]).await
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "无法确认留底控制面容器",
      ));
    }
  }
  let old = inspect(docker, &backup, &ctx).await?;
  if old["Id"] != id
    || !owned(&old)
    || !docker_ok(&ctx, &["rename", id, "wharf-core"]).await
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "无法恢复留底控制面容器",
    ));
  }
  let old = inspect(docker, id, &ctx).await?;
  recreate_core_normal(docker, &old, listen).await
}

async fn recreate_core_normal(
  docker: &Docker,
  core: &Value,
  listen: std::net::SocketAddr,
) -> Result<(), ApiError> {
  let ctx = Ctx::detached();
  let error = || {
    ApiError::new(ErrorCode::AgentFailed, "重建正常模式的控制面失败")
  };
  let id = str_at(core, &["Id"]).ok_or_else(error)?;
  let image = str_at(core, &["Config", "Image"]).ok_or_else(error)?;
  let image_id = str_at(core, &["Image"]).ok_or_else(error)?;
  let move_id =
    str_at(core, &["Config", "Labels", "wharf.core-move"])
      .ok_or_else(error)?;
  let backup = format!("wharf-core-staged-{move_id}");
  let mut without_takeover = core.clone();
  without_takeover["Config"]["Env"] = Value::Array(
    strs_at(core, &["Config", "Env"])
      .into_iter()
      .filter(|env| {
        env
          .split_once('=')
          .is_none_or(|(name, _)| !MOVE_ENV.contains(&name))
      })
      .map(Value::String)
      .collect(),
  );
  let (args, env) = run_args(&without_takeover, "wharf-core");
  if !docker_ok(&ctx, &["rename", id, &backup]).await {
    return Err(error());
  }
  let replacement = async {
    if core["State"]["Running"] == true
      && !docker_ok(&ctx, &["stop", "-t", "10", id]).await
    {
      return Err(error());
    }
    let mut create = docker
      .cmd()
      .arg("create")
      .args(args.iter().skip(2))
      .args(["--pull=never", "--label=wharf.system=core"])
      .arg(format!("--label=wharf.core-move={move_id}"))
      .args(["--", image])
      .args(strs_at(core, &["Config", "Cmd"]));
    for (name, value) in env {
      create = create.env(&name, &value);
    }
    let created = create.timeout(QUICK).run(&ctx).await?;
    if !created.success {
      return Err(error());
    }
    let new = inspect(docker, "wharf-core", &ctx).await?;
    if new["Image"] != image_id
      || !docker_ok(&ctx, &["start", "wharf-core"]).await
    {
      return Err(error());
    }
    crate::core_move::wait_healthy(listen, &ctx).await
  }
  .await;
  match replacement {
    Ok(()) => {
      docker_ok(&ctx, &["rm", id]).await;
      Ok(())
    }
    Err(failure) => {
      if let Ok(new) = inspect(docker, "wharf-core", &ctx).await
        && new["Config"]["Labels"]["wharf.core-move"] == move_id
      {
        docker_ok(&ctx, &["rm", "-f", "wharf-core"]).await;
      }
      if docker_ok(&ctx, &["rename", id, "wharf-core"]).await {
        docker_ok(&ctx, &["start", id]).await;
      }
      Err(failure)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn strips_tag_and_digest() {
    assert_eq!(repository("ghcr.io/o/a:latest"), "ghcr.io/o/a");
    assert_eq!(repository("localhost:5000/a"), "localhost:5000/a");
    assert_eq!(repository("a@sha256:abc"), "a");
  }

  #[test]
  fn carries_memory_limits() {
    for bytes in [268435456, 0] {
      let old = serde_json::json!({"HostConfig":{"Memory":bytes,"MemorySwap":bytes}});
      let (args, _) = run_args(&old, "wharf-agent");
      for flag in ["--memory", "--memory-swap"] {
        let value = args
          .windows(2)
          .find(|w| w[0] == flag)
          .map(|w| w[1].as_str());
        let expected = (bytes > 0).then(|| bytes.to_string());
        assert_eq!(value, expected.as_deref());
      }
    }
  }

  #[test]
  fn copies_container_config() {
    let old = serde_json::json!({
      "Config": {"Env": ["A=1"], "User": ""},
      "HostConfig": {
        "Binds": ["/srv:/srv", "/run/d.sock:/var/run/docker.sock"],
        "NetworkMode": "host",
        "RestartPolicy": {"Name": "unless-stopped"},
        "LogConfig": {"Type": "json-file", "Config": {}},
      },
    });
    let (args, env) = run_args(&old, "wharf-agent");
    let args = args.join(" ");
    assert_eq!(env, vec![("A".to_string(), "1".to_string())]);
    assert_eq!(
      args,
      "run -d --name wharf-agent -e A -v /srv:/srv \
       -v /run/d.sock:/var/run/docker.sock --network host \
       --restart unless-stopped --log-driver json-file"
    );
    assert_eq!(sock_bind(&old), "/run/d.sock:/var/run/docker.sock");
  }
}
