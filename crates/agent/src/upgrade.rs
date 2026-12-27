//! agent 自升级，也用来升级同机的控制面。
//!
//! agent 不能停掉自己再启动，所以分两段：
//! 1. 当前 agent 拉新镜像，用新镜像起一个接班容器（`wharf-agent replace`），然后回复控制面；
//! 2. 接班容器按旧容器的参数起新 agent：旧容器改名、停止，新容器启动，
//!    日志里出现"已连接控制面"才删旧容器；否则删掉新容器、恢复旧容器。

use std::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  time::Duration,
};

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{UpgradeJob, UpgradePreparation, UpgradeResult},
};

use crate::{
  docker::Docker,
  exec::{Ctx, Output},
};

pub(crate) const QUICK: Duration = Duration::from_secs(30);
/// 换容器与健康/就绪检查默认无进展超时（3 分钟）。
pub(crate) const REPLACE_TOTAL_SECS: u64 = 180;
/// 就绪日志等待有进展（容器仍在运行且日志增长或正在重连）时的总上限（10 分钟）。
pub(crate) const REPLACE_MAX_SECS: u64 = 600;
/// 单个 docker 变更命令超时（高负载宿主机 `docker create/start` 常需数十秒）。
const OP_TIMEOUT: Duration = Duration::from_secs(90);
/// 接班容器启动后先等旧容器把答复发出去。
const SETTLE_DELAY: Duration = Duration::from_secs(3);
/// 健康检查 / 就绪日志轮询间隔。
const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// 回滚重试间隔与最大等待时间（兜住 create 超时后 dockerd 延迟提交造成的冲突）。
const ROLLBACK_RETRY: Duration = Duration::from_secs(2);
const ROLLBACK_MAX_WAIT: Duration = Duration::from_secs(90);
/// 连续重启达到该次数仍未就绪，提前判定启动失败并回滚。
const CRASH_LOOP_RESTARTS: u64 = 3;
/// 接班容器的名字，同一时间只有一个。
const HELPER: &str = "wharf-agent-upgrade";
pub const CORE_ROLLBACK_TAG: &str = "wharf-core-rollback:prev";
/// agent 连上控制面时打的日志，见 conn.rs。
pub const CONNECTED: &str = "已连接控制面";
const SOCK: &str = "/var/run/docker.sock";

/// 启动一会儿后，把以前成功升级留下的接班容器删掉（正常退出的才删，失败的留着看日志）。
pub fn sweep_helper() {
  tokio::spawn(async {
    tokio::time::sleep(Duration::from_secs(120)).await;
    let ctx = Ctx::detached();
    let docker = Docker {
      bin: "docker".into(),
      data_dir: Default::default(),
    };
    let Ok(out) = docker
      .cmd()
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
      docker_ok(&docker, &ctx, &["rm", HELPER], QUICK).await;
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
  inspect_with_timeout(docker, target, QUICK, ctx).await
}

async fn inspect_with_timeout(
  docker: &Docker,
  target: &str,
  timeout: Duration,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  let out = docker
    .cmd()
    .args(["inspect", target])
    .timeout(timeout)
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

/// 镜像引用里的标签（去掉 `@sha256:...` 之后、最后一个不含 `/` 的 `:` 后面）。
pub(crate) fn image_tag(image: &str) -> Option<&str> {
  let without_digest = image.split('@').next().unwrap_or(image);
  match without_digest.rsplit_once(':') {
    Some((_, tag)) if !tag.contains('/') && !tag.is_empty() => {
      Some(tag)
    }
    _ => None,
  }
}

/// 是否是不可变的固定镜像引用（`sha-*` 构建标签或 `@sha256:...` 摘要）。
pub(crate) fn is_pinned_image(image: &str) -> bool {
  image.contains('@')
    || image_tag(image).is_some_and(|tag| {
      tag.strip_prefix("sha-").is_some_and(|s| !s.is_empty())
    })
}

/// 升级后容器写入的镜像名：可变标签沿用原名，固定引用归一到 `<repo>:latest`。
pub(crate) fn upgrade_target_image(current: &str) -> String {
  if is_pinned_image(current) {
    format!("{}:latest", repository(current))
  } else {
    current.to_string()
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

/// 宿主机上 docker socket 的路径：沿用旧容器的 `Binds` 或 `Mounts` 挂载。
fn sock_bind(container: &Value) -> String {
  if let Some(bind) = strs_at(container, &["HostConfig", "Binds"])
    .into_iter()
    .find(|b| b.split(':').nth(1) == Some(SOCK))
  {
    return bind;
  }
  if let Some(mount) = container
    .pointer("/HostConfig/Mounts")
    .and_then(Value::as_array)
    .into_iter()
    .flatten()
    .find(|m| {
      m["Type"].as_str() == Some("bind")
        && m["Target"].as_str() == Some(SOCK)
    })
    && let Some(src) =
      mount["Source"].as_str().filter(|s| !s.is_empty())
  {
    return format!("{src}:{SOCK}");
  }
  format!("{SOCK}:{SOCK}")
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
  if let Some(rollback) = &job.rollback_image {
    let target = rollback.trim();
    if target.is_empty() || target.starts_with('-') {
      return Err(ApiError::invalid("回滚镜像引用不合法"));
    }
    if let Ok(info) = inspect(docker, target, ctx).await
      && let Some(id) = str_at(&info, &["Id"])
    {
      return Ok((target.to_string(), id.to_string()));
    }
    if job.tag.is_some() {
      docker.pull(target, &job.pull, ctx, &mut Vec::new()).await?;
      let new_id =
        str_at(&inspect(docker, target, ctx).await?, &["Id"])
          .ok_or_else(|| ApiError::internal("读不到目标镜像 ID"))?
          .to_string();
      return Ok((target.to_string(), new_id));
    }
    return Err(
      ApiError::not_found(format!("本机未找到可回滚镜像 {target}"))
        .with_hint("请使用 --to <镜像标签> 指定远端旧版本标签回滚"),
    );
  }
  let pulled = match &job.tag {
    Some(tag) => format!("{}:{tag}", repository(current)),
    None if job.container.is_some() && is_pinned_image(current) => {
      format!("{}:latest", repository(current))
    }
    None => current.to_string(),
  };
  if job.expected_image.is_none() {
    if let Some(stall_secs) = job.pull_stall_timeout_secs {
      let max_secs = job
        .pull_max_timeout_secs
        .unwrap_or(job.pull.attempt_timeout_secs)
        .max(10);
      let budget = crate::docker::PullBudget {
        stall_timeout: Duration::from_secs(stall_secs.max(1)),
        max_timeout: Duration::from_secs(max_secs),
      };
      docker.pull_upgrade(&pulled, &job.pull, budget, ctx).await?;
    } else {
      docker
        .pull(&pulled, &job.pull, ctx, &mut Vec::new())
        .await?;
    }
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
  let current_image_id = str_at(&me, &["Image"]).map(str::to_string);
  let (image, new_id) =
    resolve_image(docker, job, current, ctx).await?;
  Ok(UpgradePreparation {
    image,
    image_id: (current_image_id.as_deref() != Some(new_id.as_str()))
      .then_some(new_id),
    current_image_id,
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
  if let Some(snap) = &job.restore_snapshot
    && (snap.is_empty()
      || snap.len() > 80
      || !snap
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
  {
    return Err(ApiError::invalid("热快照 ID 格式不对"));
  }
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
        .with_hint("重新运行 wharf ops upgrade"),
    );
  }
  if new_id == old_id && job.restore_snapshot.is_none() {
    ctx.say(format!("已经是 {pulled}，不用升级"));
    return Ok(UpgradeResult {
      image: pulled,
      started: false,
      check_error: None,
    });
  }
  // 先检查上一次升级的接班容器是否还在跑：避免 Busy 或 inspect 失败时提前改写 current 镜像标签；
  // 只有确认容器不存在或已停止时才继续，inspect 超时或报错绝不盲删。
  match docker
    .cmd()
    .args(["inspect", "-f", "{{.State.Running}}", HELPER])
    .timeout(OP_TIMEOUT)
    .run(ctx)
    .await
  {
    Ok(out) if out.success => {
      if out.stdout.trim() == "true" {
        return Err(
          ApiError::new(ErrorCode::Busy, "上一次升级还在进行")
            .with_hint(
              "等一两分钟再试；docker logs wharf-agent-upgrade 可以看进度",
            ),
        );
      }
      crate::helper::force_remove(docker, HELPER).await;
    }
    Ok(out) if is_missing_container(&out.stderr) => {}
    Ok(out) => {
      return Err(ApiError::new(
        ErrorCode::AgentFailed,
        format!("检查接班容器状态失败：{}", err_tail(&out)),
      ));
    }
    Err(e) => return Err(e),
  }
  // 升级控制面时给旧镜像打固定回滚标签，供自身回滚使用。
  if job.keep_old_image && job.container.is_some() {
    let _ = docker
      .cmd()
      .args(["tag", old_id, CORE_ROLLBACK_TAG])
      .timeout(QUICK)
      .run(ctx)
      .await;
  }
  // 新镜像打上容器升级后的目标名：可变标签沿用旧名，固定引用（sha-* / @digest）归一到 :latest。
  let target_image = upgrade_target_image(current);
  let retagged =
    pulled != target_image && !target_image.contains('@');
  let prev_target_id = if retagged {
    if target_image == current {
      Some(old_id.to_string())
    } else {
      inspect(docker, &target_image, ctx)
        .await
        .ok()
        .and_then(|v| str_at(&v, &["Id"]).map(str::to_string))
    }
  } else {
    None
  };
  if retagged {
    docker
      .cmd()
      .args(["tag", pulled.as_str(), target_image.as_str()])
      .timeout(QUICK)
      .run(ctx)
      .await?
      .check("docker tag")?;
  }
  let launch: Result<(), ApiError> = async {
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
    let target_name = container_name(&me);
    let health_url = job.health_url.clone().or_else(|| {
      (job.container.is_some()
        && (target_name == "wharf-core"
          || job.ready.as_deref() == Some(" 监听 ")))
      .then(|| resolve_core_health_url(&me))
    });
    ctx.say(format!("启动接班容器，换成 {pulled}"));
    // 接班容器也分步 create -> start，任一步失败或超时都强制删掉，避免停在 Created。
    let mut create = docker
      .cmd()
      // 不加 --rm：失败时留着日志给控制面看；成功时接班容器自己删掉。
      .args(["create", "--label", "wharf.temp=1", "--name", HELPER]);
    if health_url.is_some() {
      // 探测新控制面健康检查端口需要宿主机网络可达，且助手仍与新旧控制面容器完全独立。
      create = create.args(["--network", "host"]);
    }
    create = create
      .args(["-v", &sock])
      .args(["--entrypoint", "wharf-agent", &helper_image])
      .args(["replace", id.as_str(), target_image.as_str(), old_id])
      .args(["--ready", job.ready.as_deref().unwrap_or(CONNECTED)]);
    if let Some(url) = &health_url {
      create = create.args(["--health-url", url]);
    }
    if let Some(secs) = job.total_timeout_secs {
      create =
        create.args(["--total-timeout-secs", &secs.to_string()]);
    }
    if job.keep_old_image {
      create = create.args(["--keep-old"]);
    }
    if let Some(snap) = &job.restore_snapshot {
      create = create.args(["--restore-snapshot", snap]);
    }
    let created = create.timeout(OP_TIMEOUT).run(ctx).await;
    let create_ok = match created {
      Ok(out) => out.check("创建接班容器").map(|_| ()),
      Err(e) => Err(e),
    };
    if let Err(e) = create_ok {
      crate::helper::force_remove(docker, HELPER).await;
      return Err(e);
    }
    let started = docker
      .cmd()
      .args(["start", HELPER])
      .timeout(OP_TIMEOUT)
      .run(ctx)
      .await;
    let start_ok = match started {
      Ok(out) => out.check("启动接班容器").map(|_| ()),
      Err(e) => Err(e),
    };
    if let Err(e) = start_ok {
      crate::helper::force_remove(docker, HELPER).await;
      return Err(e);
    }
    Ok(())
  }
  .await;
  if let Err(err) = launch {
    if retagged && let Some(prev_id) = prev_target_id.as_deref() {
      let _ = docker
        .cmd()
        .args(["tag", prev_id, target_image.as_str()])
        .timeout(QUICK)
        .run(&Ctx::detached())
        .await;
    }
    return Err(err);
  }
  Ok(UpgradeResult {
    image: pulled,
    started: true,
    check_error: None,
  })
}

/// 接班容器最后的日志；没有这个容器时是空字符串。
pub async fn helper_log(docker: &Docker, ctx: &Ctx) -> String {
  match docker
    .cmd()
    .args(["logs", "--tail", "40", HELPER])
    .timeout(QUICK)
    .run(ctx)
    .await
  {
    Ok(o) if o.success => format!("{}{}", o.stdout, o.stderr),
    _ => String::new(),
  }
}

fn container_name(container: &Value) -> &str {
  str_at(container, &["Name"])
    .unwrap_or_default()
    .trim_start_matches('/')
}

fn is_missing_container(stderr: &str) -> bool {
  let lower = stderr.to_ascii_lowercase();
  lower.contains("no such container")
    || lower.contains("no such object")
    || lower.contains("not found")
}

fn err_tail(out: &Output) -> String {
  let text = if out.stderr.trim().is_empty() {
    out.stdout.trim()
  } else {
    out.stderr.trim()
  };
  text
    .lines()
    .rev()
    .find(|line| !line.trim().is_empty())
    .map(str::trim)
    .unwrap_or("docker 返回非零退出码")
    .to_string()
}

fn probe_ip(ip: IpAddr) -> IpAddr {
  match ip {
    IpAddr::V4(v4) if v4.is_unspecified() => {
      IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
    IpAddr::V6(v6) if v6.is_unspecified() => {
      IpAddr::V6(Ipv6Addr::LOCALHOST)
    }
    other => other,
  }
}

fn parse_listen_addr(old: &Value) -> SocketAddr {
  let cmd = strs_at(old, &["Config", "Cmd"]);
  let mut iter = cmd.iter();
  while let Some(arg) = iter.next() {
    if let Some(raw) = arg.strip_prefix("--listen=")
      && let Ok(addr) = raw.parse::<SocketAddr>()
    {
      return addr;
    }
    if arg == "--listen"
      && let Some(raw) = iter.next()
      && let Ok(addr) = raw.parse::<SocketAddr>()
    {
      return addr;
    }
  }
  for env in strs_at(old, &["Config", "Env"]) {
    if let Some(raw) = env.strip_prefix("WHARF_LISTEN=")
      && let Ok(addr) = raw.parse::<SocketAddr>()
    {
      return addr;
    }
  }
  SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 7700)
}

/// 从旧控制面容器配置推导本机 `/healthz` 地址。
pub(crate) fn resolve_core_health_url(old: &Value) -> String {
  let listen = parse_listen_addr(old);
  let net_mode =
    str_at(old, &["HostConfig", "NetworkMode"]).unwrap_or("host");
  if net_mode == "host" {
    let addr = SocketAddr::new(probe_ip(listen.ip()), listen.port());
    return format!("http://{addr}/healthz");
  }
  let port_key = format!("{}/tcp", listen.port());
  if let Some(binds) = old
    .pointer("/HostConfig/PortBindings")
    .and_then(Value::as_object)
    .and_then(|map| map.get(&port_key))
    .and_then(Value::as_array)
  {
    for bind in binds {
      if let Some(host_port) = bind["HostPort"]
        .as_str()
        .and_then(|p| p.parse::<u16>().ok())
      {
        let raw_ip = bind["HostIp"].as_str().unwrap_or_default();
        let ip = raw_ip
          .parse::<IpAddr>()
          .map(probe_ip)
          .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let addr = SocketAddr::new(ip, host_port);
        return format!("http://{addr}/healthz");
      }
    }
  }
  if let Some(raw_ip) = str_at(old, &["NetworkSettings", "IPAddress"])
    .filter(|s| !s.is_empty())
    && let Ok(ip) = raw_ip.parse::<IpAddr>()
  {
    let addr = SocketAddr::new(probe_ip(ip), listen.port());
    return format!("http://{addr}/healthz");
  }
  let addr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen.port());
  format!("http://{addr}/healthz")
}

fn format_cpus(nano_cpus: u64) -> String {
  let whole = nano_cpus / 1_000_000_000;
  let frac = nano_cpus % 1_000_000_000;
  if frac == 0 {
    whole.to_string()
  } else {
    let frac = format!("{frac:09}");
    format!("{whole}.{}", frac.trim_end_matches('0'))
  }
}

async fn image_env(
  docker: &Docker,
  image: &str,
  ctx: &Ctx,
) -> Vec<String> {
  if image.is_empty() {
    return Vec::new();
  }
  docker
    .cmd()
    .args([
      "image",
      "inspect",
      "--format",
      "{{json .Config.Env}}",
      image,
    ])
    .timeout(QUICK)
    .run(ctx)
    .await
    .ok()
    .filter(|o| o.success)
    .and_then(|o| {
      serde_json::from_str::<Option<Vec<String>>>(o.stdout.trim())
        .ok()
        .flatten()
    })
    .unwrap_or_default()
}

/// 按旧容器的配置拼 `docker create` 参数（不含镜像）。
fn create_args(
  old: &Value,
  name: &str,
) -> (Vec<String>, Vec<(String, String)>) {
  create_args_with(old, name, &[])
}

/// 按旧容器配置拼 `docker create` 参数，跳过与旧镜像默认 `Env` 完全相同的项以免覆盖新镜像默认值。
fn create_args_with(
  old: &Value,
  name: &str,
  old_image_env: &[String],
) -> (Vec<String>, Vec<(String, String)>) {
  let mut env = Vec::new();
  let mut args = vec!["create".into(), "--name".into(), name.into()];
  if old.pointer("/HostConfig/Privileged") == Some(&Value::Bool(true))
  {
    args.push("--privileged".into());
  }
  // 旧容器带了 --init 就保留，否则换容器后 docker-init 不再当 1 号进程。
  if old.pointer("/HostConfig/Init") == Some(&Value::Bool(true)) {
    args.push("--init".into());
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
  if let Some(nano) = old
    .pointer("/HostConfig/NanoCpus")
    .and_then(Value::as_u64)
    .filter(|&n| n > 0)
  {
    flag("--cpus", format_cpus(nano));
  } else {
    if let Some(period) = old
      .pointer("/HostConfig/CpuPeriod")
      .and_then(Value::as_u64)
      .filter(|&n| n > 0)
    {
      flag("--cpu-period", period.to_string());
    }
    if let Some(quota) = old
      .pointer("/HostConfig/CpuQuota")
      .and_then(Value::as_i64)
      .filter(|&n| n > 0)
    {
      flag("--cpu-quota", quota.to_string());
    }
  }
  if let Some(shares) = old
    .pointer("/HostConfig/CpuShares")
    .and_then(Value::as_u64)
    .filter(|&n| n > 0)
  {
    flag("--cpu-shares", shares.to_string());
  }
  let image_defaults: std::collections::HashSet<&str> =
    old_image_env.iter().map(String::as_str).collect();
  for e in strs_at(old, &["Config", "Env"]) {
    if image_defaults.contains(e.as_str()) {
      continue;
    }
    if let Some((key, value)) = e.split_once('=') {
      flag("-e", key.to_string());
      env.push((key.to_string(), value.to_string()));
    } else {
      flag("-e", e);
    }
  }
  if let Some(labels) =
    old.pointer("/Config/Labels").and_then(Value::as_object)
  {
    for (k, v) in labels {
      if let Some(v) = v.as_str() {
        flag("--label", format!("{k}={v}"));
      }
    }
  }
  let mut bound_targets = std::collections::BTreeSet::new();
  for b in strs_at(old, &["HostConfig", "Binds"]) {
    if let Some(dest) = b.split(':').nth(1) {
      bound_targets.insert(dest.to_string());
    }
    flag("-v", b);
  }
  if let Some(mounts) =
    old.pointer("/HostConfig/Mounts").and_then(Value::as_array)
  {
    for m in mounts {
      let Some(kind) = m["Type"].as_str() else {
        continue;
      };
      if !matches!(kind, "bind" | "volume" | "tmpfs") {
        continue;
      }
      let Some(target) =
        m["Target"].as_str().filter(|s| !s.is_empty())
      else {
        continue;
      };
      if bound_targets.contains(target) {
        continue;
      }
      bound_targets.insert(target.to_string());
      let mut parts = vec![format!("type={kind}")];
      if kind != "tmpfs"
        && let Some(src) =
          m["Source"].as_str().filter(|s| !s.is_empty())
      {
        parts.push(format!("source={src}"));
      }
      parts.push(format!("target={target}"));
      if m["ReadOnly"].as_bool() == Some(true) {
        parts.push("readonly".into());
      }
      if kind == "bind"
        && let Some(prop) = m
          .pointer("/BindOptions/Propagation")
          .and_then(Value::as_str)
          .filter(|s| !s.is_empty())
      {
        parts.push(format!("bind-propagation={prop}"));
      }
      if kind == "tmpfs" {
        if let Some(size) = m
          .pointer("/TmpfsOptions/SizeBytes")
          .and_then(Value::as_u64)
          .filter(|&n| n > 0)
        {
          parts.push(format!("tmpfs-size={size}"));
        }
        if let Some(mode) = m
          .pointer("/TmpfsOptions/Mode")
          .and_then(Value::as_u64)
          .filter(|&n| n > 0)
        {
          parts.push(format!("tmpfs-mode={mode:o}"));
        }
      }
      flag("--mount", parts.join(","));
    }
  }
  for h in strs_at(old, &["HostConfig", "ExtraHosts"]) {
    flag("--add-host", h);
  }
  for d in strs_at(old, &["HostConfig", "Dns"]) {
    flag("--dns", d);
  }
  for s in strs_at(old, &["HostConfig", "SecurityOpt"]) {
    flag("--security-opt", s);
  }
  if let Some(ulimits) =
    old.pointer("/HostConfig/Ulimits").and_then(Value::as_array)
  {
    for u in ulimits {
      let Some(uname) = u["Name"].as_str().filter(|s| !s.is_empty())
      else {
        continue;
      };
      let (Some(soft), Some(hard)) =
        (u["Soft"].as_i64(), u["Hard"].as_i64())
      else {
        continue;
      };
      let spec = if soft == hard {
        format!("{uname}={soft}")
      } else {
        format!("{uname}={soft}:{hard}")
      };
      flag("--ulimit", spec);
    }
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
    let spec = if r == "on-failure" {
      match old
        .pointer("/HostConfig/RestartPolicy/MaximumRetryCount")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
      {
        Some(max) => format!("on-failure:{max}"),
        None => r.to_string(),
      }
    } else {
      r.to_string()
    };
    flag("--restart", spec);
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
        } else if ip.contains(':') && !ip.starts_with('[') {
          format!("[{ip}]:{host}:{port}")
        } else {
          format!("{ip}:{host}:{port}")
        };
        flag("-p", spec);
      }
    }
  }
  (args, env)
}

async fn docker_run(
  docker: &Docker,
  ctx: &Ctx,
  args: &[&str],
  timeout: Duration,
) -> Result<Output, ApiError> {
  docker
    .cmd()
    .args(args.iter().copied())
    .timeout(timeout)
    .run(ctx)
    .await
}

async fn docker_ok(
  docker: &Docker,
  ctx: &Ctx,
  args: &[&str],
  timeout: Duration,
) -> bool {
  docker_run(docker, ctx, args, timeout)
    .await
    .is_ok_and(|o| o.success)
}

#[derive(Debug, Clone)]
struct ContainerState {
  status: String,
  exit_code: i64,
  restart_count: u64,
  error: String,
}

async fn inspect_state(
  docker: &Docker,
  ctx: &Ctx,
  target: &str,
  timeout: Duration,
) -> Option<ContainerState> {
  let out = docker_run(
    docker,
    ctx,
    &[
      "inspect",
      "-f",
      "{{.State.Status}}|{{.State.ExitCode}}|{{.RestartCount}}|{{.State.Error}}",
      target,
    ],
    timeout,
  )
  .await
  .ok()?;
  if !out.success {
    return None;
  }
  let mut parts = out.stdout.trim().splitn(4, '|');
  let status = parts.next()?.trim().to_string();
  let exit_code = parts.next()?.trim().parse::<i64>().ok()?;
  let restart_count = parts.next()?.trim().parse::<u64>().ok()?;
  let error = parts.next().unwrap_or_default().trim().to_string();
  Some(ContainerState {
    status,
    exit_code,
    restart_count,
    error,
  })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContainerIdentityState {
  id: String,
  running: bool,
  status: String,
}

/// 原子查询容器名当前对应的 ID、Running 与 Status；区分“明确不存在”与“查询出错”。
async fn inspect_identity_state(
  docker: &Docker,
  ctx: &Ctx,
  target: &str,
  timeout: Duration,
) -> Result<Option<ContainerIdentityState>, String> {
  match docker_run(
    docker,
    ctx,
    &[
      "inspect",
      "-f",
      "{{.Id}}|{{.State.Running}}|{{.State.Status}}",
      target,
    ],
    timeout,
  )
  .await
  {
    Ok(out) if out.success => {
      let mut parts = out.stdout.trim().splitn(3, '|');
      let id = parts.next().unwrap_or_default().trim();
      let running = parts.next().unwrap_or_default().trim();
      let status = parts.next().unwrap_or_default().trim();
      if id.is_empty() || status.is_empty() {
        return Err(format!(
          "inspect 返回异常格式：{}",
          out.stdout.trim()
        ));
      }
      Ok(Some(ContainerIdentityState {
        id: id.to_string(),
        running: running == "true",
        status: status.to_string(),
      }))
    }
    Ok(out) if is_missing_container(&out.stderr) => Ok(None),
    Ok(out) => Err(err_tail(&out)),
    Err(e) => Err(e.message),
  }
}

fn parse_created_id(stdout: &str) -> Option<String> {
  stdout
    .lines()
    .rev()
    .map(str::trim)
    .find(|line| !line.is_empty())
    .map(str::to_string)
}

fn check_state_failed(state: &ContainerState) -> Option<String> {
  match state.status.as_str() {
    "created" => Some("新容器启动后仍停留在 Created 状态".into()),
    "dead" => Some(format!(
      "新容器处于 dead 状态{}",
      if state.error.is_empty() {
        String::new()
      } else {
        format!("：{}", state.error)
      }
    )),
    "exited" => {
      Some(format!("新容器已退出（exit {}）", state.exit_code))
    }
    _ if state.restart_count >= CRASH_LOOP_RESTARTS => Some(format!(
      "新容器反复重启（已重启 {} 次）",
      state.restart_count
    )),
    _ => None,
  }
}

fn remaining(deadline: tokio::time::Instant) -> Duration {
  deadline.saturating_duration_since(tokio::time::Instant::now())
}

async fn health_ok(http: &reqwest::Client, url: &str) -> bool {
  let Ok(resp) = http.get(url).send().await else {
    return false;
  };
  resp.status().is_success()
    && resp.bytes().await.is_ok_and(|b| b.as_ref() == b"ok")
}

async fn wait_core_healthy(
  docker: &Docker,
  ctx: &Ctx,
  new_id: &str,
  url: &str,
  deadline: tokio::time::Instant,
  cfg: &ReplaceConfig,
) -> Result<(), String> {
  let http = reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(2))
    .build()
    .map_err(|e| format!("初始化健康检查客户端失败：{e}"))?;
  loop {
    if health_ok(&http, url).await {
      return Ok(());
    }
    let rem = remaining(deadline);
    if rem.is_zero() {
      return Err(format!(
        "新容器在 {} 秒内未通过健康检查（{url}）",
        cfg.total_timeout.as_secs()
      ));
    }
    if let Some(state) =
      inspect_state(docker, ctx, new_id, rem.min(QUICK)).await
      && let Some(reason) = check_state_failed(&state)
    {
      return Err(reason);
    }
    let sleep_for = cfg.poll_interval.min(remaining(deadline));
    if sleep_for.is_zero() {
      if health_ok(&http, url).await {
        return Ok(());
      }
      return Err(format!(
        "新容器在 {} 秒内未通过健康检查（{url}）",
        cfg.total_timeout.as_secs()
      ));
    }
    tokio::time::sleep(sleep_for).await;
  }
}

fn logs_show_reconnecting(stdout: &str, stderr: &str) -> bool {
  const MARKERS: &[&str] =
    &["连接控制面失败", "与控制面的连接断开", "重连"];
  MARKERS
    .iter()
    .any(|m| stdout.contains(m) || stderr.contains(m))
}

struct ReadyWait {
  idle_window: Duration,
  hard_limit: Duration,
  idle_deadline: Duration,
  last_log_len: usize,
}

enum ReadyOutcome {
  Ready,
  KeepWaiting(Duration),
  Failed(String),
}

impl ReadyWait {
  fn new(initial_deadline: Duration, cfg: &ReplaceConfig) -> Self {
    let hard_limit = cfg.max_ready_timeout.max(cfg.total_timeout);
    Self {
      idle_window: cfg.total_timeout,
      hard_limit,
      idle_deadline: initial_deadline.min(hard_limit),
      last_log_len: 0,
    }
  }

  fn log_budget(&self, elapsed: Duration) -> Duration {
    self.idle_deadline.saturating_sub(elapsed)
  }

  fn timeout_err(&self) -> String {
    let waited =
      self.idle_deadline.as_secs().max(self.idle_window.as_secs());
    format!("新容器在 {waited} 秒内未出现就绪日志")
  }

  fn inspect_budget(
    &self,
    elapsed: Duration,
    logs: Option<&(String, String)>,
  ) -> Duration {
    let progressed = logs.is_some_and(|(stdout, stderr)| {
      stdout.len() + stderr.len() > self.last_log_len
        || logs_show_reconnecting(stdout, stderr)
    });
    let limit = if progressed {
      self.hard_limit
    } else {
      self.idle_deadline
    };
    limit.saturating_sub(elapsed)
  }

  fn step(
    &mut self,
    ready: &str,
    elapsed: Duration,
    poll_interval: Duration,
    logs: Option<&(String, String)>,
    state: Option<&ContainerState>,
  ) -> ReadyOutcome {
    let mut log_grew = false;
    let mut reconnecting = false;
    if let Some((stdout, stderr)) = logs {
      if stdout.contains(ready) || stderr.contains(ready) {
        return ReadyOutcome::Ready;
      }
      let len = stdout.len() + stderr.len();
      if len > self.last_log_len {
        self.last_log_len = len;
        log_grew = true;
      }
      reconnecting = logs_show_reconnecting(stdout, stderr);
    }
    if let Some(state) = state {
      if let Some(reason) = check_state_failed(state) {
        return ReadyOutcome::Failed(reason);
      }
      if state.status == "running" && (log_grew || reconnecting) {
        self.idle_deadline = elapsed
          .saturating_add(self.idle_window)
          .min(self.hard_limit);
      }
    }
    let rem = self.idle_deadline.saturating_sub(elapsed);
    if rem.is_zero() {
      return ReadyOutcome::Failed(self.timeout_err());
    }
    ReadyOutcome::KeepWaiting(poll_interval.min(rem))
  }
}

async fn wait_log_ready(
  docker: &Docker,
  ctx: &Ctx,
  (spec, new_id): (&NewContainerSpec<'_>, &str),
  (start, deadline): (tokio::time::Instant, tokio::time::Instant),
  cfg: &ReplaceConfig,
) -> Result<(), String> {
  let mut wait =
    ReadyWait::new(deadline.saturating_duration_since(start), cfg);
  loop {
    let log_budget = wait.log_budget(start.elapsed());
    if log_budget.is_zero() {
      return Err(wait.timeout_err());
    }
    let logs = docker_run(
      docker,
      ctx,
      &["logs", new_id],
      log_budget.min(QUICK),
    )
    .await
    .ok()
    .and_then(|out| out.success.then_some((out.stdout, out.stderr)));
    if logs.as_ref().is_some_and(|(stdout, stderr)| {
      stdout.contains(spec.ready) || stderr.contains(spec.ready)
    }) {
      return Ok(());
    }
    let inspect_budget =
      wait.inspect_budget(start.elapsed(), logs.as_ref());
    if inspect_budget.is_zero() {
      return Err(wait.timeout_err());
    }
    let state =
      inspect_state(docker, ctx, new_id, inspect_budget.min(QUICK))
        .await;
    match wait.step(
      spec.ready,
      start.elapsed(),
      cfg.poll_interval,
      logs.as_ref(),
      state.as_ref(),
    ) {
      ReadyOutcome::Ready => return Ok(()),
      ReadyOutcome::Failed(err) => return Err(err),
      ReadyOutcome::KeepWaiting(sleep_for) => {
        tokio::time::sleep(sleep_for).await;
      }
    }
  }
}

#[derive(Debug, Clone)]
pub(crate) struct ReplaceConfig {
  pub total_timeout: Duration,
  pub max_ready_timeout: Duration,
  pub op_timeout: Duration,
  pub settle_delay: Duration,
  pub poll_interval: Duration,
  pub rollback_retry: Duration,
  pub rollback_max_wait: Duration,
  pub health_url: Option<String>,
  pub keep_old: bool,
  pub restore_snapshot: Option<String>,
}

impl ReplaceConfig {
  pub(crate) fn production(
    health_url: Option<String>,
    total_timeout_secs: u64,
  ) -> Self {
    let total_timeout =
      Duration::from_secs(total_timeout_secs.max(30));
    Self {
      total_timeout,
      max_ready_timeout: Duration::from_secs(REPLACE_MAX_SECS)
        .max(total_timeout),
      op_timeout: OP_TIMEOUT,
      settle_delay: SETTLE_DELAY,
      poll_interval: POLL_INTERVAL,
      rollback_retry: ROLLBACK_RETRY,
      rollback_max_wait: ROLLBACK_MAX_WAIT,
      health_url,
      keep_old: false,
      restore_snapshot: None,
    }
  }
}

struct NewContainerSpec<'a> {
  name: &'a str,
  old_id: &'a str,
  args: &'a [String],
  env: &'a [(String, String)],
  image: &'a str,
  cmd: &'a [String],
  ready: &'a str,
  health_url: Option<&'a str>,
}

struct NewContainerFailure {
  new_id: Option<String>,
  reason: String,
}

async fn create_start_and_wait(
  docker: &Docker,
  ctx: &Ctx,
  spec: &NewContainerSpec<'_>,
  (start, deadline): (tokio::time::Instant, tokio::time::Instant),
  cfg: &ReplaceConfig,
) -> Result<(), NewContainerFailure> {
  let rem = remaining(deadline);
  if rem.is_zero() {
    return Err(NewContainerFailure {
      new_id: None,
      reason: "创建新容器前总超时已耗尽".into(),
    });
  }
  let mut argv: Vec<&str> =
    spec.args.iter().map(String::as_str).collect();
  argv.push(spec.image);
  argv.extend(spec.cmd.iter().map(String::as_str));
  let create_cmd = spec
    .env
    .iter()
    .fold(docker.cmd().args(argv), |cmd, (k, v)| cmd.env(k, v));
  let new_id = match create_cmd
    .timeout(rem.min(cfg.op_timeout))
    .run(ctx)
    .await
  {
    Ok(out) if out.success => match parse_created_id(&out.stdout) {
      Some(id) if id != spec.old_id => id,
      _ => match inspect_identity_state(
        docker,
        ctx,
        spec.name,
        remaining(deadline)
          .min(cfg.op_timeout)
          .max(Duration::from_secs(5)),
      )
      .await
      {
        Ok(Some(st)) if st.id != spec.old_id => st.id,
        _ => {
          return Err(NewContainerFailure {
            new_id: None,
            reason: "创建新容器后读不到有效的新容器 ID".into(),
          });
        }
      },
    },
    Ok(out) => {
      return Err(NewContainerFailure {
        new_id: None,
        reason: format!("创建新容器失败：{}", err_tail(&out)),
      });
    }
    Err(e) => {
      return Err(NewContainerFailure {
        new_id: None,
        reason: format!("创建新容器超时或中断：{}", e.message),
      });
    }
  };

  let rem = remaining(deadline);
  if rem.is_zero() {
    return Err(NewContainerFailure {
      new_id: Some(new_id),
      reason: "启动新容器前总超时已耗尽".into(),
    });
  }
  match docker_run(
    docker,
    ctx,
    &["start", &new_id],
    rem.min(cfg.op_timeout),
  )
  .await
  {
    Ok(out) if out.success => {}
    Ok(out) => {
      return Err(NewContainerFailure {
        new_id: Some(new_id),
        reason: format!("启动新容器失败：{}", err_tail(&out)),
      });
    }
    Err(e) => {
      return Err(NewContainerFailure {
        new_id: Some(new_id),
        reason: format!("启动新容器超时或中断：{}", e.message),
      });
    }
  }

  let wait_res = if let Some(url) = spec.health_url {
    wait_core_healthy(docker, ctx, &new_id, url, deadline, cfg).await
  } else {
    wait_log_ready(
      docker,
      ctx,
      (spec, &new_id),
      (start, deadline),
      cfg,
    )
    .await
  };
  match wait_res {
    Ok(()) => Ok(()),
    Err(reason) => Err(NewContainerFailure {
      new_id: Some(new_id),
      reason,
    }),
  }
}

struct RollbackTarget<'a> {
  name: &'a str,
  backup: &'a str,
  old_id: &'a str,
  new_id: Option<&'a str>,
  image: &'a str,
  old_image: &'a str,
}

async fn rollback(
  docker: &Docker,
  ctx: &Ctx,
  target: &RollbackTarget<'_>,
  cfg: &ReplaceConfig,
  reason: &str,
) -> anyhow::Result<()> {
  let RollbackTarget {
    name,
    backup,
    old_id: old_container_id,
    new_id,
    image,
    old_image,
  } = *target;
  let diag_timeout = cfg.op_timeout.min(QUICK);
  if !old_image.is_empty()
    && !image.is_empty()
    && old_image != image
    && !is_pinned_image(image)
  {
    let _ = docker_ok(
      docker,
      ctx,
      &["tag", old_image, image],
      diag_timeout,
    )
    .await;
  }
  tracing::warn!("新容器没有起来（{reason}），开始恢复旧容器");
  if let Some(nid) =
    new_id.filter(|id| !id.is_empty() && *id != old_container_id)
  {
    if let Some(state) =
      inspect_state(docker, ctx, nid, diag_timeout).await
    {
      tracing::warn!(
        "新容器状态：status={} exit={} restarts={} error={}",
        state.status,
        state.exit_code,
        state.restart_count,
        state.error
      );
    }
    if let Ok(out) = docker_run(
      docker,
      ctx,
      &["logs", "--tail", "20", nid],
      diag_timeout,
    )
    .await
      && out.success
    {
      let text = format!("{}{}", out.stdout, out.stderr);
      if !text.trim().is_empty() {
        tracing::warn!("新容器的日志：\n{text}");
      }
    }
  }

  let mut tracked_new_id: Option<String> = new_id
    .filter(|id| !id.is_empty() && *id != old_container_id)
    .map(str::to_string);
  let rollback_deadline =
    tokio::time::Instant::now() + cfg.rollback_max_wait;
  let mut restored = false;
  let mut last_err = String::new();
  loop {
    // 1. 仅按确认的新容器 ID 删除，绝不按容器名盲删。
    if let Some(nid) = tracked_new_id.as_deref() {
      match docker_run(
        docker,
        ctx,
        &["rm", "-f", nid],
        cfg.op_timeout,
      )
      .await
      {
        Ok(out)
          if out.success || is_missing_container(&out.stderr) =>
        {
          tracked_new_id = None;
        }
        Ok(out) => {
          last_err =
            format!("删除新容器 {nid} 失败：{}", err_tail(&out));
          tracing::warn!("回滚{last_err}");
        }
        Err(e) => {
          last_err =
            format!("删除新容器 {nid} 超时或失败：{}", e.message);
          tracing::warn!("回滚{last_err}");
        }
      }
    }

    // 2. 原子核查 name 当前对应的容器 ID 与运行状态，全部后续操作严格按 ID 执行。
    match inspect_identity_state(docker, ctx, name, cfg.op_timeout)
      .await
    {
      Ok(Some(st))
        if st.id == old_container_id
          && st.running
          && st.status == "running" =>
      {
        restored = true;
        break;
      }
      Ok(Some(st)) if st.id == old_container_id => {
        // 旧容器已经叫原名，只按旧容器 ID 启动，绝不误删。
        let _ = docker_run(
          docker,
          ctx,
          &["start", old_container_id],
          cfg.op_timeout,
        )
        .await;
      }
      Ok(Some(other)) => {
        // 兜住 create 超时后 dockerd 延迟提交的新容器：只按查到的非旧容器 ID 删除。
        let other_id = other.id;
        tracked_new_id = Some(other_id.clone());
        match docker_run(
          docker,
          ctx,
          &["rm", "-f", &other_id],
          cfg.op_timeout,
        )
        .await
        {
          Ok(out)
            if out.success || is_missing_container(&out.stderr) =>
          {
            tracked_new_id = None;
            if docker_ok(
              docker,
              ctx,
              &["rename", old_container_id, name],
              cfg.op_timeout,
            )
            .await
            {
              let _ = docker_run(
                docker,
                ctx,
                &["start", old_container_id],
                cfg.op_timeout,
              )
              .await;
            }
          }
          Ok(out) => {
            last_err = format!(
              "删除占用 {name} 的非旧容器 {other_id} 失败：{}",
              err_tail(&out)
            );
          }
          Err(e) => {
            last_err = format!(
              "删除占用 {name} 的非旧容器 {other_id} 超时：{}",
              e.message
            );
          }
        }
      }
      Ok(None) => {
        // name 当前空闲：按旧容器 ID 改回原名并启动。
        if docker_ok(
          docker,
          ctx,
          &["rename", old_container_id, name],
          cfg.op_timeout,
        )
        .await
        {
          let _ = docker_run(
            docker,
            ctx,
            &["start", old_container_id],
            cfg.op_timeout,
          )
          .await;
        } else {
          last_err =
            format!("将旧容器 {old_container_id} 改回 {name} 失败");
        }
      }
      Err(e) => {
        // inspect 超时或异常时绝不误删，等待下一轮重试。
        last_err = format!("检查 {name} 状态失败：{e}");
        tracing::warn!("回滚{last_err}");
        if tokio::time::Instant::now() >= rollback_deadline {
          break;
        }
        tokio::time::sleep(cfg.rollback_retry).await;
        continue;
      }
    }

    // 3. 每轮结束前通过 docker inspect 确认 name 是旧容器 ID 且处于 Running。
    match inspect_identity_state(docker, ctx, name, cfg.op_timeout)
      .await
    {
      Ok(Some(st))
        if st.id == old_container_id
          && st.running
          && st.status == "running" =>
      {
        restored = true;
        break;
      }
      Ok(Some(st)) if st.id != old_container_id => {
        last_err = format!(
          "{name} 当前指向非旧容器 {}（期望 {old_container_id}）",
          st.id
        );
      }
      Ok(Some(st)) => {
        last_err = format!(
          "{name}（{old_container_id}）启动后未处于 Running：running={} status={}",
          st.running, st.status
        );
      }
      Ok(None) => {
        last_err = format!("回滚后仍找不到容器 {name}");
      }
      Err(e) => {
        last_err = format!("核验 {name} 状态失败：{e}");
      }
    }

    if tokio::time::Instant::now() >= rollback_deadline {
      break;
    }
    tokio::time::sleep(cfg.rollback_retry).await;
  }

  if !restored {
    // 兜底保留现场（绝不删旧容器），并尝试按旧容器 ID 启动一次以便尽快恢复服务，但明确报回滚失败。
    let _ = docker_run(
      docker,
      ctx,
      &["start", old_container_id],
      cfg.op_timeout,
    )
    .await;
    tracing::error!(
      "回滚失败：{name}（旧容器 {old_container_id}，原备份名 {backup}）未确认恢复运行（{last_err}），已保留现场"
    );
    anyhow::bail!(
      "升级失败（{reason}），回滚失败：{name}（旧容器 {old_container_id}）未恢复运行（{last_err}）"
    );
  }
  tracing::warn!("升级失败，已恢复旧容器：{reason}");
  Ok(())
}

fn snapshot_restore_args(
  old: &Value,
  image: &str,
  snap_id: &str,
) -> (Vec<String>, Vec<(String, String)>) {
  let mut args = vec![
    "run".into(),
    "--rm".into(),
    "--label".into(),
    "wharf.temp=1".into(),
  ];
  let mut env = Vec::new();
  for entry in strs_at(old, &["Config", "Env"]) {
    if let Some((key, value)) = entry.split_once('=')
      && key == "WHARF_DATA_DIR"
    {
      args.push("-e".into());
      args.push(key.into());
      env.push((key.to_string(), value.to_string()));
    }
  }
  if let Some(user) =
    str_at(old, &["Config", "User"]).filter(|u| !u.is_empty())
  {
    args.push("-u".into());
    args.push(user.into());
  }
  for bind in strs_at(old, &["HostConfig", "Binds"]) {
    args.push("-v".into());
    args.push(bind);
  }
  args.extend([
    image.into(),
    "snapshot".into(),
    "restore".into(),
    snap_id.into(),
    "--yes".into(),
  ]);
  (args, env)
}

async fn restore_core_snapshot(
  docker: &Docker,
  ctx: &Ctx,
  old: &Value,
  image: &str,
  snap_id: &str,
) -> bool {
  let (args, env) = snapshot_restore_args(old, image, snap_id);
  let cmd = env.iter().fold(
    docker.cmd().args(args.iter().map(String::as_str)),
    |cmd, (k, v)| cmd.env(k, v),
  );
  match cmd.timeout(Duration::from_secs(90)).run(ctx).await {
    Ok(out) if out.success => {
      tracing::info!("已恢复控制面热快照 {snap_id}");
      true
    }
    Ok(out) => {
      tracing::error!(
        "恢复控制面热快照 {snap_id} 失败：{}{}",
        out.stdout,
        out.stderr
      );
      false
    }
    Err(err) => {
      tracing::error!("恢复控制面热快照 {snap_id} 出错：{err}");
      false
    }
  }
}

/// 第二段，在独立接班容器里执行：分步 create -> start -> 健康/就绪检查，失败时自动回滚。
pub(crate) async fn replace_with(
  docker: &Docker,
  container: &str,
  image: &str,
  old_image: &str,
  ready: &str,
  cfg: ReplaceConfig,
) -> anyhow::Result<()> {
  let ctx = Ctx::detached();
  // 让旧容器先把回复发出去。
  if !cfg.settle_delay.is_zero() {
    tokio::time::sleep(cfg.settle_delay).await;
  }
  let old =
    inspect_with_timeout(docker, container, cfg.op_timeout, &ctx)
      .await
      .map_err(|e| anyhow::anyhow!("{}", e.message))?;
  let name = container_name(&old).to_string();
  anyhow::ensure!(!name.is_empty(), "读不到旧容器的名字");
  let old_container_id = str_at(&old, &["Id"])
    .filter(|id| !id.is_empty())
    .unwrap_or(container)
    .to_string();
  let health_url = cfg.health_url.clone().or_else(|| {
    (name == "wharf-core" || ready == " 监听 ")
      .then(|| resolve_core_health_url(&old))
  });
  let backup = format!("{name}-old");
  let old_env = image_env(docker, old_image, &ctx).await;
  let (mut args, env) = create_args_with(&old, &name, &old_env);
  if str_at(&old, &["Config", "Labels", "wharf.system"])
    .filter(|s| !s.is_empty())
    .is_none()
  {
    args.extend(["--label".into(), "wharf.system=1".into()]);
  }
  let cmd: Vec<String> = strs_at(&old, &["Config", "Cmd"]);

  let start = tokio::time::Instant::now();
  let deadline = start + cfg.total_timeout;
  if let Ok(Some(stale)) =
    inspect_identity_state(docker, &ctx, &backup, cfg.op_timeout)
      .await
    && stale.id != old_container_id
  {
    let _ = docker_run(
      docker,
      &ctx,
      &["rm", "-f", &stale.id],
      cfg.op_timeout,
    )
    .await;
  }
  let renamed_to_backup = docker_ok(
    docker,
    &ctx,
    &["rename", &old_container_id, &backup],
    cfg.op_timeout,
  )
  .await
    || matches!(
      inspect_identity_state(docker, &ctx, &backup, cfg.op_timeout).await,
      Ok(Some(st)) if st.id == old_container_id
    );
  anyhow::ensure!(renamed_to_backup, "旧容器改名失败");
  let stop_timeout = remaining(deadline)
    .min(cfg.op_timeout)
    .max(Duration::from_secs(15));
  let stopped = docker_ok(
    docker,
    &ctx,
    &["stop", "-t", "10", &old_container_id],
    stop_timeout,
  )
  .await;
  if !stopped
    && inspect_state(docker, &ctx, &old_container_id, cfg.op_timeout)
      .await
      .is_some_and(|s| s.status == "running")
  {
    let reason = format!("停止旧容器 {backup} 失败");
    let rb_target = RollbackTarget {
      name: &name,
      backup: &backup,
      old_id: &old_container_id,
      new_id: None,
      image,
      old_image,
    };
    rollback(docker, &ctx, &rb_target, &cfg, &reason).await?;
    anyhow::bail!("升级失败，已恢复旧容器：{reason}");
  }

  if let Some(snap_id) = &cfg.restore_snapshot
    && (!stopped
      || !restore_core_snapshot(
        docker, &ctx, &old, old_image, snap_id,
      )
      .await)
  {
    let reason = format!("恢复数据库热快照 {snap_id} 失败");
    let target = RollbackTarget {
      name: &name,
      backup: &backup,
      old_id: &old_container_id,
      new_id: None,
      image,
      old_image,
    };
    rollback(docker, &ctx, &target, &cfg, &reason).await?;
    anyhow::bail!("升级失败，已恢复旧容器：{reason}");
  }

  let spec = NewContainerSpec {
    name: &name,
    old_id: &old_container_id,
    args: &args,
    env: &env,
    image,
    cmd: &cmd,
    ready,
    health_url: health_url.as_deref(),
  };
  match create_start_and_wait(
    docker,
    &ctx,
    &spec,
    (start, deadline),
    &cfg,
  )
  .await
  {
    Ok(()) => {
      let _ = docker_ok(
        docker,
        &ctx,
        &["rm", "-f", &old_container_id],
        cfg.op_timeout,
      )
      .await;
      // 旧镜像没有别的容器在用时删掉；在用就删不掉，不影响。
      if !cfg.keep_old {
        let _ = docker_ok(
          docker,
          &ctx,
          &["rmi", old_image],
          cfg.op_timeout,
        )
        .await;
      }
      tracing::info!("升级完成：{name} 已换成 {image}");
      // 成功就不留接班容器（自己删自己，放在最后）；失败才留着日志给人看。
      let _ =
        docker_ok(docker, &ctx, &["rm", "-f", HELPER], QUICK).await;
      Ok(())
    }
    Err(failure) => {
      let rb_target = RollbackTarget {
        name: &name,
        backup: &backup,
        old_id: &old_container_id,
        new_id: failure.new_id.as_deref(),
        image,
        old_image,
      };
      rollback(docker, &ctx, &rb_target, &cfg, &failure.reason)
        .await?;
      anyhow::bail!("升级失败，已恢复旧容器：{}", failure.reason)
    }
  }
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
      || docker_ok(
        docker,
        &ctx,
        &["start", "wharf-core"],
        OP_TIMEOUT,
      )
      .await;
    if started
      && crate::core_move::wait_healthy(listen, &ctx).await.is_ok()
    {
      if let Ok(old) = inspect(docker, &backup, &ctx).await
        && old["Id"] == id
        && owned(&old)
      {
        docker_ok(docker, &ctx, &["rm", id], QUICK).await;
      }
      return Ok(());
    }
    let old = inspect(docker, &backup, &ctx).await?;
    if old["Id"] != id
      || !owned(&old)
      || !docker_ok(docker, &ctx, &["rm", "-f", "wharf-core"], QUICK)
        .await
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
    || !docker_ok(docker, &ctx, &["rename", id, "wharf-core"], QUICK)
      .await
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
  if let Some(labels) = without_takeover
    .pointer_mut("/Config/Labels")
    .and_then(Value::as_object_mut)
  {
    labels.remove("wharf.system");
    labels.remove("wharf.core-move");
  }
  let (args, env) = create_args(&without_takeover, "wharf-core");
  if !docker_ok(docker, &ctx, &["rename", id, &backup], QUICK).await {
    return Err(error());
  }
  let replacement = async {
    if core["State"]["Running"] == true
      && !docker_ok(
        docker,
        &ctx,
        &["stop", "-t", "10", id],
        OP_TIMEOUT,
      )
      .await
    {
      return Err(error());
    }
    let mut create = docker
      .cmd()
      .args(args.iter())
      .args(["--pull=never", "--label=wharf.system=core"])
      .arg(format!("--label=wharf.core-move={move_id}"))
      .args(["--", image])
      .args(strs_at(core, &["Config", "Cmd"]));
    for (name, value) in env {
      create = create.env(&name, &value);
    }
    let created = create.timeout(OP_TIMEOUT).run(&ctx).await?;
    if !created.success {
      return Err(error());
    }
    let new = inspect(docker, "wharf-core", &ctx).await?;
    if new["Image"] != image_id
      || !docker_ok(
        docker,
        &ctx,
        &["start", "wharf-core"],
        OP_TIMEOUT,
      )
      .await
    {
      return Err(error());
    }
    crate::core_move::wait_healthy(listen, &ctx).await
  }
  .await;
  match replacement {
    Ok(()) => {
      docker_ok(docker, &ctx, &["rm", id], QUICK).await;
      Ok(())
    }
    Err(failure) => {
      if let Ok(new) = inspect(docker, "wharf-core", &ctx).await
        && new["Config"]["Labels"]["wharf.core-move"] == move_id
      {
        docker_ok(docker, &ctx, &["rm", "-f", "wharf-core"], QUICK)
          .await;
      }
      if docker_ok(docker, &ctx, &["rename", id, "wharf-core"], QUICK)
        .await
      {
        docker_ok(docker, &ctx, &["start", id], OP_TIMEOUT).await;
      }
      Err(failure)
    }
  }
}

#[cfg(test)]
mod tests;
