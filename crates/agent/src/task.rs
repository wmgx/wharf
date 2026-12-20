//! 定时任务和代登录脚本的容器执行。

use std::{
  collections::{BTreeMap, HashMap},
  fs::{self, DirBuilder, OpenOptions},
  io::{Read, Write},
  os::unix::fs::{DirBuilderExt, OpenOptionsExt},
  path::{Path, PathBuf},
  sync::{Arc, LazyLock, Mutex},
  time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    TASK_DATA_PREFIX, TaskHow, TaskRunJob, TaskRunResult,
    sso_runner_name,
  },
  mask_values, validate_name,
  view::ScriptRuntime,
};

use crate::{
  docker::{Docker, io_err},
  exec::{Cmd, Ctx, Output},
};

/// 输出只留最后这么多字节。
const OUTPUT_TAIL: usize = 16 * 1024;

fn add_resource_limits(mut cmd: Cmd, job: &TaskRunJob) -> Cmd {
  if let Some(limits) = &job.limits {
    if let Some(value) = limits.memory_mb {
      cmd = cmd.args(["--memory", &format!("{value}m")]);
    }
    if let Some(value) = limits.cpu_milli {
      cmd = cmd.args([
        "--cpus",
        &format!("{}.{:03}", value / 1000, value % 1000),
      ]);
    }
    if let Some(value) = limits.pids {
      cmd = cmd.args(["--pids-limit", &value.to_string()]);
    }
  }
  cmd
}
const QUICK: Duration = Duration::from_secs(20);
const MAX_TIMEOUT: u64 = 6 * 3600;
const MAX_RESULT: u64 = 64 * 1024;
const SSO_ROOT: &str = "/srv/.wharf-sso";
const SSO_MOUNT: &str = "/wharf-sso";
const SSO_LABEL: &str = "wharf.sso-runner";
const DEPS_TIMEOUT: Duration = Duration::from_secs(10 * 60);
static SSO_ACTIVE: LazyLock<Arc<tokio::sync::RwLock<()>>> =
  LazyLock::new(Default::default);
static SSO_START: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());
static SSO_RUNNER_INFLIGHT: LazyLock<Mutex<HashMap<String, usize>>> =
  LazyLock::new(Default::default);

struct RunnerGuard {
  runner: String,
}

impl RunnerGuard {
  fn enter(runner: &str) -> Self {
    let mut map = SSO_RUNNER_INFLIGHT
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    *map.entry(runner.to_string()).or_insert(0) += 1;
    Self {
      runner: runner.to_string(),
    }
  }

  fn is_sole_inflight(&self) -> bool {
    let map = SSO_RUNNER_INFLIGHT
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    map.get(&self.runner).copied().unwrap_or(0) <= 1
  }
}

impl Drop for RunnerGuard {
  fn drop(&mut self) {
    let mut map = SSO_RUNNER_INFLIGHT
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    if let Some(n) = map.get_mut(&self.runner) {
      if *n <= 1 {
        map.remove(&self.runner);
      } else {
        *n -= 1;
      }
    }
  }
}

/// 依赖安装的临时目录：安装成功并替换到 `deps/` 前若中途失败或取消，Drop 自动清理，不破坏旧依赖。
struct StageDir(Option<PathBuf>);

impl StageDir {
  fn create(parent: &Path, prefix: &str) -> Result<Self, ApiError> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
      .map_err(|_| ApiError::internal("随机数不可用"))?;
    let dir =
      parent.join(format!("{prefix}.{}", hex::encode(random)));
    fs::create_dir_all(&dir).map_err(io_err(&dir))?;
    Ok(Self(Some(dir)))
  }

  fn path(&self) -> &Path {
    self.0.as_deref().expect("stage dir already taken")
  }

  fn take(&mut self) -> PathBuf {
    self.0.take().expect("stage dir already taken")
  }
}

impl Drop for StageDir {
  fn drop(&mut self) {
    if let Some(dir) = self.0.take() {
      let _ = fs::remove_dir_all(dir);
    }
  }
}

fn replace_deps_dir(
  parent: &Path,
  staged: &mut StageDir,
  deps_dir: &Path,
) -> Result<(), ApiError> {
  let mut random = [0u8; 8];
  getrandom::fill(&mut random)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  let backup =
    parent.join(format!("deps.old.{}", hex::encode(random)));
  let had_old = deps_dir.exists();
  if had_old {
    fs::rename(deps_dir, &backup).map_err(io_err(&backup))?;
  }
  let next = staged.path();
  if let Err(e) = fs::rename(next, deps_dir) {
    if had_old {
      let _ = fs::rename(&backup, deps_dir);
    }
    return Err(io_err(deps_dir)(e));
  }
  let _ = staged.take();
  if had_old {
    let _ = fs::remove_dir_all(&backup);
  }
  Ok(())
}

pub async fn run(
  docker: &Docker,
  job: &TaskRunJob,
  ctx: &Ctx,
  shutdown: &CancellationToken,
) -> Result<TaskRunResult, ApiError> {
  validate_name("task", &job.name)?;
  if !(1..=MAX_TIMEOUT).contains(&job.timeout_secs) {
    return Err(ApiError::invalid("超时必须在 1 秒到 6 小时之间"));
  }
  if job.out_dir {
    return run_sso(docker, job, ctx, shutdown).await;
  }
  let proxy = job.workload_no_proxy.as_deref();
  if proxy.is_some() {
    crate::workload_egress::require_running()?;
    if !matches!(job.how, TaskHow::Exec { .. }) && !job.network_host {
      crate::workload_egress::default_bridge(docker, ctx).await?;
    }
  }
  let timeout = Duration::from_secs(job.timeout_secs);
  let started = Instant::now();
  let mut mem_peak = None;
  let mut timed_out = false;
  let mut artifacts_warning = None;
  let mut artifacts_dir = None;
  if job.network_host && !matches!(job.how, TaskHow::Script { .. }) {
    return Err(ApiError::invalid("代登录参数只能用于脚本"));
  }
  let output = match &job.how {
    TaskHow::Script {
      image,
      local_image,
      runtime,
      code,
      deps,
      mirrors,
      env,
    } => {
      if *local_image
        && !wharf_api_types::task_runtime::valid_image_id(image)
      {
        return Err(ApiError::invalid("运行环境镜像 ID 无效"));
      }
      let root = docker.data_dir.join("tasks");
      fs::create_dir_all(&root).map_err(io_err(&root))?;
      let work = work_dir(&root, &job.name)?;
      let dir = &work.0;
      let (file, entry) = script_command(*runtime);
      write_private(&dir.join(file), code.as_bytes())?;
      let persistent = Path::new("/srv")
        .join(format!("{TASK_DATA_PREFIX}{}", job.name));
      let name = format!("wharf-task-{}", job.name);
      let install_name = format!("wharf-deps-{}", job.name);
      let data_dir = persistent.join("data");
      let deps_dir = persistent.join("deps");
      let with_deps = has_effective_deps(deps);
      fs::create_dir_all(&data_dir).map_err(io_err(&data_dir))?;
      if !with_deps {
        clear_deps(&deps_dir)?;
      }
      let mut vars = env.clone();
      if let Some(bypass) = proxy {
        let host = if job.network_host {
          "127.0.0.1"
        } else {
          wharf_api_types::egress::WORKLOAD_PROXY_HOST
        };
        wharf_api_types::egress::workload_env(
          host, bypass, &mut vars,
        )?;
      }
      if with_deps && *runtime == ScriptRuntime::Python {
        vars.insert("PYTHONPATH".into(), "/deps".into());
      }
      if with_deps && *runtime == ScriptRuntime::Node {
        fs::create_dir(dir.join("node_modules"))
          .map_err(io_err(dir))?;
      }
      if let Some(input) = &job.input {
        let body = STANDARD
          .decode(&input.body)
          .map_err(|_| ApiError::invalid("请求体编码无效"))?;
        write_private(&dir.join("body"), &body)?;
        vars.insert("WHARF_METHOD".into(), input.method.clone());
        vars.insert("WHARF_QUERY".into(), input.query.clone());
        vars.insert("WHARF_BODY_FILE".into(), "/wharf/body".into());
      }
      write_env(&dir.join("env"), &vars)?;
      crate::build::remove_container(docker, &name).await;
      if !local_image {
        docker.pull(image, &job.pull, ctx, &mut Vec::new()).await?;
      }
      let ids = if with_deps {
        docker.image_info(std::slice::from_ref(image), ctx).await
      } else {
        vec![]
      };
      let image_id = ids.first().map_or("", |i| i.id.as_str());
      let runtime_image = if image_id.is_empty() {
        image.as_str()
      } else {
        image_id
      };
      let mut install_output = String::new();
      if needs_install(
        fs::read_to_string(deps_dir.join(".wharf-hash"))
          .ok()
          .as_deref(),
        image,
        image_id,
        deps,
      ) {
        let mut staged = StageDir::create(&persistent, "deps.new")?;
        write_private(
          &dir.join("requirements.txt"),
          deps.as_bytes(),
        )?;
        crate::build::remove_container(docker, &install_name).await;
        let mut cmd = docker
          .cmd()
          .args([
            "run",
            "--rm",
            "--label",
            "wharf.temp=1",
            "--name",
            &install_name,
          ])
          .args(["-v", &format!("{}:/deps", staged.path().display())])
          .args(["-v", &format!("{}:/wharf:ro", dir.display())]);
        if *local_image {
          cmd = cmd.arg("--pull=never");
        }
        cmd = add_resource_limits(cmd, job);
        cmd = match runtime {
          ScriptRuntime::Python => {
            let mut c = cmd.args([
              "--entrypoint",
              "pip",
              runtime_image,
              "install",
              "--no-cache-dir",
              "--target",
              "/deps",
              "-r",
              "/wharf/requirements.txt",
            ]);
            if let Some(source) = mirrors.get("PIP_INDEX_URL") {
              c = c.args(["-i", source]);
            }
            c
          }
          ScriptRuntime::Node => {
            let mut c = cmd.args([
              "--entrypoint",
              "npm",
              runtime_image,
              "install",
              "--prefix",
              "/deps",
              "--no-audit",
              "--no-fund",
            ]);
            if let Some(source) = mirrors.get("NPM_CONFIG_REGISTRY") {
              c = c.args(["--registry", source]);
            }
            // 包名是独立参数，-- 防止清单变成 npm 选项。
            c.arg("--").args(node_packages(deps))
          }
          ScriptRuntime::Shell => {
            return Err(ApiError::invalid(
              "shell 脚本不支持依赖清单",
            ));
          }
        };
        let installed = cmd.timeout(DEPS_TIMEOUT).run(ctx).await;
        if installed.is_err() {
          crate::build::remove_container(docker, &install_name).await;
        }
        let installed = installed?;
        install_output =
          tail(&format!("{}{}", installed.stdout, installed.stderr));
        if !installed.success {
          return Ok(TaskRunResult {
            artifacts: Vec::new(),
            artifacts_warning: None,
            result: None,
            exit_code: installed.code,
            timed_out: false,
            output: install_output,
            duration_ms: started.elapsed().as_millis() as u64,
            mem_peak: None,
          });
        }
        write_private(
          &staged.path().join(".wharf-hash"),
          deps_hash(image, image_id, deps).as_bytes(),
        )?;
        replace_deps_dir(&persistent, &mut staged, &deps_dir)?;
      }
      let mut cmd = docker
        .cmd()
        .args(["run", "--rm", "--name", &name])
        .args(["--label", &format!("wharf.task={}", job.name)])
        .args([
          "-v",
          &format!("{}:/wharf:ro", dir.display()),
          "-w",
          "/wharf",
        ])
        .args(["--env-file", &dir.join("env").to_string_lossy()])
        .args(["-v", &format!("{}:/data", data_dir.display())]);
      if *local_image {
        cmd = cmd.args(["--pull=never"]);
      }
      if with_deps {
        cmd = cmd
          .args(["-v", &format!("{}:/deps:ro", deps_dir.display())]);
      }
      if job.network_host {
        cmd = cmd.args(["--network", "host"]);
      } else if proxy.is_some() {
        cmd = cmd
          .args(["--add-host", "host.docker.internal:host-gateway"]);
      }
      if *runtime == ScriptRuntime::Node
        && with_deps
        && deps_dir.join("node_modules").is_dir()
      {
        cmd = cmd.args([
          "-v",
          &format!(
            "{}:/wharf/node_modules:ro",
            deps_dir.display().to_string() + "/node_modules"
          ),
        ]);
      }
      artifacts_dir = crate::task_artifacts::start(
        job,
        &[],
        &mut artifacts_warning,
      );
      if let Some(dir) = &artifacts_dir {
        cmd = dir.mount(cmd);
      }
      let run = add_resource_limits(cmd, job)
        .args([
          "--entrypoint",
          entry,
          runtime_image,
          &format!("/wharf/{file}"),
        ])
        .timeout(timeout)
        .run(ctx);
      tokio::pin!(run);
      let sampling_ctx = Ctx {
        cancel: ctx.cancel.child_token(),
        progress: None,
      };
      let mut out = {
        let sample =
          sample_memory(docker, &name, &sampling_ctx, &mut mem_peak);
        tokio::pin!(sample);
        tokio::select! {
          out = &mut run => {
            sampling_ctx.cancel.cancel();
            sample.await;
            out
          },
          _ = &mut sample => run.await,
        }
      };
      sampling_ctx.cancel.cancel();
      if let Ok(ref mut output) = out {
        output.stdout = format!("{install_output}{}", output.stdout);
      }
      if out.is_err() {
        crate::build::remove_container(docker, &name).await;
      }
      out
    }
    TaskHow::Exec {
      project,
      service,
      command,
      env,
      cancellable,
    } => {
      let id =
        find_container(docker, project, service.as_deref(), ctx)
          .await?;
      let mut env = env.clone();
      if let Some(bypass) = proxy {
        let host =
          crate::workload_egress::exec_host(docker, &id, ctx).await?;
        wharf_api_types::egress::workload_env(
          &host, bypass, &mut env,
        )?;
      }
      let result = if *cancellable || !env.is_empty() {
        crate::service_exec::run_task(
          docker, &id, command, &env, timeout, ctx,
        )
        .await
      } else {
        let marker = timeout_marker()?;
        let wrapper =
          wrap_exec_timeout(job.timeout_secs, &marker, None);
        let cmd = docker
          .cmd()
          .args([
            "exec", &id, "sh", "-c", &wrapper, "sh", "sh", "-c",
            command,
          ])
          .timeout(timeout + Duration::from_secs(5));
        run_wrapped(cmd, &marker, ctx).await
      };
      result.map(|(out, expired)| {
        timed_out = expired;
        out
      })
    }
    TaskHow::Container {
      image,
      command,
      env,
      mounts,
    } => {
      let name = format!("wharf-task-{}", job.name);
      crate::build::remove_container(docker, &name).await;
      docker.pull(image, &job.pull, ctx, &mut Vec::new()).await?;
      let mut cmd = docker
        .cmd()
        .args(["run", "--rm", "--name", &name])
        .args(["--label", &format!("wharf.task={}", job.name)]);
      let mut effective_env = env.clone();
      if let Some(bypass) = proxy {
        wharf_api_types::egress::workload_env(
          wharf_api_types::egress::WORKLOAD_PROXY_HOST,
          bypass,
          &mut effective_env,
        )?;
        cmd = cmd
          .args(["--add-host", "host.docker.internal:host-gateway"]);
      }
      let (with_env, work) = container_env(
        cmd,
        &docker.data_dir,
        &job.name,
        &effective_env,
      )?;
      cmd = with_env;
      for m in mounts {
        cmd = cmd.args(["-v", m]);
      }
      artifacts_dir = crate::task_artifacts::start(
        job,
        mounts,
        &mut artifacts_warning,
      );
      if let Some(dir) = &artifacts_dir {
        cmd = dir.mount(cmd);
      }
      cmd = add_resource_limits(cmd, job);
      cmd = match command {
        Some(c) => cmd.args(["--entrypoint", "sh", image, "-c", c]),
        None => cmd.arg(image),
      };
      let out = cmd.timeout(timeout).run(ctx).await;
      drop(work);
      if out.is_err() {
        crate::build::remove_container(docker, &name).await;
      }
      out
    }
  };
  let duration_ms = started.elapsed().as_millis() as u64;
  let mut artifacts = Vec::new();
  if let Some(dir) = artifacts_dir
    && !ctx.cancel.is_cancelled()
  {
    (artifacts, artifacts_warning) =
      crate::task_artifacts::finish(dir, job, &ctx.cancel).await;
  }
  match output {
    Ok(o) => Ok(TaskRunResult {
      artifacts,
      artifacts_warning,
      result: None,
      mem_peak,
      exit_code: o.code,
      timed_out,
      output: tail(&format!("{}{}", o.stdout, o.stderr)),
      duration_ms,
    }),
    Err(e) if e.code == ErrorCode::Timeout => Ok(TaskRunResult {
      artifacts,
      artifacts_warning,
      result: None,
      mem_peak,
      exit_code: None,
      timed_out: true,
      output: e.message,
      duration_ms,
    }),
    Err(e) => Err(e),
  }
}

async fn run_sso(
  docker: &Docker,
  job: &TaskRunJob,
  ctx: &Ctx,
  shutdown: &CancellationToken,
) -> Result<TaskRunResult, ApiError> {
  let TaskHow::Script {
    image,
    local_image: false,
    runtime,
    code,
    deps,
    mirrors,
    env,
  } = &job.how
  else {
    return Err(ApiError::invalid("代登录参数只能用于脚本"));
  };
  let active = SSO_ACTIVE.clone().read_owned().await;
  let dir = Path::new(SSO_ROOT).join(&job.name);
  fs::create_dir_all(&dir).map_err(io_err(&dir))?;
  let deps_dir = dir.join("deps");
  let with_deps = has_effective_deps(deps);
  let installing = || {
    ApiError::new(ErrorCode::Conflict, "代登录依赖正在安装，稍后重试")
  };
  let lock_path = dir.join("run.lock");
  let lock = OpenOptions::new()
    .create(true)
    .truncate(false)
    .write(true)
    .open(&lock_path)
    .map_err(io_err(&lock_path))?;
  loop {
    match lock.try_lock() {
      Ok(()) => break,
      Err(std::fs::TryLockError::WouldBlock) if job.wait_for_deps => {
        tokio::select! {
          _ = ctx.cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "代登录已取消")),
          _ = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
      }
      Err(std::fs::TryLockError::WouldBlock) => {
        return Err(if with_deps {
          installing()
        } else {
          ApiError::new(
            ErrorCode::Conflict,
            "上次代登录正在清理，请重试",
          )
        });
      }
      Err(std::fs::TryLockError::Error(e)) => {
        return Err(io_err(&lock_path)(e));
      }
    }
  }
  let name = sso_runner_name(*runtime, image);
  let mount = format!("{SSO_MOUNT}/{}", job.name);
  let runner =
    ensure_sso_runner(docker, &name, image, &job.pull, ctx).await?;
  let image_id = if with_deps {
    docker
      .cmd()
      .args(["inspect", "--format", "{{.Image}}", &runner])
      .timeout(QUICK)
      .run(ctx)
      .await?
      .check("检查代登录镜像")?
      .stdout
      .trim()
      .to_string()
  } else {
    clear_deps(&deps_dir)?;
    String::new()
  };
  let needs_deps = needs_install(
    fs::read_to_string(deps_dir.join(".wharf-hash"))
      .ok()
      .as_deref(),
    image,
    &image_id,
    deps,
  );
  if needs_deps && !job.wait_for_deps {
    let (docker, deps, mirrors, bg_ctx, hash, runtime) = (
      docker.clone(),
      deps.clone(),
      mirrors.clone(),
      Ctx {
        // 脱离本次提前返回的请求取消信号，但随 agent 优雅退出一起取消。
        cancel: shutdown.child_token(),
        progress: None,
      },
      deps_hash(image, &image_id, deps),
      *runtime,
    );
    tokio::spawn(async move {
      let (_active, _lock) = (active, lock);
      if let Err(error) = install_sso_deps(
        &docker, &runner, &dir, &mount, runtime, &hash, &deps,
        &mirrors, &bg_ctx,
      )
      .await
      {
        tracing::warn!(
          code = ?error.code,
          detail = %error.message,
          "后台安装代登录依赖失败"
        );
      }
    });
    return Err(installing());
  }
  if needs_deps {
    install_sso_deps(
      docker,
      &runner,
      &dir,
      &mount,
      *runtime,
      &deps_hash(image, &image_id, deps),
      deps,
      mirrors,
      ctx,
    )
    .await?;
  }
  let started = Instant::now();
  let (file, entry) = script_command(*runtime);
  let node_deps = *runtime == ScriptRuntime::Node && with_deps;
  let work = work_dir(&dir, "run")?;
  let script_dir = if node_deps { &deps_dir } else { &dir };
  let script = script_dir.join(file);
  if fs::read(&script).ok().as_deref() != Some(code.as_bytes()) {
    let next = work.0.join(file);
    write_private(&next, code.as_bytes())?;
    fs::rename(&next, &script).map_err(io_err(&script))?;
  }
  let work_name = work.0.file_name().unwrap().to_string_lossy();
  let mut vars = env.clone();
  vars.insert(
    "WHARF_OUT".into(),
    format!("{mount}/{work_name}/result.json"),
  );
  if *runtime == ScriptRuntime::Python && with_deps {
    vars.insert("PYTHONPATH".into(), format!("{mount}/deps"));
  }
  let env_file = work.0.join("env");
  write_env(&env_file, &vars)?;
  let timeout = Duration::from_secs(job.timeout_secs.min(60));
  let script_path = if node_deps {
    format!("deps/{file}")
  } else {
    file.into()
  };
  let marker = timeout_marker()?;
  let pgid_host = work.0.join("pgid");
  let pgid_container = format!("{mount}/{work_name}/pgid");
  let args = sso_exec_args(
    &runner,
    &env_file,
    &mount,
    timeout,
    &marker,
    Some(&pgid_container),
    [entry, &script_path],
  );
  let output = sso_exec(
    docker, args, &runner, timeout, &marker, &pgid_host, ctx,
  )
  .await;
  let hidden: Vec<String> = env
    .values()
    .filter(|value| !value.is_empty())
    .cloned()
    .collect();
  let duration_ms = started.elapsed().as_millis() as u64;
  match output {
    Ok((o, timed_out)) => Ok(TaskRunResult {
      artifacts: Vec::new(),
      artifacts_warning: None,
      result: (!timed_out).then(|| read_result(&work.0)).flatten(),
      mem_peak: None,
      exit_code: o.code,
      timed_out,
      output: tail(&mask_values(
        &format!("{}{}", o.stdout, o.stderr),
        &hidden,
      )),
      duration_ms,
    }),
    Err(e) if e.code == ErrorCode::Timeout => Ok(TaskRunResult {
      artifacts: Vec::new(),
      artifacts_warning: None,
      result: None,
      mem_peak: None,
      exit_code: None,
      timed_out: true,
      output: e.message,
      duration_ms,
    }),
    Err(e) => Err(e),
  }
}

async fn ensure_sso_runner(
  docker: &Docker,
  name: &str,
  image: &str,
  pull: &wharf_api_types::agent::PullPolicy,
  ctx: &Ctx,
) -> Result<String, ApiError> {
  let _start = tokio::select! {
    guard = SSO_START.lock() => guard,
    _ = ctx.cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "代登录已取消")),
  };
  let existing = docker
    .cmd()
    .args([
      "ps",
      "-aq",
      "--no-trunc",
      "--filter",
      &format!("name=^/{name}$"),
      "--filter",
      &format!("label={SSO_LABEL}"),
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("查找代登录容器")?;
  let id = existing.stdout.trim();
  if !id.is_empty() {
    let state = docker
      .cmd()
      .args(["inspect", "--format", "{{.State.Running}}", id])
      .timeout(QUICK)
      .run(ctx)
      .await?
      .check("检查代登录容器")?;
    if state.stdout.trim() != "true" {
      docker
        .cmd()
        .args(["start", id])
        .timeout(QUICK)
        .run(ctx)
        .await?
        .check("启动代登录容器")?;
    }
    return Ok(id.into());
  }
  if !docker.image_exists(image, ctx).await {
    docker.pull(image, pull, ctx, &mut Vec::new()).await?;
  }
  let out = docker
    .cmd()
    .args([
      "run",
      "-di",
      "--init",
      "--name",
      name,
      "--label",
      SSO_LABEL,
      "--network",
      "host",
      "--restart",
      "unless-stopped",
      "-v",
      &format!("{SSO_ROOT}:{SSO_MOUNT}"),
      "--entrypoint",
      "sh",
      image,
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("创建代登录容器")?;
  Ok(out.stdout.trim().into())
}

fn timeout_marker() -> Result<String, ApiError> {
  let mut bytes = [0; 8];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(format!("__WHARF_TO_{}__", hex::encode(bytes)))
}

fn wrap_exec_timeout(
  seconds: u64,
  marker: &str,
  pgid_file: Option<&str>,
) -> String {
  let inner_body = match pgid_file {
    Some(pgid) => format!(
      r#"printf '%s\n' "$$" > '{pgid}'
if command -v timeout >/dev/null 2>&1; then
  timeout -s KILL {seconds} sh -c 'marker=$1; pgid=$2; shift 2; printf "%s\n%s\n" "$$" "$PPID" >> "$pgid"; "$@"; rc=$?; printf "\n%s:DONE:%d\n" "$marker" "$rc" >&2; exit "$rc"' sh '{marker}' '{pgid}' "$@"
  rc=$?
  printf '\n%s:WRAP:%d\n' '{marker}' "$rc" >&2
  exit "$rc"
fi
exec "$@""#
    ),
    None => format!(
      r#"if command -v timeout >/dev/null 2>&1; then
  timeout -s KILL {seconds} sh -c 'marker=$1; shift; "$@"; rc=$?; printf "\n%s:DONE:%d\n" "$marker" "$rc" >&2; exit "$rc"' sh '{marker}' "$@"
  rc=$?
  printf '\n%s:WRAP:%d\n' '{marker}' "$rc" >&2
  exit "$rc"
fi
exec "$@""#
    ),
  };
  if pgid_file.is_some() {
    // 子进程再调 setsid（不加 exec），保证 getpgrp() != getpid()，util-linux 和 BusyBox 都会原地新建会话并等待退出。
    format!(
      r#"if command -v setsid >/dev/null 2>&1; then
  setsid sh -c '{inner}' sh "$@"
  exit $?
fi
{inner_body}"#,
      inner = inner_body.replace('\'', r#"'\''"#),
    )
  } else {
    inner_body
  }
}

#[derive(Default)]
struct TimeoutSentinel {
  done: Option<i32>,
  wrapped: Option<i32>,
}

impl TimeoutSentinel {
  fn observe(&mut self, marker: &str, line: &str) {
    let Some(line) = line.strip_prefix(marker) else {
      return;
    };
    if let Some(value) = line.strip_prefix(":DONE:") {
      self.done = value.parse().ok();
    }
    if let Some(value) = line.strip_prefix(":WRAP:") {
      self.wrapped = value.parse().ok();
    }
  }

  fn classify(
    &self,
    mut out: Output,
    marker: &str,
  ) -> (Output, bool) {
    let timed_out =
      self.done.is_none() && matches!(self.wrapped, Some(124 | 137));
    out.code = if timed_out {
      None
    } else {
      self.done.or(self.wrapped).or(out.code)
    };
    out.success = !timed_out && out.success;
    out.stderr = out
      .stderr
      .lines()
      .filter(|line| !line.starts_with(marker))
      .collect::<Vec<_>>()
      .join("\n");
    (out, timed_out)
  }
}

pub(crate) async fn run_wrapped(
  cmd: Cmd,
  marker: &str,
  ctx: &Ctx,
) -> Result<(Output, bool), ApiError> {
  let seen = Arc::new(Mutex::new(TimeoutSentinel::default()));
  let progress = {
    let seen = seen.clone();
    let marker = marker.to_string();
    Arc::new(move |line: String| {
      seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .observe(&marker, &line)
    })
  };
  let capture = Ctx {
    cancel: ctx.cancel.clone(),
    progress: Some(progress),
  };
  let output = cmd.stream(false).run(&capture).await?;
  let parsed = seen
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .classify(output, marker);
  Ok(parsed)
}

fn sso_exec_args(
  runner: &str,
  env_file: &Path,
  mount: &str,
  timeout: Duration,
  marker: &str,
  pgid_file: Option<&str>,
  command: impl IntoIterator<Item = impl Into<String>>,
) -> Vec<String> {
  [
    "exec",
    "--env-file",
    &env_file.to_string_lossy(),
    "-w",
    mount,
    runner,
    "sh",
    "-c",
    &wrap_exec_timeout(timeout.as_secs(), marker, pgid_file),
    "sh",
  ]
  .into_iter()
  .map(str::to_string)
  .chain(command.into_iter().map(Into::into))
  .collect()
}

fn read_pgids(path: &Path) -> Vec<u32> {
  let Ok(raw) = fs::read_to_string(path) else {
    return Vec::new();
  };
  let mut ids = Vec::new();
  for line in raw.lines() {
    if let Ok(pid) = line.trim().parse::<u32>()
      && pid > 1
      && !ids.contains(&pid)
    {
      ids.push(pid);
    }
  }
  ids
}

async fn kill_sso_pgids(
  docker: &Docker,
  runner: &str,
  pgid_path: &Path,
) -> bool {
  let pids = read_pgids(pgid_path);
  if pids.is_empty() {
    return false;
  }
  let script = r#"for p in "$@"; do
  kill -TERM -"$p" 2>/dev/null || true
  kill -TERM "$p" 2>/dev/null || true
done
alive=0
for p in "$@"; do
  if kill -0 -"$p" 2>/dev/null || kill -0 "$p" 2>/dev/null; then
    alive=1
  fi
done
if [ "$alive" -eq 1 ]; then
  sleep 1
  for p in "$@"; do
    kill -KILL -"$p" 2>/dev/null || true
    kill -KILL "$p" 2>/dev/null || true
  done
fi
for p in "$@"; do
  if kill -0 -"$p" 2>/dev/null || kill -0 "$p" 2>/dev/null; then
    exit 1
  fi
done
exit 0"#;
  let mut args: Vec<String> = vec![
    "exec".into(),
    runner.into(),
    "sh".into(),
    "-c".into(),
    script.into(),
    "sh".into(),
  ];
  args.extend(pids.into_iter().map(|p| p.to_string()));
  docker
    .cmd()
    .args(args)
    .timeout(QUICK)
    .run(&Ctx::detached())
    .await
    .is_ok_and(|o| o.success)
}

// 优先按本次执行记录的进程组精准回收，避免误杀同一 runner 里的其他并发任务；
// 仅在精准回收失败且本任务是 runner 上唯一活跃执行时才兜底 docker restart。
async fn sso_exec(
  docker: &Docker,
  args: Vec<String>,
  runner: &str,
  timeout: Duration,
  marker: &str,
  pgid_path: &Path,
  ctx: &Ctx,
) -> Result<(Output, bool), ApiError> {
  if ctx.cancel.is_cancelled() {
    return Err(ApiError::new(ErrorCode::Cancelled, "代登录已取消"));
  }
  let guard = RunnerGuard::enter(runner);
  let cmd = docker
    .cmd()
    .args(args)
    .timeout(timeout + Duration::from_secs(2));
  let out = run_wrapped(cmd, marker, ctx).await;
  if !out.as_ref().is_ok_and(|(_, timed_out)| !timed_out) {
    let killed = kill_sso_pgids(docker, runner, pgid_path).await;
    if !killed {
      if guard.is_sole_inflight() {
        docker
          .cmd()
          .args(["restart", "-t", "0", runner])
          .timeout(QUICK)
          .run(&Ctx::detached())
          .await?
          .check("回收代登录进程")?;
      } else {
        tracing::warn!(
          runner,
          "代登录 runner 上仍有其他并发任务，跳过 docker restart 兜底"
        );
      }
    }
  }
  out
}

fn compact_deps_error(raw: &str) -> String {
  const MAX_SUMMARY_BYTES: usize = 1000;
  let trimmed = tail(raw);
  let trimmed = trimmed.trim();
  if trimmed.len() <= MAX_SUMMARY_BYTES {
    return trimmed.to_string();
  }
  let mut start = trimmed.len() - MAX_SUMMARY_BYTES;
  while !trimmed.is_char_boundary(start) {
    start += 1;
  }
  format!("…{}", &trimmed[start..])
}

fn write_deps_error(dir: &Path, msg: &str) {
  let path = dir.join(".wharf-deps-error");
  if let Ok(mut f) = OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(true)
    .mode(0o600)
    .open(&path)
  {
    let _ = f.write_all(msg.as_bytes());
  }
}

#[allow(clippy::too_many_arguments)]
async fn install_sso_deps(
  docker: &Docker,
  runner: &str,
  dir: &Path,
  mount: &str,
  runtime: ScriptRuntime,
  hash: &str,
  deps: &str,
  mirrors: &BTreeMap<String, String>,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  let deps_dir = dir.join("deps");
  let mut staged = StageDir::create(dir, "deps.new")?;
  let stage_name = staged
    .path()
    .file_name()
    .unwrap()
    .to_string_lossy()
    .to_string();
  let work = work_dir(dir, "run")?;
  let work_name =
    work.0.file_name().unwrap().to_string_lossy().to_string();
  let env_file = work.0.join("env");
  let source = match runtime {
    ScriptRuntime::Python => "PIP_INDEX_URL",
    ScriptRuntime::Node => "NPM_CONFIG_REGISTRY",
    ScriptRuntime::Shell => {
      return Err(ApiError::invalid("shell 脚本不支持依赖清单"));
    }
  };
  let vars = mirrors
    .get(source)
    .map(|value| (source.to_string(), value.clone()))
    .into_iter()
    .collect();
  write_env(&env_file, &vars)?;
  let hidden: Vec<String> = mirrors
    .values()
    .filter(|value| !value.is_empty())
    .cloned()
    .collect();
  let target = format!("{mount}/{stage_name}");
  let requirements;
  let command = match runtime {
    ScriptRuntime::Python => {
      let file = "requirements.txt";
      write_private(&work.0.join(file), deps.as_bytes())?;
      requirements = format!("{mount}/{work_name}/{file}");
      vec![
        "pip",
        "install",
        "--no-cache-dir",
        "--target",
        &target,
        "-r",
        &requirements,
      ]
    }
    ScriptRuntime::Node => {
      let mut args = vec![
        "npm",
        "install",
        "--prefix",
        &target,
        "--no-audit",
        "--no-fund",
        "--",
      ];
      args.extend(node_packages(deps));
      args
    }
    ScriptRuntime::Shell => unreachable!(),
  };
  let marker = timeout_marker()?;
  let pgid_host = work.0.join("pgid");
  let pgid_container = format!("{mount}/{work_name}/pgid");
  let args = sso_exec_args(
    runner,
    &env_file,
    mount,
    DEPS_TIMEOUT,
    &marker,
    Some(&pgid_container),
    command,
  );
  let (out, timed_out) = match sso_exec(
    docker,
    args,
    runner,
    DEPS_TIMEOUT,
    &marker,
    &pgid_host,
    ctx,
  )
  .await
  {
    Ok(v) => v,
    Err(e) => {
      write_deps_error(dir, &mask_values(&e.message, &hidden));
      return Err(e);
    }
  };
  if timed_out {
    let msg = "安装代登录依赖超时";
    write_deps_error(dir, msg);
    return Err(ApiError::new(ErrorCode::Timeout, msg));
  }
  if !out.success {
    let detail = compact_deps_error(&mask_values(
      &format!("{}{}", out.stdout, out.stderr),
      &hidden,
    ));
    let msg = if detail.is_empty() {
      "安装代登录依赖失败".to_string()
    } else {
      format!("安装代登录依赖失败：{detail}")
    };
    write_deps_error(dir, &msg);
    return Err(ApiError::new(ErrorCode::AgentFailed, msg));
  }
  write_private(&staged.path().join(".wharf-hash"), hash.as_bytes())?;
  replace_deps_dir(dir, &mut staged, &deps_dir)?;
  let _ = fs::remove_file(dir.join(".wharf-deps-error"));
  Ok(())
}

pub async fn cleanup_sso(
  docker: &Docker,
  domains: &[String],
  runners: &[String],
  ctx: &Ctx,
) -> Result<(), ApiError> {
  // 正在登录或安装依赖时等下一轮，避免删正在使用的容器或目录。
  let Ok(_idle) = SSO_ACTIVE.try_write() else {
    return Ok(());
  };
  let out = docker
    .cmd()
    .args([
      "ps",
      "-a",
      "--filter",
      &format!("label={SSO_LABEL}"),
      "--format",
      "{{.Names}}",
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("列出代登录容器")?;
  for name in out.stdout.lines() {
    if !runners.iter().any(|runner| runner == name) {
      docker
        .cmd()
        .args(["rm", "-f", name])
        .timeout(QUICK)
        .run(ctx)
        .await?
        .check("删除闲置代登录容器")?;
    }
  }
  let root = Path::new(SSO_ROOT);
  if !root.exists() {
    return Ok(());
  }
  for entry in fs::read_dir(root).map_err(io_err(root))? {
    let entry = entry.map_err(io_err(root))?;
    let name = entry.file_name();
    let name = name.to_string_lossy();
    if name.len() != 32
      || !name.bytes().all(|c| c.is_ascii_hexdigit())
      || !entry.file_type().map_err(io_err(root))?.is_dir()
    {
      continue;
    }
    let dir = entry.path();
    if !domains.iter().any(|domain| domain == &name) {
      fs::remove_dir_all(&dir).map_err(io_err(&dir))?;
    } else {
      for work in fs::read_dir(&dir).map_err(io_err(&dir))? {
        let work = work.map_err(io_err(&dir))?;
        let name = work.file_name();
        if name.to_string_lossy().starts_with("run-")
          && work.file_type().map_err(io_err(&dir))?.is_dir()
        {
          fs::remove_dir_all(work.path()).map_err(io_err(&dir))?;
        }
      }
    }
  }
  Ok(())
}

fn container_env(
  cmd: crate::exec::Cmd,
  data_dir: &Path,
  name: &str,
  env: &BTreeMap<String, String>,
) -> Result<(crate::exec::Cmd, Option<WorkDir>), ApiError> {
  if env.is_empty() {
    return Ok((cmd, None));
  }
  let root = data_dir.join("tasks");
  fs::create_dir_all(&root).map_err(io_err(&root))?;
  let work = work_dir(&root, name)?;
  let file = work.0.join("env");
  write_env(&file, env)?;
  Ok((
    cmd.args(["--env-file", &file.to_string_lossy()]),
    Some(work),
  ))
}

fn write_env(
  path: &Path,
  vars: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
  let mut text = String::new();
  for (k, v) in vars {
    if k.is_empty() || k.contains(['=', '\n', '\r', '\0']) {
      return Err(ApiError::invalid("环境变量名无效"));
    }
    if v.contains(['\n', '\r', '\0']) {
      return Err(ApiError::invalid(format!(
        "环境变量 {k} 不能包含换行或空字符"
      )));
    }
    text.push_str(&format!("{k}={v}\n"));
  }
  write_private(path, text.as_bytes())
}

fn read_result(out: &Path) -> Option<String> {
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(out.join("result.json"))
    .ok()?;
  if !file.metadata().ok()?.is_file() {
    return None;
  }
  let mut bytes = Vec::new();
  file.take(MAX_RESULT + 1).read_to_end(&mut bytes).ok()?;
  if bytes.len() as u64 > MAX_RESULT {
    return None;
  }
  String::from_utf8(bytes).ok()
}

fn clear_deps(path: &Path) -> Result<(), ApiError> {
  match fs::remove_dir_all(path) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(io_err(path)(e)),
  }
}

fn has_effective_deps(deps: &str) -> bool {
  deps
    .lines()
    .map(str::trim)
    .any(|l| !l.is_empty() && !l.starts_with('#'))
}

fn deps_hash(image: &str, image_id: &str, deps: &str) -> String {
  let key = if image_id.is_empty() { image } else { image_id };
  hex::encode(Sha256::digest(format!("{image}\n{key}\n{deps}")))
}

fn needs_install(
  hash: Option<&str>,
  image: &str,
  image_id: &str,
  deps: &str,
) -> bool {
  has_effective_deps(deps)
    && hash != Some(deps_hash(image, image_id, deps).as_str())
}

fn node_packages(deps: &str) -> Vec<&str> {
  deps
    .lines()
    .map(str::trim)
    .filter(|s| !s.is_empty() && !s.starts_with('#'))
    .collect()
}

async fn sample_memory(
  docker: &Docker,
  name: &str,
  ctx: &Ctx,
  peak: &mut Option<u64>,
) {
  let mut interval = tokio::time::interval(Duration::from_secs(2));
  interval.tick().await;
  loop {
    tokio::select! {
      _ = ctx.cancel.cancelled() => return,
      _ = interval.tick() => {},
    }
    if let Ok(out) = docker
      .cmd()
      .args([
        "stats",
        "--no-stream",
        "--format",
        "{{.MemUsage}}",
        name,
      ])
      .timeout(QUICK)
      .run(ctx)
      .await
      && out.success
      && !out.stdout.trim().is_empty()
    {
      let bytes = crate::metrics::first_size(&out.stdout);
      *peak = Some(peak.unwrap_or(0).max(bytes));
    }
  }
}

/// compose 项目里在运行的容器；`service` 不填时必须只有一个。
async fn find_container(
  docker: &Docker,
  project: &str,
  service: Option<&str>,
  ctx: &Ctx,
) -> Result<String, ApiError> {
  let mut cmd = docker.cmd().args([
    "ps",
    "-q",
    "--filter",
    &format!("label=com.docker.compose.project={project}"),
  ]);
  if let Some(s) = service {
    cmd = cmd.args([
      "--filter",
      &format!("label=com.docker.compose.service={s}"),
    ]);
  }
  let out = cmd.timeout(QUICK).run(ctx).await?.check("查找容器")?;
  let ids: Vec<&str> = out.stdout.split_whitespace().collect();
  match ids.as_slice() {
    [id] => Ok(id.to_string()),
    [] => Err(ApiError::new(
      ErrorCode::NotFound,
      format!("服务 {project} 没有在运行的容器"),
    )),
    _ => Err(
      ApiError::invalid(format!("服务 {project} 有多个容器"))
        .with_hint("在任务里指定 compose 服务名（container）"),
    ),
  }
}

/// 最后 [OUTPUT_TAIL] 字节，从完整的字符开始。
fn tail(s: &str) -> String {
  if s.len() <= OUTPUT_TAIL {
    return s.to_string();
  }
  let mut start = s.len() - OUTPUT_TAIL;
  while !s.is_char_boundary(start) {
    start += 1;
  }
  format!("…{}", &s[start..])
}

fn work_dir(root: &Path, prefix: &str) -> Result<WorkDir, ApiError> {
  let mut random = [0u8; 12];
  getrandom::fill(&mut random)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  let dir = root.join(format!("{prefix}-{}", hex::encode(random)));
  DirBuilder::new()
    .mode(0o700)
    .create(&dir)
    .map_err(io_err(&dir))?;
  Ok(WorkDir(dir))
}

struct WorkDir(PathBuf);

impl Drop for WorkDir {
  fn drop(&mut self) {
    if fs::remove_dir_all(&self.0).is_err() {
      tracing::warn!("清理脚本工作目录失败");
    }
  }
}

fn cleanup_stale_deps_in(parent: &Path) {
  let Ok(entries) = fs::read_dir(parent) else {
    return;
  };
  for entry in entries.flatten() {
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
      continue;
    };
    if name.starts_with("deps.new.") || name.starts_with("deps.old.")
    {
      let _ = fs::remove_dir_all(entry.path());
    }
  }
}

/// 启动时清掉上次进程被杀后留下的脚本文件和未完成的依赖 staging 目录。
pub fn cleanup(data_dir: &Path) -> std::io::Result<()> {
  for dir in ["tasks", "sso-scripts"] {
    if let Err(e) = fs::remove_dir_all(data_dir.join(dir))
      && e.kind() != std::io::ErrorKind::NotFound
    {
      return Err(e);
    }
  }
  if let Ok(entries) = fs::read_dir(SSO_ROOT) {
    for entry in entries.flatten() {
      cleanup_stale_deps_in(&entry.path());
    }
  }
  if let Ok(entries) = fs::read_dir("/srv") {
    for entry in entries.flatten() {
      if entry
        .file_name()
        .to_str()
        .is_some_and(|n| n.starts_with(TASK_DATA_PREFIX))
      {
        cleanup_stale_deps_in(&entry.path());
      }
    }
  }
  Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), ApiError> {
  OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(path)
    .and_then(|mut f| f.write_all(data))
    .map_err(io_err(path))
}

fn script_command(
  runtime: ScriptRuntime,
) -> (&'static str, &'static str) {
  match runtime {
    ScriptRuntime::Python => ("main.py", "python"),
    ScriptRuntime::Node => ("main.js", "node"),
    ScriptRuntime::Shell => ("main.sh", "sh"),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cache_tracks_image_id_and_prunes_only_deps() {
    let hash = deps_hash("python:3", "sha256:aaa", "orjson");
    assert!(needs_install(
      Some(&hash),
      "python:3",
      "sha256:bbb",
      "orjson"
    ));
    assert!(!has_effective_deps("# comment\n  "));
    let temp = tempfile::tempdir().unwrap();
    let deps = temp.path().join("deps");
    let data = temp.path().join("data");
    fs::create_dir(&deps).unwrap();
    fs::write(&data, "keep").unwrap();
    clear_deps(&deps).unwrap();
    assert!(!deps.exists() && data.exists());
  }

  #[test]
  fn sso_credentials_only_go_in_env_file() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("env");
    let value = "fixture-value";
    write_env(
      &env_file,
      &BTreeMap::from([("WHARF_PASSWORD".into(), value.into())]),
    )
    .unwrap();
    let args = sso_exec_args(
      "runner",
      &env_file,
      "/work",
      Duration::from_secs(30),
      "fixture-marker",
      Some("/work/run-1/pgid"),
      ["python", "main.py"],
    );
    assert_eq!(
      &args[..3],
      ["exec", "--env-file", env_file.to_str().unwrap()]
    );
    assert!(args.iter().all(|arg| !arg.contains(value)));
  }

  #[test]
  fn exec_and_sso_distinguish_timeout_from_oom_and_exit_124() {
    let marker = "__WHARF_TO_fixture__";
    let classify = |done: Option<i32>, wrapped, raw| {
      let mut seen = TimeoutSentinel::default();
      if let Some(done) = done {
        seen.observe(marker, &format!("{marker}:DONE:{done}"));
      }
      if wrapped {
        seen.observe(marker, &format!("{marker}:WRAP:{raw}"));
      }
      let (out, timed_out) = seen.classify(
        Output {
          success: false,
          code: Some(raw),
          stdout: String::new(),
          stderr: format!("log\n{marker}:WRAP:{raw}\n"),
        },
        marker,
      );
      assert!(!out.stderr.contains(marker));
      (timed_out, out.code)
    };
    assert_eq!(classify(None, true, 137), (true, None));
    assert_eq!(classify(None, true, 124), (true, None));
    for code in [1, 125, 126, 127] {
      assert_eq!(classify(None, true, code), (false, Some(code)));
    }
    assert_eq!(classify(Some(137), true, 137), (false, Some(137)));
    assert_eq!(classify(Some(124), true, 124), (false, Some(124)));
    assert_eq!(classify(None, false, 137), (false, Some(137)));
  }

  #[test]
  fn unchanged_deps_skip_install() {
    let hash = deps_hash("python:3", "sha256:aaa", "example==1");
    assert!(!needs_install(
      Some(&hash),
      "python:3",
      "sha256:aaa",
      "example==1"
    ));
    assert!(needs_install(
      Some(&hash),
      "python:4",
      "sha256:aaa",
      "example==1"
    ));
    assert!(needs_install(
      Some(&hash),
      "python:3",
      "sha256:aaa",
      "example==2"
    ));
    assert!(!needs_install(None, "python:3", "sha256:aaa", "  "));
  }

  #[test]
  fn node_dependency_lines() {
    assert_eq!(
      node_packages("\n # 注释\n example@1 \n\n@scope/pkg@2\n"),
      vec!["example@1", "@scope/pkg@2"]
    );
  }

  #[test]
  fn script_commands() {
    assert_eq!(
      script_command(ScriptRuntime::Python),
      ("main.py", "python")
    );
    assert_eq!(
      script_command(ScriptRuntime::Node),
      ("main.js", "node")
    );
    assert_eq!(
      script_command(ScriptRuntime::Shell),
      ("main.sh", "sh")
    );
  }
}

#[tokio::test]
async fn container_env_file_is_private_and_removed() {
  use std::os::unix::fs::PermissionsExt;
  let data = tempfile::tempdir().unwrap();
  let env =
    BTreeMap::from([("DB_PASS".into(), "fixture-secret".into())]);
  let cmd = crate::exec::Cmd::new("sh").args([
    "-c",
    "printf '%s\n' \"$@\"",
    "sh",
  ]);
  let (cmd, work) =
    container_env(cmd, data.path(), "t1", &env).unwrap();
  let work = work.unwrap();
  let file = work.0.join("env");
  assert_eq!(
    fs::metadata(&file).unwrap().permissions().mode() & 0o777,
    0o600
  );
  assert_eq!(
    fs::read_to_string(&file).unwrap(),
    "DB_PASS=fixture-secret\n"
  );
  let output = cmd.run(&crate::exec::Ctx::detached()).await.unwrap();
  assert_eq!(
    output.stdout.lines().collect::<Vec<_>>(),
    ["--env-file", file.to_str().unwrap()]
  );
  drop(work);
  assert!(!file.exists());
}

#[test]
fn replace_deps_dir_preserves_old_on_failure_and_swaps_on_success() {
  let root = tempfile::tempdir().unwrap();
  let deps = root.path().join("deps");
  fs::create_dir(&deps).unwrap();
  fs::write(deps.join("old.txt"), "v1").unwrap();

  // 安装中途失败，StageDir 丢弃后旧依赖应保持完好且不遗留 deps.new.*
  {
    let staged = StageDir::create(root.path(), "deps.new").unwrap();
    fs::write(staged.path().join("partial.txt"), "broken").unwrap();
  }
  assert_eq!(fs::read_to_string(deps.join("old.txt")).unwrap(), "v1");
  assert!(fs::read_dir(root.path()).unwrap().flatten().all(|e| {
    !e.file_name().to_string_lossy().starts_with("deps.new.")
  }));

  // 安装成功后原子替换，旧目录与备份均被清理
  let mut staged = StageDir::create(root.path(), "deps.new").unwrap();
  fs::write(staged.path().join("new.txt"), "v2").unwrap();
  replace_deps_dir(root.path(), &mut staged, &deps).unwrap();
  drop(staged);
  assert_eq!(fs::read_to_string(deps.join("new.txt")).unwrap(), "v2");
  assert!(!deps.join("old.txt").exists());
  assert!(fs::read_dir(root.path()).unwrap().flatten().all(|e| {
    let name = e.file_name().to_string_lossy().to_string();
    !name.starts_with("deps.new.") && !name.starts_with("deps.old.")
  }));
}

#[tokio::test]
async fn sso_exec_does_not_restart_runner_while_peer_is_inflight() {
  let marker = "__WHARF_TO_peer__";
  let script = format!(
    r#"printf '%s\n' "$*" >> calls.log
if [ "$1" = "restart" ]; then
  echo restarted >> restart.log
  exit 0
fi
case "$*" in
  *"kill -TERM"*) exit 0 ;;
esac
printf '\n{marker}:WRAP:124\n' >&2
exit 124
"#
  );
  let (dir, docker) = crate::docker::fake_docker(&script);
  let runner = "test-runner-peer-isolation";
  let missing_pgid = dir.path().join("missing-pgid");
  let ctx = Ctx::detached();

  // 1) 同 runner 上仍有并发任务，精准回收不可用时也不应 docker restart
  let peer = RunnerGuard::enter(runner);
  let (_, timed_out) = sso_exec(
    &docker,
    vec!["exec".into(), runner.into(), "true".into()],
    runner,
    Duration::from_secs(5),
    marker,
    &missing_pgid,
    &ctx,
  )
  .await
  .unwrap();
  assert!(timed_out);
  assert!(!dir.path().join("restart.log").exists());
  drop(peer);

  // 2) 唯一活跃任务且有 pgid，精准回收成功后不触发 docker restart
  let pgid = dir.path().join("pgid");
  fs::write(&pgid, "99999\n").unwrap();
  let (_, timed_out) = sso_exec(
    &docker,
    vec!["exec".into(), runner.into(), "true".into()],
    runner,
    Duration::from_secs(5),
    marker,
    &pgid,
    &ctx,
  )
  .await
  .unwrap();
  assert!(timed_out);
  assert!(!dir.path().join("restart.log").exists());
  let calls =
    fs::read_to_string(dir.path().join("calls.log")).unwrap();
  assert!(calls.contains("kill -TERM"));

  // 3) 唯一活跃任务且精准回收失败（无 pgid），兜底 docker restart
  let (_, timed_out) = sso_exec(
    &docker,
    vec!["exec".into(), runner.into(), "true".into()],
    runner,
    Duration::from_secs(5),
    marker,
    &missing_pgid,
    &ctx,
  )
  .await
  .unwrap();
  assert!(timed_out);
  assert!(dir.path().join("restart.log").exists());
}

#[tokio::test]
async fn wrap_exec_timeout_records_pgid_and_preserves_exit_code() {
  let root = tempfile::tempdir().unwrap();
  let pgid = root.path().join("pgid");
  let pgid_str = pgid.to_string_lossy().to_string();
  let marker = "__WHARF_TO_wrap__";
  let script = wrap_exec_timeout(5, marker, Some(&pgid_str));
  let cmd = Cmd::new("sh")
    .args(["-c", &script, "sh", "sh", "-c", "printf hi"])
    .timeout(Duration::from_secs(5));
  let (out, timed_out) =
    run_wrapped(cmd, marker, &Ctx::detached()).await.unwrap();
  assert!(!timed_out);
  assert!(out.success);
  assert_eq!(out.stdout.trim(), "hi");
  let ids = read_pgids(&pgid);
  assert!(!ids.is_empty());
}

#[test]
fn script_deps_install_uses_deps_timeout_constant() {
  assert_eq!(DEPS_TIMEOUT, Duration::from_secs(600));
  let long = "依赖安装失败日志：".repeat(200);
  let summary = compact_deps_error(&long);
  assert!(summary.starts_with('…'));
  assert!(summary.len() <= 1010);
}
