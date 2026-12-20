//! 一个环境在每台机器只维护一个标签。运行时传镜像 ID，不会从仓库拉同名镜像。
use std::{fs, path::Path, time::Duration};

use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError, ErrorCode,
  task_runtime::{
    Image, Job, Spec, builtin, valid_image_id, validate_name,
  },
  view::ScriptRuntime,
};

use crate::{
  build::{self, BuildWorkDir},
  docker::{Docker, DockerAuthDir, io_err},
  exec::Ctx,
};

const SHORT: Duration = Duration::from_secs(20);

async fn inspect(
  docker: &Docker,
  tag: &str,
  owner: Option<&str>,
  ctx: &Ctx,
) -> Result<Option<(Image, String)>, ApiError> {
  let out = docker
    .cmd()
    .args([
      "image",
      "inspect",
      "--format",
      "{{.Id}}|{{.Size}}|{{json .Config.Labels}}",
      tag,
    ])
    .timeout(SHORT)
    .run(ctx)
    .await?;
  if !out.success
    && (out.stderr.contains("No such image")
      || out.stderr.contains("No such object"))
  {
    return Ok(None);
  }
  let out = out.check("读取运行环境镜像")?;
  let invalid =
    || ApiError::new(ErrorCode::AgentFailed, "无法识别运行环境镜像");
  let mut fields = out.stdout.trim().splitn(3, '|');
  let id = fields
    .next()
    .filter(|s| valid_image_id(s))
    .ok_or_else(invalid)?;
  let size = fields
    .next()
    .and_then(|s| s.parse().ok())
    .ok_or_else(invalid)?;
  let labels: serde_json::Value =
    serde_json::from_str(fields.next().ok_or_else(invalid)?)
      .map_err(|_| invalid())?;
  if let Some(name) = owner
    && labels["wharf.runtime"].as_str() != Some(name)
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "同名镜像不属于该运行环境",
    ));
  }
  Ok(Some((
    Image {
      id: id.into(),
      size,
      cached: false,
    },
    labels["wharf.revision"].as_str().unwrap_or_default().into(),
  )))
}

fn dockerfile(spec: &Spec, dir: &Path) -> Result<String, ApiError> {
  let mut file = format!("FROM {}\n", spec.base);
  if !spec.apt.is_empty() {
    let packages = spec.apt.join(" ");
    file.push_str(&format!("RUN if command -v apk >/dev/null; then apk add --no-cache {packages}; else apt-get update && apt-get install -y --no-install-recommends {packages} && rm -rf /var/lib/apt/lists/*; fi\n"));
  }
  if !spec.deps.trim().is_empty() {
    let (manifest, contents, install) = match spec.lang {
      ScriptRuntime::Python => (
        "requirements.txt",
        spec.deps.clone(),
        "RUN --mount=type=secret,id=PIP_INDEX_URL if [ -s /run/secrets/PIP_INDEX_URL ]; then export PIP_INDEX_URL=\"$(cat /run/secrets/PIP_INDEX_URL)\"; fi; python -m pip install --no-cache-dir -r requirements.txt",
      ),
      ScriptRuntime::Node => {
        let deps: serde_json::Value =
          serde_json::from_str(&spec.deps)
            .map_err(|_| ApiError::invalid("Node 依赖格式错误"))?;
        (
          "package.json",
          serde_json::json!({"private":true,"dependencies":deps})
            .to_string(),
          "RUN --mount=type=secret,id=NPM_CONFIG_REGISTRY if [ -s /run/secrets/NPM_CONFIG_REGISTRY ]; then export NPM_CONFIG_REGISTRY=\"$(cat /run/secrets/NPM_CONFIG_REGISTRY)\"; fi; npm install --no-audit --no-fund && ln -s /opt/wharf-runtime/node_modules /node_modules",
        )
      }
      ScriptRuntime::Shell => {
        return Err(ApiError::invalid("Shell 仅支持系统包"));
      }
    };
    let path = dir.join(manifest);
    fs::write(&path, contents).map_err(io_err(&path))?;
    file.push_str(&format!(
      "WORKDIR /opt/wharf-runtime\nCOPY {manifest} ./\n{install}\n"
    ));
  }
  Ok(file)
}

pub async fn run(
  docker: &Docker,
  job: &Job,
  ctx: &Ctx,
) -> Result<Option<Image>, ApiError> {
  let (Job::Prepare { name, .. } | Job::Remove { name }) = job;
  validate_name(name)?;
  let tag = format!("wharf-runtime/{name}:local");
  let built_in = builtin(name);
  let Job::Prepare {
    spec,
    pull,
    force,
    mirrors,
    ..
  } = job
  else {
    if built_in.is_some() {
      return Err(ApiError::invalid("不能删除内置运行环境"));
    }
    if inspect(docker, &tag, Some(name), ctx).await?.is_some() {
      docker
        .cmd()
        .args(["image", "rm", &tag])
        .timeout(SHORT)
        .run(ctx)
        .await?
        .check("删除运行环境镜像")?;
    }
    return Ok(None);
  };
  spec.validate()?;
  let revision = hex::encode(Sha256::digest(
    serde_json::to_vec(spec)
      .map_err(|_| ApiError::invalid("运行环境配置无效"))?,
  ));
  if let Some(default) = &built_in {
    if spec != default {
      return Err(ApiError::invalid("内置运行环境不能修改"));
    }
  } else if let Some((mut image, rev)) =
    inspect(docker, &tag, Some(name), ctx).await?
    && !force
    && rev == revision
  {
    image.cached = true;
    return Ok(Some(image));
  }

  let mut warnings = vec![];
  docker.pull(&spec.base, pull, ctx, &mut warnings).await?;
  if *force && !warnings.is_empty() {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      "未能更新基础镜像",
    ));
  }
  if built_in.is_some() {
    return inspect(docker, &spec.base, None, ctx)
      .await?
      .map(|(image, _)| Some(image))
      .ok_or_else(|| {
        ApiError::new(ErrorCode::AgentFailed, "基础镜像不存在")
      });
  }
  let work = BuildWorkDir::create(&docker.data_dir, "runtime")?;
  let file = dockerfile(spec, work.path())?;
  let path = work.path().join("Dockerfile");
  fs::write(&path, file).map_err(io_err(&path))?;
  let auth = DockerAuthDir::create(&docker.data_dir, pull, None)?;
  let mut cmd = docker
    .cmd()
    .args([
      "build",
      "--pull=false",
      "-t",
      &tag,
      "--label",
      &format!("wharf.runtime={name}"),
      "--label",
      &format!("wharf.revision={revision}"),
    ])
    .env("DOCKER_BUILDKIT", "1");
  if let Some(auth) = &auth {
    cmd = cmd
      .env("DOCKER_CONFIG", auth.path().to_string_lossy().as_ref());
  }
  if *force {
    cmd = cmd.arg("--no-cache");
  }
  for key in ["PIP_INDEX_URL", "NPM_CONFIG_REGISTRY"] {
    if let Some(v) = mirrors.get(key) {
      cmd = cmd
        .env(key, v)
        .args(["--secret", &format!("id={key},env={key}")]);
    }
  }
  if let Some(proxy) =
    pull.git_proxy.as_deref().filter(|p| !p.is_empty())
  {
    if proxy.contains("://127.0.0.1:") {
      cmd =
        cmd.args(["--add-host", "host.docker.internal:host-gateway"]);
    }
    let proxy =
      proxy.replace("://127.0.0.1:", "://host.docker.internal:");
    let bypass = build::no_proxy(pull, mirrors.values());
    for key in
      ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
    {
      cmd = cmd.env_arg("--build-arg", key, &proxy);
    }
    for key in ["NO_PROXY", "no_proxy"] {
      cmd = cmd.env_arg("--build-arg", key, &bypass);
    }
  }
  let out = cmd
    .arg(work.path().to_string_lossy())
    .timeout(Duration::from_secs(900))
    .run(ctx)
    .await?;
  if !out.success {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      "构建运行环境失败，请检查基础镜像、依赖版本和系统包",
    ));
  }
  inspect(docker, &tag, Some(name), ctx)
    .await?
    .filter(|(_, rev)| rev == &revision)
    .map(|(image, _)| Some(image))
    .ok_or_else(|| {
      ApiError::new(ErrorCode::AgentFailed, "运行环境镜像未生成")
    })
}
