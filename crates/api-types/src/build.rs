//! 没有 Dockerfile 时按模板生成。agent 构建时用，CLI 部署前预览也用同一份逻辑。
//!
//! 模板可以指定（`template`），不指定时按文件识别：
//! - Go：`go.mod`。编译成静态二进制放进 alpine，不在最终镜像里装包（国内 apk 慢）；
//! - Node：`package.json`。有 lock 用 `npm ci`，有 build 脚本就执行；
//! - Python：`requirements.txt` / `pyproject.toml` / `*.py`。启动命令按 Procfile、
//!   FastAPI / Flask / Django 猜，猜不出来要求 `--start`；
//! - 静态站：`index.html`，用 Caddy 提供文件。
//!
//! 启动命令可以是多行（相当于启动脚本），用 `sh -c` 执行。
//! 生成的 Dockerfile 用 `$PORT`，容器里设成服务的端口。

use crate::ApiError;

pub const GO_BASE: &str = "golang:1.25-alpine";
pub const GO_RUNTIME: &str = "alpine:3.22";
pub const PYTHON_BASE: &str = "python:3.13-slim";
pub const NODE_BASE: &str = "node:22-bookworm-slim";
pub const BUN_BASE: &str = "oven/bun:1-slim";
pub const UV_IMAGE: &str = "ghcr.io/astral-sh/uv:0.7";
pub const STATIC_BASE: &str = "caddy:2-alpine";

pub const MAX_BUILD_ARGS: usize = 64;
pub const MAX_BUILD_ARG_VALUE: usize = 4096;
pub const MAX_BUILD_SECRETS: usize = 32;

/// `build_args` 键名：合法 Dockerfile ARG 标识符，且避开宿主机/Docker 进程高危变量名。
pub fn is_valid_build_arg_key(key: &str) -> bool {
  let bytes = key.as_bytes();
  if bytes.is_empty()
    || bytes.len() > 128
    || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
    || !bytes
      .iter()
      .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
  {
    return false;
  }
  let upper = key.to_ascii_uppercase();
  !matches!(upper.as_str(), "PATH" | "HOME" | "TMPDIR")
    && !["DOCKER_", "BUILDX_", "WHARF_", "LD_", "DYLD_", "XDG_"]
      .iter()
      .any(|prefix| upper.starts_with(prefix))
}

/// 多阶段 Dockerfile 目标阶段名：首字符字母或数字，其余限 `[A-Za-z0-9._-]`。
pub fn is_valid_build_target(target: &str) -> bool {
  let bytes = target.as_bytes();
  !bytes.is_empty()
    && bytes.len() <= 128
    && bytes[0].is_ascii_alphanumeric()
    && bytes.iter().all(|&b| {
      b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    })
}

/// BuildKit `--secret id=<id>` 的 id：首字符字母或数字，其余限 `[A-Za-z0-9._-]`。
pub fn is_valid_build_secret_id(id: &str) -> bool {
  let bytes = id.as_bytes();
  !bytes.is_empty()
    && bytes.len() <= 64
    && bytes[0].is_ascii_alphanumeric()
    && bytes.iter().all(|&b| {
      b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    })
}

/// 规范化镜像仓库主机名（如 `index.docker.io` → `docker.io`，支持 `host:port`）。
pub fn normalize_registry_host(
  raw: &str,
) -> Result<String, ApiError> {
  let trimmed = raw
    .trim()
    .trim_start_matches("https://")
    .trim_start_matches("http://")
    .trim_end_matches('/');
  if trimmed.eq_ignore_ascii_case("index.docker.io/v1") {
    return Ok("docker.io".to_string());
  }
  if trimmed.is_empty()
    || trimmed.len() > 253
    || trimmed.bytes().any(|b| {
      b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(b, b'/' | b'@' | b'?' | b'#' | b'\\')
    })
  {
    return Err(ApiError::invalid(format!(
      "镜像仓库主机名 {raw:?} 不合法"
    )));
  }
  let lower = trimmed.to_ascii_lowercase();
  let (host, port) = match lower.rsplit_once(':') {
    Some((h, p)) if !h.contains(':') => {
      let parsed: u16 = p.parse().map_err(|_| {
        ApiError::invalid(format!("镜像仓库端口 {p:?} 不合法"))
      })?;
      if parsed == 0 {
        return Err(ApiError::invalid("镜像仓库端口不能为 0"));
      }
      (h, Some(parsed))
    }
    _ => (lower.as_str(), None),
  };
  let valid_host = !host.is_empty()
    && !host.starts_with('.')
    && !host.ends_with('.')
    && !host.starts_with('-')
    && !host.ends_with('-')
    && !host.contains("..")
    && host
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    && (host.contains('.') || port.is_some() || host == "localhost");
  if !valid_host {
    return Err(ApiError::invalid(format!(
      "镜像仓库主机名 {raw:?} 不合法"
    )));
  }
  if port.is_none()
    && matches!(
      host,
      "docker.io"
        | "index.docker.io"
        | "registry-1.docker.io"
        | "registry.hub.docker.com"
    )
  {
    return Ok("docker.io".to_string());
  }
  Ok(match port {
    Some(p) => format!("{host}:{p}"),
    None => host.to_string(),
  })
}

fn is_valid_repo_segment(seg: &str) -> bool {
  let bytes = seg.as_bytes();
  !bytes.is_empty()
    && bytes.len() <= 128
    && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
    && bytes
      .last()
      .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    && bytes.iter().all(|&b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'.' | b'_' | b'-')
    })
}

fn is_valid_image_tag(tag: &str) -> bool {
  let bytes = tag.as_bytes();
  !bytes.is_empty()
    && bytes.len() <= 128
    && bytes[0].is_ascii_alphanumeric()
    && bytes.iter().all(|&b| {
      b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
    })
}

/// 解析构建后推送目标，返回 `(规范化主机名, 规范化仓库路径, 可选标签)`。
pub fn parse_push_to(
  raw: &str,
) -> Result<(String, String, Option<String>), ApiError> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.len() > 255
    || trimmed.contains("://")
    || trimmed.contains('@')
    || trimmed.contains("..")
    || trimmed.contains("[[")
    || trimmed.bytes().any(|b| {
      b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(b, b'?' | b'#' | b'\\')
    })
  {
    return Err(
      ApiError::invalid(format!("推送目标 {raw:?} 不合法"))
        .with_hint("填写形如 ghcr.io/org/app 或 registry.example.com/team/app:prod（不含 @digest）"),
    );
  }
  let last_slash = trimmed.rfind('/').ok_or_else(|| {
    ApiError::invalid(format!(
      "推送目标 {raw:?} 须包含命名空间或仓库主机名"
    ))
    .with_hint("例如 ghcr.io/org/app 或 docker.io/user/app")
  })?;
  let (repo_part, tag) =
    match trimmed[last_slash + 1..].split_once(':') {
      Some((tail, tag)) => {
        if !is_valid_image_tag(tag) {
          return Err(ApiError::invalid(format!(
            "推送目标标签 {tag:?} 不合法"
          )));
        }
        (
          format!("{}/{tail}", &trimmed[..last_slash]),
          Some(tag.to_string()),
        )
      }
      None => (trimmed.to_string(), None),
    };
  let Some((first, rest)) = repo_part.split_once('/') else {
    return Err(ApiError::invalid(format!(
      "推送目标 {raw:?} 不合法"
    )));
  };
  if first == "wharf-build" {
    return Err(ApiError::invalid(
      "推送目标不能使用本地保留前缀 wharf-build/",
    ));
  }
  let (host, repo) = if first.contains('.')
    || first.contains(':')
    || first == "localhost"
  {
    let host = normalize_registry_host(first)?;
    if rest.is_empty() || !rest.split('/').all(is_valid_repo_segment)
    {
      return Err(ApiError::invalid(format!(
        "推送目标仓库路径 {rest:?} 不合法（须为小写字母、数字及 ._ -）"
      )));
    }
    (host.clone(), format!("{host}/{rest}"))
  } else {
    if !is_valid_repo_segment(first)
      || rest.is_empty()
      || !rest.split('/').all(is_valid_repo_segment)
    {
      return Err(ApiError::invalid(format!(
        "推送目标仓库路径 {repo_part:?} 不合法（须为小写字母、数字及 ._ -）"
      )));
    }
    ("docker.io".to_string(), format!("docker.io/{first}/{rest}"))
  };
  Ok((host, repo, tag))
}

/// 校验并规范化 `BuildSource.push_to`。
pub fn validate_push_to(raw: &str) -> Result<String, ApiError> {
  let (_, repo, tag) = parse_push_to(raw)?;
  Ok(match tag {
    Some(t) => format!("{repo}:{t}"),
    None => repo,
  })
}

/// 生成本次构建要推送的目标标签列表：不可变构建标签在前，业务标签（显式 tag 或 `latest`）在后。
pub fn push_tags(
  raw: &str,
  immutable_tag: &str,
) -> Result<(String, String, Vec<String>), ApiError> {
  let (host, repo, custom_tag) = parse_push_to(raw)?;
  let primary = custom_tag.unwrap_or_else(|| "latest".to_string());
  let mut refs = vec![format!("{repo}:{immutable_tag}")];
  let primary_ref = format!("{repo}:{primary}");
  if refs[0] != primary_ref {
    refs.push(primary_ref);
  }
  Ok((host, repo, refs))
}

/// 从 `docker push` 输出提取 `sha256:<64位十六进制>` 摘要。
pub fn parse_push_digest(output: &str) -> Option<String> {
  for line in output.lines().rev() {
    let Some((_, after)) = line.split_once("digest:") else {
      continue;
    };
    let token = after.split_whitespace().next()?;
    if let Some(hex) = token.strip_prefix("sha256:")
      && hex.len() == 64
      && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
      return Some(format!("sha256:{}", hex.to_ascii_lowercase()));
    }
  }
  None
}

/// 可选的模板：（id，名字，默认基础镜像）。
pub const TEMPLATES: [(&str, &str, &str); 4] = [
  ("python", "Python", PYTHON_BASE),
  ("node", "Node", NODE_BASE),
  ("go", "Go", GO_BASE),
  ("static", "静态站", STATIC_BASE),
];

/// 读取代码目录。路径用 `/` 分隔、相对构建目录。
pub trait SourceTree {
  fn read(&self, path: &str) -> Option<String>;
  /// 目录下的条目名，子目录以 `/` 结尾。
  fn list(&self, dir: &str) -> Vec<String>;
  fn exists(&self, path: &str) -> bool {
    self.read(path).is_some()
  }
}

pub struct Options<'a> {
  pub service: &'a str,
  pub port: u16,
  pub base: Option<&'a str>,
  pub start: Option<&'a str>,
  /// `python` / `node` / `go` / `static`，不填时按文件识别。
  pub template: Option<&'a str>,
  /// 覆盖安装依赖的命令（Python、Node）。
  pub install: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Generated {
  /// 用的模板：`go` / `node` / `python` / `static`。
  pub language: &'static str,
  /// 识别到的包管理器（`go`/`pip`/`uv`/`npm`/`pnpm`/`yarn`/`bun`）。
  pub package_manager: Option<&'static str>,
  pub dockerfile: String,
  /// 给人看的启动方式。
  pub start: String,
  /// 模板里要拉的镜像，构建前按服务器的镜像源先拉好。
  pub images: Vec<String>,
}

impl Generated {
  pub fn default_port(&self) -> u16 {
    match self.language {
      "python" | "node_then_python" => 8000,
      "node" => 3000,
      _ => 8080,
    }
  }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedDockerfile {
  Inline {
    content: String,
    images: Vec<String>,
  },
  File {
    path: String,
    content: String,
    images: Vec<String>,
  },
  Template(Generated),
}

pub fn resolve_dockerfile(
  tree: &dyn SourceTree,
  inline: Option<&str>,
  dockerfile: Option<&str>,
  opts: &Options,
) -> Result<ResolvedDockerfile, ApiError> {
  if let Some(content) = inline {
    return Ok(ResolvedDockerfile::Inline {
      content: content.into(),
      images: from_images(content),
    });
  }
  let path = dockerfile.unwrap_or("Dockerfile");
  if opts.template.is_none()
    && (dockerfile.is_some()
      || (opts.base.is_none()
        && opts.install.is_none()
        && opts.start.is_none()))
  {
    if tree.exists(path) {
      let content = tree.read(path).ok_or_else(|| {
        ApiError::invalid(format!(
          "读取 {path} 失败：文件过大或不是 UTF-8 文本"
        ))
      })?;
      return Ok(ResolvedDockerfile::File {
        path: path.into(),
        images: from_images(&content),
        content,
      });
    }
    if dockerfile.is_some() {
      return Err(ApiError::invalid(format!("代码里没有 {path}"))
        .with_hint("检查 --dockerfile 路径是否正确，或是否被 .gitignore/.dockerignore 排除了"));
    }
  }
  generate(tree, opts).map(ResolvedDockerfile::Template)
}

pub fn generate(
  tree: &dyn SourceTree,
  opts: &Options,
) -> Result<Generated, ApiError> {
  let template = match opts.template {
    Some(t) => t,
    None => detect(tree)?,
  };
  if opts.install.is_some() && matches!(template, "go" | "static") {
    return Err(ApiError::invalid(format!(
      "{template} 模板不支持自定义安装命令"
    )));
  }
  match template {
    "go" => go(tree, opts),
    "node" => node(tree, opts),
    "python" => python(tree, opts),
    "static" => Ok(static_site(opts)),
    other => Err(ApiError::invalid(format!(
      "没有模板 {other}，可选：python、node、go、static"
    ))),
  }
}

/// 按文件识别模板。
pub fn detect(
  tree: &dyn SourceTree,
) -> Result<&'static str, ApiError> {
  if tree.exists("go.mod") {
    return Ok("go");
  }
  if tree.exists("package.json") {
    return Ok("node");
  }
  if has_python_files(tree) {
    return Ok("python");
  }
  if tree.exists("index.html") {
    return Ok("static");
  }
  Err(
    ApiError::invalid(
      "认不出语言：代码里没有 Dockerfile、go.mod、package.json、requirements.txt、pyproject.toml、.py 或 index.html",
    )
    .with_hint("用 --template 指定模板，或加一个 Dockerfile，或用 --path 指到项目所在的子目录"),
  )
}

fn has_python_files(tree: &dyn SourceTree) -> bool {
  tree.exists("requirements.txt")
    || tree.exists("pyproject.toml")
    || tree.exists("uv.lock")
    || tree.list("").iter().any(|f| f.ends_with(".py"))
}

fn has_main(tree: &dyn SourceTree, dir: &str) -> bool {
  tree.list(dir).iter().any(|f| {
    f.ends_with(".go")
      && !f.ends_with("_test.go")
      && tree.read(&format!("{dir}{f}")).is_some_and(|src| {
        src.lines().any(|l| l.trim() == "package main")
      })
  })
}

/// main 包在哪：根目录，或者 `cmd/` 下唯一的一个（多个时取和服务同名的）。
fn go_main(
  tree: &dyn SourceTree,
  service: &str,
) -> Result<String, ApiError> {
  if has_main(tree, "") {
    return Ok(".".into());
  }
  let mains: Vec<String> = tree
    .list("cmd/")
    .into_iter()
    .filter_map(|d| d.strip_suffix('/').map(str::to_string))
    .filter(|d| has_main(tree, &format!("cmd/{d}/")))
    .collect();
  match mains.as_slice() {
    [one] => Ok(format!("./cmd/{one}")),
    [] => Err(
      ApiError::invalid(
        "没找到 Go 的 main 包（根目录或 cmd/<名字>/）",
      )
      .with_hint(
        "加一个 Dockerfile，或用 --path 指到 main 包所在目录",
      ),
    ),
    many => {
      if many.iter().any(|d| d == service) {
        Ok(format!("./cmd/{service}"))
      } else {
        Err(
          ApiError::invalid(format!(
            "cmd/ 下有多个 main 包（{}），不知道构建哪个",
            many.join("、")
          ))
          .with_hint("服务名取成其中一个，或用 --path 指定"),
        )
      }
    }
  }
}

fn go(
  tree: &dyn SourceTree,
  opts: &Options,
) -> Result<Generated, ApiError> {
  let pkg = go_main(tree, opts.service)?;
  let base = opts.base.unwrap_or(GO_BASE);
  let sum = if tree.exists("go.sum") { " go.sum" } else { "" };
  let run = match opts.start {
    Some(cmd) => cmd_line(cmd),
    None => r#"ENTRYPOINT ["/app"]"#.to_string(),
  };
  let dockerfile = format!(
    r#"# Wharf 按 Go 模板生成
FROM {base} AS build
ARG GOPROXY
ARG GOSUMDB
WORKDIR /src
COPY go.mod{sum} ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=0 go build -trimpath -tags timetzdata -ldflags="-s -w" -o /out/app {pkg}

FROM {GO_RUNTIME}
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/app /app
ENV PORT={port}
EXPOSE {port}
{run}
"#,
    port = opts.port,
  );
  Ok(Generated {
    language: "go",
    package_manager: Some("go"),
    dockerfile,
    start: opts
      .start
      .map(str::to_string)
      .unwrap_or_else(|| format!("编译 {pkg} 后运行")),
    images: vec![base.to_string(), GO_RUNTIME.to_string()],
  })
}

fn cmd_line(cmd: &str) -> String {
  let json = serde_json::to_string(&["sh", "-c", cmd])
    .unwrap_or_else(|_| "[]".into());
  format!("CMD {json}")
}

/// `app = FastAPI(` 里的 `app`。
fn assigned_var(src: &str, ctor: &str) -> Option<String> {
  src.lines().find_map(|line| {
    let (left, right) = line.split_once('=')?;
    if !right.trim_start().starts_with(ctor) {
      return None;
    }
    let name = left.trim();
    (!name.is_empty()
      && name.chars().all(|c| c.is_alphanumeric() || c == '_'))
    .then(|| name.to_string())
  })
}

struct PyStart {
  cmd: String,
  /// 依赖里没有、要额外装的包。
  extra: Option<&'static str>,
}

fn python_start(
  tree: &dyn SourceTree,
  requirements: Option<&str>,
  pyproject: Option<&str>,
) -> Result<PyStart, ApiError> {
  if let Some(web) = tree.read("Procfile").and_then(|p| {
    p.lines().find_map(|l| {
      l.strip_prefix("web:").map(|c| c.trim().to_string())
    })
  }) {
    return Ok(PyStart {
      cmd: web,
      extra: None,
    });
  }
  let need = |pkg: &'static str| {
    (!python_has_dep(requirements, pyproject, pkg)).then_some(pkg)
  };
  for file in ["main.py", "app.py", "server.py", "asgi.py", "wsgi.py"]
  {
    let Some(src) = tree.read(file) else { continue };
    let module = file.trim_end_matches(".py");
    if let Some(var) = assigned_var(&src, "FastAPI(") {
      return Ok(PyStart {
        cmd: format!(
          "uvicorn {module}:{var} --host 0.0.0.0 --port $PORT"
        ),
        extra: need("uvicorn"),
      });
    }
    if let Some(var) = assigned_var(&src, "Flask(") {
      return Ok(PyStart {
        cmd: format!("gunicorn -b 0.0.0.0:$PORT {module}:{var}"),
        extra: need("gunicorn"),
      });
    }
  }
  if tree.exists("manage.py") {
    let project = tree.list("").into_iter().find_map(|d| {
      let d = d.strip_suffix('/')?.to_string();
      tree.exists(&format!("{d}/wsgi.py")).then_some(d)
    });
    if let Some(project) = project {
      return Ok(PyStart {
        cmd: format!("gunicorn -b 0.0.0.0:$PORT {project}.wsgi"),
        extra: need("gunicorn"),
      });
    }
  }
  for file in ["main.py", "app.py", "server.py"] {
    if tree.exists(file) {
      return Ok(PyStart {
        cmd: format!("python {file}"),
        extra: None,
      });
    }
  }
  Err(
    ApiError::invalid("猜不出 Python 服务的启动命令")
      .with_hint(
        "用 --start 指定，例如 --start \"python run.py\"，监听端口用环境变量 $PORT",
      ),
  )
}

fn python(
  tree: &dyn SourceTree,
  opts: &Options,
) -> Result<Generated, ApiError> {
  let requirements = tree.read("requirements.txt");
  let pyproject = tree.read("pyproject.toml");
  let start = match opts.start {
    Some(cmd) => PyStart {
      cmd: cmd.to_string(),
      extra: None,
    },
    None => python_start(
      tree,
      requirements.as_deref(),
      pyproject.as_deref(),
    )?,
  };
  let base = opts.base.unwrap_or(PYTHON_BASE);
  let use_uv = opts.install.is_none()
    && tree.exists("uv.lock")
    && pyproject.is_some();
  if use_uv {
    let steps = python_uv_install(start.extra, true);
    let dockerfile = format!(
      r#"# Wharf 按 Python 模板生成
FROM {UV_IMAGE} AS uv

FROM {base}
ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
ARG UV_DEFAULT_INDEX
ENV PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PATH="/app/.venv/bin:$PATH" PORT={port}
WORKDIR /app
{steps}
EXPOSE {port}
{run}
"#,
      port = opts.port,
      steps = steps.join("\n"),
      run = cmd_line(&start.cmd),
    );
    return Ok(Generated {
      language: "python",
      package_manager: Some("uv"),
      dockerfile,
      start: start.cmd,
      images: vec![UV_IMAGE.to_string(), base.to_string()],
    });
  }
  let steps = python_install(
    requirements.as_deref(),
    pyproject.as_deref(),
    opts.install,
    start.extra,
    true,
  );
  let dockerfile = format!(
    r#"# Wharf 按 Python 模板生成
FROM {base}
ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
ENV PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PORT={port}
WORKDIR /app
{steps}
EXPOSE {port}
{run}
"#,
    port = opts.port,
    steps = steps.join("\n"),
    run = cmd_line(&start.cmd),
  );
  Ok(Generated {
    language: "python",
    package_manager: Some("pip"),
    dockerfile,
    start: start.cmd,
    images: vec![base.to_string()],
  })
}

fn python_has_dep(
  requirements: Option<&str>,
  project: Option<&str>,
  pkg: &str,
) -> bool {
  fn normalized(req: &str) -> String {
    let name = req
      .trim()
      .split(|c: char| c.is_whitespace() || "=<>!~[;@".contains(c))
      .next()
      .unwrap_or_default();
    name
      .split(['-', '_', '.'])
      .filter(|s| !s.is_empty())
      .collect::<Vec<_>>()
      .join("-")
      .to_ascii_lowercase()
  }
  let pkg = normalized(pkg);
  requirements
    .unwrap_or_default()
    .lines()
    .map(|l| l.split('#').next().unwrap_or_default().trim())
    .any(|l| !l.starts_with('-') && normalized(l) == pkg)
    || project.is_some_and(|p| {
      let mut lines = p.lines().skip_while(|l| {
        l.split('#').next().unwrap_or_default().trim() != "[project]"
      });
      lines.next();
      let Some(first) = lines
        .by_ref()
        .take_while(|l| !l.trim_start().starts_with('['))
        .find_map(|l| {
          let (key, value) = l.split_once('=')?;
          (key.trim() == "dependencies").then_some(value)
        })
      else {
        return false;
      };
      let deps = std::iter::once(first)
        .chain(lines.take_while(|l| !l.trim_start().starts_with('[')))
        .collect::<Vec<_>>()
        .join("\n");
      let mut tokens = deps
        .trim_start()
        .strip_prefix('[')
        .unwrap_or_default()
        .chars()
        .peekable();
      while let Some(c) = tokens.next() {
        match c {
          ']' => break,
          '#' => while tokens.next_if(|c| *c != '\n').is_some() {},
          '\'' | '"' => {
            let mut value = String::new();
            while let Some(ch) = tokens.next() {
              if ch == c {
                break;
              }
              if ch == '\\' && c == '"' {
                if let Some(escaped) = tokens.next() {
                  value.push(escaped);
                }
              } else {
                value.push(ch);
              }
            }
            if normalized(&value) == pkg {
              return true;
            }
          }
          _ => {}
        }
      }
      false
    })
}

fn requirements_needs_tree(req: &str) -> bool {
  req.lines().any(|l| {
    let l = l.split('#').next().unwrap_or_default().trim();
    [
      "-r",
      "--requirement",
      "-c",
      "--constraint",
      "-e",
      "--editable",
      ".",
      "/",
      "file:",
    ]
    .iter()
    .any(|p| l.starts_with(p))
      || l.contains("@ file:")
  })
}

fn python_uv_install(extra: Option<&str>, copy: bool) -> Vec<String> {
  let mut steps = vec!["COPY --from=uv /uv /bin/uv".to_string()];
  if copy {
    steps.push("COPY pyproject.toml uv.lock ./".into());
    steps.push(
      r#"RUN --mount=type=cache,target=/root/.cache/uv UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-$PIP_INDEX_URL}" uv sync --frozen --no-dev --no-install-project"#
        .into(),
    );
    steps.push("COPY . .".into());
  }
  steps.push(
    r#"RUN --mount=type=cache,target=/root/.cache/uv UV_DEFAULT_INDEX="${UV_DEFAULT_INDEX:-$PIP_INDEX_URL}" uv sync --frozen --no-dev --no-editable"#
      .into(),
  );
  if let Some(extra) = extra {
    steps.push(format!(
      r#"RUN --mount=type=cache,target=/root/.cache/uv UV_DEFAULT_INDEX="${{UV_DEFAULT_INDEX:-$PIP_INDEX_URL}}" uv pip install --python /app/.venv/bin/python {extra}"#
    ));
  }
  steps
}

fn python_install(
  requirements: Option<&str>,
  pyproject: Option<&str>,
  install: Option<&str>,
  extra: Option<&str>,
  copy: bool,
) -> Vec<String> {
  let mut steps = Vec::new();
  let early_install = copy
    && install.is_none()
    && requirements.is_some_and(|r| !requirements_needs_tree(r));
  if early_install {
    steps.push("COPY requirements.txt ./".into());
    steps.push(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.txt"
        .into(),
    );
  }
  if copy {
    steps.push("COPY . .".into());
  }
  if let Some(install) = install {
    steps.push(run_line(install));
  } else if requirements.is_some() && !early_install {
    steps.push(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.txt"
        .into(),
    );
  } else if requirements.is_none()
    && pyproject.is_some_and(|p| p.contains("[project]"))
  {
    steps.push(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install ."
        .into(),
    );
  }
  if let Some(extra) = extra {
    steps.push(format!(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install {extra}"
    ));
  }
  steps
}

/// `RUN` 一段 shell（可以多行）。
fn run_line(script: &str) -> String {
  let json = serde_json::to_string(&["sh", "-c", script])
    .unwrap_or_else(|_| "[]".into());
  format!("RUN {json}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodePm {
  Npm,
  Pnpm,
  Yarn { berry: bool },
  Bun,
}

impl NodePm {
  fn name(self) -> &'static str {
    match self {
      Self::Npm => "npm",
      Self::Pnpm => "pnpm",
      Self::Yarn { .. } => "yarn",
      Self::Bun => "bun",
    }
  }

  fn uses_corepack(self) -> bool {
    matches!(self, Self::Pnpm | Self::Yarn { berry: true })
  }

  fn build_cmd(self) -> &'static str {
    match self {
      Self::Npm => "RUN npm run build",
      Self::Pnpm => "RUN pnpm run build",
      Self::Yarn { .. } => "RUN yarn build",
      Self::Bun => "RUN bun run build",
    }
  }

  fn start_script_cmd(self) -> &'static str {
    match self {
      Self::Npm => "npm start",
      Self::Pnpm => "pnpm start",
      Self::Yarn { .. } => "yarn start",
      Self::Bun => "bun run start",
    }
  }

  fn runtime_bin(self) -> &'static str {
    match self {
      Self::Bun => "bun",
      _ => "node",
    }
  }
}

fn detect_node_pm(
  tree: &dyn SourceTree,
  pkg: &serde_json::Value,
) -> NodePm {
  if let Some(pm) = pkg["packageManager"].as_str() {
    if pm.starts_with("bun@") {
      return NodePm::Bun;
    }
    if pm.starts_with("pnpm@") {
      return NodePm::Pnpm;
    }
    if pm.starts_with("yarn@") {
      return NodePm::Yarn {
        berry: !pm.starts_with("yarn@1."),
      };
    }
    if pm.starts_with("npm@") {
      return NodePm::Npm;
    }
  }
  if tree.exists("bun.lock") || tree.exists("bun.lockb") {
    return NodePm::Bun;
  }
  if tree.exists("pnpm-lock.yaml") {
    return NodePm::Pnpm;
  }
  if tree.exists("yarn.lock") {
    return NodePm::Yarn {
      berry: tree.exists(".yarnrc.yml"),
    };
  }
  NodePm::Npm
}

fn node_preamble(pm: NodePm) -> String {
  let mut lines = vec!["ARG NPM_CONFIG_REGISTRY"];
  if pm.uses_corepack() {
    lines.push("ARG COREPACK_NPM_REGISTRY");
    lines.push("ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0");
  } else if matches!(pm, NodePm::Yarn { berry: false }) {
    lines.push("ARG YARN_REGISTRY");
  }
  lines.join("\n")
}

struct NodeStart {
  cmd: String,
  verify: Option<String>,
}

fn node_start(
  tree: &dyn SourceTree,
  pkg: &serde_json::Value,
  build: bool,
  pm: NodePm,
) -> Option<NodeStart> {
  if pkg["scripts"]["start"].is_string() {
    return Some(NodeStart {
      cmd: pm.start_script_cmd().into(),
      verify: None,
    });
  }
  let bin = pm.runtime_bin();
  if let Some(main) =
    pkg["main"].as_str().map(|s| s.trim_start_matches("./"))
    && !main.is_empty()
    && !main.starts_with('-')
    && main.split('/').all(|part| !part.is_empty() && part != "..")
    && main
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c))
  {
    let exists = tree.exists(main);
    if exists || build {
      return Some(NodeStart {
        cmd: format!("{bin} ./{main}"),
        verify: (!exists).then(|| main.to_string()),
      });
    }
  }
  let candidates: &[&str] = if pm == NodePm::Bun {
    &[
      "server.ts",
      "index.ts",
      "app.ts",
      "main.ts",
      "server.js",
      "index.js",
      "app.js",
      "main.js",
    ]
  } else {
    &["server.js", "index.js", "app.js", "main.js"]
  };
  candidates
    .iter()
    .copied()
    .find(|file| tree.exists(file))
    .map(|file| NodeStart {
      cmd: format!("{bin} {file}"),
      verify: None,
    })
}

fn node_install_steps(
  tree: &dyn SourceTree,
  pm: NodePm,
  install: Option<&str>,
) -> Vec<String> {
  let mut steps = Vec::new();
  if pm.uses_corepack() {
    let tool = if pm == NodePm::Pnpm { "pnpm" } else { "yarn" };
    steps.push(format!(
      r#"RUN --mount=type=cache,target=/root/.cache/node/corepack COREPACK_NPM_REGISTRY="${{COREPACK_NPM_REGISTRY:-$NPM_CONFIG_REGISTRY}}" corepack enable {tool}"#
    ));
  }
  if let Some(install) = install {
    steps.push("COPY . .".to_string());
    steps.push(run_line(install));
    return steps;
  }
  if tree.exists("package.json") {
    match pm {
      NodePm::Npm => {
        let lock = tree.exists("package-lock.json");
        steps.push(
          if lock {
            "COPY package.json package-lock.json ./"
          } else {
            "COPY package.json ./"
          }
          .to_string(),
        );
        steps.push(
          if lock {
            "RUN --mount=type=cache,target=/root/.npm npm ci"
          } else {
            "RUN --mount=type=cache,target=/root/.npm npm install"
          }
          .to_string(),
        );
      }
      NodePm::Pnpm => {
        let mut files = vec!["package.json"];
        let lock = tree.exists("pnpm-lock.yaml");
        if lock {
          files.push("pnpm-lock.yaml");
        }
        if tree.exists("pnpm-workspace.yaml") {
          files.push("pnpm-workspace.yaml");
        }
        steps.push(format!("COPY {} ./", files.join(" ")));
        steps.push(
          if lock {
            "RUN --mount=type=cache,target=/root/.pnpm-store pnpm install --frozen-lockfile --store-dir /root/.pnpm-store"
          } else {
            "RUN --mount=type=cache,target=/root/.pnpm-store pnpm install --store-dir /root/.pnpm-store"
          }
          .to_string(),
        );
      }
      NodePm::Yarn { berry: true } => {
        let mut files = vec!["package.json"];
        let lock = tree.exists("yarn.lock");
        if lock {
          files.push("yarn.lock");
        }
        if tree.exists(".yarnrc.yml") {
          files.push(".yarnrc.yml");
        }
        steps.push(format!("COPY {} ./", files.join(" ")));
        steps.push(
          if lock {
            "RUN --mount=type=cache,target=/root/.yarn/berry/cache yarn install --immutable"
          } else {
            "RUN --mount=type=cache,target=/root/.yarn/berry/cache yarn install"
          }
          .to_string(),
        );
      }
      NodePm::Yarn { berry: false } => {
        let lock = tree.exists("yarn.lock");
        steps.push(
          if lock {
            "COPY package.json yarn.lock ./"
          } else {
            "COPY package.json ./"
          }
          .to_string(),
        );
        steps.push(
          if lock {
            r#"RUN --mount=type=cache,target=/root/.cache/yarn YARN_CACHE_FOLDER=/root/.cache/yarn YARN_REGISTRY="${YARN_REGISTRY:-$NPM_CONFIG_REGISTRY}" yarn install --frozen-lockfile"#
          } else {
            r#"RUN --mount=type=cache,target=/root/.cache/yarn YARN_CACHE_FOLDER=/root/.cache/yarn YARN_REGISTRY="${YARN_REGISTRY:-$NPM_CONFIG_REGISTRY}" yarn install"#
          }
          .to_string(),
        );
      }
      NodePm::Bun => {
        let mut files = vec!["package.json"];
        let has_text = tree.exists("bun.lock");
        let has_bin = tree.exists("bun.lockb");
        if has_text {
          files.push("bun.lock");
        }
        if has_bin {
          files.push("bun.lockb");
        }
        steps.push(format!("COPY {} ./", files.join(" ")));
        steps.push(
          if has_text || has_bin {
            "RUN --mount=type=cache,target=/root/.bun/install/cache bun install --frozen-lockfile"
          } else {
            "RUN --mount=type=cache,target=/root/.bun/install/cache bun install"
          }
          .to_string(),
        );
      }
    }
  }
  steps.push("COPY . .".to_string());
  steps
}

fn node(
  tree: &dyn SourceTree,
  opts: &Options,
) -> Result<Generated, ApiError> {
  let pkg: serde_json::Value = tree
    .read("package.json")
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_default();
  let pm = detect_node_pm(tree, &pkg);
  let has_build = pkg["scripts"]["build"].is_string();
  let req = tree.read("requirements.txt");
  let project = tree.read("pyproject.toml");
  let (start, verify, extra, mixed) = if let Some(cmd) = opts.start {
    (cmd.to_string(), None, None, has_build && runs_python(cmd))
  } else if let Some(start) = node_start(tree, &pkg, has_build, pm) {
    (start.cmd, start.verify, None, false)
  } else if has_build
    && opts.template.is_none()
    && has_python_files(tree)
  {
    let start =
      python_start(tree, req.as_deref(), project.as_deref())?;
    (start.cmd, None, start.extra, true)
  } else {
    return Err(ApiError::invalid("猜不出 Node 服务的启动命令")
      .with_hint("在 package.json 里加 start 脚本，或用 --start 指定，监听端口用环境变量 $PORT"));
  };
  let default_base = if pm == NodePm::Bun {
    BUN_BASE
  } else {
    NODE_BASE
  };
  let base = opts.base.unwrap_or(default_base);
  let mut steps = node_install_steps(tree, pm, opts.install);
  if has_build {
    steps.push(pm.build_cmd().into());
  }
  if let Some(entry) = &verify {
    steps.push(format!("RUN test -f '{entry}' || {{ echo '构建完成但找不到 package.json 声明的入口文件：{entry}' >&2; exit 1; }}"));
  }
  if mixed {
    let py_uv = tree.exists("uv.lock") && project.is_some();
    let py_steps = if py_uv {
      python_uv_install(extra, false)
    } else {
      python_install(
        req.as_deref(),
        project.as_deref(),
        None,
        extra,
        false,
      )
    };
    return Ok(node_then_python(
      opts, base, pm, steps, start, &py_steps, py_uv,
    ));
  }
  let preamble = node_preamble(pm);
  let bin = pm.runtime_bin();
  let dockerfile = format!(
    r#"# Wharf 按 Node 模板生成
FROM {base}
{preamble}
ENV PORT={port}
WORKDIR /app
{steps}
EXPOSE {port}
{run}
"#,
    port = opts.port,
    steps = steps.join("\n"),
    run = match verify {
      Some(entry) =>
        format!("CMD {}", serde_json::json!([bin, entry])),
      None => cmd_line(&start),
    },
  );
  Ok(Generated {
    language: "node",
    package_manager: Some(pm.name()),
    dockerfile,
    start,
    images: vec![base.to_string()],
  })
}

fn runs_python(start: &str) -> bool {
  start
    .lines()
    .filter(|l| !l.trim_start().starts_with('#'))
    .any(|l| {
      let cmd = l
        .split_whitespace()
        .find(|w| !w.contains('=') && *w != "exec");
      matches!(
        cmd.and_then(|w| w.rsplit('/').next()),
        Some(
          "python"
            | "python3"
            | "uvicorn"
            | "gunicorn"
            | "hypercorn"
            | "daphne"
            | "flask"
            | "celery"
            | "uv"
            | "poetry"
        )
      )
    })
}

/// 前端用 Node 构建、后端用 Python 跑：Node 只留在构建阶段，
/// 最终镜像是 Python 加上构建好的代码目录。
fn node_then_python(
  opts: &Options,
  base: &str,
  pm: NodePm,
  steps: Vec<String>,
  start: String,
  py_steps: &[String],
  py_uv: bool,
) -> Generated {
  let preamble = node_preamble(pm);
  let uv_stage = if py_uv {
    format!("FROM {UV_IMAGE} AS uv\n\n")
  } else {
    String::new()
  };
  let py_env = if py_uv {
    format!(
      "ARG UV_DEFAULT_INDEX\nENV PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PATH=\"/app/.venv/bin:$PATH\" PORT={}",
      opts.port
    )
  } else {
    format!(
      "ENV PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PORT={}",
      opts.port
    )
  };
  let dockerfile = format!(
    r#"# Wharf 按 Node 模板生成：Node 构建，Python 运行
{uv_stage}FROM {base} AS build
{preamble}
WORKDIR /app
{steps}
RUN rm -rf node_modules

FROM {PYTHON_BASE}
ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
{py_env}
WORKDIR /app
COPY --from=build /app /app
{py_steps}
EXPOSE {port}
{run}
"#,
    port = opts.port,
    steps = steps.join("\n"),
    run = cmd_line(&start),
    py_steps = py_steps.join("\n"),
  );
  let mut images = Vec::new();
  if py_uv {
    images.push(UV_IMAGE.to_string());
  }
  images.push(base.to_string());
  images.push(PYTHON_BASE.to_string());
  Generated {
    language: "node_then_python",
    package_manager: Some(if py_uv { "uv" } else { pm.name() }),
    dockerfile,
    start,
    images,
  }
}

fn static_site(opts: &Options) -> Generated {
  let base = opts.base.unwrap_or(STATIC_BASE);
  let start = opts
    .start
    .unwrap_or("caddy file-server --root /srv --listen :$PORT")
    .to_string();
  let dockerfile = format!(
    r#"# Wharf 按静态站模板生成
FROM {base}
WORKDIR /srv
COPY . /srv
ENV PORT={port}
EXPOSE {port}
{run}
"#,
    port = opts.port,
    run = cmd_line(&start),
  );
  Generated {
    language: "static",
    package_manager: None,
    dockerfile,
    start,
    images: vec![base.to_string()],
  }
}

/// 由 Git 按实际请求的 origin 调用，凭据只走环境变量。
pub const GIT_CREDENTIAL_HELPER: &str = r#"!f() {
  [ "$1" = get ] || return 0
  case "$GIT_TOKEN" in
    *"$(printf '\r')"*|*'
'*) return 1 ;;
  esac
  printf 'username=%s\npassword=%s\n' "$GIT_USER" "$GIT_TOKEN"
}; f"#;

pub fn git_no_proxy(mirror_host: Option<&str>) -> String {
  let mut hosts = "127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10".to_string();
  if let Some(host) = mirror_host {
    hosts.push(',');
    hosts.push_str(host);
  }
  hosts
}

pub fn is_commit(s: &str) -> bool {
  s.len() == 40 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// `ls-remote` 的输出里挑：附注标签取 `^{}` 那行，否则优先分支，再是标签。
pub fn pick_commit(out: &str, reference: &str) -> Option<String> {
  let lines: Vec<(&str, &str)> = out
    .lines()
    .filter_map(|l| l.split_once('\t'))
    .filter(|(sha, _)| is_commit(sha))
    .collect();
  let find = |want: &str| {
    lines
      .iter()
      .find(|(_, r)| *r == want)
      .map(|(s, _)| s.to_string())
  };
  find(&format!("refs/tags/{reference}^{{}}"))
    .or_else(|| find(&format!("refs/heads/{reference}")))
    .or_else(|| find(&format!("refs/tags/{reference}")))
    .or_else(|| find(reference))
}

/// Dockerfile 里 `FROM` 用到的镜像（跳过前面阶段的别名和 `scratch`），构建前先按镜像源拉好。
pub fn from_images(dockerfile: &str) -> Vec<String> {
  let mut stages = std::collections::BTreeSet::new();
  let mut seen = std::collections::BTreeSet::new();
  let mut images = Vec::new();
  for line in dockerfile.lines() {
    let mut words = line
      .split('#')
      .next()
      .unwrap_or_default()
      .split_whitespace();
    if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("FROM")) {
      continue;
    }
    let Some(image) = words.find(|w| !w.starts_with("--")) else {
      continue;
    };
    let key = image.to_ascii_lowercase();
    if key != "scratch"
      && !image.contains('$')
      && !stages.contains(&key)
      && seen.insert(key)
    {
      images.push(image.to_string());
    }
    if let (Some(kw), Some(alias)) = (words.next(), words.next())
      && kw.eq_ignore_ascii_case("as")
    {
      stages.insert(alias.to_ascii_lowercase());
    }
  }
  images
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use super::*;

  struct Mem(BTreeMap<&'static str, &'static str>);

  impl SourceTree for Mem {
    fn read(&self, path: &str) -> Option<String> {
      self.0.get(path).map(|s| s.to_string())
    }
    fn list(&self, dir: &str) -> Vec<String> {
      let mut out: Vec<String> = self
        .0
        .keys()
        .filter_map(|p| p.strip_prefix(dir))
        .map(|rest| match rest.split_once('/') {
          Some((d, _)) => format!("{d}/"),
          None => rest.to_string(),
        })
        .collect();
      out.dedup();
      out
    }
  }

  fn opts(start: Option<&str>) -> Options<'_> {
    Options {
      service: "api",
      port: 8000,
      base: None,
      start,
      template: None,
      install: None,
    }
  }

  #[test]
  fn pyproject_ignores_commented_dependencies_before_the_real_array()
  {
    let project = r#"[project]
# dependencies = [
keywords = ["web"]
dependencies = [
  "uvicorn",
]
"#;
    assert!(python_has_dep(None, Some(project), "uvicorn"));
  }

  #[test]
  fn dockerfile_resolution_prefers_explicit_template() {
    let tree = Mem(BTreeMap::from([
      ("Dockerfile", "FROM alpine"),
      ("index.html", ""),
    ]));
    let built = resolve_dockerfile(
      &tree,
      None,
      Some("Dockerfile"),
      &opts(None),
    )
    .unwrap();
    assert!(matches!(built, ResolvedDockerfile::File { .. }));
    let o = Options {
      template: Some("static"),
      ..opts(None)
    };
    assert!(matches!(
      resolve_dockerfile(&tree, None, Some("Dockerfile"), &o)
        .unwrap(),
      ResolvedDockerfile::Template(_)
    ));
    let options = Options {
      base: Some("caddy:2"),
      ..opts(None)
    };
    assert!(matches!(
      resolve_dockerfile(&tree, None, None, &options).unwrap(),
      ResolvedDockerfile::Template(_)
    ));
  }

  #[test]
  fn node_main_can_be_generated_by_build() {
    let tree = Mem(BTreeMap::from([(
      "package.json",
      r#"{"main":"dist/server.js","scripts":{"build":"tsc"}}"#,
    )]));
    let g = generate(&tree, &opts(None)).unwrap();
    assert!(
      g.dockerfile
        .contains("RUN npm run build\nRUN test -f 'dist/server.js'")
    );
    assert!(
      g.dockerfile.contains(r#"CMD ["node","dist/server.js"]"#)
    );
    let tree = Mem(BTreeMap::from([(
      "package.json",
      r#"{"main":"dist/server.js"}"#,
    )]));
    assert!(generate(&tree, &opts(None)).is_err());
  }

  #[test]
  fn mixed_stack_uses_python_port_and_dependencies() {
    let tree = Mem(BTreeMap::from([
      ("package.json", r#"{"scripts":{"build":"vite build"}}"#),
      (
        "pyproject.toml",
        "[project]\ndependencies = [\n  'fastapi', # 'uvicorn'\n]\n[project.optional-dependencies]\nextras = ['uvicorn']",
      ),
      ("main.py", "app = FastAPI()"),
    ]));
    let g = generate(&tree, &opts(None)).unwrap();
    assert_eq!(g.default_port(), 8000);
    assert_eq!(g.images, [NODE_BASE, PYTHON_BASE]);
    assert!(g.dockerfile.contains(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install .\nRUN --mount=type=cache,target=/root/.cache/pip pip install uvicorn"
    ));
  }

  #[test]
  fn python_requirement_includes_need_source_and_package_names_match_exactly()
   {
    let tree = Mem(BTreeMap::from([
      (
        "requirements.txt",
        "# uvicorn\nuvicorn-worker==1.0\n-r base.txt",
      ),
      ("main.py", "app = FastAPI()"),
    ]));
    let g = generate(&tree, &opts(None)).unwrap();
    assert!(g.dockerfile.contains("COPY . .\nRUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.txt\nRUN --mount=type=cache,target=/root/.cache/pip pip install uvicorn"));
  }

  #[test]
  fn node_uses_lock_build_and_start_script() {
    let tree = Mem(BTreeMap::from([
      (
        "package.json",
        r#"{"scripts":{"build":"vite build","start":"node dist/server.js"}}"#,
      ),
      ("package-lock.json", "{}"),
    ]));
    let g = generate(&tree, &opts(None)).unwrap();
    assert_eq!(g.language, "node");
    assert_eq!(g.package_manager, Some("npm"));
    assert_eq!(g.start, "npm start");
    assert!(g.dockerfile.contains(
      "RUN --mount=type=cache,target=/root/.npm npm ci\nCOPY . .\nRUN npm run build"
    ));
  }

  #[test]
  fn node_build_with_python_start_runs_on_python() {
    let tree = Mem(BTreeMap::from([
      ("package.json", r#"{"scripts":{"build":"vite build"}}"#),
      ("package-lock.json", "{}"),
    ]));
    let g =
      generate(&tree, &opts(Some("python3 server/app.py"))).unwrap();
    assert!(
      g.dockerfile
        .contains("RUN npm run build\nRUN rm -rf node_modules")
    );
    assert!(g.dockerfile.contains(&format!("FROM {PYTHON_BASE}\n")));
    assert!(g.dockerfile.contains("COPY --from=build /app /app"));
    assert_eq!(g.images, vec![NODE_BASE, PYTHON_BASE]);
  }

  #[test]
  fn explicit_template_install_and_script() {
    let tree = Mem(BTreeMap::from([("index.html", "")]));
    assert_eq!(
      generate(&tree, &opts(None)).unwrap().language,
      "static"
    );
    let o = Options {
      template: Some("python"),
      install: Some("pip install uv && uv sync"),
      ..opts(Some("alembic upgrade head\nexec python main.py"))
    };
    let g = generate(&tree, &o).unwrap();
    assert!(
      g.dockerfile
        .contains(r#"RUN ["sh","-c","pip install uv && uv sync"]"#)
    );
    assert!(g.dockerfile.contains(
      r#"CMD ["sh","-c","alembic upgrade head\nexec python main.py"]"#
    ));
    let go = Options {
      template: Some("go"),
      install: Some("x"),
      ..opts(None)
    };
    assert!(generate(&tree, &go).is_err());
  }

  #[test]
  fn go_finds_main_under_cmd() {
    let tree = Mem(BTreeMap::from([
      ("go.mod", "module x"),
      ("go.sum", ""),
      ("lib.go", "package lib"),
      ("cmd/api/main.go", "package main\nfunc main() {}"),
    ]));
    let g = generate(&tree, &opts(None)).unwrap();
    assert_eq!(g.language, "go");
    assert!(g.dockerfile.contains("COPY go.mod go.sum ./"));
    assert!(g.dockerfile.contains("-o /out/app ./cmd/api"));
    assert!(g.dockerfile.contains(r#"ENTRYPOINT ["/app"]"#));
    assert_eq!(g.images, vec![GO_BASE, GO_RUNTIME]);
  }

  #[test]
  fn python_fastapi_adds_uvicorn() {
    let tree = Mem(BTreeMap::from([
      ("requirements.txt", "fastapi==0.115.0"),
      ("main.py", "from fastapi import FastAPI\napi = FastAPI()\n"),
    ]));
    let g = generate(&tree, &opts(None)).unwrap();
    assert_eq!(
      g.start,
      "uvicorn main:api --host 0.0.0.0 --port $PORT"
    );
    assert!(g.dockerfile.contains(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.txt"
    ));
    assert!(g.dockerfile.contains(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install uvicorn"
    ));
    assert!(g.dockerfile.contains(
      r#"CMD ["sh","-c","uvicorn main:api --host 0.0.0.0 --port $PORT"]"#
    ));
  }

  #[test]
  fn python_without_entry_asks_for_start() {
    let tree =
      Mem(BTreeMap::from([("requirements.txt", ""), ("x/y.py", "")]));
    let err = generate(&tree, &opts(None)).unwrap_err();
    assert!(err.hint.unwrap().contains("--start"));
    let g = generate(&tree, &opts(Some("python -m x.y"))).unwrap();
    assert_eq!(g.start, "python -m x.y");
  }

  #[test]
  fn unknown_language_is_rejected() {
    let tree = Mem(BTreeMap::from([("index.js", "")]));
    assert!(generate(&tree, &opts(None)).is_err());
  }

  #[test]
  fn from_images_skips_stages_and_scratch() {
    let df = "FROM --platform=linux/amd64 golang:1.25 AS build # 注释\nFROM build\nFROM SCRATCH\nFROM alpine:3.22\n";
    assert_eq!(from_images(df), vec!["golang:1.25", "alpine:3.22"]);
  }

  #[test]
  fn templates_emit_buildkit_cache_mounts_without_syntax_header() {
    let go = generate(
      &Mem(BTreeMap::from([
        ("go.mod", "module x"),
        ("main.go", "package main\nfunc main() {}"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert!(go.dockerfile.contains(
      "RUN --mount=type=cache,target=/go/pkg/mod go mod download"
    ));
    assert!(
      go.dockerfile
        .contains("--mount=type=cache,target=/root/.cache/go-build")
    );
    assert!(!go.dockerfile.contains("# syntax="));

    let py = generate(
      &Mem(BTreeMap::from([
        ("pyproject.toml", "[project]\nname = 'a'\n"),
        ("main.py", "print(1)"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert!(py.dockerfile.contains(
      "RUN --mount=type=cache,target=/root/.cache/pip pip install ."
    ));
    assert!(!py.dockerfile.contains("PIP_NO_CACHE_DIR"));
    assert!(!py.dockerfile.contains("--no-cache-dir"));
    assert!(!py.dockerfile.contains("# syntax="));

    let js = generate(
      &Mem(BTreeMap::from([
        ("package.json", r#"{"scripts":{"start":"node a.js"}}"#),
        ("package-lock.json", "{}"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert!(
      js.dockerfile
        .contains("RUN --mount=type=cache,target=/root/.npm npm ci")
    );
    assert!(!js.dockerfile.contains("# syntax="));
  }

  #[test]
  fn templates_detect_modern_package_managers() {
    let pnpm = generate(
      &Mem(BTreeMap::from([
        (
          "package.json",
          r#"{"scripts":{"build":"vite build","start":"node dist/index.js"}}"#,
        ),
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'"),
        ("pnpm-workspace.yaml", "packages:\n  - app\n"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert_eq!(pnpm.package_manager, Some("pnpm"));
    assert_eq!(pnpm.start, "pnpm start");
    assert!(pnpm.dockerfile.contains("corepack enable pnpm"));
    assert!(pnpm.dockerfile.contains(
      "COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./"
    ));
    assert!(pnpm.dockerfile.contains(
      "pnpm install --frozen-lockfile --store-dir /root/.pnpm-store"
    ));
    assert!(pnpm.dockerfile.contains("RUN pnpm run build"));

    let yarn_v1 = generate(
      &Mem(BTreeMap::from([
        ("package.json", r#"{"scripts":{"start":"node index.js"}}"#),
        ("yarn.lock", "# yarn lockfile v1"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert_eq!(yarn_v1.package_manager, Some("yarn"));
    assert!(!yarn_v1.dockerfile.contains("corepack"));
    assert!(
      yarn_v1
        .dockerfile
        .contains("yarn install --frozen-lockfile")
    );

    let yarn_berry = generate(
      &Mem(BTreeMap::from([
        ("package.json", r#"{"scripts":{"start":"node index.js"}}"#),
        ("yarn.lock", ""),
        (".yarnrc.yml", "nodeLinker: node-modules"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert!(yarn_berry.dockerfile.contains("corepack enable yarn"));
    assert!(
      yarn_berry.dockerfile.contains("yarn install --immutable")
    );

    let bun = generate(
      &Mem(BTreeMap::from([
        ("package.json", r#"{"scripts":{"build":"bun build"}}"#),
        ("bun.lock", "{}"),
        ("server.ts", "Bun.serve({})"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert_eq!(bun.package_manager, Some("bun"));
    assert_eq!(bun.images, [BUN_BASE]);
    assert_eq!(bun.start, "bun server.ts");
    assert!(bun.dockerfile.contains("bun install --frozen-lockfile"));
    assert!(bun.dockerfile.contains("RUN bun run build"));

    let bun_bin = generate(
      &Mem(BTreeMap::from([
        ("package.json", r#"{"scripts":{"start":"bun run app.ts"}}"#),
        ("bun.lockb", "bin"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert_eq!(bun_bin.package_manager, Some("bun"));
    assert!(
      bun_bin
        .dockerfile
        .contains("COPY package.json bun.lockb ./")
    );

    let uv = generate(
      &Mem(BTreeMap::from([
        (
          "pyproject.toml",
          "[project]\nname='api'\ndependencies=['fastapi']\n",
        ),
        ("uv.lock", "version = 1"),
        ("main.py", "app = FastAPI()"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert_eq!(uv.package_manager, Some("uv"));
    assert_eq!(uv.images, [UV_IMAGE, PYTHON_BASE]);
    assert!(
      uv.dockerfile.contains(&format!("FROM {UV_IMAGE} AS uv"))
    );
    assert!(uv.dockerfile.contains("UV_PYTHON_DOWNLOADS=never"));
    assert!(uv.dockerfile.contains("uv sync --frozen --no-dev"));
    assert!(uv.dockerfile.contains(
      "uv pip install --python /app/.venv/bin/python uvicorn"
    ));

    let mixed_uv = generate(
      &Mem(BTreeMap::from([
        ("package.json", r#"{"scripts":{"build":"vite build"}}"#),
        ("pnpm-lock.yaml", ""),
        ("pyproject.toml", "[project]\nname='mix'\n"),
        ("uv.lock", "version = 1"),
        ("main.py", "app = FastAPI()"),
      ])),
      &opts(None),
    )
    .unwrap();
    assert_eq!(mixed_uv.language, "node_then_python");
    assert_eq!(mixed_uv.images, [UV_IMAGE, NODE_BASE, PYTHON_BASE]);
    assert!(mixed_uv.dockerfile.contains("corepack enable pnpm"));
    assert!(
      mixed_uv.dockerfile.contains("uv sync --frozen --no-dev")
    );
  }

  #[test]
  fn build_validators_check_args_target_and_secret_id() {
    assert!(is_valid_build_arg_key("NODE_ENV"));
    assert!(is_valid_build_arg_key("_FOO_1"));
    assert!(!is_valid_build_arg_key(""));
    assert!(!is_valid_build_arg_key("1ABC"));
    assert!(!is_valid_build_arg_key("A=B"));
    assert!(!is_valid_build_arg_key("DOCKER_HOST"));
    assert!(!is_valid_build_arg_key("docker_config"));
    assert!(!is_valid_build_arg_key("PATH"));
    assert!(!is_valid_build_arg_key("LD_PRELOAD"));
    assert!(!is_valid_build_arg_key("WHARF_TOKEN"));

    assert!(is_valid_build_target("prod"));
    assert!(is_valid_build_target("build_stage-1.2"));
    assert!(!is_valid_build_target(""));
    assert!(!is_valid_build_target("-prod"));
    assert!(!is_valid_build_target("a b"));

    assert!(is_valid_build_secret_id("npmrc"));
    assert!(is_valid_build_secret_id("NPM_TOKEN-1.0"));
    assert!(!is_valid_build_secret_id(""));
    assert!(!is_valid_build_secret_id("-bad"));
    assert!(!is_valid_build_secret_id("a,src=/etc/passwd"));
    assert!(!is_valid_build_secret_id("a=b"));
  }

  #[test]
  fn push_to_validation_and_tag_plan() {
    assert_eq!(
      normalize_registry_host("https://index.docker.io/").unwrap(),
      "docker.io"
    );
    assert_eq!(
      normalize_registry_host("https://index.docker.io/v1/").unwrap(),
      "docker.io"
    );
    assert_eq!(
      normalize_registry_host("REGISTRY-1.DOCKER.IO").unwrap(),
      "docker.io"
    );
    assert_eq!(
      normalize_registry_host("GHCR.IO").unwrap(),
      "ghcr.io"
    );
    assert_eq!(
      normalize_registry_host("registry.example.test:5000").unwrap(),
      "registry.example.test:5000"
    );
    assert!(normalize_registry_host("ghcr.io/org").is_err());
    assert!(normalize_registry_host("bare").is_err());
    assert!(normalize_registry_host("ghcr.io:0").is_err());

    assert_eq!(
      validate_push_to("ghcr.io/org/app").unwrap(),
      "ghcr.io/org/app"
    );
    assert_eq!(
      validate_push_to("alice/web:prod").unwrap(),
      "docker.io/alice/web:prod"
    );
    assert_eq!(
      validate_push_to("registry.example.test:5000/team/app:v1")
        .unwrap(),
      "registry.example.test:5000/team/app:v1"
    );
    assert!(validate_push_to("nginx").is_err());
    assert!(validate_push_to("wharf-build/app").is_err());
    assert!(validate_push_to("ghcr.io/org/app@sha256:abc").is_err());
    assert!(validate_push_to("ghcr.io/Org/App").is_err());

    let (host, repo, refs) =
      push_tags("ghcr.io/org/app", "git-abcdef123456").unwrap();
    assert_eq!(host, "ghcr.io");
    assert_eq!(repo, "ghcr.io/org/app");
    assert_eq!(
      refs,
      ["ghcr.io/org/app:git-abcdef123456", "ghcr.io/org/app:latest"]
    );
    let (_, _, custom) =
      push_tags("ghcr.io/org/app:prod", "build-112233445566")
        .unwrap();
    assert_eq!(
      custom,
      ["ghcr.io/org/app:build-112233445566", "ghcr.io/org/app:prod"]
    );

    let sha = "a".repeat(64);
    let out = format!(
      "The push refers to repository [ghcr.io/org/app]\nlatest: digest: sha256:{sha} size: 1234\n"
    );
    assert_eq!(
      parse_push_digest(&out).as_deref(),
      Some(format!("sha256:{sha}").as_str())
    );
    assert!(parse_push_digest("no digest here").is_none());
  }
}
