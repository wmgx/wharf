use super::*;

/// git 构建来源的 `仓库#分支`，和部署记录里的写法一致。
pub fn git_ref(spec: &ServiceSpec) -> Option<String> {
  match &spec.source {
    Source::Build(BuildSource { git: Some(g), .. }) => {
      Some(format!("{}#{}", g.repo, g.reference))
    }
    _ => None,
  }
}

/// 代码来源（本机上传或 git）和相对路径的校验，服务和边缘应用共用。
/// `what` 例如"服务 api"。
pub fn check_code_source(
  what: &str,
  upload: Option<&String>,
  git: Option<&wharf_api_types::spec::GitSource>,
  paths: &[&Option<String>],
) -> Result<(), ApiError> {
  let bad = |m: &str| Err(ApiError::invalid(format!("{what} 的{m}")));
  match (upload, git) {
    (Some(sha), None) => {
      if sha.len() != 64
        || !sha.bytes().all(|c| c.is_ascii_hexdigit())
      {
        return bad("代码包 sha256 不合法");
      }
    }
    (None, Some(git)) => {
      let repo = git.repo.trim();
      if !repo.starts_with("https://")
        || repo.contains(char::is_whitespace)
        || repo.contains('@')
      {
        return Err(
          ApiError::invalid(format!(
            "{what} 的 git 仓库要写 https 地址，不要带账号密码"
          ))
          .with_hint(
            "私有仓库把 token 存成密钥，用 token_secret 引用",
          ),
        );
      }
      if git.reference.trim().is_empty()
        || git.reference.contains(char::is_whitespace)
        || git.reference.starts_with('-')
      {
        return bad("git ref 不合法");
      }
      if let Some(secret) = &git.token_secret {
        crate::api::check_secret_name(secret)?;
      }
      if git.user.as_deref().is_some_and(|user| {
        user.trim().is_empty()
          || user.len() > 64
          || user.contains(|c: char| {
            c.is_control() || matches!(c, ':' | '@')
          })
      }) {
        return bad("git 认证用户名不合法");
      }
    }
    _ => {
      return Err(ApiError::invalid(format!(
        "{what}：代码来源要给出 upload（本机目录）或 git 仓库，二选一"
      )));
    }
  }
  for p in paths.iter().copied().flatten() {
    let p = p.trim_start_matches("./");
    if p.is_empty()
      || p.starts_with('/')
      || p.split('/').any(|seg| seg == "..")
    {
      return bad(&format!("路径 {p} 不合法：要写代码里的相对路径"));
    }
  }
  Ok(())
}

/// 构建来源：代码来源二选一，路径只能是代码里的相对路径。
pub(super) fn check_build(
  name: &str,
  b: &BuildSource,
) -> Result<(), ApiError> {
  let bad = |what: &str| {
    Err(ApiError::invalid(format!("服务 {name} 的{what}")))
  };
  check_code_source(
    &format!("服务 {name}"),
    b.upload.as_ref(),
    b.git.as_ref(),
    &[&b.path, &b.dockerfile],
  )?;
  if b.base.as_deref().is_some_and(|i| {
    i.trim().is_empty() || i.contains(char::is_whitespace)
  }) {
    return bad("基础镜像名不合法");
  }
  if b.start.as_deref().is_some_and(|s| s.trim().is_empty()) {
    return bad("启动命令为空");
  }
  if b.install.as_deref().is_some_and(|s| s.trim().is_empty()) {
    return bad("安装命令为空");
  }
  if let Some(t) = &b.template
    && !wharf_api_types::build::TEMPLATES
      .iter()
      .any(|(id, ..)| id == t)
  {
    return bad(&format!(
      "模板 {t} 不存在，可选：python、node、go、static"
    ));
  }
  if let Some(content) = &b.dockerfile_content {
    if content.trim().is_empty() {
      return bad("Dockerfile 内容为空");
    }
    if b.dockerfile.is_some()
      || b.template.is_some()
      || b.base.is_some()
      || b.start.is_some()
      || b.install.is_some()
    {
      return bad(
        "写了 Dockerfile 内容时，不再用 dockerfile、template、base、start、install",
      );
    }
  }
  if b.build_args.len() > wharf_api_types::build::MAX_BUILD_ARGS {
    return bad(&format!(
      "构建参数不能超过 {} 个",
      wharf_api_types::build::MAX_BUILD_ARGS
    ));
  }
  for (key, value) in &b.build_args {
    if !wharf_api_types::build::is_valid_build_arg_key(key) {
      return bad(&format!(
        "构建参数名 {key} 不合法或属于系统保留变量名"
      ));
    }
    if value.contains('\0')
      || value.len() > wharf_api_types::build::MAX_BUILD_ARG_VALUE
    {
      return bad(&format!("构建参数 {key} 的值不合法或过长"));
    }
    if crate::render::placeholders(value).next().is_some() {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的构建参数 {key} 不能引用密钥占位符"
        ))
        .with_hint(
          "--build-arg 会写入镜像历史，敏感凭据请改用 --build-secret",
        ),
      );
    }
  }
  if let Some(target) = &b.target {
    if !wharf_api_types::build::is_valid_build_target(target) {
      return bad(&format!("构建目标阶段 {target} 不合法"));
    }
    if b.template.is_some()
      || b.base.is_some()
      || b.install.is_some()
      || b.start.is_some()
    {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 指定 target 时不能同时使用内置模板选项"
        ))
        .with_hint(
          "--target 仅用于仓库 Dockerfile 或 --dockerfile-file 的多阶段构建",
        ),
      );
    }
  }
  if b.build_secrets.len() > wharf_api_types::build::MAX_BUILD_SECRETS
  {
    return bad(&format!(
      "构建期密钥不能超过 {} 个",
      wharf_api_types::build::MAX_BUILD_SECRETS
    ));
  }
  for (id, secret) in &b.build_secrets {
    if !wharf_api_types::build::is_valid_build_secret_id(id) {
      return bad(&format!("构建期密钥 id {id} 不合法"));
    }
    crate::api::check_secret_name(secret)?;
  }
  if let Some(push_to) = &b.push_to {
    wharf_api_types::build::validate_push_to(push_to)?;
  }
  Ok(())
}
