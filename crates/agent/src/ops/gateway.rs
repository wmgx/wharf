use std::{
  collections::{BTreeMap, BTreeSet},
  fs,
  io::ErrorKind,
  path::{Path, PathBuf},
  time::Duration,
};

use wharf_api_types::{
  ApiError,
  agent::{GatewayApply, GatewayRuntime, ProjectUpResult},
};

use crate::{
  docker::{CONFIG_HASH_FILE, io_err, write_private},
  exec::Ctx,
};

use super::{CADDY_ADMIN, Ops, recovery_error};

const MANAGED_GATEWAY_FILES: [&str; 2] = ["link.crt", "link.key"];
const CERTS_SUBDIR: &str = "certs";
const BEARER_SUBDIR: &str = "bearer";
const SNIPPETS_SUBDIR: &str = "extra.d/wharf-managed";

fn is_managed_cert_file(name: &str) -> bool {
  let Some(file) = name.strip_prefix("certs/") else {
    return false;
  };
  let Some(stem) = file
    .strip_suffix(".crt")
    .or_else(|| file.strip_suffix(".key"))
  else {
    return false;
  };
  !stem.is_empty()
    && stem.len() <= 80
    && !stem.starts_with('.')
    && !stem.contains("..")
    && stem.bytes().all(|b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'.' | b'_' | b'-')
    })
}

fn is_managed_bearer_file(name: &str) -> bool {
  let Some(file) = name.strip_prefix("bearer/") else {
    return false;
  };
  let Some(stem) = file.strip_suffix(".json") else {
    return false;
  };
  !stem.is_empty()
    && stem.len() <= 253
    && !stem.starts_with('.')
    && !stem.contains("..")
    && stem.bytes().all(|b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'.' | b'_' | b'-')
    })
}

fn is_managed_snippet(name: &str) -> bool {
  name
    .strip_prefix("extra.d/wharf-managed/")
    .and_then(|name| name.strip_suffix(".caddy"))
    .is_some_and(|stem| {
      wharf_api_types::validate_name("片段", stem).is_ok()
    })
}

fn managed_snippets(
  conf: &Path,
  extra: &BTreeMap<String, String>,
) -> Result<BTreeSet<String>, ApiError> {
  let dir = conf.join(SNIPPETS_SUBDIR);
  if !dir.exists()
    && !extra.keys().any(|name| is_managed_snippet(name))
  {
    return Ok(BTreeSet::new());
  }
  for path in [conf.join("extra.d"), dir.clone()] {
    match fs::symlink_metadata(&path) {
      Ok(meta) if meta.file_type().is_symlink() => {
        return Err(ApiError::invalid("托管片段目录不能是符号链接"));
      }
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(io_err(&path)(e)),
    }
  }
  let mut names: BTreeSet<String> = extra
    .keys()
    .filter(|name| is_managed_snippet(name))
    .cloned()
    .collect();
  let owner = dir.join(".wharf-owner");
  if owner.symlink_metadata().is_err() {
    if names.is_empty() {
      return Ok(names);
    }
    fs::create_dir_all(conf.join("extra.d")).map_err(io_err(&dir))?;
    match fs::create_dir(&dir) {
      Ok(()) => {
        if let Err(error) = write_private(&owner, "") {
          let _ = fs::remove_dir(&dir);
          return Err(error);
        }
      }
      Err(e) if e.kind() == ErrorKind::AlreadyExists => {
        return Err(ApiError::invalid(
          "托管片段目录已存在但未归 Wharf 所有",
        ));
      }
      Err(e) => return Err(io_err(&dir)(e)),
    }
  }
  if !owner.symlink_metadata().map_err(io_err(&owner))?.is_file() {
    return Err(ApiError::invalid(
      "托管片段所有权标记必须是普通文件",
    ));
  }
  match fs::read_dir(&dir) {
    Ok(entries) => {
      for entry in entries {
        let entry = entry.map_err(io_err(&dir))?;
        if let Some(file_name) = entry.file_name().to_str() {
          let name = format!("{SNIPPETS_SUBDIR}/{file_name}");
          if is_managed_snippet(&name) {
            if !entry.file_type().map_err(io_err(&dir))?.is_file() {
              return Err(ApiError::invalid(
                "托管 Caddy 片段必须是普通文件",
              ));
            }
            names.insert(name);
          }
        }
      }
    }
    Err(e) if e.kind() == ErrorKind::NotFound => {}
    Err(e) => return Err(io_err(&dir)(e)),
  }
  Ok(names)
}

fn validate_names(
  extra: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
  for name in extra.keys() {
    if !MANAGED_GATEWAY_FILES.contains(&name.as_str())
      && !is_managed_cert_file(name)
      && !is_managed_bearer_file(name)
      && !is_managed_snippet(name)
    {
      return Err(ApiError::invalid(format!(
        "不支持的网关附属文件：{name}"
      )));
    }
  }
  Ok(())
}

fn remove(path: &Path) -> Result<(), ApiError> {
  match fs::remove_file(path) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
    Err(e) => Err(io_err(path)(e)),
  }
}

struct GatewayFiles {
  conf: PathBuf,
  backups: Vec<(PathBuf, Option<PathBuf>)>,
  cert_changed: bool,
  committed: bool,
}

impl GatewayFiles {
  fn stage(
    conf: &Path,
    caddyfile: &str,
    extra: &BTreeMap<String, String>,
  ) -> Result<Self, ApiError> {
    let mut files = Self {
      conf: conf.to_path_buf(),
      backups: Vec::new(),
      cert_changed: false,
      committed: false,
    };
    let mut cert_names: BTreeSet<String> = extra
      .keys()
      .filter(|name| is_managed_cert_file(name))
      .cloned()
      .collect();
    let certs_dir = conf.join(CERTS_SUBDIR);
    match fs::read_dir(&certs_dir) {
      Ok(entries) => {
        for entry in entries {
          let entry = entry.map_err(io_err(&certs_dir))?;
          let Some(file_name) =
            entry.file_name().to_str().map(str::to_string)
          else {
            continue;
          };
          let rel = format!("{CERTS_SUBDIR}/{file_name}");
          if is_managed_cert_file(&rel) {
            cert_names.insert(rel);
          }
        }
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(io_err(&certs_dir)(e)),
    }
    let has_new_certs =
      extra.keys().any(|name| is_managed_cert_file(name));
    if has_new_certs {
      fs::create_dir_all(&certs_dir).map_err(io_err(&certs_dir))?;
    }
    let mut bearer_names: BTreeSet<String> = extra
      .keys()
      .filter(|name| is_managed_bearer_file(name))
      .cloned()
      .collect();
    let bearer_dir = conf.join(BEARER_SUBDIR);
    match fs::read_dir(&bearer_dir) {
      Ok(entries) => {
        for entry in entries {
          let entry = entry.map_err(io_err(&bearer_dir))?;
          let Some(file_name) =
            entry.file_name().to_str().map(str::to_string)
          else {
            continue;
          };
          let rel = format!("{BEARER_SUBDIR}/{file_name}");
          if is_managed_bearer_file(&rel) {
            bearer_names.insert(rel);
          }
        }
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(io_err(&bearer_dir)(e)),
    }
    let has_new_bearer =
      extra.keys().any(|name| is_managed_bearer_file(name));
    if has_new_bearer {
      fs::create_dir_all(&bearer_dir).map_err(io_err(&bearer_dir))?;
    }
    let managed: Vec<String> = MANAGED_GATEWAY_FILES
      .iter()
      .map(|s| (*s).to_string())
      .chain(cert_names)
      .chain(bearer_names)
      .chain(managed_snippets(conf, extra)?)
      .collect();
    for name in std::iter::once("Caddyfile".to_string())
      .chain(managed.iter().cloned())
    {
      let path = conf.join(&name);
      let old = match fs::read_to_string(&path) {
        Ok(old) => Some(old),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(io_err(&path)(e)),
      };
      let backup = if let Some(old) = &old {
        let backup = conf.join(format!("{name}.prev"));
        write_private(&backup, old)?;
        Some(backup)
      } else {
        None
      };
      if name != "Caddyfile" && !is_managed_snippet(&name) {
        files.cert_changed |=
          old.as_deref() != extra.get(&name).map(String::as_str);
      }
      files.backups.push((path, backup));
    }
    // 校验看到的文件必须与应用成功后留在磁盘上的一致。
    for name in &managed {
      let path = conf.join(name);
      if let Some(content) = extra.get(name) {
        write_private(&path, content)?;
      } else {
        remove(&path)?;
      }
    }
    write_private(&conf.join("Caddyfile.next"), caddyfile)?;
    Ok(files)
  }

  fn activate(&self) -> Result<(), ApiError> {
    let current = self.conf.join("Caddyfile");
    fs::rename(self.conf.join("Caddyfile.next"), &current)
      .map_err(io_err(&current))
  }

  fn commit(mut self, hash: &str) -> Result<(), ApiError> {
    write_private(&self.conf.join(CONFIG_HASH_FILE), hash)?;
    self.committed = true;
    Ok(())
  }
}

impl Drop for GatewayFiles {
  fn drop(&mut self) {
    for (path, backup) in &self.backups {
      let result = match (self.committed, backup) {
        (true, Some(backup)) => remove(backup),
        (true, None) => Ok(()),
        (false, Some(backup)) => {
          fs::rename(backup, path).map_err(io_err(path))
        }
        (false, None) => remove(path),
      };
      if let Err(error) = result {
        tracing::error!("清理网关配置失败：{}", error.message);
      }
    }
    if let Err(error) = remove(&self.conf.join("Caddyfile.next")) {
      tracing::error!("清理网关待校验配置失败：{}", error.message);
    }
    let _ = fs::remove_dir(self.conf.join(CERTS_SUBDIR));
    let _ = fs::remove_dir(self.conf.join(BEARER_SUBDIR));
  }
}

impl Ops {
  pub(super) async fn gateway_runtime(
    &self,
    project: &str,
    caddy: bool,
    ctx: &Ctx,
  ) -> Result<GatewayRuntime, ApiError> {
    if !project.starts_with("wharf-gw-") {
      return Err(ApiError::invalid("只能查询 Wharf 网关容器"));
    }
    let service = if caddy { "caddy" } else { "cloudflared" };
    let state = self.docker.one_status(project, ctx).await?;
    let container = state
      .containers
      .iter()
      .find(|c| c.service == service && c.is_running())
      .ok_or_else(|| ApiError::not_found("网关容器未运行"))?;
    let out = self
      .docker
      .cmd()
      .args([
        "container",
        "inspect",
        "--format",
        "{{.Config.Image}}|{{.Image}}",
        "--",
        &container.name,
      ])
      .timeout(Duration::from_secs(10))
      .run(ctx)
      .await?
      .check("docker container inspect")?;
    let (image, id) = out
      .stdout
      .trim()
      .split_once('|')
      .ok_or_else(|| ApiError::internal("无法读取网关容器镜像"))?;
    let digest = self.docker.image_digest(image, id, ctx).await;
    let plugins = if caddy {
      let out = self
        .docker
        .cmd()
        .args([
          "exec",
          "--",
          &container.name,
          "caddy",
          "list-modules",
          "--skip-standard",
        ])
        .timeout(Duration::from_secs(10))
        .run(ctx)
        .await;
      out.ok().filter(|o| o.success).map(|o| {
        o.stdout
          .lines()
          .map(str::trim)
          .filter(|line| {
            !line.is_empty()
              && line.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                  || matches!(b, b'.' | b'_' | b'-')
              })
          })
          .take(256)
          .map(str::to_owned)
          .collect()
      })
    } else {
      None
    };
    Ok(GatewayRuntime {
      image: image.into(),
      digest,
      plugins,
    })
  }

  pub(super) async fn gateway_apply(
    &self,
    apply: &GatewayApply,
    ctx: &Ctx,
  ) -> Result<ProjectUpResult, ApiError> {
    validate_names(&apply.extra_files)?;
    let up = &apply.up;
    let conf = self.docker.project_dir(&up.project).join("conf");
    fs::create_dir_all(&conf).map_err(io_err(&conf))?;

    let before = self.docker.one_status(&up.project, ctx).await?;
    let compose_changed =
      before.hash.as_deref() != Some(up.hash.as_str());
    let running = before.all_running();

    let mut warnings = Vec::new();
    let previous = if running && compose_changed {
      self
        .previous_for_rollback(&up.project, ctx, &mut warnings)
        .await?
    } else {
      None
    };
    let images = vec![apply.image.clone()];
    let mut activated = false;
    let result = async {
      if !running || compose_changed {
        self
          .docker
          .pull(&apply.image, &up.pull, ctx, &mut warnings)
          .await?;
      }
      let files = GatewayFiles::stage(
        &conf,
        &apply.caddyfile,
        &apply.extra_files,
      )?;
      ctx.say("校验 Caddy 配置");
      let helper = crate::helper::name("caddy-validate");
      let cmd = crate::helper::run_cmd(&self.docker, &helper)
        .args(["--network", "none", "-v"])
        .arg(format!("{}:/etc/caddy:ro", conf.display()))
        .args([
          apply.image.as_str(),
          "caddy",
          "validate",
          "--config",
          "/etc/caddy/Caddyfile.next",
          "--adapter",
          "caddyfile",
        ])
        .timeout(Duration::from_secs(60));
      crate::helper::run_and_cleanup(&self.docker, &helper, cmd, ctx)
        .await?
        .check("caddy validate")?;

      files.activate()?;
      activated = true;
      let result = if running && !compose_changed {
        ctx.say("热重载 Caddy");
        // 配置文本不变时，证书换了也要让 Caddy 重新加载。
        self
          .caddy_reload(&up.project, files.cert_changed, ctx)
          .await?;
        let state = self.docker.one_status(&up.project, ctx).await?;
        ProjectUpResult {
          containers: state.containers,
          images: self.docker.image_info(&images, ctx).await,
          warnings,
          retired: vec![],
        }
      } else {
        self
          .finish_up(
            up,
            &images,
            &Default::default(),
            warnings,
            10,
            ctx,
          )
          .await?
      };
      files.commit(&apply.caddyfile_hash)?;
      Ok::<_, ApiError>(result)
    }
    .await;
    // GatewayFiles 的守卫已经还原文件，旧容器现在才能读取旧配置。
    match (result, activated, previous) {
      (Ok(result), _, _) => Ok(result),
      (Err(error), true, _) if running && !compose_changed => {
        let recover = ctx.detached_with_progress();
        recover.say("热重载失败，恢复旧网关配置");
        Err(
          match self.caddy_reload(&up.project, true, &recover).await {
            Ok(()) => error,
            Err(back) => recovery_error(error, back, "旧网关配置"),
          },
        )
      }
      (Err(error), true, Some(previous)) => {
        let recover = ctx.detached_with_progress();
        recover.say(format!("{}，恢复旧网关", error.message));
        Err(
          self
            .restore_project(
              &up.project,
              &previous,
              &recover,
              error,
              "旧网关",
              wharf_api_types::compose::parse_compose_max_grace_secs(
                &up.compose,
              ),
            )
            .await,
        )
      }
      (Err(error), _, previous) => Err(
        self.restore_before_up(previous.as_ref(), ctx, error).await,
      ),
    }
  }

  /// `force`：配置没变也重载（Caddy 默认会跳过），证书管理随之重新开始。
  pub(super) async fn caddy_reload(
    &self,
    project: &str,
    force: bool,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    self
      .docker
      .compose(project)
      .args([
        "exec",
        "-T",
        "caddy",
        "caddy",
        "reload",
        "--config",
        "/etc/caddy/Caddyfile",
        "--adapter",
        "caddyfile",
        "--address",
        CADDY_ADMIN,
      ])
      .args(force.then_some("--force"))
      .timeout(Duration::from_secs(60))
      .run(ctx)
      .await?
      .check("caddy reload")?;
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn managed_snippet_staging_preserves_manual_files_and_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path();
    let manual = conf.join("extra.d/site.caddy");
    let rel = "extra.d/wharf-managed/demo.caddy";
    let managed = conf.join(rel);
    write_private(&manual, "manual").unwrap();
    let initial = GatewayFiles::stage(
      conf,
      "caddy",
      &BTreeMap::from([(rel.into(), "old".into())]),
    )
    .unwrap();
    initial.activate().unwrap();
    initial.commit("old-hash").unwrap();
    {
      let _staged = GatewayFiles::stage(
        conf,
        "caddy",
        &BTreeMap::from([(rel.into(), "new".into())]),
      )
      .unwrap();
      assert_eq!(fs::read_to_string(&managed).unwrap(), "new");
    }
    assert_eq!(fs::read_to_string(&managed).unwrap(), "old");
    let staged =
      GatewayFiles::stage(conf, "caddy", &BTreeMap::new()).unwrap();
    staged.activate().unwrap();
    staged.commit("hash").unwrap();
    assert!(!managed.exists());
    assert_eq!(fs::read_to_string(manual).unwrap(), "manual");
  }

  #[test]
  fn gateway_validation_cannot_reuse_omitted_certificate_files() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path();
    let config = "tls /etc/caddy/link.crt /etc/caddy/link.key";
    write_private(&conf.join("Caddyfile"), config).unwrap();
    write_private(&conf.join("link.crt"), "旧证书").unwrap();
    write_private(&conf.join("link.key"), "旧文件").unwrap();

    let extra =
      BTreeMap::from([("link.crt".into(), "替换证书".into())]);
    let files = GatewayFiles::stage(conf, config, &extra).unwrap();
    assert!(!conf.join("link.key").exists());
    // 校验缺文件失败时，下一次启动仍能读取原来的证书和私钥。
    drop(files);
    assert_eq!(
      fs::read_to_string(conf.join("link.crt")).unwrap(),
      "旧证书"
    );
    assert_eq!(
      fs::read_to_string(conf.join("link.key")).unwrap(),
      "旧文件"
    );
  }

  #[test]
  fn gateway_extra_files_reject_unsafe_names_restore_and_clean_up() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path();
    let old = BTreeMap::from([
      ("link.crt".into(), "旧证书".into()),
      ("link.key".into(), "旧文件".into()),
    ]);
    for name in ["../pwn", "Caddyfile", "foo.txt"] {
      assert!(
        validate_names(&BTreeMap::from([(
          name.into(),
          String::new()
        )]))
        .is_err()
      );
    }
    assert_eq!(fs::read_dir(conf).unwrap().count(), 0);

    let new = BTreeMap::from([
      ("link.crt".into(), "新证书".into()),
      ("link.key".into(), "新文件".into()),
    ]);
    // 模拟 validate 返回错误：丢弃暂存，首次部署写入的文件一并删除。
    drop(GatewayFiles::stage(conf, "待校验", &new).unwrap());
    assert_eq!(fs::read_dir(conf).unwrap().count(), 0);
    let files = GatewayFiles::stage(conf, "旧配置", &old).unwrap();
    files.activate().unwrap();
    files.commit("old").unwrap();
    let files = GatewayFiles::stage(conf, "新配置", &new).unwrap();
    for name in MANAGED_GATEWAY_FILES {
      assert_eq!(
        fs::read_to_string(conf.join(name)).unwrap(),
        new[name]
      );
      assert_eq!(
        fs::metadata(conf.join(name)).unwrap().permissions().mode()
          & 0o777,
        0o600
      );
    }
    drop(files);
    for name in MANAGED_GATEWAY_FILES {
      assert_eq!(
        fs::read_to_string(conf.join(name)).unwrap(),
        old[name]
      );
      assert!(!conf.join(format!("{name}.prev")).exists());
    }
    assert_eq!(
      fs::read_to_string(conf.join("Caddyfile")).unwrap(),
      "旧配置"
    );
    assert_eq!(
      fs::read_to_string(conf.join(CONFIG_HASH_FILE)).unwrap(),
      "old"
    );
    let empty = BTreeMap::new();
    let files =
      GatewayFiles::stage(conf, "没有隧道", &empty).unwrap();
    files.activate().unwrap();
    files.commit("new").unwrap();
    assert!(
      MANAGED_GATEWAY_FILES
        .iter()
        .all(|name| !conf.join(name).exists())
    );
  }

  #[test]
  fn gateway_certs_dir_validates_writes_rolls_back_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    for bad in [
      "certs/../evil.crt",
      "certs/sub/a.crt",
      "certs/.hidden.crt",
      "certs/a..b.crt",
      "certs/UPPER.crt",
      "certs/gw.pem",
      "certs/.crt",
    ] {
      assert!(
        validate_names(&BTreeMap::from([(
          bad.into(),
          String::new()
        )]))
        .is_err(),
        "{bad}"
      );
    }

    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path();
    let v1 = BTreeMap::from([
      ("certs/gw.crt".into(), "CERT_V1".into()),
      ("certs/gw.key".into(), "KEY_V1".into()),
    ]);
    assert!(validate_names(&v1).is_ok());

    // 首次校验失败回滚：连空 certs 目录一并清掉。
    drop(GatewayFiles::stage(conf, "cfg1", &v1).unwrap());
    assert_eq!(fs::read_dir(conf).unwrap().count(), 0);

    // 首次提交成功，权限 0600，cert_changed 为 true。
    let files = GatewayFiles::stage(conf, "cfg1", &v1).unwrap();
    assert!(files.cert_changed);
    files.activate().unwrap();
    files.commit("h1").unwrap();
    for (k, v) in &v1 {
      let path = conf.join(k);
      assert_eq!(fs::read_to_string(&path).unwrap(), *v);
      assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }

    // 内容相同再次下发，cert_changed 应为 false。
    let files = GatewayFiles::stage(conf, "cfg1", &v1).unwrap();
    assert!(!files.cert_changed);
    files.activate().unwrap();
    files.commit("h1").unwrap();

    // 轮换证书失败回滚，应完整恢复旧证书。
    let v2 = BTreeMap::from([
      ("certs/gw.crt".into(), "CERT_V2".into()),
      ("certs/gw.key".into(), "KEY_V2".into()),
      ("certs/route-0123456789abcdef.crt".into(), "R_CERT".into()),
      ("certs/route-0123456789abcdef.key".into(), "R_KEY".into()),
    ]);
    let files = GatewayFiles::stage(conf, "cfg2", &v2).unwrap();
    assert!(files.cert_changed);
    drop(files);
    assert_eq!(
      fs::read_to_string(conf.join("certs/gw.crt")).unwrap(),
      "CERT_V1"
    );
    assert!(!conf.join("certs/route-0123456789abcdef.crt").exists());

    // 清空自带证书后提交，旧文件与空 certs 目录自动清理，且 cert_changed 为 true。
    let empty = BTreeMap::new();
    let files = GatewayFiles::stage(conf, "cfg3", &empty).unwrap();
    assert!(files.cert_changed);
    files.activate().unwrap();
    files.commit("h3").unwrap();
    assert!(!conf.join("certs").exists());
  }

  #[test]
  fn gateway_bearer_dir_validates_writes_rolls_back_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    for bad in [
      "bearer/../evil.json",
      "bearer/sub/a.json",
      "bearer/.hidden.json",
      "bearer/a..b.json",
      "bearer/UPPER.json",
      "bearer/jwks.txt",
      "bearer/.json",
    ] {
      assert!(
        validate_names(&BTreeMap::from([(
          bad.into(),
          String::new()
        )]))
        .is_err(),
        "{bad}"
      );
    }

    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path();
    let v1 = BTreeMap::from([
      ("bearer/jwks.json".into(), r#"{"keys":[]}"#.into()),
      (
        "bearer/ai.example.test.json".into(),
        r#"{"app":"k1"}"#.into(),
      ),
    ]);
    assert!(validate_names(&v1).is_ok());

    drop(GatewayFiles::stage(conf, "cfg1", &v1).unwrap());
    assert_eq!(fs::read_dir(conf).unwrap().count(), 0);

    let files = GatewayFiles::stage(conf, "cfg1", &v1).unwrap();
    assert!(files.cert_changed);
    files.activate().unwrap();
    files.commit("h1").unwrap();
    for (k, v) in &v1 {
      let path = conf.join(k);
      assert_eq!(fs::read_to_string(&path).unwrap(), *v);
      assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }

    let files = GatewayFiles::stage(conf, "cfg1", &v1).unwrap();
    assert!(!files.cert_changed);
    files.activate().unwrap();
    files.commit("h1").unwrap();

    let empty = BTreeMap::new();
    let files = GatewayFiles::stage(conf, "cfg2", &empty).unwrap();
    assert!(files.cert_changed);
    files.activate().unwrap();
    files.commit("h2").unwrap();
    assert!(!conf.join("bearer").exists());
  }
}

#[cfg(test)]
#[tokio::test]
async fn gateway_rebuild_failure_restores_conf_before_old_compose() {
  let (dir, docker) = crate::docker::fake_docker(
    r#"
case "$1:$2:$6" in
  ps:-a:*) echo '{"Names":"gateway-caddy-1","Labels":"com.docker.compose.project=wharf-gw-gw","State":"running"}';;
  ps:-aq:*) echo container-id;;
  inspect:*) echo 'caddy:1|old-image';;
  compose:-p:config) echo 'caddy:1';;
  compose:-p:up)
    if grep -q NEW "$5"; then echo 'port conflict' >&2; exit 1; fi
    grep -q OLD projects/wharf-gw-gw/conf/Caddyfile && test -f retagged && touch recovered;;
  image:inspect:*) echo 'new-image|[]';;
  tag:old-image:*) grep -q OLD projects/wharf-gw-gw/conf/Caddyfile && touch retagged;;
  pull:*|run:*|create:*|start:*|rm:*|logs:*) ;;
  *) exit 2;;
esac
"#,
  );
  let ops = Ops::new(
    docker.clone(),
    crate::report::Reporter::new(docker.clone(), None),
    String::new(),
    crate::host_shell::HostShell::prepare(
      docker.clone(),
      "s1".into(),
    )
    .await,
    dir.path().into(),
  );
  let project = "wharf-gw-gw";
  docker.write_compose(project, "OLD").unwrap();
  docker.write_hash(project, "old").unwrap();
  let conf = docker.project_dir(project).join("conf");
  fs::create_dir(&conf).unwrap();
  write_private(&conf.join("Caddyfile"), "OLD").unwrap();
  let apply: GatewayApply = serde_json::from_value(serde_json::json!({
    "up":{"project":project,"compose":"NEW","hash":"new",
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":1}},
    "image":"caddy:1","caddyfile":"NEW","caddyfile_hash":"new"
  })).unwrap();
  let error = ops
    .gateway_apply(&apply, &Ctx::detached())
    .await
    .unwrap_err();
  assert!(error.message.contains("已恢复旧网关"));
  assert!(dir.path().join("recovered").is_file());
  let old = docker.previous(project).unwrap();
  assert_eq!((&*old.compose, &*old.hash), ("OLD", "old"));
}
