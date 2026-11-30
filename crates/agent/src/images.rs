use std::{
  collections::{BTreeMap, BTreeSet},
  time::Duration,
};

use wharf_api_types::{
  ApiError, ErrorCode, agent::LocalImage, host_ops::ImageRemoveResult,
};

use crate::{docker::Docker, exec::Ctx};

const TIMEOUT: Duration = Duration::from_secs(15);
const RM_TIMEOUT: Duration = Duration::from_secs(60);

fn is_vanished_inspect_stderr(stderr: &str) -> bool {
  let mut saw_any = false;
  for line in stderr.lines().map(str::trim).filter(|l| !l.is_empty())
  {
    saw_any = true;
    let lower = line.to_ascii_lowercase();
    if !(lower.contains("no such container")
      || lower.contains("no such image")
      || lower.contains("no such object"))
    {
      return false;
    }
  }
  saw_any
}

fn tolerate_vanished_inspect(
  out: crate::exec::Output,
) -> Result<String, ApiError> {
  if out.success || is_vanished_inspect_stderr(&out.stderr) {
    Ok(out.stdout)
  } else {
    out.check("docker 镜像查询").map(|o| o.stdout)
  }
}

pub async fn list(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<Vec<LocalImage>, ApiError> {
  let run = |args: Vec<&str>| {
    let cmd = docker.cmd().args(args).timeout(TIMEOUT);
    async move {
      Ok::<_, ApiError>(
        cmd.run(ctx).await?.check("docker 镜像查询")?.stdout,
      )
    }
  };
  let run_inspect = |args: Vec<&str>| {
    let cmd = docker.cmd().args(args).timeout(TIMEOUT);
    async move {
      let out = cmd.run(ctx).await?;
      tolerate_vanished_inspect(out)
    }
  };
  let (image_ids, containers) = tokio::try_join!(
    run(vec!["image", "ls", "-aq", "--no-trunc"]),
    run(vec!["ps", "-aq", "--no-trunc"]),
  )?;
  let image_ids: BTreeSet<_> = image_ids
    .lines()
    .map(str::trim)
    .filter(|l| !l.is_empty())
    .collect();
  let containers: Vec<_> = containers
    .lines()
    .map(str::trim)
    .filter(|l| !l.is_empty())
    .collect();
  let (inspect, usage) = tokio::try_join!(
    async {
      if image_ids.is_empty() {
        return Ok(String::new());
      }
      let mut args = vec![
        "image",
        "inspect",
        "-f",
        "{{.Id}}\t{{.Size}}\t{{.Created}}\t{{json .RepoTags}}",
        "--",
      ];
      args.extend(image_ids.iter().copied());
      run_inspect(args).await
    },
    async {
      if containers.is_empty() {
        return Ok(String::new());
      }
      let mut args = vec![
        "container",
        "inspect",
        "-f",
        "{{.Image}}\t{{.Name}}",
        "--",
      ];
      args.extend(containers.iter().copied());
      run_inspect(args).await
    }
  )?;
  let bad_row =
    || ApiError::internal("Docker 镜像或容器信息无法解析");
  let mut used = BTreeMap::<_, Vec<_>>::new();
  for line in usage.lines().filter(|l| !l.trim().is_empty()) {
    let (id, name) = line.split_once('\t').ok_or_else(bad_row)?;
    used
      .entry(id)
      .or_default()
      .push(name.trim_start_matches('/').to_string());
  }
  let mut images = Vec::new();
  for line in inspect.lines().filter(|l| !l.trim().is_empty()) {
    let mut fields = line.splitn(4, '\t');
    let id = fields.next().ok_or_else(bad_row)?;
    let size = fields
      .next()
      .and_then(|s| s.parse().ok())
      .ok_or_else(bad_row)?;
    let created_at = fields
      .next()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_string);
    let mut tags: Vec<String> =
      serde_json::from_str::<Option<Vec<String>>>(
        fields.next().ok_or_else(bad_row)?,
      )
      .map_err(|_| bad_row())?
      .unwrap_or_default();
    if tags.is_empty() {
      tags.push(id.to_string());
    }
    let mut used_by = used.remove(id).unwrap_or_default();
    used_by.sort();
    images.extend(tags.into_iter().map(|image| LocalImage {
      id: id.to_string(),
      image,
      size,
      used_by: used_by.clone(),
      created_at: created_at.clone(),
    }));
  }
  Ok(images)
}

pub(crate) async fn self_image_id(
  docker: &Docker,
  ctx: &Ctx,
) -> Option<String> {
  let raw = crate::adopt::self_image(docker, ctx).await.ok()?;
  if raw.starts_with("sha256:") {
    return Some(raw);
  }
  docker
    .cmd()
    .args(["image", "inspect", "-f", "{{.Id}}", "--", &raw])
    .timeout(TIMEOUT)
    .run(ctx)
    .await
    .ok()
    .filter(|o| o.success)
    .map(|o| o.stdout.trim().to_string())
    .filter(|s| !s.is_empty())
    .or(Some(raw))
}

#[derive(Debug, PartialEq, Eq)]
struct ResolvedTarget {
  image_id: String,
  rmi_arg: String,
  reclaims_layers: bool,
  size: u64,
}

fn resolve_target(
  images: &[LocalImage],
  target: &str,
  self_id: Option<&str>,
) -> Result<ResolvedTarget, ApiError> {
  let target = target.trim();
  if target.is_empty()
    || target.starts_with('-')
    || target.chars().any(char::is_whitespace)
  {
    return Err(ApiError::invalid(format!(
      "镜像引用不合法：{target}"
    )));
  }
  let mut by_id: BTreeMap<&str, (u64, Vec<&str>, BTreeSet<&str>)> =
    BTreeMap::new();
  for row in images {
    let entry = by_id
      .entry(row.id.as_str())
      .or_insert_with(|| (row.size, Vec::new(), BTreeSet::new()));
    if row.image != row.id {
      entry.1.push(row.image.as_str());
    }
    for container in &row.used_by {
      entry.2.insert(container.as_str());
    }
  }

  let mut matched_tag: Option<(&str, &str)> = None;
  for (&id, (_, tags, _)) in &by_id {
    if let Some(&tag) = tags.iter().find(|&&t| t == target) {
      matched_tag = Some((id, tag));
      break;
    }
  }

  let (image_id, tag_match) = if let Some((id, tag)) = matched_tag {
    (id.to_string(), Some(tag.to_string()))
  } else if by_id.contains_key(target) {
    (target.to_string(), None)
  } else {
    let hex = target.strip_prefix("sha256:").unwrap_or(target);
    let prefix_ok =
      hex.len() >= 6 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    if !prefix_ok {
      return Err(
        ApiError::not_found(format!("未找到镜像 {target}"))
          .with_hint(
            "运行 wharf server image ls <服务器> 查看当前镜像",
          ),
      );
    }
    let matches: Vec<&str> = by_id
      .keys()
      .copied()
      .filter(|id| {
        id.strip_prefix("sha256:")
          .unwrap_or(id)
          .starts_with(&hex.to_ascii_lowercase())
      })
      .collect();
    match matches.as_slice() {
      [] => {
        return Err(
          ApiError::not_found(format!("未找到镜像 {target}"))
            .with_hint(
              "运行 wharf server image ls <服务器> 查看当前镜像",
            ),
        );
      }
      [only] => ((*only).to_string(), None),
      many => {
        let preview = many
          .iter()
          .take(4)
          .map(|id| id.strip_prefix("sha256:").unwrap_or(id))
          .map(|id| &id[..id.len().min(12)])
          .collect::<Vec<_>>()
          .join("、");
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("镜像前缀 {target} 匹配到多个镜像：{preview}"),
          )
          .with_hint("请传更长的 ID 前缀或完整标签"),
        );
      }
    }
  };

  let (size, tags, used_set) = &by_id[image_id.as_str()];
  let used_by: Vec<String> =
    used_set.iter().map(|s| (*s).to_string()).collect();
  if self_id.is_some_and(|id| id == image_id)
    || used_by
      .iter()
      .any(|c| matches!(c.as_str(), "wharf-agent" | "wharf-core"))
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("不能删除 Wharf 自身正在使用的镜像 {target}"),
      )
      .with_hint("升级后旧镜像会自动变为未用状态"),
    );
  }
  if !used_by.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "镜像 {target} 正在被容器使用：{}",
          used_by.join("、")
        ),
      )
      .with_hint("先停止并移除相关容器，或更新服务到新镜像后重试"),
    );
  }

  let (rmi_arg, reclaims_layers) = match tag_match {
    Some(tag) if tags.len() > 1 => (tag, false),
    Some(tag) => (tag, true),
    None => (image_id.clone(), true),
  };
  Ok(ResolvedTarget {
    image_id,
    rmi_arg,
    reclaims_layers,
    size: *size,
  })
}

fn parse_rmi_output(stdout: &str) -> (Vec<String>, usize) {
  let mut untagged = Vec::new();
  let mut deleted_layers = 0usize;
  for line in stdout.lines() {
    if let Some(tag) = line.strip_prefix("Untagged:") {
      let tag = tag.trim();
      if !tag.is_empty() {
        untagged.push(tag.to_string());
      }
    } else if line.starts_with("Deleted:") {
      deleted_layers += 1;
    }
  }
  (untagged, deleted_layers)
}

pub async fn remove(
  docker: &Docker,
  target: &str,
  ctx: &Ctx,
) -> Result<ImageRemoveResult, ApiError> {
  let images = list(docker, ctx).await?;
  let self_id = self_image_id(docker, ctx).await;
  let resolved = resolve_target(&images, target, self_id.as_deref())?;
  let out = docker
    .cmd()
    .args(["image", "rm", "--", &resolved.rmi_arg])
    .timeout(RM_TIMEOUT)
    .run(ctx)
    .await?
    .check("docker image rm")?;
  let (untagged, deleted_layers) = parse_rmi_output(&out.stdout);
  Ok(ImageRemoveResult {
    server: String::new(),
    target: target.trim().to_string(),
    image_id: resolved.image_id,
    untagged,
    deleted_layers,
    reclaimed_bytes_estimate: if resolved.reclaims_layers
      && deleted_layers > 0
    {
      resolved.size
    } else {
      0
    },
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_images() -> Vec<LocalImage> {
    vec![
      LocalImage {
        id: "sha256:111111aaaaaa".into(),
        image: "app:v1".into(),
        size: 100,
        used_by: vec![],
        created_at: None,
      },
      LocalImage {
        id: "sha256:111111aaaaaa".into(),
        image: "app:latest".into(),
        size: 100,
        used_by: vec![],
        created_at: None,
      },
      LocalImage {
        id: "sha256:222222bbbbbb".into(),
        image: "db:16".into(),
        size: 200,
        used_by: vec!["db-1".into()],
        created_at: None,
      },
      LocalImage {
        id: "sha256:333333cccccc".into(),
        image: "agent:now".into(),
        size: 50,
        used_by: vec![],
        created_at: None,
      },
    ]
  }

  #[test]
  fn remove_blocks_in_use_and_self_and_untags_shared_id() {
    let images = sample_images();
    assert_eq!(
      resolve_target(&images, "db:16", None).unwrap_err().code,
      ErrorCode::Conflict
    );
    assert_eq!(
      resolve_target(
        &images,
        "agent:now",
        Some("sha256:333333cccccc")
      )
      .unwrap_err()
      .code,
      ErrorCode::Conflict
    );

    let untag_only = resolve_target(&images, "app:v1", None).unwrap();
    assert_eq!(untag_only.rmi_arg, "app:v1");
    assert!(!untag_only.reclaims_layers);

    let by_id = resolve_target(&images, "111111", None).unwrap();
    assert_eq!(by_id.rmi_arg, "sha256:111111aaaaaa");
    assert!(by_id.reclaims_layers);

    let (untagged, deleted) = parse_rmi_output(
      "Untagged: app:v1\nDeleted: sha256:aaa\nDeleted: sha256:bbb\n",
    );
    assert_eq!(untagged, vec!["app:v1"]);
    assert_eq!(deleted, 2);
  }

  #[test]
  fn images_tolerates_vanished_container() {
    let vanished = crate::exec::Output {
      success: false,
      code: Some(1),
      stdout: "sha256:aaa\t/app-1\n".into(),
      stderr:
        "Error response from daemon: No such container: gone123\n"
          .into(),
    };
    assert_eq!(
      tolerate_vanished_inspect(vanished).unwrap(),
      "sha256:aaa\t/app-1\n"
    );

    let real_err = crate::exec::Output {
      success: false,
      code: Some(1),
      stdout: String::new(),
      stderr: "Cannot connect to the Docker daemon\n".into(),
    };
    assert!(tolerate_vanished_inspect(real_err).is_err());
  }
}
