//! 计划空跑校验的纯函数归类与判定逻辑。

use std::{collections::BTreeSet, net::IpAddr};

use wharf_api_types::{
  ErrorCode,
  agent::{
    Disk, Listen, PreflightComposeResult, PreflightMountKind,
    PreflightMountResult, PreflightMountState,
  },
  plan::{PreflightCheck, PreflightFinding, PreflightLevel},
};

use crate::pins::ImageObservation;

use super::targets::PortTarget;

/// 磁盘空间安全线，与升级前体检保持一致：
/// 控制面机 < 1 GiB / 普通机 < 512 MiB 为会失败；< 2 GiB（或剩余 < 10% 且 < 5 GiB）为可能失败。
const CORE_MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
const NODE_MIN_FREE_BYTES: u64 = 512 * 1024 * 1024;
const WARN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const WARN_PCT_CAP_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

pub(super) fn normalize_platform(raw: &str) -> Option<String> {
  let lower = raw.trim().to_ascii_lowercase();
  let (os, rest) = lower.split_once('/')?;
  if os.is_empty() || rest.is_empty() || os == "unknown" {
    return None;
  }
  let (arch, variant) = match rest.split_once('/') {
    Some((a, v)) => (a, Some(v)),
    None => (rest, None),
  };
  if arch.is_empty() || arch == "unknown" {
    return None;
  }
  let arch = match arch {
    "x86_64" => "amd64",
    "aarch64" => "arm64",
    other => other,
  };
  match variant {
    None | Some("") => Some(format!("{os}/{arch}")),
    Some("v8") if arch == "arm64" => Some(format!("{os}/{arch}")),
    Some(v) => Some(format!("{os}/{arch}/{v}")),
  }
}

pub(super) fn platform_matches(
  supported: &str,
  target: &str,
) -> bool {
  match (normalize_platform(supported), normalize_platform(target)) {
    (Some(a), Some(b)) => a == b,
    _ => supported.eq_ignore_ascii_case(target),
  }
}

pub(super) fn classify_image_error(
  why: &str,
) -> (PreflightLevel, &'static str, &'static str) {
  let last = why.rsplit('；').next().unwrap_or(why);
  let lower = last.to_ascii_lowercase();
  if lower.contains("timed out")
    || lower.contains("timeout")
    || last.contains("超时")
    || lower.contains("deadline")
  {
    return (
      PreflightLevel::MayFail,
      "镜像仓库请求超时",
      "网络抖动不阻断部署；稍后可重新 plan 核验镜像版本",
    );
  }
  if lower.contains("http 429")
    || lower.contains("(429")
    || lower.contains("too many requests")
    || lower.contains("toomanyrequests")
    || lower.contains("rate limit")
  {
    return (
      PreflightLevel::MayFail,
      "镜像仓库触发限流（HTTP 429）",
      crate::pins::registry_hint(last)
        .unwrap_or("更换镜像源或配置私有仓库凭据；限流不阻断部署"),
    );
  }
  if lower.contains("http 404")
    || lower.contains("(404")
    || lower.contains("404 not found")
    || lower.contains("manifest unknown")
    || lower.contains("manifest_unknown")
    || lower.contains("name unknown")
    || lower.contains("name_unknown")
  {
    return (
      PreflightLevel::WillFail,
      "镜像或标签不存在（HTTP 404）",
      crate::pins::registry_hint(last)
        .unwrap_or("检查镜像名和标签是否正确，修正后重新生成计划"),
    );
  }
  if lower.contains("http 401")
    || lower.contains("http 403")
    || lower.contains("(401")
    || lower.contains("(403")
    || last.contains("仓库要求登录")
    || last.contains("认证信息不完整")
  {
    return (
      PreflightLevel::MayFail,
      "镜像仓库需要鉴权或仓库名不存在",
      crate::pins::registry_hint(last).unwrap_or(
        "如为私有仓库请先运行 wharf ops registry set 配置凭据",
      ),
    );
  }
  (
    PreflightLevel::MayFail,
    "镜像仓库暂不可达",
    "网络或仓库异常不阻断部署；稍后可重试 plan",
  )
}

pub(super) fn classify_image_observation(
  address: &str,
  label: &str,
  server: &str,
  image: &str,
  outcome: &ImageObservation,
  explicit_platform: Option<&str>,
  fallback_target_platform: Option<&str>,
) -> Option<PreflightFinding> {
  match outcome {
    ImageObservation::TimedOut => Some(PreflightFinding {
      address: address.to_string(),
      server: Some(server.to_string()),
      check: PreflightCheck::Image,
      level: PreflightLevel::MayFail,
      message: format!(
        "{label} 的镜像 {image} 仓库校验超时，仅警告不阻断部署"
      ),
      hint: Some(
        "稍后重试 plan 或检查目标服务器到镜像仓库的网络".into(),
      ),
    }),
    ImageObservation::Missing => Some(PreflightFinding {
      address: address.to_string(),
      server: Some(server.to_string()),
      check: PreflightCheck::Image,
      level: PreflightLevel::Unchecked,
      message: format!("{label} 的镜像 {image} 未收到仓库校验结果"),
      hint: None,
    }),
    ImageObservation::RpcError { code, message } => {
      let (level, text, hint) = match code {
        ErrorCode::AgentOffline => (
          PreflightLevel::Unchecked,
          format!(
            "服务器 {server} 离线，未检查 {label} 的镜像 {image}"
          ),
          None,
        ),
        ErrorCode::Timeout | ErrorCode::Cancelled => (
          PreflightLevel::MayFail,
          format!(
            "{label} 的镜像 {image} 仓库校验超时，仅警告不阻断部署"
          ),
          Some("网络抖动不阻断部署；稍后可重试 plan".into()),
        ),
        _ => (
          PreflightLevel::MayFail,
          format!(
            "{label} 的镜像 {image} 无法完成仓库校验：{message}"
          ),
          Some("网络或仓库异常不阻断部署；稍后可重试 plan".into()),
        ),
      };
      Some(PreflightFinding {
        address: address.to_string(),
        server: Some(server.to_string()),
        check: PreflightCheck::Image,
        level,
        message: text,
        hint,
      })
    }
    ImageObservation::Resolved(found) => {
      if found.digest.is_none() {
        let Some(why) = found.error.as_deref() else {
          return Some(PreflightFinding {
            address: address.to_string(),
            server: Some(server.to_string()),
            check: PreflightCheck::Image,
            level: PreflightLevel::Unchecked,
            message: format!(
              "{label} 的镜像 {image} 未返回摘要或错误信息"
            ),
            hint: None,
          });
        };
        let (level, summary, hint) = classify_image_error(why);
        return Some(PreflightFinding {
          address: address.to_string(),
          server: Some(server.to_string()),
          check: PreflightCheck::Image,
          level,
          message: format!(
            "{label} 的镜像 {image}：{summary}（{why}）"
          ),
          hint: Some(hint.to_string()),
        });
      }
      let target = explicit_platform
        .or(found.host_platform.as_deref())
        .or(fallback_target_platform);
      if let (Some(platforms), Some(target)) =
        (found.platforms.as_deref(), target)
        && !platforms.is_empty()
        && !platforms.iter().any(|p| platform_matches(p, target))
      {
        return Some(PreflightFinding {
          address: address.to_string(),
          server: Some(server.to_string()),
          check: PreflightCheck::Image,
          level: PreflightLevel::WillFail,
          message: format!(
            "{label} 的镜像 {image} 仅支持 {}，与目标架构 {target} 不符",
            platforms.join("、")
          ),
          hint: Some(format!(
            "更换支持 {target} 的镜像标签，或改部署到架构匹配的服务器"
          )),
        });
      }
      None
    }
  }
}

pub(super) fn addrs_conflict(wanted: &str, listening: &str) -> bool {
  let normalize = |raw: &str| -> String {
    let trimmed =
      raw.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
      return ip.to_canonical().to_string();
    }
    trimmed.to_string()
  };
  let a = normalize(wanted);
  let b = normalize(listening);
  let dual_any = |s: &str| matches!(s, "" | "*" | "::");
  if dual_any(&a) || dual_any(&b) {
    return true;
  }
  let is_v6 =
    |s: &str| s.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
  if a == "0.0.0.0" {
    return !is_v6(&b);
  }
  if b == "0.0.0.0" {
    return !is_v6(&a);
  }
  a == b
}

pub(super) fn evaluate_ports(
  server: &str,
  targets: &[PortTarget],
  listens: Option<&[Listen]>,
  ports_error: Option<&str>,
) -> Vec<PreflightFinding> {
  if targets.is_empty() {
    return vec![];
  }
  let Some(listens) = listens else {
    let reason = ports_error.unwrap_or("无法读取宿主机监听端口");
    return targets
      .iter()
      .map(|t| PreflightFinding {
        address: t.address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Port,
        level: PreflightLevel::Unchecked,
        message: format!(
          "服务器 {server} 未检查{}的端口占用：{reason}",
          t.label
        ),
        hint: None,
      })
      .collect();
  };

  let mut out = Vec::new();
  for target in targets {
    let mut reported = BTreeSet::new();
    for want in &target.ports {
      for listen in listens {
        if !listen.proto.eq_ignore_ascii_case(&want.proto)
          || listen.port != want.port
        {
          continue;
        }
        if !addrs_conflict(&want.addr, &listen.addr) {
          continue;
        }
        if listen
          .project
          .as_deref()
          .is_some_and(|p| target.allow_projects.contains(p))
          || listen
            .container
            .as_deref()
            .is_some_and(|c| target.allow_containers.contains(c))
        {
          continue;
        }
        if listen.project.is_none()
          && listen.container.is_none()
          && target
            .ignore_unlabeled
            .contains(&(want.proto.clone(), want.port))
        {
          continue;
        }
        if !reported.insert((want.proto.clone(), want.port)) {
          continue;
        }
        let owner = match (&listen.project, &listen.container) {
          (Some(p), Some(c)) if p != c => {
            format!("项目 {p}（容器 {c}）")
          }
          (Some(p), _) => format!("项目 {p}"),
          (None, Some(c)) => format!("容器 {c}"),
          (None, None) if !listen.process.is_empty() => {
            format!("进程 {}", listen.process)
          }
          (None, None) => "宿主机进程".to_string(),
        };
        let proto = want.proto.to_ascii_uppercase();
        out.push(PreflightFinding {
          address: target.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Port,
          level: PreflightLevel::WillFail,
          message: format!(
            "{} 需要绑定服务器 {server} 的 {proto} 端口 {}（{}），但已被 {owner} 在 {}:{} 占用",
            target.label, want.port, want.addr, listen.addr, listen.port
          ),
          hint: Some(
            "释放占用该端口的进程/容器，或改用其他宿主机端口后重新生成计划"
              .into(),
          ),
        });
      }
    }
  }
  out
}

pub(super) fn evaluate_disk(
  server: &str,
  is_core: bool,
  disk: Option<Disk>,
  docker_disk: Option<Disk>,
  missing_reason: &str,
) -> Vec<PreflightFinding> {
  let address = format!("server/{server}");
  if disk.is_none() && docker_disk.is_none() {
    return vec![PreflightFinding {
      address,
      server: Some(server.to_string()),
      check: PreflightCheck::Disk,
      level: PreflightLevel::Unchecked,
      message: format!(
        "服务器 {server} {missing_reason}，未检查磁盘安全线"
      ),
      hint: None,
    }];
  }
  let hard_min = if is_core {
    CORE_MIN_FREE_BYTES
  } else {
    NODE_MIN_FREE_BYTES
  };
  let mut out = Vec::new();
  for (label, sample) in
    [("数据盘", disk), ("Docker 存储盘", docker_disk)]
  {
    let Some(d) = sample else {
      continue;
    };
    if d.free < hard_min {
      out.push(PreflightFinding {
        address: address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Disk,
        level: PreflightLevel::WillFail,
        message: format!(
          "服务器 {server} {label}仅剩 {} MiB，低于安全下限 {} MiB",
          d.free / MIB,
          hard_min / MIB
        ),
        hint: Some(format!(
          "先清理服务器空间（wharf server prune {server}）后再部署"
        )),
      });
    } else if d.free < WARN_FREE_BYTES
      || (d.total > 0
        && d.free.saturating_mul(10) < d.total
        && d.free < WARN_PCT_CAP_BYTES)
    {
      out.push(PreflightFinding {
        address: address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Disk,
        level: PreflightLevel::MayFail,
        message: format!(
          "服务器 {server} {label}仅剩 {:.1} GiB，低于建议安全线（2 GiB）",
          d.free as f64 / GIB as f64
        ),
        hint: Some(format!(
          "建议先运行 wharf server prune {server} 清理空间"
        )),
      });
    }
  }
  out
}

pub(super) fn evaluate_mounts(
  server: &str,
  mounts: &[PreflightMountResult],
  ensure_dirs: &BTreeSet<(String, String)>,
) -> Vec<PreflightFinding> {
  let mut out = Vec::new();
  for m in mounts {
    let clean = m.path.trim_end_matches('/').to_string();
    let will_create =
      ensure_dirs.contains(&(server.to_string(), clean));
    match (m.kind, m.state) {
      (_, PreflightMountState::Ok) => {}
      (_, PreflightMountState::Unreachable) => {
        out.push(PreflightFinding {
          address: m.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::Unchecked,
          message: format!(
            "服务器 {server} 的 agent 运行在容器内，未挂载 {}，计划阶段无法只读校验（执行时仍会校验）",
            m.path
          ),
          hint: None,
        });
      }
      (
        PreflightMountKind::ExternalDir,
        PreflightMountState::Missing,
      ) => {
        out.push(PreflightFinding {
          address: m.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::WillFail,
          message: format!(
            "外部挂载目录 {} 在服务器 {server} 上不存在",
            m.path
          ),
          hint: Some(
            "先在目标服务器创建该目录，或修正外部挂载路径后重新生成计划"
              .into(),
          ),
        });
      }
      (
        PreflightMountKind::ExternalDir,
        PreflightMountState::NotDir,
      ) => {
        let detail = m
          .detail
          .as_deref()
          .map(|d| format!("（{d}）"))
          .unwrap_or_default();
        out.push(PreflightFinding {
          address: m.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::WillFail,
          message: format!(
            "外部挂载 {} 在服务器 {server} 上不是合法目录{detail}",
            m.path
          ),
          hint: Some(
            "外部挂载须指向已有且不含符号链接的真实目录".into(),
          ),
        });
      }
      (
        PreflightMountKind::ManagedDir,
        PreflightMountState::NotDir,
      ) => {
        let detail = m
          .detail
          .as_deref()
          .map(|d| format!("（{d}）"))
          .unwrap_or_default();
        out.push(PreflightFinding {
          address: m.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::WillFail,
          message: format!(
            "目标目录 {} 在服务器 {server} 上冲突{detail}",
            m.path
          ),
          hint: Some(
            "清理冲突的非目录文件或符号链接后重新生成计划".into(),
          ),
        });
      }
      (
        PreflightMountKind::ManagedDir,
        PreflightMountState::Missing,
      ) => {
        if m.detail.as_deref().is_some_and(|d| d.contains("根目录"))
        {
          out.push(PreflightFinding {
            address: m.address.clone(),
            server: Some(server.to_string()),
            check: PreflightCheck::Mount,
            level: PreflightLevel::WillFail,
            message: format!(
              "服务器 {server} 缺少受管数据根目录（{}）",
              m.path
            ),
            hint: Some(
              "检查目标服务器 /srv 目录是否已创建并正确挂载到 agent"
                .into(),
            ),
          });
        } else if !will_create {
          out.push(PreflightFinding {
            address: m.address.clone(),
            server: Some(server.to_string()),
            check: PreflightCheck::Mount,
            level: PreflightLevel::MayFail,
            message: format!(
              "目标目录 {} 在服务器 {server} 上不存在，本次计划未包含建目录步骤",
              m.path
            ),
            hint: Some(
              "确认数据目录是否被手动删除；如仍需空目录，启动时 Docker 会以 root 新建"
                .into(),
            ),
          });
        }
      }
      (
        PreflightMountKind::ComposeBind,
        PreflightMountState::Missing,
      ) => {
        if m.must_exist {
          out.push(PreflightFinding {
            address: m.address.clone(),
            server: Some(server.to_string()),
            check: PreflightCheck::Mount,
            level: PreflightLevel::WillFail,
            message: format!(
              "Compose 挂载路径 {} 在服务器 {server} 上不存在",
              m.path
            ),
            hint: Some(
              "先在目标服务器准备该文件/目录，或修改 Compose volumes 配置"
                .into(),
            ),
          });
        } else {
          out.push(PreflightFinding {
            address: m.address.clone(),
            server: Some(server.to_string()),
            check: PreflightCheck::Mount,
            level: PreflightLevel::MayFail,
            message: format!(
              "Compose 挂载路径 {} 在服务器 {server} 上不存在，启动时 Docker 会自动创建空目录",
              m.path
            ),
            hint: Some(
              "若预期挂载已有文件或目录，请先在目标服务器创建".into(),
            ),
          });
        }
      }
      (
        PreflightMountKind::ComposeBind,
        PreflightMountState::NotDir,
      ) => {
        let detail = m
          .detail
          .as_deref()
          .map(|d| format!("（{d}）"))
          .unwrap_or_default();
        out.push(PreflightFinding {
          address: m.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::MayFail,
          message: format!(
            "Compose 挂载路径 {} 在服务器 {server} 上无法访问{detail}",
            m.path
          ),
          hint: None,
        });
      }
    }
  }
  out
}

pub(super) fn evaluate_compose(
  server: &str,
  results: &[PreflightComposeResult],
) -> Vec<PreflightFinding> {
  let mut out = Vec::new();
  for item in results {
    if item.ok {
      continue;
    }
    let detail = item
      .error
      .as_deref()
      .unwrap_or("docker compose config 校验失败");
    out.push(PreflightFinding {
      address: item.address.clone(),
      server: Some(server.to_string()),
      check: PreflightCheck::Compose,
      level: PreflightLevel::WillFail,
      message: format!("Compose 语法校验失败：{detail}"),
      hint: Some("修正 Compose 语法和字段后重新生成计划".into()),
    });
  }
  out
}
