//! 计划空跑校验的纯函数归类与判定逻辑。
//! 总原则：宁可少拦，不可误拦；仅“证据确凿且与执行时机无关”才标 `will_fail`。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
};

use wharf_api_types::{
  ErrorCode,
  agent::{Listen, PullPolicy},
  plan::{PreflightCheck, PreflightFinding, PreflightLevel},
};

use crate::pins::ImageObservation;

use super::targets::{ExpectedBind, PortTarget};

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

/// 拆分镜像引用为 `(registry, path)`，规则与 agent `docker::split_image` 保持一致。
pub(super) fn split_image_ref(image: &str) -> (String, String) {
  let name = match image.find('@') {
    Some(i) => &image[..i],
    None => {
      let last_slash = image.rfind('/').map_or(0, |i| i + 1);
      match image[last_slash..].find(':') {
        Some(i) => &image[..last_slash + i],
        None => image,
      }
    }
  };
  let (raw_registry, path) = match name.split_once('/') {
    Some((first, rest))
      if first.contains('.')
        || first.contains(':')
        || first == "localhost" =>
    {
      (first.to_string(), rest.to_string())
    }
    _ => ("docker.io".to_string(), name.to_string()),
  };
  let registry = match raw_registry.to_ascii_lowercase().as_str() {
    "docker.io" | "index.docker.io" | "registry-1.docker.io" => {
      "docker.io".to_string()
    }
    _ => raw_registry,
  };
  let path = if registry == "docker.io" && !path.contains('/') {
    format!("library/{path}")
  } else {
    path
  };
  (registry, path)
}

/// 判断是否“证据确凿的标签不存在”：
/// 1) 不能仅查询了镜像源（须命中原仓库）；
/// 2) 仓库明确返回 `manifest unknown`（排除 `name unknown` 与笼统 404）；
/// 3) 携带了该仓库凭据，或能确认仓库本身可匿名访问（Docker Hub 官方 `library/*` 或 agent 实测可匿名访问）。
pub(crate) fn is_definitive_image_not_found(
  image: &str,
  why: &str,
  policy: &PullPolicy,
) -> bool {
  let (registry, path) = split_image_ref(image);
  if policy.mirrors_only
    && policy
      .mirrors
      .get(&registry)
      .is_some_and(|mirrors| !mirrors.is_empty())
  {
    return false;
  }
  let last = why.rsplit('；').next().unwrap_or(why);
  let origin = if registry == "docker.io" {
    "registry-1.docker.io"
  } else {
    registry.as_str()
  };
  if let Some((host, _)) = last.split_once('：')
    && !host.trim().eq_ignore_ascii_case(origin)
  {
    return false;
  }
  let lower = last.to_ascii_lowercase();
  if lower.contains("name unknown")
    || lower.contains("name_unknown")
    || lower.contains("unauthorized")
    || lower.contains("denied")
    || lower.contains("401")
    || lower.contains("403")
    || lower.contains("429")
    || lower.contains("timed out")
    || lower.contains("timeout")
  {
    return false;
  }
  let manifest_missing = lower.contains("manifest unknown")
    || lower.contains("manifest_unknown");
  if !manifest_missing {
    return false;
  }
  let cred_key =
    wharf_api_types::build::normalize_registry_host(&registry)
      .unwrap_or_else(|_| registry.to_ascii_lowercase());
  let has_cred = policy.creds.contains_key(&cred_key);
  let known_anonymous = (registry == "docker.io"
    && path.starts_with("library/"))
    || last.contains("仓库可匿名访问");
  has_cred || known_anonymous
}

pub(super) fn classify_image_error(
  image: &str,
  why: &str,
  policy: Option<&PullPolicy>,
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
  if policy
    .is_some_and(|p| is_definitive_image_not_found(image, why, p))
  {
    return (
      PreflightLevel::WillFail,
      "镜像标签不存在",
      crate::pins::registry_hint(last)
        .unwrap_or("检查镜像名和标签是否正确，修正后重新生成计划"),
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
      PreflightLevel::MayFail,
      "镜像仓库返回 404（未确认标签不存在，可能需登录或受镜像源影响）",
      "检查镜像名与标签；若为私有仓库请先配置凭据或宿主机登录",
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

#[allow(clippy::too_many_arguments)]
pub(super) fn classify_image_observation(
  address: &str,
  label: &str,
  server: &str,
  image: &str,
  outcome: &ImageObservation,
  explicit_platform: Option<&str>,
  fallback_target_platform: Option<&str>,
  policy: Option<&PullPolicy>,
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
        let (level, summary, hint) =
          classify_image_error(image, why, policy);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum AddrConflict {
  None,
  Uncertain,
  Definite,
}

/// 绑定地址冲突判定：
/// - 精确同地址，或双方同为 IPv4 且含 `0.0.0.0` 通配 -> `Definite`（`will_fail`）；
/// - 涉及 `::` 与 IPv4（无法从 `/proc/net/tcp6` 区分 `IPV6_V6ONLY`）或 `*` -> `Uncertain`（`may_fail`）；
/// - 不同具体地址 -> `None`。
pub(super) fn addr_conflict(
  wanted: &str,
  listening: &str,
) -> AddrConflict {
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
  let star = |s: &str| s.is_empty() || s == "*";
  if star(&a) || star(&b) {
    return AddrConflict::Uncertain;
  }
  if a == b {
    return AddrConflict::Definite;
  }
  let v4_any = |s: &str| s == "0.0.0.0";
  let v6_any = |s: &str| s == "::";
  let is_v4 =
    |s: &str| s.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4());
  let is_v6 =
    |s: &str| s.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
  if (v4_any(&a) && is_v4(&b)) || (is_v4(&a) && v4_any(&b)) {
    return AddrConflict::Definite;
  }
  if (v6_any(&a) && is_v4(&b)) || (is_v4(&a) && v6_any(&b)) {
    return AddrConflict::Uncertain;
  }
  if (v6_any(&a) && is_v6(&b)) || (is_v6(&a) && v6_any(&b)) {
    return AddrConflict::Uncertain;
  }
  AddrConflict::None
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

  type PortConflict<'a> =
    (AddrConflict, &'a ExpectedBind, &'a Listen);
  let mut out = Vec::new();
  for target in targets {
    let mut best: BTreeMap<(String, u16), PortConflict<'_>> =
      BTreeMap::new();
    for want in &target.ports {
      for listen in listens {
        if !listen.proto.eq_ignore_ascii_case(&want.proto)
          || listen.port != want.port
        {
          continue;
        }
        let conflict = addr_conflict(&want.addr, &listen.addr);
        if conflict == AddrConflict::None {
          continue;
        }
        if listen.project.as_deref().is_some_and(|p| {
          target.allow_projects.contains(p)
            || target.allow_project_ports.contains(&(
              p.to_string(),
              want.proto.clone(),
              want.port,
            ))
        }) || listen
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
        let key = (want.proto.clone(), want.port);
        let replace =
          best.get(&key).is_none_or(|(prev, _, _)| conflict > *prev);
        if replace {
          best.insert(key, (conflict, want, listen));
        }
      }
    }
    for (_, (conflict, want, listen)) in best {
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
      let (level, message, hint) = match conflict {
        AddrConflict::Definite => (
          PreflightLevel::WillFail,
          format!(
            "{} 需要绑定服务器 {server} 的 {proto} 端口 {}（{}），但已被 {owner} 在 {}:{} 占用",
            target.label,
            want.port,
            want.addr,
            listen.addr,
            listen.port
          ),
          Some(
            "释放占用该端口的进程/容器，或改用其他宿主机端口后重新生成计划"
              .into(),
          ),
        ),
        AddrConflict::Uncertain => (
          PreflightLevel::MayFail,
          format!(
            "{} 需要绑定服务器 {server} 的 {proto} 端口 {}（{}），但可能已被 {owner} 在 {}:{} 占用",
            target.label,
            want.port,
            want.addr,
            listen.addr,
            listen.port
          ),
          Some(
            "若该监听开启了 IPV6_V6ONLY 则不会冲突；不阻断执行，建议确认端口占用"
              .into(),
          ),
        ),
        AddrConflict::None => continue,
      };
      out.push(PreflightFinding {
        address: target.address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Port,
        level,
        message,
        hint,
      });
    }
  }
  out
}

/// 裁剪受限令牌可见的端口占用说明：范围外项目/容器/宿主机进程统一脱敏为“被其他程序占用”。
pub(super) fn redact_port_message(
  message: &str,
  allowed: &BTreeSet<String>,
) -> String {
  for marker in ["，但已被 ", "，但可能已被 "] {
    let Some((prefix, rest)) = message.split_once(marker) else {
      continue;
    };
    let Some((owner, _)) = rest.split_once(" 在 ") else {
      continue;
    };
    let in_scope = owner
      .strip_prefix("项目 ")
      .map(|name| name.split('（').next().unwrap_or(name).trim())
      .is_some_and(|svc| allowed.contains(svc));
    if in_scope {
      return message.to_string();
    }
    let replacement = if marker.contains("可能") {
      "，但可能被其他程序占用"
    } else {
      "，但被其他程序占用"
    };
    return format!("{prefix}{replacement}");
  }
  message.to_string()
}
