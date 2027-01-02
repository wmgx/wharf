//! 计划空跑校验的宿主机维度纯函数判定：磁盘安全线、挂载目录与 Compose 错误归类。

use std::collections::BTreeSet;

use wharf_api_types::{
  agent::{
    Disk, PreflightComposeResult, PreflightMountKind,
    PreflightMountResult, PreflightMountState,
  },
  plan::{PreflightCheck, PreflightFinding, PreflightLevel},
};

/// 磁盘不足统一降为 `may_fail`，唯一例外是剩余不足 100 MiB。
const HARD_MIN_FREE_BYTES: u64 = 100 * 1024 * 1024;
const WARN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const WARN_PCT_CAP_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

pub(super) fn evaluate_disk(
  server: &str,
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
  let mut out = Vec::new();
  for (label, sample) in
    [("数据盘", disk), ("Docker 存储盘", docker_disk)]
  {
    let Some(d) = sample else {
      continue;
    };
    if d.free < HARD_MIN_FREE_BYTES {
      out.push(PreflightFinding {
        address: address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Disk,
        level: PreflightLevel::WillFail,
        message: format!(
          "服务器 {server} {label}仅剩 {} MiB，低于安全下限 100 MiB",
          d.free / MIB
        ),
        hint: Some(format!(
          "先清理服务器空间（wharf server prune {server}）后再部署"
        )),
      });
    } else if d.free < WARN_FREE_BYTES {
      let free_text = if d.free < GIB {
        format!("{} MiB", d.free / MIB)
      } else {
        format!("{:.1} GiB", d.free as f64 / GIB as f64)
      };
      out.push(PreflightFinding {
        address: address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Disk,
        level: PreflightLevel::MayFail,
        message: format!(
          "服务器 {server} {label}仅剩 {free_text}，低于建议安全线（2 GiB）"
        ),
        hint: Some(format!(
          "建议先运行 wharf server prune {server} 清理空间"
        )),
      });
    } else if d.total > 0
      && d.free.saturating_mul(10) < d.total
      && d.free < WARN_PCT_CAP_BYTES
    {
      out.push(PreflightFinding {
        address: address.clone(),
        server: Some(server.to_string()),
        check: PreflightCheck::Disk,
        level: PreflightLevel::MayFail,
        message: format!(
          "服务器 {server} {label}仅剩 {:.1} GiB（剩余不足 10%）",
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
        let reason = m
          .detail
          .as_deref()
          .unwrap_or("agent 无法在计划阶段只读访问该路径");
        out.push(PreflightFinding {
          address: m.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::Unchecked,
          message: format!(
            "服务器 {server} 未检查挂载路径 {}（{reason}）",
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
            // 迁移、接管、克隆会在执行阶段才写入数据，这里不能断定会失败。
            level: PreflightLevel::MayFail,
            message: format!(
              "Compose 挂载路径 {} 目前在服务器 {server} 上不存在",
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

pub(super) fn classify_compose_error(detail: &str) -> PreflightLevel {
  let lower = detail.to_ascii_lowercase();
  // 文件缺失、环境变量未设置、守护进程或命令环境问题一律归为 may_fail，不误阻断。
  if lower.contains("no such file or directory")
    || lower.contains("not found")
    || lower.contains("permission denied")
    || lower.contains("cannot connect to the docker daemon")
    || lower.contains("is not a docker command")
    || lower.contains("unknown flag")
    || lower.contains("unknown shorthand flag")
    || lower.contains("required variable")
    || lower.contains("variable is not set")
    || lower.contains("env_file")
    || lower.contains("env file")
    || lower.contains("timed out")
    || lower.contains("timeout")
    || lower.contains("operation not permitted")
  {
    return PreflightLevel::MayFail;
  }
  // 只有明确的 YAML 解析或 Compose 结构/schema 错误才标 will_fail。
  if lower.contains("yaml:")
    || lower.contains("additional property")
    || lower.contains("must be a ")
    || lower.contains("must be one of")
    || lower.contains("does not match")
    || lower.contains("invalid type")
    || lower.contains("cannot unmarshal")
    || lower.contains("mapping values are not allowed")
    || lower.contains("did not find expected")
    || lower.contains("found unexpected")
    || lower.contains("top-level object must be a mapping")
    || lower.contains("services must be a mapping")
    || lower.contains("is required")
    || lower.contains("duplicate key")
    || lower.contains("invalid interpolation format")
  {
    return PreflightLevel::WillFail;
  }
  PreflightLevel::MayFail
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
    let level = classify_compose_error(detail);
    let hint = if level == PreflightLevel::WillFail {
      Some("修正 Compose 语法和字段后重新生成计划".into())
    } else {
      Some(
        "Compose 预检报错非明确语法错误，不阻断部署，建议核对配置"
          .into(),
      )
    };
    out.push(PreflightFinding {
      address: item.address.clone(),
      server: Some(server.to_string()),
      check: PreflightCheck::Compose,
      level,
      message: format!("Compose 语法校验失败：{detail}"),
      hint,
    });
  }
  out
}
