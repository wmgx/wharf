//! 脚本任务复用的运行环境。定义里不含任务代码、环境变量和仓库凭据。
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
  ApiError,
  agent::{NODE_IMAGE, PYTHON_IMAGE, PullPolicy, SHELL_IMAGE},
  view::ScriptRuntime,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Spec {
  pub lang: ScriptRuntime,
  pub base: String,
  #[serde(default)]
  pub deps: String,
  #[serde(default)]
  pub apt: Vec<String>,
}

impl ScriptRuntime {
  pub fn key(self) -> &'static str {
    match self {
      Self::Shell => "shell",
      Self::Python => "python",
      Self::Node => "node",
    }
  }

  pub fn image(self) -> &'static str {
    match self {
      Self::Shell => SHELL_IMAGE,
      Self::Python => PYTHON_IMAGE,
      Self::Node => NODE_IMAGE,
    }
  }
}

pub const BUILTINS: [ScriptRuntime; 3] = [
  ScriptRuntime::Shell,
  ScriptRuntime::Python,
  ScriptRuntime::Node,
];

pub fn builtin(name: &str) -> Option<Spec> {
  BUILTINS
    .into_iter()
    .find(|lang| lang.key() == name)
    .map(|lang| Spec {
      lang,
      base: lang.image().into(),
      deps: String::new(),
      apt: vec![],
    })
}

pub fn validate_name(name: &str) -> Result<(), ApiError> {
  if !(2..=31).contains(&name.len())
    || !name.as_bytes()[0].is_ascii_lowercase()
  {
    return Err(ApiError::invalid(
      "运行环境名称须以小写字母开头，长度 2 到 31",
    ));
  }
  crate::validate_name("运行环境", name)
}

pub fn valid_image_id(id: &str) -> bool {
  id.strip_prefix("sha256:").is_some_and(|s| {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
  })
}

impl Spec {
  pub fn validate(&self) -> Result<(), ApiError> {
    if self.base.len() > 255
      || !self.base.starts_with(|c: char| c.is_ascii_alphanumeric())
      || !self
        .base
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
      || self
        .base
        .split_once('@')
        .is_some_and(|(_, d)| !valid_image_id(d))
    {
      return Err(ApiError::invalid("基础镜像名称无效"));
    }
    if self.apt.len() > 128
      || self.apt.iter().any(|p| {
        p.len() > 128
          || !p.starts_with(|c: char| c.is_ascii_alphanumeric())
          || !p.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b"._+-".contains(&b)
          })
      })
    {
      return Err(ApiError::invalid("系统包名称无效或超过 128 个"));
    }
    if self.deps.len() > 16 * 1024 {
      return Err(ApiError::invalid("依赖清单不能超过 16KB"));
    }
    if self.deps.trim().is_empty() {
      return Ok(());
    }
    match self.lang {
      ScriptRuntime::Shell => {
        return Err(ApiError::invalid("Shell 仅支持系统包"));
      }
      ScriptRuntime::Node => {
        let packages: BTreeMap<String, String> =
          serde_json::from_str(&self.deps).map_err(|_| {
            ApiError::invalid("依赖须为包名到版本号的 JSON 对象")
          })?;
        if packages.iter().any(|(key, v)| {
          key.is_empty()
            || key.starts_with(['-', '.', '/'])
            || !key.bytes().all(|b| {
              b.is_ascii_alphanumeric() || b"@/._-".contains(&b)
            })
            || v.trim().is_empty()
            || v.contains([':', '/', '\\', '@'])
            || v.chars().any(char::is_control)
        }) {
          return Err(ApiError::invalid(
            "Node 依赖须填写包名和版本范围",
          ));
        }
      }
      ScriptRuntime::Python => {
        if self.deps.lines().any(|line| {
          let pkg = line.split('#').next().unwrap_or("").trim();
          !pkg.is_empty()
            && (!pkg.starts_with(|c: char| c.is_ascii_alphanumeric())
              || pkg.contains([':', '/', '\\', '@', '\0']))
        }) {
          return Err(ApiError::invalid(
            "Python 依赖须填写包名和版本范围",
          ));
        }
      }
    }
    Ok(())
  }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Job {
  Prepare {
    name: String,
    spec: Spec,
    #[serde(default)]
    force: bool,
    pull: Box<PullPolicy>,
    #[serde(default)]
    mirrors: BTreeMap<String, String>,
  },
  Remove {
    name: String,
  },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Image {
  pub id: String,
  pub size: u64,
  #[serde(default)]
  pub cached: bool,
}
