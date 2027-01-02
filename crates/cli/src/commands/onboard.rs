use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode, plan::PlanRequest, spec::Change,
  view::JoinInfo,
};

use super::{output::out, plan_apply::plan_output};
use crate::{
  ApplyFlags,
  client::{CliError, CliResult, Client, seg},
};

pub(crate) fn parse_server_mapping(
  raw: &str,
) -> Result<(String, String), String> {
  let (old, new) = raw
    .split_once('=')
    .filter(|(old, new)| !old.is_empty() && !new.is_empty())
    .ok_or_else(|| "映射格式为 旧名=新名".to_string())?;
  Ok((old.into(), new.into()))
}

pub(super) async fn onboard(
  c: &Client,
  name: &str,
  copy_from: &str,
  network: Option<&str>,
  wait_online: u64,
  apply: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  use wharf_api_types::view::ServerView;
  if name == copy_from {
    return Err(ApiError::invalid("开荒模板须来自另一台机器").into());
  }
  if j && wait_online > 0 {
    return Err(
      ApiError::invalid(
        "JSON 模式请先取得加入命令，机器上线后再执行开荒计划",
      )
      .into(),
    );
  }
  let source: ServerView =
    c.get(&format!("/api/servers/{}", seg(copy_from))).await?;
  let url = format!("/api/servers/{}", seg(name));
  let mut target: ServerView = match c.get(&url).await {
    Ok(view) => view,
    Err(CliError::Api(err)) if err.code == ErrorCode::NotFound => {
      let info: JoinInfo =
        c.post("/api/servers", &json!({"name":name})).await?;
      out(j, &info, |info| {
        for (kind, command) in &info.commands {
          println!("[{kind}]\n{command}");
        }
        println!("机器加入后再次执行本命令即可预览基线和组网。");
      });
      if wait_online == 0 {
        return Ok(());
      }
      c.get(&url).await?
    }
    Err(error) => return Err(error),
  };
  if !target.online && wait_online > 0 {
    target = tokio::time::timeout(
      std::time::Duration::from_secs(wait_online),
      async {
        loop {
          let current: ServerView = c.get(&url).await?;
          if current.online {
            return Ok::<_, CliError>(current);
          }
          tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
      },
    )
    .await
    .map_err(|_| {
      ApiError::invalid("等待新机器上线超时，可在机器加入后重试")
    })??;
  }
  if !target.online {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "机器未上线，请完成加入后重试",
      )
      .with_hint(format!(
        "加入凭据过期时可运行 wharf server add {name}"
      ))
      .into(),
    );
  }
  let settings =
    onboard_settings(target.settings, source.settings, network)?;
  plan_output(
    c,
    PlanRequest {
      changes: vec![Change::UpdateServer {
        name: name.to_owned(),
        settings,
      }],
      ..Default::default()
    },
    apply,
    j,
    vec![],
    None,
  )
  .await
}

fn onboard_settings(
  mut settings: wharf_api_types::spec::ServerSettings,
  source: wharf_api_types::spec::ServerSettings,
  network: Option<&str>,
) -> CliResult<wharf_api_types::spec::ServerSettings> {
  use wharf_api_types::spec::NetworkMode;
  settings.baseline = source.baseline;
  settings.network_mode = match network {
    None => settings.network_mode,
    Some("auto") => None,
    Some("tailscale") => Some(NetworkMode::Tailscale),
    Some("lan") => Some(NetworkMode::Lan),
    Some("public") => Some(NetworkMode::Public),
    _ => return Err(ApiError::invalid("网络模式无效").into()),
  };
  Ok(settings)
}

#[cfg(test)]
#[path = "onboard_tests.rs"]
mod tests;
