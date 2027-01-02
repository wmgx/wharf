use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, plan::PlanRequest, view::SecretView,
};

use super::{
  output::{out, pretty},
  plan_apply::plan_and_maybe_apply,
};
use crate::{
  ApplyFlags, SecretCmd,
  client::{CliResult, Client, read_secret, seg},
  print,
};

/// 密钥预览：不读也不显示值，只说新建、覆盖还是删除，以及谁在用。
async fn secret_preview(
  c: &Client,
  name: &str,
  deleting: bool,
  j: bool,
) -> CliResult<()> {
  let list: Vec<SecretView> = c.get("/api/secrets").await?;
  let before = list
    .iter()
    .find(|s| s.name == name)
    .map(|s| json!({"name": s.name, "used_by": s.used_by, "value": "（旧值）"}))
    .unwrap_or(Value::Null);
  if deleting && before.is_null() {
    return Err(
      ApiError::not_found(format!("密钥 {name} 不存在")).into(),
    );
  }
  let after = if deleting {
    Value::Null
  } else {
    json!({"name": name, "used_by": before["used_by"], "value": "（新值）"})
  };
  crate::preview::show(j, &format!("secret/{name}"), &before, &after)
}

pub(super) async fn secret(
  c: &Client,
  cmd: SecretCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    SecretCmd::List { detail, prefix } => {
      let path = prefix.map_or_else(
        || "/api/secrets".into(),
        |prefix| format!("/api/secrets?prefix={}", seg(&prefix)),
      );
      let v: Vec<SecretView> = c.get(&path).await?;
      out(j || detail, &v, |v| v.iter().for_each(print_secret));
      Ok(())
    }
    SecretCmd::Refs { name } => {
      crate::catalog::refs(c, &format!("secret/{name}"), j).await
    }
    SecretCmd::Import(args) => {
      crate::secret_import::run(c, args, j).await
    }
    SecretCmd::Unused { include_system } => {
      let v: Vec<SecretView> = c
        .get(&format!(
          "/api/secrets?unused=1&include_system={include_system}"
        ))
        .await?;
      out(j, &v, |rows| {
        for row in rows {
          print_secret(row);
          if !row.managed && row.system.is_none() {
            println!("  wharf secret rm {}", row.name);
          }
        }
      });
      Ok(())
    }
    SecretCmd::Rotate {
      name,
      keep_days,
      apply,
    } => {
      let value = read_secret(&format!("{name} 的新值："))?;
      let response = c
        .post(
          &format!("/api/secrets/{}/rotate", seg(&name)),
          &json!({ "value": value, "keep_days": keep_days }),
        )
        .await?;
      finish_secret_rotation(c, response, apply, j).await
    }
    SecretCmd::Rollback { name, apply } => {
      let response = c
        .post(
          &format!("/api/secrets/{}/rollback", seg(&name)),
          &json!({}),
        )
        .await?;
      finish_secret_rotation(c, response, apply, j).await
    }
    SecretCmd::ClearOld { name } => {
      let v: Value = c
        .delete(&format!("/api/secrets/{}/previous", seg(&name)))
        .await?;
      out(j, &v, |v| {
        if v["cleared"] == true {
          println!("已清除 {name} 的旧值");
        } else {
          println!("{name} 没有保留的旧值");
        }
      });
      Ok(())
    }
    SecretCmd::Show { name } => {
      let v: Vec<SecretView> = c.get("/api/secrets").await?;
      let row =
        v.into_iter().find(|s| s.name == name).ok_or_else(|| {
          ApiError::not_found(format!("密钥 {name} 不存在"))
        })?;
      out(j, &row, print_secret);
      Ok(())
    }
    SecretCmd::Restrict {
      name,
      services,
      clear,
    } => {
      if services.is_empty() && !clear {
        let secrets: Vec<SecretView> = c.get("/api/secrets").await?;
        let secret = secrets
          .into_iter()
          .find(|secret| secret.name == name)
          .ok_or_else(|| {
            ApiError::not_found(format!("密钥 {name} 不存在"))
          })?;
        out(
          j,
          &json!({"name": name, "services": secret.allowed_services}),
          pretty,
        );
        return Ok(());
      }
      let allowed = (!clear).then_some(services);
      let v: Option<Vec<String>> = c
        .put(
          &format!("/api/secrets/{}/restriction", seg(&name)),
          &allowed,
        )
        .await?;
      out(j, &v, |v| match v {
        Some(services) => {
          println!("{name}：仅限 {}", services.join("、"))
        }
        None => println!("已清除 {name} 的服务名单"),
      });
      Ok(())
    }
    SecretCmd::LeakCheck { repo } => {
      let v: Value = c
        .post_timeout(
          "/api/secret-leak-check",
          &json!({ "repo": repo }),
          Duration::from_secs(180),
        )
        .await?;
      pretty(&v);
      Ok(())
    }
    SecretCmd::Set {
      name,
      generate: true,
      ..
    } => {
      let v: SecretView = c
        .post(
          &format!("/api/secrets/{}/generate", seg(&name)),
          &json!({}),
        )
        .await?;
      out(j, &v, |v| println!("已生成密钥 {}", v.name));
      Ok(())
    }
    SecretCmd::Set {
      name,
      dry_run: true,
      ..
    } => secret_preview(c, &name, false, j).await,
    SecretCmd::Rm {
      name,
      dry_run: true,
    } => secret_preview(c, &name, true, j).await,
    SecretCmd::Set { name, .. } => {
      let prompt = if name.starts_with("BASIC_AUTH_") {
        "登录保护账号（用户名:密码）：".to_string()
      } else {
        format!("{name} 的值：")
      };
      let value = read_secret(&prompt)?;
      let v: SecretView = c
        .put(
          &format!("/api/secrets/{}", seg(&name)),
          &json!({ "value": value }),
        )
        .await?;
      out(j, &v, |v| println!("已设置密钥 {}", v.name));
      Ok(())
    }
    SecretCmd::Rm { name, .. } => {
      let v: Value =
        c.delete(&format!("/api/secrets/{}", seg(&name))).await?;
      out(j, &v, |_| println!("已删除密钥 {name}"));
      Ok(())
    }
  }
}

async fn finish_secret_rotation(
  c: &Client,
  response: wharf_api_types::view::RotateSecretResponse,
  flags: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  if flags.apply && response.needs_plan {
    if !j && !print::is_quiet() {
      pretty(&response);
    }
    return plan_and_maybe_apply(c, PlanRequest::default(), flags, j)
      .await;
  }
  if !print::is_quiet() {
    pretty(&response);
  }
  Ok(())
}

fn print_secret(secret: &SecretView) {
  match &secret.allowed_services {
    Some(services) => {
      println!("{}\t仅限 {}", secret.name, services.join("、"))
    }
    None => println!("{}", secret.name),
  }
}
