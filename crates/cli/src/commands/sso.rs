use super::account::app_account;
use super::output::beijing_time;
use super::output::out;
use super::output::pretty;
use crate::client::CliResult;
use crate::client::Client;
use serde_json::json;
use wharf_api_types::ApiError;

pub(super) async fn sso(
  c: &Client,
  cmd: crate::SsoCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    crate::SsoCmd::Account(cmd) => app_account(c, cmd, j).await,
    crate::SsoCmd::User(cmd) => {
      crate::sso_ops::run_user(c, cmd, j).await
    }
    crate::SsoCmd::Oidc { action, hostname } => {
      crate::sso_ops::run_oidc(c, action, hostname, j).await
    }
    crate::SsoCmd::Email { email, clear } => {
      if email.is_none() && !clear {
        let current: wharf_api_types::view::OidcView =
          c.get("/api/oidc").await?;
        out(j, &json!({"email": current.email}), pretty);
        return Ok(());
      }
      let _: serde_json::Value = c
        .put(
          "/api/oidc/settings",
          &wharf_api_types::view::OidcSettingsRequest {
            email: if clear { None } else { email },
          },
        )
        .await?;
      out(j, &json!({"ok": true}), |_| println!("已保存"));
      Ok(())
    }
    crate::SsoCmd::Test {
      hostname,
      file,
      all,
    } => crate::sso_ops::run_test(c, hostname, file, all, j).await,
    crate::SsoCmd::Refresh { hostname } => {
      crate::sso_ops::run_refresh(c, hostname, j).await
    }
    crate::SsoCmd::RotateKeys {
      target,
      grace,
      immediate,
      finalize,
    } => {
      let print_slot =
        |label: &str,
         slot: &wharf_api_types::view::SsoKeySlotView| {
          let rot = slot
            .rotated_at
            .map(|t| format!("（轮换于 {}）", beijing_time(t)))
            .unwrap_or_default();
          println!("  {label}：当前 {}{rot}", slot.current_id);
          if let (Some(prev), Some(exp)) =
            (&slot.previous_id, slot.previous_expires_at)
          {
            println!(
              "    过渡旧槽：{prev}（截止 {}）",
              beijing_time(exp)
            );
          }
        };
      let print_status =
        |st: &wharf_api_types::view::SsoKeysStatusView| {
          println!("签名私钥状态：");
          print_slot("门禁（Ed25519）", &st.gate);
          print_slot("OIDC（RS256）", &st.oidc);
          if !st.gateways_need_sync.is_empty() {
            println!(
              "  待同步网关：{}",
              st.gateways_need_sync.join("、")
            );
          }
        };
      let Some(target) = target else {
        let st: wharf_api_types::view::SsoKeysStatusView =
          c.get("/api/sso/keys").await?;
        out(j, &st, print_status);
        return Ok(());
      };
      let target = match target.as_str() {
        "gate" => wharf_api_types::view::SsoKeyTarget::Gate,
        "oidc" => wharf_api_types::view::SsoKeyTarget::Oidc,
        "all" => wharf_api_types::view::SsoKeyTarget::All,
        _ => {
          return Err(
            ApiError::invalid("target 只能是 gate、oidc 或 all")
              .into(),
          );
        }
      };
      let grace_secs = grace
        .as_deref()
        .map(crate::token::parse_grace_secs)
        .transpose()?;
      let res: wharf_api_types::view::SsoRotateKeysResult = c
        .post(
          "/api/sso/rotate-keys",
          &wharf_api_types::view::SsoRotateKeysRequest {
            target,
            grace_secs,
            immediate,
            finalize,
          },
        )
        .await?;
      out(j, &res, |r| {
        if !r.rotated.is_empty() {
          println!("已轮换签名私钥：{}", r.rotated.join("、"));
        }
        if !r.finalized.is_empty() {
          println!("已收口过渡旧槽：{}", r.finalized.join("、"));
        }
        if r.revoked {
          println!("已触发全量门禁/OIDC 会话与授权码吊销");
        }
        print_status(&r.status);
        if let Some(next) = &r.next {
          println!("下一步：{next}");
        }
      });
      Ok(())
    }
  }
}
