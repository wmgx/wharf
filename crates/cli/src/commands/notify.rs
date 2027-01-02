use super::output::out;
use super::output::out_quiet;
use crate::NotifyCmd;
use crate::WebhookCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::Value;
use serde_json::json;
use wharf_api_types::view::NotifyChannelView;
use wharf_api_types::view::NotifyTargetPatch;
use wharf_api_types::view::NotifyTargetRequest;
use wharf_api_types::view::NotifyTargetView;
use wharf_api_types::view::NotifyTestRequest;
use wharf_api_types::view::NotifyTestResult;
use wharf_api_types::view::WebhookTestRequest;
use wharf_api_types::view::WebhookTestResult;

pub(super) async fn notify(
  c: &Client,
  cmd: NotifyCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    NotifyCmd::List => {
      let rows: Vec<NotifyChannelView> =
        c.get("/api/notify/channels").await?;
      out_quiet(
        j,
        &rows,
        |rows| rows.iter().map(|r| r.id.clone()).collect(),
        |rows| {
          for r in rows {
            let status = if r.configured {
              if r.signed {
                "已配置（已签名）"
              } else {
                "已配置"
              }
            } else {
              "未配置"
            };
            let missing = if r.missing_secrets.is_empty() {
              String::new()
            } else {
              format!("  缺少：{}", r.missing_secrets.join(", "))
            };
            println!(
              "{:<10} {:<12} {:<16}{missing}",
              r.id, r.name, status
            );
          }
        },
      );
      Ok(())
    }
    NotifyCmd::Test { channel } => {
      let res: NotifyTestResult = c
        .post("/api/notify/test", &NotifyTestRequest { channel })
        .await?;
      out(j, &res, |res| {
        for ch in &res.channels {
          if ch.ok {
            let code = ch
              .status
              .map(|s| format!(" HTTP {s}"))
              .unwrap_or_default();
            println!(
              "{:<10} 成功{code}（{} ms）",
              ch.channel, ch.duration_ms
            );
          } else {
            println!(
              "{:<10} 失败（{} ms）：{}",
              ch.channel,
              ch.duration_ms,
              ch.error.as_deref().unwrap_or("未知错误")
            );
          }
        }
      });
      if res.ok {
        Ok(())
      } else {
        Err(CliError::Exit(1))
      }
    }
    NotifyCmd::Target(cmd) => {
      match cmd {
        crate::NotifyTargetCmd::List => {
          let rows: Vec<NotifyTargetView> =
            c.get("/api/notify/targets").await?;
          out_quiet(
            j,
            &rows,
            |rows| rows.iter().map(|r| r.id.clone()).collect(),
            |rows| {
              for r in rows {
                let state = if !r.enabled {
                  "已停用"
                } else if !r.configured {
                  "未配置"
                } else if r.signed {
                  "启用（已签名）"
                } else {
                  "启用"
                };
                let bound = if r.bound_rules.is_empty() {
                  String::new()
                } else {
                  format!("  绑定：{}", r.bound_rules.join("、"))
                };
                println!(
                  "{:<18} {:<10} {:<14} {:<16} {}{bound}",
                  r.id, r.kind, state, r.name, r.summary
                );
              }
            },
          );
        }
        crate::NotifyTargetCmd::Add {
          id,
          kind,
          name,
          url,
          secret,
          bot_token,
          chat_id,
          disabled,
        } => {
          let req = NotifyTargetRequest {
            id,
            name,
            kind,
            enabled: !disabled,
            url,
            secret,
            bot_token,
            chat_id,
          };
          let view: NotifyTargetView =
            c.post("/api/notify/targets", &req).await?;
          out(j, &view, |v| {
            println!(
              "已新增通知对象 {}（{}，{}，{}）",
              v.id, v.name, v.kind, v.summary
            );
          });
        }
        crate::NotifyTargetCmd::Set {
          id,
          name,
          on,
          off,
          url,
          secret,
          clear_secret,
          bot_token,
          chat_id,
        } => {
          let patch = NotifyTargetPatch {
            name,
            enabled: (on || off).then_some(on),
            url,
            secret,
            clear_secret,
            bot_token,
            chat_id,
          };
          let view: NotifyTargetView = c
            .put(&format!("/api/notify/targets/{}", seg(&id)), &patch)
            .await?;
          out(j, &view, |v| {
            println!(
              "已更新通知对象 {}（{}，{}，{}）",
              v.id,
              v.name,
              if v.enabled { "启用" } else { "已停用" },
              v.summary
            );
          });
        }
        crate::NotifyTargetCmd::Rm { id } => {
          let res: Value = c
            .delete(&format!("/api/notify/targets/{}", seg(&id)))
            .await?;
          out(j, &res, |_| println!("已删除通知对象 {id}"));
        }
        crate::NotifyTargetCmd::Test { id } => {
          let res: NotifyTestResult = c
            .post(
              &format!("/api/notify/targets/{}/test", seg(&id)),
              &json!({}),
            )
            .await?;
          out(j, &res, |res| {
            for ch in &res.channels {
              if ch.ok {
                let code = ch
                  .status
                  .map(|s| format!(" HTTP {s}"))
                  .unwrap_or_default();
                println!(
                  "{:<18} 成功{code}（{} ms）",
                  ch.channel, ch.duration_ms
                );
              } else {
                println!(
                  "{:<18} 失败（{} ms）：{}",
                  ch.channel,
                  ch.duration_ms,
                  ch.error.as_deref().unwrap_or("未知错误")
                );
              }
            }
          });
          if !res.ok {
            return Err(CliError::Exit(1));
          }
        }
      }
      Ok(())
    }
    NotifyCmd::Key(cmd) => {
      match cmd {
        crate::NotifyKeyCmd::List => {
          let rows: Vec<Value> = c.get("/api/notify/keys").await?;
          out(j, &rows, |rows| {
            if rows.is_empty() {
              println!("还没有通知地址");
            }
            for r in rows {
              let used = r["last_used_at"]
                .as_i64()
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map(|t| {
                  t.with_timezone(&chrono::Local)
                    .format("%m-%d %H:%M")
                    .to_string()
                })
                .unwrap_or_else(|| "没用过".into());
              println!(
                "{}\t[[{}]]\t{used}",
                r["name"].as_str().unwrap_or(""),
                r["secret"].as_str().unwrap_or("")
              );
            }
          });
        }
        crate::NotifyKeyCmd::Add { name, show } => {
          let mut r: Value = c
            .post(
              &format!("/api/notify/keys/{}", seg(&name)),
              &json!({}),
            )
            .await?;
          if !show && let Some(o) = r.as_object_mut() {
            o.remove("url");
          }
          out(j, &r, |r| {
            let secret = r["secret"].as_str().unwrap_or("");
            println!(
              "已生成，地址存在密钥 {secret}，服务的环境变量里写 [[{secret}]]"
            );
            if let Some(url) = r["url"].as_str() {
              println!("{url}");
            }
          });
        }
        crate::NotifyKeyCmd::Rm { name } => {
          let r: Value = c
            .delete(&format!("/api/notify/keys/{}", seg(&name)))
            .await?;
          out(j, &r, |_| println!("已删除"));
        }
      }
      Ok(())
    }
  }
}

pub(super) async fn webhook(
  c: &Client,
  cmd: WebhookCmd,
  j: bool,
) -> CliResult<()> {
  let WebhookCmd::Test {
    dry_run,
    title,
    body,
    subscription,
    event_kind,
  } = cmd;
  let res: WebhookTestResult = c
    .post(
      "/api/webhooks/test",
      &WebhookTestRequest {
        dry_run,
        title,
        body,
        subscription,
        event_kind,
      },
    )
    .await?;
  out(j, &res, |res| {
    let sign = if res.signed { "已签名" } else { "未签名" };
    if res.dry_run {
      println!(
        "Webhook 预检（未发送）：{}（{sign}）",
        res.target_host
      );
      println!("请求头：");
      for (k, v) in &res.headers {
        println!("  {k}: {v}");
      }
      if let Ok(pretty) = serde_json::to_string_pretty(&res.payload) {
        println!("载荷：\n{pretty}");
      }
    } else if res.ok {
      let code = res
        .status
        .map(|s| format!("HTTP {s}"))
        .unwrap_or_else(|| "成功".into());
      println!(
        "Webhook 测试成功：{}  {code}（{} ms，{sign}）",
        res.target_host, res.duration_ms
      );
      if let Some(preview) = &res.response_preview {
        println!("响应：{preview}");
      }
    } else {
      println!(
        "Webhook 测试失败：{}（{} ms，{sign}）：{}",
        res.target_host,
        res.duration_ms,
        res.error.as_deref().unwrap_or("未知错误")
      );
      if let Some(preview) = &res.response_preview {
        println!("响应：{preview}");
      }
    }
  });
  if res.ok {
    Ok(())
  } else {
    Err(CliError::Exit(1))
  }
}
