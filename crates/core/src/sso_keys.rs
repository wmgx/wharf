//! 门禁（Ed25519）与 OIDC（RS256）签名私钥双槽零中断轮换（`R5.3`）。

use std::sync::{Arc, LazyLock};

use axum::{
  Json,
  extract::{ConnectInfo, State},
  http::HeaderMap,
};
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError,
  spec::GatewayKind,
  view::{
    Perm, SsoKeySlotView, SsoKeyTarget, SsoKeysStatusView,
    SsoRotateKeysRequest, SsoRotateKeysResult,
  },
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  state::AppState,
};

const DEFAULT_GRACE_SECS: u64 = 24 * 3600;
const MIN_GRACE_SECS: u64 = 60;
const MAX_GRACE_SECS: u64 = 30 * 86_400;

static ROTATE_LOCK: LazyLock<tokio::sync::Mutex<()>> =
  LazyLock::new(|| tokio::sync::Mutex::new(()));

fn gate_fingerprint(public_b64: &str) -> String {
  hex::encode(&Sha256::digest(public_b64.as_bytes())[..8])
}

async fn ensure_gate_cache(s: &AppState) -> Result<(), ApiError> {
  let now = now_ms();
  if crate::gate::cached_key_slot(now).is_none() {
    s.db
      .call_credentials(move |c, key| {
        crate::gate::sync_key_cache_from_conn(c, key, now)
      })
      .await?;
  }
  Ok(())
}

async fn build_status(
  s: &AppState,
) -> Result<SsoKeysStatusView, ApiError> {
  ensure_gate_cache(s).await?;
  crate::oidc::ensure_ring(&s.db).await?;
  let now = now_ms();
  let slot = crate::gate::cached_key_slot(now)
    .ok_or_else(|| ApiError::internal("门禁密钥缓存未初始化"))?;
  let gate = SsoKeySlotView {
    current_id: gate_fingerprint(&slot.public),
    rotated_at: slot.rotated_at.map(to_time),
    previous_id: slot.prev_public.as_deref().map(gate_fingerprint),
    previous_expires_at: slot.prev_expires_at.map(to_time),
    in_grace: slot.prev_public.is_some(),
  };
  let oidc = crate::oidc::status_slot(now)?;

  let snap = crate::snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let live = crate::views::cached_live(s, &snap.world).await;
  let mut gateways_need_sync = Vec::new();
  for (name, gw) in &snap.world.gateways {
    if gw.spec.kind != GatewayKind::Caddy {
      continue;
    }
    let has_gate = snap.world.routes.values().any(|r| {
      (r.spec.uses_gate() || r.spec.uses_inject_auth())
        && snap.world.route_gateways(&r.spec).contains(&name.as_str())
    });
    if !has_gate {
      continue;
    }
    if let Ok(rendered) =
      crate::snapshot::gateway_render(&snap.world, &net, name)
    {
      let project = crate::world::gateway_project(name);
      let applied = live
        .get(&gw.spec.server)
        .and_then(|r| r.as_ref().ok())
        .and_then(|states| states.get(&project));
      let synced = applied.is_some_and(|st| {
        crate::snapshot::gateway_config_matches(
          &snap.world,
          &net,
          name,
          &rendered,
          st.config_hash.as_deref(),
          st.acme_dns_url_hash.as_deref(),
        )
      });
      if !synced {
        gateways_need_sync.push(name.clone());
      }
    }
  }
  Ok(SsoKeysStatusView {
    gate,
    oidc,
    gateways_need_sync,
  })
}

/// `GET /api/sso/keys`：查看门禁和 OIDC 签名私钥当前槽位与过渡状态。
pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<SsoKeysStatusView> {
  auth.require(Perm::Admin)?;
  Ok(Json(build_status(&s).await?))
}

/// `POST /api/sso/rotate-keys`：轮换或收口门禁/OIDC 签名私钥。
pub async fn rotate(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<SsoRotateKeysRequest>,
) -> ApiResult<SsoRotateKeysResult> {
  auth.require(Perm::Admin)?;
  if req.immediate && req.finalize {
    return Err(
      ApiError::invalid("immediate 和 finalize 不能同时指定").into(),
    );
  }
  if (req.immediate || req.finalize) && req.grace_secs.is_some() {
    return Err(
      ApiError::invalid(
        "immediate 或 finalize 模式下不能指定 grace_secs",
      )
      .into(),
    );
  }
  let grace_secs = if req.immediate || req.finalize {
    0
  } else {
    let secs = req.grace_secs.unwrap_or(DEFAULT_GRACE_SECS);
    if !(MIN_GRACE_SECS..=MAX_GRACE_SECS).contains(&secs) {
      return Err(
        ApiError::invalid("过渡宽限期必须在 60 秒到 30 天之间")
          .into(),
      );
    }
    secs
  };

  let _guard = ROTATE_LOCK.lock().await;
  let want_gate =
    matches!(req.target, SsoKeyTarget::Gate | SsoKeyTarget::All);
  let want_oidc =
    matches!(req.target, SsoKeyTarget::Oidc | SsoKeyTarget::All);

  // RSA-2048 密钥生成耗时较长，放到阻塞线程池避免卡住异步运行时。
  let new_oidc_der = if want_oidc && !req.finalize {
    Some(
      tokio::task::spawn_blocking(crate::oidc::generate_rsa_der)
        .await
        .map_err(|_| {
          ApiError::internal("生成 OIDC 签名密钥任务失败")
        })??,
    )
  } else {
    None
  };
  let new_gate_seed = if want_gate && !req.finalize {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
      .map_err(|_| ApiError::internal("随机数不可用"))?;
    Some(seed)
  } else {
    None
  };

  let now = now_ms();
  let grace_exp = (!req.immediate && !req.finalize).then_some(
    now.saturating_add((grace_secs as i64).saturating_mul(1000)),
  );
  let immediate = req.immediate;
  let finalize = req.finalize;

  let (rotated, finalized, revoked) = s
    .db
    .call_credentials(move |c, key| {
      let tx = c.transaction().map_err(sql_err)?;
      let mut rotated = Vec::new();
      let mut finalized = Vec::new();
      let mut revoked = false;

      if want_gate {
        if finalize {
          key.set_setting(
            &tx,
            crate::gate::PREV_KEY_SETTING,
            None,
          )?;
          db::set_setting(
            &tx,
            crate::gate::PREV_EXPIRES_SETTING,
            None,
          )?;
          finalized.push("gate".to_string());
        } else if let Some(seed) = new_gate_seed {
          let old = key.setting(&tx, "gate.key")?;
          key.set_setting(
            &tx,
            "gate.key",
            Some(&hex::encode(seed)),
          )?;
          if let (Some(old_hex), Some(exp)) = (old, grace_exp) {
            key.set_setting(
              &tx,
              crate::gate::PREV_KEY_SETTING,
              Some(&old_hex),
            )?;
            db::set_setting(
              &tx,
              crate::gate::PREV_EXPIRES_SETTING,
              Some(&exp.to_string()),
            )?;
          } else {
            key.set_setting(
              &tx,
              crate::gate::PREV_KEY_SETTING,
              None,
            )?;
            db::set_setting(
              &tx,
              crate::gate::PREV_EXPIRES_SETTING,
              None,
            )?;
          }
          db::set_setting(
            &tx,
            crate::gate::ROTATED_AT_SETTING,
            Some(&now.to_string()),
          )?;
          if immediate {
            crate::gate::revocations::record_all(&tx)?;
            crate::gate::revocations::rotate_refresh_seed(&tx, key)?;
            revoked = true;
          }
          rotated.push("gate".to_string());
        }
      }

      if want_oidc {
        if finalize {
          key.set_setting(
            &tx,
            crate::oidc::PREV_RSA_SETTING,
            None,
          )?;
          db::set_setting(
            &tx,
            crate::oidc::PREV_EXPIRES_SETTING,
            None,
          )?;
          finalized.push("oidc".to_string());
        } else if let Some(der) = new_oidc_der {
          let old = key.setting(&tx, crate::oidc::RSA_SETTING)?;
          key.set_setting(
            &tx,
            crate::oidc::RSA_SETTING,
            Some(&hex::encode(&der)),
          )?;
          if let (Some(old_hex), Some(exp)) = (old, grace_exp) {
            key.set_setting(
              &tx,
              crate::oidc::PREV_RSA_SETTING,
              Some(&old_hex),
            )?;
            db::set_setting(
              &tx,
              crate::oidc::PREV_EXPIRES_SETTING,
              Some(&exp.to_string()),
            )?;
          } else {
            key.set_setting(
              &tx,
              crate::oidc::PREV_RSA_SETTING,
              None,
            )?;
            db::set_setting(
              &tx,
              crate::oidc::PREV_EXPIRES_SETTING,
              None,
            )?;
          }
          db::set_setting(
            &tx,
            crate::oidc::ROTATED_AT_SETTING,
            Some(&now.to_string()),
          )?;
          if immediate {
            crate::oidc::rotate_refresh_seed(&tx, key)?;
            crate::oidc::revoke_all_tokens(&tx, now)?;
            revoked = true;
          }
          rotated.push("oidc".to_string());
        }
      }

      tx.commit().map_err(sql_err)?;
      if want_gate {
        crate::gate::sync_key_cache_from_conn(c, key, now)?;
        if immediate && !finalize {
          crate::gate::clear_tickets();
        }
      }
      if want_oidc {
        crate::oidc::sync_ring_from_conn(c, key, now)?;
        if immediate && !finalize {
          crate::oidc::clear_codes();
        }
      }
      Ok((rotated, finalized, revoked))
    })
    .await?;

  let status = build_status(&s).await?;
  let next = if want_gate && !status.gateways_need_sync.is_empty() {
    Some(format!(
      "网关 {} 需要同步最新门禁公钥：执行 wharf plan && wharf apply（若在宽限期内，请确认网关 Caddy 镜像已支持 prev_public_key）",
      status.gateways_need_sync.join("、")
    ))
  } else if !rotated.is_empty() && !req.immediate {
    Some(
      "旧签名私钥将在过渡期结束后自动失效，也可提前执行 wharf network sso rotate-keys --target <目标> --finalize 收口"
        .into(),
    )
  } else {
    None
  };
  let source = crate::login::source(peer.ip(), &headers);
  let detail = if req.finalize {
    format!("已收口签名私钥过渡旧槽：{}", finalized.join("、"))
  } else if req.immediate {
    format!("已应急轮换签名私钥并作废旧会话：{}", rotated.join("、"))
  } else {
    format!(
      "已轮换签名私钥（过渡宽限 {grace_secs} 秒）：{}",
      rotated.join("、")
    )
  };
  crate::security_receipt::send(&s, &auth.name, &source, detail)
    .await;

  Ok(Json(SsoRotateKeysResult {
    status,
    rotated,
    finalized,
    revoked,
    next,
  }))
}

/// 后台定时清理已过过渡宽限期的门禁/OIDC 旧签名私钥并同步内存缓存。
pub(crate) async fn cleanup(s: &AppState) -> Result<(), ApiError> {
  let now = now_ms();
  s.db
    .call_credentials(move |c, key| {
      let mut gate_cleaned = false;
      if db::setting(c, crate::gate::PREV_EXPIRES_SETTING)?
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|exp| exp <= now)
      {
        key.set_setting(c, crate::gate::PREV_KEY_SETTING, None)?;
        db::set_setting(c, crate::gate::PREV_EXPIRES_SETTING, None)?;
        gate_cleaned = true;
      }
      let mut oidc_cleaned = false;
      if db::setting(c, crate::oidc::PREV_EXPIRES_SETTING)?
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|exp| exp <= now)
      {
        key.set_setting(c, crate::oidc::PREV_RSA_SETTING, None)?;
        db::set_setting(c, crate::oidc::PREV_EXPIRES_SETTING, None)?;
        oidc_cleaned = true;
      }
      if gate_cleaned {
        crate::gate::sync_key_cache_from_conn(c, key, now)?;
      }
      if oidc_cleaned {
        crate::oidc::sync_ring_from_conn(c, key, now)?;
      }
      Ok(())
    })
    .await
}

/// 供单元测试验证门禁私钥公钥编码。
#[cfg(test)]
fn gate_public_from_db(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
) -> String {
  let seed = crate::gate::seed(c, key, "gate.key").unwrap();
  crate::gate::public_b64(&ed25519_dalek::SigningKey::from_bytes(
    &seed,
  ))
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;
  use wharf_api_types::spec::GatewaySpec;

  use crate::{
    render::{CaddyFill, Gate, Site, caddyfile_with_fill},
    rules::tests::{TEST_LOCK, reset_memory, test_state},
    security_receipt::tests::auth,
  };

  #[tokio::test]
  async fn oidc_and_gate_dual_slot_rotate_finalize_and_immediate() {
    let _lock = TEST_LOCK.lock().await;
    let _oidc_lock =
      crate::oidc::extra_tests::OIDC_TEST_LOCK.lock().await;
    reset_memory();
    let state = test_state();
    // 确保 gate/oidc 均初始化自当前测试库。
    state
      .db
      .call_credentials(|c, key| {
        let now = now_ms();
        crate::gate::sync_key_cache_from_conn(c, key, now)?;
        crate::oidc::sync_ring_from_conn(c, key, now)?;
        Ok(())
      })
      .await
      .unwrap();

    // 1) OIDC 轮换前签一张旧 token，验证 JWKS 只有 1 个 kid。
    let issuer = "https://core.example.test";
    let now_s = now_ms() / 1000;
    let old_jwt = crate::oidc::sign(
      &json!({"iss": issuer, "sub": "admin", "exp": now_s + 600}),
      "JWT",
    )
    .unwrap();
    let jwks_before = crate::oidc::jwks().await.unwrap();
    let before_json: serde_json::Value = serde_json::from_slice(
      &axum::body::to_bytes(jwks_before.into_body(), 16 * 1024)
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(before_json["keys"].as_array().unwrap().len(), 1);
    let old_kid =
      before_json["keys"][0]["kid"].as_str().unwrap().to_string();

    // 2) OIDC 双槽平滑轮换：JWKS 同时出现新旧 2 个 kid，新旧 JWT 均通过验签。
    let Json(rot_oidc) = rotate(
      State(state.clone()),
      auth(false),
      ConnectInfo("127.0.0.1:1234".parse().unwrap()),
      HeaderMap::new(),
      Json(SsoRotateKeysRequest {
        target: SsoKeyTarget::Oidc,
        grace_secs: Some(3600),
        immediate: false,
        finalize: false,
      }),
    )
    .await
    .unwrap();
    assert_eq!(rot_oidc.rotated, ["oidc"]);
    assert!(rot_oidc.status.oidc.in_grace);
    assert_ne!(rot_oidc.status.oidc.current_id, old_kid);
    assert_eq!(
      rot_oidc.status.oidc.previous_id.as_deref(),
      Some(old_kid.as_str())
    );
    let new_jwt = crate::oidc::sign(
      &json!({"iss": issuer, "sub": "admin", "exp": now_s + 600}),
      "JWT",
    )
    .unwrap();
    assert!(
      crate::oidc::verify(&old_jwt, issuer, now_s, "JWT").is_some()
    );
    assert!(
      crate::oidc::verify(&new_jwt, issuer, now_s, "JWT").is_some()
    );
    let jwks_grace = crate::oidc::jwks().await.unwrap();
    let grace_json: serde_json::Value = serde_json::from_slice(
      &axum::body::to_bytes(jwks_grace.into_body(), 16 * 1024)
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(grace_json["keys"].as_array().unwrap().len(), 2);

    // 3) OIDC 收口（--finalize）：旧 kid 下线，旧 JWT 验签失败，新 JWT 仍有效。
    let Json(fin_oidc) = rotate(
      State(state.clone()),
      auth(false),
      ConnectInfo("127.0.0.1:1234".parse().unwrap()),
      HeaderMap::new(),
      Json(SsoRotateKeysRequest {
        target: SsoKeyTarget::Oidc,
        grace_secs: None,
        immediate: false,
        finalize: true,
      }),
    )
    .await
    .unwrap();
    assert_eq!(fin_oidc.finalized, ["oidc"]);
    assert!(!fin_oidc.status.oidc.in_grace);
    assert!(
      crate::oidc::verify(&old_jwt, issuer, now_s, "JWT").is_none()
    );
    assert!(
      crate::oidc::verify(&new_jwt, issuer, now_s, "JWT").is_some()
    );

    // 4) Gate 双槽轮换：宽限期内 Caddyfile 输出 prev_public_key，无旧槽时零漂移。
    let old_gate_pub = state
      .db
      .call_credentials(|c, key| Ok(gate_public_from_db(c, key)))
      .await
      .unwrap();
    let gw_spec: GatewaySpec = serde_json::from_value(json!({
      "kind": "caddy",
      "server": "s1",
    }))
    .unwrap();
    let site = Site {
      hostname: "app.example.test".into(),
      upstream: "127.0.0.1:8080".into(),
      gate: Some(Gate {
        public: false,
        site_endpoints: false,
        app_login: false,
        user_header: None,
        trusted: vec![],
        login: "https://core.example.test".into(),
        core: "https://core.example.test".into(),
        skip_paths: vec![],
        takeover: None,
        share_mode: None,
      }),
      ..Default::default()
    };
    let baseline = caddyfile_with_fill(
      "gw",
      &gw_spec,
      std::slice::from_ref(&site),
      &[],
      false,
      Some(&old_gate_pub),
      &[],
      CaddyFill::default(),
    );
    assert!(!baseline.contains("prev_public_key"));

    let Json(rot_gate) = rotate(
      State(state.clone()),
      auth(false),
      ConnectInfo("127.0.0.1:1234".parse().unwrap()),
      HeaderMap::new(),
      Json(SsoRotateKeysRequest {
        target: SsoKeyTarget::Gate,
        grace_secs: Some(3600),
        immediate: false,
        finalize: false,
      }),
    )
    .await
    .unwrap();
    assert!(rot_gate.status.gate.in_grace);
    let new_gate_pub = state
      .db
      .call_credentials(|c, key| Ok(gate_public_from_db(c, key)))
      .await
      .unwrap();
    assert_ne!(new_gate_pub, old_gate_pub);
    let with_prev = caddyfile_with_fill(
      "gw",
      &gw_spec,
      std::slice::from_ref(&site),
      &[],
      false,
      Some(&new_gate_pub),
      &[],
      CaddyFill {
        gate_prev_public: Some(&old_gate_pub),
        ..Default::default()
      },
    );
    assert!(
      with_prev.contains(&format!("prev_public_key {old_gate_pub}"))
    );

    // 5) Gate --immediate 应急轮换：立即清除旧槽并触发吊销。
    let Json(imm_gate) = rotate(
      State(state.clone()),
      auth(false),
      ConnectInfo("127.0.0.1:1234".parse().unwrap()),
      HeaderMap::new(),
      Json(SsoRotateKeysRequest {
        target: SsoKeyTarget::Gate,
        grace_secs: None,
        immediate: true,
        finalize: false,
      }),
    )
    .await
    .unwrap();
    assert!(!imm_gate.status.gate.in_grace);
    assert!(imm_gate.revoked);
  }

  #[tokio::test]
  async fn gate_key_rotation_lists_inject_auth_only_gateway_for_sync()
  {
    let _lock = TEST_LOCK.lock().await;
    let _oidc_lock =
      crate::oidc::extra_tests::OIDC_TEST_LOCK.lock().await;
    reset_memory();
    let state = test_state();
    state
      .db
      .call_credentials(|c, key| {
        let now = now_ms();
        crate::gate::sync_key_cache_from_conn(c, key, now)?;
        crate::oidc::sync_ring_from_conn(c, key, now)?;
        for (kind, name, spec) in [
          ("server", "s1", json!({"public_ip": "203.0.113.10"})),
          (
            "gateway",
            "edge",
            json!({
              "kind": "caddy",
              "server": "s1",
              "default": true,
              "image": "ghcr.io/wmgx/wharf-caddy:2.11.9-14"
            }),
          ),
          (
            "gateway",
            "plain",
            json!({
              "kind": "caddy",
              "server": "s1",
              "http_port": 8080
            }),
          ),
          (
            "route",
            "blog.example.test",
            json!({
              "hostname": "blog.example.test",
              "upstream": "127.0.0.1:8080",
              "gateway": "edge",
              "inject": {
                "js": "console.log('admin');",
                "paths": ["/login"],
                "auth_only": true
              }
            }),
          ),
          (
            "route",
            "pub.example.test",
            json!({
              "hostname": "pub.example.test",
              "upstream": "127.0.0.1:8081",
              "gateway": "plain"
            }),
          ),
        ] {
          db::apply_write(
            c,
            &db::Write::Upsert {
              kind: kind.into(),
              name: name.into(),
              spec,
              meta: json!({}),
            },
          )?;
        }
        Ok(())
      })
      .await
      .unwrap();

    let old_pub = state
      .db
      .call_credentials(|c, key| Ok(gate_public_from_db(c, key)))
      .await
      .unwrap();

    let rot = crate::gate::with_test_render_context(
      &old_pub,
      "https://core.example.test",
      async {
        rotate(
          State(state.clone()),
          auth(false),
          ConnectInfo("127.0.0.1:1234".parse().unwrap()),
          HeaderMap::new(),
          Json(SsoRotateKeysRequest {
            target: SsoKeyTarget::Gate,
            grace_secs: Some(3600),
            immediate: false,
            finalize: false,
          }),
        )
        .await
        .unwrap()
        .0
      },
    )
    .await;

    assert_eq!(rot.status.gateways_need_sync, ["edge"]);
    assert!(rot.next.as_deref().is_some_and(|n| n.contains("edge")));
  }
}
