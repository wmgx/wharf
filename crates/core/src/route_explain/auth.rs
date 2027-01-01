//! 门禁（wharf_sso）、OIDC Bearer（wharf_bearer）与 Basic 登录保护推演。

use wharf_api_types::{
  route_explain::{RouteExplainDestination, RouteExplainStep},
  spec::SsoMode,
};

use crate::render::ShareGateMode;

use super::{
  BearerCredKind, EvalCtx, auth_required_dest, ip_matches_any,
  respond_dest, step_hit, step_miss, step_unknown,
};

const BEARER_RESOURCE_PATH: &str =
  "/.well-known/oauth-protected-resource";

fn sso_matches_prefix(clean_path: &str, prefixes: &[String]) -> bool {
  prefixes.iter().any(|prefix| {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
      return false;
    }
    clean_path == p
      || clean_path
        .strip_prefix(p)
        .is_some_and(|rest| rest.starts_with('/'))
  })
}

pub(super) fn eval_auth_phase(
  ctx: &EvalCtx<'_>,
  steps: &mut Vec<RouteExplainStep>,
) -> Option<RouteExplainDestination> {
  let site = &ctx.built.site;
  let req = ctx.req;

  // 11.1 门禁 wharf_sso（含管理员门禁与临时分享密码/次数门禁）
  if let Some(gate) = &site.gate {
    let fields: Vec<&str> = if gate.share_mode.is_some() {
      let mut f = Vec::new();
      if ctx.route.share_pin_hash.is_some() {
        f.push("share_pin_hash");
      }
      if ctx.route.share_max_uses.is_some() {
        f.push("share_max_uses");
      }
      f
    } else {
      vec!["sso"]
    };
    let missing_note = if ctx.built.gate_login_missing {
      "（注意：当前尚未配置控制面公网地址，网关渲染前需先补齐）"
    } else {
      ""
    };
    let is_wharf_internal = req.path.starts_with("/_wharf/");
    if is_wharf_internal
      && (!gate.public || gate.app_login || gate.takeover.is_some())
    {
      steps.push(step_miss(
        "sso_gate",
        "门禁（wharf_sso）",
        &fields,
        format!(
          "路径 {} 属于门禁内部端点，wharf_sso 放行给后续 /_wharf/* 处理器{missing_note}",
          req.path
        ),
      ));
    } else {
      let cookies = req.cookie_flags();
      let html = req.accept_html();
      let takeover_hit =
        gate.takeover.as_ref().is_some_and(|(t, _)| {
          html
            && sso_matches_prefix(&req.path, &t.paths)
            && !cookies.recent_takeover
            && !cookies.marker_fail
            && (!gate.public || !cookies.native)
            && !t
              .skip_query
              .iter()
              .any(|k| req.query_keys.contains(k))
        });
      if gate.public && !takeover_hit {
        steps.push(step_miss(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "门禁为公开站点模式（public），不拦截访客请求{missing_note}"
          ),
        ));
      } else if !gate.public
        && sso_matches_prefix(&req.path, &gate.skip_paths)
      {
        steps.push(step_miss(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "路径 {} 命中 sso.skip_paths，跳过门禁{missing_note}",
            req.path
          ),
        ));
      } else if !gate.public
        && !gate.trusted.is_empty()
        && let Some(ip) = req.ip
        && ip_matches_any(ip, &gate.trusted)
      {
        steps.push(step_miss(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "来源 IP {ip} 命中 sso.trust_internal 内网免登范围，放行{missing_note}"
          ),
        ));
      } else if !gate.public
        && !gate.trusted.is_empty()
        && req.ip.is_none()
      {
        steps.push(step_unknown(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "门禁开启了 trust_internal，未提供 --ip 无法判断是否内网免登（外网未登录将被拦截）{missing_note}"
          ),
          Some(if html { 302 } else { 401 }),
        ));
      } else if gate.share_mode.is_none()
        && req.has_header("x-wharf-key")
      {
        steps.push(step_unknown(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "请求携带了 X-Wharf-Key（值已脱敏），需运行时向控制面校验门禁密钥/通行证{missing_note}"
          ),
          None,
        ));
      } else if cookies.has_access || cookies.has_refresh {
        let mode_note = ctx.route.sso.as_ref().map_or("", |s| {
          if s.step_up {
            "（已启用二次认证 step_up）"
          } else {
            ""
          }
        });
        steps.push(step_unknown(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "请求携带了门禁会话 Cookie（值已脱敏），需运行时验签并检查吊销状态{mode_note}{missing_note}"
          ),
          None,
        ));
      } else if gate.share_mode == Some(ShareGateMode::Count) && !html
      {
        let max_uses = ctx.route.share_max_uses.unwrap_or(0);
        steps.push(step_unknown(
          "sso_gate",
          "临时分享限次门禁（wharf_sso）",
          &fields,
          format!(
            "临时分享启用了访问次数上限（{max_uses} 次），非 HTML 请求需运行时扣减次数后判定放行或拒绝{missing_note}"
          ),
          None,
        ));
      } else if gate.public && takeover_hit {
        let target =
          format!("{}/gate/login", gate.login.trim_end_matches('/'));
        steps.push(step_hit(
          "sso_gate",
          "门禁代登录接管（wharf_sso）",
          &fields,
          format!(
            "公开站点命中代登录接管路径，未带会话时 302 静默跳转至 {target}{missing_note}"
          ),
          Some(302),
          Some(target.clone()),
          true,
        ));
        return Some(auth_required_dest(302, Some(target)));
      } else {
        let (status, target, detail) = if gate.share_mode.is_some() {
          if html {
            (
              302,
              Some("/_wharf/gate".to_string()),
              format!(
                "未携带分享解锁会话，HTML 请求 302 跳转至 /_wharf/gate{missing_note}"
              ),
            )
          } else {
            (
              401,
              None,
              format!(
                "未携带分享解锁会话，返回 401（需要输入分享访问密码）{missing_note}"
              ),
            )
          }
        } else {
          let mode =
            ctx.route.sso.as_ref().map_or("gate", |s| match s.mode {
              SsoMode::Gate => "gate",
              SsoMode::Header => "header",
              SsoMode::Login => "login",
              SsoMode::Oidc => "oidc",
            });
          if html {
            let login_target = if gate.login.is_empty() {
              "/gate/login".to_string()
            } else {
              format!(
                "{}/gate/login",
                gate.login.trim_end_matches('/')
              )
            };
            (
              302,
              Some(login_target.clone()),
              format!(
                "未携带有效门禁会话（mode={mode}），HTML 请求 302 跳转登录页 {login_target}{missing_note}"
              ),
            )
          } else {
            (
              401,
              None,
              format!(
                "未携带有效门禁会话或 X-Wharf-Key（mode={mode}），返回 401{missing_note}"
              ),
            )
          }
        };
        steps.push(step_hit(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          detail,
          Some(status),
          target.clone(),
          true,
        ));
        return Some(auth_required_dest(status, target));
      }
    }
  }

  // 11.2 网关级 OIDC Bearer 代换（wharf_bearer）
  if let Some(bearer) = &site.bearer {
    let missing_note = if ctx.built.bearer_issuer_missing {
      "（注意：控制面尚未配置 HTTPS 域名，网关渲染前需补齐）"
    } else {
      ""
    };
    if req.path == BEARER_RESOURCE_PATH {
      let status = match req.method.as_str() {
        "OPTIONS" => 204,
        "GET" | "HEAD" => 200,
        _ => 405,
      };
      steps.push(step_hit(
        "oidc_bearer",
        "API 令牌代换（wharf_bearer）",
        &["oidc_bearer"],
        format!(
          "命中 OAuth 受保护资源元数据路径 {BEARER_RESOURCE_PATH}，返回 {status}{missing_note}"
        ),
        Some(status),
        Some(BEARER_RESOURCE_PATH.into()),
        true,
      ));
      return Some(respond_dest(status));
    }
    match req.bearer_cred() {
      BearerCredKind::None => {
        steps.push(step_hit(
          "oidc_bearer",
          "API 令牌代换（wharf_bearer）",
          &["oidc_bearer"],
          format!(
            "未携带 Bearer/API Key 凭据，返回 401（missing_credentials）{missing_note}"
          ),
          Some(401),
          None,
          true,
        ));
        return Some(auth_required_dest(401, None));
      }
      BearerCredKind::JwtLike => {
        steps.push(step_unknown(
          "oidc_bearer",
          "API 令牌代换（wharf_bearer）",
          &["oidc_bearer"],
          format!(
            "请求携带 JWT 形态令牌（值已脱敏），需运行时用 JWKS 验签并校验 client_id 映射后替换为上游 API Key{missing_note}"
          ),
          None,
        ));
      }
      BearerCredKind::Opaque if bearer.passthrough => {
        steps.push(step_miss(
          "oidc_bearer",
          "API 令牌代换（wharf_bearer）",
          &["oidc_bearer"],
          format!(
            "请求携带非 JWT 凭据（值已脱敏），已开启 passthrough，原样透传上游{missing_note}"
          ),
        ));
      }
      BearerCredKind::Opaque => {
        steps.push(step_hit(
          "oidc_bearer",
          "API 令牌代换（wharf_bearer）",
          &["oidc_bearer"],
          format!(
            "请求携带非 JWT 凭据（值已脱敏），且未开启 passthrough，返回 401{missing_note}"
          ),
          Some(401),
          None,
          true,
        ));
        return Some(auth_required_dest(401, None));
      }
    }
  }

  // 11.3 HTTP Basic 登录保护（basic_auth）
  if site.auth.is_some() {
    let missing_note = if ctx.built.auth_secret_missing {
      "（注意：尚未设置对应 BASIC_AUTH 密钥）"
    } else {
      ""
    };
    if req.has_basic_auth() {
      steps.push(step_unknown(
        "basic_auth",
        "Basic 登录保护",
        &["auth"],
        format!(
          "请求携带了 Basic 凭据（值已脱敏），静态推演不校验密码哈希，无法判定是否通过{missing_note}"
        ),
        None,
      ));
    } else {
      steps.push(step_hit(
        "basic_auth",
        "Basic 登录保护",
        &["auth"],
        format!(
          "未携带 Authorization: Basic 凭据，返回 401{missing_note}"
        ),
        Some(401),
        None,
        true,
      ));
      return Some(auth_required_dest(401, None));
    }
  }

  None
}
