//! 门禁（wharf_sso）、OIDC Bearer（wharf_bearer）与 Basic 登录保护推演。

use wharf_api_types::{
  route_explain::{RouteExplainDestination, RouteExplainStep},
  spec::SsoMode,
};

use crate::render::ShareGateMode;

use super::{
  BearerCredKind, EvalCtx, auth_required_dest,
  input::{SsoPathEval, go_path_clean},
  ip_matches_any, redirect_dest, respond_dest, step_hit, step_miss,
  step_unknown,
};

const BEARER_RESOURCE_PATH: &str =
  "/.well-known/oauth-protected-resource";

fn sso_matches_prefix(
  clean_path: &str,
  prefixes: &[String],
  encoded_path: Option<&str>,
) -> bool {
  prefixes.iter().any(|prefix| {
    let p = go_path_clean(prefix);
    if p == "/" {
      return false;
    }
    if let Some(enc) = encoded_path
      && !enc.starts_with(&format!("{p}/"))
    {
      return false;
    }
    clean_path == p
      || clean_path
        .strip_prefix(p.as_str())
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
    match req.sso_path() {
      SsoPathEval::Unknown(issue) => {
        steps.push(step_unknown(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "{issue}，无法静态确定 wharf_sso 是否拒绝或放行{missing_note}"
          ),
          Some(400),
        ));
      }
      SsoPathEval::Invalid(reason) => {
        steps.push(step_hit(
          "sso_gate",
          "门禁（wharf_sso）",
          &fields,
          format!(
            "请求路径无效（{reason}），wharf_sso 直接返回 400{missing_note}"
          ),
          Some(400),
          None,
          true,
        ));
        return Some(respond_dest(400));
      }
      SsoPathEval::Valid {
        clean,
        encoded_path,
      } => {
        let is_wharf_internal = clean.starts_with("/_wharf/");
        if is_wharf_internal
          && (!gate.public
            || gate.app_login
            || gate.takeover.is_some())
        {
          if gate.public
            && clean == "/_wharf/native"
            && let Some((takeover, _)) = &gate.takeover
          {
            if req.method == "GET"
              && let Some(rd) = req.native_rd()
              && sso_matches_prefix(
                &rd.clean_path,
                &takeover.paths,
                None,
              )
            {
              let q_note = if rd.has_query {
                "（保留 rd 查询参数，参数值已脱敏）"
              } else {
                ""
              };
              steps.push(step_hit(
                "sso_gate",
                "门禁原生登录放行（wharf_sso）",
                &fields,
                format!(
                  "公开站点命中 /_wharf/native，wharf_sso 写入 wharf_native=1 Cookie 并 302 跳转至 {}{q_note}{missing_note}",
                  rd.clean_path
                ),
                Some(302),
                Some(rd.clean_path.clone()),
                true,
              ));
              return Some(redirect_dest(
                302,
                rd.clean_path.clone(),
                rd.has_query,
              ));
            }
            let reason = if req.method != "GET" {
              "仅接受 GET 方法"
            } else {
              "rd 参数缺失、非法或不在 takeover.paths 范围内"
            };
            steps.push(step_hit(
              "sso_gate",
              "门禁原生登录放行（wharf_sso）",
              &fields,
              format!(
                "公开站点命中 /_wharf/native，但{reason}，wharf_sso 直接返回 400{missing_note}"
              ),
              Some(400),
              None,
              true,
            ));
            return Some(respond_dest(400));
          }
          steps.push(step_miss(
            "sso_gate",
            "门禁（wharf_sso）",
            &fields,
            format!(
              "路径 {clean} 属于门禁内部端点，wharf_sso 放行给后续 /_wharf/* 处理器{missing_note}"
            ),
          ));
        } else {
          let cookies = req.cookie_flags();
          let html = req.accept_html();
          let takeover_hit =
            gate.takeover.as_ref().is_some_and(|(t, _)| {
              html
                && sso_matches_prefix(&clean, &t.paths, None)
                && !cookies.recent_takeover
                && !cookies.marker_fail
                && (!gate.public || !cookies.native)
                && !t
                  .skip_query
                  .iter()
                  .any(|k| req.query_keys.contains(k))
            });
          if gate.public && !takeover_hit {
            let reason = if gate.takeover.is_some()
              && cookies.recent_takeover
            {
              format!(
                "已携带 wharf_takeover=1 防循环 Cookie，公开站点放行{missing_note}"
              )
            } else if gate.takeover.is_some() && cookies.native {
              format!(
                "已携带 wharf_native=1 原生登录 Cookie，公开站点放行{missing_note}"
              )
            } else {
              format!(
                "门禁为公开站点模式（public），不拦截访客请求{missing_note}"
              )
            };
            steps.push(step_miss(
              "sso_gate",
              "门禁（wharf_sso）",
              &fields,
              reason,
            ));
          } else if sso_matches_prefix(
            &clean,
            &gate.skip_paths,
            encoded_path.as_deref(),
          ) {
            steps.push(step_miss(
              "sso_gate",
              "门禁（wharf_sso）",
              &fields,
              format!(
                "路径 {clean} 命中 sso.skip_paths，跳过门禁{missing_note}"
              ),
            ));
          } else if !gate.trusted.is_empty()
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
          } else if !gate.trusted.is_empty() && req.ip.is_none() {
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
          } else if gate.share_mode == Some(ShareGateMode::Count)
            && !html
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
            let target = if gate.login.is_empty() {
              "/gate/login".to_string()
            } else {
              format!(
                "{}/gate/login",
                gate.login.trim_end_matches('/')
              )
            };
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
            let (status, target, detail) = if gate
              .share_mode
              .is_some()
            {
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
              let mode = ctx.route.sso.as_ref().map_or("gate", |s| {
                match s.mode {
                  SsoMode::Gate => "gate",
                  SsoMode::Header => "header",
                  SsoMode::Login => "login",
                  SsoMode::Oidc => "oidc",
                }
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
    }
  }

  // 11.2 网关级 OIDC Bearer 代换（wharf_bearer）
  if let Some(bearer) = &site.bearer {
    let missing_note = if ctx.built.bearer_issuer_missing {
      "（注意：控制面尚未配置 HTTPS 域名，网关渲染前需补齐）"
    } else {
      ""
    };
    if let Some(go_path) = req.go_url_path() {
      if go_path == BEARER_RESOURCE_PATH {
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
    } else {
      steps.push(step_unknown(
        "oidc_bearer",
        "API 令牌代换（wharf_bearer）",
        &["oidc_bearer"],
        format!(
          "{}，无法静态判断 wharf_bearer 路径匹配与鉴权结果{missing_note}",
          req.caddy_path_issue_text()
        ),
        None,
      ));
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
