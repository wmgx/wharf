//! 仅向固定端点发送短期凭据，不转发厂商的错误详情。
use super::{
  Duration, Error, Http, Result, Session, Value, code, field, json,
  malformed, network, rejected, response_body,
};

const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const STS: &str = "https://sts.googleapis.com/v1/token";

pub fn audience(number: &str) -> String {
  format!(
    "//iam.googleapis.com/projects/{number}/locations/global/workloadIdentityPools/wharf-pool/providers/wharf"
  )
}

async fn post(
  http: &Http,
  url: &str,
  bearer: Option<&str>,
  body: Value,
) -> Result<Value> {
  let response = http
    .send(|c| {
      let req = c.post(url).json(&body);
      match bearer {
        Some(token) => req.bearer_auth(token),
        None => req,
      }
    })
    .await
    .map_err(|e| network(&e, false))?;
  let status = response.status();
  let bytes = response_body(response, 64 * 1024, false).await?;
  if !status.is_success() {
    // 提供方尚未创建或公钥、策略尚未同步。
    let error =
      serde_json::from_slice::<Value>(&bytes).unwrap_or_default();
    if url == STS
      && status.as_u16() == 400
      && matches!(
        error["error"].as_str(),
        Some("invalid_target" | "invalid_grant")
      )
    {
      return Err(Error::new(
        code::AUTH_FAILED,
        "正在等待 Google Cloud 接受授权",
      ));
    }
    if status.as_u16() == 404 && url.ends_with(":generateAccessToken")
    {
      return Err(Error::new(
        code::AUTH_FAILED,
        "未找到服务账号（HTTP 404），请确认授权命令已运行",
      ));
    }
    if matches!(status.as_u16(), 401 | 403) {
      return Err(Error::new(
        code::AUTH_FAILED,
        format!(
          "Google Cloud 拒绝授权（HTTP {}），请检查服务账号权限和接口是否已启用",
          status.as_u16()
        ),
      ));
    }
    return Err(rejected(status.as_u16()));
  }
  serde_json::from_slice(&bytes).map_err(|_| malformed())
}

pub(super) async fn exchange(
  project: String,
  number: &str,
  subject: &str,
) -> Result<Session> {
  let http = Http::new(Duration::from_secs(20))
    .map_err(|e| network(&e, false))?;
  let token = post(&http, STS, None, json!({
    "audience": audience(number),
    "grantType":"urn:ietf:params:oauth:grant-type:token-exchange",
    "requestedTokenType":"urn:ietf:params:oauth:token-type:access_token",
    "scope": SCOPE,
    "subjectTokenType":"urn:ietf:params:oauth:token-type:id_token",
    "subjectToken":subject,
  })).await?;
  let url = format!(
    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/wharf-cloud@{project}.iam.gserviceaccount.com:generateAccessToken"
  );
  let account = post(
    &http,
    &url,
    Some(field(&token, "access_token")?),
    json!({"scope":[SCOPE]}),
  )
  .await?;
  Ok(Session {
    project,
    federation: true,
    bearer: field(&account, "accessToken")?.to_owned(),
    http,
    api_base: None,
  })
}

impl Session {
  pub async fn permissions(
    &self,
    permissions: &[&str],
  ) -> Result<Vec<String>> {
    let url = match &self.api_base {
      Some(base) => format!(
        "{base}/crm/v1/projects/{}:testIamPermissions",
        self.project
      ),
      None => format!(
        "https://cloudresourcemanager.googleapis.com/v1/projects/{}:testIamPermissions",
        self.project
      ),
    };
    let result = post(
      &self.http,
      &url,
      Some(&self.bearer),
      json!({"permissions":permissions}),
    )
    .await?;
    // 没有任何权限时 Google 返回空对象。
    #[derive(serde::Deserialize)]
    struct Granted {
      #[serde(default)]
      permissions: Vec<String>,
    }
    serde_json::from_value::<Granted>(result)
      .map(|r| r.permissions)
      .map_err(|_| malformed())
  }
}
