//! 只在控制面拼 multipart。传输的生命周期包括响应体被读取或丢弃的时间。

use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use axum::{
  Json,
  body::{Body, Bytes},
  http::{HeaderMap, HeaderValue, header},
  response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{TryStreamExt, stream};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::{
  io::AsyncReadExt,
  sync::{Semaphore, oneshot},
  time::{Instant, timeout, timeout_at},
};
use tokio_util::{io::StreamReader, sync::CancellationToken};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, HTTP_CONNECT_FAILED, HTTP_STREAM_CHUNK, HttpFetch,
    HttpFetchResult, HttpStreamChunk, HttpStreamHead,
    HttpStreamOp as Op,
  },
  data_sync::MAX_BYTES,
  mask_values,
  service_actions::{
    ActionResult, ActionSet, ActionSpec, ResponseKind,
  },
  view::AuditEntry,
};

use super::{Call, request::Form, response};
use crate::{
  audit::AuditSlot, core_move::WriteAdmitted, state::AppState,
};

static SLOTS: Semaphore = Semaphore::const_new(2);

pub(super) struct Upload {
  name: String,
  len: u64,
  body: Body,
}

pub(super) fn upload(
  headers: &HeaderMap,
  body: Body,
) -> Result<(Call, Upload), ApiError> {
  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct Args {
    filename: String,
    #[serde(default)]
    args: BTreeMap<String, Value>,
  }
  let len = headers
    .get(header::CONTENT_LENGTH)
    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
    .ok_or_else(|| ApiError::invalid("上传需要 Content-Length"))?;
  if len > MAX_BYTES {
    return Err(ApiError::invalid("文件超过 1 GiB"));
  }
  let encoded = headers
    .get("x-wharf-action-args")
    .and_then(|v| v.to_str().ok())
    .filter(|s| s.len() <= 8192)
    .ok_or_else(|| {
      ApiError::invalid("需要不超过 8 KiB 的 X-Wharf-Action-Args")
    })?;
  let Args { filename, args } = urlencoding::decode(encoded)
    .ok()
    .and_then(|s| serde_json::from_str(&s).ok())
    .ok_or_else(|| ApiError::invalid("上传参数格式不正确"))?;
  if filename.is_empty()
    || filename.contains(['/', '\\', '\0'])
    || matches!(filename.as_str(), "." | "..")
  {
    return Err(ApiError::invalid("上传文件名不合法"));
  }
  Ok((
    Call { args },
    Upload {
      name: filename,
      len,
      body,
    },
  ))
}

pub(super) struct Transfer {
  state: Arc<AppState>,
  server: String,
  conn: u64,
  id: u64,
  done: oneshot::Sender<u16>,
  closed: CancellationToken,
  deadline: Instant,
}

enum Reply {
  File(HttpStreamHead),
  Json(ActionResult),
}

impl Transfer {
  pub fn start(
    state: Arc<AppState>,
    server: &str,
    audit: AuditSlot,
    write: WriteAdmitted,
    actor: String,
    path: String,
    detail: &'static str,
  ) -> Result<Self, ApiError> {
    let (conn, closed) = state.hub.http_stream_conn(server)?;
    let permit = SLOTS.try_acquire().map_err(|_| {
      ApiError::new(ErrorCode::Busy, "文件传输繁忙，请稍后再试")
    })?;
    let id = state.hub.new_id();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(7200);
    let (done, result) = oneshot::channel();
    let tx = Self {
      state: state.clone(),
      server: server.into(),
      conn,
      id,
      done,
      closed: closed.clone(),
      deadline,
    };
    let server = server.to_owned();
    audit.skip_record();
    // 请求被取消或响应体被丢弃时，发送端随 Transfer 释放，立即关闭会话。
    tokio::spawn(async move {
      let status = tokio::select! {
        status = result => status.unwrap_or(ErrorCode::Cancelled.http_status()),
        _ = closed.cancelled() => 502,
        _ = tokio::time::sleep_until(deadline) => 504,
      };
      drop(permit);
      let entry = AuditEntry {
        id: 0,
        at: crate::db::now_ms(),
        kind: "api".into(),
        actor,
        method: "POST".into(),
        path,
        status: Some(status),
        duration_ms: Some(started.elapsed().as_millis() as i64),
        detail: Some(detail.into()),
        source: None,
      };
      let cancel = CancellationToken::new();
      let close = state.hub.call_bound::<()>(
        (&server, conn),
        AgentOp::HttpStream(Op::Close { id }),
        Duration::from_secs(60),
        None,
        &cancel,
      );
      let _ = tokio::join!(
        timeout(Duration::from_secs(60), close),
        async {
          let _ = crate::audit::insert(&state, entry).await;
          drop(write);
        }
      );
    });
    Ok(tx)
  }

  async fn step<T: DeserializeOwned>(
    &self,
    op: Op,
    seconds: u64,
  ) -> Result<T, ApiError> {
    let wait = Duration::from_secs(seconds);
    // Hub 默认另有收尾宽限，Open 和 Write 必须在加密通道 30 秒写超时前返回。
    timeout_at(
      self.deadline.min(Instant::now() + wait),
      self.state.hub.call_bound(
        (&self.server, self.conn),
        AgentOp::HttpStream(op),
        wait,
        None,
        &self.closed,
      ),
    )
    .await
    .map_err(|_| ApiError::new(ErrorCode::Timeout, "文件传输超时"))?
  }

  async fn write(&self, bytes: &[u8]) -> Result<bool, ApiError> {
    for part in bytes.chunks(HTTP_STREAM_CHUNK) {
      let ack: HttpStreamChunk = self
        .step(
          Op::Write {
            id: self.id,
            data: STANDARD.encode(part),
          },
          25,
        )
        .await?;
      if ack.done {
        return Ok(true);
      }
    }
    Ok(false)
  }

  async fn send(
    &self,
    mut job: HttpFetch,
    form: Form,
    upload: Option<Upload>,
  ) -> Result<(HttpStreamHead, bool), ApiError> {
    let (prefix, suffix, body_len) = if form.is_form() {
      let mut random = [0; 16];
      getrandom::fill(&mut random)
        .map_err(|_| ApiError::internal("生成分隔符失败"))?;
      let boundary = hex::encode(random);
      job.headers.push((
        "Content-Type".into(),
        format!("multipart/form-data; boundary={boundary}"),
      ));
      form.multipart(
        &boundary,
        upload.as_ref().map(|u| u.name.as_str()),
        upload.as_ref().map_or(0, |u| u.len),
      )
    } else {
      let json = job.body.unwrap_or_default();
      let len = json.len() as u64;
      (json, String::new(), len)
    };
    let id = self.id;
    self
      .step::<()>(
        Op::Open {
          id,
          url: job.url,
          method: job.method,
          headers: job.headers,
          body_len,
        },
        25,
      )
      .await?;
    let wait = if upload.is_some() { 120 } else { 60 };
    let mut early =
      self.write(prefix.as_bytes()).await? && !suffix.is_empty();
    if let Some(file) = upload
      && !early
    {
      let mut reader = StreamReader::new(
        file.body.into_data_stream().map_err(io::Error::other),
      );
      let mut buffer = vec![0; HTTP_STREAM_CHUNK];
      let mut left = file.len;
      while left > 0 {
        let n = buffer.len().min(left as usize);
        tokio::select! {
          _ = self.closed.cancelled() => return Err(ApiError::new(ErrorCode::AgentOffline, "Agent 已断开")),
          result = timeout(Duration::from_secs(60), reader.read_exact(&mut buffer[..n])) => {
            result.map_err(|_| ApiError::new(ErrorCode::Timeout, "上传超时"))?
              .map_err(|_| ApiError::invalid("上传中断"))?;
          }
        }
        if self.write(&buffer[..n]).await? {
          early = true;
          break;
        }
        left -= n as u64;
      }
    }
    if !early {
      self.write(suffix.as_bytes()).await?;
    }
    Ok((self.step(Op::Head { id }, wait).await?, early))
  }

  async fn read(&self) -> Result<(Bytes, bool), ApiError> {
    let chunk: HttpStreamChunk =
      self.step(Op::Read { id: self.id }, 60).await?;
    let data = STANDARD
      .decode(chunk.data)
      .map_err(|_| ApiError::internal("文件块无法解码"))?;
    if data.len() > HTTP_STREAM_CHUNK
      || data.is_empty() && !chunk.done
    {
      return Err(ApiError::internal("文件块大小错误"));
    }
    Ok((data.into(), chunk.done))
  }

  pub async fn invoke(
    self,
    job: HttpFetch,
    form: Form,
    upload: Option<Upload>,
    set: &ActionSet,
    action: &ActionSpec,
    masks: &[String],
  ) -> Result<Response, ApiError> {
    match self.request(job, form, upload, set, action, masks).await {
      Ok(Reply::File(head)) => Ok(self.download(head, masks)),
      Ok(Reply::Json(result)) => {
        let _ = self.done.send(200);
        Ok(Json(result).into_response())
      }
      Err(e) => {
        let _ = self.done.send(e.code.http_status());
        Err(e)
      }
    }
  }

  async fn request(
    &self,
    job: HttpFetch,
    form: Form,
    upload: Option<Upload>,
    set: &ActionSet,
    action: &ActionSpec,
    masks: &[String],
  ) -> Result<Reply, ApiError> {
    let fail = |code| {
      let mut error =
        response::failure(action, None, "文件传输失败或超时");
      error.code = code;
      error
    };
    let (head, early) =
      timeout_at(self.deadline, self.send(job, form, upload))
        .await
        .map_err(|_| fail(ErrorCode::Timeout))?
        .map_err(|e| {
          if matches!(
            e.code,
            ErrorCode::AgentOffline | ErrorCode::Busy
          ) || e.message == HTTP_CONNECT_FAILED
          {
            e
          } else if e.code == ErrorCode::Timeout {
            fail(ErrorCode::Timeout)
          } else {
            fail(ErrorCode::AgentFailed)
          }
        })?;
    let status = Some(head.status);
    let success = (200..300).contains(&head.status);
    if success && !early && action.response == ResponseKind::File {
      if head.length.is_some_and(|len| len > MAX_BYTES) {
        return Err(ApiError::invalid("文件超过 1 GiB"));
      }
      return Ok(Reply::File(head));
    }
    if success && early && action.response == ResponseKind::File {
      return Err(response::failure(
        action,
        status,
        "应用提前结束了上传",
      ));
    }
    let (data, done) = self.read().await.map_err(|_| {
      response::failure(action, status, "读取应用响应失败")
    })?;
    if !done || data.len() >= 256 * 1024 {
      return Err(response::failure(action, status, "返回内容太大"));
    }
    let reply = HttpFetchResult {
      status,
      body: String::from_utf8(data.to_vec()).map_err(|_| {
        response::failure(action, status, "返回内容不是合法 JSON")
      })?,
      ..Default::default()
    };
    let result = response::filter(set, action, reply, masks)?;
    if early {
      return Err(response::failure(
        action,
        status,
        "应用提前结束了上传",
      ));
    }
    Ok(Reply::Json(result))
  }

  fn download(
    self,
    head: HttpStreamHead,
    masks: &[String],
  ) -> Response {
    let expected = head.length;
    let mut response = Response::new(Body::empty());
    let headers = response.headers_mut();
    headers.insert(
      header::CONTENT_TYPE,
      HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(len) = expected {
      headers.insert(header::CONTENT_LENGTH, len.into());
    }
    if let Some(value) = head.disposition
      && let Ok(name) =
        HeaderValue::from_str(&mask_values(&value, masks))
    {
      headers.insert(header::CONTENT_DISPOSITION, name);
    }
    // 按下游需要读取。任何一块失败都要返回流错误，不能以 EOF 收尾。
    if expected == Some(0) {
      let _ = self.done.send(200);
    } else {
      *response.body_mut() = Body::from_stream(stream::try_unfold(
        Some((self, 0u64)),
        move |state| async move {
          let Some((tx, offset)) = state else {
            return Ok::<_, io::Error>(None);
          };
          let (data, done) = match tx.read().await {
            Ok(chunk) => chunk,
            Err(e) => {
              let _ = tx.done.send(e.code.http_status());
              return Err(io::Error::other("下载中断"));
            }
          };
          let total = offset + data.len() as u64;
          if total > MAX_BYTES
            || expected
              .is_some_and(|n| total > n || (total == n) != done)
          {
            let _ =
              tx.done.send(ErrorCode::AgentFailed.http_status());
            return Err(io::Error::other("下载大小不符或超过 1 GiB"));
          }
          if done {
            let _ = tx.done.send(200);
            Ok(Some((data, None)))
          } else {
            Ok(Some((data, Some((tx, total)))))
          }
        },
      ));
    }
    response
  }
}
