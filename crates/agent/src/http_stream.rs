//! 每条控制面连接独占会话表。Close 和断线都会终止请求任务。

use std::{collections::HashMap, io, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{TryStreamExt, stream};
use reqwest::{Client, Method, Response, Url, header};
use serde_json::{Value, json};
use tokio::{
  io::AsyncReadExt,
  sync::{mpsc, oneshot},
  task::JoinHandle,
};
use tokio_util::io::StreamReader;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    HTTP_CONNECT_FAILED, HTTP_STREAM_CHUNK, HTTP_TIMEOUT,
    HttpStreamHead, HttpStreamOp as Op,
  },
};

type Reply = Result<Value, ApiError>;
type Step = (Op, oneshot::Sender<Reply>);
const IDLE: Duration = Duration::from_secs(90);

#[derive(Default)]
pub struct Streams(HashMap<u64, Session>);

struct Session {
  steps: mpsc::Sender<Step>,
  task: JoinHandle<()>,
}

impl Drop for Session {
  fn drop(&mut self) {
    self.task.abort();
  }
}

fn failed() -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, "应用连接已中断")
}

impl Streams {
  pub fn dispatch(
    &mut self,
    op: Op,
  ) -> impl Future<Output = Reply> + use<> {
    self.0.retain(|_, s| !s.steps.is_closed());
    let (send, recv) = oneshot::channel();
    match op {
      Op::Close { id } => {
        self.0.remove(&id);
        let _ = send.send(Ok(Value::Null));
      }
      Op::Open {
        id,
        url,
        method,
        headers,
        body_len,
      } => {
        let result = if self.0.len() >= 4 || self.0.contains_key(&id)
        {
          Err(ApiError::new(ErrorCode::Busy, "文件传输会话忙"))
        } else {
          open(url, method, headers, body_len).map(|session| {
            self.0.insert(id, session);
            Value::Null
          })
        };
        let _ = send.send(result);
      }
      Op::Write { id, .. } | Op::Head { id } | Op::Read { id } => {
        if let Some(s) = self.0.get(&id) {
          let _ = s.steps.try_send((op, send));
        }
      }
    }
    async move { recv.await.unwrap_or_else(|_| Err(failed())) }
  }
}

fn open(
  url: String,
  method: String,
  headers: Vec<(String, String)>,
  len: u64,
) -> Result<Session, ApiError> {
  let url =
    Url::parse(&url).map_err(|_| ApiError::invalid("地址无效"))?;
  if url.scheme() != "http"
    || url.host_str() != Some("127.0.0.1")
    || !url.username().is_empty()
    || url.password().is_some()
    || !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH")
  {
    return Err(ApiError::invalid("文件动作只允许请求本机应用"));
  }
  let client = Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .retry(reqwest::retry::never())
    .timeout(Duration::from_secs(7200))
    .build()
    .map_err(|_| failed())?;
  let method =
    Method::from_bytes(method.as_bytes()).map_err(|_| failed())?;
  let send_length = method != Method::GET || len != 0;
  let mut req = client
    .request(method, url)
    .header(header::CONNECTION, "close");
  if send_length {
    req = req.header(header::CONTENT_LENGTH, len);
  }
  for (k, v) in headers {
    req = req.header(k, v);
  }
  let (body, rx) = mpsc::channel::<(Vec<u8>, oneshot::Sender<()>)>(1);
  if len != 0 {
    // HTTP 客户端取走这一块后才允许控制面继续发。
    let stream = stream::unfold(rx, |mut rx| async move {
      let (bytes, ack) = rx.recv().await?;
      let _ = ack.send(());
      Some((Ok::<_, io::Error>(bytes), rx))
    });
    req = req.body(reqwest::Body::wrap_stream(stream));
  }
  let (steps, mut commands) = mpsc::channel::<Step>(1);
  let task = tokio::spawn(async move {
    let request = req.send();
    tokio::pin!(request);
    let mut response = None;
    let mut left = len;
    let (response, head) = loop {
      let next = tokio::time::timeout(IDLE, commands.recv());
      tokio::pin!(next);
      let step = tokio::select! {
        res = &mut request, if response.is_none() => {
          response = Some(res);
          next.await
        }
        step = &mut next => step,
      };
      let Ok(Some((op, mut reply))) = step else {
        return;
      };
      match op {
        Op::Write { data, .. } => {
          if response.is_none() {
            let Ok(bytes) = STANDARD.decode(data) else {
              return;
            };
            if bytes.is_empty()
              || bytes.len() > HTTP_STREAM_CHUNK
              || bytes.len() as u64 > left
            {
              return;
            }
            left -= bytes.len() as u64;
            let (ack, taken) = oneshot::channel();
            // 上游可能已回复 413。请求体通道关闭时也要先取 HTTP 响应。
            tokio::select! {
              biased;
              _ = reply.closed() => return,
              res = &mut request => response = Some(res),
              result = async {
                body.send((bytes, ack)).await.ok()?;
                taken.await.ok()
              } => if result.is_none() {
                response = Some(tokio::select! {
                  _ = reply.closed() => return,
                  res = &mut request => res,
                });
              }
            }
          }
          if reply
            .send(Ok(json!({"done":response.is_some()})))
            .is_err()
          {
            return;
          }
        }
        Op::Head { .. } => {
          let result = match response {
            Some(result) => result,
            None if left == 0 => tokio::select! {
              _ = reply.closed() => return,
              res = &mut request => res,
            },
            None => return,
          };
          match result {
            Ok(response) => break (response, reply),
            Err(e) => {
              if e.is_connect() {
                let _ = reply.send(Err(ApiError::new(
                  ErrorCode::AgentFailed,
                  HTTP_CONNECT_FAILED,
                )));
              } else if e.is_timeout() {
                let _ = reply.send(Err(ApiError::new(
                  ErrorCode::Timeout,
                  HTTP_TIMEOUT,
                )));
              }
              return;
            }
          }
        }
        _ => return,
      }
    };
    // 写满 Content-Length 时 HTTP 客户端自行结束请求体。提前回复时
    // 先读完错误信息，过早关闭发送端会让未写满的请求连同响应一起被中止。
    read_response(response, head, commands).await;
    drop(body);
  });
  Ok(Session { steps, task })
}

async fn read_response(
  response: Response,
  head: oneshot::Sender<Reply>,
  mut commands: mpsc::Receiver<Step>,
) {
  let meta = HttpStreamHead {
    status: response.status().as_u16(),
    length: response.content_length(),
    disposition: response
      .headers()
      .get(header::CONTENT_DISPOSITION)
      .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
      .map(str::to_owned),
  };
  if head.send(Ok(json!(meta))).is_err() {
    return;
  }
  let mut reader =
    StreamReader::new(response.bytes_stream().map_err(|e| {
      if e.is_timeout() {
        io::ErrorKind::TimedOut.into()
      } else {
        io::Error::other(e)
      }
    }));
  let mut total = 0;
  while let Ok(Some((Op::Read { .. }, mut reply))) =
    tokio::time::timeout(IDLE, commands.recv()).await
  {
    let mut chunk = Vec::with_capacity(HTTP_STREAM_CHUNK);
    let mut limited = (&mut reader).take(HTTP_STREAM_CHUNK as u64);
    let n = tokio::select! {
      _ = reply.closed() => return,
      result = limited.read_to_end(&mut chunk) => match result {
        Ok(n) => n,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
          let _ = reply.send(Err(ApiError::new(ErrorCode::Timeout, HTTP_TIMEOUT)));
          return;
        }
        Err(_) => return,
      }
    };
    total += n as u64;
    let done = n < HTTP_STREAM_CHUNK || meta.length == Some(total);
    if done && meta.length.is_some_and(|len| total != len) {
      return;
    }
    let part = json!({"data": STANDARD.encode(chunk), "done": done});
    if reply.send(Ok(part)).is_err() || done {
      return;
    }
  }
}
