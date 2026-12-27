// 只在验收作业中引入，让两条真实请求路径连接同一类 HTTP/2 假服务。
#[tokio::test]
async fn action_post_refused_stream() {
  use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let endpoint = format!("http://{}", listener.local_addr().unwrap());
  let mut count = 0;
  let server = async {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    stream.write_all(&[0,0,0,4,0,0,0,0,0]).await.unwrap();
    loop {
      let mut frame = [0u8; 9];
      if stream.read_exact(&mut frame).await.is_err() {
        std::future::pending::<()>().await;
      }
      let len = u32::from_be_bytes([0,frame[0],frame[1],frame[2]]);
      let mut data = vec![0;len as usize];
      stream.read_exact(&mut data).await.unwrap();
      if frame[3] == 4 && frame[4] == 0 {
        stream.write_all(&[0,0,0,4,1,0,0,0,0]).await.unwrap();
      }
      if frame[3] == 0 && frame[4] & 1 == 1 {
        assert_eq!(&data, b"{}");
        count += 1;
        let mut reset = [0u8,0,4,3,0,0,0,0,0,0,0,0,7];
        reset[5..9].copy_from_slice(&frame[5..9]);
        stream.write_all(&reset).await.unwrap();
      }
    }
  };
  tokio::select! {
    _ = server => unreachable!(),
    _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => panic!("客户端未结束"),
    _ = send_action_fixture(endpoint) => {}
  }
  println!("{} REFUSED_STREAM received_count={count}", module_path!());
  assert_eq!(count, 1);
}
#[cfg(test)]
