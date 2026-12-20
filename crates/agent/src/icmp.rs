//! 轻量异步 ICMP Echo 探测：公网目标没有可连 TCP 端口时回退测 RTT。
//! 优先用非特权 SOCK_DGRAM，失败再尝试 SOCK_RAW；不依赖外部 `ping` 程序。

use std::{
  net::IpAddr,
  sync::atomic::{AtomicU16, Ordering},
  time::Duration,
};

static NEXT_ID: AtomicU16 = AtomicU16::new(1);

const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

fn checksum(data: &[u8]) -> u16 {
  let mut sum: u32 = 0;
  let mut chunks = data.chunks_exact(2);
  for chunk in &mut chunks {
    sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
  }
  if let Some(&last) = chunks.remainder().first() {
    sum += u32::from(last) << 8;
  }
  while (sum >> 16) != 0 {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  !(sum as u16)
}

fn build_echo_request(
  ipv6: bool,
  id: u16,
  seq: u16,
  token: [u8; 8],
) -> [u8; 16] {
  let mut pkt = [0u8; 16];
  pkt[0] = if ipv6 {
    ICMPV6_ECHO_REQUEST
  } else {
    ICMPV4_ECHO_REQUEST
  };
  pkt[4..6].copy_from_slice(&id.to_be_bytes());
  pkt[6..8].copy_from_slice(&seq.to_be_bytes());
  pkt[8..16].copy_from_slice(&token);
  if !ipv6 {
    let csum = checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
  }
  pkt
}

/// 剥离可能带在 ICMPv4 回包前面的 IPv4 头（SOCK_RAW 及 macOS SOCK_DGRAM 会带）。
fn strip_ipv4_header(buf: &[u8]) -> &[u8] {
  if buf.len() >= 20 && (buf[0] >> 4) == 4 {
    let ihl = usize::from(buf[0] & 0x0f) * 4;
    if ihl >= 20 && buf.len() >= ihl + 8 && buf[9] == 1 {
      return &buf[ihl..];
    }
  }
  buf
}

fn matches_echo_reply(
  buf: &[u8],
  ipv6: bool,
  check_id: bool,
  id: u16,
  seq: u16,
  token: [u8; 8],
) -> bool {
  let icmp = if ipv6 { buf } else { strip_ipv4_header(buf) };
  let expected_type = if ipv6 {
    ICMPV6_ECHO_REPLY
  } else {
    ICMPV4_ECHO_REPLY
  };
  if icmp.len() < 16 || icmp[0] != expected_type || icmp[1] != 0 {
    return false;
  }
  if check_id && u16::from_be_bytes([icmp[4], icmp[5]]) != id {
    return false;
  }
  u16::from_be_bytes([icmp[6], icmp[7]]) == seq
    && icmp[8..16] == token
}

/// 发一次 ICMP Echo 并等待对应回包，返回耗时（毫秒）。
#[cfg(unix)]
pub async fn ping_once(
  ip: IpAddr,
  seq: u16,
  timeout: Duration,
) -> Option<f64> {
  use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
  use tokio::io::unix::AsyncFd;

  let ipv6 = ip.is_ipv6();
  let (domain, proto) = if ipv6 {
    (libc::AF_INET6, libc::IPPROTO_ICMPV6)
  } else {
    (libc::AF_INET, libc::IPPROTO_ICMP)
  };
  let (fd, is_raw) = open_socket(domain, proto)?;
  // SAFETY: `fd` 是本函数独占的 `OwnedFd`，在 `AsyncFd` 析构前不会被外部关闭。
  let async_fd = unsafe { AsyncFd::register(fd) }.ok()?;

  let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
  let mut token = [0u8; 8];
  if getrandom::fill(&mut token).is_err() {
    return None;
  }
  let pkt = build_echo_request(ipv6, id, seq, token);
  let deadline = tokio::time::Instant::now() + timeout;
  let start = std::time::Instant::now();

  // 发送 Echo Request
  loop {
    let mut guard =
      tokio::time::timeout_at(deadline, async_fd.writable())
        .await
        .ok()?
        .ok()?;
    let res = send_to(async_fd.get_ref().as_raw_fd(), &pkt, ip);
    match res {
      Ok(_) => break,
      Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
        guard.clear_ready();
      }
      Err(_) => return None,
    }
  }

  // 等待匹配的 Echo Reply
  let mut buf = [0u8; 512];
  loop {
    let mut guard =
      tokio::time::timeout_at(deadline, async_fd.readable())
        .await
        .ok()?
        .ok()?;
    match recv_from(async_fd.get_ref().as_raw_fd(), &mut buf) {
      Ok((n, Some(peer)))
        if peer.to_canonical() == ip.to_canonical()
          && matches_echo_reply(
            &buf[..n],
            ipv6,
            is_raw,
            id,
            seq,
            token,
          ) =>
      {
        return Some(start.elapsed().as_secs_f64() * 1000.0);
      }
      Ok(_) => {}
      Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
        guard.clear_ready();
      }
      Err(_) => return None,
    }
  }

  fn open_socket(domain: i32, proto: i32) -> Option<(OwnedFd, bool)> {
    // 优先 SOCK_DGRAM（Linux ping socket / macOS 非特权 ICMP），失败再退 SOCK_RAW。
    let (raw, is_raw) = {
      let fd =
        unsafe { libc::socket(domain, libc::SOCK_DGRAM, proto) };
      if fd >= 0 {
        (fd, false)
      } else {
        let fd =
          unsafe { libc::socket(domain, libc::SOCK_RAW, proto) };
        if fd < 0 {
          return None;
        }
        (fd, true)
      }
    };
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = owned.as_raw_fd();
    unsafe {
      let flags = libc::fcntl(fd, libc::F_GETFL);
      if flags < 0
        || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK)
          < 0
      {
        return None;
      }
      let fd_flags = libc::fcntl(fd, libc::F_GETFD);
      if fd_flags >= 0 {
        let _ =
          libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
      }
    }
    Some((owned, is_raw))
  }

  fn send_to(
    fd: i32,
    pkt: &[u8],
    ip: IpAddr,
  ) -> std::io::Result<usize> {
    let n = match ip {
      IpAddr::V4(v4) => {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        #[cfg(any(
          target_os = "macos",
          target_os = "freebsd",
          target_os = "ios",
          target_os = "openbsd",
          target_os = "netbsd"
        ))]
        {
          sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr {
          s_addr: u32::from(v4).to_be(),
        };
        unsafe {
          libc::sendto(
            fd,
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_in>()
              as libc::socklen_t,
          )
        }
      }
      IpAddr::V6(v6) => {
        let mut sa: libc::sockaddr_in6 =
          unsafe { std::mem::zeroed() };
        #[cfg(any(
          target_os = "macos",
          target_os = "freebsd",
          target_os = "ios",
          target_os = "openbsd",
          target_os = "netbsd"
        ))]
        {
          sa.sin6_len =
            std::mem::size_of::<libc::sockaddr_in6>() as u8;
        }
        sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        sa.sin6_addr.s6_addr = v6.octets();
        unsafe {
          libc::sendto(
            fd,
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_in6>()
              as libc::socklen_t,
          )
        }
      }
    };
    if n < 0 {
      Err(std::io::Error::last_os_error())
    } else {
      Ok(n as usize)
    }
  }

  fn recv_from(
    fd: i32,
    buf: &mut [u8],
  ) -> std::io::Result<(usize, Option<IpAddr>)> {
    let mut storage: libc::sockaddr_storage =
      unsafe { std::mem::zeroed() };
    let mut slen = std::mem::size_of::<libc::sockaddr_storage>()
      as libc::socklen_t;
    let n = unsafe {
      libc::recvfrom(
        fd,
        buf.as_mut_ptr().cast(),
        buf.len(),
        0,
        (&raw mut storage).cast(),
        &raw mut slen,
      )
    };
    if n < 0 {
      return Err(std::io::Error::last_os_error());
    }
    let peer = match i32::from(storage.ss_family) {
      libc::AF_INET
        if (slen as usize)
          >= std::mem::size_of::<libc::sockaddr_in>() =>
      {
        let sa: libc::sockaddr_in = unsafe {
          std::ptr::read_unaligned((&raw const storage).cast())
        };
        Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
          sa.sin_addr.s_addr,
        ))))
      }
      libc::AF_INET6
        if (slen as usize)
          >= std::mem::size_of::<libc::sockaddr_in6>() =>
      {
        let sa: libc::sockaddr_in6 = unsafe {
          std::ptr::read_unaligned((&raw const storage).cast())
        };
        Some(IpAddr::V6(std::net::Ipv6Addr::from(
          sa.sin6_addr.s6_addr,
        )))
      }
      _ => None,
    };
    Ok((n as usize, peer))
  }
}

#[cfg(not(unix))]
pub async fn ping_once(
  _ip: IpAddr,
  _seq: u16,
  _timeout: Duration,
) -> Option<f64> {
  None
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn icmp_request_checksum_and_reply_matching() {
    let token = [1, 2, 3, 4, 5, 6, 7, 8];
    let req = build_echo_request(false, 0x1234, 7, token);
    assert_eq!(checksum(&req), 0);

    // 裸 ICMPv4 回包（Linux SOCK_DGRAM）
    let mut reply = req;
    reply[0] = ICMPV4_ECHO_REPLY;
    reply[2..4].fill(0);
    let csum = checksum(&reply);
    reply[2..4].copy_from_slice(&csum.to_be_bytes());
    assert!(matches_echo_reply(
      &reply, false, true, 0x1234, 7, token
    ));
    assert!(!matches_echo_reply(
      &reply, false, true, 0x9999, 7, token
    ));
    assert!(matches_echo_reply(
      &reply, false, false, 0x9999, 7, token
    ));

    // 带 IPv4 头的回包（SOCK_RAW / macOS SOCK_DGRAM）
    let mut with_ip = vec![0u8; 20];
    with_ip[0] = 0x45;
    with_ip[9] = 1;
    with_ip.extend_from_slice(&reply);
    assert!(matches_echo_reply(
      &with_ip, false, true, 0x1234, 7, token
    ));
    assert!(!matches_echo_reply(
      &with_ip, false, true, 0x1234, 8, token
    ));
  }
}
