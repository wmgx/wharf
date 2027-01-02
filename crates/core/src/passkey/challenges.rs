//! Passkey 一次性挑战存储（注册与匿名登录分池隔离、按来源限额与淘汰）。

use std::{
  collections::BTreeMap,
  net::{IpAddr, Ipv6Addr},
  sync::{
    LazyLock, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Instant,
};

use axum::http::HeaderMap;
use webauthn_rs::prelude::{
  DiscoverableAuthentication, PasskeyRegistration, Url, Uuid,
};

use crate::{auth::new_token, login};

use super::OwnerKind;

const MAX_PENDING_REG_CHALLENGES: usize = 1024;
const MAX_REG_CHALLENGES_PER_SESSION: usize = 10;
const MAX_PENDING_LOGIN_CHALLENGES: usize = 1024;
const MAX_LOGIN_CHALLENGES_PER_SOURCE: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterPurpose {
  Admin,
  SsoUser,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginPurpose {
  Admin,
  Gate,
}

pub(crate) struct PendingRegisterChallenge {
  pub(crate) purpose: RegisterPurpose,
  pub(crate) rp_id: String,
  pub(crate) rp_origin: Url,
  pub(crate) session_binding: String,
  pub(crate) seq: u64,
  pub(crate) expires_at: Instant,
  pub(crate) state: PasskeyRegistration,
  pub(crate) owner_kind: OwnerKind,
  pub(crate) owner_key: String,
  pub(crate) user_uuid: Uuid,
  pub(crate) name: String,
}

pub(crate) struct PendingLoginChallenge {
  pub(crate) purpose: LoginPurpose,
  pub(crate) rp_id: String,
  pub(crate) rp_origin: Url,
  pub(crate) session_binding: String,
  pub(crate) source_bucket: String,
  pub(crate) seq: u64,
  pub(crate) expires_at: Instant,
  pub(crate) state: DiscoverableAuthentication,
  pub(crate) next: Option<String>,
}

static CHALLENGE_SEQ: AtomicU64 = AtomicU64::new(1);

static PENDING_REG_CHALLENGES: LazyLock<
  Mutex<BTreeMap<String, PendingRegisterChallenge>>,
> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

pub(crate) static PENDING_LOGIN_CHALLENGES: LazyLock<
  Mutex<BTreeMap<String, PendingLoginChallenge>>,
> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// 匿名登录挑战的来源归并键：沿用可信代理规则取真实客户端 IP，IPv6 按 `/64` 归并。
pub(crate) fn login_source_bucket(
  peer: IpAddr,
  headers: &HeaderMap,
) -> String {
  let raw = login::client_key(peer, headers);
  match raw.parse::<IpAddr>() {
    Ok(ip) => match ip.to_canonical() {
      IpAddr::V4(v4) => v4.to_string(),
      IpAddr::V6(v6) => {
        let s = v6.segments();
        let net = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
        format!("{net}/64")
      }
    },
    Err(_) => raw,
  }
}

fn next_seq() -> u64 {
  CHALLENGE_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn evict_busiest_oldest<T>(
  map: &mut BTreeMap<String, T>,
  bucket_of: impl Fn(&T) -> &str,
  seq_of: impl Fn(&T) -> u64,
) {
  let mut stats: BTreeMap<&str, (usize, u64, &str)> = BTreeMap::new();
  for (id, item) in map.iter() {
    let seq = seq_of(item);
    stats
      .entry(bucket_of(item))
      .and_modify(|(count, oldest_seq, oldest_id)| {
        *count += 1;
        if seq < *oldest_seq {
          *oldest_seq = seq;
          *oldest_id = id.as_str();
        }
      })
      .or_insert((1, seq, id.as_str()));
  }
  let victim = stats
    .into_values()
    .max_by(|(cnt_a, seq_a, _), (cnt_b, seq_b, _)| {
      cnt_a.cmp(cnt_b).then_with(|| seq_b.cmp(seq_a))
    })
    .map(|(_, _, id)| id.to_string());
  if let Some(victim) = victim {
    map.remove(&victim);
  }
}

pub(crate) fn insert_register_challenge(
  mut entry: PendingRegisterChallenge,
) -> String {
  let mut map = PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  map.retain(|_, item| item.expires_at > now);
  while map
    .values()
    .filter(|item| item.session_binding == entry.session_binding)
    .count()
    >= MAX_REG_CHALLENGES_PER_SESSION
  {
    let Some(oldest) = map
      .iter()
      .filter(|(_, item)| {
        item.session_binding == entry.session_binding
      })
      .min_by_key(|(_, item)| item.seq)
      .map(|(k, _)| k.clone())
    else {
      break;
    };
    map.remove(&oldest);
  }
  while map.len() >= MAX_PENDING_REG_CHALLENGES {
    evict_busiest_oldest(
      &mut map,
      |item| item.session_binding.as_str(),
      |item| item.seq,
    );
  }
  entry.seq = next_seq();
  let id = new_token();
  map.insert(id.clone(), entry);
  id
}

pub(crate) fn insert_login_challenge(
  mut entry: PendingLoginChallenge,
) -> String {
  let mut map = PENDING_LOGIN_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  map.retain(|_, item| item.expires_at > now);
  while map
    .values()
    .filter(|item| item.source_bucket == entry.source_bucket)
    .count()
    >= MAX_LOGIN_CHALLENGES_PER_SOURCE
  {
    let Some(oldest) = map
      .iter()
      .filter(|(_, item)| item.source_bucket == entry.source_bucket)
      .min_by_key(|(_, item)| item.seq)
      .map(|(k, _)| k.clone())
    else {
      break;
    };
    map.remove(&oldest);
  }
  while map.len() >= MAX_PENDING_LOGIN_CHALLENGES {
    evict_busiest_oldest(
      &mut map,
      |item| item.source_bucket.as_str(),
      |item| item.seq,
    );
  }
  entry.seq = next_seq();
  let id = new_token();
  map.insert(id.clone(), entry);
  id
}

/// 原子取出一次性注册挑战：无论后续验证是否成功，该挑战均立即作废防重放。
pub(crate) fn take_register_challenge(
  id: &str,
) -> Option<PendingRegisterChallenge> {
  let mut map = PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  map.retain(|_, item| item.expires_at > now);
  map.remove(id).filter(|item| item.expires_at > now)
}

/// 原子取出一次性登录挑战：无论后续验证是否成功，该挑战均立即作废防重放。
pub(crate) fn take_login_challenge(
  id: &str,
) -> Option<PendingLoginChallenge> {
  let mut map = PENDING_LOGIN_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  map.retain(|_, item| item.expires_at > now);
  map.remove(id).filter(|item| item.expires_at > now)
}

pub(crate) fn clear_all_challenges() {
  PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clear();
  PENDING_LOGIN_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clear();
}

pub(crate) fn clear_owner_challenges(
  kind: OwnerKind,
  owner_key: &str,
) {
  let mut map = PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| {
    !(item.owner_kind == kind && item.owner_key == owner_key)
  });
}

pub(crate) fn clear_session_challenges(session_hash: &str) {
  let mut map = PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| item.session_binding != session_hash);
}

pub(crate) fn clear_session_challenges_by_prefix(prefix: &str) {
  let mut map = PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| !item.session_binding.starts_with(prefix));
}

pub(crate) fn clear_other_session_challenges(
  keep_session_hash: &str,
) {
  let mut map = PENDING_REG_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| {
    item.purpose != RegisterPurpose::Admin
      || item.session_binding == keep_session_hash
  });
}
