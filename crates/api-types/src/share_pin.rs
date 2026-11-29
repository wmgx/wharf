//! 临时分享访问密码（PIN）的哈希、校验与随机生成，CLI 与控制面共用。
//!
//! 格式：`pbkdf2$<iterations>$<32hex-salt>$<64hex-dk>`（PBKDF2-HMAC-SHA256，默认 100,000 轮）。

use sha2::{Digest, Sha256};

use crate::ApiError;

pub const DEFAULT_ITERATIONS: u32 = 100_000;
const MIN_ITERATIONS: u32 = 10_000;
const MAX_ITERATIONS: u32 = 500_000;
const SALT_LEN: usize = 16;
const DK_LEN: usize = 32;

/// 校验用户输入的明文访问密码（4～64 个字符，不含空白与控制字符）。
pub fn validate_pin(raw: &str) -> Result<&str, ApiError> {
  let pin = raw.trim();
  let chars = pin.chars().count();
  if !(4..=64).contains(&chars) {
    return Err(ApiError::invalid(
      "访问密码长度须在 4 到 64 个字符之间",
    ));
  }
  if pin.chars().any(|c| c.is_control() || c.is_whitespace()) {
    return Err(ApiError::invalid("访问密码不能包含空白或控制字符"));
  }
  Ok(pin)
}

/// 生成 6 位等概率随机数字访问密码（000000～999999）。
pub fn generate_pin() -> Result<String, ApiError> {
  const BOUND: u32 = 1_000_000;
  const LIMIT: u32 = (u32::MAX / BOUND) * BOUND;
  let mut buf = [0u8; 4];
  loop {
    getrandom::fill(&mut buf).map_err(|e| {
      ApiError::internal(format!("随机数不可用：{e}"))
    })?;
    let v = u32::from_be_bytes(buf);
    if v < LIMIT {
      return Ok(format!("{:06}", v % BOUND));
    }
  }
}

/// 对合法访问密码生成带随机盐的 PBKDF2-HMAC-SHA256 哈希串。
pub fn hash_pin(raw: &str) -> Result<String, ApiError> {
  let pin = validate_pin(raw)?;
  let mut salt = [0u8; SALT_LEN];
  getrandom::fill(&mut salt)
    .map_err(|e| ApiError::internal(format!("随机数不可用：{e}")))?;
  let dk =
    pbkdf2_hmac_sha256(pin.as_bytes(), &salt, DEFAULT_ITERATIONS);
  Ok(format!(
    "pbkdf2${DEFAULT_ITERATIONS}${}${}",
    hex::encode(salt),
    hex::encode(dk)
  ))
}

fn parse_hash(
  encoded: &str,
) -> Option<(u32, [u8; SALT_LEN], [u8; DK_LEN])> {
  let mut parts = encoded.split('$');
  if parts.next()? != "pbkdf2" {
    return None;
  }
  let iters: u32 = parts.next()?.parse().ok()?;
  if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iters) {
    return None;
  }
  let salt_hex = parts.next()?;
  let dk_hex = parts.next()?;
  if parts.next().is_some()
    || salt_hex.len() != SALT_LEN * 2
    || dk_hex.len() != DK_LEN * 2
  {
    return None;
  }
  let mut salt = [0u8; SALT_LEN];
  let mut dk = [0u8; DK_LEN];
  hex::decode_to_slice(salt_hex, &mut salt).ok()?;
  hex::decode_to_slice(dk_hex, &mut dk).ok()?;
  Some((iters, salt, dk))
}

/// 检查持久化到 RouteSpec 的哈希串格式是否有效。
pub fn is_valid_hash(encoded: &str) -> bool {
  parse_hash(encoded).is_some()
}

/// 恒定时间比对访问密码与哈希串。
pub fn verify_pin(pin: &str, encoded: &str) -> bool {
  let Some((iters, salt, expected)) = parse_hash(encoded) else {
    return false;
  };
  let actual = pbkdf2_hmac_sha256(pin.as_bytes(), &salt, iters);
  let mut diff = 0u8;
  for (a, b) in actual.iter().zip(expected.iter()) {
    diff |= a ^ b;
  }
  diff == 0
}

fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
  let mut block = [0u8; 64];
  if key.len() > 64 {
    let digest = Sha256::digest(key);
    block[..32].copy_from_slice(&digest);
  } else {
    block[..key.len()].copy_from_slice(key);
  }
  let mut ipad = [0x36u8; 64];
  let mut opad = [0x5cu8; 64];
  for i in 0..64 {
    ipad[i] ^= block[i];
    opad[i] ^= block[i];
  }
  (ipad, opad)
}

fn hmac_sha256_with_pads(
  ipad: &[u8; 64],
  opad: &[u8; 64],
  parts: &[&[u8]],
) -> [u8; 32] {
  let mut inner = Sha256::new();
  inner.update(ipad);
  for part in parts {
    inner.update(part);
  }
  let inner_digest = inner.finalize();
  let mut outer = Sha256::new();
  outer.update(opad);
  outer.update(inner_digest);
  outer.finalize().into()
}

fn pbkdf2_hmac_sha256(
  password: &[u8],
  salt: &[u8],
  iterations: u32,
) -> [u8; DK_LEN] {
  let (ipad, opad) = hmac_pads(password);
  let mut u =
    hmac_sha256_with_pads(&ipad, &opad, &[salt, &[0, 0, 0, 1]]);
  let mut out = u;
  for _ in 1..iterations {
    u = hmac_sha256_with_pads(&ipad, &opad, &[&u]);
    for i in 0..DK_LEN {
      out[i] ^= u[i];
    }
  }
  out
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pin_hash_verify_and_format_validation() {
    let (ipad, opad) = hmac_pads(b"Jefe");
    assert_eq!(
      hex::encode(hmac_sha256_with_pads(
        &ipad,
        &opad,
        &[b"what do ya want for nothing?"],
      )),
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
      hex::encode(pbkdf2_hmac_sha256(b"password", b"salt", 1)),
      "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    assert_eq!(
      hex::encode(pbkdf2_hmac_sha256(b"password", b"salt", 4096)),
      "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );

    let pin = generate_pin().unwrap();
    assert_eq!(pin.len(), 6);
    assert!(pin.bytes().all(|b| b.is_ascii_digit()));

    let h1 = hash_pin(&pin).unwrap();
    let h2 = hash_pin(&pin).unwrap();
    assert_ne!(h1, h2);
    assert!(is_valid_hash(&h1));
    assert!(verify_pin(&pin, &h1));
    assert!(!verify_pin("0000", &h1));
    assert!(!is_valid_hash("plain-pin"));
    assert!(!is_valid_hash("pbkdf2$100$00$00"));
    assert!(validate_pin("123").is_err());
    assert!(validate_pin("ab cd").is_err());
    assert!(validate_pin("demo-2026").is_ok());
  }
}
