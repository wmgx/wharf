/// 网关默认镜像：官方 Caddy 加 layer4、限速、Cloudflare DNS 插件（deploy/caddy/Dockerfile）。
/// 标签只在 Caddy 或插件版本变化时改，改了会重建所有没指定镜像的 caddy 网关。
pub const DEFAULT_CADDY_IMAGE: &str =
  "ghcr.io/wmgx/wharf-caddy:2.11.9-10";

/// 检查网关镜像是否包含 24-3 新增的 `wharf_sso` 能力（`X-Wharf-Path` 与 `share_mode`）。
/// 非官方 `wharf-caddy` 自定义镜像视为未知（返回 true 避免误报）。
pub(crate) fn caddy_image_supports_24_3(image: Option<&str>) -> bool {
  caddy_image_at_least(image, (2, 11, 9, 11))
}

/// 检查网关镜像是否包含 24-2 新增的 `wharf_inflight` 并发保护插件。
pub(crate) fn caddy_image_supports_24_2(image: Option<&str>) -> bool {
  caddy_image_at_least(image, (2, 11, 9, 12))
}

/// 检查网关镜像是否包含 `wharf_bearer` API 令牌代换插件。
pub(crate) fn caddy_image_supports_bearer(
  image: Option<&str>,
) -> bool {
  caddy_image_at_least(image, (2, 11, 9, 13))
}

/// 检查网关镜像是否包含 `wharf_inject` 网页脚本注入插件。
pub(crate) fn caddy_image_supports_inject(
  image: Option<&str>,
) -> bool {
  caddy_image_at_least(image, (2, 11, 9, 14))
}

fn caddy_image_at_least(
  image: Option<&str>,
  min_version: (u32, u32, u32, u32),
) -> bool {
  let image = image.unwrap_or(DEFAULT_CADDY_IMAGE);
  let image = image.split_once('@').map_or(image, |(tag, _)| tag);
  let Some((_, tag)) = image.rsplit_once("wharf-caddy:") else {
    return true;
  };
  let (ver, rev) = tag.split_once('-').unwrap_or((tag, "0"));
  let mut parts = ver.split('.');
  let (Some(maj), Some(min), Some(pat)) = (
    parts.next().and_then(|s| s.parse::<u32>().ok()),
    parts.next().and_then(|s| s.parse::<u32>().ok()),
    parts.next().and_then(|s| s.parse::<u32>().ok()),
  ) else {
    return true;
  };
  let rev = rev.parse::<u32>().unwrap_or(0);
  (maj, min, pat, rev) >= min_version
}
