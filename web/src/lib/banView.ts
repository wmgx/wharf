import type { AccessIpSummary, IpBanScopeKind } from "../types.gen";

/** 兼容并行开发中的 alert-noise 访问日志扩展字段。 */
export type AccessIpSummaryExt = AccessIpSummary & {
  protected_reason?: string | null;
};

/** 域名详情来源 IP 封禁默认原因（C.3）。 */
export function buildDomainBanReason(matched: number, logStatus: string): string {
  const status = logStatus.trim();
  if (!status) return `手动封禁：近期 ${matched} 次请求`;
  const normalized = status === "401,403" ? "401/403" : status;
  return `手动封禁：近期 ${matched} 次 ${normalized}`;
}

/** 全局或永久封禁属于高危操作，确认按钮须用 destructive（C.2）。 */
export function isHighImpactBan(
  scopeKind: IpBanScopeKind,
  ttlSecs: number | null,
): boolean {
  return scopeKind === "global" || ttlSecs === null;
}

export function formatBanTtlLabel(ttlSecs: number | null): string {
  if (ttlSecs === null) return "永久";
  if (ttlSecs % 86400 === 0) return `${ttlSecs / 86400} 天`;
  if (ttlSecs % 3600 === 0) return `${ttlSecs / 3600} 小时`;
  if (ttlSecs % 60 === 0) return `${ttlSecs / 60} 分钟`;
  return `${ttlSecs} 秒`;
}

/** 生成封禁弹窗的影响范围说明文案（C.2）。 */
export function describeBanImpact(opts: {
  scopeKind: IpBanScopeKind;
  scopeTarget?: string;
  ttlSecs: number | null;
  gatewayCount?: number;
  isSshAlert?: boolean;
}): string {
  let scopePart: string;
  if (opts.scopeKind === "global") {
    scopePart =
      opts.gatewayCount && opts.gatewayCount > 0
        ? `将拦截该地址访问全部 ${opts.gatewayCount} 个 Web 入口`
        : "将拦截该地址访问全部 Web 入口";
  } else if (opts.scopeKind === "gateway") {
    scopePart = opts.scopeTarget?.trim()
      ? `将拦截该地址访问入口 ${opts.scopeTarget.trim()}`
      : "请选择目标入口";
  } else {
    scopePart = opts.scopeTarget?.trim()
      ? `将拦截该地址访问域名 ${opts.scopeTarget.trim()}`
      : "请选择目标域名";
  }

  const ttlPart =
    opts.ttlSecs === null
      ? "，永久生效（需手动解除）"
      : `，持续 ${formatBanTtlLabel(opts.ttlSecs)}`;

  const sshNote = opts.isSshAlert
    ? "；仅作用于 Web 入口，不拦截服务器 SSH 端口"
    : "";

  return `${scopePart}${ttlPart}${sshNote}`;
}

/** 收集并去重接口返回的 sync_warnings（C.4）。 */
export function collectSyncWarnings(
  results: readonly ({ sync_warnings?: readonly string[] | null } | null | undefined)[],
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const res of results) {
    for (const raw of res?.sync_warnings ?? []) {
      const text = raw.trim();
      if (text && !seen.has(text)) {
        seen.add(text);
        out.push(text);
      }
    }
  }
  return out;
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = val * 256 + n;
  }
  return val >>> 0;
}

function ipv4InCidr(ip: number, base: number, prefix: number): boolean {
  if (prefix <= 0) return true;
  if (prefix >= 32) return ip === base;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ip & mask) === (base & mask);
}

function isProtectedIpv4(ip: number): boolean {
  const ranges: [number, number][] = [
    [0x00000000, 8], // 0.0.0.0/8
    [0x0a000000, 8], // RFC1918 A 类私网段
    [0x64400000, 10], // CGNAT / Tailscale
    [0x7f000000, 8], // Loopback
    [0xa9fe0000, 16], // Link-local
    [0xac100000, 12], // RFC1918 B 类私网段
    [0xc0a80000, 16], // RFC1918 C 类私网段
  ];
  return ranges.some(([base, prefix]) => ipv4InCidr(ip, base, prefix));
}

function isProtectedIpv6(host: string): boolean {
  const lower = host.toLowerCase();
  if (lower === "::" || lower === "::1" || lower === "0:0:0:0:0:0:0:1") {
    return true;
  }
  if (/^(fc|fd)[0-9a-f]{0,2}:/.test(lower)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(lower)) return true;
  return false;
}

/** 前端本地校验常见受保护地址（内网/组网、受管服务器公网 IP、生效放行租约），防止误提交。 */
export function detectLocalProtectedReason(
  rawCidr: string,
  opts?: {
    serverIps?: readonly string[];
    activeLeaseCidrs?: readonly string[];
  },
): string | null {
  const trimmed = rawCidr.trim();
  if (!trimmed) return null;

  const slashIdx = trimmed.indexOf("/");
  const host = slashIdx >= 0 ? trimmed.slice(0, slashIdx).trim() : trimmed;
  const prefixStr = slashIdx >= 0 ? trimmed.slice(slashIdx + 1).trim() : "";

  const v4 = parseIpv4(host);
  if (v4 !== null) {
    const prefix = prefixStr ? Number(prefixStr) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
    if (prefix === 0) return "宽泛网段（包含内网/受保护地址）";
    if (isProtectedIpv4(v4)) return "内网/组网或保留地址";
    for (const sIp of opts?.serverIps ?? []) {
      const sv4 = parseIpv4(sIp.trim());
      if (sv4 !== null && ipv4InCidr(sv4, v4, prefix)) {
        return "受管服务器公网 IP";
      }
    }
  } else if (host.includes(":")) {
    const prefix = prefixStr ? Number(prefixStr) : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
    if (prefix === 0) return "宽泛网段（包含内网/受保护地址）";
    if (isProtectedIpv6(host)) return "内网/组网或保留地址";
    const lowerHost = host.toLowerCase();
    for (const sIp of opts?.serverIps ?? []) {
      if (sIp.trim().toLowerCase() === lowerHost) {
        return "受管服务器公网 IP";
      }
    }
  }

  const normalizedCandidates = new Set([
    trimmed.toLowerCase(),
    host.toLowerCase(),
    `${host.toLowerCase()}/32`,
    `${host.toLowerCase()}/128`,
  ]);
  for (const leaseCidr of opts?.activeLeaseCidrs ?? []) {
    const lc = leaseCidr.trim().toLowerCase();
    if (lc && normalizedCandidates.has(lc)) {
      return "临时放行租约中";
    }
  }

  return null;
}
