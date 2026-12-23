import type { EdgeAppView, RouteView, ServiceView, Status } from "../types";

export function normalizeHost(host?: string | null): string {
  return (host ?? "").trim().replace(/\.+$/, "").toLowerCase();
}

export function isRegularServiceRoute(route: RouteView): boolean {
  return route.spec.expires_at == null;
}

export function isSelectablePrimaryRoute(route: RouteView): boolean {
  return isRegularServiceRoute(route) && !route.spec.hostname.includes("*");
}

/** 按主域名优先、其余按字母顺序排列服务路由（常规域名在前，临时分享在后）。 */
export function sortServiceRoutes(routes: RouteView[], primaryDomain?: string | null): RouteView[] {
  const primary = normalizeHost(primaryDomain);
  return [...routes].sort((a, b) => {
    const aShare = a.spec.expires_at != null ? 1 : 0;
    const bShare = b.spec.expires_at != null ? 1 : 0;
    if (aShare !== bShare) return aShare - bShare;
    const aPrimary = aShare === 0 && Boolean(primary) && normalizeHost(a.spec.hostname) === primary ? 0 : 1;
    const bPrimary = bShare === 0 && Boolean(primary) && normalizeHost(b.spec.hostname) === primary ? 0 : 1;
    if (aPrimary !== bPrimary) return aPrimary - bPrimary;
    return a.spec.hostname.localeCompare(b.spec.hostname);
  });
}

/** 取出服务的非分享域名，主域名排在第一位。 */
export function serviceRegularRoutes(
  status: Status | null | undefined,
  svc: Pick<ServiceView, "name" | "spec">,
): RouteView[] {
  const list = (status?.routes ?? []).filter(
    (r) => r.spec.service === svc.name && isRegularServiceRoute(r),
  );
  return sortServiceRoutes(list, svc.spec.primary_domain);
}

/** 返回服务优先展示的主域名路由（未显式设置时取首个非分享路由）。 */
export function primaryServiceRoute(
  routes: RouteView[],
  primaryDomain?: string | null,
): RouteView | undefined {
  return sortServiceRoutes(routes.filter(isRegularServiceRoute), primaryDomain)[0];
}

/**
 * 挑出服务概览「健康」卡片展示的域名：
 * - 显式设置了主域名时优先展示主域名（避免副域名的 404 等提醒盖过主域名）；
 * - 未设置主域名时沿用异常 > 提醒 > 首条域名的顺序。
 */
export function overviewHealthRoute(
  routes: RouteView[],
  primaryDomain: string | null | undefined,
  toneOf: (hostname: string) => "ok" | "warn" | "bad" | "idle",
): RouteView | undefined {
  const ordered = sortServiceRoutes(routes.filter(isRegularServiceRoute), primaryDomain);
  const explicit = ordered.find((r) => isPrimaryServiceRoute(r, primaryDomain));
  if (explicit) return explicit;
  return (
    ordered.find((r) => toneOf(r.spec.hostname) === "bad")
    ?? ordered.find((r) => toneOf(r.spec.hostname) === "warn")
    ?? ordered[0]
  );
}

/** 判断某条路由是否显式为所属服务的主域名。 */
export function isPrimaryServiceRoute(
  route: RouteView,
  primaryDomain?: string | null,
): boolean {
  if (route.primary) return true;
  const primary = normalizeHost(primaryDomain);
  return Boolean(primary) && isRegularServiceRoute(route) && normalizeHost(route.spec.hostname) === primary;
}

/** 判断某条路由是否允许设为所属服务的主域名（服务至少有 2 个常规非泛域名）。 */
export function canSetPrimaryServiceRoute(
  route: RouteView,
  status: Status | null | undefined,
): boolean {
  if (!route.spec.service || !isSelectablePrimaryRoute(route)) return false;
  const svc = status?.services.find((s) => s.name === route.spec.service);
  if (!svc) return false;
  if (isPrimaryServiceRoute(route, svc.spec.primary_domain)) return false;
  const selectable = serviceRegularRoutes(status, svc).filter(isSelectablePrimaryRoute);
  return selectable.length > 1;
}

/** 按主域名优先排列边缘应用自定义域名。 */
export function sortEdgeDomains(domains?: string[] | null, primaryDomain?: string | null): string[] {
  const list = domains ?? [];
  const primary = normalizeHost(primaryDomain);
  return [...list].sort((a, b) => {
    const aPrimary = Boolean(primary) && normalizeHost(a) === primary ? 0 : 1;
    const bPrimary = Boolean(primary) && normalizeHost(b) === primary ? 0 : 1;
    if (aPrimary !== bPrimary) return aPrimary - bPrimary;
    return a.localeCompare(b);
  });
}

/** 返回边缘应用优先打开的地址：主域名 > 其他自定义域名 > 厂商默认地址。 */
export function primaryEdgeUrl(app: Pick<EdgeAppView, "spec" | "live">): string | undefined {
  const host = sortEdgeDomains(app.spec.domains, app.spec.primary_domain)[0];
  return host ? `https://${host}` : app.live?.url;
}
