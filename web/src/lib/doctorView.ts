import type { CheckStatus, DoctorCheck, DoctorReport, RouteDiagnosis } from "../types.gen";

/** 各诊断层的中文显示名。 */
export const DOCTOR_LAYER_LABEL: Record<string, string> = {
  agent: "Agent",
  network: "网络冲突",
  config: "配置",
  gateway: "网关",
  route: "路由",
  http3: "HTTP/3",
  disk: "磁盘",
  clock: "时钟",
  exposure: "公网暴露",
  link: "链路",
  container: "容器",
  port: "端口",
  monitor: "监控",
  layer4: "四层转发",
  edge: "边缘应用",
  dns: "解析",
  https: "HTTPS",
};

export function layerLabel(layer: string): string {
  return DOCTOR_LAYER_LABEL[layer] ?? layer;
}

const STATUS_ORDER: Record<CheckStatus, number> = {
  bad: 0,
  warn: 1,
  skip: 2,
  ok: 3,
};

export function statusRank(status: CheckStatus): number {
  return STATUS_ORDER[status] ?? 4;
}

export function isIssueStatus(status: CheckStatus): boolean {
  return status === "bad" || status === "warn";
}

export function worstStatus(statuses: readonly CheckStatus[]): CheckStatus {
  let worst: CheckStatus = "ok";
  for (const st of statuses) {
    if (statusRank(st) < statusRank(worst)) worst = st;
  }
  return worst;
}

export interface ParsedSubject {
  kindLabel?: string;
  name: string;
  path?: string;
}

/** 把检查对象拆成资源类型、名称和跳转路径，便于展示与点击直达。 */
export function parseCheckSubject(subject: string, layer?: string): ParsedSubject {
  const s = subject.trim();
  if (s.startsWith("服务 ")) {
    const name = s.slice(3).trim();
    if (name) return { kindLabel: "服务", name, path: `/services/${encodeURIComponent(name)}` };
  }
  if (s.startsWith("服务器 ")) {
    const name = s.slice(4).trim();
    if (name) return { kindLabel: "服务器", name, path: `/servers/${encodeURIComponent(name)}` };
  }
  if (s.startsWith("网关 ")) {
    const name = s.slice(3).trim();
    if (name) {
      return { kindLabel: "网关", name, path: `/domains?tab=entries&entry=${encodeURIComponent(name)}` };
    }
  }
  if (s.startsWith("路由 ")) {
    const name = s.slice(3).trim();
    if (name) return { kindLabel: "路由", name, path: `/domains/${encodeURIComponent(name)}` };
  }
  if (layer === "agent" || layer === "network") {
    return { name: s, path: s ? `/servers/${encodeURIComponent(s)}` : undefined };
  }
  return { name: s };
}

export interface ServerDoctorCard {
  name: string;
  path: string;
  status: CheckStatus;
  agentDetail: string;
  extras: DoctorCheck[];
}

/** 按服务器归并在线状态与附加网络检查，异常机器排在最前。 */
export function groupServerChecks(items: readonly DoctorCheck[]): ServerDoctorCard[] {
  const byName = new Map<string, DoctorCheck[]>();
  for (const item of items) {
    const list = byName.get(item.subject) ?? [];
    list.push(item);
    byName.set(item.subject, list);
  }
  const cards: ServerDoctorCard[] = [];
  for (const [name, list] of byName) {
    const agent = list.find((c) => c.layer === "agent");
    const extras = list
      .filter((c) => c !== agent)
      .sort((a, b) => statusRank(a.status) - statusRank(b.status));
    const status = worstStatus(list.map((c) => c.status));
    cards.push({
      name,
      path: `/servers/${encodeURIComponent(name)}`,
      status,
      agentDetail: agent?.detail ?? (status === "ok" ? "在线" : "异常"),
      extras,
    });
  }
  return cards.sort((a, b) => statusRank(a.status) - statusRank(b.status) || a.name.localeCompare(b.name));
}

export interface GroupedCheck {
  key: string;
  subject: string;
  kindLabel?: string;
  name: string;
  path?: string;
  worst: CheckStatus;
  items: DoctorCheck[];
}

/** 按检查对象归并诊断项，按严重度降序排列。 */
export function groupChecksBySubject(items: readonly DoctorCheck[]): GroupedCheck[] {
  const map = new Map<string, DoctorCheck[]>();
  for (const item of items) {
    const list = map.get(item.subject) ?? [];
    list.push(item);
    map.set(item.subject, list);
  }
  const groups: GroupedCheck[] = [];
  for (const [subject, list] of map) {
    const sorted = [...list].sort((a, b) => statusRank(a.status) - statusRank(b.status));
    const parsed = parseCheckSubject(subject, sorted[0]?.layer);
    groups.push({
      key: subject,
      subject,
      kindLabel: parsed.kindLabel,
      name: parsed.name,
      path: parsed.path,
      worst: worstStatus(sorted.map((c) => c.status)),
      items: sorted,
    });
  }
  return groups.sort((a, b) => statusRank(a.worst) - statusRank(b.worst) || a.name.localeCompare(b.name));
}

export function routeWorstStatus(route: RouteDiagnosis): CheckStatus {
  return worstStatus(route.checks.map((c) => c.status));
}

export function sortRoutesBySeverity(routes: readonly RouteDiagnosis[]): RouteDiagnosis[] {
  return [...routes].sort(
    (a, b) => statusRank(routeWorstStatus(a)) - statusRank(routeWorstStatus(b)) || a.hostname.localeCompare(b.hostname),
  );
}

export interface DoctorSummary {
  bad: number;
  warn: number;
  issues: number;
  serversOk: number;
  serversTotal: number;
  routesOk: number;
  routesWarn: number;
  routesBad: number;
  routesTotal: number;
}

/** 汇总体检概览卡所需的统计指标。 */
export function summarizeDoctor(report: DoctorReport): DoctorSummary {
  const serverCards = groupServerChecks(report.servers);
  const serversTotal = serverCards.length;
  const serversOk = serverCards.filter((s) => s.status === "ok").length;

  const flat = [
    ...report.servers,
    ...(report.checks ?? []),
    ...(report.config ?? []),
    ...(report.vendors ?? []),
  ];
  let bad = flat.filter((c) => c.status === "bad").length;
  let warn = flat.filter((c) => c.status === "warn").length;

  let routesOk = 0;
  let routesWarn = 0;
  let routesBad = 0;
  for (const route of report.routes) {
    const st = routeWorstStatus(route);
    if (st === "bad") {
      routesBad += 1;
      bad += 1;
    } else if (st === "warn") {
      routesWarn += 1;
      warn += 1;
    } else {
      routesOk += 1;
    }
  }

  return {
    bad,
    warn,
    issues: bad + warn,
    serversOk,
    serversTotal,
    routesOk,
    routesWarn,
    routesBad,
    routesTotal: report.routes.length,
  };
}
