import type {
  AlertLevel,
  AlertTarget,
  DoctorCheck,
  DoctorReport,
  FiringView,
  Issue,
  RouteDiagnosis,
} from "../types.gen";

type FiringLevelInput = Pick<FiringView, "rule"> & {
  level?: AlertLevel | null;
};

type FiringGroupInput = Pick<FiringView, "rule" | "subject" | "meta"> & {
  group?: string | null;
};

interface AlertsRuleLookup {
  rules?: readonly { id: string; name?: string; level?: AlertLevel }[];
  notices?: readonly { id: string; name?: string; level?: AlertLevel }[];
  custom_rules?: readonly { name: string; level?: AlertLevel }[];
}

interface AlertsSummaryInput extends AlertsRuleLookup {
  firing?: readonly (Omit<FiringView, "level"> & { level?: AlertLevel | null })[];
}

interface RouteGatewayLookup {
  gateway?: string | null;
  live_gateway?: string | null;
  spec: { hostname: string };
}

export type InboxSeverity = "error" | "warn" | "update";

const UPDATE_ISSUE_CODES = new Set([
  "update_available",
  "tag_available",
  "agent_outdated",
]);

const INBOX_MERGE_THRESHOLD = 3;

function resolveFiringLevel(
  firing: FiringLevelInput,
  alerts?: AlertsRuleLookup | null,
): AlertLevel {
  if (firing.level === "urgent" || firing.level === "digest") {
    return firing.level;
  }
  const fromRule = alerts?.rules?.find((r) => r.id === firing.rule)?.level;
  if (fromRule === "urgent" || fromRule === "digest") return fromRule;
  const fromNotice = alerts?.notices?.find((n) => n.id === firing.rule)?.level;
  if (fromNotice === "urgent" || fromNotice === "digest") return fromNotice;
  const fromCustom = alerts?.custom_rules?.find(
    (c) => c.name === firing.rule,
  )?.level;
  if (fromCustom === "urgent" || fromCustom === "digest") return fromCustom;
  return "urgent";
}

/** 触发中告警的级别映射：digest -> 提醒(warn)，urgent -> 紧急(error)。 */
export function firingSeverity(
  firing: FiringLevelInput,
  alerts?: AlertsRuleLookup | null,
): "error" | "warn" {
  return resolveFiringLevel(firing, alerts) === "digest" ? "warn" : "error";
}

/** Issue 的级别映射：更新类 -> update，fault -> error，其余 -> warn。 */
export function issueSeverity(issue: Pick<Issue, "code" | "level">): InboxSeverity {
  if (UPDATE_ISSUE_CODES.has(issue.code)) return "update";
  if (issue.level === "fault") return "error";
  return "warn";
}

export function severityLabel(severity: InboxSeverity): string {
  if (severity === "error") return "紧急";
  if (severity === "warn") return "提醒";
  return "可更新";
}

function severityRank(severity: InboxSeverity): number {
  if (severity === "error") return 0;
  if (severity === "warn") return 1;
  return 2;
}

/** 查找规则/通知的人类可读名称。 */
export function resolveAlertRuleName(
  ruleId: string,
  alerts?: AlertsRuleLookup | null,
): string {
  if (ruleId === "daily_digest") return "每日汇总";
  return (
    alerts?.rules?.find((r) => r.id === ruleId)?.name ??
    alerts?.notices?.find((n) => n.id === ruleId)?.name ??
    ruleId
  );
}

/** 解析域名告警所属入口（优先取 FiringView.group，缺失时回退 meta.gateway 或路由网关）。 */
export function resolveFiringGroup(
  firing: FiringGroupInput,
  routes?: readonly RouteGatewayLookup[] | null,
): string | null {
  const direct = firing.group?.trim();
  if (direct) return direct;
  const fromMeta = firing.meta?.gateway?.trim();
  if (fromMeta) return fromMeta;
  if (firing.rule === "domain_down" && routes?.length) {
    const matched = routes.find(
      (r) => r.spec.hostname.toLowerCase() === firing.subject.toLowerCase(),
    );
    const gw = (matched?.live_gateway ?? matched?.gateway)?.trim();
    if (gw) return gw;
  }
  return null;
}

/** 把毫秒时长格式化为中文持续时间，如“1 天 14 小时”“4 分钟”。 */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "不到 1 分钟";
  const totalSeconds = Math.floor(ms / 1000);
  if (totalSeconds < 60) {
    return totalSeconds > 0 ? `${totalSeconds} 秒` : "不到 1 分钟";
  }
  const totalMinutes = Math.floor(totalSeconds / 60);
  if (totalMinutes < 60) return `${totalMinutes} 分钟`;
  const totalHours = Math.floor(totalMinutes / 60);
  if (totalHours < 24) {
    const remMins = totalMinutes % 60;
    return remMins > 0 ? `${totalHours} 小时 ${remMins} 分钟` : `${totalHours} 小时`;
  }
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return remHours > 0 ? `${days} 天 ${remHours} 小时` : `${days} 天`;
}

/** 格式化开始时刻“MM-DD HH:mm”，抽屉头部拼“起”、历史表格“开始”列共用。 */
export function formatShortClock(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** 从告警 body 提取可读原因，去掉末尾附带日志/IP 排行/链接和 CLI 命令；取不出时回退原文。 */
export function extractAlertReason(body?: string | null): string | null {
  const raw = body?.trim();
  if (!raw) return null;
  const stopPrefixes = [
    "最近日志：",
    "进程快照（",
    "来源 IP 排行",
    "自动处置：",
    "查看：http",
    "查看：/",
  ];
  const kept: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (stopPrefixes.some((p) => trimmed.startsWith(p))) break;
    const cleaned = trimmed
      .replace(
        /[。；;]?\s*(?:诊断|排查|看日志|看详情|查看排行|查看分布|查看|看内存曲线和日志|付费账号可关闭此规则)：\s*wharf\s+[^。\n；;]*/g,
        "",
      )
      .replace(/[。；;]+$/, "")
      .trim();
    if (cleaned) kept.push(cleaned);
  }
  if (!kept.length) return raw;
  return kept.join("\n");
}

function stableTitleFingerprint(title: string): string {
  return title
    .replace(
      /\d+(?:\.\d+)?\s*(?:%|GiB|MiB|KiB|TiB|GB|MB|KB|TB|B|ms|s|秒|分钟|小时|天|个|条|次|台|项)/gi,
      "#",
    )
    .replace(/\d+(?:\.\d+)?/g, "#")
    .trim();
}

/** 为单条 issue 计算不含易变数字的基础稳定身份（有 alert 时统一用 alert:rule/subject）。 */
function issueStableBaseKey(
  issue: Pick<Issue, "code" | "subject" | "title" | "alert">,
): string {
  if (issue.alert) {
    return `alert:${issue.alert.rule}/${issue.alert.subject}`;
  }
  const base = `issue:${issue.code}:${issue.subject?.kind ?? ""}:${issue.subject?.name ?? ""}`;
  if (issue.code === "port_blocked") return `${base}:${issue.title}`;
  if (issue.code === "disk_low") {
    return `${base}:${issue.title.includes("Docker") ? "docker_disk" : "disk"}`;
  }
  if (issue.code === "unmanaged_container") {
    const m = issue.title.match(/ 上的 (.+?) 已出现/);
    if (m?.[1]) return `${base}:${m[1].trim()}`;
  }
  return base;
}

/** 为一批 issue 生成不含易变数字、同 code+subject 多条可区分的稳定 ID。 */
export function resolveIssueStableIds(
  issues: readonly Pick<Issue, "code" | "subject" | "title" | "alert">[],
): string[] {
  const bases = issues.map(issueStableBaseKey);
  const baseCount = new Map<string, number>();
  for (const b of bases) baseCount.set(b, (baseCount.get(b) ?? 0) + 1);

  const used = new Map<string, number>();
  return issues.map((iss, idx) => {
    const base = bases[idx];
    const candidate =
      !iss.alert && (baseCount.get(base) ?? 0) > 1
        ? `${base}:${stableTitleFingerprint(iss.title)}`
        : base;
    const seen = used.get(candidate) ?? 0;
    used.set(candidate, seen + 1);
    return seen === 0 ? candidate : `${candidate}#${seen + 1}`;
  });
}

/** 参与同因合并的待处理项最小接口。 */
export interface GroupableInboxItem {
  id: string;
  severity: InboxSeverity;
  title: string;
  targetObj: string;
  summary?: string;
  acked: boolean;
  since?: number;
  group?: string | null;
  alert?: AlertTarget;
  issue?: Pick<Issue, "code">;
}

export interface InboxGroupEntry<T extends GroupableInboxItem> {
  kind: "group";
  key: string;
  code: string;
  group?: string;
  title: string;
  severity: InboxSeverity;
  members: T[];
  ackableMembers: T[];
  earliestSince?: number;
  latestSince?: number;
}

export type InboxListEntry<T extends GroupableInboxItem> =
  | { kind: "item"; item: T }
  | InboxGroupEntry<T>;

export interface InboxCounts {
  all: number;
  error: number;
  warn: number;
  update: number;
  acked: number;
}

export interface InboxEntryPartition<T extends GroupableInboxItem> {
  activeEntries: InboxListEntry<T>[];
  ackedEntries: InboxListEntry<T>[];
  attentionEntries: InboxListEntry<T>[];
  counts: InboxCounts;
}

export function inboxEntrySeverity<T extends GroupableInboxItem>(
  entry: InboxListEntry<T>,
): InboxSeverity {
  return entry.kind === "group" ? entry.severity : entry.item.severity;
}

function inboxGroupIdentity(item: GroupableInboxItem): {
  key: string;
  code: string;
  group?: string;
} {
  const rule = item.alert?.rule;
  const code = item.issue?.code;
  if (rule === "domain_down" || code === "route_down") {
    const group = item.group?.trim() || "";
    return {
      key: group ? `domain_down:${group}` : "domain_down",
      code: "domain_down",
      group: group || undefined,
    };
  }
  if (rule) return { key: `rule:${rule}`, code: rule };
  if (code === "tag_available") return { key: "issue:update_available", code: "update_available" };
  if (code) return { key: `issue:${code}`, code };
  return { key: `single:${item.id}`, code: "" };
}

const GROUP_TITLE_BUILDERS: Record<string, (n: number) => string> = {
  exposed_port: (n) => `${n} 台服务器有未确认的公网端口`,
  port_blocked: (n) => `${n} 个入口端口被云防火墙拦住`,
  exposure: (n) => `${n} 台服务器有未确认的公网端口`,
  cert_expiring: (n) => `${n} 个域名证书快到期`,
  custom_cert_expiring: (n) => `${n} 个自带证书快到期`,
  link_cert_expiring: (n) => `${n} 个网关的隧道证书快到期`,
  server_offline: (n) => `${n} 台服务器离线`,
  server_not_joined: (n) => `${n} 台服务器尚未完成接入`,
  disk_low: (n) => `${n} 台服务器磁盘空间不足`,
  disk_forecast: (n) => `${n} 台服务器磁盘预计写满`,
  clock_skew: (n) => `${n} 台服务器时间不准`,
  host_cpu_high: (n) => `${n} 台服务器 CPU 偏高`,
  host_mem_high: (n) => `${n} 台服务器内存偏高`,
  host_swap_high: (n) => `${n} 台服务器交换分区偏高`,
  host_swap_thrash: (n) => `${n} 台服务器交换分区抖动`,
  inode_high: (n) => `${n} 台服务器 inode 偏高`,
  agent_mem_high: (n) => `${n} 台服务器 agent 内存偏高`,
  traffic_quota: (n) => `${n} 台服务器流量快用完`,
  baseline_drift: (n) => `${n} 台服务器基线有变化`,
  host_unit_down: (n) => `${n} 个宿主机程序停了`,
  agent_outdated: (n) => `${n} 台服务器的 agent 可以升级`,
  container_restarting: (n) => `${n} 个服务容器反复重启`,
  oom_killed: (n) => `${n} 个服务内存超限被杀`,
  monitor_failed: (n) => `${n} 个服务监控异常`,
  monitor_down: (n) => `${n} 个服务监控异常`,
  service_unhealthy: (n) => `${n} 个服务状态异常`,
  http_5xx: (n) => `${n} 个服务 5xx 变多`,
  route_5xx: (n) => `${n} 个域名 5xx 变多`,
  route_429_surge: (n) => `${n} 个域名 429 限流激增`,
  route_401_403_surge: (n) => `${n} 个域名 401/403 异常激增`,
  route_slow_degradation: (n) => `${n} 个域名响应变慢`,
  sso_login_failed: (n) => `${n} 个域名代登录失效`,
  update_available: (n) => `${n} 个服务有新版本`,
  service_stopped_long: (n) => `${n} 个服务长期处于停止状态`,
  unmanaged_container: (n) => `${n} 台服务器有未纳管容器`,
  backup: (n) => `${n} 个服务备份失败`,
  backup_spike: (n) => `${n} 个备份体积暴涨`,
  task_backup_failed: (n) => `${n} 个定时任务备份失败`,
  task_backup_stale: (n) => `${n} 个定时任务长期无成功备份`,
  expiry_soon: (n) => `${n} 项资源快到期`,
  expiry_urgent: (n) => `${n} 项资源马上到期`,
  gateway_state: (n) => `${n} 个入口状态异常`,
  gateway_drift: (n) => `${n} 个入口与配置不一致`,
  edge_drift: (n) => `${n} 个边缘应用与配置不一致`,
  edge_sync: (n) => `${n} 个边缘应用同步失败`,
  link_loss: (n) => `${n} 条内网链路丢包严重`,
  ssh_login: (n) => `${n} 条陌生地址 SSH 登录`,
};

export function formatInboxGroupTitle(
  code: string,
  count: number,
  group?: string,
  ruleName?: string,
): string {
  if (code === "domain_down") {
    return group ? `入口 ${group} 下 ${count} 个域名打不开` : `${count} 个域名打不开`;
  }
  const builder = GROUP_TITLE_BUILDERS[code];
  if (builder) return builder(count);
  if (ruleName && ruleName !== code) return `${count} 项${ruleName}`;
  return `${count} 条同类事项`;
}

function buildGroupEntry<T extends GroupableInboxItem>(
  key: string,
  code: string,
  group: string | undefined,
  members: readonly T[],
): InboxGroupEntry<T> {
  if (code === "update_available") {
    const byService = new Map<string, T>();
    for (const m of members) {
      const prev = byService.get(m.targetObj);
      byService.set(m.targetObj, prev ? { ...prev, title: `${prev.title} · ${m.title}` } : m);
    }
    members = [...byService.values()];
  }
  let worstSeverity: InboxSeverity = "update";
  let earliestSince: number | undefined;
  let latestSince: number | undefined;
  for (const m of members) {
    if (severityRank(m.severity) < severityRank(worstSeverity)) {
      worstSeverity = m.severity;
    }
    if (m.since != null) {
      if (earliestSince == null || m.since < earliestSince) earliestSince = m.since;
      if (latestSince == null || m.since > latestSince) latestSince = m.since;
    }
  }
  const sortedMembers = [...members].sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      (b.since ?? -1) - (a.since ?? -1),
  );
  const ackableMembers = sortedMembers.filter((m) => Boolean(m.alert) && !m.acked);
  return {
    kind: "group",
    key,
    code,
    group,
    title: formatInboxGroupTitle(code, sortedMembers.length, group, sortedMembers[0]?.summary),
    severity: worstSeverity,
    members: sortedMembers,
    ackableMembers,
    earliestSince,
    latestSince,
  };
}

/** 服务更新统一合并，公网端口满 2 台合并，其他事项同类满 3 条才合并。 */
export function groupInboxItems<T extends GroupableInboxItem>(
  items: readonly T[],
): InboxListEntry<T>[] {
  const buckets = new Map<string, { code: string; group?: string; members: T[] }>();
  const order: string[] = [];

  for (const item of items) {
    const id = inboxGroupIdentity(item);
    let bucket = buckets.get(id.key);
    if (!bucket) {
      bucket = { code: id.code, group: id.group, members: [] };
      buckets.set(id.key, bucket);
      order.push(id.key);
    }
    bucket.members.push(item);
  }

  const out: InboxListEntry<T>[] = [];
  for (const key of order) {
    const bucket = buckets.get(key)!;
    const min = bucket.code === "update_available" ? 1 : bucket.code === "exposed_port" ? 2 : INBOX_MERGE_THRESHOLD;
    if (bucket.members.length < min) {
      for (const item of bucket.members) out.push({ kind: "item", item });
    } else {
      out.push(buildGroupEntry(key, bucket.code, bucket.group, bucket.members));
    }
  }

  out.sort((a, b) => {
    const rankDiff = severityRank(inboxEntrySeverity(a)) - severityRank(inboxEntrySeverity(b));
    if (rankDiff !== 0) return rankDiff;
    const sinceA = a.kind === "group" ? (a.latestSince ?? -1) : (a.item.since ?? -1);
    const sinceB = b.kind === "group" ? (b.latestSince ?? -1) : (b.item.since ?? -1);
    return sinceB - sinceA;
  });

  return out;
}

/** 按合并后行数统一拆分待处理列表与计数，供待处理页、侧栏、首页、命令面板共用。 */
export function partitionInboxEntries<T extends GroupableInboxItem>(
  items: readonly T[],
): InboxEntryPartition<T> {
  const activeRaw: T[] = [];
  const ackedRaw: T[] = [];
  for (const item of items) {
    if (item.acked) ackedRaw.push(item);
    else activeRaw.push(item);
  }
  const activeEntries = groupInboxItems(activeRaw);
  const ackedEntries = groupInboxItems(ackedRaw);
  const attentionEntries: InboxListEntry<T>[] = [];
  let error = 0;
  let warn = 0;
  let update = 0;
  for (const entry of activeEntries) {
    const sev = inboxEntrySeverity(entry);
    if (sev === "error") {
      error += 1;
      attentionEntries.push(entry);
    } else if (sev === "warn") {
      warn += 1;
      attentionEntries.push(entry);
    } else {
      update += 1;
    }
  }
  return {
    activeEntries,
    ackedEntries,
    attentionEntries,
    counts: {
      all: activeEntries.length,
      error,
      warn,
      update,
      acked: ackedEntries.length,
    },
  };
}

/** 跨待处理页、侧栏、首页、命令面板共用的轻量待处理摘要项。 */
export interface ActiveInboxSummaryItem extends GroupableInboxItem {
  rule?: string;
  issueCode?: string;
  issue?: Issue;
}

export interface InboxAttentionSummary extends InboxEntryPartition<ActiveInboxSummaryItem> {
  urgentCount: number;
  warnCount: number;
  updateCount: number;
  ackedCount: number;
}

/** 统一合并 /api/alerts 与 status.issues 并按合并后行数汇总，确保全站口径一致。 */
export function summarizeInbox(
  alerts: AlertsSummaryInput | null | undefined,
  issues: readonly Issue[],
  routes?: readonly RouteGatewayLookup[] | null,
): InboxAttentionSummary {
  const items: ActiveInboxSummaryItem[] = [];
  const seenAlert = new Set<string>();

  for (const f of alerts?.firing ?? []) {
    const key = `${f.rule}/${f.subject}`;
    seenAlert.add(key);
    items.push({
      id: `alert:${key}`,
      severity: firingSeverity(f, alerts),
      title: f.title,
      targetObj: f.subject,
      summary: resolveAlertRuleName(f.rule, alerts),
      acked: Boolean(f.ack),
      rule: f.rule,
      group: resolveFiringGroup(f, routes),
      since: f.since,
      alert: { rule: f.rule, subject: f.subject },
    });
  }

  const remainingIssues = issues.filter(
    (iss) => !(iss.alert && seenAlert.has(`${iss.alert.rule}/${iss.alert.subject}`)),
  );
  const stableIds = resolveIssueStableIds(remainingIssues);

  remainingIssues.forEach((iss, idx) => {
    let group: string | null = null;
    if (
      (iss.code === "route_down" || iss.alert?.rule === "domain_down") &&
      iss.subject?.name &&
      routes?.length
    ) {
      const matched = routes.find(
        (r) => r.spec.hostname.toLowerCase() === iss.subject!.name.toLowerCase(),
      );
      group = (matched?.live_gateway ?? matched?.gateway)?.trim() || null;
    }
    items.push({
      id: stableIds[idx],
      severity: issueSeverity(iss),
      title: iss.title,
      targetObj: iss.subject?.name ?? "系统",
      summary: iss.alert ? resolveAlertRuleName(iss.alert.rule, alerts) : undefined,
      acked: Boolean(iss.ack),
      rule: iss.alert?.rule,
      issueCode: iss.code,
      group,
      alert: iss.alert ?? undefined,
      issue: iss,
    });
  });

  const part = partitionInboxEntries(items);
  return {
    ...part,
    urgentCount: part.counts.error,
    warnCount: part.counts.warn,
    updateCount: part.counts.update,
    ackedCount: part.counts.acked,
  };
}

export interface DrawerTargetRef<T extends GroupableInboxItem> {
  kind: "item" | "group";
  key: string;
  snapshot: T | InboxGroupEntry<T>;
  parentGroupKey?: string;
  parentSnapshot?: InboxGroupEntry<T>;
}

/** 解析打开中的抽屉实时数据：合并项按当前成员重算标题/级别/开始时间；接口未就绪时不判已恢复。 */
export function resolveDrawerTarget<T extends GroupableInboxItem>(
  target: DrawerTargetRef<T> | null,
  liveItems: readonly T[],
  opts?: { canJudgeRecovered?: boolean },
) {
  if (!target) return null;
  const canJudgeRecovered = opts?.canJudgeRecovered ?? true;
  if (target.kind === "item") {
    const live = liveItems.find((i) => i.id === target.key);
    return {
      kind: "item" as const,
      item: live ?? (target.snapshot as T),
      recovered: !live && canJudgeRecovered,
    };
  }
  const snap = target.snapshot as InboxGroupEntry<T>;
  const snapAcked = snap.members.every((m) => m.acked);
  const liveMembers = liveItems.filter(
    (i) => inboxGroupIdentity(i).key === target.key && i.acked === snapAcked,
  );
  if (!liveMembers.length) {
    return { kind: "group" as const, group: snap, recovered: canJudgeRecovered };
  }
  return {
    kind: "group" as const,
    group: buildGroupEntry(snap.key, snap.code, snap.group, liveMembers),
    recovered: false,
  };
}

const DOMAIN_DOCTOR_LAYER_LABEL: Record<string, string> = {
  dns: "解析",
  https: "HTTPS",
  gateway: "网关",
  link: "上游",
  container: "容器",
  edge: "边缘应用",
};

export function domainDoctorLayerLabel(layer: string): string {
  return DOMAIN_DOCTOR_LAYER_LABEL[layer] ?? layer;
}

export function extractRouteDiagnosis(
  report: Pick<DoctorReport, "routes"> | null | undefined,
  host: string,
): RouteDiagnosis | null {
  const routes = report?.routes ?? [];
  if (!routes.length) return null;
  const lower = host.trim().toLowerCase();
  return (
    routes.find((r) => r.hostname.trim().toLowerCase() === lower) ?? routes[0]
  );
}

export function isRouteDiagnosisHealthy(
  diag: Pick<RouteDiagnosis, "checks"> | null | undefined,
): boolean {
  const checks: readonly DoctorCheck[] = diag?.checks ?? [];
  return checks.length > 0 && checks.every((c) => c.status !== "bad");
}

/** 限制并发的异步队列：isStopped() 为真时不再发起新请求（用于合并项重新检测）。 */
export async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  worker: (item: T, index: number) => Promise<void>,
  isStopped?: () => boolean,
): Promise<void> {
  const maxWorkers = Math.max(1, Math.min(limit, items.length));
  let nextIdx = 0;
  const runWorker = async () => {
    while (nextIdx < items.length) {
      if (isStopped?.()) return;
      const idx = nextIdx++;
      await worker(items[idx], idx);
    }
  };
  await Promise.all(Array.from({ length: maxWorkers }, () => runWorker()));
}
