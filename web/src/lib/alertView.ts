import type {
  AlertHistoryView,
  AlertLevel,
  AlertMeta,
  AlertTarget,
  DoctorCheck,
  DoctorReport,
  FiringView,
  Issue,
  RouteDiagnosis,
} from "../types.gen";

export type FiringLevelInput = Pick<FiringView, "rule"> & {
  level?: AlertLevel | null;
};

export type FiringGroupInput = Pick<FiringView, "rule" | "subject" | "meta"> & {
  group?: string | null;
};

export interface AlertsRuleLookup {
  rules?: readonly { id: string; name?: string; level?: AlertLevel }[];
  notices?: readonly { id: string; name?: string; level?: AlertLevel }[];
  custom_rules?: readonly { name: string; level?: AlertLevel }[];
}

export interface AlertsSummaryInput extends AlertsRuleLookup {
  firing?: readonly (Omit<FiringView, "level"> & { level?: AlertLevel | null })[];
}

export interface RouteGatewayLookup {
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

/** 解析触发中告警的级别（优先取 FiringView.level，缺失时回退规则/通知定义）。 */
export function resolveFiringLevel(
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

export function severityRank(severity: InboxSeverity): number {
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
  if (totalMinutes < 60) {
    return `${totalMinutes} 分钟`;
  }
  const totalHours = Math.floor(totalMinutes / 60);
  if (totalHours < 24) {
    const remMins = totalMinutes % 60;
    return remMins > 0 ? `${totalHours} 小时 ${remMins} 分钟` : `${totalHours} 小时`;
  }
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return remHours > 0 ? `${days} 天 ${remHours} 小时` : `${days} 天`;
}

/** 格式化“已持续 ...”，无开始时间时返回 null（不再显示“实时”）。 */
export function formatOngoingDuration(
  sinceMs: number | null | undefined,
  nowMs: number = Date.now(),
): string | null {
  if (sinceMs == null || !Number.isFinite(sinceMs)) return null;
  const diff = Math.max(0, nowMs - sinceMs);
  const text = formatDuration(diff);
  return text === "不到 1 分钟" ? "已持续不到 1 分钟" : `已持续 ${text}`;
}

export function formatRecoveredStatus(durationMs: number | null | undefined): string {
  if (durationMs == null || !Number.isFinite(durationMs)) return "已恢复";
  return `已恢复 · 持续 ${formatDuration(durationMs)}`;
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

/** 跨待处理页、侧栏、首页、命令面板共用的轻量待处理摘要项。 */
export interface ActiveInboxSummaryItem {
  id: string;
  severity: InboxSeverity;
  title: string;
  targetObj: string;
  acked: boolean;
  rule?: string;
  issueCode?: string;
  group?: string | null;
  since?: number;
  alert?: AlertTarget;
  issue?: Issue;
}

export interface InboxAttentionSummary {
  items: ActiveInboxSummaryItem[];
  activeItems: ActiveInboxSummaryItem[];
  attentionItems: ActiveInboxSummaryItem[];
  urgentCount: number;
  warnCount: number;
  updateCount: number;
  ackedCount: number;
}

/** 统一合并 /api/alerts 与 status.issues，确保待处理页、侧栏、首页与命令面板口径一致。 */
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
      acked: Boolean(f.ack),
      rule: f.rule,
      group: resolveFiringGroup(f, routes),
      since: f.since,
      alert: { rule: f.rule, subject: f.subject },
    });
  }

  for (const iss of issues) {
    if (iss.alert && seenAlert.has(`${iss.alert.rule}/${iss.alert.subject}`)) {
      continue;
    }
    let group: string | null = null;
    if ((iss.code === "route_down" || iss.alert?.rule === "domain_down") && iss.subject?.name && routes?.length) {
      const matched = routes.find(
        (r) => r.spec.hostname.toLowerCase() === iss.subject!.name.toLowerCase(),
      );
      group = (matched?.live_gateway ?? matched?.gateway)?.trim() || null;
    }
    items.push({
      id: `issue:${iss.code}:${iss.subject?.kind}:${iss.subject?.name}:${iss.title}`,
      severity: issueSeverity(iss),
      title: iss.title,
      targetObj: iss.subject?.name ?? "系统",
      acked: Boolean(iss.ack),
      rule: iss.alert?.rule,
      issueCode: iss.code,
      group,
      alert: iss.alert ?? undefined,
      issue: iss,
    });
  }

  items.sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      (b.since ?? -1) - (a.since ?? -1),
  );

  const activeItems = items.filter((i) => !i.acked);
  const attentionItems = activeItems.filter((i) => i.severity !== "update");
  const urgentCount = activeItems.filter((i) => i.severity === "error").length;
  const warnCount = activeItems.filter((i) => i.severity === "warn").length;
  const updateCount = activeItems.filter((i) => i.severity === "update").length;
  const ackedCount = items.length - activeItems.length;

  return {
    items,
    activeItems,
    attentionItems,
    urgentCount,
    warnCount,
    updateCount,
    ackedCount,
  };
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
  autoExpand: boolean;
}

export interface InboxSingleEntry<T extends GroupableInboxItem> {
  kind: "item";
  item: T;
}

export type InboxListEntry<T extends GroupableInboxItem> =
  | InboxSingleEntry<T>
  | InboxGroupEntry<T>;

export const INBOX_MERGE_THRESHOLD = 3;

export function inboxGroupIdentity(item: GroupableInboxItem): {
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
  if (rule) {
    return { key: `rule:${rule}`, code: rule };
  }
  if (code) {
    return { key: `issue:${code}`, code };
  }
  return { key: `single:${item.id}`, code: "" };
}

const GROUP_TITLE_BUILDERS: Record<string, (n: number) => string> = {
  exposed_port: (n) => `${n} 台服务器有未确认的公网端口`,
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
  update_available: (n) => `${n} 个服务有新版本可更新`,
  tag_available: (n) => `${n} 个服务有可升级版本`,
  service_stopped_long: (n) => `${n} 个服务长期处于停止状态`,
  unmanaged_container: (n) => `${n} 台服务器有未纳管容器`,
  backup: (n) => `${n} 个服务备份失败`,
  backup_spike: (n) => `${n} 个服务备份体积暴涨`,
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
  if (ruleName) return `${count} 项${ruleName}`;
  return `${count} 条同类事项`;
}

/** 同因合并待处理事项：≥3 条合并为 1 组，不足 3 条保持单行；带搜索词命中成员时标记自动展开。 */
export function groupInboxItems<T extends GroupableInboxItem>(
  items: readonly T[],
  opts?: { searchQuery?: string },
): InboxListEntry<T>[] {
  const buckets = new Map<
    string,
    { code: string; group?: string; members: T[] }
  >();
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

  const kw = opts?.searchQuery?.trim().toLowerCase() ?? "";
  const out: InboxListEntry<T>[] = [];

  for (const key of order) {
    const bucket = buckets.get(key)!;
    if (bucket.members.length < INBOX_MERGE_THRESHOLD) {
      for (const item of bucket.members) {
        out.push({ kind: "item", item });
      }
      continue;
    }

    let worstSeverity: InboxSeverity = "update";
    let earliestSince: number | undefined;
    let latestSince: number | undefined;
    for (const m of bucket.members) {
      if (severityRank(m.severity) < severityRank(worstSeverity)) {
        worstSeverity = m.severity;
      }
      if (m.since != null) {
        if (earliestSince == null || m.since < earliestSince) {
          earliestSince = m.since;
        }
        if (latestSince == null || m.since > latestSince) {
          latestSince = m.since;
        }
      }
    }

    const sortedMembers = [...bucket.members].sort(
      (a, b) =>
        severityRank(a.severity) - severityRank(b.severity) ||
        (b.since ?? -1) - (a.since ?? -1),
    );
    const ackableMembers = sortedMembers.filter((m) => Boolean(m.alert) && !m.acked);
    const autoExpand =
      kw.length > 0 &&
      sortedMembers.some((m) =>
        `${m.title} ${m.targetObj} ${m.summary ?? ""} ${m.group ?? ""}`
          .toLowerCase()
          .includes(kw),
      );

    out.push({
      kind: "group",
      key,
      code: bucket.code,
      group: bucket.group,
      title: formatInboxGroupTitle(
        bucket.code,
        sortedMembers.length,
        bucket.group,
        sortedMembers[0]?.summary,
      ),
      severity: worstSeverity,
      members: sortedMembers,
      ackableMembers,
      earliestSince,
      latestSince,
      autoExpand,
    });
  }

  out.sort((a, b) => {
    const sevA = a.kind === "group" ? a.severity : a.item.severity;
    const sevB = b.kind === "group" ? b.severity : b.item.severity;
    const rankDiff = severityRank(sevA) - severityRank(sevB);
    if (rankDiff !== 0) return rankDiff;
    const sinceA = a.kind === "group" ? (a.latestSince ?? -1) : (a.item.since ?? -1);
    const sinceB = b.kind === "group" ? (b.latestSince ?? -1) : (b.item.since ?? -1);
    return sinceB - sinceA;
  });

  return out;
}

/** 告警记录配对后的单条记录。 */
export interface PairedHistoryItem {
  id: string;
  source: string;
  subject: string | null;
  state: "recovered" | "firing" | "recover_only";
  /** 列表展示与排序时间戳（有恢复取恢复时间，否则取触发时间）。 */
  at: number;
  fireAt: number | null;
  recoverAt: number | null;
  durationMs: number | null;
  statusText: string;
  title: string;
  body?: string;
  meta?: AlertMeta | null;
  skipped?: string | null;
  fire: AlertHistoryView | null;
  recover: AlertHistoryView | null;
}

export interface HistoryGroupEntry {
  kind: "group";
  key: string;
  source: string;
  minuteBucket: number;
  at: number;
  title: string;
  members: PairedHistoryItem[];
}

export interface HistorySingleEntry {
  kind: "item";
  item: PairedHistoryItem;
}

export type HistoryListEntry = HistorySingleEntry | HistoryGroupEntry;

export const HISTORY_MERGE_THRESHOLD = 3;

/** 把同一规则、同一对象的触发和恢复配对成一行，计算持续时间；找不到配对的单独显示。 */
export function pairAlertHistory(
  rows: readonly AlertHistoryView[],
): PairedHistoryItem[] {
  // 按时间升序扫描，保证同对象多轮触发/恢复严格就近配对。
  const sorted = [...rows].sort((a, b) => a.at - b.at || a.id - b.id);
  const openFires = new Map<string, AlertHistoryView[]>();
  const paired: PairedHistoryItem[] = [];

  for (const row of sorted) {
    const subj = row.subject?.trim() || null;
    if (!subj) {
      // 无 subject 的汇总/通知不做对象级配对，单独保留。
      paired.push({
        id: `raw:${row.id || row.at}:${row.source}:${row.ok ? 1 : 0}`,
        source: row.source,
        subject: null,
        state: row.ok ? "recover_only" : "firing",
        at: row.at,
        fireAt: row.ok ? null : row.at,
        recoverAt: row.ok ? row.at : null,
        durationMs: null,
        statusText: row.ok ? "已恢复" : "未恢复",
        title: row.title,
        body: row.body,
        meta: row.meta,
        skipped: row.skipped,
        fire: row.ok ? null : row,
        recover: row.ok ? row : null,
      });
      continue;
    }

    const key = `${row.source}\0${subj}`;
    if (!row.ok) {
      const stack = openFires.get(key) ?? [];
      stack.push(row);
      openFires.set(key, stack);
    } else {
      const stack = openFires.get(key);
      const fire = stack && stack.length > 0 ? stack.pop()! : null;
      if (fire) {
        const durationMs = Math.max(0, row.at - fire.at);
        paired.push({
          id: `pair:${fire.id || fire.at}-${row.id || row.at}:${row.source}:${subj}`,
          source: row.source,
          subject: subj,
          state: "recovered",
          at: row.at,
          fireAt: fire.at,
          recoverAt: row.at,
          durationMs,
          statusText: formatRecoveredStatus(durationMs),
          title: fire.title,
          body: fire.body || row.body,
          meta: fire.meta ?? row.meta,
          skipped: fire.skipped ?? row.skipped,
          fire,
          recover: row,
        });
      } else {
        paired.push({
          id: `recover:${row.id || row.at}:${row.source}:${subj}`,
          source: row.source,
          subject: subj,
          state: "recover_only",
          at: row.at,
          fireAt: null,
          recoverAt: row.at,
          durationMs: null,
          statusText: "已恢复",
          title: row.title,
          body: row.body,
          meta: row.meta,
          skipped: row.skipped,
          fire: null,
          recover: row,
        });
      }
    }
  }

  for (const [key, stack] of openFires.entries()) {
    const subj = key.slice(key.indexOf("\0") + 1);
    for (const fire of stack) {
      paired.push({
        id: `fire:${fire.id || fire.at}:${fire.source}:${subj}`,
        source: fire.source,
        subject: subj,
        state: "firing",
        at: fire.at,
        fireAt: fire.at,
        recoverAt: null,
        durationMs: null,
        statusText: "未恢复",
        title: fire.title,
        body: fire.body,
        meta: fire.meta,
        skipped: fire.skipped,
        fire,
        recover: null,
      });
    }
  }

  return paired.sort(
    (a, b) => b.at - a.at || (b.fire?.id ?? b.recover?.id ?? 0) - (a.fire?.id ?? a.recover?.id ?? 0),
  );
}

/** 告警记录同分钟、同规则 ≥3 条合并成一行可展开。 */
export function groupHistoryEntries(
  entries: readonly PairedHistoryItem[],
  ruleNameOf?: (source: string) => string,
): HistoryListEntry[] {
  const buckets = new Map<string, { source: string; minuteBucket: number; members: PairedHistoryItem[] }>();
  const order: string[] = [];

  for (const entry of entries) {
    const minuteBucket = Math.floor(entry.at / 60_000);
    const key = `${entry.source}@${minuteBucket}`;
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = { source: entry.source, minuteBucket, members: [] };
      buckets.set(key, bucket);
      order.push(key);
    }
    bucket.members.push(entry);
  }

  const out: HistoryListEntry[] = [];
  for (const key of order) {
    const bucket = buckets.get(key)!;
    if (bucket.members.length < HISTORY_MERGE_THRESHOLD) {
      for (const item of bucket.members) {
        out.push({ kind: "item", item });
      }
      continue;
    }
    const ruleLabel = ruleNameOf ? ruleNameOf(bucket.source) : bucket.source;
    out.push({
      kind: "group",
      key,
      source: bucket.source,
      minuteBucket: bucket.minuteBucket,
      at: Math.max(...bucket.members.map((m) => m.at)),
      title: `${ruleLabel}（同分钟 ${bucket.members.length} 条）`,
      members: bucket.members,
    });
  }
  return out;
}

/** 单域名体检层中文名（与 B.2 要求对齐：解析、HTTPS、网关、上游、容器）。 */
export const DOMAIN_DOCTOR_LAYER_LABEL: Record<string, string> = {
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
