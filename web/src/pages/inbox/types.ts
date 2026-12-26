import { alertDestination } from "@/components/AlertActions";
import { diagnosisOf } from "@/components/health";
import { issueDestination } from "@/components/issues";
import {
  domainDoctorLayerLabel,
  extractAlertReason,
  firingSeverity,
  formatShortClock,
  inboxGroupIdentity,
  issueSeverity,
  resolveAlertRuleName,
  resolveFiringGroup,
  type GroupableInboxItem,
  type InboxGroupEntry,
  type InboxListEntry,
  type InboxSeverity,
} from "@/lib/alertView";
import { buildServiceUpgradeItems, serviceOverviewUpdateText } from "@/lib/serviceUpdates";
import type {
  AlertAckView,
  AlertMeta,
  AlertTarget,
  AlertsView,
  Issue,
  RouteDiagnosis,
  Status,
} from "@/types";

export type FilterKind = "all" | "error" | "warn" | "update" | "acked";
export type InboxViewTab = "open" | "history" | "rules";

export interface InboxItem extends GroupableInboxItem {
  id: string;
  severity: InboxSeverity;
  title: string;
  targetObj: string;
  summary?: string;
  body?: string;
  meta?: AlertMeta | null;
  since?: number;
  ack?: AlertAckView | null;
  acked: boolean;
  group?: string | null;
  targetPath: string;
  alert?: AlertTarget;
  issue?: Issue;
}

export type InboxEntry = InboxListEntry<InboxItem>;

export interface DrawerTarget {
  kind: "item" | "group";
  key: string;
  snapshot: InboxItem | InboxGroupEntry<InboxItem>;
  parentGroupKey?: string;
  parentSnapshot?: InboxGroupEntry<InboxItem>;
}

const ISSUE_FALLBACK_REASON: Record<string, string> = {
  exposed_port: "存在未确认的公网监听端口",
  update_available: "检测到镜像有新版本可更新",
  tag_available: "检测到新的版本标签可升级",
  agent_outdated: "服务器 agent 版本与控制面不一致",
  pending_changes: "存在尚未应用的配置改动",
  pending_server_removal: "已移除服务器仍有待清理记录",
  server_not_joined: "服务器尚未完成 agent 接入",
  server_offline: "服务器 agent 与控制面失联",
  disk_low: "服务器磁盘剩余空间偏低",
  service_unhealthy: "服务容器运行状态异常",
  gateway_state: "入口容器未正常运行",
  gateway_drift: "入口实际运行状态与配置不一致",
  edge_drift: "边缘应用与当前配置不一致",
  edge_sync: "边缘应用同步失败",
  baseline_drift: "宿主机安全基线发生变化",
  service_stopped_long: "服务已长期处于停止状态",
  unmanaged_container: "宿主机上发现未纳管容器",
  vendor_token_invalid: "外部厂商凭据校验失败",
  recovery_low: "可用登录恢复码不足",
};

/** 合并 /api/alerts 与 status.issues 为待处理列表项。 */
export function buildInboxItems(
  alerts: AlertsView | null | undefined,
  issues: readonly Issue[],
  status: Status | null | undefined,
): InboxItem[] {
  const out: InboxItem[] = [];
  const seenAlert = new Set<string>();
  const routes = status?.routes;

  for (const f of alerts?.firing ?? []) {
    const k = `${f.rule}/${f.subject}`;
    seenAlert.add(k);
    const isCustom = alerts?.custom_rules?.some((c) => c.name === f.rule);
    out.push({
      id: `alert:${k}`,
      severity: firingSeverity(f, alerts),
      title: f.title,
      targetObj: f.subject,
      summary: resolveAlertRuleName(f.rule, alerts),
      body: f.body,
      meta: f.meta,
      since: f.since,
      ack: f.ack ?? null,
      acked: Boolean(f.ack),
      group: resolveFiringGroup(f, routes),
      targetPath: alertDestination(f.rule, f.subject, isCustom) ?? "/inbox",
      alert: { rule: f.rule, subject: f.subject },
    });
  }

  for (const iss of issues) {
    if (iss.alert && seenAlert.has(`${iss.alert.rule}/${iss.alert.subject}`)) {
      continue;
    }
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
    out.push({
      id: `issue:${iss.code}:${iss.subject?.kind}:${iss.subject?.name}:${iss.title}`,
      severity: issueSeverity(iss),
      title: iss.title,
      targetObj: iss.subject?.name ?? "系统",
      summary: iss.alert ? resolveAlertRuleName(iss.alert.rule, alerts) : undefined,
      ack: iss.ack ?? null,
      acked: Boolean(iss.ack),
      group,
      targetPath: issueDestination(iss).path,
      alert: iss.alert ?? undefined,
      issue: iss,
    });
  }

  return out;
}

export function isDomainDownItem(item: Pick<InboxItem, "alert" | "issue">): boolean {
  return item.alert?.rule === "domain_down" || item.issue?.code === "route_down";
}

export function isServiceUpdateItem(item: Pick<InboxItem, "issue">): boolean {
  return (
    (item.issue?.code === "update_available" || item.issue?.code === "tag_available") &&
    item.issue.subject?.kind === "service"
  );
}

/** 单条事项原因文案（优先取 body 可读原因，其次体检失败层，退回规则名或分类说明，不为空）。 */
export function itemDisplayReason(
  item: InboxItem,
  status: Status | null | undefined,
  singleLine = false,
): string {
  const fromBody = extractAlertReason(item.body);
  if (fromBody) {
    return singleLine ? fromBody.split("\n")[0] : fromBody;
  }
  if (isDomainDownItem(item)) {
    const diag = diagnosisOf(status, item.targetObj);
    const bad =
      diag?.checks.find((c) => c.status === "bad") ??
      diag?.checks.find((c) => c.status === "warn");
    if (bad) return `${domainDoctorLayerLabel(bad.layer)}：${bad.detail}`;
  }
  if (isServiceUpdateItem(item) && status?.updates?.services) {
    const svc = status.services.find((s) => s.name === item.targetObj);
    const upd = status.updates.services[item.targetObj];
    if (svc && upd) {
      const text = serviceOverviewUpdateText(buildServiceUpgradeItems(svc, upd));
      if (text) return text;
    }
  }
  if (item.summary) return item.summary;
  if (item.issue?.code && ISSUE_FALLBACK_REASON[item.issue.code]) {
    return ISSUE_FALLBACK_REASON[item.issue.code];
  }
  return item.targetObj || "待处理事项";
}

/** 合并项原因摘要（domain_down 优先取失败层/首条原因，其余列出对象名，不为空）。 */
export function groupDisplayReason(
  group: InboxGroupEntry<InboxItem>,
  status: Status | null | undefined,
): string {
  if (group.code === "domain_down") {
    for (const m of group.members) {
      const diag = diagnosisOf(status, m.targetObj);
      const bad = diag?.checks.find((c) => c.status === "bad");
      if (bad) return `${domainDoctorLayerLabel(bad.layer)}：${bad.detail}`;
    }
    const firstBody = extractAlertReason(group.members[0]?.body);
    if (firstBody) return firstBody.split("\n")[0];
  }
  const names = [...new Set(group.members.map((m) => m.targetObj).filter(Boolean))];
  if (names.length > 0) {
    const head = names.slice(0, 6).join("、");
    return names.length > 6 ? `${head} 等 ${names.length} 个` : head;
  }
  return group.members[0]?.summary ?? group.title;
}

/** 提取单条事项的关键事实键值对（仅展示有值的真实数据）。 */
export function buildItemFacts(
  item: InboxItem,
  status: Status | null | undefined,
): [string, string][] {
  const facts: [string, string][] = [];
  const route = status?.routes.find(
    (r) => r.spec.hostname.toLowerCase() === item.targetObj.toLowerCase(),
  );
  if (route) {
    const gw = route.live_gateway ?? route.gateway;
    if (gw) facts.push(["入口", gw]);
    if (route.spec.service) facts.push(["服务", route.spec.service]);
    else if (route.spec.upstream) facts.push(["上游", route.spec.upstream]);
  }
  const svc = status?.services.find((s) => s.name === item.targetObj);
  if (svc && !route) {
    facts.push(["所在服务器", svc.spec.server]);
    if (svc.status?.summary) facts.push(["当前状态", svc.status.summary]);
  }
  const srv = status?.servers.find((s) => s.name === item.targetObj);
  if (srv && !route && !svc) {
    facts.push(["服务器", srv.name]);
    if (srv.report?.disk && (item.issue?.code === "disk_low" || item.alert?.rule === "disk_forecast")) {
      const gb = (srv.report.disk.free / 1024 ** 3).toFixed(1);
      facts.push(["磁盘剩余", `${gb} GB`]);
    }
    if (srv.disk_days_left != null && item.alert?.rule === "disk_forecast") {
      facts.push(["预计写满", `${Math.max(0, Math.floor(srv.disk_days_left))} 天后`]);
    }
  }
  if (!facts.length && item.targetObj && item.targetObj !== "系统") {
    facts.push(["对象", item.targetObj]);
  }
  if (item.summary) facts.push(["规则", item.summary]);
  if (item.ack) {
    facts.push(["已知记录", `${item.ack.by} · ${formatShortClock(item.ack.at)}`]);
  }
  return facts;
}

export function memberListTitle(code: string): string {
  if (code === "domain_down") return "受影响的域名";
  if (code === "exposed_port" || code === "exposure") return "未确认的端口";
  if (code === "update_available" || code === "tag_available") return "可更新的服务";
  if (code === "agent_outdated") return "可升级的服务器";
  return "包含事项";
}

export function memberSubLabel(
  member: InboxItem,
  status: Status | null | undefined,
  recheckMap?: Record<string, RouteDiagnosis>,
): string {
  const live = recheckMap?.[member.targetObj] ?? (isDomainDownItem(member) ? diagnosisOf(status, member.targetObj) : undefined);
  if (live) {
    const bad = live.checks.find((c) => c.status === "bad");
    return bad ? `${domainDoctorLayerLabel(bad.layer)}：${bad.detail}` : "正常";
  }
  if (member.issue?.code === "exposed_port") {
    const idx = member.title.indexOf("：");
    if (idx >= 0) return member.title.slice(idx + 1);
    const m = member.title.match(/的\s+([^\s]+)\s+对公网开放/);
    if (m) return m[1];
  }
  if (isServiceUpdateItem(member) && status?.updates?.services) {
    const svc = status.services.find((s) => s.name === member.targetObj);
    const upd = status.updates.services[member.targetObj];
    if (svc && upd) {
      return serviceOverviewUpdateText(buildServiceUpgradeItems(svc, upd)) ?? "";
    }
  }
  return "";
}

export function resolveDrawerTarget(
  target: DrawerTarget | null,
  liveItems: readonly InboxItem[],
) {
  if (!target) return null;
  if (target.kind === "item") {
    const live = liveItems.find((i) => i.id === target.key);
    return {
      kind: "item" as const,
      item: live ?? (target.snapshot as InboxItem),
      recovered: !live,
    };
  }
  const snap = target.snapshot as InboxGroupEntry<InboxItem>;
  const snapAcked = snap.members.every((m) => m.acked);
  const liveMembers = liveItems.filter(
    (i) => inboxGroupIdentity(i).key === target.key && i.acked === snapAcked,
  );
  if (!liveMembers.length) {
    return { kind: "group" as const, group: snap, recovered: true };
  }
  const ackableMembers = liveMembers.filter((m) => Boolean(m.alert) && !m.acked);
  return {
    kind: "group" as const,
    group: { ...snap, members: liveMembers, ackableMembers },
    recovered: false,
  };
}

export function itemSearchHaystack(item: InboxItem, status: Status | null | undefined): string {
  return [
    item.title,
    item.targetObj,
    item.summary ?? "",
    item.group ? `入口 ${item.group} ${item.group}` : "",
    itemDisplayReason(item, status, true),
  ]
    .join(" ")
    .toLowerCase();
}
