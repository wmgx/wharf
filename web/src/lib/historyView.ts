import type {
  AlertHistoryView,
  AlertLevel,
  AlertMeta,
  FiringView,
} from "../types.gen";

interface HistoryRuleLookup {
  rules?: readonly { id: string; name?: string; level?: AlertLevel }[];
  notices?: readonly { id: string; name?: string; level?: AlertLevel }[];
  custom_rules?: readonly { name: string; level?: AlertLevel }[];
}

interface HistoryAlertsInput extends HistoryRuleLookup {
  firing?: readonly (Omit<FiringView, "level"> & { level?: AlertLevel | null })[];
}

interface HistoryRouteLookup {
  gateway?: string | null;
  live_gateway?: string | null;
  spec: { hostname: string };
}

const HISTORY_MERGE_THRESHOLD = 3;
const MERGED_SKIPPED_PREFIX = "并入合并通知";

/** 后端只发一次性通知（不发 ok=true 恢复，或仅发单次动作结果）的 source 集合。 */
const ONE_SHOT_HISTORY_SOURCES = new Set([
  "exposure",
  "login",
  "ssh_login",
  "security_receipt",
  "recovery",
  "update",
  "auto_update",
  "unmanaged_container",
  "login_lockout",
  "task_slow",
  "task_output_changed",
  "core_upgrade_rollback",
  "auto_ban",
  "daily_digest",
  "crash_guard",
  "failover_error",
]);

/** 后端会发 ok=true 恢复，但不在 alerts.firing 里追踪的事件通知。 */
const STATEFUL_NOTICE_SOURCES = new Set([
  "task",
  "heal",
  "backup",
  "failover",
  "db_corrupt",
]);

export type HistorySourceKind = "one_shot" | "stateful_notice" | "rule";
export type HistoryItemState =
  | "firing"
  | "recovered"
  | "recover_only"
  | "ended"
  | "notice";
export type HistoryStateFilter = "all" | "fire" | "ok";

export function historySourceKind(
  source: string,
  alerts?: HistoryRuleLookup | null,
): HistorySourceKind {
  if (ONE_SHOT_HISTORY_SOURCES.has(source)) return "one_shot";
  if (STATEFUL_NOTICE_SOURCES.has(source)) return "stateful_notice";
  if (
    alerts?.rules?.some((r) => r.id === source) ||
    alerts?.custom_rules?.some((c) => c.name === source)
  ) {
    return "rule";
  }
  if (alerts?.notices?.some((n) => n.id === source)) return "one_shot";
  return "rule";
}

export function historyStateBadge(state: HistoryItemState): {
  tone: "ok" | "bad" | "idle";
  text: string;
} {
  if (state === "firing") return { tone: "bad", text: "未恢复" };
  if (state === "recovered" || state === "recover_only") {
    return { tone: "ok", text: "已恢复" };
  }
  if (state === "ended") return { tone: "idle", text: "已结束" };
  return { tone: "idle", text: "通知" };
}

export function matchesHistoryStateFilter(
  state: HistoryItemState,
  filter: HistoryStateFilter,
): boolean {
  if (filter === "fire") return state === "firing";
  if (filter === "ok") return state === "recovered" || state === "recover_only";
  return true;
}

/** 告警记录配对后的单条记录（后端合并汇总行自带 members）。 */
export interface PairedHistoryItem {
  id: string;
  source: string;
  subject: string | null;
  gateway?: string | null;
  state: HistoryItemState;
  /** 仅当确认仍在 alerts.firing 中时为 true，用于计算实时持续时长。 */
  isLiveFiring: boolean;
  /** 列表展示与排序时间戳（有恢复取恢复时间，否则取触发/发送时间）。 */
  at: number;
  fireAt: number | null;
  recoverAt: number | null;
  durationMs: number | null;
  title: string;
  body?: string;
  meta?: AlertMeta | null;
  skipped?: string | null;
  fire: AlertHistoryView | null;
  recover: AlertHistoryView | null;
  isSummary?: boolean;
  members?: PairedHistoryItem[];
}

export interface HistoryGroupEntry {
  kind: "group";
  key: string;
  source: string;
  minuteBucket: number;
  state: HistoryItemState;
  isLiveFiring: boolean;
  at: number;
  fireAt: number | null;
  recoverAt: number | null;
  durationMs: number | null;
  title: string;
  members: PairedHistoryItem[];
}

export type HistoryListEntry =
  | { kind: "item"; item: PairedHistoryItem }
  | HistoryGroupEntry;

export interface PairHistoryOptions {
  alerts?: HistoryAlertsInput | null;
  alertsReady?: boolean;
  routes?: readonly HistoryRouteLookup[] | null;
}

function firingGatewayOf(
  f: Pick<FiringView, "rule" | "subject" | "meta"> & { group?: string | null },
  routes?: readonly HistoryRouteLookup[] | null,
): string | null {
  const direct = f.group?.trim();
  if (direct) return direct;
  const fromMeta = f.meta?.gateway?.trim();
  if (fromMeta) return fromMeta;
  if (f.rule === "domain_down" && routes?.length) {
    const matched = routes.find(
      (r) => r.spec.hostname.toLowerCase() === f.subject.toLowerCase(),
    );
    const gw = (matched?.live_gateway ?? matched?.gateway)?.trim();
    if (gw) return gw;
  }
  return null;
}

function isMergedMemberRow(row: AlertHistoryView): boolean {
  return Boolean(row.skipped?.startsWith(MERGED_SKIPPED_PREFIX));
}

function isMergedSummaryRow(row: AlertHistoryView, kind: HistorySourceKind): boolean {
  return (
    kind !== "one_shot" &&
    !row.subject?.trim() &&
    !isMergedMemberRow(row) &&
    Boolean(row.meta?.gateway?.trim())
  );
}

function pairHistoryInternal(
  rows: readonly AlertHistoryView[],
  opts: PairHistoryOptions | undefined,
  allowSummaryMerge: boolean,
): PairedHistoryItem[] {
  const alerts = opts?.alerts;
  const alertsReady = Boolean(opts?.alertsReady);
  const firingKeys = new Set<string>();
  const firingGateways = new Set<string>();
  if (alertsReady) {
    for (const f of alerts?.firing ?? []) {
      firingKeys.add(`${f.rule}\0${f.subject}`);
      const gw = firingGatewayOf(f, opts?.routes);
      if (gw) firingGateways.add(`${f.rule}\0${gw}`);
    }
  }

  const sorted = [...rows].sort((a, b) => a.at - b.at || a.id - b.id);
  const absorbedBySummary = new Map<AlertHistoryView, AlertHistoryView[]>();
  const absorbedSet = new Set<AlertHistoryView>();

  if (allowSummaryMerge) {
    const summaries = sorted.filter((r) =>
      isMergedSummaryRow(r, historySourceKind(r.source, alerts)),
    );
    if (summaries.length > 0) {
      for (const row of sorted) {
        if (!isMergedMemberRow(row)) continue;
        const targetTitle = row.skipped!.replace(/^并入合并通知[：:]\s*/, "").trim();
        const rowGw = row.meta?.gateway?.trim() || null;
        let matched: AlertHistoryView | null = null;
        for (const s of summaries) {
          if (s.source !== row.source || s.ok !== row.ok || s.at !== row.at) continue;
          if (targetTitle && s.title !== targetTitle) continue;
          if (rowGw && s.meta?.gateway?.trim() && s.meta.gateway.trim() !== rowGw) continue;
          matched = s;
          break;
        }
        if (!matched && targetTitle) {
          let bestDiff = 5001;
          for (const s of summaries) {
            if (s.source !== row.source || s.ok !== row.ok || s.title !== targetTitle) continue;
            const diff = Math.abs(s.at - row.at);
            if (diff < bestDiff) {
              bestDiff = diff;
              matched = s;
            }
          }
        }
        if (matched) {
          absorbedSet.add(row);
          const list = absorbedBySummary.get(matched) ?? [];
          list.push(row);
          absorbedBySummary.set(matched, list);
        }
      }
    }
  }

  const openFires = new Map<string, AlertHistoryView[]>();
  const paired: PairedHistoryItem[] = [];

  for (const row of sorted) {
    if (absorbedSet.has(row)) continue;
    const kind = historySourceKind(row.source, alerts);
    const subj = row.subject?.trim() || null;

    if (kind === "one_shot") {
      paired.push({
        id: `notice:${row.id || row.at}:${row.source}:${subj ?? ""}`,
        source: row.source,
        subject: subj,
        state: "notice",
        isLiveFiring: false,
        at: row.at,
        fireAt: null,
        recoverAt: null,
        durationMs: null,
        title: row.title,
        body: row.body,
        meta: row.meta,
        skipped: row.skipped,
        fire: null,
        recover: null,
      });
      continue;
    }

    const summaryGw =
      allowSummaryMerge && isMergedSummaryRow(row, kind)
        ? row.meta!.gateway!.trim()
        : null;

    if (!subj && !summaryGw) {
      paired.push({
        id: `raw:${row.id || row.at}:${row.source}:${row.ok ? 1 : 0}`,
        source: row.source,
        subject: null,
        state: row.ok ? "recover_only" : "firing",
        isLiveFiring: false,
        at: row.at,
        fireAt: row.ok ? null : row.at,
        recoverAt: row.ok ? row.at : null,
        durationMs: null,
        title: row.title,
        body: row.body,
        meta: row.meta,
        skipped: row.skipped,
        fire: row.ok ? null : row,
        recover: row.ok ? row : null,
      });
      continue;
    }

    const key = summaryGw
      ? `${row.source}\0gw:${summaryGw}`
      : `${row.source}\0${subj}`;
    if (!row.ok) {
      const stack = openFires.get(key) ?? [];
      stack.push(row);
      openFires.set(key, stack);
    } else {
      const stack = openFires.get(key);
      const fire = stack && stack.length > 0 ? stack.pop()! : null;
      const memberRows = summaryGw
        ? [
            ...(fire ? (absorbedBySummary.get(fire) ?? []) : []),
            ...(absorbedBySummary.get(row) ?? []),
          ]
        : [];
      const members =
        memberRows.length > 0
          ? pairHistoryInternal(memberRows, opts, false)
          : undefined;
      if (fire) {
        const durationMs = Math.max(0, row.at - fire.at);
        paired.push({
          id: `pair:${fire.id || fire.at}-${row.id || row.at}:${row.source}:${summaryGw ?? subj}`,
          source: row.source,
          subject: subj,
          gateway: summaryGw,
          state: "recovered",
          isLiveFiring: false,
          at: row.at,
          fireAt: fire.at,
          recoverAt: row.at,
          durationMs,
          title: fire.title,
          body: fire.body || row.body,
          meta: fire.meta ?? row.meta,
          skipped: fire.skipped ?? row.skipped,
          fire,
          recover: row,
          isSummary: Boolean(summaryGw),
          members,
        });
      } else {
        paired.push({
          id: `recover:${row.id || row.at}:${row.source}:${summaryGw ?? subj}`,
          source: row.source,
          subject: subj,
          gateway: summaryGw,
          state: "recover_only",
          isLiveFiring: false,
          at: row.at,
          fireAt: null,
          recoverAt: row.at,
          durationMs: null,
          title: row.title,
          body: row.body,
          meta: row.meta,
          skipped: row.skipped,
          fire: null,
          recover: row,
          isSummary: Boolean(summaryGw),
          members,
        });
      }
    }
  }

  for (const [key, stack] of openFires.entries()) {
    const keyTail = key.slice(key.indexOf("\0") + 1);
    const isGw = keyTail.startsWith("gw:");
    const summaryGw = isGw ? keyTail.slice(3) : null;
    const subj = isGw ? null : keyTail;
    for (const fire of stack) {
      const kind = historySourceKind(fire.source, alerts);
      const memberRows = summaryGw ? (absorbedBySummary.get(fire) ?? []) : [];
      const members =
        memberRows.length > 0
          ? pairHistoryInternal(memberRows, opts, false)
          : undefined;
      let inFiring = false;
      if (kind === "rule" && alertsReady) {
        inFiring = summaryGw
          ? firingGateways.has(`${fire.source}\0${summaryGw}`) ||
            memberRows.some((m) => m.subject && firingKeys.has(`${m.source}\0${m.subject}`))
          : Boolean(subj && firingKeys.has(`${fire.source}\0${subj}`));
      }
      const state: HistoryItemState =
        kind === "rule" && alertsReady && !inFiring ? "ended" : "firing";
      paired.push({
        id: `fire:${fire.id || fire.at}:${fire.source}:${summaryGw ?? subj}`,
        source: fire.source,
        subject: subj,
        gateway: summaryGw,
        state,
        isLiveFiring: kind === "rule" && alertsReady && inFiring,
        at: fire.at,
        fireAt: fire.at,
        recoverAt: null,
        durationMs: null,
        title: fire.title,
        body: fire.body,
        meta: fire.meta,
        skipped: fire.skipped,
        fire,
        recover: null,
        isSummary: Boolean(summaryGw),
        members,
      });
    }
  }

  return paired.sort(
    (a, b) =>
      b.at - a.at ||
      (b.fire?.id ?? b.recover?.id ?? 0) - (a.fire?.id ?? a.recover?.id ?? 0),
  );
}

/** 配对告警记录：区分一次性通知/有恢复通知/规则，配对后端合并汇总并吸收被并入单条。 */
export function pairAlertHistory(
  rows: readonly AlertHistoryView[],
  opts?: PairHistoryOptions,
): PairedHistoryItem[] {
  return pairHistoryInternal(rows, opts, true);
}

function aggregateHistoryGroupState(members: readonly PairedHistoryItem[]): HistoryItemState {
  if (members.every((m) => m.state === "notice")) return "notice";
  if (members.some((m) => m.state === "firing")) return "firing";
  if (members.some((m) => m.state === "recovered")) return "recovered";
  if (members.some((m) => m.state === "recover_only")) return "recover_only";
  return "ended";
}

function defaultHistoryGroupTitle(
  source: string,
  count: number,
  gateway?: string,
  ruleName?: string,
): string {
  if (source === "domain_down") {
    return gateway ? `入口 ${gateway} 下 ${count} 个域名打不开` : `${count} 个域名打不开`;
  }
  if (ruleName && ruleName !== source) return `${count} 条${ruleName}`;
  return `${count} 条同类告警`;
}

/** 对无后端汇总的旧数据按“触发在同一分钟且同规则 ≥3 条”合并为一行（标题不写“同分钟”）。 */
export function groupHistoryEntries(
  entries: readonly PairedHistoryItem[],
  opts?: {
    ruleNameOf?: (source: string) => string;
    formatTitle?: (source: string, count: number, gateway?: string, ruleName?: string) => string;
  },
): HistoryListEntry[] {
  const buckets = new Map<
    string,
    { source: string; minuteBucket: number; members: PairedHistoryItem[] }
  >();
  const order: (
    | { type: "summary"; item: PairedHistoryItem }
    | { type: "bucket"; key: string }
  )[] = [];

  for (const entry of entries) {
    if (entry.isSummary) {
      order.push({ type: "summary", item: entry });
      continue;
    }
    const baseAt = entry.fireAt ?? entry.at;
    const minuteBucket = Math.floor(baseAt / 60_000);
    const key = `${entry.source}@${minuteBucket}`;
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = { source: entry.source, minuteBucket, members: [] };
      buckets.set(key, bucket);
      order.push({ type: "bucket", key });
    }
    bucket.members.push(entry);
  }

  const out: HistoryListEntry[] = [];
  for (const slot of order) {
    if (slot.type === "summary") {
      out.push({ kind: "item", item: slot.item });
      continue;
    }
    const bucket = buckets.get(slot.key)!;
    if (bucket.members.length < HISTORY_MERGE_THRESHOLD) {
      for (const item of bucket.members) out.push({ kind: "item", item });
      continue;
    }
    const ruleLabel = opts?.ruleNameOf ? opts.ruleNameOf(bucket.source) : bucket.source;
    const gws = new Set(
      bucket.members
        .map((m) => (m.gateway ?? m.meta?.gateway)?.trim())
        .filter((x): x is string => Boolean(x)),
    );
    const commonGw = gws.size === 1 ? [...gws][0] : undefined;
    const state = aggregateHistoryGroupState(bucket.members);
    const fireTimes = bucket.members
      .map((m) => m.fireAt)
      .filter((t): t is number => t != null);
    const recoverTimes = bucket.members
      .map((m) => m.recoverAt)
      .filter((t): t is number => t != null);
    const fireAt = fireTimes.length > 0 ? Math.min(...fireTimes) : null;
    const recoverAt =
      recoverTimes.length === bucket.members.length ? Math.max(...recoverTimes) : null;
    const durationMs =
      state === "recovered" && fireAt != null && recoverAt != null
        ? Math.max(0, recoverAt - fireAt)
        : null;
    const titleFormatter = opts?.formatTitle ?? defaultHistoryGroupTitle;
    out.push({
      kind: "group",
      key: slot.key,
      source: bucket.source,
      minuteBucket: bucket.minuteBucket,
      state,
      isLiveFiring: bucket.members.some((m) => m.isLiveFiring),
      at: Math.max(...bucket.members.map((m) => m.at)),
      fireAt,
      recoverAt,
      durationMs,
      title: titleFormatter(bucket.source, bucket.members.length, commonGw, ruleLabel),
      members: bucket.members,
    });
  }

  return out.sort((a, b) => {
    const atA = a.kind === "group" ? a.at : a.item.at;
    const atB = b.kind === "group" ? b.at : b.item.at;
    return atB - atA;
  });
}
