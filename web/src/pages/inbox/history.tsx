import { useEffect, useMemo, useState } from "react";
import { usePoll } from "@/api";
import { ErrorNote } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Picker, Segmented } from "@/components/fields";
import { StatusBadge } from "@/components/StatusBits";
import { Input } from "@/components/ui/input";
import {
  formatDuration,
  formatInboxGroupTitle,
  formatShortClock,
  resolveAlertRuleName,
} from "@/lib/alertView";
import {
  groupHistoryEntries,
  historyStateBadge,
  matchesHistoryStateFilter,
  pairAlertHistory,
  type HistoryGroupEntry,
  type HistoryItemState,
  type HistoryListEntry,
  type HistoryStateFilter,
  type PairedHistoryItem,
} from "@/lib/historyView";
import { useStatus } from "@/status";
import type { AlertHistoryView, AlertsView } from "@/types";
import { HistoryDrawer, type HistoryDrawerTarget } from "./history-drawer";

function entryDuration(
  state: HistoryItemState,
  isLiveFiring: boolean,
  durationMs: number | null,
  fireAt: number | null,
  nowMs: number,
): string {
  if (state === "recovered" && durationMs != null) return formatDuration(durationMs);
  if (state === "firing" && isLiveFiring && fireAt != null) {
    return formatDuration(Math.max(0, nowMs - fireAt));
  }
  return "";
}

export function History({ onOpenRule }: { onOpenRule?: (ruleId: string) => void }) {
  const { status, refresh: refreshStatus } = useStatus();
  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState<HistoryStateFilter>("all");
  const [ruleFilter, setRuleFilter] = useState("");
  const [drawerTarget, setDrawerTarget] = useState<HistoryDrawerTarget | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 60000);
    return () => clearInterval(timer);
  }, []);

  const queryPath = useMemo(() => {
    const params = new URLSearchParams();
    params.set("limit", "100");
    if (search.trim()) params.set("q", search.trim());
    if (ruleFilter) params.set("rule", ruleFilter);
    return `/api/alerts/history?${params.toString()}`;
  }, [search, ruleFilter]);

  const {
    data: v,
    error: alertsError,
    refresh: refreshAlerts,
  } = usePoll<AlertsView>("/api/alerts", 30000);
  const {
    data: rows,
    loading: historyLoading,
    error: historyError,
    refresh: refreshHistory,
  } = usePoll<AlertHistoryView[]>(queryPath, 30000);

  const alertsReady = Boolean(v && !alertsError);
  const nameOf = (id: string) => resolveAlertRuleName(id, v);

  const pairedAll = useMemo(
    () => pairAlertHistory(rows ?? [], { alerts: v, alertsReady, routes: status?.routes }),
    [rows, v, alertsReady, status?.routes],
  );

  const entries = useMemo(() => {
    const filtered = pairedAll.filter((h) => matchesHistoryStateFilter(h.state, stateFilter));
    return groupHistoryEntries(filtered, {
      ruleNameOf: (id) => resolveAlertRuleName(id, v),
      formatTitle: formatInboxGroupTitle,
    });
  }, [pairedAll, stateFilter, v]);

  const ruleOptions = useMemo(() => {
    const map = new Map<string, string>();
    for (const r of v?.rules ?? []) map.set(r.id, r.name);
    for (const n of v?.notices ?? []) map.set(n.id, n.name);
    for (const h of pairedAll) {
      if (!map.has(h.source)) map.set(h.source, resolveAlertRuleName(h.source, v));
    }
    return [
      { value: "", label: "全部规则" },
      ...[...map.entries()].map(([value, label]) => ({ value, label })),
    ];
  }, [v, pairedAll]);

  const liveItem = useMemo<PairedHistoryItem | null>(() => {
    if (drawerTarget?.kind !== "item") return null;
    for (const h of pairedAll) {
      if (h.id === drawerTarget.key) return h;
      const member = h.members?.find((m) => m.id === drawerTarget.key);
      if (member) return member;
    }
    return null;
  }, [drawerTarget, pairedAll]);

  const liveGroup = useMemo<HistoryGroupEntry | null>(() => {
    if (drawerTarget?.kind !== "group") return null;
    const found = entries.find(
      (e): e is HistoryGroupEntry => e.kind === "group" && e.key === drawerTarget.key,
    );
    return found ?? null;
  }, [drawerTarget, entries]);

  const cols: Col<HistoryListEntry>[] = [
    {
      key: "state",
      header: "状态",
      width: "w-24",
      cell: (entry) => {
        const state = entry.kind === "group" ? entry.state : entry.item.state;
        const badge = historyStateBadge(state);
        return <StatusBadge tone={badge.tone} text={badge.text} />;
      },
    },
    {
      key: "title",
      header: "事项",
      cell: (entry) => (
        <span className="font-medium wrap-anywhere">
          {entry.kind === "group" ? entry.title : entry.item.title}
        </span>
      ),
    },
    {
      key: "start",
      header: "开始",
      width: "w-28",
      show: "hidden md:table-cell",
      hideOnMobile: true,
      cell: (entry) => {
        const state = entry.kind === "group" ? entry.state : entry.item.state;
        const fireAt = entry.kind === "group" ? entry.fireAt : entry.item.fireAt;
        const at = entry.kind === "group" ? entry.at : entry.item.at;
        const startAt = state === "notice" ? at : fireAt;
        return (
          <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
            {startAt != null ? formatShortClock(startAt) : "—"}
          </span>
        );
      },
    },
    {
      key: "duration",
      header: "持续",
      width: "w-28",
      bare: true,
      cell: (entry) => {
        const state = entry.kind === "group" ? entry.state : entry.item.state;
        const isLiveFiring =
          entry.kind === "group" ? entry.isLiveFiring : entry.item.isLiveFiring;
        const durationMs =
          entry.kind === "group" ? entry.durationMs : entry.item.durationMs;
        const fireAt = entry.kind === "group" ? entry.fireAt : entry.item.fireAt;
        return (
          <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
            {entryDuration(state, isLiveFiring, durationMs, fireAt, nowMs)}
          </span>
        );
      },
    },
    {
      key: "source",
      header: "规则",
      right: true,
      show: "hidden md:table-cell",
      hideOnMobile: true,
      cell: (entry) => {
        const source = entry.kind === "group" ? entry.source : entry.item.source;
        return (
          <span className="text-xs text-muted-foreground whitespace-nowrap">
            {nameOf(source)}
          </span>
        );
      },
    },
  ];

  const refreshAll = () => {
    refreshAlerts();
    refreshHistory();
    refreshStatus();
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label="搜索告警记录"
          placeholder="搜索标题、对象或来源 IP"
          className="h-8 w-full sm:w-64"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <Segmented<HistoryStateFilter>
          value={stateFilter}
          onChange={setStateFilter}
          options={[
            ["all", "全部"],
            ["fire", "未恢复"],
            ["ok", "已恢复"],
          ]}
        />
        <div className="w-48 max-w-full">
          <Picker value={ruleFilter} options={ruleOptions} onChange={setRuleFilter} />
        </div>
      </div>

      <ErrorNote error={historyError} />

      <DataTable
        fill
        loading={historyLoading}
        rows={entries}
        rowKey={(e) => (e.kind === "group" ? e.key : e.item.id)}
        cols={cols}
        onRowClick={(e) =>
          setDrawerTarget(
            e.kind === "group"
              ? { kind: "group", key: e.key, snapshot: e }
              : { kind: "item", key: e.item.id, snapshot: e.item },
          )
        }
        empty="最近 14 天没有匹配的告警记录"
      />

      <HistoryDrawer
        target={drawerTarget}
        liveItem={liveItem}
        liveGroup={liveGroup}
        alerts={v}
        status={status}
        nowMs={nowMs}
        nameOf={nameOf}
        onClose={() => setDrawerTarget(null)}
        onSelectMember={(member, parent) =>
          setDrawerTarget({ kind: "item", key: member.id, snapshot: member, parent })
        }
        onBackToParent={() => {
          if (drawerTarget?.parent) setDrawerTarget(drawerTarget.parent);
        }}
        onOpenRule={onOpenRule}
        onRefresh={refreshAll}
      />
    </div>
  );
}
