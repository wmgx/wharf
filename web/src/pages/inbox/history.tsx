import { useEffect, useMemo, useState } from "react";
import { ArrowRight, RefreshCw } from "lucide-react";
import { usePoll } from "@/api";
import { alertDestination } from "@/components/AlertActions";
import { ErrorNote } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Picker, Segmented } from "@/components/fields";
import { diagnosisOf } from "@/components/health";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  extractAlertReason,
  formatDuration,
  formatShortClock,
  pairAlertHistory,
  resolveAlertRuleName,
  type PairedHistoryItem,
} from "@/lib/alertView";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { AlertHistoryView, AlertsView } from "@/types";
import { DrawerMoreMenu } from "./drawer-more-menu";
import {
  DomainChecksSection,
  FactsBox,
  HighImpactBanConfirm,
  RawDetailSection,
} from "./drawer-sections";
import { InboxOffenders } from "./inbox-offenders";
import {
  useDomainRecheck,
  useOffenderBanControl,
} from "./use-drawer-actions";

type StateFilter = "all" | "fire" | "ok";

export function History({ onOpenRule }: { onOpenRule?: (ruleId: string) => void }) {
  const { status, refresh: refreshStatus } = useStatus();
  const { guardedNavigate } = useShell();
  const [search, setSearch] = useState("");
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [ruleFilter, setRuleFilter] = useState("");
  const [selectedRef, setSelectedRef] = useState<{
    id: string;
    snapshot: PairedHistoryItem;
  } | null>(null);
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

  const { data: v, refresh: refreshAlerts } = usePoll<AlertsView>("/api/alerts", 30000);
  const {
    data: rows,
    loading: historyLoading,
    error: historyError,
    refresh: refreshHistory,
  } = usePoll<AlertHistoryView[]>(queryPath, 30000);

  const firingKeys = useMemo(() => {
    const set = new Set<string>();
    for (const f of v?.firing ?? []) set.add(`${f.rule}\0${f.subject}`);
    return set;
  }, [v?.firing]);

  const pairedAll = useMemo(() => pairAlertHistory(rows ?? []), [rows]);
  const items = useMemo(() => {
    if (stateFilter === "fire") return pairedAll.filter((h) => h.state === "firing");
    if (stateFilter === "ok") return pairedAll.filter((h) => h.state !== "firing");
    return pairedAll;
  }, [pairedAll, stateFilter]);

  const selected = useMemo(() => {
    if (!selectedRef) return null;
    return pairedAll.find((h) => h.id === selectedRef.id) ?? selectedRef.snapshot;
  }, [selectedRef, pairedAll]);

  const nameOf = (id: string) => resolveAlertRuleName(id, v);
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

  const durationTextOf = (h: PairedHistoryItem): string => {
    if (h.state === "recovered" && h.durationMs != null) {
      return formatDuration(h.durationMs);
    }
    if (
      h.state === "firing" &&
      h.subject &&
      firingKeys.has(`${h.source}\0${h.subject}`)
    ) {
      return formatDuration(Math.max(0, nowMs - (h.fireAt ?? h.at)));
    }
    return "";
  };

  const cols: Col<PairedHistoryItem>[] = [
    {
      key: "state",
      header: "状态",
      width: "w-24",
      cell: (h) => {
        const ok = h.state !== "firing";
        return <StatusBadge tone={ok ? "ok" : "bad"} text={ok ? "已恢复" : "未恢复"} />;
      },
    },
    {
      key: "title",
      header: "事项",
      cell: (h) => <span className="font-medium wrap-anywhere">{h.title}</span>,
    },
    {
      key: "start",
      header: "开始",
      width: "w-28",
      show: "hidden md:table-cell",
      hideOnMobile: true,
      cell: (h) => (
        <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
          {h.fireAt != null ? formatShortClock(h.fireAt) : "—"}
        </span>
      ),
    },
    {
      key: "duration",
      header: "持续",
      width: "w-28",
      bare: true,
      cell: (h) => (
        <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
          {durationTextOf(h)}
        </span>
      ),
    },
    {
      key: "source",
      header: "规则",
      right: true,
      show: "hidden md:table-cell",
      hideOnMobile: true,
      cell: (h) => (
        <span className="text-xs text-muted-foreground whitespace-nowrap">
          {nameOf(h.source)}
        </span>
      ),
    },
  ];

  const selectedKey = selectedRef?.id ?? "";
  const refreshAll = () => {
    refreshAlerts();
    refreshHistory();
    refreshStatus();
  };
  const { rechecking, recheckError, recheckByHost, runRecheck } = useDomainRecheck(
    selectedKey,
    refreshAll,
  );
  const ban = useOffenderBanControl({
    resetKey: selectedKey,
    open: Boolean(selected),
    meta: selected?.meta,
    rule: selected?.source,
    subject: selected?.subject,
    status,
  });

  const selectedPath = selected
    ? alertDestination(
        selected.source,
        selected.subject,
        v?.custom_rules?.some((c) => c.name === selected.source),
      )
    : null;
  const isDomainDown = Boolean(selected?.source === "domain_down" && selected.subject);
  const domainChecks =
    isDomainDown && selected?.subject
      ? (recheckByHost[selected.subject] ?? diagnosisOf(status, selected.subject))?.checks ?? []
      : [];
  const reasonText = extractAlertReason(selected?.body);
  const facts: [string, string][] = selected
    ? [
        ...(selected.subject ? ([["对象", selected.subject]] as [string, string][]) : []),
        ...(selected.fireAt != null ? ([["开始时间", formatShortClock(selected.fireAt)]] as [string, string][]) : []),
        ...(selected.recoverAt != null ? ([["恢复时间", formatShortClock(selected.recoverAt)]] as [string, string][]) : []),
        ...(durationTextOf(selected) ? ([["持续时长", durationTextOf(selected)]] as [string, string][]) : []),
        ["规则", nameOf(selected.source)],
        ...(selected.skipped ? ([["未推送原因", selected.skipped]] as [string, string][]) : []),
      ]
    : [];
  const rawDetailText = selected
    ? [`规则：${selected.source}`, selected.body?.trim() || null].filter(Boolean).join("\n\n")
    : "";
  const primaryKind = ban.hasOffenders
    ? "ban"
    : isDomainDown
      ? "recheck"
      : selectedPath
        ? "nav"
        : "none";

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
        <Segmented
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
        rows={items}
        rowKey={(h) => h.id}
        cols={cols}
        onRowClick={(h) => setSelectedRef({ id: h.id, snapshot: h })}
        empty="最近 14 天没有匹配的告警记录"
      />

      <Sheet open={Boolean(selected)} onOpenChange={(o) => !o && setSelectedRef(null)}>
        <SheetContent className="w-full sm:max-w-lg flex flex-col gap-0 p-0">
          {selected && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="pr-8 wrap-anywhere">{selected.title}</SheetTitle>
                <SheetDescription className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={selected.state !== "firing" ? "ok" : "bad"}
                    text={selected.state !== "firing" ? "已恢复" : "未恢复"}
                  />
                  {selected.fireAt != null ? (
                    <span className="tabular-nums">{formatShortClock(selected.fireAt)} 起</span>
                  ) : (
                    <span className="tabular-nums">{formatShortClock(selected.at)} 恢复</span>
                  )}
                </SheetDescription>
              </SheetHeader>

              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
                {reasonText && (
                  <p className="text-sm leading-6 text-foreground wrap-anywhere">{reasonText}</p>
                )}
                {isDomainDown && (
                  <DomainChecksSection checks={domainChecks} error={recheckError} />
                )}
                <FactsBox items={facts} />
                {ban.hasPanel && (
                  <InboxOffenders
                    meta={selected.meta}
                    subject={selected.subject}
                    status={status}
                    bans={ban.activeBans}
                    checkedIps={ban.checkedIps}
                    onToggleIp={ban.toggleIp}
                    ttlValue={ban.ttlValue}
                    onTtlChange={ban.setTtlValue}
                    scopeValue={ban.scopeValue}
                    onScopeChange={ban.setScopeValue}
                    onBansChanged={ban.refreshBans}
                  />
                )}
                <RawDetailSection text={rawDetailText} />
              </div>

              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
                <DrawerMoreMenu
                  rule={selected.source}
                  ruleName={nameOf(selected.source)}
                  subject={selected.subject}
                  navigatePath={primaryKind === "nav" ? null : selectedPath}
                  navigateLabel="前往查看"
                  onOpenRule={
                    onOpenRule && selected.source !== "daily_digest"
                      ? () => {
                          const src = selected.source;
                          setSelectedRef(null);
                          onOpenRule(src);
                        }
                      : undefined
                  }
                  onNavigateDone={() => setSelectedRef(null)}
                  onDone={refreshAll}
                  allowRemediation={selected.state === "firing"}
                />
                <div className="flex items-center gap-2 ml-auto">
                  {primaryKind === "ban" && (
                    <Button
                      type="button"
                      variant="destructive"
                      size="sm"
                      disabled={ban.selectedOffenders.length === 0 || ban.banBusy}
                      onClick={ban.triggerBan}
                    >
                      {ban.banBusy ? "封禁中…" : `封禁所选 IP（${ban.selectedOffenders.length}）`}
                    </Button>
                  )}
                  {primaryKind === "recheck" && selected.subject && (
                    <Button
                      type="button"
                      size="sm"
                      disabled={rechecking}
                      onClick={() => void runRecheck([selected.subject!])}
                    >
                      <RefreshCw className={cn("size-3.5", rechecking && "animate-spin")} />
                      {rechecking ? "检测中…" : "重新检测"}
                    </Button>
                  )}
                  {primaryKind === "nav" && selectedPath && (
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => {
                        setSelectedRef(null);
                        guardedNavigate(selectedPath);
                      }}
                    >
                      前往查看
                      <ArrowRight className="size-3.5" />
                    </Button>
                  )}
                </div>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <HighImpactBanConfirm
        open={ban.confirmOpen}
        busy={ban.banBusy}
        selectedOffenders={ban.selectedOffenders}
        impactDescription={ban.impactDescription}
        onCancel={() => ban.setConfirmOpen(false)}
        onConfirm={() => void ban.executeBan()}
      />
    </div>
  );
}
