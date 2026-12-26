import { useEffect, useMemo, useState } from "react";
import { ArrowUpCircle, CheckCheck, RefreshCw } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ErrorNote } from "@/components/common";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { PageHeader } from "@/components/PageHeader";
import { useIssues } from "@/components/issues";
import { UpgradeDialog } from "@/components/UpgradeDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  groupInboxItems,
  inboxEntrySeverity,
  partitionInboxEntries,
} from "@/lib/alertView";
import { useListState } from "@/lib/listState";
import { buildBatchUpgradeItems } from "@/lib/serviceUpdates";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { AlertsView, ServiceView } from "@/types";
import { History } from "./history";
import { InboxDrawer } from "./inbox-drawer";
import { InboxRow } from "./inbox-row";
import { InboxRulesPanel } from "./rules-panel";
import {
  buildInboxItems,
  itemSearchHaystack,
  type DrawerTarget,
  type FilterKind,
  type InboxItem,
  type InboxViewTab,
} from "./types";

/** 待处理：当前待处理事项、告警记录、规则与通知 */
export function InboxPage() {
  const { status, error: statusError, refresh } = useStatus();
  const issues = useIssues();
  const [sp, setSp] = useSearchParams();
  const rawTab = sp.get("tab");
  const viewTab: InboxViewTab =
    rawTab === "history" || rawTab === "rules" ? rawTab : "open";
  const {
    data: alerts,
    loading: alertsLoading,
    error: alertsError,
    refresh: refreshAlerts,
  } = usePoll<AlertsView>("/api/alerts", 30000);

  const [filter, setFilter] = useListState<FilterKind>("filter", "all");
  const [search, setSearch] = useListState("search", "");
  const [drawerTarget, setDrawerTarget] = useState<DrawerTarget | null>(null);
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ackTargets, setAckTargets] = useState<InboxItem[]>([]);
  const [upgradeServices, setUpgradeServices] = useState<ServiceView[] | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 60000);
    return () => clearInterval(timer);
  }, []);

  const items = useMemo(
    () => buildInboxItems(alerts, issues, status),
    [alerts, issues, status],
  );
  const partition = useMemo(() => partitionInboxEntries(items), [items]);
  const counts = partition.counts;

  const entries = useMemo(() => {
    const base =
      filter === "acked"
        ? partition.ackedEntries
        : filter === "all"
          ? partition.activeEntries
          : partition.activeEntries.filter((e) => inboxEntrySeverity(e) === filter);
    const kw = search.trim().toLowerCase();
    if (!kw) return base;
    const matchedItems: InboxItem[] = [];
    for (const entry of base) {
      if (entry.kind === "item") {
        if (itemSearchHaystack(entry.item, status).includes(kw)) {
          matchedItems.push(entry.item);
        }
      } else if (entry.title.toLowerCase().includes(kw)) {
        matchedItems.push(...entry.members);
      } else {
        for (const m of entry.members) {
          if (itemSearchHaystack(m, status).includes(kw)) matchedItems.push(m);
        }
      }
    }
    return groupInboxItems(matchedItems);
  }, [partition, filter, search, status]);

  const visibleItems = useMemo(
    () => entries.flatMap((e) => (e.kind === "group" ? e.members : [e.item])),
    [entries],
  );
  const ackableVisible = visibleItems.filter((i) => i.alert && !i.acked);
  const updatableServiceNames = [
    ...new Set(
      visibleItems.flatMap(({ issue, acked }) =>
        !acked &&
        (issue?.code === "update_available" || issue?.code === "tag_available") &&
        issue.subject?.kind === "service"
          ? [issue.subject.name]
          : [],
      ),
    ),
  ];
  const updatableServices = updatableServiceNames
    .map((n) => status?.services.find((s) => s.name === n))
    .filter((s): s is ServiceView => Boolean(s));
  const batchUpgradeCount = buildBatchUpgradeItems(
    updatableServices,
    status?.updates?.services,
  ).length;

  const ackAllVisible = async () => {
    if (!ackTargets.length || busy) return;
    setBusy(true);
    const targets = ackTargets.flatMap((item) => (item.alert ? [item.alert] : []));
    const results = await Promise.allSettled(
      targets.map((t) => api.post("/api/alerts/ack", t)),
    );
    const done = targets.filter((_, i) => results[i].status === "fulfilled");
    setAckTargets([]);
    setBusy(false);
    refreshAlerts();
    refresh();
    if (done.length < targets.length) {
      toast.error(`${targets.length - done.length} 条标为已知失败`);
    }
    if (done.length) {
      toast.success(`已将 ${done.length} 条标为已知`, {
        action: {
          label: "撤销",
          onClick: async () => {
            const undo = await Promise.allSettled(
              done.map((t) => api.post("/api/alerts/unack", t)),
            );
            if (undo.some((r) => r.status === "rejected")) {
              toast.error("部分事项未能撤销");
            }
            refreshAlerts();
            refresh();
          },
        },
      });
    }
  };

  const checkUpdates = async () => {
    if (checking) return;
    setChecking(true);
    try {
      await api.post("/api/version/check", {});
      refresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setChecking(false);
    }
  };

  const setViewTab = (next: InboxViewTab) => {
    const p = new URLSearchParams();
    if (next !== "open") p.set("tab", next);
    setSp(p, { replace: true });
    setDrawerTarget(null);
  };

  const segLabel = (label: string, n: number) =>
    n > 0 ? (
      <>
        {label}{" "}
        <span className="tabular-nums text-muted-foreground font-normal">{n}</span>
      </>
    ) : (
      label
    );

  const showSkeleton = alertsLoading && !status && items.length === 0;

  return (
    <div className="space-y-5">
      <PageHeader title="待处理">
        <Tabs value={viewTab} onValueChange={(v) => setViewTab(v as InboxViewTab)}>
          <TabsList>
            <TabsTrigger value="open">
              待处理
              {counts.all > 0 && (
                <Badge variant="secondary" className="ml-1.5 text-[10px] px-1.5 py-0 h-4 tabular-nums">
                  {counts.all}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="history">告警记录</TabsTrigger>
            <TabsTrigger value="rules">规则与通知</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      {viewTab === "history" ? (
        <History onOpenRule={() => setViewTab("rules")} />
      ) : viewTab === "rules" ? (
        <InboxRulesPanel />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Segmented<FilterKind>
              value={filter}
              onChange={setFilter}
              options={[
                ["all", segLabel("全部", counts.all)],
                ["error", segLabel("紧急", counts.error)],
                ["warn", segLabel("提醒", counts.warn)],
                ["update", segLabel("可更新", counts.update)],
                ["acked", segLabel("已知", counts.acked)],
              ]}
            />
            <Input
              aria-label="搜索待处理事项"
              placeholder="搜索"
              className="h-8 w-full sm:w-56"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <div className="sm:ml-auto flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="gap-1.5"
                disabled={checking}
                onClick={checkUpdates}
              >
                <RefreshCw className={cn("size-3.5", checking && "animate-spin")} />
                检查更新
              </Button>
              {(filter === "update" || (filter === "all" && updatableServices.length > 1)) &&
                batchUpgradeCount > 0 && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="gap-1.5"
                    onClick={() => setUpgradeServices(updatableServices)}
                  >
                    <ArrowUpCircle className="size-3.5" />
                    批量升级 ({updatableServices.length})
                  </Button>
                )}
              {filter !== "acked" && ackableVisible.length > 0 && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="gap-1.5"
                  disabled={busy}
                  onClick={() => setAckTargets(ackableVisible)}
                >
                  <CheckCheck className="size-3.5" />
                  全部标为已知
                </Button>
              )}
            </div>
          </div>

          <ErrorNote error={alertsError} />

          {showSkeleton ? (
            <div className="rounded-xl border bg-card divide-y overflow-hidden">
              {[0, 1, 2, 3].map((i) => (
                <div key={i} className="px-4 py-3.5 flex items-center gap-4">
                  <Skeleton className="h-5 w-16 shrink-0" />
                  <div className="flex-1 space-y-1.5">
                    <Skeleton className="h-4 w-56 max-w-full" />
                    <Skeleton className="h-3.5 w-80 max-w-full" />
                  </div>
                  <Skeleton className="h-3.5 w-12 shrink-0" />
                </div>
              ))}
            </div>
          ) : entries.length === 0 ? (
            <div className="rounded-xl border bg-card py-6">
              <EmptyState title={filter === "acked" ? "没有已知事项" : "没有待处理事项"} />
            </div>
          ) : (
            <div className="rounded-xl border bg-card divide-y overflow-hidden">
              {entries.map((entry) => {
                const key = entry.kind === "group" ? entry.key : entry.item.id;
                const isSelected =
                  drawerTarget?.key === key || drawerTarget?.parentGroupKey === key;
                return (
                  <InboxRow
                    key={key}
                    entry={entry}
                    status={status}
                    nowMs={nowMs}
                    selected={isSelected}
                    onSelect={() =>
                      setDrawerTarget(
                        entry.kind === "group"
                          ? { kind: "group", key: entry.key, snapshot: entry }
                          : { kind: "item", key: entry.item.id, snapshot: entry.item },
                      )
                    }
                  />
                );
              })}
            </div>
          )}

          <Dialog open={ackTargets.length > 0} onOpenChange={(o) => !o && !busy && setAckTargets([])}>
            <DialogContent className="sm:max-w-md">
              <DialogHeader>
                <DialogTitle>将 {ackTargets.length} 条标为已知</DialogTitle>
                <DialogDescription>以下事项将移入「已知」</DialogDescription>
              </DialogHeader>
              <ul className="max-h-[50dvh] divide-y overflow-y-auto text-body">
                {ackTargets.map((item) => (
                  <li key={item.id} className="py-2 wrap-anywhere">
                    <span className="mr-2 font-mono text-muted-foreground">{item.targetObj}</span>
                    {item.title}
                  </li>
                ))}
              </ul>
              <DialogFooter>
                <Button variant="outline" disabled={busy} onClick={() => setAckTargets([])}>取消</Button>
                <Button disabled={busy} onClick={ackAllVisible}>{busy ? "处理中…" : "标为已知"}</Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>

          <InboxDrawer
            target={drawerTarget}
            liveItems={items}
            canJudgeRecovered={Boolean(alerts && status && !alertsError && !statusError)}
            status={status}
            onClose={() => setDrawerTarget(null)}
            onSelectMember={(member, group) =>
              setDrawerTarget({
                kind: "item",
                key: member.id,
                snapshot: member,
                parentGroupKey: group.key,
                parentSnapshot: group,
              })
            }
            onBackToGroup={() => {
              if (!drawerTarget?.parentSnapshot || !drawerTarget.parentGroupKey) return;
              setDrawerTarget({
                kind: "group",
                key: drawerTarget.parentGroupKey,
                snapshot: drawerTarget.parentSnapshot,
              });
            }}
            onRefresh={() => {
              refreshAlerts();
              refresh();
            }}
            onUpgradeServices={setUpgradeServices}
          />

          <UpgradeDialog
            open={Boolean(upgradeServices)}
            onOpenChange={(o) => !o && setUpgradeServices(null)}
            services={upgradeServices ?? []}
            updates={status?.updates?.services}
          />
        </div>
      )}
    </div>
  );
}
