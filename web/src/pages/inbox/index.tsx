import { useMemo, useState } from "react";
import { ArrowRight, ArrowUpCircle, Check, CheckCheck, RefreshCw, ShieldBan } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import {
  alertDestination,
  AlertOffendersPanel,
  AlertRemediationButtons,
} from "@/components/AlertActions";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { issueDestination, useIssues } from "@/components/issues";
import { StatusBadge } from "@/components/StatusBits";
import { UpgradeDialog } from "@/components/UpgradeDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useListState } from "@/lib/listState";
import { firingSeverity, resolveAlertRuleName, type FiringViewExt } from "@/lib/alertView";
import { buildBatchUpgradeItems } from "@/lib/serviceUpdates";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { AlertMeta, AlertTarget, AlertsView, Issue, ServiceView } from "@/types";
import { DomainRecheck } from "./domain-recheck";
import { History } from "./history";
import { InboxRulesPanel } from "./rules-panel";

type FilterKind = "all" | "error" | "warn" | "update" | "acked";
type InboxViewTab = "open" | "history" | "rules";

interface InboxItem {
  id: string;
  severity: "error" | "warn" | "update";
  title: string;
  targetObj: string;
  summary?: string;
  body?: string;
  meta?: AlertMeta | null;
  time: string;
  acked: boolean;
  targetPath: string;
  alert?: AlertTarget;
  issue?: Issue;
}

/** 待处理：当前待处理事项、告警记录、规则与通知 */
export function InboxPage() {
  const { status, refresh } = useStatus();
  const { guardedNavigate } = useShell();
  const actions = useActions();
  const issues = useIssues();
  const [sp, setSp] = useSearchParams();
  const rawTab = sp.get("tab");
  const viewTab: InboxViewTab =
    rawTab === "history" || rawTab === "rules" ? rawTab : "open";
  const { data: alerts, refresh: refreshAlerts } = usePoll<AlertsView>("/api/alerts", 30000);

  const [filter, setFilter] = useListState<FilterKind>("filter", "all");
  const [search, setSearch] = useListState("search", "");
  const [selected, setSelected] = useState<string>();
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ackTargets, setAckTargets] = useState<InboxItem[]>([]);
  const [upgradeServices, setUpgradeServices] = useState<ServiceView[] | null>(null);

  const items: InboxItem[] = useMemo(() => {
    const out: InboxItem[] = [];
    const seenAlert = new Set<string>();

    for (const raw of alerts?.firing ?? []) {
      const f = raw as FiringViewExt;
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
        time: new Date(f.since).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }),
        acked: Boolean(f.ack),
        targetPath: alertDestination(f.rule, f.subject, isCustom) ?? "/inbox",
        alert: { rule: f.rule, subject: f.subject },
      });
    }

    issues.forEach((iss) => {
      if (iss.alert && seenAlert.has(`${iss.alert.rule}/${iss.alert.subject}`)) return;
      const isUpdate = iss.code === "update_available" || iss.code === "tag_available" || iss.code === "agent_outdated";
      out.push({
        id: `issue:${iss.code}:${iss.subject?.kind}:${iss.subject?.name}:${iss.title}`,
        severity: iss.level === "fault" ? "error" : isUpdate ? "update" : "warn",
        title: iss.title,
        targetObj: iss.subject?.name ?? "系统",
        time: iss.ack ? new Date(iss.ack.at).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "实时",
        acked: Boolean(iss.ack),
        targetPath: issueDestination(iss).path,
        alert: iss.alert ?? undefined,
        issue: iss,
      });
    });
    return out;
  }, [alerts, issues]);

  const activeItems = useMemo(() => items.filter((i) => !i.acked), [items]);

  const filtered = useMemo(() => {
    const kw = search.trim().toLowerCase();
    const list =
      filter === "acked"
        ? items.filter((i) => i.acked)
        : filter === "all"
          ? activeItems
          : activeItems.filter((i) => i.severity === filter);
    return kw ? list.filter((i) => `${i.title} ${i.targetObj} ${i.summary ?? ""}`.toLowerCase().includes(kw)) : list;
  }, [items, activeItems, filter, search]);

  const selectedItem = items.find((item) => item.id === selected);
  const ackableVisible = filtered.filter((i) => i.alert && !i.acked);
  const updatableServiceNames = [
    ...new Set(
      filtered.flatMap(({ issue, acked }) =>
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

  const toggleAck = async (targetItem: InboxItem) => {
    if (!targetItem.alert || busy) return;
    setBusy(true);
    const wasAcked = targetItem.acked;
    const { rule, subject } = targetItem.alert;
    try {
      await api.post(wasAcked ? "/api/alerts/unack" : "/api/alerts/ack", { rule, subject });
      refreshAlerts();
      refresh();
      setSelected(undefined);
      toast.success(wasAcked ? "已取消已知" : "已标为已知", {
        action: {
          label: "撤销",
          onClick: () => {
            api.post(wasAcked ? "/api/alerts/ack" : "/api/alerts/unack", { rule, subject }).then(() => {
              refreshAlerts();
              refresh();
            }).catch(() => {});
          },
        },
      });
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const ackAllVisible = async () => {
    if (!ackTargets.length || busy) return;
    setBusy(true);
    // 只处理打开弹窗时列出的告警，轮询新增的告警留给下一次标为已知。
    const targets = ackTargets.flatMap((item) => item.alert ? [item.alert] : []);
    const results = await Promise.allSettled(targets.map((t) => api.post("/api/alerts/ack", t)));
    const done = targets.filter((_, i) => results[i].status === "fulfilled");
    setAckTargets([]);
    setBusy(false);
    refreshAlerts();
    refresh();
    if (done.length < targets.length) toast.error(`${targets.length - done.length} 条标为已知失败`);
    if (done.length) {
      toast.success(`已将 ${done.length} 条标为已知`, {
        action: {
          label: "撤销",
          onClick: async () => {
            const undo = await Promise.allSettled(done.map((t) => api.post("/api/alerts/unack", t)));
            if (undo.some((r) => r.status === "rejected")) toast.error("部分事项未能撤销");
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
  };

  return (
    <div className="space-y-5">
      <PageHeader title="待处理">
        <Tabs value={viewTab} onValueChange={(v) => setViewTab(v as InboxViewTab)}>
          <TabsList>
            <TabsTrigger value="open">
              待处理
              {activeItems.length > 0 && (
                <Badge variant="secondary" className="ml-1.5 text-[10px] px-1.5 py-0 h-4 tabular-nums">
                  {activeItems.length}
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
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            {(
              [
                ["all", "全部待处理"],
                ["error", "紧急"],
                ["warn", "提醒"],
                ["update", "可更新"],
                ["acked", "已知"],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                aria-pressed={filter === k}
                onClick={() => setFilter(k)}
                className={cn(
                  "px-3 py-1.5 rounded-lg border transition-colors cursor-pointer tabular-nums",
                  filter === k ? "border-primary bg-accent text-foreground font-medium" : "bg-card text-muted-foreground hover:text-foreground hover:bg-accent/50"
                )}
              >
                {lbl}
              </button>
            ))}

            <div className="ml-auto flex flex-wrap gap-2">
              <Button type="button" variant="outline" size="sm" className="gap-1.5" disabled={checking} onClick={checkUpdates}>
                <RefreshCw className={cn("size-3.5", checking && "animate-spin")} />
                检查更新
              </Button>
              {(filter === "update" || (filter === "all" && updatableServices.length > 1)) && batchUpgradeCount > 0 && (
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
                <Button type="button" variant="outline" size="sm" className="gap-1.5" disabled={busy} onClick={() => setAckTargets(ackableVisible)}>
                  <CheckCheck className="size-3.5" />
                  全部标为已知
                </Button>
              )}
            </div>
          </div>

      <Input
        aria-label="搜索待处理事项"
        placeholder="搜索待处理事项"
        className="w-72 max-w-full min-w-0"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
      />

      {filtered.length === 0 ? (
        <div className="rounded-xl border bg-card py-6">
          <EmptyState title={filter === "acked" ? "暂无已知记录" : "当前分类下没有待处理事项"} />
        </div>
      ) : (
        <div className="rounded-xl border bg-card divide-y overflow-hidden">
          {filtered.map((item) => (
            <button
              key={item.id}
              type="button"
              data-list-key={item.id}
              onClick={() => setSelected(item.id)}
              className={cn(
                "w-full text-left px-4 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs transition-colors hover:bg-accent/40 cursor-pointer",
                item.acked && "opacity-65"
              )}
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={item.severity === "error" ? "bad" : item.severity === "warn" ? "warn" : "idle"}
                    text={item.severity === "error" ? "紧急" : item.severity === "warn" ? "提醒" : "可更新"}
                  />
                  <span className="font-semibold text-sm text-foreground wrap-anywhere">{item.title}</span>
                  {!item.title.includes(item.targetObj) && (
                    <span className="font-mono text-[11px] wrap-anywhere px-1.5 py-0.5 rounded bg-secondary text-muted-foreground">{item.targetObj}</span>
                  )}
                  {(item.meta?.offenders?.length ?? 0) > 0 && (
                    <span className="inline-flex items-center gap-1 rounded bg-destructive/10 px-1.5 py-0.5 text-[11px] text-destructive">
                      <ShieldBan className="size-3" />
                      {item.meta!.offenders!.length} 个来源 IP
                    </span>
                  )}
                  {(item.meta?.auto_actions?.length ?? 0) > 0 && (
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] text-amber-700 dark:text-amber-300">
                      自动处置 {item.meta!.auto_actions!.length}
                    </span>
                  )}
                </div>
                <div className="text-muted-foreground truncate">
                  {item.summary && `${item.summary} · `}{item.time}
                </div>
              </div>
            </button>
          ))}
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

      <Sheet open={Boolean(selectedItem)} onOpenChange={(o) => !o && setSelected(undefined)}>
        <SheetContent className="w-full sm:max-w-lg flex flex-col gap-0 p-0">
          {selectedItem && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="pr-6 wrap-anywhere">{selectedItem.title}</SheetTitle>
                <SheetDescription>
                  {selectedItem.targetObj} · {selectedItem.time}
                </SheetDescription>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
                {selectedItem.summary && <p className="text-body wrap-anywhere">{selectedItem.summary}</p>}
                {selectedItem.body && (
                  <pre className="max-h-56 overflow-y-auto rounded-lg border bg-muted/30 p-3 text-xs font-mono whitespace-pre-wrap break-words">
                    {selectedItem.body}
                  </pre>
                )}
                {(selectedItem.alert?.rule === "domain_down" ||
                  selectedItem.issue?.code === "route_down") &&
                  selectedItem.targetObj && (
                    <DomainRecheck
                      host={selectedItem.targetObj}
                      onDone={() => {
                        refreshAlerts();
                        refresh();
                      }}
                    />
                  )}
                {selectedItem.alert && (
                  <AlertOffendersPanel
                    meta={selectedItem.meta}
                    rule={selectedItem.alert.rule}
                    subject={selectedItem.alert.subject}
                    open={Boolean(selectedItem)}
                  />
                )}
                {selectedItem.alert && (
                  <div className="space-y-1.5 border-t pt-3">
                    <div className="text-xs font-medium text-muted-foreground">快捷处置</div>
                    <AlertRemediationButtons
                      rule={selectedItem.alert.rule}
                      ruleName={selectedItem.summary}
                      subject={selectedItem.alert.subject}
                      onDone={() => {
                        refreshAlerts();
                        refresh();
                      }}
                    />
                  </div>
                )}
                {selectedItem.issue && (
                  <details className="text-meta text-muted-foreground">
                    <summary className="cursor-pointer">技术详情</summary>
                    <code className="block pt-2 wrap-anywhere">{selectedItem.issue.code}</code>
                  </details>
                )}
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-end gap-2">
                {selectedItem.alert && (
                  <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => toggleAck(selectedItem)}>
                    <Check className="size-3.5" />
                    {selectedItem.acked ? "取消已知" : "标为已知"}
                  </Button>
                )}
                {selectedItem.issue &&
                  (selectedItem.issue.code === "update_available" || selectedItem.issue.code === "tag_available") &&
                  selectedItem.issue.subject?.kind === "service" && (() => {
                    const targetSvc = status?.services.find(
                      (s) => s.name === selectedItem.issue!.subject!.name,
                    );
                    if (!targetSvc) return null;
                    return (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => {
                          setSelected(undefined);
                          setUpgradeServices([targetSvc]);
                        }}
                      >
                        <ArrowUpCircle className="size-3.5" />
                        升级
                      </Button>
                    );
                  })()}
                {selectedItem.issue?.code === "pending_changes" ? (
                  <Button size="sm" onClick={() => {
                    setSelected(undefined);
                    actions.plan({ title: "执行未完成的改动", changes: [] });
                  }}>
                    预览改动
                    <ArrowRight className="size-3.5" />
                  </Button>
                ) : selectedItem.targetPath !== "/inbox" && (
                  <Button size="sm" onClick={() => {
                    setSelected(undefined);
                    guardedNavigate(selectedItem.targetPath);
                  }}>
                    {selectedItem.issue ? issueDestination(selectedItem.issue).label : "前往处理"}
                    <ArrowRight className="size-3.5" />
                  </Button>
                )}
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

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
