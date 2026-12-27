import { useMemo, useState } from "react";
import { ArrowRight, ChevronRight, RefreshCw } from "lucide-react";
import { alertDestination } from "@/components/AlertActions";
import { BackLink } from "@/components/EmptyState";
import { diagnosisOf } from "@/components/health";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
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
} from "@/lib/alertView";
import {
  historyStateBadge,
  type HistoryGroupEntry,
  type HistoryItemState,
  type PairedHistoryItem,
} from "@/lib/historyView";
import { cn } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import type { AlertsView, RouteDiagnosis, Status } from "@/types";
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

export interface HistoryDrawerTarget {
  kind: "item" | "group";
  key: string;
  snapshot: PairedHistoryItem | HistoryGroupEntry;
  parent?: HistoryDrawerTarget;
}

function durationText(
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

/** 告警记录详情抽屉：支持单条记录、后端合并汇总与旧数据同分钟分组（含成员下钻）。 */
export function HistoryDrawer({
  target,
  liveItem,
  liveGroup,
  alerts,
  status,
  nowMs,
  nameOf,
  onClose,
  onSelectMember,
  onBackToParent,
  onOpenRule,
  onRefresh,
}: {
  target: HistoryDrawerTarget | null;
  liveItem: PairedHistoryItem | null;
  liveGroup: HistoryGroupEntry | null;
  alerts: AlertsView | null | undefined;
  status: Status | null | undefined;
  nowMs: number;
  nameOf: (source: string) => string;
  onClose: () => void;
  onSelectMember: (member: PairedHistoryItem, parent: HistoryDrawerTarget) => void;
  onBackToParent: () => void;
  onOpenRule?: (ruleId: string) => void;
  onRefresh: () => void;
}) {
  const { guardedNavigate } = useShell();
  const [expandedKeys, setExpandedKeys] = useState<Record<string, boolean>>({});

  const item =
    target?.kind === "item"
      ? (liveItem ?? (target.snapshot as PairedHistoryItem))
      : null;
  const group =
    target?.kind === "group"
      ? (liveGroup ?? (target.snapshot as HistoryGroupEntry))
      : null;

  const targetKey = target?.key ?? "";
  const { rechecking, recheckError, recheckByHost, groupProgress, runRecheck } =
    useDomainRecheck(targetKey, onRefresh);

  const ban = useOffenderBanControl({
    resetKey: targetKey,
    open: Boolean(item && !item.isSummary),
    meta: item?.meta,
    rule: item?.source,
    subject: item?.subject,
    status,
  });

  const source = item ? item.source : (group?.source ?? "");
  const title = item ? item.title : (group?.title ?? "");
  const state: HistoryItemState = item ? item.state : (group?.state ?? "notice");
  const isLiveFiring = item ? item.isLiveFiring : Boolean(group?.isLiveFiring);
  const fireAt = item ? item.fireAt : (group?.fireAt ?? null);
  const recoverAt = item ? item.recoverAt : (group?.recoverAt ?? null);
  const at = item ? item.at : (group?.at ?? 0);
  const dur = durationText(
    state,
    isLiveFiring,
    item ? item.durationMs : (group?.durationMs ?? null),
    fireAt,
    nowMs,
  );
  const members: PairedHistoryItem[] = item?.members ?? group?.members ?? [];

  const memberHosts = useMemo(
    () => [...new Set(members.map((m) => m.subject).filter((s): s is string => Boolean(s)))],
    [members],
  );
  const isDomainDown =
    source === "domain_down" &&
    (Boolean(item?.subject) || memberHosts.length > 0);

  const domainChecks = useMemo(() => {
    if (!isDomainDown) return [];
    if (item?.subject) {
      return (recheckByHost[item.subject] ?? diagnosisOf(status, item.subject))?.checks ?? [];
    }
    const diags = memberHosts
      .map((h) => recheckByHost[h] ?? diagnosisOf(status, h))
      .filter((d): d is RouteDiagnosis => Boolean(d));
    const badDiag = diags.find((d) => d.checks.some((c) => c.status === "bad")) ?? diags[0];
    return badDiag?.checks ?? [];
  }, [isDomainDown, item?.subject, memberHosts, recheckByHost, status]);

  const selectedPath =
    item && !item.isSummary
      ? alertDestination(
          item.source,
          item.subject,
          alerts?.custom_rules?.some((c) => c.name === item.source),
        )
      : null;

  const badge = historyStateBadge(state);
  const headerTime =
    state === "notice"
      ? formatShortClock(at)
      : state === "recover_only"
        ? `${formatShortClock(recoverAt ?? at)} 恢复`
        : fireAt != null
          ? `${formatShortClock(fireAt)} 起`
          : formatShortClock(at);

  const reasonText = item
    ? extractAlertReason(item.body)
    : group
      ? extractAlertReason(group.members[0]?.body)
      : null;

  const gateway = item?.gateway ?? item?.meta?.gateway ?? null;
  const facts: [string, string][] = target
    ? [
        ...(gateway ? ([["入口", gateway]] as [string, string][]) : []),
        ...(item?.subject ? ([["对象", item.subject]] as [string, string][]) : []),
        ...(state === "notice"
          ? ([["时间", formatShortClock(at)]] as [string, string][])
          : [
              ...(fireAt != null
                ? ([["开始时间", formatShortClock(fireAt)]] as [string, string][])
                : []),
              ...(recoverAt != null
                ? ([["恢复时间", formatShortClock(recoverAt)]] as [string, string][])
                : []),
              ...(dur ? ([["持续时长", dur]] as [string, string][]) : []),
            ]),
        ["规则", nameOf(source)],
        ...(item?.skipped ? ([["未推送原因", item.skipped]] as [string, string][]) : []),
      ]
    : [];

  const rawDetailText = item
    ? [`规则：${item.source}`, item.body?.trim() || null].filter(Boolean).join("\n\n")
    : group
      ? [`规则：${group.source}`, group.members[0]?.body?.trim() || null]
          .filter(Boolean)
          .join("\n\n")
      : "";

  const primaryKind =
    item && !item.isSummary && ban.hasOffenders
      ? "ban"
      : isDomainDown
        ? "recheck"
        : selectedPath
          ? "nav"
          : "none";

  const showAllMembers = Boolean(expandedKeys[targetKey]) || members.length <= 6;
  const visibleMembers = showAllMembers ? members : members.slice(0, 5);

  return (
    <>
      <Sheet open={Boolean(target)} onOpenChange={(o) => !o && onClose()}>
        <SheetContent className="w-full sm:max-w-lg flex flex-col gap-0 p-0">
          {target && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                {target.parent && (
                  <div className="mb-1">
                    <BackLink label="返回合并记录" onClick={onBackToParent} />
                  </div>
                )}
                <SheetTitle className="pr-8 wrap-anywhere">{title}</SheetTitle>
                <SheetDescription className="flex flex-wrap items-center gap-2">
                  <StatusBadge tone={badge.tone} text={badge.text} />
                  {headerTime && <span className="tabular-nums">{headerTime}</span>}
                </SheetDescription>
              </SheetHeader>

              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
                {reasonText && (
                  <p className="text-sm leading-6 text-foreground wrap-anywhere">{reasonText}</p>
                )}
                {isDomainDown && (
                  <DomainChecksSection
                    checks={domainChecks}
                    error={recheckError}
                    progress={groupProgress}
                  />
                )}
                <FactsBox items={facts} />
                {item && !item.isSummary && ban.hasPanel && (
                  <InboxOffenders
                    meta={item.meta}
                    subject={item.subject}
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
                {members.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-medium text-muted-foreground">
                      包含记录（{members.length}）
                    </div>
                    <div className="rounded-lg border divide-y text-sm overflow-hidden">
                      {visibleMembers.map((m) => {
                        const mBadge = historyStateBadge(m.state);
                        const mDur = durationText(
                          m.state,
                          m.isLiveFiring,
                          m.durationMs,
                          m.fireAt,
                          nowMs,
                        );
                        return (
                          <button
                            key={m.id}
                            type="button"
                            onClick={() => onSelectMember(m, target)}
                            className="w-full px-3 py-2 flex items-center justify-between gap-3 text-left hover:bg-accent/40 transition-colors cursor-pointer"
                          >
                            <span className="font-mono text-xs truncate min-w-0">
                              {m.subject || m.title}
                            </span>
                            <span className="flex items-center gap-2 shrink-0">
                              <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                                {mDur ? `${mBadge.text} · ${mDur}` : mBadge.text}
                              </span>
                              <ChevronRight className="size-3.5 text-muted-foreground shrink-0" />
                            </span>
                          </button>
                        );
                      })}
                      {!showAllMembers && (
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedKeys((prev) => ({ ...prev, [targetKey]: true }))
                          }
                          className="w-full px-3 py-2 text-left text-xs text-primary hover:bg-accent/40 cursor-pointer"
                        >
                          展开其余 {members.length - 5} 条
                        </button>
                      )}
                    </div>
                  </div>
                )}
                <RawDetailSection text={rawDetailText} />
              </div>

              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
                <DrawerMoreMenu
                  rule={source}
                  ruleName={nameOf(source)}
                  subject={item?.subject}
                  navigatePath={primaryKind === "nav" ? null : selectedPath}
                  navigateLabel="前往查看"
                  onOpenRule={
                    onOpenRule && source !== "daily_digest"
                      ? () => {
                          onClose();
                          onOpenRule(source);
                        }
                      : undefined
                  }
                  onNavigateDone={onClose}
                  onDone={onRefresh}
                  allowRemediation={state === "firing"}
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
                      {ban.banBusy
                        ? "封禁中…"
                        : `封禁所选 IP（${ban.selectedOffenders.length}）`}
                    </Button>
                  )}
                  {primaryKind === "recheck" && (
                    <Button
                      type="button"
                      size="sm"
                      disabled={rechecking}
                      onClick={() =>
                        void runRecheck(item?.subject ? [item.subject] : memberHosts)
                      }
                    >
                      <RefreshCw className={cn("size-3.5", rechecking && "animate-spin")} />
                      {rechecking
                        ? groupProgress
                          ? `检测中 ${groupProgress.done}/${groupProgress.total}`
                          : "检测中…"
                        : "重新检测"}
                    </Button>
                  )}
                  {primaryKind === "nav" && selectedPath && (
                    <Button
                      type="button"
                      size="sm"
                      onClick={() => {
                        onClose();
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
    </>
  );
}
