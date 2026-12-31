import { useMemo, useState } from "react";
import { ArrowRight, Check, RefreshCw } from "lucide-react";
import { useActions } from "@/components/actions";
import { BackLink } from "@/components/EmptyState";
import { diagnosisOf } from "@/components/health";
import { issueDestination } from "@/components/issues";
import { StatusBadge, type UiTone } from "@/components/StatusBits";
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
  formatShortClock,
  resolveDrawerTarget,
  severityLabel,
  type InboxGroupEntry,
  type InboxSeverity,
} from "@/lib/alertView";
import { cn } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import type { RouteDiagnosis, ServiceView, Status } from "@/types";
import { DrawerMoreMenu } from "./drawer-more-menu";
import {
  DomainChecksSection,
  FactsBox,
  HighImpactBanConfirm,
  MembersListSection,
  RawDetailSection,
} from "./drawer-sections";
import { InboxPorts } from "./inbox-ports";
import { InboxOffenders } from "./inbox-offenders";
import {
  buildItemFacts,
  groupDisplayReason,
  isDomainDownItem,
  isServiceUpdateItem,
  itemDisplayReason,
  type DrawerTarget,
  type InboxItem,
} from "./types";
import {
  toggleAlertAckBatch,
  useDomainRecheck,
  useOffenderBanControl,
} from "./use-drawer-actions";

const SEV_TONE: Record<InboxSeverity, UiTone> = {
  error: "bad",
  warn: "warn",
  update: "idle",
};

/** 待处理详情抽屉：支持单条/合并项、成员下钻返回、轮询保活与已恢复态。 */
export function InboxDrawer({
  target,
  liveItems,
  canJudgeRecovered,
  status,
  onClose,
  onSelectMember,
  onBackToGroup,
  onRefresh,
  onUpgradeServices,
}: {
  target: DrawerTarget | null;
  liveItems: readonly InboxItem[];
  canJudgeRecovered: boolean;
  status: Status | null | undefined;
  onClose: () => void;
  onSelectMember: (member: InboxItem, group: InboxGroupEntry<InboxItem>) => void;
  onBackToGroup: () => void;
  onRefresh: () => void;
  onUpgradeServices: (services: ServiceView[]) => void;
}) {
  const { guardedNavigate } = useShell();
  const actions = useActions();
  const [ackBusy, setAckBusy] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});

  const targetKey = target?.key ?? "";
  const { rechecking, recheckError, recheckByHost, groupProgress, runRecheck } =
    useDomainRecheck(targetKey, onRefresh);

  const resolved = useMemo(
    () => resolveDrawerTarget(target, liveItems, { canJudgeRecovered }),
    [target, liveItems, canJudgeRecovered],
  );

  const singleItem = resolved?.kind === "item" ? resolved.item : null;
  const groupEntry = resolved?.kind === "group" ? resolved.group : null;
  const recovered = Boolean(resolved?.recovered);

  const ban = useOffenderBanControl({
    resetKey: targetKey,
    open: Boolean(target),
    meta: singleItem?.meta,
    rule: singleItem?.alert?.rule,
    subject: singleItem?.targetObj,
    status,
  });

  const domainChecks = useMemo(() => {
    if (singleItem && isDomainDownItem(singleItem)) {
      return (recheckByHost[singleItem.targetObj] ?? diagnosisOf(status, singleItem.targetObj))?.checks ?? [];
    }
    if (groupEntry && groupEntry.code === "domain_down") {
      const diags = groupEntry.members
        .map((m) => recheckByHost[m.targetObj] ?? diagnosisOf(status, m.targetObj))
        .filter((d): d is RouteDiagnosis => Boolean(d));
      const badDiag = diags.find((d) => d.checks.some((c) => c.status === "bad")) ?? diags[0];
      return badDiag?.checks ?? [];
    }
    return [];
  }, [singleItem, groupEntry, recheckByHost, status]);

  const handleAck = async () => {
    if (ackBusy || !resolved || recovered) return;
    setAckBusy(true);
    try {
      if (singleItem?.alert) {
        const res = await toggleAlertAckBatch({
          targets: [singleItem.alert],
          unack: singleItem.acked,
          onRefresh,
        });
        if (res.failedCount === 0) onClose();
      } else if (groupEntry) {
        const unack = groupEntry.members.every((m) => m.acked);
        const targets = groupEntry.members
          .filter((m) => Boolean(m.alert) && (unack ? m.acked : !m.acked))
          .map((m) => m.alert!);
        const res = await toggleAlertAckBatch({ targets, unack, onRefresh });
        if (res.failedCount === 0 && res.okCount > 0) onClose();
      }
    } finally {
      setAckBusy(false);
    }
  };

  const title = singleItem ? singleItem.title : (groupEntry?.title ?? "");
  const severity: InboxSeverity = singleItem ? singleItem.severity : (groupEntry?.severity ?? "warn");
  const isAcked = singleItem ? singleItem.acked : Boolean(groupEntry?.members.every((m) => m.acked));
  const since = singleItem ? singleItem.since : groupEntry?.earliestSince;
  const reasonText = singleItem
    ? itemDisplayReason(singleItem, status)
    : groupEntry
      ? groupDisplayReason(groupEntry, status)
      : "";
  const facts: [string, string][] = singleItem
    ? buildItemFacts(singleItem, status)
    : groupEntry
      ? [
          ...(groupEntry.group ? ([["入口", groupEntry.group]] as [string, string][]) : []),
          ...(groupEntry.members[0]?.summary ? ([["规则", groupEntry.members[0].summary]] as [string, string][]) : []),
        ]
      : [];

  const isDomainDown = singleItem ? isDomainDownItem(singleItem) : groupEntry?.code === "domain_down";
  const singleUpdateSvc =
    singleItem && isServiceUpdateItem(singleItem)
      ? status?.services.find((s) => s.name === singleItem.targetObj) ?? null
      : null;
  const groupUpdateSvcs =
    groupEntry && (groupEntry.code === "update_available" || groupEntry.code === "tag_available")
      ? [...new Set(groupEntry.members.map((m) => m.targetObj))]
          .map((n) => status?.services.find((s) => s.name === n))
          .filter((s): s is ServiceView => Boolean(s))
      : [];

  const portServers = singleItem?.issue?.code === "exposed_port" ? [singleItem.targetObj]
    : groupEntry?.code === "exposed_port" ? groupEntry.members.map((m) => m.targetObj) : null;
  const portGroup = groupEntry?.code === "port_blocked";
  const fallbackPath = singleItem
    ? singleItem.targetPath
    : portGroup
      ? "/servers"
      : groupEntry?.members[0]?.targetPath ?? "/inbox";
  const fallbackLabel = singleItem?.issue
    ? issueDestination(singleItem.issue).label
    : portGroup
      ? "核对端口"
      : "前往查看";

  const primaryKind = recovered
    ? "none"
    : ban.hasOffenders
      ? "ban"
      : isDomainDown
        ? "recheck"
        : singleUpdateSvc || groupUpdateSvcs.length > 0
          ? "upgrade"
          : singleItem?.issue?.code === "agent_outdated"
            ? "agent"
            : singleItem?.issue?.code === "pending_changes"
              ? "pending"
              : singleItem?.issue?.code === "pending_server_removal" && singleItem.issue.subject
                ? "force_remove"
                : fallbackPath !== "/inbox"
                  ? "nav"
                  : "none";

  const canAck =
    !recovered &&
    (Boolean(singleItem?.alert) || Boolean(groupEntry?.members.some((m) => Boolean(m.alert))));

  const rawDetailText = singleItem
    ? [singleItem.alert ? `规则：${singleItem.alert.rule}` : null, singleItem.issue ? `代码：${singleItem.issue.code}` : null, singleItem.body?.trim() || null]
        .filter(Boolean)
        .join("\n\n")
    : groupEntry
      ? [groupEntry.code ? `标识：${groupEntry.code}` : null, groupEntry.members[0]?.body?.trim() || null]
          .filter(Boolean)
          .join("\n\n")
      : "";

  return (
    <>
      <Sheet open={Boolean(target)} onOpenChange={(o) => !o && onClose()}>
        <SheetContent className="w-full sm:max-w-lg flex flex-col gap-0 p-0">
          {resolved && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                {target?.parentSnapshot && (
                  <div className="mb-1">
                    <BackLink label="返回合并项" onClick={onBackToGroup} />
                  </div>
                )}
                <SheetTitle className="pr-8 wrap-anywhere">{title}</SheetTitle>
                <SheetDescription className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={recovered ? "ok" : isAcked ? "idle" : SEV_TONE[severity]}
                    text={recovered ? "已恢复" : isAcked ? "已知" : severityLabel(severity)}
                  />
                  {since != null && <span className="tabular-nums">{formatShortClock(since)} 起</span>}
                </SheetDescription>
              </SheetHeader>

              {portServers && !recovered ? (
                <InboxPorts key={targetKey} servers={portServers} onRefresh={onRefresh} onClose={onClose} />
              ) : <>
              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
                {reasonText && <p className="text-sm leading-6 text-foreground wrap-anywhere">{reasonText}</p>}
                {isDomainDown && (
                  <DomainChecksSection checks={domainChecks} error={recheckError} progress={groupProgress} />
                )}
                <FactsBox items={facts} />
                {singleItem && ban.hasPanel && (
                  <InboxOffenders
                    meta={singleItem.meta}
                    subject={singleItem.targetObj}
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
                {groupEntry && (
                  <MembersListSection
                    group={groupEntry}
                    status={status}
                    recheckByHost={recheckByHost}
                    expanded={Boolean(expandedGroups[groupEntry.key])}
                    onExpand={() => setExpandedGroups((prev) => ({ ...prev, [groupEntry.key]: true }))}
                    onSelectMember={(m) => onSelectMember(m, groupEntry)}
                  />
                )}
                {primaryKind !== "upgrade" && <RawDetailSection text={rawDetailText} />}
              </div>

              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
                <DrawerMoreMenu
                  rule={singleItem?.alert?.rule ?? groupEntry?.members.find((m) => m.alert)?.alert?.rule}
                  ruleName={singleItem?.summary ?? groupEntry?.members[0]?.summary}
                  subject={singleItem?.targetObj}
                  navigatePath={primaryKind === "nav" ? null : fallbackPath}
                  navigateLabel={fallbackLabel}
                  onNavigateDone={onClose}
                  onDone={onRefresh}
                  allowRemediation={!recovered}
                />
                <div className="flex items-center gap-2 ml-auto">
                  {canAck && (
                    <Button type="button" variant="outline" size="sm" disabled={ackBusy} onClick={() => void handleAck()}>
                      <Check className="size-3.5" />
                      {isAcked ? "取消已知" : "标为已知"}
                    </Button>
                  )}
                  {primaryKind === "ban" && (
                    <Button type="button" variant="destructive" size="sm" disabled={ban.selectedOffenders.length === 0 || ban.banBusy} onClick={ban.triggerBan}>
                      {ban.banBusy ? "封禁中…" : `封禁所选 IP（${ban.selectedOffenders.length}）`}
                    </Button>
                  )}
                  {primaryKind === "recheck" && (
                    <Button
                      type="button"
                      size="sm"
                      disabled={rechecking}
                      onClick={() => void runRecheck(singleItem ? [singleItem.targetObj] : (groupEntry?.members.map((m) => m.targetObj) ?? []))}
                    >
                      <RefreshCw className={cn("size-3.5", rechecking && "animate-spin")} />
                      {rechecking ? (groupProgress ? `检测中 ${groupProgress.done}/${groupProgress.total}` : "检测中…") : "重新检测"}
                    </Button>
                  )}
                  {primaryKind === "upgrade" && (
                    <Button type="button" size="sm" onClick={() => { onClose(); onUpgradeServices(singleUpdateSvc ? [singleUpdateSvc] : groupUpdateSvcs); }}>
                      升级
                    </Button>
                  )}
                  {primaryKind === "agent" && singleItem && (
                    <Button type="button" size="sm" onClick={() => { onClose(); actions.upgradeAgent(singleItem.targetObj); }}>
                      升级 agent
                    </Button>
                  )}
                  {primaryKind === "pending" && (
                    <Button type="button" size="sm" onClick={() => { onClose(); actions.plan({ title: "执行未完成的改动", changes: [] }); }}>
                      预览改动
                    </Button>
                  )}
                  {primaryKind === "force_remove" && singleItem?.issue?.subject && (
                    <Button
                      type="button"
                      variant="destructive"
                      size="sm"
                      onClick={() => {
                        const srv = singleItem.issue!.subject!.name;
                        onClose();
                        actions.plan({ title: `强制移除服务器 ${srv} 的残留记录`, forceRemove: { kind: "server", name: srv } });
                      }}
                    >
                      预览强制移除
                    </Button>
                  )}
                  {primaryKind === "nav" && (
                    <Button type="button" size="sm" onClick={() => { onClose(); guardedNavigate(fallbackPath); }}>
                      {fallbackLabel}
                      <ArrowRight className="size-3.5" />
                    </Button>
                  )}
                </div>
              </SheetFooter>
              </>}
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
