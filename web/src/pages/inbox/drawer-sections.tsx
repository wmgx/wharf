import { ChevronRight } from "lucide-react";
import { ErrorNote } from "@/components/common";
import { ConfirmDialog } from "@/components/kit";
import { StatusDot, type UiTone } from "@/components/StatusBits";
import {
  domainDoctorLayerLabel,
  isRouteDiagnosisHealthy,
  type InboxGroupEntry,
} from "@/lib/alertView";
import { cn } from "@/lib/utils";
import type { AlertOffenderIp, CheckStatus, DoctorCheck, RouteDiagnosis, Status } from "@/types";
import { memberListTitle, memberSubLabel, type InboxItem } from "./types";

const CHECK_TONE: Record<CheckStatus, UiTone> = {
  ok: "ok",
  warn: "warn",
  bad: "bad",
  skip: "idle",
};

export interface GroupRecheckProgress {
  done: number;
  total: number;
  ok: number;
  fail: number;
}

/** 域名分层检查结果区（待处理抽屉与告警记录抽屉共用，出问题层高亮红底红字）。 */
export function DomainChecksSection({
  checks,
  error,
  progress,
}: {
  checks: readonly DoctorCheck[];
  error?: unknown;
  progress?: GroupRecheckProgress | null;
}) {
  if (!checks.length && !error && !progress) return null;
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-medium text-muted-foreground">
        <span>检查结果</span>
        {progress && (
          <span className="tabular-nums font-normal">
            已检测 {progress.done}/{progress.total}（恢复 {progress.ok}，异常 {progress.fail}）
          </span>
        )}
      </div>
      <ErrorNote error={error} />
      {checks.length > 0 && (
        <div className="rounded-lg border divide-y text-sm">
          {checks.map((c, idx) => (
            <div
              key={`${c.layer}-${idx}`}
              className={cn(
                "px-3 py-2 flex items-center gap-2.5",
                c.status === "bad" && "bg-destructive/5",
              )}
            >
              <StatusDot tone={CHECK_TONE[c.status] ?? "idle"} className="size-2" />
              <span className="shrink-0">{domainDoctorLayerLabel(c.layer)}</span>
              <span
                className={cn(
                  "min-w-0 flex-1 text-right wrap-anywhere",
                  c.status === "bad"
                    ? "text-destructive font-medium"
                    : "text-muted-foreground",
                )}
              >
                {c.detail}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** 抽屉关键信息键值卡片（空数据时不渲染）。 */
export function FactsBox({ items }: { items: readonly [string, string][] }) {
  if (!items.length) return null;
  return (
    <div className="rounded-lg border divide-y text-sm">
      {items.map(([k, v]) => (
        <div key={k} className="px-3 py-2 flex items-center justify-between gap-3">
          <span className="text-muted-foreground shrink-0">{k}</span>
          <span className="text-right min-w-0 wrap-anywhere">{v}</span>
        </div>
      ))}
    </div>
  );
}

/** 合并项成员列表：超过 6 个先显示 5 个，点击成员进入该成员详情。 */
export function MembersListSection({
  group,
  status,
  recheckByHost,
  expanded,
  onExpand,
  onSelectMember,
}: {
  group: InboxGroupEntry<InboxItem>;
  status: Status | null | undefined;
  recheckByHost: Record<string, RouteDiagnosis>;
  expanded: boolean;
  onExpand: () => void;
  onSelectMember: (member: InboxItem) => void;
}) {
  const updates = group.code === "update_available";
  const showAll = expanded || group.members.length <= 6;
  const visible = showAll ? group.members : group.members.slice(0, 5);
  return (
    <div className="space-y-2">
      <div className="text-xs font-medium text-muted-foreground">
        {memberListTitle(group.code)}（{group.members.length}）
      </div>
      <div className="rounded-lg border divide-y text-sm overflow-hidden">
        {visible.map((m) => {
          const sub = memberSubLabel(m, status, recheckByHost);
          const liveDiag = recheckByHost[m.targetObj];
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => onSelectMember(m)}
              className="w-full px-3 py-2 flex items-center justify-between gap-3 text-left hover:bg-accent/40 transition-colors cursor-pointer"
            >
              <span className="flex items-center gap-2 min-w-0">
                {liveDiag && (
                  <StatusDot
                    tone={isRouteDiagnosisHealthy(liveDiag) ? "ok" : "bad"}
                    className="size-1.5"
                  />
                )}
                <span className={cn("font-mono text-xs", updates ? "wrap-anywhere" : "truncate")}>{m.targetObj}</span>
              </span>
              <span className="flex items-center gap-1.5 shrink-0 max-w-[55%]">
                {sub && (
                  <span className={cn("font-mono text-xs text-muted-foreground", updates ? "min-w-0 wrap-anywhere" : "truncate")}>
                    {sub}
                  </span>
                )}
                <ChevronRight className="size-3.5 text-muted-foreground shrink-0" />
              </span>
            </button>
          );
        })}
        {!showAll && (
          <button
            type="button"
            onClick={onExpand}
            className="w-full px-3 py-2 text-left text-xs text-primary hover:bg-accent/40 cursor-pointer"
          >
            展开其余 {group.members.length - 5} 个
          </button>
        )}
      </div>
    </div>
  );
}

/** 技术详情折叠块（规则 id、问题代码与原始 body）。 */
export function RawDetailSection({ text }: { text: string }) {
  if (!text.trim()) return null;
  return (
    <details className="text-meta text-muted-foreground">
      <summary className="cursor-pointer">技术详情</summary>
      <pre className="mt-2 max-h-56 overflow-y-auto rounded-lg border bg-muted/30 p-3 font-mono whitespace-pre-wrap break-words">
        {text}
      </pre>
    </details>
  );
}

/** 选全局或永久封禁时的确认弹窗（写清影响范围与涉及 IP）。 */
export function HighImpactBanConfirm({
  open,
  busy,
  selectedOffenders,
  impactDescription,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  busy: boolean;
  selectedOffenders: readonly AlertOffenderIp[];
  impactDescription: string;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <ConfirmDialog
      open={open}
      title={`封禁 ${selectedOffenders.length} 个来源 IP？`}
      confirmText="确认封禁"
      danger
      busy={busy}
      onCancel={onCancel}
      onConfirm={onConfirm}
    >
      <div className="space-y-2">
        <p>{impactDescription}</p>
        <p className="font-mono text-xs text-muted-foreground break-all">
          {selectedOffenders.map((o) => o.ip).join("、")}
        </p>
      </div>
    </ConfirmDialog>
  );
}
