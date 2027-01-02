import { FirewallWatch } from "@/components/FirewallWatch";
import { ConfirmDialog } from "@/components/kit";
import { useActions, useArmed } from "@/components/actions";
import { ArrowLeftIcon, CheckIcon, CircleIcon, EllipsisIcon, LoaderIcon, MinusIcon, RotateCwIcon, ShieldAlertIcon, XIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { CreatePrice, RotatePrice } from "@/components/CloudPrice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Textarea } from "@/components/ui/textarea";
import { useIsMobile } from "@/hooks/use-mobile";
import {
  computePlanProtection,
  createReplanResetState,
  executeApplyFlow,
  isActiveArmed,
  isNoteDirty,
  isTimeoutOrNetworkError,
  nextPollDelayMs,
  recheckSubmittedPlan,
  undoBlocked,
  type ForceRemove,
  type PlanReqBody,
} from "@/lib/planFlowState";
import { PLAN_ACTION_META, PLAN_LAYER_LABELS, formatPlanAddress } from "@/lib/planDisplay";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { ArmedApplyView, Change, CloudPlanAction, Plan, PlanDetail, ProtectionPlan, Run, ServiceAction, StepStatus, TaskMovePlan, TaskRestorePlan, UndoStatusView } from "@/types";
import type { FieldChange } from "@/types.gen";
import { ErrorNote, Notice } from "./common";

const IMPACT: Record<string, { text: string; cls: string }> = {
  restart: { text: "重启", cls: "bg-warning/10 text-warning" },
  downtime: { text: "停服", cls: "bg-warning/10 text-warning" },
  remove: { text: "删除", cls: "bg-destructive/10 text-destructive" },
  data_loss: { text: "丢数据", cls: "bg-destructive/10 text-destructive" },
  overwrite: { text: "覆盖", cls: "bg-destructive/10 text-destructive" },
  public: { text: "公开", cls: "bg-primary/10 text-primary" },
  lockout: { text: "可能失联", cls: "bg-destructive/10 text-destructive" },
  privilege: { text: "提权", cls: "bg-destructive/10 text-destructive" },
};

type Stage = "planning" | "review" | "running" | "done";

function nextStepsForPlan(plan: Plan | null): { label: string; to: string }[] {
  if (!plan?.items.length) return [];
  const out: { label: string; to: string }[] = [];
  const seen = new Set<string>();
  const add = (label: string, to: string) => {
    if (!seen.has(to)) {
      seen.add(to);
      out.push({ label, to });
    }
  };
  for (const it of plan.items) {
    if (it.action === "delete") continue;
    const [kind, ...rest] = it.address.split("/");
    const name = rest.join("/");
    if (!name) continue;
    if (kind === "service") {
      add("查看服务状态", `/services/${encodeURIComponent(name)}`);
      add("看日志", `/services/${encodeURIComponent(name)}?tab=logs`);
    } else if (kind === "server") {
      add("查看服务器", `/servers/${encodeURIComponent(name)}`);
    } else if (kind === "route") {
      add("查看域名", `/domains/${encodeURIComponent(name)}`);
    } else if (kind === "gateway") {
      add("查看网关", `/gateways/${encodeURIComponent(name)}`);
    } else if (kind === "edge") {
      add("查看边缘应用", `/edge/${encodeURIComponent(name)}`);
    } else if (kind === "task") {
      add("查看任务", `/tasks/${encodeURIComponent(name)}`);
    }
  }
  return out.slice(0, 3);
}

/**
 * 页面上所有计划变更都走这里：生成计划 → 核对影响/备注/高危项 → 执行 → 看步骤与日志。
 */
export function PlanFlow({
  preparedPlan,
  undoPlanId,
  changes,
  forceRemove,
  onForceRemove,
  protection,
  cloud,
  serviceAction,
  taskMove,
  taskRestore,
  runId,
  allowArmed = true,
  onStarted,
  onFinished,
  onBack,
  onClose,
}: {
  preparedPlan?: Plan;
  undoPlanId?: string;
  changes?: Change[];
  forceRemove?: ForceRemove;
  onForceRemove?: () => void;
  protection?: ProtectionPlan["protection"];
  cloud?: CloudPlanAction;
  serviceAction?: ServiceAction;
  taskMove?: TaskMovePlan;
  taskRestore?: TaskRestorePlan;
  runId?: string;
  /** 仅明确支持超时自动回滚的可逆操作或保护计划才允许带保险执行 */
  allowArmed?: boolean;
  onStarted?: (runId: string) => void;
  onFinished?: (run: Run) => void;
  onBack?: () => void;
  onClose?: () => void;
}) {
  const actions = useActions();
  const { armed, refreshArmed } = useArmed();
  const { refresh: refreshStatus } = useStatus();
  const nav = useNavigate();
  const mobile = useIsMobile();
  const [stage, setStage] = useState<Stage>(runId ? "running" : preparedPlan ? "review" : "planning");
  const [plan, setPlan] = useState<Plan | null>(preparedPlan ?? null);
  const [run, setRun] = useState<Run | null>(null);
  const [activeRunId, setActiveRunId] = useState<string | null>(runId ?? null);
  const [error, setError] = useState<unknown>(null);
  const [runPollError, setRunPollError] = useState<unknown>(null);
  const [uncertainPlanId, setUncertainPlanId] = useState<string | null>(null);
  const [rechecking, setRechecking] = useState(false);
  const [replanNotice, setReplanNotice] = useState<string | null>(null);
  const [pollNonce, setPollNonce] = useState(0);
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const [noteOpen, setNoteOpen] = useState(false);
  const [noteText, setNoteText] = useState(preparedPlan?.note ?? "");
  const [applying, setApplying] = useState(false);
  const isProtected = Boolean(protection);
  const [armedOpt, setArmedOpt] = useState(isProtected || Boolean(preparedPlan?.require_armed));
  const started = useRef(false);
  const finishedNotifiedRef = useRef<Set<string>>(new Set());
  const onStartedRef = useRef(onStarted);
  onStartedRef.current = onStarted;
  const onFinishedRef = useRef(onFinished);
  onFinishedRef.current = onFinished;

  const buildPlanBody = useCallback(
    (note?: string): PlanReqBody => {
      if (forceRemove) return { force_remove: forceRemove, note };
      if (taskMove) return note ? { ...taskMove, note } : taskMove;
      if (taskRestore) return note ? { ...taskRestore, note } : taskRestore;
      const base: PlanReqBody = cloud
        ? { cloud }
        : protection
          ? { protection }
          : serviceAction
            ? { service_action: serviceAction }
            : { changes: changes ?? [] };
      return note ? { ...base, note } : base;
    },
    [changes, cloud, forceRemove, protection, serviceAction, taskMove, taskRestore],
  );

  const applyRunSnapshot = useCallback((next: Run) => {
    setRun(next);
    setActiveRunId(next.run_id);
    setRunPollError(null);
    if (next.status !== "running") {
      setStage("done");
      refreshArmed();
      if (!finishedNotifiedRef.current.has(next.run_id)) {
        finishedNotifiedRef.current.add(next.run_id);
        onFinishedRef.current?.(next);
      }
    } else {
      setStage("running");
    }
  }, [refreshArmed]);

  const requestPlan = useCallback(async (note?: string) => {
    setStage("planning");
    setError(null);
    setPlan(null);
    setRun(null);
    setActiveRunId(null);
    setReplanNotice(null);
    setConfirmed(new Set());
    setArmedOpt(isProtected);
    try {
      const next = undoPlanId
        ? await api.post<Plan>("/api/undo", { expected_plan_id: undoPlanId })
        : await api.planReq(buildPlanBody(note));
      setPlan(next);
      setNoteText(next.note ?? "");
      setArmedOpt(isProtected || Boolean(next.require_armed));
      setStage("review");
    } catch (e) {
      setError(e);
    }
  }, [buildPlanBody, isProtected, undoPlanId]);

  useEffect(() => {
    if (started.current || preparedPlan) return;
    started.current = true;
    if (runId) {
      setActiveRunId(runId);
      api
        .run(runId)
        .then(applyRunSnapshot)
        .catch((e) => setRunPollError(e));
      return;
    }
    void requestPlan();
  }, [runId, preparedPlan, requestPlan, applyRunSnapshot]);

  useEffect(() => {
    if (stage !== "running" || !activeRunId) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let failures = 0;

    const tick = async () => {
      try {
        const next = await api.run(activeRunId);
        if (cancelled) return;
        failures = 0;
        applyRunSnapshot(next);
        if (next.status === "running") {
          timer = setTimeout(tick, nextPollDelayMs(0));
        }
      } catch (e) {
        if (cancelled) return;
        failures += 1;
        setRunPollError(e);
        timer = setTimeout(tick, nextPollDelayMs(failures));
      }
    };

    timer = setTimeout(tick, nextPollDelayMs(0));
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [activeRunId, stage, pollNonce, applyRunSnapshot]);

  const noteDirty = isNoteDirty(plan, noteText);
  const hasActiveArmed = isActiveArmed(armed);
  const effectiveAllowArmed = allowArmed && !undoPlanId;
  const { needs, required, canArm, armedBlockedByActive, useArmed: useArmedPlan } = computePlanProtection(
    plan,
    isProtected,
    effectiveAllowArmed,
    armedOpt,
    hasActiveArmed,
  );
  const allConfirmed = needs.every((a) => confirmed.has(a));
  const hasPreflightBlockers = !plan?.preflight_exempt && (plan?.preflight ?? []).some((f) => f.level === "will_fail");
  const applyLocked = uncertainPlanId !== null && uncertainPlanId === plan?.plan_id;

  const apply = async () => {
    if (!plan || applying || applyLocked || (!noteDirty && hasPreflightBlockers)) return;
    setApplying(true);
    setError(null);
    setReplanNotice(null);
    try {
      const outcome = await executeApplyFlow({
        plan,
        noteText,
        confirmed,
        isProtected,
        allowArmed: effectiveAllowArmed,
        armedOpt,
        hasActiveArmed,
        buildPlanBody,
        deps: {
          planReq: api.planReq,
          applyReq: api.applyReq,
          getRun: api.run,
          listRecentRuns: (limit = 20) => api.get<Run[]>(`/api/runs?limit=${limit}`),
        },
        onStarted: (id) => {
          refreshArmed();
          onStartedRef.current?.(id);
        },
      });

      switch (outcome.kind) {
        case "replanned": {
          const reset = createReplanResetState(outcome.plan, isProtected);
          setPlan(reset.plan);
          setNoteText(reset.plan.note ?? "");
          setConfirmed(reset.confirmed);
          setArmedOpt(reset.armedOpt);
          setStage(reset.stage);
          setUncertainPlanId(null);
          setReplanNotice(reset.replanNotice);
          return;
        }
        case "replan_failed":
        case "apply_failed":
          setError(outcome.error);
          return;
        case "recovered":
        case "run_loaded":
          setUncertainPlanId(null);
          applyRunSnapshot(outcome.run);
          return;
        case "uncertain":
          setUncertainPlanId(outcome.planId);
          setError(outcome.error);
          return;
        case "run_read_failed":
          setUncertainPlanId(null);
          setActiveRunId(outcome.runId);
          setStage("running");
          setRunPollError(outcome.error);
          return;
      }
    } finally {
      setApplying(false);
    }
  };

  const recheckUnknown = async () => {
    if (!uncertainPlanId || rechecking) return;
    setRechecking(true);
    setError(null);
    try {
      const outcome = await recheckSubmittedPlan(
        uncertainPlanId,
        (limit = 20) => api.get<Run[]>(`/api/runs?limit=${limit}`),
      );
      if (outcome.kind === "found") {
        setUncertainPlanId(null);
        onStartedRef.current?.(outcome.run.run_id);
        applyRunSnapshot(outcome.run);
      } else if (outcome.kind === "error") {
        setError(outcome.error);
      }
    } finally {
      setRechecking(false);
    }
  };

  const failed = run?.status === "failed" || run?.status === "cancelled";
  const links = stage === "done" ? [...nextStepsForPlan(plan), { label: "操作记录", to: "/observe?tab=runs" }] : [];
  const go = (to: string) => { onClose?.(); nav(to); };
  const forcePreview = onForceRemove && !applyLocked && (
    <Button variant="outline" className="text-destructive" disabled={applying} onClick={onForceRemove}>
      预览强制移除
    </Button>
  );

  return (
    <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
      <div className="flex-1 min-h-0 overflow-y-auto p-4">
        <div className="grid gap-4">
      <Steps stage={stage} failed={failed} />
      {stage === "planning" && !error && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <LoaderIcon className="size-4 animate-spin" />
          正在对比配置和现实…
        </p>
      )}
      <ErrorNote error={error ?? runPollError} />
      {replanNotice && stage === "review" && (
        <Notice kind="warn">{replanNotice}</Notice>
      )}
      {applyLocked && (
        <Notice kind="warn">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>提交响应超时，执行结果未知（计划 {uncertainPlanId}）。已禁用重复提交，请先回查状态。</span>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="xs" variant="outline" disabled={rechecking} onClick={recheckUnknown}>
                {rechecking ? "回查中…" : "重新回查状态"}
              </Button>
              <Button size="xs" variant="outline" onClick={() => { onClose?.(); nav("/observe?tab=runs"); }}>
                查看操作记录
              </Button>
            </div>
          </div>
        </Notice>
      )}
      {busyRun(error) && (
        <Button variant="outline" size="sm" className="w-fit" onClick={() => actions.view(busyRun(error)!, "正在进行的执行")}>
          查看 {busyRun(error)} 在做什么
        </Button>
      )}

      {plan && stage === "review" && (
        <>
          {cloud?.action === "create" && plan.items.some((item) => item.layer === "cloud" && item.action === "create") && (
            <CreatePrice zone={cloud.zone} machine={cloud.machine_type} />
          )}
          {cloud?.action === "rotate_ip" && plan.items.length > 0 && (
            <RotatePrice zone={cloud.zone} reuse={!!cloud.address} />
          )}
          <PlanReview plan={plan} confirmed={confirmed} setConfirmed={setConfirmed} showAllWarnings={Boolean(forceRemove || cloud || preparedPlan || undoPlanId || changes?.length === 0)} />
          {(undoPlanId || preparedPlan) && plan.note && (
            <div className="text-xs text-muted-foreground">{plan.note}</div>
          )}
          {plan.items.length > 0 && !undoPlanId && (!preparedPlan || canArm) && (
            <div className="space-y-3 pt-1">
              {!preparedPlan && (
                noteOpen || noteText ? (
                  <div className="space-y-1.5">
                    <label className="text-xs font-medium text-muted-foreground">变更备注（选填，写入审计日志）</label>
                    <Textarea
                      rows={2}
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="记录本次修改原因"
                      className="text-xs resize-y"
                    />
                  </div>
                ) : (
                  <button type="button" onClick={() => setNoteOpen(true)} className="text-xs text-primary hover:underline cursor-pointer">
                    + 添加备注（写入审计日志）
                  </button>
                )
              )}

              {canArm && (
                <div className="rounded-lg border border-warning/40 bg-warning/5 p-3 text-xs space-y-2">
                  <div className="flex items-center gap-2 font-medium text-foreground">
                    <ShieldAlertIcon className="size-4 text-warning shrink-0" />
                    <span>{required ? "防失联保护（强制开启）" : "带保险执行（可选）"}</span>
                  </div>
                  <p className="text-muted-foreground">
                    执行后 3 分钟内未「确认保留」或发生断连，系统将自动回滚本次改动。
                  </p>
                  {!required && (
                    <label className={cn("flex items-center gap-2", armedBlockedByActive ? "opacity-60 cursor-not-allowed" : "cursor-pointer")}>
                      <Checkbox
                        checked={!armedBlockedByActive && armedOpt}
                        disabled={armedBlockedByActive}
                        onCheckedChange={(v) => setArmedOpt(v === true)}
                      />
                      <span>开启 3 分钟防失联自动回滚</span>
                    </label>
                  )}
                  {(armedBlockedByActive || (required && hasActiveArmed)) && armed && (
                    <p className="text-warning">
                      当前已有进行中的带保险变更（{armed.run_id}），需先确认保留或回滚。
                    </p>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}

      {stage === "running" && !run && !runPollError && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <LoaderIcon className="size-4 animate-spin" />
          正在读取执行记录…
        </p>
      )}
      {run && (run.status === "running" ||
        ((run.status === "failed" || run.status === "cancelled") &&
          run.steps.some((s) => {
            const d = s.error?.details;
            return typeof d === "object" && d !== null && "unconfirmed" in d && d.unconfirmed === true;
          }))) &&
        (cloud?.action === "firewall" || run.steps.some((s) => s.title.endsWith("入站规则"))) &&
        <FirewallWatch runId={run.run_id} />}
      {run && <RunView run={run} />}
      {(stage === "running" || stage === "done") && armed && ((run?.run_id && armed.run_id === run.run_id) || (plan?.plan_id && armed.plan_id === plan.plan_id)) && (
        <PlanArmedPanel
          armed={armed}
          onRefresh={() => {
            refreshArmed();
            refreshStatus();
          }}
        />
      )}
        </div>
      </div>

      {(stage === "review" || (stage === "planning" && !!error)) && (
        <div className="shrink-0 flex flex-wrap justify-end gap-2 border-t bg-background px-4 py-3">
          {forcePreview}
          {onBack && (
            <Button variant="outline" disabled={applying} onClick={onBack}>
              <ArrowLeftIcon />
              {undoPlanId || changes?.length === 0 ? "返回执行记录" : "返回修改"}
            </Button>
          )}
          {(!!error || hasPreflightBlockers) && !applyLocked && !preparedPlan && (
            <Button variant={plan ? "outline" : "default"} disabled={applying} onClick={() => requestPlan(noteText.trim() || undefined)}>
              {plan ? "重新规划" : "重试生成计划"}
            </Button>
          )}
          {plan && stage === "review" && plan.items.length > 0 && (
            <Button variant={forceRemove ? "destructive" : "default"} disabled={applying || applyLocked || (!noteDirty && (hasPreflightBlockers || !allConfirmed))} onClick={apply}>
              {applying
                ? "提交中…"
                : noteDirty
                  ? "更新备注并重新预览"
                  : hasPreflightBlockers
                    ? "校验阻断"
                    : undoPlanId
                    ? "确认回滚"
                    : forceRemove
                      ? "确认强制移除"
                      : useArmedPlan
                        ? "带保险执行"
                        : needs.length
                          ? "确认并执行"
                          : "确认执行"}
            </Button>
          )}
          {plan && stage === "review" && plan.items.length === 0 && onClose && (
            <Button variant="outline" onClick={onClose}>关闭</Button>
          )}
        </div>
      )}

      {(stage === "running" || stage === "done") && (
        <div className="shrink-0 flex flex-wrap items-center gap-2 border-t bg-background px-4 py-3 max-sm:gap-1 max-sm:px-3">
          {run?.plan_id && failed && (
            <RecoveryActions
              key={run.run_id}
              runId={run.run_id}
              planId={run.plan_id}
              onReplan={cloud || protection || serviceAction ? () => requestPlan(noteText.trim() || undefined) : undefined}
              onRetry={(id) => {
                setError(null);
                setRun(null);
                setActiveRunId(id);
                setStage("running");
                onStartedRef.current?.(id);
              }}
            />
          )}
          {stage === "running" && activeRunId && runPollError != null && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setRunPollError(null);
                setPollNonce((n) => n + 1);
              }}
            >
              重试读取
            </Button>
          )}
          {run?.status === "running" && (
            <Button variant="outline" size="sm" className="text-destructive" onClick={() => api.cancelRun(run.run_id).catch(setError)}>
              取消执行
            </Button>
          )}
          {stage === "done" && (
            <div className={cn("flex flex-wrap items-center gap-1", failed && "ml-auto")}>
              {failed && (mobile || links.length > 2 || onForceRemove) ? (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button size="icon-sm" variant="ghost" aria-label="更多操作"><EllipsisIcon /></Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    {links.map((s) => <DropdownMenuItem key={s.to} onSelect={() => go(s.to)}>{s.label}</DropdownMenuItem>)}
                    {run?.status === "failed" && onForceRemove && (
                      <DropdownMenuItem variant="destructive" onSelect={onForceRemove}>预览强制移除</DropdownMenuItem>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              ) : links.map((s) => (
                <Button key={s.to} size="sm" variant={failed ? "ghost" : "outline"} className={failed ? "px-2 text-muted-foreground" : undefined} onClick={() => go(s.to)}>
                  {s.label}
                </Button>
              ))}
            </div>
          )}
          {onClose && (
            <Button size="sm" variant={failed ? "outline" : "default"} className={failed ? "max-sm:px-2" : "ml-auto"} onClick={onClose}>
              {stage === "running" ? "放到后台继续" : run?.status === "succeeded" ? "完成" : "关闭"}
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

function PlanArmedPanel({ armed, onRefresh }: { armed: ArmedApplyView; onRefresh: () => void }) {
  const actions = useActions();
  const [left, setLeft] = useState(armed.remaining_secs ?? 0);
  const [busy, setBusy] = useState<"confirm" | "rollback" | null>(null);

  useEffect(() => {
    setLeft(armed.remaining_secs ?? 0);
    if (armed.status !== "pending_confirm") return;
    const timer = window.setInterval(() => setLeft((s) => Math.max(0, s - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [armed.remaining_secs, armed.status, armed.run_id]);

  const confirm = async () => {
    setBusy("confirm");
    try {
      await api.confirmArmed(armed.run_id);
      onRefresh();
    } catch (e) {
      toast.error(`确认保留失败：${(e as Error).message}`);
    } finally {
      setBusy(null);
    }
  };

  const rollback = async () => {
    setBusy("rollback");
    try {
      await api.rollbackArmed(armed.run_id, "页面手动回滚");
      onRefresh();
    } catch (e) {
      toast.error(`回滚失败：${(e as Error).message}`);
    } finally {
      setBusy(null);
    }
  };

  const tone =
    armed.status === "confirmed"
      ? "border-success/40 bg-success/5"
      : armed.status === "rollback_failed"
        ? "border-destructive/40 bg-destructive/5"
        : armed.status === "rolled_back"
          ? "border-border bg-muted/40"
          : "border-warning/40 bg-warning/5";

  return (
    <div className={cn("rounded-lg border p-3 text-xs space-y-2", tone)}>
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-medium text-foreground">
          <ShieldAlertIcon className="size-4 text-warning shrink-0" />
          <span>
            {armed.status === "pending_confirm"
              ? "待确认变更"
              : armed.status === "running"
                ? "带保险变更执行中"
                : armed.status === "confirmed"
                  ? "已确认保留"
                  : armed.status === "rolling_back"
                    ? "正在自动回滚"
                    : armed.status === "rolled_back"
                      ? "已回滚"
                      : "自动回滚失败"}
          </span>
        </div>
        <span className="font-mono text-muted-foreground">{armed.run_id}</span>
      </div>
      {armed.status === "pending_confirm" && (
        <p className="text-muted-foreground">
          剩余{" "}
          <span className="tabular-nums text-warning font-medium">
            {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}
          </span>{" "}
          内未确认保留将自动回滚。
        </p>
      )}
      {armed.status === "rollback_failed" && armed.rollback_error && (
        <p className="text-destructive">{armed.rollback_error}</p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {armed.status === "pending_confirm" && (
          <>
            <Button type="button" size="xs" disabled={busy !== null} onClick={confirm}>
              {busy === "confirm" ? "确认中…" : "确认保留"}
            </Button>
            <Button type="button" size="xs" variant="outline" disabled={busy !== null} onClick={rollback}>
              {busy === "rollback" ? "回滚中…" : "立即回滚"}
            </Button>
          </>
        )}
        {armed.rollback_run_id && (
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() => actions.view(armed.rollback_run_id!, "自动回滚记录")}
          >
            查看回滚记录
          </Button>
        )}
      </div>
    </div>
  );
}

function RecoveryActions({ runId, planId, onRetry, onReplan }: {
  runId: string;
  planId: string;
  onRetry: (id: string) => void;
  onReplan?: () => void;
}) {
  const actions = useActions();
  const { armed } = useArmed();
  const plan = usePoll<PlanDetail>(`/api/plans/${encodeURIComponent(planId)}?brief=1`, null);
  const undo = usePoll<UndoStatusView>(`/api/undo?plan_id=${encodeURIComponent(planId)}`, 15000);
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState("");

  const retry = async () => {
    if (busy || uncertain) return;
    setBusy(true);
    setError("");
    try {
      const result = await api.retryRun(runId);
      onRetry(result.run_id);
    } catch (e) {
      if (isTimeoutOrNetworkError(e)) setUncertain(true);
      else setError((e as Error).message);
      await plan.refresh();
      setBusy(false);
    }
  };

  const latest = !plan.error && plan.data?.latest_run_id;
  if (latest && latest !== runId) {
    return (
      <Button size="sm" onClick={() => actions.view(latest, "最近一次执行")}>查看最新执行</Button>
    );
  }
  if (uncertain || plan.error) {
    return (
      <>
        <span className="w-full text-xs text-warning">{uncertain ? "重试结果未知" : plan.error?.message}</span>
        <Button size="sm" variant="outline" onClick={async () => {
          await plan.refresh();
          setUncertain(false);
        }}>重新回查状态</Button>
      </>
    );
  }
  if (!plan.data) return <span className="text-xs text-muted-foreground">正在检查执行记录…</span>;
  if (armed?.plan_id === planId && ["running", "rolling_back"].includes(armed.status)) {
    return <span className="w-full text-sm text-warning">防失联保护正在回滚</span>;
  }

  if (armed?.plan_id === planId && armed.status === "rolled_back") {
    return <span className="w-full text-sm text-muted-foreground">防失联保护已回滚</span>;
  }
  if (undo.data?.already_undone) {
    return <span className="w-full text-sm text-muted-foreground">这次计划已撤回</span>;
  }
  const retryReason = plan.data.retry_blocked;
  const undoReason = undo.error?.message ?? (undo.data ? undoBlocked(undo.data) : "正在检查回滚记录…");
  const back = () => actions.view(runId, "执行记录");
  const replan = onReplan ?? (!retryReason && !plan.data.service_action
    ? () => actions.plan({ title: "重新规划全部未完成的改动", changes: [], back })
    : undefined);
  return (
    <>
      {error && <div role="alert" className="w-full text-sm text-destructive">{error}</div>}
      {(retryReason || !replan || undoReason) && (
        <div className="w-full text-xs text-muted-foreground">
          {[retryReason, !replan && "缺少原操作参数，无法重新规划", undoReason].filter(Boolean).join("。")}
        </div>
      )}
      {!retryReason && (
        <Button size="sm" className="max-[360px]:[&_svg]:hidden" disabled={busy} aria-busy={busy} onClick={retry} aria-label="重试未完成步骤" title="重试未完成步骤">
          {busy ? <LoaderIcon className="animate-spin" /> : <RotateCwIcon />}重试
        </Button>
      )}
      {replan && <Button size="sm" variant="outline" className="max-sm:px-2" disabled={busy} onClick={replan}>重新规划</Button>}
      {!undoReason && (
        <Button size="sm" variant="outline" className="max-sm:px-2" disabled={busy} onClick={() => actions.plan({ title: "预览回滚计划", undoPlanId: planId, back })}>
          预览回滚
        </Button>
      )}
    </>
  );
}

function Steps({ stage, failed }: { stage: Stage; failed: boolean }) {
  const order: Stage[] = ["planning", "review", "running"];
  const at = stage === "done" ? 3 : order.indexOf(stage);
  return (
    <ol className="flex gap-2 text-sm">
      {["计划", "确认", "执行"].map((label, i) => (
        <li key={label} className={cn("flex flex-1 items-center gap-2", i > at ? "text-muted-foreground" : "text-foreground", i === at && "font-medium")}>
          <span
            className={cn(
              "grid size-5 place-items-center rounded-full border text-xs",
              failed && i === 2 ? "border-destructive bg-destructive text-white" : i < at && "border-success bg-success text-white",
              i === at && "border-primary text-primary"
            )}
          >
            {failed && i === 2 ? <XIcon className="size-3" /> : i < at ? <CheckIcon className="size-3" /> : i + 1}
          </span>
          {label}
          {i < 2 && <span className="h-px flex-1 bg-border" />}
        </li>
      ))}
    </ol>
  );
}

const DEPENDENT_STATUS = {
  retained: "仍在引用",
  detached: "本次解除",
  removed: "本次删除",
  stopping: "本次停止",
} as const;

function PlanReview({ plan, confirmed, setConfirmed, showAllWarnings }: { plan: Plan; confirmed: Set<string>; setConfirmed: (s: Set<string>) => void; showAllWarnings: boolean }) {
  const [risk, setRisk] = useState("");
  const needs = plan.needs_confirm ?? [];
  const notes = plan.notes ?? [];
  const scope = plan.impact_scope;
  const targets = plan.targets ?? [];
  const toggle = (a: string) => {
    const next = new Set(confirmed);
    if (next.has(a)) next.delete(a);
    else next.add(a);
    setConfirmed(next);
  };
  return (
    <div className="grid min-w-0 grid-cols-1 gap-3 wrap-anywhere">
      <ConfirmDialog open={!!risk} title="操作可能导致失联" confirmText="确认风险"
        onCancel={() => setRisk("")} onConfirm={() => { toggle(risk); setRisk(""); }}>
        {plan.items.find((item) => item.address === risk)?.reason}
      </ConfirmDialog>
      {targets.length > 0 && (
        <div className="text-xs text-muted-foreground">
          目标：<span className="font-mono text-foreground">{targets.map(formatPlanAddress).join("、")}</span>
        </div>
      )}
      {scope && (
        <div className="space-y-1.5">
          <div className="text-xs font-medium text-muted-foreground">影响范围</div>
          <div className="rounded-lg border divide-y bg-card text-xs">
            {(scope.disrupted_services?.length ?? 0) > 0 && (
              <div className="px-3 py-2">
                <span className="text-muted-foreground">重建/中断服务：</span>
                <span className="font-mono">{scope.disrupted_services!.join("、")}</span>
              </div>
            )}
            {(scope.affected_domains?.length ?? 0) > 0 && (
              <div className="px-3 py-2">
                <span className="text-muted-foreground">受影响域名：</span>
                <span className="font-mono">{scope.affected_domains!.join("、")}</span>
              </div>
            )}
            {((scope.downstream_services?.length ?? 0) > 0 || !!scope.hidden_downstream_services) && (
              <div className="px-3 py-2">
                <span className="text-muted-foreground">下游关联服务：</span>
                <span className="font-mono">{scope.downstream_services?.join("、")}</span>
                {!!scope.hidden_downstream_services && (
                  <span className="text-muted-foreground">
                    {(scope.downstream_services?.length ?? 0) > 0 ? "，" : ""}另有 {scope.hidden_downstream_services} 个不可见
                  </span>
                )}
              </div>
            )}
          </div>
        </div>
      )}
      {notes.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-xs font-medium text-muted-foreground">相关备注</div>
          <div className="rounded-lg border divide-y bg-card text-xs">
            {notes.map((n) => (
              <div key={n.address} className="px-3 py-2 space-y-0.5">
                <div className="font-mono text-[11px] text-muted-foreground" title={n.address}>{formatPlanAddress(n.address)}</div>
                <div className="text-foreground whitespace-pre-wrap break-words">{n.note}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {plan.items.length === 0 ? (
        <Notice kind="ok">没有变化</Notice>
      ) : (
        <div className="divide-y rounded-lg border">
          {plan.items.map((it) => (
            <div className="grid grid-cols-[44px_1fr_auto] items-center gap-3 px-3.5 py-2.5" key={it.id}>
              <span className={cn("text-xs font-medium", PLAN_ACTION_META[it.action].cls)}>{PLAN_ACTION_META[it.action].text}</span>
              <div className="min-w-0">
                <div className="truncate font-mono text-xs" title={it.address}>
                  {formatPlanAddress(it.address)}
                  <span className="ml-2 font-sans text-xs text-muted-foreground">{PLAN_LAYER_LABELS[it.layer] ?? it.layer}</span>
                </div>
                <div className="text-xs text-muted-foreground">{it.reason}</div>
                {it.auto_included_reason && (
                  <div className="text-xs text-muted-foreground">自动包含：{it.auto_included_reason}</div>
                )}
                {(it.changes?.length ?? 0) > 0 && <Changes changes={it.changes!} />}
                {!needs.includes(it.address) && ((it.dependents?.length ?? 0) > 0 || !!it.hidden_dependents) && (
                  <ul className="mt-1 text-xs text-muted-foreground">
                    {it.dependents?.map((dep) => (
                      <li key={JSON.stringify([dep.address, dep.kind, dep.field])}>
                        <span className="font-mono" title={dep.address}>{formatPlanAddress(dep.address)}</span> {dep.field} · {DEPENDENT_STATUS[dep.disposition]}{dep.note ? `（${dep.note}）` : ""}
                      </li>
                    ))}
                    {!!it.hidden_dependents && <li>{it.hidden_dependents} 项不可见</li>}
                  </ul>
                )}
              </div>
              <div className="flex shrink-0 gap-1">
                {(it.impacts ?? []).map((k) =>
                  IMPACT[k] ? (
                    <Badge key={k} variant="outline" className={cn("border-transparent", IMPACT[k].cls)}>
                      {IMPACT[k].text}
                    </Badge>
                  ) : null
                )}
              </div>
            </div>
          ))}
        </div>
      )}
      {needs.length > 0 && (
        <div className="rounded-lg border border-primary/30 bg-primary/5 p-3.5">
          <div className="mb-2 text-sm font-medium">以下操作需要确认</div>
          <div className="grid gap-2">
            {needs.map((a) => {
              const items = plan.items.filter((item) => item.address === a);
              const affected = items.find((item) => item.dependents?.length || item.hidden_dependents);
              return (
                <div key={a}>
                  <label className="flex cursor-pointer items-center gap-2.5 text-sm">
                    <Checkbox checked={confirmed.has(a)} onCheckedChange={() => !confirmed.has(a) && items.some((i) => i.impacts?.includes("lockout")) ? setRisk(a) : toggle(a)} />
                    <span className="font-mono text-xs" title={a}>{formatPlanAddress(a)}</span>
                    <span className="text-xs text-muted-foreground">
                      {[...new Set(items.flatMap((i) => (i.impacts ?? []).map((k) => IMPACT[k]?.text)))].filter(Boolean).join("、")}
                    </span>
                  </label>
                  {affected && (
                    <ul className="ml-6 mt-1 text-xs text-muted-foreground">
                      {affected.dependents?.map((dep) => (
                        <li key={JSON.stringify([dep.address, dep.kind, dep.field])}>
                          <span className="font-mono" title={dep.address}>{formatPlanAddress(dep.address)}</span> {dep.field} · {DEPENDENT_STATUS[dep.disposition]}{dep.note ? `（${dep.note}）` : ""}
                        </li>
                      ))}
                      {!!affected.hidden_dependents && <li>{affected.hidden_dependents} 项不可见</li>}
                    </ul>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
      <PreflightFindings plan={plan} />
      <Warnings plan={plan} showAll={showAllWarnings} />
    </div>
  );
}

const PREFLIGHT_LEVEL: Record<string, { text: string; cls: string }> = {
  will_fail: { text: "会失败", cls: "bg-destructive/10 text-destructive" },
  may_fail: { text: "可能失败", cls: "bg-warning/10 text-warning" },
  unchecked: { text: "未检查", cls: "bg-muted text-muted-foreground" },
};

const PREFLIGHT_CHECK: Record<string, string> = {
  image: "镜像",
  port: "端口",
  disk: "磁盘",
  mount: "挂载",
  compose: "Compose",
};

function PreflightFindings({ plan }: { plan: Plan }) {
  const items = plan.preflight ?? [];
  if (!items.length && !plan.preflight_timed_out) return null;
  const blocked = !plan.preflight_exempt && items.some((f) => f.level === "will_fail");
  return (
    <div className={cn("rounded-lg border p-3 text-xs space-y-2", blocked ? "border-destructive/40 bg-destructive/5" : "border-border bg-card")}>
      <div className="flex items-center justify-between gap-2 font-medium">
        <span>空跑校验{blocked ? " · 已阻断" : ""}</span>
        {plan.preflight_timed_out && <span className="text-warning">总超时 · 部分结果</span>}
      </div>
      {items.length > 0 && (
        <div className="divide-y rounded-md border bg-background">
          {items.map((f, i) => {
            const lv = PREFLIGHT_LEVEL[f.level] ?? PREFLIGHT_LEVEL.unchecked;
            return (
              <div key={`${f.address}-${f.check}-${f.level}-${i}`} className="flex items-start gap-2 px-2.5 py-2">
                <Badge variant="outline" className={cn("border-transparent shrink-0", lv.cls)}>
                  {lv.text}
                </Badge>
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="font-mono text-[11px] text-muted-foreground">
                    {PREFLIGHT_CHECK[f.check] ?? f.check} · {formatPlanAddress(f.address)}
                    {f.server ? ` @${f.server}` : ""}
                  </div>
                  <div className="text-foreground break-words">{f.message}</div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function Changes({ changes }: { changes: FieldChange[] }) {
  return (
    <details className="mt-1 text-xs">
      <summary className="cursor-pointer text-muted-foreground">改了 {changes.length} 处</summary>
      <div className="mt-1.5 grid gap-1.5">
        {changes.map((c) => (
          <div key={c.path} className="min-w-0">
            <div className="font-mono text-muted-foreground">{c.path}</div>
            {c.lines?.length ? (
              <pre className="mt-0.5 overflow-x-auto rounded bg-muted px-2 py-1 font-mono leading-5">
                {c.lines.map((l, i) => (
                  <div key={i} className={cn(l.startsWith("+") && "text-success", l.startsWith("-") && "text-destructive", !/^[+-]/.test(l) && "text-muted-foreground")}>
                    {l}
                  </div>
                ))}
              </pre>
            ) : (
              <div className="font-mono break-all">
                <span className="text-destructive line-through">{show(c.before)}</span>
                <span className="mx-1.5 text-muted-foreground">→</span>
                <span className="text-success">{show(c.after)}</span>
              </div>
            )}
          </div>
        ))}
      </div>
    </details>
  );
}

function show(v: unknown): string {
  if (v === undefined || v === null || v === "") return "（无）";
  return typeof v === "string" ? v : JSON.stringify(v);
}

function Warnings({ plan, showAll }: { plan: Plan; showAll: boolean }) {
  const warnings = plan.warnings ?? [];
  const names = plan.items.map((i) => i.address.split("/").slice(1).join("/")).filter(Boolean);
  const related = showAll ? warnings : warnings.filter((w) => names.some((n) => w.includes(n)));
  const others = warnings.filter((w) => !related.includes(w));
  return (
    <>
      {related.map((w) => (
        <Notice kind="warn" key={w}>{w}</Notice>
      ))}
      {others.length > 0 && (
        <details className="text-xs text-muted-foreground">
          <summary className="cursor-pointer select-none">其他提醒（{others.length}）</summary>
          <div className="mt-2 grid gap-2">
            {others.map((w) => (
              <Notice kind="warn" key={w}>{w}</Notice>
            ))}
          </div>
        </details>
      )}
    </>
  );
}

function StepIcon({ status }: { status: StepStatus }) {
  switch (status) {
    case "running":
      return <LoaderIcon className="size-4 animate-spin text-primary" />;
    case "done":
      return <CheckIcon className="size-4 text-success" />;
    case "failed":
      return <XIcon className="size-4 text-destructive" />;
    case "skipped":
      return <MinusIcon className="size-4 text-muted-foreground" />;
    default:
      return <CircleIcon className="size-3.5 text-muted-foreground/50" />;
  }
}

function RunView({ run }: { run: Run }) {
  return (
    <div className="grid gap-3">
      <div className="divide-y rounded-lg border">
        {run.steps.map((s, i) => (
          <div className="px-3.5 py-2.5" key={i}>
            <div className={cn("flex items-center gap-2.5 text-sm", (s.status === "pending" || s.status === "skipped") && "text-muted-foreground")}>
              <StepIcon status={s.status} />
              {s.title}
            </div>
            {!!s.log?.length && (
              <pre className="mt-2 ml-6.5 max-h-56 overflow-auto rounded-md border bg-muted/40 px-2.5 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all text-muted-foreground">
                {s.log.join("\n")}
              </pre>
            )}
            {s.error && (
              <div className="mt-2 ml-6.5">
                <ErrorNote error={{ message: s.error.message }} />
              </div>
            )}
          </div>
        ))}
      </div>
      {run.status === "succeeded" && <Notice kind="ok">执行成功</Notice>}
      {run.status === "failed" && <Notice kind="bad">执行失败</Notice>}
      {run.status === "cancelled" && <Notice>已取消</Notice>}
    </div>
  );
}

function busyRun(error: unknown): string | undefined {
  const m = error instanceof Error ? /^(r_[0-9a-z]+) 正在执行/.exec(error.message) : null;
  return m?.[1];
}
