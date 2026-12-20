import { useActions } from "@/components/actions";
import { ArrowLeftIcon, CheckIcon, CircleIcon, LoaderIcon, MinusIcon, ShieldAlertIcon, XIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "@/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Textarea } from "@/components/ui/textarea";
import {
  computePlanProtection,
  createReplanResetState,
  executeApplyFlow,
  isNoteDirty,
  nextPollDelayMs,
  recheckSubmittedPlan,
  type ForceRemove,
  type PlanReqBody,
} from "@/lib/planFlowState";
import { cn } from "@/lib/utils";
import type { Change, CloudPlanAction, Plan, PlanItem, ProtectionPlan, Run, ServiceAction, StepStatus } from "@/types";
import type { FieldChange } from "@/types.gen";
import { ErrorNote, Notice } from "./common";

const ACTION: Record<PlanItem["action"], { text: string; cls: string }> = {
  create: { text: "新建", cls: "text-success" },
  update: { text: "修改", cls: "text-warning" },
  delete: { text: "删除", cls: "text-destructive" },
  adopt: { text: "接管", cls: "text-muted-foreground" },
};

const LAYER: Record<string, string> = {
  config: "配置",
  cloud: "云服务器",
  volume: "数据卷",
  container: "容器",
  gateway: "入口",
  dns: "DNS",
  tunnel: "隧道",
  edge: "边缘",
};

const IMPACT: Record<string, { text: string; cls: string }> = {
  restart: { text: "重启", cls: "bg-warning/10 text-warning" },
  downtime: { text: "停服", cls: "bg-warning/10 text-warning" },
  remove: { text: "删除", cls: "bg-destructive/10 text-destructive" },
  data_loss: { text: "丢数据", cls: "bg-destructive/10 text-destructive" },
  overwrite: { text: "覆盖", cls: "bg-destructive/10 text-destructive" },
  public: { text: "公开", cls: "bg-primary/10 text-primary" },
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
    }
  }
  return out.slice(0, 3);
}

/**
 * 页面上所有计划变更都走这里：生成计划 → 核对影响/备注/高危项 → 执行 → 看步骤与日志。
 */
export function PlanFlow({
  changes,
  forceRemove,
  onForceRemove,
  protection,
  cloud,
  serviceAction,
  runId,
  allowArmed = false,
  onStarted,
  onFinished,
  onBack,
  onClose,
}: {
  changes?: Change[];
  forceRemove?: ForceRemove;
  onForceRemove?: () => void;
  protection?: ProtectionPlan["protection"];
  cloud?: CloudPlanAction;
  serviceAction?: ServiceAction;
  runId?: string;
  /** 仅明确支持超时自动回滚的可逆操作或保护计划才允许带保险执行 */
  allowArmed?: boolean;
  onStarted?: (runId: string) => void;
  onFinished?: (run: Run) => void;
  onBack?: () => void;
  onClose?: () => void;
}) {
  const actions = useActions();
  const nav = useNavigate();
  const [stage, setStage] = useState<Stage>(runId ? "running" : "planning");
  const [plan, setPlan] = useState<Plan | null>(null);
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
  const [noteText, setNoteText] = useState("");
  const [applying, setApplying] = useState(false);
  const isProtected = Boolean(protection);
  const [armedOpt, setArmedOpt] = useState(isProtected);
  const started = useRef(false);
  const finishedNotifiedRef = useRef<Set<string>>(new Set());
  const onStartedRef = useRef(onStarted);
  onStartedRef.current = onStarted;
  const onFinishedRef = useRef(onFinished);
  onFinishedRef.current = onFinished;

  const buildPlanBody = useCallback(
    (note?: string): PlanReqBody => {
      if (forceRemove) return { force_remove: forceRemove, note };
      const base: PlanReqBody = cloud
        ? { cloud }
        : protection
          ? { protection }
          : serviceAction
            ? { service_action: serviceAction }
            : { changes: changes ?? [] };
      return note ? { ...base, note } : base;
    },
    [changes, cloud, forceRemove, protection, serviceAction],
  );

  const applyRunSnapshot = useCallback((next: Run) => {
    setRun(next);
    setActiveRunId(next.run_id);
    setRunPollError(null);
    if (next.status !== "running") {
      setStage("done");
      if (!finishedNotifiedRef.current.has(next.run_id)) {
        finishedNotifiedRef.current.add(next.run_id);
        onFinishedRef.current?.(next);
      }
    } else {
      setStage("running");
    }
  }, []);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (runId) {
      setActiveRunId(runId);
      api
        .run(runId)
        .then(applyRunSnapshot)
        .catch((e) => setRunPollError(e));
      return;
    }
    api
      .planReq(buildPlanBody())
      .then((p) => {
        setPlan(p);
        setNoteText(p.note ?? "");
        setStage("review");
      })
      .catch(setError);
  }, [runId, buildPlanBody, applyRunSnapshot]);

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
  const { needs, canArm, useArmed } = computePlanProtection(plan, isProtected, allowArmed, armedOpt);
  const allConfirmed = needs.every((a) => confirmed.has(a));
  const applyLocked = uncertainPlanId !== null && uncertainPlanId === plan?.plan_id;

  const apply = async () => {
    if (!plan || applying || applyLocked) return;
    setApplying(true);
    setError(null);
    setReplanNotice(null);
    try {
      const outcome = await executeApplyFlow({
        plan,
        noteText,
        confirmed,
        isProtected,
        allowArmed,
        armedOpt,
        buildPlanBody,
        deps: {
          planReq: api.planReq,
          applyReq: api.applyReq,
          getRun: api.run,
          listRecentRuns: (limit = 20) => api.get<Run[]>(`/api/runs?limit=${limit}`),
        },
        onStarted: (id) => onStartedRef.current?.(id),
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

  const nextSteps = stage === "done" ? nextStepsForPlan(plan) : [];
  const forcePreview = onForceRemove && !applyLocked && (
    <Button variant="outline" className="text-destructive" disabled={applying} onClick={onForceRemove}>
      预览强制移除
    </Button>
  );

  return (
    <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
      <div className="flex-1 min-h-0 overflow-y-auto p-4">
        <div className="grid gap-4">
      <Steps stage={stage} />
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
          <PlanReview plan={plan} confirmed={confirmed} setConfirmed={setConfirmed} showAllWarnings={Boolean(forceRemove || cloud)} />
          {plan.items.length > 0 && (
            <div className="space-y-3 pt-1">
              {noteOpen || noteText ? (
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
              )}

              {canArm && (
                <div className="rounded-lg border border-warning/40 bg-warning/5 p-3 text-xs space-y-2">
                  <div className="flex items-center gap-2 font-medium text-foreground">
                    <ShieldAlertIcon className="size-4 text-warning shrink-0" />
                    <span>{isProtected ? "防失联保护（强制开启）" : "带保险执行（可选）"}</span>
                  </div>
                  <p className="text-muted-foreground">
                    执行后 3 分钟内若未「确认保留」或发生断连，系统将自动回滚本次改动。
                  </p>
                  {!isProtected && (
                    <label className="flex items-center gap-2 cursor-pointer">
                      <Checkbox checked={armedOpt} onCheckedChange={(v) => setArmedOpt(v === true)} />
                      <span>开启 3 分钟防失联自动回滚</span>
                    </label>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}

      {run && <RunView run={run} />}
        </div>
      </div>

      {(stage === "review" || (stage === "planning" && !!error)) && (
        <div className="shrink-0 flex flex-wrap justify-end gap-2 border-t bg-background px-4 py-3">
          {forcePreview}
          {onBack && (
            <Button variant="outline" disabled={applying} onClick={onBack}>
              <ArrowLeftIcon />
              返回修改
            </Button>
          )}
          {plan && stage === "review" && plan.items.length > 0 && (
            <Button variant={forceRemove ? "destructive" : "default"} disabled={applying || applyLocked || (!noteDirty && !allConfirmed)} onClick={apply}>
              {applying
                ? "提交中…"
                : noteDirty
                  ? "更新备注并重新预览"
                  : forceRemove
                    ? "确认强制移除"
                    : useArmed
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
        <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 border-t bg-background px-4 py-3">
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
            <div className="flex flex-wrap items-center gap-2">
              {run?.status === "failed" && forcePreview}
              {nextSteps.map((s) => (
                <Button key={s.to} size="sm" variant="outline" onClick={() => { onClose?.(); nav(s.to); }}>
                  {s.label}
                </Button>
              ))}
              <Button size="sm" variant="outline" onClick={() => { onClose?.(); nav("/observe?tab=runs"); }}>
                操作记录
              </Button>
            </div>
          )}
          {onClose && (
            <Button size="sm" className="ml-auto" onClick={onClose}>
              {run?.status === "running" ? "放到后台继续" : "完成"}
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

function Steps({ stage }: { stage: Stage }) {
  const order: Stage[] = ["planning", "review", "running"];
  const at = stage === "done" ? 3 : order.indexOf(stage);
  return (
    <ol className="flex gap-2 text-sm">
      {["计划", "确认", "执行"].map((label, i) => (
        <li key={label} className={cn("flex flex-1 items-center gap-2", i > at ? "text-muted-foreground" : "text-foreground", i === at && "font-medium")}>
          <span
            className={cn(
              "grid size-5 place-items-center rounded-full border text-xs",
              i < at && "border-success bg-success text-white",
              i === at && "border-primary text-primary"
            )}
          >
            {i < at ? <CheckIcon className="size-3" /> : i + 1}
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
  const needs = plan.needs_confirm ?? [];
  const notes = plan.notes ?? [];
  const toggle = (a: string) => {
    const next = new Set(confirmed);
    if (next.has(a)) next.delete(a);
    else next.add(a);
    setConfirmed(next);
  };
  return (
    <div className="grid gap-3">
      {notes.length > 0 && (
        <div className="space-y-1.5">
          <div className="text-xs font-medium text-muted-foreground">相关备注</div>
          <div className="rounded-lg border divide-y bg-card text-xs">
            {notes.map((n) => (
              <div key={n.address} className="px-3 py-2 space-y-0.5">
                <div className="font-mono text-[11px] text-muted-foreground">{n.address}</div>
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
              <span className={cn("text-xs font-medium", ACTION[it.action].cls)}>{ACTION[it.action].text}</span>
              <div className="min-w-0">
                <div className="truncate font-mono text-xs">
                  {it.address}
                  <span className="ml-2 font-sans text-xs text-muted-foreground">{LAYER[it.layer] ?? it.layer}</span>
                </div>
                <div className="text-xs text-muted-foreground">{it.reason}</div>
                {(it.changes?.length ?? 0) > 0 && <Changes changes={it.changes!} />}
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
                    <Checkbox checked={confirmed.has(a)} onCheckedChange={() => toggle(a)} />
                    <span className="font-mono text-xs">{a}</span>
                    <span className="text-xs text-muted-foreground">
                      {[...new Set(items.flatMap((i) => (i.impacts ?? []).map((k) => IMPACT[k]?.text)))].filter(Boolean).join("、")}
                    </span>
                  </label>
                  {affected && (
                    <ul className="ml-6 mt-1 text-xs text-muted-foreground">
                      {affected.dependents?.map((dep) => (
                        <li key={JSON.stringify([dep.address, dep.kind, dep.field])}>
                          <span className="font-mono">{dep.address}</span> {dep.field} · {DEPENDENT_STATUS[dep.disposition]}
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
      <Warnings plan={plan} showAll={showAllWarnings} />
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
  if (v === undefined || v === null) return "（无）";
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
