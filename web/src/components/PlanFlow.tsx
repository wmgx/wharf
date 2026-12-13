import { useActions } from "@/components/actions";
import { ArrowLeftIcon, CheckIcon, CircleIcon, LoaderIcon, MinusIcon, ShieldAlertIcon, XIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "@/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import type { Change, Plan, PlanItem, ProtectionPlan, Run, ServiceAction, StepStatus } from "@/types";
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
  protection,
  serviceAction,
  runId,
  allowArmed = false,
  onStarted,
  onFinished,
  onBack,
  onClose,
}: {
  changes?: Change[];
  protection?: ProtectionPlan["protection"];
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
  const [error, setError] = useState<unknown>(null);
  const [unknownResult, setUnknownResult] = useState(false);
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const [noteOpen, setNoteOpen] = useState(false);
  const [noteText, setNoteText] = useState("");
  const [applying, setApplying] = useState(false);
  const isProtected = Boolean(protection);
  const [armedOpt, setArmedOpt] = useState(isProtected);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (runId) {
      api.run(runId).then(setRun).catch(setError);
      return;
    }
    const body = protection
      ? { protection }
      : serviceAction
        ? { service_action: serviceAction }
        : { changes: changes ?? [] };
    api
      .planReq(body)
      .then((p) => {
        setPlan(p);
        setStage("review");
      })
      .catch(setError);
  }, [changes, protection, serviceAction, runId]);

  useEffect(() => {
    if (!run) return;
    if (run.status !== "running") {
      setStage("done");
      return;
    }
    const t = setTimeout(async () => {
      try {
        const next = await api.run(run.run_id);
        setRun(next);
        if (next.status !== "running") onFinished?.(next);
      } catch (e) {
        setError(e);
      }
    }, 800);
    return () => clearTimeout(t);
  }, [run, onFinished]);

  const needs = plan?.needs_confirm ?? [];
  const hasIrreversible = (plan?.items ?? []).some((it) =>
    (it.impacts ?? []).some((k) => k === "remove" || k === "data_loss" || k === "overwrite")
  );
  const canArm = isProtected || (allowArmed && !hasIrreversible);
  const useArmed = isProtected || (canArm && armedOpt);
  const allConfirmed = needs.every((a) => confirmed.has(a));

  const apply = async () => {
    if (!plan || applying) return;
    setApplying(true);
    setError(null);
    setUnknownResult(false);
    try {
      let targetPlan = plan;
      const trimmedNote = noteText.trim();
      if (trimmedNote && trimmedNote !== (plan.note ?? "")) {
        const body = protection
          ? { protection, note: trimmedNote }
          : serviceAction
            ? { service_action: serviceAction, note: trimmedNote }
            : { changes: changes ?? [], note: trimmedNote };
        targetPlan = await api.planReq(body);
        setPlan(targetPlan);
      }
      const { run_id } = await api.applyReq({
        plan_id: targetPlan.plan_id,
        confirm: targetPlan.needs_confirm ?? [],
        ...(useArmed ? { confirm_within_secs: 180 } : {}),
      });
      onStarted?.(run_id);
      setStage("running");
      setRun(await api.run(run_id));
    } catch (e) {
      const isTimeoutOrNet = e instanceof ApiError && (e.status === 0 || e.status === 504 || e.status === 502);
      if (isTimeoutOrNet) {
        // 超时或网络断开：先回查最近运行，禁止盲目重复提交
        try {
          const recent = await api.get<Run[]>("/api/runs?limit=5");
          const matched = recent.find((r) => r.plan_id === plan.plan_id);
          if (matched) {
            onStarted?.(matched.run_id);
            setStage(matched.status === "running" ? "running" : "done");
            setRun(matched);
            if (matched.status !== "running") onFinished?.(matched);
            return;
          }
          setUnknownResult(true);
        } catch {
          setUnknownResult(true);
        }
      }
      setError(e);
    } finally {
      setApplying(false);
    }
  };

  const nextSteps = stage === "done" ? nextStepsForPlan(plan) : [];

  return (
    <div className="grid gap-4">
      <Steps stage={stage} />
      {stage === "planning" && !error && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <LoaderIcon className="size-4 animate-spin" />
          正在对比配置和现实…
        </p>
      )}
      <ErrorNote error={error} />
      {unknownResult && (
        <Notice kind="warn">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>提交响应超时，执行结果未知。请先在操作记录中确认状态，勿重复提交。</span>
            <Button size="xs" variant="outline" onClick={() => { onClose?.(); nav("/observe?tab=runs"); }}>
              查看操作记录
            </Button>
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
          <PlanReview plan={plan} confirmed={confirmed} setConfirmed={setConfirmed} />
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

      {(stage === "review" || (stage === "planning" && !!error)) && (
        <div className="flex flex-wrap justify-end gap-2 pt-2 border-t">
          {onBack && (
            <Button variant="outline" disabled={applying} onClick={onBack}>
              <ArrowLeftIcon />
              返回修改
            </Button>
          )}
          {plan && stage === "review" && plan.items.length > 0 && (
            <Button disabled={!allConfirmed || applying} onClick={apply}>
              {applying ? "提交中…" : useArmed ? "带保险执行" : needs.length ? "确认并执行" : "确认执行"}
            </Button>
          )}
          {plan && stage === "review" && plan.items.length === 0 && onClose && (
            <Button variant="outline" onClick={onClose}>关闭</Button>
          )}
        </div>
      )}

      {run && <RunView run={run} />}
      {(run?.status === "running" || stage === "done") && (
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t">
          {run?.status === "running" && (
            <Button variant="outline" size="sm" className="text-destructive" onClick={() => api.cancelRun(run.run_id).catch(setError)}>
              取消执行
            </Button>
          )}
          {stage === "done" && (
            <div className="flex flex-wrap items-center gap-2">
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

function PlanReview({ plan, confirmed, setConfirmed }: { plan: Plan; confirmed: Set<string>; setConfirmed: (s: Set<string>) => void }) {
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
      <Warnings plan={plan} />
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

function Warnings({ plan }: { plan: Plan }) {
  const warnings = plan.warnings ?? [];
  const names = plan.items.map((i) => i.address.split("/").slice(1).join("/")).filter(Boolean);
  const related = warnings.filter((w) => names.some((n) => w.includes(n)));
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
              <pre className="mt-2 ml-6.5 max-h-44 overflow-auto rounded-md border bg-muted/40 px-2.5 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all text-muted-foreground">
                {s.log.slice(-40).join("\n")}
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
