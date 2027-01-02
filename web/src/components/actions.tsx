import { ConfirmDialog, Facts } from "@/components/kit";
import { Checkbox } from "@/components/ui/checkbox";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, ApiError } from "@/api";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { ForceRemove } from "@/lib/planFlowState";
import { useStatus } from "@/status";
import type { ArmedApplyView, Change, CloudPlanAction, Plan, ProtectionPlan, PrunePreview, RollbackTarget, Run, ServiceAction, ServiceView, TaskMovePlan, TaskRestorePlan, TaskView } from "@/types";
import { writeAction } from "@/pages/tasks/model";
import { Picker, Segmented, serverOptions } from "./fields";
import { bytes } from "./metrics";
import { PlanFlow } from "./PlanFlow";
import { upgradeWharf } from "./upgrade";

interface FlowRequest {
  title: string;
  preparedPlan?: Plan;
  undoPlanId?: string;
  changes?: Change[];
  forceRemove?: ForceRemove;
  /** 普通删除时，仅提供另开强制移除计划的入口。 */
  forceAlternative?: ForceRemove;
  protection?: ProtectionPlan["protection"];
  cloud?: CloudPlanAction;
  serviceAction?: ServiceAction;
  taskMove?: TaskMovePlan;
  taskRestore?: TaskRestorePlan;
  allowArmed?: boolean;
  /** 执行成功后跳转到这里。 */
  then?: string;
  /** 执行前可以"返回修改"：若为字符串则跳转回去；若为函数则在原地回调（保留表单草稿）。 */
  back?: string | (() => void);
  onApplied?: () => void;
  onSettled?: () => void;
}

type Completion = Pick<FlowRequest, "title" | "onApplied" | "onSettled">;

export interface Actions {
  plan: (req: FlowRequest) => void;
  redeploy: (svc: ServiceView) => void;
  rebuild: (name: string) => void;
  upgradeAgent: (server: string) => void;
  setStopped: (svc: ServiceView, stopped: boolean) => void;
  restart: (name: string) => void;
  prune: (server: string) => void;
  rollback: (name: string, to?: number) => void;
  remove: (name: string) => void;
  removeRoute: (hostname: string) => void;
  removeTask: (name: string) => void;
  runTask: (task: TaskView, showRuns?: boolean) => void;
  move: (svc: ServiceView) => void;
  upgrade: () => void;
  watch: (runId: string, title: string) => void;
  view: (runId: string, title: string) => void;
}

const Ctx = createContext<Actions | null>(null);
const ArmedCtx = createContext<{ armed: ArmedApplyView | null; refreshArmed: () => void }>({
  armed: null,
  refreshArmed: () => {},
});

export function useActions(): Actions {
  const a = useContext(Ctx);
  if (!a) throw new Error("useActions 必须在 ActionsProvider 里使用");
  return a;
}

export function useArmed() {
  return useContext(ArmedCtx);
}

type Open = FlowRequest & {
  key: number;
  runId?: string;
  readOnly?: boolean;
};

export function ActionsProvider({ children }: { children: ReactNode }) {
  const { status, refresh } = useStatus();
  const nav = useNavigate();
  const [open, setOpen] = useState<Open | null>(null);
  const alternative = open?.forceAlternative;
  const [removing, setRemoving] = useState<string | null>(null);
  const [removeTaskData, setRemoveTaskData] = useState(false);
  const [removingTask, setRemovingTask] = useState<string | null>(null);
  const [writeTask, setWriteTask] = useState<{
    name: string; service: string; action: string; confirm: () => void;
  } | null>(null);
  const [moving, setMoving] = useState<ServiceView | null>(null);
  const [upgrading, setUpgrading] = useState(false);
  const [pruning, setPruning] = useState<string | null>(null);
  const [armed, setArmed] = useState<ArmedApplyView | null>(null);
  const seq = useRef(0);
  const finishedIdsRef = useRef<Set<string>>(new Set());
  const succeededKeysRef = useRef<Set<number>>(new Set());
  const [running, setRunning] = useState<(Completion & { runId: string }) | null>(null);

  const refreshArmed = useCallback(() => {
    if (!status) return;
    api.armed().then(setArmed).catch(() => {});
  }, [status]);

  useEffect(() => {
    if (!status) return;
    refreshArmed();
    const timer = window.setInterval(refreshArmed, armed ? 3000 : 15000);
    return () => window.clearInterval(timer);
  }, [status, armed, refreshArmed]);

  const finished = useCallback(
    (key: number, run: Run, { title, onApplied, onSettled }: Completion) => {
      if (finishedIdsRef.current.has(run.run_id)) return;
      finishedIdsRef.current.add(run.run_id);
      if (finishedIdsRef.current.size > 100) {
        const first = finishedIdsRef.current.values().next().value;
        if (first) finishedIdsRef.current.delete(first);
      }
      setRunning(null);
      refresh();
      refreshArmed();
      onSettled?.();
      if (run.status === "succeeded") {
        succeededKeysRef.current.add(key);
        onApplied?.();
      } else if (run.status === "failed" && (key === -1 || !run.plan_id)) {
        const step = run.steps.find((s) => s.status === "failed");
        toast.error(step?.error?.message ?? `${title}失败`);
      }
    },
    [refresh, refreshArmed]
  );

  const close = () => {
    const current = open;
    setOpen(null);
    refresh();
    refreshArmed();
    // 仅在显式要求跳转（例如删除/取消纳管当前对象）且本次执行已成功，关闭抽屉后再跳转，避免执行完成瞬间打断结果面板。
    if (current?.then && succeededKeysRef.current.has(current.key)) {
      nav(current.then);
    }
  };

  useEffect(() => {
    if (open || !running) return;
    const { runId } = running;
    let stop = false;
    const tick = async () => {
      if (stop) return;
      try {
        const run = await api.run(runId);
        if (run.status !== "running") return finished(-1, run, running);
      } catch {
        // 网络抖动，下次再试。
      }
      if (!stop) setTimeout(tick, 1500);
    };
    tick();
    return () => {
      stop = true;
    };
  }, [open, running, finished]);

  const actions: Actions = {
    plan: (req) => setOpen({ key: ++seq.current, ...req }),
    redeploy: (svc) => actions.plan({ title: `重新部署 ${svc.name}`, changes: [{ op: "upsert_service", name: svc.name, spec: svc.spec }] }),
    rebuild: async (name) => {
      try {
        const { run_id } = await api.post<{ run_id: string }>(`/api/services/${encodeURIComponent(name)}/rebuild`, {});
        actions.watch(run_id, `重新构建 ${name}`);
      } catch (e) {
        toast.error(`重新构建 ${name} 失败：${(e as Error).message}`);
      }
    },
    upgradeAgent: async (server) => {
      try {
        const { run_id } = await api.post<{ run_id: string }>(`/api/servers/${encodeURIComponent(server)}/upgrade`, {});
        actions.watch(run_id, `升级 ${server} 的 agent`);
      } catch (e) {
        toast.error(`升级 ${server} 失败：${(e as Error).message}`);
      }
    },
    setStopped: (svc, stopped) =>
      actions.plan({
        title: `${stopped ? "停止" : "启动"} ${svc.name}`,
        changes: [{ op: "upsert_service", name: svc.name, spec: { ...svc.spec, stopped: stopped || undefined } }],
      }),
    restart: async (name) => {
      try {
        const { run_id } = await api.post<{ run_id: string }>(`/api/services/${encodeURIComponent(name)}/restart`, {});
        actions.watch(run_id, `重启 ${name}`);
      } catch (e) {
        toast.error(`重启 ${name} 失败：${(e as Error).message}`);
      }
    },
    prune: setPruning,
    rollback: async (name, to) => {
      try {
        const q = to != null ? `to=${to}` : "";
        const t = await api.get<RollbackTarget>(`/api/services/${encodeURIComponent(name)}/rollback?${q}`);
        for (const warning of t.warnings ?? []) toast.warning(warning);
        actions.plan({ title: `${name} 回到版本 #${t.deployment_id}`, changes: [{ op: "upsert_service", name, spec: t.spec, pins: t.pins, commit: t.commit }] });
      } catch (e) {
        toast.error(`回滚 ${name} 失败：${(e as Error).message}`);
      }
    },
    remove: (name) => setRemoving(name),
    removeRoute: (hostname) => actions.plan({
      title: `移除 ${hostname}`,
      changes: [{ op: "remove_route", hostname }],
      forceAlternative: { kind: "route", name: hostname },
    }),
    removeTask: (name) => {
      setRemoveTaskData(false);
      setRemovingTask(name);
    },
    runTask: (task, showRuns = true) => {
      const { name, spec } = task;
      const write = writeAction(task);
      // 同一次确认即使连续触发也只发一次。
      let submitted = false;
      const submit = async () => {
        if (submitted) return;
        submitted = true;
        if (write) setWriteTask(null);
        try {
          const result = await api.runTask(name, write);
          if (result.status === "skipped") toast.info(`已跳过 ${name}`);
          else toast.success(`已触发 ${name}`);
          window.dispatchEvent(new Event("wharf:tasks"));
          if (showRuns) nav(`/tasks/${encodeURIComponent(name)}?tab=runs`);
        } catch (e) {
          if (write && (!(e instanceof ApiError) || !e.status || e.status === 408 || e.status >= 500)) {
            toast.warning(`任务 ${name} 结果未知`);
            window.dispatchEvent(new Event("wharf:tasks"));
          } else {
            toast.error(`运行 ${name} 失败`, { description: (e as Error).message });
          }
        }
      };
      if (write && spec.kind === "action") {
        setWriteTask({ name, service: spec.service, action: spec.action, confirm: submit });
      } else {
        void submit();
      }
    },
    move: (svc) => setMoving(svc),
    upgrade: () => setUpgrading(true),
    watch: (runId, title) => {
      setOpen({ key: ++seq.current, title, runId });
      setRunning({ runId, title });
    },
    view: (runId, title) => setOpen({ key: ++seq.current, title, runId, readOnly: true }),
  };

  const confirmMove = (svc: ServiceView, to: string) => {
    setMoving(null);
    actions.plan({
      title: `迁移 ${svc.name} 到 ${to}`,
      then: `/services/${svc.name}`,
      changes: [{ op: "upsert_service", name: svc.name, spec: { ...svc.spec, server: to } }],
    });
  };

  const confirmRemove = (name: string, purge: boolean) => {
    const routes = status?.routes.filter((r) => r.spec.service === name) ?? [];
    setRemoving(null);
    actions.plan({
      title: purge ? `删除 ${name} 和它的数据` : `删除 ${name}`,
      then: "/services",
      forceAlternative: { kind: "service", name },
      changes: [...routes.map((r) => ({ op: "remove_route", hostname: r.spec.hostname }) as Change), { op: "remove_service", name, purge_data: purge || undefined }],
    });
  };

  return (
    <ArmedCtx.Provider value={{ armed, refreshArmed }}>
      <Ctx.Provider value={actions}>
        {children}
        <Sheet open={!!open} onOpenChange={(o) => !o && close()}>
          <SheetContent className="flex w-full flex-col gap-0 overflow-hidden p-0 sm:max-w-xl" aria-describedby={undefined}>
            <SheetHeader className="shrink-0 border-b px-4 py-3">
              <SheetTitle>{open?.title}</SheetTitle>
            </SheetHeader>
            <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
              {open && (
                <PlanFlow
                  key={open.key}
                  preparedPlan={open.preparedPlan}
                  undoPlanId={open.undoPlanId}
                  changes={open.changes}
                  forceRemove={open.forceRemove}
                  onForceRemove={alternative && (() => actions.plan({
                    title: `强制移除 ${alternative.name}`,
                    forceRemove: alternative,
                    then: open.then,
                    onApplied: open.onApplied,
                  }))}
                  protection={open.protection}
                  cloud={open.cloud}
                  serviceAction={open.serviceAction}
                  taskMove={open.taskMove}
                  taskRestore={open.taskRestore}
                  runId={open.runId}
                  allowArmed={open.allowArmed}
                  onStarted={(runId) => setRunning({ runId, title: open.title, onApplied: open.onApplied, onSettled: open.onSettled })}
                  onFinished={(run) => {
                    if (!open.readOnly || run.run_id !== open.runId) finished(open.key, run, open);
                  }}
                  onClose={close}
                  onBack={
                    open.back
                      ? () => {
                          const back = open.back!;
                          setOpen(null);
                          if (typeof back === "function") back();
                          else nav(back);
                        }
                      : undefined
                  }
                />
              )}
            </div>
          </SheetContent>
        </Sheet>
        {writeTask && (
          <ConfirmDialog open title="确认运行写动作任务" danger={false} confirmText="确认运行"
            onConfirm={writeTask.confirm} onCancel={() => setWriteTask(null)}
          >
            <Facts className="text-left break-all" items={[
              ["任务", writeTask.name], ["服务", writeTask.service], ["动作", writeTask.action],
            ]} />
          </ConfirmDialog>
        )}
        <ConfirmDialog
          open={!!removingTask}
          title={`删除任务 ${removingTask}？`}
          onCancel={() => setRemovingTask(null)}
          onConfirm={async () => {
            const name = removingTask!;
            setRemovingTask(null);
            try {
              await api.del(`/api/tasks/${encodeURIComponent(name)}?data=${removeTaskData}`);
              window.dispatchEvent(new Event("wharf:tasks"));
              nav("/tasks");
            } catch (e) {
              toast.error(`删除 ${name} 失败：${(e as Error).message}`);
            }
          }}
        >
          运行记录将一并删除，不可恢复。
          <label className="mt-3 flex items-center gap-2">
            <Checkbox checked={removeTaskData} onCheckedChange={(v) => setRemoveTaskData(!!v)} />
            同时删除数据
          </label>
        </ConfirmDialog>
        {pruning && <PruneDialog key={pruning} server={pruning} onClose={() => setPruning(null)} />}
        <RemoveDialog name={removing} onCancel={() => setRemoving(null)} onConfirm={confirmRemove} />
        <MoveDialog svc={moving} onCancel={() => setMoving(null)} onConfirm={confirmMove} />
        <ConfirmDialog
          open={upgrading}
          title="升级 Wharf？"
          confirmText="升级"
          danger={false}
          onCancel={() => setUpgrading(false)}
          onConfirm={() => {
            setUpgrading(false);
            upgradeWharf();
          }}
        >
          控制面会重启，页面将短暂断开。
        </ConfirmDialog>
      </Ctx.Provider>
    </ArmedCtx.Provider>
  );
}

function PruneDialog({ server, onClose }: { server: string; onClose: () => void }) {
  const { watch } = useActions();
  const [scope, setScope] = useState<PrunePreview["scope"]>("all");
  const [preview, setPreview] = useState<PrunePreview>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // 每次打开或切换范围都重新计算，不复用上次的可回收量。
  useEffect(() => {
    let cancelled = false;
    setPreview(undefined);
    setError("");
    api.get<PrunePreview>(`/api/servers/${encodeURIComponent(server)}/prune/preview?only=${scope}`).then((result) => {
      if (cancelled) return;
      if (result.server === server && result.scope === scope) setPreview(result);
      else setError("预览范围不匹配");
    }).catch((e) => {
      if (!cancelled) setError((e as Error).message);
    });
    return () => { cancelled = true; };
  }, [server, scope]);

  const ready = preview?.scope === scope && (preview.images.length > 0 || preview.build_cache_count > 0 || preview.build_cache_bytes > 0);
  const submit = async () => {
    if (busy || !ready) return;
    setBusy(true);
    try {
      const { run_id } = await api.post<{ run_id: string }>(
        `/api/servers/${encodeURIComponent(server)}/prune`, { only: scope },
      );
      onClose();
      watch(run_id, `清理 ${server} 磁盘空间`);
    } catch (e) {
      setBusy(false);
      toast.error("执行清理失败", { description: (e as Error).message });
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent showCloseButton={!busy}>
        <DialogHeader>
          <DialogTitle>磁盘清理预览 · {server}</DialogTitle>
          <DialogDescription>仅清理所选范围内的未使用资源，删除后不可恢复。</DialogDescription>
        </DialogHeader>
        <fieldset disabled={busy} className="min-w-0 overflow-x-auto">
          <Segmented value={scope} onChange={setScope} options={[["all", "镜像和缓存"], ["images", "仅镜像"], ["build-cache", "仅构建缓存"]]} />
        </fieldset>
        {error ? <p className="text-sm text-destructive">{error}</p> : preview?.scope !== scope ? (
          <p className="text-sm text-muted-foreground">计算可释放空间…</p>
        ) : (
          <div className="grid min-w-0 gap-3 text-body">
            {scope !== "build-cache" && (
              <details>
                <summary className="cursor-pointer">未使用镜像 · {preview.images.length} 个 · {bytes(preview.image_bytes)}</summary>
                <ul className="mt-2 max-h-40 space-y-1 overflow-y-auto font-mono text-xs text-muted-foreground">
                  {preview.images.map((img) => (
                    <li key={img.id} className="flex justify-between gap-3">
                      <span className="wrap-anywhere">{img.tags?.join("、") || img.id}</span>
                      <span>{bytes(img.size)}</span>
                    </li>
                  ))}
                </ul>
              </details>
            )}
            {scope !== "images" && <div>构建缓存 · {preview.build_cache_count} 项 · {bytes(preview.build_cache_bytes)}</div>}
            {preview.warnings?.map((warning) => <p key={warning} className="text-warning wrap-anywhere">{warning}</p>)}
            <div className="border-t pt-3 font-medium">预计释放 {bytes(preview.total_bytes)}</div>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>取消</Button>
          <Button variant="destructive" disabled={busy || !ready} onClick={submit}>{busy ? "执行中…" : "确认清理"}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RemoveDialog({ name, onCancel, onConfirm }: { name: string | null; onCancel: () => void; onConfirm: (name: string, purge: boolean) => void }) {
  const [typed, setTyped] = useState("");
  const [purge, setPurge] = useState(false);
  useEffect(() => {
    setTyped("");
    setPurge(false);
  }, [name]);
  const expect = `service/${name}`;
  return (
    <AlertDialog open={!!name} onOpenChange={(o) => !o && onCancel()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>删除服务 {name}？</AlertDialogTitle>
          <AlertDialogDescription>
            会停止并删除它的容器，连同它的域名一起移除。输入 <code className="font-mono text-foreground">{expect}</code> 确认。
          </AlertDialogDescription>
        </AlertDialogHeader>
        <label className="flex cursor-pointer items-start gap-2.5 text-sm">
          <Checkbox className="mt-0.5" checked={purge} onCheckedChange={(v) => setPurge(v === true)} />
          <span>
            连同数据一起删除
            <span className="block text-xs text-muted-foreground">
              {purge ? (
                <span className="text-destructive">/srv/{name} 目录和 compose 里声明的命名卷会被永久删除，不能恢复；外部目录不动。</span>
              ) : (
                "不勾选时数据保留在服务器上，以后重新部署同名服务还能接着用。"
              )}
            </span>
          </span>
        </label>
        <Input autoFocus value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={expect} className="font-mono" />
        <AlertDialogFooter>
          <AlertDialogCancel>取消</AlertDialogCancel>
          <AlertDialogAction
            disabled={typed.trim() !== expect}
            className="bg-destructive text-white hover:bg-destructive/90"
            onClick={() => name && onConfirm(name, purge)}
          >
            预览改动
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function MoveDialog({ svc, onCancel, onConfirm }: { svc: ServiceView | null; onCancel: () => void; onConfirm: (svc: ServiceView, to: string) => void }) {
  const { status } = useStatus();
  const [to, setTo] = useState("");
  useEffect(() => setTo(""), [svc]);
  const options = serverOptions((status?.servers ?? []).filter((s) => s.joined && s.name !== svc?.spec.server));
  return (
    <Dialog open={!!svc} onOpenChange={(o) => !o && onCancel()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>迁移 {svc?.name}</DialogTitle>
          <DialogDescription>
            从 {svc?.spec.server} 迁出，域名不变；有数据卷时会短暂停服，旧数据保留。
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-2">
          <Label htmlFor="move-to">目标服务器</Label>
          {options.length ? (
            <Picker id="move-to" value={to} options={options} onChange={setTo} placeholder="选择服务器…" />
          ) : (
            <p className="text-sm text-muted-foreground">没有其他已加入的服务器。</p>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel}>取消</Button>
          <Button disabled={!to} onClick={() => svc && onConfirm(svc, to)}>预览改动</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
