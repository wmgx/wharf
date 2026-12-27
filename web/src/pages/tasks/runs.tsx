import { DownloadIcon, LoaderCircleIcon, SquareIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { Empty, ErrorNote, StatusBadge } from "@/components/common";
import { LogTextBox } from "@/components/LogTextBox";
import { taskOps, useOpCtx } from "@/components/ops";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { cn, FILL_LOG } from "@/lib/utils";
import type { TaskArtifactsView, TaskRunView, TaskView } from "@/types";
import { runStatusDisplay } from "./model";

const TRIGGERS: Record<string, string> = {
  schedule: "定时",
  catch_up: "补跑",
  scheduled: "定时",
  manual: "手动",
  hook: "网址",
  ping: "报到",
  late: "迟到",
};

export function Runs({ task }: { task: TaskView }) {
  const { data, error, refresh } = usePoll<TaskRunView[]>(
    `/api/tasks/${encodeURIComponent(task.name)}/runs?limit=50`,
    10000,
  );
  const { data: artifactsView } = usePoll<TaskArtifactsView>(
    task.spec.kind === "action" ? null : `/api/tasks/${encodeURIComponent(task.name)}/artifacts`,
    15000,
  );
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [cancelling, setCancelling] = useState<number | null>(null);

  useEffect(() => {
    window.addEventListener("wharf:tasks", refresh);
    return () => window.removeEventListener("wharf:tasks", refresh);
  }, [refresh]);

  const ctx = useOpCtx();
  const nav = useNavigate();
  const runOp = taskOps.find((op) => op.id === "run")!;

  const cancelRun = async (runId: number) => {
    setCancelling(runId);
    try {
      await api.post(`/api/tasks/runs/${runId}/cancel`, {});
      toast.success("已发送取消请求");
      refresh();
    } catch (e) {
      toast.error("取消失败", { description: (e as Error).message });
    } finally {
      setCancelling(null);
    }
  };

  const runs = data ?? [];
  const active = runs.find((r) => r.id === selectedId) ?? runs[0] ?? null;
  const status = active && runStatusDisplay(task, active.status, active.output);
  const activeFiles = active
    ? active.artifacts?.length
      ? active.artifacts
      : artifactsView?.run_id === active.id
        ? artifactsView.artifacts
        : []
    : [];

  return (
    <div className="space-y-4">
      <ErrorNote error={error} />
      {data?.length === 0 ? (
        <Empty
          action={
            task.spec.kind !== "ping" ? (
              <Button size="sm" onClick={() => runOp.run(task, { ...ctx, nav })}>
                立即运行
              </Button>
            ) : undefined
          }
        >
          {task.spec.kind === "ping" ? "还没有收到过报到" : "还没有运行过"}
        </Empty>
      ) : (
        !!runs.length && active && status && (
          <div className="grid grid-cols-1 lg:grid-cols-[18rem_minmax(0,1fr)] gap-4 items-start">
            <div className="rounded-xl border bg-card divide-y overflow-y-auto max-h-[68vh]">
              {runs.map((r) => {
                const isSelected = r.id === active.id;
                const [tone, label] = runStatusDisplay(task, r.status, r.output);
                const dur = r.ended_at
                  ? `${Math.round((new Date(r.ended_at).getTime() - new Date(r.started_at).getTime()) / 1000)} 秒`
                  : "运行中";
                return (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => setSelectedId(r.id)}
                    className={cn(
                      "w-full text-left px-3.5 py-2.5 transition-colors cursor-pointer space-y-1",
                      isSelected ? "bg-accent" : "hover:bg-accent/50",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <StatusBadge tone={tone}>
                        {r.status === "running" && <LoaderCircleIcon className="size-3 animate-spin" />}
                        {label}
                      </StatusBadge>
                      <span className="text-meta text-muted-foreground tabular-nums">{dur}</span>
                    </div>
                    <div className="text-xs font-mono text-foreground tabular-nums">
                      {new Date(r.started_at).toLocaleString("zh-CN")}
                    </div>
                    <div className="flex items-center justify-between gap-2 text-meta text-muted-foreground">
                      <span>{TRIGGERS[r.trigger] ?? r.trigger}</span>
                      <span className="font-mono">
                        {r.exit_code != null ? `exit ${r.exit_code}` : ""}
                        {r.mem_peak != null ? ` · ${(r.mem_peak / 1024 / 1024).toFixed(0)} MB` : ""}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="min-w-0 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-meta text-muted-foreground">
                <div className="flex flex-wrap items-center gap-3 tabular-nums">
                  <StatusBadge tone={status[0]}>{status[1]}</StatusBadge>
                  <span>开始：{new Date(active.started_at).toLocaleString("zh-CN")}</span>
                  <span>
                    耗时：
                    {active.ended_at
                      ? `${Math.round((new Date(active.ended_at).getTime() - new Date(active.started_at).getTime()) / 1000)} 秒`
                      : "—"}
                  </span>
                  {active.exit_code != null && <span className="font-mono">退出码 {active.exit_code}</span>}
                  {active.mem_peak != null && (
                    <span>内存峰值 {(active.mem_peak / 1024 / 1024).toFixed(1)} MB</span>
                  )}
                </div>
                {active.status === "running" && (
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={cancelling === active.id}
                    onClick={() => cancelRun(active.id)}
                  >
                    <SquareIcon className="size-3" />
                    取消运行
                  </Button>
                )}
              </div>

              <LogTextBox
                title={`运行 #${active.id} 日志`}
                text={active.output || "（没有输出）"}
                filename={`${task.name}-run-${active.id}.log`}
                heightClass={FILL_LOG}
              />

              {task.spec.kind !== "action" && activeFiles.length > 0 && (
                <Card className="gap-0 p-4 space-y-2.5">
                  <div className="text-body font-medium">运行产物（{activeFiles.length}）</div>
                  <div className="flex flex-wrap gap-2">
                    {activeFiles.map((a) => (
                      <a
                        key={a.path}
                        href={`/api/tasks/${encodeURIComponent(task.name)}/runs/${active.id}/artifacts/download?path=${encodeURIComponent(a.path)}`}
                        download
                        className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1 font-mono text-xs hover:bg-accent transition-colors"
                      >
                        <DownloadIcon className="size-3" />
                        <span>{a.path}</span>
                        <span className="text-muted-foreground">
                          ({Math.max(1, Math.round(a.size / 1024))} KB)
                        </span>
                      </a>
                    ))}
                  </div>
                </Card>
              )}
            </div>
          </div>
        )
      )}
    </div>
  );
}
