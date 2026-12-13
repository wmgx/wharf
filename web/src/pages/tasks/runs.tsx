import { DownloadIcon, LoaderCircleIcon, SquareIcon } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { CodeBlock, Empty, ErrorNote, StatusBadge } from "@/components/common";
import { Panel } from "@/components/kit";
import { taskOps, useOpCtx } from "@/components/ops";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { TaskArtifactsView, TaskRunView, TaskView } from "@/types";
import { STATUS } from "./model";

const TRIGGERS: Record<string, string> = {
  schedule: "定时",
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
    `/api/tasks/${encodeURIComponent(task.name)}/artifacts`,
    15000,
  );
  const [open, setOpen] = useState<number | null>(null);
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
        !!data?.length && (
          <Panel>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>开始</TableHead>
                  <TableHead>耗时</TableHead>
                  <TableHead>内存</TableHead>
                  <TableHead>结果</TableHead>
                  <TableHead>退出码</TableHead>
                  <TableHead>触发</TableHead>
                  <TableHead className="w-24 text-right" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.map((r) => {
                  const files = r.artifacts?.length
                    ? r.artifacts
                    : artifactsView?.run_id === r.id
                      ? artifactsView.artifacts
                      : [];
                  return (
                    <Fragment key={r.id}>
                      <TableRow className="cursor-pointer" onClick={() => setOpen(open === r.id ? null : r.id)}>
                        <TableCell className="tabular-nums">
                          {new Date(r.started_at).toLocaleString("zh-CN")}
                        </TableCell>
                        <TableCell className="tabular-nums">
                          {r.ended_at
                            ? `${Math.round((new Date(r.ended_at).getTime() - new Date(r.started_at).getTime()) / 1000)} 秒`
                            : "-"}
                        </TableCell>
                        <TableCell className="tabular-nums">
                          {r.mem_peak == null ? "—" : `${(r.mem_peak / 1024 / 1024).toFixed(1)} MB`}
                        </TableCell>
                        <TableCell>
                          <StatusBadge tone={STATUS[r.status][0]}>
                            {r.status === "running" && <LoaderCircleIcon className="size-3 animate-spin" />}
                            {STATUS[r.status][1]}
                          </StatusBadge>
                        </TableCell>
                        <TableCell className="font-mono">{r.exit_code ?? "-"}</TableCell>
                        <TableCell>{TRIGGERS[r.trigger] ?? r.trigger}</TableCell>
                        <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                          {r.status === "running" && (
                            <Button
                              type="button"
                              variant="ghost"
                              size="xs"
                              disabled={cancelling === r.id}
                              onClick={() => cancelRun(r.id)}
                            >
                              <SquareIcon className="size-3" />
                              取消
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                      {open === r.id && (
                        <TableRow>
                          <TableCell colSpan={7} className="space-y-3 bg-muted/20 p-4">
                            <CodeBlock className="max-h-80 whitespace-pre-wrap break-all">
                              {r.output || "（没有输出）"}
                            </CodeBlock>
                            {files.length > 0 && (
                              <div className="space-y-1.5">
                                <div className="text-xs font-medium text-muted-foreground">运行产物</div>
                                <div className="flex flex-wrap gap-2">
                                  {files.map((a) => (
                                    <a
                                      key={a.path}
                                      href={`/api/tasks/${encodeURIComponent(task.name)}/runs/${r.id}/artifacts/download?path=${encodeURIComponent(a.path)}`}
                                      download
                                      className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1 font-mono text-xs hover:bg-accent"
                                    >
                                      <DownloadIcon className="size-3" />
                                      <span>{a.path}</span>
                                      <span className="text-muted-foreground">
                                        ({Math.max(1, Math.round(a.size / 1024))} KB)
                                      </span>
                                    </a>
                                  ))}
                                </div>
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      )}
                    </Fragment>
                  );
                })}
              </TableBody>
            </Table>
          </Panel>
        )
      )}
    </div>
  );
}
