import { useMemo, useState } from "react";
import { RotateCcwIcon, SearchIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { Tip } from "@/components/kit";
import { PagedList } from "@/components/PagedList";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { undoBlocked } from "@/lib/planFlowState";
import type { Run, UndoStatusView } from "@/types";

export function runTitle(r: Run): string {
  const titles = r.steps.map((s) => s.title);
  if (titles.length === 0) return "空执行";
  return titles.length <= 2 ? titles.join("、") : `${titles.slice(0, 2).join("、")} 等 ${titles.length} 步`;
}

function durationText(from?: string, to?: string): string {
  if (!from || !to) return "-";
  const s = Math.max(0, Math.round((new Date(to).getTime() - new Date(from).getTime()) / 1000));
  return s < 60 ? `${s} 秒` : `${Math.floor(s / 60)} 分 ${s % 60} 秒`;
}

type RunFilter = "all" | Run["status"];

export function ObserveRunsPanel() {
  const actions = useActions();
  const { data, error, refresh } = usePoll<Run[]>("/api/runs?limit=100", 5000);
  const { data: undo, refresh: refreshUndo } = usePoll<UndoStatusView>("/api/undo", 15000);
  const [filter, setFilter] = useState<RunFilter>("all");
  const [query, setQuery] = useState("");
  const undoReason = undo && undoBlocked(undo.plan_id ?? "", undo);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...(data ?? [])]
      .sort((a, b) => Number(b.status === "running") - Number(a.status === "running"))
      .filter((r) => {
        if (filter !== "all" && r.status !== filter) return false;
        if (!q) return true;
        const text = `${r.run_id} ${r.plan_id ?? ""} ${runTitle(r)} ${r.steps.map((s) => s.title).join(" ")}`.toLowerCase();
        return text.includes(q);
      });
  }, [data, filter, query]);

  const cancelRun = async (r: Run) => {
    try {
      await api.post(`/api/runs/${encodeURIComponent(r.run_id)}/cancel`, {});
      toast.success("已发送取消请求");
      refresh();
    } catch (e) {
      toast.error("取消失败", { description: (e as Error).message });
    }
  };

  const retryRun = async (r: Run) => {
    try {
      const res = await api.retryRun(r.run_id);
      toast.success("已发起重试");
      refresh();
      actions.watch(res.run_id, `重试：${runTitle(r)}`);
    } catch (e) {
      toast.error("重试失败", { description: (e as Error).message });
    }
  };

  const hasFilters = filter !== "all" || query.trim() !== "";

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="搜索运行记录"
            placeholder="搜标题、步骤或执行编号…"
            className="h-8 pl-8 text-body"
          />
        </div>
        <Segmented
          value={filter}
          onChange={setFilter}
          options={[
            ["all", "全部"],
            ["running", "执行中"],
            ["succeeded", "成功"],
            ["failed", "失败"],
            ["cancelled", "已取消"],
          ]}
        />
        {hasFilters && (
          <button
            type="button"
            onClick={() => {
              setFilter("all");
              setQuery("");
            }}
            className="h-8 px-2 text-body text-muted-foreground hover:text-foreground cursor-pointer"
          >
            清除筛选
          </button>
        )}
      </div>

      {undo?.available && !undo.already_undone && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted/40 px-4 py-2.5 text-body">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
              <span className="shrink-0 text-meta text-muted-foreground">最近配置变更</span>
              <Tip text={[undo.run_id, undo.actor, ...(undo.summary ?? [])].filter(Boolean).join(" · ")}>
                <button
                  type="button"
                  className="min-w-0 truncate text-left font-medium text-foreground hover:text-primary hover:underline underline-offset-2 disabled:pointer-events-none cursor-pointer"
                  disabled={!undo.run_id}
                  onClick={() => undo.run_id && actions.view(undo.run_id, "最近可撤回执行")}
                >
                  {undo.summary?.join("、") || undo.run_id}
                </button>
              </Tip>
              {undo.actor && (
                <span className="shrink-0 text-meta text-muted-foreground">{undo.actor}</span>
              )}
            </div>
            {undoReason && <div className="mt-0.5 text-meta text-warning">{undoReason}</div>}
          </div>
          {undo.plan_id && !undoReason && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={() => actions.plan({
                title: "预览回滚计划",
                undoPlanId: undo.plan_id!,
                onSettled: () => { refreshUndo(); refresh(); },
              })}
            >
              <RotateCcwIcon className="size-3.5" />
              预览回滚
            </Button>
          )}
        </div>
      )}

      <ErrorNote error={error} />

      <PagedList rows={filtered} filter={`${filter}:${query}`}>
        {(items) => (
          <DataTable
            fill
            rows={items}
            rowKey={(r) => r.run_id}
            empty={<EmptyState title="没有符合条件的运行记录" />}
            onRowClick={(r) => actions.view(r.run_id, runTitle(r))}
            cols={[
              {
                key: "title",
                header: "记录",
                className: "md:w-full md:max-w-0",
                cell: (r) => {
                  const title = runTitle(r);
                  const failed = r.steps.find((s) => s.status === "failed");
                  return (
                    <div data-run-row={r.run_id} className="min-w-0 space-y-0.5">
                      <div className="truncate font-medium" title={title}>{title}</div>
                      <div className="truncate font-mono text-meta text-muted-foreground" title={r.run_id}>{r.run_id}</div>
                      {failed?.error?.message && (
                        <div className="truncate text-meta text-destructive" title={failed.error.message}>{failed.error.message}</div>
                      )}
                    </div>
                  );
                },
              },
              {
                key: "steps",
                header: "步骤",
                className: "whitespace-nowrap",
                show: "hidden md:table-cell",
                cell: (r) => (
                  <span className="font-mono text-meta text-muted-foreground tabular-nums">
                    {r.steps.length} 步
                  </span>
                ),
              },
              {
                key: "status",
                header: "状态",
                className: "whitespace-nowrap",
                bare: true,
                cell: (r) => {
                  const tone =
                    r.status === "succeeded"
                      ? "ok"
                      : r.status === "running"
                        ? "warn"
                        : r.status === "cancelled"
                          ? "idle"
                          : "error";
                  const text =
                    r.status === "succeeded"
                      ? "成功"
                      : r.status === "running"
                        ? "执行中"
                        : r.status === "cancelled"
                          ? "已取消"
                          : "失败";
                  return <StatusBadge tone={tone} text={text} />;
                },
              },
              {
                key: "time",
                header: "时间",
                className: "whitespace-nowrap",
                cell: (r) => (
                  <span className="text-muted-foreground whitespace-nowrap">
                    {r.started_at ? ago(r.started_at) : "-"}
                  </span>
                ),
              },
              {
                key: "duration",
                header: "耗时",
                right: true,
                cell: (r) => (
                  <span className="font-mono tabular-nums whitespace-nowrap">
                    {durationText(r.started_at, r.finished_at)}
                  </span>
                ),
              },
              {
                key: "op",
                header: "",
                right: true,
                bare: true,
                cell: (r) => (
                  <div className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                    {r.status === "running" && (
                      <Button type="button" variant="ghost" size="xs" onClick={() => cancelRun(r)}>
                        <SquareIcon className="size-3" />
                        取消
                      </Button>
                    )}
                    {r.status === "failed" && (
                      <Button type="button" variant="ghost" size="xs" onClick={() => r.plan_id ? actions.view(r.run_id, runTitle(r)) : retryRun(r)}>
                        <RotateCcwIcon className="size-3" />
                        {r.plan_id ? "处理失败" : "重试"}
                      </Button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
      </PagedList>
    </div>
  );
}
