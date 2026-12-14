import { useMemo, useState, type ReactNode } from "react";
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
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import type { Plan, Run, UndoStatusView } from "@/types";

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

export function ObserveRunsPanel({ navigation }: { navigation?: ReactNode }) {
  const actions = useActions();
  const { data, error, refresh } = usePoll<Run[]>("/api/runs?limit=100", 5000);
  const { data: undo, refresh: refreshUndo } = usePoll<UndoStatusView>("/api/undo", 15000);
  const [filter, setFilter] = useState<RunFilter>("all");
  const [query, setQuery] = useState("");
  const [undoPlan, setUndoPlan] = useState<Plan | null>(null);
  const [undoBusy, setUndoBusy] = useState(false);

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

  const startUndo = async (force = false) => {
    setUndoBusy(true);
    try {
      const plan = await api.post<Plan>("/api/undo", force ? { force: true } : {});
      setUndoPlan(plan);
    } catch (e) {
      toast.error("生成撤回计划失败", { description: (e as Error).message });
    } finally {
      setUndoBusy(false);
    }
  };

  const applyUndoPlan = async () => {
    if (!undoPlan) return;
    setUndoBusy(true);
    try {
      const res = await api.apply(undoPlan.plan_id, undoPlan.needs_confirm ?? []);
      const pid = undoPlan.plan_id;
      setUndoPlan(null);
      actions.watch(res.run_id, `撤回计划 ${pid}`);
      refreshUndo();
      refresh();
    } catch (e) {
      toast.error("执行撤回失败", { description: (e as Error).message });
    } finally {
      setUndoBusy(false);
    }
  };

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
      const res = await api.post<{ run_id: string }>(`/api/runs/${encodeURIComponent(r.run_id)}/retry`, {});
      toast.success("已发起重试");
      refresh();
      if (res?.run_id) actions.view(res.run_id, `重试：${runTitle(r)}`);
    } catch (e) {
      toast.error("重试失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        {navigation}
        {undo?.available && !undo.already_undone && (
          <div className="flex w-full min-w-0 flex-wrap items-center gap-2 md:w-auto md:flex-1 md:max-w-lg text-meta text-muted-foreground">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="shrink-0">最近可撤回</span>
                <Tip text={[undo.run_id, undo.actor, ...(undo.summary ?? [])].filter(Boolean).join(" · ")}>
                  <button className="truncate text-left text-foreground hover:underline" disabled={!undo.run_id} onClick={() => undo.run_id && actions.view(undo.run_id, "最近可撤回执行")}>
                    {undo.summary?.join("、") || undo.run_id}
                    {undo.actor && <span className="ml-2 text-muted-foreground">{undo.actor}</span>}
                  </button>
                </Tip>
              </div>
              {!!undo.stale_resources?.length && (
                <div className="text-xs text-warning">
                  以下资源之后发生过变化：{undo.stale_resources.join("、")}
                </div>
              )}
              {!undo.reversible && !!undo.non_reversible_reasons?.length && (
                <div className="text-xs text-warning">
                  部分操作不可自动逆转：{undo.non_reversible_reasons.join("；")}
                </div>
              )}
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={undoBusy}
              onClick={() => startUndo(!undo.reversible)}
            >
              <RotateCcwIcon className="size-3.5" />
              {undo.reversible ? "预览撤回计划" : "预览部分撤回"}
            </Button>
          </div>
        )}
      </div>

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
      </div>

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
                      <div className="flex items-baseline gap-2">
                        <span className="truncate font-medium" title={title}>{title}</span>
                        <span className="hidden xl:inline-block max-w-40 truncate shrink-0 font-mono text-meta text-muted-foreground" title={r.run_id}>{r.run_id}</span>
                      </div>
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
                      <Button type="button" variant="ghost" size="xs" onClick={() => retryRun(r)}>
                        <RotateCcwIcon className="size-3" />
                        重试
                      </Button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
      </PagedList>

      <Dialog open={Boolean(undoPlan)} onOpenChange={(v) => !v && setUndoPlan(null)}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="font-mono text-base">预览撤回计划 {undoPlan?.plan_id}</DialogTitle>
          </DialogHeader>
          {undoPlan && (
            <div className="max-h-[55vh] space-y-2.5 overflow-y-auto text-xs">
              {!!undoPlan.warnings?.length && (
                <div className="rounded-md border border-warning/40 bg-warning/10 p-2.5 text-warning">
                  {undoPlan.warnings.join("；")}
                </div>
              )}
              <div className="divide-y rounded-lg border">
                {undoPlan.items.map((it) => (
                  <div key={it.id} className="space-y-1 p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium">{it.address}</span>
                      <StatusBadge tone="warn" text={it.action} />
                    </div>
                    <div className="text-muted-foreground">{it.reason}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setUndoPlan(null)}>
              取消
            </Button>
            <Button type="button" size="sm" disabled={undoBusy} onClick={applyUndoPlan}>
              {undoBusy ? "执行中…" : "确认撤回"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
