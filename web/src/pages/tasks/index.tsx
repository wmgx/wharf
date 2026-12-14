import { useEffect, useMemo, useState } from "react";
import { PlayIcon, PlusIcon, SearchIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { AppSelect } from "@/components/AppSelect";
import { OpMenu, taskOps } from "@/components/ops";
import { PageHeader } from "@/components/PageHeader";
import { StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { useListState } from "@/lib/listState";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { TaskView } from "@/types";
import { TaskForm } from "./form";
import { KIND, STATUS, cronText, targetServer, where } from "./model";
import { useSearchParams } from "react-router-dom";

type StatusFilter = "all" | "failed" | "off";

const RUNTIME_LABELS: Record<string, string> = {
  python: "Python",
  node: "Node",
  shell: "Shell",
};

function kindText(t: TaskView): string {
  if (t.spec.kind !== "script") return KIND[t.spec.kind];
  return `脚本 · ${RUNTIME_LABELS[t.spec.runtime] ?? t.spec.runtime}`;
}

function lastTone(status: NonNullable<TaskView["last"]>["status"]): "ok" | "warn" | "error" | "idle" {
  if (status === "succeeded") return "ok";
  if (status === "running") return "warn";
  if (status === "failed" || status === "timed_out") return "error";
  return "idle";
}

export function TasksPage() {
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const { data, error, refresh } = usePoll<TaskView[]>("/api/tasks", 10000);
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useListState("q", "");
  const [srv, setSrv] = useListState("srv", "all");
  const [st, setSt] = useListState<StatusFilter>("st", "all");
  const [picked, setPicked] = useState<string[]>([]);
  const [busyBatch, setBusyBatch] = useState(false);

  useEffect(() => {
    window.addEventListener("wharf:tasks", refresh);
    return () => window.removeEventListener("wharf:tasks", refresh);
  }, [refresh]);

  const rows = useMemo(() => {
    const kw = q.trim().toLowerCase();
    return (data ?? []).filter((t) => {
      const target = targetServer(t);
      if (srv !== "all" && target !== srv) return false;
      if (st === "failed" && t.last?.status !== "failed" && t.last?.status !== "timed_out") return false;
      if (st === "off" && t.spec.enabled) return false;
      if (kw) {
        const svc = t.spec.kind === "exec" ? t.spec.service : "";
        if (!`${t.name} ${target} ${svc} ${kindText(t)}`.toLowerCase().includes(kw)) return false;
      }
      return true;
    });
  }, [data, q, srv, st]);

  const pickedTasks = useMemo(
    () => (data ?? []).filter((t) => picked.includes(t.name)),
    [data, picked],
  );
  const hiddenCount = picked.filter((name) => !rows.some((t) => t.name === name)).length;
  const runnable = pickedTasks.filter((t) => t.spec.kind !== "ping" && t.last?.status !== "running");

  const openNew = () => {
    const next = new URLSearchParams(params);
    next.set("new", "1");
    setParams(next);
  };
  const closeNew = () => {
    const next = new URLSearchParams(params);
    next.delete("new");
    setParams(next);
  };

  const runBatch = async () => {
    if (!runnable.length) return;
    setBusyBatch(true);
    let ok = 0;
    try {
      for (const t of runnable) {
        await api.post(`/api/tasks/${encodeURIComponent(t.name)}/run`, {});
        ok++;
      }
      toast.success(`已触发 ${ok} 个任务`);
      setPicked([]);
      refresh();
    } catch (e) {
      toast.error("批量运行失败", { description: (e as Error).message });
    } finally {
      setBusyBatch(false);
    }
  };

  const toggleBatch = async (enabled: boolean) => {
    if (!pickedTasks.length) return;
    setBusyBatch(true);
    let ok = 0;
    try {
      for (const t of pickedTasks) {
        if (t.spec.enabled === enabled) continue;
        await api.put(`/api/tasks/${encodeURIComponent(t.name)}`, {
          ...t.spec,
          enabled,
        });
        ok++;
      }
      toast.success(enabled ? `已启用 ${ok} 个任务` : `已停用 ${ok} 个任务`);
      setPicked([]);
      refresh();
    } catch (e) {
      toast.error("批量更新失败", { description: (e as Error).message });
    } finally {
      setBusyBatch(false);
    }
  };

  const triggerSingle = async (t: TaskView) => {
    try {
      if (t.last?.status === "running") {
        await api.post(`/api/tasks/runs/${t.last.id}/cancel`, {});
        toast.success(`已请求取消 ${t.name}`);
      } else {
        await api.post(`/api/tasks/${encodeURIComponent(t.name)}/run`, {});
        toast.success(`已触发 ${t.name}`);
      }
      refresh();
    } catch (e) {
      toast.error("操作失败", { description: (e as Error).message });
    }
  };

  const serverChoices = [
    { value: "all", label: "全部服务器" },
    ...(status?.servers ?? []).map((s) => ({ value: s.name, label: s.name })),
  ];

  const allVisiblePicked = rows.length > 0 && rows.every((r) => picked.includes(r.name));
  const someVisiblePicked = rows.some((r) => picked.includes(r.name));

  return (
    <div className="space-y-4">
      <PageHeader
        title="定时任务"
        count={data?.length}
        actions={
          <Button type="button" size="sm" onClick={openNew}>
            <PlusIcon className="size-4" />
            新建任务
          </Button>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <Segmented
          value={st}
          onChange={setSt}
          options={[
            ["all", "全部"],
            ["failed", "失败"],
            ["off", "停用"],
          ]}
        />
        <div className="relative w-full sm:w-64">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="搜索任务、服务或服务器"
            className="h-8 pl-8 text-body"
          />
        </div>
        <AppSelect
          ariaLabel="筛选服务器"
          value={srv}
          onValueChange={setSrv}
          className="w-36 font-mono"
          options={serverChoices}
        />
        {picked.length > 0 && (
          <span className="ml-auto flex flex-wrap items-center gap-1.5 text-body">
            <span className="text-muted-foreground tabular-nums">
              已选 {picked.length}
              {hiddenCount > 0 ? ` · 筛选外 ${hiddenCount} 条` : ""}
            </span>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!runnable.length || busyBatch}
              onClick={runBatch}
            >
              运行
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busyBatch}
              onClick={() => toggleBatch(false)}
            >
              停用
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busyBatch}
              onClick={() => toggleBatch(true)}
            >
              启用
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => setPicked([])}>
              取消
            </Button>
          </span>
        )}
      </div>

      <ErrorNote error={error} />

      {!data ? (
        <Skeleton className="h-44 rounded-xl" />
      ) : data.length === 0 ? (
        <EmptyState
          title="还没有定时任务"
          description="支持在服务容器内执行命令、一次性容器、宿主机命令、脚本或外部报到监控。"
          action={
            <Button type="button" size="sm" onClick={openNew}>
              <PlusIcon className="size-4" />
              新建任务
            </Button>
          }
        />
      ) : (
        <DataTable
          fill
          rows={rows}
          rowKey={(t) => t.name}
          empty={<EmptyState title="没有符合条件的任务" />}
          onRowClick={(t) => guardedNavigate(`/tasks/${encodeURIComponent(t.name)}`)}
          cols={[
            {
              key: "pick",
              bare: true,
              width: "w-10",
              header: (
                <Checkbox
                  checked={allVisiblePicked ? true : someVisiblePicked ? "indeterminate" : false}
                  aria-label="全选当前列表任务"
                  onCheckedChange={(v) => {
                    const names = rows.map((r) => r.name);
                    setPicked((prev) =>
                      v ? Array.from(new Set([...prev, ...names])) : prev.filter((n) => !names.includes(n)),
                    );
                  }}
                />
              ),
              cell: (t) => (
                <span onClick={(e) => e.stopPropagation()}>
                  <Checkbox
                    checked={picked.includes(t.name)}
                    aria-label={`选择 ${t.name}`}
                    onCheckedChange={(v) =>
                      setPicked((prev) => (v ? [...prev, t.name] : prev.filter((x) => x !== t.name)))
                    }
                  />
                </span>
              ),
            },
            {
              key: "name",
              header: "任务",
              width: "w-[26%]",
              cell: (t) => (
                <div className="flex min-w-0 items-center gap-1.5">
                  <span className="font-mono font-medium truncate">{t.name}</span>
                  {!t.spec.enabled && <Tag>已停用</Tag>}
                  {t.migrating && <Tag tone="info">迁移中</Tag>}
                </div>
              ),
            },
            {
              key: "kind",
              header: "形式",
              show: "hidden lg:table-cell",
              cell: (t) => <span className="text-muted-foreground whitespace-nowrap">{kindText(t)}</span>,
            },
            {
              key: "where",
              header: "在哪",
              cell: (t) => <span className="font-mono text-meta whitespace-nowrap">{where(t)}</span>,
            },
            {
              key: "when",
              header: "时间",
              cell: (t) => {
                const friendly = cronText(t.spec.schedule);
                const nextText =
                  t.spec.enabled && t.next_at
                    ? new Date(t.next_at).toLocaleString("zh-CN", {
                        month: "2-digit",
                        day: "2-digit",
                        hour: "2-digit",
                        minute: "2-digit",
                      })
                    : null;
                return (
                  <div className="whitespace-nowrap">
                    <div>
                      {t.spec.kind === "ping" ? "预期 " : ""}
                      {friendly ?? t.spec.schedule}
                    </div>
                    <div className="text-meta text-muted-foreground">
                      {friendly ? <span className="font-mono">{t.spec.schedule}</span> : null}
                      {friendly && nextText ? " · " : ""}
                      {nextText ? `下次 ${nextText}` : !t.spec.enabled ? "已停用" : null}
                    </div>
                  </div>
                );
              },
            },
            {
              key: "last",
              header: "上次",
              cell: (t) =>
                !t.last ? (
                  <span className="text-muted-foreground">没运行过</span>
                ) : (
                  <button
                    type="button"
                    className="text-left hover:underline"
                    onClick={(e) => {
                      e.stopPropagation();
                      guardedNavigate(`/tasks/${encodeURIComponent(t.name)}?tab=runs`);
                    }}
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <StatusDot tone={lastTone(t.last.status)} />
                      {STATUS[t.last.status][1]}
                    </span>
                    <span className="block text-meta text-muted-foreground tabular-nums">
                      {ago(t.last.started_at)}
                    </span>
                  </button>
                ),
            },
            {
              key: "op",
              header: "",
              right: true,
              bare: true,
              cell: (t) => (
                <div className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                  {t.spec.kind !== "ping" && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="text-muted-foreground"
                      onClick={() => triggerSingle(t)}
                    >
                      {t.last?.status === "running" ? (
                        <SquareIcon className="size-3.5" />
                      ) : (
                        <PlayIcon className="size-3.5" />
                      )}
                      {t.last?.status === "running" ? "取消运行" : "运行"}
                    </Button>
                  )}
                  <OpMenu ops={taskOps} target={t} label={`${t.name} 的操作`} size="icon-sm" />
                </div>
              ),
            },
          ]}
        />
      )}

      <Sheet open={params.get("new") === "1"} onOpenChange={(open) => !open && closeNew()}>
        <SheetContent className="w-full gap-0 sm:max-w-xl" aria-describedby={undefined}>
          <SheetHeader className="border-b">
            <SheetTitle>新建任务</SheetTitle>
          </SheetHeader>
          <div className="overflow-y-auto p-6">
            <TaskForm
              key={params.get("server") ?? ""}
              task={null}
              server={params.get("server") ?? undefined}
              taken={(data ?? []).map((t) => t.name)}
              onSaved={(n) => {
                closeNew();
                refresh();
                guardedNavigate(`/tasks/${encodeURIComponent(n)}`);
              }}
              onCancel={closeNew}
            />
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
