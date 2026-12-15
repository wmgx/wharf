import { useEffect, useMemo, useState } from "react";
import { PlayIcon, PlusIcon, SearchIcon, SquareIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { Panel } from "@/components/kit";
import { AppSelect } from "@/components/AppSelect";
import { OpMenu, taskOps } from "@/components/ops";
import { PageHeader } from "@/components/PageHeader";
import { StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Skeleton } from "@/components/ui/skeleton";
import { useListState } from "@/lib/listState";
import { cn } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { Status, TaskView } from "@/types";
import { NewTaskDialog } from "./form";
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
  const view = params.get("view");
  const active = view === "schedule" || view === "runtimes" ? view : "list";
  const [creating, setCreating] = useState(false);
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

  const closeNew = () => {
    setCreating(false);
    if (params.get("new") !== "1") return;
    const next = new URLSearchParams(params);
    next.delete("new");
    setParams(next, { replace: true });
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

  const clash = useMemo(() => {
    const items: { server: string; name: string; slot: number | null }[] = [
      ...(data ?? [])
        .filter((t) => t.spec.enabled && !t.migrating && t.spec.kind !== "ping")
        .map((t) => ({
          server: targetServer(t),
          name: t.name,
          slot: scheduleSlot(t.spec.schedule, t.next_at),
        })),
      ...(status?.services ?? [])
        .filter((s) => Boolean(s.spec.restart_schedule?.cron))
        .map((s) => ({
          server: s.spec.server,
          name: `重启 ${s.name}`,
          slot: scheduleSlot(s.spec.restart_schedule?.cron),
        })),
    ];
    const m = new Map<string, string[]>();
    for (const item of items) {
      if (item.slot === null) continue;
      const h = Math.floor(item.slot);
      const k = `${item.server}@${h}`;
      m.set(k, [...(m.get(k) ?? []), item.name]);
    }
    const groups: { server: string; hour: number; names: string[] }[] = [];
    const names = new Set<string>();
    m.forEach((list, k) => {
      if (list.length < 2) return;
      list.forEach((n) => names.add(n));
      const [server, h] = k.split("@");
      groups.push({ server, hour: Number(h), names: list });
    });
    return { names, groups };
  }, [data, status?.services]);

  const runtimeFailed = useMemo(
    () =>
      (data ?? []).some(
        (t) =>
          (t.spec.kind === "script" || t.spec.kind === "container") &&
          (t.last?.status === "failed" || t.last?.status === "timed_out"),
      ),
    [data],
  );

  const serverChoices = [
    { value: "all", label: "全部服务器" },
    ...(status?.servers ?? []).map((s) => ({ value: s.name, label: s.name })),
  ];

  const allVisiblePicked = rows.length > 0 && rows.every((r) => picked.includes(r.name));
  const someVisiblePicked = rows.some((r) => picked.includes(r.name));

  return (
    <div className="space-y-5">
      <PageHeader
        title="定时任务"
        count={data?.length}
        actions={
          active !== "runtimes" ? (
            <Button type="button" onClick={() => setCreating(true)}>
              <PlusIcon className="size-4" />
              新建任务
            </Button>
          ) : undefined
        }
      >
        <Tabs value={active} onValueChange={(v) => {
          if (v === "schedule" && st === "off") setSt("all");
          setParams(v === "list" ? {} : { view: v });
        }}>
          <TabsList>
            <TabsTrigger value="list">列表</TabsTrigger>
            <TabsTrigger value="schedule">
              <span>日程</span>
              {clash.groups.length > 0 && <span className="ml-1.5 size-1.5 rounded-full bg-warning" />}
            </TabsTrigger>
            <TabsTrigger value="runtimes">
              <span>运行环境</span>
              {runtimeFailed && <span className="ml-1.5 size-1.5 rounded-full bg-destructive" />}
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      {active === "list" && (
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
          <div className="relative w-full sm:w-72">
            <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
            <Input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              aria-label="搜索任务、服务或服务器"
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
          {active === "list" && picked.length > 0 && (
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
      )}

      <ErrorNote error={error} />

      {!data ? (
        <Skeleton className="h-44 rounded-xl" />
      ) : data.length === 0 ? (
        <EmptyState title="还没有定时任务" />
      ) : active !== "list" ? (
        <TaskOverview
          view={active}
          rows={rows}
          tasks={data}
          status={status}
          serverFilter={srv}
          query={q}
          failedOnly={st === "failed"}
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
                  {clash.names.has(t.name) && <Tag tone="danger">撞车</Tag>}
                  {t.migrating && <Tag tone="info">迁移中</Tag>}
                </div>
              ),
            },
            {
              key: "kind",
              header: "类型",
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
              header: "什么时候",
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
                  <div className="whitespace-nowrap" title={t.spec.schedule}>
                    <div>
                      {t.spec.kind === "ping" ? "预期 " : ""}
                      {friendly ?? t.spec.schedule}
                    </div>
                    <div className="text-meta text-muted-foreground">
                      {nextText ? `下次 ${nextText}` : !t.spec.enabled ? "已停用" : null}
                    </div>
                  </div>
                );
              },
            },
            {
              key: "last",
              header: "上次",
              className: "whitespace-nowrap",
              cell: (t) =>
                !t.last ? (
                  <span className="text-muted-foreground whitespace-nowrap">没运行过</span>
                ) : (
                  <button
                    type="button"
                    className="text-left hover:underline whitespace-nowrap"
                    onClick={(e) => {
                      e.stopPropagation();
                      guardedNavigate(`/tasks/${encodeURIComponent(t.name)}?tab=runs`);
                    }}
                  >
                    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                      <StatusDot tone={lastTone(t.last.status)} />
                      {STATUS[t.last.status][1]}
                    </span>
                    <span className="block text-meta text-muted-foreground tabular-nums whitespace-nowrap">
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

      {(creating || params.get("new") === "1") && (
        <NewTaskDialog
          server={params.get("server") ?? undefined}
          onClose={closeNew}
          onCreated={(name) => guardedNavigate("/tasks/" + encodeURIComponent(name))}
        />
      )}
    </div>
  );
}

function scheduleSlot(cron?: string, nextAt?: string | null): number | null {
  if (cron) {
    const parts = cron.trim().split(/\s+/);
    if (parts.length >= 2 && /^\d+$/.test(parts[0]) && /^\d+$/.test(parts[1])) {
      const m = Number(parts[0]);
      const h = Number(parts[1]);
      if (h >= 0 && h <= 23 && m >= 0 && m <= 59) return h + m / 60;
    }
  }
  if (nextAt) {
    const d = new Date(nextAt);
    if (!Number.isNaN(d.getTime())) {
      const parts = new Intl.DateTimeFormat("en-GB", {
        timeZone: "Asia/Shanghai",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }).formatToParts(d);
      const h = Number(parts.find((p) => p.type === "hour")?.value ?? NaN);
      const m = Number(parts.find((p) => p.type === "minute")?.value ?? NaN);
      if (Number.isFinite(h) && Number.isFinite(m)) return (h % 24) + m / 60;
    }
  }
  return null;
}

function TaskOverview({
  view,
  rows,
  tasks,
  status,
  serverFilter,
  query,
  failedOnly,
}: {
  view: "schedule" | "runtimes";
  rows: TaskView[];
  tasks: TaskView[];
  status?: Status | null;
  serverFilter: string;
  query: string;
  failedOnly: boolean;
}) {
  const { guardedNavigate } = useShell();
  const openTask = (t: TaskView) => guardedNavigate("/tasks/" + encodeURIComponent(t.name));
  const name = { key: "name", header: "任务", cell: (t: TaskView) => <span className="font-medium wrap-anywhere">{t.name}</span> };
  const target = { key: "target", header: "执行位置", cell: where };

  if (view === "runtimes") {
    return (
      <DataTable
        fill
        rows={rows.filter((t) => t.spec.kind === "script" || t.spec.kind === "container")}
        rowKey={(t) => t.name}
        onRowClick={openTask}
        empty="暂无匹配的脚本或一次性容器"
        cols={[
          name, target,
          { key: "type", header: "运行环境", cell: kindText },
          {
            key: "image", header: "镜像", className: "font-mono text-meta wrap-anywhere",
            cell: ({ spec }) => (spec.kind === "script" || spec.kind === "container") && (spec.image || "默认镜像"),
          },
          { key: "timeout", header: "超时", right: true, cell: (t) => t.spec.timeout_secs + " 秒" },
        ]}
      />
    );
  }

  const kw = query.trim().toLowerCase();
  const taskItems = rows
    .filter((t) => t.spec.enabled && !t.migrating)
    .map((t) => ({
      key: `t:${t.name}`,
      name: t.name,
      server: targetServer(t),
      slot: scheduleSlot(t.spec.schedule, t.next_at),
      schedule: t.spec.schedule,
      href: `/tasks/${encodeURIComponent(t.name)}`,
      failed: t.last?.status === "failed" || t.last?.status === "timed_out",
      isPing: t.spec.kind === "ping",
    }))
    .filter((x): x is Omit<typeof x, "slot"> & { slot: number } => x.slot !== null);

  const restartItems = failedOnly
    ? []
    : (status?.services ?? [])
        .filter((s) => Boolean(s.spec.restart_schedule?.cron))
        .filter((s) => serverFilter === "all" || s.spec.server === serverFilter)
        .filter((s) => !kw || `重启 ${s.name} ${s.spec.server}`.toLowerCase().includes(kw))
        .map((s) => ({
          key: `r:${s.name}`,
          name: `重启 ${s.name}`,
          server: s.spec.server,
          slot: scheduleSlot(s.spec.restart_schedule?.cron),
          schedule: s.spec.restart_schedule?.cron ?? "",
          href: `/services/${encodeURIComponent(s.name)}?tab=settings&section=svc-sec-auto`,
          failed: false,
          isPing: false,
        }))
        .filter((x): x is Omit<typeof x, "slot"> & { slot: number } => x.slot !== null);

  const allItems = [...taskItems, ...restartItems];
  const clashMap = new Map<string, string[]>();
  for (const item of [...tasks.filter((t) => t.spec.enabled && !t.migrating && t.spec.kind !== "ping").map((t) => ({ server: targetServer(t), name: t.name, slot: scheduleSlot(t.spec.schedule, t.next_at) })), ...restartItems]) {
    if (item.slot === null) continue;
    const h = Math.floor(item.slot);
    const k = `${item.server}@${h}`;
    clashMap.set(k, [...(clashMap.get(k) ?? []), item.name]);
  }
  const clashGroups: { server: string; hour: number; names: string[] }[] = [];
  const clashNames = new Set<string>();
  clashMap.forEach((names, k) => {
    if (names.length < 2) return;
    names.forEach((n) => clashNames.add(n));
    const [server, h] = k.split("@");
    clashGroups.push({ server, hour: Number(h), names });
  });

  const serverList = Array.from(new Set(allItems.map((x) => x.server))).sort();
  if (serverList.length === 0) {
    return <EmptyState title="暂无已安排的定时触发" />;
  }

  return (
    <div className="space-y-3">
      {clashGroups.length > 0 && (
        <div className="rounded-xl border border-dashed px-4 py-2.5 text-body text-muted-foreground">
          同机撞车：{clashGroups.map((g) => `${g.server} ${String(g.hour).padStart(2, "0")}:00 同时跑 ${g.names.join("、")}`).join("；")}
        </div>
      )}
      <Panel className="p-5 text-body overflow-x-auto">
        <div className="grid min-w-[42rem] grid-cols-[8rem_minmax(0,1fr)] gap-x-3">
          <span />
          <div className="relative h-6 text-meta text-muted-foreground tabular-nums">
            {[0, 3, 6, 9, 12, 15, 18, 21].map((h) => (
              <span
                key={h}
                className="absolute -translate-x-1/2"
                style={{ left: `${(h / 24) * 100}%` }}
              >
                {String(h).padStart(2, "0")}
              </span>
            ))}
          </div>
          {serverList.map((s) => {
            const ts = allItems
              .filter((x) => x.server === s)
              .sort((a, b) => a.slot - b.slot);
            const laneEnd: number[] = [];
            const laneOf = ts.map((t) => {
              let l = laneEnd.findIndex((end) => end <= t.slot);
              if (l < 0) l = laneEnd.length;
              laneEnd[l] = t.slot + 3;
              return l;
            });
            const lanes = Math.max(1, laneEnd.length);
            return (
              <div key={s} className="contents">
                <span className="py-3 font-mono truncate">{s}</span>
                <div className="relative border-t" style={{ height: lanes * 34 + 10 }}>
                  {[0, 3, 6, 9, 12, 15, 18, 21].map((h) => (
                    <span
                      key={h}
                      className="absolute top-0 bottom-0 w-px bg-border/60"
                      style={{ left: `${(h / 24) * 100}%` }}
                    />
                  ))}
                  {ts.map((t, i) => (
                    <button
                      key={t.key}
                      type="button"
                      title={`${t.name} · ${cronText(t.schedule) ?? t.schedule}`}
                      onClick={() => guardedNavigate(t.href)}
                      className={cn(
                        "absolute h-7 max-w-40 truncate rounded-md border px-2 text-meta cursor-pointer hover:bg-accent",
                        t.failed
                          ? "border-destructive/50 bg-destructive/10 text-destructive"
                          : clashNames.has(t.name)
                            ? "border-warning bg-warning/10"
                            : "bg-card",
                      )}
                      style={{
                        left: `${Math.min(92, (t.slot / 24) * 100)}%`,
                        top: 8 + laneOf[i] * 34,
                      }}
                    >
                      {t.name}
                    </button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </Panel>
    </div>
  );
}
