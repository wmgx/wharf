import { useEffect } from "react";
import { useParams } from "react-router-dom";
import { ApiError, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, StatusBadge } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { OpBar, taskOps } from "@/components/ops";
import { useTab } from "@/components/page-tabs";
import { useShell } from "@/store/shell-store";
import { StickyHead } from "@/components/StickyHead";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { TaskView } from "@/types";
import { TaskForm } from "./form";
import { KIND, STATUS, cronText, where } from "./model";
import { Overview } from "./overview";
import { Runs } from "./runs";

const TABS = ["overview", "runs", "settings"] as const;

export function TaskDetail() {
  const { name = "" } = useParams();
  const { guardedNavigate } = useShell();
  const actions = useActions();
  const { data, error, refresh } = usePoll<TaskView>(
    `/api/tasks/${encodeURIComponent(name)}?reveal=true`,
    10000,
  );
  const [tab, setTab] = useTab(TABS, "overview");

  useEffect(() => {
    window.addEventListener("wharf:tasks", refresh);
    return () => window.removeEventListener("wharf:tasks", refresh);
  }, [refresh]);

  if (!data) {
    if (error instanceof ApiError && error.status === 404) {
      return (
        <EmptyState
          title={`没有定时任务 ${name}`}
          description="任务可能已删除，或名称有误。"
          action={<BackLink label="返回任务列表" onClick={() => guardedNavigate("/tasks")} />}
        />
      );
    }
    return (
      <div className="space-y-4">
        <ErrorNote error={error} />
        <Skeleton className="h-40 rounded-xl" />
      </div>
    );
  }

  const task = data;
  const last = task.last;
  const badge = !task.spec.enabled
    ? (["idle", "已停用"] as const)
    : last
      ? STATUS[last.status]
      : (["idle", "没运行过"] as const);

  return (
    <div className="space-y-5">
      <StickyHead>
        <BackLink label="定时任务" onClick={() => guardedNavigate("/tasks")} />
        <PageHeader
          title={
            <span className="inline-flex items-center gap-2 font-mono">
              <span>{task.name}</span>
              <StatusBadge tone={badge[0]}>{badge[1]}</StatusBadge>
            </span>
          }
          meta={`${KIND[task.spec.kind]} · ${where(task)} · ${cronText(task.spec.schedule) ?? task.spec.schedule}`}
          actions={<OpBar ops={taskOps} target={task} label={`${task.name} 的操作`} />}
        />
        <Tabs value={tab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
          <TabsList>
            <TabsTrigger value="overview">概览</TabsTrigger>
            <TabsTrigger value="runs">运行记录</TabsTrigger>
            <TabsTrigger value="settings">设置</TabsTrigger>
          </TabsList>
        </Tabs>
      </StickyHead>

      <Tabs value={tab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
        <TabsContent value="overview" className="mt-0">
          <Overview task={task} onRuns={() => setTab("runs")} />
        </TabsContent>
        <TabsContent value="runs" className="mt-0">
          <Runs task={task} />
        </TabsContent>
        <TabsContent value="settings" className="mt-0">
          <TaskForm
            key={`${task.name}-${task.updated_at}`}
            task={task}
            taken={[task.name]}
            onSaved={() => refresh()}
          />
          <div className="mt-8 flex max-w-2xl items-center gap-3 rounded-xl border border-destructive/30 p-4">
            <span className="flex-1 text-sm">删除任务</span>
            <Button variant="destructive" size="sm" onClick={() => actions.removeTask(name)}>
              删除
            </Button>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
