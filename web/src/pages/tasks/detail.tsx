import { useEffect } from "react";
import { useParams } from "react-router-dom";
import { ApiError, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, StatusBadge } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { Panel } from "@/components/kit";
import { OpBar, taskOps } from "@/components/ops";
import { useTab } from "@/components/page-tabs";
import { useShell } from "@/store/shell-store";
import { StickyHead } from "@/components/StickyHead";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { TaskView } from "@/types";
import { KIND, STATUS } from "./model";
import { TaskForm } from "./form";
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
  const runStatus = task.last ? STATUS[task.last.status] : null;

  return (
    <div className="space-y-4">
      <StickyHead>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-page font-semibold tracking-tight font-mono">{task.name}</h1>
              {task.spec.enabled === false ? (
                <StatusBadge tone="idle">已停用</StatusBadge>
              ) : runStatus ? (
                <StatusBadge tone={runStatus[0]}>{runStatus[1]}</StatusBadge>
              ) : (
                <StatusBadge tone="ok">已启用</StatusBadge>
              )}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground">
              <Tag>{KIND[task.spec.kind]}</Tag>
              {task.spec.schedule && (
                <>
                  <span aria-hidden>·</span>
                  <span className="font-mono text-meta">{task.spec.schedule}</span>
                </>
              )}
              {task.target_server && (
                <>
                  <span aria-hidden>·</span>
                  <span>在 {task.target_server}</span>
                </>
              )}
              {"service" in task.spec && task.spec.service && (
                <>
                  <span aria-hidden>·</span>
                  <span>服务 {task.spec.service}</span>
                </>
              )}
            </div>
          </div>
        </div>
        <Tabs value={tab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <TabsList>
              <TabsTrigger value="overview">概览</TabsTrigger>
              <TabsTrigger value="runs">运行记录</TabsTrigger>
              <TabsTrigger value="settings">设置</TabsTrigger>
            </TabsList>
            <div className="flex items-center gap-2 shrink-0">
              <OpBar ops={taskOps} target={task} label={`${task.name} 的操作`} />
            </div>
          </div>
        </Tabs>
      </StickyHead>

      <Tabs value={tab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
        <TabsContent value="overview" className="mt-0">
          <Overview task={task} onRuns={() => setTab("runs")} onSettings={() => setTab("settings")} />
        </TabsContent>
        <TabsContent value="runs" className="mt-0">
          <Runs task={task} />
        </TabsContent>
        <TabsContent value="settings" className="mt-0">
          <div className="mx-auto w-full max-w-3xl space-y-6">
            <Panel className="p-5 sm:p-6">
              <TaskForm
                key={`${task.name}-${task.updated_at}`}
                task={task}
                taken={[task.name]}
                onSaved={() => refresh()}
              />
            </Panel>
            <div className="flex items-center gap-3 rounded-xl border border-destructive/30 bg-card p-4">
              <span className="flex-1 text-sm">删除任务</span>
              <Button variant="destructive" size="sm" onClick={() => actions.removeTask(name)}>
                删除
              </Button>
            </div>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
