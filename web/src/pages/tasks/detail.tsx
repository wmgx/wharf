import { useEffect, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { ApiError, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, SectionTitle, StatusBadge } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { Line } from "@/components/fields";
import { Panel } from "@/components/kit";
import { OpBar, taskOps } from "@/components/ops";
import { useTab } from "@/components/page-tabs";
import { StickyHead } from "@/components/StickyHead";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShell } from "@/store/shell-store";
import type { TaskView } from "@/types";
import { KIND, STATUS } from "./model";
import { TaskForm, type TaskFormHandle } from "./form";
import { Overview } from "./overview";
import { Runs } from "./runs";

const TABS = ["overview", "runs", "settings"] as const;

export function TaskDetail() {
  const { name = "" } = useParams();
  const { guardedNavigate, setActiveDraft } = useShell();
  const actions = useActions();
  const { data, error, refresh } = usePoll<TaskView>(
    `/api/tasks/${encodeURIComponent(name)}?reveal=true`,
    10000,
  );
  const [tab, setTab] = useTab(TABS, "overview");
  const [dirtySections, setDirtySections] = useState<string[]>([]);
  const formRef = useRef<TaskFormHandle>(null);

  useEffect(() => {
    window.addEventListener("wharf:tasks", refresh);
    return () => window.removeEventListener("wharf:tasks", refresh);
  }, [refresh]);

  useEffect(() => {
    if (!data || dirtySections.length === 0) {
      setActiveDraft(null);
      return;
    }
    const taskName = data.name;
    setActiveDraft({
      scopeKey: `task:${taskName}`,
      objectLabel: `任务 ${taskName}`,
      count: dirtySections.length,
      sections: dirtySections,
      showGoEdit: tab !== "settings",
      onGoEdit: () => setTab("settings"),
      onDiscard: () => formRef.current?.discard(),
      onPreview: () => formRef.current?.save(),
      matchesNextPath: (nextPath) =>
        nextPath.split("?")[0] === `/tasks/${encodeURIComponent(taskName)}`,
    });
  }, [data, dirtySections, setActiveDraft, setTab, tab]);

  useEffect(() => () => setActiveDraft(null), [setActiveDraft]);

  if (!data) {
    if (error instanceof ApiError && error.status === 404) {
      return (
        <EmptyState
          title={`没有定时任务 ${name}`}
          description="任务可能已删除，或名称有误。"
          action={
            <BackLink label="返回任务列表" onClick={() => guardedNavigate("/tasks")} />
          }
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
              <h1 className="text-page font-semibold tracking-tight font-mono">
                {task.name}
              </h1>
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
          <div className="flex items-center gap-2 shrink-0">
            <OpBar ops={taskOps} target={task} label={`${task.name} 的操作`} />
          </div>
        </div>
        <Tabs value={tab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
          <TabsList>
            <TabsTrigger value="overview">概览</TabsTrigger>
            <TabsTrigger value="runs">运行记录</TabsTrigger>
            <TabsTrigger value="settings">
              <span>设置</span>
              {dirtySections.length > 0 && (
                <span className="ml-1.5 size-1.5 rounded-full bg-primary" />
              )}
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </StickyHead>

      <Tabs value={tab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
        <TabsContent value="overview" className="mt-0">
          <Overview
            task={task}
            onRuns={() => setTab("runs")}
            onSettings={() => setTab("settings")}
          />
        </TabsContent>
        <TabsContent value="runs" className="mt-0">
          <Runs task={task} />
        </TabsContent>
        <TabsContent
          value="settings"
          forceMount
          className={tab === "settings" ? "mt-0" : "hidden"}
        >
          <div className="space-y-8">
            <TaskForm
              ref={formRef}
              key={`${task.name}-${task.updated_at}`}
              task={task}
              taken={[task.name]}
              onDirtyChange={setDirtySections}
              onSaved={() => {
                setDirtySections([]);
                refresh();
              }}
            />
            <section>
              <SectionTitle>危险操作</SectionTitle>
              <Panel className="border-destructive/30 divide-y text-body">
                <Line label="删除任务">
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => actions.removeTask(name)}
                  >
                    删除
                  </Button>
                </Line>
              </Panel>
            </section>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
