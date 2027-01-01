import { useEffect, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { ApiError, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, Notice, StatusBadge } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { OpBar, taskOps } from "@/components/ops";
import { useTab } from "@/components/page-tabs";
import { StickyHead } from "@/components/StickyHead";
import { Tag } from "@/components/StatusBits";
import { VolumeFiles } from "@/components/VolumeFiles";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShell } from "@/store/shell-store";
import type { TaskView } from "@/types";
import { KIND, runStatusDisplay } from "./model";
import { TaskForm, type TaskFormHandle } from "./form";
import { Overview } from "./overview";
import { Runs } from "./runs";

const TABS = ["overview", "data", "runs", "settings"] as const;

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
  const isScript = task.spec.kind === "script";
  const activeTab = !isScript && tab === "data" ? "overview" : tab;
  const runStatus = task.last ? runStatusDisplay(task, task.last.status, task.last.output) : null;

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
        <Tabs value={activeTab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
          <TabsList>
            <TabsTrigger value="overview">概览</TabsTrigger>
            {isScript && <TabsTrigger value="data">数据</TabsTrigger>}
            <TabsTrigger value="runs">运行记录</TabsTrigger>
            <TabsTrigger value="settings">
              <span>设置</span>
              {dirtySections.length > 0 && (
                <span className="ml-1.5 size-1.5 rounded-full bg-primary" />
              )}
            </TabsTrigger>
            <div id="detail-tab-tools" className="ml-auto flex items-center gap-2 pl-3 pb-1 shrink-0" />
          </TabsList>
        </Tabs>
      </StickyHead>
      {task.action_issue && <Notice kind="warn">{task.action_issue}</Notice>}

      <Tabs value={activeTab} onValueChange={(v) => setTab(v as (typeof TABS)[number])}>
        <TabsContent value="overview" className="mt-0">
          <Overview
            task={task}
            onRuns={() => setTab("runs")}
            onSettings={() => setTab("settings")}
          />
        </TabsContent>
        {isScript && (
          <TabsContent value="data" className="mt-0">
            <VolumeFiles
              key={task.name}
              apiBase={`/api/tasks/${encodeURIComponent(task.name)}/files`}
              rootLabel="/data"
              deleteWarning="删除任务 /data 目录内的文件或目录后无法撤销。"
              uploadLimitError="文件超过 100 MiB，请直接通过宿主机目录操作"
            />
          </TabsContent>
        )}
        <TabsContent value="runs" className="mt-0">
          <Runs task={task} />
        </TabsContent>
        <TabsContent
          value="settings"
          forceMount
          className={activeTab === "settings" ? "mt-0" : "hidden"}
        >
          <TaskForm
            ref={formRef}
            key={`${task.name}-${task.updated_at}`}
            task={task}
            active={activeTab === "settings"}
            taken={[task.name]}
            onDirtyChange={setDirtySections}
            onDelete={() => actions.removeTask(name)}
            onSaved={() => {
              setDirtySections([]);
              refresh();
            }}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
