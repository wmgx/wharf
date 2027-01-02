import { Settings2Icon } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useActions } from "@/components/actions";
import { BackupPanel } from "@/components/BackupPanel";
import { Segmented } from "@/components/fields";
import { VolumeFiles } from "@/components/VolumeFiles";
import { Button } from "@/components/ui/button";
import type { TaskView } from "@/types";

export function TaskDataTab({
  task,
  onSettings,
}: {
  task: TaskView;
  onSettings: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const [entryCount, setEntryCount] = useState<number>();
  const actions = useActions();
  const sub = params.get("sub") === "backup" ? "backup" : "files";
  const backup = task.spec.kind === "script" ? task.spec.backup : undefined;

  return (
    <div className="space-y-4">
      <Segmented
        value={sub}
        options={[
          ["files", entryCount == null ? "数据文件" : `数据文件 (${entryCount})`],
          ["backup", "备份与快照"],
        ]}
        onChange={(nextSub) => {
          const next = new URLSearchParams(params);
          if (nextSub === "backup") next.set("sub", "backup");
          else next.delete("sub");
          setParams(next, { replace: true });
        }}
      />

      {sub === "files" ? (
        <VolumeFiles
          key={task.name}
          apiBase={`/api/tasks/${encodeURIComponent(task.name)}/files`}
          rootLabel="/data"
          deleteWarning="删除任务 /data 目录内的文件或目录后无法撤销。"
          uploadLimitError="文件超过 100 MiB，请直接通过宿主机目录操作"
          onCount={setEntryCount}
        />
      ) : (
        <BackupPanel
          key={task.name}
          name={task.name}
          apiBase={`/api/tasks/${encodeURIComponent(task.name)}/backups`}
          server={task.spec.server}
          target={backup?.to}
          sourceDirLabel="/data"
          headerExtra={
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onSettings}
            >
              <Settings2Icon className="size-3.5" />
              备份设置
            </Button>
          }
          onPlanRestore={(snap, preSnapshot, snapshotTarget) => {
            actions.plan({
              title: `恢复任务 ${task.name} 到 ${snap.short_id}`,
              taskRestore: {
                task: task.name,
                snapshot: snap.id,
                from: snapshotTarget ?? undefined,
                pre_snapshot: preSnapshot,
              },
              allowArmed: false,
              onApplied: () => {
                window.dispatchEvent(new Event("wharf:tasks"));
              },
            });
          }}
        />
      )}
    </div>
  );
}
