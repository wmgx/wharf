import { api } from "@/api";
import { useActions } from "@/components/actions";
import { BackupPanel } from "@/components/BackupPanel";
import type { ServiceView, Snapshot } from "@/types";

export function Backups({ svc }: { svc: ServiceView }) {
  const name = svc.name;
  const actions = useActions();
  const hasData =
    Boolean(svc.spec.volumes?.some((v) => !v.from_service)) ||
    "compose" in svc.spec.source;
  const uncovered =
    svc.data?.filter(
      (m) => m.kind === "external_dir" || m.kind === "named_volume",
    ) ?? [];

  const restore = async (snap: Snapshot) => {
    const { run_id } = await api.post<{ run_id: string }>(
      `/api/services/${encodeURIComponent(name)}/restore`,
      { snapshot: snap.id, confirm: `service/${name}` },
    );
    actions.watch(run_id, `恢复 ${name} 到 ${snap.short_id}`);
  };

  const moveRepo = (to: string) =>
    api.post<{ run_id?: string }>(
      `/api/services/${encodeURIComponent(name)}/backups/move`,
      { to },
    );

  return (
    <BackupPanel
      name={name}
      apiBase={`/api/services/${encodeURIComponent(name)}/backups`}
      server={svc.spec.server}
      target={svc.spec.backup?.to}
      sourceDirLabel={`/srv/${name}/`}
      hasData={hasData}
      uncovered={uncovered}
      enableMove
      onMoveRepo={moveRepo}
      restoreConfirmTarget={`service/${name}`}
      restoreDescription={(snap) => (
        <>
          停止服务并用 {new Date(snap.time).toLocaleString("zh-CN")} 的快照覆盖{" "}
          /srv/{name}/，原数据目录将先移至 /srv/.wharf-restore/。
        </>
      )}
      onDirectRestore={restore}
    />
  );
}
