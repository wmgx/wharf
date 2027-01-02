import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { Button } from "@/components/ui/button";
import type { CloudPoint } from "@/types.gen";

export const powerStates: Record<string, string> = {
  Running: "运行中",
  Stopped: "已停止",
  Starting: "启动中",
  Stopping: "停止中",
  Pending: "准备中",
  RUNNING: "运行中",
  TERMINATED: "已停止",
  STOPPED: "已停止",
  PROVISIONING: "准备中",
  STAGING: "启动中",
  STOPPING: "停止中",
  SUSPENDING: "挂起中",
  SUSPENDED: "已挂起",
  REPAIRING: "修复中",
};

export type PowerView = {
  status: string;
  granted: CloudPoint[];
  core: boolean;
  api_via: boolean;
  ephemeral_ip?: boolean;
};

export function useServerPower(server: string, enabled: boolean) {
  return usePoll<PowerView>(
    enabled ? `/api/servers/${encodeURIComponent(server)}/power` : null,
    30000,
  );
}

export function powerStatusLabel(
  power: ReturnType<typeof useServerPower>,
  vm: PowerView | null | undefined,
) {
  if (vm) return powerStates[vm.status] ?? vm.status;
  return power.error ? "查询失败" : "查询中…";
}

export function PowerActions({
  server,
  vm,
  onUpgrade,
  onSettled,
}: {
  server: string;
  vm: PowerView | null | undefined;
  onUpgrade: (granted: CloudPoint[]) => void;
  onSettled: () => void;
}) {
  const actions = useActions();
  if (!vm) return null;
  const plan = (operation: "start" | "stop" | "reboot") => {
    const verb = { start: "开机", stop: "关机", reboot: "重启" }[operation];
    actions.plan({
      title: `${server} ${verb}`,
      cloud: { action: "power", server, operation },
      onSettled,
    });
  };
  const running = vm.status === "Running" || vm.status === "RUNNING";
  const stopped = vm.status === "Stopped" || vm.status === "TERMINATED" || vm.status === "STOPPED";
  if (vm.granted.includes("power")) {
    return (
      <div className="flex flex-wrap gap-2 pt-2">
        {stopped && <Button size="xs" onClick={() => plan("start")}>开机</Button>}
        {running && (
          <>
            <Button variant="outline" size="xs" onClick={() => plan("reboot")}>重启</Button>
            {!vm.core && (
              <Button variant="outline" size="xs" className="text-destructive" onClick={() => plan("stop")}>关机</Button>
            )}
          </>
        )}
      </div>
    );
  }
  return <Button size="xs" variant="outline" onClick={() => onUpgrade(vm.granted)}>添加权限</Button>;
}
