import { useState } from "react";
import {
  ArrowLeftRight,
  ArrowRight,
  BellOff,
  MoreHorizontal,
  RotateCw,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { useActions } from "@/components/actions";
import { ConfirmDialog } from "@/components/kit";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { RouteFailoverView } from "@/types.gen";

/** 抽屉底栏左侧“更多”下拉：收纳重启服务、切入口、清理镜像、静默此类告警、跳转对象/规则等原有操作。 */
export function DrawerMoreMenu({
  rule,
  ruleName,
  subject,
  navigatePath,
  navigateLabel,
  onOpenRule,
  onNavigateDone,
  onDone,
  allowRemediation = true,
}: {
  rule?: string;
  ruleName?: string;
  subject?: string | null;
  navigatePath?: string | null;
  navigateLabel?: string;
  onOpenRule?: () => void;
  onNavigateDone?: () => void;
  onDone?: () => void;
  allowRemediation?: boolean;
}) {
  const { status, refresh } = useStatus();
  const { guardedNavigate } = useShell();
  const actions = useActions();
  const [busy, setBusy] = useState(false);
  const [confirmRestart, setConfirmRestart] = useState<string | null>(null);
  const [confirmFailover, setConfirmFailover] = useState<{
    host: string;
    toBackup: boolean;
    targetName: string;
  } | null>(null);
  const [confirmMute, setConfirmMute] = useState<{
    minutes: number;
    label: string;
  } | null>(null);

  const displayRuleName = ruleName?.trim() || rule || "";

  const serviceName =
    allowRemediation &&
    rule &&
    subject &&
    ["container_restarting", "oom_killed", "monitor_failed", "http_5xx", "heal"].includes(
      rule,
    ) &&
    status?.services.some((s) => s.name === subject)
      ? subject
      : null;

  const failoverRoute =
    allowRemediation &&
    rule &&
    subject &&
    ["domain_down", "route_5xx"].includes(rule)
      ? status?.routes.find(
          (r) => r.spec.hostname === subject && Boolean(r.spec.backup_gateway),
        )
      : undefined;

  const diskServer =
    allowRemediation &&
    subject &&
    (rule === "disk_forecast" || rule === "disk_low") &&
    status?.servers.some((s) => s.name === subject)
      ? subject
      : null;

  const canMute = allowRemediation && Boolean(rule) && rule !== "daily_digest";
  const hasNav = Boolean(navigatePath && navigatePath !== "/inbox");
  const hasRuleLink = Boolean(onOpenRule && rule && rule !== "daily_digest");

  const hasRemediation = Boolean(serviceName || failoverRoute || diskServer);
  if (!hasNav && !hasRuleLink && !hasRemediation && !canMute) return null;

  const runMute = async (minutes: number, label: string) => {
    if (!rule) return;
    setBusy(true);
    try {
      await api.put(`/api/alerts/${encodeURIComponent(rule)}`, {
        mute_minutes: minutes,
      });
      setConfirmMute(null);
      toast.success(`已静默「${displayRuleName}」${label}`, {
        action: {
          label: "撤销",
          onClick: () => {
            api
              .put(`/api/alerts/${encodeURIComponent(rule)}`, {
                mute_minutes: 0,
              })
              .then(() => {
                toast.success(`已取消静默「${displayRuleName}」`);
                onDone?.();
              })
              .catch((err) => {
                toast.error("撤销静默失败", {
                  description: (err as Error).message,
                });
              });
          },
        },
      });
      onDone?.();
    } catch (e) {
      toast.error("静默失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const runFailover = async () => {
    if (!confirmFailover) return;
    setBusy(true);
    try {
      const res = await api.post<RouteFailoverView>(
        `/api/routes/${encodeURIComponent(confirmFailover.host)}/failover`,
        {
          target: confirmFailover.toBackup ? "backup" : "primary",
          force: false,
          verify_before_dns: true,
        },
      );
      toast.success(
        res.changed ? `已切到 ${confirmFailover.targetName}` : "当前已在目标入口",
      );
      refresh();
      onDone?.();
      setConfirmFailover(null);
    } catch (e) {
      toast.error("切换入口失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild>
          <Button type="button" variant="outline" size="sm" disabled={busy}>
            <MoreHorizontal className="size-3.5" />
            更多
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start">
          {hasNav && navigatePath && (
            <DropdownMenuItem
              onSelect={() => {
                onNavigateDone?.();
                guardedNavigate(navigatePath);
              }}
            >
              <ArrowRight className="size-3.5" />
              {navigateLabel || "前往查看"}
            </DropdownMenuItem>
          )}
          {hasRuleLink && onOpenRule && (
            <DropdownMenuItem onSelect={onOpenRule}>
              <SlidersHorizontal className="size-3.5" />
              对应规则
            </DropdownMenuItem>
          )}
          {(hasNav || hasRuleLink) && (hasRemediation || canMute) && (
            <DropdownMenuSeparator />
          )}
          {serviceName && (
            <DropdownMenuItem onSelect={() => setConfirmRestart(serviceName)}>
              <RotateCw className="size-3.5" />
              重启服务
            </DropdownMenuItem>
          )}
          {failoverRoute && (
            <DropdownMenuItem
              onSelect={() =>
                setConfirmFailover({
                  host: failoverRoute.spec.hostname,
                  toBackup: !failoverRoute.on_backup,
                  targetName: failoverRoute.on_backup
                    ? failoverRoute.gateway || "主入口"
                    : failoverRoute.spec.backup_gateway || "备用入口",
                })
              }
            >
              <ArrowLeftRight className="size-3.5" />
              {failoverRoute.on_backup ? "切回主入口" : "切备用入口"}
            </DropdownMenuItem>
          )}
          {diskServer && (
            <DropdownMenuItem onSelect={() => actions.prune(diskServer)}>
              <Trash2 className="size-3.5" />
              清理镜像
            </DropdownMenuItem>
          )}
          {hasRemediation && canMute && <DropdownMenuSeparator />}
          {canMute && (
            <>
              <DropdownMenuItem
                onSelect={() => setConfirmMute({ minutes: 60, label: "1 小时" })}
              >
                <BellOff className="size-3.5" />
                静默此类告警（1 小时）
              </DropdownMenuItem>
              <DropdownMenuItem
                onSelect={() => setConfirmMute({ minutes: 1440, label: "24 小时" })}
              >
                <BellOff className="size-3.5" />
                静默此类告警（24 小时）
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>

      <ConfirmDialog
        open={Boolean(confirmRestart)}
        title={`重启服务 ${confirmRestart ?? ""}？`}
        confirmText="重启"
        onCancel={() => setConfirmRestart(null)}
        onConfirm={() => {
          const target = confirmRestart;
          setConfirmRestart(null);
          if (target) {
            actions.restart(target);
            onDone?.();
          }
        }}
      >
        将立即重启该服务容器。
      </ConfirmDialog>

      <ConfirmDialog
        open={Boolean(confirmFailover)}
        title={`将 ${confirmFailover?.host ?? ""} 切到 ${confirmFailover?.targetName ?? ""}？`}
        confirmText="确认切换"
        busy={busy}
        onCancel={() => setConfirmFailover(null)}
        onConfirm={() => void runFailover()}
      >
        切换前会探测目标入口连通性。
      </ConfirmDialog>

      <ConfirmDialog
        open={Boolean(confirmMute)}
        title={`静默「${displayRuleName}」${confirmMute?.label ?? ""}？`}
        confirmText="确认静默"
        danger={false}
        busy={busy}
        onCancel={() => setConfirmMute(null)}
        onConfirm={() => {
          if (confirmMute) void runMute(confirmMute.minutes, confirmMute.label);
        }}
      >
        将静默规则「{displayRuleName}」下所有对象的告警通知 {confirmMute?.label ?? ""}，期间不再推送。
      </ConfirmDialog>
    </>
  );
}
