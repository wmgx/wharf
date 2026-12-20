import { useEffect, useState } from "react";
import { api } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote } from "@/components/common";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import type { LimitSuggestion, ServiceView } from "@/types";

const SKIP_TEXT: Record<string, string> = {
  not_deployed: "服务尚未部署，暂无采样数据",
  runtime_unverified: "运行态未核实，无法给出建议",
  stopped: "服务已停止，暂无近期峰值",
};

/** 依据近期采样峰值推荐内存与 CPU 上限，并一键走计划应用。 */
export function LimitsSuggestDialog({
  svc,
  open,
  onClose,
  onJumpSettings,
}: {
  svc: ServiceView;
  open: boolean;
  onClose: () => void;
  onJumpSettings?: (secId: string) => void;
}) {
  const actions = useActions();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [rows, setRows] = useState<LimitSuggestion[]>([]);

  useEffect(() => {
    if (!open) return;
    let alive = true;
    setLoading(true);
    setError(null);
    api
      .get<LimitSuggestion[]>(
        `/api/metrics/limits-suggest?service=${encodeURIComponent(svc.name)}&days=7`,
      )
      .then((res) => {
        if (alive) setRows(res ?? []);
      })
      .catch((e) => {
        if (alive) setError(e as Error);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, svc.name]);

  const primary = rows[0];
  const canApply =
    Boolean(primary) &&
    !primary.skip &&
    (primary.memory_mb != null || primary.cpu_milli != null);

  const apply = () => {
    if (!primary || !canApply) return;
    onClose();
    actions.plan({
      title: `按峰值调整 ${svc.name} 资源上限`,
      changes: [
        {
          op: "upsert_service",
          name: svc.name,
          spec: {
            ...svc.spec,
            limits: {
              ...svc.spec.limits,
              ...(primary.memory_mb != null
                ? { memory_mb: primary.memory_mb }
                : {}),
              ...(primary.cpu_milli != null
                ? { cpu_milli: primary.cpu_milli }
                : {}),
            },
          },
        },
      ],
    });
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>按 7 天峰值建议资源上限</DialogTitle>
        </DialogHeader>
        {loading ? (
          <Skeleton className="h-24" />
        ) : error ? (
          <ErrorNote error={error} />
        ) : !primary ? (
          <div className="text-body text-muted-foreground">暂无资源建议数据</div>
        ) : primary.skip ? (
          <div className="text-body text-muted-foreground">
            {SKIP_TEXT[primary.skip] ?? primary.skip}
          </div>
        ) : (
          <div className="space-y-3 text-body">
            <dl className="divide-y rounded-lg border px-3 py-1 [&>div]:flex [&>div]:items-center [&>div]:justify-between [&>div]:gap-3 [&>div]:py-2">
              <div>
                <dt className="text-muted-foreground">内存上限</dt>
                <dd className="font-mono tabular-nums">
                  {primary.current_memory_mb != null
                    ? `${Math.round(primary.current_memory_mb)} MB`
                    : "未设"}
                  {" → "}
                  <span className="font-semibold text-foreground">
                    {primary.memory_mb != null
                      ? `${primary.memory_mb} MB`
                      : "保持不变"}
                  </span>
                </dd>
              </div>
              <div>
                <dt className="text-muted-foreground">CPU 上限</dt>
                <dd className="font-mono tabular-nums">
                  {primary.current_cpu_milli != null
                    ? `${primary.current_cpu_milli}m`
                    : "未设"}
                  {" → "}
                  <span className="font-semibold text-foreground">
                    {primary.cpu_milli != null
                      ? `${primary.cpu_milli}m`
                      : "保持不变"}
                  </span>
                </dd>
              </div>
            </dl>
            {(primary.memory_reason || primary.cpu_reason || primary.oom_points > 0) && (
              <div className="space-y-1 text-meta text-muted-foreground">
                {primary.memory_reason && <div>内存：{primary.memory_reason}</div>}
                {primary.cpu_reason && <div>CPU：{primary.cpu_reason}</div>}
                {primary.oom_points > 0 && (
                  <div className="text-destructive">近 7 天 OOM：{primary.oom_points} 次</div>
                )}
              </div>
            )}
          </div>
        )}
        <DialogFooter>
          {onJumpSettings && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                onClose();
                onJumpSettings("svc-sec-limits");
              }}
            >
              手动编辑
            </Button>
          )}
          <Button type="button" variant="outline" size="sm" onClick={onClose}>
            关闭
          </Button>
          {canApply && (
            <Button type="button" size="sm" onClick={apply}>
              预览并应用
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
