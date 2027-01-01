import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { Button } from "@/components/ui/button";

type WatchState = {
  server: string;
  remaining: number;
  watching: boolean;
  unconfirmed?: boolean;
  message?: string;
};

export function FirewallWatch({ runId, onEnd }: { runId: string; onEnd?: () => void }) {
  const path = `/api/runs/${encodeURIComponent(runId)}/firewall`;
  const { data, error, refresh } = usePoll<WatchState>(path, 1000);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (data && !data.watching && !data.unconfirmed) onEnd?.();
  }, [data, onEnd]);
  if (!data || (!data.watching && !data.unconfirmed) || error) return null;
  const unconfirmed = Boolean(data.unconfirmed && !data.watching);
  const decide = async (rollback: boolean) => {
    setBusy(true);
    try {
      const res = await api.post<WatchState>(path, { server: data.server, rollback });
      toast.success(res.message || (rollback ? "正在撤回" : "已确认正常"));
      await refresh();
    } catch (e) { toast.error((e as Error).message); }
    finally { setBusy(false); }
  };
  return <div className="grid min-w-0 gap-2 rounded-lg border border-warning/40 p-3 text-body wrap-anywhere">
    <span>{unconfirmed
      ? "云端状态未确认"
      : <>正在检查新连接 · 剩余 <b className="tabular-nums">{data.remaining}</b> 秒</>}</span>
    <div className="flex flex-wrap gap-2">
      <Button size="xs" disabled={busy || (!unconfirmed && !data.remaining)} onClick={() => decide(false)}>
        {unconfirmed ? "重新核对" : "一切正常"}
      </Button>
      <Button size="xs" variant="outline" disabled={busy || (!unconfirmed && !data.remaining)} onClick={() => decide(true)}>
        立即撤回
      </Button>
    </div>
  </div>;
}
