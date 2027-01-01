import { useEffect, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { Button } from "@/components/ui/button";

export function FirewallWatch({ runId, onEnd }: { runId: string; onEnd?: () => void }) {
  const path = `/api/runs/${encodeURIComponent(runId)}/firewall`;
  const { data, error, refresh } = usePoll<{ server: string; remaining: number; watching: boolean }>(path, 1000);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (data && !data.watching) onEnd?.();
  }, [data, onEnd]);
  if (!data?.watching || error) return null;
  const decide = async (rollback: boolean) => {
    setBusy(true);
    try {
      await api.post(path, { server: data.server, rollback });
      toast.success(rollback ? "正在撤回" : "已确认正常");
      await refresh();
    } catch (e) { toast.error((e as Error).message); }
    finally { setBusy(false); }
  };
  return <div className="grid min-w-0 gap-2 rounded-lg border border-warning/40 p-3 text-body wrap-anywhere">
    <span>正在检查新连接 · 剩余 <b className="tabular-nums">{data.remaining}</b> 秒</span>
    <div className="flex flex-wrap gap-2">
      <Button size="xs" disabled={busy || !data.remaining} onClick={() => decide(false)}>一切正常</Button>
      <Button size="xs" variant="outline" disabled={busy || !data.remaining} onClick={() => decide(true)}>立即撤回</Button>
    </div>
  </div>;
}
