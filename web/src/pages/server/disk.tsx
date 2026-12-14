import { RefreshCwIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ago, Empty, Notice } from "@/components/common";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";
import type { PrunePreview } from "@/types";

type Row = {
  name: string;
  shared: boolean;
  data: number;
  logs: number;
  vols: number;
  total: number;
  day?: number;
  week?: number;
  at: number;
};
type View = { rows: Row[]; measured_at?: number };

function fmtSize(b: number): string {
  const a = Math.abs(b);
  if (a < 1024) return `${b} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = a / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${b < 0 ? "-" : ""}${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

function Growth({ v }: { v?: number }) {
  if (v === undefined) return <span className="text-muted-foreground">-</span>;
  const tone =
    v >= 10 * 2 ** 30
      ? "text-destructive"
      : v >= 2 ** 30
        ? "text-warning"
        : v > 0
          ? ""
          : "text-muted-foreground";
  return (
    <span className={cn("tabular-nums", tone)}>
      {v > 0 ? "+" : ""}
      {fmtSize(v)}
    </span>
  );
}

/** 磁盘占用的测量、清理预览与执行（不提供 3 分钟自动回滚，因为镜像/缓存删除不可逆） */
export function ServerDisk({
  server,
  online,
}: {
  server: string;
  online: boolean;
}) {
  const path = `/api/servers/${encodeURIComponent(server)}/disk`;
  const { data, refresh } = usePoll<View>(path, 300000);
  const actions = useActions();

  const [busyMeasure, setBusyMeasure] = useState(false);
  const [busyPreview, setBusyPreview] = useState(false);
  const [busyPrune, setBusyPrune] = useState(false);
  const [preview, setPreview] = useState<PrunePreview | null>(null);

  const measure = async () => {
    setBusyMeasure(true);
    try {
      await api.post(`${path}/measure`, {});
      refresh();
    } catch (e) {
      toast.error("测量失败", { description: (e as Error).message });
    } finally {
      setBusyMeasure(false);
    }
  };

  const openPrunePreview = async () => {
    setBusyPreview(true);
    try {
      const res = await api.get<PrunePreview>(
        `/api/servers/${encodeURIComponent(server)}/prune/preview`,
      );
      setPreview(res);
    } catch (e) {
      toast.error("预览清理失败", { description: (e as Error).message });
    } finally {
      setBusyPreview(false);
    }
  };

  const executePrune = async () => {
    setBusyPrune(true);
    try {
      const res = await api.post<{ run_id?: string }>(
        `/api/servers/${encodeURIComponent(server)}/prune`,
        {},
      );
      setPreview(null);
      if (res.run_id) actions.watch(res.run_id, `清理 ${server} 磁盘空间`);
      else toast.success("清理任务已提交");
      refresh();
    } catch (e) {
      toast.error("执行清理失败", { description: (e as Error).message });
    } finally {
      setBusyPrune(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-body font-medium">各服务目录与数据卷占用</span>
        <span className="text-meta text-muted-foreground">
          {data?.measured_at
            ? `上次测量：${ago(new Date(data.measured_at).toISOString())}`
            : "尚未测量"}
        </span>
        <div className="ml-auto flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busyPreview || !online}
            onClick={() => void openPrunePreview()}
          >
            <Trash2Icon className="size-3.5" />
            {busyPreview ? "计算可释放空间…" : "预览磁盘清理"}
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={busyMeasure || !online}
            onClick={() => void measure()}
          >
            <RefreshCwIcon
              className={busyMeasure ? "size-3.5 animate-spin" : "size-3.5"}
            />
            {busyMeasure ? "测量中…" : "立即测量"}
          </Button>
        </div>
      </div>

      {!data?.rows.length ? (
        <Empty>还没有各服务磁盘测量记录</Empty>
      ) : (
        <Panel className="overflow-x-auto">
          <Table className="table-compact">
            <TableHeader>
              <TableRow>
                <TableHead>服务</TableHead>
                <TableHead className="text-right">数据目录</TableHead>
                <TableHead className="text-right">日志</TableHead>
                <TableHead className="text-right">数据卷</TableHead>
                <TableHead className="text-right">合计</TableHead>
                <TableHead className="text-right">1 天</TableHead>
                <TableHead className="text-right">7 天</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.rows.map((r) => (
                <TableRow key={`${r.shared}-${r.name}`}>
                  <TableCell className="font-medium">
                    {r.name}
                    {r.shared && (
                      <span className="ml-1.5 text-xs font-normal text-muted-foreground">
                        共用卷
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    {r.shared ? "-" : fmtSize(r.data)}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    {r.shared ? "-" : fmtSize(r.logs)}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    {fmtSize(r.vols)}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    {fmtSize(r.total)}
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    <Growth v={r.day} />
                  </TableCell>
                  <TableCell className="text-right font-mono text-xs">
                    <Growth v={r.week} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Panel>
      )}

      <Dialog
        open={Boolean(preview)}
        onOpenChange={(o) => !o && setPreview(null)}
      >
        {preview && (
          <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>磁盘清理预览 · {server}</DialogTitle>
              <DialogDescription>
                预计总计可释放 {fmtSize(preview.total_bytes)}（仅清理未使用资源，删除后不可恢复）
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-2 text-body">
              <div className="flex justify-between border-b pb-1.5">
                <span>未使用镜像 ({preview.images.length} 个)</span>
                <span className="font-mono">{fmtSize(preview.image_bytes)}</span>
              </div>
              <div className="flex justify-between border-b pb-1.5">
                <span>构建缓存 ({preview.build_cache_count} 项)</span>
                <span className="font-mono">
                  {fmtSize(preview.build_cache_bytes)}
                </span>
              </div>
              {preview.restore_count > 0 && (
                <div className="flex justify-between border-b pb-1.5">
                  <span>旧恢复留底 ({preview.restore_count} 份)</span>
                  <span className="font-mono">
                    {fmtSize(preview.restore_bytes)}
                  </span>
                </div>
              )}
              {preview.warnings.map((w: string, i: number) => (
                <Notice key={i} kind="warn">
                  {w}
                </Notice>
              ))}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setPreview(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={busyPrune}
                onClick={() => void executePrune()}
              >
                {busyPrune ? "执行中…" : "确认清理"}
              </Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}
