import { RefreshCwIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ago, Empty } from "@/components/common";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogBody,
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
import { ImageTop } from "./top";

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

/** 各服务磁盘用量与镜像明细，清理统一走预览。 */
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
  const [showImages, setShowImages] = useState(false);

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
          <Button variant="outline" size="sm" disabled={!online} onClick={() => setShowImages(true)}>
            镜像明细
          </Button>
          <Button variant="outline" size="sm" disabled={!online} onClick={() => actions.prune(server)}>
            <Trash2Icon className="size-3.5" />
            预览磁盘清理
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

      <Dialog open={showImages} onOpenChange={setShowImages}>
        <DialogContent aria-describedby={undefined} className="flex max-h-[90dvh] flex-col gap-0 overflow-hidden p-0 sm:max-w-3xl">
          <DialogHeader className="border-b px-5 py-4 pr-12 text-left">
            <DialogTitle>镜像明细 · {server}</DialogTitle>
          </DialogHeader>
          <DialogBody className="sm:p-5">
            {showImages && <ImageTop server={server} />}
          </DialogBody>
        </DialogContent>
      </Dialog>
    </div>
  );
}
