import { DownloadIcon, UploadIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { VolumeFiles, type VolumeFilesExtraContext } from "@/components/VolumeFiles";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  manifest,
  previewVolume,
  pullVolume,
  pushVolume,
  readVolume,
  type VolumePlan,
} from "./volume";

export function Files({ name, onCount }: { name: string; onCount: (n?: number) => void }) {
  const [pushing, setPushing] = useState(false);
  const [plan, setPlan] = useState<VolumePlan>([]);
  const [transfer, setTransfer] = useState("");
  const controller = useRef<AbortController | null>(null);
  const extraCtx = useRef<VolumeFilesExtraContext | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const listPaths = useCallback(
    (signal: AbortSignal, dir: string) => manifest(name, signal, dir).catch(() => null),
    [name],
  );

  const volume = async (action: "拉取" | "校验" | "推送", file?: File) => {
    if (controller.current) return;
    const abort = new AbortController();
    controller.current = abort;
    const signal = AbortSignal.any([abort.signal, AbortSignal.timeout(150000)]);
    setTransfer(action);
    extraCtx.current?.setBusy(true);
    try {
      if (action === "拉取") {
        const { count, skipped } = await pullVolume(name, signal);
        toast.success(`已拉取 ${count} 个文本文件${skipped ? `，跳过 ${skipped} 项` : ""}`);
      } else if (action === "校验" && file) {
        setPlan([]);
        setPlan(await previewVolume(name, await readVolume(file), signal));
      } else if (action === "推送") {
        await pushVolume(name, plan, signal);
        toast.success(`已推送 ${plan.length} 个文件`);
        setPushing(false);
      }
    } catch (err) {
      toast.error(
        abort.signal.aborted
          ? `已取消${action}`
          : signal.aborted
            ? `${action}超时`
            : (err as Error).message,
        {
          description: action === "推送" ? "可能已写入部分文件，已刷新目录" : undefined,
        },
      );
    } finally {
      if (action === "推送") {
        setPlan([]);
        extraCtx.current?.resetAndReload();
      }
      extraCtx.current?.setBusy(false);
      setTransfer("");
      controller.current = null;
    }
  };

  const apiBase = `/api/services/${encodeURIComponent(name)}/files`;
  const transferring = Boolean(transfer);

  return (
    <>
      <VolumeFiles
        apiBase={apiBase}
        rootLabel={`/srv/${name}`}
        onCount={onCount}
        deleteWarning="删除服务目录内的文件或目录后无法撤销。"
        uploadLimitError="文件超过 100 MiB，请走备份恢复或宿主机操作"
        listPaths={listPaths}
        extraActions={(ctx) => {
          extraCtx.current = ctx;
          return (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={ctx.busy || ctx.loading || ctx.empty}
                title={`/srv/${name} 下的文本文件 · JSON 最大 1 MiB`}
                onClick={() => void volume("拉取")}
              >
                <DownloadIcon className="size-3.5" />
                {transfer === "拉取" ? "拉取中…" : "拉取数据卷"}
              </Button>
              {transfer === "拉取" ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => controller.current?.abort()}
                >
                  取消拉取
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={ctx.busy}
                  onClick={() => {
                    setPlan([]);
                    setPushing(true);
                  }}
                >
                  <UploadIcon className="size-3.5" />
                  推送数据卷
                </Button>
              )}
            </>
          );
        }}
      />

      <Dialog open={pushing} onOpenChange={(open) => { if (!transferring) setPushing(open); }}>
        <DialogContent aria-describedby={undefined} showCloseButton={!transferring}>
          <DialogHeader><DialogTitle>推送数据卷</DialogTitle></DialogHeader>
          <label className="grid gap-2 text-body">
            数据卷 JSON · 最大 1 MiB
            <Input
              type="file"
              accept=".json,application/json"
              disabled={transferring}
              onClick={(e) => {
                e.currentTarget.value = "";
                setPlan([]);
              }}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void volume("校验", file);
                else setPlan([]);
              }}
            />
          </label>
          <div className="break-all text-meta text-muted-foreground">
            /srv/{name} · {plan.length ? `${plan.length} 个文件，覆盖 ${plan.filter((f) => f.prev).length} 个，其他文件保留` : "同路径文件将被替换，其他文件保留"}
          </div>
          {plan.length > 0 && (
            <div className="max-h-56 divide-y overflow-auto rounded-lg border text-meta">
              {plan.map((file) => (
                <div key={file.path} className="flex items-baseline gap-3 px-3 py-1.5">
                  <span className={file.prev ? "shrink-0 text-warning" : "shrink-0 text-success"}>
                    {file.prev ? "覆盖" : "新增"}
                  </span>
                  <span className="break-all font-mono">/{file.path}</span>
                </div>
              ))}
            </div>
          )}
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => (transferring ? controller.current?.abort() : setPushing(false))}
            >
              取消{transfer}
            </Button>
            <Button disabled={transferring || !plan.length} onClick={() => void volume("推送")}>
              {transfer ? `${transfer}中…` : `确认推送（${plan.length} 个文件）`}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
