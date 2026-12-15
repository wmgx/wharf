import { Suspense, lazy, useState } from "react";
import { WrenchIcon } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { Empty } from "@/components/common";
import { Field } from "@/components/fields";
import { LogTextBox } from "@/components/LogTextBox";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import type { ServiceDebugResponse, ServiceView } from "@/types";

const Terminal = lazy(() => import("@/components/Terminal"));

function splitArgs(raw: string): string[] {
  const s = raw.trim();
  if (!s) return [];
  return ["sh", "-c", s];
}

export function TerminalTab({ svc }: { svc: ServiceView }) {
  const running = [
    ...new Set(
      (svc.containers ?? [])
        .filter((c) => c.state === "running")
        .map((c) => c.service),
    ),
  ];
  const [service, setService] = useState<string | undefined>(undefined);
  const [debugOpen, setDebugOpen] = useState(false);
  const [debugImage, setDebugImage] = useState("");
  const [debugCmd, setDebugCmd] = useState("ip addr && ss -ltnp");
  const [mountData, setMountData] = useState(false);
  const [debugBusy, setDebugBusy] = useState(false);
  const [debugRes, setDebugRes] = useState<ServiceDebugResponse | null>(null);

  if (running.length === 0) return <Empty>没有在运行的容器</Empty>;
  const current = service && running.includes(service) ? service : running[0];

  const runDebug = async () => {
    setDebugBusy(true);
    setDebugRes(null);
    try {
      const res = await api.post<ServiceDebugResponse>(
        `/api/services/${encodeURIComponent(svc.name)}/debug`,
        {
          container: current,
          image: debugImage.trim() || undefined,
          mount_data: mountData,
          command: splitArgs(debugCmd),
        },
      );
      setDebugRes(res);
    } catch (e) {
      toast.error("排障执行失败", { description: (e as Error).message });
    } finally {
      setDebugBusy(false);
    }
  };

  return (
    <>
      <Suspense fallback={<Skeleton className="h-80 rounded-xl" />}>
        <Terminal
          name={svc.name}
          service={current}
          title="容器交互终端"
          headerExtra={
            <div className="flex flex-wrap items-center gap-1.5">
              {running.length > 1 && (
                <AppSelect
                  ariaLabel="选择容器"
                  className="h-7 w-40 text-xs font-mono"
                  value={current}
                  onValueChange={setService}
                  options={running.map((s) => ({ value: s, label: s }))}
                />
              )}
              <Button
                type="button"
                size="xs"
                variant="outline"
                className="gap-1"
                onClick={() => setDebugOpen(true)}
              >
                <WrenchIcon className="size-3" />
                挂载 netshoot 排障
              </Button>
            </div>
          }
        />
      </Suspense>

      <Dialog open={debugOpen} onOpenChange={setDebugOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>挂载临时排障容器（netshoot）</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="容器">
                <Input value={current} disabled className="font-mono" />
              </Field>
              <Field label="排障镜像（可选）">
                <Input
                  value={debugImage}
                  onChange={(e) => setDebugImage(e.target.value)}
                  placeholder="默认 nicolaka/netshoot"
                  className="font-mono"
                />
              </Field>
            </div>
            <Field label="执行命令">
              <Input
                value={debugCmd}
                onChange={(e) => setDebugCmd(e.target.value)}
                placeholder="ip addr && ss -ltnp"
                className="font-mono"
              />
            </Field>
            <label className="flex items-center gap-2 text-body cursor-pointer">
              <Checkbox
                checked={mountData}
                onCheckedChange={(v) => setMountData(Boolean(v))}
              />
              同时只读/读写挂载服务数据目录
            </label>
            {debugRes && (
              <div className="space-y-2">
                <div className="text-meta text-muted-foreground tabular-nums">
                  退出码 {debugRes.exit_code} · 耗时 {debugRes.duration_ms} ms
                  {debugRes.truncated ? " · 输出已截断" : ""}
                </div>
                <LogTextBox
                  text={[debugRes.stdout, debugRes.stderr].filter(Boolean).join("\n") || "(无输出)"}
                  filename={`${svc.name}-debug.log`}
                  heightClass="h-56"
                />
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDebugOpen(false)}>
              关闭
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={debugBusy || !debugCmd.trim()}
              onClick={() => void runDebug()}
            >
              {debugBusy ? "运行中…" : "启动排障会话"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
