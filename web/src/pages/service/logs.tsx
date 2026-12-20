import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangleIcon,
  CheckIcon,
  EraserIcon,
  PlusIcon,
  RefreshCwIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";
import { api, followLogs } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { LogTextBox } from "@/components/LogTextBox";
import { Segmented } from "@/components/fields";
import { StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn, FILL_LOG } from "@/lib/utils";
import { useStatus } from "@/status";
import type { ServiceView } from "@/types";

const MAX_LINES = 5000;

export function ServiceLogsTab({ svc }: { svc: ServiceView }) {
  const { status } = useStatus();
  const containerNames = [
    ...new Set((svc.containers ?? []).map((c) => c.service).filter(Boolean)),
  ];
  const [container, setContainer] = useState("");
  const effectiveContainer = containerNames.includes(container)
    ? container
    : "";

  const [tail, setTail] = useState("200");
  const [paused, setPaused] = useState(false);
  const [lines, setLines] = useState<string[]>([]);
  const [live, setLive] = useState(false);

  const [crashLogs, setCrashLogs] = useState("");
  const [crashMeta, setCrashMeta] = useState<{ at?: string; reason?: string } | null>(null);

  const [addLogSvcOpen, setAddLogSvcOpen] = useState(false);
  const [extraSvcs, setExtraSvcs] = useState<string[]>([]);
  const [multiLogs, setMultiLogs] = useState("");
  const [multiLoading, setMultiLoading] = useState(false);

  const streamPath = `/api/services/${encodeURIComponent(svc.name)}/logs/stream${
    effectiveContainer
      ? `?container=${encodeURIComponent(effectiveContainer)}`
      : ""
  }`;

  useEffect(() => {
    let alive = true;
    setCrashLogs("");
    setCrashMeta(null);
    api
      .get<{ logs?: string; previous?: { at?: string; reason?: string } }>(
        `/api/services/${encodeURIComponent(svc.name)}/logs?previous=1&tail=100`,
      )
      .then((res) => {
        if (!alive || !res?.logs?.trim()) return;
        setCrashLogs(res.logs.trim());
        setCrashMeta(res.previous ?? null);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [svc.name]);

  useEffect(() => {
    if (extraSvcs.length > 0) return;
    setLines([]);
    let pending: string[] = [];
    let frame = 0;
    const flush = () => {
      frame = 0;
      const add = pending;
      pending = [];
      setLines((prev) => {
        const next = prev.concat(add);
        return next.length > MAX_LINES
          ? next.slice(next.length - MAX_LINES)
          : next;
      });
    };
    const stop = followLogs(
      streamPath,
      (line) => {
        pending.push(line);
        if (!frame) frame = requestAnimationFrame(flush);
      },
      setLive,
      Number(tail),
    );
    return () => {
      stop();
      if (frame) cancelAnimationFrame(frame);
    };
  }, [streamPath, tail, extraSvcs.length]);

  const loadMulti = useCallback(async () => {
    if (!extraSvcs.length) return;
    setMultiLoading(true);
    try {
      const svcs = [svc.name, ...extraSvcs].join(",");
      const res = await api.get<{ logs?: string }>(
        `/api/logs/services?services=${encodeURIComponent(svcs)}&tail=${tail}`,
      );
      setMultiLogs(res.logs ?? "");
    } catch (e) {
      toast.error("获取合并日志失败", { description: (e as Error).message });
    } finally {
      setMultiLoading(false);
    }
  }, [svc.name, extraSvcs, tail]);

  useEffect(() => {
    void loadMulti();
  }, [loadMulti]);

  const otherServices = (status?.services ?? []).filter((x) => x.name !== svc.name);

  return (
    <div className="space-y-3">
      {crashLogs && (
        <Card className="border-destructive/35 gap-0">
          <CardHeader className="py-2.5 flex flex-row items-center justify-between">
            <CardTitle className="text-body text-destructive flex items-center gap-1.5">
              <AlertTriangleIcon className="size-3.5" />
              <span>
                上次崩溃退出前日志
                {crashMeta?.reason ? `（${crashMeta.reason}）` : ""}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-0 pb-3">
            <LogTextBox
              text={crashLogs}
              title="崩溃前末尾日志"
              filename={`${svc.name}-crash.log`}
              heightClass="h-32"
            />
          </CardContent>
        </Card>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-body">
          {containerNames.length > 1 && extraSvcs.length === 0 && (
            <AppSelect
              ariaLabel="选择容器"
              className="w-44"
              value={effectiveContainer || "__all__"}
              onValueChange={(v) => setContainer(v === "__all__" ? "" : v)}
              options={[
                { value: "__all__", label: "全部容器" },
                ...containerNames.map((c) => ({ value: c, label: c })),
              ]}
            />
          )}

          <Popover open={addLogSvcOpen} onOpenChange={setAddLogSvcOpen}>
            <PopoverTrigger asChild>
              <Button type="button" variant="outline" size="xs" className="gap-1">
                <PlusIcon className="size-3" />
                叠加其他服务日志
              </Button>
            </PopoverTrigger>
            <PopoverContent align="start" className="w-56 p-1.5 text-body space-y-1">
              <div className="max-h-56 overflow-y-auto space-y-0.5">
                {otherServices.map((other) => {
                  const on = extraSvcs.includes(other.name);
                  const ok = other.status?.actual === "running";
                  return (
                    <button
                      key={other.name}
                      type="button"
                      onClick={() =>
                        setExtraSvcs((prev) =>
                          on ? prev.filter((n) => n !== other.name) : [...prev, other.name],
                        )
                      }
                      className="w-full flex items-center justify-between px-2 py-1.5 rounded hover:bg-accent cursor-pointer"
                    >
                      <span className="inline-flex items-center gap-1.5 font-mono truncate">
                        <StatusDot tone={ok ? "ok" : "idle"} />
                        <span className="truncate">{other.name}</span>
                      </span>
                      {on && <CheckIcon className="size-3.5 text-primary shrink-0" />}
                    </button>
                  );
                })}
              </div>
            </PopoverContent>
          </Popover>

          {extraSvcs.map((name) => (
            <span
              key={name}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border bg-secondary font-mono text-meta"
            >
              <span>+{name}</span>
              <button
                type="button"
                aria-label={`移除 ${name}`}
                onClick={() => setExtraSvcs((p) => p.filter((x) => x !== name))}
                className="hover:text-destructive cursor-pointer"
              >
                <XIcon className="size-3" />
              </button>
            </span>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Segmented
            value={tail}
            onChange={setTail}
            options={[
              ["100", "100 行"],
              ["200", "200 行"],
              ["500", "500 行"],
              ["1000", "1000 行"],
            ]}
          />
          <Button asChild type="button" variant="outline" size="xs">
            <Link to={`/observe?tab=logs&services=${encodeURIComponent(svc.name)}`}>
              多服务日志页
            </Link>
          </Button>
        </div>
      </div>

      {extraSvcs.length > 0 ? (
        <LogTextBox
          text={multiLogs}
          title={`合并日志：${[svc.name, ...extraSvcs].join(" + ")}`}
          filename={`${svc.name}-merged.log`}
          heightClass={FILL_LOG}
          actions={
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={multiLoading}
              onClick={() => void loadMulti()}
            >
              <RefreshCwIcon className={cn("size-3", multiLoading && "animate-spin")} />
              刷新
            </Button>
          }
        />
      ) : (
        <LogTextBox
          liveText={lines.join("\n")}
          paused={paused}
          onTogglePause={() => setPaused((p) => !p)}
          title={live ? "实时日志 · 已连接" : "实时日志 · 重连中"}
          filename={`${svc.name}.log`}
          heightClass={FILL_LOG}
          actions={
            <Button type="button" variant="ghost" size="xs" onClick={() => setLines([])}>
              <EraserIcon className="size-3" />
              清屏
            </Button>
          }
        />
      )}
    </div>
  );
}
