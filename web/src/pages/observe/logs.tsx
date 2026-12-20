import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, RefreshCwIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/api";
import { ErrorNote } from "@/components/common";
import { LogStream } from "@/components/LogStream";
import { LogTextBox } from "@/components/LogTextBox";
import { StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  buildServicesQueryParam,
  getVisibleMultiLogs,
  resolveSelectedServices,
  selectionKeyOf,
} from "@/lib/observeLogsState";
import { cn, FILL_LOG } from "@/lib/utils";
import { useStatus } from "@/status";

interface MultiLogsResponse {
  logs?: string;
  services?: string[];
  warnings?: string[];
  errors?: { service?: string; server?: string; message?: string }[];
}

export function ObserveLogsPanel() {
  const { status } = useStatus();
  const [sp, setSp] = useSearchParams();
  const services = useMemo(() => status?.services ?? [], [status?.services]);
  const querySvcs = sp.get("services");

  const [selected, setSelected] = useState<string[]>([]);
  const [expanded, setExpanded] = useState(false);
  const [excludeWord, setExcludeWord] = useState("");
  const [tail, setTail] = useState(200);
  const [multiResult, setMultiResult] = useState<{
    key: string;
    data: MultiLogsResponse;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const initializedRef = useRef(false);
  const currentKey = selectionKeyOf(selected, tail);
  const activeKeyRef = useRef(currentKey);
  activeKeyRef.current = currentKey;
  const activeMultiData = getVisibleMultiLogs(multiResult, currentKey);

  const requestedNames = useMemo(
    () =>
      (querySvcs ?? "")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
    [querySvcs],
  );

  const missing = useMemo(
    () =>
      status
        ? requestedNames.filter((name) => !services.some((s) => s.name === name))
        : [],
    [status, requestedNames, services],
  );

  useEffect(() => {
    if (!status) return;
    setSelected((prev) => {
      const next = resolveSelectedServices({
        querySvcs,
        allServiceNames: services.map((s) => s.name),
        prevSelected: prev,
        initialized: initializedRef.current,
      });
      initializedRef.current = next.initialized;
      return next.selected;
    });
  }, [status, querySvcs, services]);

  const syncSelected = (next: string[]) => {
    initializedRef.current = true;
    setSelected(next);
    setError(null);
    const p = new URLSearchParams(sp);
    p.set("tab", "logs");
    p.set("services", buildServicesQueryParam(next));
    setSp(p, { replace: true });
  };

  const toggleSvc = (name: string) => {
    if (selected.includes(name)) {
      syncSelected(selected.filter((x) => x !== name));
      return;
    }
    if (selected.length >= 10) {
      toast.warning("最多同时叠加 10 个服务");
      return;
    }
    syncSelected([...selected, name]);
  };

  const fetchMulti = useCallback(
    async (signal?: AbortSignal) => {
      const reqKey = selectionKeyOf(selected, tail);
      if (selected.length < 2) {
        setMultiResult(null);
        setError(null);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const list = encodeURIComponent(selected.join(","));
        const res = await api.get<MultiLogsResponse>(
          `/api/logs/services?services=${list}&tail=${tail}`,
          { signal },
        );
        if (!signal?.aborted && activeKeyRef.current === reqKey) {
          setMultiResult({ key: reqKey, data: res });
        }
      } catch (e) {
        if (!signal?.aborted && (e as { name?: string })?.name !== "AbortError") {
          if (activeKeyRef.current === reqKey) {
            setMultiResult((prev) => (prev?.key === reqKey ? null : prev));
            setError(e);
          }
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [selected, tail],
  );

  useEffect(() => {
    if (selected.length < 2) {
      setMultiResult(null);
      setError(null);
      return;
    }
    setError(null);
    const ctrl = new AbortController();
    fetchMulti(ctrl.signal);
    const timer = window.setInterval(() => fetchMulti(ctrl.signal), 15000);
    return () => {
      ctrl.abort();
      window.clearInterval(timer);
    };
  }, [selected, fetchMulti]);

  const filteredMultiText = useMemo(() => {
    const raw = activeMultiData?.logs ?? "";
    const ex = excludeWord.trim().toLowerCase();
    if (!raw) return loading ? "# 正在拉取聚合日志…" : error ? "# 聚合日志拉取失败" : "# 暂无日志输出";
    if (!ex) return raw;
    const kept = raw
      .split("\n")
      .filter((line) => !line.toLowerCase().includes(ex))
      .join("\n");
    return kept || "# 过滤后无匹配日志行";
  }, [activeMultiData?.logs, excludeWord, loading, error]);

  return (
    <div className="space-y-3">
      <Card className="py-0">
        <CardContent className="flex flex-col gap-2 px-3 py-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-1 basis-56 flex-wrap items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="outline"
                aria-expanded={expanded}
                aria-controls="log-services"
                onClick={() => setExpanded(!expanded)}
              >
                选择服务{selected.length ? " · " + selected.length : ""}
                <ChevronDown className={cn("size-3.5 transition-transform", expanded && "rotate-180")} />
              </Button>
              {!expanded && selected.length > 0 && (
                <span className="min-w-0 flex-1 truncate font-mono text-muted-foreground" title={selected.join("、")}>
                  {selected.join("、")}
                </span>
              )}
              {missing.length > 0 && (
                <span role="status" className="font-medium text-warning wrap-anywhere">
                  未找到服务 {missing.join("、")}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2 empty:hidden max-sm:w-full">
              {selected.length >= 2 && (
                <>
                  <Input
                    value={excludeWord}
                    onChange={(e) => setExcludeWord(e.target.value)}
                    aria-label="排除关键词"
                    placeholder="排除词，如 healthz"
                    className="h-7 w-36 min-w-20 flex-1 font-mono text-xs"
                  />
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={loading}
                    onClick={() => setTail((t) => (t === 200 ? 500 : 200))}
                  >
                    拉取 {tail} 行
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={loading}
                    onClick={() => fetchMulti()}
                  >
                    <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
                    刷新
                  </Button>
                </>
              )}
            </div>
          </div>

          <div id="log-services" hidden={!expanded} className="space-y-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => syncSelected(services.slice(0, 10).map((s) => s.name))}
              >
                {services.length > 10 ? "前 10 个" : "全选"}
              </Button>
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() =>
                  syncSelected(
                    services
                      .filter((s) => s.status?.tone !== "ok")
                      .slice(0, 10)
                      .map((s) => s.name),
                  )
                }
              >
                仅选异常服务
              </Button>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                disabled={selected.length === 0}
                onClick={() => syncSelected([])}
              >
                清空
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto">
              {services.map((s) => {
                const on = selected.includes(s.name);
                const rawTone = s.status?.tone;
                const tone =
                  rawTone === "ok"
                    ? "ok"
                    : rawTone === "bad"
                      ? "error"
                      : rawTone === "warn"
                        ? "warn"
                        : "idle";
                return (
                  <button
                    key={s.name}
                    type="button"
                    aria-pressed={on}
                    onClick={() => toggleSvc(s.name)}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] transition cursor-pointer",
                      on
                        ? "border-primary bg-accent font-medium text-foreground"
                        : "bg-card text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <StatusDot tone={tone} />
                    <span className="wrap-anywhere">{s.name}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </CardContent>
      </Card>

      <ErrorNote error={error} />

      {!!activeMultiData?.warnings?.length && (
        <div role="status" className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning">
          {activeMultiData.warnings.join("；")}
        </div>
      )}

      {selected.length === 0 ? (
        <LogTextBox
          title="聚合日志"
          text="# 请选择至少一个服务以查看日志"
          filename="wharf-logs-center.log"
          heightClass={FILL_LOG}
        />
      ) : selected.length === 1 ? (
        <LogStream
          key={selected[0]}
          path={`/api/services/${encodeURIComponent(selected[0])}/logs/stream`}
        />
      ) : (
        <LogTextBox
          title={`聚合日志（${selected.length} 个服务）`}
          text={filteredMultiText}
          filename="wharf-logs-center.log"
          heightClass={FILL_LOG}
        />
      )}
    </div>
  );
}
