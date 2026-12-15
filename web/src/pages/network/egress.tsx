import { useEffect, useState } from "react";
import { GlobeIcon, PencilIcon, RefreshCwIcon } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { Dot, StatusBadge } from "@/components/common";
import { Tip } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { EgressLogResult, EgressPreset, EgressSpec, NetProbeReport, Status } from "@/types";

export function egressText(egress: EgressSpec | undefined, presets: EgressPreset[]): string {
  if (!egress) return "-";
  if (egress.all) return "全部网站";
  const names = egress.presets ?? [];
  const labels = names.slice(0, 2).map((name) => presets.find((p) => p.name === name)?.label ?? name);
  const domains = egress.domains?.length ?? 0;
  return `${labels.join("、")}${names.length ? `等 ${names.length} 组` : ""}${domains ? `${names.length ? " + " : ""}${domains} 个域名` : ""}` || "-";
}

export function Egress({ status }: { status: Status }) {
  const nav = useNavigate();
  const { data, refresh } = usePoll<{ via?: string; presets: EgressPreset[] }>("/api/egress", 30000);
  const [value, setValue] = useState("");
  const [saving, setSaving] = useState(false);
  const current = data?.via ?? "";
  useEffect(() => { setValue(current); }, [current]);

  const exitServers = status.servers.filter((s) => s.settings.egress);
  const exits = exitServers.map((s) => s.name);

  const save = async () => {
    setSaving(true);
    try {
      await api.put("/api/egress", { via: value || null });
      toast.success("已保存");
      refresh();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setSaving(false);
    }
  };

  const [probeServer, setProbeServer] = useState(status.servers[0]?.name ?? "");
  const [probeUrl, setProbeUrl] = useState("");
  const [probing, setProbing] = useState(false);
  const [probeRes, setProbeRes] = useState<NetProbeReport | null>(null);

  const runProbe = async () => {
    if (!probeServer || !probeUrl.trim()) return;
    setProbing(true);
    try {
      const res = await api.post<NetProbeReport>(
        `/api/servers/${encodeURIComponent(probeServer)}/probe`,
        { target: probeUrl.trim() },
      );
      setProbeRes(res);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setProbing(false);
    }
  };

  const [logServer, setLogServer] = useState(status.servers[0]?.name ?? "");
  const [logFilter, setLogFilter] = useState<"all" | "failed" | "direct" | "via" | "blocked">("all");
  const { data: logData, refresh: refreshLogs } = usePoll<EgressLogResult>(
    logServer ? `/api/egress/log?server=${encodeURIComponent(logServer)}&filter=${logFilter}` : null,
    15000,
  );

  return (
    <div className="space-y-4">
      {/* 1. 出口节点 */}
      <Card className="gap-0">
        <CardHeader className="px-5 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium flex items-center gap-1.5">
            <GlobeIcon className="size-4 text-muted-foreground" />
            <span>出口节点（{exitServers.length}）</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="px-5 pb-4">
          {exitServers.length === 0 ? (
            <div className="rounded-lg border border-dashed py-6 text-center text-body text-muted-foreground">
              暂无开启出口的服务器，可在服务器「设置 → 访问外网」中开启。
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {exitServers.map((s) => {
                const eg = s.settings.egress;
                const users = status.servers.filter((x) => x.settings.via === s.name);
                return (
                  <div key={s.name} className="rounded-xl border p-3 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Dot tone={s.online ? "ok" : "bad"} />
                        <span className="font-mono font-semibold truncate">{s.name}</span>
                        <Badge variant="secondary" className="text-[10px]">托管机器</Badge>
                      </div>
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => nav(`/servers/${encodeURIComponent(s.name)}?tab=settings#egress`)}
                      >
                        <PencilIcon className="size-3" />
                        编辑
                      </Button>
                    </div>
                    <div className="text-muted-foreground font-mono truncate">
                      {s.private_addr?.ip ?? s.public_ip ?? "-"}
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {eg?.all ? (
                        <Badge variant="outline" className="text-[10px]">全局流量</Badge>
                      ) : (
                        (eg?.presets ?? []).map((r) => (
                          <Badge key={r} variant="outline" className="text-[10px] font-mono">
                            {data?.presets.find((p) => p.name === r)?.label ?? r}
                          </Badge>
                        ))
                      )}
                      {(eg?.domains?.length ?? 0) > 0 && (
                        <Badge variant="secondary" className="text-[10px]">
                          +{eg!.domains!.length} 自定义域名
                        </Badge>
                      )}
                      {users.length > 0 && (
                        <Badge variant="secondary" className="text-[10px]">
                          {users.length} 台借路
                        </Badge>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 2. 服务器与服务借路 */}
      <Card className="gap-0">
        <CardHeader className="px-5 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium">服务器与服务借路</CardTitle>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-muted-foreground">控制面外部 API：</span>
            <AppSelect
              ariaLabel="控制面外部 API 出口"
              value={value || "__direct__"}
              onValueChange={(v) => setValue(v === "__direct__" ? "" : v)}
              className="w-48"
              options={[
                { value: "__direct__", label: "直接访问" },
                ...exits.map((name) => ({ value: name, label: `经 ${name}` })),
                ...(value && !exits.includes(value) ? [{ value, label: `经 ${value}` }] : []),
              ]}
            />
            {value !== current && (
              <Button size="sm" disabled={!data || saving} onClick={save}>
                {saving ? "保存中…" : "保存"}
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="p-0 border-t">
          <Table containerClassName="table-scroll">
            <TableHeader>
              <TableRow>
                <TableHead>服务器</TableHead>
                <TableHead>访问外网</TableHead>
                <TableHead>作为出口</TableHead>
                <TableHead>谁在用</TableHead>
                <TableHead className="w-px text-right" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {status.servers.map((s) => {
                const via = s.settings.via;
                const missing = via && !exits.includes(via);
                const users = status.servers.filter((x) => x.settings.via === s.name).map((x) => x.name);
                return (
                  <TableRow key={s.name}>
                    <TableCell className="font-mono font-medium">{s.name}</TableCell>
                    <TableCell>
                      {missing ? (
                        <Tip text={`${via} 没开出口，现在其实是直接访问`}>
                          <span className="text-warning">经 {via}</span>
                        </Tip>
                      ) : via ? (
                        `经 ${via}`
                      ) : (
                        "直接访问"
                      )}
                    </TableCell>
                    <TableCell>{egressText(s.settings.egress, data?.presets ?? [])}</TableCell>
                    <TableCell className="text-muted-foreground">{users.join("、") || "-"}</TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="xs"
                        onClick={() => nav(`/servers/${encodeURIComponent(s.name)}?tab=settings#egress`)}
                      >
                        修改
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* 3. 出口路径探测与实时日志 */}
      <Card className="gap-0">
        <CardHeader className="px-5 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium">出口路径探测与实时日志</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <AppSelect
              ariaLabel="筛选日志服务器"
              value={logServer}
              className="w-36"
              options={status.servers.map((s) => ({ value: s.name, label: s.name }))}
              onValueChange={setLogServer}
            />
            <AppSelect
              ariaLabel="筛选日志类型"
              value={logFilter}
              className="w-28"
              options={[
                { value: "all", label: "全部" },
                { value: "failed", label: "失败" },
                { value: "direct", label: "直连" },
                { value: "via", label: "中转" },
                { value: "blocked", label: "拦截" },
              ]}
              onValueChange={(v) => setLogFilter(v as typeof logFilter)}
            />
            <Button type="button" variant="outline" size="sm" onClick={refreshLogs}>
              <RefreshCwIcon className="size-3.5" />
              刷新
            </Button>
          </div>
        </CardHeader>
        <CardContent className="px-5 pb-4 space-y-3 border-t pt-3">
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void runProbe();
            }}
          >
            <AppSelect
              ariaLabel="探测源节点"
              value={probeServer}
              className="w-36"
              options={status.servers.map((s) => ({ value: s.name, label: s.name }))}
              onValueChange={setProbeServer}
            />
            <Input
              value={probeUrl}
              onChange={(e) => setProbeUrl(e.target.value)}
              placeholder="https://example.com 或 host:port"
              className="h-8 min-w-56 flex-1 font-mono text-xs"
            />
            <Button type="submit" variant="outline" size="sm" disabled={!probeServer || !probeUrl.trim() || probing}>
              {probing ? "探测中…" : "测试路径"}
            </Button>
            {probeRes && (
              <div className="flex items-center gap-2 text-xs">
                <StatusBadge tone={probeRes.ok ? "ok" : "bad"}>
                  {probeRes.ok ? "可达" : "失败"}
                </StatusBadge>
                <span className="font-mono text-muted-foreground">{probeRes.elapsed_ms} ms</span>
                {(probeRes.hint || probeRes.error?.detail) && (
                  <span className="text-muted-foreground">{probeRes.hint ?? probeRes.error?.detail}</span>
                )}
              </div>
            )}
          </form>

          <div className="rounded-lg border overflow-hidden">
            <Table containerClassName="table-scroll">
              <TableHeader>
                <TableRow>
                  <TableHead>时间</TableHead>
                  <TableHead>目标</TableHead>
                  <TableHead>走法</TableHead>
                  <TableHead>结果</TableHead>
                  <TableHead className="text-right">耗时 / 流量</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {!(logData?.entries.length) ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-6 text-center text-muted-foreground">
                      暂无出网日志
                    </TableCell>
                  </TableRow>
                ) : (
                  logData.entries.slice(0, 50).map((e, i) => (
                    <TableRow key={`${e.at_ms}-${i}`}>
                      <TableCell className="font-mono text-xs text-muted-foreground whitespace-nowrap">
                        {new Date(e.at_ms).toLocaleTimeString("zh-CN", { hour12: false })}
                      </TableCell>
                      <TableCell className="font-mono text-xs break-all">{e.target}</TableCell>
                      <TableCell className="text-xs">{e.mode} · {e.path}</TableCell>
                      <TableCell className="text-xs">
                        {e.ok ? (
                          <span className="text-success">{e.status ?? "OK"}</span>
                        ) : (
                          <span className="text-destructive">{e.error || e.status || "失败"}</span>
                        )}
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs tabular-nums text-muted-foreground">
                        {e.duration_ms}ms · {bytes(e.bytes_tx + e.bytes_rx)}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
