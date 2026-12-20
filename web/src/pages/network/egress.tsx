import { useEffect, useState } from "react";
import { RefreshCwIcon } from "lucide-react";
import { useActions } from "@/components/actions";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { Dot, StatusBadge } from "@/components/common";
import { ConfirmDialog, SaveBar, useDraft } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import { editableServiceSpec } from "@/lib/draft";
import { cn } from "@/lib/utils";
import { EgressProviders, providers } from "./egress-providers";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { Change, EgressLogResult, EgressPreset, EgressSpec, EgressView, NetProbeReport, Status } from "@/types";

export function egressText(egress: EgressSpec | undefined, presets: EgressPreset[]): string {
  if (!egress) return "-";
  if (egress.all) return "全部网站";
  const names = egress.presets ?? [];
  const labels = names.slice(0, 2).map((name) => presets.find((p) => p.name === name)?.label ?? name);
  const domains = egress.domains?.length ?? 0;
  return `${labels.join("、")}${names.length ? `等 ${names.length} 组` : ""}${domains ? `${names.length ? " + " : ""}${domains} 个域名` : ""}` || "-";
}

export function Egress({ status }: { status: Status }) {
  const actions = useActions();
  const { data, refresh } = usePoll<EgressView>("/api/egress", 30000);
  const nodes = providers(status, data);
  const current = data?.via ?? "";
  const [value, setValue] = useState(current);
  const [confirm, setConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  useEffect(() => { setValue(current); }, [current]);
  const options = (via: string, server?: string) => [
    { value: "__direct__", label: "宿主机直连（未配出口）" },
    ...nodes.filter((n) => n.id !== server).map((n) => ({ value: n.id, label: `经 ${n.name}${n.online === undefined ? "（外部代理）" : ""}` })),
    ...(via && !nodes.some((n) => n.id === via) ? [{ value: via, label: `经 ${via}` }] : []),
  ];

  const saveControl = async () => {
    setSaving(true);
    try {
      await api.put("/api/egress", { via: value || null });
      toast.success("控制面出口已保存");
      setConfirm(false);
      void refresh();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setSaving(false);
    }
  };

  const servers = useDraft<Record<string, { via: string; strict: boolean }>>(Object.fromEntries(
    status.servers.map((s) => [s.name, { via: s.settings.via || "", strict: !!s.settings.egress_strict }]),
  ));
  const services = useDraft<Record<string, boolean>>(Object.fromEntries(
    status.services.map((s) => [s.name, !!s.spec.use_egress]),
  ));
  const changes: Change[] = [];
  for (const s of status.servers) {
    if (!servers.dirty([s.name])) continue;
    const { via, strict } = servers.draft[s.name];
    changes.push({ op: "update_server", name: s.name, settings: { ...s.settings, via: via || undefined, egress_strict: !!via && strict } });
  }
  for (const s of status.services) {
    const on = !!servers.draft[s.spec.server]?.via && services.draft[s.name];
    if (!services.dirty([s.name]) && !servers.dirty([s.spec.server])) continue;
    if (on !== !!s.spec.use_egress) changes.push({
      op: "upsert_service", name: s.name,
      spec: { ...editableServiceSpec(s.spec), use_egress: on || undefined },
    });
  }
  const reset = () => { servers.reset(); services.reset(); };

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
      <EgressProviders nodes={nodes} status={status} data={data} refresh={refresh} />
      <Card className="gap-0">
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 px-5 pt-4 pb-3">
          <CardTitle className="text-body font-medium">服务器与服务借路</CardTitle>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-muted-foreground">控制面外部 API</span>
            <AppSelect ariaLabel="控制面外部 API 出口" value={value || "__direct__"} className="w-52 max-w-full"
              onValueChange={(v) => setValue(v === "__direct__" ? "" : v)} options={options(current)} />
            {value !== current && <Button size="sm" disabled={saving} onClick={() => setConfirm(true)}>预览</Button>}
          </div>
        </CardHeader>
        <CardContent className="space-y-3 px-5 pb-4">
          <div className="hidden grid-cols-[minmax(6rem,1fr)_13rem_5rem_3fr] gap-3 border-b pb-2 text-meta text-muted-foreground md:grid">
            <span>服务器</span><span>宿主机借路出口</span><span>严格模式</span><span>容器按需走出口</span>
          </div>
          <div className="space-y-2 md:divide-y md:space-y-0">
            {status.servers.map((s) => {
              const st = servers.draft[s.name];
              const local = status.services.filter((svc) => svc.spec.server === s.name);
              return (
                <div key={s.name} className="grid grid-cols-2 items-center gap-2 rounded-xl border p-3 text-xs md:grid-cols-[minmax(6rem,1fr)_13rem_5rem_3fr] md:gap-3 md:rounded-none md:border-x-0 md:border-t-0 md:px-0 md:last:border-0">
                  <span className="flex min-w-0 items-center gap-1.5 font-mono font-medium">
                    <Dot tone={s.online ? "ok" : "bad"} /><span className="truncate">{s.name}</span>
                  </span>
                  <div className="col-span-2 row-start-2 min-w-0 md:col-span-1 md:row-auto">
                    <AppSelect ariaLabel={`${s.name} 借路出口`} className="w-full" value={st.via || "__direct__"}
                      options={options(s.settings.via ?? "", s.name)}
                      onValueChange={(v) => servers.set({ [s.name]: { ...st, via: v === "__direct__" ? "" : v } })} />
                  </div>
                  <label className="flex items-center justify-end gap-1.5 md:justify-start">
                    <span className="md:hidden">严格模式</span>
                    <Switch aria-label={`${s.name} 严格模式`} disabled={!st.via} checked={!!st.via && st.strict}
                      onCheckedChange={(strict) => servers.set({ [s.name]: { ...st, strict } })} />
                  </label>
                  <div className="col-span-2 flex flex-wrap gap-1.5 md:col-span-1">
                    {!local.length && <span className="text-muted-foreground">无业务容器</span>}
                    {local.map((svc) => {
                      const on = !!st.via && services.draft[svc.name];
                      return (
                        <label key={svc.name} className={cn("inline-flex min-w-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-meta",
                          !st.via && "cursor-default opacity-50", on ? "border-primary bg-accent" : "text-muted-foreground")}>
                          <Checkbox disabled={!st.via} checked={on} onCheckedChange={(v) => services.set({ [svc.name]: v === true })} />
                          <span className="truncate">{svc.name}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
          <SaveBar changed={changes.map((c) => "name" in c ? String(c.name) : "")} onReset={reset}
            submitText="预览后执行" onSubmit={() => actions.plan({ title: "出口代理与借路配置", changes, onApplied: reset })} />
        </CardContent>
      </Card>
      <ConfirmDialog open={confirm} title="修改控制面外部 API 出口" danger={false} confirmText="确认执行" busy={saving}
        onConfirm={saveControl} onCancel={() => setConfirm(false)}>
        {current || "直连"} → {value || "直连"}
      </ConfirmDialog>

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
