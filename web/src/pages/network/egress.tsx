import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { SectionTitle } from "@/components/common";
import { Field, Picker } from "@/components/fields";
import { Panel, Tip } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { bytes } from "@/components/metrics";
import type { EgressLogResult, EgressPreset, EgressSpec, Status } from "@/types";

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
  const exits = status.servers.filter((s) => s.settings.egress).map((s) => s.name);
  const save = async () => { setSaving(true); try { await api.put("/api/egress", { via: value || null }); toast.success("已保存"); refresh(); } catch(e) { toast.error("保存失败", { description: (e as Error).message }); } finally { setSaving(false); } };
  const [logServer, setLogServer] = useState(status.servers[0]?.name ?? "");
  const [logFilter, setLogFilter] = useState<"all" | "failed" | "direct" | "via" | "blocked">("all");
  const { data: logData, refresh: refreshLogs } = usePoll<EgressLogResult>(
    logServer ? `/api/egress/log?server=${encodeURIComponent(logServer)}&filter=${logFilter}` : null,
    15000,
  );
  return <>
    <SectionTitle>各台机器</SectionTitle>
    <Panel>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>服务器</TableHead>
            <TableHead>访问外网</TableHead>
            <TableHead>作为出口</TableHead>
            <TableHead>谁在用</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {status.servers.map((s) => {
            const via = s.settings.via;
            const missing = via && !exits.includes(via);
            const users = status.servers.filter((x) => x.settings.via === s.name).map((x) => x.name);
            return <TableRow key={s.name}>
              <TableCell>
                {s.name}
              </TableCell>
              <TableCell>
                {missing ? <Tip text={`${via} 没开出口，现在其实是直接访问`}>
                  <span className="text-warning">经 {via}
                  </span>
                </Tip> : via ? `经 ${via}` : "直接访问"}
              </TableCell>
              <TableCell>
                {egressText(s.settings.egress, data?.presets ?? [])}
              </TableCell>
              <TableCell>
                {users.join("、") || "-"}
              </TableCell>
              <TableCell>
                <Button variant="ghost" size="xs" onClick={() => nav(`/servers/${encodeURIComponent(s.name)}?tab=settings#egress`)}>修改</Button>
              </TableCell>
            </TableRow>;
          })}
        </TableBody>
      </Table>
    </Panel>
    <SectionTitle>控制面</SectionTitle>
    <Panel className="p-4">
      <Field label="访问厂商接口" help="控制面调 Cloudflare、Tailscale 的接口时怎么出去。">
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-48 flex-1">
            <Picker value={value} options={[{ value: "", label: "直接访问" }, ...exits.map((name) => ({ value: name, label: `经 ${name}` })), ...(value && !exits.includes(value) ? [{ value, label: `经 ${value}` }] : [])]} onChange={setValue} />
          </div>
          <Button disabled={!data || saving || value === current} onClick={save}>保存</Button>
        </div>
      </Field>
    </Panel>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <SectionTitle>出网代理日志</SectionTitle>
      <div className="flex flex-wrap items-center gap-2">
        <div className="w-36">
          <Picker
            value={logServer}
            options={status.servers.map((s) => ({ value: s.name, label: s.name }))}
            onChange={setLogServer}
          />
        </div>
        <div className="w-32">
          <Picker
            value={logFilter}
            options={[
              { value: "all", label: "全部" },
              { value: "failed", label: "失败" },
              { value: "direct", label: "直连" },
              { value: "via", label: "中转" },
              { value: "blocked", label: "拦截" },
            ]}
            onChange={(v) => setLogFilter(v as typeof logFilter)}
          />
        </div>
        <Button type="button" variant="outline" size="sm" onClick={refreshLogs}>
          刷新
        </Button>
      </div>
    </div>
    <Panel>
      <Table>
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
    </Panel>
  </>;
}
