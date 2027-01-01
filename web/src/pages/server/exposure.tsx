import { useState } from "react";
import { Link } from "react-router-dom";
import { useStatus } from "@/status";
import { api, usePoll } from "@/api";
import { Empty, ErrorNote, SectionTitle, ago } from "@/components/common";
import { riskText } from "@/components/container-risk";
import { DataTable } from "@/components/DataTable";
import { Row, Rows } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { exposurePath, portKey, programName, reachText, setPortAck, unconfirmed } from "@/lib/exposure";
import type { ServerPortsView } from "@/types";
import type { ExposureView } from "@/types.gen";

type Program = {
  key: string;
  name: string;
  ports: string[];
  reach: string;
  action?: "ack" | "unack";
};

function programs(data: ExposureView | null, internal?: ServerPortsView | null) {
  const rows = new Map<string, Program>();
  function add(name: string, port: string, reach: string, action?: Program["action"]) {
    const key = JSON.stringify([name, reach, action]);
    const row = rows.get(key);
    if (!row) rows.set(key, { key, name, reach, action, ports: [port] });
    else if (!row.ports.includes(port)) row.ports.push(port);
  }
  for (const p of data?.ports ?? []) {
    add(programName(p.name, p.process), portKey(p), reachText(p.reach),
      p.acked ? "unack" : unconfirmed(p) ? "ack" : undefined);
  }
  for (const p of internal?.ports ?? []) {
    if (!p.listening || p.scope === "public") continue;
    add(programName(p.owner_name, p.process), portKey(p), p.scope === "loopback" ? "仅本机" : "仅内网");
  }
  return [...rows.values()];
}

export function ServerExposure({ server }: { server: string }) {
  const [showInternal, setShowInternal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { refresh: refreshStatus } = useStatus();
  const { data, loading, error: readError, refresh } = usePoll<ExposureView>(exposurePath(server), null);
  const internal = usePoll<ServerPortsView>(showInternal ? `/api/servers/${encodeURIComponent(server)}/ports` : null, null);

  function reload() {
    void refresh();
    void refreshStatus();
  }

  async function check() {
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/servers/${encodeURIComponent(server)}/exposure/refresh`, {});
      reload();
      if (showInternal) void internal.refresh();
    } catch (e) { setError(e); } finally { setBusy(false); }
  }

  async function confirm(row: Program) {
    setBusy(true);
    await setPortAck(new Map([[server, row.ports]]), row.action === "ack", reload);
    setBusy(false);
  }

  const rows = programs(data, showInternal ? internal.data : null);

  return <>
    <ErrorNote error={error ?? readError ?? (showInternal ? internal.error : null)} />
    {data?.cloud?.error && <p className="mb-3 text-sm text-muted-foreground wrap-anywhere">云防火墙核对失败，{data.cloud.error}</p>}
    {data?.outdated ? <Empty>agent 版本太旧，没有数据</Empty> : <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <label className="mr-auto flex items-center gap-2 text-sm">
          <Switch checked={showInternal} onCheckedChange={setShowInternal} aria-label="显示内网端口" />
          显示内网端口
        </label>
        {showInternal && internal.loading && <span className="text-xs">读取中…</span>}
        {data?.checked_at && <span className="text-xs text-muted-foreground">检查于 {ago(new Date(data.checked_at).toISOString())}</span>}
        <Button variant="outline" size="sm" disabled={busy} onClick={check}>重新检查</Button>
      </div>
      <DataTable
        rows={rows}
        maxHeightClass="max-h-none"
        rowKey={(r) => r.key}
        loading={loading || (showInternal && internal.loading)}
        empty={!data?.checked_at ? "还没有检查过" : showInternal ? "没有监听的端口" : "没有对外监听的端口"}
        cols={[
          { key: "name", header: "程序", cell: (r) => <span className="wrap-anywhere">{r.name}</span> },
          { key: "ports", header: "端口", cell: (r) => <span className="font-mono wrap-anywhere">{r.ports.join("、")}</span> },
          ...(rows.some((r) => r.reach) ? [{ key: "reach", header: "公网能否连到", cell: (r: Program) => r.reach || "—" }] : []),
          { key: "action", header: "操作", right: true, bare: true, cell: (r) => r.action &&
            <Button size="xs" variant="outline" disabled={busy} onClick={() => confirm(r)}>
              {r.action === "ack" ? "标为正常" : "取消确认"}
            </Button> },
        ]}
      />
      {data?.checked_at != null && <>
        <div className="mt-6"><SectionTitle>权限较大的容器</SectionTitle></div>
        {!data.risks.length ? <Empty>没有权限较大的容器</Empty> : <Rows limit={10}>{data.risks.map((r) => <Row key={r.container} className={r.own ? "text-muted-foreground" : undefined}>
          <span className="min-w-0 flex-1 break-all font-mono">{r.container}</span>
          {r.own ? <span>Wharf 自身</span> : r.service ? <Link className="text-primary hover:underline" to={`/services/${encodeURIComponent(r.service)}`}>{r.service}</Link> : <span>未纳管</span>}
          <span className="w-full break-words text-xs">{riskText(r.risks)}</span>
        </Row>)}</Rows>}
      </>}
    </>}
  </>;
}
