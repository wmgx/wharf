import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useStatus } from "@/status";
import { api } from "@/api";
import { Empty, ErrorNote, SectionTitle, StatusBadge, ago } from "@/components/common";
import { riskText } from "@/components/container-risk";
import { DataTable } from "@/components/DataTable";
import { Row, Rows } from "@/components/kit";
import { Button } from "@/components/ui/button";
import type { ServerPortsView } from "@/types";
import type { ExposureView } from "@/types.gen";

const owners: Record<string, string> = { gateway: "入口", wharf: "Wharf", service: "服务", container: "容器", host: "宿主机程序", unknown: "未知" };
const reachText: Record<string, string> = { open: "公网可达", limited: "部分来源可连", closed: "公网连不到", unknown: "未知" };
export function ServerExposure({ server }: { server: string }) {
  const name = encodeURIComponent(server);
  const [data, setData] = useState<ExposureView | null>(null);
  const [portsView, setPortsView] = useState<ServerPortsView | null>(null);
  const [portsBusy, setPortsBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const { status, refresh: refreshStatus } = useStatus();
  const machine = status?.servers.find((s) => s.name === server);
  const noPublic = !!machine && !machine.public_ip && !data?.cloud;
  const unused = data?.cloud?.unused ?? [];

  const loadPorts = useCallback(async () => {
    setPortsBusy(true);
    try {
      setPortsView(await api.get<ServerPortsView>(`/api/servers/${name}/ports`));
    } catch {
      setPortsView(null);
    } finally {
      setPortsBusy(false);
    }
  }, [name]);

  const load = useCallback(async (action?: "refresh" | "ack", body?: unknown) => {
    setBusy(true); setError(null);
    try {
      const path = action === "refresh" ? `/api/servers/${name}/exposure/refresh`
        : action === "ack" ? `/api/servers/${name}/exposure/ack` : `/api/servers/${name}/exposure`;
      const view = action ? await api.post<ExposureView>(path, body ?? {}) : await api.get<ExposureView>(path);
      setData(view);
      if (action === "refresh" && view.cloud) void loadPorts();
      if (action) refreshStatus();
    } catch (e) { setError(e); } finally { setBusy(false); }
  }, [name, refreshStatus, loadPorts]);
  useEffect(() => { setData(null); setPortsView(null); void load(); void loadPorts(); }, [load, loadPorts]);
  return <>
    <ErrorNote error={error} />
    {noPublic && <p className="mb-3 text-sm text-muted-foreground">这台没有公网地址，以下端口从公网连不到</p>}
    {data?.cloud?.error && <p className="mb-3 text-sm text-muted-foreground">云防火墙核对失败，{data.cloud.error}</p>}
    {data?.outdated ? <Empty>agent 版本太旧，没有数据</Empty> : <>
      <div className="mb-3 flex flex-wrap items-center justify-end gap-2">
        {data?.checked_at && <span className="text-xs text-muted-foreground">检查于 {ago(new Date(data.checked_at).toISOString())}</span>}
        <Button variant="outline" size="sm" disabled={busy} onClick={() => load("refresh")}>{busy ? "检查中" : "重新检查"}</Button>
      </div>
      {!data?.checked_at ? <Empty>{busy ? "读取中" : "还没有检查过"}</Empty> : <>
        <SectionTitle>{noPublic || data.cloud ? "本机监听的端口" : "对公网开放的端口"}</SectionTitle>
        {!data.ports.length ? <Empty>{noPublic || data.cloud ? "没有监听的端口" : "没有对公网开放的端口"}</Empty> : <Rows limit={10}>{data.ports.map((p) => <Row key={`${p.proto}/${p.port}/${p.addr}`} className={!noPublic && p.reach !== "closed" && !p.expected && !p.acked ? "bg-warning/10" : undefined}>
          <span className="font-mono">{p.proto}/{p.port}</span>
          <span className="min-w-0 flex-1 break-all">{owners[p.owner]} · {p.name}</span>
          {p.reach && <StatusBadge tone="idle">{reachText[p.reach] ?? "未知"}</StatusBadge>}
          {p.expected && <StatusBadge tone="idle">预期</StatusBadge>}
          {(p.reach ? p.acked || (!p.expected && p.reach !== "closed") : !p.expected) && <span className="flex items-center gap-2">
            {p.acked && <StatusBadge tone="idle">已确认</StatusBadge>}
            <Button size="xs" variant="outline" disabled={busy} onClick={() => load("ack", { port: `${p.proto}/${p.port}`, acked: !p.acked })}>{p.acked ? "取消确认" : "我知道"}</Button>
          </span>}
        </Row>)}</Rows>}
        {unused.length > 0 && <>
          <div className="mt-6"><SectionTitle>放行了但没有程序在用</SectionTitle></div>
          <Rows limit={10}>{unused.map((r) => <Row key={`${r.rule}/${r.proto}/${r.ports}/${r.source}`}>
            <span className="min-w-0 flex-1 break-all">{r.rule}</span>
            <span className="break-all font-mono">{r.proto}/{r.ports}</span>
            <span className="break-all text-muted-foreground">来源 {r.source}</span>
          </Row>)}</Rows>
        </>}
        <div className="mt-6"><SectionTitle>权限较大的容器</SectionTitle></div>
        {!data.risks.length ? <Empty>没有权限较大的容器</Empty> : <Rows limit={10}>{data.risks.map((r) => <Row key={r.container} className={r.own ? "text-muted-foreground" : undefined}>
          <span className="min-w-0 flex-1 break-all font-mono">{r.container}</span>
          {r.own ? <span>Wharf 自身</span> : r.service ? <Link className="text-primary hover:underline" to={`/services/${encodeURIComponent(r.service)}`}>{r.service}</Link> : <span>未纳管</span>}
          <span className="w-full break-words text-xs">{riskText(r.risks)}</span>
        </Row>)}</Rows>}
      </>}
    </>}
    <div className="mt-6 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <SectionTitle>实时监听端口全景</SectionTitle>
        <Button type="button" variant="outline" size="xs" disabled={portsBusy} onClick={() => void loadPorts()}>
          {portsBusy ? "采集…" : "刷新端口"}
        </Button>
      </div>
      {portsView ? (
        <DataTable
          fill={false}
          rows={portsView.ports}
          rowKey={(r) => `${r.proto}-${r.port}-${r.addr}-${r.owner_name}`}
          empty="未采集到监听端口"
          cols={[
            {
              key: "port",
              header: "端口",
              cell: (r) => <span className="font-mono">{r.proto}/{r.port}</span>,
            },
            {
              key: "addr",
              header: "监听地址",
              cell: (r) => <span className="font-mono text-meta">{r.addr}</span>,
            },
            {
              key: "owner",
              header: "归属",
              cell: (r) => (
                <span className="text-meta">
                  {r.owner_kind} · <span className="font-mono">{r.owner_name}</span>
                  {r.process ? ` (${r.process})` : ""}
                </span>
              ),
            },
            {
              key: "status",
              header: "状态",
              right: true,
              cell: (r) => (
                <StatusBadge
                  tone={r.status === "ok" ? "ok" : r.status === "conflict" || r.status === "unexpected_public" ? "warn" : "idle"}
                >
                  {r.status}
                </StatusBadge>
              ),
            },
          ]}
        />
      ) : (
        <Empty>{portsBusy ? "正在采集端口…" : "暂无端口快照"}</Empty>
      )}
    </div>
  </>;
}
