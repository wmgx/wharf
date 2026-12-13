import type { ReactNode } from "react";
import { PlusIcon, RefreshCwIcon } from "lucide-react";
import { Link } from "react-router-dom";
import { Dot, Empty, Notice, SectionTitle, serviceTone } from "@/components/common";
import { Facts, Panel } from "@/components/kit";
import { ObjectIssues } from "@/components/issues";
import { StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useShell } from "@/store/shell-store";
import type { HostInfo, ServerView, Status } from "@/types";
import { ResourceNote } from "../service/note";
import { parseUpstream, size, type Traffic } from "./format";

export function Overview({
  server,
  status,
  info,
  traffic,
  loading,
  onRefresh,
}: {
  server: ServerView;
  status: Status;
  info: HostInfo | null;
  traffic: Traffic | null;
  loading: boolean;
  onRefresh?: () => void;
}) {
  const { setNewService } = useShell();
  const name = server.name;
  const r = server.report;
  const disk = r?.disk;
  const egress = r?.egress_info;
  const quota = r?.docker_quota;
  const quotaText =
    quota?.remaining != null && quota.limit != null && quota.window_secs != null
      ? `${quota.remaining} / ${quota.limit}（${quota.window_secs / 3600} 小时窗口，查于 ${quota.checked_at}）`
      : quota?.error
        ? `查不到（${quota.error}，查于 ${quota.checked_at}）`
        : "查不到";
  const mirror = Boolean(server.settings.registry_mirrors?.["docker.io"]?.length);
  const agent = server.agent;
  const limit = (v: number) => (v === 0 ? "不限" : size(v));
  const offset = server.clock_offset_ms;
  const services = status.services.filter((s) => s.spec.server === name);
  const gateways = status.gateways.filter((g) => g.spec.server === name);
  const ips = [server.public_ip, server.private_addr?.ip].filter(Boolean);
  const direct = status.routes.flatMap((route) => {
    if (route.spec.service || route.spec.redirect) return [];
    const upstream = parseUpstream(route.upstream || route.spec.upstream);
    if (!upstream) return [];
    const loopback = ["127.0.0.1", "localhost", "::1"].includes(upstream.host);
    return ips.includes(upstream.host) ||
      (loopback && gateways.some((g) => g.name === route.gateway))
      ? [{ route, port: upstream.port }]
      : [];
  });
  const usedTraffic = traffic ? traffic.rx + traffic.tx : 0;

  const healthItems: {
    label: string;
    tone: "ok" | "warn" | "bad" | "idle";
    note: string;
  }[] = [
    {
      label: "Agent",
      tone: !server.online ? "bad" : server.agent_outdated ? "warn" : "ok",
      note: !server.online
        ? "离线"
        : server.agent_outdated
          ? "有新版可升级"
          : `v${r?.version ?? "—"}`,
    },
    {
      label: "延迟",
      tone: !server.online
        ? "idle"
        : (server.rtt_ms ?? 0) > 250
          ? "warn"
          : "ok",
      note: server.rtt_ms != null ? `${server.rtt_ms} ms` : "—",
    },
    {
      label: "时间偏差",
      tone:
        offset == null
          ? "idle"
          : Math.abs(offset) > 5000
            ? "warn"
            : "ok",
      note:
        offset == null
          ? "未知"
          : Math.abs(offset) < 1000
            ? "< 1 秒"
            : `${offset > 0 ? "快" : "慢"} ${(Math.abs(offset) / 1000).toFixed(1)} 秒`,
    },
    {
      label: "磁盘预测",
      tone:
        server.disk_days_left == null
          ? "idle"
          : server.disk_days_left <= 14
            ? "warn"
            : "ok",
      note:
        server.disk_days_left != null && server.disk_days_left <= 90
          ? `预计 ${server.disk_days_left < 1 ? "不到 1" : Math.floor(server.disk_days_left)} 天写满`
          : disk
            ? `剩 ${size(disk.free)}`
            : "—",
    },
  ];

  return (
    <div className="space-y-4 [&>div]:@container">
      <ObjectIssues kind="server" name={server.name} />
      {info?.reboot_required && (
        <Notice kind="warn">装了需要重启才生效的系统更新</Notice>
      )}

      <Card>
        <div className="flex items-center justify-between gap-2 px-5 pt-4">
          <h2 className="text-body font-semibold">健康摘要</h2>
          {onRefresh && (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={loading || !server.online}
              onClick={onRefresh}
            >
              <RefreshCwIcon
                className={loading ? "size-3 animate-spin" : "size-3"}
              />
              刷新状态
            </Button>
          )}
        </div>
        <div className="grid grid-cols-2 @[42rem]:grid-cols-4 gap-3 px-5 py-4">
          {healthItems.map((x) => (
            <div key={x.label} className="min-w-0">
              <div className="flex items-center gap-2">
                <StatusDot tone={x.tone} />
                <span className="text-body font-medium">{x.label}</span>
              </div>
              <div className="mt-0.5 text-meta text-muted-foreground truncate">
                {x.note}
              </div>
            </div>
          ))}
        </div>
      </Card>

      <div className="grid grid-cols-2 @[42rem]:grid-cols-4 gap-3">
        <Stat
          label="CPU"
          value={info ? `负载 ${info.load[0].toFixed(2)}` : undefined}
          sub={info ? `${info.cpus} 核` : undefined}
          used={info ? info.load[0] / info.cpus : undefined}
          loading={!info && loading}
        />
        <Stat
          label="内存"
          value={info ? `可用 ${size(info.mem_available)}` : undefined}
          sub={info ? `共 ${size(info.mem_total)}` : undefined}
          used={info ? 1 - info.mem_available / info.mem_total : undefined}
          loading={!info && loading}
        />
        <Stat
          label="磁盘"
          value={disk ? `剩 ${size(disk.free)}` : undefined}
          sub={
            disk && (
              <>
                共 {size(disk.total)}
                {r?.docker_disk && r.docker_disk.total !== disk.total && (
                  <span className="block">
                    Docker 盘剩 {size(r.docker_disk.free)}
                  </span>
                )}
              </>
            )
          }
          used={disk ? 1 - disk.free / disk.total : undefined}
        />
        <Stat
          label="流量"
          value={traffic ? `本期 ${size(usedTraffic)}` : undefined}
          sub={
            traffic
              ? traffic.quota
                ? `额度 ${size(traffic.quota)} · 已用 ${Math.round((usedTraffic / traffic.quota) * 100)}%`
                : `${traffic.since.slice(5)} 起`
              : undefined
          }
          used={traffic?.quota ? usedTraffic / traffic.quota : undefined}
        />
      </div>

      {agent && (
        <Panel className="p-4 flex flex-wrap items-center justify-between gap-2 text-body">
          <div>
            <span className="font-medium">Agent 进程资源</span>
            <span className="ml-2 text-meta text-muted-foreground">
              内存 {agent.mem != null ? size(agent.mem) : "-"} · CPU{" "}
              {agent.cpu != null ? `${agent.cpu.toFixed(1)}%` : "-"}
            </span>
          </div>
          <span className="text-meta text-muted-foreground">
            上限 {agent.memory_limit != null ? limit(agent.memory_limit) : "-"}
            {agent.memory_pct != null ? ` · 已用 ${agent.memory_pct.toFixed(1)}%` : ""}
          </span>
        </Panel>
      )}
      {agent?.limit_error && (
        <Notice kind="warn">agent 内存上限设置失败：{agent.limit_error}</Notice>
      )}

      <div>
        <SectionTitle>备注</SectionTitle>
        <ResourceNote
          path={`/api/servers/${encodeURIComponent(name)}/note`}
          value={server.note}
        />
      </div>

      <div>
        <SectionTitle>基本信息</SectionTitle>
        <Panel className="p-4">
          <Facts
            items={[
              [
                "公网 IP",
                server.public_ip !== (egress?.ipv4 ?? r?.public_ip) &&
                  server.public_ip && (
                    <span className="font-mono text-xs">{server.public_ip}</span>
                  ),
              ],
              [
                "出口 IPv4",
                <span className="font-mono text-xs">
                  {egress?.ipv4 ?? r?.public_ip ?? "-"}
                </span>,
              ],
              [
                "出口 IPv6",
                <span className="font-mono text-xs">
                  {egress?.ipv6 ?? (egress ? "无" : "-")}
                </span>,
              ],
              [
                "运营商",
                [egress?.asn, egress?.operator].filter(Boolean).join(" ") || "-",
              ],
              [
                "地区",
                [egress?.country, egress?.city].filter(Boolean).join(" ") || "-",
              ],
              [
                "Docker Hub 剩余额度",
                `${quotaText}${mirror ? " · 已设镜像源" : ""}`,
              ],
              [
                "内网地址",
                server.private_addr?.ip && (
                  <span className="font-mono text-xs">
                    {server.private_addr.ip}
                  </span>
                ),
              ],
              [
                "系统",
                info
                  ? `${info.os ?? r?.os ?? "-"} · 内核 ${info.kernel}`
                  : r?.os,
              ],
              [
                "Docker",
                r?.docker_version &&
                  `${r.docker_version}${r.compose_version ? ` · compose ${r.compose_version}` : ""}`,
              ],
              ["Agent", r && `${r.version}${r.build ? ` · ${r.build}` : ""}`],
            ]}
          />
        </Panel>
      </div>

      <div>
        <SectionTitle
          count={services.length + gateways.length + direct.length}
          action={
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={!server.online}
              onClick={() => setNewService({ server: server.name })}
            >
              <PlusIcon className="size-3.5" />
              在这台机器上部署
            </Button>
          }
        >
          在这台机器上
        </SectionTitle>
        {services.length + gateways.length + direct.length === 0 ? (
          <Empty>还没有服务</Empty>
        ) : (
          <div className="flex flex-wrap gap-2">
            {services.map((s) => (
              <Link
                key={s.name}
                to={`/services/${encodeURIComponent(s.name)}`}
                className="flex items-center gap-2 rounded-lg border bg-card px-3 py-1.5 text-sm hover:bg-accent"
              >
                <Dot tone={serviceTone(s).tone} />
                {s.name}
              </Link>
            ))}
            {gateways.map((g) => (
              <Link
                key={g.name}
                to={`/domains?tab=entries&entry=${encodeURIComponent(g.name)}`}
                className="rounded-lg border border-dashed bg-card px-3 py-1.5 text-sm hover:bg-accent"
              >
                入口 {g.name}
              </Link>
            ))}
            {direct.map(({ route, port }) => (
              <a
                key={route.id}
                href={route.url}
                target="_blank"
                rel="noreferrer"
                title={`直接指向 ${route.spec.upstream}`}
                className="flex items-center gap-1.5 rounded-lg border border-dashed bg-card px-3 py-1.5 text-sm hover:bg-accent"
              >
                <span className="font-mono">{route.spec.hostname}</span>
                <span className="text-xs text-muted-foreground">
                  → :{port}
                  {route.core || port === "7700" ? " · Wharf 控制面" : ""}
                </span>
              </a>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function Stat({
  label,
  value,
  sub,
  used,
  loading,
}: {
  label: string;
  value?: ReactNode;
  sub?: ReactNode;
  used?: number;
  loading?: boolean;
}) {
  return (
    <Card className="py-4">
      <CardContent className="px-4">
        <div className="text-xs text-muted-foreground">{label}</div>
        {loading ? (
          <Skeleton className="mt-2 h-5 w-24" />
        ) : (
          <div className="mt-1 truncate font-medium">{value ?? "-"}</div>
        )}
        {sub && (
          <div className="mt-0.5 truncate text-xs text-muted-foreground">
            {sub}
          </div>
        )}
        {used != null && (
          <div className="mt-2 h-1 overflow-hidden rounded-full bg-muted">
            <div
              className={`h-full rounded-full ${used > 0.9 ? "bg-destructive" : used > 0.75 ? "bg-warning" : "bg-primary/60"}`}
              style={{ width: `${Math.min(100, used * 100)}%` }}
            />
          </div>
        )}
      </CardContent>
    </Card>
  );
}
