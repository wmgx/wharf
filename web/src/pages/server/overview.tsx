import type { ReactNode } from "react";
import { PlusIcon, RefreshCwIcon } from "lucide-react";
import { Link } from "react-router-dom";
import { Dot, Notice, ago, serviceTone } from "@/components/common";
import { ObjectIssues } from "@/components/issues";
import { StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { serviceRegularRoutes } from "@/lib/serviceDomains";
import type { HostInfo, ServerView, Status } from "@/types";
import { ResourceNote } from "../service/note";
import { AliyunServer } from "./aliyun";
import { GoogleServer } from "./cloud";
import { parseUpstream, size, type Traffic } from "./format";

export function Overview({
  server,
  status,
  info,
  traffic,
  loading,
  onRefresh,
  onSettings,
  onDeploy,
}: {
  server: ServerView;
  status: Status;
  info: HostInfo | null;
  traffic: Traffic | null;
  loading: boolean;
  onRefresh?: () => void;
  onSettings?: () => void;
  onDeploy?: () => void;
}) {
  const name = server.name;
  const r = server.report;
  const disk = r?.disk;
  const egress = r?.egress_info;
  const quota = r?.docker_quota;
  const quotaText =
    quota?.remaining != null && quota.limit != null && quota.window_secs != null
      ? `${quota.remaining} / ${quota.limit}（${quota.window_secs / 3600} 小时）`
      : quota?.error
        ? `查不到（${quota.error}）`
        : "查不到";
  const mirror = Boolean(server.settings.registry_mirrors?.["docker.io"]?.length);
  const agent = server.agent;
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
      tone: !server.online || server.rtt_ms == null
        ? "idle"
        : server.rtt_ms > 250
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
    <div className="space-y-4 @container">
      <ObjectIssues kind="server" name={server.name} />
      {info?.reboot_required && (
        <Notice kind="warn">装了需要重启才生效的系统更新</Notice>
      )}
      {r?.gcp && <GoogleServer server={server} identity={r.gcp} />}
      {r?.aliyun && <AliyunServer server={server} identity={r.aliyun} />}

      <div className="grid grid-cols-1 lg:grid-cols-3 items-start gap-4">
        <div className="lg:col-span-2 min-w-0 space-y-4 @container">
          <Card className="gap-0">
            <div className="flex items-center justify-between gap-2 px-5 pt-4 pb-3">
              <h2 className="text-title font-semibold">健康</h2>
              {onRefresh && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground -mr-2"
                  disabled={loading || !server.online}
                  onClick={onRefresh}
                >
                  <RefreshCwIcon
                    className={loading ? "size-3.5 animate-spin" : "size-3.5"}
                  />
                  刷新
                </Button>
              )}
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 px-5 pb-4">
              {healthItems.map((x) => (
                <div key={x.label} className="min-w-0">
                  <div className="flex items-center gap-2">
                    <StatusDot tone={x.tone} className="size-2.5" />
                    <span className="text-body">{x.label}</span>
                  </div>
                  <div className="mt-0.5 text-meta text-muted-foreground truncate">
                    {x.note}
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card className="gap-0">
            <div className="flex items-center justify-between gap-2 px-5 pt-4 pb-3">
              <div>
                <h2 className="text-title font-semibold">资源</h2>
                {(info || disk) && (
                  <p className="text-meta text-muted-foreground mt-0.5">
                    {[
                      info && `${info.cpus} 核`,
                      info && `内存 ${size(info.mem_total)}`,
                      disk && `磁盘 ${size(disk.total)}`,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                )}
              </div>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 px-5 pb-5">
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
                value={traffic ? `出站 ${size(traffic.tx)}` : undefined}
                sub={
                  traffic
                    ? traffic.quota
                      ? `额度 ${size(traffic.quota)} · 已用 ${Math.round((traffic.tx / traffic.quota) * 100)}% · 入站 ${size(traffic.rx)}`
                      : `${traffic.since.slice(5)} 起 · 入站 ${size(traffic.rx)}`
                    : undefined
                }
                used={traffic?.quota ? traffic.tx / traffic.quota : undefined}
              />
            </div>
          </Card>

          {agent?.limit_error && (
            <Notice kind="warn">agent 内存上限设置失败：{agent.limit_error}</Notice>
          )}

          <Card className="gap-0">
            <div className="flex items-center justify-between gap-2 px-5 pt-4 pb-2">
              <h2 className="text-title font-semibold">
                服务（{services.length + gateways.length + direct.length}）
              </h2>
              {onDeploy && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground -mr-2"
                  onClick={onDeploy}
                >
                  <PlusIcon className="size-3.5" />
                  部署
                </Button>
              )}
            </div>
            {services.length + gateways.length + direct.length === 0 ? (
              <div className="px-5 pb-4 text-body text-muted-foreground">还没有服务</div>
            ) : (
              <div className="divide-y px-5 pb-2">
                {services.map((s) => {
                  const st = serviceTone(s);
                  const primaryHost = serviceRegularRoutes(status, s)[0]?.spec.hostname;
                  return (
                    <Link
                      key={s.name}
                      to={`/services/${encodeURIComponent(s.name)}`}
                      className="flex items-center justify-between gap-3 py-2.5 text-body hover:text-primary transition-colors"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Dot tone={st.tone} />
                        <span className="truncate font-mono font-medium">{s.name}</span>
                        {s.spec.display_name && s.spec.display_name !== s.name && (
                          <span className="truncate text-meta text-muted-foreground">{s.spec.display_name}</span>
                        )}
                        {primaryHost && (
                          <span className="truncate font-mono text-meta text-muted-foreground">{primaryHost}</span>
                        )}
                      </span>
                      <span className="shrink-0 text-meta text-muted-foreground">{st.text}</span>
                    </Link>
                  );
                })}
                {gateways.map((g) => (
                  <Link
                    key={g.name}
                    to={`/gateways/${encodeURIComponent(g.name)}`}
                    className="flex items-center justify-between gap-3 py-2.5 text-body hover:text-primary transition-colors"
                  >
                    <span className="font-mono">网关 {g.name}</span>
                    <span className="text-meta text-muted-foreground">入口</span>
                  </Link>
                ))}
                {direct.map(({ route, port }) => (
                  <a
                    key={route.id}
                    href={route.url}
                    target="_blank"
                    rel="noreferrer"
                    title={`直接指向 ${route.spec.upstream}`}
                    className="flex items-center justify-between gap-3 py-2.5 text-body hover:text-primary transition-colors"
                  >
                    <span className="truncate font-mono">{route.spec.hostname}</span>
                    <span className="shrink-0 text-meta text-muted-foreground">
                      → :{port}
                      {route.core || port === "7700" ? " · 控制面" : ""}
                    </span>
                  </a>
                ))}
              </div>
            )}
          </Card>
        </div>

        <aside className="min-w-0 space-y-4">
          <Card className="gap-0 wrap-anywhere">
            <div className="flex items-center justify-between px-5 pt-4 pb-2">
              <h2 className="text-title font-semibold">基本信息</h2>
              {onSettings && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground -mr-2"
                  onClick={onSettings}
                >
                  修改
                </Button>
              )}
            </div>
            <dl className="px-5 pb-4 text-body divide-y">
              {(
                [
                  ...(server.public_ip && server.public_ip !== (egress?.ipv4 ?? r?.public_ip)
                    ? ([["公网 IP", <span className="font-mono text-meta">{server.public_ip}</span>]] as [string, ReactNode][])
                    : []),
                  ["出口 IPv4", <span className="font-mono text-meta">{egress?.ipv4 ?? r?.public_ip ?? "—"}</span>],
                  ["出口 IPv6", <span className="font-mono text-meta">{egress?.ipv6 ?? (egress ? "无" : "—")}</span>],
                  ["运营商", [egress?.asn, egress?.operator].filter(Boolean).join(" ") || "—"],
                  ["地区", [egress?.country, egress?.city].filter(Boolean).join(" ") || "—"],
                  [
                    "Docker Hub",
                    <div>
                      <div>剩余额度 {quotaText}</div>
                      {(quota?.checked_at || mirror) && (
                        <div className="text-meta text-muted-foreground" title={quota?.checked_at}>
                          {[quota?.checked_at && `查询于 ${ago(quota.checked_at)}`, mirror && "已设镜像源"].filter(Boolean).join(" · ")}
                        </div>
                      )}
                    </div>,
                  ],
                  ...(server.private_addr?.ip
                    ? ([["内网地址", <span className="font-mono text-meta">{server.private_addr.ip}</span>]] as [string, ReactNode][])
                    : []),
                  ...(info || r?.os
                    ? ([["系统", info ? `${info.os ?? r?.os ?? "—"} · 内核 ${info.kernel}` : r?.os]] as [string, ReactNode][])
                    : []),
                  ...(r?.docker_version
                    ? ([["Docker", `${r.docker_version}${r.compose_version ? ` · compose ${r.compose_version}` : ""}`]] as [string, ReactNode][])
                    : []),
                  ...(r
                    ? ([["Agent", `${r.version}${r.build ? ` · ${r.build}` : ""}`]] as [string, ReactNode][])
                    : []),
                ] as [string, ReactNode][]
              ).map(([k, v]) => (
                <div key={k} className="flex items-start justify-between gap-4 py-2">
                  <dt className="text-muted-foreground shrink-0 whitespace-nowrap">{k}</dt>
                  <dd className="text-right min-w-0">{v}</dd>
                </div>
              ))}
            </dl>
          </Card>
          <Card className="gap-0 wrap-anywhere">
            <ResourceNote
              title="备忘"
              path={`/api/servers/${encodeURIComponent(name)}/note`}
              value={server.note}
            />
          </Card>
        </aside>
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
    <div className="min-w-0 rounded-lg border bg-background/40 p-3 flex flex-col justify-between">
      <div>
        <div className="text-meta text-muted-foreground">{label}</div>
        {loading ? (
          <Skeleton className="mt-1.5 h-6 w-20" />
        ) : (
          <div className="mt-0.5 truncate text-[1.125rem] font-semibold tabular-nums">{value ?? "—"}</div>
        )}
        {sub && (
          <div className="mt-0.5 truncate text-meta text-muted-foreground">
            {sub}
          </div>
        )}
      </div>
      {used != null && (
        <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-secondary">
          <div
            className={`h-full rounded-full ${used > 0.9 ? "bg-destructive" : used > 0.75 ? "bg-warning" : "bg-primary"}`}
            style={{ width: `${Math.min(100, used * 100)}%` }}
          />
        </div>
      )}
    </div>
  );
}
