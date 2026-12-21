import { useMemo, useState } from "react";
import { ChevronDownIcon, ChevronRightIcon, DownloadIcon, RefreshCwIcon } from "lucide-react";
import { usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { Facts, Panel, Tip } from "@/components/kit";
import { StatusBadge, StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Skeleton } from "@/components/ui/skeleton";
import {
  groupChecksBySubject,
  groupServerChecks,
  isIssueStatus,
  layerLabel,
  routeWorstStatus,
  sortRoutesBySeverity,
  summarizeDoctor,
  type ServerDoctorCard,
} from "@/lib/doctorView";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import { ExternalServices } from "@/pages/settings/external-status";
import type {
  CertBoardItem,
  CertBoardView,
  CheckStatus,
  DoctorCheck,
  DoctorReport,
  ImagesView,
  ReportView,
  RouteDiagnosis,
  UptimeView,
  UsageRow,
} from "@/types";

export type HealthSub = "health" | "resources" | "certificates" | "uptime" | "report";

function dotTone(status: CheckStatus): "ok" | "warn" | "error" | "idle" {
  if (status === "ok") return "ok";
  if (status === "warn") return "warn";
  if (status === "bad") return "error";
  return "idle";
}

function fmtBytes(bytes?: number | null): string {
  if (bytes == null) return "-";
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function DoctorServersCard({
  servers,
  onNavigate,
}: {
  servers: ServerDoctorCard[];
  onNavigate: (path: string) => void;
}) {
  if (servers.length === 0) return null;
  const bad = servers.filter((s) => s.status === "bad").length;
  const warn = servers.filter((s) => s.status === "warn").length;
  const badgeText =
    bad > 0
      ? `${bad} 异常${warn > 0 ? ` · ${warn} 提醒` : ""}`
      : warn > 0
        ? `${warn} 提醒`
        : "全部在线";
  const badgeTone: "ok" | "warn" | "error" = bad > 0 ? "error" : warn > 0 ? "warn" : "ok";

  return (
    <Card className="gap-0 overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b px-5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="text-title font-semibold">服务器</h2>
          <span className="text-meta tabular-nums text-muted-foreground">{servers.length}</span>
        </div>
        <StatusBadge tone={badgeTone} text={badgeText} />
      </div>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,210px),1fr))] gap-2.5 p-4">
        {servers.map((s) => (
          <button
            key={s.name}
            type="button"
            onClick={() => onNavigate(s.path)}
            className={cn(
              "group flex flex-col justify-between gap-1.5 rounded-lg border px-3.5 py-2.5 text-left transition-colors cursor-pointer",
              s.status === "bad"
                ? "border-destructive/30 bg-destructive/5 hover:bg-destructive/10"
                : s.status === "warn"
                  ? "border-warning/40 bg-warning/5 hover:bg-warning/10"
                  : "bg-muted/20 hover:bg-accent/50",
            )}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex min-w-0 items-center gap-2">
                <StatusDot tone={dotTone(s.status)} />
                <span className="truncate font-mono text-body font-medium">{s.name}</span>
              </span>
              <span className="flex shrink-0 items-center gap-1 text-meta text-muted-foreground">
                <span
                  className={cn(
                    s.status === "bad"
                      ? "text-destructive"
                      : s.status === "warn"
                        ? "text-warning"
                        : undefined,
                  )}
                >
                  {s.agentDetail}
                </span>
                <ChevronRightIcon className="size-3.5 opacity-40 transition-opacity group-hover:opacity-80" />
              </span>
            </div>
            {s.extras.length > 0 && (
              <div className="space-y-1 pl-4">
                {s.extras.map((extra, idx) => (
                  <div key={`${extra.layer}-${idx}`} className="text-meta text-muted-foreground break-words">
                    <span className="mr-1.5 inline-block align-middle">
                      <Tag tone={extra.status === "bad" ? "danger" : "neutral"}>{layerLabel(extra.layer)}</Tag>
                    </span>
                    <span>{extra.detail}</span>
                  </div>
                ))}
              </div>
            )}
          </button>
        ))}
      </div>
    </Card>
  );
}

function DoctorCheckCard({
  title,
  items,
  defaultLayer,
  onNavigate,
}: {
  title: string;
  items: DoctorCheck[];
  defaultLayer?: string;
  onNavigate: (path: string) => void;
}) {
  if (items.length === 0) return null;
  const groups = groupChecksBySubject(items);
  const bad = items.filter((c) => c.status === "bad").length;
  const warn = items.filter((c) => c.status === "warn").length;
  const badgeText =
    bad > 0
      ? `${bad} 故障${warn > 0 ? ` · ${warn} 提醒` : ""}`
      : warn > 0
        ? `${warn} 提醒`
        : "全部正常";
  const badgeTone: "ok" | "warn" | "error" = bad > 0 ? "error" : warn > 0 ? "warn" : "ok";

  return (
    <Card className="gap-0 overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b px-5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="text-title font-semibold">{title}</h2>
          <span className="text-meta tabular-nums text-muted-foreground">{items.length}</span>
        </div>
        <StatusBadge tone={badgeTone} text={badgeText} />
      </div>
      <div className="divide-y">
        {groups.map((g) => {
          const single = g.items.length === 1;
          const first = g.items[0];
          const showSingleLayer = single && Boolean(first.layer) && first.layer !== defaultLayer;
          const clickable = Boolean(g.path);
          return (
            <div
              key={g.key}
              role={clickable ? "button" : undefined}
              tabIndex={clickable ? 0 : undefined}
              onClick={
                clickable
                  ? (e) => {
                      if (window.getSelection()?.toString() || (e.target as HTMLElement).closest("a,button")) return;
                      if (g.path) onNavigate(g.path);
                    }
                  : undefined
              }
              onKeyDown={
                clickable
                  ? (e) => {
                      if ((e.key === "Enter" || e.key === " ") && e.target === e.currentTarget && g.path) {
                        e.preventDefault();
                        onNavigate(g.path);
                      }
                    }
                  : undefined
              }
              className={cn(
                "px-5 py-3 transition-colors",
                clickable && "cursor-pointer hover:bg-accent/40",
              )}
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <StatusDot tone={dotTone(g.worst)} />
                  <span className="font-mono text-body font-medium text-foreground break-all">{g.name}</span>
                  {g.kindLabel && <Tag>{g.kindLabel}</Tag>}
                  {showSingleLayer && <Tag>{layerLabel(first.layer)}</Tag>}
                </div>
                <div className="flex shrink-0 items-center gap-2 text-meta text-muted-foreground">
                  {!single && <span className="tabular-nums">{g.items.length} 项</span>}
                  {clickable && <ChevronRightIcon className="size-4 opacity-60" />}
                </div>
              </div>
              {single ? (
                <p className="mt-1 pl-4 text-meta leading-relaxed text-muted-foreground break-words">
                  {first.detail}
                </p>
              ) : (
                <ul className="mt-1.5 space-y-1.5 pl-4">
                  {g.items.map((item, idx) => (
                    <li
                      key={`${item.layer}-${idx}`}
                      className="flex items-start gap-2 text-meta leading-relaxed text-muted-foreground"
                    >
                      <StatusDot tone={dotTone(item.status)} className="mt-1.5 size-1.5 shrink-0" />
                      <div className="min-w-0 flex-1 break-words">
                        {item.layer && item.layer !== defaultLayer && (
                          <span className="mr-1.5 inline-block align-middle">
                            <Tag>{layerLabel(item.layer)}</Tag>
                          </span>
                        )}
                        <span>{item.detail}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}

function DoctorRoutesCard({
  routes,
  onNavigate,
}: {
  routes: RouteDiagnosis[];
  onNavigate: (path: string) => void;
}) {
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  const sorted = useMemo(() => sortRoutesBySeverity(routes), [routes]);
  const bad = sorted.filter((r) => routeWorstStatus(r) === "bad").length;
  const warn = sorted.filter((r) => routeWorstStatus(r) === "warn").length;
  const badgeText =
    sorted.length === 0
      ? "暂无"
      : bad > 0
        ? `${bad} 故障${warn > 0 ? ` · ${warn} 提醒` : ""}`
        : warn > 0
          ? `${warn} 提醒`
          : "全部正常";
  const badgeTone: "ok" | "warn" | "error" | "idle" =
    sorted.length === 0 ? "idle" : bad > 0 ? "error" : warn > 0 ? "warn" : "ok";

  return (
    <Card className="gap-0 overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b px-5 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <h2 className="text-title font-semibold">域名访问链路</h2>
          <span className="text-meta tabular-nums text-muted-foreground">{sorted.length}</span>
        </div>
        <StatusBadge tone={badgeTone} text={badgeText} />
      </div>
      {sorted.length === 0 ? (
        <div className="px-5 py-4 text-body text-muted-foreground">暂无域名链路诊断记录</div>
      ) : (
        <div className="divide-y">
          {sorted.map((route) => {
            const worst = routeWorstStatus(route);
            const expanded = toggled[route.hostname] ?? worst === "bad";
            const issueCheck =
              route.checks.find((c) => c.status === "bad") ?? route.checks.find((c) => c.status === "warn");
            return (
              <div key={route.hostname}>
                <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-5 py-3 transition-colors hover:bg-accent/35">
                  <button
                    type="button"
                    aria-expanded={expanded}
                    onClick={() => setToggled((prev) => ({ ...prev, [route.hostname]: !expanded }))}
                    className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
                  >
                    <ChevronDownIcon
                      className={cn(
                        "size-3.5 shrink-0 text-muted-foreground transition-transform",
                        !expanded && "-rotate-90",
                      )}
                    />
                    <StatusDot tone={dotTone(worst)} />
                    <span className="font-mono text-body font-medium break-all">{route.hostname}</span>
                    {route.edge_app && <Tag>Edge · {route.edge_app}</Tag>}
                    {!expanded && issueCheck && (
                      <span className="hidden truncate text-meta text-muted-foreground lg:inline">
                        · {layerLabel(issueCheck.layer)}：{issueCheck.detail}
                      </span>
                    )}
                  </button>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {route.checks.map((chk, idx) => (
                      <Tip
                        key={`${chk.layer}-${idx}`}
                        text={`${layerLabel(chk.layer)} · ${chk.subject}：${chk.detail}`}
                      >
                        <span
                          className={cn(
                            "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-meta whitespace-nowrap",
                            chk.status === "bad"
                              ? "bg-destructive/12 text-destructive font-medium"
                              : chk.status === "warn"
                                ? "bg-warning/14 text-foreground"
                                : "bg-secondary/70 text-muted-foreground",
                          )}
                        >
                          <StatusDot tone={dotTone(chk.status)} className="size-1.5" />
                          <span>{layerLabel(chk.layer)}</span>
                        </span>
                      </Tip>
                    ))}
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      className="ml-1 text-muted-foreground"
                      onClick={() => onNavigate(`/domains/${encodeURIComponent(route.hostname)}`)}
                    >
                      查看
                      <ChevronRightIcon />
                    </Button>
                  </div>
                </div>
                {expanded && (
                  <div className="grid grid-cols-1 gap-2 px-5 pb-3.5 pt-0.5 sm:grid-cols-2 lg:grid-cols-5">
                    {route.checks.map((chk, idx) => (
                      <div
                        key={`${chk.layer}-${idx}`}
                        className={cn(
                          "rounded-lg border px-3 py-2 text-meta",
                          chk.status === "bad"
                            ? "border-destructive/30 bg-destructive/5"
                            : chk.status === "warn"
                              ? "border-warning/40 bg-warning/5"
                              : "bg-muted/20",
                        )}
                      >
                        <div className="flex items-center gap-1.5 font-medium text-foreground">
                          <StatusDot tone={dotTone(chk.status)} className="size-1.5" />
                          <span>{layerLabel(chk.layer)}</span>
                        </div>
                        <div className="mt-1 truncate font-mono text-muted-foreground" title={chk.subject}>
                          {chk.subject}
                        </div>
                        <div className="mt-0.5 leading-relaxed text-muted-foreground break-words">
                          {chk.detail}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}

const CERT_TONE: Record<CertBoardItem["status"], ["ok" | "warn" | "error" | "idle", string]> = {
  ok: ["ok", "健康"],
  expiring: ["warn", "即将到期"],
  expired: ["error", "已过期"],
  error: ["error", "异常"],
  unknown: ["idle", "未知"],
};

const CERT_SOURCE_LABEL: Record<CertBoardItem["source"], string> = {
  acme: "ACME",
  custom: "自有证书",
  internal: "内网 CA",
  cloudflare_edge: "Cloudflare Edge",
  link: "跨机链路",
  link_ca: "跨机链路 CA",
};

export function ObserveHealthPanel({ tab }: { tab: HealthSub }) {
  const { guardedNavigate } = useShell();

  // 1. Doctor 健康体检
  const [healthFilter, setHealthFilter] = useState<"all" | "issues">("all");
  const [doctorRefreshing, setDoctorRefreshing] = useState(false);
  const {
    data: doctor,
    loading: doctorLoading,
    error: doctorError,
    refresh: refreshDoctor,
  } = usePoll<DoctorReport>(tab === "health" ? "/api/doctor" : null, 60000);

  const handleRefreshDoctor = async () => {
    setDoctorRefreshing(true);
    try {
      await refreshDoctor();
    } finally {
      setDoctorRefreshing(false);
    }
  };

  const doctorView = useMemo(() => {
    if (!doctor) return null;
    const summary = summarizeDoctor(doctor);
    const serverCards = groupServerChecks(doctor.servers);
    const issuesOnly = healthFilter === "issues";
    return {
      summary,
      servers: issuesOnly ? serverCards.filter((s) => isIssueStatus(s.status)) : serverCards,
      checks: issuesOnly ? (doctor.checks ?? []).filter((c) => isIssueStatus(c.status)) : (doctor.checks ?? []),
      config: issuesOnly ? (doctor.config ?? []).filter((c) => isIssueStatus(c.status)) : (doctor.config ?? []),
      vendors: issuesOnly ? (doctor.vendors ?? []).filter((c) => isIssueStatus(c.status)) : (doctor.vendors ?? []),
      routes: issuesOnly ? doctor.routes.filter((r) => isIssueStatus(routeWorstStatus(r))) : doctor.routes,
    };
  }, [doctor, healthFilter]);

  // 2. 资源排行
  const [sortBy, setSortBy] = useState<"mem" | "cpu" | "pct">("mem");
  const { data: usage, error: usageError } = usePoll<UsageRow[]>(
    tab === "resources" ? "/api/metrics/top" : null,
    30000,
  );
  const { data: images, error: imagesError } = usePoll<ImagesView>(
    tab === "resources" ? "/api/metrics/images" : null,
    60000,
  );

  // 3. 证书总览
  const [probeCerts, setProbeCerts] = useState(false);
  const certsPath =
    tab === "certificates" ? (probeCerts ? "/api/certs?probe=true" : "/api/certs") : null;
  const {
    data: certs,
    error: certsError,
    refresh: refreshCerts,
  } = usePoll<CertBoardView>(certsPath, 60000);

  // 4. 运维报告
  const { status } = useStatus();
  const [uptimeRange, setUptimeRange] = useState<"7d" | "30d" | "90d">("30d");
  const { data: uptime, error: uptimeError } = usePoll<UptimeView>(
    tab === "uptime" ? `/api/uptime?range=${uptimeRange}` : null,
    60000,
  );
  const [reportDays, setReportDays] = useState<"1" | "7" | "14">("7");
  const [reportServer, setReportServer] = useState("");
  const [reportService, setReportService] = useState("");
  const reportUrl = useMemo(() => {
    if (tab !== "report") return null;
    const p = new URLSearchParams({ days: reportDays });
    if (reportServer) p.set("server", reportServer);
    if (reportService) p.set("service", reportService);
    return `/api/report?${p.toString()}`;
  }, [tab, reportDays, reportServer, reportService]);
  const { data: report, error: reportError } = usePoll<ReportView>(reportUrl, 60000);

  const sortedUsage = useMemo(() => {
    const list = [...(usage ?? [])];
    list.sort((a, b) => {
      if (sortBy === "cpu") return (b.cpu ?? -1) - (a.cpu ?? -1);
      if (sortBy === "pct") return (b.memory_pct ?? -1) - (a.memory_pct ?? -1);
      return (b.mem ?? -1) - (a.mem ?? -1);
    });
    return list;
  }, [usage, sortBy]);

  return (
    <div className="space-y-4">
      {tab === "health" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-3">
              <Segmented
                value={healthFilter}
                onChange={setHealthFilter}
                options={[
                  ["all", "全部"],
                  [
                    "issues",
                    doctorView && doctorView.summary.issues > 0
                      ? `仅异常 (${doctorView.summary.issues})`
                      : "仅异常",
                  ],
                ]}
              />
              {doctor?.checked_at && (
                <span className="text-meta text-muted-foreground">检查于 {ago(doctor.checked_at)}</span>
              )}
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={doctorRefreshing}
              onClick={() => void handleRefreshDoctor()}
            >
              <RefreshCwIcon className={cn("size-3.5", doctorRefreshing && "animate-spin")} />
              重新体检
            </Button>
          </div>

          <ErrorNote error={doctorError} />

          {doctorLoading && !doctorView && (
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {[0, 1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-[72px] rounded-xl" />
                ))}
              </div>
              <Skeleton className="h-28 rounded-xl" />
              <Skeleton className="h-44 rounded-xl" />
            </div>
          )}

          {doctorView && (
            <>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Panel className="px-4 py-3">
                  <div className="text-meta text-muted-foreground">故障</div>
                  <div
                    className={cn(
                      "mt-1 font-mono text-lg font-semibold tabular-nums",
                      doctorView.summary.bad > 0 ? "text-destructive" : "text-foreground",
                    )}
                  >
                    {doctorView.summary.bad}
                  </div>
                </Panel>
                <Panel className="px-4 py-3">
                  <div className="text-meta text-muted-foreground">提醒</div>
                  <div
                    className={cn(
                      "mt-1 font-mono text-lg font-semibold tabular-nums",
                      doctorView.summary.warn > 0 ? "text-warning" : "text-foreground",
                    )}
                  >
                    {doctorView.summary.warn}
                  </div>
                </Panel>
                <Panel className="px-4 py-3">
                  <div className="text-meta text-muted-foreground">服务器</div>
                  <div className="mt-1 flex items-baseline gap-2">
                    <span className="font-mono text-lg font-semibold tabular-nums">
                      {doctorView.summary.serversOk}/{doctorView.summary.serversTotal}
                    </span>
                    <span className="text-meta text-muted-foreground">
                      {doctorView.summary.serversTotal === 0
                        ? "暂无"
                        : doctorView.summary.serversOk === doctorView.summary.serversTotal
                          ? "全部在线"
                          : `${doctorView.summary.serversTotal - doctorView.summary.serversOk} 异常`}
                    </span>
                  </div>
                </Panel>
                <Panel className="px-4 py-3">
                  <div className="text-meta text-muted-foreground">域名链路</div>
                  <div className="mt-1 flex items-baseline gap-2">
                    <span className="font-mono text-lg font-semibold tabular-nums">
                      {doctorView.summary.routesOk}/{doctorView.summary.routesTotal}
                    </span>
                    <span className="text-meta text-muted-foreground">
                      {doctorView.summary.routesTotal === 0
                        ? "暂无"
                        : doctorView.summary.routesBad > 0
                          ? `${doctorView.summary.routesBad} 故障`
                          : doctorView.summary.routesWarn > 0
                            ? `${doctorView.summary.routesWarn} 提醒`
                            : "全部正常"}
                    </span>
                  </div>
                </Panel>
              </div>

              {healthFilter === "issues" && doctorView.summary.issues === 0 ? (
                <Panel className="flex items-center gap-2.5 px-5 py-4 text-body">
                  <StatusDot tone="ok" />
                  <span>全部检查项正常</span>
                </Panel>
              ) : (
                <>
                  <DoctorServersCard servers={doctorView.servers} onNavigate={guardedNavigate} />
                  <DoctorCheckCard title="基础检查" items={doctorView.checks} onNavigate={guardedNavigate} />
                  <DoctorCheckCard
                    title="配置检查"
                    items={doctorView.config}
                    defaultLayer="config"
                    onNavigate={guardedNavigate}
                  />
                  <DoctorCheckCard title="厂商凭证" items={doctorView.vendors} onNavigate={guardedNavigate} />
                  {(healthFilter === "all" || doctorView.routes.length > 0) && (
                    <DoctorRoutesCard routes={doctorView.routes} onNavigate={guardedNavigate} />
                  )}
                </>
              )}
            </>
          )}

          <div className="space-y-2 pt-2">
            <ExternalServices />
          </div>
        </div>
      )}

      {tab === "resources" && (
        <div className="space-y-4">
          <ErrorNote error={usageError} />
          <DataTable
            fill
            title="运行资源排行"
            actions={
              <Segmented
                value={sortBy}
                onChange={setSortBy}
                options={[
                  ["mem", "内存"],
                  ["cpu", "CPU"],
                  ["pct", "内存占比"],
                ]}
              />
            }
            rows={sortedUsage}
            rowKey={(r) => `${r.kind}:${r.server}:${r.name}`}
            onRowClick={(r) => {
              if (r.kind === "service") {
                guardedNavigate(`/services/${encodeURIComponent(r.name)}?tab=metrics`);
              } else {
                guardedNavigate(`/servers/${encodeURIComponent(r.server)}`);
              }
            }}
            empty={<EmptyState title="暂无资源监控样本" />}
            cols={[
              {
                key: "name",
                header: "对象",
                cell: (r) => (
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-medium">{r.name}</span>
                    <span className="text-meta text-muted-foreground">{r.kind}</span>
                  </div>
                ),
              },
              { key: "server", header: "服务器", cell: (r) => <span className="font-mono">{r.server}</span> },
              {
                key: "cpu",
                header: "CPU",
                right: true,
                cell: (r) => (
                  <span className="font-mono tabular-nums">
                    {r.cpu != null ? `${r.cpu.toFixed(1)}%` : "-"}
                  </span>
                ),
              },
              {
                key: "mem",
                header: "内存",
                right: true,
                cell: (r) => (
                  <span className="font-mono tabular-nums">
                    {fmtBytes(r.mem)}
                    {r.memory_pct != null ? ` (${r.memory_pct.toFixed(0)}%)` : ""}
                  </span>
                ),
              },
              {
                key: "net",
                header: "网络收/发",
                right: true,
                show: "hidden md:table-cell",
                cell: (r) => (
                  <span className="font-mono text-meta tabular-nums text-muted-foreground">
                    {fmtBytes(r.net_rx)} / {fmtBytes(r.net_tx)}
                  </span>
                ),
              },
            ]}
          />

          <ErrorNote error={imagesError} />
          {images && (
            <DataTable
              fill
              title={`镜像占用（${images.rows.length}）`}
              rows={images.rows}
              rowKey={(r) => `${r.server}:${r.id}:${r.image}`}
              empty={<EmptyState title="暂无镜像数据" />}
              cols={[
                { key: "image", header: "镜像", cell: (r) => <span className="font-mono break-all">{r.image}</span> },
                { key: "server", header: "服务器", cell: (r) => <span className="font-mono">{r.server}</span> },
                {
                  key: "used_by",
                  header: "使用者",
                  cell: (r) => (
                    <span className="font-mono text-meta text-muted-foreground">
                      {r.used_by.length ? r.used_by.join("、") : "未使用"}
                    </span>
                  ),
                },
                {
                  key: "size",
                  header: "大小",
                  right: true,
                  cell: (r) => <span className="font-mono tabular-nums">{fmtBytes(r.size)}</span>,
                },
              ]}
            />
          )}
        </div>
      )}

      {tab === "certificates" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
              <Checkbox checked={probeCerts} onCheckedChange={(v) => setProbeCerts(Boolean(v))} />
              <span>实时 TLS 握手探测（?probe=true）</span>
            </label>
            <Button type="button" variant="outline" size="sm" onClick={refreshCerts}>
              <RefreshCwIcon className="size-3.5" />
              刷新证书状态
            </Button>
          </div>

          <ErrorNote error={certsError} />

          {certs && (
            <>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-6">
                <Panel className="p-3">
                  <div className="text-xs text-muted-foreground">总计</div>
                  <div className="font-mono text-lg font-semibold tabular-nums">{certs.summary.total}</div>
                </Panel>
                <Panel className="p-3">
                  <div className="text-xs text-muted-foreground">健康</div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-success">
                    {certs.summary.ok}
                  </div>
                </Panel>
                <Panel className="p-3">
                  <div className="text-xs text-muted-foreground">即将到期</div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-warning">
                    {certs.summary.expiring}
                  </div>
                </Panel>
                <Panel className="p-3">
                  <div className="text-xs text-muted-foreground">已过期</div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-destructive">
                    {certs.summary.expired}
                  </div>
                </Panel>
                <Panel className="p-3">
                  <div className="text-xs text-muted-foreground">异常</div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-destructive">
                    {certs.summary.error}
                  </div>
                </Panel>
                <Panel className="p-3">
                  <div className="text-xs text-muted-foreground">未知</div>
                  <div className="font-mono text-lg font-semibold tabular-nums">
                    {certs.summary.unknown}
                  </div>
                </Panel>
              </div>

              <DataTable
                fill
                title="证书明细"
                rows={certs.items}
                rowKey={(item) => item.id}
                empty={<EmptyState title="暂无证书记录" />}
                onRowClick={(item) => {
                  if (item.source === "acme" || item.source === "custom" || item.source === "cloudflare_edge") {
                    guardedNavigate(`/domains/${encodeURIComponent(item.name)}`);
                  } else if (item.gateway) {
                    guardedNavigate(`/domains?tab=entries&entry=${encodeURIComponent(item.gateway)}`);
                  }
                }}
                cols={[
                  {
                    key: "name",
                    header: "对象",
                    cell: (item) => (
                      <div className="min-w-0">
                        <div className="font-mono font-medium break-all">{item.name}</div>
                        {item.detail && (
                          <div className="text-meta text-muted-foreground break-words">{item.detail}</div>
                        )}
                      </div>
                    ),
                  },
                  {
                    key: "source",
                    header: "来源",
                    cell: (item) => (
                      <span className="text-muted-foreground whitespace-nowrap">
                        {CERT_SOURCE_LABEL[item.source] ?? item.source}
                      </span>
                    ),
                  },
                  {
                    key: "gateway",
                    header: "入口 / 服务器",
                    cell: (item) => (
                      <span className="font-mono text-meta">
                        {item.gateway ?? item.server ?? "-"}
                      </span>
                    ),
                  },
                  {
                    key: "status",
                    header: "状态",
                    bare: true,
                    cell: (item) => {
                      const [tone, label] = CERT_TONE[item.status] ?? ["idle", item.status];
                      return <StatusBadge tone={tone} text={label} />;
                    },
                  },
                  {
                    key: "days",
                    header: "剩余天数",
                    right: true,
                    cell: (item) => (
                      <span className="font-mono tabular-nums">
                        {item.days_left == null
                          ? "-"
                          : item.days_left < 0
                            ? "已过期"
                            : `${item.days_left} 天`}
                      </span>
                    ),
                  },
                ]}
              />
            </>
          )}
        </div>
      )}

      {tab === "uptime" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Segmented
              value={uptimeRange}
              onChange={setUptimeRange}
              options={[
                ["7d", "近 7 天"],
                ["30d", "近 30 天"],
                ["90d", "近 90 天"],
              ]}
            />
            {uptime?.tracking_since != null && (
              <span className="text-meta text-muted-foreground">
                账本起点 {new Date(uptime.tracking_since).toLocaleDateString("zh-CN")}
              </span>
            )}
          </div>
          <ErrorNote error={uptimeError} />
          <DataTable
            fill
            rows={uptime?.rows ?? []}
            rowKey={(r) => `${r.kind}:${r.target}`}
            empty="暂无可用率记录"
            cols={[
              {
                key: "target",
                header: "对象",
                cell: (r) => (
                  <span className="font-mono font-medium">
                    {r.target}{" "}
                    <span className="text-meta text-muted-foreground">({r.kind})</span>
                  </span>
                ),
              },
              {
                key: "pct",
                header: "可用率",
                right: true,
                cell: (r) => (
                  <span className="font-mono tabular-nums font-medium">
                    {r.uptime_pct.toFixed(2)}%
                  </span>
                ),
              },
              {
                key: "incidents",
                header: "故障次数",
                right: true,
                cell: (r) => <span className="font-mono tabular-nums">{r.incidents}</span>,
              },
              {
                key: "down",
                header: "累计中断",
                right: true,
                cell: (r) => (
                  <span className="font-mono tabular-nums text-muted-foreground">
                    {r.downtime_secs < 60 ? `${r.downtime_secs} 秒` : `${Math.round(r.downtime_secs / 60)} 分`}
                  </span>
                ),
              },
              {
                key: "status",
                header: "当前",
                bare: true,
                cell: (r) => (
                  <StatusBadge
                    tone={r.ongoing ? "error" : "ok"}
                    text={r.ongoing ? "故障中" : "正常"}
                  />
                ),
              },
            ]}
          />
        </div>
      )}

      {tab === "report" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Segmented
                value={reportDays}
                onChange={setReportDays}
                options={[
                  ["1", "近 1 天"],
                  ["7", "近 7 天"],
                  ["14", "近 14 天"],
                ]}
              />
              <AppSelect
                value={reportServer || "__all__"}
                onValueChange={(v) => setReportServer(v === "__all__" ? "" : v)}
                className="w-36"
                options={[
                  { value: "__all__", label: "全部服务器" },
                  ...(status?.servers ?? []).map((s) => ({ value: s.name, label: s.name })),
                ]}
              />
              <AppSelect
                value={reportService || "__all__"}
                onValueChange={(v) => setReportService(v === "__all__" ? "" : v)}
                className="w-40"
                options={[
                  { value: "__all__", label: "全部服务" },
                  ...(status?.services ?? []).map((s) => ({ value: s.name, label: s.name })),
                ]}
              />
            </div>
            {report && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `wharf-report-${reportDays}d.json`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
              >
                <DownloadIcon className="size-3.5" />
                导出 JSON
              </Button>
            )}
          </div>

          <ErrorNote error={reportError} />

          {report && (
            <>
              <Panel className="space-y-2 p-4">
                <div className="text-sm font-medium">周期总结（近 {report.days} 天）</div>
                {report.summary.length ? (
                  <ul className="list-disc space-y-1 pl-5 text-xs text-muted-foreground">
                    {report.summary.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                ) : (
                  <div className="text-xs text-muted-foreground">暂无异常摘要</div>
                )}
              </Panel>

              <Panel className="p-4">
                <Facts
                  items={[
                    ["服务覆盖", `${report.services.length} 个`],
                    ["服务器覆盖", `${report.servers.length} 台`],
                    ["告警项", `${report.alerts.length} 条`],
                  ]}
                />
              </Panel>

              {report.alerts.length > 0 && (
                <DataTable
                  fill
                  title="周期内告警汇总"
                  rows={report.alerts}
                  rowKey={(a) => a.rule}
                  cols={[
                    { key: "name", header: "规则", cell: (a) => <span className="font-medium">{a.name}</span> },
                    { key: "rule", header: "标识", cell: (a) => <span className="font-mono text-muted-foreground">{a.rule}</span> },
                    { key: "current", header: "本周期次数", right: true, cell: (a) => <span className="font-mono tabular-nums">{a.current}</span> },
                    { key: "previous", header: "上周期", right: true, cell: (a) => <span className="font-mono tabular-nums text-muted-foreground">{a.previous ?? "-"}</span> },
                  ]}
                />
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
