import { useMemo, useState } from "react";
import { DownloadIcon, RefreshCwIcon, ShieldAlertIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { Facts, Panel } from "@/components/kit";
import { StatusBadge, StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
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

function CheckGroup({
  title,
  items,
  onClick,
}: {
  title: string;
  items: DoctorCheck[];
  onClick?: (item: DoctorCheck) => void;
}) {
  if (items.length === 0) return null;
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">
          {title}（{items.length}）
        </CardTitle>
      </CardHeader>
      <CardContent className="divide-y text-xs">
        {items.map((c, idx) => (
          <div
            key={`${c.layer}-${c.subject}-${idx}`}
            className="flex flex-wrap items-center justify-between gap-2 py-2.5"
          >
            <div className="flex min-w-0 items-start gap-2">
              <StatusDot tone={dotTone(c.status)} className="mt-1 shrink-0" />
              <div className="min-w-0">
                <div className="font-medium text-foreground break-words">
                  {c.subject}{" "}
                  <span className="font-mono text-meta text-muted-foreground">[{c.layer}]</span>
                </div>
                <div className="text-muted-foreground break-words">{c.detail}</div>
              </div>
            </div>
            {onClick && (
              <Button type="button" variant="outline" size="xs" onClick={() => onClick(c)}>
                查看
              </Button>
            )}
          </div>
        ))}
      </CardContent>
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
  const [, setSp] = useSearchParams();

  // 1. Doctor 健康体检
  const {
    data: doctor,
    error: doctorError,
    refresh: refreshDoctor,
  } = usePoll<DoctorReport>(tab === "health" ? "/api/doctor" : null, 60000);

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
      <Segmented
        value={tab}
        onChange={(v) => setSp({ tab: v })}
        options={[
          ["health", "健康体检"],
          ["resources", "资源排行"],
          ["certificates", "证书"],
          ["uptime", "可用率"],
          ["report", "运维报告"],
        ]}
      />

      {tab === "health" && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium">
              <ShieldAlertIcon className="size-4 text-muted-foreground" />
              <span>
                集群链路与配置诊断
                {doctor?.checked_at ? `（检查于 ${ago(doctor.checked_at)}）` : ""}
              </span>
            </div>
            <Button type="button" variant="outline" size="sm" onClick={refreshDoctor}>
              <RefreshCwIcon className="size-3.5" />
              重新体检
            </Button>
          </div>

          <ErrorNote error={doctorError} />

          {doctor && (
            <>
              <CheckGroup title="服务器" items={doctor.servers} />
              <CheckGroup title="基础检查" items={doctor.checks ?? []} />
              <CheckGroup title="配置检查" items={doctor.config ?? []} />
              <CheckGroup title="厂商凭证" items={doctor.vendors ?? []} />

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">域名访问链路（{doctor.routes.length}）</CardTitle>
                </CardHeader>
                <CardContent className="divide-y text-xs">
                  {doctor.routes.length === 0 ? (
                    <div className="py-4 text-muted-foreground">暂无域名链路诊断记录</div>
                  ) : (
                    doctor.routes.map((route) => {
                      const worst: CheckStatus = route.checks.some((c) => c.status === "bad")
                        ? "bad"
                        : route.checks.some((c) => c.status === "warn")
                          ? "warn"
                          : "ok";
                      return (
                        <div key={route.hostname} className="space-y-1.5 py-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2 min-w-0">
                              <StatusDot tone={dotTone(worst)} />
                              <span className="font-mono font-medium break-all">{route.hostname}</span>
                              {route.edge_app && (
                                <span className="font-mono text-meta text-muted-foreground">
                                  edge:{route.edge_app}
                                </span>
                              )}
                            </div>
                            <Button
                              type="button"
                              variant="outline"
                              size="xs"
                              onClick={() =>
                                guardedNavigate(`/domains/${encodeURIComponent(route.hostname)}`)
                              }
                            >
                              查看域名
                            </Button>
                          </div>
                          <div className="grid gap-1 pl-4">
                            {route.checks.map((chk, idx) => (
                              <div key={`${chk.layer}-${idx}`} className="flex items-start gap-2">
                                <StatusDot tone={dotTone(chk.status)} className="mt-1 shrink-0" />
                                <span className="font-mono text-meta text-muted-foreground shrink-0">
                                  {chk.layer}
                                </span>
                                <span className="text-muted-foreground break-words">
                                  {chk.subject}：{chk.detail}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })
                  )}
                </CardContent>
              </Card>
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
