import { usePoll } from "@/api";
import { EmptyState } from "@/components/EmptyState";
import { DataTable } from "@/components/DataTable";
import { MetricsPanel } from "@/components/metrics";
import { Panel } from "@/components/kit";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { ServiceChecks } from "./checks";
import type { HeartbeatReportView, ServiceView } from "@/types";

export function ServiceMetricsTab({ svc }: { svc: ServiceView }) {
  const hb = svc.spec.heartbeat;
  const { data: reports } = usePoll<HeartbeatReportView[]>(
    hb ? `/api/services/${encodeURIComponent(svc.name)}/heartbeat/reports?limit=15` : null,
    30000,
  );
  const logAlerts = svc.spec.log_alerts ?? [];
  const portChecks = Object.entries(svc.spec.port_checks ?? {});

  return (
    <div className="space-y-6">
      <MetricsPanel subject={svc.name} kind="svc" title="资源与请求趋势" />

      <section className="space-y-2">
        <h2 className="text-title font-semibold">HTTP 健康检查</h2>
        <ServiceChecks svc={svc} kind="monitor" />
      </section>

      <section className="space-y-2">
        <h2 className="text-title font-semibold">日志关键字告警与端口检查</h2>
        <div className="grid gap-3 md:grid-cols-2">
          <Panel className="p-4 space-y-2">
            <div className="text-body font-medium">日志关键字告警</div>
            {logAlerts.length === 0 ? (
              <p className="text-meta text-muted-foreground">未配置日志关键字规则</p>
            ) : (
              <div className="space-y-1.5">
                {logAlerts.map((rule, idx) => {
                  const status = svc.log_alerts?.[idx];
                  return (
                    <div
                      key={`${rule.pattern}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-meta"
                    >
                      <span className="font-mono break-all">{rule.pattern}</span>
                      <div className="flex items-center gap-1.5">
                        <Tag>{rule.window_mins} 分 / ≥{rule.min_count} 次</Tag>
                        {status?.firing ? (
                          <StatusBadge tone="bad" text="触发中" />
                        ) : (
                          <StatusBadge tone="ok" text="正常" />
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>

          <Panel className="p-4 space-y-2">
            <div className="text-body font-medium">TCP/UDP 端口检查</div>
            {portChecks.length === 0 ? (
              <p className="text-meta text-muted-foreground">未配置额外端口检查</p>
            ) : (
              <div className="space-y-1.5">
                {portChecks.map(([port]) => {
                  const ok = svc.port_checks?.[port];
                  return (
                    <div
                      key={port}
                      className="flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-meta"
                    >
                      <span className="font-mono">{port}</span>
                      {ok === true ? (
                        <StatusBadge tone="ok" text="连通" />
                      ) : ok === false ? (
                        <StatusBadge tone="bad" text="不通" />
                      ) : (
                        <StatusBadge tone="idle" text="待检测" />
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>
        </div>
      </section>

      {hb && (
        <section className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-title font-semibold">服务心跳</h2>
            <span className="text-meta text-muted-foreground">
              每 {hb.every_mins} 分钟一次 · 宽限 {hb.grace_mins} 分钟
            </span>
          </div>
          {svc.heartbeat && (
            <Panel className="p-3 text-meta flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono break-all">
                URL：{svc.heartbeat.url}
              </span>
              <StatusBadge
                tone={
                  svc.heartbeat.status === "ok"
                    ? "ok"
                    : svc.heartbeat.status === "missed"
                      ? "bad"
                      : "idle"
                }
                text={svc.heartbeat.status}
              />
            </Panel>
          )}
          {reports && reports.length > 0 ? (
            <DataTable
              rows={reports}
              rowKey={(r) => String(r.at)}
              cols={[
                {
                  key: "at",
                  header: "报到时间",
                  cell: (r) => new Date(r.at).toLocaleString("zh-CN"),
                },
                {
                  key: "ok",
                  header: "状态",
                  cell: (r) => (
                    <StatusBadge
                      tone={r.ok ? "ok" : "bad"}
                      text={r.ok ? "成功" : "异常"}
                    />
                  ),
                },
                {
                  key: "output",
                  header: "摘要",
                  cell: (r) => (
                    <span className="font-mono text-meta break-all">
                      {r.output || "—"}
                    </span>
                  ),
                },
              ]}
            />
          ) : (
            <EmptyState title="暂无心跳报到记录" />
          )}
        </section>
      )}
    </div>
  );
}
