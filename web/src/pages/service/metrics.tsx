import { useState } from "react";
import { PlusIcon } from "lucide-react";
import { usePoll } from "@/api";
import { SectionTitle, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Panel, Row, Rows } from "@/components/kit";
import { MetricsPanel } from "@/components/metrics";
import { StatusBadge, StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useShell } from "@/store/shell-store";
import type { HeartbeatReportView, ServiceSpec, ServiceView, TaskView } from "@/types";
import { NewTaskDialog } from "@/pages/tasks/form";
import { ServiceChecks } from "./checks";
import { LimitsSuggestDialog } from "./limits-suggest";

export function ServiceMetricsTab({
  svc,
  monitorDraft,
  onChangeMonitor,
  onJumpSettings,
}: {
  svc: ServiceView;
  monitorDraft?: ServiceSpec["monitor"];
  onChangeMonitor?: (monitor: ServiceSpec["monitor"]) => void;
  onJumpSettings?: (secId: string) => void;
}) {
  const { guardedNavigate } = useShell();
  const [monitorOpen, setMonitorOpen] = useState(false);
  const [limitsOpen, setLimitsOpen] = useState(false);
  const [newTaskOpen, setNewTaskOpen] = useState(false);
  const hb = svc.spec.heartbeat;
  const { data: reports } = usePoll<HeartbeatReportView[]>(
    hb ? `/api/services/${encodeURIComponent(svc.name)}/heartbeat/reports?limit=15` : null,
    30000,
  );
  const { data: allTasks, refresh: refreshTasks } = usePoll<TaskView[]>("/api/tasks", 60000);
  const svcTasks = (allTasks ?? []).filter(
    (t) => "service" in t.spec && t.spec.service === svc.name,
  );
  const logAlerts = svc.spec.log_alerts ?? [];
  const checkOverrides = svc.spec.port_checks ?? {};
  const portChecks = [
    ...new Set([
      ...(svc.spec.ports ?? [])
        .filter((p) => {
          const ov = checkOverrides[p.name];
          if (ov?.kind === "off") return false;
          return !p.udp || Boolean(ov);
        })
        .map((p) => p.name),
      ...Object.keys(svc.port_checks ?? {}),
    ]),
  ];

  const monitor = onChangeMonitor ? monitorDraft : svc.spec.monitor;
  const monState = svc.monitor;

  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <div>
          <SectionTitle
            action={
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground"
                onClick={() => setLimitsOpen(true)}
              >
                按峰值调整上限
              </Button>
            }
          >
            资源 · 最近 24 小时
          </SectionTitle>
          <MetricsPanel subject={svc.name} kind="svc" summary summarySize="lg" />
        </div>
        <MetricsPanel subject={svc.name} kind="svc" title="" />
      </div>

      <div>
        <SectionTitle
          action={
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => setMonitorOpen(true)}
            >
              修改
            </Button>
          }
        >
          健康检查
        </SectionTitle>
        <Rows>
          <Row>
            <StatusDot tone={monitor ? (monState?.ok === false ? "bad" : monState?.ok ? "ok" : "idle") : "idle"} />
            <span className="flex-1 min-w-0 truncate">
              {!monitor
                ? "未开启 HTTP 检查"
                : monState
                  ? `${monState.ok ? "正常" : "异常"} · ${monState.detail}${monState.at ? `（${ago(new Date(monState.at).toISOString())}）` : ""}`
                  : "等待检查"}
            </span>
            {monitor && (
              <span className="font-mono text-meta text-muted-foreground truncate max-w-80">
                {monitor.port ? `${monitor.port}:` : ""}
                {monitor.path}
              </span>
            )}
          </Row>
          <Row>
            <span className="w-20 shrink-0 text-muted-foreground">日志关键字</span>
            <div className="flex flex-1 flex-wrap items-center gap-1.5 min-w-0">
              {logAlerts.length === 0 ? (
                <span className="text-muted-foreground">未设置</span>
              ) : (
                logAlerts.map((rule, idx) => {
                  const status = svc.log_alerts?.[idx];
                  return (
                    <span
                      key={`${rule.pattern}-${idx}`}
                      className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-meta"
                    >
                      <span className="font-mono break-all">{rule.pattern}</span>
                      <Tag>{rule.window_mins} 分 / ≥{rule.min_count} 次</Tag>
                      <StatusBadge
                        tone={status?.firing ? "bad" : "ok"}
                        text={status?.firing ? "触发中" : "正常"}
                      />
                    </span>
                  );
                })
              )}
            </div>
          </Row>
          <Row>
            <span className="w-20 shrink-0 text-muted-foreground">端口</span>
            <div className="flex flex-1 flex-wrap items-center gap-1.5 min-w-0">
              {portChecks.length === 0 ? (
                <span className="text-muted-foreground">未设置</span>
              ) : (
                portChecks.map((port) => {
                  const ok = svc.port_checks?.[port];
                  return (
                    <StatusBadge
                      key={port}
                      tone={ok === true ? "ok" : ok === false ? "bad" : "idle"}
                      text={`${port} · ${ok === true ? "正常" : ok === false ? "连不上" : "待检测"}`}
                    />
                  );
                })
              )}
            </div>
          </Row>
        </Rows>
      </div>

      <div>
        <SectionTitle
          count={svcTasks.length || undefined}
          action={
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => setNewTaskOpen(true)}
            >
              <PlusIcon className="size-3.5" />
              新建
            </Button>
          }
        >
          定时任务
        </SectionTitle>
        <Rows>
          {svcTasks.length === 0 ? (
            <Row>
              <span className="text-muted-foreground">无</span>
            </Row>
          ) : (
            svcTasks.map((t) => (
              <Row
                key={t.name}
                onClick={() => guardedNavigate(`/tasks/${encodeURIComponent(t.name)}`)}
              >
                <StatusDot
                  tone={
                    t.spec.enabled === false
                      ? "idle"
                      : t.last?.status === "failed"
                        ? "bad"
                        : t.last?.status === "succeeded"
                          ? "ok"
                          : "idle"
                  }
                />
                <span className="flex-1 min-w-0 truncate font-mono">{t.name}</span>
                <span className="text-meta text-muted-foreground whitespace-nowrap font-mono">
                  {t.spec.enabled === false ? "已停用" : t.spec.schedule || "只手动"}
                </span>
              </Row>
            ))
          )}
        </Rows>
      </div>

      {hb && (
        <div className="space-y-2">
          <SectionTitle
            action={
              <span className="text-meta text-muted-foreground">
                每 {hb.every_mins} 分钟一次 · 宽限 {hb.grace_mins} 分钟
              </span>
            }
          >
            服务心跳
          </SectionTitle>
          {svc.heartbeat && (
            <Panel className="p-3 text-meta flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono break-all">URL：{svc.heartbeat.url}</span>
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
              fill={false}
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
        </div>
      )}
      <Dialog open={monitorOpen} onOpenChange={setMonitorOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>修改健康检查</DialogTitle>
          </DialogHeader>
          <ServiceChecks
            svc={svc}
            kind="monitor"
            inDialog
            initialMonitor={monitorDraft}
            onSaveMonitor={onChangeMonitor}
            onClose={() => setMonitorOpen(false)}
          />
        </DialogContent>
      </Dialog>

      {newTaskOpen && (
        <NewTaskDialog
          server={svc.spec.server}
          service={svc.name}
          onClose={() => setNewTaskOpen(false)}
          onCreated={() => refreshTasks()}
        />
      )}

      <LimitsSuggestDialog
        svc={svc}
        open={limitsOpen}
        onClose={() => setLimitsOpen(false)}
        onJumpSettings={onJumpSettings}
      />
    </div>
  );
}
