import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "@/api";
import { useActions } from "@/components/actions";
import { Segmented } from "@/components/fields";
import { PageHeader } from "@/components/PageHeader";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { Run } from "@/types";
import { ObserveAlertsPanel } from "./alerts";
import { ObserveAuditPanel } from "./audit";
import { ObserveHealthPanel } from "./health";
import { ObserveLogsPanel } from "./logs";
import { ObservePlansPanel } from "./plans";
import { ObserveRunsPanel, runTitle } from "./runs";

type ObsTab =
  | "runs"
  | "audit"
  | "plans"
  | "logs"
  | "alerts"
  | "health"
  | "resources"
  | "certificates"
  | "uptime"
  | "report";

const ALL_TABS: ObsTab[] = [
  "runs",
  "audit",
  "plans",
  "logs",
  "alerts",
  "health",
  "resources",
  "certificates",
  "uptime",
  "report",
];

export function ObservePage() {
  const [sp, setSp] = useSearchParams();
  const actions = useActions();
  const raw = sp.get("tab") as ObsTab | null;
  const tab: ObsTab = raw && ALL_TABS.includes(raw) ? raw : "runs";

  const section: "runs" | "logs" | "alerts" | "health" =
    tab === "audit" || tab === "plans"
      ? "runs"
      : tab === "resources" || tab === "certificates" || tab === "uptime" || tab === "report"
        ? "health"
        : tab;

  const runParam = sp.get("run");
  useEffect(() => {
    if (!runParam) return;
    api
      .get<Run>(`/api/runs/${encodeURIComponent(runParam)}`)
      .then((run) => actions.view(run.run_id, runTitle(run)))
      .catch(() => actions.view(runParam, runParam));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runParam]);

  const recordsNav = (
    <Segmented
      value={tab as "runs" | "audit" | "plans"}
      options={[
        ["runs", "运行记录"],
        ["audit", "操作审计"],
        ["plans", "计划历史"],
      ]}
      onChange={(v) => setSp({ tab: v })}
    />
  );

  const healthNav = (
    <Segmented
      value={tab as "health" | "resources" | "certificates" | "uptime" | "report"}
      options={[
        ["health", "健康体检"],
        ["resources", "资源排行"],
        ["certificates", "证书"],
        ["uptime", "可用率"],
        ["report", "运维报告"],
      ]}
      onChange={(v) => setSp({ tab: v })}
    />
  );

  return (
    <div className="space-y-5">
      <PageHeader title="观测与记录">
        <Tabs inlineTools value={section} onValueChange={(v) => setSp({ tab: v })}>
          <TabsList>
            <TabsTrigger value="runs">记录</TabsTrigger>
            <TabsTrigger value="logs">日志</TabsTrigger>
            <TabsTrigger value="alerts">告警</TabsTrigger>
            <TabsTrigger value="health">体检</TabsTrigger>
          </TabsList>
          {section === "runs" && (
            <div data-slot="tab-tools" className="flex items-center">
              {recordsNav}
            </div>
          )}
          {section === "health" && (
            <div data-slot="tab-tools" className="flex items-center">
              {healthNav}
            </div>
          )}
        </Tabs>
      </PageHeader>

      {tab === "runs" && <ObserveRunsPanel />}
      {tab === "audit" && <ObserveAuditPanel />}
      {tab === "plans" && <ObservePlansPanel />}
      {tab === "logs" && <ObserveLogsPanel />}
      {tab === "alerts" && <ObserveAlertsPanel />}
      {section === "health" && (
        <ObserveHealthPanel tab={tab as "health" | "resources" | "certificates" | "uptime" | "report"} />
      )}
    </div>
  );
}
