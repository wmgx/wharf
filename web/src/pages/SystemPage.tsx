import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { PageHeader } from "@/components/PageHeader";
import { type VersionView } from "@/components/upgrade";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { CoreAddresses, CoreStatusView } from "@/types";
import { CoreTab } from "./system/CoreTab";
import { SettingsTab } from "./system/SettingsTab";
import { SyncAndEmergencyTab } from "./system/SyncAndEmergencyTab";

export function SystemPage() {
  const [sp, setSp] = useSearchParams();
  const { data: version, refresh: refreshVersion } = usePoll<VersionView>("/api/version", 600000);
  const { data: coreAddrs } = usePoll<CoreAddresses>("/api/core/addresses", 60000);
  const { data: coreStatus, refresh: refreshCoreStatus } = usePoll<CoreStatusView>("/api/core/status", 15000);

  const updateCount = version?.newer ? 1 : 0;
  const raw = sp.get("tab") ?? "upgrade";
  const tab: "upgrade" | "config" | "integration" =
    raw === "config" ? "config" : raw === "integration" ? "integration" : "upgrade";

  const setTab = (next: "upgrade" | "config" | "integration") => {
    setSp(next === "upgrade" ? {} : { tab: next }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="系统"
        meta={
          <div className="flex flex-wrap items-center gap-2 text-meta text-muted-foreground">
            <span className="font-mono">控制面 {version?.version ?? "-"}</span>
            {coreAddrs?.server && <span>· 运行在 {coreAddrs.server}</span>}
            {version?.newer ? (
              <span className="inline-flex items-center gap-1.5">
                · 最新版本 <Badge variant="secondary" className="font-mono text-[10px]">{version.newer}</Badge>
              </span>
            ) : version?.checked_at && !version.check_error ? (
              <span>· 已是最新</span>
            ) : null}
          </div>
        }
      >
        <Tabs value={tab} onValueChange={(v) => setTab(v as "upgrade" | "config" | "integration")}>
          <TabsList>
            <TabsTrigger value="upgrade">
              控制面与升级
              {updateCount > 0 && (
                <Badge variant="secondary" className="ml-1.5 text-[10px] px-1.5 py-0 h-4">
                  {updateCount}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="config">系统设置</TabsTrigger>
            <TabsTrigger value="integration">同步与应急</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab}>
        <TabsContent value="upgrade" className="mt-0">
          <CoreTab
            version={version}
            refreshVersion={refreshVersion}
            coreAddrs={coreAddrs}
            coreStatus={coreStatus}
            refreshCoreStatus={refreshCoreStatus}
          />
        </TabsContent>
        <TabsContent value="config" className="mt-0">
          <SettingsTab onGoCore={() => setTab("upgrade")} />
        </TabsContent>
        <TabsContent value="integration" className="mt-0">
          <SyncAndEmergencyTab coreStatus={coreStatus} refreshCoreStatus={refreshCoreStatus} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
