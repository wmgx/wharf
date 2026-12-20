import { CloudIcon, FileTextIcon, PlusIcon } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { CodeBlock, Empty, ErrorNote, StatusBadge, ago, serverTone } from "@/components/common";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { HostSessions } from "@/components/host-sessions";
import { useDraft } from "@/components/kit";
import { MetricsPanel } from "@/components/metrics";
import { OpBar, serverOps, type Op } from "@/components/ops";
import { StickyHead } from "@/components/StickyHead";
import { Tag } from "@/components/StatusBits";
import { ServiceUsage } from "@/components/usage";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { HostInfo, ServerView } from "@/types";
import { ServerDisk } from "./disk";
import { ServerExposure } from "./exposure";
import { type Traffic, uptime } from "./format";
import { ServerHostUnits } from "./host-units";
import { ServerLinks } from "./links";
import { Overview } from "./overview";
import { SettingsForm, type ServerSettingsDraft } from "./settings";
import { SshLogins, SystemDisk, SystemInfo } from "./system";

type ServerTab =
  | "overview"
  | "disk"
  | "terminal"
  | "procs"
  | "system"
  | "settings";

const TABS: { id: ServerTab; label: string }[] = [
  { id: "overview", label: "概览" },
  { id: "disk", label: "磁盘与镜像" },
  { id: "terminal", label: "终端" },
  { id: "procs", label: "程序" },
  { id: "system", label: "系统" },
  { id: "settings", label: "设置" },
];

function useHostInfo(name: string, online: boolean) {
  const [data, setData] = useState<HostInfo | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(
        await api.get<HostInfo>(
          `/api/servers/${encodeURIComponent(name)}/host`,
        ),
      );
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  }, [name]);

  useEffect(() => {
    setData(null);
    if (online) void load();
  }, [load, online]);

  return { data, error, loading, load };
}

function useTraffic(name: string) {
  const [data, setData] = useState<Traffic | null>(null);
  useEffect(() => {
    setData(null);
    api
      .get<Traffic>(`/api/servers/${encodeURIComponent(name)}/traffic`)
      .then(setData)
      .catch(() => setData(null));
  }, [name]);
  return data;
}

export function ServerDetail() {
  const { name = "" } = useParams<{ name: string }>();
  const { status } = useStatus();
  const { guardedNavigate } = useShell();

  if (!status) {
    return <Skeleton className="h-44 rounded-xl" />;
  }

  const server = status.servers.find((s) => s.name === name);
  if (!server) {
    return (
      <EmptyState
        title={`未找到服务器 ${name}`}
        hint="该服务器不存在或已被移除。"
        action={
          <Button
            type="button"
            variant="outline"
            onClick={() => guardedNavigate("/servers")}
          >
            返回服务器列表
          </Button>
        }
      />
    );
  }

  return <ServerDetailBody key={server.name} server={server} />;
}

function ServerDetailBody({ server }: { server: ServerView }) {
  const { status } = useStatus();
  const actions = useActions();
  const nav = useNavigate();
  const { guardedNavigate, setNewService, setActiveDraft } = useShell();
  const [params, setParams] = useSearchParams();

  const rawTab = params.get("tab");
  const normalizedTab: ServerTab =
    rawTab === "disk"
      ? "disk"
      : rawTab === "terminal" || rawTab === "tools"
        ? "terminal"
        : rawTab === "procs" || rawTab === "host" || rawTab === "exposure"
          ? "procs"
          : rawTab === "system" || rawTab === "updates"
            ? "system"
            : rawTab === "settings"
              ? "settings"
              : "overview";
  const tab: ServerTab = normalizedTab;

  const rawSub = params.get("sub");
  const overviewSub: "overview" | "metrics" | "network" =
    rawTab === "metrics" || rawSub === "metrics"
      ? "metrics"
      : rawTab === "network" || rawSub === "network"
        ? "network"
        : "overview";
  const procsSub: "units" | "exposure" =
    rawTab === "exposure" || rawSub === "exposure" ? "exposure" : "units";
  const [logsOpen, setLogsOpen] = useState(() => rawSub === "logs");

  const setTab = useCallback(
    (nextTab: ServerTab, sub?: string) => {
      const next = new URLSearchParams();
      if (nextTab !== "overview") next.set("tab", nextTab);
      if (sub) next.set("sub", sub);
      setParams(next, { replace: true });
    },
    [setParams],
  );

  const host = useHostInfo(server.name, server.online);
  const traffic = useTraffic(server.name);
  const { data: agentLogs } = usePoll<{ lines?: string[]; log?: string }>(
    logsOpen
      ? `/api/servers/${encodeURIComponent(server.name)}/agent-logs`
      : null,
    15000,
  );
  const pageOps = useMemo<Op<ServerView>[]>(
    () => [
      ...serverOps,
      {
        id: "agent-logs",
        label: "查看 Agent 日志",
        icon: FileTextIcon,
        group: "more",
        show: (s) => s.online,
        run: () => setLogsOpen(true),
      },
    ],
    [],
  );

  const [resetKey, setResetKey] = useState(0);
  const { draft, set, reset, dirty, mergeInto } = useDraft(
    server.settings as ServerSettingsDraft,
  );

  const changedGroups = useMemo(
    () =>
      (
        [
          ["网络与接入", ["network_mode", "public_ip", "lan_addrs"]],
          ["访问外网", ["via", "egress", "egress_strict", "git_proxy", "pull_proxy", "github_mirror"]],
          ["部署与镜像源", ["registry_mirrors", "mirrors_only", "build_env"]],
          ["流量与续费", ["traffic_quota_gb", "traffic_reset_day", "renew_at"]],
          ["Agent 内存", ["agent_memory"]],
          ["控制权限", ["host_terminal", "host_exec", "host_docker", "host_system"]],
        ] as [string, (keyof ServerSettingsDraft)[]][]
      )
        .filter(([, keys]) => dirty(keys))
        .map(([label]) => label),
    [dirty],
  );

  useEffect(() => {
    if (changedGroups.length === 0) {
      setActiveDraft(null);
      return;
    }
    setActiveDraft({
      scopeKey: `server:${server.name}`,
      objectLabel: `服务器 ${server.name}`,
      count: changedGroups.length,
      sections: changedGroups,
      showGoEdit: tab !== "settings",
      onGoEdit: () => setTab("settings"),
      onDiscard: () => {
        reset();
        setResetKey((v) => v + 1);
      },
      onPreview: () => {
        actions.plan({
          title: `修改服务器 ${server.name} 设置`,
          changes: [
            {
              op: "update_server",
              name: server.name,
              settings: mergeInto(server.settings as ServerSettingsDraft),
            },
          ],
          onApplied: () => {
            reset();
            setResetKey((v) => v + 1);
            setActiveDraft(null);
          },
        });
      },
      matchesNextPath: (p) =>
        p.split("?")[0] === `/servers/${encodeURIComponent(server.name)}`,
    });
  }, [
    changedGroups,
    server.name,
    server.settings,
    tab,
    setActiveDraft,
    setTab,
    reset,
    mergeInto,
    actions,
  ]);

  useEffect(() => () => setActiveDraft(null), [setActiveDraft]);

  useEffect(() => {
    document.title = `${server.name} · 服务器 · Wharf`;
  }, [server.name]);

  if (!status) return null;

  const info = host.data;
  const report = server.report;
  const services = status.services.filter((s) => s.spec.server === server.name);
  const gateways = status.gateways.filter((g) => g.spec.server === server.name);
  const description = server.online
    ? [
        info?.os ?? report?.os,
        report?.arch,
        info && `已运行 ${uptime(info.uptime_secs)}`,
      ]
        .filter(Boolean)
        .join(" · ")
    : server.last_seen
      ? `最后在线 ${ago(server.last_seen)}`
      : undefined;

  return (
    <Tabs
      value={tab}
      onValueChange={(v) => setTab(v as ServerTab)}
      className="gap-4"
    >
      <StickyHead>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-page font-semibold tracking-tight font-mono wrap-anywhere">
                  {server.name}
                </h1>
                <StatusBadge tone={serverTone(server)}>
                  {!server.joined ? "等待加入" : server.online ? "在线" : "离线"}
                </StatusBadge>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground">
                {description && <span>{description}</span>}
                {server.private_addr?.ip && (
                  <>
                    {description && <span aria-hidden>·</span>}
                    <span className="font-mono text-meta">{server.private_addr.ip}</span>
                  </>
                )}
                {report?.version && (
                  <>
                    <span aria-hidden>·</span>
                    <Tag>Agent {report.version}</Tag>
                  </>
                )}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => guardedNavigate(`/servers?view=cloud&server=${encodeURIComponent(server.name)}`)}
              >
                <CloudIcon className="size-3.5" />
                云服务器
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!server.online}
                onClick={() => setNewService({ server: server.name })}
              >
                <PlusIcon className="size-3.5" />
                部署服务
              </Button>
              <OpBar
                ops={pageOps}
                target={server}
                label={`${server.name} 的操作`}
              />
            </div>
          </div>

          <TabsList>
            {TABS.map((t) => (
              <TabsTrigger key={t.id} value={t.id}>
                <span>{t.label}</span>
                {t.id === "settings" && changedGroups.length > 0 && (
                  <span className="ml-1.5 size-1.5 rounded-full bg-primary" />
                )}
              </TabsTrigger>
            ))}
            <div id="detail-tab-tools" className="ml-auto flex items-center gap-2 pl-3 pb-1 shrink-0">
              {tab === "overview" && (
                <Segmented
                  value={overviewSub}
                  onChange={(v) => setTab("overview", v === "overview" ? undefined : v)}
                  options={[
                    ["overview", "概览"],
                    ["metrics", "监控"],
                    ["network", "网络"],
                  ]}
                />
              )}
              {tab === "procs" && (
                <Segmented
                  value={procsSub}
                  onChange={(v) => setTab("procs", v === "units" ? undefined : v)}
                  options={[
                    ["units", "宿主机程序"],
                    ["exposure", "监听端口与安全"],
                  ]}
                />
              )}
            </div>
          </TabsList>
      </StickyHead>

      <TabsContent value="overview" className="space-y-4">
        {overviewSub === "overview" && (
          <Overview
            server={server}
            status={status}
            info={info}
            traffic={traffic}
            loading={host.loading}
            onRefresh={() => void host.load()}
            onSettings={() => setTab("settings")}
            onDeploy={server.online ? () => setNewService({ server: server.name }) : undefined}
          />
        )}
        {overviewSub === "metrics" && (
          <div className="space-y-4">
            <MetricsPanel subject={server.name} kind="host" title="主机资源" />
            <ServiceUsage server={server.name} />
          </div>
        )}
        {overviewSub === "network" && (
          <ServerLinks server={server.name} />
        )}
      </TabsContent>

      <TabsContent value="disk" className="space-y-4">
        <ServerDisk server={server.name} online={server.online} />
        {server.online && info && <SystemDisk info={info} server={server} />}
      </TabsContent>

      <TabsContent value="terminal" className="space-y-4">
        {!server.settings.host_terminal ? (
          <Empty
            action={
              <Button
                onClick={() =>
                  nav(`/servers/${encodeURIComponent(server.name)}?tab=settings#access`)
                }
              >
                去开启宿主机终端
              </Button>
            }
          >
            宿主机终端未开启
          </Empty>
        ) : !server.online ? (
          <Empty>服务器离线</Empty>
        ) : !server.host_shell ? (
          <Empty
            action={
              <Button onClick={() => actions.upgradeAgent(server.name)}>
                升级 Agent
              </Button>
            }
          >
            当前 Agent 版本不支持宿主机终端
          </Empty>
        ) : (
          <HostSessions server={server.name} />
        )}
      </TabsContent>

      <Sheet open={logsOpen} onOpenChange={setLogsOpen}>
        <SheetContent className="w-full sm:max-w-2xl overflow-y-auto p-5">
          <SheetHeader className="p-0 pb-3">
            <SheetTitle>Agent 日志 · {server.name}</SheetTitle>
          </SheetHeader>
          {agentLogs ? (
            <CodeBlock wrap maxHeightClass="max-h-[calc(100vh-8rem)]">
              {agentLogs.log || agentLogs.lines?.join("\n") || "（暂无日志）"}
            </CodeBlock>
          ) : (
            <Skeleton className="h-40 rounded-xl" />
          )}
        </SheetContent>
      </Sheet>

      <TabsContent value="procs" className="space-y-4">
        {procsSub === "units" ? (
          <ServerHostUnits server={server.name} online={server.online} />
        ) : (
          <div className="space-y-4">
            <ServerExposure server={server.name} />
            {info && <SshLogins info={info} />}
          </div>
        )}
      </TabsContent>

      <TabsContent value="system">
        {!server.online ? (
          <Empty>服务器离线，读不到更新信息</Empty>
        ) : !info ? (
          <>
            <ErrorNote error={host.error} />
            {!host.error && <Skeleton className="h-40 rounded-xl" />}
          </>
        ) : (
          <SystemInfo
            info={info}
            server={server}
            onRefresh={() => void host.load()}
            loading={host.loading}
          />
        )}
      </TabsContent>

      <TabsContent value="settings" forceMount className={tab === "settings" ? undefined : "hidden"}>
        <SettingsForm
          server={server}
          active={tab === "settings"}
          canRemove={services.length + gateways.length === 0}
          draft={draft}
          set={set}
          dirty={dirty}
          resetKey={resetKey}
        />
      </TabsContent>
    </Tabs>
  );
}
