import {
  ArrowRightLeftIcon,
  ChevronDownIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  HammerIcon,
  HistoryIcon,
  MoreHorizontalIcon,
  PackageIcon,
  PencilIcon,
  PlayIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  ShieldIcon,
  SquareIcon,
  StethoscopeIcon,
  Trash2Icon,
  UploadIcon,
  WebhookIcon,
  WrenchIcon,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/api";
import { useActions } from "@/components/actions";
import { AddRoute } from "@/components/add-route";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { useDraft } from "@/components/kit";
import { isShare } from "@/components/share-list";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { StickyHead } from "@/components/StickyHead";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ServerTag } from "@/components/common";
import { editableServiceSpec } from "@/lib/draft";
import { orderUpgradeTags, upgradeTagLabel } from "@/lib/serviceUpdates";
import { openExternal } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { ServiceComposeExport, ServiceSpec, ServiceView } from "@/types";
import { DataTab } from "./data";
import { ServiceDomainsTab } from "./domains";
import { HistoryTab } from "./history";
import { ServiceLogsTab } from "./logs";
import { ServiceMetricsTab } from "./metrics";
import {
  QuickRenameGroupDialog,
  ServiceDeployHookDialog,
  ServiceRepairDialog,
} from "./operations";
import { ServiceOverviewTab } from "./overview";
import { ServiceSettingsTab } from "./settings";
import { TerminalTab } from "./terminal";

type SvcTab =
  | "overview"
  | "domains"
  | "logs"
  | "metrics"
  | "history"
  | "data"
  | "terminal"
  | "settings";

const TABS: { id: SvcTab; label: string }[] = [
  { id: "overview", label: "概览" },
  { id: "domains", label: "域名" },
  { id: "logs", label: "日志" },
  { id: "metrics", label: "监控" },
  { id: "history", label: "历史" },
  { id: "data", label: "数据" },
  { id: "terminal", label: "终端" },
  { id: "settings", label: "设置" },
];

export function ServiceDetail() {
  const { name = "" } = useParams<{ name: string }>();
  const { status } = useStatus();
  const { guardedNavigate } = useShell();

  if (!status) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-72 rounded-xl" />
      </div>
    );
  }

  const svc = status.services.find((s) => s.name === name);
  if (!svc) {
    return (
      <EmptyState
        title={`未找到服务 ${name}`}
        description="该服务不存在或已被移除。"
        action={
          <Button
            type="button"
            variant="outline"
            onClick={() => guardedNavigate("/services")}
          >
            返回服务列表
          </Button>
        }
      />
    );
  }

  return <ServiceDetailBody key={svc.name} svc={svc} />;
}

function ServiceDetailBody({ svc }: { svc: ServiceView }) {
  const [params, setParams] = useSearchParams();
  const { status } = useStatus();
  const actions = useActions();
  const { guardedNavigate, setNewService, setActiveDraft } = useShell();

  const rawTab = params.get("tab");
  const normalizedTab = rawTab === "access" ? "domains" : rawTab;
  const tab: SvcTab =
    normalizedTab && TABS.some((t) => t.id === normalizedTab)
      ? (normalizedTab as SvcTab)
      : "overview";

  const [addRouteOpen, setAddRouteOpen] = useState(false);
  const [quickEditOpen, setQuickEditOpen] = useState(false);
  const [deployHookOpen, setDeployHookOpen] = useState(false);
  const [repairOpen, setRepairOpen] = useState(false);
  const [resetKey, setResetKey] = useState(0);

  const editable = useMemo(() => editableServiceSpec(svc.spec), [svc.spec]);
  const { draft, set, reset, dirty, mergeInto } = useDraft(editable);

  const changedFields = useMemo(
    () =>
      (
        [
          ["基础信息", "display_name"],
          ["基础信息", "group"],
          ["基础信息", "hidden"],
          ["来源", "source"],
          ["端口", "ports"],
          ["局域网绑定", "lan"],
          ["外网出口", "use_egress"],
          ["目标容器", "container"],
          ["环境变量", "env"],
          ["自引用", "self_refs"],
          ["健康检查", "monitor"],
          ["配置文件", "files"],
          ["资源上限", "limits"],
          ["组件资源上限", "container_limits"],
          ["初始化命令", "init_cmd"],
          ["启动超时", "start_timeout_secs"],
          ["停机等待", "stop_grace_secs"],
          ["崩溃保护", "crash_guard"],
          ["自动更新", "auto_update"],
          ["有状态更新", "auto_update_allow_stateful"],
          ["更新前备份", "auto_update_backup"],
          ["定时重启", "restart_schedule"],
        ] as [string, keyof ServiceSpec][]
      )
        .filter(([, field]) => dirty([field]))
        .map(([label]) => label)
        .filter((v, i, arr) => arr.indexOf(v) === i),
    [dirty],
  );

  useEffect(() => {
    if (changedFields.length === 0) {
      setActiveDraft(null);
      return;
    }
    setActiveDraft({
      scopeKey: `service:${svc.name}`,
      objectLabel: `服务 ${svc.name}`,
      count: changedFields.length,
      sections: changedFields,
      showGoEdit: tab !== "settings",
      onGoEdit: () => setParams({ tab: "settings" }),
      onDiscard: () => {
        reset();
        setResetKey((k) => k + 1);
      },
      onPreview: () => {
        const spec = mergeInto(svc.spec);
        if ("build" in spec.source && "build" in svc.spec.source) {
          spec.source = {
            build: { ...spec.source.build, upload: svc.spec.source.build.upload },
          };
        }
        actions.plan({
          title: `修改 ${svc.name}`,
          changes: [{ op: "upsert_service", name: svc.name, spec }],
          onApplied: () => {
            reset();
            setResetKey((k) => k + 1);
            setActiveDraft(null);
          },
        });
      },
      matchesNextPath: (nextPath) =>
        nextPath.split("?")[0] === `/services/${encodeURIComponent(svc.name)}`,
    });
  }, [
    changedFields,
    svc.name,
    svc.spec,
    tab,
    setActiveDraft,
    setParams,
    reset,
    mergeInto,
    actions,
  ]);

  useEffect(() => () => setActiveDraft(null), [setActiveDraft]);

  useEffect(() => {
    document.title = `${svc.spec.display_name || svc.name} · 服务 · Wharf`;
  }, [svc.name, svc.spec.display_name]);

  const allRoutes = (status?.routes ?? []).filter(
    (r) => r.spec.service === svc.name,
  );
  const routes = allRoutes.filter((r) => !isShare(r));
  const shares = allRoutes.filter((r) => isShare(r));
  const primaryRoute = routes[0];
  const st = svc.status;

  const isGitBuild =
    "build" in svc.spec.source && Boolean(svc.spec.source.build.git);
  const isBuild = "build" in svc.spec.source;
  const upd = status?.updates?.services[svc.name];
  const canCheckUpdate =
    !upd?.newer &&
    ("image" in svc.spec.source || "compose" in svc.spec.source || isGitBuild);
  const isProtected = st?.recovery === "protected";
  const isolated = Boolean(
    (svc as unknown as { isolated?: boolean }).isolated,
  );

  const exportCompose = async () => {
    try {
      const res = await api.get<ServiceComposeExport>(
        `/api/services/${encodeURIComponent(svc.name)}/export-compose`,
      );
      const blob = new Blob([res.compose], { type: "text/yaml" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `${svc.name}-compose.yaml`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const setTab = (nextTab: SvcTab, section?: string) => {
    const next = new URLSearchParams();
    if (nextTab !== "overview") next.set("tab", nextTab);
    if (section) next.set("section", section);
    setParams(next, { replace: true });
  };

  const sourceLabel =
    "image" in svc.spec.source
      ? svc.spec.source.image
      : "compose" in svc.spec.source
        ? "Compose"
        : svc.spec.source.build.git
          ? `${svc.spec.source.build.git.repo.replace(/^https?:\/\//, "")}@${svc.spec.source.build.git.ref}`
          : "代码包";

  const tone =
    st?.actual === "running" && st.health !== "unhealthy"
      ? ("ok" as const)
      : st?.actual === "stopped"
        ? ("idle" as const)
        : st?.actual === "restarting" || st?.health === "unhealthy"
          ? ("bad" as const)
          : ("warn" as const);

  return (
    <div className="space-y-4">
      <AddRoute
        service={svc.name}
        open={addRouteOpen}
        onClose={() => setAddRouteOpen(false)}
      />
      <QuickRenameGroupDialog
        svc={svc}
        open={quickEditOpen}
        onClose={() => setQuickEditOpen(false)}
      />
      {deployHookOpen && (
        <ServiceDeployHookDialog
          svc={svc}
          open={deployHookOpen}
          onClose={() => setDeployHookOpen(false)}
        />
      )}
      {repairOpen && (
        <ServiceRepairDialog
          svc={svc}
          open={repairOpen}
          onClose={() => setRepairOpen(false)}
        />
      )}

      {(isProtected || isolated) && (
        <div className="rounded-xl border border-destructive/40 bg-destructive/10 p-3 flex flex-wrap items-center justify-between gap-2 text-body">
          <div className="flex items-center gap-2 text-destructive font-medium">
            <ShieldAlertIcon className="size-4 shrink-0" />
            <span>
              {isolated
                ? "该服务已处于断网隔离状态，入站和出站网络已切断。"
                : "检测到连续异常退出，已触发崩溃保护暂停自动拉起。"}
            </span>
          </div>
          <Button
            type="button"
            size="xs"
            variant="outline"
            onClick={() =>
              isolated
                ? actions.plan({
                    title: `解除 ${svc.name} 断网隔离`,
                    protection: { action: "unisolate", service: svc.name },
                  })
                : actions.plan({
                    title: `恢复崩溃保护停机的服务 ${svc.name}`,
                    serviceAction: {
                      action: "resume_protected",
                      service: svc.name,
                    },
                  })
            }
          >
            {isolated ? "解除隔离" : "恢复运行"}
          </Button>
        </div>
      )}

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as SvcTab)}
        className="gap-4"
      >
        <StickyHead>
          <div>
            <div className="sm:hidden">
              <BackLink label="服务" onClick={() => guardedNavigate("/services")} />
            </div>
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h1 className="text-page font-semibold tracking-tight wrap-anywhere">
                    {svc.spec.display_name || svc.name}
                  </h1>
                  <StatusBadge
                    tone={tone}
                    text={
                      st?.actual === "running"
                        ? "运行中"
                        : st?.actual === "stopped"
                          ? "已停止"
                          : st?.actual === "restarting"
                            ? "反复重启"
                            : st?.actual ?? "未知"
                    }
                  />
                  {(upd?.newer || Boolean(upd?.tags?.length)) && <Tag tone="info">新版本</Tag>}
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground">
                  {svc.spec.display_name && svc.spec.display_name !== svc.name && (
                    <>
                      <span className="font-mono text-meta wrap-anywhere">{svc.name}</span>
                      <span aria-hidden>·</span>
                    </>
                  )}
                  <Tag>
                    {"compose" in svc.spec.source
                      ? `Compose${(svc.containers?.length ?? 0) > 1 ? ` · ${svc.containers!.length} 个容器` : ""}`
                      : "build" in svc.spec.source || "git" in svc.spec.source
                        ? "代码构建"
                        : "单镜像"}
                  </Tag>
                  {!("compose" in svc.spec.source) && (
                    <span className="font-mono text-meta truncate max-w-80" title={sourceLabel}>
                      {sourceLabel}
                    </span>
                  )}
                  <span aria-hidden>·</span>
                  <span>在</span>
                  <ServerTag
                    name={svc.spec.server}
                    onClick={() => guardedNavigate(`/servers/${encodeURIComponent(svc.spec.server)}`)}
                  />
                  {svc.spec.group && (
                    <>
                      <span aria-hidden>·</span>
                      <span>服务组 {svc.spec.group}</span>
                    </>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {primaryRoute && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="gap-1.5"
                    onClick={() => openExternal(primaryRoute.url)}
                  >
                    <ExternalLinkIcon className="size-3.5" />
                    打开
                  </Button>
                )}
                {upd?.newer && (
                  <Button
                    type="button"
                    size="sm"
                    className="gap-1.5"
                    onClick={() =>
                      actions.plan({
                        title: `更新 ${svc.name}`,
                        changes: [{ op: "refresh_images", name: svc.name }],
                      })
                    }
                  >
                    <UploadIcon className="size-3.5" />
                    更新
                  </Button>
                )}
                {(() => {
                  const upgradeTags = orderUpgradeTags(upd?.tags);
                  if (!upgradeTags.length) return null;
                  if (upgradeTags.length === 1) {
                    const t = upgradeTags[0];
                    return (
                      <Button
                        type="button"
                        size="sm"
                        variant={upd?.newer ? "outline" : "default"}
                        className="gap-1.5"
                        onClick={() =>
                          actions.plan({
                            title: `${svc.name} 升级到 ${t.tag}`,
                            changes: [{ op: "retag_image", name: svc.name, image: t.image, tag: t.tag }],
                          })
                        }
                      >
                        <UploadIcon className="size-3.5" />
                        升级到 {t.tag}
                      </Button>
                    );
                  }
                  return (
                    <DropdownMenu modal={false}>
                      <DropdownMenuTrigger asChild>
                        <Button
                          type="button"
                          size="sm"
                          variant={upd?.newer ? "outline" : "default"}
                          className="gap-1.5"
                        >
                          <UploadIcon className="size-3.5" />
                          升级版本
                          <ChevronDownIcon className="size-3.5" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-72 text-body">
                        {upgradeTags.map((t) => (
                          <DropdownMenuItem
                            key={`${t.image}:${t.tag}`}
                            className="flex flex-col items-start gap-0.5 py-2"
                            onSelect={() =>
                              actions.plan({
                                title: `${svc.name} 升级到 ${t.tag}`,
                                changes: [{ op: "retag_image", name: svc.name, image: t.image, tag: t.tag }],
                              })
                            }
                          >
                            <span className="font-medium">升级到 {upgradeTagLabel(t)}</span>
                            <span className="w-full truncate font-mono text-meta text-muted-foreground">
                              {t.image}
                            </span>
                          </DropdownMenuItem>
                        ))}
                      </DropdownMenuContent>
                    </DropdownMenu>
                  );
                })()}
                {svc.spec.stopped ? (
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => actions.setStopped(svc, false)}
                  >
                    <PlayIcon className="size-3.5" />
                    启动
                  </Button>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => actions.restart(svc.name)}
                  >
                    <RefreshCwIcon className="size-3.5" />
                    重启
                  </Button>
                )}
                <DropdownMenu modal={false}>
                  <DropdownMenuTrigger asChild>
                    <Button
                      type="button"
                      size="icon-sm"
                      variant="outline"
                      aria-label="更多服务操作"
                    >
                      <MoreHorizontalIcon className="size-4" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-52 text-body">
                    {canCheckUpdate && (
                      <DropdownMenuItem
                        onSelect={() =>
                          actions.plan({
                            title: `检查 ${svc.name} 的更新`,
                            changes: [{ op: "refresh_images", name: svc.name }],
                          })
                        }
                      >
                        <RefreshCwIcon className="size-3.5 mr-1.5" />
                        检查更新
                      </DropdownMenuItem>
                    )}
                    {isBuild && !isGitBuild && (
                      <DropdownMenuItem
                        onSelect={() => setTab("settings", "svc-sec-source")}
                      >
                        <PackageIcon className="size-3.5 mr-1.5" />
                        更新代码包
                      </DropdownMenuItem>
                    )}
                    {isBuild && (
                      <DropdownMenuItem
                        onSelect={() => actions.rebuild(svc.name)}
                      >
                        <HammerIcon className="size-3.5 mr-1.5" />
                        重新构建
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuItem onSelect={() => void exportCompose()}>
                      <DownloadIcon className="size-3.5 mr-1.5" />
                      导出 Compose
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onSelect={() => setNewService({ copy: svc.name })}
                    >
                      <CopyIcon className="size-3.5 mr-1.5" />
                      复制服务
                    </DropdownMenuItem>
                    <DropdownMenuItem onSelect={() => setTab("history")}>
                      <HistoryIcon className="size-3.5 mr-1.5" />
                      服务事件与版本
                    </DropdownMenuItem>
                    {isGitBuild && (
                      <DropdownMenuItem onSelect={() => setDeployHookOpen(true)}>
                        <WebhookIcon className="size-3.5 mr-1.5" />
                        部署 Webhook
                      </DropdownMenuItem>
                    )}
                    <DropdownMenuItem onSelect={() => setRepairOpen(true)}>
                      <StethoscopeIcon className="size-3.5 mr-1.5" />
                      服务修复会话
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onSelect={() => actions.redeploy(svc)}
                    >
                      <WrenchIcon className="size-3.5 mr-1.5" />
                      按当前配置重新部署
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onSelect={() => actions.rollback(svc.name)}
                    >
                      <RotateCcwIcon className="size-3.5 mr-1.5" />
                      回滚上一版本
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem onSelect={() => setQuickEditOpen(true)}>
                      <PencilIcon className="size-3.5 mr-1.5" />
                      改名与分组
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onSelect={() => setTab("settings", "svc-sec-source")}
                    >
                      <UploadIcon className="size-3.5 mr-1.5" />
                      调整镜像与参数
                    </DropdownMenuItem>
                    <DropdownMenuItem onSelect={() => actions.move(svc)}>
                      <ArrowRightLeftIcon className="size-3.5 mr-1.5" />
                      迁移到其他服务器
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem
                      onSelect={() =>
                        actions.setStopped(svc, !svc.spec.stopped)
                      }
                    >
                      <SquareIcon className="size-3.5 mr-1.5" />
                      {svc.spec.stopped ? "启动服务" : "停止服务"}
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      className="text-warning focus:text-warning"
                      onSelect={() =>
                        actions.plan({
                          title: `断网隔离 ${svc.name}（紧急）`,
                          protection: {
                            action: isolated ? "unisolate" : "isolate",
                            service: svc.name,
                          },
                        })
                      }
                    >
                      <ShieldIcon className="size-3.5 mr-1.5" />
                      {isolated ? "解除断网隔离" : "断网隔离（紧急）"}
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      className="text-destructive focus:text-destructive"
                      onSelect={() => actions.remove(svc.name)}
                    >
                      <Trash2Icon className="size-3.5 mr-1.5" />
                      删除服务
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
            </div>
          </div>

          <TabsList>
              {TABS.map((t) => (
                <TabsTrigger key={t.id} value={t.id}>
                  <span>{t.label}</span>
                  {t.id === "settings" && changedFields.length > 0 && (
                    <span className="ml-1.5 size-1.5 rounded-full bg-primary" />
                  )}
                </TabsTrigger>
              ))}
              <div id="detail-tab-tools" className="ml-auto flex items-center gap-2 pl-3 pb-1 shrink-0" />
            </TabsList>
        </StickyHead>

        <TabsContent value="overview">
          <ServiceOverviewTab
            svc={svc}
            routes={routes}
            shares={shares}
            onTab={(t) => setTab(t as SvcTab)}
            onJumpSettings={(secId) => setTab("settings", secId)}
          />
        </TabsContent>

        <TabsContent value="domains">
          <ServiceDomainsTab
            service={svc.name}
            routes={routes}
            shares={shares}
            onAddRoute={() => setAddRouteOpen(true)}
            onOpenRoute={(hostname) =>
              guardedNavigate(`/domains/${encodeURIComponent(hostname)}`)
            }
          />
        </TabsContent>

        <TabsContent value="logs">
          <ServiceLogsTab svc={svc} />
        </TabsContent>

        <TabsContent value="metrics">
          <ServiceMetricsTab
            svc={svc}
            monitorDraft={draft.monitor}
            onChangeMonitor={(monitor) => set({ monitor })}
            onJumpSettings={(secId) => setTab("settings", secId)}
          />
        </TabsContent>

        <TabsContent value="history">
          <HistoryTab name={svc.name} />
        </TabsContent>

        <TabsContent value="data">
          <DataTab svc={svc} />
        </TabsContent>

        <TabsContent value="terminal">
          <TerminalTab svc={svc} />
        </TabsContent>

        <TabsContent value="settings" forceMount className={tab === "settings" ? undefined : "hidden"}>
          <ServiceSettingsTab
            svc={svc}
            active={tab === "settings"}
            draft={draft}
            setDraft={set}
            dirty={dirty}
            resetKey={resetKey}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
