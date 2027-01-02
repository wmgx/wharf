import { useState } from "react";
import { Link } from "react-router-dom";
import { PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { serviceTone } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { Tip } from "@/components/kit";
import { StatusBadge, StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { MetricsPanel } from "@/components/metrics";
import { diagnosisOf, LAYER, routeTone } from "@/components/health";
import { ResourceNote } from "./note";
import { ServiceActionsCard } from "./actions-card";
import { LimitsSuggestDialog } from "./limits-suggest";
import { hasBoundActions } from "@/lib/serviceActions";
import {
  buildServiceUpgradeItems,
  serviceCheckableImages,
  serviceOverviewUpdateText,
  updateIgnoreSummary,
  wholeServiceIgnoreScope,
} from "@/lib/serviceUpdates";
import { isPrimaryServiceRoute, overviewHealthRoute } from "@/lib/serviceDomains";
import { useStatus } from "@/status";
import type {
  PublicServiceBindingView,
  RouteView,
  ServiceView,
  UptimeView,
} from "@/types";

export function ServiceOverviewTab({
  svc,
  routes,
  shares,
  onTab,
  onJumpSettings,
}: {
  svc: ServiceView;
  routes: RouteView[];
  shares: RouteView[];
  onTab: (tab: string) => void;
  onJumpSettings: (secId: string) => void;
}) {
  const { status, refresh } = useStatus();
  const actions = useActions();
  const [probing, setProbing] = useState(false);
  const [container, setContainer] = useState("");
  const [bindPubOpen, setBindPubOpen] = useState(false);
  const [bindProvider, setBindProvider] = useState("");
  const [limitsOpen, setLimitsOpen] = useState(false);
  void shares;

  const { data: uptime } = usePoll<UptimeView>(
    `/api/uptime?kind=service&target=${encodeURIComponent(svc.name)}&range=7d`,
    60000,
  );
  const uptimeRow = uptime?.rows?.[0];
  const serverObj = status?.servers?.find((s) => s.name === svc.spec.server);

  const { data: pubBindings, refresh: refreshPub } = usePoll<
    PublicServiceBindingView[]
  >(
    `/api/public-services/bindings?service=${encodeURIComponent(svc.name)}`,
    30000,
  );
  const { data: pubServices } = usePoll<{ name: string; kind: string }[]>(
    bindPubOpen ? "/api/public-services" : null,
    60000,
  );

  const primaryRoute = overviewHealthRoute(
    routes,
    svc.spec.primary_domain,
    (host) => routeTone(diagnosisOf(status, host)).tone,
  );
  const otherBadCount = routes.filter(
    (r) => r !== primaryRoute && routeTone(diagnosisOf(status, r.spec.hostname)).tone === "bad",
  ).length;
  const diagnosis = primaryRoute && diagnosisOf(status, primaryRoute.spec.hostname);
  const runtime = serviceTone(svc);
  const routeStatus = routeTone(diagnosis);
  const update = status?.updates?.services[svc.name];
  const containers = svc.containers ?? [];
  const inspected = containers.find((c) => c.name === container);

  const runProbe = async () => {
    setProbing(true);
    try {
      const report = await api.get<{ summary?: string; checks?: { status: string }[] }>(
        `/api/doctor?service=${encodeURIComponent(svc.name)}`,
      );
      refresh();
      const bad = (report.checks ?? []).filter((c) => c.status === "bad").length;
      toast.success(bad > 0 ? `探测完成：发现 ${bad} 项异常` : "链路探测完成");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setProbing(false);
    }
  };

  const bindPublic = async () => {
    if (!bindProvider) return;
    try {
      const res = await api.post<{ plan?: { changes?: unknown[] } }>(
        `/api/public-services/${encodeURIComponent(bindProvider)}/bind`,
        { service: svc.name, dry_run: true },
      );
      setBindPubOpen(false);
      if (res.plan) {
        const real = await api.post<{
          plan?: { title?: string; changes: never[] };
        }>(`/api/public-services/${encodeURIComponent(bindProvider)}/bind`, {
          service: svc.name,
          dry_run: false,
        });
        if (real.plan?.changes) {
          actions.plan({
            title: `将 ${svc.name} 绑定到 ${bindProvider}`,
            changes: real.plan.changes,
            onApplied: refreshPub,
          });
        } else {
          refreshPub();
          toast.success(`已绑定 ${bindProvider}`);
        }
      }
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const portsEntries = Object.entries(svc.addresses ?? {});
  const lanEntries = Object.entries(svc.lan_addresses ?? {});

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-start">
      <div className="lg:col-span-2 min-w-0 space-y-4">
        <Card className="gap-0">
          <div className="flex items-start justify-between gap-3 px-5 pt-4">
            <div className="min-w-0">
              <h2 className="text-title font-semibold">健康</h2>
              <p className={`text-body mt-0.5 ${routeStatus.tone === "bad" || routeStatus.tone === "warn" ? "text-foreground" : "text-muted-foreground"}`}>
                {primaryRoute
                  ? routeStatus.detail || (routeStatus.tone === "ok" ? "从域名到容器每一层都通" : routeStatus.text)
                  : `${runtime.text} · 未绑定域名`}
              </p>
            </div>
            <Button type="button" variant="ghost" size="sm" className="text-muted-foreground shrink-0" disabled={probing} onClick={runProbe}>
              <RefreshCwIcon className={probing ? "size-3.5 animate-spin" : "size-3.5"} />
              重新检查
            </Button>
          </div>
          {diagnosis?.checks.length ? (
            <ol className="grid grid-cols-1 gap-x-2 gap-y-2.5 px-5 pt-4 sm:grid-cols-5">
              {diagnosis.checks.map((check, i) => (
                <li key={check.layer + i} className="min-w-0">
                  <Tip text={check.detail}>
                    <Link className="flex sm:block items-center gap-2 text-body hover:text-primary" to={"/domains/" + encodeURIComponent(diagnosis.hostname)}>
                      <span className="flex items-center gap-2 sm:mb-2">
                        <StatusDot tone={check.status === "skip" ? "idle" : check.status} className="size-2.5" />
                        {i < diagnosis.checks.length - 1 && <span className="hidden sm:block h-px flex-1 bg-border" />}
                      </span>
                      <span className="text-body">{LAYER[check.layer] ?? check.layer}</span>
                      <span className="ml-auto sm:ml-0 block truncate text-meta text-muted-foreground">
                        {check.status === "ok"
                          ? (check.subject || "正常")
                          : ({ warn: "提醒", bad: "异常", skip: "未检查" }[check.status])}
                      </span>
                    </Link>
                  </Tip>
                </li>
              ))}
            </ol>
          ) : (
            <ol className="grid grid-cols-1 gap-x-2 gap-y-2.5 px-5 pt-4 sm:grid-cols-5">
              {[
                { layer: "域名解析", tone: "idle" as const, text: primaryRoute ? "待检查" : "未绑定域名" },
                { layer: "HTTPS", tone: "idle" as const, text: "—" },
                { layer: "入口", tone: (primaryRoute?.gateway ? "ok" : "idle") as "ok" | "idle", text: primaryRoute?.gateway || "—" },
                {
                  layer: "入口到服务",
                  tone: (primaryRoute?.probe ? (primaryRoute.probe.ok ? "ok" : "bad") : "idle") as "ok" | "bad" | "idle",
                  text: primaryRoute?.probe ? (primaryRoute.probe.ok ? `${primaryRoute.probe.ms} ms` : primaryRoute.probe.detail || "失败") : "—",
                },
                { layer: "容器", tone: runtime.tone, text: runtime.text },
              ].map((step, i, arr) => (
                <li key={step.layer} className="flex items-center gap-2.5 sm:block min-w-0">
                  <div className="flex items-center gap-2 shrink-0 sm:mb-2">
                    <StatusDot tone={step.tone} className="size-2.5" />
                    {i < arr.length - 1 && <span className="hidden sm:block h-px flex-1 bg-border" />}
                  </div>
                  <div className="text-body">{step.layer}</div>
                  <div className="ml-auto sm:ml-0 truncate text-meta text-muted-foreground">{step.text}</div>
                </li>
              ))}
            </ol>
          )}
          {(primaryRoute || uptimeRow) ? (
            <div className="mt-4 border-t px-5 py-3 text-meta text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 tabular-nums">
              {primaryRoute && (
                <span>
                  探测 <span className="font-mono">{primaryRoute.spec.hostname}</span>
                  {primaryRoute.probe
                    ? primaryRoute.probe.ok
                      ? primaryRoute.probe.ms > 0
                        ? ` · ${primaryRoute.probe.ms} ms`
                        : ""
                      : ` · ${primaryRoute.probe.detail || "失败"}`
                    : ""}
                </span>
              )}
              {uptimeRow && <span>7 天可用率 {uptimeRow.uptime_pct.toFixed(2)}%</span>}
              {otherBadCount > 0 && (
                <button
                  type="button"
                  onClick={() => onTab("domains")}
                  className="text-destructive hover:underline cursor-pointer"
                >
                  另有 {otherBadCount} 个域名异常
                </button>
              )}
            </div>
          ) : (
            <div className="pb-4" />
          )}
        </Card>

        <Card className="gap-0">
          <div className="flex items-start justify-between gap-3 px-5 pt-4">
            <div>
              <h2 className="text-title font-semibold">资源</h2>
              <p className="text-body text-muted-foreground mt-0.5">最近 24 小时</p>
            </div>
            <Button type="button" variant="ghost" size="sm" className="text-muted-foreground" onClick={() => setLimitsOpen(true)}>
              按峰值调整上限
            </Button>
          </div>
          <div className="px-5 pt-3 pb-5">
            <MetricsPanel subject={svc.name} kind="svc" summary />
          </div>
        </Card>

        {containers.length > 1 && (
          <Card className="gap-0">
            <div className="flex items-center justify-between gap-2 px-5 pt-4 pb-3">
              <h2 className="text-title font-semibold">容器实例（{containers.length}）</h2>
            </div>
            <div className="px-5 pb-4">
              <DataTable
                fill={false}
                rows={containers}
                rowKey={(c) => c.name}
                onRowClick={(c) => setContainer(c.name)}
                cols={[
                  {
                    key: "service",
                    header: "组件 / 容器",
                    cell: (c) => (
                      <div>
                        <div className="font-medium">{c.service}</div>
                        <div className="text-meta font-mono text-muted-foreground">{c.name}</div>
                      </div>
                    ),
                  },
                  {
                    key: "state",
                    header: "状态",
                    cell: (c) => (
                      <StatusBadge
                        tone={c.state === "running" ? (c.health === "unhealthy" ? "bad" : "ok") : "idle"}
                        text={c.status || c.state}
                      />
                    ),
                  },
                  {
                    key: "image",
                    header: "镜像",
                    cell: (c) => (
                      <span className="font-mono text-meta text-muted-foreground break-all">{c.image}</span>
                    ),
                  },
                ]}
              />
            </div>
          </Card>
        )}

        {hasBoundActions(svc.spec) && svc.spec.actions?.set && (
          <ServiceActionsCard
            key={svc.name}
            runnable={!svc.spec.stopped && svc.status?.actual !== "missing"}
            name={svc.name}
            setName={svc.spec.actions.set}
          />
        )}
      </div>

      <div className="min-w-0 space-y-4">
        <Card className="gap-0">
          <div className="flex items-center justify-between px-5 pt-4 pb-2">
            <h2 className="text-title font-semibold">基本信息</h2>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground -mr-2"
              onClick={() => onTab("settings")}
            >
              修改
            </Button>
          </div>
          <dl className="px-5 pb-4 text-body divide-y [&>div]:flex [&>div]:items-start [&>div]:justify-between [&>div]:gap-4 [&>div]:py-2 [&_dt]:shrink-0 [&_dt]:text-muted-foreground [&_dd]:min-w-0 [&_dd]:text-right [&_dd]:wrap-anywhere">
            <div>
              <dt>访问地址</dt>
              <dd>
                {routes.length ? (
                  <span className="flex flex-col items-end gap-0.5">
                    {routes.slice(0, 3).map((route) => (
                      <span key={route.spec.hostname} className="inline-flex max-w-full items-center justify-end gap-1.5">
                        {routes.length > 1 && isPrimaryServiceRoute(route, svc.spec.primary_domain) && (
                          <Tag tone="info">主</Tag>
                        )}
                        <a
                          className="truncate max-w-48 text-body text-primary hover:underline"
                          href={route.url}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {route.spec.hostname}
                        </a>
                      </span>
                    ))}
                    {routes.length > 3 && (
                      <button
                        type="button"
                        onClick={() => onTab("domains")}
                        className="text-meta text-muted-foreground hover:text-foreground hover:underline cursor-pointer"
                      >
                        还有 {routes.length - 3} 个
                      </button>
                    )}
                  </span>
                ) : (
                  <span className="text-muted-foreground">只在内网</span>
                )}
              </dd>
            </div>
            {(portsEntries.length > 0 || lanEntries.length > 0) && (
              <div>
                <dt>内网地址</dt>
                <dd className="space-y-0.5 font-mono text-meta">
                  {portsEntries.map(([portName, addr]) => (
                    <button
                      key={portName}
                      type="button"
                      title="点击复制"
                      onClick={() => {
                        navigator.clipboard?.writeText(addr).then(() => toast.success(`已复制 ${addr}`));
                      }}
                      className="block ml-auto text-right hover:text-foreground transition-colors cursor-pointer"
                    >
                      {addr}
                      {svc.host_ports?.[portName] ? ` (:${svc.host_ports[portName]})` : ""}
                    </button>
                  ))}
                  {lanEntries.map(([portName, addrs]) => (
                    <div key={`lan-${portName}`} className="text-muted-foreground">
                      {addrs.join("、")}
                    </div>
                  ))}
                </dd>
              </div>
            )}
            {((svc.uses ?? []).length > 0 || (svc.used_by ?? []).length > 0) && (
              <div>
                <dt>依赖</dt>
                <dd className="flex flex-col items-end gap-0.5">
                  {(svc.uses ?? []).length > 0 && (
                    <span className="flex flex-wrap justify-end gap-x-2">
                      <span className="text-muted-foreground">用到</span>
                      {(svc.uses ?? []).map((u) => (
                        <Link key={u} to={`/services/${encodeURIComponent(u)}`} title={svc.spec.links?.[u] || undefined} className="hover:underline">
                          {u}
                        </Link>
                      ))}
                    </span>
                  )}
                  {(svc.used_by ?? []).length > 0 && (
                    <span className="flex flex-wrap justify-end gap-x-2">
                      <span className="text-muted-foreground">被用到</span>
                      {(svc.used_by ?? []).map((u) => (
                        <Link key={u} to={`/services/${encodeURIComponent(u)}`} className="hover:underline">
                          {u}
                        </Link>
                      ))}
                    </span>
                  )}
                </dd>
              </div>
            )}
            <div>
              <dt>端口</dt>
              <dd className="tabular-nums font-mono text-meta">
                {(svc.spec.ports ?? []).map((p) => `${p.host ?? p.container ?? p.name}${p.udp ? "/udp" : ""}`).join("、") || "无"}
              </dd>
            </div>
            <div>
              <dt>自动更新</dt>
              <dd>{svc.spec.auto_update ? "开" : "关"}</dd>
            </div>
            <div>
              <dt>出网</dt>
              <dd>
                {svc.spec.use_egress
                  ? serverObj?.settings?.via
                    ? `经 ${serverObj.settings.via}`
                    : "经服务器出口"
                  : "直连"}
              </dd>
            </div>
            <div>
              <dt>备份</dt>
              <dd>
                <Link className={svc.spec.backup?.to ? "hover:underline" : "text-warning hover:underline"} to="?tab=data&sub=backup">
                  {svc.spec.backup?.to || "没开"}
                </Link>
              </dd>
            </div>
            <div>
              <dt>版本检查</dt>
              <dd className="text-right wrap-anywhere">
                {(() => {
                  const allImgs = serviceCheckableImages(svc).map((e) => e.image);
                  const wholeIgnore = wholeServiceIgnoreScope(
                    svc.spec.update_ignore,
                    svc.spec.source,
                    allImgs,
                  );
                  const ignoreText = updateIgnoreSummary(
                    svc.spec.update_ignore,
                    svc.spec.source,
                    allImgs,
                  );
                  if (wholeIgnore === "all") {
                    return (
                      <Link
                        className="text-muted-foreground hover:underline"
                        to="?tab=settings&section=svc-sec-auto"
                      >
                        已忽略全部更新
                      </Link>
                    );
                  }
                  const statusText = !update
                    ? "未检查"
                    : update.error
                      ? "检查失败"
                      : serviceOverviewUpdateText(buildServiceUpgradeItems(svc, update));
                  return (
                    <>
                      {statusText}
                      {ignoreText && (
                        <>
                          {" · "}
                          <Link
                            className="text-muted-foreground hover:underline"
                            to="?tab=settings&section=svc-sec-auto"
                          >
                            {ignoreText}
                          </Link>
                        </>
                      )}
                    </>
                  );
                })()}
              </dd>
            </div>
          </dl>
        </Card>

        <Card className="gap-0">
          <div className="flex items-center justify-between px-5 pt-4 pb-2">
            <h2 className="text-title font-semibold">公共服务</h2>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground -mr-2"
              onClick={() => setBindPubOpen(true)}
            >
              <PlusIcon className="size-3.5" />
              接入
            </Button>
          </div>
          <div className="px-5 pb-4 space-y-1 text-body">
            {!pubBindings?.length ? (
              <div className="text-muted-foreground py-1">没有接入数据库、缓存这类公共服务</div>
            ) : (
              pubBindings.map((b) => (
                <Link
                  key={b.id}
                  to={`/public-services/${encodeURIComponent(b.provider)}`}
                  className="block -mx-2 px-2 py-1.5 rounded-md hover:bg-accent transition-colors"
                >
                  <div className="flex items-center gap-1.5">
                    <span className="font-medium">{b.provider}</span>
                    <Tag>{b.kind}</Tag>
                  </div>
                  {(b.resource || Boolean(b.env_keys?.length)) && (
                    <div className="text-meta text-muted-foreground truncate">
                      {b.resource && <span className="font-mono">{b.resource}</span>}
                      {b.resource && b.env_keys?.length ? " · " : ""}
                      {b.env_keys?.length ? (
                        <>
                          注入 <span className="font-mono">{b.env_keys.slice(0, 3).join("、")}</span>
                        </>
                      ) : null}
                    </div>
                  )}
                </Link>
              ))
            )}
          </div>
        </Card>

        <Card className="gap-0">
          <ResourceNote
            title="备忘"
            path={`/api/services/${encodeURIComponent(svc.name)}/note`}
            value={svc.note}
          />
        </Card>
      </div>

      <Dialog
        open={Boolean(inspected)}
        onOpenChange={(o) => !o && setContainer("")}
      >
        {inspected && (
          <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>容器详情 · {inspected.name}</DialogTitle>
            </DialogHeader>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-body [&>dt]:text-muted-foreground">
              <dt>组件</dt>
              <dd className="font-mono">{inspected.service}</dd>
              <dt>状态</dt>
              <dd>{inspected.status || inspected.state}</dd>
              <dt>健康检查</dt>
              <dd>{inspected.health || "未配置"}</dd>
              <dt>镜像</dt>
              <dd className="font-mono break-all text-xs">{inspected.image}</dd>
              <dt>挂载</dt>
              <dd className="font-mono text-xs">
                {svc.data?.length
                  ? svc.data.map((m, i) => (
                      <div key={i}>
                        {m.source || "匿名卷"} → {m.target}
                      </div>
                    ))
                  : "无"}
              </dd>
            </dl>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setContainer("");
                  onJumpSettings("svc-sec-env");
                }}
              >
                环境变量
              </Button>
              <Button
                type="button"
                onClick={() => {
                  setContainer("");
                  onTab("logs");
                }}
              >
                查看日志
              </Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>

      <Dialog open={bindPubOpen} onOpenChange={setBindPubOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>将 {svc.name} 绑定公共服务</DialogTitle>
          </DialogHeader>
          <AppSelect
            ariaLabel="选择公共服务"
            placeholder="请选择公共服务提供方"
            value={bindProvider}
            onValueChange={setBindProvider}
            options={(pubServices ?? []).map((p) => ({
              value: p.name,
              label: `${p.name} (${p.kind})`,
            }))}
          />
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setBindPubOpen(false)}
            >
              取消
            </Button>
            <Button
              type="button"
              disabled={!bindProvider}
              onClick={bindPublic}
            >
              预览绑定改动
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <LimitsSuggestDialog
        svc={svc}
        open={limitsOpen}
        onClose={() => setLimitsOpen(false)}
        onJumpSettings={onJumpSettings}
      />
    </div>
  );
}
