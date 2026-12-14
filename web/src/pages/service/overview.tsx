import { useState } from "react";
import { Link } from "react-router-dom";
import { RefreshCwIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Empty, ServerTag, ago, serviceTone } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { Row, Rows, Tip } from "@/components/kit";
import { StatusBadge, StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
import { statusLayers } from "./status-text";
import { useStatus } from "@/status";
import type {
  PublicServiceBindingView,
  RouteView,
  ServiceView,
  Timeline,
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
  const { status } = useStatus();
  const actions = useActions();
  const [probing, setProbing] = useState(false);
  const [container, setContainer] = useState("");
  const [bindPubOpen, setBindPubOpen] = useState(false);
  const [bindProvider, setBindProvider] = useState("");

  const { data: timeline } = usePoll<Timeline>(
    `/api/services/${encodeURIComponent(svc.name)}/timeline?limit=8`,
    15000,
  );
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

  const primaryRoute = routes.find((r) => routeTone(diagnosisOf(status, r.spec.hostname)).tone === "bad")
    ?? routes.find((r) => routeTone(diagnosisOf(status, r.spec.hostname)).tone === "warn")
    ?? routes[0];
  const diagnosis = primaryRoute && diagnosisOf(status, primaryRoute.spec.hostname);
  const runtime = serviceTone(svc);
  const routeStatus = routeTone(diagnosis);
  const update = status?.updates?.services[svc.name];
  const st = svc.status;
  const containers = svc.containers ?? [];
  const inspected = containers.find((c) => c.name === container);

  const runProbe = async () => {
    setProbing(true);
    try {
      await api.post(`/api/services/${encodeURIComponent(svc.name)}/probe`, {});
      toast.success("探测请求已触发");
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
        <Card className="gap-3 py-4">
          <div className="flex items-center justify-between gap-2 px-4">
            <h2 className="font-semibold text-title">健康</h2>
            <Button type="button" variant="outline" size="xs" disabled={probing} onClick={runProbe}>
              <RefreshCwIcon className={probing ? "size-3 animate-spin" : "size-3"} />
              立即探测
            </Button>
          </div>
          <div className="px-4 flex flex-wrap items-center gap-2 text-body">
            <StatusBadge tone={runtime.tone} text={runtime.text} />
            {primaryRoute ? (
              <Link className="group flex min-w-0 items-center gap-2" to={"/domains/" + encodeURIComponent(primaryRoute.spec.hostname)}>
                <span className="truncate font-mono text-meta group-hover:underline">{primaryRoute.spec.hostname}</span>
                <StatusBadge tone={routeStatus.tone} text={routeStatus.text} />
              </Link>
            ) : <span className="text-muted-foreground">未绑定域名</span>}
            {primaryRoute?.probe && (
              <span className={primaryRoute.probe.ok ? "text-meta text-muted-foreground" : "text-meta text-destructive wrap-anywhere"}>
                {primaryRoute.probe.ok ? "探测 " + primaryRoute.probe.ms + " ms" : primaryRoute.probe.detail || "探测失败"}
              </span>
            )}
          </div>
          {!!diagnosis?.checks.length && (
            <ol className="grid grid-cols-1 gap-2 px-4 sm:grid-cols-5">
              {diagnosis.checks.map((check, i) => (
                <li key={check.layer + i} className="min-w-0">
                  <Tip text={check.detail}>
                    <Link className="flex sm:block items-center gap-2 text-body hover:text-primary" to={"/domains/" + encodeURIComponent(diagnosis.hostname)}>
                      <span className="flex items-center gap-2 sm:mb-1.5">
                        <StatusDot tone={check.status === "skip" ? "idle" : check.status} />
                        {i < diagnosis.checks.length - 1 && <span className="hidden sm:block h-px flex-1 bg-border" />}
                      </span>
                      {LAYER[check.layer] ?? check.layer}
                      <span className="ml-auto block truncate text-meta text-muted-foreground">
                        {{ ok: "正常", warn: "提醒", bad: "异常", skip: "未检查" }[check.status]}
                      </span>
                    </Link>
                  </Tip>
                </li>
              ))}
            </ol>
          )}
          {routeStatus.detail && <p className="px-4 text-meta wrap-anywhere">{routeStatus.detail}</p>}
          {st && (
            <details className="border-t px-4 pt-3 text-meta text-muted-foreground">
              <summary className="cursor-pointer">运行详情</summary>
              <div className="mt-2 grid gap-1 sm:grid-cols-2 wrap-anywhere">
                {statusLayers(st).map((line, i) => <div key={i}>{line}</div>)}
              </div>
            </details>
          )}
        </Card>

        <section className="space-y-2">
          <div className="flex items-center gap-2">
            <h2 className="text-title font-semibold">资源</h2>
            <span className="text-meta text-muted-foreground">最近 24 小时</span>
            <Button type="button" variant="ghost" size="xs" className="ml-auto" onClick={() => onTab("metrics")}>查看监控</Button>
          </div>
          <MetricsPanel subject={svc.name} kind="svc" summary />
        </section>

        <Card className="gap-3 py-4">
          <CardHeader className="px-4 flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-body font-semibold">
              容器实例 ({containers.length})
            </CardTitle>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => onJumpSettings("svc-sec-limits")}
            >
              调整资源上限
            </Button>
          </CardHeader>
          <CardContent className="p-0">
            {containers.length === 0 ? (
              <div className="p-4">
                <Empty>当前没有发现容器实例</Empty>
              </div>
            ) : (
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
                        <div className="text-meta font-mono text-muted-foreground">
                          {c.name}
                        </div>
                      </div>
                    ),
                  },
                  {
                    key: "state",
                    header: "状态",
                    cell: (c) => (
                      <StatusBadge
                        tone={
                          c.state === "running"
                            ? c.health === "unhealthy"
                              ? "bad"
                              : "ok"
                            : "idle"
                        }
                        text={c.status || c.state}
                      />
                    ),
                  },
                  {
                    key: "image",
                    header: "镜像",
                    cell: (c) => (
                      <span className="font-mono text-meta text-muted-foreground break-all">
                        {c.image}
                      </span>
                    ),
                  },
                ]}
              />
            )}
          </CardContent>
        </Card>

        <Card className="gap-3 py-4">
          <CardHeader className="px-4 flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-body font-semibold">
              依赖与公共服务
            </CardTitle>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => setBindPubOpen(true)}
            >
              绑定公共服务
            </Button>
          </CardHeader>
          <CardContent className="space-y-3 px-4 text-body">
            <div className="flex flex-wrap gap-2 text-meta">
              <span className="text-muted-foreground">启动依赖：</span>
              {(svc.uses ?? []).length ? (
                (svc.uses ?? []).map((u) => (
                  <Link
                    key={u}
                    to={`/services/${encodeURIComponent(u)}`}
                    className="rounded border px-1.5 py-0.5 font-mono text-primary hover:bg-muted"
                  >
                    {u}
                  </Link>
                ))
              ) : (
                <span className="text-muted-foreground">无</span>
              )}
              {(svc.used_by ?? []).length > 0 && (
                <>
                  <span className="ml-2 text-muted-foreground">被依赖于：</span>
                  {(svc.used_by ?? []).map((u) => (
                    <Link
                      key={u}
                      to={`/services/${encodeURIComponent(u)}`}
                      className="rounded border px-1.5 py-0.5 font-mono text-primary hover:bg-muted"
                    >
                      {u}
                    </Link>
                  ))}
                </>
              )}
            </div>

            {pubBindings && pubBindings.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-meta text-muted-foreground">已绑定的公共服务</div>
                <Rows limit={10}>
                  {pubBindings.map((b) => (
                    <Row key={b.id}>
                      <Link
                        to={`/public-services/${encodeURIComponent(b.provider)}`}
                        className="font-medium text-primary hover:underline"
                      >
                        {b.provider}
                      </Link>
                      <Tag>{b.kind}</Tag>
                      {b.resource && (
                        <span className="font-mono text-meta text-muted-foreground">
                          {b.resource}
                        </span>
                      )}
                    </Row>
                  ))}
                </Rows>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="min-w-0 space-y-4">
        <Card className="gap-3 py-4">
          <h2 className="px-4 text-body font-semibold">基本信息</h2>
          <dl className="px-4 divide-y text-body [&>div]:flex [&>div]:items-center [&>div]:justify-between [&>div]:gap-2 [&>div]:py-2 [&>div:last-child]:pb-0 [&_dt]:shrink-0 [&_dt]:text-muted-foreground [&_dd]:text-right [&_dd]:wrap-anywhere">
            <div>
              <dt>服务器</dt>
              <dd className="flex flex-wrap items-center justify-end gap-2">
                <Link to={`/servers/${encodeURIComponent(svc.spec.server)}`}><ServerTag name={svc.spec.server} /></Link>
                <Link className="text-meta text-muted-foreground hover:underline" to={`/servers/${encodeURIComponent(svc.spec.server)}?tab=metrics`}>同机用量</Link>
              </dd>
            </div>
            <div>
              <dt>备份目标</dt>
              <dd><Link className="hover:underline" to="?tab=data&sub=backup">{svc.spec.backup?.to || "未配置"}</Link></dd>
            </div>
            <div>
              <dt>版本检查</dt>
              <dd>{!update ? "未检查" : update.error ? "检查失败" : update.newer || update.tags?.length ? "有新版本" : "已是最新"}</dd>
            </div>
          </dl>
        </Card>

        <Card className="gap-3 py-4">
          <CardHeader className="px-4 flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-body font-semibold">
              访问地址
            </CardTitle>
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => onTab("domains")}
            >
              域名与分享 ({routes.length + shares.length})
            </Button>
          </CardHeader>
          <CardContent className="space-y-2 px-4 text-body">
            {routes.slice(0, 3).map((route) => (
              <Link key={route.spec.hostname} className="block truncate font-mono text-meta text-primary hover:underline" to={"/domains/" + encodeURIComponent(route.spec.hostname)}>
                {route.spec.hostname}
              </Link>
            ))}
            {portsEntries.length === 0 ? (
              <p className="text-meta text-muted-foreground">
                未开放端口
              </p>
            ) : (
              <div className="space-y-1.5">
                {portsEntries.map(([portName, addr]) => (
                  <div
                    key={portName}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-1.5 text-meta"
                  >
                    <span className="font-medium">{portName}</span>
                    <span className="font-mono wrap-anywhere text-muted-foreground">
                      {addr}
                      {svc.host_ports?.[portName]
                        ? ` (宿主机 :${svc.host_ports[portName]})`
                        : ""}
                    </span>
                  </div>
                ))}
                {lanEntries.map(([portName, addrs]) => (
                  <div
                    key={`lan-${portName}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-1.5 text-meta"
                  >
                    <span>局域网 · {portName}</span>
                    <span className="font-mono wrap-anywhere text-muted-foreground">
                      {addrs.join("、")}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="gap-3 py-4">
          <CardHeader className="px-4">
            <CardTitle className="text-body font-semibold">服务备忘</CardTitle>
          </CardHeader>
          <CardContent className="px-4">
            <ResourceNote
              path={`/api/services/${encodeURIComponent(svc.name)}/note`}
              value={svc.note}
            />
          </CardContent>
        </Card>

        {svc.risks && svc.risks.length > 0 && (
          <Card className="border-warning/40 bg-warning/5">
            <CardHeader className="px-4">
              <CardTitle className="text-body font-semibold flex items-center gap-1.5 text-warning">
                <ShieldCheckIcon className="size-4" />
                安全与配置提醒
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1 text-meta">
              {svc.risks.map((r, i) => (
                <div key={i}>• {r}</div>
              ))}
            </CardContent>
          </Card>
        )}

        <Card className="gap-3 py-4">
          <CardHeader className="px-4 flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-body font-semibold">近期动态</CardTitle>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => onTab("history")}
            >
              全部历史
            </Button>
          </CardHeader>
          <CardContent className="space-y-2 px-4 text-meta">
            {!timeline?.items?.length ? (
              <p className="text-muted-foreground">暂无近期事件</p>
            ) : (
              timeline.items.slice(0, 4).map((item, i) => (
                <div
                  key={`${item.at}-${i}`}
                  className="flex items-start justify-between gap-2 border-b pb-2 last:border-0 last:pb-0"
                >
                  <div className="min-w-0">
                    <div className="text-body font-medium truncate">
                      {item.title}
                    </div>
                    {item.detail && (
                      <div className="text-muted-foreground truncate">
                        {item.detail}
                      </div>
                    )}
                  </div>
                  <span className="shrink-0 text-muted-foreground">
                    {ago(new Date(item.at).toISOString())}
                  </span>
                </div>
              ))
            )}
          </CardContent>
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
    </div>
  );
}
