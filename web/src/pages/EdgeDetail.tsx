import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import {
  CheckIcon,
  ExternalLinkIcon,
  MoreHorizontalIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SlidersHorizontalIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { Empty, Notice, ago } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { Panel, Row, Rows } from "@/components/kit";
import { LogStream } from "@/components/LogStream";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { StickyHead } from "@/components/StickyHead";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { normalizeHost, primaryEdgeUrl, sortEdgeDomains } from "@/lib/serviceDomains";
import { openExternal } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import { accountLabel } from "@/lib/accountLabel";
import { useStatus } from "@/status";
import type { AccountView, EdgeAppView, EdgeVersionView } from "@/types";

export function EdgeDetail() {
  const { name = "" } = useParams<{ name: string }>();
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const { data: synced, error, refresh } = usePoll<EdgeAppView>(
    `/api/edge/${encodeURIComponent(name)}?sync=1`,
    30000,
  );

  const edge = synced ?? status?.edge_apps?.find((e) => e.name === name);

  if (!status && !edge && !error) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-64 rounded-xl" />
      </div>
    );
  }

  if (!edge) {
    return (
      <EmptyState
        title={`未找到边缘应用 ${name}`}
        description="该边缘应用不存在或已取消纳管。"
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

  return <EdgeDetailBody key={edge.name} app={edge} onRefresh={refresh} />;
}

function EdgeDetailBody({
  app,
  onRefresh,
}: {
  app: EdgeAppView;
  onRefresh: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const actions = useActions();
  const { guardedNavigate } = useShell();
  const tab =
    params.get("tab") === "config" || params.get("tab") === "logs"
      ? params.get("tab")!
      : "overview";

  const { data: versions, refresh: refreshVersions } = usePoll<
    EdgeVersionView[]
  >(`/api/edge/${encodeURIComponent(app.name)}/versions`, 30000);

  const [addDomainOpen, setAddDomainOpen] = useState(false);
  const [newHostname, setNewHostname] = useState("");
  const [splitOpen, setSplitOpen] = useState(false);
  const [weights, setWeights] = useState<Record<string, string>>({});
  const [splitMsg, setSplitMsg] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    document.title = `${app.name} · 边缘应用 · Wharf`;
  }, [app.name]);

  const { data: accounts } = usePoll<AccountView[]>("/api/accounts", 60000);
  const live = app.live;
  const sortedDomains = sortEdgeDomains(app.spec.domains, app.spec.primary_domain);
  const openUrl = primaryEdgeUrl(app) ?? "";
  const setEdgePrimary = (host?: string) => {
    actions.plan({
      title: host ? `将 ${host} 设为 ${app.name} 的主域名` : `取消 ${app.name} 的主域名`,
      changes: [
        {
          op: "upsert_edge_app",
          name: app.name,
          spec: {
            ...app.spec,
            primary_domain: host,
          },
        },
      ],
    });
  };

  const redeploy = async () => {
    setBusy(true);
    try {
      const res = await api.post<{ run_id?: string }>(
        `/api/edge/${encodeURIComponent(app.name)}/redeploy`,
        {},
      );
      if (res.run_id) actions.watch(res.run_id, `重新部署 ${app.name}`);
      onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const acceptRemote = async () => {
    setBusy(true);
    try {
      await api.post(`/api/edge/${encodeURIComponent(app.name)}/accept`, {});
      toast.success("已接受远端状态");
      onRefresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const rollbackVersion = async (versionId?: string) => {
    setBusy(true);
    try {
      const res = await api.post<{ run_id?: string }>(
        `/api/edge/${encodeURIComponent(app.name)}/rollback`,
        { version: versionId },
      );
      if (res.run_id) actions.watch(res.run_id, `回滚 ${app.name}`);
      refreshVersions();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const submitSplit = async () => {
    const entries = Object.entries(weights)
      .map(([version, pct]) => ({
        version,
        percentage: Math.trunc(Number(pct) || 0),
      }))
      .filter((x) => x.percentage > 0);
    setBusy(true);
    try {
      const res = await api.post<{ run_id?: string }>(
        `/api/edge/${encodeURIComponent(app.name)}/split`,
        { versions: entries, message: splitMsg.trim() || undefined },
      );
      setSplitOpen(false);
      if (res.run_id) actions.watch(res.run_id, `灰度分流 ${app.name}`);
      refreshVersions();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const addDomain = () => {
    const host = newHostname.trim().toLowerCase();
    if (!host) return;
    setAddDomainOpen(false);
    setNewHostname("");
    actions.plan({
      title: `给 ${app.name} 加域名`,
      changes: [
        {
          op: "upsert_edge_app",
          name: app.name,
          spec: {
            ...app.spec,
            domains: [...(app.spec.domains ?? []), host],
          },
        },
      ],
    });
  };

  const tone = app.drift
    ? ("warn" as const)
    : live?.error
      ? ("bad" as const)
      : live?.exists
        ? ("ok" as const)
        : ("idle" as const);

  return (
    <Tabs
      value={tab}
      onValueChange={(v) => setParams({ tab: v }, { replace: true })}
      className="gap-4"
    >
      <StickyHead>
          <div className="sm:hidden">
            <BackLink
              label="服务"
              onClick={() => guardedNavigate("/services")}
            />
          </div>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-page font-semibold tracking-tight font-mono">
                  {app.name}
                </h1>
                <Tag>
                  {app.spec.kind === "worker"
                    ? "Cloudflare Worker"
                    : "Cloudflare Pages"}
                </Tag>
                <StatusBadge
                  tone={tone}
                  text={
                    app.drift
                      ? "存在远端差异"
                      : live?.error
                        ? "读取异常"
                        : live?.exists
                          ? "在线"
                          : "未同步"
                  }
                />
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground">
                <span>
                  账号 <span className="font-mono text-meta">{accountLabel(app.spec.account, accounts)}</span>
                </span>
                {live?.deployed_at && (
                  <>
                    <span aria-hidden>·</span>
                    <span>最近发布 {ago(live.deployed_at)}</span>
                  </>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onRefresh}
              >
                <RefreshCwIcon className="size-3.5" />
                同步状态
              </Button>
              {openUrl && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => openExternal(openUrl)}
                >
                  <ExternalLinkIcon className="size-3.5" />
                  打开
                </Button>
              )}
              <DropdownMenu modal={false}>
                <DropdownMenuTrigger asChild>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    aria-label="更多操作"
                  >
                    <MoreHorizontalIcon className="size-4" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem
                    disabled={!app.spec.source || busy}
                    onSelect={() => void redeploy()}
                  >
                    <RefreshCwIcon className="size-3.5 mr-1.5" />
                    重新部署
                  </DropdownMenuItem>
                  {app.spec.kind === "worker" && (
                    <DropdownMenuItem
                      disabled={!versions?.length}
                      onSelect={() => {
                        const map: Record<string, string> = {};
                        (versions ?? []).slice(0, 5).forEach((v) => {
                          if (v.percentage != null) {
                            map[v.id] = String(v.percentage);
                          }
                        });
                        setWeights(map);
                        setSplitOpen(true);
                      }}
                    >
                      <SlidersHorizontalIcon className="size-3.5 mr-1.5" />
                      灰度流量分配
                    </DropdownMenuItem>
                  )}
                  <DropdownMenuItem
                    disabled={!app.drift || busy}
                    onSelect={() => void acceptRemote()}
                  >
                    <CheckIcon className="size-3.5 mr-1.5" />
                    接受远端改动
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    className="text-destructive focus:text-destructive"
                    onSelect={() =>
                      actions.plan({
                        title: `取消纳管 ${app.name}`,
                        changes: [{ op: "remove_edge_app", name: app.name }],
                        then: "/services",
                      })
                    }
                  >
                    <Trash2Icon className="size-3.5 mr-1.5" />
                    取消纳管
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          </div>

          <TabsList>
            <TabsTrigger value="overview">概览与版本</TabsTrigger>
            <TabsTrigger value="config">域名与配置</TabsTrigger>
            <TabsTrigger value="logs">实时日志</TabsTrigger>
          </TabsList>
      </StickyHead>

      <TabsContent value="overview" className="space-y-4">
        {app.drift && (
          <Notice kind="warn">
            与厂商线上版本存在差异：{app.drift}
          </Notice>
        )}
        {live?.error && <Notice kind="bad">远端状态读取失败：{live.error}</Notice>}

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-body font-semibold">发布版本</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            {!versions ? (
              <div className="p-4">
                <Skeleton className="h-32 rounded-lg" />
              </div>
            ) : versions.length === 0 ? (
              <div className="p-4">
                <Empty>暂无版本记录</Empty>
              </div>
            ) : (
              <Rows limit={30}>
                {versions.map((v) => (
                  <Row key={v.id} className="flex-wrap">
                    <span className="font-mono text-xs">{v.id.slice(0, 10)}</span>
                    {v.active && <StatusBadge tone="ok" text="线上生效" />}
                    {v.percentage != null && v.percentage > 0 && (
                      <Tag>流量 {v.percentage}%</Tag>
                    )}
                    {v.branch && <Tag>{v.branch}</Tag>}
                    <span className="text-meta text-muted-foreground">
                      {ago(v.last_deployed_at ?? v.created_at)}
                    </span>
                    <span className="min-w-0 flex-1 truncate text-meta text-muted-foreground">
                      {v.message || v.source || ""}
                    </span>
                    {!v.active && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        disabled={busy}
                        onClick={() => void rollbackVersion(v.id)}
                      >
                        <RotateCcwIcon className="size-3" />
                        切换到此版本
                      </Button>
                    )}
                  </Row>
                ))}
              </Rows>
            )}
          </CardContent>
        </Card>
      </TabsContent>

      <TabsContent value="config" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-title font-semibold">自定义域名</h2>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setAddDomainOpen(true)}
          >
            绑定域名
          </Button>
        </div>
        <Panel>
          {sortedDomains.length === 0 ? (
            <div className="p-4">
              <Empty>未绑定自定义域名</Empty>
            </div>
          ) : (
            <Rows limit={30}>
              {sortedDomains.map((host) => {
                const isPrimary =
                  Boolean(app.spec.primary_domain) &&
                  normalizeHost(app.spec.primary_domain) === normalizeHost(host);
                return (
                  <Row key={host}>
                    <span className="inline-flex min-w-0 flex-1 items-center gap-1.5">
                      <span className="truncate font-mono text-body">{host}</span>
                      {isPrimary && <Tag tone="info">主域名</Tag>}
                    </span>
                    {sortedDomains.length > 1 && !isPrimary && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        className="text-muted-foreground"
                        onClick={() => setEdgePrimary(host)}
                      >
                        设为主域名
                      </Button>
                    )}
                    {isPrimary && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        className="text-muted-foreground"
                        onClick={() => setEdgePrimary(undefined)}
                      >
                        取消主域名
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() =>
                        actions.plan({
                          title: `移除域名 ${host}`,
                          changes: [
                            {
                              op: "upsert_edge_app",
                              name: app.name,
                              spec: {
                                ...app.spec,
                                domains: (app.spec.domains ?? []).filter(
                                  (d) => d !== host,
                                ),
                                primary_domain: isPrimary ? undefined : app.spec.primary_domain,
                              },
                            },
                          ],
                        })
                      }
                    >
                      解绑
                    </Button>
                  </Row>
                );
              })}
            </Rows>
          )}
        </Panel>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-body font-semibold">环境变量键</CardTitle>
          </CardHeader>
          <CardContent className="text-meta font-mono space-y-1">
            {Object.entries(app.spec.env ?? {}).length === 0 ? (
              <span className="text-muted-foreground">未配置环境变量</span>
            ) : (
              Object.entries(app.spec.env ?? {}).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 border-b py-1 last:border-0">
                  <span>{k}</span>
                  <span className="text-muted-foreground truncate">{v}</span>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </TabsContent>

      <TabsContent value="logs">
        {app.spec.kind === "worker" ? (
          <LogStream
            path={`/api/edge/${encodeURIComponent(app.name)}/logs/stream`}
          />
        ) : (
          <EmptyState title="Cloudflare Pages 暂不提供实时日志流" />
        )}
      </TabsContent>

      <Dialog open={addDomainOpen} onOpenChange={setAddDomainOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>给 {app.name} 绑定域名</DialogTitle>
          </DialogHeader>
          <Field label="域名" htmlFor="edge-add-host">
            <Input
              id="edge-add-host"
              className="font-mono"
              placeholder="app.example.com"
              value={newHostname}
              onChange={(e) => setNewHostname(e.target.value)}
            />
          </Field>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setAddDomainOpen(false)}
            >
              取消
            </Button>
            <Button
              type="button"
              disabled={!newHostname.trim()}
              onClick={addDomain}
            >
              预览改动
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={splitOpen} onOpenChange={setSplitOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>灰度流量分流 · {app.name}</DialogTitle>
          </DialogHeader>
          <div className="space-y-2 text-body">
            {(versions ?? []).slice(0, 6).map((v) => (
              <div key={v.id} className="flex items-center gap-3">
                <span className="font-mono text-xs w-28 truncate">{v.id}</span>
                <Input
                  type="number"
                  min={0}
                  max={100}
                  className="w-24 font-mono"
                  placeholder="0"
                  value={weights[v.id] ?? ""}
                  onChange={(e) =>
                    setWeights((prev) => ({
                      ...prev,
                      [v.id]: e.target.value,
                    }))
                  }
                />
                <span className="text-meta text-muted-foreground">%</span>
              </div>
            ))}
            <Field label="说明（可选）">
              <Input
                value={splitMsg}
                onChange={(e) => setSplitMsg(e.target.value)}
              />
            </Field>
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setSplitOpen(false)}
            >
              取消
            </Button>
            <Button type="button" disabled={busy} onClick={submitSplit}>
              应用分流
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Tabs>
  );
}
