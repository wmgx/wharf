import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { DataTable } from "@/components/DataTable";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { Panel, Row, Rows } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { StickyHead } from "@/components/StickyHead";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type {
  Change,
  PublicServiceUsageReport,
  PublicServiceView,
} from "@/types";

export function PublicServiceDetailPage() {
  const { name = "" } = useParams<{ name: string }>();
  const { guardedNavigate } = useShell();
  const {
    data: pub,
    error,
    refresh,
  } = usePoll<PublicServiceView>(
    `/api/public-services/${encodeURIComponent(name)}`,
    30000,
  );

  if (!pub && !error) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-64 rounded-xl" />
      </div>
    );
  }

  if (!pub || error) {
    return (
      <EmptyState
        title={`未找到公共服务 ${name}`}
        description="该公共服务提供方不存在或已被移除。"
        action={
          <Button
            type="button"
            variant="outline"
            onClick={() => guardedNavigate("/services?view=public")}
          >
            返回公共服务列表
          </Button>
        }
      />
    );
  }

  return <PublicServiceDetailBody key={pub.name} pub={pub} onRefresh={refresh} />;
}

function PublicServiceDetailBody({
  pub,
  onRefresh,
}: {
  pub: PublicServiceView;
  onRefresh: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const { status } = useStatus();
  const actions = useActions();
  const { guardedNavigate } = useShell();

  const tab =
    params.get("tab") === "usage" || params.get("tab") === "config"
      ? params.get("tab")!
      : "bindings";

  const {
    data: usage,
    error: usageErr,
    refresh: refreshUsage,
  } = usePoll<PublicServiceUsageReport>(
    tab === "usage"
      ? `/api/public-services/${encodeURIComponent(pub.name)}/usage`
      : null,
    60000,
  );

  const [bindOpen, setBindOpen] = useState(false);
  const [bindSvc, setBindSvc] = useState("");
  const [bindPrefix, setBindPrefix] = useState("");
  const [bindOverwrite, setBindOverwrite] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    document.title = `${pub.name} · 公共服务 · Wharf`;
  }, [pub.name]);

  const boundNames = new Set(pub.bindings.map((b) => b.service));
  const candidateServices = (status?.services ?? []).filter(
    (s) => !boundNames.has(s.name),
  );

  const submitBind = async () => {
    if (!bindSvc) return;
    setBusy(true);
    try {
      const res = await api.post<{
        plan?: { changes?: Change[] } | null;
        warnings?: string[];
      }>(`/api/public-services/${encodeURIComponent(pub.name)}/bind`, {
        service: bindSvc,
        env_prefix: bindPrefix.trim() || undefined,
        overwrite_env: bindOverwrite,
        dry_run: false,
      });
      setBindOpen(false);
      setBindSvc("");
      setBindPrefix("");
      if (res.plan?.changes?.length) {
        actions.plan({
          title: `将 ${bindSvc} 绑定到 ${pub.name}`,
          changes: res.plan.changes,
          onApplied: onRefresh,
        });
      } else {
        onRefresh();
        toast.success(`已绑定 ${bindSvc}`);
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const unbindService = async (serviceName: string) => {
    setBusy(true);
    try {
      const plan = await api.post<{ changes?: Change[] }>(
        `/api/public-services/${encodeURIComponent(pub.name)}/unbind`,
        { service: serviceName },
      );
      if (plan.changes?.length) {
        actions.plan({
          title: `解除 ${serviceName} 与 ${pub.name} 的绑定`,
          changes: plan.changes,
          onApplied: onRefresh,
        });
      } else {
        onRefresh();
        toast.success(`已解绑 ${serviceName}`);
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const removeProvider = async () => {
    setBusy(true);
    try {
      await api.del(`/api/public-services/${encodeURIComponent(pub.name)}`);
      toast.success(`已删除公共服务 ${pub.name}`);
      guardedNavigate("/services?view=public");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const configEntries = Object.entries(pub.config ?? {});

  return (
    <Tabs
      value={tab}
      onValueChange={(v) => setParams({ tab: v }, { replace: true })}
      className="gap-4"
    >
      <StickyHead>
        <div className="space-y-3">
          <div className="sm:hidden">
            <BackLink
              label="公共服务"
              onClick={() => guardedNavigate("/services?view=public")}
            />
          </div>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-page font-semibold tracking-tight font-mono">
                  {pub.name}
                </h1>
                <Tag>{pub.kind}</Tag>
              </div>
              <p className="mt-1 text-meta text-muted-foreground">
                已绑定 {pub.bindings.length} 个消费服务
                {pub.note ? ` · ${pub.note}` : ""}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onRefresh}
              >
                <RefreshCwIcon className="size-3.5" />
                刷新
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => setBindOpen(true)}
              >
                绑定消费服务
              </Button>
            </div>
          </div>

          <TabsList>
            <TabsTrigger value="bindings">
              已绑定服务 ({pub.bindings.length})
            </TabsTrigger>
            <TabsTrigger value="usage">资源用量</TabsTrigger>
            <TabsTrigger value="config">提供方参数</TabsTrigger>
          </TabsList>
        </div>
      </StickyHead>

      <TabsContent value="bindings" className="space-y-3">
        {pub.bindings.length === 0 ? (
          <EmptyState
            title="尚无消费服务绑定"
            description="绑定后会自动为目标服务分配隔离账号或资源，并注入脱敏引用环境变量。"
            action={
              <Button type="button" size="sm" onClick={() => setBindOpen(true)}>
                立即绑定服务
              </Button>
            }
          />
        ) : (
          <Panel>
            <DataTable
              rows={pub.bindings}
              rowKey={(b) => b.id}
              cols={[
                {
                  key: "service",
                  header: "消费服务",
                  cell: (b) => (
                    <Link
                      to={`/services/${encodeURIComponent(b.service)}`}
                      className="font-mono font-medium text-primary hover:underline"
                    >
                      {b.service}
                    </Link>
                  ),
                },
                {
                  key: "resource",
                  header: "分配资源",
                  cell: (b) => (
                    <span className="font-mono text-meta">
                      {b.resource || "—"}
                    </span>
                  ),
                },
                {
                  key: "mode",
                  header: "凭据模式",
                  cell: (b) => <Tag>{b.credential_mode}</Tag>,
                },
                {
                  key: "envs",
                  header: "注入环境变量",
                  cell: (b) => (
                    <span className="font-mono text-meta text-muted-foreground">
                      {(b.env_keys ?? []).join(", ") || "—"}
                    </span>
                  ),
                },
                {
                  key: "op",
                  header: "",
                  right: true,
                  cell: (b) => (
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={busy}
                      onClick={() => void unbindService(b.service)}
                    >
                      解绑
                    </Button>
                  ),
                },
              ]}
            />
          </Panel>
        )}
      </TabsContent>

      <TabsContent value="usage" className="space-y-3">
        <div className="flex justify-end">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={refreshUsage}
          >
            <RefreshCwIcon className="size-3.5" />
            采集最新用量
          </Button>
        </div>
        {usageErr ? (
          <EmptyState title="采集用量失败" description={String(usageErr)} />
        ) : !usage ? (
          <Skeleton className="h-40 rounded-xl" />
        ) : usage.items.length === 0 ? (
          <EmptyState title="暂无用量采集数据" />
        ) : (
          <Panel>
            <DataTable
              rows={usage.items}
              rowKey={(item) => `${item.provider}:${item.service}`}
              cols={[
                {
                  key: "service",
                  header: "消费服务",
                  cell: (item) => (
                    <span className="font-mono font-medium">{item.service}</span>
                  ),
                },
                {
                  key: "resource",
                  header: "资源标识",
                  cell: (item) => (
                    <span className="font-mono text-meta">
                      {item.resource || "—"}
                    </span>
                  ),
                },
                {
                  key: "metrics",
                  header: "统计数据",
                  cell: (item) =>
                    item.error ? (
                      <StatusBadge tone="bad" text={item.error} />
                    ) : (
                      <div className="flex flex-wrap gap-3 font-mono text-meta">
                        {item.bytes != null && <span>{bytes(item.bytes)}</span>}
                        {item.objects != null && (
                          <span>{item.objects} 对象/键</span>
                        )}
                        {item.connections != null && (
                          <span>{item.connections} 连接</span>
                        )}
                        {item.requests != null && (
                          <span>{item.requests} 请求</span>
                        )}
                        {item.spend_usd != null && (
                          <span>${item.spend_usd.toFixed(4)}</span>
                        )}
                        {item.note && (
                          <span className="text-muted-foreground">
                            {item.note}
                          </span>
                        )}
                      </div>
                    ),
                },
              ]}
            />
          </Panel>
        )}
      </TabsContent>

      <TabsContent value="config" className="space-y-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-body font-semibold">提供方配置参数</CardTitle>
          </CardHeader>
          <CardContent>
            {configEntries.length === 0 ? (
              <p className="text-meta text-muted-foreground">无附加参数</p>
            ) : (
              <Rows limit={50}>
                {configEntries.map(([k, v]) => (
                  <Row key={k}>
                    <span className="w-44 shrink-0 text-meta text-muted-foreground font-mono">
                      {k}
                    </span>
                    <span className="min-w-0 flex-1 break-all font-mono text-body">
                      {typeof v === "string" || typeof v === "number" || typeof v === "boolean"
                        ? String(v)
                        : JSON.stringify(v)}
                    </span>
                  </Row>
                ))}
              </Rows>
            )}
          </CardContent>
        </Card>

        {pub.bindings.length === 0 && (
          <div className="flex justify-end">
            <Button
              type="button"
              variant="destructive"
              size="sm"
              disabled={busy}
              onClick={() => void removeProvider()}
            >
              <Trash2Icon className="size-3.5" />
              删除公共服务提供方
            </Button>
          </div>
        )}
      </TabsContent>

      <Dialog open={bindOpen} onOpenChange={setBindOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>将消费服务绑定到 {pub.name}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-body">
            <Field label="选择消费服务">
              <AppSelect
                ariaLabel="选择消费服务"
                searchable
                placeholder="选择一个服务"
                value={bindSvc}
                onValueChange={setBindSvc}
                options={candidateServices.map((s) => ({
                  value: s.name,
                  label: s.name,
                }))}
              />
            </Field>
            <Field label="自定义环境变量前缀（可选）" htmlFor="pub-bind-prefix">
              <Input
                id="pub-bind-prefix"
                className="font-mono"
                placeholder="留空使用默认前缀"
                value={bindPrefix}
                onChange={(e) => setBindPrefix(e.target.value)}
              />
            </Field>
            <label className="flex items-center gap-2 text-meta cursor-pointer">
              <Checkbox
                checked={bindOverwrite}
                onCheckedChange={(v) => setBindOverwrite(v === true)}
              />
              允许覆盖目标服务已有同名环境变量
            </label>
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setBindOpen(false)}
            >
              取消
            </Button>
            <Button
              type="button"
              disabled={!bindSvc || busy}
              onClick={submitBind}
            >
              {busy ? "准备计划…" : "预览绑定"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Tabs>
  );
}
