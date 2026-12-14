import { useEffect, useMemo, useState } from "react";
import { PlusIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { CardsSkeleton, Empty } from "@/components/common";
import { EmptyState } from "@/components/EmptyState";
import { NewPublicServiceDialog } from "@/components/NewPublicServiceDialog";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { PublicServiceBindingView, PublicServiceSummaryView } from "@/types";
import { UnmanagedPopover, useUnmanaged } from "../containers";
import { ServiceInventoryPanel } from "./table";

type ServicesView = "services" | "public";

function pubSourceText(source: Record<string, unknown>): string {
  const type = String(source?.type ?? "");
  if (type === "service") {
    const svc = String(source.service ?? "");
    const port = source.port ? `:${source.port}` : "";
    return svc ? `Wharf 服务 · ${svc}${port}` : "Wharf 服务";
  }
  return "外部托管";
}

export function ServicesPage() {
  const { status } = useStatus();
  const { guardedNavigate, setNewService, hasActiveDraft } = useShell();
  const unmanaged = useUnmanaged();
  const [params, setParams] = useSearchParams();
  const rawView = params.get("view") || params.get("sub");
  const view: ServicesView = rawView === "public" ? "public" : "services";

  const [pubTypeFilter, setPubTypeFilter] = useState("all");
  const [pubNewOpen, setPubNewOpen] = useState(false);

  const { data: pubServices, refresh: refreshPub } = usePoll<PublicServiceSummaryView[]>(
    view === "public" ? "/api/public-services" : null,
    30000,
  );
  const { data: pubBindings, refresh: refreshBindings } = usePoll<PublicServiceBindingView[]>(
    view === "public" ? "/api/public-services/bindings" : null,
    30000,
  );

  // 兼容历史配方深链：/services?view=recipes[&recipe=xxx] 自动打开部署弹窗并回落到服务页签。
  useEffect(() => {
    const legacyRecipe = params.get("recipe");
    if (params.get("view") !== "recipes" && !legacyRecipe) return;
    setNewService({ recipe: legacyRecipe || "__picker__" });
    const next = new URLSearchParams(params);
    if (next.get("view") === "recipes") next.delete("view");
    next.delete("recipe");
    setParams(next, { replace: true });
  }, [params, setNewService, setParams]);

  const switchView = (next: string) => {
    const p = new URLSearchParams(params);
    p.delete("sub");
    if (next === "services") p.delete("view");
    else p.set("view", next);
    setParams(p, { replace: true });
  };

  const hasContent = useMemo(
    () => Boolean(status && (status.services.length > 0 || (status.edge_apps?.length ?? 0) > 0)),
    [status],
  );

  const deployBtn = (
    <Button
      type="button"
      variant={hasActiveDraft ? "outline" : "default"}
      onClick={() => setNewService({})}
    >
      <PlusIcon />
      部署服务
    </Button>
  );

  const registerPubBtn = (
    <Button type="button" onClick={() => setPubNewOpen(true)}>
      <PlusIcon />
      登记公共服务
    </Button>
  );

  const headerActions = (
    <>
      <UnmanagedPopover items={unmanaged.items} reload={unmanaged.reload} />
      {view === "public" ? registerPubBtn : deployBtn}
    </>
  );

  const filteredPub = useMemo(
    () => (pubServices ?? []).filter((p) => pubTypeFilter === "all" || p.kind === pubTypeFilter),
    [pubServices, pubTypeFilter],
  );
  const providers = new Set(filteredPub.map((p) => p.name));
  const visibleBindings = pubTypeFilter === "all"
    ? pubBindings
    : pubBindings?.filter((b) => providers.has(b.provider));

  return (
    <div className="space-y-4">
      <PageHeader title="服务" actions={headerActions}>
        <Tabs value={view} onValueChange={switchView}>
          <TabsList>
            <TabsTrigger value="services">服务</TabsTrigger>
            <TabsTrigger value="public">公共服务</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      {view === "services" && (
        <>
          {!status ? (
            <CardsSkeleton />
          ) : !hasContent ? (
            <Empty>还没有服务</Empty>
          ) : (
            <ServiceInventoryPanel status={status} />
          )}
        </>
      )}

      {view === "public" && (
        <div className="space-y-4 text-body">
          {!!pubServices?.length && (
            <div className="flex flex-wrap items-center gap-1.5">
              {["all", "postgres", "redis", "s3", "smtp", "llm"].map((k) => (
                <button
                  key={k}
                  type="button"
                  aria-pressed={pubTypeFilter === k}
                  onClick={() => setPubTypeFilter(k)}
                  className={cn(
                    "px-2.5 py-1 rounded-md border uppercase cursor-pointer text-meta",
                    pubTypeFilter === k
                      ? "bg-accent border-primary/40 font-medium text-foreground"
                      : "bg-card text-muted-foreground hover:text-foreground",
                  )}
                >
                  {k === "all" ? "全部类型" : k}
                </button>
              ))}
            </div>
          )}

          {!pubServices ? (
            <CardsSkeleton count={2} />
          ) : filteredPub.length === 0 ? (
            <EmptyState
              title={pubServices.length === 0 ? "暂无公共服务" : "没有符合该类型的公共服务"}
            />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {filteredPub.map((p) => {
                const count = p.binding_count ?? p.bindings?.length ?? 0;
                return (
                  <button
                    key={p.name}
                    type="button"
                    onClick={() => guardedNavigate(`/public-services/${encodeURIComponent(p.name)}`)}
                    className="rounded-xl border bg-card p-4 text-left hover:border-foreground/40 transition-colors space-y-2 cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-title truncate">{p.name}</span>
                      <StatusBadge tone="ok" text={p.kind.toUpperCase()} />
                    </div>
                    <div className="font-mono text-meta text-muted-foreground truncate">
                      {pubSourceText(p.source)}
                    </div>
                    {p.note && <div className="text-meta text-muted-foreground truncate">{p.note}</div>}
                    <div className="text-meta text-muted-foreground tabular-nums">
                      已绑定 {count} 个服务
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {visibleBindings && visibleBindings.length > 0 && (
            <div className="rounded-xl border bg-card overflow-hidden">
              <div className="px-4 py-3 border-b font-semibold">已接入的服务绑定明细</div>
              <div className="table-scroll table-compact">
                <table className="w-full min-w-[600px] text-body text-left">
                  <thead className="border-b text-muted-foreground">
                    <tr>
                      <th className="px-4 py-2 font-normal">公共服务</th>
                      <th className="px-4 py-2 font-normal">业务服务</th>
                      <th className="px-4 py-2 font-normal">隔离资源</th>
                      <th className="px-4 py-2 font-normal">注入变量</th>
                      <th className="px-4 py-2 font-normal">凭据模式</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono text-meta">
                    {visibleBindings.map((b) => (
                      <tr key={b.id}>
                        <td className="px-4 py-2 font-semibold">
                          <button
                            type="button"
                            onClick={() => guardedNavigate(`/public-services/${encodeURIComponent(b.provider)}`)}
                            className="hover:underline cursor-pointer"
                          >
                            {b.provider}
                          </button>
                        </td>
                        <td className="px-4 py-2">
                          <button
                            type="button"
                            onClick={() => guardedNavigate(`/services/${encodeURIComponent(b.service)}`)}
                            className="text-primary hover:underline cursor-pointer"
                          >
                            {b.service}
                          </button>
                        </td>
                        <td className="px-4 py-2 text-muted-foreground">{b.resource || "—"}</td>
                        <td className="px-4 py-2 text-muted-foreground truncate max-w-xs">
                          {(b.env_keys ?? []).join(", ") || "—"}
                        </td>
                        <td className="px-4 py-2 font-sans text-muted-foreground">{b.credential_mode}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {pubNewOpen && (
        <NewPublicServiceDialog
          open
          onOpenChange={setPubNewOpen}
          onCreated={() => {
            void refreshPub();
            void refreshBindings();
          }}
        />
      )}
    </div>
  );
}
