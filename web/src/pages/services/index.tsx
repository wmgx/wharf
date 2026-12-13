import { useMemo } from "react";
import { PlusIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { CardsSkeleton, Empty, SectionTitle, StatusBadge } from "@/components/common";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { PublicServiceView, RecipeView } from "@/types";
import { UnmanagedList, useUnmanaged } from "../containers";
import { EdgeList } from "../edge";
import { NewService } from "../NewService";
import { ServiceInventoryPanel } from "./table";

export function ServicesPage() {
  const { status, refresh } = useStatus();
  const { guardedNavigate, setNewService, hasActiveDraft } = useShell();
  const unmanaged = useUnmanaged();
  const [params, setParams] = useSearchParams();
  const view = params.get("view") === "public" ? "public" : params.get("view") === "recipes" ? "recipes" : "services";

  const { data: pubServices } = usePoll<PublicServiceView[]>(view === "public" ? "/api/public-services" : null, 30000);
  const { data: recipes } = usePoll<RecipeView[]>(view === "recipes" ? "/api/recipes" : null, 60000);

  const unmanagedCount = unmanaged.items.reduce((n, item) => n + item.containers.length, 0) + (status?.edge_unmanaged?.length ?? 0);
  const isLegacyModalOpen = params.get("new") === "1";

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

  const switchView = (next: string) => {
    const p = new URLSearchParams(params);
    if (next === "services") p.delete("view");
    else p.set("view", next);
    setParams(p, { replace: true });
  };

  const hasContent = useMemo(
    () => Boolean(status && (status.services.length > 0 || (status.edge_apps?.length ?? 0) > 0)),
    [status]
  );

  return (
    <div className="space-y-4">
      <PageHeader title="服务" actions={view === "services" ? deployBtn : undefined}>
        <Tabs value={view} onValueChange={switchView}>
          <TabsList>
            <TabsTrigger value="services">服务清单</TabsTrigger>
            <TabsTrigger value="public">公共服务</TabsTrigger>
            <TabsTrigger value="recipes">配方</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      {view === "services" && (
        <>
          {!status ? (
            <CardsSkeleton />
          ) : !hasContent ? (
            <Empty action={deployBtn}>还没有服务</Empty>
          ) : (
            <ServiceInventoryPanel status={status} />
          )}

          {unmanagedCount > 0 && (
            <section className="mt-6">
              <SectionTitle count={unmanagedCount}>没纳管的</SectionTitle>
              <div className="mt-2 grid gap-3">
                <UnmanagedList {...unmanaged} />
                <EdgeList />
              </div>
            </section>
          )}
        </>
      )}

      {view === "public" && (
        <div className="space-y-3">
          {!pubServices ? (
            <CardsSkeleton count={2} />
          ) : pubServices.length === 0 ? (
            <EmptyState title="暂无公共服务" />
          ) : (
            <Panel className="divide-y">
              {pubServices.map((p) => (
                <button
                  key={p.name}
                  type="button"
                  onClick={() => guardedNavigate(`/public-services/${encodeURIComponent(p.name)}`)}
                  className="w-full px-4 py-3 flex items-center justify-between gap-3 text-left hover:bg-accent/40 transition-colors cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-foreground truncate">{p.name}</div>
                    <div className="text-meta text-muted-foreground truncate">
                      {p.kind}{p.note ? ` · ${p.note}` : ""}
                    </div>
                  </div>
                  <StatusBadge tone="ok">{p.bindings?.length ?? 0} 个绑定</StatusBadge>
                </button>
              ))}
            </Panel>
          )}
        </div>
      )}

      {view === "recipes" && (
        <div className="space-y-3">
          {!recipes ? (
            <CardsSkeleton count={2} />
          ) : recipes.length === 0 ? (
            <EmptyState title="暂无配方" />
          ) : (
            <Panel className="divide-y">
              {recipes.map((r) => (
                <div key={r.name} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-medium text-foreground font-mono">{r.name}</div>
                    {r.description && <div className="text-meta text-muted-foreground truncate">{r.description}</div>}
                  </div>
                  <Button type="button" size="sm" variant="outline" onClick={() => setNewService({})}>
                    按配方部署
                  </Button>
                </div>
              ))}
            </Panel>
          )}
        </div>
      )}

      <NewService
        open={isLegacyModalOpen}
        onClose={() => {
          const next = new URLSearchParams(params);
          next.delete("new");
          setParams(next);
          refresh();
        }}
      />
    </div>
  );
}
