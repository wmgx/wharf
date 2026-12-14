import { PlusIcon } from "lucide-react";
import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { AccessProtection } from "@/components/access-protection";
import { AddRedirect } from "@/components/add-redirect";
import { AddRoute } from "@/components/add-route";
import { CardsSkeleton } from "@/components/common";
import { Segmented } from "@/components/fields";
import { Tip } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
import { isShare, ShareList } from "@/components/share-list";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import { DomainSheet } from "./detail";
import { DomainDnsPanel } from "./dns";
import { Entries } from "./entries";
import { DomainGatePanel } from "./gate";
import { DomainList } from "./list";

type DomListTab = "domains" | "entries" | "gate";
type DomSub = "domains" | "shares" | "dns";

export function Domains() {
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const [params, setParams] = useSearchParams();
  const rawTab = params.get("tab") as DomListTab | string | null;

  useEffect(() => {
    if (rawTab === "access") {
      const sub = params.get("sub");
      guardedNavigate(`/network?tab=access${sub ? `&sub=${encodeURIComponent(sub)}` : ""}`);
      return;
    }
    if (params.get("forward") === "new" && status) {
      const caddyGw = status.gateways.find((g) => g.spec.kind === "caddy" && g.spec.default) ?? status.gateways.find((g) => g.spec.kind === "caddy");
      if (caddyGw) {
        guardedNavigate(`/gateways/${encodeURIComponent(caddyGw.name)}?forward=new`);
      } else {
        const next = new URLSearchParams(params);
        next.delete("forward");
        next.set("tab", "entries");
        setParams(next, { replace: true });
      }
    }
  }, [rawTab, params, status, guardedNavigate, setParams]);

  const tab: DomListTab =
    rawTab === "entries" || rawTab === "gateways" || rawTab === "l4"
      ? "entries"
      : rawTab === "gate"
        ? "gate"
        : "domains";
  const rawSub = rawTab === "shares" || rawTab === "dns" ? rawTab : params.get("sub");
  const sub: DomSub = rawSub === "shares" || rawSub === "dns" ? rawSub : "domains";

  const setTab = (nextTab: DomListTab) => {
    const p = new URLSearchParams();
    if (nextTab !== "domains") p.set("tab", nextTab);
    setParams(p, { replace: true });
  };

  const setSub = (nextSub: DomSub) => {
    const p = new URLSearchParams();
    if (nextSub !== "domains") p.set("sub", nextSub);
    setParams(p, { replace: true });
  };

  const selected = status?.routes.find((r) => r.spec.hostname === params.get("open"));
  const protecting = status?.routes.find(
    (r) =>
      r.spec.hostname === params.get("protection") ||
      (params.get("protection") === "1" && r === selected),
  );
  const available = Boolean(status?.services.length);
  const shares = (status?.routes ?? []).filter(isShare);
  const add = (
    <Button size="sm" disabled={!available} onClick={() => setParams({ add: "1" })}>
      <PlusIcon />
      加域名
    </Button>
  );
  const action = available ? (
    add
  ) : (
    <Tip text="先部署一个服务">
      <span>{add}</span>
    </Tip>
  );
  const close = (key: string) => {
    const next = new URLSearchParams(params);
    next.delete(key);
    setParams(next);
  };

  const domainCount = status
    ? status.routes.length -
      shares.length +
      (status.edge_apps ?? []).reduce((n, a) => n + (a.spec.domains?.length ?? 0), 0)
    : undefined;

  return (
    <div className="space-y-4">
      <PageHeader
        title="域名与入口"
        count={domainCount}
        actions={
          tab === "domains" ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" onClick={() => setParams({ redirect: "1" })}>
                加跳转
              </Button>
              {action}
            </div>
          ) : tab === "entries" ? (
            <Button size="sm" onClick={() => setParams({ tab: "entries", new: "1" })}>
              <PlusIcon />
              新建入口
            </Button>
          ) : undefined
        }
      >
        <Tabs value={tab} onValueChange={(v) => setTab(v as DomListTab)}>
          <TabsList>
            <TabsTrigger value="domains">域名</TabsTrigger>
            <TabsTrigger value="entries">网关</TabsTrigger>
            <TabsTrigger value="gate">门禁与身份</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab} onValueChange={(v) => setTab(v as DomListTab)}>
        <TabsContent value="domains" className="mt-0 space-y-3">
          <Segmented
            value={sub}
            onChange={setSub}
            options={[
              ["domains", "域名"],
              ["shares", shares.length > 0 ? `临时域名（${shares.length}）` : "临时域名"],
              ["dns", "DNS 记录"],
            ]}
          />
          {sub === "domains" && (status ? <DomainList status={status} add={action} /> : <CardsSkeleton />)}
          {sub === "shares" && (
            <ShareList
              routes={shares}
              showService
              empty="暂无临时域名"
              onProtect={(r) => setParams({ sub: "shares", protection: r.spec.hostname })}
            />
          )}
          {sub === "dns" && <DomainDnsPanel />}
        </TabsContent>
        <TabsContent value="entries" className="mt-0">
          <Entries />
        </TabsContent>
        <TabsContent value="gate" className="mt-0">
          <DomainGatePanel />
        </TabsContent>
      </Tabs>

      {status && (
        <DomainSheet
          route={protecting ? undefined : selected}
          status={status}
          onClose={() => close("open")}
        />
      )}
      {protecting && <AccessProtection route={protecting} onClose={() => close("protection")} />}
      <AddRedirect open={params.get("redirect") === "1"} onClose={() => close("redirect")} />
      <AddRoute open={params.get("add") === "1"} onClose={() => close("add")} />
    </div>
  );
}
