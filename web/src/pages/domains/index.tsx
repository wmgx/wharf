import { PlusIcon } from "lucide-react";
import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { AccessProtection } from "@/components/access-protection";
import { AddRedirect } from "@/components/add-redirect";
import { AddRoute } from "@/components/add-route";
import { CardsSkeleton } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { Tip } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
import { isShare, ShareList } from "@/components/share-list";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { Layer4Forward } from "@/types.gen";
import { DomainSheet } from "./detail";
import { DomainDnsPanel } from "./dns";
import { Entries } from "./entries";
import { DomainGatePanel } from "./gate";
import { DomainList, type DomSub } from "./list";

type DomListTab = "domains" | "entries" | "l4" | "gate";

interface L4Row {
  key: string;
  gateway: string;
  forward: Layer4Forward;
}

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
      const caddyGw =
        status.gateways.find((g) => g.spec.kind === "caddy" && g.spec.default) ??
        status.gateways.find((g) => g.spec.kind === "caddy");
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
    rawTab === "entries" || rawTab === "gateways"
      ? "entries"
      : rawTab === "l4"
        ? "l4"
        : rawTab === "gate"
          ? "gate"
          : "domains";
  const rawSub = rawTab === "shares" || rawTab === "dns" ? rawTab : params.get("sub");
  const sub: DomSub =
    rawSub === "domains" || rawSub === "shares" || rawSub === "dns" ? rawSub : "all";

  const setTab = (nextTab: DomListTab) => {
    const p = new URLSearchParams();
    if (nextTab !== "domains") p.set("tab", nextTab);
    setParams(p, { replace: true });
  };

  const setSub = (nextSub: DomSub) => {
    const p = new URLSearchParams();
    if (nextSub !== "all") p.set("sub", nextSub);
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
    <Button disabled={!available} onClick={() => setParams({ add: "1" })}>
      <PlusIcon className="size-4" />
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

  const caddyGw =
    status?.gateways.find((g) => g.spec.kind === "caddy" && g.spec.default) ??
    status?.gateways.find((g) => g.spec.kind === "caddy");

  const l4Rows: L4Row[] = (status?.gateways ?? []).flatMap((g) =>
    (g.spec.layer4 ?? []).map((f, idx) => ({
      key: `${g.name}-${f.listen}-${idx}`,
      gateway: g.name,
      forward: f,
    })),
  );

  const l4Cols: Col<L4Row>[] = [
    {
      key: "listen",
      header: "监听",
      width: "w-[24%]",
      cell: (r) => (
        <span className="font-mono font-medium">
          {r.gateway}:{r.forward.listen}
        </span>
      ),
    },
    {
      key: "proto",
      header: "协议",
      width: "w-[12%]",
      cell: (r) => <Tag>{r.forward.udp ? "UDP" : "TCP"}</Tag>,
    },
    {
      key: "to",
      header: "转发到",
      width: "w-[30%]",
      cell: (r) => (
        <span className="font-mono text-meta text-muted-foreground">
          {r.forward.upstream ??
            (r.forward.service
              ? `${r.forward.service}${r.forward.port ? `:${r.forward.port}` : ""}`
              : "—")}
        </span>
      ),
    },
    {
      key: "allow",
      header: "谁能连",
      cell: (r) => (
        <span className="text-muted-foreground">
          {r.forward.allow_ips?.length ? `白名单 ${r.forward.allow_ips.length} 条` : "所有人"}
          {r.forward.proxy_protocol ? ` · PROXY ${r.forward.proxy_protocol}` : ""}
        </span>
      ),
    },
    {
      key: "op",
      header: "",
      right: true,
      bare: true,
      cell: (r) =>
        r.forward.allow_ips?.length ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            onClick={(e) => {
              e.stopPropagation();
              guardedNavigate(`/gateways/${encodeURIComponent(r.gateway)}`);
            }}
          >
            临时放行 IP
          </Button>
        ) : null,
    },
  ];

  const subSelector = (
    <Segmented
      value={sub}
      onChange={setSub}
      options={[
        ["all", "全部"],
        ["domains", "域名"],
        ["dns", "仅 DNS"],
        ["shares", "临时分享"],
      ]}
    />
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title="域名"
        count={domainCount}
        actions={
          tab === "domains" ? (
            action
          ) : tab === "l4" && caddyGw ? (
            <Button
              onClick={() =>
                guardedNavigate(`/gateways/${encodeURIComponent(caddyGw.name)}?forward=new`)
              }
            >
              <PlusIcon className="size-4" />
              加四层转发
            </Button>
          ) : undefined
        }
      >
        <Tabs value={tab} onValueChange={(v) => setTab(v as DomListTab)}>
          <TabsList>
            <TabsTrigger value="domains">域名</TabsTrigger>
            <TabsTrigger value="entries">网关</TabsTrigger>
            <TabsTrigger value="l4">四层转发</TabsTrigger>
            <TabsTrigger value="gate">门禁与身份</TabsTrigger>
            {tab === "entries" && (
              <div className="ml-auto flex items-center pl-3 pb-1 shrink-0">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={() => setParams({ tab: "entries", new: "1" })}
                >
                  <PlusIcon className="size-3.5" />
                  新建入口
                </Button>
              </div>
            )}
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab} onValueChange={(v) => setTab(v as DomListTab)}>
        <TabsContent value="domains" className="mt-0 space-y-3">
          {(sub === "all" || sub === "domains") &&
            (status ? (
              <DomainList
                status={status}
                add={action}
                kind={sub}
                onKind={setSub}
              />
            ) : (
              <CardsSkeleton />
            ))}
          {sub === "shares" && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">{subSelector}</div>
              <ShareList
                routes={shares}
                showService
                empty="暂无临时分享"
                onProtect={(r) => setParams({ sub: "shares", protection: r.spec.hostname })}
              />
            </div>
          )}
          {sub === "dns" && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">{subSelector}</div>
              <DomainDnsPanel />
            </div>
          )}
        </TabsContent>
        <TabsContent value="entries" className="mt-0">
          <Entries />
        </TabsContent>
        <TabsContent value="l4" className="mt-0">
          <DataTable
            fill
            rows={l4Rows}
            rowKey={(r) => r.key}
            cols={l4Cols}
            empty={<EmptyState title="没有四层转发" />}
            onRowClick={(r) => guardedNavigate(`/gateways/${encodeURIComponent(r.gateway)}`)}
          />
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
      <AddRoute
        open={params.get("add") === "1"}
        onClose={() => close("add")}
        onRedirect={() => setParams({ redirect: "1" })}
      />
    </div>
  );
}
