import { lazy, Suspense } from "react";
import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { CardsSkeleton, ErrorNote } from "@/components/common";
import { Segmented } from "@/components/fields";
import { PageHeader } from "@/components/PageHeader";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useStatus } from "@/status";
import type { NetworkView } from "@/types";
import { Egress } from "./egress";
import { IpAclPanel } from "./ip-acl";
import { LinkSheet } from "./link-sheet";
import { Machines } from "./machines";
import { Paths } from "./paths";

const Topology = lazy(() => import("./topology").then((m) => ({ default: m.Topology })));
type NetTab = "machines" | "egress" | "access" | "map";

export function NetworkPage() {
  const { status } = useStatus();
  const { data: net, error, refresh } = usePoll<NetworkView>("/api/network", 30000);
  const [params, setParams] = useSearchParams();
  const rawTab = params.get("tab") ?? "machines";
  const tab: NetTab =
    rawTab === "egress" || rawTab === "access" || rawTab === "map" ? rawTab : "machines";
  const meshSub: "machines" | "paths" =
    rawTab === "paths" || params.get("sub") === "paths" ? "paths" : "machines";

  const [a, b] = (params.get("link") ?? "").split("~");
  const close = () => {
    const next = new URLSearchParams(params);
    next.delete("link");
    setParams(next);
  };

  return (
    <div className="space-y-4">
      <PageHeader title="网络">
        <Tabs
          value={tab}
          onValueChange={(v) => {
            const next = new URLSearchParams(params);
            next.delete("sub");
            if (v === "machines") next.delete("tab");
            else next.set("tab", v);
            setParams(next);
          }}
        >
          <TabsList className="max-sm:justify-between max-sm:gap-0 max-sm:[&>button]:px-1.5 max-sm:[&>button]:text-xs">
            <TabsTrigger value="machines">组网与连通</TabsTrigger>
            <TabsTrigger value="egress">出口代理</TabsTrigger>
            <TabsTrigger value="access">访问控制</TabsTrigger>
            <TabsTrigger value="map">拓扑</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <ErrorNote error={error} />

      <Tabs value={tab}>
        <TabsContent value="machines" className="mt-0 space-y-4">
          <Segmented
            value={meshSub}
            onChange={(v) => {
              const next = new URLSearchParams(params);
              next.delete("tab");
              if (v === "machines") next.delete("sub");
              else next.set("sub", v);
              setParams(next, { replace: true });
            }}
            options={[
              ["machines", "机器与组网"],
              ["paths", "跨机路径"],
            ]}
          />
          {meshSub === "machines" ? (
            net ? <Machines net={net} refresh={refresh} /> : <CardsSkeleton />
          ) : net && status ? (
            <Paths net={net} status={status} />
          ) : (
            <CardsSkeleton />
          )}
        </TabsContent>
        <TabsContent value="egress" className="mt-0">
          {status ? <Egress status={status} /> : <CardsSkeleton />}
        </TabsContent>
        <TabsContent value="access" className="mt-0">
          <IpAclPanel initialSub={params.get("sub")} />
        </TabsContent>
        <TabsContent value="map" className="mt-0">
          <Suspense fallback={<CardsSkeleton />}>
            <Topology />
          </Suspense>
        </TabsContent>
      </Tabs>

      {a && b && net && status && (
        <LinkSheet key={`${a}~${b}`} a={a} b={b} net={net} status={status} onClose={close} />
      )}
    </div>
  );
}
