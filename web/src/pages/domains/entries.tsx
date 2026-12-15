import { PlusIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { CardsSkeleton, Empty, ServerTag, StatusBadge, liveTone } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { GatewayView } from "@/types";
import { GatewayDetail } from "./entry-detail";
import { NewGateway } from "./new-entry";

const tlsText = { auto: "自动签证书", internal: "自签证书", off: "只走 HTTP" };

export function Entries() {
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const [params, setParams] = useSearchParams();
  const gateways = status?.gateways ?? [];
  const selected = gateways.find((g) => g.name === params.get("entry"));
  const creating = params.get("new") === "1";
  const add = (
    <Button variant="outline" size="sm" onClick={() => setParams({ tab: "entries", new: "1" })}>
      <PlusIcon />
      新建入口
    </Button>
  );

  const cols: Col<GatewayView>[] = [
    {
      key: "name",
      header: "入口",
      cell: (g) => (
        <div className="flex items-center gap-1.5 font-mono">
          <span className="font-medium">{g.name}</span>
          {g.spec.default && <Badge variant="secondary">默认</Badge>}
        </div>
      ),
    },
    {
      key: "kind",
      header: "类型",
      show: "hidden md:table-cell",
      cell: (g) =>
        g.spec.kind === "cloudflare_tunnel"
          ? "Cloudflare 隧道"
          : `Caddy · ${tlsText[g.spec.tls ?? "auto"]}`,
    },
    {
      key: "server",
      header: "所在",
      show: "hidden md:table-cell",
      cell: (g) => <ServerTag name={g.spec.server} />,
    },
    {
      key: "state",
      header: "状态",
      cell: (g) => {
        const { tone, text } = liveTone(g.live);
        return <StatusBadge tone={tone}>{text}</StatusBadge>;
      },
    },
    {
      key: "routes",
      header: "域名",
      cell: (g) => (
        <Button
          variant="ghost"
          size="xs"
          onClick={(e) => {
            e.stopPropagation();
            setParams({ gateway: g.name });
          }}
        >
          {g.routes.length}
        </Button>
      ),
    },
    {
      key: "wildcard",
      header: "泛域名证书",
      show: "hidden md:table-cell",
      cell: (g) =>
        g.spec.kind === "caddy"
          ? g.spec.wildcard?.length
            ? g.spec.wildcard.map((z) => `*.${z}`).join("、")
            : "没开"
          : "不支持",
    },
    {
      key: "layer4",
      header: "四层转发",
      show: "hidden md:table-cell",
      cell: (g) => (g.spec.kind === "caddy" ? `${g.spec.layer4?.length ?? 0} 条` : "不支持"),
    },
  ];

  return (
    <>
      {!status ? (
        <CardsSkeleton count={2} />
      ) : !gateways.length ? (
        <Empty action={add}>还没有入口</Empty>
      ) : (
        <DataTable
          rows={gateways}
          rowKey={(g) => g.name}
          cols={cols}
          onRowClick={(g) => guardedNavigate(`/gateways/${encodeURIComponent(g.name)}`)}
          empty="还没有入口"
        />
      )}
      <Sheet open={Boolean(selected)} onOpenChange={(open) => !open && setParams({ tab: "entries" })}>
        <SheetContent className="w-full gap-0 sm:max-w-xl" onOpenAutoFocus={(e) => e.preventDefault()}>
          {selected && (
            <GatewayDetail
              g={selected}
              onDone={() => setParams({ tab: "entries" })}
              onDomain={(hostname) => guardedNavigate(`/domains/${encodeURIComponent(hostname)}`)}
            />
          )}
        </SheetContent>
      </Sheet>
      <Sheet open={creating} onOpenChange={(open) => !open && setParams({ tab: "entries" })}>
        <SheetContent className="w-full gap-0 sm:max-w-xl" aria-describedby={undefined}>
          <SheetHeader className="border-b">
            <SheetTitle>新建入口</SheetTitle>
          </SheetHeader>
          {creating && <NewGateway onDone={() => setParams({ tab: "entries" })} />}
        </SheetContent>
      </Sheet>
    </>
  );
}
