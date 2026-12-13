import { PlusIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { CardsSkeleton, Empty, ServerTag, StatusBadge, liveTone, useClickable } from "@/components/common";
import { Panel } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import { GatewayDetail } from "./entry-detail";
import { NewGateway } from "./new-entry";

const tlsText = { auto: "自动签证书", internal: "自签证书", off: "只走 HTTP" };

export function Entries() {
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const [params, setParams] = useSearchParams();
  const clickable = useClickable();
  const gateways = status?.gateways ?? [];
  const selected = gateways.find((g) => g.name === params.get("entry"));
  const creating = params.get("new") === "1";
  const add = (
    <Button variant="outline" size="sm" onClick={() => setParams({ tab: "entries", new: "1" })}>
      <PlusIcon />
      新建入口
    </Button>
  );

  return (
    <>
      <div className="mb-4 flex justify-end">{gateways.length > 0 && add}</div>
      {!status ? (
        <CardsSkeleton count={2} />
      ) : !gateways.length ? (
        <Empty action={add}>还没有入口</Empty>
      ) : (
        <Panel>
          <Table className="max-md:table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead>入口</TableHead>
                <TableHead className="hidden md:table-cell">类型</TableHead>
                <TableHead className="hidden md:table-cell">所在</TableHead>
                <TableHead className="max-md:w-28">状态</TableHead>
                <TableHead className="max-md:w-16">域名</TableHead>
                <TableHead className="hidden md:table-cell">泛域名证书</TableHead>
                <TableHead className="hidden md:table-cell">四层转发</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {gateways.map((g) => {
                const { tone, text } = liveTone(g.live);
                return (
                  <TableRow
                    key={g.name}
                    className="cursor-pointer"
                    {...clickable({ to: `/gateways/${encodeURIComponent(g.name)}` })}
                  >
                    <TableCell className="max-md:break-all max-md:whitespace-normal font-mono">
                      {g.name}{" "}
                      {g.spec.default && <Badge variant="secondary">默认</Badge>}
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      {g.spec.kind === "cloudflare_tunnel"
                        ? "Cloudflare 隧道"
                        : `Caddy · ${tlsText[g.spec.tls ?? "auto"]}`}
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      <ServerTag name={g.spec.server} />
                    </TableCell>
                    <TableCell>
                      <StatusBadge tone={tone}>{text}</StatusBadge>
                    </TableCell>
                    <TableCell>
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
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      {g.spec.kind === "caddy"
                        ? g.spec.wildcard?.length
                          ? g.spec.wildcard.map((z) => `*.${z}`).join("、")
                          : "没开"
                        : "不支持"}
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      {g.spec.kind === "caddy" ? `${g.spec.layer4?.length ?? 0} 条` : "不支持"}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Panel>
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
