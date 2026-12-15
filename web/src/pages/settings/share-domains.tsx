import { useState } from "react";
import { useActions } from "@/components/actions";
import { DataTable, type Col } from "@/components/DataTable";
import { Button } from "@/components/ui/button";
import { WildcardDialog } from "@/components/wildcard-dialog";
import { useStatus } from "@/status";
import type { GatewayView } from "@/types";

/** 分享域名就是 caddy 入口上的泛域名证书，临时分享在它下面生成随机子域名。 */
export function ShareDomains() {
  const { status } = useStatus();
  const actions = useActions();
  const [adding, setAdding] = useState(false);
  const gateways = (status?.gateways ?? []).filter((g) => g.spec.kind === "caddy" && g.spec.tls !== "off");
  const rows = gateways.flatMap((g) => (g.spec.wildcard ?? []).map((zone) => ({ g, zone })));

  const cols: Col<{ g: GatewayView; zone: string }>[] = [
    {
      key: "zone",
      header: "泛域名",
      cell: ({ zone }) => <span className="font-mono text-xs">*.{zone}</span>,
    },
    {
      key: "gateway",
      header: "入口",
      cell: ({ g }) => <span className="text-xs text-muted-foreground">{g.name}</span>,
    },
    {
      key: "action",
      header: "",
      right: true,
      bare: true,
      cell: ({ g, zone }) => (
        <Button
          variant="outline"
          size="xs"
          onClick={() =>
            actions.plan({
              title: `关闭 *.${zone} 的泛域名证书`,
              changes: [
                {
                  op: "upsert_gateway",
                  name: g.name,
                  spec: { ...g.spec, wildcard: (g.spec.wildcard ?? []).filter((z) => z !== zone) },
                },
              ],
            })
          }
        >
          关闭
        </Button>
      ),
    },
  ];

  return (
    <div className="space-y-3">
      <DataTable
        title={`分享域名（${rows.length}）`}
        actions={
          <Button variant="outline" size="sm" disabled={!gateways.length} onClick={() => setAdding(true)}>
            添加
          </Button>
        }
        rows={rows}
        rowKey={({ g, zone }) => `${g.name}/${zone}`}
        cols={cols}
        empty="还没有分享域名"
        fill={false}
      />
      {adding && <WildcardDialog gateways={gateways} title="添加分享域名" initialPrefix="s" onClose={() => setAdding(false)} />}
    </div>
  );
}
