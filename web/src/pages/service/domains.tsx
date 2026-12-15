import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ArrowUpRightIcon, PlusIcon } from "lucide-react";
import { AccessProtection } from "@/components/access-protection";
import { useActions } from "@/components/actions";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { ForwardDialog } from "@/components/forward-dialog";
import { Panel, Row, Rows } from "@/components/kit";
import { OpMenu, routeOps } from "@/components/ops";
import { Probe } from "@/components/probe";
import { ShareDialog } from "@/components/share-dialog";
import { ShareList } from "@/components/share-list";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { useStatus } from "@/status";
import type { RouteView } from "@/types";

export function ServiceDomainsTab({
  service,
  routes,
  shares,
  onAddRoute,
  onOpenRoute,
}: {
  service: string;
  routes: RouteView[];
  shares: RouteView[];
  onAddRoute: () => void;
  onOpenRoute: (hostname: string) => void;
}) {
  const [params, setParams] = useSearchParams();
  const { status } = useStatus();
  const actions = useActions();
  const view = params.get("view") === "shares" ? "shares" : "domains";

  const [protecting, setProtecting] = useState<RouteView | null>(null);
  const [forwarding, setForwarding] = useState(false);
  const [sharing, setSharing] = useState(false);

  const forwards = (status?.gateways ?? []).flatMap((g) =>
    (g.spec.layer4 ?? [])
      .filter((f) => f.service === service)
      .map((f) => ({ g, f })),
  );

  return (
    <div className="space-y-4">
      {protecting && (
        <AccessProtection
          route={protecting}
          onClose={() => setProtecting(null)}
        />
      )}
      {forwarding && (
        <ForwardDialog
          service={service}
          onClose={() => setForwarding(false)}
        />
      )}
      <ShareDialog
        service={service}
        open={sharing}
        onClose={() => setSharing(false)}
      />

      <div className="flex flex-wrap items-center justify-between gap-2">
        <Segmented
          value={view}
          options={[
            ["domains", `域名与端口转发 (${routes.length})`],
            ["shares", `临时分享 (${shares.length})`],
          ]}
          onChange={(nextView) => {
            const next = new URLSearchParams(params);
            if (nextView === "shares") next.set("view", "shares");
            else next.delete("view");
            setParams(next, { replace: true });
          }}
        />
        {view === "domains" ? (
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!status?.gateways.some((g) => g.spec.kind === "caddy")}
              onClick={() => setForwarding(true)}
            >
              加四层转发
            </Button>
            <Button type="button" size="sm" onClick={onAddRoute}>
              <PlusIcon className="size-3.5" />
              加域名
            </Button>
          </div>
        ) : (
          <Button type="button" size="sm" onClick={() => setSharing(true)}>
            <PlusIcon className="size-3.5" />
            新建分享
          </Button>
        )}
      </div>

      {view === "domains" ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-x-4 gap-y-6 items-start">
          <section className="lg:col-span-2 min-w-0 space-y-2">
            <h2 className="text-body font-medium text-muted-foreground">域名（{routes.length}）</h2>
            {routes.length === 0 ? (
              <EmptyState
                title="还没有绑定域名"
                action={
                  <Button type="button" size="sm" onClick={onAddRoute}>
                    加域名
                  </Button>
                }
              />
            ) : (
              <Panel>
                <Rows limit={20}>
                  {routes.map((r) => (
                    <Row
                      key={r.id}
                      className="flex-wrap"
                      onClick={() => onOpenRoute(r.spec.hostname)}
                    >
                      <a
                        className="inline-flex min-w-0 flex-1 items-center gap-1 font-mono text-sm text-primary hover:underline"
                        href={r.url}
                        target="_blank"
                        rel="noreferrer"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <span className="truncate">{r.url}</span>
                        <ArrowUpRightIcon className="size-3.5 shrink-0" />
                      </a>
                      <Probe probe={r.probe} />
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={(e) => {
                          e.stopPropagation();
                          setProtecting(r);
                        }}
                      >
                        {r.spec.sso?.mode === "oidc"
                          ? "OIDC"
                          : r.spec.sso?.public
                            ? "公开"
                            : r.spec.sso
                              ? "门禁"
                              : r.spec.auth
                                ? "账号密码"
                                : "不保护"}
                      </Button>
                      {r.spec.internal && <Tag>内网域名</Tag>}
                      <span className="text-meta text-muted-foreground">
                        {r.gateway ? `经 ${r.gateway}` : ""}
                        {r.spec.link === "tunnel" ? " · 反向隧道" : ""}
                      </span>
                      <div onClick={(e) => e.stopPropagation()}>
                        <OpMenu
                          ops={routeOps.map((op) =>
                            op.id === "protection"
                              ? { ...op, run: (route: RouteView) => setProtecting(route) }
                              : op,
                          )}
                          target={r}
                          label={`${r.spec.hostname} 的操作`}
                          size="icon-sm"
                        />
                      </div>
                    </Row>
                  ))}
                </Rows>
              </Panel>
            )}
          </section>

          <section className="min-w-0 space-y-2">
            <h2 className="text-body font-medium text-muted-foreground">四层转发（{forwards.length}）</h2>
            {forwards.length === 0 ? (
              <Panel className="p-4 text-body text-muted-foreground">暂无四层转发</Panel>
            ) : (
              <Panel>
                <Rows limit={20}>
                  {forwards.map(({ g, f }) => (
                    <Row key={`${g.name}/${Boolean(f.udp)}/${f.listen}`}>
                      <span className="min-w-0 flex-1 break-all text-body font-mono">
                        {g.name} · :{f.listen}/{f.udp ? "UDP" : "TCP"} →{" "}
                        {f.port ?? "默认端口"}
                      </span>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
                        onClick={() =>
                          actions.plan({
                            title: `移除 ${g.name} 的四层转发 :${f.listen}`,
                            changes: [
                              {
                                op: "upsert_gateway",
                                name: g.name,
                                spec: {
                                  ...g.spec,
                                  layer4: (g.spec.layer4 ?? []).filter(
                                    (v) =>
                                      v.listen !== f.listen ||
                                      Boolean(v.udp) !== Boolean(f.udp),
                                  ),
                                },
                              },
                            ],
                          })
                        }
                      >
                        移除
                      </Button>
                    </Row>
                  ))}
                </Rows>
              </Panel>
            )}
          </section>
        </div>
      ) : (
        <ShareList
          routes={shares}
          empty="还没有临时分享。点击上方按钮生成随机短期链接。"
          onProtect={setProtecting}
        />
      )}
    </div>
  );
}
