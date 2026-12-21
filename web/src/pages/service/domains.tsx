import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CopyIcon, ExternalLinkIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { usePoll } from "@/api";
import { AccessProtection } from "@/components/access-protection";
import { useActions } from "@/components/actions";
import { ago } from "@/components/common";
import { Segmented } from "@/components/fields";
import { ForwardDialog } from "@/components/forward-dialog";
import { diagnosisOf, routeTone } from "@/components/health";
import { OpMenu, routeOps } from "@/components/ops";
import { Section, SectionRow } from "@/components/Section";
import { ShareDialog } from "@/components/share-dialog";
import { shareExpired } from "@/components/share-list";
import { StatusDot, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { openExternal } from "@/lib/utils";
import { isPrimaryServiceRoute, isSelectablePrimaryRoute } from "@/lib/serviceDomains";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { RouteView, ServiceView } from "@/types";
import type { AppAccountView } from "@/types.gen";

function accessShort(r: RouteView): string {
  if (r.spec.sso?.mode === "oidc") return "OIDC";
  if (r.spec.sso?.public) return "公开 · 代登录";
  if (r.spec.sso?.mode === "login") return "门禁 + 代登录";
  if (r.spec.sso) return "门禁";
  if (r.spec.oidc_bearer) return "OIDC Bearer";
  if (r.spec.auth) return "账号密码";
  return "不保护";
}

export function ServiceDomainsTab({
  svc,
  routes,
  shares,
  onAddRoute,
  onOpenRoute,
}: {
  svc: ServiceView;
  routes: RouteView[];
  shares: RouteView[];
  onAddRoute: () => void;
  onOpenRoute: (hostname: string) => void;
}) {
  const service = svc.name;
  const selectablePrimaryCount = useMemo(
    () => routes.filter(isSelectablePrimaryRoute).length,
    [routes],
  );
  const setPrimaryDomain = (hostname?: string) => {
    actions.plan({
      title: hostname ? `将 ${hostname} 设为 ${svc.name} 的主域名` : `取消 ${svc.name} 的主域名`,
      changes: [
        {
          op: "upsert_service",
          name: svc.name,
          spec: {
            ...svc.spec,
            primary_domain: hostname,
          },
        },
      ],
    });
  };
  const [params, setParams] = useSearchParams();
  const { status } = useStatus();
  const actions = useActions();
  const { guardedNavigate } = useShell();
  const view = params.get("view") === "shares" ? "shares" : "domains";

  const [protecting, setProtecting] = useState<RouteView | null>(null);
  const [forwarding, setForwarding] = useState(false);
  const [sharing, setSharing] = useState(false);

  const { data: accounts } = usePoll<AppAccountView[]>("/api/sso/accounts", 60000);
  const routeHosts = useMemo(() => new Set(routes.map((r) => r.spec.hostname)), [routes]);
  const svcAccounts = useMemo(
    () => (accounts ?? []).filter((a) => a.domains.some((d) => routeHosts.has(d.hostname))),
    [accounts, routeHosts],
  );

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

      <Segmented
        value={view}
        options={[
          ["domains", "域名"],
          ["shares", "临时分享"],
        ]}
        onChange={(nextView) => {
          const next = new URLSearchParams(params);
          if (nextView === "shares") next.set("view", "shares");
          else next.delete("view");
          setParams(next, { replace: true });
        }}
      />

      {view === "shares" ? (
        <Section
          title="临时分享"
          isEmpty={shares.length === 0}
          emptyText="无"
          action={
            <Button type="button" variant="outline" size="sm" onClick={() => setSharing(true)}>
              <PlusIcon className="size-3.5" />
              新建分享
            </Button>
          }
        >
          {[...shares]
            .sort(
              (a, b) =>
                Number(shareExpired(a)) - Number(shareExpired(b)) ||
                (b.spec.expires_at ?? 0) - (a.spec.expires_at ?? 0),
            )
            .map((sh) => {
              const expired = shareExpired(sh);
              const expText = expired
                ? "已失效"
                : `${new Date(sh.spec.expires_at!).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" })} 到期`;
              return (
                <SectionRow
                  key={sh.id}
                  primary={
                    <>
                      <StatusDot tone={expired ? "idle" : "ok"} />
                      <span className={`font-mono text-meta truncate ${expired ? "line-through text-muted-foreground" : ""}`}>
                        {sh.spec.hostname}
                      </span>
                      <Tag>{accessShort(sh)}</Tag>
                    </>
                  }
                  secondary={expText}
                  aside={
                    <>
                      {sh.url && !expired && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-sm"
                          className="text-muted-foreground"
                          aria-label={`打开 ${sh.spec.hostname}`}
                          onClick={() => openExternal(sh.url!)}
                        >
                          <ExternalLinkIcon className="size-3.5" />
                        </Button>
                      )}
                      {!expired && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          onClick={() => setProtecting(sh)}
                        >
                          保护
                        </Button>
                      )}
                      <DropdownMenu modal={false}>
                        <DropdownMenuTrigger asChild>
                          <Button type="button" variant="ghost" size="sm">
                            续期
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          {[
                            [3600000, "1 小时"],
                            [7200000, "2 小时"],
                            [86400000, "1 天"],
                            [604800000, "7 天"],
                          ].map(([ms, label]) => (
                            <DropdownMenuItem
                              key={ms}
                              onSelect={() =>
                                actions.plan({
                                  title: `续期 ${sh.spec.hostname}`,
                                  changes: [{ op: "upsert_route", spec: { ...sh.spec, expires_at: Date.now() + Number(ms) } }],
                                })
                              }
                            >
                              从现在起 {label}
                            </DropdownMenuItem>
                          ))}
                        </DropdownMenuContent>
                      </DropdownMenu>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="text-destructive"
                        onClick={() => actions.removeRoute(sh.spec.hostname)}
                      >
                        {expired ? "删除" : "撤销"}
                      </Button>
                    </>
                  }
                />
              );
            })}
        </Section>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-x-4 gap-y-6 items-start">
          <div className="lg:col-span-2 min-w-0 space-y-4">
            <Section
              title="域名"
              isEmpty={routes.length === 0}
              emptyText="无"
              action={
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={onAddRoute}
                >
                  <PlusIcon className="size-3.5" />
                  添加域名
                </Button>
              }
            >
              {routes.map((r) => {
                const diag = status ? diagnosisOf(status, r.spec.hostname) : undefined;
                const rt = routeTone(diag);
                const dotTone =
                  rt.tone === "bad" ? "bad" : rt.tone === "warn" ? "warn" : rt.tone === "ok" ? "ok" : "idle";
                const cert = diag?.cert_expires;
                const certDays = cert
                  ? Math.floor((new Date(cert).getTime() - Date.now()) / 86400000)
                  : null;
                const isPrimary = isPrimaryServiceRoute(r, svc.spec.primary_domain);
                const canPromote = selectablePrimaryCount > 1 && !isPrimary && isSelectablePrimaryRoute(r);
                return (
                  <SectionRow
                    key={r.id}
                    onClick={() => onOpenRoute(r.spec.hostname)}
                    primary={
                      <>
                        <StatusDot tone={dotTone} />
                        <span className="font-medium truncate">{r.spec.hostname}</span>
                        {isPrimary && <Tag tone="info">主域名</Tag>}
                        <Tag>{accessShort(r)}</Tag>
                        {r.spec.internal && <Tag>内网</Tag>}
                      </>
                    }
                    secondary={
                      rt.tone === "bad" && rt.detail ? (
                        <span className="text-destructive">{rt.detail}</span>
                      ) : (
                        <>
                          {r.gateway ? `入口 ${r.gateway}` : "未绑定入口"}
                          {r.spec.backup_gateway ? `，备用 ${r.spec.backup_gateway}` : ""}
                          {r.spec.link === "tunnel" ? " · 反向隧道" : ""}
                          {certDays != null && (
                            <>
                              {" · "}
                              <span
                                className={
                                  certDays < 7
                                    ? "text-destructive"
                                    : certDays < 14
                                      ? "text-warning"
                                      : undefined
                                }
                              >
                                证书剩 {certDays} 天
                              </span>
                            </>
                          )}
                        </>
                      )
                    }
                    aside={
                      <>
                        {canPromote && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="text-muted-foreground"
                            onClick={() => setPrimaryDomain(r.spec.hostname)}
                          >
                            设为主域名
                          </Button>
                        )}
                        {r.url && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-sm"
                            className="text-muted-foreground"
                            aria-label={`打开 ${r.spec.hostname}`}
                            onClick={() => openExternal(r.url!)}
                          >
                            <ExternalLinkIcon className="size-3.5" />
                          </Button>
                        )}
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
                      </>
                    }
                  />
                );
              })}
            </Section>
          </div>

          <div className="min-w-0 space-y-4">
            <Section
              title="应用账号与代登录"
              isEmpty={svcAccounts.length === 0}
              emptyText="无"
              action={
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={() => guardedNavigate("/domains?tab=gate&sub=accounts")}
                >
                  <PlusIcon className="size-3.5" />
                  添加账号
                </Button>
              }
            >
              {svcAccounts.map((acc) => {
                const defDom = acc.domains.find((d) => d.is_default && routeHosts.has(d.hostname));
                return (
                  <SectionRow
                    key={acc.name}
                    onClick={() =>
                      guardedNavigate(
                        `/domains?tab=gate&sub=accounts&account=${encodeURIComponent(acc.name)}`,
                      )
                    }
                    primary={
                      <>
                        <span className="font-medium truncate">{acc.name}</span>
                        <span className="text-muted-foreground truncate">{acc.username}</span>
                        {defDom && <Tag>{defDom.hostname}</Tag>}
                      </>
                    }
                    secondary={`更新于 ${ago(acc.updated_at)}`}
                  />
                );
              })}
            </Section>

            <Section
              title="四层转发"
              isEmpty={forwards.length === 0}
              emptyText="无"
              action={
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  disabled={!status?.gateways.some((g) => g.spec.kind === "caddy")}
                  onClick={() => setForwarding(true)}
                >
                  <PlusIcon className="size-3.5" />
                  添加转发
                </Button>
              }
            >
              {forwards.map(({ g, f }) => (
                <SectionRow
                  key={`${g.name}/${Boolean(f.udp)}/${f.listen}`}
                  primary={
                    <span className="font-medium tabular-nums truncate">
                      {g.name}:{f.listen} → {f.port ?? "默认端口"}
                      <span className="ml-1.5 text-meta text-muted-foreground">
                        {f.udp ? "UDP" : "TCP"}
                      </span>
                    </span>
                  }
                  secondary={`入口 ${g.name}${f.allow_ips?.length ? ` · 白名单 ${f.allow_ips.join(", ")}` : ""}`}
                  aside={
                    <>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        aria-label="复制转发地址"
                        className="text-muted-foreground"
                        onClick={() => {
                          navigator.clipboard?.writeText(`${g.name}:${f.listen}`);
                          toast.success("已复制");
                        }}
                      >
                        <CopyIcon className="size-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        aria-label={`移除 ${g.name} 的四层转发 :${f.listen}`}
                        className="text-muted-foreground hover:text-destructive"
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
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </>
                  }
                />
              ))}
            </Section>
          </div>
        </div>
      )}
    </div>
  );
}
