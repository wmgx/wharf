import { useEffect, useState } from "react";
import { KeyRoundIcon, RefreshCwIcon, ShieldCheckIcon, Trash2Icon } from "lucide-react";
import { useParams, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { CodeBlock, Empty, SectionTitle, ServerTag, StatusBadge } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { ForwardDialog } from "@/components/forward-dialog";
import { CertDays, diagnosisOf } from "@/components/health";
import { Panel, Row, Rows } from "@/components/kit";
import { LogStream } from "@/components/LogStream";
import { StickyHead } from "@/components/StickyHead";
import { Tag } from "@/components/StatusBits";
import { WildcardDialog } from "@/components/wildcard-dialog";
import { AppSelect } from "@/components/AppSelect";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type {
  AccountView,
  GatewayTls,
  GatewayView,
  OriginCertResponse,
  RotateLinkResponse,
} from "@/types";
import { GatewayErrorPage } from "../gateway-error-page";
import { GatewayTrustedProxies } from "../gateway-trusted-proxies";

const TLS_TEXT: Record<GatewayTls, string> = {
  auto: "自动签证书",
  internal: "自签证书",
  off: "只走 HTTP",
};

type GwTab = "overview" | "config" | "logs";

function GatewayOriginDialog({
  gateway,
  accounts,
  onClose,
  onDone,
}: {
  gateway: GatewayView;
  accounts: AccountView[];
  onClose: () => void;
  onDone: () => void;
}) {
  const actions = useActions();
  const suffix = gateway.name.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
  const [hosts, setHosts] = useState(gateway.routes.join("\n"));
  const [account, setAccount] = useState(accounts[0]?.name ?? "");
  const [caKey, setCaKey] = useState("");
  const [certSecret, setCertSecret] = useState(`ORIGIN_CERT_${suffix}`);
  const [keySecret, setKeySecret] = useState(`ORIGIN_KEY_${suffix}`);
  const [days, setDays] = useState("5475");
  const [bind, setBind] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const hostnames = Array.from(
      new Set(
        hosts
          .split("\n")
          .map((x) => x.trim())
          .filter(Boolean),
      ),
    );
    if (!hostnames.length) {
      toast.error("请至少填写一个域名");
      return;
    }
    setBusy(true);
    try {
      const resp = await api.post<OriginCertResponse>(
        `/api/gateways/${encodeURIComponent(gateway.name)}/origin-cert`,
        {
          hostnames,
          account: account || undefined,
          ca_key_secret: caKey.trim() || undefined,
          validity_days: Number(days) || 5475,
          cert_secret: certSecret.trim() || undefined,
          key_secret: keySecret.trim() || undefined,
          bind,
        },
      );
      toast.success(`已签发源站证书 (${resp.cert_secret})`);
      onClose();
      if (resp.plan) {
        const applied = await api.apply(resp.plan.plan_id, resp.plan.needs_confirm ?? []);
        actions.watch(applied.run_id, `绑定源站证书到 ${gateway.name}`);
      }
      onDone();
    } catch (e) {
      toast.error("签发失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[85svh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>签发 Cloudflare 源站证书</DialogTitle>
        </DialogHeader>
        <div className="space-y-3 text-sm">
          <Field label="域名（每行一条）" htmlFor="oc-hosts">
            <Textarea
              id="oc-hosts"
              rows={3}
              value={hosts}
              onChange={(e) => setHosts(e.target.value)}
              className="font-mono text-xs"
            />
          </Field>
          {accounts.length > 0 && (
            <Field label="Cloudflare 账号">
              <AppSelect
                value={account}
                onValueChange={setAccount}
                options={accounts.map((a) => ({ value: a.name, label: a.name }))}
              />
            </Field>
          )}
          <Field label="CA 密钥名（可选）" htmlFor="oc-ca">
            <Input
              id="oc-ca"
              value={caKey}
              onChange={(e) => setCaKey(e.target.value)}
              className="font-mono"
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="证书密钥名" htmlFor="oc-cert">
              <Input
                id="oc-cert"
                value={certSecret}
                onChange={(e) => setCertSecret(e.target.value)}
                className="font-mono"
              />
            </Field>
            <Field label="私钥密钥名" htmlFor="oc-key">
              <Input
                id="oc-key"
                value={keySecret}
                onChange={(e) => setKeySecret(e.target.value)}
                className="font-mono"
              />
            </Field>
          </div>
          <Field label="有效期（天）">
            <AppSelect
              value={days}
              onValueChange={setDays}
              options={["7", "30", "90", "365", "730", "1095", "5475"].map((d) => ({
                value: d,
                label: `${d} 天`,
              }))}
            />
          </Field>
          <label className="flex items-center gap-2 text-xs">
            <Checkbox checked={bind} onCheckedChange={(v) => setBind(v === true)} />
            签发后自动生成并执行绑定计划
          </label>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            取消
          </Button>
          <Button type="button" disabled={busy} onClick={submit}>
            {busy ? "签发中…" : "签发源站证书"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function GatewayDetail({
  g,
  onDone,
  onDomain,
  fullPage,
}: {
  g: GatewayView;
  onDone: () => void;
  onDomain: (hostname: string) => void;
  fullPage?: boolean;
}) {
  const actions = useActions();
  const { status, refresh } = useStatus();
  const [sp, setSp] = useSearchParams();
  const rawTab = sp.get("tab") as GwTab | null;
  const tab: GwTab = rawTab === "config" || rawTab === "logs" ? rawTab : "overview";

  const setTab = (next: GwTab) => {
    const p = new URLSearchParams(sp);
    if (next === "overview") p.delete("tab");
    else p.set("tab", next);
    setSp(p, { replace: true });
  };

  const [wildcardOpen, setWildcardOpen] = useState(false);
  const [forwardOpen, setForwardOpen] = useState(false);

  useEffect(() => {
    if (g.spec.kind !== "caddy" || sp.get("forward") !== "new") return;
    setForwardOpen(true);
    const p = new URLSearchParams(sp);
    p.delete("forward");
    setSp(p, { replace: true });
  }, [g.spec.kind, sp, setSp]);
  const [originOpen, setOriginOpen] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [rotToken, setRotToken] = useState(true);
  const [rotCert, setRotCert] = useState(true);
  const [rotating, setRotating] = useState(false);

  const { data: accounts } = usePoll<AccountView[]>(
    g.spec.kind === "caddy" && g.spec.tls !== "off" ? "/api/accounts" : null,
    30000,
  );
  const { data: config } = usePoll<{ config: string; compose: string }>(
    !fullPage || tab === "config" ? `/api/gateways/${encodeURIComponent(g.name)}/config` : null,
    30000,
  );

  const forwards = g.spec.layer4 ?? [];
  const wildcard = g.spec.wildcard ?? [];
  const hasZones = (accounts ?? []).some((a) => a.zones.length > 0);

  const saveForwards = (next: NonNullable<GatewayView["spec"]["layer4"]>, title: string) => {
    actions.plan({
      title,
      changes: [{ op: "upsert_gateway", name: g.name, spec: { ...g.spec, layer4: next } }],
    });
  };

  const saveWildcard = (next: string[], title: string) => {
    setWildcardOpen(false);
    actions.plan({
      title,
      changes: [{ op: "upsert_gateway", name: g.name, spec: { ...g.spec, wildcard: next } }],
    });
  };

  const rotateLink = async () => {
    setRotating(true);
    try {
      await api.post<RotateLinkResponse>(
        `/api/gateways/${encodeURIComponent(g.name)}/link/rotate`,
        { token: rotToken, cert: rotCert },
      );
      toast.success("已轮换跨机链路凭据");
      setRotateOpen(false);
      refresh();
    } catch (e) {
      toast.error("轮换失败", { description: (e as Error).message });
    } finally {
      setRotating(false);
    }
  };

  const addForward = (
    <Button variant="outline" size="xs" onClick={() => setForwardOpen(true)}>
      加转发
    </Button>
  );

  const overviewBody = (
    <div className={fullPage ? "grid grid-cols-1 lg:grid-cols-3 gap-4 items-start" : "space-y-4"}>
      <div className={fullPage ? "lg:col-span-2 min-w-0 space-y-4" : "space-y-4"}>
        <div>
          <SectionTitle>挂载域名（{g.routes.length}）</SectionTitle>
          {g.routes.length ? (
            <Rows>
              {g.routes.map((hostname) => (
                <Row key={hostname} onClick={() => onDomain(hostname)}>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">{hostname}</span>
                  <CertDays d={diagnosisOf(status, hostname)} />
                </Row>
              ))}
            </Rows>
          ) : (
            <Empty>没有域名</Empty>
          )}
        </div>

        {g.spec.kind === "caddy" && (
          <div>
            <SectionTitle action={addForward}>四层转发（{forwards.length}）</SectionTitle>
            {forwards.length ? (
              <Rows>
                {forwards.map((f) => (
                  <Row key={`${!!f.udp}:${f.listen}`}>
                    <span className="shrink-0 font-mono text-xs">
                      :{f.listen}
                      {f.udp ? "/udp" : ""}
                    </span>
                    <span className="text-muted-foreground">→</span>
                    <span className="min-w-0 flex-1 break-all font-mono text-xs">
                      {f.service ? `${f.service}${f.port ? `:${f.port}` : ""}` : f.upstream}
                      {f.tls_host ? ` (SNI: ${f.tls_host})` : ""}
                    </span>
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() =>
                        saveForwards(
                          forwards.filter(
                            (v) => v.listen !== f.listen || !!v.udp !== !!f.udp,
                          ),
                          `移除 ${g.name} 的四层转发 :${f.listen}`,
                        )
                      }
                    >
                      移除
                    </Button>
                  </Row>
                ))}
              </Rows>
            ) : (
              <Empty action={addForward}>还没有四层转发</Empty>
            )}
          </div>
        )}
      </div>

      <div className="min-w-0 space-y-4">
        <Card className="gap-0">
          <div className="px-5 pt-4 pb-2">
            <h2 className="text-title font-semibold">基本信息</h2>
          </div>
          <dl className="px-5 pb-4 text-body divide-y">
            {(
              [
                ["服务器", <ServerTag name={g.spec.server} />],
                [
                  "默认入口",
                  g.spec.default ? (
                    "是"
                  ) : (
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() => {
                        const old = status?.gateways.find((x) => x.spec.default && x.name !== g.name);
                        actions.plan({
                          title: `把 ${g.name} 设为默认入口`,
                          changes: [
                            ...(old
                              ? [
                                  {
                                    op: "upsert_gateway" as const,
                                    name: old.name,
                                    spec: { ...old.spec, default: undefined },
                                  },
                                ]
                              : []),
                            {
                              op: "upsert_gateway" as const,
                              name: g.name,
                              spec: { ...g.spec, default: true },
                            },
                          ],
                        });
                      }}
                    >
                      设为默认
                    </Button>
                  ),
                ],
                [
                  "类型",
                  g.spec.kind === "cloudflare_tunnel"
                    ? `Cloudflare 隧道（wharf-${g.name}）`
                    : `Caddy · ${TLS_TEXT[g.spec.tls ?? "auto"]}`,
                ],
                ...(g.spec.kind === "cloudflare_tunnel" && g.spec.account
                  ? ([["厂商账号", g.spec.account]] as const)
                  : []),
                ...(g.spec.kind === "caddy"
                  ? ([
                      [
                        "端口",
                        <span className="font-mono text-meta">
                          HTTP {g.spec.http_port ?? 80} · HTTPS {g.spec.https_port ?? 443}
                        </span>,
                      ],
                      ["错误页", <GatewayErrorPage g={g} />],
                      ["可信代理", <GatewayTrustedProxies g={g} />],
                    ] as [string, React.ReactNode][])
                  : []),
                ...(g.spec.kind === "caddy" && g.spec.tls !== "off"
                  ? ([
                      [
                        "泛域名证书",
                        <div className="flex flex-wrap justify-end items-center gap-2">
                          {wildcard.length
                            ? wildcard.map((z) => (
                                <span key={z} className="inline-flex min-w-0 max-w-full items-center gap-1">
                                  <span className="break-all font-mono text-meta">*.{z}</span>
                                  <Button
                                    variant="outline"
                                    size="xs"
                                    onClick={() =>
                                      saveWildcard(
                                        wildcard.filter((v) => v !== z),
                                        `关闭 *.${z} 的泛域名证书`,
                                      )
                                    }
                                  >
                                    关闭
                                  </Button>
                                </span>
                              ))
                            : "没开"}
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={!hasZones}
                            onClick={() => setWildcardOpen(true)}
                          >
                            开启
                          </Button>
                        </div>,
                      ],
                    ] as [string, React.ReactNode][])
                  : []),
              ] as [string, React.ReactNode][]
            ).map(([k, v]) => (
              <div key={k} className="flex items-start justify-between gap-4 py-2">
                <dt className="text-muted-foreground shrink-0">{k}</dt>
                <dd className="text-right min-w-0">{v}</dd>
              </div>
            ))}
          </dl>
        </Card>

        {g.spec.kind === "caddy" && (
          <Panel className="flex flex-wrap items-center gap-2 p-3 text-body">
            <Button type="button" variant="outline" size="sm" onClick={() => setRotateOpen(true)}>
              <RefreshCwIcon className="size-3.5" />
              轮换跨机链路凭据
            </Button>
            {(g.spec.tls ?? "auto") === "auto" && (
              <Button type="button" variant="outline" size="sm" onClick={() => setOriginOpen(true)}>
                <ShieldCheckIcon className="size-3.5" />
                签发 Cloudflare 源站证书
              </Button>
            )}
          </Panel>
        )}

        {fullPage && (
          <Panel className="flex items-center justify-between gap-3 border-destructive/30 p-4 text-body">
            <span className="text-muted-foreground">
              {g.routes.length ? "先移除此入口挂载的所有域名，再删除入口" : "删除此入口（网关）"}
            </span>
            <Button
              variant="outline"
              className="text-destructive"
              disabled={g.routes.length > 0}
              onClick={() => {
                onDone();
                actions.plan({
                  title: `删除入口 ${g.name}`,
                  changes: [{ op: "remove_gateway", name: g.name }],
                });
              }}
            >
              <Trash2Icon className="size-4" />
              删除入口
            </Button>
          </Panel>
        )}
      </div>
    </div>
  );

  return (
    <div className={fullPage ? "space-y-4" : "flex flex-1 flex-col overflow-hidden"}>
      {fullPage ? (
        <StickyHead>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-page font-semibold tracking-tight font-mono">{g.name}</h1>
                <StatusBadge tone={g.live?.state === "running" ? "ok" : g.live?.state === "stopped" ? "idle" : "warn"}>
                  {g.live?.state === "running" ? "运行中" : g.live?.state === "stopped" ? "已停止" : (g.live?.state ?? "未知")}
                </StatusBadge>
                {g.spec.default && <Tag>默认入口</Tag>}
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground">
                <span>{g.spec.kind === "cloudflare_tunnel" ? "Cloudflare 隧道" : `Caddy · ${TLS_TEXT[g.spec.tls ?? "auto"]}`}</span>
                <span aria-hidden>·</span>
                <span>在</span>
                <ServerTag name={g.spec.server} />
                <span aria-hidden>·</span>
                <span>{g.routes.length} 个域名</span>
              </div>
            </div>
          </div>
          <Tabs value={tab} onValueChange={(v) => setTab(v as GwTab)}>
            <TabsList>
              <TabsTrigger value="overview">概览与四层</TabsTrigger>
              <TabsTrigger value="config">生成配置</TabsTrigger>
              <TabsTrigger value="logs">日志</TabsTrigger>
            </TabsList>
          </Tabs>
        </StickyHead>
      ) : (
        <SheetHeader className="border-b">
          <SheetTitle>{g.name}</SheetTitle>
          <SheetDescription>入口（网关）</SheetDescription>
        </SheetHeader>
      )}

      {fullPage ? (
        <Tabs value={tab} onValueChange={(v) => setTab(v as GwTab)}>
          <TabsContent value="overview" className="mt-0">
            {overviewBody}
          </TabsContent>
          <TabsContent value="config" className="mt-0 space-y-4">
            <CodeBlock className="max-h-[65vh]">{config?.config ?? "载入配置中…"}</CodeBlock>
            {config?.compose && (
              <>
                <SectionTitle>Compose</SectionTitle>
                <CodeBlock className="max-h-[45vh]">{config.compose}</CodeBlock>
              </>
            )}
          </TabsContent>
          <TabsContent value="logs" className="mt-0">
            <LogStream path={`/api/gateways/${encodeURIComponent(g.name)}/logs/stream`} />
          </TabsContent>
        </Tabs>
      ) : (
        <>
          <div className="flex-1 space-y-4 overflow-auto p-4">
            {overviewBody}
            <details className="text-sm">
              <summary className="cursor-pointer">生成的配置</summary>
              <CodeBlock className="mt-3">{config?.config ?? "载入中…"}</CodeBlock>
            </details>
            <details className="text-sm">
              <summary className="cursor-pointer">实时日志</summary>
              <LogStream path={`/api/gateways/${encodeURIComponent(g.name)}/logs/stream`} />
            </details>
          </div>
          <SheetFooter className="flex-row items-center justify-between border-t">
            <span className="text-xs text-muted-foreground">
              {g.routes.length ? "先移除这个入口上的域名" : ""}
            </span>
            <Button
              variant="outline"
              className="text-destructive"
              disabled={g.routes.length > 0}
              onClick={() => {
                onDone();
                actions.plan({
                  title: `删除入口 ${g.name}`,
                  changes: [{ op: "remove_gateway", name: g.name }],
                });
              }}
            >
              <Trash2Icon />
              删除入口
            </Button>
          </SheetFooter>
        </>
      )}

      {wildcardOpen && <WildcardDialog gateways={[g]} onClose={() => setWildcardOpen(false)} />}
      {forwardOpen && <ForwardDialog gateway={g} onClose={() => setForwardOpen(false)} />}
      {originOpen && (
        <GatewayOriginDialog
          gateway={g}
          accounts={accounts ?? []}
          onClose={() => setOriginOpen(false)}
          onDone={refresh}
        />
      )}
      <Dialog open={rotateOpen} onOpenChange={setRotateOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <KeyRoundIcon className="size-4" />
              轮换跨机链路凭据
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-2.5 text-sm">
            <label className="flex items-center gap-2">
              <Checkbox checked={rotToken} onCheckedChange={(v) => setRotToken(v === true)} />
              轮换链路认证令牌 (token)
            </label>
            <label className="flex items-center gap-2">
              <Checkbox checked={rotCert} onCheckedChange={(v) => setRotCert(v === true)} />
              轮换 mTLS 证书 (cert)
            </label>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setRotateOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              disabled={rotating || (!rotToken && !rotCert)}
              onClick={rotateLink}
            >
              {rotating ? "轮换中…" : "确认轮换"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function GatewayDetailPage() {
  const { name = "" } = useParams();
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const gwName = decodeURIComponent(name);

  if (!status) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-64 rounded-xl" />
      </div>
    );
  }

  const gateway = status.gateways.find((g) => g.name === gwName);
  if (!gateway) {
    return (
      <EmptyState
        title={`没有入口 ${gwName}`}
        description="入口（网关）可能已删除或名称有误。"
        action={
          <BackLink label="返回入口列表" onClick={() => guardedNavigate("/domains?tab=entries")} />
        }
      />
    );
  }

  return (
    <GatewayDetail
      key={gateway.name}
      g={gateway}
      fullPage
      onDone={() => guardedNavigate("/domains?tab=entries")}
      onDomain={(host) => guardedNavigate(`/domains/${encodeURIComponent(host)}`)}
    />
  );
}
