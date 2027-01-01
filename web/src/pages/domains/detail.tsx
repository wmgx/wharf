import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ArrowRightIcon, ExternalLinkIcon, Loader2Icon, PlusIcon, RefreshCwIcon, ShieldBanIcon, ShieldCheckIcon } from "lucide-react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { AccessProtection } from "@/components/access-protection";
import { useActions } from "@/components/actions";
import { QuickBanDialog, type QuickBanTarget } from "@/components/AlertActions";
import { buildDomainBanReason } from "@/lib/banView";
import { AddAlias } from "@/components/add-alias";
import { AddRedirect } from "@/components/add-redirect";
import { FORM_SECTION, AnchorSettingsLayout } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { CodeBlock as JsonCodeBlock } from "@/components/CodeHighlight";
import { CodeBlock, ErrorNote, SectionTitle, StatusBadge, ago } from "@/components/common";
import { BackLink, EmptyState } from "@/components/EmptyState";
import { Field, Line, Segmented, monoInput } from "@/components/fields";
import { LAYER, diagnosisOf, routeTone } from "@/components/health";
import { hopOf } from "@/components/hop";
import { Panel, Row, Rows } from "@/components/kit";
import { LogTextBox } from "@/components/LogTextBox";
import { bytes } from "@/components/metrics";
import { OidcClient } from "@/components/oidc-client";
import { OpBar, routeOps } from "@/components/ops";
import { StickyHead } from "@/components/StickyHead";
import { StatusDot, Tag } from "@/components/StatusBits";
import { sameTarget, targetText, type Target } from "@/components/target-fields";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatLogTimestamp } from "@/lib/logView";
import { cn, FILL_LOG } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import { useStatus } from "@/status";
import type { GateKeyView, GatePassView, RouteSpec, RouteTopView, RouteView, Status } from "@/types";
import type { AccessLogsResult, AppAccountView, DnsCheck, RouteFailoverView, RouteInjectSpec, SsoTestResult } from "@/types.gen";
import { CertProgress } from "./cert-status";
import { ResourceNote } from "../service/note";
import { AddPathDialog, CaddyDialog, EditRedirectDialog, EditTargetDialog, InjectDialog } from "./route-dialogs";

function normalizeInject(v: RouteInjectSpec | null | undefined): RouteInjectSpec | null {
  if (!v || !v.js.trim()) return null;
  return {
    js: v.js,
    ...(v.paths?.length ? { paths: v.paths } : {}),
    ...(v.auth_only ? { auth_only: true } : {}),
  };
}

type PathRoute = NonNullable<RouteSpec["paths"]>[number];
type DomTab = "overview" | "logs" | "access" | "settings";
const TABS: DomTab[] = ["overview", "logs", "access", "settings"];

/** 安全格式化时间戳为相对时间，无效或缺失返回 null。 */
function formatAgo(at: unknown): string | null {
  if (typeof at !== "string" && typeof at !== "number") return null;
  const d = new Date(at);
  return Number.isNaN(d.getTime()) ? null : ago(d.toISOString());
}

function DomainHealthChain({ route, status }: { route: RouteView; status: Status }) {
  const { guardedNavigate } = useShell();
  const { refresh } = useStatus();
  const liveGateway = route.live_gateway ?? route.gateway;
  const diagnosis = diagnosisOf(status, route.spec.hostname);
  const checks = diagnosis?.checks ?? [];
  const firstFail = checks.find((c) => c.status === "bad") ?? checks.find((c) => c.status === "warn");
  const [selectedLayer, setSelectedLayer] = useState<string | null>(
    () => firstFail?.layer ?? null,
  );
  const [userPicked, setUserPicked] = useState(false);
  const [rechecking, setRechecking] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [dnsOpen, setDnsOpen] = useState(false);
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsCheck, setDnsCheck] = useState<DnsCheck | null>(null);
  const [dnsError, setDnsError] = useState<unknown>(null);

  const activeLayer = userPicked
    ? selectedLayer
    : (selectedLayer ?? firstFail?.layer ?? null);
  const curCheck = checks.find((c) => c.layer === activeLayer) ?? null;

  const dotTone = (s: string): "ok" | "warn" | "error" | "idle" =>
    s === "ok" ? "ok" : s === "warn" ? "warn" : s === "bad" ? "error" : "idle";

  const runRecheck = async () => {
    setRechecking(true);
    try {
      const report = await api.get<{ checks?: { status: string }[] }>(
        `/api/doctor?host=${encodeURIComponent(route.spec.hostname)}`,
      );
      refresh();
      const bad = (report.checks ?? []).filter((c) => c.status === "bad").length;
      toast.success(bad > 0 ? `检查完成：发现 ${bad} 项异常` : "链路检查完成");
    } catch (e) {
      toast.error("检查失败", { description: (e as Error).message });
    } finally {
      setRechecking(false);
    }
  };

  const runDnsCheck = async () => {
    setDnsOpen(true);
    setDnsBusy(true);
    setDnsError(null);
    try {
      const res = await api.get<DnsCheck>(
        `/api/routes/${encodeURIComponent(route.spec.hostname)}/dns-check`,
      );
      setDnsCheck(res);
    } catch (e) {
      setDnsError(e);
    } finally {
      setDnsBusy(false);
    }
  };

  const switchGateway = async () => {
    if (!route.spec.backup_gateway) return;
    setSwitching(true);
    try {
      const res = await api.post<RouteFailoverView>(
        `/api/routes/${encodeURIComponent(route.spec.hostname)}/failover`,
        {
          target: route.on_backup ? "primary" : "backup",
          force: false,
          verify_before_dns: true,
        },
      );
      refresh();
      toast.success(
        res.changed
          ? route.on_backup
            ? `已切回主入口 ${route.gateway}`
            : `已切到备用入口 ${res.backup_gateway}`
          : "当前已处于目标入口",
      );
    } catch (e) {
      toast.error("切换入口失败", { description: (e as Error).message });
    } finally {
      setSwitching(false);
    }
  };

  const fallbackSteps = [
    { layer: "dns", label: "DNS", subject: liveGateway ?? "—" },
    { layer: "cert", label: "证书", subject: "—" },
    { layer: "gateway", label: "入口", subject: liveGateway ?? "—" },
    { layer: "link", label: "到服务", subject: route.spec.service ?? "—" },
    { layer: "container", label: "容器", subject: "—" },
  ];

  return (
    <Card className="gap-0">
      <div className="flex flex-wrap items-start justify-between gap-3 px-5 pt-4">
        <div>
          <h2 className="text-title font-semibold">健康</h2>
          <p className={cn("mt-0.5 text-body", firstFail ? "text-foreground" : "text-muted-foreground")}>
            {firstFail
              ? `停在「${LAYER[firstFail.layer] ?? firstFail.layer}」：${firstFail.detail}`
              : diagnosis
                ? "每一层都通"
                : "等待生成链路诊断"}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {route.spec.backup_gateway && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={switching}
              onClick={() => void switchGateway()}
            >
              {route.on_backup ? `切回 ${route.gateway}` : `切到 ${route.spec.backup_gateway}`}
            </Button>
          )}
          <Button type="button" variant="outline" size="sm" onClick={() => void runDnsCheck()}>
            DNS 检查
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            disabled={rechecking}
            onClick={() => void runRecheck()}
          >
            <RefreshCwIcon className={cn("size-3.5", rechecking && "animate-spin")} />
            重新检查
          </Button>
        </div>
      </div>

      {checks.length > 0 ? (
        <ol className="grid grid-cols-1 gap-2 px-4 py-3 sm:grid-cols-5">
          {checks.map((c, i) => {
            const isPicked = activeLayer === c.layer;
            return (
              <li key={`${c.layer}-${i}`}>
                <button
                  type="button"
                  onClick={() => {
                    setUserPicked(true);
                    setSelectedLayer(isPicked ? null : c.layer);
                  }}
                  className={cn(
                    "flex w-full cursor-pointer items-center gap-2.5 rounded-md px-1.5 py-1.5 text-left transition hover:bg-accent/50 sm:block",
                    isPicked && "bg-accent",
                  )}
                >
                  <div className="flex shrink-0 items-center gap-2">
                    <StatusDot tone={dotTone(c.status)} className="size-2.5" />
                    {i < checks.length - 1 && <span className="hidden h-px flex-1 bg-border sm:block" />}
                  </div>
                  <div className={cn("text-body sm:mt-2", c === firstFail && "font-medium")}>
                    {LAYER[c.layer] ?? c.layer}
                  </div>
                  <div className="ml-auto truncate text-meta text-muted-foreground sm:ml-0">
                    {c.subject}
                  </div>
                </button>
              </li>
            );
          })}
        </ol>
      ) : (
        <ol className="grid grid-cols-1 gap-2 px-4 py-3 sm:grid-cols-5">
          {fallbackSteps.map((s, i) => (
            <li key={s.layer} className="flex items-center gap-2.5 px-1.5 py-1.5 sm:block">
              <div className="flex shrink-0 items-center gap-2">
                <StatusDot tone="idle" className="size-2.5" />
                {i < fallbackSteps.length - 1 && <span className="hidden h-px flex-1 bg-border sm:block" />}
              </div>
              <div className="text-body sm:mt-2">{s.label}</div>
              <div className="ml-auto truncate text-meta text-muted-foreground sm:ml-0">
                {s.subject}
              </div>
            </li>
          ))}
        </ol>
      )}

      <Dialog open={dnsOpen} onOpenChange={setDnsOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>DNS 解析检查 · {route.spec.hostname}</DialogTitle>
          </DialogHeader>
          {dnsBusy ? (
            <div className="flex items-center gap-2 py-4 text-sm text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" />
              正在向公共 DNS 解析器查询…
            </div>
          ) : dnsError ? (
            <ErrorNote error={dnsError} />
          ) : dnsCheck ? (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  期望记录：<span className="font-mono">{dnsCheck.expected || "—"}</span>
                </span>
                <StatusBadge tone={dnsCheck.effective ? "ok" : "warn"}>
                  {dnsCheck.effective ? "解析生效" : "未生效或不一致"}
                </StatusBadge>
              </div>
              <div className="divide-y rounded-lg border">
                {dnsCheck.resolvers.map((r) => (
                  <div key={r.resolver} className="flex items-center justify-between gap-3 px-3 py-2">
                    <div className="min-w-0">
                      <div className="font-mono font-medium">{r.resolver}</div>
                      <div className="font-mono text-muted-foreground truncate">
                        {[...(r.a ?? []), ...(r.aaaa ?? [])].join("、") || "无记录"}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-muted-foreground">{r.elapsed_ms}ms</span>
                      <StatusBadge
                        tone={r.verdict === "matches" ? "ok" : r.verdict === "mismatch" ? "bad" : "idle"}
                      >
                        {r.verdict === "matches" ? "匹配" : r.verdict === "mismatch" ? "不匹配" : "不可用"}
                      </StatusBadge>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDnsOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {curCheck && (
        <div className="mx-5 mb-4 space-y-2 rounded-lg border bg-background/40 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium">
              {LAYER[curCheck.layer] ?? curCheck.layer} · <span className="font-mono">{curCheck.subject}</span>
            </span>
            <span className="text-meta text-muted-foreground">{ago(curCheck.at)}</span>
          </div>
          <div className="text-muted-foreground break-words">{curCheck.detail}</div>
          <div className="flex flex-wrap gap-2 pt-1">
            {curCheck.layer === "gateway" && liveGateway && (
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => guardedNavigate(`/gateways/${encodeURIComponent(liveGateway)}`)}
              >
                查看入口 {liveGateway}
              </Button>
            )}
            {(curCheck.layer === "container" || curCheck.layer === "link") && route.spec.service && (
              <Button
                type="button"
                variant="outline"
                size="xs"
                onClick={() => guardedNavigate(`/services/${encodeURIComponent(route.spec.service!)}`)}
              >
                查看服务 {route.spec.service}
              </Button>
            )}
          </div>
        </div>
      )}
      {route.probe && (() => {
        const probeAgo = formatAgo(route.probe.at);
        const detail = route.probe.detail ?? (route.probe.ok ? "正常" : "异常");
        return (
          <div className="border-t px-5 py-3 text-meta text-muted-foreground flex flex-wrap gap-x-4 gap-y-1 tabular-nums">
            <span>
              探测：{probeAgo ? `${probeAgo} · ` : ""}{detail}
              {!route.probe.ok && route.probe.fails > 1 ? `（连续 ${route.probe.fails} 次）` : ""}
            </span>
          </div>
        );
      })()}
    </Card>
  );
}

function DomainDetailContent({
  route,
  status,
  fullPage,
  onClose,
  onDirty,
}: {
  route: RouteView;
  status: Status;
  fullPage?: boolean;
  onClose: () => void;
  onDirty?: (dirty: boolean) => void;
}) {
  const actions = useActions();
  const { setActiveDraft } = useShell();
  const [sp, setSp] = useSearchParams();
  const rawTab = sp.get("tab") as DomTab | null;
  const tab: DomTab = rawTab && TABS.includes(rawTab) ? rawTab : "overview";
  const setTab = useCallback(
    (next: DomTab) => {
      setSp(
        (prev) => {
          const p = new URLSearchParams(prev);
          if (next === "overview") p.delete("tab");
          else p.set("tab", next);
          return p;
        },
        { replace: true },
      );
    },
    [setSp],
  );

  const [testOpen, setTestOpen] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<SsoTestResult>();
  const [testError, setTestError] = useState<unknown>(null);
  const [refreshingSso, setRefreshingSso] = useState(false);

  const testLogin = async () => {
    setTestOpen(true);
    setTesting(true);
    setTestResult(undefined);
    setTestError(null);
    try {
      setTestResult(
        await api.post<SsoTestResult>(
          `/api/routes/${encodeURIComponent(route.spec.hostname)}/sso/test`,
          {},
        ),
      );
    } catch (e) {
      setTestError(e);
    } finally {
      setTesting(false);
    }
  };

  const refreshSsoSession = async () => {
    setRefreshingSso(true);
    try {
      await api.post(`/api/routes/${encodeURIComponent(route.spec.hostname)}/sso/refresh`, {});
      toast.success("已触发代登录会话刷新");
    } catch (e) {
      toast.error("刷新失败", { description: (e as Error).message });
    } finally {
      setRefreshingSso(false);
    }
  };

  const keys = usePoll<GateKeyView[]>("/api/gate/keys", 30000).data ?? [];
  const passes = usePoll<GatePassView[]>(
    tab === "access" ? "/api/gate/passes" : null,
    30000,
  ).data ?? [];
  const { data: accounts, error: accountError } = usePoll<AppAccountView[]>(
    route.spec.sso?.mode === "login" ? "/api/sso/accounts" : null,
    null,
  );
  const account = accounts?.find((a) =>
    a.domains.some((d) => d.hostname === route.spec.hostname && d.is_default),
  );
  const [pickedAccount, setPickedAccount] = useState<string>("");
  const activeAccountChoice = pickedAccount || account?.name || "";
  const otherDomainCount = account
    ? account.domains.filter((d) => d.hostname !== route.spec.hostname).length
    : 0;

  const matchingKeys = keys.filter((k) => k.hosts.includes(route.spec.hostname));
  const matchingPasses = passes.filter((p) => p.host === route.spec.hostname && !p.expired);

  const [logStatus, setLogStatus] = useState<"" | "401,403" | "429" | "4xx" | "5xx">("");
  const [quickBan, setQuickBan] = useState<QuickBanTarget | null>(null);
  const liveGateway = route.live_gateway ?? route.gateway;
  const gwBase = liveGateway
    ? `/api/gateways/${encodeURIComponent(liveGateway)}`
    : null;
  const gwAccessPath =
    (tab === "logs" || tab === "overview") && gwBase
      ? `${[gwBase, "access-logs"].join("/")}?host=${encodeURIComponent(route.spec.hostname)}&tail=${tab === "logs" ? 200 : 8}${tab === "logs" ? "&ip_summary=true" : ""}${tab === "logs" && logStatus ? `&status=${encodeURIComponent(logStatus)}` : ""}`
      : null;
  const {
    data: accessLogs,
    error: accessLogsError,
    refresh: refreshLogs,
  } = usePoll<AccessLogsResult>(gwAccessPath, 15000);
  const { data: routeTop } = usePoll<RouteTopView>(
    tab === "overview" ? "/api/metrics/routes?range=today" : null,
    60000,
  );
  const trafficRow = routeTop?.rows.find((r) => r.host === route.spec.hostname);

  const [gateOpen, setGateOpen] = useState(false);
  const [aliasOpen, setAliasOpen] = useState(false);
  const [redirectOpen, setRedirectOpen] = useState(false);

  const isRedirect = route.spec.redirect != null;
  const savedTarget = useMemo<Target>(
    () =>
      route.spec.upstream
        ? { kind: "upstream", upstream: route.spec.upstream }
        : { kind: "service", service: route.spec.service ?? "", port: route.spec.port },
    [route.spec.upstream, route.spec.service, route.spec.port],
  );
  const [target, setTarget] = useState<Target>(savedTarget);
  const [redirectUrl, setRedirectUrl] = useState(route.spec.redirect ?? "");
  const [forwards, setForwards] = useState<PathRoute[]>(route.spec.paths ?? []);
  const [gw, setGw] = useState(route.gateway ?? "");
  const [internal, setInternal] = useState(!!route.spec.internal);
  const [coreMeshOnly, setCoreMeshOnly] = useState(!!route.spec.core_mesh_only);
  const [cfOriginOnly, setCfOriginOnly] = useState(!!route.spec.cf_origin_only);
  const [link, setLink] = useState(route.spec.link);
  const [backup, setBackup] = useState(route.spec.backup_gateway ?? "");
  const [rate, setRate] = useState<number | null>(route.spec.rate_limit ?? null);
  const [block, setBlock] = useState(!!route.spec.block_scanners);
  const [caddy, setCaddy] = useState(route.spec.caddy ?? "");
  const savedInject = useMemo(() => normalizeInject(route.spec.inject), [route.spec.inject]);
  const [inject, setInject] = useState<RouteInjectSpec | null>(savedInject);
  const [dialog, setDialog] = useState<"target" | "path" | "caddy" | "inject" | null>(null);

  const savedGw = status.gateways.find((g) => g.name === route.gateway);
  const liveGw = status.gateways.find((g) => g.name === liveGateway) ?? savedGw;
  const selectedGw = status.gateways.find((g) => g.name === gw);
  const tunnel = selectedGw?.spec.kind === "cloudflare_tunnel";
  const choices = status.gateways.filter((g) => g.spec.server !== selectedGw?.spec.server);
  const backupNow = choices.some((g) => g.name === backup) ? backup : "";

  const blockers = [
    (route.spec.sso || route.spec.auth || route.spec.oidc_bearer) && "访问保护",
    rate !== null && "限速",
    block && "拦截常见扫描",
    internal && "只在内网访问",
    coreMeshOnly && "控制面页面只在组网内打开",
    cfOriginOnly && "仅允许 Cloudflare 回源",
    forwards.length > 0 && "按路径转发",
    inject && "网页脚本",
    caddy.trim() && "Caddy 配置",
    isRedirect && "跳转",
  ].filter(Boolean) as string[];

  const diff: [string, boolean][] = [
    ["指向", isRedirect ? redirectUrl !== route.spec.redirect : !sameTarget(target, savedTarget)],
    ["按路径转发", JSON.stringify(forwards) !== JSON.stringify(route.spec.paths ?? [])],
    ["入口", gw !== (route.gateway ?? "")],
    ["只在内网访问", internal !== !!route.spec.internal],
    ["控制面页面只在组网内打开", coreMeshOnly !== !!route.spec.core_mesh_only],
    ["仅允许 Cloudflare 回源", cfOriginOnly !== !!route.spec.cf_origin_only],
    ["走法", link !== route.spec.link],
    ["备用入口", backupNow !== (route.spec.backup_gateway ?? "")],
    ["限速", rate !== (route.spec.rate_limit ?? null)],
    ["拦截常见扫描", block !== !!route.spec.block_scanners],
    ["网页脚本", JSON.stringify(inject) !== JSON.stringify(savedInject)],
    ["Caddy 配置", caddy !== (route.spec.caddy ?? "")],
  ];
  const changedList = diff.filter(([, v]) => v).map(([k]) => k);
  const changed = changedList.length > 0;

  const discardDraft = useCallback(() => {
    setTarget(savedTarget);
    setRedirectUrl(route.spec.redirect ?? "");
    setForwards(route.spec.paths ?? []);
    setGw(route.gateway ?? "");
    setInternal(!!route.spec.internal);
    setCoreMeshOnly(!!route.spec.core_mesh_only);
    setCfOriginOnly(!!route.spec.cf_origin_only);
    setLink(route.spec.link);
    setBackup(route.spec.backup_gateway ?? "");
    setRate(route.spec.rate_limit ?? null);
    setBlock(!!route.spec.block_scanners);
    setInject(savedInject);
    setCaddy(route.spec.caddy ?? "");
  }, [route, savedTarget, savedInject]);

  const nextSpec = useCallback(
    (): RouteSpec => ({
      ...route.spec,
      ...(isRedirect
        ? { redirect: redirectUrl }
        : target.kind === "service"
          ? { service: target.service, port: target.port, upstream: undefined }
          : { service: "", port: undefined, upstream: target.upstream.trim() }),
      paths: forwards.length ? forwards : undefined,
      gateway: gw === (route.gateway ?? "") ? route.spec.gateway : gw,
      internal: internal || undefined,
      core_mesh_only: coreMeshOnly || undefined,
      cf_origin_only: cfOriginOnly || undefined,
      link,
      backup_gateway: backupNow || undefined,
      rate_limit: rate ?? undefined,
      block_scanners: block || undefined,
      inject: inject ?? undefined,
      caddy: caddy.trim() ? caddy : undefined,
    }),
    [
      route,
      isRedirect,
      redirectUrl,
      target,
      forwards,
      gw,
      internal,
      coreMeshOnly,
      cfOriginOnly,
      link,
      backupNow,
      rate,
      block,
      inject,
      caddy,
    ],
  );

  const previewChanges = useCallback(() => {
    if (rate !== null && (!Number.isInteger(rate) || rate < 10 || rate > 100000)) {
      toast.error("限速次数须为 10 到 100000 的整数");
      return;
    }
    onClose();
    actions.plan({
      title: `修改 ${route.spec.hostname}`,
      changes: [{ op: "upsert_route", spec: nextSpec() }],
    });
  }, [rate, onClose, actions, route.spec.hostname, nextSpec]);

  const changedKey = changedList.join("|");
  const discardRef = useRef(discardDraft);
  discardRef.current = discardDraft;
  const previewRef = useRef(previewChanges);
  previewRef.current = previewChanges;

  useEffect(() => {
    onDirty?.(changed);
  }, [changed, onDirty]);

  useEffect(() => {
    if (!fullPage) return;
    if (!changed) {
      setActiveDraft(null);
      return;
    }
    const list = changedKey ? changedKey.split("|") : [];
    setActiveDraft({
      scopeKey: `domain:${route.spec.hostname}`,
      objectLabel: `域名 ${route.spec.hostname}`,
      count: list.length,
      sections: list,
      onDiscard: () => discardRef.current(),
      onPreview: () => previewRef.current(),
      showGoEdit: tab !== "settings",
      onGoEdit: () => setTab("settings"),
      matchesNextPath: (nextPath) =>
        nextPath.split("?")[0] === `/domains/${encodeURIComponent(route.spec.hostname)}`,
    });
  }, [
    fullPage,
    changed,
    changedKey,
    route.spec.hostname,
    tab,
    setTab,
    setActiveDraft,
  ]);

  useEffect(() => () => setActiveDraft(null), [setActiveDraft]);

  const diagnosis = diagnosisOf(status, route.spec.hostname);
  const { tone: diagTone, text: diagText } = routeTone(diagnosis);
  const cert = diagnosis?.cert_expires;
  const days = cert ? Math.floor((new Date(cert).getTime() - Date.now()) / 86400000) : 0;
  const accessLabel =
    route.spec.sso?.mode === "oidc"
      ? "OIDC 登录"
      : route.spec.sso?.public
        ? "公开 · 代登录"
        : route.spec.sso
          ? "门禁（Wharf 登录）"
          : route.spec.oidc_bearer
            ? "API 令牌代换"
            : route.spec.auth
              ? "账号密码"
              : "不保护";
  const pathText = (f: PathRoute) =>
    f.service ? (f.port ? `${f.service}:${f.port}` : f.service) : f.upstream;

  const accessLogsText = useMemo(() => {
    if (!accessLogs) return "# 加载访问日志中…";
    if (accessLogs.missing) return "# 网关暂未收集到该域名的访问日志";
    if (!accessLogs.entries.length) return "# 最近暂无匹配的访问记录";
    return accessLogs.entries
      .map((e) => `${formatLogTimestamp(e.ts, true)}  ${e.status}  ${e.method} ${e.path}${e.query ? `?${e.query}` : ""}  ${e.client_ip}  ${e.duration_ms}ms`)
      .join("\n");
  }, [accessLogs]);

  const overviewBody = (
    <div className={fullPage ? "grid grid-cols-1 lg:grid-cols-3 gap-4 items-start" : "space-y-4"}>
      <div className={fullPage ? "lg:col-span-2 min-w-0 space-y-4" : "space-y-4"}>
        <DomainHealthChain route={route} status={status} />

        {!cert && liveGw?.spec.kind === "caddy" && (liveGw.spec.tls ?? "auto") === "auto" && (
          <CertProgress hostname={route.spec.hostname} />
        )}

        <Card className="gap-0">
          <div className="px-5 pt-4">
            <h2 className="text-title font-semibold">流量</h2>
            <p className="text-body text-muted-foreground mt-0.5">今日</p>
          </div>
          <div className="px-5 pt-3 pb-5 grid grid-cols-2 sm:grid-cols-4 gap-3">
            {(
              [
                ["请求", trafficRow ? trafficRow.reqs.toLocaleString("zh-CN") : "0"],
                ["P95 延迟", trafficRow?.p95_ms != null ? `${Math.round(trafficRow.p95_ms)} ms` : "—"],
                ["出错", trafficRow ? `${trafficRow.err_pct.toFixed(2)}%` : "0%"],
                ["流量", trafficRow ? bytes(trafficRow.bytes_total) : "0 B"],
              ] as const
            ).map(([k, v]) => (
              <div key={k} className="rounded-lg border bg-background/40 p-3">
                <div className="text-meta text-muted-foreground">{k}</div>
                <div className="mt-0.5 text-[1.125rem] font-semibold tabular-nums">{v}</div>
              </div>
            ))}
          </div>
        </Card>

        {liveGateway && (
          <Card className="gap-0">
            <div className="flex items-center justify-between px-5 pt-4 pb-2">
              <h2 className="text-title font-semibold">最近访问</h2>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground -mr-2"
                onClick={() => setTab("logs")}
              >
                全部
              </Button>
            </div>
            <pre className="px-5 pb-4 font-mono text-meta leading-5 text-muted-foreground overflow-x-auto whitespace-pre">
              {accessLogs?.entries?.length
                ? accessLogs.entries
                    .slice(0, 6)
                    .map((e) => `${formatLogTimestamp(e.ts, true)}  ${e.status}  ${e.duration_ms}ms  ${e.method}  ${e.path}${e.query ? `?${e.query}` : ""}  ${e.client_ip}`)
                    .join("\n")
                : accessLogs
                  ? "暂无最近访问记录"
                  : "加载中…"}
            </pre>
          </Card>
        )}
      </div>

      <div className="min-w-0 space-y-4">
        <Card className="gap-0">
          <div className="flex items-center justify-between px-5 pt-4 pb-2">
            <h2 className="text-title font-semibold">基本信息</h2>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground -mr-2"
              onClick={() => setDialog("target")}
            >
              修改
            </Button>
          </div>
          <dl className="px-5 pb-4 text-body divide-y">
            {(
              [
                [
                  isRedirect ? "跳转到" : "指向",
                  isRedirect ? (
                    <span className="break-all font-mono text-meta">{redirectUrl}</span>
                  ) : target.kind === "service" ? (
                    <Link
                      className="font-mono text-meta hover:underline"
                      to={`/services/${encodeURIComponent(target.service)}`}
                    >
                      {target.service}
                      {target.port ? `:${target.port}` : ""}
                    </Link>
                  ) : (
                    <span className="break-all font-mono text-meta">{targetText(target)}</span>
                  ),
                ],
                ...(!isRedirect && sameTarget(target, savedTarget) && route.upstream
                  ? ([["上游地址", <span className="break-all font-mono text-meta">{route.upstream}</span>]] as const)
                  : []),
                [
                  "入口",
                  route.gateway ? (
                    <span className="inline-flex flex-wrap items-center justify-end gap-1 font-mono text-meta">
                      <Link
                        className="hover:underline"
                        to={`/gateways/${encodeURIComponent(route.gateway)}`}
                      >
                        {route.gateway}
                      </Link>
                      {route.spec.backup_gateway && (
                        <>
                          <span className="text-muted-foreground">/ 备</span>
                          <Link
                            className="hover:underline"
                            to={`/gateways/${encodeURIComponent(route.spec.backup_gateway)}`}
                          >
                            {route.spec.backup_gateway}
                          </Link>
                        </>
                      )}
                      {route.on_backup && liveGateway && (
                        <Tag tone="info">当前走 {liveGateway}</Tag>
                      )}
                    </span>
                  ) : (
                    "-"
                  ),
                ],
                [
                  "网关类型",
                  liveGw?.spec.kind === "cloudflare_tunnel" ? "Cloudflare 隧道" : "Caddy",
                ],
                ["走法", hopOf(route, status).text],
                [
                  "证书",
                  cert ? (
                    <span className={days < 14 ? "text-warning" : ""}>
                      剩 {days} 天（{new Date(cert).toLocaleDateString("zh-CN")}）
                    </span>
                  ) : liveGw?.spec.kind === "caddy" && (liveGw.spec.tls ?? "auto") === "auto" ? (
                    "申请中或未检测到"
                  ) : (
                    "-"
                  ),
                ],
                ["保护", accessLabel],
                ...(route.spec.internal ? ([["范围", "只在内网"]] as const) : []),
              ] as [string, React.ReactNode][]
            ).map(([k, v]) => (
              <div key={k} className="flex items-start justify-between gap-4 py-2">
                <dt className="text-muted-foreground shrink-0">{k}</dt>
                <dd className="text-right min-w-0">{v}</dd>
              </div>
            ))}
          </dl>
        </Card>

        <Card className="gap-0">
          <ResourceNote
            title="备忘"
            path={`/api/routes/${encodeURIComponent(route.spec.hostname)}/note`}
            value={route.note}
          />
        </Card>
      </div>
    </div>
  );

  const logsBody = (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs text-muted-foreground">
            {liveGateway
              ? `来自网关 ${liveGateway} 的访问日志（host=${route.spec.hostname}）`
              : "当前路由未绑定网关"}
          </span>
          {liveGateway && (
            <Segmented
              value={logStatus}
              onChange={(v) => setLogStatus(v as "" | "401,403" | "429" | "4xx" | "5xx")}
              options={[
                ["", "全部"],
                ["401,403", "401/403"],
                ["429", "429"],
                ["4xx", "4xx"],
                ["5xx", "5xx"],
              ]}
            />
          )}
        </div>
        {liveGateway && (
          <Button type="button" variant="outline" size="xs" onClick={refreshLogs}>
            <RefreshCwIcon className="size-3" />
            刷新
          </Button>
        )}
      </div>
      <ErrorNote error={accessLogsError} />
      {accessLogs?.top_ips && accessLogs.top_ips.length > 0 && (
        <Panel className="p-3 space-y-2">
          <div className="text-xs font-medium text-muted-foreground">
            来源 IP 排行（{logStatus || "全部状态"}）
          </div>
          <div className="flex flex-wrap gap-2">
            {accessLogs.top_ips.slice(0, 8).map((item) => (
              <div
                key={item.ip}
                className="flex items-center gap-2 rounded-lg border bg-background px-2.5 py-1.5 text-xs"
              >
                <span className="font-mono font-medium">{item.ip}</span>
                <span className="tabular-nums text-muted-foreground">
                  {item.total > 0 ? `${item.matched}/${item.total}` : item.matched} 次
                </span>
                {item.protected_reason ? (
                  <span className="inline-flex items-center gap-1 rounded bg-emerald-500/10 px-1.5 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-300">
                    <ShieldCheckIcon className="size-3" />
                    {item.protected_reason}
                  </span>
                ) : (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    onClick={() =>
                      setQuickBan({
                        ip: item.ip,
                        scopeKind: "route",
                        scopeTarget: route.spec.hostname,
                        reason: buildDomainBanReason(item.matched, logStatus),
                        hosts: [route.spec.hostname],
                      })
                    }
                  >
                    <ShieldBanIcon className="size-3" />
                    封禁
                  </Button>
                )}
              </div>
            ))}
          </div>
        </Panel>
      )}
      <LogTextBox
        title="访问日志"
        text={accessLogsText}
        filename={`${route.spec.hostname}-access.log`}
        heightClass={FILL_LOG}
      />
      <QuickBanDialog
        target={quickBan}
        onClose={() => setQuickBan(null)}
        onDone={refreshLogs}
      />
    </div>
  );

  const accessBody = (
    <div className="space-y-4">
      <Panel className="flex flex-col gap-3 p-4 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldCheckIcon className="size-4 text-muted-foreground shrink-0" />
          <span className="flex-1">
            {route.spec.sso?.mode === "oidc"
              ? route.spec.sso.public
                ? "公开 · OIDC 登录"
                : "门禁 · OIDC 登录"
              : route.spec.sso?.public
                ? "公开 · 代登录入口"
                : route.spec.sso
                  ? "门禁 · 用 Wharf 登录"
                  : route.spec.oidc_bearer
                    ? "API 令牌代换（OIDC Bearer）"
                    : route.spec.auth
                      ? "账号密码"
                      : "不保护"}
          </span>
          {savedGw?.spec.kind === "cloudflare_tunnel" ? (
            <span className="text-muted-foreground">隧道入口暂不支持访问保护</span>
          ) : (
            <Button variant="outline" size="sm" onClick={() => setGateOpen(true)}>
              设置访问保护
            </Button>
          )}
        </div>

        {route.spec.sso?.mode === "login" && (
          <div className="grid gap-1.5 border-t pt-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex-1">
                {route.spec.sso.login?.script
                  ? `代登录 · 脚本（${route.spec.sso.login.script.runtime}）`
                  : `代登录 · ${route.spec.sso.login?.steps.length ?? 0} 步`}
              </span>
              <Button size="sm" variant="outline" disabled={testing} onClick={testLogin}>
                测试代登录
              </Button>
              <Button size="sm" variant="outline" disabled={refreshingSso} onClick={refreshSsoSession}>
                {refreshingSso ? "刷新中…" : "刷新会话"}
              </Button>
              <a
                className="text-xs underline"
                href={`https://${route.spec.hostname}/_wharf/login`}
                target="_blank"
                rel="noreferrer"
              >
                {route.spec.sso.public ? "进入后台" : "重新登录"}
              </a>
            </div>
            {route.spec.sso.login?.use_account && (
              <>
                <ErrorNote error={accountError} />
                {account ? (
                  <p className="break-all text-xs">
                    使用账号{" "}
                    <Link
                      className="text-primary hover:underline font-mono"
                      to={`/domains?tab=gate&sub=accounts&account=${encodeURIComponent(account.name)}`}
                    >
                      {account.name}
                    </Link>
                    （{account.username}
                    {otherDomainCount > 0 ? ` · 还用于 ${otherDomainCount} 个域名` : ""}）
                  </p>
                ) : (
                  accounts &&
                  !accountError && (
                    <p className="text-xs text-destructive">
                      没有默认账号，代登录会失败{" "}
                      <Link
                        className="text-primary hover:underline"
                        to={`/domains?tab=gate&sub=accounts&hostname=${encodeURIComponent(route.spec.hostname)}`}
                      >
                        去关联
                      </Link>
                    </p>
                  )
                )}
                {accounts && accounts.length > 0 && !accountError && (
                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    <div className="min-w-44 max-w-64">
                      <AppSelect
                        value={activeAccountChoice}
                        onValueChange={setPickedAccount}
                        placeholder="选择默认账号"
                        options={accounts.map((a) => ({
                          value: a.name,
                          label: `${a.name}（${a.username}）`,
                        }))}
                      />
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!activeAccountChoice || activeAccountChoice === (account?.name ?? "")}
                      onClick={() =>
                        actions.plan({
                          title: `绑定 ${route.spec.hostname} 的代登录默认账号`,
                          changes: [
                            {
                              op: "upsert_route",
                              spec: route.spec,
                              sso_account: activeAccountChoice,
                            },
                          ],
                        })
                      }
                    >
                      {account ? "切换账号" : "绑定账号"}
                    </Button>
                  </div>
                )}
              </>
            )}
            {route.sso_login && (() => {
              const ssoAgo = formatAgo(route.sso_login.at);
              return (
                <span className="break-all text-xs text-muted-foreground">
                  {route.sso_login.ok
                    ? `上次登录${ssoAgo ? ` ${ssoAgo}` : ""}，成功`
                    : `上次登录失败：${route.sso_login.error ?? "登录失败"}`}
                </span>
              );
            })()}
          </div>
        )}

        {route.spec.sso?.mode === "oidc" && (
          <div className="border-t pt-3">
            <OidcClient hostname={route.spec.hostname} />
          </div>
        )}

        {route.spec.sso?.mode === "header" && (
          <span className="break-all text-xs text-muted-foreground">
            向应用传递用户名请求头（{route.spec.sso.header ?? "Remote-User"}）
          </span>
        )}
        {route.spec.sso?.trust_internal && (
          <span className="text-xs text-muted-foreground">组网内访问免登录</span>
        )}
        {!!route.spec.sso?.skip_paths?.length && (
          <span className="break-all font-mono text-xs text-muted-foreground">
            豁免路径：{route.spec.sso.skip_paths.join("、")}
          </span>
        )}
        {route.spec.oidc_bearer && (
          <div className="space-y-1.5 border-t pt-3 text-xs text-muted-foreground">
            <div>透传非 JWT 凭证：{route.spec.oidc_bearer.passthrough ? "已开启" : "已关闭"}</div>
            {Object.keys(route.spec.oidc_bearer.clients ?? {}).length > 0 ? (
              <div className="space-y-1 font-mono">
                {Object.entries(route.spec.oidc_bearer.clients ?? {}).map(([cid, secret]) => (
                  <div key={cid} className="break-all">
                    {cid} → {secret}
                  </div>
                ))}
              </div>
            ) : (
              <div>已映射客户端：0</div>
            )}
          </div>
        )}
      </Panel>

      {route.spec.sso && !route.spec.sso.public && (
        <Panel className="space-y-2 p-4 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-medium text-sm">门禁密钥与临时通行链接</span>
            <Link className="text-primary hover:underline" to="/domains?tab=gate&sub=keys">
              前往门禁管理 →
            </Link>
          </div>
          <div className="text-muted-foreground">
            绑定此域名的门禁密钥：{matchingKeys.length ? matchingKeys.map((k) => k.name).join("、") : "无"}
            {" · "}
            有效通行链接：{matchingPasses.length} 条
          </div>
        </Panel>
      )}
    </div>
  );

  const [settingsMode, setSettingsMode] = useState<"form" | "json">("form");
  const [toolsEl, setToolsEl] = useState<HTMLElement | null>(null);
  useEffect(() => {
    if (fullPage && tab === "settings") {
      setToolsEl(document.getElementById("detail-tab-tools"));
    }
  }, [fullPage, tab]);

  const settingsTools =
    fullPage && tab === "settings" && toolsEl
      ? createPortal(
          <Segmented
            value={settingsMode}
            onChange={setSettingsMode}
            options={[
              ["form", "表单"],
              ["json", "JSON"],
            ]}
          />,
          toolsEl,
        )
      : null;

  const settingsBody = settingsMode === "json" ? (
    <>
      {settingsTools}
      <Panel>
        <div className="flex items-center justify-between border-b px-4 py-2.5 text-body">
          <span className="font-mono text-meta text-muted-foreground">
            {route.spec.hostname}.json
          </span>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            onClick={() => {
              navigator.clipboard?.writeText(JSON.stringify(nextSpec(), null, 2));
              toast.success("已复制");
            }}
          >
            复制 JSON
          </Button>
        </div>
        <div className="p-3">
          <JsonCodeBlock
            lang="json"
            code={JSON.stringify(nextSpec(), null, 2)}
            maxHeightClass="max-h-[70vh]"
          />
        </div>
      </Panel>
    </>
  ) : (
    <>
      {settingsTools}
      <AnchorSettingsLayout
        sections={[
          ...(isRedirect ? [] : [{ id: "paths", label: "按路径转发" }]),
          { id: "gateway", label: "入口与网络" },
          { id: "protect", label: "防护与限速" },
          ...(isRedirect
            ? []
            : [
                { id: "inject", label: "网页脚本" },
                { id: "caddy", label: "Caddy 配置" },
              ]),
          { id: "danger", label: "删除" },
        ]}
      >
      {!isRedirect && (
        <section id="paths" className={FORM_SECTION}>
          <SectionTitle
            count={forwards.length || undefined}
            action={
              !tunnel && (
                <Button variant="outline" size="xs" onClick={() => setDialog("path")}>
                  加路径
                </Button>
              )
            }
          >
            按路径转发
          </SectionTitle>
          <Panel className="text-body">
            {tunnel ? (
              <div className="px-5 py-4 text-muted-foreground">隧道入口不支持按路径转发</div>
            ) : forwards.length ? (
              <div className="divide-y">
                {[...forwards]
                  .sort((a, b) => a.path.localeCompare(b.path))
                  .map((f) => (
                    <div key={f.path} className="flex items-center gap-3 px-5 py-3">
                      <span className="shrink-0 font-mono text-meta">{f.path}</span>
                      <span className="text-muted-foreground">→</span>
                      <span className="min-w-0 flex-1 break-all font-mono text-meta">{pathText(f)}</span>
                      <Button
                        variant="ghost"
                        size="xs"
                        className="text-muted-foreground"
                        onClick={() => setForwards(forwards.filter((v) => v.path !== f.path))}
                      >
                        移除
                      </Button>
                    </div>
                  ))}
              </div>
            ) : (
              <div className="px-5 py-4 text-muted-foreground">
                所有路径都转给{target.kind === "service" ? "这个服务" : "这个地址"}
              </div>
            )}
          </Panel>
        </section>
      )}

      <section id="gateway" className={FORM_SECTION}>
        <SectionTitle>入口与网络</SectionTitle>
        <Panel className="divide-y text-body">
          <div className="px-5 py-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="入口" htmlFor="route-gateway">
              <AppSelect
                id="route-gateway"
                value={gw}
                onValueChange={setGw}
                className="w-full"
                options={status.gateways.map((g) => {
                  const off =
                    g.spec.kind === "cloudflare_tunnel" &&
                    g.name !== route.gateway &&
                    blockers.length > 0;
                  return {
                    value: g.name,
                    label: `${g.name} · ${g.spec.kind === "cloudflare_tunnel" ? "Cloudflare 隧道" : "Caddy"} · ${g.spec.server}${g.spec.default ? " · 默认" : ""}`,
                    disabled: off,
                    hint: off ? `不支持：${blockers.join("、")}` : undefined,
                  };
                })}
              />
            </Field>
            {(choices.length > 0 || route.spec.backup_gateway) && (
              <Field label="备用入口" htmlFor="backup-gateway">
                <AppSelect
                  id="backup-gateway"
                  value={backupNow || "__none__"}
                  onValueChange={(v) => setBackup(v === "__none__" ? "" : v)}
                  className="w-full"
                  options={[
                    { value: "__none__", label: "无" },
                    ...choices.map((g) => {
                      const off =
                        g.spec.kind === "cloudflare_tunnel" &&
                        g.name !== route.spec.backup_gateway &&
                        blockers.length > 0;
                      return {
                        value: g.name,
                        label: `${g.name}（${g.spec.server}）`,
                        disabled: off,
                        hint: off ? `不支持：${blockers.join("、")}` : undefined,
                      };
                    }),
                  ]}
                />
              </Field>
            )}
          </div>
          {!isRedirect && (
            <Line label="只在内网访问">
              <Switch
                checked={internal}
                disabled={tunnel}
                onCheckedChange={(v) => setInternal(v === true)}
                aria-label="只在内网访问"
              />
            </Line>
          )}
          {(route.core || coreMeshOnly) && (
            <Line label="控制面页面只在组网内打开">
              <Switch
                checked={coreMeshOnly}
                disabled={tunnel && !coreMeshOnly}
                onCheckedChange={(v) => setCoreMeshOnly(v === true)}
                aria-label="控制面页面只在组网内打开"
              />
            </Line>
          )}
          <Line label="仅允许 Cloudflare 回源">
            <Switch
              checked={cfOriginOnly}
              disabled={tunnel && !cfOriginOnly}
              onCheckedChange={(v) => setCfOriginOnly(v === true)}
              aria-label="仅允许 Cloudflare 回源"
            />
          </Line>
          {target.kind === "service" && !isRedirect && !tunnel && (
            <Line label="总是走反向隧道">
              <Switch
                checked={link === "tunnel"}
                onCheckedChange={(v) => setLink(v === true ? "tunnel" : undefined)}
                aria-label="总是走反向隧道"
              />
            </Line>
          )}
        </Panel>
      </section>

      <section id="protect" className={FORM_SECTION}>
        <SectionTitle>防护与限速</SectionTitle>
        <Panel className="divide-y text-body">
          {!isRedirect &&
            (tunnel ? (
              <div className="px-5 py-4 text-muted-foreground">
                隧道入口不支持限速和拦截扫描
              </div>
            ) : (
              <>
                <Line label="限速">
                  <span className="flex items-center gap-3">
                    {rate !== null && (
                      <span className="inline-flex items-center gap-1.5">
                        <Input
                          aria-label="限速次数"
                          className={cn(monoInput, "w-24 text-right")}
                          type="number"
                          min={10}
                          max={100000}
                          value={rate}
                          onChange={(e) => setRate(Number(e.target.value))}
                        />
                        <span className="text-meta text-muted-foreground">次/分/IP</span>
                      </span>
                    )}
                    <Switch
                      checked={rate !== null}
                      onCheckedChange={(v) => setRate(v === true ? 600 : null)}
                      aria-label="限速"
                    />
                  </span>
                </Line>
                <Line label="拦截常见扫描">
                  <Switch
                    checked={block}
                    onCheckedChange={(v) => setBlock(v === true)}
                    aria-label="拦截常见扫描"
                  />
                </Line>
              </>
            ))}
        </Panel>
      </section>

      {!isRedirect && (
        <section id="inject" className={FORM_SECTION}>
          <SectionTitle
            action={
              !tunnel && (
                <div className="flex items-center gap-2">
                  {inject && (
                    <Button variant="ghost" size="xs" onClick={() => setInject(null)}>
                      删除
                    </Button>
                  )}
                  <Button variant="outline" size="xs" onClick={() => setDialog("inject")}>
                    {inject ? "编辑" : "添加"}
                  </Button>
                </div>
              )
            }
          >
            网页脚本
          </SectionTitle>
          {tunnel ? (
            <p className="text-sm text-muted-foreground">隧道入口不支持网页脚本</p>
          ) : inject ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Tag>{inject.paths?.length ? `路径 ${inject.paths.join("、")}` : "全站"}</Tag>
                <Tag>{inject.auth_only ? "仅已登录" : "全部访客"}</Tag>
              </div>
              <CodeBlock>{inject.js}</CodeBlock>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">未启用</p>
          )}
        </section>
      )}

      {!isRedirect && (
        <section id="caddy" className={FORM_SECTION}>
          <SectionTitle
            action={
              !tunnel && (
                <Button variant="outline" size="xs" onClick={() => setDialog("caddy")}>
                  {caddy.trim() ? "编辑" : "添加"}
                </Button>
              )
            }
          >
            Caddy 配置
          </SectionTitle>
          {tunnel ? (
            <p className="text-sm text-muted-foreground">隧道入口不支持 Caddy 配置</p>
          ) : caddy.trim() ? (
            <CodeBlock>{caddy}</CodeBlock>
          ) : (
            <p className="text-sm text-muted-foreground">没有自定义配置</p>
          )}
        </section>
      )}

      <section id="danger" className={FORM_SECTION}>
        <SectionTitle>删除</SectionTitle>
        <Panel className="flex items-center justify-between gap-3 border-destructive/30 p-5">
          <span className="text-body">移除此域名路由</span>
          <Button
            variant="destructive"
            size="sm"
            onClick={() => actions.removeRoute(route.spec.hostname)}
          >
            移除域名
          </Button>
        </Panel>
      </section>
      </AnchorSettingsLayout>
    </>
  );

  const pageOps = [
    ...routeOps,
    ...(!isRedirect
      ? [{ id: "alias", label: "加别名", icon: PlusIcon, group: "more" as const, run: () => setAliasOpen(true) }]
      : []),
    { id: "redirect", label: "跳转到这里", icon: ArrowRightIcon, group: "more" as const, run: () => setRedirectOpen(true) },
  ];

  return (
    <div className={fullPage ? "space-y-4" : "flex flex-1 flex-col overflow-hidden"}>
      {fullPage ? (
        <StickyHead>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-page font-semibold tracking-tight font-mono break-all">
                  {route.spec.hostname}
                </h1>
                {route.primary && <Tag tone="info">主域名</Tag>}
                <StatusBadge tone={diagTone}>{diagText}</StatusBadge>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground">
                <span>{isRedirect ? "跳转到" : "指向"}</span>
                {isRedirect ? (
                  <span className="font-mono text-meta">{redirectUrl}</span>
                ) : target.kind === "service" ? (
                  <Link
                    to={`/services/${encodeURIComponent(target.service)}`}
                    className="font-mono text-meta hover:text-foreground hover:underline"
                  >
                    {target.service}
                  </Link>
                ) : (
                  <span className="font-mono text-meta">{targetText(target)}</span>
                )}
                {route.gateway && (
                  <>
                    <span aria-hidden>·</span>
                    <span>入口</span>
                    <Link
                      to={`/gateways/${encodeURIComponent(route.gateway)}`}
                      className="font-mono text-meta hover:text-foreground hover:underline"
                    >
                      {route.gateway}
                    </Link>
                    {route.spec.backup_gateway && (
                      <span className="font-mono text-meta">/ {route.spec.backup_gateway}</span>
                    )}
                  </>
                )}
                <span aria-hidden>·</span>
                <Tag>{accessLabel}</Tag>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {route.url && (
                <Button asChild variant="outline" size="sm">
                  <a href={route.url} target="_blank" rel="noreferrer">
                    <ExternalLinkIcon className="size-3.5" />
                    打开
                  </a>
                </Button>
              )}
              <OpBar ops={pageOps} target={route} label={`${route.spec.hostname} 的操作`} />
            </div>
          </div>
          <Tabs value={tab} onValueChange={(v) => setTab(v as DomTab)}>
            <TabsList>
              <TabsTrigger value="overview">概览</TabsTrigger>
              <TabsTrigger value="logs">访问日志</TabsTrigger>
              <TabsTrigger value="access">放行与保护</TabsTrigger>
              <TabsTrigger value="settings">
                <span>设置</span>
                {changed && <span className="ml-1.5 size-1.5 rounded-full bg-primary" />}
              </TabsTrigger>
              <div id="detail-tab-tools" className="ml-auto flex items-center gap-2 pl-3 pb-1 shrink-0" />
            </TabsList>
          </Tabs>
        </StickyHead>
      ) : (
        <div className="border-b px-4 py-3 font-mono font-semibold">{route.spec.hostname}</div>
      )}

      <div className={fullPage ? "" : "flex-1 overflow-auto p-4"}>
        <Tabs value={tab} onValueChange={(v) => setTab(v as DomTab)}>
          <TabsContent value="overview" className="mt-0">
            {overviewBody}
          </TabsContent>
          <TabsContent value="logs" className="mt-0">
            {logsBody}
          </TabsContent>
          <TabsContent value="access" className="mt-0">
            {accessBody}
          </TabsContent>
          <TabsContent
            value="settings"
            forceMount
            className={tab === "settings" ? "mt-0" : "hidden"}
          >
            {settingsBody}
          </TabsContent>
        </Tabs>
      </div>

      {gateOpen && <AccessProtection route={route} onClose={() => setGateOpen(false)} />}
      {dialog === "target" &&
        (isRedirect ? (
          <EditRedirectDialog
            hostname={route.spec.hostname}
            url={redirectUrl}
            onSave={setRedirectUrl}
            onClose={() => setDialog(null)}
          />
        ) : (
          <EditTargetDialog
            hostname={route.spec.hostname}
            target={target}
            onSave={setTarget}
            onClose={() => setDialog(null)}
          />
        ))}
      {dialog === "path" && (
        <AddPathDialog
          taken={forwards.map((f) => f.path)}
          onAdd={(path, t) =>
            setForwards([
              ...forwards,
              t.kind === "service"
                ? { path, service: t.service, port: t.port }
                : { path, upstream: t.upstream.trim() },
            ])
          }
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === "caddy" && (
        <CaddyDialog
          hostname={route.spec.hostname}
          value={caddy}
          onSave={setCaddy}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === "inject" && (
        <InjectDialog
          hostname={route.spec.hostname}
          value={inject}
          onSave={(next) => setInject(normalizeInject(next))}
          onClose={() => setDialog(null)}
        />
      )}
      <Dialog open={testOpen} onOpenChange={setTestOpen}>
        <DialogContent aria-describedby={undefined} className="max-h-[85vh] overflow-auto">
          <DialogHeader>
            <DialogTitle>代登录测试</DialogTitle>
          </DialogHeader>
          {testing && (
            <p className="flex items-center gap-2 text-sm" role="status">
              <Loader2Icon className="size-4 animate-spin" />
              正在登录…
            </p>
          )}
          <ErrorNote error={testError} />
          {testResult && (
            <div className="space-y-3 text-xs">
              <div className="font-medium">{testResult.ok ? "测试通过" : "测试失败"}</div>
              <Rows>
                {[...testResult.steps, ...(testResult.check ? [testResult.check] : [])].map(
                  (step, i) => (
                    <Row key={i} className="flex-wrap break-all">
                      <span>
                        {step.method === "SCRIPT"
                          ? "脚本"
                          : step.name
                            ? `${step.name}（${step.method} ${step.path}）`
                            : `${step.method} ${step.path}`}
                      </span>
                      <span>{step.method === "SCRIPT" ? (step.error ? "失败" : "成功") : step.status ?? "未响应"}</span>
                      <span>{step.ms}ms</span>
                      {step.error && <span className="text-destructive">{step.error}</span>}
                    </Row>
                  ),
                )}
              </Rows>
              {testResult.script_log && (
                <CodeBlock className="max-h-60">{testResult.script_log}</CodeBlock>
              )}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setTestOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <AddAlias route={route} open={aliasOpen} onClose={() => setAliasOpen(false)} />
      <AddRedirect
        open={redirectOpen}
        onClose={() => setRedirectOpen(false)}
        target={route.url}
        gateway={route.gateway}
      />
    </div>
  );
}

export function DomainDetailPage() {
  const { host = "" } = useParams();
  const { status } = useStatus();
  const { guardedNavigate } = useShell();
  const domHost = decodeURIComponent(host);

  if (!status) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-64 rounded-xl" />
      </div>
    );
  }

  const route = status.routes.find((r) => r.spec.hostname === domHost);
  if (!route) {
    return (
      <EmptyState
        title={`没有域名 ${domHost}`}
        description="路由可能已删除或尚未添加。"
        action={<BackLink label="返回域名列表" onClick={() => guardedNavigate("/domains")} />}
      />
    );
  }

  return (
    <DomainDetailContent
      key={route.id}
      route={route}
      status={status}
      fullPage
      onClose={() => {}}
    />
  );
}
