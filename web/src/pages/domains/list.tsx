import { CloudIcon, SearchIcon } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Empty, StatusBadge } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { diagnosisOf, routeTone } from "@/components/health";
import { OpMenu, routeOps } from "@/components/ops";
import { FilterChip } from "@/components/PageHeader";
import { isShare, shareExpired } from "@/components/share-list";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { normalizeHost } from "@/lib/serviceDomains";
import { useShell } from "@/store/shell-store";
import type { RouteView, Status } from "@/types";

export type DomSub = "all" | "domains" | "dns" | "shares";

interface DomainRow {
  key: string;
  hostname: string;
  route?: RouteView;
  edge?: string;
  primary?: boolean;
  share?: boolean;
  expired?: boolean;
  certDays?: number;
  isBad?: boolean;
}

function protectionLabel(route?: RouteView): string {
  if (!route) return "—";
  if (route.spec.sso?.mode === "oidc") return "OIDC";
  if (route.spec.sso?.public) return "公开";
  if (route.spec.sso) return "门禁";
  if (route.spec.oidc_bearer) return "OIDC Bearer";
  if (route.spec.auth) return "账号密码";
  return "不保护";
}

export function DomainList({
  status,
  add,
  kind,
  onKind,
}: {
  status: Status;
  add: React.ReactNode;
  kind: "all" | "domains";
  onKind: (sub: DomSub) => void;
}) {
  const { guardedNavigate } = useShell();
  const actions = useActions();
  const [params, setParams] = useSearchParams();
  const urlQuery = params.get("q") ?? "";
  const [query, setQuery] = useState(urlQuery);
  useEffect(() => {
    setQuery(urlQuery);
  }, [urlQuery]);
  const [certSoon, setCertSoon] = useState(false);
  const [onlyFailover, setOnlyFailover] = useState(false);
  const [problems, setProblems] = useState(false);
  const gateway = params.get("gateway") ?? "";

  const rows = useMemo<DomainRow[]>(() => {
    const regularRoutes: DomainRow[] = status.routes
      .filter((r) => kind === "all" || !isShare(r))
      .map((route) => {
        const share = isShare(route);
        const d = diagnosisOf(status, route.spec.hostname);
        const certDays = d?.cert_expires
          ? Math.floor((Date.parse(d.cert_expires) - Date.now()) / 86400000)
          : route.probe?.cert_days;
        const t = routeTone(d).tone;
        const isBad = t === "bad" || t === "warn";
        return {
          key: `r:${route.spec.hostname}`,
          hostname: route.spec.hostname,
          route,
          primary: Boolean(route.primary),
          share,
          expired: share && shareExpired(route),
          certDays,
          isBad,
        };
      });

    const edgeRows: DomainRow[] = (status.edge_apps ?? []).flatMap((app) =>
      (app.spec.domains ?? []).map((hostname) => ({
        key: `e:${app.name}:${hostname}`,
        hostname,
        edge: app.name,
        primary: Boolean(app.spec.primary_domain) && normalizeHost(app.spec.primary_domain) === normalizeHost(hostname),
      })),
    );

    return [...regularRoutes, ...edgeRows].sort(
      (a, b) =>
        Number(Boolean(b.isBad)) - Number(Boolean(a.isBad)) ||
        a.hostname.localeCompare(b.hostname),
    );
  }, [status, kind]);

  const soonCount = rows.filter(
    (r) => r.certDays != null && r.certDays < 20,
  ).length;
  const failCount = rows.filter((r) => Boolean(r.route?.on_backup)).length;
  const problemCount = rows.filter((r) => Boolean(r.isBad)).length;

  const filtered = rows.filter((r) => {
    if (
      gateway &&
      (r.edge ? gateway !== "cloudflare" : r.route?.gateway !== gateway)
    ) {
      return false;
    }
    if (certSoon && !(r.certDays != null && r.certDays < 20)) return false;
    if (onlyFailover && !r.route?.on_backup) return false;
    if (problems && !r.isBad) return false;
    const kw = query.trim().toLowerCase();
    if (!kw) return true;
    return [
      r.hostname,
      r.edge,
      r.route?.spec.service,
      r.route?.spec.upstream,
      r.route?.spec.redirect,
      r.route?.gateway,
    ].some((v) => v?.toLowerCase().includes(kw));
  });

  const selectGw = (value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set("gateway", value);
    else next.delete("gateway");
    setParams(next, { replace: true });
  };

  if (!rows.length) {
    return (
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <Segmented
            value={kind}
            onChange={(v) => onKind(v as DomSub)}
            options={[
              ["all", "全部"],
              ["domains", "域名"],
              ["dns", "仅 DNS"],
              ["shares", "临时分享"],
            ]}
          />
        </div>
        <Empty
          action={
            status.gateways.length ? (
              add
            ) : (
              <Button onClick={() => setParams({ tab: "entries", new: "1" })}>
                新建入口
              </Button>
            )
          }
        >
          {status.gateways.length ? "还没有域名" : "还没有域名。先建一个入口"}
        </Empty>
      </div>
    );
  }

  const cols: Col<DomainRow>[] = [
    {
      key: "host",
      header: "域名",
      width: "w-[30%]",
      cell: (r) => (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <span
            className={
              r.expired
                ? "font-mono font-medium text-muted-foreground line-through"
                : "font-mono font-medium"
            }
          >
            {r.hostname}
          </span>
          {r.primary && <Tag tone="info">主域名</Tag>}
          {r.edge && <Tag>边缘</Tag>}
          {r.share && <Tag tone="info">临时分享</Tag>}
          {r.route?.on_backup && (
            <Tag tone="danger">
              已切到 {r.route.spec.backup_gateway || "备用"}
            </Tag>
          )}
        </span>
      ),
    },
    {
      key: "target",
      header: "指向",
      width: "w-[22%]",
      cell: (r) =>
        r.edge ? (
          <Link
            to={`/edge/${encodeURIComponent(r.edge)}`}
            className="inline-flex items-center gap-1 font-mono text-meta text-muted-foreground hover:text-foreground hover:underline"
            onClick={(e) => e.stopPropagation()}
          >
            <CloudIcon className="size-3.5 shrink-0" />
            {r.edge}
          </Link>
        ) : r.route?.spec.service ? (
          <Link
            to={`/services/${encodeURIComponent(r.route.spec.service)}`}
            onClick={(e) => e.stopPropagation()}
            className="font-mono text-meta text-muted-foreground hover:text-foreground hover:underline"
          >
            {r.route.spec.service}
          </Link>
        ) : (
          <span className="block max-w-52 truncate font-mono text-meta text-muted-foreground">
            {r.route?.spec.redirect
              ? `跳到 ${r.route.spec.redirect}`
              : r.route?.spec.upstream || "—"}
          </span>
        ),
    },
    {
      key: "gw",
      header: "入口",
      width: "w-[16%]",
      show: "hidden xl:table-cell",
      cell: (r) =>
        r.edge ? (
          <span className="font-mono text-meta text-muted-foreground whitespace-nowrap">
            Cloudflare
          </span>
        ) : r.share && r.route?.spec.expires_at ? (
          <span className="text-meta text-muted-foreground whitespace-nowrap">
            {r.expired
              ? "已失效"
              : `${new Date(r.route.spec.expires_at).toLocaleDateString("zh-CN")}到期`}
          </span>
        ) : (
          <span className="font-mono text-meta text-muted-foreground whitespace-nowrap">
            {r.route?.gateway ?? "—"}
            {r.route?.spec.backup_gateway
              ? ` / ${r.route.spec.backup_gateway}`
              : ""}
          </span>
        ),
    },
    {
      key: "prot",
      header: "保护",
      width: "w-[14%]",
      cell: (r) => (
        <span className="text-muted-foreground whitespace-nowrap">
          {protectionLabel(r.route)}
        </span>
      ),
    },
    {
      key: "cert",
      header: "证书",
      cell: (r) =>
        r.certDays != null ? (
          <span className="whitespace-nowrap">
            <StatusBadge
              tone={
                r.certDays < 7 ? "bad" : r.certDays < 20 ? "warn" : "ok"
              }
            >
              {r.certDays < 0 ? "已到期" : `剩 ${r.certDays} 天`}
            </StatusBadge>
          </span>
        ) : r.route?.probe && !r.route.probe.ok ? (
          <StatusBadge tone="bad">打不开</StatusBadge>
        ) : (
          <span className="text-muted-foreground">—</span>
        ),
    },
    {
      key: "op",
      header: "",
      right: true,
      bare: true,
      cell: (r) =>
        r.share && r.route ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-destructive"
            onClick={(e) => {
              e.stopPropagation();
              actions.removeRoute(r.hostname);
            }}
          >
            {r.expired ? "删除" : "撤销"}
          </Button>
        ) : r.route ? (
          <span onClick={(e) => e.stopPropagation()}>
            <OpMenu
              ops={routeOps}
              target={r.route}
              label={`${r.hostname} 的操作`}
              size="icon-sm"
            />
          </span>
        ) : null,
    },
  ];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Segmented
          value={kind}
          onChange={(v) => onKind(v as DomSub)}
          options={[
            ["all", "全部"],
            ["domains", "域名"],
            ["dns", "仅 DNS"],
            ["shares", "临时分享"],
          ]}
        />
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            aria-label="搜索域名或目标"
            placeholder="搜索"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="h-8 pl-8 text-body"
          />
        </div>
        <AppSelect
          ariaLabel="按入口筛选"
          value={gateway || "__all__"}
          onValueChange={(v) => selectGw(v === "__all__" ? "" : v)}
          className="w-36"
          options={[
            { value: "__all__", label: "全部入口" },
            ...status.gateways.map((g) => ({ value: g.name, label: g.name })),
            ...(status.edge_apps?.length
              ? [{ value: "cloudflare", label: "Cloudflare" }]
              : []),
          ]}
        />
        {soonCount > 0 && (
          <FilterChip active={certSoon} onClick={() => setCertSoon((v) => !v)}>
            证书快到期 {soonCount}
          </FilterChip>
        )}
        {failCount > 0 && (
          <FilterChip
            active={onlyFailover}
            onClick={() => setOnlyFailover((v) => !v)}
          >
            已切备 {failCount}
          </FilterChip>
        )}
        {problemCount > 0 && (
          <FilterChip active={problems} onClick={() => setProblems((v) => !v)}>
            有问题 {problemCount}
          </FilterChip>
        )}
      </div>

      <DataTable
        fill
        rows={filtered}
        rowKey={(r) => r.key}
        empty={<EmptyState title="没有符合条件的域名" />}
        onRowClick={(r) =>
          guardedNavigate(
            r.edge
              ? `/edge/${encodeURIComponent(r.edge)}`
              : `/domains/${encodeURIComponent(r.hostname)}`,
          )
        }
        cols={cols}
      />
    </div>
  );
}
