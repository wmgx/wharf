import { useMemo, useState } from "react";
import { ArrowRight, ArrowRightIcon, Bookmark, CheckIcon, ChevronDown, ExternalLink, Layers, PlusIcon, Search, SlidersHorizontal, X } from "lucide-react";
import { usePoll } from "@/api";
import { AddRoute } from "@/components/add-route";
import { alertDestination } from "@/components/AlertActions";
import { CardsSkeleton, Dot, Mark, type Tone } from "@/components/common";
import { diagnosisOf, routeTone, serviceTruth } from "@/components/health";
import { issueDestination, useIssues } from "@/components/issues";
import { Panel, Tip } from "@/components/kit";
import { StatusDot } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { summarizeInbox } from "@/lib/alertView";
import { primaryEdgeUrl, serviceRegularRoutes, sortEdgeDomains } from "@/lib/serviceDomains";
import { cn, openExternal } from "@/lib/utils";
import { accountLabel } from "@/lib/accountLabel";
import { useStatus } from "@/status";
import { useShell } from "@/store/shell-store";
import type { AccountView, AlertsView, BookmarkView, HandoffView, Status, TokenView } from "@/types";
import { edgeTone } from "./edge";
import { HomeBookmarks, bookmarkGroups } from "./home-bookmarks";

interface LaunchItem {
  id: string;
  name: string;
  displayName: string;
  group: string;
  server: string;
  url?: string;
  address?: string;
  tone: Tone;
  text: string;
  detailPath: string;
  search: string;
  hidden?: boolean;
}

type GroupEntry =
  | { isGroup: false; item: LaunchItem }
  | {
      isGroup: true;
      groupName: string;
      members: LaunchItem[];
      tone: Tone;
      subText: string;
      managePath: string;
    };

export function Home() {
  const { status } = useStatus();
  const { guardedNavigate, setNewService } = useShell();
  const allIssues = useIssues();
  const alerts = usePoll<AlertsView>("/api/alerts", 30000).data;
  const attentionEntries = useMemo(
    () => summarizeInbox(alerts, allIssues, status?.routes).attentionEntries,
    [alerts, allIssues, status?.routes],
  );
  const handoffs = usePoll<HandoffView[]>("/api/kb/handoffs?status=open&limit=5", 60000).data ?? [];

  const [query, setQuery] = useState("");
  const [openGroup, setOpenGroup] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [bookmarksOpen, setBookmarksOpen] = useState(false);

  const bookmarks = status?.bookmarks ?? [];
  const q = query.trim().toLowerCase();

  const { data: accounts } = usePoll<AccountView[]>(status?.edge_apps?.length ? "/api/accounts" : null, 60000);
  const items: LaunchItem[] = useMemo(() => {
    if (!status) return [];
    const order: Record<Tone, number> = { bad: 0, warn: 1, ok: 2, idle: 3 };
    const svcs: LaunchItem[] = status.services.map((svc) => {
      const regularRoutes = serviceRegularRoutes(status, svc);
      const allRoutes = status.routes.filter((r) => r.spec.service === svc.name);
      const addresses = Object.values(svc.addresses);
      const { tone, text, detail } = serviceTruth(svc, status);
      return {
        id: `svc:${svc.name}`,
        name: svc.name,
        displayName: svc.spec.display_name || svc.name,
        group: svc.spec.group || "",
        server: svc.spec.server,
        url: regularRoutes[0]?.url,
        address: addresses[0],
        tone,
        text: detail ? `${text} · ${detail}` : text,
        detailPath: `/services/${encodeURIComponent(svc.name)}`,
        hidden: svc.spec.hidden,
        search: [svc.name, svc.spec.display_name ?? "", svc.spec.group ?? "", svc.spec.server, ...allRoutes.map((r) => r.spec.hostname), ...addresses]
          .join(" ")
          .toLowerCase(),
      };
    });
    const edges: LaunchItem[] = (status.edge_apps ?? []).map((app) => {
      const { tone, text } = edgeTone(app.live, app.drift);
      const domains = sortEdgeDomains(app.spec.domains, app.spec.primary_domain);
      const url = primaryEdgeUrl(app);
      return {
        id: `edge:${app.name}`,
        name: app.name,
        displayName: app.name,
        group: "",
        server: accountLabel(app.spec.account, accounts),
        url,
        tone,
        text,
        detailPath: `/edge/${encodeURIComponent(app.name)}`,
        search: [app.name, ...domains, app.live?.url ?? ""].join(" ").toLowerCase(),
      };
    });
    return [...svcs, ...edges].sort((a, b) => order[a.tone] - order[b.tone] || a.displayName.localeCompare(b.displayName));
  }, [status, accounts]);

  const filteredItems = useMemo(
    () =>
      items.filter((it) => {
        if (!q && it.hidden) return false;
        return !q || it.search.includes(q);
      }),
    [items, q],
  );
  const filteredBookmarks = useMemo(
    () => (q ? bookmarks.filter(({ spec }) => [spec.title, spec.url, spec.group ?? ""].some((v) => v.toLowerCase().includes(q))) : bookmarks),
    [bookmarks, q]
  );

  const groupEntries = (list: LaunchItem[]): GroupEntry[] => {
    const buckets: Record<string, LaunchItem[]> = {};
    list.forEach((it) => {
      if (it.group) {
        buckets[it.group] = buckets[it.group] || [];
        buckets[it.group].push(it);
      }
    });
    const used = new Set<string>();
    const out: GroupEntry[] = [];
    list.forEach((it) => {
      if (it.group && buckets[it.group].length >= 2) {
        if (used.has(it.group)) return;
        used.add(it.group);
        const members = buckets[it.group];
        const bad = members.filter((m) => m.tone === "bad" || m.tone === "warn");
        const st: Tone = members.some((m) => m.tone === "bad") ? "bad" : members.some((m) => m.tone === "warn") ? "warn" : "ok";
        out.push({
          isGroup: true,
          groupName: it.group,
          members,
          tone: st,
          subText: bad.length ? `${bad.length}/${members.length} 异常` : members.map((m) => m.server).join(" · "),
          managePath: `/services?group=${encodeURIComponent(it.group)}`,
        });
      } else {
        out.push({ isGroup: false, item: it });
      }
    });
    return out;
  };

  const publicEntries = useMemo(() => groupEntries(filteredItems.filter((i) => Boolean(i.url))), [filteredItems]);
  const internalEntries = useMemo(() => groupEntries(filteredItems.filter((i) => !i.url)), [filteredItems]);
  const bmGroups = useMemo(() => bookmarkGroups(filteredBookmarks), [filteredBookmarks]);

  const handleSearchEnter = () => {
    const first = publicEntries[0] || internalEntries[0];
    if (first) {
      if (first.isGroup) setOpenGroup(first.groupName);
      else guardedNavigate(first.item.detailPath);
    }
  };

  const renderSection = (title: string, entries: GroupEntry[]) => {
    if (!entries.length) return null;
    return (
      <section className="space-y-2.5">
        <div className="text-xs font-medium text-muted-foreground">{title}</div>
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,240px),1fr))] gap-3">
          {entries.map((entry) => {
            if (!entry.isGroup) {
              const it = entry.item;
              const isProblem = it.tone === "bad" || it.tone === "warn";
              const sub = isProblem ? it.text : (it.url || it.address || it.server).replace(/^https?:\/\//, "");
              return (
                <div key={it.id} className="group flex items-stretch rounded-xl border bg-card hover:bg-accent/60 transition-colors">
                  <button
                    type="button"
                    onClick={() => {
                      if (!isProblem && it.url) openExternal(it.url);
                      else guardedNavigate(it.detailPath);
                    }}
                    className="flex items-center gap-3 min-w-0 flex-1 p-3 pr-2 text-left cursor-pointer"
                  >
                    <Mark name={it.displayName || it.name} url={it.url} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-sm font-medium text-foreground">{it.displayName}</span>
                        {!isProblem && it.url && <ExternalLink className="size-3 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity shrink-0" />}
                      </div>
                      <div
                        className={cn(
                          "truncate font-mono text-xs mt-0.5",
                          it.tone === "bad" ? "text-destructive" : it.tone === "warn" ? "text-warning" : "text-muted-foreground"
                        )}
                      >
                        {sub}
                      </div>
                    </div>
                  </button>

                  <div className="flex flex-col items-end justify-between py-2.5 pr-2.5 pl-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => guardedNavigate(it.detailPath)}
                      aria-label={`管理 ${it.displayName}`}
                      title="管理"
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] text-muted-foreground hover:text-foreground hover:bg-background cursor-pointer md:opacity-0 md:group-hover:opacity-100 md:group-focus-within:opacity-100 transition-opacity"
                    >
                      <SlidersHorizontal className="size-3" />
                      <span>管理</span>
                    </button>
                    <Tip text={it.text}>
                      <span className="pr-1 pb-0.5">
                        <StatusDot tone={it.tone} />
                      </span>
                    </Tip>
                  </div>
                </div>
              );
            }

            const isOpen = openGroup === entry.groupName;
            return (
              <div key={`grp:${entry.groupName}`} className="relative">
                <div className="pointer-events-none absolute inset-x-3 -top-1 h-2 rounded-t-xl border border-b-0 bg-muted/60" />
                <div className={cn("relative group flex items-stretch rounded-xl border transition-colors", isOpen ? "border-primary bg-accent" : "bg-card hover:bg-accent/60")}>
                  <button
                    type="button"
                    data-home-group={entry.groupName}
                    onClick={() => setOpenGroup(isOpen ? null : entry.groupName)}
                    className="flex items-center gap-3 min-w-0 flex-1 p-3 pr-2 text-left cursor-pointer"
                  >
                    <div className="relative shrink-0">
                      <Mark name={entry.groupName} />
                      <span className="absolute -bottom-1 -right-1 grid size-4 place-items-center rounded-full bg-primary text-[9px] font-bold tabular-nums text-primary-foreground shadow-xs">
                        {entry.members.length}
                      </span>
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-sm font-medium text-foreground">{entry.groupName}</span>
                        <span className="inline-flex items-center gap-0.5 shrink-0 rounded bg-secondary px-1.5 py-px text-[10px] tabular-nums text-muted-foreground">
                          <Layers className="size-2.5" />
                          {entry.members.length} 台
                        </span>
                        <ChevronDown className={cn("size-3.5 text-muted-foreground transition-transform shrink-0", isOpen && "rotate-180 text-foreground")} />
                      </div>
                      <div
                        className={cn(
                          "truncate font-mono text-xs mt-0.5",
                          entry.tone === "bad" ? "text-destructive" : entry.tone === "warn" ? "text-warning" : "text-muted-foreground"
                        )}
                      >
                        {entry.subText}
                      </div>
                    </div>
                  </button>
                  <div className="flex flex-col items-end justify-between py-2.5 pr-2.5 pl-1 gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => guardedNavigate(entry.managePath)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] text-muted-foreground hover:text-foreground hover:bg-background opacity-100 md:opacity-0 md:group-hover:opacity-100 md:group-focus-within:opacity-100 transition-opacity cursor-pointer"
                    >
                      <SlidersHorizontal className="size-3" />
                      <span>管理</span>
                    </button>
                    <span className="pr-1 pb-0.5">
                      <StatusDot tone={entry.tone} />
                    </span>
                  </div>
                </div>

                {isOpen && (
                  <div className="absolute left-0 top-full mt-1.5 z-40 w-80 max-w-[90vw] rounded-xl border bg-popover text-popover-foreground shadow-xl overflow-hidden">
                    <div className="px-3 py-2 border-b bg-muted/40 flex items-center justify-between text-xs">
                      <span className="font-medium">{entry.groupName}（{entry.members.length} 台）</span>
                      <button type="button" onClick={() => setOpenGroup(null)} aria-label="关闭分组" className="text-muted-foreground hover:text-foreground cursor-pointer">
                        <X className="size-3.5" />
                      </button>
                    </div>
                    <div className="divide-y max-h-64 overflow-y-auto">
                      {entry.members.map((m) => (
                        <div key={m.id} className="flex items-center hover:bg-accent/60 transition-colors">
                          <button
                            type="button"
                            onClick={() => {
                              setOpenGroup(null);
                              const href = m.url ?? (m.address ? `http://${m.address}` : undefined);
                              if (href && m.tone === "ok") openExternal(href);
                              else guardedNavigate(m.detailPath);
                            }}
                            className="flex items-center gap-2.5 min-w-0 flex-1 px-3 py-2 text-left cursor-pointer"
                          >
                            <StatusDot tone={m.tone} />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5 text-xs">
                                <span className="font-medium truncate">{m.displayName}</span>
                                <span className="font-mono text-[11px] text-muted-foreground shrink-0">{m.server}</span>
                              </div>
                              <div className="font-mono text-[11px] text-muted-foreground truncate">{(m.url || m.address || "-").replace(/^https?:\/\//, "")}</div>
                            </div>
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setOpenGroup(null);
                              guardedNavigate(m.detailPath);
                            }}
                            className="mr-2 px-2 py-1 rounded text-[11px] text-muted-foreground hover:text-foreground hover:bg-background shrink-0 cursor-pointer"
                          >
                            管理
                          </button>
                        </div>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setOpenGroup(null);
                        guardedNavigate(entry.managePath);
                      }}
                      className="w-full px-3 py-2 border-t bg-muted/40 text-xs font-medium text-primary hover:bg-accent flex items-center justify-between cursor-pointer"
                    >
                      <span>在服务页管理整组</span>
                      <ArrowRight className="size-3.5" />
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    );
  };

  return (
    <div className="space-y-5">
      {attentionEntries.length > 0 && (
        <div>
          <div className="rounded-xl border bg-card divide-y overflow-hidden">
            {attentionEntries.slice(0, 3).map((entry) => {
              if (entry.kind === "group") {
                return (
                  <button
                    key={entry.key}
                    type="button"
                    onClick={() => guardedNavigate("/inbox")}
                    className="w-full px-3.5 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-accent/50 transition-colors cursor-pointer"
                  >
                    <div className="flex items-start gap-2.5 min-w-0">
                      <StatusDot tone={entry.severity === "error" ? "bad" : "warn"} className="mt-1.5" />
                      <span className="text-xs font-medium text-foreground wrap-anywhere">{entry.title}</span>
                    </div>
                    <span className="px-2.5 py-1 text-xs font-medium rounded-md border bg-background text-foreground shrink-0">查看</span>
                  </button>
                );
              }
              const item = entry.item;
              const isCustom = item.alert
                ? alerts?.custom_rules?.some((c) => c.name === item.alert!.rule)
                : false;
              const dest = item.issue
                ? issueDestination(item.issue)
                : {
                    path: item.alert
                      ? (alertDestination(item.alert.rule, item.alert.subject, isCustom) ?? "/inbox")
                      : "/inbox",
                    label: "查看",
                  };
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => guardedNavigate(dest.path)}
                  className="w-full px-3.5 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-accent/50 transition-colors cursor-pointer"
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <StatusDot tone={item.severity === "error" ? "bad" : "warn"} className="mt-1.5" />
                    <span className="text-xs font-medium text-foreground wrap-anywhere">{item.title}</span>
                  </div>
                  <span className="px-2.5 py-1 text-xs font-medium rounded-md border bg-background text-foreground shrink-0">{dest.label}</span>
                </button>
              );
            })}
          </div>
          <Button
            type="button"
            variant="outline"
            size="xs"
            className="mt-2"
            onClick={() => guardedNavigate("/inbox")}
          >
            {attentionEntries.length > 3 ? `查看待处理（${attentionEntries.length}）` : "查看待处理"}
          </Button>
        </div>
      )}

      <div className="flex items-center gap-2">
        <div className="relative min-w-0 max-w-md flex-1">
          <Search className="size-4 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            id="wharf-home-search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setOpenGroup(null);
            }}
            onKeyDown={(e) => e.key === "Enter" && handleSearchEnter()}
            placeholder="找服务或网址"
            aria-label="找服务或网址"
            className="pl-9 h-9 text-sm bg-card"
          />
        </div>
        <Button type="button" variant="outline" size="sm" className="gap-1.5 shrink-0" onClick={() => setBookmarksOpen(true)}>
          <Bookmark className="size-3.5" />
          管理书签
        </Button>
      </div>

      <HomeBookmarks open={bookmarksOpen} onClose={() => setBookmarksOpen(false)} />

      {handoffs.length > 0 && (
        <button
          type="button"
          onClick={() => guardedNavigate("/notes")}
          className="w-full rounded-xl border bg-card px-3.5 py-2.5 flex items-center justify-between gap-3 text-left text-xs hover:bg-accent/50 cursor-pointer"
        >
          <span className="min-w-0 truncate">
            <span className="font-medium">未关闭交接 {handoffs.length} 条</span>
            <span className="text-muted-foreground"> · {handoffs[0].summary}</span>
          </span>
          <span className="text-muted-foreground shrink-0">去看看</span>
        </button>
      )}

      {status && <Onboarding status={status} onAdd={() => setAdding(true)} />}
      <AddRoute open={adding} onClose={() => setAdding(false)} />

      {!status ? (
        <CardsSkeleton />
      ) : filteredItems.length + filteredBookmarks.length === 0 ? (
        <div className="py-10 text-center text-xs text-muted-foreground rounded-xl border bg-card">
          {q ? (
            "没有匹配的服务或书签"
          ) : (
            <div className="space-y-3">
              <p>{!status.servers.length ? "尚未接入服务器" : !status.services.length ? "尚未部署服务" : "暂无可打开的服务或书签"}</p>
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  !status.servers.length ? guardedNavigate("/servers") : !status.services.length ? setNewService({}) : guardedNavigate("/services")
                }
              >
                {!status.servers.length ? "接入服务器" : !status.services.length ? "部署服务" : "查看服务"}
              </Button>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-6">
          {renderSection("能从外网打开", publicEntries)}
          {renderSection("只在内网", internalEntries)}
          {bmGroups.map(([gName, list]) => (
            <BookmarkGroupSection key={`bm:${gName}`} group={gName} list={list} status={status} />
          ))}
        </div>
      )}
    </div>
  );
}

function BookmarkGroupSection({ group, list, status }: { group: string; list: BookmarkView[]; status: Status }) {
  return (
    <section className="space-y-2.5">
      <div className="text-xs font-medium text-muted-foreground">{group}</div>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,240px),1fr))] gap-3">
        {list.map((b) => {
          let host = b.spec.url;
          let href: string | undefined;
          try {
            host = new URL(b.spec.url).hostname;
            href = b.spec.url;
          } catch {
            href = undefined;
          }
          const d = diagnosisOf(status, host);
          const truth = d && routeTone(d);
          return (
            <a
              key={b.id}
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              className="group flex items-center gap-3 rounded-xl border bg-card p-3 hover:bg-accent/60 transition-colors"
            >
              <Mark name={b.spec.title} url={href} />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium text-foreground">{b.spec.title}</div>
                <div className="truncate font-mono text-xs text-muted-foreground mt-0.5">{host}</div>
              </div>
              {truth && (
                <Tip text={truth.detail ?? truth.text}>
                  <span>
                    <Dot tone={truth.tone} />
                  </span>
                </Tip>
              )}
            </a>
          );
        })}
      </div>
    </section>
  );
}

function Onboarding({ status, onAdd }: { status: Status; onAdd: () => void }) {
  const { guardedNavigate, setNewService } = useShell();
  const { data: accounts } = usePoll<AccountView[]>("/api/accounts", 60000);
  const { data: tokens } = usePoll<TokenView[]>("/api/tokens", 60000);
  if (!accounts || !tokens) return null;

  const steps: { done: boolean; title: string; hint: string; action: string; go: () => void }[] = [
    { done: status.servers.some((s) => s.online), title: "加一台服务器", hint: "在机器上执行一条命令，agent 连上后就能往上放服务", action: "加服务器", go: () => guardedNavigate("/servers?add=1") },
    { done: accounts.length > 0, title: "加 Cloudflare 账号", hint: "用来自动配 DNS 和隧道，加域名时不用手动去解析", action: "加账号", go: () => guardedNavigate("/security?tab=external-creds") },
    { done: status.gateways.length > 0, title: "建一个入口", hint: "域名从哪进来：有公网 IP 的机器直连，或 Cloudflare 隧道", action: "新建入口", go: () => guardedNavigate("/domains?tab=entries&new=1") },
    { done: status.services.length + (status.edge_apps?.length ?? 0) > 0, title: "部署第一个服务", hint: "镜像、git 仓库或 compose 都行", action: "部署服务", go: () => setNewService({}) },
    { done: status.routes.length > 0, title: "给它一个域名", hint: "证书和 DNS 自动配好", action: "加域名", go: onAdd },
    { done: tokens.some((t) => !!t.last_used_at), title: "接入 CLI 或 AI", hint: "命令行和 AI 用同一套操作，先预览改动再执行", action: "去接入", go: () => guardedNavigate("/security?tab=tokens") },
  ];
  const left = steps.filter((s) => !s.done).length;
  if (left === 0) return null;
  const next = steps.findIndex((s) => !s.done);

  return (
    <Panel className="p-4">
      <div className="mb-3 flex items-baseline justify-between gap-2">
        <h2 className="text-title font-semibold">开始使用</h2>
        <span className="text-meta text-muted-foreground">还剩 {left} 步</span>
      </div>
      <ol className="grid gap-1">
        {steps.map((s, i) => (
          <li key={s.title} className={cn("flex items-center gap-3 rounded-lg px-2 py-2", i === next && "bg-accent/60")}>
            <span className={cn("grid size-5 shrink-0 place-items-center rounded-full border text-xs", s.done ? "border-success bg-success text-background" : "text-muted-foreground")}>
              {s.done ? <CheckIcon className="size-3" /> : i + 1}
            </span>
            <div className="grid min-w-0 flex-1">
              <span className={cn("text-sm", s.done ? "text-muted-foreground line-through" : "font-medium")}>{s.title}</span>
              {!s.done && <span className="truncate text-xs text-muted-foreground">{s.hint}</span>}
            </div>
            {!s.done && (
              <Button size="xs" variant={i === next ? "default" : "ghost"} onClick={s.go}>
                {i === next ? <PlusIcon /> : null}
                {s.action}
                {i !== next && <ArrowRightIcon />}
              </Button>
            )}
          </li>
        ))}
      </ol>
    </Panel>
  );
}
