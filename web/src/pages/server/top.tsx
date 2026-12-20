import {
  ArrowDownIcon,
  ArrowUpDownIcon,
  ArrowUpIcon,
  RefreshCwIcon,
  SearchIcon,
  Trash2Icon,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { CopyButton, Empty, ErrorNote, Notice, ServerTag, ago } from "@/components/common";
import { Segmented } from "@/components/fields";
import { StickyHead } from "@/components/StickyHead";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  filterUsageRows,
  formatImageRef,
  inUseImageIds,
  sortImageRows,
  sortUsageRows,
  summarizeUnused,
  type ImageSortKey,
  type KindFilter,
  type SortDir,
  type UsageSortKey,
} from "@/lib/resourceTop";
import { cn } from "@/lib/utils";
import { useShell } from "@/store/shell-store";
import type { ServerView } from "@/types";
import type { ImagesView, UsageRow } from "@/types.gen";
import { size } from "./format";

type TopTab = "services" | "images";

interface ImagePollState {
  data: ImagesView | null;
  error: unknown;
  refresh: () => Promise<void> | void;
}

const GB = 1024 ** 3;

function meterTone(pct: number): "normal" | "warn" | "bad" {
  if (pct >= 90) return "bad";
  if (pct >= 75) return "warn";
  return "normal";
}

function MeterBar({
  ratio,
  tone = "normal",
  className,
}: {
  ratio: number;
  tone?: "normal" | "warn" | "bad" | "muted";
  className?: string;
}) {
  const width = ratio > 0 ? Math.max(4, Math.min(100, ratio)) : 0;
  return (
    <span className={cn("hidden @[820px]:inline-block h-1.5 w-12 shrink-0 overflow-hidden rounded-full bg-muted align-middle", className)}>
      <span
        className={cn(
          "block h-full rounded-full transition-[width]",
          tone === "bad"
            ? "bg-destructive"
            : tone === "warn"
              ? "bg-warning"
              : tone === "muted"
                ? "bg-muted-foreground/35"
                : "bg-primary/75",
        )}
        style={{ width: `${width}%` }}
      />
    </span>
  );
}

function SortHead({
  label,
  active,
  dir,
  onClick,
  className,
}: {
  label: string;
  active: boolean;
  dir: SortDir;
  onClick: () => void;
  className?: string;
}) {
  return (
    <th
      aria-sort={active ? (dir === "asc" ? "ascending" : "descending") : undefined}
      className={cn("px-3 @[820px]:px-4 py-2.5 text-right font-normal whitespace-nowrap", className)}
    >
      <button
        type="button"
        onClick={onClick}
        className={cn(
          "group/sort inline-flex items-center justify-end gap-1 cursor-pointer transition-colors focus-visible:outline-none focus-visible:text-foreground",
          active ? "font-medium text-foreground" : "text-muted-foreground hover:text-foreground",
        )}
      >
        {active ? (
          dir === "asc" ? (
            <ArrowUpIcon className="size-3 shrink-0" />
          ) : (
            <ArrowDownIcon className="size-3 shrink-0" />
          )
        ) : (
          <ArrowUpDownIcon className="size-3 shrink-0 opacity-0 transition-opacity group-hover/sort:opacity-70" />
        )}
        <span>{label}</span>
      </button>
    </th>
  );
}

function TableSkeleton({ cols }: { cols: number }) {
  return (
    <div className="rounded-xl border bg-card p-4 space-y-2.5">
      <div className="flex items-center gap-4 border-b pb-2.5">
        {Array.from({ length: cols }, (_, i) => (
          <Skeleton key={i} className={cn("h-3.5", i === 0 ? "w-28" : "w-16")} />
        ))}
      </div>
      {Array.from({ length: 6 }, (_, i) => (
        <div key={i} className="flex items-center gap-4 py-1.5">
          {Array.from({ length: cols }, (_, j) => (
            <Skeleton key={j} className={cn("h-4", j === 0 ? "w-36" : "flex-1")} />
          ))}
        </div>
      ))}
    </div>
  );
}

export function ResourceTop({ servers }: { servers: ServerView[] }) {
  const [params, setParams] = useSearchParams();
  const { guardedNavigate } = useShell();

  const tab: TopTab = params.get("tab") === "images" ? "images" : "services";
  const server = params.get("server") ?? "";

  const [kind, setKind] = useState<KindFilter>("all");
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<UsageSortKey>("cpu");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    document.title = "资源排行 · 服务器 · Wharf";
  }, []);

  const updateParam = (patch: { tab?: TopTab; server?: string }) => {
    const next = new URLSearchParams(params);
    next.set("view", "top");
    if (patch.tab !== undefined) {
      if (patch.tab === "services") next.delete("tab");
      else next.set("tab", patch.tab);
    }
    if (patch.server !== undefined) {
      if (!patch.server) next.delete("server");
      else next.set("server", patch.server);
    }
    setParams(next, { replace: true });
  };

  const query = server ? `?server=${encodeURIComponent(server)}` : "";
  const topPoll = usePoll<UsageRow[]>(`/api/metrics/top${query}`, 30000);
  const imagesPoll = usePoll<ImagesView>(`/api/metrics/images${query}`, 60000);

  const onlineMap = useMemo(() => new Map(servers.map((s) => [s.name, s.online])), [servers]);

  const rawRows = topPoll.data ?? [];
  const filteredRows = useMemo(() => filterUsageRows(rawRows, kind, search), [rawRows, kind, search]);
  const rows = useMemo(() => sortUsageRows(filteredRows, sortKey, sortDir), [filteredRows, sortKey, sortDir]);

  const totalMem = useMemo(() => rawRows.reduce((sum, r) => sum + (r.mem ?? 0), 0), [rawRows]);
  const maxCpu = useMemo(() => Math.max(...rows.map((r) => r.cpu ?? 0), 0), [rows]);
  const maxMem = useMemo(() => Math.max(...rows.map((r) => r.mem ?? 0), 0), [rows]);

  const imageCount = imagesPoll.data?.rows.length;
  const unusedSummary = useMemo(() => summarizeUnused(imagesPoll.data?.unused), [imagesPoll.data?.unused]);

  const toggleSort = (next: UsageSortKey) => {
    if (sortKey === next) {
      setSortDir((d) => (d === "desc" ? "asc" : "desc"));
    } else {
      setSortKey(next);
      setSortDir("desc");
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await Promise.all([topPoll.refresh(), imagesPoll.refresh()]);
    } finally {
      setRefreshing(false);
    }
  };

  const summaryParts = [
    topPoll.data ? `${rawRows.length} 个容器` : null,
    totalMem > 0 ? `内存合计 ${size(totalMem)}` : null,
    imageCount != null ? `${imageCount} 个镜像` : null,
    unusedSummary.totalBytes > 0 ? `未引用镜像 ${size(unusedSummary.totalBytes)}` : null,
  ].filter(Boolean) as string[];

  const hasFilters = kind !== "all" || search.trim() !== "";
  const showServerCol = !server;

  return (
    <Tabs
      value={tab}
      onValueChange={(v) => updateParam({ tab: v as TopTab })}
      className="gap-4 @container"
    >
      <StickyHead>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-page font-semibold tracking-tight">资源排行</h1>
            {summaryParts.length > 0 && (
              <div className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-body text-muted-foreground tabular-nums">
                {summaryParts.map((part, i) => (
                  <span key={part} className="inline-flex items-center gap-1.5">
                    {i > 0 && <span aria-hidden>·</span>}
                    <span>{part}</span>
                  </span>
                ))}
              </div>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <AppSelect
              ariaLabel="筛选服务器"
              className="h-8 w-44 font-mono"
              searchable={servers.length >= 6}
              value={server}
              onValueChange={(v) => updateParam({ server: v })}
              options={[
                { value: "", label: "全部机器" },
                ...servers.map((s) => ({
                  value: s.name,
                  label: s.name,
                  hint: s.online ? undefined : "离线",
                })),
              ]}
            />
            <Button type="button" variant="outline" size="sm" disabled={refreshing} onClick={() => void handleRefresh()}>
              <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
              刷新
            </Button>
          </div>
        </div>

        <TabsList>
          <TabsTrigger value="services">
            <span>容器与服务</span>
            {topPoll.data && (
              <span className="text-meta font-normal text-muted-foreground tabular-nums">
                {rawRows.length}
              </span>
            )}
          </TabsTrigger>
          <TabsTrigger value="images">
            <span>镜像</span>
            {imageCount != null && (
              <span className="text-meta font-normal text-muted-foreground tabular-nums">
                {imageCount}
              </span>
            )}
          </TabsTrigger>
        </TabsList>
      </StickyHead>

      <TabsContent value="services" className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-full sm:w-72">
            <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label="搜索服务或机器"
              placeholder="搜索服务或机器"
              className="h-8 pl-8 text-body"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <Segmented<KindFilter>
            value={kind}
            onChange={setKind}
            options={[
              ["all", "全部"],
              ["service", "服务"],
              ["gateway", "网关"],
              ["agent", "Agent"],
            ]}
          />
          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                setKind("all");
                setSearch("");
              }}
              className="h-8 px-2 text-body text-muted-foreground hover:text-foreground cursor-pointer"
            >
              清除筛选
            </button>
          )}
        </div>

        {topPoll.error ? (
          <ErrorNote error={topPoll.error} />
        ) : !topPoll.data ? (
          <TableSkeleton cols={showServerCol ? 6 : 5} />
        ) : !rows.length ? (
          <Empty>{rawRows.length ? "没有匹配的容器" : "没有资源数据"}</Empty>
        ) : (
          <div className="rounded-xl border bg-card table-scroll max-h-[min(44rem,72dvh)]">
            <table className="w-full min-w-[560px] text-left text-body">
              <thead className="border-b text-meta text-muted-foreground">
                <tr>
                  <th className="px-3 @[820px]:px-4 py-2.5 font-normal whitespace-nowrap">名称</th>
                  {showServerCol && <th className="px-3 @[820px]:px-4 py-2.5 font-normal whitespace-nowrap">机器</th>}
                  <SortHead label="CPU" active={sortKey === "cpu"} dir={sortDir} onClick={() => toggleSort("cpu")} />
                  <SortHead label="内存" active={sortKey === "mem"} dir={sortDir} onClick={() => toggleSort("mem")} />
                  <SortHead label="占上限" active={sortKey === "memory_pct"} dir={sortDir} onClick={() => toggleSort("memory_pct")} />
                  <SortHead label="网络 收 / 发" active={sortKey === "net"} dir={sortDir} onClick={() => toggleSort("net")} />
                </tr>
              </thead>
              <tbody className="divide-y">
                {rows.map((r) => {
                  const offline = onlineMap.get(r.server) === false;
                  const cpuRatio = maxCpu > 0 && r.cpu != null ? (r.cpu / maxCpu) * 100 : 0;
                  const memRatio = maxMem > 0 && r.mem != null ? (r.mem / maxMem) * 100 : 0;
                  const pctTone = r.memory_pct != null ? meterTone(r.memory_pct) : "normal";
                  const netZero = r.net_rx === 0 && r.net_tx === 0;
                  return (
                    <tr
                      key={`${r.server}/${r.kind}/${r.name}`}
                      className={cn("transition-colors hover:bg-accent/40", offline && "opacity-55")}
                    >
                      <td className="px-3 @[820px]:px-4 py-2.5 align-middle">
                        <div className="flex items-center gap-2 min-w-0">
                          {r.kind === "service" ? (
                            <Link
                              to={`/services/${encodeURIComponent(r.name)}`}
                              className="truncate font-medium text-foreground hover:text-primary hover:underline underline-offset-2"
                            >
                              {r.name}
                            </Link>
                          ) : (
                            <span className="truncate font-medium text-foreground">{r.name}</span>
                          )}
                          {r.kind === "gateway" && <Tag tone="info">网关</Tag>}
                          {r.kind === "agent" && <Tag>Agent</Tag>}
                          {offline && <Tag>离线</Tag>}
                        </div>
                      </td>
                      {showServerCol && (
                        <td className="px-3 @[820px]:px-4 py-2.5 align-middle whitespace-nowrap">
                          <ServerTag
                            name={r.server}
                            onClick={() => guardedNavigate(`/servers/${encodeURIComponent(r.server)}`)}
                          />
                        </td>
                      )}
                      <td className="px-3 @[820px]:px-4 py-2.5 align-middle text-right whitespace-nowrap">
                        {r.cpu == null ? (
                          <span className="font-mono text-meta text-muted-foreground/45">—</span>
                        ) : (
                          <div className="inline-flex items-center justify-end gap-2">
                            <MeterBar ratio={cpuRatio} tone={meterTone(r.cpu)} />
                            <span
                              className={cn(
                                "w-11 text-right font-mono text-meta tabular-nums",
                                r.cpu === 0 && "text-muted-foreground/60",
                              )}
                            >
                              {r.cpu.toFixed(1)}%
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="px-3 @[820px]:px-4 py-2.5 align-middle text-right whitespace-nowrap">
                        {r.mem == null ? (
                          <span className="font-mono text-meta text-muted-foreground/45">—</span>
                        ) : (
                          <div
                            className="inline-flex items-center justify-end gap-2"
                            title={r.memory_limit != null ? `已用 ${size(r.mem)} / 上限 ${size(r.memory_limit)}` : `已用 ${size(r.mem)}`}
                          >
                            <MeterBar ratio={memRatio} tone="normal" />
                            <span className="text-right font-mono text-meta tabular-nums">
                              <span>{size(r.mem)}</span>
                              {r.memory_limit != null && (
                                <span className="text-muted-foreground"> / {size(r.memory_limit)}</span>
                              )}
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="px-3 @[820px]:px-4 py-2.5 align-middle text-right whitespace-nowrap">
                        {r.memory_pct == null ? (
                          <span className="font-mono text-meta text-muted-foreground/45">—</span>
                        ) : (
                          <div className="inline-flex items-center justify-end gap-2">
                            <MeterBar ratio={r.memory_pct} tone={pctTone} />
                            <span
                              className={cn(
                                "w-11 text-right font-mono text-meta tabular-nums",
                                pctTone === "bad"
                                  ? "font-medium text-destructive"
                                  : pctTone === "warn"
                                    ? "font-medium text-warning"
                                    : undefined,
                              )}
                            >
                              {r.memory_pct.toFixed(1)}%
                            </span>
                          </div>
                        )}
                      </td>
                      <td className="px-3 @[820px]:px-4 py-2.5 align-middle text-right whitespace-nowrap font-mono text-meta tabular-nums">
                        {r.net_rx == null || r.net_tx == null ? (
                          <span className="text-muted-foreground/45">—</span>
                        ) : netZero ? (
                          <span className="text-muted-foreground/50">0B/s / 0B/s</span>
                        ) : (
                          <span>
                            {size(r.net_rx)}/s <span className="text-muted-foreground/60">/</span> {size(r.net_tx)}/s
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </TabsContent>

      <TabsContent value="images">
        <ImageTop server={server || undefined} showPrune poll={imagesPoll} />
      </TabsContent>
    </Tabs>
  );
}

export function ImageTop({
  server,
  showPrune,
  poll,
}: {
  server?: string;
  showPrune?: boolean;
  poll?: ImagePollState;
}) {
  const path = poll ? null : server ? `/api/metrics/images?server=${encodeURIComponent(server)}` : "/api/metrics/images";
  const ownPoll = usePoll<ImagesView>(path, server ? null : 60000);
  const { data, error, refresh } = poll ?? ownPoll;

  const { prune } = useActions();
  const { guardedNavigate } = useShell();

  const [search, setSearch] = useState("");
  const [filterMode, setFilterMode] = useState<"all" | "unused">("all");
  const [sortKey, setSortKey] = useState<ImageSortKey>("size");
  const [sortDir, setSortDir] = useState<SortDir>("desc");
  const [refreshing, setRefreshing] = useState(false);

  const images = data?.rows ?? [];
  const inUse = useMemo(() => inUseImageIds(images), [images]);
  const unusedCount = useMemo(
    () => images.filter((r) => !inUse.has(`${r.server}/${r.id}`)).length,
    [images, inUse],
  );

  const query = search.trim().toLowerCase();
  const rows = useMemo(() => {
    const filtered = images
      .filter((r) => filterMode === "all" || !inUse.has(`${r.server}/${r.id}`))
      .filter((r) => !query || `${r.image} ${r.server} ${r.used_by.join(" ")}`.toLowerCase().includes(query));
    return sortImageRows(filtered, sortKey, sortDir);
  }, [images, inUse, filterMode, query, sortKey, sortDir]);

  const maxSize = useMemo(() => Math.max(...rows.map((r) => r.size), 0), [rows]);
  const unusedSummary = useMemo(() => summarizeUnused(data?.unused), [data?.unused]);
  const errorEntries = Object.entries(data?.errors ?? {});

  const canPrune = showPrune ?? !server;
  const showServerCol = !server;

  const toggleSort = (next: ImageSortKey) => {
    if (sortKey === next) {
      setSortDir((d) => (d === "desc" ? "asc" : "desc"));
    } else {
      setSortKey(next);
      setSortDir("desc");
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await refresh();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-3 @container">
      <ErrorNote error={error} />

      {errorEntries.length > 0 && (
        <Notice kind="warn" className="space-y-1">
          {errorEntries.map(([name, reason]) => (
            <div key={name} className="wrap-anywhere">
              <span className="font-mono font-medium">{name}</span> · {reason}
            </div>
          ))}
        </Notice>
      )}

      {unusedSummary.entries.length === 1 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-card px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2 text-body tabular-nums">
            <span className="text-muted-foreground">
              {showServerCol ? `${unusedSummary.entries[0].server} · ` : ""}未引用镜像占用
            </span>
            <span
              className={cn(
                "font-mono font-semibold",
                unusedSummary.entries[0].bytes >= GB ? "text-warning" : "text-foreground",
              )}
            >
              {size(unusedSummary.entries[0].bytes)}
            </span>
          </div>
          {canPrune && (
            <Button variant="outline" size="sm" onClick={() => prune(unusedSummary.entries[0].server)}>
              <Trash2Icon className="size-3.5" />
              预览磁盘清理
            </Button>
          )}
        </div>
      )}

      {unusedSummary.entries.length > 1 && (
        <div className="rounded-xl border bg-card p-3.5 space-y-2.5">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div className="flex flex-wrap items-baseline gap-2 tabular-nums">
              <span className="text-body font-medium">未引用镜像可清理</span>
              <span className="font-mono text-title font-semibold text-foreground">
                {size(unusedSummary.totalBytes)}
              </span>
              <span className="text-meta text-muted-foreground">
                {unusedSummary.entries.length} 台机器
              </span>
            </div>
          </div>
          <div className="grid grid-cols-1 gap-2 @[520px]:grid-cols-2 @[820px]:grid-cols-3">
            {unusedSummary.entries.map((item) => (
              <div
                key={item.server}
                className="flex items-center justify-between gap-2 rounded-lg border bg-background/60 px-3 py-2"
              >
                <div className="min-w-0 flex items-baseline gap-2">
                  <span className="truncate font-mono text-body font-medium">{item.server}</span>
                  <span
                    className={cn(
                      "shrink-0 font-mono text-meta tabular-nums",
                      item.bytes >= GB ? "font-medium text-warning" : "text-muted-foreground",
                    )}
                  >
                    {size(item.bytes)}
                  </span>
                </div>
                {canPrune && (
                  <Button
                    variant="outline"
                    size="xs"
                    className="shrink-0"
                    onClick={() => prune(item.server)}
                  >
                    <Trash2Icon className="size-3" />
                    清理预览
                  </Button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="搜索镜像或容器"
            placeholder="搜索镜像或容器"
            className="h-8 pl-8 text-body"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Segmented<"all" | "unused">
          value={filterMode}
          onChange={setFilterMode}
          options={[
            ["all", data ? `全部 ${images.length}` : "全部"],
            ["unused", data ? `未引用 ${unusedCount}` : "未引用"],
          ]}
        />
        {(filterMode !== "all" || search.trim() !== "") && (
          <button
            type="button"
            onClick={() => {
              setFilterMode("all");
              setSearch("");
            }}
            className="h-8 px-2 text-body text-muted-foreground hover:text-foreground cursor-pointer"
          >
            清除筛选
          </button>
        )}
        {!poll && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="ml-auto"
            disabled={refreshing}
            onClick={() => void handleRefresh()}
          >
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
            刷新
          </Button>
        )}
      </div>

      {!data && !error ? (
        <TableSkeleton cols={showServerCol ? 5 : 4} />
      ) : !rows.length ? (
        !error && !data?.errors[server ?? ""] && (
          <Empty>{images.length ? "没有匹配的镜像" : "没有镜像数据"}</Empty>
        )
      ) : (
        <div className="rounded-xl border bg-card table-scroll max-h-[min(44rem,72dvh)]">
          <table className="w-full table-fixed min-w-[540px] text-left text-body">
            <thead className="border-b text-meta text-muted-foreground">
              <tr>
                <th className="px-3 @[820px]:px-4 py-2.5 font-normal whitespace-nowrap">镜像</th>
                {showServerCol && <th className="w-32 px-3 @[820px]:px-4 py-2.5 font-normal whitespace-nowrap">机器</th>}
                <th className="w-40 @[820px]:w-48 @[1040px]:w-60 px-3 @[820px]:px-4 py-2.5 font-normal whitespace-nowrap">引用容器</th>
                <SortHead label="大小" active={sortKey === "size"} dir={sortDir} onClick={() => toggleSort("size")} className="w-20 @[820px]:w-36" />
                <SortHead
                  label="创建时间"
                  active={sortKey === "created_at"}
                  dir={sortDir}
                  onClick={() => toggleSort("created_at")}
                  className="hidden sm:table-cell w-28 @[820px]:w-32"
                />
              </tr>
            </thead>
            <tbody className="divide-y">
              {rows.map((r) => {
                const ref = formatImageRef(r.image);
                const unused = !inUse.has(`${r.server}/${r.id}`);
                const sizeRatio = maxSize > 0 ? (r.size / maxSize) * 100 : 0;
                return (
                  <tr
                    key={`${r.server}/${r.id}/${r.image}`}
                    className="transition-colors hover:bg-accent/40"
                  >
                    <td className="px-3 @[820px]:px-4 py-2.5 align-middle">
                      <div className="group/img flex items-center gap-1 min-w-0">
                        <span
                          className="min-w-0 truncate font-mono text-meta"
                          title={r.image}
                        >
                          <span className={ref.digest && !ref.tag ? "text-muted-foreground" : "text-foreground"}>
                            {ref.primary}
                          </span>
                          {ref.tag && <span className="text-muted-foreground">{ref.tag}</span>}
                        </span>
                        <CopyButton
                          text={r.image}
                          className="opacity-0 transition-opacity group-hover/img:opacity-100 focus-visible:opacity-100"
                        />
                      </div>
                    </td>
                    {showServerCol && (
                      <td className="px-3 @[820px]:px-4 py-2.5 align-middle whitespace-nowrap">
                        <ServerTag
                          name={r.server}
                          onClick={() => guardedNavigate(`/servers/${encodeURIComponent(r.server)}`)}
                        />
                      </td>
                    )}
                    <td className="px-3 @[820px]:px-4 py-2.5 align-middle">
                      {r.used_by.length > 0 ? (
                        <span
                          className="block truncate font-mono text-meta text-foreground"
                          title={r.used_by.join("、")}
                        >
                          {r.used_by.join("、")}
                        </span>
                      ) : !unused ? (
                        <Tag>其他标签在用</Tag>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-md bg-warning/14 px-2 py-0.5 text-meta font-medium text-foreground whitespace-nowrap">
                          <span className="size-1.5 rounded-full bg-warning" />
                          未引用
                        </span>
                      )}
                    </td>
                    <td className="px-3 @[820px]:px-4 py-2.5 align-middle text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-2">
                        <MeterBar ratio={sizeRatio} tone={unused ? "warn" : "normal"} />
                        <span className="w-12 text-right font-mono text-meta tabular-nums">
                          {size(r.size)}
                        </span>
                      </div>
                    </td>
                    <td
                      className="hidden sm:table-cell px-3 @[820px]:px-4 py-2.5 align-middle text-right whitespace-nowrap text-meta text-muted-foreground tabular-nums"
                      title={r.created_at ?? ""}
                    >
                      {r.created_at ? ago(r.created_at) : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
