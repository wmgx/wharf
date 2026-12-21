import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  ChevronDown,
  Cloud,
  Lock,
  MoreHorizontal,
  RefreshCw,
  Search,
  Square,
  Terminal,
  Upload,
} from "lucide-react";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Dot, OpenLink, ServerTag, ago, type Tone } from "@/components/common";
import { ContainerRisk } from "@/components/container-risk";
import { backupIssue, backupState, serviceTruth } from "@/components/health";
import { Segmented } from "@/components/fields";
import { Tip } from "@/components/kit";
import { OpMenu, serviceOps } from "@/components/ops";
import { UpgradeDialog } from "@/components/UpgradeDialog";
import {
  buildBatchUpgradeItems,
  buildServiceUpgradeItems,
  serviceUpdateBadge,
} from "@/lib/serviceUpdates";
import { MultiFilter } from "@/components/PageHeader";
import { StatusBadge, Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { useListState } from "@/lib/listState";
import { cn } from "@/lib/utils";
import { splitNote } from "@/lib/vault";
import { useShell } from "@/store/shell-store";
import type { Change, DataView, EdgeAppView, ServiceData, ServiceView, Status } from "@/types";
import { edgeTone } from "@/lib/edge";
import { normalizeHost, serviceRegularRoutes, sortEdgeDomains } from "@/lib/serviceDomains";

export type UnifiedRow =
  | { kind: "container"; name: string; displayName: string; group: string; where: string; domains: string[]; primaryDomain?: string; address?: string; tone: Tone; text: string; svc: ServiceView }
  | { kind: "edge"; name: string; displayName: string; group: string; where: string; domains: string[]; primaryDomain?: string; tone: Tone; text: string; edge: EdgeAppView };

export function rowsOf(status: Status): UnifiedRow[] {
  const services: UnifiedRow[] = status.services.map((s) => {
    const { tone, text } = serviceTruth(s, status);
    const domains = serviceRegularRoutes(status, s).map((r) => r.spec.hostname);
    return {
      kind: "container",
      name: s.name,
      displayName: s.spec.display_name || s.name,
      group: s.spec.group || "",
      where: s.spec.server,
      domains,
      primaryDomain: normalizeHost(s.spec.primary_domain) || undefined,
      address: Object.values(s.addresses)[0],
      tone,
      text,
      svc: s,
    };
  });
  const edges: UnifiedRow[] = (status.edge_apps ?? []).map((a) => {
    const { tone, text } = edgeTone(a.live, a.drift);
    const sorted = sortEdgeDomains(a.spec.domains, a.spec.primary_domain);
    const domains = sorted.length ? sorted : a.live?.url ? [a.live.url.replace(/^https:\/\//, "")] : [];
    return {
      kind: "edge",
      name: a.name,
      displayName: a.name,
      group: "",
      where: a.spec.kind === "worker" ? "Workers" : "Pages",
      domains,
      primaryDomain: normalizeHost(a.spec.primary_domain) || undefined,
      tone,
      text,
      edge: a,
    };
  });
  return [...services, ...edges].sort((x, y) => Number(y.tone === "bad") - Number(x.tone === "bad") || Number(y.tone === "warn") - Number(x.tone === "warn") || x.displayName.localeCompare(y.displayName));
}

export function ServiceInventoryPanel({ status }: { status: Status }) {
  const [searchParams] = useSearchParams();
  const { guardedNavigate } = useShell();
  const actions = useActions();
  const { data: dataView } = usePoll<DataView>("/api/data", 60000);

  const [q, setQ] = useListState("q", "");
  const [serverFilter, setServerFilter] = useListState("serverFilter", searchParams.get("server") || "all");
  const [groupFilter, setGroupFilter] = useListState("groupFilter", searchParams.get("group") || "all");
  const [statusPick, setStatusPick] = useListState<("issue" | "update" | "nobackup")[]>("statusPick", []);
  const [onlySelected, setOnlySelected] = useState(false);
  const [collapsedGroups, setCollapsedGroups] = useListState<Record<string, boolean>>("collapsedGroups", {});
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [upgradeTarget, setUpgradeTarget] = useState<{ title?: string; services: ServiceView[] } | null>(null);

  const allRows = useMemo(() => rowsOf(status), [status]);
  const backupOf = (name: string, server: string) => dataView?.services.find((s) => s.name === name && s.server === server);

  const allGroups = useMemo(() => {
    const counts: Record<string, number> = {};
    status.services.forEach((s) => {
      const g = s.spec.group || "";
      if (g) counts[g] = (counts[g] || 0) + 1;
    });
    return counts;
  }, [status.services]);

  const issueCount = useMemo(
    () => allRows.filter((r) => r.tone === "bad" || r.tone === "warn").length,
    [allRows],
  );
  const updateCount = useMemo(
    () =>
      allRows.filter(
        (r) =>
          r.kind === "container" &&
          Boolean(status.updates?.services[r.name]?.newer || status.updates?.services[r.name]?.tags?.length),
      ).length,
    [allRows, status.updates],
  );
  const noBackupCount = useMemo(
    () =>
      allRows.filter((r) => {
        if (r.kind !== "container") return false;
        const bk = backupOf(r.name, r.where);
        return backupIssue(bk);
      }).length,
    [allRows, dataView],
  );

  const onlyIssue = statusPick.includes("issue");
  const onlyNoBackup = statusPick.includes("nobackup");
  const onlyUpdate = statusPick.includes("update");

  const filtered = useMemo(() => {
    const kw = q.trim().toLowerCase();
    return allRows.filter((r) => {
      if (onlySelected) return r.kind === "container" && selected.has(r.name);
      if (kw && ![r.name, r.displayName, r.group, r.where, ...r.domains, r.kind === "container" ? r.address ?? "" : ""].some((v) => v.toLowerCase().includes(kw))) {
        return false;
      }
      if (r.kind === "container") {
        if (serverFilter !== "all" && r.where !== serverFilter) return false;
        if (groupFilter === "__ungrouped__" && r.group) return false;
        if (groupFilter !== "all" && groupFilter !== "__ungrouped__" && r.group !== groupFilter) return false;
        if (onlyIssue && r.tone !== "bad" && r.tone !== "warn") return false;
        if (onlyUpdate && !(status.updates?.services[r.name]?.newer || status.updates?.services[r.name]?.tags?.length)) return false;
        if (onlyNoBackup) {
          const bk = backupOf(r.name, r.where);
          if (!backupIssue(bk)) return false;
        }
        return true;
      } else {
        if (serverFilter !== "all" && serverFilter !== "cloudflare") return false;
        if (groupFilter !== "all" && groupFilter !== "__ungrouped__") return false;
        if (onlyIssue && r.tone !== "bad" && r.tone !== "warn") return false;
        if (onlyUpdate || onlyNoBackup) return false;
        return true;
      }
    });
  }, [allRows, q, serverFilter, groupFilter, onlyIssue, onlyUpdate, onlyNoBackup, onlySelected, selected, status.updates, dataView]);

  const filtersOn = Boolean(q || serverFilter !== "all" || groupFilter !== "all" || statusPick.length || onlySelected);
  const containerNamesInView = filtered.filter((r) => r.kind === "container").map((r) => r.name);
  const hiddenCount = [...selected].filter((name) => !containerNamesInView.includes(name)).length;
  const checkedInViewCount = containerNamesInView.filter((n) => selected.has(n)).length;
  const allChecked = containerNamesInView.length > 0 && checkedInViewCount === containerNamesInView.length;
  const someChecked = checkedInViewCount > 0 && checkedInViewCount < containerNamesInView.length;

  const toggleSelect = (name: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  };

  const toggleGroupSelect = (names: string[]) => {
    setSelected((prev) => {
      const next = new Set(prev);
      const every = names.every((n) => next.has(n));
      names.forEach((n) => (every ? next.delete(n) : next.add(n)));
      return next;
    });
  };

  const runBatchAction = (action: "restart" | "update" | "stop", names: string[], labelPrefix = "批量") => {
    if (!names.length) return;
    if (action === "restart") {
      if (names.length === 1) {
        actions.restart(names[0]);
      } else {
        actions.plan({
          title: `${labelPrefix}重启 ${names.length} 个服务`,
          serviceAction: { action: "restart", tag: names.join(",") },
          onApplied: () => setSelected(new Set()),
        });
      }
      return;
    }
    if (action === "update") {
      const svcs = names
        .map((n) => status.services.find((s) => s.name === n))
        .filter((s): s is ServiceView => Boolean(s));
      if (buildBatchUpgradeItems(svcs, status.updates?.services).length > 0) {
        setUpgradeTarget({
          title: `${labelPrefix}升级（${svcs.length} 个服务）`,
          services: svcs,
        });
        return;
      }
      const changes: Change[] = names.map((n) => ({ op: "refresh_images", name: n }));
      actions.plan({
        title: `${labelPrefix}更新 ${names.length} 个服务`,
        changes,
        onApplied: () => setSelected(new Set()),
      });
      return;
    }
    const changes: Change[] = names
      .map((n) => status.services.find((s) => s.name === n))
      .filter((s): s is ServiceView => Boolean(s))
      .map((s) => ({ op: "upsert_service", name: s.name, spec: { ...s.spec, stopped: true } }));
    actions.plan({
      title: `${labelPrefix}停止 ${changes.length} 个服务`,
      changes,
      onApplied: () => setSelected(new Set()),
    });
  };

  const tableRows = useMemo(() => {
    const groupBuckets: Record<string, Extract<UnifiedRow, { kind: "container" }>[]> = {};
    filtered.forEach((r) => {
      if (r.kind === "container" && r.group) {
        groupBuckets[r.group] = groupBuckets[r.group] || [];
        groupBuckets[r.group].push(r);
      }
    });
    const renderedGroups = new Set<string>();
    const blocks: (
      | { type: "group"; name: string; members: Extract<UnifiedRow, { kind: "container" }>[] }
      | { type: "row"; row: UnifiedRow; indented: boolean }
    )[] = [];

    filtered.forEach((r) => {
      if (r.kind === "container" && r.group && (groupBuckets[r.group]?.length || 0) >= 2) {
        const g = r.group;
        if (renderedGroups.has(g)) return;
        renderedGroups.add(g);
        const members = groupBuckets[g];
        blocks.push({ type: "group", name: g, members });
        if (collapsedGroups[g] === false || filtersOn) {
          members.forEach((m) => blocks.push({ type: "row", row: m, indented: true }));
        }
      } else {
        blocks.push({ type: "row", row: r, indented: false });
      }
    });
    return blocks;
  }, [filtered, collapsedGroups, filtersOn]);

  const isExpanded = (g: string) => collapsedGroups[g] === false || filtersOn;
  const toggleExpand = (g: string) => setCollapsedGroups((c) => ({ ...c, [g]: isExpanded(g) ? true : false }));

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {status.servers.length > 6 ? (
          <AppSelect
            ariaLabel="筛选服务器"
            searchable
            value={serverFilter}
            onValueChange={setServerFilter}
            options={[
              { value: "all", label: "全部服务器" },
              ...status.servers.map((sv) => ({ value: sv.name, label: sv.name })),
              ...(status.edge_apps?.length ? [{ value: "cloudflare", label: "Cloudflare" }] : []),
            ]}
          />
        ) : (
          <Segmented
            value={serverFilter}
            onChange={setServerFilter}
            options={[
              ["all", "全部"],
              ...status.servers.map((sv): [string, string] => [sv.name, sv.name]),
              ...(status.edge_apps?.length ? ([["cloudflare", "Cloudflare"]] as [string, string][]) : []),
            ]}
          />
        )}

        <div className="relative w-full max-sm:-order-1 sm:w-auto">
          <Search className="size-4 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} aria-label="搜索服务" placeholder="搜索" className="h-8 w-full sm:w-72 pl-8 text-body" />
        </div>

        <MultiFilter
          label="状态"
          value={statusPick}
          onChange={setStatusPick}
          options={[
            { value: "issue", label: "有问题", count: issueCount },
            { value: "update", label: "有新版本", count: updateCount },
            { value: "nobackup", label: "有数据没备份", count: noBackupCount },
          ]}
        />

        {Object.keys(allGroups).length > 0 && (
          <AppSelect
            value={groupFilter}
            onValueChange={setGroupFilter}
            ariaLabel="按服务组筛选"
            className="w-36 h-8 shrink-0"
            options={[
              { value: "all", label: "全部服务组" },
              ...Object.entries(allGroups).map(([g, cnt]) => ({ value: g, label: `${g}（${cnt}）` })),
              { value: "__ungrouped__", label: "不在组里的" },
            ]}
          />
        )}

        {filtersOn && (
          <button
            type="button"
            onClick={() => {
              setQ("");
              setServerFilter("all");
              setGroupFilter("all");
              setStatusPick([]);
              setOnlySelected(false);
            }}
            className="h-8 px-2 text-body text-muted-foreground hover:text-foreground cursor-pointer"
          >
            清除筛选
          </button>
        )}
      </div>

      <div className="hidden md:block rounded-xl border bg-card table-scroll table-fill">
        <table className="w-full table-fixed min-w-[704px] text-body text-left">
          <thead className="text-body text-muted-foreground">
            <tr className="border-b">
              <th className="w-10 pl-4 pr-0 py-2.5 font-normal">
                <Checkbox
                  checked={allChecked ? true : someChecked ? "indeterminate" : false}
                  onCheckedChange={() => toggleGroupSelect(containerNamesInView)}
                  aria-label="全选服务"
                  className={cn(selected.size === 0 && "opacity-40 hover:opacity-100")}
                />
              </th>
              <th className="px-3 py-2.5 font-normal">服务</th>
              <th className="w-36 px-3 py-2.5 font-normal xl:w-44">状态</th>
              <th className="w-24 px-3 py-2.5 font-normal xl:w-28">所在</th>
              <th className="w-40 px-3 py-2.5 font-normal xl:w-60">域名</th>
              <th className="w-28 px-3 py-2.5 font-normal xl:w-32">备份</th>
              <th className="w-12 pr-4 py-2.5" aria-label="操作" />
            </tr>
          </thead>
          <tbody className="divide-y">
            {tableRows.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-14 text-center text-muted-foreground">
                  没有符合条件的服务
                </td>
              </tr>
            ) : (
              tableRows.map((blk) => {
                if (blk.type === "group") {
                  const expanded = isExpanded(blk.name);
                  const memberNames = blk.members.map((m) => m.name);
                  const grpChecked = memberNames.every((n) => selected.has(n));
                  const grpSome = !grpChecked && memberNames.some((n) => selected.has(n));
                  const bad = blk.members.filter((m) => m.tone === "bad" || m.tone === "warn");
                  const worst: Tone = blk.members.some((m) => m.tone === "bad") ? "bad" : bad.length ? "warn" : "ok";
                  const doms = blk.members.flatMap((m) => m.domains);
                  return (
                    <tr key={`grp:${blk.name}`} onClick={() => toggleExpand(blk.name)} className="group cursor-pointer hover:bg-accent/50 transition-colors">
                      <td className="pl-4 pr-0 py-3" onClick={(ev) => ev.stopPropagation()}>
                        <Checkbox
                          checked={grpChecked ? true : grpSome ? "indeterminate" : false}
                          onCheckedChange={() => toggleGroupSelect(memberNames)}
                          aria-label={`选择服务组 ${blk.name}`}
                          className={cn(!grpChecked && !grpSome && selected.size === 0 && "opacity-0 group-hover:opacity-100")}
                        />
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-2 min-w-0">
                          <ChevronDown className={cn("size-4 text-muted-foreground transition-transform shrink-0", !expanded && "-rotate-90")} />
                          <span className="font-medium truncate">{blk.name}</span>
                          <Tag>服务组 · {blk.members.length} 台</Tag>
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        <StatusBadge tone={worst} text={bad.length ? `${bad.length} 台有问题` : `${blk.members.length} 台都在运行`} />
                      </td>
                      <td className="px-3 py-3 text-muted-foreground truncate">{Array.from(new Set(blk.members.map((m) => m.where))).join("、")}</td>
                      <td className="px-3 py-3 font-mono text-meta text-muted-foreground truncate">
                        {doms.length ? `${doms[0]}${doms.length > 1 ? ` 等 ${doms.length} 个` : ""}` : "—"}
                      </td>
                      <td className="px-3 py-3 text-muted-foreground">—</td>
                      <td className="pr-4 py-3 text-right" onClick={(ev) => ev.stopPropagation()}>
                        <DropdownMenu modal={false}>
                          <DropdownMenuTrigger asChild>
                            <Button type="button" variant="ghost" size="icon-sm" aria-label={`服务组 ${blk.name} 的操作`} className="text-muted-foreground">
                              <MoreHorizontal className="size-4" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end" className="w-44 text-body">
                            <DropdownMenuItem onSelect={() => runBatchAction("restart", memberNames, `整组 ${blk.name} `)}>
                              <RefreshCw className="size-3.5 mr-1.5" />
                              整组重启
                            </DropdownMenuItem>
                            <DropdownMenuItem onSelect={() => runBatchAction("update", memberNames, `整组 ${blk.name} `)}>
                              <Upload className="size-3.5 mr-1.5" />
                              整组更新
                            </DropdownMenuItem>
                            <DropdownMenuItem onSelect={() => guardedNavigate(`/observe?tab=logs&services=${encodeURIComponent(memberNames.join(","))}`)}>
                              <Terminal className="size-3.5 mr-1.5" />
                              合并看日志
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem className="text-destructive focus:text-destructive" onSelect={() => runBatchAction("stop", memberNames, `整组 ${blk.name} `)}>
                              <Square className="size-3.5 mr-1.5" />
                              整组停止
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </td>
                    </tr>
                  );
                }

                const { row, indented } = blk;
                if (row.kind === "edge") {
                  return (
                    <tr
                      key={`edge:${row.name}`}
                      tabIndex={0}
                      data-list-key={row.name}
                      onKeyDown={(e) => {
                        if (e.target === e.currentTarget && e.key === "Enter") guardedNavigate(`/edge/${encodeURIComponent(row.name)}`);
                      }}
                      onClick={() => guardedNavigate(`/edge/${encodeURIComponent(row.name)}`)}
                      className="hover:bg-accent/50 cursor-pointer transition-colors"
                    >
                      <td className="pl-4 pr-0 py-3" />
                      <td className="px-3 py-3">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <Cloud className="size-3.5 text-muted-foreground shrink-0" />
                          <span className="font-medium truncate">{row.displayName}</span>
                        </div>
                      </td>
                      <td className="px-3 py-3">
                        <StatusBadge tone={row.tone} text={row.text} />
                      </td>
                      <td className="px-3 py-3">
                        <ServerTag name={row.where} />
                      </td>
                      <td className="px-3 py-3 font-mono text-meta" onClick={(e) => e.stopPropagation()}>
                        {row.domains.length ? (
                          <div className="space-y-0.5 min-w-0">
                            {row.domains.slice(0, 2).map((h) => (
                              <div key={h} className="flex items-center gap-1 min-w-0">
                                <span className="truncate"><OpenLink value={h} /></span>
                                {row.domains.length > 1 && row.primaryDomain === normalizeHost(h) && <Tag tone="info">主</Tag>}
                              </div>
                            ))}
                            {row.domains.length > 2 && <div className="text-muted-foreground font-sans">还有 {row.domains.length - 2} 个</div>}
                          </div>
                        ) : "—"}
                      </td>
                      <td className="px-3 py-3 text-muted-foreground">不需要</td>
                      <td className="pr-4 py-3" />
                    </tr>
                  );
                }

                const s = row.svc;
                const checked = selected.has(s.name);
                const upd = status.updates?.services[s.name];
                const updBadge = serviceUpdateBadge(buildServiceUpgradeItems(s, upd));
                const note = s.note ? splitNote(s.note) : null;
                return (
                  <tr
                    key={`svc:${s.name}`}
                    tabIndex={0}
                    data-list-key={s.name}
                    onKeyDown={(e) => {
                      if (e.target === e.currentTarget && e.key === "Enter") guardedNavigate(`/services/${encodeURIComponent(s.name)}`);
                    }}
                    onClick={() => guardedNavigate(`/services/${encodeURIComponent(s.name)}`)}
                    className={cn("group hover:bg-accent/50 cursor-pointer transition-colors", checked && "bg-primary/5")}
                  >
                    <td className="pl-4 pr-0 py-3" onClick={(ev) => ev.stopPropagation()}>
                      <Checkbox
                        checked={checked}
                        onCheckedChange={() => toggleSelect(s.name)}
                        aria-label={`选择 ${row.displayName}`}
                        className={cn(!checked && selected.size === 0 && "opacity-0 group-hover:opacity-100 focus-visible:opacity-100")}
                      />
                    </td>
                    <td className={cn("px-3 py-3", indented && "pl-9")}>
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="font-medium truncate">{row.displayName}</span>
                        <ContainerRisk risks={s.risks} />
                      </div>
                      {(row.displayName !== s.name || note) && (
                        <div className="flex items-center gap-1 text-meta text-muted-foreground min-w-0">
                          {row.displayName !== s.name && <span className="truncate font-mono">{s.name}</span>}
                          {row.displayName !== s.name && note && <span>·</span>}
                          {note?.sealed && !note.plain && <Lock className="size-3 shrink-0" />}
                          {note && <span className="truncate">{(note.plain || "私密备注").split("\n")[0]}</span>}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <StatusBadge tone={row.tone} text={row.text} />
                        {updBadge && (
                          <Tag tone="info">
                            <span className="truncate" title={updBadge.tooltip}>
                              {updBadge.text}
                            </span>
                          </Tag>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3" onClick={(ev) => ev.stopPropagation()}>
                      <ServerTag name={row.where} onClick={() => guardedNavigate(`/servers/${encodeURIComponent(row.where)}`)} />
                    </td>
                    <td className="px-3 py-3 font-mono text-meta" onClick={(ev) => ev.stopPropagation()}>
                      {row.domains.length ? (
                        <div className="space-y-0.5 min-w-0">
                          {row.domains.slice(0, 2).map((h) => (
                            <div key={h} className="flex items-center gap-1 min-w-0">
                              <span className="truncate"><OpenLink value={h} /></span>
                              {row.domains.length > 1 && row.primaryDomain === normalizeHost(h) && <Tag tone="info">主</Tag>}
                            </div>
                          ))}
                          {row.domains.length > 2 && <div className="text-muted-foreground font-sans">还有 {row.domains.length - 2} 个</div>}
                        </div>
                      ) : row.address ? (
                        <OpenLink value={row.address} className="text-muted-foreground" />
                      ) : (
                        <span className="text-muted-foreground">未开放端口</span>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <BackupStatus data={backupOf(s.name, s.spec.server)} />
                    </td>
                    <td className="pr-4 py-3 text-right" onClick={(ev) => ev.stopPropagation()}>
                      <OpMenu ops={serviceOps} target={s} label={`${s.name} 的操作`} size="icon-sm" />
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* 窄屏卡片 */}
      <div className="md:hidden space-y-2">
        {filtered.length === 0 ? (
          <div className="rounded-xl border bg-card py-10 text-center text-body text-muted-foreground">没有符合条件的服务</div>
        ) : (
          filtered.map((r) => {
            const path = r.kind === "edge" ? `/edge/${encodeURIComponent(r.name)}` : `/services/${encodeURIComponent(r.name)}`;
            return (
              <div
                key={`${r.kind}:${r.name}`}
                data-list-key={r.name}
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.target === e.currentTarget && e.key === "Enter") guardedNavigate(path);
                }}
                onClick={() => guardedNavigate(path)}
                className="w-full rounded-xl border bg-card px-4 py-3 text-left text-body cursor-pointer space-y-1.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex flex-wrap items-baseline gap-x-2">
                    <span className="font-medium truncate">{r.displayName}</span>
                    {r.name !== r.displayName && <span className="font-mono text-meta text-muted-foreground wrap-anywhere">{r.name}</span>}
                  </div>
                  {r.kind === "container" && (
                    <div onClick={(e) => e.stopPropagation()}>
                      <OpMenu ops={serviceOps} target={r.svc} label={`${r.svc.name} 的操作`} size="icon-sm" />
                    </div>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <StatusBadge tone={r.tone} text={r.text} />
                  <ServerTag name={r.where} />
                  {r.kind === "container" && <BackupStatus data={backupOf(r.name, r.where)} />}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* 批量操作条 */}
      {selected.size > 0 && (
        <div className="sticky bottom-4 z-20 mx-auto w-fit rounded-xl border bg-popover shadow-lg pl-4 pr-2 py-2 flex flex-wrap items-center gap-2 text-body">
          <span className="font-medium tabular-nums">
            已选 {selected.size} 个
            {hiddenCount > 0 && ` · ${hiddenCount} 项不在当前列表`}
          </span>
          {(hiddenCount > 0 || onlySelected) && (
            <Button type="button" variant="outline" size="xs" onClick={() => setOnlySelected((v) => !v)}>
              {onlySelected ? "恢复筛选" : "仅看已选"}
            </Button>
          )}
          <div className="flex items-center gap-1">
            <Button type="button" variant="ghost" size="sm" onClick={() => runBatchAction("restart", Array.from(selected))}>
              重启
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => runBatchAction("update", Array.from(selected))}>
              更新
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => guardedNavigate(`/observe?tab=logs&services=${encodeURIComponent(Array.from(selected).join(","))}`)}>
              合并看日志
            </Button>
            <Button type="button" variant="ghost" size="sm" className="text-destructive hover:text-destructive" onClick={() => runBatchAction("stop", Array.from(selected))}>
              停止
            </Button>
            <div className="h-5 w-px bg-border mx-1" />
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="text-muted-foreground"
              onClick={() => {
                setSelected(new Set());
                setOnlySelected(false);
              }}
            >
              取消选择
            </Button>
          </div>
        </div>
      )}
      <UpgradeDialog
        open={Boolean(upgradeTarget)}
        onOpenChange={(o) => !o && setUpgradeTarget(null)}
        services={upgradeTarget?.services ?? []}
        updates={status.updates?.services}
        title={upgradeTarget?.title}
        onApplied={() => setSelected(new Set())}
      />
    </div>
  );
}

function BackupStatus({ data }: { data?: ServiceData }) {
  const { tone, label } = backupState(data);
  if (tone === "idle") return <span className="text-muted-foreground">—</span>;
  const time = data?.last_failed ?? data?.last_ok;
  const detail = time ? `${label} · ${new Date(time).toLocaleString("zh-CN")}` : label;
  return (
    <Tip text={detail}>
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-meta" aria-label={detail}>
        <Dot tone={tone} />
        {tone === "ok" && data?.last_ok ? ago(data.last_ok) : label}
      </span>
    </Tip>
  );
}
