import { useEffect, useMemo, useState } from "react";
import { ArrowUpRightIcon, LockOpen, MoreHorizontal, PlayIcon, SearchIcon, Settings2, Trash2Icon } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { ApiError, api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { ago, ErrorNote } from "@/components/common";
import { Segmented } from "@/components/fields";
import { backupIssue, backupState } from "@/components/health";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { editableServiceSpec } from "@/lib/draft";
import { useStatus } from "@/status";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useListState } from "@/lib/listState";
import { useShell } from "@/store/shell-store";
import type { DataCleanupView, DataStatus, DataView, ServiceView } from "@/types";
import { BackupMaintenance } from "./BackupMaintenance";

const defaultRetention = { daily: 7, weekly: 4, monthly: 6 };

function BackupPolicy({ svc, close, refresh }: { svc: ServiceView; close: () => void; refresh: () => void }) {
  const { status } = useStatus();
  const actions = useActions();
  const backup = svc.spec.backup;
  const current = backup?.retention ?? defaultRetention;
  const [to, setTo] = useState(backup?.to ?? "");
  const [keep, setKeep] = useState({ daily: String(current.daily), weekly: String(current.weekly), monthly: String(current.monthly) });
  const [exclude, setExclude] = useState((backup?.exclude ?? []).join("\n"));
  const units = [["daily", "天", 365], ["weekly", "周", 104], ["monthly", "月", 60]] as const;
  const retention = { daily: Number(keep.daily), weekly: Number(keep.weekly), monthly: Number(keep.monthly) };
  const valid = units.every(([k, , max]) => /^\d+$/.test(keep[k]) && retention[k] <= max)
    && units.some(([k]) => retention[k] > 0);
  const rules = exclude.split("\n").map((r) => r.trim()).filter(Boolean);
  const changedRetention = units.some(([k]) => retention[k] !== current[k]);
  const changed = to !== backup?.to || changedRetention || rules.join("\n") !== (backup?.exclude ?? []).join("\n");
  const save = () => {
    const latest = status?.services.find((s) => s.name === svc.name);
    if (!latest || latest.version !== svc.version) return toast.error("服务配置已变化，请重新打开");
    const spec = editableServiceSpec(latest.spec);
    close();
    actions.plan({
      title: `改 ${svc.name} 的备份`,
      changes: [{ op: "upsert_service", name: svc.name, spec: { ...spec, backup: {
        ...backup, to, retention: changedRetention ? retention : backup?.retention, exclude: rules,
      } } }],
      onApplied: refresh,
    });
  };
  return (
    <Dialog open onOpenChange={(open) => { if (!open) close(); }}>
      <DialogContent className="sm:max-w-md" aria-describedby={undefined}>
        <DialogHeader><DialogTitle>{svc.name} 的备份</DialogTitle></DialogHeader>
        <div className="grid gap-3 text-body">
          <div className="grid gap-1.5">
            每天备份到
            <AppSelect value={to} placeholder={to || "请选择"} ariaLabel="每天备份到" className="w-full font-mono" onValueChange={setTo}
              options={(status?.servers ?? []).filter((s) => s.joined && s.name !== svc.spec.server)
                .map((s) => ({ value: s.name, label: s.name }))} />
          </div>
          <fieldset className="space-y-1.5">
            <legend>保留</legend>
            <div className="flex flex-wrap gap-3">
              {units.map(([key, unit, max]) => (
                <label key={key} className="flex items-center gap-1">
                  <Input className="w-16 px-1 text-center font-mono" inputMode="numeric" aria-label={`保留${unit}数`}
                    aria-invalid={keep[key] === "" || retention[key] > max}
                    value={keep[key]} onChange={(e) => setKeep({ ...keep, [key]: e.target.value.replace(/\D/g, "") })} />
                  {unit}
                </label>
              ))}
            </div>
            {!valid && <span className="text-meta text-destructive">上限为 365 天、104 周、60 月，不能全为 0</span>}
          </fieldset>
          <label className="grid gap-1.5">
            不备份
            <Textarea rows={2} placeholder="cache/" className="font-mono text-body" value={exclude} onChange={(e) => setExclude(e.target.value)} />
          </label>
        </div>
        <DialogFooter>
          <Button size="sm" variant="outline" onClick={close}>取消</Button>
          <Button size="sm" disabled={!valid || !changed || !to} onClick={save}>预览后执行</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

const ORDER: DataStatus[] = ["stale", "off", "uncovered", "ok", "none"];

function fmtBytes(bytes?: number | null): string {
  if (bytes == null) return "-";
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function Data() {
  const { data, loading, error, refresh } = usePoll<DataView>("/api/data", 15000);
  const actions = useActions();
  const { status } = useStatus();
  const specs = new Map(status?.services.map((svc) => [svc.name, svc]));
  const [policy, setPolicy] = useState<ServiceView>();
  const [unlocking, setUnlocking] = useState("");
  const unlock = async (name: string, target: string) => {
    setUnlocking(name);
    try {
      await api.post(`/api/services/${encodeURIComponent(name)}/backups/unlock`, { target, stale_only: true });
      toast.success(`已清理 ${name} 的过期锁`);
      refresh();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setUnlocking("");
    }
  };
  const { guardedNavigate } = useShell();
  const [search, setSearch] = useListState("search", "");
  const query = search.trim().toLowerCase();
  const [params, setParams] = useSearchParams();
  const show = params.get("show") ?? "all";
  const target = params.get("target") ?? "";
  const services = data?.services ?? [];
  const problems = services.filter(backupIssue);
  const targets = useMemo(
    () => [...new Set(services.map((s) => s.target).filter((x): x is string => Boolean(x)))].sort(),
    [services],
  );
  const rows = services
    .filter(
      (s) =>
        (!target || s.target === target) &&
        `${s.name} ${specs.get(s.name)?.spec.display_name ?? ""} ${s.server} ${s.target ?? ""}`.toLowerCase().includes(query) &&
        (show === "problems"
          ? backupIssue(s)
          : show === "ok"
            ? s.status === "ok"
            : show === "off"
              ? s.status === "off"
              : true),
    )
    .sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  const set = (key: string, value: string, fallback: string) => {
    const next = new URLSearchParams(params);
    if (value === fallback) next.delete(key);
    else next.set(key, value);
    setParams(next, { replace: true });
  };
  const run = async (name: string) => {
    try {
      const { run_id } = await api.post<{ run_id: string }>(
        `/api/services/${encodeURIComponent(name)}/backups`,
        {},
      );
      actions.watch(run_id, `备份 ${name}`);
      setTimeout(refresh, 3000);
    } catch (e) {
      toast.error("开始备份失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-3">
      <ErrorNote error={error} />
      <div className="flex flex-wrap items-center gap-2">
        <div className="max-w-full overflow-x-auto">
          <Segmented
            value={show}
            options={[
              ["all", "全部"],
              ["ok", "正常"],
              ["problems", `需关注 ${problems.length}`],
              ["off", "未开启"],
            ]}
            onChange={(v) => set("show", v, "all")}
          />
        </div>
        <div className="relative w-full sm:w-64">
          <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label="搜索服务、服务器或备份目标"
            className="h-8 pl-8 text-body"
            placeholder="搜索"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        {targets.length > 0 && (
          <AppSelect
            ariaLabel="按备份目标机筛选"
            value={target || "__all__"}
            onValueChange={(v) => set("target", v === "__all__" ? "" : v, "")}
            className="w-40"
            options={[
              { value: "__all__", label: "全部备份机" },
              ...targets.map((name) => ({ value: name, label: `备份到 ${name}` })),
            ]}
          />
        )}
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="ml-auto"
          onClick={() => guardedNavigate("/system")}
        >
          <ArrowUpRightIcon className="size-3.5" />
          控制面备份
        </Button>
        <BackupMaintenance refresh={refresh} />
      </div>

      <DataTable
        fill
        loading={loading}
        rows={rows}
        rowKey={(s) => s.name}
        onRowClick={(s) => guardedNavigate(`/services/${encodeURIComponent(s.name)}?tab=data&sub=backup`)}
        empty={<EmptyState title={services.length ? "没有符合条件的服务" : "还没有服务"} />}
        cols={[
          {
            key: "svc",
            header: "服务",
            cell: (s) => {
              const displayName = specs.get(s.name)?.spec.display_name;
              const outside = s.mounts.filter(
                (m) => m.kind === "external_dir" || m.kind === "named_volume",
              ).length;
              const summary = !s.mounts.length
                ? "没有数据卷"
                : outside
                  ? `${s.mounts.length} 处挂载，${outside} 处不在备份范围`
                  : `${s.mounts.length} 处挂载`;
              return (
                <div className="min-w-0 space-y-0.5">
                  <div className="font-mono font-medium wrap-anywhere">{s.name}</div>
                  <div className="text-meta text-muted-foreground wrap-anywhere">
                    {displayName && displayName !== s.name ? `${displayName} · ` : ""}{summary}
                  </div>
                </div>
              );
            },
          },
          {
            key: "route",
            header: "从 → 到",
            cell: (s) => (
              <span className="font-mono text-meta whitespace-nowrap">
                {s.server} → {s.target ?? "-"}
              </span>
            ),
          },
          {
            key: "keep",
            header: "保留",
            show: "hidden lg:table-cell",
            cell: (s) => {
              const b = specs.get(s.name)?.spec.backup;
              if (!s.target || !b || b.to !== s.target) return "—";
              const r = b.retention ?? defaultRetention;
              return <span className="whitespace-nowrap text-muted-foreground tabular-nums">{r.daily} 天 · {r.weekly} 周 · {r.monthly} 月</span>;
            },
          },
          {
            key: "last",
            header: "最近成功",
            show: "hidden md:table-cell",
            cell: (s) => (
              <span className="text-muted-foreground whitespace-nowrap">
                {s.last_ok ? ago(s.last_ok) : "—"}
              </span>
            ),
          },
          {
            key: "st",
            header: "状态",
            cell: (s) => {
              const backup = backupState(s);
              return <StatusBadge tone={backup.tone} text={backup.label} />;
            },
          },
          {
            key: "op",
            header: "",
            right: true,
            bare: true,
            cell: (s) => {
              const path = `/services/${encodeURIComponent(s.name)}?tab=data&sub=backup`;
              return (
                <span className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                  {s.target ? (
                    <>
                      <Button variant="ghost" size="sm" onClick={() => void run(s.name)}>
                        <PlayIcon className="size-3.5" />
                        立即备份
                      </Button>
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon-xs" aria-label={`${s.name} 更多`}><MoreHorizontal /></Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuItem disabled={specs.get(s.name)?.spec.backup?.to !== s.target}
                            onSelect={() => setPolicy(specs.get(s.name))}>
                            <Settings2 />改备份
                          </DropdownMenuItem>
                          <DropdownMenuItem disabled={!!unlocking} onSelect={() => void unlock(s.name, s.target!)}>
                            <LockOpen />清理残留锁
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </>
                  ) : s.status === "off" && (
                    <Button variant="ghost" size="xs" asChild>
                      <Link to={path}>去开启</Link>
                    </Button>
                  )}
                </span>
              );
            },
          },
        ]}
      />
      {policy && <BackupPolicy svc={policy} close={() => setPolicy(undefined)} refresh={refresh} />}
    </div>
  );
}

function DataCleanupPanel() {
  const { data, loading, error, refresh } = usePoll<DataCleanupView>("/api/data/cleanup", 30000);
  const [autoExpire, setAutoExpire] = useState(false);
  const [keepDays, setKeepDays] = useState("7");
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const [srvFilter, setSrvFilter] = useState("");
  const [srcFilter, setSrcFilter] = useState("");
  const [onlyExpired, setOnlyExpired] = useState(false);
  const [confirmState, setConfirmState] = useState<{
    req: Record<string, unknown>;
    confirmText: string;
    count: number;
    totalBytes: number;
  } | null>(null);
  const [cleaning, setCleaning] = useState(false);

  useEffect(() => {
    if (!data?.policy) return;
    setAutoExpire(data.policy.auto_expire);
    setKeepDays(String(data.policy.keep_days));
  }, [data?.policy]);

  const savePolicy = async () => {
    const days = Math.min(365, Math.max(1, Number(keepDays) || 7));
    setSavingPolicy(true);
    try {
      await api.put("/api/data/cleanup/policy", {
        auto_expire: autoExpire,
        keep_days: days,
      });
      toast.success("已更新保留策略");
      refresh();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setSavingPolicy(false);
    }
  };

  const triggerCleanup = async (req: Record<string, unknown>) => {
    try {
      await api.post("/api/data/cleanup", req);
      toast.success("清理完成");
      setPicked([]);
      refresh();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && e.body.details?.confirm) {
        setConfirmState({
          req,
          confirmText: String(e.body.details.confirm),
          count: Number(e.body.details.count ?? 0),
          totalBytes: Number(e.body.details.total_bytes ?? 0),
        });
        return;
      }
      toast.error("清理请求失败", { description: (e as Error).message });
    }
  };

  const executeConfirmed = async () => {
    if (!confirmState) return;
    setCleaning(true);
    try {
      await api.post("/api/data/cleanup", {
        ...confirmState.req,
        confirm: confirmState.confirmText,
      });
      toast.success(`已清理 ${confirmState.count} 项孤儿数据`);
      setConfirmState(null);
      setPicked([]);
      refresh();
    } catch (e) {
      toast.error("清理失败", { description: (e as Error).message });
    } finally {
      setCleaning(false);
    }
  };

  const items = data?.items ?? [];
  const cleanServers = useMemo(() => [...new Set(items.map((i) => i.server))].sort(), [items]);
  const cleanSources = useMemo(() => [...new Set(items.map((i) => i.source))].sort(), [items]);
  const visibleItems = useMemo(
    () =>
      items.filter(
        (i) =>
          (!srvFilter || i.server === srvFilter) &&
          (!srcFilter || i.source === srcFilter) &&
          (!onlyExpired || i.expired),
      ),
    [items, srvFilter, srcFilter, onlyExpired],
  );

  return (
    <div className="space-y-3">
      <ErrorNote error={error} />

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <AppSelect
            ariaLabel="按服务器筛选"
            value={srvFilter || "__all__"}
            onValueChange={(v) => setSrvFilter(v === "__all__" ? "" : v)}
            className="w-36"
            options={[
              { value: "__all__", label: "全部服务器" },
              ...cleanServers.map((s) => ({ value: s, label: s })),
            ]}
          />
          <AppSelect
            ariaLabel="按来源筛选"
            value={srcFilter || "__all__"}
            onValueChange={(v) => setSrcFilter(v === "__all__" ? "" : v)}
            className="w-36"
            options={[
              { value: "__all__", label: "全部来源" },
              ...cleanSources.map((s) => ({ value: s, label: s })),
            ]}
          />
          <Button
            type="button"
            size="sm"
            variant={onlyExpired ? "secondary" : "outline"}
            onClick={() => setOnlyExpired((v) => !v)}
          >
            已到期{data?.expired_items ? `（${data.expired_items}）` : ""}
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <label className="flex items-center gap-1.5 cursor-pointer">
            <Checkbox checked={autoExpire} onCheckedChange={(v) => setAutoExpire(v === true)} />
            <span>到期自动清理</span>
          </label>
          <span className="text-muted-foreground">保留天数</span>
          <Input
            type="number"
            min={1}
            max={365}
            value={keepDays}
            onChange={(e) => setKeepDays(e.target.value)}
            className="h-8 w-16 font-mono text-xs"
          />
          <Button type="button" size="sm" variant="outline" disabled={savingPolicy} onClick={savePolicy}>
            {savingPolicy ? "保存中…" : "保存策略"}
          </Button>
          {data && data.expired_items > 0 && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void triggerCleanup({ expired_only: true })}
            >
              清理已过期 ({data.expired_items})
            </Button>
          )}
          {picked.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant="destructive"
              onClick={() => void triggerCleanup({ ids: picked })}
            >
              <Trash2Icon className="size-3.5" />
              清理已选 ({picked.length})
            </Button>
          )}
        </div>
      </div>

      {data && (!!data.warnings?.length || data.prune_reclaimable_bytes != null) && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <span>
            可清理 {data.total_items} 项 · {fmtBytes(data.total_bytes)}
          </span>
          {data.prune_reclaimable_bytes != null && (
            <span>在线机器 Docker 缓存可回收约 {fmtBytes(data.prune_reclaimable_bytes)}</span>
          )}
          {!!data.warnings?.length && <span className="text-warning">{data.warnings.join("；")}</span>}
        </div>
      )}

      <DataTable
        fill
        loading={loading}
        rows={visibleItems}
        rowKey={(it) => it.id}
        empty={<EmptyState title="暂无待清理残留数据" />}
        cols={[
          {
            key: "pick",
            header: "",
            width: "w-10",
            cell: (it) => (
              <Checkbox
                disabled={it.blocked}
                checked={picked.includes(it.id)}
                aria-label={`选择 ${it.display}`}
                onCheckedChange={(v) =>
                  setPicked((prev) =>
                    v ? [...prev, it.id] : prev.filter((x) => x !== it.id),
                  )
                }
              />
            ),
          },
          {
            key: "path",
            header: "名称与路径",
            cell: (it) => (
              <div className="min-w-0">
                <div className="font-medium wrap-anywhere">{it.display || it.source}</div>
                <div className="font-mono text-meta text-muted-foreground break-all">{it.target}</div>
              </div>
            ),
          },
          {
            key: "source",
            header: "来源",
            show: "hidden md:table-cell",
            cell: (it) => <span className="text-meta">{it.source}</span>,
          },
          {
            key: "server",
            header: "服务器",
            cell: (it) => (
              <span className="font-mono text-meta">
                {it.server}
                {it.service ? ` / ${it.service}` : ""}
              </span>
            ),
          },
          {
            key: "state",
            header: "到期",
            cell: (it) => (
              <StatusBadge
                tone={it.blocked ? "warn" : it.expired ? "bad" : "idle"}
                text={it.blocked ? "受保护" : it.expired ? "已过期" : "保留期内"}
              />
            ),
          },
          {
            key: "size",
            header: "大小",
            right: true,
            className: "font-mono tabular-nums",
            cell: (it) => fmtBytes(it.size_bytes),
          },
        ]}
      />

      <Dialog open={Boolean(confirmState)} onOpenChange={(v) => !v && setConfirmState(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>确认永久清理孤儿数据</DialogTitle>
            <DialogDescription>
              即将永久删除 {confirmState?.count ?? 0} 项残留数据（约{" "}
              {fmtBytes(confirmState?.totalBytes)}），不可恢复。
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setConfirmState(null)}>
              取消
            </Button>
            <Button type="button" variant="destructive" disabled={cleaning} onClick={executeConfirmed}>
              {cleaning ? "清理中…" : "确认永久清理"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function DataPage() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "cleanup" ? "cleanup" : "backups";
  const { data: cleanup } = usePoll<DataCleanupView>("/api/data/cleanup", 60000);
  const totalBytes = cleanup?.total_bytes ?? 0;

  return (
    <div className="space-y-5">
      <PageHeader title="数据与备份">
        <Tabs
          value={tab}
          onValueChange={(v) =>
            setParams(v === "backups" ? {} : { tab: v }, { replace: true })
          }
        >
          <TabsList>
            <TabsTrigger value="backups">备份</TabsTrigger>
            <TabsTrigger value="cleanup">
              留底与清理
              {totalBytes > 0 && (
                <span className="ml-1.5 text-meta text-muted-foreground tabular-nums">
                  {fmtBytes(totalBytes)}
                </span>
              )}
            </TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab}>
        <TabsContent value="backups" className="mt-0">
          <Data />
        </TabsContent>
        <TabsContent value="cleanup" className="mt-0">
          <DataCleanupPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}
