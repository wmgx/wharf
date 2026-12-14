import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { ApiError, api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { Dot, Empty, ErrorNote, ServerTag, StatusBadge, ago, useClickable } from "@/components/common";
import { Picker, Segmented } from "@/components/fields";
import { Panel } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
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
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useStatus } from "@/status";
import type { DataCleanupView, DataStatus, DataView } from "@/types";
import { backupIssue, backupState } from "@/components/health";
import { useListState } from "@/lib/listState";
import { CoreBackupLink } from "./core-backup";

const ORDER: DataStatus[] = ["stale", "off", "uncovered", "ok", "none"];

function fmtBytes(bytes?: number | null): string {
  if (bytes == null) return "-";
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function Data() {
  const { data, error, refresh } = usePoll<DataView>("/api/data", 15000);
  const actions = useActions();
  const { status } = useStatus();
  const clickable = useClickable();
  const [search, setSearch] = useListState("search", "");
  const query = search.trim().toLowerCase();
  const [params, setParams] = useSearchParams();
  const show = params.get("show") ?? "all";
  const server = params.get("server") ?? "";
  const services = data?.services ?? [];
  const problems = services.filter(backupIssue);
  const failed = problems.filter((s) => backupState(s).tone === "bad").length;
  const withData = services.filter((s) => s.status !== "none").length;
  const tone = failed ? "bad" : problems.length ? "warn" : withData ? "ok" : "idle";
  const text = problems.length
    ? [
        failed && `${failed} 个备份异常`,
        problems.length > failed && `${problems.length - failed} 个服务未完整备份`,
      ].filter(Boolean).join(" · ")
    : withData ? `有数据的 ${withData} 个服务都在备份` : "没有服务有数据";
  const latest = services.map((s) => s.last_ok).filter((v): v is string => !!v).sort().at(-1);
  const servers = (status?.servers ?? []).map((s) => s.name);
  const rows = services
    .filter(
      (s) =>
        (!server || s.server === server) &&
        `${s.name} ${s.server} ${s.target ?? ""}`.toLowerCase().includes(query) &&
        (show === "problems"
          ? backupIssue(s)
          : show === "none"
            ? s.status === "none"
            : true),
    )
    .sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
  const set = (key: string, value: string, fallback: string) => {
    const next = new URLSearchParams(params);
    if (value === fallback) next.delete(key);
    else next.set(key, value);
    setParams(next);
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
    <>
      <ErrorNote error={error} />
      {!data ? (
        <Skeleton className="h-48 rounded-xl" />
      ) : (
        <>
          <Panel className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2 text-body font-medium">
              <Dot tone={tone} />
              <span>{text}</span>
              {latest && <span className="text-meta font-normal text-muted-foreground">最近成功 {ago(latest)}</span>}
            </div>
            <CoreBackupLink compact />
          </Panel>
          <div className="my-3 flex flex-wrap items-center gap-2">
            <div className="max-w-full overflow-x-auto">
              <Segmented
                value={show}
                options={[["all", "全部"], ["problems", `有问题 ${problems.length}`], ["none", "无数据"]]}
                onChange={(v) => set("show", v, "all")}
              />
            </div>
            {servers.length > 1 && (
              <div className="w-36 max-w-full">
                <Picker
                  value={server}
                  options={[{ value: "", label: "全部服务器" }, ...servers.map((name) => ({ value: name, label: name }))]}
                  onChange={(v) => set("server", v, "")}
                />
              </div>
            )}
            <Input
              aria-label="搜索服务、服务器或备份目标"
              className="min-w-44 flex-1 sm:ml-auto sm:max-w-64"
              placeholder="服务、服务器或备份目标"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          {!rows.length ? (
            <Empty>{services.length ? "没有符合条件的服务" : "还没有服务"}</Empty>
          ) : (
            <Table className="max-md:table-fixed" containerClassName="table-scroll rounded-xl border bg-card shadow-xs">
              <TableHeader>
                <TableRow>
                  <TableHead>服务</TableHead>
                  <TableHead className="hidden md:table-cell">所在</TableHead>
                  <TableHead className="hidden md:table-cell">数据</TableHead>
                  <TableHead className="max-md:w-28">备份</TableHead>
                  <TableHead className="hidden md:table-cell">备份到</TableHead>
                  <TableHead className="hidden md:table-cell">最近成功</TableHead>
                  <TableHead className="max-md:w-24" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((s) => {
                  const backup = backupState(s);
                  const path = `/services/${encodeURIComponent(s.name)}?tab=data&sub=backup`;
                  const outside = s.mounts.filter(
                    (m) => m.kind === "external_dir" || m.kind === "named_volume",
                  ).length;
                  const summary = !s.mounts.length
                    ? "没有数据卷"
                    : outside
                      ? `${s.mounts.length} 处挂载，${outside} 处不在备份范围`
                      : `${s.mounts.length} 处挂载`;
                  return (
                    <TableRow
                      key={s.name}
                      className="cursor-pointer"
                      data-list-key={s.name}
                      {...clickable({ to: path })}
                    >
                      <TableCell className="font-medium whitespace-normal wrap-anywhere font-mono">
                        {s.name}
                      </TableCell>
                      <TableCell className="hidden md:table-cell">
                        <ServerTag name={s.server} />
                      </TableCell>
                      <TableCell className="hidden md:table-cell text-xs text-muted-foreground whitespace-normal wrap-anywhere">
                        {summary}
                        {s.mounts.flatMap((m) =>
                          m.resolved ? [
                            <div key={m.source + m.target} className="font-mono">
                              {m.source} → {m.resolved}
                            </div>,
                          ] : [],
                        )}
                      </TableCell>
                      <TableCell>
                        <StatusBadge tone={backup.tone}>{backup.label}</StatusBadge>
                      </TableCell>
                      <TableCell className="hidden md:table-cell font-mono text-xs">
                        {s.target ?? "-"}
                      </TableCell>
                      <TableCell className="hidden md:table-cell">
                        {s.last_ok ? ago(s.last_ok) : "—"}
                      </TableCell>
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        {s.status === "off" ? (
                          <Button variant="ghost" size="xs" asChild>
                            <Link to={path}>
                              去开启
                            </Link>
                          </Button>
                        ) : (
                          (s.status === "ok" || s.status === "stale") && (
                            <Button variant="ghost" size="xs" onClick={() => run(s.name)}>
                              立即备份
                            </Button>
                          )
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </>
      )}
    </>
  );
}

function DataCleanupPanel() {
  const { data, error, refresh } = usePoll<DataCleanupView>("/api/data/cleanup", 30000);
  const [autoExpire, setAutoExpire] = useState(false);
  const [keepDays, setKeepDays] = useState("7");
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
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

  return (
    <div className="space-y-4">
      <ErrorNote error={error} />

      {data && (
        <>
          <Panel className="flex flex-wrap items-center justify-between gap-4 p-4 text-sm">
            <div className="space-y-1">
              <div className="font-medium">
                可清理条目 {data.total_items} 项（共 {fmtBytes(data.total_bytes)}）
                {data.expired_items > 0 ? ` · 已到期 ${data.expired_items} 项 (${fmtBytes(data.expired_bytes)})` : ""}
              </div>
              {data.prune_reclaimable_bytes != null && (
                <div className="text-xs text-muted-foreground">
                  在线机器通用 Docker 镜像/缓存可回收约 {fmtBytes(data.prune_reclaimable_bytes)}
                </div>
              )}
              {!!data.warnings?.length && (
                <div className="text-xs text-warning">{data.warnings.join("；")}</div>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              {data.expired_items > 0 && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => triggerCleanup({ expired_only: true })}
                >
                  清理已过期 ({data.expired_items})
                </Button>
              )}
              {picked.length > 0 && (
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={() => triggerCleanup({ ids: picked })}
                >
                  <Trash2Icon className="size-3.5" />
                  清理已选 ({picked.length})
                </Button>
              )}
            </div>
          </Panel>

          <Panel className="flex flex-wrap items-center gap-4 p-4 text-sm">
            <label className="flex items-center gap-2 cursor-pointer">
              <Checkbox checked={autoExpire} onCheckedChange={(v) => setAutoExpire(v === true)} />
              <span>到期自动清理</span>
            </label>
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">留底保留天数</span>
              <Input
                type="number"
                min={1}
                max={365}
                value={keepDays}
                onChange={(e) => setKeepDays(e.target.value)}
                className="h-8 w-20 font-mono"
              />
            </div>
            <Button type="button" size="sm" variant="outline" disabled={savingPolicy} onClick={savePolicy}>
              {savingPolicy ? "保存中…" : "保存策略"}
            </Button>
          </Panel>

          <Panel>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-10" />
                  <TableHead>来源与路径</TableHead>
                  <TableHead>服务器 / 服务</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">大小</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="py-6 text-center text-muted-foreground">
                      暂无待清理残留数据
                    </TableCell>
                  </TableRow>
                ) : (
                  items.map((it) => (
                    <TableRow key={it.id}>
                      <TableCell>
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
                      </TableCell>
                      <TableCell>
                        <div className="font-medium">{it.source}</div>
                        <div className="font-mono text-xs text-muted-foreground break-all">
                          {it.target}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {it.server}
                        {it.service ? ` / ${it.service}` : ""}
                      </TableCell>
                      <TableCell>
                        <StatusBadge
                          tone={it.blocked ? "warn" : it.expired ? "bad" : "idle"}
                        >
                          {it.blocked ? "受保护" : it.expired ? "已过期" : "保留期内"}
                        </StatusBadge>
                      </TableCell>
                      <TableCell className="text-right font-mono tabular-nums">
                        {fmtBytes(it.size_bytes)}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </Panel>
        </>
      )}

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

  return (
    <div className="space-y-4">
      <PageHeader title="数据与备份">
        <Tabs
          value={tab}
          onValueChange={(v) =>
            setParams(v === "backups" ? {} : { tab: v }, { replace: true })
          }
        >
          <TabsList>
            <TabsTrigger value="backups">服务备份与数据卷</TabsTrigger>
            <TabsTrigger value="cleanup">残留清理与策略</TabsTrigger>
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
