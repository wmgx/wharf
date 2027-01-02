import {
  ArchiveRestoreIcon,
  DatabaseBackupIcon,
  GitCompareArrowsIcon,
  LockIcon,
  MoreHorizontalIcon,
  UnlockIcon,
} from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { ago, Empty, ErrorNote, Notice, ServerTag } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { FilePreviewDialog, type PreviewFile } from "@/components/FilePreviewDialog";
import { FileTree } from "@/components/FileTree";
import { ConfirmDialog, Tip } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { PagedList } from "@/components/PagedList";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { useStatus } from "@/status";
import type { BackupDiffView, BackupsView, DataMount, Snapshot } from "@/types";

interface SnapshotFileEntry {
  path: string;
  name: string;
  kind: string;
  size: number;
  modified?: string | null;
}

export interface BackupPanelProps {
  name: string;
  apiBase: string;
  server: string;
  target?: string;
  sourceDirLabel: string;
  hasData?: boolean;
  emptyLabel?: string;
  uncovered?: DataMount[];
  headerExtra?: ReactNode;
  enableMove?: boolean;
  onMoveRepo?: (to: string) => Promise<{ run_id?: string }>;
  restoreConfirmTarget?: string;
  restoreDescription?: (snap: Snapshot) => ReactNode;
  onDirectRestore?: (snap: Snapshot) => Promise<void>;
  onPlanRestore?: (snap: Snapshot, preSnapshot: boolean, snapshotTarget?: string | null) => void;
}

function endpoint(base: string, action?: string, query?: string) {
  const path = action ? [base, action].join("/") : base;
  return query ? `${path}?${query}` : path;
}

export function BackupPanel({
  name,
  apiBase,
  server,
  target,
  sourceDirLabel,
  hasData = true,
  emptyLabel = "没有数据卷",
  uncovered = [],
  headerExtra,
  enableMove = false,
  onMoveRepo,
  restoreConfirmTarget,
  restoreDescription,
  onDirectRestore,
  onPlanRestore,
}: BackupPanelProps) {
  const { status } = useStatus();
  const actions = useActions();
  const { data, error, refresh } = usePoll<BackupsView>(apiBase, 30000);

  const [query, setQuery] = useState("");
  const [restoring, setRestoring] = useState<Snapshot | null>(null);
  const [planRestoring, setPlanRestoring] = useState<Snapshot | null>(null);
  const [preSnapshot, setPreSnapshot] = useState(true);
  const [browsing, setBrowsing] = useState<Snapshot | null>(null);
  const [lsEntries, setLsEntries] = useState<SnapshotFileEntry[]>([]);
  const [lsLoading, setLsLoading] = useState(false);
  const [lsFilter, setLsFilter] = useState("");
  const [snapPreview, setSnapPreview] = useState<PreviewFile | null>(null);
  const [snapPreviewLoading, setSnapPreviewLoading] = useState(false);
  const [snapPreviewErr, setSnapPreviewErr] = useState("");
  const fileTrigger = useRef<HTMLElement | null>(null);

  const [moveOpen, setMoveOpen] = useState(false);
  const [moveTo, setMoveTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [diffOpen, setDiffOpen] = useState(false);
  const [diffBase, setDiffBase] = useState("__live__");
  const [diffTarget, setDiffTarget] = useState("");
  const [diffBusy, setDiffBusy] = useState(false);
  const [diffRes, setDiffRes] = useState<BackupDiffView | null>(null);

  const runDiff = async () => {
    if (!diffTarget) return;
    setDiffBusy(true);
    setDiffRes(null);
    try {
      const q = `snapshot=${encodeURIComponent(diffTarget)}${
        diffBase && diffBase !== "__live__"
          ? `&base=${encodeURIComponent(diffBase)}`
          : ""
      }&limit=200`;
      const res = await api.get<BackupDiffView>(endpoint(apiBase, "diff", q));
      setDiffRes(res);
    } catch (e) {
      toast.error("快照对比失败", { description: (e as Error).message });
    } finally {
      setDiffBusy(false);
    }
  };

  const moveTargets = (status?.servers ?? []).filter(
    (s) => s.joined && s.name !== server && s.name !== target,
  );

  const runNow = async () => {
    try {
      const { run_id } = await api.post<{ run_id: string }>(apiBase, {});
      actions.watch(run_id, `备份 ${name}`);
      setTimeout(refresh, 3000);
    } catch (e) {
      toast.error("开始备份失败", { description: (e as Error).message });
    }
  };

  const restoreDirect = async (snap: Snapshot) => {
    setRestoring(null);
    if (!onDirectRestore) return;
    try {
      await onDirectRestore(snap);
    } catch (e) {
      toast.error("开始恢复失败", { description: (e as Error).message });
    }
  };

  const openSnapshot = async (snap: Snapshot) => {
    setBrowsing(snap);
    setLsFilter("");
    setLsLoading(true);
    setLsEntries([]);
    try {
      const res = await api.get<{ entries: SnapshotFileEntry[] }>(
        endpoint(
          apiBase,
          "ls",
          `snapshot=${encodeURIComponent(snap.id)}&recursive=true&limit=500`,
        ),
      );
      setLsEntries(res.entries ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLsLoading(false);
    }
  };

  const previewSnapEntry = async (
    entry: SnapshotFileEntry,
    trigger: HTMLElement,
  ) => {
    if (!browsing) return;
    fileTrigger.current = trigger;
    const isText = /\.(txt|log|conf|cfg|ini|toml|ya?ml|json|env|sh|py|md|sql|csv)$/i.test(
      entry.name,
    );
    const fileObj: PreviewFile = {
      path: entry.path,
      name: entry.name,
      kind: entry.kind === "dir" ? "dir" : isText ? "text" : "binary",
      sizeLabel: bytes(entry.size),
      updatedAt: entry.modified
        ? new Date(entry.modified).toLocaleString("zh-CN")
        : undefined,
    };
    setSnapPreview(fileObj);
    setSnapPreviewErr("");
    if (fileObj.kind !== "text") return;
    setSnapPreviewLoading(true);
    try {
      const res = await fetch(
        endpoint(
          apiBase,
          "extract",
          `snapshot=${encodeURIComponent(browsing.id)}&path=${encodeURIComponent(entry.path)}`,
        ),
        { credentials: "same-origin" },
      );
      if (!res.ok) throw new Error(`读取失败：HTTP ${res.status}`);
      const text = await res.text();
      setSnapPreview({ ...fileObj, content: text });
    } catch (e) {
      setSnapPreviewErr((e as Error).message);
    } finally {
      setSnapPreviewLoading(false);
    }
  };

  const toggleKeep = async (snap: Snapshot) => {
    setBusy(true);
    try {
      await api.post(endpoint(apiBase, "keep"), {
        snapshot: snap.id,
        keep: !snap.keep,
      });
      toast.success(snap.keep ? "已取消永久保留" : "已锁定为永久保留");
      refresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const unlockRepo = async () => {
    setBusy(true);
    try {
      await api.post(endpoint(apiBase, "unlock"), { stale_only: true });
      toast.success("已清理备份仓库残留锁");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const moveRepo = async () => {
    if (!moveTo || !onMoveRepo) return;
    setBusy(true);
    try {
      const res = await onMoveRepo(moveTo);
      setMoveOpen(false);
      if (res.run_id) actions.watch(res.run_id, `迁移 ${name} 备份仓库`);
      else toast.success("已开始迁移备份仓库");
      refresh();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (!hasData) return <Empty>{emptyLabel}</Empty>;

  const last = data?.records.find((record) => record.target === target);
  const snapshots = (data?.snapshots ?? []).filter((s) =>
    `${s.short_id} ${s.note ?? ""} ${s.hostname}`.toLowerCase().includes(query.trim().toLowerCase()),
  );
  const filteredEntries = lsEntries.filter((item) =>
    item.path.toLowerCase().includes(lsFilter.trim().toLowerCase()),
  );
  const repoTarget = target ?? data?.snapshot_target;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-3 pb-2">
          <CardTitle className="text-body font-semibold">自动备份概况</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            {headerExtra}
            {(data?.snapshots?.length ?? 0) > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  const list = data?.snapshots ?? [];
                  setDiffTarget(list[0]?.id ?? "");
                  setDiffBase(list[1]?.id ?? "__live__");
                  setDiffRes(null);
                  setDiffOpen(true);
                }}
              >
                <GitCompareArrowsIcon className="size-3.5" />
                快照对比
              </Button>
            )}
            {target && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={runNow}
              >
                <DatabaseBackupIcon className="size-3.5" />
                立即备份
              </Button>
            )}
            <DropdownMenu modal={false}>
              <DropdownMenuTrigger asChild>
                <Button
                  type="button"
                  variant="outline"
                  size="icon-sm"
                  aria-label="备份仓库操作"
                >
                  <MoreHorizontalIcon className="size-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {enableMove && onMoveRepo && (
                  <DropdownMenuItem
                    disabled={!target || moveTargets.length === 0 || busy}
                    onSelect={() => {
                      setMoveTo(moveTargets[0]?.name ?? "");
                      setMoveOpen(true);
                    }}
                  >
                    迁移备份仓库位置
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem
                  disabled={!repoTarget || busy}
                  onSelect={() => void unlockRepo()}
                >
                  清理仓库残留锁
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </CardHeader>
        <CardContent className="grid gap-2 text-body">
          {target ? (
            <>
              <p>
                每天自动把{" "}
                <code className="font-mono text-xs">{sourceDirLabel}</code> 备份到{" "}
                <ServerTag name={target} />。
              </p>
              <p className="text-meta text-muted-foreground">
                保留策略：{data?.retention?.daily ?? 7} 日 /{" "}
                {data?.retention?.weekly ?? 4} 周 /{" "}
                {data?.retention?.monthly ?? 6} 月
                {data?.exclude?.length
                  ? ` · 排除 ${data.exclude.join("、")}`
                  : ""}
              </p>
              {last && (
                <p className="text-meta text-muted-foreground">
                  上次备份 {ago(last.created_at)}：
                  {last.ok ? (
                    <span className="text-success">
                      成功
                      {last.summary &&
                        `（${last.summary.files} 个文件，新增 ${bytes(last.summary.added_bytes)}）`}
                    </span>
                  ) : (
                    <span className="text-destructive">失败：{last.error}</span>
                  )}
                </p>
              )}
            </>
          ) : (
            <p className="text-meta text-muted-foreground">
              尚未启用自动备份
              {data?.snapshot_target && (
                <>
                  ；历史快照所在服务器：<ServerTag name={data.snapshot_target} />
                </>
              )}
            </p>
          )}
        </CardContent>
      </Card>

      {uncovered.length > 0 && (
        <Notice kind="warn">
          不在备份范围：
          {uncovered
            .map((m) =>
              m.resolved
                ? `${m.source} → ${m.resolved}`
                : m.source || `匿名卷 ${m.target}`,
            )
            .join("、")}
        </Notice>
      )}
      <ErrorNote error={error} />
      {data?.snapshots_error && (
        <Notice kind="warn">读取快照失败：{data.snapshots_error}</Notice>
      )}

      {!data ? (
        <Skeleton className="h-32 rounded-xl" />
      ) : (
        <div className="space-y-3">
          <Input
            aria-label="筛选快照"
            placeholder="按快照 ID、备注或机器名筛选"
            className="w-72 max-w-full"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {snapshots.length === 0 ? (
            <EmptyState title={query ? "没有匹配的快照" : "暂无备份快照"} />
          ) : (
            <PagedList rows={snapshots} filter={`${name}:${query}`}>
              {(items) => (
                <DataTable
                  rows={items}
                  rowKey={(s) => s.id}
                  onRowClick={(s) => void openSnapshot(s)}
                  cols={[
                    {
                      key: "id",
                      header: "快照",
                      cell: (s) => (
                        <div className="font-mono text-xs">
                          <span>{s.short_id}</span>
                          {s.keep && (
                            <Badge variant="secondary" className="ml-2">
                              已锁定
                            </Badge>
                          )}
                          {s.note && (
                            <div className="text-muted-foreground break-all">
                              {s.note}
                            </div>
                          )}
                        </div>
                      ),
                    },
                    {
                      key: "time",
                      header: "时间",
                      cell: (s) => (
                        <Tip text={new Date(s.time).toLocaleString("zh-CN")}>
                          <span>{ago(s.time)}</span>
                        </Tip>
                      ),
                    },
                    {
                      key: "host",
                      header: "来源服务器",
                      cell: (s) => <ServerTag name={s.hostname} />,
                    },
                  ]}
                />
              )}
            </PagedList>
          )}
        </div>
      )}

      <Sheet
        open={Boolean(browsing)}
        onOpenChange={(o) => !o && setBrowsing(null)}
      >
        <SheetContent className="w-full sm:max-w-lg flex flex-col gap-0 p-0">
          {browsing && (
            <>
              <SheetHeader className="border-b px-5 py-4 text-left">
                <SheetTitle className="pr-6 font-mono">快照 · {browsing.short_id}</SheetTitle>
                <SheetDescription>
                  {new Date(browsing.time).toLocaleString("zh-CN")}
                  {browsing.keep ? " · 已锁定" : ""}
                </SheetDescription>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3">
                {lsLoading ? (
                  <Skeleton className="h-48 rounded-lg" />
                ) : lsEntries.length === 0 ? (
                  <EmptyState title="快照目录为空" />
                ) : (
                  <div className="space-y-2">
                    <Input
                      placeholder="搜索快照内文件"
                      className="h-8"
                      value={lsFilter}
                      onChange={(e) => setLsFilter(e.target.value)}
                    />
                    <div className="rounded-lg border bg-card p-2">
                      {filteredEntries.length ? (
                        <FileTree
                          key={lsFilter}
                          entries={filteredEntries}
                          selected={snapPreview?.path}
                          expand={Boolean(lsFilter)}
                          onSelect={(entry, trigger) =>
                            void previewSnapEntry(entry, trigger)
                          }
                        />
                      ) : (
                        <EmptyState title="没有匹配文件" />
                      )}
                    </div>
                  </div>
                )}
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={() => void toggleKeep(browsing)}
                >
                  {browsing.keep ? (
                    <UnlockIcon className="size-3.5" />
                  ) : (
                    <LockIcon className="size-3.5" />
                  )}
                  {browsing.keep ? "解锁" : "锁定"}
                </Button>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setBrowsing(null)}
                  >
                    关闭
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => {
                      const s = browsing;
                      setBrowsing(null);
                      if (onPlanRestore) {
                        setPreSnapshot(true);
                        setPlanRestoring(s);
                      } else {
                        setRestoring(s);
                      }
                    }}
                  >
                    <ArchiveRestoreIcon className="size-3.5" />
                    恢复到此快照
                  </Button>
                </div>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <FilePreviewDialog
        file={snapPreview}
        loading={snapPreviewLoading}
        error={snapPreviewErr}
        trigger={fileTrigger.current}
        fromSnapshot
        downloadLabel="提取下载"
        onClose={() => setSnapPreview(null)}
        onDownload={
          browsing && snapPreview && snapPreview.kind !== "dir"
            ? () =>
                window.open(
                  endpoint(
                    apiBase,
                    "extract",
                    `snapshot=${encodeURIComponent(browsing.id)}&path=${encodeURIComponent(snapPreview.path)}`,
                  ),
                  "_blank",
                )
            : undefined
        }
      />

      {onDirectRestore && restoreConfirmTarget && (
        <ConfirmDialog
          open={Boolean(restoring)}
          title={`确认将 ${name} 恢复到快照 ${restoring?.short_id}？`}
          typed={restoreConfirmTarget}
          confirmText="确认恢复"
          onCancel={() => setRestoring(null)}
          onConfirm={() => restoring && void restoreDirect(restoring)}
        >
          {restoring && restoreDescription?.(restoring)}
        </ConfirmDialog>
      )}

      {onPlanRestore && (
        <Dialog
          open={Boolean(planRestoring)}
          onOpenChange={(open) => {
            if (!open) setPlanRestoring(null);
          }}
        >
          <DialogContent aria-describedby={undefined} className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>
                恢复 {name} 到快照 {planRestoring?.short_id}
              </DialogTitle>
            </DialogHeader>
            <div className="space-y-3 text-body">
              <p className="text-muted-foreground">
                将用{" "}
                {planRestoring &&
                  new Date(planRestoring.time).toLocaleString("zh-CN")}{" "}
                的快照覆盖 {sourceDirLabel}，原有目录也会改名保留在{" "}
                <code className="font-mono text-xs">/srv/.wharf-restore/</code>{" "}
                下。恢复期间任务不会启动；若任务正在运行将拒绝执行。
              </p>
              <label className="flex items-center gap-2">
                <Checkbox
                  checked={preSnapshot}
                  onCheckedChange={(v) => setPreSnapshot(Boolean(v))}
                />
                <span>恢复前先给当前数据留一份快照（推荐）</span>
              </label>
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setPlanRestoring(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  const snap = planRestoring;
                  setPlanRestoring(null);
                  if (snap) {
                    onPlanRestore(snap, preSnapshot, data?.snapshot_target);
                  }
                }}
              >
                预览恢复计划
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      <Dialog open={diffOpen} onOpenChange={setDiffOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>备份快照对比</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <AppSelect
                ariaLabel="基准版本"
                className="w-48"
                value={diffBase}
                onValueChange={setDiffBase}
                options={[
                  { value: "__live__", label: "当前在线数据目录" },
                  ...(data?.snapshots ?? []).map((s) => ({
                    value: s.id,
                    label: `${s.short_id} (${ago(s.time)})`,
                  })),
                ]}
              />
              <span className="text-meta text-muted-foreground">→</span>
              <AppSelect
                ariaLabel="目标快照"
                className="w-48"
                value={diffTarget}
                onValueChange={setDiffTarget}
                options={(data?.snapshots ?? []).map((s) => ({
                  value: s.id,
                  label: `${s.short_id} (${ago(s.time)})`,
                }))}
              />
              <Button
                type="button"
                size="sm"
                disabled={diffBusy || !diffTarget || diffBase === diffTarget}
                onClick={() => void runDiff()}
              >
                {diffBusy ? "对比中…" : "开始对比"}
              </Button>
            </div>
            {diffRes && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-meta tabular-nums">
                  <Badge variant="secondary">新增 {diffRes.summary.added} (+{bytes(diffRes.summary.added_bytes)})</Badge>
                  <Badge variant="secondary">修改 {diffRes.summary.modified}</Badge>
                  <Badge variant="secondary">删除 {diffRes.summary.removed} (-{bytes(diffRes.summary.removed_bytes)})</Badge>
                  <span className="text-muted-foreground">未变 {diffRes.summary.unchanged}</span>
                  {diffRes.truncated && <span className="text-warning">列表已截断</span>}
                </div>
                {diffRes.entries.length === 0 ? (
                  <EmptyState title="没有文件差异" />
                ) : (
                  <div className="max-h-72 overflow-y-auto divide-y rounded-lg border text-xs font-mono">
                    {diffRes.entries.map((entry) => (
                      <div key={`${entry.status}-${entry.path}`} className="flex items-center justify-between gap-3 px-3 py-1.5">
                        <span className="truncate">
                          <span className={entry.status === "added" ? "text-success mr-1.5" : entry.status === "removed" ? "text-destructive mr-1.5" : "text-warning mr-1.5"}>
                            {entry.status === "added" ? "+" : entry.status === "removed" ? "-" : "~"}
                          </span>
                          {entry.path}
                        </span>
                        <span className="text-muted-foreground shrink-0 tabular-nums">
                          {entry.before_size != null ? bytes(entry.before_size) : "—"} → {entry.after_size != null ? bytes(entry.after_size) : "—"}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDiffOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {enableMove && onMoveRepo && (
        <Dialog open={moveOpen} onOpenChange={setMoveOpen}>
          <DialogContent aria-describedby={undefined} className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>迁移 {name} 的备份仓库</DialogTitle>
            </DialogHeader>
            <AppSelect
              ariaLabel="目标备份服务器"
              value={moveTo}
              onValueChange={setMoveTo}
              options={moveTargets.map((s) => ({
                value: s.name,
                label: s.name,
              }))}
            />
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                onClick={() => setMoveOpen(false)}
              >
                取消
              </Button>
              <Button
                type="button"
                disabled={!moveTo || busy}
                onClick={() => void moveRepo()}
              >
                开始迁移
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
