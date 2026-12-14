import {
  ArchiveRestoreIcon,
  DatabaseBackupIcon,
  LockIcon,
  MoreHorizontalIcon,
  UnlockIcon,
} from "lucide-react";
import { useRef, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { ago, Empty, ErrorNote, Notice, ServerTag } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { FilePreviewDialog, type PreviewFile } from "@/components/FilePreviewDialog";
import { FileTree } from "@/components/FileTree";
import { ConfirmDialog, Panel, Tip } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { PagedList } from "@/components/PagedList";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
import { Skeleton } from "@/components/ui/skeleton";
import { useStatus } from "@/status";
import type { BackupsView, ServiceView, Snapshot } from "@/types";

interface SnapshotFileEntry {
  path: string;
  name: string;
  kind: string;
  size: number;
  modified?: string | null;
}

function backupsEndpoint(service: string, action?: string, query?: string) {
  const base = `/api/services/${encodeURIComponent(service)}/backups`;
  const path = action ? [base, action].join("/") : base;
  return query ? `${path}?${query}` : path;
}

export function Backups({ svc }: { svc: ServiceView }) {
  const name = svc.name;
  const { status } = useStatus();
  const actions = useActions();
  const { data, error, refresh } = usePoll<BackupsView>(
    backupsEndpoint(name),
    30000,
  );

  const [query, setQuery] = useState("");
  const [restoring, setRestoring] = useState<Snapshot | null>(null);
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

  const target = svc.spec.backup?.to;
  const hasData =
    Boolean(svc.spec.volumes?.some((v) => !v.from_service)) ||
    "compose" in svc.spec.source;
  const moveTargets = (status?.servers ?? []).filter(
    (s) => s.joined && s.name !== svc.spec.server && s.name !== target,
  );

  const runNow = async () => {
    try {
      const { run_id } = await api.post<{ run_id: string }>(
        backupsEndpoint(name),
        {},
      );
      actions.watch(run_id, `备份 ${name}`);
      setTimeout(refresh, 3000);
    } catch (e) {
      toast.error("开始备份失败", { description: (e as Error).message });
    }
  };

  const restore = async (snap: Snapshot) => {
    setRestoring(null);
    try {
      const { run_id } = await api.post<{ run_id: string }>(
        `/api/services/${encodeURIComponent(name)}/restore`,
        { snapshot: snap.id, confirm: `service/${name}` },
      );
      actions.watch(run_id, `恢复 ${name} 到 ${snap.short_id}`);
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
        backupsEndpoint(
          name,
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
        backupsEndpoint(
          name,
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
      await api.post(backupsEndpoint(name, "keep"), {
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
      await api.post(`/api/services/${encodeURIComponent(name)}/backups/unlock`, {});
      toast.success("已清理备份仓库残留锁");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const moveRepo = async () => {
    if (!moveTo) return;
    setBusy(true);
    try {
      const res = await api.post<{ run_id?: string }>(
        `/api/services/${encodeURIComponent(name)}/backups/move`,
        { to: moveTo },
      );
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

  if (!hasData) return <Empty>没有数据卷</Empty>;

  const last = data?.records.find((record) => record.target === target);
  const uncovered =
    svc.data?.filter(
      (m) => m.kind === "external_dir" || m.kind === "named_volume",
    ) ?? [];
  const snapshots = (data?.snapshots ?? []).filter((s) =>
    `${s.short_id} ${s.note ?? ""} ${s.hostname}`.toLowerCase().includes(query.trim().toLowerCase()),
  );
  const filteredEntries = lsEntries.filter((item) =>
    item.path.toLowerCase().includes(lsFilter.trim().toLowerCase()),
  );

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-3 pb-2">
          <CardTitle className="text-body font-semibold">自动备份概况</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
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
                <DropdownMenuItem
                  disabled={!target || moveTargets.length === 0 || busy}
                  onSelect={() => {
                    setMoveTo(moveTargets[0]?.name ?? "");
                    setMoveOpen(true);
                  }}
                >
                  迁移备份仓库位置
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={!target || busy}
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
                <code className="font-mono text-xs">/srv/{name}/</code> 备份到{" "}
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
                <Panel>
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
                      {
                        key: "op",
                        header: "",
                        right: true,
                        cell: (s) => (
                          <div
                            className="flex items-center justify-end gap-1.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <Button
                              type="button"
                              variant="ghost"
                              size="xs"
                              disabled={busy}
                              onClick={() => void toggleKeep(s)}
                            >
                              {s.keep ? (
                                <UnlockIcon className="size-3" />
                              ) : (
                                <LockIcon className="size-3" />
                              )}
                              {s.keep ? "解锁" : "锁定"}
                            </Button>
                            <Button
                              type="button"
                              variant="outline"
                              size="xs"
                              onClick={() => setRestoring(s)}
                            >
                              <ArchiveRestoreIcon className="size-3" />
                              恢复到此快照
                            </Button>
                          </div>
                        ),
                      },
                    ]}
                  />
                </Panel>
              )}
            </PagedList>
          )}
        </div>
      )}

      <Dialog
        open={Boolean(browsing)}
        onOpenChange={(o) => !o && setBrowsing(null)}
      >
        {browsing && (
          <DialogContent
            aria-describedby={undefined}
            className="sm:max-w-xl"
          >
            <DialogHeader className="text-left">
              <DialogTitle>快照内容 · {browsing.short_id}</DialogTitle>
              <DialogDescription>
                {new Date(browsing.time).toLocaleString("zh-CN")}
                {browsing.keep ? " · 已锁定" : ""}
              </DialogDescription>
            </DialogHeader>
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
                <div className="max-h-[50dvh] overflow-y-auto rounded-lg border bg-card p-2">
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
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setBrowsing(null)}
              >
                关闭
              </Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>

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
                  backupsEndpoint(
                    name,
                    "extract",
                    `snapshot=${encodeURIComponent(browsing.id)}&path=${encodeURIComponent(snapPreview.path)}`,
                  ),
                  "_blank",
                )
            : undefined
        }
      />

      <ConfirmDialog
        open={Boolean(restoring)}
        title={`确认将 ${name} 恢复到快照 ${restoring?.short_id}？`}
        typed={`service/${name}`}
        confirmText="确认恢复"
        onCancel={() => setRestoring(null)}
        onConfirm={() => restoring && void restore(restoring)}
      >
        停止服务并用{" "}
        {restoring && new Date(restoring.time).toLocaleString("zh-CN")}{" "}
        的快照覆盖 /srv/{name}/，原数据目录将先移至 /srv/.wharf-restore/。
      </ConfirmDialog>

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
              onClick={moveRepo}
            >
              开始迁移
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
