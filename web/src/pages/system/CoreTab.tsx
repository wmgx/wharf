import { useEffect, useState } from "react";
import {
  ActivityIcon,
  CameraIcon,
  DatabaseIcon,
  DownloadIcon,
  FingerprintIcon,
  GlobeIcon,
  KeyRoundIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  UnlockIcon,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { ConfirmDialog } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { checkUpdate, rollbackWharf, type VersionView } from "@/components/upgrade";
import { buildCoreRollbackPreviewPath, buildCoreRollbackRequest } from "@/lib/coreRollback";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { CoreBackup } from "@/pages/core-backup";
import { useStatus } from "@/status";
import type {
  CoreAddresses,
  CoreBackupView,
  CoreMovePlan,
  CoreMoveStatus,
  CoreRollbackPreview,
  CoreSnapshotsView,
  CoreStatusView,
  UpgradePreflightView,
} from "@/types";
import type { CoreKeyView } from "@/types.gen";
import {
  CoreLogsDialog,
  SnapshotSheet,
  CreateSnapshotDialog,
  RollbackDialog,
  ExportBundleDialog,
  MoveDialog,
} from "./CoreDialogs";
import { fmtBytes } from "./format";

const ADDR_KIND_LABEL: Record<string, string> = {
  route: "公网入口",
  configured: "配置地址",
  tailscale: "加密组网",
  lan: "局域网",
  public: "公网 IP",
};

const RETENTION_FIELDS = [
  ["daily", "按天保留", 365],
  ["weekly", "按周保留", 104],
  ["monthly", "按月保留", 60],
] as const;

export function CoreTab({
  version,
  refreshVersion,
  coreAddrs,
  coreStatus,
  refreshCoreStatus,
}: {
  version: VersionView | null;
  refreshVersion: () => void;
  coreAddrs: CoreAddresses | null;
  coreStatus: CoreStatusView | null;
  refreshCoreStatus: () => void;
}) {
  const actions = useActions();
  const nav = useNavigate();
  const { status } = useStatus();

  const {
    data: preflight,
    error: preError,
    refresh: refreshPreflight,
  } = usePoll<UpgradePreflightView>("/api/upgrade/preflight", 30000);
  const { data: rollback, refresh: refreshRollback } = usePoll<CoreRollbackPreview>("/api/upgrade/rollback", 60000);
  const { data: coreKey } = usePoll<CoreKeyView>("/api/core/key", 60000);
  const { data: backup, error: backupErr, refresh: refreshBackup } = usePoll<CoreBackupView>("/api/core-backup", 30000);
  const { data: snapshots, error: snapErr, refresh: refreshSnaps } = usePoll<CoreSnapshotsView>("/api/core/snapshots", 30000);
  const { data: moveStatus } = usePoll<CoreMoveStatus | null>("/api/core/move/status", 15000);

  // 控制面日志
  const [coreLogsOpen, setCoreLogsOpen] = useState(false);
  const [coreLogs, setCoreLogs] = useState("");
  const [coreLogsErr, setCoreLogsErr] = useState<unknown>(null);

  const openCoreLogs = async () => {
    setCoreLogsOpen(true);
    setCoreLogsErr(null);
    setCoreLogs("");
    try {
      const res = await api.get<{ logs?: string }>("/api/core/logs?tail=200");
      setCoreLogs(res.logs ?? "");
    } catch (e) {
      setCoreLogsErr(e);
    }
  };

  // 控制面备份保留策略与灾备包
  const [ret, setRet] = useState({ daily: "7", weekly: "4", monthly: "6" });
  const [savingRet, setSavingRet] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportPass, setExportPass] = useState("");
  const [exportBusy, setExportBusy] = useState(false);

  // 控制面回退弹窗状态
  const [rbOpen, setRbOpen] = useState(false);
  const [rbTag, setRbTag] = useState("");
  const [rbRestoreDb, setRbRestoreDb] = useState(false);
  const [rbSnapshot, setRbSnapshot] = useState("");
  const [rbPreview, setRbPreview] = useState<CoreRollbackPreview | null>(null);
  const [rbLoading, setRbLoading] = useState(false);
  const [rbErr, setRbErr] = useState<unknown>(null);
  const [rbBusy, setRbBusy] = useState(false);

  const openRollback = () => {
    setRbTag("");
    setRbRestoreDb(false);
    setRbSnapshot(rollback?.snapshot_id ?? "");
    setRbPreview(rollback ?? null);
    setRbErr(null);
    setRbOpen(true);
  };

  useEffect(() => {
    if (!rbOpen) return;
    let cancelled = false;
    setRbLoading(true);
    setRbErr(null);
    const delay = rbTag.trim() ? 250 : 0;
    const timer = window.setTimeout(async () => {
      try {
        const path = buildCoreRollbackPreviewPath({
          toTag: rbTag,
          restoreDb: rbRestoreDb,
          snapshotId: rbSnapshot,
        });
        const next = await api.get<CoreRollbackPreview>(path);
        if (cancelled) return;
        setRbPreview(next);
        if (rbRestoreDb && !rbSnapshot && next.snapshot_id) {
          setRbSnapshot(next.snapshot_id);
        }
      } catch (e) {
        if (!cancelled) {
          setRbPreview(null);
          setRbErr(e);
        }
      } finally {
        if (!cancelled) setRbLoading(false);
      }
    }, delay);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [rbOpen, rbTag, rbRestoreDb, rbSnapshot]);

  const confirmRollback = async () => {
    if (rbBusy || rbLoading || !rbPreview?.can_rollback) return;
    setRbBusy(true);
    try {
      const req = buildCoreRollbackRequest(
        { toTag: rbTag, restoreDb: rbRestoreDb, snapshotId: rbSnapshot },
        rbPreview.snapshot_id,
      );
      const ok = await rollbackWharf(req, rbPreview.target_build);
      if (ok) {
        setRbOpen(false);
        refreshRollback();
        refreshPreflight();
        refreshVersion();
        refreshSnaps();
      }
    } finally {
      setRbBusy(false);
    }
  };

  useEffect(() => {
    if (!backup?.retention) return;
    setRet({
      daily: String(backup.retention.daily ?? 7),
      weekly: String(backup.retention.weekly ?? 4),
      monthly: String(backup.retention.monthly ?? 6),
    });
  }, [backup?.retention]);

  const saveRetention = async () => {
    setSavingRet(true);
    try {
      await api.put("/api/core-backup/retention", {
        retention: {
          daily: Number(ret.daily) || 7,
          weekly: Number(ret.weekly) || 4,
          monthly: Number(ret.monthly) || 6,
        },
      });
      toast.success("已更新备份保留策略");
      refreshBackup();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setSavingRet(false);
    }
  };

  const unlockRepo = async () => {
    setUnlocking(true);
    try {
      await api.post("/api/core-backup/unlock", { stale_only: true });
      toast.success("已解锁控制面备份仓库锁");
    } catch (e) {
      toast.error("解锁失败", { description: (e as Error).message });
    } finally {
      setUnlocking(false);
    }
  };

  const downloadDisasterBundle = async () => {
    if (!exportPass) return;
    setExportBusy(true);
    try {
      const res = await fetch("/api/core-backup/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: exportPass }),
      });
      if (!res.ok) {
        const text = await res.text();
        let msg = `导出失败 (${res.status})`;
        try {
          msg = (JSON.parse(text) as { message?: string }).message || msg;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const cd = res.headers.get("content-disposition") ?? "";
      const match = /filename="?([^";]+)"?/i.exec(cd);
      const filename = match?.[1] || `wharf-core-export-${new Date().toISOString().slice(0, 10)}.bin`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      toast.success("已导出控制面灾备包");
      setExportOpen(false);
      setExportPass("");
    } catch (e) {
      toast.error("导出灾备包失败", { description: (e as Error).message });
    } finally {
      setExportBusy(false);
    }
  };

  // 数据库快照
  const [snapQuery, setSnapQuery] = useState("");
  const [createSnapOpen, setCreateSnapOpen] = useState(false);
  const [snapReason, setSnapReason] = useState("");
  const [creatingSnap, setCreatingSnap] = useState(false);
  const [selectedSnap, setSelectedSnap] = useState<NonNullable<typeof snapshots>["snapshots"][number] | null>(null);
  const [removingSnap, setRemovingSnap] = useState<string | null>(null);

  const createSnap = async () => {
    setCreatingSnap(true);
    try {
      await api.post("/api/core/snapshots", { reason: snapReason.trim() || "手动创建快照" });
      toast.success("已创建数据库快照");
      setCreateSnapOpen(false);
      setSnapReason("");
      refreshSnaps();
    } catch (e) {
      toast.error("创建失败", { description: (e as Error).message });
    } finally {
      setCreatingSnap(false);
    }
  };

  const removeSnap = async () => {
    if (!removingSnap) return;
    try {
      await api.del(`/api/core/snapshots/${encodeURIComponent(removingSnap)}`);
      toast.success("已删除快照");
      setRemovingSnap(null);
      refreshSnaps();
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    }
  };

  // 版本与一键升级
  const [selectedAgents, setSelectedAgents] = useState<string[]>([]);
  const [initedSelection, setInitedSelection] = useState(false);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    if (!preflight || initedSelection) return;
    setSelectedAgents(preflight.servers.filter((s) => s.needs_upgrade).map((s) => s.server));
    setInitedSelection(true);
  }, [preflight, initedSelection]);

  const checkNow = async () => {
    setChecking(true);
    try {
      await checkUpdate();
      refreshVersion();
      refreshPreflight();
      refreshCoreStatus();
    } finally {
      setChecking(false);
    }
  };

  const upgradeSelectedAgents = () => {
    if (!selectedAgents.length) return;
    selectedAgents.forEach((srv) => actions.upgradeAgent(srv));
  };

  // 高级维护 / 搬迁向导
  const [moveOpen, setMoveOpen] = useState(false);
  const [moveTarget, setMoveTarget] = useState("");
  const [movePlan, setMovePlan] = useState<CoreMovePlan | null>(null);
  const [moveChecking, setMoveChecking] = useState(false);
  const moveCandidates = (status?.servers ?? []).map((s) => s.name);

  const runMovePlan = async () => {
    const to = moveTarget || moveCandidates[0] || "";
    if (!to) return;
    setMoveChecking(true);
    try {
      const p = await api.get<CoreMovePlan>(`/api/core/move/plan?to=${encodeURIComponent(to)}`);
      setMovePlan(p);
    } catch (e) {
      toast.error("预检失败", { description: (e as Error).message });
    } finally {
      setMoveChecking(false);
    }
  };

  const dbBytes = (coreStatus?.storage?.db_bytes ?? 0) + (coreStatus?.storage?.wal_bytes ?? 0);
  const healthyLoops = (coreStatus?.loops ?? []).filter((l) => !l.last_error).length;
  const totalLoops = coreStatus?.loops?.length ?? 0;
  const visibleSnaps = (snapshots?.snapshots ?? []).filter((s) =>
    !snapQuery.trim() || `${s.id} ${s.reason}`.toLowerCase().includes(snapQuery.trim().toLowerCase()),
  );

  return (
    <div className="space-y-4">
      {/* 1. 顶部 3 列核心状态卡 */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card className="gap-0">
          <CardHeader className="px-4 pt-4 pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-body font-medium flex items-center gap-1.5 text-muted-foreground">
              <DatabaseIcon className="size-4" />
              <span>状态存储</span>
            </CardTitle>
            <Badge variant="secondary" className="text-[11px] font-mono tabular-nums">
              {snapshots?.snapshots.length ?? 0} 份快照
            </Badge>
          </CardHeader>
          <CardContent className="px-4 pb-4 space-y-1">
            <div className="text-lg font-semibold font-mono tabular-nums">
              {coreStatus ? fmtBytes(dbBytes) : "-"}
            </div>
            <div className="text-meta text-muted-foreground">
              SQLite WAL · 已用快照 {snapshots ? fmtBytes(snapshots.dir_bytes) : "-"}
            </div>
          </CardContent>
        </Card>

        <Card className="gap-0">
          <CardHeader className="px-4 pt-4 pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-body font-medium flex items-center gap-1.5 text-muted-foreground">
              <ActivityIcon className="size-4" />
              <span>后台常驻任务</span>
            </CardTitle>
            <Button type="button" variant="ghost" size="xs" onClick={() => void openCoreLogs()}>
              控制面日志
            </Button>
          </CardHeader>
          <CardContent className="px-4 pb-4 space-y-1">
            <div className="text-lg font-semibold font-mono tabular-nums">
              {totalLoops > 0 ? `${healthyLoops} / ${totalLoops} 正常` : "-"}
            </div>
            <div className="text-meta text-muted-foreground">
              在线节点 {coreStatus?.connections?.online_agents ?? 0} / {coreStatus?.connections?.total_agents ?? 0}
              {coreStatus ? ` · 运行 ${Math.floor(coreStatus.uptime_secs / 3600)}h` : ""}
            </div>
          </CardContent>
        </Card>

        <Card className="gap-0">
          <CardHeader className="px-4 pt-4 pb-2 flex flex-row items-center justify-between">
            <CardTitle className="text-body font-medium flex items-center gap-1.5 text-muted-foreground">
              <FingerprintIcon className="size-4" />
              <span>控制面身份指纹</span>
            </CardTitle>
            {coreKey?.pending_agents?.length ? (
              <StatusBadge tone="warn" text={`${coreKey.pending_agents.length} 节点待切密钥`} />
            ) : (
              <StatusBadge tone={coreKey ? "ok" : "idle"} text={coreKey ? "有效" : "读取中"} />
            )}
          </CardHeader>
          <CardContent className="px-4 pb-4 space-y-1">
            <div className="text-sm font-mono font-semibold truncate" title={coreKey?.fingerprint}>
              {coreKey?.fingerprint || "-"}
            </div>
            <div className="text-meta text-muted-foreground">
              {coreKey?.previous_expires_at
                ? `旧公钥过渡至 ${ago(coreKey.previous_expires_at)}`
                : "Agent mTLS 公钥信任根"}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 2. 中部 2 列恢复卡 */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="gap-0">
          <CardHeader className="px-4 pt-4 pb-2 flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-body font-medium">控制面加密备份</CardTitle>
            <div className="flex flex-wrap items-center gap-1.5">
              {backup?.to && (
                <Button type="button" variant="outline" size="xs" disabled={unlocking} onClick={unlockRepo}>
                  <UnlockIcon className="size-3" />
                  {unlocking ? "解锁中…" : "解除陈旧锁"}
                </Button>
              )}
              <Button type="button" variant="outline" size="xs" onClick={() => setExportOpen(true)}>
                <DownloadIcon className="size-3" />
                导出灾备包
              </Button>
            </div>
          </CardHeader>
          <CardContent className="px-4 pb-4 space-y-4">
            <div className="[&>h2]:hidden">
              <CoreBackup data={backup} error={backupErr} refresh={refreshBackup} />
            </div>
            {backup?.to && (
              <div className="border-t pt-3 space-y-2.5">
                <div className="text-xs font-medium text-muted-foreground">保留策略</div>
                <div className="grid gap-2 sm:grid-cols-3">
                  {RETENTION_FIELDS.map(([key, label, max]) => (
                    <Field key={key} label={label} htmlFor={`ret-${key}`}>
                      <Input
                        id={`ret-${key}`}
                        type="number"
                        min={0}
                        max={max}
                        className="h-8 font-mono text-xs"
                        value={ret[key]}
                        onChange={(e) => setRet((p) => ({ ...p, [key]: e.target.value }))}
                      />
                    </Field>
                  ))}
                </div>
                <Button type="button" size="xs" variant="outline" disabled={savingRet} onClick={saveRetention}>
                  {savingRet ? "保存中…" : "保存保留策略"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="gap-0 flex flex-col">
          <CardHeader className="px-4 pt-4 pb-2 flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="text-body font-medium">数据库快照</CardTitle>
            <Button type="button" size="xs" onClick={() => setCreateSnapOpen(true)}>
              <CameraIcon className="size-3.5" />
              创建快照
            </Button>
          </CardHeader>
          <CardContent className="px-4 pb-4 space-y-3 flex-1 flex flex-col">
            <ErrorNote error={snapErr} />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Input
                aria-label="搜索数据库快照"
                placeholder="搜索快照 ID 或说明"
                className="h-8 w-full sm:w-56 text-xs"
                value={snapQuery}
                onChange={(e) => setSnapQuery(e.target.value)}
              />
              {snapshots && (
                <span className="text-meta text-muted-foreground tabular-nums">
                  {fmtBytes(snapshots.dir_bytes)} / {snapshots.max_count} 份上限
                </span>
              )}
            </div>
            <div className="max-h-72 overflow-y-auto divide-y rounded-lg border">
              {visibleSnaps.length === 0 ? (
                <div className="py-8 text-center text-xs text-muted-foreground">暂无数据库快照</div>
              ) : (
                visibleSnaps.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => setSelectedSnap(s)}
                    className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left text-xs hover:bg-accent/50 cursor-pointer transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-mono font-medium truncate">{s.id}</div>
                      <div className="text-meta text-muted-foreground truncate">{s.reason || "—"}</div>
                    </div>
                    <div className="shrink-0 text-right">
                      <div className="font-mono tabular-nums">{fmtBytes(s.size_bytes)}</div>
                      <div className="text-meta text-muted-foreground">{ago(s.created_at)}</div>
                    </div>
                  </button>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 3. 版本与一键升级单卡 */}
      <Card className="gap-0">
        <CardHeader className="px-4 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="text-body font-medium">版本与节点升级</CardTitle>
            <Badge variant="outline" className="font-mono text-[11px]">
              {version?.version ?? "-"}
            </Badge>
            {version?.newer ? (
              <Badge className="text-[11px] font-mono">新版本 {version.newer}</Badge>
            ) : version?.checked_at && !version.check_error ? (
              <span className="text-meta text-muted-foreground">已是最新</span>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" size="sm" disabled={checking} onClick={checkNow}>
              <RefreshCwIcon className="size-3.5" />
              {checking ? "检查中…" : "检查更新"}
            </Button>
            {version?.newer && (
              <Button size="sm" onClick={actions.upgrade}>
                升级控制面
              </Button>
            )}
            <Button type="button" variant="outline" size="sm" onClick={openRollback}>
              <RotateCcwIcon className="size-3.5" />
              回退控制面
            </Button>
            {selectedAgents.length > 0 && (
              <Button type="button" size="sm" variant="outline" onClick={upgradeSelectedAgents}>
                升级已选节点 ({selectedAgents.length})
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="p-0 border-t">
          <div className="space-y-2 p-4 empty:hidden">
            <ErrorNote error={preError} />
            {!!preflight?.blockers?.length && (
              <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
                升级阻塞项：{preflight.blockers.join("；")}
              </div>
            )}
            {!!preflight?.warnings?.length && (
              <div className="rounded-md border border-warning/30 bg-warning/10 p-3 text-xs text-warning">
                {preflight.warnings.join("；")}
              </div>
            )}
            {rollback?.can_rollback && (
              <div className="rounded-md border bg-muted/30 px-3 py-2 text-xs text-muted-foreground font-mono">
                可回退版本：{rollback.target_image ?? "-"}（构建 {rollback.target_build ?? "-"}）
                {rollback.snapshot_id ? ` · 关联快照 ${rollback.snapshot_id}` : ""}
              </div>
            )}
          </div>

          {preflight && (
            <DataTable
              rows={preflight.servers}
              rowKey={(s) => s.server}
              empty={<EmptyState title="暂无节点检查信息" />}
              cols={[
                {
                  key: "pick",
                  header: "",
                  bare: true,
                  width: "w-10",
                  cell: (s) => (
                    <Checkbox
                      checked={selectedAgents.includes(s.server)}
                      disabled={!s.online}
                      aria-label={`选择升级 ${s.server}`}
                      onCheckedChange={(v) =>
                        setSelectedAgents((prev) =>
                          v ? [...prev, s.server] : prev.filter((x) => x !== s.server),
                        )
                      }
                    />
                  ),
                },
                {
                  key: "server",
                  header: "服务器",
                  cell: (s) => (
                    <Link
                      to={`/servers/${encodeURIComponent(s.server)}`}
                      className="font-mono font-medium hover:underline"
                    >
                      {s.server}
                    </Link>
                  ),
                },
                {
                  key: "build",
                  header: "Agent 构建",
                  cell: (s) => <span className="font-mono text-meta">{s.agent_build ?? "-"}</span>,
                },
                {
                  key: "status",
                  header: "状态",
                  bare: true,
                  cell: (s) => (
                    <StatusBadge
                      tone={!s.online ? "error" : s.needs_upgrade ? "warn" : "ok"}
                      text={!s.online ? "离线" : s.needs_upgrade ? "可升级" : "已最新"}
                    />
                  ),
                },
                {
                  key: "disk",
                  header: "剩余空间",
                  right: true,
                  cell: (s) => <span className="font-mono tabular-nums">{fmtBytes(s.disk_free_bytes)}</span>,
                },
              ]}
            />
          )}
        </CardContent>
      </Card>

      {/* 4. 底部 2 列运维卡 */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="gap-0">
          <CardHeader className="px-4 pt-4 pb-2">
            <CardTitle className="text-body font-medium flex items-center gap-1.5">
              <GlobeIcon className="size-4 text-muted-foreground" />
              <span>控制面候选地址</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="px-4 pb-4">
            {!coreAddrs?.addresses.length ? (
              <div className="text-xs text-muted-foreground">暂无候选接入地址</div>
            ) : (
              <div className="divide-y rounded-lg border">
                {coreAddrs.addresses.map((a) => (
                  <div key={a.url} className="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                    <div className="min-w-0">
                      <div className="font-mono truncate">{a.url}</div>
                      <div className="text-meta text-muted-foreground">
                        {ADDR_KIND_LABEL[a.kind] ?? a.kind}
                        {a.plaintext ? " · 明文 HTTP" : ""}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="gap-0">
          <CardHeader className="px-4 pt-4 pb-2">
            <CardTitle className="text-body font-medium flex items-center gap-1.5">
              <ShieldCheckIcon className="size-4 text-muted-foreground" />
              <span>灾备检查与高级维护</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="px-4 pb-4 space-y-3 text-xs">
            <div className="text-muted-foreground">
              {moveStatus
                ? `当前存在搬迁任务：${moveStatus.from} → ${moveStatus.to}（${moveStatus.phase}）`
                : "控制面搬迁预检、通信公钥轮换与两步验证管理"}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" variant="outline" onClick={() => setMoveOpen(true)}>
                控制面搬迁预检
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={() => nav("/account")}>
                <KeyRoundIcon className="size-3.5" />
                通信密钥轮换与安全设置
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* 控制面日志 */}
      <CoreLogsDialog
        coreLogsOpen={coreLogsOpen}
        setCoreLogsOpen={setCoreLogsOpen}
        coreLogsErr={coreLogsErr}
        coreLogs={coreLogs}
      />

      {/* 快照详情抽屉 */}
      <SnapshotSheet
        selectedSnap={selectedSnap}
        setSelectedSnap={setSelectedSnap}
        setRemovingSnap={setRemovingSnap}
      />

      <CreateSnapshotDialog
        createSnapOpen={createSnapOpen}
        setCreateSnapOpen={setCreateSnapOpen}
        snapReason={snapReason}
        setSnapReason={setSnapReason}
        creatingSnap={creatingSnap}
        createSnap={createSnap}
      />

      <ConfirmDialog
        open={Boolean(removingSnap)}
        title={`删除数据库快照 ${removingSnap}？`}
        confirmText="确认删除"
        onCancel={() => setRemovingSnap(null)}
        onConfirm={removeSnap}
      />

      {/* 导出灾备包 */}
      <RollbackDialog
        rbOpen={rbOpen}
        setRbOpen={setRbOpen}
        rbBusy={rbBusy}
        rbPreview={rbPreview}
        version={version}
        rbTag={rbTag}
        setRbTag={setRbTag}
        rbRestoreDb={rbRestoreDb}
        setRbRestoreDb={setRbRestoreDb}
        rbSnapshot={rbSnapshot}
        setRbSnapshot={setRbSnapshot}
        rollback={rollback}
        snapshots={snapshots}
        rbErr={rbErr}
        rbLoading={rbLoading}
        confirmRollback={confirmRollback}
      />

      <ExportBundleDialog
        exportOpen={exportOpen}
        setExportOpen={setExportOpen}
        exportPass={exportPass}
        setExportPass={setExportPass}
        exportBusy={exportBusy}
        downloadDisasterBundle={downloadDisasterBundle}
      />

      {/* 控制面搬迁预检弹窗 */}
      <MoveDialog
        moveOpen={moveOpen}
        setMoveOpen={setMoveOpen}
        moveTarget={moveTarget}
        moveCandidates={moveCandidates}
        setMoveTarget={setMoveTarget}
        moveChecking={moveChecking}
        runMovePlan={runMovePlan}
        movePlan={movePlan}
      />
    </div>
  );
}
