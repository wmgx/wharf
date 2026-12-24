import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ActivityIcon,
  AlertTriangleIcon,
  CameraIcon,
  CheckIcon,
  DatabaseIcon,
  DownloadIcon,
  FingerprintIcon,
  GlobeIcon,
  KeyRoundIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UnlockIcon,
  WebhookIcon,
} from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import {
  AnchorSettingsLayout,
  FORM_SECTION,
  type AnchorSection,
} from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { CodeBlock } from "@/components/CodeHighlight";
import { ErrorNote, SectionTitle, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Line, monoInput } from "@/components/fields";
import { ConfirmDialog, Facts, Panel, SaveBar } from "@/components/kit";
import { LogTextBox } from "@/components/LogTextBox";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBits";
import { checkUpdate, rollbackWharf, type VersionView } from "@/components/upgrade";
import { buildCoreRollbackPreviewPath, buildCoreRollbackRequest } from "@/lib/coreRollback";
import {
  CONFIG_TITLE,
  DIGEST_HOUR_OPTIONS,
  KNOWN_CONFIG_KEYS,
  RETENTION_SPECS,
  TIMEZONE_PRESETS,
  buildConfigDraft,
  planConfigChanges,
  type SystemConfigDraft,
} from "@/lib/systemConfig";
import { cn } from "@/lib/utils";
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
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { CoreBackup } from "@/pages/core-backup";
import { providers as egressProviders } from "@/pages/network/egress-providers";
import { useStatus } from "@/status";
import type {
  ConfigItemView,
  CoreAddresses,
  CoreBackupView,
  CoreMovePlan,
  CoreMoveStatus,
  CoreRollbackPreview,
  CoreSnapshotsView,
  CoreStatusView,
  EgressView,
  EventWebhookView,
  UpgradePreflightView,
} from "@/types";
import type { CoreKeyView } from "@/types.gen";

function fmtBytes(bytes?: number | null): string {
  if (bytes == null) return "-";
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

const ADDR_KIND_LABEL: Record<string, string> = {
  route: "公网入口",
  configured: "配置地址",
  tailscale: "加密组网",
  lan: "局域网",
  public: "公网 IP",
};

const CORE_MOVE_STEPS = [
  "1. 目标机器前置环境预检 (Docker / 磁盘 / 内存)",
  "2. 创建控制面数据库一致快照",
  "3. 冻结控制面变更操作锁",
  "4. 在目标机器拉取目标版本控制面镜像",
  "5. 加密传输数据快照与密钥材料至目标机",
  "6. 目标机校验并解密还原数据目录",
  "7. 启动目标机新控制面进程并等待健康就绪",
  "8. 向所有在线 Agent 签发并下发新控制面地址",
  "9. 下线旧控制面容器 (保留备份归档)",
  "10. 解除冻结并恢复普通变更",
  "11. 异常处理可回退至旧控制面 (rollback)",
];

const RETENTION_FIELDS = [
  ["daily", "按天保留", 365],
  ["weekly", "按周保留", 104],
  ["monthly", "按月保留", 60],
] as const;

function CoreTab({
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
      <Dialog open={coreLogsOpen} onOpenChange={setCoreLogsOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>控制面日志</DialogTitle>
          </DialogHeader>
          <ErrorNote error={coreLogsErr} />
          {!coreLogsErr && <LogTextBox text={coreLogs} filename="wharf-core.log" heightClass="h-80" />}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setCoreLogsOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 快照详情抽屉 */}
      <Sheet open={Boolean(selectedSnap)} onOpenChange={(o) => !o && setSelectedSnap(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          {selectedSnap && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono pr-6">{selectedSnap.id}</SheetTitle>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4">
                <Facts
                  items={[
                    ["说明", selectedSnap.reason || "—"],
                    ["触发", selectedSnap.trigger],
                    ["大小", fmtBytes(selectedSnap.size_bytes)],
                    ["创建时间", ago(selectedSnap.created_at)],
                  ]}
                />
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between">
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    const id = selectedSnap.id;
                    setSelectedSnap(null);
                    setRemovingSnap(id);
                  }}
                >
                  删除快照
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => setSelectedSnap(null)}>
                  关闭
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={createSnapOpen} onOpenChange={setCreateSnapOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>创建数据库快照</DialogTitle>
          </DialogHeader>
          <Field label="快照说明" htmlFor="snap-reason">
            <Input
              id="snap-reason"
              value={snapReason}
              onChange={(e) => setSnapReason(e.target.value)}
              placeholder="变更前备份"
            />
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setCreateSnapOpen(false)}>
              取消
            </Button>
            <Button type="button" size="sm" disabled={creatingSnap} onClick={createSnap}>
              {creatingSnap ? "创建中…" : "确认创建"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(removingSnap)}
        title={`删除数据库快照 ${removingSnap}？`}
        confirmText="确认删除"
        onCancel={() => setRemovingSnap(null)}
        onConfirm={removeSnap}
      />

      {/* 导出灾备包 */}
      <Dialog open={rbOpen} onOpenChange={(o) => !rbBusy && setRbOpen(o)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>回退控制面</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-body">
            <Facts
              items={[
                [
                  "当前版本",
                  <span className="font-mono text-xs">
                    {rbPreview?.current_version ?? version?.version ?? "-"}（{rbPreview?.current_build ?? version?.build ?? "-"}）
                  </span>,
                ],
                [
                  "目标镜像",
                  <span className="font-mono text-xs break-all">
                    {rbPreview?.target_image ?? "-"}
                  </span>,
                ],
                [
                  "目标构建",
                  <span className="font-mono text-xs">{rbPreview?.target_build ?? "-"}</span>,
                ],
                [
                  "控制面节点",
                  <span className="font-mono text-xs">{rbPreview?.core_server ?? "-"}</span>,
                ],
              ]}
            />
            <Field label="镜像标签（留空回退上一版）" htmlFor="core-rb-tag">
              <Input
                id="core-rb-tag"
                className="font-mono text-xs"
                placeholder="sha-abc1234"
                value={rbTag}
                disabled={rbBusy}
                onChange={(e) => setRbTag(e.target.value)}
              />
            </Field>
            <label className="flex items-center gap-2 text-xs cursor-pointer">
              <Checkbox
                checked={rbRestoreDb}
                disabled={rbBusy}
                onCheckedChange={(v) => {
                  const next = v === true;
                  setRbRestoreDb(next);
                  if (next && !rbSnapshot) {
                    const fallback = rbPreview?.snapshot_id ?? rollback?.snapshot_id ?? snapshots?.snapshots?.[0]?.id ?? "";
                    if (fallback) setRbSnapshot(fallback);
                  }
                }}
              />
              <span>同步恢复升级前数据库热快照</span>
            </label>
            {rbRestoreDb && (
              <Field label="数据库热快照" htmlFor="core-rb-snap">
                <AppSelect
                  id="core-rb-snap"
                  disabled={rbBusy}
                  value={rbSnapshot || rbPreview?.snapshot_id || ""}
                  onValueChange={setRbSnapshot}
                  placeholder="无可用热快照"
                  className="w-full"
                  options={[
                    ...(snapshots?.snapshots ?? []).map((s) => ({
                      value: s.id,
                      label: s.id,
                      hint: `${s.trigger} · ${ago(s.created_at)}`,
                    })),
                    ...(rbPreview?.snapshot_id &&
                    !(snapshots?.snapshots ?? []).some((s) => s.id === rbPreview.snapshot_id)
                      ? [{ value: rbPreview.snapshot_id, label: rbPreview.snapshot_id }]
                      : []),
                  ]}
                />
              </Field>
            )}
            <ErrorNote error={rbErr} />
            {!!rbPreview?.blockers?.length && (
              <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
                {rbPreview.blockers.join("；")}
              </div>
            )}
            {!!rbPreview?.warnings?.length && (
              <div className="rounded-md border border-warning/30 bg-warning/10 p-3 text-xs text-warning">
                {rbPreview.warnings.join("；")}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" disabled={rbBusy} onClick={() => setRbOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              disabled={rbBusy || rbLoading || !rbPreview?.can_rollback}
              onClick={() => void confirmRollback()}
            >
              {rbBusy ? "回退中…" : rbLoading ? "检查中…" : "确认回退"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>导出控制面灾备包</DialogTitle>
          </DialogHeader>
          <Field label="管理员登录密码" htmlFor="core-export-pass">
            <Input
              id="core-export-pass"
              type="password"
              autoComplete="current-password"
              value={exportPass}
              onChange={(e) => setExportPass(e.target.value)}
            />
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setExportOpen(false)}>
              取消
            </Button>
            <Button type="button" size="sm" disabled={!exportPass || exportBusy} onClick={() => void downloadDisasterBundle()}>
              {exportBusy ? "导出中…" : "下载灾备包"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 控制面搬迁预检弹窗 */}
      <Dialog open={moveOpen} onOpenChange={setMoveOpen}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>控制面搬迁预检（11 步安全切换流程）</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-56">
                <AppSelect
                  value={moveTarget || moveCandidates[0] || ""}
                  onValueChange={setMoveTarget}
                  options={moveCandidates.map((s) => ({ value: s, label: s }))}
                />
              </div>
              <Button type="button" size="sm" disabled={!moveCandidates.length || moveChecking} onClick={runMovePlan}>
                {moveChecking ? "预检中…" : "生成搬迁预检方案"}
              </Button>
            </div>
            {movePlan && (
              <div className="space-y-2 rounded-lg border bg-muted/20 p-3">
                <div className="font-mono font-medium">
                  {movePlan.from} → {movePlan.to} · 镜像 {movePlan.image}
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <div>容器化：{movePlan.preflight.containerized ? "是" : "否"}</div>
                  <div>Docker Socket：{movePlan.preflight.docker_sock_ok ? "正常" : "异常"}</div>
                  <div>可用磁盘：{fmtBytes(movePlan.preflight.disk_avail)}</div>
                  <div>可用内存：{fmtBytes(movePlan.preflight.mem_available)}</div>
                </div>
                {!!movePlan.warnings.length && <div className="text-warning">{movePlan.warnings.join("；")}</div>}
              </div>
            )}
            <ol className="grid gap-1 max-h-56 overflow-y-auto text-muted-foreground">
              {CORE_MOVE_STEPS.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setMoveOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function ConfigLabel({
  item,
  fallback,
}: {
  item?: ConfigItemView;
  fallback: string;
}) {
  const title = item ? (CONFIG_TITLE[item.key] ?? item.description) : fallback;
  return (
    <span className="inline-flex items-center gap-2">
      <span>{title}</span>
      {item?.customized && !item.readonly && (
        <Badge variant="secondary" className="h-4 px-1.5 text-[10px] font-normal">
          已自定义
        </Badge>
      )}
    </span>
  );
}

function SettingsTab({ onGoCore }: { onGoCore: () => void }) {
  const { status } = useStatus();
  const { data: configItems, error: cfgError, refresh: refreshCfg } = usePoll<ConfigItemView[]>("/api/config", 30000);
  const { data: egressData } = usePoll<EgressView>("/api/egress", 30000);
  const { data: hooks, error: hookError, refresh: refreshHooks } = usePoll<EventWebhookView[]>("/api/events/webhooks", 30000);

  const items = useMemo(() => configItems ?? [], [configItems]);
  const byKey = useMemo(() => {
    const map = new Map<string, ConfigItemView>();
    for (const item of items) map.set(item.key, item);
    return map;
  }, [items]);

  const baseDraft = useMemo(() => buildConfigDraft(items), [items]);
  const [draft, setDraft] = useState<SystemConfigDraft | null>(null);
  const [coreTzCustom, setCoreTzCustom] = useState(false);
  const [defTzCustom, setDefTzCustom] = useState(false);
  const [savingAll, setSavingAll] = useState(false);
  const [resettingKey, setResettingKey] = useState<string | null>(null);

  const activeDraft = draft ?? baseDraft;
  const updateDraft = (fn: (prev: SystemConfigDraft) => SystemConfigDraft) => {
    setDraft((prev) => fn(prev ?? baseDraft));
  };

  const plan = useMemo(() => planConfigChanges(items, activeDraft), [items, activeDraft]);

  const extraItems = useMemo(
    () => items.filter((c) => !c.readonly && !KNOWN_CONFIG_KEYS.has(c.key)),
    [items],
  );

  // Prometheus 指标文本预览
  const [promText, setPromText] = useState<string>("");
  const [promLoading, setPromLoading] = useState(false);

  const loadProm = useCallback(async () => {
    setPromLoading(true);
    try {
      const r = await fetch("/api/metrics/prometheus");
      if (r.ok) setPromText(await r.text());
    } catch {
      // ignore
    } finally {
      setPromLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProm();
  }, [loadProm]);

  const saveAll = async () => {
    if (plan.error || plan.mutations.length === 0) return;
    setSavingAll(true);
    let saved = 0;
    try {
      for (const m of plan.mutations) {
        const path = `/api/config/${encodeURIComponent(m.key)}`;
        if (m.op === "delete") await api.del(path);
        else await api.put(path, m.value);
        saved += 1;
      }
      toast.success(`已保存 ${saved} 项系统设置`);
      setDraft(null);
      setCoreTzCustom(false);
      setDefTzCustom(false);
      refreshCfg();
    } catch (e) {
      toast.error("保存配置失败", { description: (e as Error).message });
      if (saved > 0) refreshCfg();
    } finally {
      setSavingAll(false);
    }
  };

  const resetKey = async (key: string) => {
    setResettingKey(key);
    try {
      const updated = await api.del<ConfigItemView>(`/api/config/${encodeURIComponent(key)}`);
      toast.success(`已恢复 ${CONFIG_TITLE[key] ?? key} 默认值`);
      setDraft((prev) => {
        if (!prev) return null;
        const fresh = buildConfigDraft(items.map((x) => (x.key === key ? updated : x)));
        if (key === "core.timezone") return { ...prev, timezone: fresh.timezone };
        if (key === "egress.api_via") return { ...prev, egressVia: fresh.egressVia };
        if (key === "oidc.email") return { ...prev, oidcEmail: fresh.oidcEmail };
        if (key === "protection.hosts") return { ...prev, protectionHosts: fresh.protectionHosts };
        if (key === "defaults.global") return { ...prev, defaults: fresh.defaults };
        if (key === "alerts.include_logs") return { ...prev, alertsIncludeLogs: fresh.alertsIncludeLogs };
        if (key === "alerts.digest_hour") return { ...prev, alertsDigestHour: fresh.alertsDigestHour };
        if (key === "core.heartbeat_url") return { ...prev, heartbeatUrl: fresh.heartbeatUrl };
        if (key === "core.deadman_url") return { ...prev, deadmanUrlInput: "", deadmanUrlClear: false };
        if (key === "core.deadman_interval_mins") return { ...prev, deadmanIntervalMins: fresh.deadmanIntervalMins };
        if (key in prev.retention) {
          const rk = key as keyof SystemConfigDraft["retention"];
          return { ...prev, retention: { ...prev.retention, [rk]: fresh.retention[rk] } };
        }
        return { ...prev, extra: { ...prev.extra, [key]: fresh.extra[key] ?? "" } };
      });
      if (key === "core.timezone") setCoreTzCustom(false);
      if (key === "defaults.global") setDefTzCustom(false);
      refreshCfg();
    } catch (e) {
      toast.error("恢复默认失败", { description: (e as Error).message });
    } finally {
      setResettingKey(null);
    }
  };

  const resetBtn = (key: string) => {
    const item = byKey.get(key);
    if (!item?.customized || item.readonly) return null;
    return (
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        title="恢复默认"
        aria-label={`恢复默认 ${key}`}
        disabled={resettingKey === key || savingAll}
        onClick={() => void resetKey(key)}
      >
        <RotateCcwIcon className="size-3.5 text-muted-foreground" />
      </Button>
    );
  };

  // 可选出口节点与服务器列表
  const egressNodes = useMemo(
    () => (status ? egressProviders(status, egressData) : []),
    [status, egressData],
  );
  const egressOptions = useMemo(() => {
    const opts = [
      { value: "__direct__", label: "宿主机直连" },
      ...egressNodes.map((n) => ({
        value: n.id,
        label: n.online === undefined ? `${n.name}（外部代理）` : n.name,
      })),
    ];
    if (activeDraft.egressVia && !egressNodes.some((n) => n.id === activeDraft.egressVia)) {
      opts.push({ value: activeDraft.egressVia, label: activeDraft.egressVia });
    }
    return opts;
  }, [egressNodes, activeDraft.egressVia]);

  const protectionCandidates = useMemo(() => {
    const names = (status?.servers ?? []).map((s) => s.name);
    for (const h of activeDraft.protectionHosts) {
      if (!names.includes(h)) names.push(h);
    }
    return names;
  }, [status?.servers, activeDraft.protectionHosts]);

  const toggleProtectionHost = (host: string) => {
    updateDraft((prev) => {
      const exists = prev.protectionHosts.includes(host);
      return {
        ...prev,
        protectionHosts: exists
          ? prev.protectionHosts.filter((x) => x !== host)
          : [...prev.protectionHosts, host],
      };
    });
  };

  const isCoreTzPreset = TIMEZONE_PRESETS.includes(activeDraft.timezone);
  const showCoreTzCustom = coreTzCustom || !isCoreTzPreset;

  const defTz = activeDraft.defaults.timezone;
  const isDefTzPreset =
    defTz === "" || defTz === "default" || defTz === "off" || TIMEZONE_PRESETS.includes(defTz);
  const showDefTzCustom = defTzCustom || !isDefTzPreset;

  const sections = useMemo<AnchorSection[]>(
    () => [
      { id: "sys-sec-base", label: "基础与接入", dirty: plan.dirtySections.includes("base") },
      { id: "sys-sec-defaults", label: "新建服务默认值", dirty: plan.dirtySections.includes("defaults") },
      { id: "sys-sec-alerts", label: "告警与心跳", dirty: plan.dirtySections.includes("alerts") },
      { id: "sys-sec-retention", label: "数据保留", dirty: plan.dirtySections.includes("retention") },
      ...(extraItems.length > 0
        ? [{ id: "sys-sec-extra", label: "其他配置", dirty: plan.dirtySections.includes("extra") }]
        : []),
      { id: "sys-sec-webhooks", label: "事件推送" },
      { id: "sys-sec-prom", label: "指标预览" },
    ],
    [plan.dirtySections, extraItems.length],
  );

  // 事件推送 Webhook
  const [hookModal, setHookModal] = useState<{
    name: string;
    url: string;
    kinds: string;
    secret: string;
    enabled: boolean;
    fresh: boolean;
  } | null>(null);
  const [hookBusy, setHookBusy] = useState(false);
  const [selectedHook, setSelectedHook] = useState<EventWebhookView | null>(null);

  const saveHook = async () => {
    if (!hookModal) return;
    const name = hookModal.name.trim();
    if (!name || !hookModal.url.trim()) {
      toast.error("名称与目标地址不能为空");
      return;
    }
    setHookBusy(true);
    try {
      await api.post("/api/events/webhooks", {
        name,
        url: hookModal.url.trim(),
        kinds: hookModal.kinds.split(",").map((x) => x.trim()).filter(Boolean),
        secret: hookModal.secret.trim() || undefined,
        enabled: hookModal.enabled,
      });
      toast.success("已保存 Webhook");
      setHookModal(null);
      refreshHooks();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setHookBusy(false);
    }
  };

  const removeHook = async (name: string) => {
    try {
      await api.del(`/api/events/webhooks/${encodeURIComponent(name)}`);
      toast.success(`已删除 ${name}`);
      refreshHooks();
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    }
  };

  const testHook = async (name: string) => {
    try {
      await api.post("/api/webhooks/test", { name });
      toast.success(`已发送测试事件到 ${name}`);
    } catch (e) {
      toast.error("测试失败", { description: (e as Error).message });
    }
  };

  const defaultsItem = byKey.get("defaults.global");
  const deadmanItem = byKey.get("core.deadman_url");
  const backupTarget = byKey.get("core_backup.to")?.value;

  return (
    <div className="space-y-4">
      <ErrorNote error={cfgError} />
      <AnchorSettingsLayout sections={sections}>
        {/* 1. 基础与接入 */}
        <section id="sys-sec-base" className={FORM_SECTION}>
          <SectionTitle>基础与接入</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label={<ConfigLabel item={byKey.get("core.timezone")} fallback="控制面时区" />}>
              <div className="flex flex-wrap items-center gap-2">
                <AppSelect
                  id="cfg-core-timezone"
                  ariaLabel="控制面时区"
                  className="w-48"
                  value={showCoreTzCustom ? "__custom__" : activeDraft.timezone}
                  onValueChange={(v) => {
                    if (v === "__custom__") {
                      setCoreTzCustom(true);
                      return;
                    }
                    setCoreTzCustom(false);
                    updateDraft((p) => ({ ...p, timezone: v }));
                  }}
                  options={[
                    ...TIMEZONE_PRESETS.map((tz) => ({ value: tz, label: tz })),
                    { value: "__custom__", label: "自定义偏移" },
                  ]}
                />
                {showCoreTzCustom && (
                  <Input
                    aria-label="自定义时区偏移"
                    placeholder="+08:00"
                    className={cn(monoInput, "w-28")}
                    value={activeDraft.timezone}
                    onChange={(e) => updateDraft((p) => ({ ...p, timezone: e.target.value }))}
                  />
                )}
                {resetBtn("core.timezone")}
              </div>
            </Line>

            <Line label={<ConfigLabel item={byKey.get("egress.api_via")} fallback="控制面厂商 API 出口" />}>
              <div className="flex items-center gap-2">
                <AppSelect
                  id="cfg-egress-via"
                  ariaLabel="控制面厂商 API 出口"
                  className="w-56"
                  value={activeDraft.egressVia || "__direct__"}
                  onValueChange={(v) =>
                    updateDraft((p) => ({ ...p, egressVia: v === "__direct__" ? "" : v }))
                  }
                  options={egressOptions}
                />
                {resetBtn("egress.api_via")}
              </div>
            </Line>

            <Line label={<ConfigLabel item={byKey.get("oidc.email")} fallback="OIDC 默认邮箱" />}>
              <div className="flex items-center gap-2">
                <Input
                  id="cfg-oidc-email"
                  type="email"
                  placeholder="未设置"
                  className={cn(monoInput, "w-64 max-w-full")}
                  value={activeDraft.oidcEmail}
                  onChange={(e) => updateDraft((p) => ({ ...p, oidcEmail: e.target.value }))}
                />
                {resetBtn("oidc.email")}
              </div>
            </Line>

            <div className="px-5 py-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <ConfigLabel item={byKey.get("protection.hosts")} fallback="允许 SSH/防火墙纳管的服务器" />
                {resetBtn("protection.hosts")}
              </div>
              {protectionCandidates.length === 0 ? (
                <div className="text-meta text-muted-foreground">暂无服务器</div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {protectionCandidates.map((host) => {
                    const checked = activeDraft.protectionHosts.includes(host);
                    return (
                      <button
                        key={host}
                        type="button"
                        aria-pressed={checked}
                        onClick={() => toggleProtectionHost(host)}
                        className={cn(
                          "inline-flex items-center gap-1.5 h-8 rounded-md border px-2.5 font-mono text-xs transition-colors cursor-pointer",
                          checked
                            ? "border-primary bg-primary/10 text-foreground font-medium"
                            : "border-border bg-background text-muted-foreground hover:text-foreground hover:bg-accent/50",
                        )}
                      >
                        {checked && <CheckIcon className="size-3 text-primary" />}
                        <span>{host}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <Line label="控制面备份目标服务器">
              <div className="flex items-center gap-2">
                <span className="font-mono text-body">
                  {typeof backupTarget === "string" && backupTarget ? backupTarget : "未开启"}
                </span>
                <StatusBadge tone="idle" text="只读" />
                <Button type="button" variant="ghost" size="xs" onClick={onGoCore}>
                  备份设置
                </Button>
              </div>
            </Line>
          </Panel>
        </section>

        {/* 2. 新建服务全局默认值 */}
        <section id="sys-sec-defaults" className={FORM_SECTION}>
          <SectionTitle
            action={
              defaultsItem?.customized ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  disabled={resettingKey === "defaults.global" || savingAll}
                  onClick={() => void resetKey("defaults.global")}
                >
                  <RotateCcwIcon className="size-3" />
                  恢复默认
                </Button>
              ) : undefined
            }
          >
            <ConfigLabel item={defaultsItem} fallback="新建服务全局默认值" />
          </SectionTitle>
          <Panel className="divide-y text-body">
            <Line label="默认容器时区">
              <div className="flex flex-wrap items-center gap-2">
                <AppSelect
                  id="cfg-def-tz"
                  ariaLabel="默认容器时区"
                  className="w-52"
                  value={showDefTzCustom ? "__custom__" : defTz || "__unset__"}
                  onValueChange={(v) => {
                    if (v === "__custom__") {
                      setDefTzCustom(true);
                      return;
                    }
                    setDefTzCustom(false);
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, timezone: v === "__unset__" ? "" : v },
                    }));
                  }}
                  options={[
                    { value: "__unset__", label: "未设置" },
                    { value: "default", label: "跟随控制面（default）" },
                    { value: "off", label: "关闭（off）" },
                    ...TIMEZONE_PRESETS.map((tz) => ({ value: tz, label: tz })),
                    { value: "__custom__", label: "自定义偏移" },
                  ]}
                />
                {showDefTzCustom && (
                  <Input
                    aria-label="自定义容器时区偏移"
                    placeholder="+08:00"
                    className={cn(monoInput, "w-28")}
                    value={activeDraft.defaults.timezone}
                    onChange={(e) =>
                      updateDraft((p) => ({
                        ...p,
                        defaults: { ...p.defaults, timezone: e.target.value },
                      }))
                    }
                  />
                )}
              </div>
            </Line>

            <div className="px-5 py-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Field label="默认内存上限（MB）" htmlFor="cfg-def-mem">
                <Input
                  id="cfg-def-mem"
                  inputMode="numeric"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.memoryMb}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, memoryMb: e.target.value },
                    }))
                  }
                />
              </Field>
              <Field label="默认 CPU 上限（核）" htmlFor="cfg-def-cpu">
                <Input
                  id="cfg-def-cpu"
                  inputMode="decimal"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.cpuCores}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, cpuCores: e.target.value },
                    }))
                  }
                />
              </Field>
              <Field label="默认进程数上限" htmlFor="cfg-def-pids">
                <Input
                  id="cfg-def-pids"
                  inputMode="numeric"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.pids}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, pids: e.target.value },
                    }))
                  }
                />
              </Field>
            </div>

            <div className="px-5 py-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="默认单日志文件上限（MB）" htmlFor="cfg-def-log-mb">
                <Input
                  id="cfg-def-log-mb"
                  inputMode="decimal"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.logMaxMb}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, logMaxMb: e.target.value },
                    }))
                  }
                />
              </Field>
              <Field label="默认日志文件保留份数" htmlFor="cfg-def-log-files">
                <Input
                  id="cfg-def-log-files"
                  inputMode="numeric"
                  placeholder="不限"
                  className={monoInput}
                  value={activeDraft.defaults.logMaxFiles}
                  onChange={(e) =>
                    updateDraft((p) => ({
                      ...p,
                      defaults: { ...p.defaults, logMaxFiles: e.target.value },
                    }))
                  }
                />
              </Field>
            </div>
          </Panel>
        </section>

        {/* 3. 告警与心跳 */}
        <section id="sys-sec-alerts" className={FORM_SECTION}>
          <SectionTitle>告警与心跳</SectionTitle>
          <Panel className="divide-y text-body">
            <Line label={<ConfigLabel item={byKey.get("alerts.include_logs")} fallback="告警通知附带服务最近日志" />}>
              <Switch
                aria-label="告警通知附带服务最近日志"
                checked={activeDraft.alertsIncludeLogs}
                onCheckedChange={(v) => updateDraft((p) => ({ ...p, alertsIncludeLogs: v }))}
              />
            </Line>

            <Line label={<ConfigLabel item={byKey.get("alerts.digest_hour")} fallback="每日告警汇总时刻" />}>
              <div className="flex items-center gap-2">
                <AppSelect
                  id="cfg-digest-hour"
                  ariaLabel="每日告警汇总时刻"
                  className="w-32"
                  value={activeDraft.alertsDigestHour}
                  onValueChange={(v) => updateDraft((p) => ({ ...p, alertsDigestHour: v }))}
                  options={DIGEST_HOUR_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
                />
                {resetBtn("alerts.digest_hour")}
              </div>
            </Line>

            <Line label={<ConfigLabel item={byKey.get("core.heartbeat_url")} fallback="服务心跳报到基地址" />}>
              <div className="flex items-center gap-2">
                <Input
                  id="cfg-heartbeat-url"
                  type="url"
                  placeholder="未设置"
                  className={cn(monoInput, "w-72 max-w-full")}
                  value={activeDraft.heartbeatUrl}
                  onChange={(e) => updateDraft((p) => ({ ...p, heartbeatUrl: e.target.value }))}
                />
                {resetBtn("core.heartbeat_url")}
              </div>
            </Line>

            <div className="px-5 py-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <ConfigLabel item={deadmanItem} fallback="控制面外部反向心跳地址" />
                {deadmanItem?.customized && !activeDraft.deadmanUrlClear && (
                  <div className="flex items-center gap-2">
                    <code className="font-mono text-xs text-muted-foreground">
                      {typeof deadmanItem.value === "string" ? deadmanItem.value : "已配置"}
                    </code>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() =>
                        updateDraft((p) => ({ ...p, deadmanUrlClear: true, deadmanUrlInput: "" }))
                      }
                    >
                      清除
                    </Button>
                  </div>
                )}
                {activeDraft.deadmanUrlClear && (
                  <div className="flex items-center gap-2">
                    <StatusBadge tone="warn" text="保存后清除" />
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => updateDraft((p) => ({ ...p, deadmanUrlClear: false }))}
                    >
                      撤销
                    </Button>
                  </div>
                )}
              </div>
              <Input
                id="cfg-deadman-url"
                type="url"
                placeholder={
                  deadmanItem?.customized && !activeDraft.deadmanUrlClear
                    ? "输入新地址覆盖"
                    : "未设置"
                }
                className={monoInput}
                value={activeDraft.deadmanUrlInput}
                onChange={(e) =>
                  updateDraft((p) => ({
                    ...p,
                    deadmanUrlInput: e.target.value,
                    deadmanUrlClear: false,
                  }))
                }
              />
            </div>

            <Line label={<ConfigLabel item={byKey.get("core.deadman_interval_mins")} fallback="控制面反向心跳间隔（分钟）" />}>
              <div className="flex items-center gap-2">
                <Input
                  id="cfg-deadman-interval"
                  type="number"
                  min={1}
                  max={1440}
                  className={cn(monoInput, "w-28 text-right")}
                  value={activeDraft.deadmanIntervalMins}
                  onChange={(e) =>
                    updateDraft((p) => ({ ...p, deadmanIntervalMins: e.target.value }))
                  }
                />
                <span className="text-meta text-muted-foreground">分钟</span>
                {resetBtn("core.deadman_interval_mins")}
              </div>
            </Line>
          </Panel>
        </section>

        {/* 4. 数据保留 */}
        <section id="sys-sec-retention" className={FORM_SECTION}>
          <SectionTitle>数据保留</SectionTitle>
          <Panel className="divide-y text-body">
            {RETENTION_SPECS.map((spec) => (
              <Line
                key={spec.key}
                label={<ConfigLabel item={byKey.get(spec.key)} fallback={spec.label} />}
              >
                <div className="flex items-center gap-2">
                  <Input
                    id={`cfg-${spec.key}`}
                    type="number"
                    min={spec.min}
                    max={spec.max}
                    className={cn(monoInput, "w-28 text-right")}
                    value={activeDraft.retention[spec.key]}
                    onChange={(e) =>
                      updateDraft((p) => ({
                        ...p,
                        retention: { ...p.retention, [spec.key]: e.target.value },
                      }))
                    }
                  />
                  <span className="text-meta text-muted-foreground">天</span>
                  {resetBtn(spec.key)}
                </div>
              </Line>
            ))}
          </Panel>
        </section>

        {/* 5. 未来新增配置项兼容区 */}
        {extraItems.length > 0 && (
          <section id="sys-sec-extra" className={FORM_SECTION}>
            <SectionTitle>其他配置</SectionTitle>
            <Panel className="divide-y text-body">
              {extraItems.map((item) => (
                <Line key={item.key} label={<ConfigLabel item={item} fallback={item.key} />}>
                  <div className="flex items-center gap-2">
                    {item.value_type === "bool" ? (
                      <Switch
                        aria-label={item.description || item.key}
                        checked={activeDraft.extra[item.key] === "true"}
                        onCheckedChange={(v) =>
                          updateDraft((p) => ({
                            ...p,
                            extra: { ...p.extra, [item.key]: v ? "true" : "false" },
                          }))
                        }
                      />
                    ) : (
                      <Input
                        id={`cfg-extra-${item.key}`}
                        className={cn(monoInput, "w-64 max-w-full")}
                        value={activeDraft.extra[item.key] ?? ""}
                        onChange={(e) =>
                          updateDraft((p) => ({
                            ...p,
                            extra: { ...p.extra, [item.key]: e.target.value },
                          }))
                        }
                      />
                    )}
                    {resetBtn(item.key)}
                  </div>
                </Line>
              ))}
            </Panel>
          </section>
        )}

        <SaveBar
          changed={plan.changedLabels}
          disabled={savingAll ? "保存中…" : (plan.error ?? undefined)}
          submitText={savingAll ? "保存中…" : "保存设置"}
          onReset={() => {
            setDraft(null);
            setCoreTzCustom(false);
            setDefTzCustom(false);
          }}
          onSubmit={() => void saveAll()}
        />

        {/* 6. 事件推送（Webhook） */}
        <section id="sys-sec-webhooks" className={FORM_SECTION}>
          <Card className="gap-0">
            <CardHeader className="px-4 pt-4 pb-3 flex flex-row items-center justify-between gap-2">
              <CardTitle className="text-body font-medium">
                事件推送（{hooks?.length ?? 0}）
              </CardTitle>
              <Button
                type="button"
                size="sm"
                onClick={() =>
                  setHookModal({
                    name: "",
                    url: "",
                    kinds: "",
                    secret: "",
                    enabled: true,
                    fresh: true,
                  })
                }
              >
                <PlusIcon className="size-3.5" />
                添加 Webhook
              </Button>
            </CardHeader>
            <CardContent className="p-0 border-t">
              <ErrorNote error={hookError} />
              <DataTable
                rows={hooks ?? []}
                rowKey={(h) => h.name}
                onRowClick={(h) => setSelectedHook(h)}
                empty={<EmptyState title="暂无事件 Webhook" />}
                cols={[
                  {
                    key: "name",
                    header: "名称",
                    cell: (h) => (
                      <div className="flex items-center gap-2 font-mono font-medium">
                        <WebhookIcon className="size-3.5 text-muted-foreground" />
                        {h.name}
                      </div>
                    ),
                  },
                  { key: "url", header: "目标", cell: (h) => <span className="font-mono text-xs break-all">{h.url}</span> },
                  {
                    key: "status",
                    header: "状态",
                    bare: true,
                    cell: (h) => (
                      <StatusBadge
                        tone={!h.enabled ? "idle" : h.last_error ? "error" : "ok"}
                        text={!h.enabled ? "停用" : h.last_error ? "失败" : "启用"}
                      />
                    ),
                  },
                ]}
              />
            </CardContent>
          </Card>
        </section>

        {/* 7. Prometheus 指标预览 */}
        <section id="sys-sec-prom" className={FORM_SECTION}>
          <Card className="gap-0">
            <CardHeader className="px-4 pt-4 pb-3 flex flex-row items-center justify-between gap-2">
              <CardTitle className="text-body font-medium">Prometheus 指标预览（/api/metrics/prometheus）</CardTitle>
              <Button type="button" variant="outline" size="xs" disabled={promLoading} onClick={() => void loadProm()}>
                <RefreshCwIcon className={promLoading ? "size-3 animate-spin" : "size-3"} />
                刷新
              </Button>
            </CardHeader>
            <CardContent className="px-4 pb-4">
              <CodeBlock lang="plain" code={promText || "# 加载中…"} maxHeightClass="max-h-48" />
            </CardContent>
          </Card>
        </section>
      </AnchorSettingsLayout>

      <Sheet open={Boolean(selectedHook)} onOpenChange={(o) => !o && setSelectedHook(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          {selectedHook && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono pr-6">{selectedHook.name}</SheetTitle>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4">
                <Facts
                  items={[
                    ["目标 URL", <span className="font-mono text-xs break-all">{selectedHook.url}</span>],
                    [
                      "状态",
                      <StatusBadge
                        tone={!selectedHook.enabled ? "idle" : selectedHook.last_error ? "error" : "ok"}
                        text={!selectedHook.enabled ? "停用" : selectedHook.last_error ? "失败" : "启用"}
                      />,
                    ],
                    ["最近错误", selectedHook.last_error],
                  ]}
                />
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between">
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    const n = selectedHook.name;
                    setSelectedHook(null);
                    void removeHook(n);
                  }}
                >
                  删除订阅
                </Button>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    const n = selectedHook.name;
                    setSelectedHook(null);
                    void testHook(n);
                  }}
                >
                  发送测试
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={Boolean(hookModal)} onOpenChange={(o) => !o && setHookModal(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>配置事件 Webhook</DialogTitle>
          </DialogHeader>
          {hookModal && (
            <div className="space-y-3 text-sm">
              <Field label="名称" htmlFor="wh-name">
                <Input
                  id="wh-name"
                  disabled={!hookModal.fresh}
                  value={hookModal.name}
                  onChange={(e) => setHookModal({ ...hookModal, name: e.target.value })}
                  className="font-mono"
                />
              </Field>
              <Field label="接收地址 (URL)" htmlFor="wh-url">
                <Input
                  id="wh-url"
                  value={hookModal.url}
                  onChange={(e) => setHookModal({ ...hookModal, url: e.target.value })}
                  placeholder="https://example.com/webhook"
                  className="font-mono"
                />
              </Field>
              <Field label="事件类型过滤（逗号分隔，空表示全部）" htmlFor="wh-kinds">
                <Input
                  id="wh-kinds"
                  value={hookModal.kinds}
                  onChange={(e) => setHookModal({ ...hookModal, kinds: e.target.value })}
                  placeholder="apply.*,alert.*"
                  className="font-mono"
                />
              </Field>
              <Field label="签名密钥（可选）" htmlFor="wh-sec">
                <Input
                  id="wh-sec"
                  type="password"
                  value={hookModal.secret}
                  onChange={(e) => setHookModal({ ...hookModal, secret: e.target.value })}
                />
              </Field>
              <label className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={hookModal.enabled}
                  onCheckedChange={(v) => setHookModal({ ...hookModal, enabled: v === true })}
                />
                启用投递
              </label>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setHookModal(null)}>
              取消
            </Button>
            <Button type="button" size="sm" disabled={hookBusy} onClick={() => void saveHook()}>
              {hookBusy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function SyncAndEmergencyTab({
  coreStatus,
  refreshCoreStatus,
}: {
  coreStatus: CoreStatusView | null;
  refreshCoreStatus: () => void;
}) {
  const [bundleOpen, setBundleOpen] = useState<"export" | "import" | null>(null);
  const [bundlePass, setBundlePass] = useState("");
  const [bundleText, setBundleText] = useState("");
  const [bundleBusy, setBundleBusy] = useState(false);
  const [previewJson, setPreviewJson] = useState<string | null>(null);
  const [resuming, setResuming] = useState(false);

  const loadWorldPreview = async () => {
    try {
      const data = await api.get<unknown>("/api/export");
      setPreviewJson(JSON.stringify(data, null, 2));
    } catch (e) {
      toast.error("读取配置失败", { description: (e as Error).message });
    }
  };

  const downloadWorld = async () => {
    try {
      const data = await api.get<unknown>("/api/export");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `wharf-export-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      toast.error("导出失败", { description: (e as Error).message });
    }
  };

  const exportBundle = async () => {
    if (bundlePass.length < 12) {
      toast.error("加密口令至少 12 个字符");
      return;
    }
    setBundleBusy(true);
    try {
      const res = await api.post<{ bundle: unknown; summary: { services: string[]; secret_names: string[] } }>(
        "/api/export/bundle",
        { passphrase: bundlePass, services: [] },
      );
      const blob = new Blob([JSON.stringify(res.bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `wharf-bundle-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`已导出配置包（${res.summary.services.length} 服务，${res.summary.secret_names.length} 密钥）`);
      setBundleOpen(null);
      setBundlePass("");
    } catch (e) {
      toast.error("导出配置包失败", { description: (e as Error).message });
    } finally {
      setBundleBusy(false);
    }
  };

  const importBundle = async () => {
    if (!bundleText.trim() || !bundlePass) return;
    setBundleBusy(true);
    try {
      const parsed = JSON.parse(bundleText);
      const res = await api.post<{ secrets?: { created?: string[]; updated?: string[]; skipped?: string[] }; plan?: { plan_id?: string } }>(
        "/api/import/bundle",
        { bundle: parsed, passphrase: bundlePass, mode: "only_missing" },
      );
      toast.success(`已导入（密钥新增 ${res.secrets?.created?.length ?? 0}，计划 ${res.plan?.plan_id ?? "-"}）`);
      setBundleOpen(null);
      setBundlePass("");
      setBundleText("");
    } catch (e) {
      toast.error("导入配置包失败", { description: (e as Error).message });
    } finally {
      setBundleBusy(false);
    }
  };

  const resumeNormal = async () => {
    setResuming(true);
    try {
      await api.post("/api/core/resume", {});
      toast.success("已退出安全模式，恢复自动运维");
      refreshCoreStatus();
    } catch (e) {
      toast.error("恢复失败", { description: (e as Error).message });
    } finally {
      setResuming(false);
    }
  };

  const safeMode = Boolean(coreStatus?.safe_mode);

  return (
    <div className="space-y-4">
      <Card className="gap-0">
        <CardHeader className="px-4 pt-4 pb-3 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium">集群配置导出与迁移包</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => void loadWorldPreview()}>
              预览配置 JSON
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => { setBundlePass(""); setBundleOpen("export"); }}>
              导出加密包
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => { setBundlePass(""); setBundleText(""); setBundleOpen("import"); }}>
              导入加密包
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => void downloadWorld()}>
              <DownloadIcon className="size-3.5" />
              导出 JSON
            </Button>
          </div>
        </CardHeader>
        <CardContent className="px-4 pb-4 space-y-3">
          {previewJson ? (
            <CodeBlock lang="json" code={previewJson} maxHeightClass="max-h-72" />
          ) : (
            <div className="text-xs text-muted-foreground">
              支持导出加密便携包用于跨控制面迁移，或随时查看当前全量配置快照。
            </div>
          )}
        </CardContent>
      </Card>

      <Card className={safeMode ? "gap-0 border-destructive/50 bg-destructive/5" : "gap-0 border-destructive/25"}>
        <CardHeader className="px-4 pt-4 pb-2 flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-body font-medium flex items-center gap-1.5 text-destructive">
            {safeMode ? <AlertTriangleIcon className="size-4" /> : <ShieldAlertIcon className="size-4" />}
            <span>应急安全模式</span>
          </CardTitle>
          <StatusBadge tone={safeMode ? "bad" : "ok"} text={safeMode ? "安全模式生效中" : "正常运行"} />
        </CardHeader>
        <CardContent className="px-4 pb-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="text-muted-foreground">
            {safeMode
              ? "当前已暂停自动清理、自动备份、自愈、主备切换、自动更新与告警外发。"
              : "若从历史快照恢复控制面或发生异常，系统会进入安全模式暂停全部自动巡检与切换。"}
          </div>
          {safeMode && (
            <Button type="button" size="sm" variant="destructive" disabled={resuming} onClick={() => void resumeNormal()}>
              {resuming ? "恢复中…" : "退出安全模式并恢复"}
            </Button>
          )}
        </CardContent>
      </Card>

      <Dialog open={Boolean(bundleOpen)} onOpenChange={(o) => !o && setBundleOpen(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{bundleOpen === "export" ? "导出加密配置包" : "导入加密配置包"}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            {bundleOpen === "import" && (
              <Field label="加密包 JSON">
                <Textarea
                  rows={6}
                  value={bundleText}
                  onChange={(e) => setBundleText(e.target.value)}
                  placeholder="粘贴 wharf-bundle JSON 内容"
                  className="font-mono text-xs"
                />
              </Field>
            )}
            <Field label={bundleOpen === "export" ? "设置加密口令（至少 12 位）" : "解密口令"}>
              <Input type="password" value={bundlePass} onChange={(e) => setBundlePass(e.target.value)} />
            </Field>
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" size="sm" onClick={() => setBundleOpen(null)}>
              取消
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={bundleBusy || !bundlePass}
              onClick={() => void (bundleOpen === "export" ? exportBundle() : importBundle())}
            >
              {bundleBusy ? "处理中…" : bundleOpen === "export" ? "导出下载" : "开始导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function SystemPage() {
  const [sp, setSp] = useSearchParams();
  const { data: version, refresh: refreshVersion } = usePoll<VersionView>("/api/version", 600000);
  const { data: coreAddrs } = usePoll<CoreAddresses>("/api/core/addresses", 60000);
  const { data: coreStatus, refresh: refreshCoreStatus } = usePoll<CoreStatusView>("/api/core/status", 15000);

  const updateCount = version?.newer ? 1 : 0;
  const raw = sp.get("tab") ?? "upgrade";
  const tab: "upgrade" | "config" | "integration" =
    raw === "config" ? "config" : raw === "integration" ? "integration" : "upgrade";

  const setTab = (next: "upgrade" | "config" | "integration") => {
    setSp(next === "upgrade" ? {} : { tab: next }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="系统"
        meta={
          <div className="flex flex-wrap items-center gap-2 text-meta text-muted-foreground">
            <span className="font-mono">控制面 {version?.version ?? "-"}</span>
            {coreAddrs?.server && <span>· 运行在 {coreAddrs.server}</span>}
            {version?.newer ? (
              <span className="inline-flex items-center gap-1.5">
                · 最新版本 <Badge variant="secondary" className="font-mono text-[10px]">{version.newer}</Badge>
              </span>
            ) : version?.checked_at && !version.check_error ? (
              <span>· 已是最新</span>
            ) : null}
          </div>
        }
      >
        <Tabs value={tab} onValueChange={(v) => setTab(v as "upgrade" | "config" | "integration")}>
          <TabsList>
            <TabsTrigger value="upgrade">
              控制面与升级
              {updateCount > 0 && (
                <Badge variant="secondary" className="ml-1.5 text-[10px] px-1.5 py-0 h-4">
                  {updateCount}
                </Badge>
              )}
            </TabsTrigger>
            <TabsTrigger value="config">系统设置</TabsTrigger>
            <TabsTrigger value="integration">同步与应急</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab}>
        <TabsContent value="upgrade" className="mt-0">
          <CoreTab
            version={version}
            refreshVersion={refreshVersion}
            coreAddrs={coreAddrs}
            coreStatus={coreStatus}
            refreshCoreStatus={refreshCoreStatus}
          />
        </TabsContent>
        <TabsContent value="config" className="mt-0">
          <SettingsTab onGoCore={() => setTab("upgrade")} />
        </TabsContent>
        <TabsContent value="integration" className="mt-0">
          <SyncAndEmergencyTab coreStatus={coreStatus} refreshCoreStatus={refreshCoreStatus} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
