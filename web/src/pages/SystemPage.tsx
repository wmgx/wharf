import { useEffect, useState } from "react";
import {
  CameraIcon,
  DownloadIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  UnlockIcon,
  WebhookIcon,
} from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, SectionTitle, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Segmented } from "@/components/fields";
import { ConfirmDialog, Facts, Panel } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
import { LogTextBox } from "@/components/LogTextBox";
import { StatusBadge } from "@/components/StatusBits";
import { checkUpdate, type VersionView } from "@/components/upgrade";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { CoreBackup, CoreBackupLink } from "@/pages/core-backup";
import { useStatus } from "@/status";
import type {
  ConfigItemView,
  CoreBackupView,
  CoreMovePlan,
  CoreMoveStatus,
  CoreRollbackPreview,
  CoreSnapshotsView,
  CoreStatusView,
  EventWebhookView,
  UpgradePreflightView,
} from "@/types";

function fmtBytes(bytes?: number | null): string {
  if (bytes == null) return "-";
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function UpgradePanel() {
  const actions = useActions();
  const { data: version, refresh: refreshVersion } = usePoll<VersionView>("/api/version", 600000);
  const {
    data: preflight,
    error: preError,
    refresh: refreshPreflight,
  } = usePoll<UpgradePreflightView>("/api/upgrade/preflight", 30000);
  const { data: rollback } = usePoll<CoreRollbackPreview>("/api/upgrade/rollback", 60000);
  const { data: coreStatus } = usePoll<CoreStatusView>("/api/core/status", 15000);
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

  // 已最新节点默认不勾选，只默认勾选需要升级的节点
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
    } finally {
      setChecking(false);
    }
  };

  const upgradeSelectedAgents = () => {
    if (!selectedAgents.length) return;
    selectedAgents.forEach((srv) => actions.upgradeAgent(srv));
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SectionTitle>控制面版本</SectionTitle>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={checking} onClick={checkNow}>
            <RefreshCwIcon className="size-3.5" />
            {checking ? "检查中…" : "检查更新"}
          </Button>
          {version?.newer && (
            <Button size="sm" onClick={actions.upgrade}>
              升级控制面
            </Button>
          )}
        </div>
      </div>

      <Panel className="p-4">
        <Facts
          items={[
            ["当前版本", <span className="font-mono">{version?.version ?? "-"}</span>],
            [
              "最新版本",
              version?.newer ? (
                <span className="inline-flex items-center gap-2 font-mono">
                  {version.newer} <Badge>可升级</Badge>
                </span>
              ) : version?.checked_at && !version.check_error ? (
                "已是最新"
              ) : (
                "-"
              ),
            ],
            ["构建校验", preflight ? (preflight.core_verified ? "已验证" : "未验证") : "-"],
            ["运行模式", preflight?.safe_mode ? "安全模式" : "正常"],
          ]}
        />
        <div className="mt-3 border-t pt-3"><CoreBackupLink /></div>
        {!!preflight?.blockers?.length && (
          <div className="mt-3 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            升级阻塞项：{preflight.blockers.join("；")}
          </div>
        )}
        {!!preflight?.warnings?.length && (
          <div className="mt-3 rounded-md border border-warning/30 bg-warning/10 p-3 text-xs text-warning">
            {preflight.warnings.join("；")}
          </div>
        )}
      </Panel>

      <ErrorNote error={preError} />

      {preflight && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <SectionTitle count={preflight.servers.length}>节点 Agent 状态</SectionTitle>
            {selectedAgents.length > 0 && (
              <Button type="button" size="sm" onClick={upgradeSelectedAgents}>
                升级已选节点 ({selectedAgents.length})
              </Button>
            )}
          </div>

          <DataTable
            fill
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
              { key: "build", header: "Agent 构建", cell: (s) => <span className="font-mono text-meta">{s.agent_build ?? "-"}</span> },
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
                cell: (s) => (
                  <span className="font-mono tabular-nums">{fmtBytes(s.disk_free_bytes)}</span>
                ),
              },
            ]}
          />
        </div>
      )}

      {rollback?.can_rollback && (
        <Panel className="space-y-1 p-4 text-xs">
          <div className="font-medium text-sm">可回退历史版本</div>
          <div className="font-mono text-muted-foreground">
            目标镜像：{rollback.target_image ?? "-"}（构建 {rollback.target_build ?? "-"}）
            {rollback.snapshot_id ? ` · 关联快照 ${rollback.snapshot_id}` : ""}
          </div>
        </Panel>
      )}

      {coreStatus && (
        <Panel className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-medium">控制面运行状态</div>
            <Button type="button" variant="outline" size="xs" onClick={() => void openCoreLogs()}>
              控制面日志
            </Button>
          </div>
          <Facts
            items={[
              [
                "版本 / PID",
                <span className="font-mono">
                  {coreStatus.version}
                  {coreStatus.pid != null ? ` (pid ${coreStatus.pid})` : ""}
                </span>,
              ],
              ["运行时间", `${Math.floor(coreStatus.uptime_secs / 3600)}h ${Math.floor((coreStatus.uptime_secs % 3600) / 60)}m`],
              ["在线节点", `${coreStatus.connections?.online_agents ?? 0} / ${coreStatus.connections?.total_agents ?? 0}`],
              ["数据库体积", fmtBytes((coreStatus.storage?.db_bytes ?? 0) + (coreStatus.storage?.wal_bytes ?? 0))],
            ]}
          />
          {Boolean(coreStatus.loops?.length) && (
            <div className="flex flex-wrap gap-1.5 text-xs">
              {coreStatus.loops!.map((l) => (
                <StatusBadge
                  key={l.name}
                  tone={l.last_error ? "warn" : "ok"}
                  text={`${l.name} (${l.run_count})`}
                />
              ))}
            </div>
          )}
        </Panel>
      )}

      <Dialog open={coreLogsOpen} onOpenChange={setCoreLogsOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>控制面日志</DialogTitle>
          </DialogHeader>
          <ErrorNote error={coreLogsErr} />
          {!coreLogsErr && (
            <LogTextBox text={coreLogs} filename="wharf-core.log" heightClass="h-80" />
          )}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setCoreLogsOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function BackupPanel() {
  const { data: backup, error, refresh } = usePoll<CoreBackupView>("/api/core-backup", 30000);
  const [daily, setDaily] = useState("7");
  const [weekly, setWeekly] = useState("4");
  const [monthly, setMonthly] = useState("6");
  const [savingRet, setSavingRet] = useState(false);
  const [unlocking, setUnlocking] = useState(false);

  useEffect(() => {
    if (!backup?.retention) return;
    setDaily(String(backup.retention.daily ?? 7));
    setWeekly(String(backup.retention.weekly ?? 4));
    setMonthly(String(backup.retention.monthly ?? 6));
  }, [backup?.retention]);

  const saveRetention = async () => {
    setSavingRet(true);
    try {
      await api.put("/api/core-backup/retention", {
        retention: {
          daily: Number(daily) || 7,
          weekly: Number(weekly) || 4,
          monthly: Number(monthly) || 6,
        },
      });
      toast.success("已更新备份保留策略");
      refresh();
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

  return (
    <div className="space-y-6">
      <CoreBackup data={backup} error={error} refresh={refresh} />

      {backup?.to && (
        <Panel className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-medium">备份保留策略与仓库维护</div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={unlocking}
              onClick={unlockRepo}
            >
              <UnlockIcon className="size-3.5" />
              {unlocking ? "解锁中…" : "解除陈旧仓库锁"}
            </Button>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <Field label="按天保留" htmlFor="ret-d">
              <Input
                id="ret-d"
                type="number"
                className="w-24 font-mono"
                value={daily}
                onChange={(e) => setDaily(e.target.value)}
              />
            </Field>
            <Field label="按周保留" htmlFor="ret-w">
              <Input
                id="ret-w"
                type="number"
                className="w-24 font-mono"
                value={weekly}
                onChange={(e) => setWeekly(e.target.value)}
              />
            </Field>
            <Field label="按月保留" htmlFor="ret-m">
              <Input
                id="ret-m"
                type="number"
                className="w-24 font-mono"
                value={monthly}
                onChange={(e) => setMonthly(e.target.value)}
              />
            </Field>
            <Button type="button" size="sm" disabled={savingRet} onClick={saveRetention}>
              {savingRet ? "保存中…" : "保存保留策略"}
            </Button>
          </div>
        </Panel>
      )}
    </div>
  );
}

function SnapshotsPanel() {
  const { data, error, refresh } = usePoll<CoreSnapshotsView>("/api/core/snapshots", 30000);
  const [creating, setCreating] = useState(false);
  const [reason, setReason] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [selectedSnap, setSelectedSnap] = useState<NonNullable<typeof data>["snapshots"][number] | null>(null);

  const createSnap = async () => {
    setCreating(true);
    try {
      await api.post("/api/core/snapshots", { reason: reason.trim() || "手动创建快照" });
      toast.success("已创建数据库快照");
      setCreateOpen(false);
      setReason("");
      refresh();
    } catch (e) {
      toast.error("创建失败", { description: (e as Error).message });
    } finally {
      setCreating(false);
    }
  };

  const removeSnap = async () => {
    if (!removing) return;
    try {
      await api.del(`/api/core/snapshots/${encodeURIComponent(removing)}`);
      toast.success("已删除快照");
      setRemoving(null);
      refresh();
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-muted-foreground">
          {data
            ? `已用 ${fmtBytes(data.dir_bytes)} / 上限 ${data.max_count} 份 (${fmtBytes(data.max_total_bytes)})`
            : "控制面 SQLite 本地快照"}
        </div>
        <Button type="button" size="sm" onClick={() => setCreateOpen(true)}>
          <CameraIcon className="size-3.5" />
          创建快照
        </Button>
      </div>

      <ErrorNote error={error} />

      <DataTable
        fill
        rows={data?.snapshots ?? []}
        rowKey={(s) => s.id}
        onRowClick={(s) => setSelectedSnap(s)}
        empty={<EmptyState title="暂无数据库快照" />}
        cols={[
          { key: "id", header: "快照 ID", cell: (s) => <span className="font-mono font-medium">{s.id}</span> },
          { key: "reason", header: "说明", cell: (s) => s.reason },
          { key: "trigger", header: "触发", cell: (s) => s.trigger },
          {
            key: "size",
            header: "大小",
            right: true,
            cell: (s) => <span className="font-mono tabular-nums">{fmtBytes(s.size_bytes)}</span>,
          },
          {
            key: "created",
            header: "创建时间",
            cell: (s) => <span className="text-meta text-muted-foreground">{ago(s.created_at)}</span>,
          },
        ]}
      />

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
                    setRemoving(id);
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

      {data?.restore_hint && (
        <Panel className="p-3 text-xs text-muted-foreground">{data.restore_hint}</Panel>
      )}

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>创建数据库快照</DialogTitle>
          </DialogHeader>
          <Field label="快照说明" htmlFor="snap-reason">
            <Input
              id="snap-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="变更前备份"
            />
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={creating} onClick={createSnap}>
              {creating ? "创建中…" : "确认创建"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(removing)}
        title={`删除数据库快照 ${removing}？`}
        confirmText="确认删除"
        onCancel={() => setRemoving(null)}
        onConfirm={removeSnap}
      />
    </div>
  );
}

const CORE_MOVE_STEPS = [
  "1. 预检目标节点内存/磁盘与端口 (GET /api/core/move/plan)",
  "2. 冻结控制面写入",
  "3. 导出加密状态包",
  "4. 在目标节点预备镜像与数据",
  "5. 建立控制面搬迁会话",
  "6. 同步最新快照状态",
  "7. 切换域名与节点控制流向目标机 (cutover)",
  "8. 确认新控制面健康上报 (commit)",
  "9. 清理源机旧控制面容器 (finish)",
  "10. 解除冻结并恢复普通变更",
  "11. 异常处理可回退至旧控制面 (rollback)",
];

function CoreMovePanel() {
  const { status } = useStatus();
  const { data: moveStatus, error: statusErr } = usePoll<CoreMoveStatus | null>(
    "/api/core/move/status",
    15000,
  );
  const [target, setTarget] = useState("");
  const [plan, setPlan] = useState<CoreMovePlan | null>(null);
  const [checking, setChecking] = useState(false);

  const candidates = (status?.servers ?? []).map((s) => s.name);

  const runPlan = async () => {
    const to = target || candidates[0] || "";
    if (!to) return;
    setChecking(true);
    try {
      const p = await api.get<CoreMovePlan>(
        `/api/core/move/plan?to=${encodeURIComponent(to)}`,
      );
      setPlan(p);
    } catch (e) {
      toast.error("预检失败", { description: (e as Error).message });
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-4">
      <ErrorNote error={statusErr} />

      <Panel className="space-y-3 p-4 text-sm">
        <div className="font-medium">当前搬迁状态</div>
        {moveStatus ? (
          <Facts
            items={[
              ["搬迁 ID", <span className="font-mono">{moveStatus.move_id}</span>],
              ["源 → 目标", <span className="font-mono">{moveStatus.from} → {moveStatus.to}</span>],
              ["阶段", moveStatus.phase],
              ["传输进度", moveStatus.transfer_progress ?? "-"],
            ]}
          />
        ) : (
          <div className="text-xs text-muted-foreground">当前没有正在进行的控制面搬迁</div>
        )}
      </Panel>

      <Panel className="space-y-3 p-4 text-sm">
        <div className="font-medium">控制面搬迁预检（11 步安全切换流程）</div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-56">
            <AppSelect
              value={target || candidates[0] || ""}
              onValueChange={setTarget}
              options={candidates.map((s) => ({ value: s, label: s }))}
            />
          </div>
          <Button type="button" size="sm" disabled={!candidates.length || checking} onClick={runPlan}>
            {checking ? "预检中…" : "生成搬迁预检方案"}
          </Button>
        </div>

        {plan && (
          <div className="space-y-2 rounded-lg border bg-muted/20 p-3 text-xs">
            <div className="font-mono font-medium">
              {plan.from} → {plan.to} · 镜像 {plan.image} · 地址 {plan.core_url}
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div>容器化：{plan.preflight.containerized ? "是" : "否"}</div>
              <div>Docker Socket：{plan.preflight.docker_sock_ok ? "正常" : "异常"}</div>
              <div>可用磁盘：{fmtBytes(plan.preflight.disk_avail)}</div>
              <div>可用内存：{fmtBytes(plan.preflight.mem_available)}</div>
            </div>
            {!!plan.warnings.length && (
              <div className="text-warning">{plan.warnings.join("；")}</div>
            )}
          </div>
        )}

        <ol className="grid gap-1 pt-2 text-xs text-muted-foreground">
          {CORE_MOVE_STEPS.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        <div className="text-xs text-muted-foreground">
          注：实际冻结切换步骤受后端加密隧道守卫保护，请在运维终端通过 CLI 执行。
        </div>
      </Panel>
    </div>
  );
}

const CONFIG_TITLE: Record<string, string> = {
  "core.timezone": "控制面时区 (core.timezone)",
  service_defaults: "新建服务全局默认值 (service_defaults，含容器默认时区)",
  "core.heartbeat_url": "服务心跳报到基地址 (core.heartbeat_url)",
  "core.deadman_url": "控制面外部反向心跳地址 (core.deadman_url)",
  "core.deadman_interval_mins": "控制面反向心跳间隔（分钟）",
  "oidc.email": "OIDC 默认邮箱",
  "alerts.include_logs": "告警通知附带服务最近日志",
  "alerts.digest_hour": "每日告警汇总时间（小时）",
  "retention.audit_days": "操作审计保留天数",
  "retention.metrics_days": "资源监控指标保留天数",
  "retention.events_days": "集群事件保留天数",
  "retention.secret_keep_days": "密钥轮换后旧值保留天数",
  "egress.api_via": "控制面厂商 API 出口服务器",
  "protection.hosts": "允许 SSH/防火墙纳管节点列表",
  "core_backup.to": "控制面备份目标服务器（只读）",
};

function ConfigPanel() {
  const { data, error, refresh } = usePoll<ConfigItemView[]>("/api/config", 30000);
  const [editing, setEditing] = useState<ConfigItemView | null>(null);
  const [rawVal, setRawVal] = useState("");
  const [busy, setBusy] = useState(false);

  const openEdit = (item: ConfigItemView) => {
    setEditing(item);
    setRawVal(
      typeof item.value === "string"
        ? item.value
        : item.value == null
          ? ""
          : JSON.stringify(item.value, null, 2),
    );
  };

  const save = async () => {
    if (!editing) return;
    setBusy(true);
    try {
      let parsed: unknown = rawVal;
      if (editing.value_type === "bool") {
        parsed = rawVal.trim() === "true" || rawVal.trim() === "1";
      } else if (editing.value_type === "number") {
        parsed = Number(rawVal);
      } else if (editing.value_type === "service_defaults") {
        parsed = JSON.parse(rawVal || "{}");
      } else if (rawVal.trim() === "") {
        parsed = null;
      }
      await api.put(`/api/config/${encodeURIComponent(editing.key)}`, parsed);
      toast.success(`已保存 ${editing.key}`);
      setEditing(null);
      refresh();
    } catch (e) {
      toast.error("保存配置失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const resetKey = async (key: string) => {
    try {
      await api.del(`/api/config/${encodeURIComponent(key)}`);
      toast.success(`已恢复 ${key} 默认值`);
      refresh();
    } catch (e) {
      toast.error("恢复默认失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-4">
      <ErrorNote error={error} />
      <DataTable
        fill
        rows={data ?? []}
        rowKey={(c) => c.key}
        empty={<EmptyState title="暂无系统配置" />}
        cols={[
          {
            key: "key",
            header: "配置项",
            cell: (c) => (
              <div className="min-w-0">
                <div className="font-medium">{CONFIG_TITLE[c.key] ?? c.description}</div>
                <div className="font-mono text-meta text-muted-foreground">{c.key}</div>
              </div>
            ),
          },
          {
            key: "val",
            header: "当前值",
            cell: (c) => (
              <code className="break-all text-xs">
                {c.value == null
                  ? "（未设）"
                  : typeof c.value === "string"
                    ? c.value
                    : JSON.stringify(c.value)}
              </code>
            ),
          },
          {
            key: "src",
            header: "状态",
            bare: true,
            cell: (c) => (
              <StatusBadge
                tone={c.customized ? "warn" : "idle"}
                text={c.readonly ? "只读" : c.customized ? "已自定义" : "默认"}
              />
            ),
          },
          {
            key: "op",
            header: "",
            right: true,
            bare: true,
            cell: (c) =>
              !c.readonly && (
                <div className="inline-flex gap-1">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={`编辑 ${c.key}`}
                    onClick={() => openEdit(c)}
                  >
                    <PencilIcon className="size-3.5" />
                  </Button>
                  {c.customized && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-xs"
                      aria-label={`恢复默认 ${c.key}`}
                      onClick={() => resetKey(c.key)}
                    >
                      <RotateCcwIcon className="size-3.5 text-muted-foreground" />
                    </Button>
                  )}
                </div>
              ),
          },
        ]}
      />

      <Dialog open={Boolean(editing)} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="font-mono text-base">{editing?.key}</DialogTitle>
          </DialogHeader>
          {editing && (
            <div className="space-y-3 text-sm">
              <div className="text-xs text-muted-foreground">
                {CONFIG_TITLE[editing.key] ?? editing.description}
              </div>
              {editing.value_type === "service_defaults" ? (
                <Textarea
                  rows={8}
                  value={rawVal}
                  onChange={(e) => setRawVal(e.target.value)}
                  className="font-mono text-xs"
                />
              ) : (
                <Input
                  value={rawVal}
                  onChange={(e) => setRawVal(e.target.value)}
                  className="font-mono"
                />
              )}
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditing(null)}>
              取消
            </Button>
            <Button type="button" disabled={busy} onClick={save}>
              {busy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function IntegrationPanel() {
  const { data: hooks, error, refresh } = usePoll<EventWebhookView[]>(
    "/api/events/webhooks",
    30000,
  );
  const [editing, setEditing] = useState<{
    name: string;
    url: string;
    kinds: string;
    secret: string;
    enabled: boolean;
    fresh: boolean;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [selectedHook, setSelectedHook] = useState<NonNullable<typeof hooks>[number] | null>(null);
  const [bundleOpen, setBundleOpen] = useState<"export" | "import" | null>(null);
  const [bundlePass, setBundlePass] = useState("");
  const [bundleText, setBundleText] = useState("");
  const [bundleBusy, setBundleBusy] = useState(false);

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
      toast.success(
        `已导入（密钥新增 ${res.secrets?.created?.length ?? 0}，计划 ${res.plan?.plan_id ?? "-"}）`,
      );
      setBundleOpen(null);
      setBundlePass("");
      setBundleText("");
    } catch (e) {
      toast.error("导入配置包失败", { description: (e as Error).message });
    } finally {
      setBundleBusy(false);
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

  const saveHook = async () => {
    if (!editing) return;
    const name = editing.name.trim();
    if (!name || !editing.url.trim()) {
      toast.error("名称与目标地址不能为空");
      return;
    }
    setBusy(true);
    try {
      await api.post("/api/events/webhooks", {
        name,
        url: editing.url.trim(),
        kinds: editing.kinds
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
        secret: editing.secret.trim() || undefined,
        enabled: editing.enabled,
      });
      toast.success("已保存 Webhook");
      setEditing(null);
      refresh();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const removeHook = async (name: string) => {
    try {
      await api.del(`/api/events/webhooks/${encodeURIComponent(name)}`);
      toast.success(`已删除 ${name}`);
      refresh();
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

  return (
    <div className="space-y-6">
      <Panel className="flex flex-wrap items-center justify-between gap-3 p-4">
        <div>
          <div className="text-sm font-medium">集群配置导出与迁移包</div>
          <div className="text-xs text-muted-foreground">
            {hooks ? `已接入 ${hooks.length} 条 Webhook` : "导出配置与加密便携包"}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => { setBundlePass(""); setBundleOpen("export"); }}>
            导出加密包
          </Button>
          <Button type="button" variant="outline" size="sm" onClick={() => { setBundlePass(""); setBundleText(""); setBundleOpen("import"); }}>
            导入加密包
          </Button>
          <Button type="button" variant="outline" size="sm" onClick={downloadWorld}>
            <DownloadIcon className="size-3.5" />
            导出 JSON
          </Button>
        </div>
      </Panel>

      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <SectionTitle>事件 Webhook 订阅</SectionTitle>
          <Button
            type="button"
            size="sm"
            onClick={() =>
              setEditing({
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
        </div>
        <ErrorNote error={error} />
        <DataTable
          fill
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
      </div>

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
              <Input
                type="password"
                value={bundlePass}
                onChange={(e) => setBundlePass(e.target.value)}
              />
            </Field>
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setBundleOpen(null)}>取消</Button>
            <Button
              type="button"
              disabled={bundleBusy || !bundlePass}
              onClick={() => void (bundleOpen === "export" ? exportBundle() : importBundle())}
            >
              {bundleBusy ? "处理中…" : bundleOpen === "export" ? "导出下载" : "开始导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(editing)} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>配置事件 Webhook</DialogTitle>
          </DialogHeader>
          {editing && (
            <div className="space-y-3 text-sm">
              <Field label="名称" htmlFor="wh-name">
                <Input
                  id="wh-name"
                  disabled={!editing.fresh}
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  className="font-mono"
                />
              </Field>
              <Field label="接收地址 (URL)" htmlFor="wh-url">
                <Input
                  id="wh-url"
                  value={editing.url}
                  onChange={(e) => setEditing({ ...editing, url: e.target.value })}
                  placeholder="https://example.com/webhook"
                  className="font-mono"
                />
              </Field>
              <Field label="事件类型过滤（逗号分隔，空表示全部）" htmlFor="wh-kinds">
                <Input
                  id="wh-kinds"
                  value={editing.kinds}
                  onChange={(e) => setEditing({ ...editing, kinds: e.target.value })}
                  placeholder="apply.*,alert.*"
                  className="font-mono"
                />
              </Field>
              <Field label="签名密钥（可选）" htmlFor="wh-sec">
                <Input
                  id="wh-sec"
                  type="password"
                  value={editing.secret}
                  onChange={(e) => setEditing({ ...editing, secret: e.target.value })}
                />
              </Field>
              <label className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={editing.enabled}
                  onCheckedChange={(v) => setEditing({ ...editing, enabled: v === true })}
                />
                启用投递
              </label>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditing(null)}>
              取消
            </Button>
            <Button type="button" disabled={busy} onClick={saveHook}>
              {busy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function SystemPage() {
  const [sp, setSp] = useSearchParams();
  const { data: version } = usePoll<VersionView>("/api/version", 600000);
  const updateCount = version?.newer ? 1 : 0;
  const raw = sp.get("tab") ?? "upgrade";
  const tab: "upgrade" | "config" | "integration" =
    raw === "config" ? "config" : raw === "integration" ? "integration" : "upgrade";
  const rawSub = raw === "backup" || raw === "snapshots" || raw === "move" ? raw : sp.get("sub");
  const sub: "upgrade" | "backup" | "snapshots" | "move" =
    rawSub === "backup" || rawSub === "snapshots" || rawSub === "move" ? rawSub : "upgrade";

  const setTab = (next: "upgrade" | "config" | "integration") => {
    setSp(next === "upgrade" ? {} : { tab: next }, { replace: true });
  };

  return (
    <div className="space-y-5">
      <PageHeader title="系统设置">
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
        <TabsContent value="upgrade" className="mt-0 space-y-4">
          <Segmented
            value={sub}
            onChange={(v) => setSp(v === "upgrade" ? {} : { tab: "upgrade", sub: v }, { replace: true })}
            options={[
              ["upgrade", "版本与升级"],
              ["backup", "控制面备份"],
              ["snapshots", "数据库快照"],
              ["move", "控制面搬迁"],
            ]}
          />
          {sub === "upgrade" && <UpgradePanel />}
          {sub === "backup" && <BackupPanel />}
          {sub === "snapshots" && <SnapshotsPanel />}
          {sub === "move" && <CoreMovePanel />}
        </TabsContent>
        <TabsContent value="config" className="mt-0">
          <ConfigPanel />
        </TabsContent>
        <TabsContent value="integration" className="mt-0">
          <IntegrationPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}
