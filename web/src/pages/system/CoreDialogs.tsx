import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, ago } from "@/components/common";
import { Field } from "@/components/fields";
import { Facts } from "@/components/kit";
import { LogTextBox } from "@/components/LogTextBox";
import { type VersionView } from "@/components/upgrade";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { CoreMovePlan, CoreRollbackPreview, CoreSnapshotsView, DbSnapshotInfo } from "@/types";
import { fmtBytes } from "./format";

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

export const CoreLogsDialog = ({
  coreLogsOpen,
  setCoreLogsOpen,
  coreLogsErr,
  coreLogs,
}: {
  coreLogsOpen: boolean;
  setCoreLogsOpen: (open: boolean) => void;
  coreLogsErr: unknown;
  coreLogs: string;
}) => (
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
);

export const SnapshotSheet = ({
  selectedSnap,
  setSelectedSnap,
  setRemovingSnap,
}: {
  selectedSnap: DbSnapshotInfo | null;
  setSelectedSnap: (snap: DbSnapshotInfo | null) => void;
  setRemovingSnap: (id: string) => void;
}) => (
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
);

export const CreateSnapshotDialog = ({
  createSnapOpen,
  setCreateSnapOpen,
  snapReason,
  setSnapReason,
  creatingSnap,
  createSnap,
}: {
  createSnapOpen: boolean;
  setCreateSnapOpen: (open: boolean) => void;
  snapReason: string;
  setSnapReason: (reason: string) => void;
  creatingSnap: boolean;
  createSnap: () => Promise<void>;
}) => (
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
);

export const RollbackDialog = ({
  rbOpen,
  setRbOpen,
  rbBusy,
  rbPreview,
  version,
  rbTag,
  setRbTag,
  rbRestoreDb,
  setRbRestoreDb,
  rbSnapshot,
  setRbSnapshot,
  rollback,
  snapshots,
  rbErr,
  rbLoading,
  confirmRollback,
}: {
  rbOpen: boolean;
  setRbOpen: (open: boolean) => void;
  rbBusy: boolean;
  rbPreview: CoreRollbackPreview | null;
  version: VersionView | null;
  rbTag: string;
  setRbTag: (tag: string) => void;
  rbRestoreDb: boolean;
  setRbRestoreDb: (restore: boolean) => void;
  rbSnapshot: string;
  setRbSnapshot: (id: string) => void;
  rollback: CoreRollbackPreview | null;
  snapshots: CoreSnapshotsView | null;
  rbErr: unknown;
  rbLoading: boolean;
  confirmRollback: () => Promise<void>;
}) => (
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
);

export const ExportBundleDialog = ({
  exportOpen,
  setExportOpen,
  exportPass,
  setExportPass,
  exportBusy,
  downloadDisasterBundle,
}: {
  exportOpen: boolean;
  setExportOpen: (open: boolean) => void;
  exportPass: string;
  setExportPass: (pass: string) => void;
  exportBusy: boolean;
  downloadDisasterBundle: () => Promise<void>;
}) => (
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
);

export const MoveDialog = ({
  moveOpen,
  setMoveOpen,
  moveTarget,
  moveCandidates,
  setMoveTarget,
  moveChecking,
  runMovePlan,
  movePlan,
}: {
  moveOpen: boolean;
  setMoveOpen: (open: boolean) => void;
  moveTarget: string;
  moveCandidates: string[];
  setMoveTarget: (target: string) => void;
  moveChecking: boolean;
  runMovePlan: () => Promise<void>;
  movePlan: CoreMovePlan | null;
}) => (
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
);
