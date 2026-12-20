import { useEffect, useRef, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

interface Repo {
  service: string;
  target: string;
}
interface Inventory {
  repositories: Repo[];
  legacy: boolean;
  can_check: boolean;
  can_migrate: boolean;
  can_cleanup: boolean;
}

const labels = { check: "校验全部", migrate: "全局迁移备份", "cleanup-legacy": "清理旧格式备份" };
const states = {
  verified: "校验通过", legacy: "旧口令可读", migrated: "已迁移", already_ok: "已是新格式",
  no_repo: "没有仓库", skipped_offline: "服务器离线", failed: "失败",
};
type Action = keyof typeof labels;
type Result = Repo & { status: keyof typeof states; error?: { message: string } };
const repoKey = (r: Repo) => `${r.service}@${r.target}`;

export function BackupMaintenance({ refresh }: { refresh: () => void }) {
  const inventory = usePoll<Inventory>("/api/backups/maintenance", 30000);
  const [action, setAction] = useState<Action>();
  const [confirm, setConfirm] = useState("");
  const [results, setResults] = useState<Result[]>();
  const [ready, setReady] = useState("");
  const [busy, setBusy] = useState(false);
  const ctrl = useRef<AbortController | null>(null);
  useEffect(() => () => ctrl.current?.abort(), []);
  const info = inventory.error ? null : inventory.data;
  const repos = info?.repositories ?? [];
  const scope = repos.map(repoKey).join(",");
  const migrated = !scope || ready === scope;
  const allowed = {
    check: info?.can_check && repos.length > 0,
    migrate: info?.can_migrate && info.legacy && !migrated,
    "cleanup-legacy": info?.can_cleanup && info.legacy && migrated,
  };
  const explain = {
    check: "业务仓库索引和随机 1% 数据包，包含历史备份机",
    migrate: "为当前及历史业务仓库添加服务专属口令，保留旧口令",
    "cleanup-legacy": "旧全局口令将失效。清理前会检查仓库口令并生成数据库快照",
  };

  const execute = async (op: Action) => {
    if (ctrl.current || !allowed[op] || (op === "cleanup-legacy" && confirm !== "backup/legacy")) return;
    const abort = new AbortController();
    ctrl.current = abort;
    setBusy(true);
    setReady("");
    const signal = AbortSignal.any([abort.signal, AbortSignal.timeout(6 * 3600 * 1000)]);
    try {
      if (op === "cleanup-legacy") {
        const result = await api.post<{ removed_keys: number; deleted_secrets: number }>("/api/backups/cleanup-legacy", { confirm }, { signal });
        toast.success(`已移除 ${result.removed_keys} 把旧钥匙、${result.deleted_secrets} 项旧凭据`);
        setAction(undefined);
      } else {
        const path = op === "check" ? "/api/backups/check" : "/api/backups/migrate";
        const { repositories } = await api.post<{ repositories: Result[] }>(path, {}, { signal });
        setResults(repositories);
        if (repositories.every((r) => ["verified", "already_ok", "migrated", "no_repo"].includes(r.status))) {
          setReady(repositories.map(repoKey).join(","));
        }
      }
    } catch (err) {
      toast.error(abort.signal.aborted ? "已取消，已完成的操作仍然生效" : signal.aborted ? "操作超时" : (err as Error).message);
    } finally {
      ctrl.current = null;
      setBusy(false);
      void inventory.refresh();
      refresh();
    }
  };

  return (
    <>
      {inventory.error && (
        <span className="text-meta text-muted-foreground">
          {inventory.error.status === 404 ? "当前控制面不支持全局备份操作" : "维护清单不可用"}
        </span>
      )}
      {(Object.keys(labels) as Action[]).map((op) => (
        <Button key={op} variant="outline" size="sm" disabled={busy || !allowed[op]}
          title={inventory.error ? "维护清单不可用" : op === "cleanup-legacy" && info?.legacy && !migrated
            ? "尚未确认所有仓库可用服务专属口令读取" : explain[op]}
          onClick={() => {
            setResults(undefined);
            setConfirm("");
            setAction(op);
            if (op === "check") void execute(op);
          }}>
          {op === "check" && <ShieldCheck className="size-3.5" />}
          {labels[op]}
        </Button>
      ))}
      <Dialog open={!!action} onOpenChange={(open) => { if (!open && !busy) setAction(undefined); }}>
        {action && (
          <DialogContent showCloseButton={!busy}>
            <DialogHeader>
              <DialogTitle>{labels[action]}</DialogTitle>
              <DialogDescription>{explain[action]}</DialogDescription>
            </DialogHeader>
            <div className="text-body">
              {(results ?? repos).length} 个备份仓库
              {busy && " · 执行中…"}
              {results && ` · ${results.filter((r) => r.status === "failed" || r.status === "skipped_offline").length} 个失败或离线`}
            </div>
            <div className="max-h-64 divide-y overflow-auto rounded-lg border text-meta">
              {(results ?? repos).map((repo, i) => {
                const result = results?.[i];
                return (
                  <div className="px-3 py-2" key={repoKey(repo)}>
                    <div className="flex justify-between gap-3">
                      <span className="break-all font-mono">{repo.service} → {repo.target}</span>
                      {result && <span className={result.error ? "shrink-0 text-destructive" : "shrink-0"}>{states[result.status]}</span>}
                    </div>
                    {result?.error && <div className="break-all text-destructive">{result.error.message}</div>}
                  </div>
                );
              })}
            </div>
            {action === "cleanup-legacy" && (
              <label className="grid gap-2 text-body">
                确认值 backup/legacy
                <Input aria-label="确认值" autoComplete="off" value={confirm} disabled={busy} onChange={(e) => setConfirm(e.target.value)} />
              </label>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => busy ? ctrl.current?.abort() : setAction(undefined)}>
                {busy ? "取消执行" : results ? "关闭" : "取消"}
              </Button>
              {!busy && !results && <Button variant={action === "cleanup-legacy" ? "destructive" : "default"}
                disabled={!allowed[action] || (action === "cleanup-legacy" && confirm !== "backup/legacy")}
                onClick={() => void execute(action)}>
                {action === "check" ? "重新校验" : "确认执行"}
              </Button>}
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>
    </>
  );
}
