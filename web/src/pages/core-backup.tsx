import { Panel } from "@/components/kit";
import { Link } from "react-router-dom";
import { ArchiveIcon, ChevronRightIcon, DownloadIcon, PlayIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ago, CodeBlock, ErrorNote, Notice, SectionTitle, StatusBadge, type Tone } from "@/components/common";
import { Field, Picker, serverOptions } from "@/components/fields";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useStatus } from "@/status";
import type { CoreBackupView } from "@/types";

function currentBackup(data: CoreBackupView): { label: string; tone: Tone } {
  if (!data.to) return { label: "未开启", tone: "idle" };
  if (data.repo_empty) return { label: "无快照", tone: "bad" };
  const last = data.records.find((r) => r.target === data.to);
  if (!last) return { label: "暂无记录", tone: "idle" };
  return { label: `${last.ok ? "成功" : "失败"} · ${ago(last.created_at)}`, tone: last.ok ? "ok" : "bad" };
}

function RecentBackups({ data }: { data: CoreBackupView }) {
  const success = data.records.find((r) => r.ok);
  const failure = data.records.find((r) => !r.ok);
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-meta text-muted-foreground">
      {[success, failure].map((r) => r && (
        <span className="wrap-anywhere" key={r.id}>
          最近{r.ok ? "成功" : "失败"} {new Date(r.created_at).toLocaleString("zh-CN", { dateStyle: "short", timeStyle: "short" })}
          {" · "}{r.server} → {r.target}
        </span>
      ))}
    </div>
  );
}

export function CoreBackupLink({ compact = false }: { compact?: boolean }) {
  const { data, error } = usePoll<CoreBackupView>("/api/core-backup", 30000);
  const state = data && !error ? currentBackup(data) : null;
  return (
    <Link to="/system?tab=backup" className="group flex min-w-0 items-center gap-2 text-body">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium group-hover:underline">控制面备份</span>
          {!compact && data?.to && <span className="font-mono text-meta wrap-anywhere">{data.to}</span>}
          <StatusBadge tone={state?.tone ?? "idle"}>{state?.label ?? (error ? "无法读取" : "读取中…")}</StatusBadge>
        </div>
        {!compact && data && !error && <RecentBackups data={data} />}
      </div>
      <ChevronRightIcon className="ml-auto size-4 shrink-0 text-muted-foreground" />
    </Link>
  );
}

/** 控制面自身备份（design 2.11）：登录密码是恢复口令。 */
export function CoreBackup({ data, error, refresh }: {
  data: CoreBackupView | null;
  error: unknown;
  refresh: () => void;
}) {
  const actions = useActions();
  const [asking, setAsking] = useState<"enable" | "key" | null>(null);
  const state = data && currentBackup(data);

  const runNow = async () => {
    try {
      const { run_id } = await api.post<{ run_id: string }>("/api/core-backup/run", {});
      actions.watch(run_id, "备份控制面");
    } catch (e) {
      toast.error("开始备份失败", { description: (e as Error).message });
    }
  };

  return (
    <>
      <SectionTitle>控制面备份</SectionTitle>
      <ErrorNote error={error} />
      {data && (
        <Panel className="flex flex-col gap-3 p-4">
          <div className="flex flex-wrap items-center gap-3">
            <span className="grid size-9 place-items-center rounded-lg border bg-muted text-muted-foreground">
              <ArchiveIcon className="size-4" />
            </span>
            <div className="min-w-0">
              <div className="font-semibold">{data.to ? `每天备份到 ${data.to}` : "没有开启"}</div>
            </div>
            {state && <StatusBadge tone={state.tone}>{state.label}</StatusBadge>}
            <div className="ml-auto flex flex-wrap gap-1">
              {data.to && (
                <Button variant="ghost" size="sm" onClick={runNow}>
                  <PlayIcon />
                  立即备份
                </Button>
              )}
              {data.to && (
                <Button variant="ghost" size="sm" onClick={() => setAsking("key")}>
                  <DownloadIcon />
                  恢复密钥
                </Button>
              )}
              <Button variant={data.to ? "ghost" : "default"} size="sm" onClick={() => setAsking("enable")}>
                {data.to ? "设置" : "开启"}
              </Button>
            </div>
          </div>
          <RecentBackups data={data} />
          {data.records.length > 0 && (
            <details className="text-sm">
              <summary className="cursor-pointer text-muted-foreground">最近 {data.records.length} 条备份记录</summary>
              <ul className="mt-2 divide-y">
                {data.records.map((record) => (
                  <li className="flex flex-wrap items-center gap-2 py-2" key={record.id}>
                    <StatusBadge tone={record.ok ? "ok" : "bad"}>{record.ok ? "成功" : "失败"}</StatusBadge>
                    <span className="text-meta tabular-nums">{new Date(record.created_at).toLocaleString("zh-CN")}</span>
                    <span className="font-mono text-meta wrap-anywhere">{record.server} → {record.target}</span>
                    {record.run_id && (
                      <Button variant="ghost" size="xs" className="ml-auto" onClick={() => actions.view(record.run_id, "控制面备份")}>运行详情</Button>
                    )}
                  </li>
                ))}
              </ul>
            </details>
          )}
          {data.to && <p className="text-sm text-muted-foreground">保留 {data.retention?.daily ?? 7} 日 / {data.retention?.weekly ?? 4} 周 / {data.retention?.monthly ?? 6} 月</p>}
          {data.to && !data.user_key_current && <Notice kind="warn">登录密码恢复口令未同步，请点设置重新输入</Notice>}
          {data.restore_command && (
            <details className="text-sm">
              <summary className="cursor-pointer text-muted-foreground">恢复命令</summary>
              <CodeBlock className="mt-2 break-all whitespace-pre-wrap">{data.restore_command}</CodeBlock>
            </details>
          )}
        </Panel>
      )}
      {asking === "enable" && (
        <Enable
          current={data?.to}
          onClose={() => setAsking(null)}
          onStarted={(runId) => {
            setAsking(null);
            actions.watch(runId, "备份控制面");
            refresh();
          }}
        />
      )}
      {asking === "key" && <RecoveryKey onClose={() => setAsking(null)} />}
    </>
  );
}

function Enable({ current, onClose, onStarted }: { current?: string; onClose: () => void; onStarted: (runId: string) => void }) {
  const { status } = useStatus();
  const options = serverOptions(status?.servers ?? []);
  const [to, setTo] = useState(current ?? "");
  const [password, setPassword] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const { run_id } = await api.post<{ run_id: string }>("/api/core-backup", { to, password });
      setPassword("");
      onStarted(run_id);
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>控制面备份</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <Field label="备份到" help="不能是控制面所在的机器">
            <Picker value={to} options={options} onChange={setTo} placeholder="选择服务器" />
          </Field>
          <Field label="登录密码" htmlFor="cb-password" help="作为恢复口令">
            <Input id="cb-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <ErrorNote error={error} />
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button disabled={!to || !password || saving} onClick={save}>
            {saving ? "开始中…" : "保存并备份"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** 后备：登录密码忘了也能恢复。文件直接下载，不在页面上显示。 */
function RecoveryKey({ onClose }: { onClose: () => void }) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      const key = await api.post<{ filename: string; text: string }>("/api/core-backup/recovery-key", { password });
      setPassword("");
      const url = URL.createObjectURL(new Blob([key.text], { type: "text/plain" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = key.filename;
      a.click();
      URL.revokeObjectURL(url);
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>下载恢复密钥</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <Notice kind="warn">能打开控制面备份，别放在被备份的机器上</Notice>
          <Field label="登录密码" htmlFor="rk-password">
            <Input id="rk-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <ErrorNote error={error} />
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button disabled={!password || busy} onClick={download}>
            <DownloadIcon />
            下载
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
