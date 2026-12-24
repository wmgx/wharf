import { BellIcon, KeyRoundIcon, PencilIcon, PlusIcon, SendIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { SectionTitle, StatusBadge } from "@/components/common";
import { Field, Picker } from "@/components/fields";
import { ConfirmDialog, Panel } from "@/components/kit";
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
import { Switch } from "@/components/ui/switch";
import type { NotifyChannelView, NotifyTargetView } from "@/types";
import { SetSecret } from "../settings/secrets";

interface NotifyKeyRow {
  name: string;
  secret: string;
  created_at: number;
  last_used_at?: number | null;
}

const TARGET_KINDS = [
  { value: "feishu", label: "飞书群机器人" },
  { value: "webhook", label: "通用 Webhook" },
  { value: "bark", label: "Bark" },
  { value: "telegram", label: "Telegram" },
  { value: "dingtalk", label: "钉钉群机器人" },
];

const kindLabel = (kind: string) =>
  kind === "builtin"
    ? "内置全局"
    : TARGET_KINDS.find((k) => k.value === kind)?.label ?? kind;

export function Notify() {
  const { data: channels, refresh } = usePoll<NotifyChannelView[]>(
    "/api/notify/channels",
    30000,
  );
  const { data: targets, refresh: refreshTargets } = usePoll<NotifyTargetView[]>(
    "/api/notify/targets",
    30000,
  );
  const { data: keys, refresh: refreshKeys } = usePoll<NotifyKeyRow[]>(
    "/api/notify/keys",
    30000,
  );
  const [editing, setEditing] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [newKeyOpen, setNewKeyOpen] = useState(false);
  const [keyName, setKeyName] = useState("");
  const [creatingKey, setCreatingKey] = useState(false);
  const [issuedUrl, setIssuedUrl] = useState<string | null>(null);

  // 命名通知对象编辑状态
  const [targetDialog, setTargetDialog] = useState<{ mode: "add" } | { mode: "edit"; item: NotifyTargetView } | null>(null);
  const [tId, setTId] = useState("");
  const [tName, setTName] = useState("");
  const [tKind, setTKind] = useState("feishu");
  const [tEnabled, setTEnabled] = useState(true);
  const [tUrl, setTUrl] = useState("");
  const [tSecret, setTSecret] = useState("");
  const [tClearSecret, setTClearSecret] = useState(false);
  const [tBotToken, setTBotToken] = useState("");
  const [tChatId, setTChatId] = useState("");
  const [tBusy, setTBusy] = useState(false);
  const [testingTarget, setTestingTarget] = useState<string | null>(null);
  const [deletingTarget, setDeletingTarget] = useState<NotifyTargetView | null>(null);
  const [deleteTargetBusy, setDeleteTargetBusy] = useState(false);

  const openAddTarget = () => {
    setTId("");
    setTName("");
    setTKind("feishu");
    setTEnabled(true);
    setTUrl("");
    setTSecret("");
    setTClearSecret(false);
    setTBotToken("");
    setTChatId("");
    setTargetDialog({ mode: "add" });
  };

  const openEditTarget = (item: NotifyTargetView) => {
    setTId(item.id);
    setTName(item.name);
    setTKind(item.kind);
    setTEnabled(item.enabled);
    setTUrl("");
    setTSecret("");
    setTClearSecret(false);
    setTBotToken("");
    setTChatId("");
    setTargetDialog({ mode: "edit", item });
  };

  const saveTarget = async () => {
    if (!targetDialog) return;
    setTBusy(true);
    try {
      if (targetDialog.mode === "add") {
        await api.post("/api/notify/targets", {
          id: tId.trim(),
          name: tName.trim(),
          kind: tKind,
          enabled: tEnabled,
          url: tKind !== "telegram" ? tUrl.trim() || undefined : undefined,
          secret:
            tKind === "feishu" || tKind === "webhook" || tKind === "dingtalk"
              ? tSecret.trim() || undefined
              : undefined,
          bot_token: tKind === "telegram" ? tBotToken.trim() || undefined : undefined,
          chat_id: tKind === "telegram" ? tChatId.trim() || undefined : undefined,
        });
        toast.success("已新增通知对象");
      } else {
        await api.put(`/api/notify/targets/${encodeURIComponent(targetDialog.item.id)}`, {
          name: tName.trim() || undefined,
          enabled: tEnabled,
          url: tKind !== "telegram" && tUrl.trim() ? tUrl.trim() : undefined,
          secret:
            (tKind === "feishu" || tKind === "webhook" || tKind === "dingtalk") && tSecret.trim()
              ? tSecret.trim()
              : undefined,
          clear_secret: tClearSecret,
          bot_token: tKind === "telegram" && tBotToken.trim() ? tBotToken.trim() : undefined,
          chat_id: tKind === "telegram" && tChatId.trim() ? tChatId.trim() : undefined,
        });
        toast.success("已更新通知对象");
      }
      setTargetDialog(null);
      refreshTargets();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setTBusy(false);
    }
  };

  const toggleTargetEnabled = async (item: NotifyTargetView, enabled: boolean) => {
    try {
      await api.put(`/api/notify/targets/${encodeURIComponent(item.id)}`, { enabled });
      refreshTargets();
    } catch (e) {
      toast.error("操作失败", { description: (e as Error).message });
    }
  };

  const testTarget = async (id: string) => {
    setTestingTarget(id);
    try {
      await api.post(`/api/notify/targets/${encodeURIComponent(id)}/test`, {});
      toast.success("已发送测试消息");
    } catch (e) {
      toast.error("发送失败", { description: (e as Error).message });
    } finally {
      setTestingTarget(null);
    }
  };

  const confirmDeleteTarget = async () => {
    if (!deletingTarget) return;
    setDeleteTargetBusy(true);
    try {
      await api.del(`/api/notify/targets/${encodeURIComponent(deletingTarget.id)}`);
      toast.success(`已删除 ${deletingTarget.name}`);
      setDeletingTarget(null);
      refreshTargets();
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    } finally {
      setDeleteTargetBusy(false);
    }
  };

  const anyConfigured = (channels ?? []).some((c) => c.configured);

  const test = async () => {
    setSending(true);
    try {
      await api.post("/api/notify/test", {});
      toast.success("已发送测试消息");
    } catch (e) {
      toast.error("发送失败", { description: (e as Error).message });
    } finally {
      setSending(false);
    }
  };

  const createKey = async () => {
    const trimmed = keyName.trim();
    if (!trimmed) return;
    setCreatingKey(true);
    try {
      const res = await api.post<{ url?: string }>(
        `/api/notify/keys/${encodeURIComponent(trimmed)}`,
        {},
      );
      toast.success("已生成通知凭证");
      setKeyName("");
      setNewKeyOpen(false);
      if (res?.url) setIssuedUrl(res.url);
      refreshKeys();
    } catch (e) {
      toast.error("生成失败", { description: (e as Error).message });
    } finally {
      setCreatingKey(false);
    }
  };

  const revokeKey = async (name: string) => {
    try {
      await api.del(`/api/notify/keys/${encodeURIComponent(name)}`);
      toast.success(`已撤销 ${name}`);
      refreshKeys();
    } catch (e) {
      toast.error("撤销失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-end gap-2">
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={!anyConfigured || sending}
          onClick={test}
        >
          <SendIcon className="size-3.5" />
          向已配置渠道发测试消息
        </Button>
      </div>

      {channels && (
        <div className="grid gap-3 md:grid-cols-2">
          {channels.map((ch) => (
            <Panel key={ch.id} className="flex flex-col gap-3 p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="grid size-8 shrink-0 place-items-center rounded-lg border bg-muted text-muted-foreground">
                    <BellIcon className="size-4" />
                  </span>
                  <div className="min-w-0">
                    <div className="font-semibold truncate">{ch.name}</div>
                    <div className="text-xs text-muted-foreground">
                      {ch.configured
                        ? ch.signed
                          ? "已配置 · 含签名校验"
                          : "已配置"
                        : ch.missing_secrets.length
                          ? `缺少：${ch.missing_secrets.join("、")}`
                          : "未配置"}
                    </div>
                  </div>
                </div>
                <StatusBadge tone={ch.configured ? "ok" : "idle"}>
                  {ch.configured ? "已配置" : "未配置"}
                </StatusBadge>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {ch.secrets.map((sec) => {
                  const missing = ch.missing_secrets.includes(sec);
                  return (
                    <Button
                      key={sec}
                      type="button"
                      variant={missing ? "outline" : "ghost"}
                      size="xs"
                      className="font-mono"
                      onClick={() => setEditing(sec)}
                    >
                      {sec}
                    </Button>
                  );
                })}
              </div>
            </Panel>
          ))}
        </div>
      )}

      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <SectionTitle>命名通知对象（告警规则分流）</SectionTitle>
          <Button type="button" variant="outline" size="sm" onClick={openAddTarget}>
            <PlusIcon className="size-3.5" />
            新增通知对象
          </Button>
        </div>

        {targets?.length ? (
          <Panel className="divide-y">
            {targets.map((t) => (
              <div key={t.id} className="flex flex-wrap items-center gap-3 px-4 py-3 text-sm">
                <BellIcon className="size-4 text-muted-foreground shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{t.name}</span>
                    <span className="font-mono text-xs text-muted-foreground">{t.id}</span>
                    <StatusBadge tone={!t.enabled || !t.configured ? "idle" : "ok"}>
                      {!t.enabled ? "已停用" : t.configured ? (t.signed ? "已启用 · 签名" : "已启用") : "未配置"}
                    </StatusBadge>
                  </div>
                  <div className="text-xs text-muted-foreground break-all">
                    {kindLabel(t.kind)}
                    {t.summary ? ` · ${t.summary}` : ""}
                    {t.bound_rules?.length ? ` · 绑定 ${t.bound_rules.length} 条规则` : ""}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  {!t.builtin && (
                    <Switch
                      checked={t.enabled}
                      aria-label={`启停 ${t.name}`}
                      onCheckedChange={(v) => void toggleTargetEnabled(t, v)}
                    />
                  )}
                  <Button
                    type="button"
                    variant="outline"
                    size="xs"
                    disabled={!t.configured || testingTarget === t.id}
                    onClick={() => void testTarget(t.id)}
                  >
                    <SendIcon className="size-3" />
                    测试
                  </Button>
                  {!t.builtin && (
                    <>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        aria-label={`编辑 ${t.name}`}
                        onClick={() => openEditTarget(t)}
                      >
                        <PencilIcon className="size-3.5 text-muted-foreground" />
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        aria-label={`删除 ${t.name}`}
                        onClick={() => setDeletingTarget(t)}
                      >
                        <Trash2Icon className="size-3.5 text-muted-foreground" />
                      </Button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </Panel>
        ) : null}
      </div>

      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <SectionTitle>外部通知凭证（Webhook 推送入口）</SectionTitle>
          <Button type="button" variant="outline" size="sm" onClick={() => setNewKeyOpen(true)}>
            <PlusIcon className="size-3.5" />
            生成凭证
          </Button>
        </div>

        {issuedUrl && (
          <Panel className="space-y-1.5 border-primary/40 bg-primary/5 p-3 text-xs">
            <div className="font-medium text-foreground">新生成通知地址（仅展示一次，同时已存入对应密钥）：</div>
            <div className="font-mono break-all text-foreground">{issuedUrl}</div>
          </Panel>
        )}

        {keys?.length ? (
          <Panel className="divide-y">
            {keys.map((k) => (
              <div key={k.name} className="flex flex-wrap items-center gap-3 px-4 py-3 text-sm">
                <KeyRoundIcon className="size-4 text-muted-foreground shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="font-mono font-medium">{k.name}</div>
                  <div className="text-xs text-muted-foreground font-mono">
                    密钥名 {k.secret} · 创建于 {new Date(k.created_at).toLocaleString("zh-CN")}
                    {k.last_used_at
                      ? ` · 最近使用 ${new Date(k.last_used_at).toLocaleString("zh-CN")}`
                      : ""}
                  </div>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`撤销 ${k.name}`}
                  onClick={() => revokeKey(k.name)}
                >
                  <Trash2Icon className="size-3.5 text-muted-foreground" />
                </Button>
              </div>
            ))}
          </Panel>
        ) : (
          <Panel className="p-4 text-xs text-muted-foreground">暂无外部通知凭证</Panel>
        )}
      </div>

      {editing && (
        <SetSecret
          initial={editing}
          fresh={false}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            refresh();
            refreshTargets();
          }}
        />
      )}

      <Dialog open={Boolean(targetDialog)} onOpenChange={(o) => !o && setTargetDialog(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              {targetDialog?.mode === "edit" ? `编辑通知对象 ${targetDialog.item.id}` : "新增通知对象"}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            {targetDialog?.mode === "add" && (
              <>
                <Field label="对象 ID" htmlFor="nt-id">
                  <Input
                    id="nt-id"
                    value={tId}
                    onChange={(e) => setTId(e.target.value)}
                    placeholder="ops-feishu"
                    className="font-mono"
                  />
                </Field>
                <Field label="渠道类型">
                  <Picker value={tKind} onChange={setTKind} options={TARGET_KINDS} />
                </Field>
              </>
            )}
            <Field label="名称" htmlFor="nt-name">
              <Input
                id="nt-name"
                value={tName}
                onChange={(e) => setTName(e.target.value)}
                placeholder="运维告警群"
              />
            </Field>
            {tKind === "telegram" ? (
              <>
                <Field label={targetDialog?.mode === "edit" ? "Bot Token（留空不变）" : "Bot Token"} htmlFor="nt-token">
                  <Input
                    id="nt-token"
                    type="password"
                    value={tBotToken}
                    onChange={(e) => setTBotToken(e.target.value)}
                    className="font-mono"
                  />
                </Field>
                <Field label={targetDialog?.mode === "edit" ? "Chat ID（留空不变）" : "Chat ID"} htmlFor="nt-chat">
                  <Input
                    id="nt-chat"
                    value={tChatId}
                    onChange={(e) => setTChatId(e.target.value)}
                    className="font-mono"
                  />
                </Field>
              </>
            ) : (
              <>
                <Field label={targetDialog?.mode === "edit" ? "通知地址（留空不变）" : "通知地址"} htmlFor="nt-url">
                  <Input
                    id="nt-url"
                    type="password"
                    value={tUrl}
                    onChange={(e) => setTUrl(e.target.value)}
                    placeholder="https://..."
                    className="font-mono"
                  />
                </Field>
                {(tKind === "feishu" || tKind === "webhook" || tKind === "dingtalk") && (
                  <>
                    <Field label={targetDialog?.mode === "edit" ? "签名密钥（可选，留空不变）" : "签名密钥（可选）"} htmlFor="nt-secret">
                      <Input
                        id="nt-secret"
                        type="password"
                        value={tSecret}
                        disabled={tClearSecret}
                        onChange={(e) => setTSecret(e.target.value)}
                        className="font-mono"
                      />
                    </Field>
                    {targetDialog?.mode === "edit" && targetDialog.item.signed && (
                      <label className="flex items-center gap-2 text-xs">
                        <Checkbox checked={tClearSecret} onCheckedChange={(v) => setTClearSecret(v === true)} />
                        清除现有签名密钥
                      </label>
                    )}
                  </>
                )}
              </>
            )}
            <label className="flex items-center gap-2 text-xs">
              <Checkbox checked={tEnabled} onCheckedChange={(v) => setTEnabled(v === true)} />
              启用该通知对象
            </label>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setTargetDialog(null)}>
              取消
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={tBusy || (targetDialog?.mode === "add" && !tId.trim())}
              onClick={() => void saveTarget()}
            >
              {tBusy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(deletingTarget)}
        title={`删除通知对象 ${deletingTarget?.name ?? ""}？`}
        confirmText="确认删除"
        busy={deleteTargetBusy}
        onCancel={() => setDeletingTarget(null)}
        onConfirm={() => void confirmDeleteTarget()}
      >
        删除后关联的加密凭据将一并清除。
      </ConfirmDialog>

      <Dialog open={newKeyOpen} onOpenChange={setNewKeyOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>生成通知凭证</DialogTitle>
          </DialogHeader>
          <div className="space-y-2 text-sm">
            <label htmlFor="notify-key-name" className="text-xs text-muted-foreground">
              凭证名称
            </label>
            <Input
              id="notify-key-name"
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="如 backup-script"
              className="font-mono"
            />
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setNewKeyOpen(false)}>
              取消
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={!keyName.trim() || creatingKey}
              onClick={createKey}
            >
              {creatingKey ? "生成中…" : "生成"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
