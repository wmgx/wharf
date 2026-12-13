import { BellIcon, KeyRoundIcon, PlusIcon, SendIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { SectionTitle, StatusBadge } from "@/components/common";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import type { NotifyChannelView } from "@/types";
import { SetSecret } from "../settings/secrets";

interface NotifyKeyRow {
  name: string;
  secret: string;
  created_at: number;
  last_used_at?: number | null;
}

export function Notify() {
  const { data: channels, refresh } = usePoll<NotifyChannelView[]>(
    "/api/notify/channels",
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
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SectionTitle>通知渠道</SectionTitle>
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
          }}
        />
      )}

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
