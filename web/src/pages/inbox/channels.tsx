import { Panel } from "@/components/kit";
import { BellIcon, SendIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { SectionTitle, StatusBadge } from "@/components/common";
import { Button } from "@/components/ui/button";
import type { NotifyChannelView, NotifyTestResult } from "@/types";
import { SetSecret } from "../settings/secrets";

const SECRET_LABELS: Record<string, string> = {
  NOTIFY_FEISHU_WEBHOOK: "Webhook 地址",
  NOTIFY_FEISHU_SECRET: "签名密钥",
  NOTIFY_WEBHOOK_URL: "Webhook 地址",
  NOTIFY_WEBHOOK_SECRET: "签名密钥",
  NOTIFY_BARK_URL: "推送地址",
  NOTIFY_TELEGRAM_BOT_TOKEN: "Bot Token",
  NOTIFY_TELEGRAM_CHAT_ID: "Chat ID",
  NOTIFY_DINGTALK_WEBHOOK: "Webhook 地址",
  NOTIFY_DINGTALK_SECRET: "签名密钥",
};

function channelSubtext(ch: NotifyChannelView) {
  if (ch.id === "feishu" || ch.id === "webhook" || ch.id === "dingtalk") {
    return ch.signed ? "已开签名校验" : "未设签名密钥";
  }
  if (ch.id === "telegram") {
    if (ch.configured) return "Bot Token 与 Chat ID 已配置";
    return ch.missing_secrets.length === 1 ? "还缺少一项必填密钥" : "未配置 Bot Token 与 Chat ID";
  }
  return ch.configured ? "已配置推送地址" : "未配置推送地址";
}

/** 通知渠道：飞书、通用 Webhook、Bark、Telegram、钉钉，全部以密钥存储。 */
export function Notify() {
  const { data, refresh } = usePoll<NotifyChannelView[]>("/api/notify/channels", 30000);
  const [editing, setEditing] = useState<string | null>(null);
  const [sending, setSending] = useState<string | null>(null);

  const testChannel = async (ch: NotifyChannelView) => {
    setSending(ch.id);
    try {
      const res = await api.post<NotifyTestResult>("/api/notify/test", { channel: ch.id });
      const item = res.channels?.[0];
      if (res.ok && item?.ok !== false) {
        toast.success(`${ch.name} 测试消息已发送`);
      } else {
        toast.error(`${ch.name} 发送失败`, { description: item?.error ?? "发送失败" });
      }
    } catch (e) {
      toast.error(`${ch.name} 发送失败`, { description: (e as Error).message });
    } finally {
      setSending(null);
    }
  };

  return (
    <>
      <SectionTitle count={data?.filter((c) => c.configured).length}>通知渠道</SectionTitle>
      {data && (
        <div className="grid gap-3">
          {data.map((ch) => (
            <Panel key={ch.id} className="flex flex-wrap items-center gap-3 p-4">
              <span className="grid size-9 place-items-center rounded-lg border bg-muted text-muted-foreground">
                <BellIcon className="size-4" />
              </span>
              <div className="min-w-0">
                <div className="font-semibold">{ch.name}</div>
                <div className="text-xs text-muted-foreground">{channelSubtext(ch)}</div>
              </div>
              <StatusBadge tone={ch.configured ? "ok" : "idle"}>
                {ch.configured ? "已配置" : "未配置"}
              </StatusBadge>
              <div className="ml-auto flex flex-wrap gap-1">
                {ch.secrets.map((secret) => (
                  <Button
                    key={secret}
                    variant="ghost"
                    size="sm"
                    onClick={() => setEditing(secret)}
                  >
                    {SECRET_LABELS[secret] ?? secret}
                  </Button>
                ))}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={!ch.configured || sending === ch.id}
                  onClick={() => testChannel(ch)}
                >
                  <SendIcon />
                  发测试消息
                </Button>
              </div>
            </Panel>
          ))}
        </div>
      )}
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
    </>
  );
}
