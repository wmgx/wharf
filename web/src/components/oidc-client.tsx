import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ErrorNote } from "@/components/common";
import { Button } from "@/components/ui/button";
import type { OidcSecretView, OidcView } from "@/types";

export function OidcClient({ hostname }: { hostname: string }) {
  const { data, refresh } = usePoll<OidcView>("/api/oidc", 30000);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState<"rotate" | "revoke" | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const client = data?.clients.find((c) => c.client_id === hostname);

  const copy = async () => {
    setFailure(null);
    try {
      const s = await api.get<OidcSecretView>(
        `/api/oidc/clients/${encodeURIComponent(hostname)}/secret`,
      );
      await navigator.clipboard.writeText(s.client_secret);
      setCopied(true);
      toast.success("已复制 OIDC 客户端密钥");
    } catch (e) {
      setFailure(e);
    }
  };

  const rotate = async () => {
    setBusy("rotate");
    setFailure(null);
    try {
      await api.post(`/api/oidc/clients/${encodeURIComponent(hostname)}/rotate`, {});
      toast.success("已轮换 OIDC 客户端密钥（旧密钥进入 24 小时过渡期）");
      setCopied(false);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(null);
    }
  };

  const revoke = async () => {
    setBusy("revoke");
    setFailure(null);
    try {
      await api.post(`/api/oidc/clients/${encodeURIComponent(hostname)}/revoke`, {});
      toast.success("已作废 OIDC 旧密钥与现有会话");
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(null);
    }
  };

  if (!data || !client) return null;
  const rows: [string, string][] = [
    ["Issuer", data.issuer ?? "不可用"],
    ["Client ID", client.client_id],
    ["密钥引用", client.secret_ref],
    ...client.redirect_uris.map((u) => ["回调", u] as [string, string]),
  ];

  return (
    <div className="grid gap-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex-1">
          用 Wharf 账号登录（OIDC）{client.public ? " · 公开站点" : ""}
        </span>
        <Button size="sm" variant="outline" onClick={copy}>
          {copied ? "已复制密钥" : "复制密钥"}
        </Button>
        <Button size="sm" variant="outline" disabled={busy !== null} onClick={rotate}>
          {busy === "rotate" ? "轮换中…" : "轮换密钥"}
        </Button>
        <Button size="sm" variant="outline" disabled={busy !== null} onClick={revoke}>
          {busy === "revoke" ? "处理中…" : "吊销"}
        </Button>
      </div>
      {rows.map(([k, v], i) => (
        <div key={i} className="flex min-w-0 gap-2 text-xs">
          <span className="w-20 shrink-0 text-muted-foreground">{k}</span>
          <code className="min-w-0 break-all">{v}</code>
        </div>
      ))}
      {!data.email && <span className="text-xs text-muted-foreground">邮箱没设</span>}
      <ErrorNote error={failure} />
    </div>
  );
}
