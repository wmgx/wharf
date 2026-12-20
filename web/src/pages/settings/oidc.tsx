import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ErrorNote, SectionTitle } from "@/components/common";
import { Field } from "@/components/fields";
import { Panel, Row, Rows } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import type {
  OidcClientView,
  OidcSecretView,
  OidcStandaloneClientRequest,
  OidcView,
} from "@/types.gen";

interface StandaloneForm {
  editing: boolean;
  client_id: string;
  name: string;
  redirects: string;
  public_client: boolean;
  ttl_secs: string;
}

const emptyForm = (): StandaloneForm => ({
  editing: false,
  client_id: "",
  name: "",
  redirects: "",
  public_client: true,
  ttl_secs: "300",
});

function formatTtl(secs?: number | null): string | null {
  if (!secs) return null;
  if (secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs % 60 === 0) return `${secs / 60}m`;
  return `${secs}s`;
}

export function Oidc() {
  const { data, loading, error, refresh } = usePoll<OidcView>("/api/oidc", 30000);
  const [email, setEmail] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [rowBusy, setRowBusy] = useState<string | null>(null);
  const [confirmRm, setConfirmRm] = useState<string | null>(null);
  const [form, setForm] = useState<StandaloneForm | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const value = email ?? data?.email ?? "";

  const saveEmail = async () => {
    setBusy(true);
    setFailure(null);
    try {
      await api.put("/api/oidc/settings", { email: value.trim() || null });
      setEmail(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  const openEdit = (c: OidcClientView) => {
    setFailure(null);
    setConfirmRm(null);
    setForm({
      editing: true,
      client_id: c.client_id,
      name: c.name ?? "",
      redirects: c.redirect_uris.join("\n"),
      public_client: Boolean(c.public_client),
      ttl_secs: String(c.access_token_ttl_secs ?? 300),
    });
  };

  const saveClient = async () => {
    if (!form) return;
    const redirect_uris = form.redirects
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const parsedTtl = Number.parseInt(form.ttl_secs.trim(), 10);
    const body: OidcStandaloneClientRequest = {
      client_id: form.editing ? null : form.client_id.trim(),
      name: form.name.trim() || null,
      redirect_uris,
      public_client: form.public_client,
      access_token_ttl_secs: Number.isFinite(parsedTtl) ? parsedTtl : 300,
    };
    setBusy(true);
    setFailure(null);
    try {
      if (form.editing) {
        await api.put<OidcClientView>(
          `/api/oidc/clients/${encodeURIComponent(form.client_id)}`,
          body,
        );
        toast.success(`已更新 ${form.client_id}`);
      } else {
        const created = await api.post<OidcClientView>("/api/oidc/clients", body);
        toast.success(`已创建 ${created.client_id}`);
      }
      setForm(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  const copySecret = async (id: string) => {
    setRowBusy(`secret:${id}`);
    setFailure(null);
    try {
      const s = await api.get<OidcSecretView>(
        `/api/oidc/clients/${encodeURIComponent(id)}/secret`,
      );
      await navigator.clipboard.writeText(s.client_secret);
      toast.success(`已复制 ${id} 密钥`);
    } catch (e) {
      setFailure(e);
    } finally {
      setRowBusy(null);
    }
  };

  const rotateClient = async (id: string) => {
    setRowBusy(`rotate:${id}`);
    setFailure(null);
    try {
      await api.post(`/api/oidc/clients/${encodeURIComponent(id)}/rotate`, {});
      toast.success(`已轮换 ${id} 密钥`);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setRowBusy(null);
    }
  };

  const revokeClient = async (id: string) => {
    setRowBusy(`revoke:${id}`);
    setFailure(null);
    try {
      await api.post(`/api/oidc/clients/${encodeURIComponent(id)}/revoke`, {});
      toast.success(`已吊销 ${id} 令牌`);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setRowBusy(null);
    }
  };

  const removeClient = async (id: string) => {
    if (confirmRm !== id) {
      setConfirmRm(id);
      return;
    }
    setRowBusy(`rm:${id}`);
    setFailure(null);
    try {
      await api.del(`/api/oidc/clients/${encodeURIComponent(id)}`);
      toast.success(`已删除 ${id}`);
      setConfirmRm(null);
      if (form?.editing && form.client_id === id) setForm(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setRowBusy(null);
    }
  };

  return (
    <>
      <div id="oidc" className="flex items-center justify-between gap-2">
        <SectionTitle count={data?.clients.length}>统一登录（OIDC）</SectionTitle>
        <Button
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => {
            setFailure(null);
            setConfirmRm(null);
            setForm((prev) => (prev && !prev.editing ? null : emptyForm()));
          }}
        >
          {form && !form.editing ? "收起" : "新建独立客户端"}
        </Button>
      </div>
      <ErrorNote error={error || failure} />
      {loading && (
        <Panel className="grid gap-3 p-4">
          <Skeleton className="h-4 w-56" />
          <Skeleton className="h-4 w-80" />
          <Skeleton className="h-8 w-full max-w-md" />
        </Panel>
      )}
      {data && (
        <Panel className="grid gap-3 p-4 text-sm">
          <div className="grid gap-1">
            <span className="text-muted-foreground">Issuer</span>
            <code className="break-all text-xs">
              {data.issuer ?? "不可用：控制面没有对外 https 地址"}
            </code>
          </div>
          {data.discovery && (
            <div className="grid gap-1">
              <span className="text-muted-foreground">发现地址</span>
              <code className="break-all text-xs">{data.discovery}</code>
            </div>
          )}
          <div className="text-muted-foreground">用户 {data.username}</div>
          <Field label="邮箱" htmlFor="oidc-email">
            <div className="flex gap-2">
              <Input
                id="oidc-email"
                type="email"
                value={value}
                placeholder="没设"
                onChange={(e) => setEmail(e.target.value)}
              />
              <Button
                variant="outline"
                disabled={busy || value === (data.email ?? "")}
                onClick={saveEmail}
              >
                {busy ? "保存中…" : "保存"}
              </Button>
            </div>
          </Field>
        </Panel>
      )}
      {form && (
        <Panel className="grid gap-3 p-4 text-sm">
          <div className="font-medium">
            {form.editing ? `编辑 ${form.client_id}` : "新建独立客户端"}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Client ID" htmlFor="oidc-client-id">
              <Input
                id="oidc-client-id"
                value={form.client_id}
                disabled={form.editing || busy}
                placeholder="notes-app"
                onChange={(e) => setForm({ ...form, client_id: e.target.value })}
              />
            </Field>
            <Field label="备注名" htmlFor="oidc-client-name">
              <Input
                id="oidc-client-name"
                value={form.name}
                disabled={busy}
                placeholder="可选"
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </Field>
          </div>
          <Field label="回调地址（每行一个）" htmlFor="oidc-client-redirects">
            <Textarea
              id="oidc-client-redirects"
              rows={3}
              value={form.redirects}
              disabled={busy}
              placeholder={"myapp://oauth/callback\nhttp://127.0.0.1/cb"}
              className="font-mono text-xs"
              onChange={(e) => setForm({ ...form, redirects: e.target.value })}
            />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="访问令牌有效期（秒，60–3600）" htmlFor="oidc-client-ttl">
              <Input
                id="oidc-client-ttl"
                type="number"
                min={60}
                max={3600}
                value={form.ttl_secs}
                disabled={busy}
                onChange={(e) => setForm({ ...form, ttl_secs: e.target.value })}
              />
            </Field>
            <Field label="公开客户端（PKCE）" htmlFor="oidc-client-public">
              <div className="flex h-9 items-center gap-2">
                <Switch
                  id="oidc-client-public"
                  checked={form.public_client}
                  disabled={busy}
                  onCheckedChange={(checked) => setForm({ ...form, public_client: checked })}
                />
                <span className="text-xs text-muted-foreground">
                  {form.public_client ? "无密钥，强制 PKCE" : "机密客户端"}
                </span>
              </div>
            </Field>
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => setForm(null)}>
              取消
            </Button>
            <Button size="sm" disabled={busy} onClick={saveClient}>
              {busy ? "保存中…" : "保存"}
            </Button>
          </div>
        </Panel>
      )}
      {data && data.clients.length > 0 && (
        <Rows>
          {data.clients.map((c) => {
            const ttl = formatTtl(c.access_token_ttl_secs);
            return (
              <Row key={c.client_id} className="items-start justify-between">
                <div className="min-w-0 flex-1 space-y-1 break-all">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-medium">{c.client_id}</span>
                    {c.name && <span className="text-xs text-muted-foreground">{c.name}</span>}
                    {c.standalone && <Badge variant="secondary">独立</Badge>}
                    {c.public && <Badge variant="outline">公开站点</Badge>}
                    {c.public_client && <Badge variant="outline">PKCE</Badge>}
                    {ttl && <Badge variant="outline">{ttl}</Badge>}
                    {c.active_refresh_tokens > 0 && (
                      <span className="text-xs text-muted-foreground">
                        离线 {c.active_refresh_tokens}
                      </span>
                    )}
                  </div>
                  {c.secret_ref && (
                    <div>
                      <code className="text-xs text-muted-foreground">{c.secret_ref}</code>
                    </div>
                  )}
                  {c.standalone && c.redirect_uris.length > 0 && (
                    <div className="space-y-0.5">
                      {c.redirect_uris.map((u) => (
                        <div key={u}>
                          <code className="text-xs text-muted-foreground">{u}</code>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                {c.standalone && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={rowBusy !== null}
                      onClick={() => openEdit(c)}
                    >
                      编辑
                    </Button>
                    {!c.public_client && (
                      <>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={rowBusy !== null}
                          onClick={() => copySecret(c.client_id)}
                        >
                          {rowBusy === `secret:${c.client_id}` ? "读取中…" : "复制密钥"}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={rowBusy !== null}
                          onClick={() => rotateClient(c.client_id)}
                        >
                          {rowBusy === `rotate:${c.client_id}` ? "轮换中…" : "轮换"}
                        </Button>
                      </>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={rowBusy !== null}
                      onClick={() => revokeClient(c.client_id)}
                    >
                      {rowBusy === `revoke:${c.client_id}` ? "处理中…" : "吊销"}
                    </Button>
                    <Button
                      size="sm"
                      variant={confirmRm === c.client_id ? "destructive" : "outline"}
                      disabled={rowBusy !== null}
                      onClick={() => removeClient(c.client_id)}
                    >
                      {rowBusy === `rm:${c.client_id}`
                        ? "删除中…"
                        : confirmRm === c.client_id
                          ? "确认删除"
                          : "删除"}
                    </Button>
                  </div>
                )}
              </Row>
            );
          })}
        </Rows>
      )}
    </>
  );
}
