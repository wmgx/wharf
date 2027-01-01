import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ago, CopyButton, ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { ConfirmDialog } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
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
import { useStatus } from "@/status";
import type {
  OidcView,
  PasskeyDeleteResult,
  PasskeyView,
  SsoUserCreateRequest,
  SsoUserRevokeResult,
  SsoUserTotpSetup,
  SsoUserUpdateRequest,
  SsoUserView,
} from "@/types.gen";

interface UserFormState {
  editing: boolean;
  username: string;
  password: string;
  display_name: string;
  email: string;
  enabled: boolean;
  allowed_oidc_clients: string[];
  allowed_routes: string[];
}

const emptyForm = (): UserFormState => ({
  editing: false,
  username: "",
  password: "",
  display_name: "",
  email: "",
  enabled: true,
  allowed_oidc_clients: [],
  allowed_routes: [],
});

export function SsoUsers({
  search,
  addSignal,
  onAddConsumed,
}: {
  search: string;
  addSignal: number;
  onAddConsumed?: () => void;
}) {
  const { status } = useStatus();
  const { data, loading, error, refresh } = usePoll<SsoUserView[]>("/api/sso/users", 30000);
  const { data: oidc } = usePoll<OidcView>("/api/oidc", 60000);
  const [form, setForm] = useState<UserFormState | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [totpTarget, setTotpTarget] = useState<SsoUserView | null>(null);
  const [totpSetup, setTotpSetup] = useState<SsoUserTotpSetup | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpErr, setTotpErr] = useState<unknown>(null);
  const [pkTarget, setPkTarget] = useState<SsoUserView | null>(null);
  const [pkRows, setPkRows] = useState<PasskeyView[]>([]);
  const [pkRemoving, setPkRemoving] = useState<PasskeyView | null>(null);
  const [pkBusy, setPkBusy] = useState(false);
  const [pkErr, setPkErr] = useState<unknown>(null);

  useEffect(() => {
    if (addSignal > 0) {
      setForm(emptyForm());
      setFailure(null);
      onAddConsumed?.();
    }
  }, [addSignal, onAddConsumed]);

  const oidcChoices = useMemo(() => {
    const map = new Map<string, string>();
    for (const c of oidc?.clients ?? []) {
      map.set(c.client_id, c.name ? `${c.client_id}（${c.name}）` : c.client_id);
    }
    for (const id of form?.allowed_oidc_clients ?? []) {
      if (!map.has(id)) map.set(id, id);
    }
    return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [oidc, form?.allowed_oidc_clients]);

  const routeChoices = useMemo(() => {
    const set = new Set<string>();
    for (const r of status?.routes ?? []) {
      if (r.spec.sso && !r.spec.sso.public) set.add(r.spec.hostname);
    }
    for (const h of form?.allowed_routes ?? []) set.add(h);
    return [...set].sort();
  }, [status?.routes, form?.allowed_routes]);

  const kw = search.trim().toLowerCase();
  const rows = (data ?? []).filter(
    (u) =>
      !kw ||
      `${u.username} ${u.display_name ?? ""} ${u.email ?? ""} ${(u.allowed_oidc_clients ?? []).join(" ")} ${(u.allowed_routes ?? []).join(" ")}`
        .toLowerCase()
        .includes(kw),
  );

  const openEdit = (u: SsoUserView) => {
    setForm({
      editing: true,
      username: u.username,
      password: "",
      display_name: u.display_name ?? "",
      email: u.email ?? "",
      enabled: u.enabled,
      allowed_oidc_clients: [...(u.allowed_oidc_clients ?? [])],
      allowed_routes: [...(u.allowed_routes ?? [])],
    });
    setFailure(null);
  };

  const toggleItem = (list: string[], value: string): string[] =>
    list.includes(value) ? list.filter((v) => v !== value) : [...list, value];

  const saveForm = async () => {
    if (!form) return;
    setBusy(true);
    setFailure(null);
    try {
      if (form.editing) {
        const body: SsoUserUpdateRequest = {
          password: form.password ? form.password : undefined,
          display_name: form.display_name.trim(),
          email: form.email.trim(),
          enabled: form.enabled,
          allowed_oidc_clients: form.allowed_oidc_clients,
          allowed_routes: form.allowed_routes,
        };
        await api.put<SsoUserView>(`/api/sso/users/${encodeURIComponent(form.username)}`, body);
        toast.success(`已更新 ${form.username}`);
      } else {
        const body: SsoUserCreateRequest = {
          username: form.username.trim().toLowerCase(),
          password: form.password,
          display_name: form.display_name.trim() || undefined,
          email: form.email.trim() || undefined,
          enabled: form.enabled,
          allowed_oidc_clients: form.allowed_oidc_clients,
          allowed_routes: form.allowed_routes,
        };
        await api.post<SsoUserView>("/api/sso/users", body);
        toast.success(`已创建 ${body.username}`);
      }
      setForm(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  const revokeUser = async (username: string) => {
    setFailure(null);
    try {
      const res = await api.post<SsoUserRevokeResult>(
        `/api/sso/users/${encodeURIComponent(username)}/revoke`,
        {},
      );
      toast.success(
        `已踢下线 ${username}（${res.sessions_revoked} 个会话、${res.refresh_tokens_revoked} 个刷新令牌）`,
      );
      refresh();
    } catch (e) {
      setFailure(e);
    }
  };

  const removeUser = async () => {
    if (!removing) return;
    setBusy(true);
    setFailure(null);
    try {
      await api.del<SsoUserRevokeResult>(`/api/sso/users/${encodeURIComponent(removing)}`);
      toast.success(`已删除 ${removing}`);
      setRemoving(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  const openTotp = async (u: SsoUserView) => {
    setTotpTarget(u);
    setTotpSetup(null);
    setTotpCode("");
    setTotpErr(null);
    if (!u.totp_enabled) {
      setTotpBusy(true);
      try {
        const setup = await api.post<SsoUserTotpSetup>(
          `/api/sso/users/${encodeURIComponent(u.username)}/totp/begin`,
          {},
        );
        setTotpSetup(setup);
      } catch (e) {
        setTotpErr(e);
      } finally {
        setTotpBusy(false);
      }
    }
  };

  const confirmTotp = async () => {
    if (!totpTarget) return;
    setTotpBusy(true);
    setTotpErr(null);
    try {
      await api.post<SsoUserView>(
        `/api/sso/users/${encodeURIComponent(totpTarget.username)}/totp/enable`,
        { code: totpCode.trim() },
      );
      toast.success(`已为 ${totpTarget.username} 开启两步验证`);
      setTotpTarget(null);
      setTotpSetup(null);
      setTotpCode("");
      refresh();
    } catch (e) {
      setTotpErr(e);
    } finally {
      setTotpBusy(false);
    }
  };

  const disableTotp = async () => {
    if (!totpTarget) return;
    setTotpBusy(true);
    setTotpErr(null);
    try {
      await api.del<SsoUserView>(`/api/sso/users/${encodeURIComponent(totpTarget.username)}/totp`);
      toast.success(`已为 ${totpTarget.username} 关闭两步验证`);
      setTotpTarget(null);
      refresh();
    } catch (e) {
      setTotpErr(e);
    } finally {
      setTotpBusy(false);
    }
  };

  const openPasskeys = async (u: SsoUserView) => {
    setPkTarget(u);
    setPkRows([]);
    setPkRemoving(null);
    setPkErr(null);
    setPkBusy(true);
    try {
      const items = await api.get<PasskeyView[]>(
        `/api/sso/users/${encodeURIComponent(u.username)}/passkeys`,
      );
      setPkRows(items);
    } catch (e) {
      setPkErr(e);
    } finally {
      setPkBusy(false);
    }
  };

  const removeUserPasskey = async (id: string) => {
    if (!pkTarget) return;
    setPkBusy(true);
    setPkErr(null);
    try {
      const deleted = await api.del<PasskeyDeleteResult>(
        `/api/sso/users/${encodeURIComponent(pkTarget.username)}/passkeys/${encodeURIComponent(id)}`,
      );
      toast.success(`已删除 ${pkTarget.username} 的通行密钥 ${deleted.name}`);
      setPkRows((rows) => rows.filter((item) => item.id !== id));
      refresh();
    } catch (e) {
      setPkErr(e);
    } finally {
      setPkRemoving(null);
      setPkBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <ErrorNote error={error || failure} />

      <DataTable
        fill
        rows={rows}
        loading={loading && !data}
        rowKey={(u) => u.username}
        empty={
          <EmptyState
            title="还没有普通登录账号"
            action={
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  setForm(emptyForm());
                  setFailure(null);
                }}
              >
                新建登录账号
              </Button>
            }
          />
        }
        cols={[
          {
            key: "username",
            header: "账号",
            cell: (u) => (
              <div className="min-w-0">
                <div className="font-mono font-medium">{u.username}</div>
                {(u.display_name || u.email) && (
                  <div className="truncate text-xs text-muted-foreground">
                    {[u.display_name, u.email].filter(Boolean).join(" · ")}
                  </div>
                )}
              </div>
            ),
          },
          {
            key: "state",
            header: "状态",
            cell: (u) => (
              <div className="flex items-center gap-1.5 whitespace-nowrap">
                <StatusBadge tone={u.enabled ? "ok" : "idle"} text={u.enabled ? "正常" : "已停用"} />
                <StatusBadge
                  tone={u.totp_enabled ? "ok" : "idle"}
                  text={u.totp_enabled ? "2FA" : "未开 2FA"}
                />
                {u.passkey_count > 0 && (
                  <StatusBadge tone="ok" text={`Passkey ${u.passkey_count}`} />
                )}
              </div>
            ),
          },
          {
            key: "scope",
            header: "授权范围",
            cell: (u) => {
              const all = [...(u.allowed_oidc_clients ?? []), ...(u.allowed_routes ?? [])];
              return (
                <div className="max-w-md text-xs text-muted-foreground">
                  <div>OIDC {(u.allowed_oidc_clients ?? []).length} 个 · 门禁 {(u.allowed_routes ?? []).length} 个</div>
                  {all.length > 0 && (
                    <div className="truncate font-mono">
                      {all.length <= 3 ? all.join("、") : `${all.slice(0, 3).join("、")} 等`}
                    </div>
                  )}
                </div>
              );
            },
          },
          {
            key: "sessions",
            header: "活跃会话",
            cell: (u) => <span className="font-mono text-xs tabular-nums whitespace-nowrap">{u.active_sessions ?? 0}</span>,
          },
          {
            key: "ops",
            header: "",
            right: true,
            bare: true,
            cell: (u) => (
              <div className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                <Button type="button" variant="outline" size="xs" onClick={() => openEdit(u)}>
                  编辑
                </Button>
                <Button type="button" variant="outline" size="xs" onClick={() => void openTotp(u)}>
                  2FA
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => void openPasskeys(u)}
                >
                  通行密钥
                </Button>
                <Button type="button" variant="outline" size="xs" onClick={() => void revokeUser(u.username)}>
                  踢下线
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  className="text-destructive"
                  onClick={() => setRemoving(u.username)}
                >
                  删除
                </Button>
              </div>
            ),
          },
        ]}
      />

      <Dialog open={!!form} onOpenChange={(open) => !open && setForm(null)}>
        <DialogContent aria-describedby={undefined} className="max-h-[85svh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{form?.editing ? `编辑登录账号 · ${form.username}` : "新建登录账号"}</DialogTitle>
          </DialogHeader>
          {form && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field label="用户名" htmlFor="sso-user-name">
                  <Input
                    id="sso-user-name"
                    value={form.username}
                    disabled={form.editing}
                    placeholder="alice"
                    onChange={(e) => setForm({ ...form, username: e.target.value })}
                  />
                </Field>
                <Field label={form.editing ? "重置密码（留空不改）" : "密码"} htmlFor="sso-user-pw">
                  <Input
                    id="sso-user-pw"
                    type="password"
                    autoComplete="new-password"
                    value={form.password}
                    placeholder="至少 8 位"
                    onChange={(e) => setForm({ ...form, password: e.target.value })}
                  />
                </Field>
                <Field label="显示名称" htmlFor="sso-user-display">
                  <Input
                    id="sso-user-display"
                    value={form.display_name}
                    onChange={(e) => setForm({ ...form, display_name: e.target.value })}
                  />
                </Field>
                <Field label="邮箱" htmlFor="sso-user-email">
                  <Input
                    id="sso-user-email"
                    value={form.email}
                    placeholder="可选"
                    onChange={(e) => setForm({ ...form, email: e.target.value })}
                  />
                </Field>
              </div>

              <label className="flex items-center justify-between rounded-lg border px-3 py-2 text-sm">
                <span>启用账号</span>
                <Switch
                  checked={form.enabled}
                  onCheckedChange={(v) => setForm({ ...form, enabled: v })}
                />
              </label>

              <div className="space-y-2">
                <div className="text-sm font-medium">允许的 OIDC 客户端</div>
                {oidcChoices.length === 0 ? (
                  <div className="text-xs text-muted-foreground">暂无 OIDC 客户端</div>
                ) : (
                  <div className="grid max-h-36 gap-1.5 overflow-y-auto rounded-lg border p-2.5 text-sm">
                    {oidcChoices.map(([id, label]) => (
                      <label key={id} className="flex items-center gap-2 font-mono text-xs">
                        <Checkbox
                          checked={form.allowed_oidc_clients.includes(id)}
                          onCheckedChange={() =>
                            setForm({
                              ...form,
                              allowed_oidc_clients: toggleItem(form.allowed_oidc_clients, id),
                            })
                          }
                        />
                        <span className="truncate">{label}</span>
                      </label>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <div className="text-sm font-medium">允许的门禁域名</div>
                {routeChoices.length === 0 ? (
                  <div className="text-xs text-muted-foreground">暂无门禁域名</div>
                ) : (
                  <div className="grid max-h-36 gap-1.5 overflow-y-auto rounded-lg border p-2.5 text-sm">
                    {routeChoices.map((host) => (
                      <label key={host} className="flex items-center gap-2 font-mono text-xs">
                        <Checkbox
                          checked={form.allowed_routes.includes(host)}
                          onCheckedChange={() =>
                            setForm({
                              ...form,
                              allowed_routes: toggleItem(form.allowed_routes, host),
                            })
                          }
                        />
                        <span className="truncate">{host}</span>
                      </label>
                    ))}
                  </div>
                )}
              </div>

              <ErrorNote error={failure} />
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setForm(null)}>
              取消
            </Button>
            <Button
              type="button"
              disabled={
                busy ||
                !form ||
                !form.username.trim() ||
                (!form.editing && form.password.length < 8)
              }
              onClick={() => void saveForm()}
            >
              {busy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!totpTarget} onOpenChange={(open) => !open && setTotpTarget(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>两步验证 · {totpTarget?.username}</DialogTitle>
          </DialogHeader>
          {totpTarget?.totp_enabled ? (
            <div className="space-y-3 text-sm">
              <div>当前状态：已开启</div>
              <ErrorNote error={totpErr} />
              <DialogFooter>
                <Button type="button" variant="ghost" onClick={() => setTotpTarget(null)}>
                  关闭
                </Button>
                <Button
                  type="button"
                  variant="destructive"
                  disabled={totpBusy}
                  onClick={() => void disableTotp()}
                >
                  关闭两步验证
                </Button>
              </DialogFooter>
            </div>
          ) : (
            <div className="space-y-3">
              {totpSetup && (
                <>
                  <div
                    className="mx-auto w-52 max-w-full bg-white p-3 [&_svg]:h-auto [&_svg]:w-full"
                    dangerouslySetInnerHTML={{ __html: totpSetup.qr_svg }}
                  />
                  <div className="flex min-w-0 items-center gap-2">
                    <code className="min-w-0 flex-1 break-all text-xs">{totpSetup.secret}</code>
                    <CopyButton text={totpSetup.secret} />
                  </div>
                  <Field label="验证码" htmlFor="sso-user-totp-code">
                    <Input
                      id="sso-user-totp-code"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                    />
                  </Field>
                </>
              )}
              <ErrorNote error={totpErr} />
              <DialogFooter>
                <Button type="button" variant="ghost" onClick={() => setTotpTarget(null)}>
                  取消
                </Button>
                <Button
                  type="button"
                  disabled={totpBusy || !totpSetup || !totpCode.trim()}
                  onClick={() => void confirmTotp()}
                >
                  {totpBusy ? "处理中…" : "确认开启"}
                </Button>
              </DialogFooter>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={!!removing}
        title={`删除登录账号 ${removing ?? ""}？`}
        confirmText="删除"
        busy={busy}
        onCancel={() => setRemoving(null)}
        onConfirm={() => void removeUser()}
      >
        该账号的活跃会话和 OIDC 刷新令牌会立即失效。
      </ConfirmDialog>

      <Dialog
        open={!!pkTarget}
        onOpenChange={(open) => {
          if (!open) {
            setPkTarget(null);
            setPkRemoving(null);
          }
        }}
      >
        <DialogContent aria-describedby={undefined} className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>通行密钥 · {pkTarget?.username}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <ErrorNote error={pkErr} />
            {pkBusy && pkRows.length === 0 ? (
              <div className="text-xs text-muted-foreground">加载中…</div>
            ) : pkRows.length === 0 ? (
              <div className="text-xs text-muted-foreground">暂无通行密钥</div>
            ) : (
              <div className="space-y-2">
                {pkRows.map((p) => (
                  <div
                    key={p.id}
                    className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-sm"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{p.name}</div>
                      <div className="truncate font-mono text-xs text-muted-foreground">
                        {p.rp_id} · 最近使用：
                        {p.last_used_at == null ? "未使用" : ago(new Date(p.last_used_at).toISOString())}
                      </div>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      className="text-destructive shrink-0"
                      disabled={pkBusy}
                      onClick={() => setPkRemoving(p)}
                    >
                      删除
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setPkTarget(null)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={!!pkRemoving}
        title={`删除 ${pkTarget?.username ?? ""} 的通行密钥 ${pkRemoving?.name ?? ""}？`}
        confirmText="删除"
        busy={pkBusy}
        onCancel={() => setPkRemoving(null)}
        onConfirm={() => {
          if (pkRemoving) void removeUserPasskey(pkRemoving.id);
        }}
      />
    </div>
  );
}
