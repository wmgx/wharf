import { FingerprintIcon, LockIcon, LockOpenIcon, SmartphoneIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ago, ErrorNote, StatusBadge } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Field } from "@/components/fields";
import { ConfirmDialog } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { createPasskeyCredential, formatPasskeyError, passkeySupported } from "@/lib/passkey";
import * as vault from "@/lib/vault";
import type {
  CoreKeyView,
  PasskeyChallengeResponse,
  PasskeyDeleteResult,
  PasskeyView,
  SessionRow,
  TotpView,
} from "@/types.gen";

type Mode = "begin" | "recovery" | "disable";
type Pending = { secret: string; uri: string; qr_svg: string };

function VaultPanel() {
  const [unlocked, setUnlocked] = useState(vault.isUnlocked());
  const [ask, setAsk] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  const supported = vault.supported();

  const unlockNow = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await vault.unlock(password);
      setUnlocked(vault.isUnlocked());
      setPassword("");
      setAsk(false);
      toast.success("加密备注保险箱已解锁（5 分钟后自动锁定）");
    } catch (err) {
      toast.error("解锁失败", { description: (err as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="h-full">
      <Card className="h-full gap-0 flex flex-col justify-between p-5 text-body">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-body font-semibold flex items-center gap-1.5">
            {unlocked ? (
              <LockOpenIcon className="size-4 text-success" />
            ) : (
              <LockIcon className="size-4 text-muted-foreground" />
            )}
            加密备注保险箱
          </h2>
          <StatusBadge tone={!supported ? "idle" : unlocked ? "ok" : "idle"}>
            {!supported ? "不支持" : unlocked ? "已解锁" : "已锁定"}
          </StatusBadge>
        </div>
        {supported && (
          <div className="mt-3 flex flex-wrap items-center gap-2">
            {unlocked ? (
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  vault.lock();
                  setUnlocked(false);
                  toast.info("保险箱已锁定");
                }}
              >
                立即锁定
              </Button>
            ) : (
              <Button variant="outline" size="sm" onClick={() => setAsk(true)}>
                验证密码解锁
              </Button>
            )}
          </div>
        )}
      </Card>

      <Dialog open={ask} onOpenChange={setAsk}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>解锁加密备注保险箱</DialogTitle>
          </DialogHeader>
          <form onSubmit={unlockNow} className="space-y-3">
            <Field label="登录密码" htmlFor="vault-pw">
              <Input
                id="vault-pw"
                type="password"
                autoFocus
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </Field>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setAsk(false)}>
                取消
              </Button>
              <Button type="submit" disabled={busy || !password}>
                {busy ? "验证中…" : "解锁"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function browser(agent?: string | null): string {
  if (!agent) return "未知";
  const name = /Edg\//.test(agent)
    ? "Edge"
    : /Firefox\//.test(agent)
      ? "Firefox"
      : /Chrome\//.test(agent)
        ? "Chrome"
        : /Safari\//.test(agent)
          ? "Safari"
          : "";
  const os = /Android/.test(agent)
    ? "Android"
    : /iPhone|iPad/.test(agent)
      ? "iOS"
      : /Windows/.test(agent)
        ? "Windows"
        : /Macintosh/.test(agent)
          ? "macOS"
          : /Linux/.test(agent)
            ? "Linux"
            : "";
  return name ? [name, os].filter(Boolean).join(" · ") : agent.slice(0, 40);
}

function TotpDialog({
  mode,
  enabled,
  onClose,
  onChanged,
}: {
  mode: Mode;
  enabled: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [pending, setPending] = useState<Pending | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const needsCode = mode !== "begin" || enabled;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "begin" && !pending) {
        setPending(await api.post<Pending>("/api/totp/begin", { password, code }));
        setPassword("");
        setCode("");
      } else {
        const path = {
          begin: "/api/totp/enable",
          recovery: "/api/totp/recovery",
          disable: "/api/totp/disable",
        }[mode];
        const result = await api.post<{ recovery_codes: string[] }>(path, { password, code });
        setPassword("");
        setCode("");
        setPending(null);
        onChanged();
        if (mode === "disable") onClose();
        else setCodes(result.recovery_codes);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch (err) {
      setError(err);
    }
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([codes!.join("\n") + "\n"], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "wharf-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !codes) onClose();
      }}
    >
      <DialogContent
        showCloseButton={!codes}
        className="max-h-[90svh] overflow-y-auto"
        onEscapeKeyDown={(e) => {
          if (codes) e.preventDefault();
        }}
        onPointerDownOutside={(e) => {
          if (codes) e.preventDefault();
        }}
      >
        <DialogHeader>
          <DialogTitle>
            {codes
              ? "恢复码"
              : mode === "begin"
                ? enabled
                  ? "更换认证器"
                  : "开启两步验证"
                : mode === "disable"
                  ? "关闭两步验证"
                  : "重新生成恢复码"}
          </DialogTitle>
        </DialogHeader>
        <form className="grid min-w-0 gap-4" onSubmit={submit}>
          {codes ? (
            <>
              <div className="grid grid-cols-2 gap-2 font-mono text-sm" data-recovery-codes>
                {codes.map((c) => (
                  <span key={c}>{c}</span>
                ))}
              </div>
              <div className="flex gap-2">
                <Button type="button" variant="outline" onClick={() => copy(codes.join("\n"))}>
                  复制
                </Button>
                <Button type="button" variant="outline" onClick={download}>
                  下载
                </Button>
              </div>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={saved} onCheckedChange={(v) => setSaved(v === true)} />
                我已经保存好了
              </label>
            </>
          ) : pending ? (
            <>
              <div
                className="mx-auto w-56 max-w-full bg-white p-3 [&_svg]:h-auto [&_svg]:w-full"
                dangerouslySetInnerHTML={{ __html: pending.qr_svg }}
              />
              <div className="flex min-w-0 items-center gap-2">
                <code className="min-w-0 break-all text-xs">{pending.secret}</code>
                <Button type="button" variant="ghost" size="sm" onClick={() => copy(pending.secret)}>
                  复制
                </Button>
              </div>
              <Field label="验证码" htmlFor="totp-code">
                <Input
                  id="totp-code"
                  autoFocus
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                />
              </Field>
            </>
          ) : (
            <>
              <Field label="登录密码" htmlFor="totp-password">
                <Input
                  id="totp-password"
                  autoFocus
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </Field>
              {needsCode && (
                <Field
                  label={
                    mode === "begin"
                      ? "当前验证码或恢复码"
                      : mode === "disable"
                        ? "验证码或恢复码"
                        : "验证码"
                  }
                  htmlFor="totp-code"
                >
                  <Input
                    id="totp-code"
                    autoComplete="one-time-code"
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                  />
                </Field>
              )}
            </>
          )}
          <ErrorNote error={error} />
          <DialogFooter>
            {codes ? (
              <Button type="button" disabled={!saved} onClick={onClose}>
                完成
              </Button>
            ) : (
              <Button
                type="submit"
                disabled={busy || (pending ? !code.trim() : !password || (needsCode && !code.trim()))}
              >
                {busy ? "请稍候…" : pending ? "确认" : mode === "begin" ? "下一步" : "确认"}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function AccountSecurityPage() {
  const { data: totp, error: totpError, refresh: refTotp } = usePoll<TotpView>("/api/totp", 30000);
  const { data: passkeys, error: pkError, refresh: refPk } = usePoll<PasskeyView[]>(
    "/api/passkeys",
    30000,
  );
  const { data: sessions, error: sesError, refresh: refSes } = usePoll<SessionRow[]>(
    "/api/sessions",
    30000,
  );
  const { data: coreKey, error: keyError, refresh: refKey } = usePoll<CoreKeyView>(
    "/api/core/key",
    30000,
  );

  const [mode, setMode] = useState<Mode | null>(null);
  const [pkAddOpen, setPkAddOpen] = useState(false);
  const [pkName, setPkName] = useState("");
  const [pkPassword, setPkPassword] = useState("");
  const [pkCode, setPkCode] = useState("");
  const [pkBusy, setPkBusy] = useState(false);
  const [pkErr, setPkErr] = useState<unknown>(null);
  const [pkRename, setPkRename] = useState<PasskeyView | null>(null);
  const [pkRenameValue, setPkRenameValue] = useState("");
  const [pkDelete, setPkDelete] = useState<PasskeyView | null>(null);
  const canPasskey = passkeySupported();
  const [revokeOthersOpen, setRevokeOthersOpen] = useState(false);
  const [sesBusy, setSesBusy] = useState(false);
  const [sesFailure, setSesFailure] = useState<unknown>(null);

  const [keyAction, setKeyAction] = useState<"rotate" | "commit" | "rollback" | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);
  const [keyFailure, setKeyFailure] = useState<unknown>(null);

  const [revokeAllOpen, setRevokeAllOpen] = useState(false);
  const [revokeAllBusy, setRevokeAllBusy] = useState(false);
  const [revokeAllErr, setRevokeAllErr] = useState<unknown>(null);

  const revokeSession = async (id?: string) => {
    setSesBusy(true);
    setSesFailure(null);
    try {
      if (id) await api.del(`/api/sessions/${id}`);
      else await api.post("/api/sessions/revoke-others", {});
      setRevokeOthersOpen(false);
      refSes();
    } catch (err) {
      setSesFailure(err);
    } finally {
      setSesBusy(false);
    }
  };

  const keyLabels = { rotate: "轮换控制面公钥", commit: "结束过渡期", rollback: "回退旧公钥" };
  const keyPaths = {
    rotate: "/api/core/key/rotate",
    commit: "/api/core/key/commit",
    rollback: "/api/core/key/rollback",
  };
  const submitKeyAction = async () => {
    if (!keyAction) return;
    setKeyBusy(true);
    setKeyFailure(null);
    try {
      await api.post(keyPaths[keyAction], {});
    } catch (e) {
      setKeyFailure(e);
    } finally {
      setKeyAction(null);
      setKeyBusy(false);
      refKey();
    }
  };

  const revokeAll = async () => {
    setRevokeAllBusy(true);
    setRevokeAllErr(null);
    try {
      await api.post("/api/credentials/revoke-all", { confirm: "revoke-all" });
      window.location.replace("/login");
    } catch (e) {
      setRevokeAllErr(e);
      setRevokeAllBusy(false);
    }
  };

  const resetPkModal = () => {
    setPkName("");
    setPkPassword("");
    setPkCode("");
    setPkErr(null);
  };

  const submitAddPasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    setPkBusy(true);
    setPkErr(null);
    try {
      const started = await api.post<PasskeyChallengeResponse>("/api/passkeys/register/begin", {
        name: pkName.trim(),
        password: pkPassword,
        code: totp?.enabled ? pkCode.trim() : "",
      });
      const credential = await createPasskeyCredential(started.options);
      await api.post<PasskeyView>("/api/passkeys/register/finish", {
        challenge_id: started.challenge_id,
        credential,
      });
      toast.success(`已添加通行密钥 ${pkName.trim()}`);
      setPkAddOpen(false);
      resetPkModal();
      refPk();
    } catch (err) {
      setPkErr(formatPasskeyError(err));
    } finally {
      setPkBusy(false);
    }
  };

  const submitRenamePasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkRename) return;
    setPkBusy(true);
    setPkErr(null);
    try {
      await api.put<PasskeyView>(`/api/passkeys/${encodeURIComponent(pkRename.id)}`, {
        name: pkRenameValue.trim(),
      });
      toast.success("已更新名称");
      setPkRename(null);
      setPkErr(null);
      refPk();
    } catch (err) {
      setPkErr(err);
    } finally {
      setPkBusy(false);
    }
  };

  const submitDeletePasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkDelete) return;
    setPkBusy(true);
    setPkErr(null);
    try {
      await api.post<PasskeyDeleteResult>(
        `/api/passkeys/${encodeURIComponent(pkDelete.id)}/delete`,
        {
          password: pkPassword,
          code: totp?.enabled ? pkCode.trim() : "",
        },
      );
      toast.success(`已删除通行密钥 ${pkDelete.name}`);
      setPkDelete(null);
      resetPkModal();
      refPk();
    } catch (err) {
      setPkErr(err);
    } finally {
      setPkBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-stretch">
        <div id="two-factor" className="h-full space-y-2">
          <ErrorNote error={totpError} />
          {totp && (
            <Card className="h-full gap-0 flex flex-col justify-between p-5 text-body">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-body font-semibold flex items-center gap-1.5">
                  <SmartphoneIcon className="size-4 text-muted-foreground" />
                  两步验证（TOTP）
                </h2>
                <StatusBadge tone={totp.enabled ? "ok" : "idle"}>
                  {totp.enabled ? `已开启 · 剩 ${totp.recovery_left}` : "未开启"}
                </StatusBadge>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <Button variant="outline" size="sm" onClick={() => setMode("begin")}>
                  {totp.enabled ? "更换认证器" : "开启两步验证"}
                </Button>
                {totp.enabled && (
                  <>
                    <Button variant="outline" size="sm" onClick={() => setMode("recovery")}>
                      重新生成恢复码
                    </Button>
                    <Button variant="outline" size="sm" onClick={() => setMode("disable")}>
                      关闭
                    </Button>
                  </>
                )}
              </div>
            </Card>
          )}
        </div>

        <VaultPanel />
      </div>

      <div id="passkeys" className="space-y-2">
        <ErrorNote error={pkError} />
        {passkeys && (
          <DataTable
            fill={false}
            title={`通行密钥（${passkeys.length}）`}
            actions={
              canPasskey ? (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    resetPkModal();
                    setPkAddOpen(true);
                  }}
                >
                  <FingerprintIcon className="size-3.5 mr-1" />
                  添加通行密钥
                </Button>
              ) : undefined
            }
            rows={passkeys}
            rowKey={(p) => p.id}
            cols={
              [
                {
                  key: "name",
                  header: "名称",
                  cell: (p) => (
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0 wrap-anywhere">
                      <span className="font-medium">{p.name}</span>
                      {p.rp_id !== window.location.hostname && (
                        <Badge variant="outline" className="font-normal">
                          域名不匹配
                        </Badge>
                      )}
                    </div>
                  ),
                },
                {
                  key: "rp",
                  header: "绑定域名",
                  show: "hidden sm:table-cell",
                  cell: (p) => (
                    <span className="font-mono text-xs text-muted-foreground break-all">
                      {p.rp_id}
                    </span>
                  ),
                },
                {
                  key: "last",
                  header: "最近使用",
                  show: "hidden sm:table-cell",
                  cell: (p) => (
                    <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                      {p.last_used_at == null ? "未使用" : ago(new Date(p.last_used_at).toISOString())}
                    </span>
                  ),
                },
                {
                  key: "created",
                  header: "添加时间",
                  show: "hidden md:table-cell",
                  cell: (p) => (
                    <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                      {new Date(p.created_at).toLocaleString("zh-CN")}
                    </span>
                  ),
                },
                {
                  key: "action",
                  header: "",
                  right: true,
                  bare: true,
                  cell: (p) => (
                    <div className="inline-flex items-center gap-1">
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={pkBusy}
                        onClick={() => {
                          setPkErr(null);
                          setPkRename(p);
                          setPkRenameValue(p.name);
                        }}
                      >
                        重命名
                      </Button>
                      <Button
                        variant="outline"
                        size="xs"
                        className="text-destructive"
                        disabled={pkBusy}
                        onClick={() => {
                          resetPkModal();
                          setPkDelete(p);
                        }}
                      >
                        删除
                      </Button>
                    </div>
                  ),
                },
              ] as Col<PasskeyView>[]
            }
            empty="暂无通行密钥"
          />
        )}
      </div>

      <div className="space-y-2">
        <ErrorNote error={sesError || sesFailure} />
        {sessions && (
          <DataTable
            fill={false}
            title={`活跃登录会话（${sessions.length}）`}
            actions={
              <Button
                variant="outline"
                size="sm"
                disabled={sesBusy || !sessions.some((s) => !s.current)}
                onClick={() => setRevokeOthersOpen(true)}
              >
                退出其他全部
              </Button>
            }
            rows={sessions}
            rowKey={(s) => s.id}
            cols={
              [
                {
                  key: "device",
                  header: "设备",
                  cell: (s) => (
                    <div className="flex flex-wrap items-center gap-1.5 min-w-0 wrap-anywhere">
                      <span className="font-medium">{browser(s.agent)}</span>
                      {s.current && (
                        <Badge variant="secondary" className="font-normal">当前设备</Badge>
                      )}
                    </div>
                  ),
                },
                {
                  key: "ip",
                  header: "来源 IP",
                  show: "hidden sm:table-cell",
                  cell: (s) => (
                    <span className="font-mono text-xs text-muted-foreground break-all">{s.addr || "未知"}</span>
                  ),
                },
                {
                  key: "last",
                  header: "最近使用",
                  show: "hidden sm:table-cell",
                  cell: (s) => (
                    <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                      {s.last_seen_at == null ? "未知" : ago(new Date(s.last_seen_at).toISOString())}
                    </span>
                  ),
                },
                {
                  key: "created",
                  header: "登录时间",
                  show: "hidden md:table-cell",
                  cell: (s) => (
                    <span className="text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                      {new Date(s.created_at).toLocaleString("zh-CN")}
                    </span>
                  ),
                },
                {
                  key: "action",
                  header: "",
                  right: true,
                  bare: true,
                  cell: (s) =>
                    !s.current ? (
                      <Button
                        aria-label={`退出 ${browser(s.agent)} · ${s.addr || "未知"}`}
                        variant="outline"
                        size="xs"
                        disabled={sesBusy}
                        onClick={() => revokeSession(s.id)}
                      >
                        退出
                      </Button>
                    ) : null,
                },
              ] as Col<SessionRow>[]
            }
            empty="暂无活跃会话"
          />
        )}
      </div>

      <div className="space-y-2">
        <ErrorNote error={keyError || keyFailure} />
        {coreKey && (
          <Card className="gap-0">
            <CardHeader className="px-5 pt-4 pb-2 flex flex-row flex-wrap items-center justify-between gap-2">
              <CardTitle className="text-body font-medium">控制面公钥指纹</CardTitle>
              <div className="flex flex-wrap items-center gap-2">
                {coreKey.previous_expires_at ? (
                  <>
                    <span className="text-xs text-muted-foreground">
                      过渡期至 {new Date(coreKey.previous_expires_at).toLocaleString("zh-CN")}
                    </span>
                    <Button variant="outline" size="xs" onClick={() => setKeyAction("commit")}>
                      {keyLabels.commit}
                    </Button>
                    <Button variant="outline" size="xs" onClick={() => setKeyAction("rollback")}>
                      {keyLabels.rollback}
                    </Button>
                  </>
                ) : (
                  <Button variant="outline" size="xs" onClick={() => setKeyAction("rotate")}>
                    {keyLabels.rotate}
                  </Button>
                )}
              </div>
            </CardHeader>
            <CardContent className="px-5 pb-4">
              <code className="text-xs text-muted-foreground break-all" title={coreKey.public_key}>
                {coreKey.fingerprint}
              </code>
            </CardContent>
          </Card>
        )}
      </div>

      <Card className="gap-0 border-destructive/30">
        <CardHeader className="px-5 pt-4 pb-2">
          <CardTitle className="text-body font-medium text-destructive">危险区</CardTitle>
        </CardHeader>
        <CardContent className="px-5 pb-4 space-y-2">
          <Button variant="destructive" size="sm" onClick={() => setRevokeAllOpen(true)}>
            作废全部登录凭证
          </Button>
          <ErrorNote error={revokeAllErr} />
        </CardContent>
      </Card>

      {mode && totp && (
        <TotpDialog
          mode={mode}
          enabled={totp.enabled}
          onClose={() => {
            setMode(null);
            refTotp();
          }}
          onChanged={refTotp}
        />
      )}

      <ConfirmDialog
        open={revokeOthersOpen}
        title="退出其他全部设备？"
        confirmText="退出"
        busy={sesBusy}
        onCancel={() => setRevokeOthersOpen(false)}
        onConfirm={() => revokeSession()}
      />

      <ConfirmDialog
        open={keyAction !== null}
        title={keyAction ? `${keyLabels[keyAction]}？` : ""}
        confirmText={keyAction ? keyLabels[keyAction] : ""}
        busy={keyBusy}
        onCancel={() => setKeyAction(null)}
        onConfirm={submitKeyAction}
      />

      <ConfirmDialog
        open={revokeAllOpen}
        title="作废全部登录凭证？"
        confirmText="作废全部"
        typed="作废全部"
        busy={revokeAllBusy}
        onCancel={() => setRevokeAllOpen(false)}
        onConfirm={revokeAll}
      >
        所有网页会话、API 令牌和门禁凭证都将失效。
      </ConfirmDialog>

      <Dialog open={pkAddOpen} onOpenChange={(open) => !open && setPkAddOpen(false)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>添加通行密钥</DialogTitle>
          </DialogHeader>
          <form className="grid gap-4" onSubmit={(e) => void submitAddPasskey(e)}>
            <Field label="名称" htmlFor="pk-add-name">
              <Input
                id="pk-add-name"
                autoFocus
                maxLength={64}
                placeholder="例如 MacBook Touch ID"
                value={pkName}
                onChange={(e) => setPkName(e.target.value)}
              />
            </Field>
            <Field label="登录密码" htmlFor="pk-add-pw">
              <Input
                id="pk-add-pw"
                type="password"
                autoComplete="current-password"
                value={pkPassword}
                onChange={(e) => setPkPassword(e.target.value)}
              />
            </Field>
            {totp?.enabled && (
              <Field label="验证码或恢复码" htmlFor="pk-add-code">
                <Input
                  id="pk-add-code"
                  autoComplete="one-time-code"
                  value={pkCode}
                  onChange={(e) => setPkCode(e.target.value)}
                />
              </Field>
            )}
            <ErrorNote error={pkErr} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setPkAddOpen(false)}>
                取消
              </Button>
              <Button
                type="submit"
                disabled={pkBusy || !pkName.trim() || !pkPassword || (!!totp?.enabled && !pkCode.trim())}
              >
                {pkBusy ? "请稍候…" : "验证并注册"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={!!pkRename} onOpenChange={(open) => !open && setPkRename(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>重命名通行密钥</DialogTitle>
          </DialogHeader>
          <form className="grid gap-4" onSubmit={(e) => void submitRenamePasskey(e)}>
            <Field label="名称" htmlFor="pk-rename-input">
              <Input
                id="pk-rename-input"
                autoFocus
                maxLength={64}
                value={pkRenameValue}
                onChange={(e) => setPkRenameValue(e.target.value)}
              />
            </Field>
            <ErrorNote error={pkErr} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setPkRename(null)}>
                取消
              </Button>
              <Button type="submit" disabled={pkBusy || !pkRenameValue.trim()}>
                {pkBusy ? "保存中…" : "保存"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={!!pkDelete} onOpenChange={(open) => !open && setPkDelete(null)}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>删除通行密钥 · {pkDelete?.name}</DialogTitle>
          </DialogHeader>
          <form className="grid gap-4" onSubmit={(e) => void submitDeletePasskey(e)}>
            <Field label="登录密码" htmlFor="pk-del-pw">
              <Input
                id="pk-del-pw"
                type="password"
                autoFocus
                autoComplete="current-password"
                value={pkPassword}
                onChange={(e) => setPkPassword(e.target.value)}
              />
            </Field>
            {totp?.enabled && (
              <Field label="验证码或恢复码" htmlFor="pk-del-code">
                <Input
                  id="pk-del-code"
                  autoComplete="one-time-code"
                  value={pkCode}
                  onChange={(e) => setPkCode(e.target.value)}
                />
              </Field>
            )}
            <ErrorNote error={pkErr} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setPkDelete(null)}>
                取消
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={pkBusy || !pkPassword || (!!totp?.enabled && !pkCode.trim())}
              >
                {pkBusy ? "请稍候…" : "确认删除"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
