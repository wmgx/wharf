import { CopyIcon, EyeIcon, EyeOffIcon, LinkIcon, XIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, ApiError, usePoll } from "@/api";
import { ago, CopyButton, ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Picker } from "@/components/fields";
import { ConfirmDialog, Facts, Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { useStatus } from "@/status";
import type { AppAccountView } from "@/types.gen";

const endpoint = "/api/sso/accounts";
const accountPath = (name: string) => `${endpoint}/${encodeURIComponent(name)}`;
const domainPath = (name: string, host: string) => `${accountPath(name)}/domains/${encodeURIComponent(host)}`;
const defaultAccount = (accounts: AppAccountView[], host: string) =>
  accounts.find((account) => account.domains.some((d) => d.is_default && d.hostname === host));
const domainTag = "rounded-md bg-muted px-1.5 py-0.5 text-xs";
type PasswordAction = { account: AppAccountView; copyOnly: boolean };
type Revealed = { account: AppAccountView; password: string };

export function AppAccounts({
  selected,
  hostname,
  search = "",
  addSignal = 0,
  onAddConsumed,
}: {
  selected: string | null;
  hostname: string | null;
  search?: string;
  addSignal?: number;
  onAddConsumed?: () => void;
}) {
  const { status } = useStatus();
  const { data, loading, error, refresh } = usePoll<AppAccountView[]>(endpoint, null);
  const [, setParams] = useSearchParams();
  const [editing, setEditing] = useState<{ account?: AppAccountView; hostname?: string } | null>(null);
  const [selectedAccount, setSelectedAccount] = useState<AppAccountView | null>(null);
  const [associating, setAssociating] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState<unknown>(null);
  const [revealed, setRevealed] = useState<Revealed | null>(null);
  const [verification, setVerification] = useState<PasswordAction | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const selectedExists = data?.some((account) => account.name === selected);
  useEffect(() => {
    if (selectedExists) document.getElementById(`app-account-${selected}`)?.scrollIntoView({ block: "nearest" });
  }, [selected, selectedExists]);
  useEffect(() => {
    if (addSignal > 0) {
      setEditing({});
      onAddConsumed?.();
    }
  }, [addSignal, onAddConsumed]);

  const clearHostname = () => setParams((params) => {
    const next = new URLSearchParams(params);
    next.delete("hostname");
    return next;
  }, { replace: true });
  const setDefault = async (name: string, host: string) => {
    await api.put(domainPath(name, host), { is_default: true });
    toast.success(`已把 ${name} 设为 ${host} 的默认账号`);
    clearHostname();
    await refresh();
  };

  const readPassword = async ({ account, copyOnly }: PasswordAction, wharfPassword?: string) => {
    const { password } = await api.post<{ password: string }>(`${accountPath(account.name)}/password`, { password: wharfPassword });
    if (copyOnly) {
      try {
        await navigator.clipboard.writeText(password);
        toast.success(`已复制 ${account.name} 的密码`);
        return;
      } catch {
        toast("浏览器不允许自动复制，请点复制按钮");
      }
    }
    setRevealed({ account, password });
  };
  const requestPassword = async (account: AppAccountView, copyOnly: boolean) => {
    setFailure(null);
    const action = { account, copyOnly };
    try {
      await readPassword(action);
    } catch (e) {
      if (e instanceof ApiError && e.body.code === "PasswordRequired") setVerification(action);
      else setFailure(e);
    }
  };
  const remove = async (account: AppAccountView) => {
    setRemoveBusy(true);
    setRemoveError(null);
    const unlinked: string[] = [];
    try {
      for (const { hostname } of account.domains) {
        await api.del(domainPath(account.name, hostname));
        unlinked.push(hostname);
      }
      await api.del(accountPath(account.name));
      setRemoving(null);
      toast.success(`已删除 ${account.name}`);
    } catch (e) {
      setRemoveError(unlinked.length ? new Error(`${(e as Error).message}。已取消 ${unlinked.join("、")} 的关联。`) : e);
    } finally {
      await refresh();
      setRemoveBusy(false);
    }
  };
  const linked = data?.find((a) => a.name === associating);
  const deleting = data?.find((a) => a.name === removing);
  const hostnames = status?.routes.filter((r) => r.spec.expires_at == null).map((r) => r.spec.hostname).sort() ?? [];
  const kw = search.trim().toLowerCase();
  const rows = (data ?? []).filter(
    (a) => !kw || `${a.name} ${a.username} ${a.note ?? ""} ${a.domains.map((d) => d.hostname).join(" ")}`.toLowerCase().includes(kw),
  );

  return <>
    {hostname && <ChooseDefault key={hostname} hostname={hostname} accounts={data ?? []} onSelect={(name) => setDefault(name, hostname)} onAdd={() => setEditing({ hostname })} onClose={clearHostname} />}
    <ErrorNote error={error || failure} />
    <DataTable
      fill
      loading={loading}
      rows={rows}
      rowKey={(a) => a.name}
      onRowClick={(a) => setSelectedAccount(a)}
      empty={<EmptyState title={kw ? "没有匹配的应用账号" : "暂无应用账号"} />}
      cols={[
        { key: "name", header: "账号", cell: (a) => <span className="font-mono font-medium">{a.name}</span> },
        {
          key: "username",
          header: "用户名",
          cell: (a) => (
            <span className="inline-flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
              <span>{a.username}</span>
              <CopyButton text={a.username} />
            </span>
          ),
        },
        {
          key: "domains",
          header: "关联域名",
          cell: (a) => (
            <div className="flex flex-wrap gap-1" onClick={(e) => e.stopPropagation()}>
              {a.domains.length ? a.domains.map((domain) => {
                const label = domain.hostname + (domain.is_default ? " · 默认" : "");
                return domain.exists
                  ? <Link key={domain.hostname} className={`${domainTag} break-all hover:bg-accent`} to={`/domains/${encodeURIComponent(domain.hostname)}`}>{label}</Link>
                  : <span key={domain.hostname} className={`${domainTag} break-all text-muted-foreground line-through`} title="域名不存在">{label}</span>;
              }) : <span className="text-meta text-muted-foreground">—</span>}
            </div>
          ),
        },
        { key: "note", header: "备注", cell: (a) => <span className="text-meta text-muted-foreground line-clamp-1">{a.note || "—"}</span> },
        { key: "updated", header: "更新时间", cell: (a) => <span className="text-meta text-muted-foreground whitespace-nowrap">{ago(a.updated_at)}</span> },
      ]}
    />
    <Sheet open={Boolean(selectedAccount)} onOpenChange={(o) => !o && setSelectedAccount(null)}>
      <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
        {selectedAccount && (
          <>
            <SheetHeader className="border-b px-5 py-4">
              <SheetTitle className="font-mono pr-6">{selectedAccount.name}</SheetTitle>
            </SheetHeader>
            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
              <Facts
                items={[
                  ["用户名", <span className="inline-flex items-center gap-1">{selectedAccount.username}<CopyButton text={selectedAccount.username} /></span>],
                  ["备注", selectedAccount.note || "—"],
                  ["更新时间", ago(selectedAccount.updated_at)],
                  [
                    "关联域名",
                    selectedAccount.domains.length ? (
                      <div className="flex flex-wrap gap-1.5">
                        {selectedAccount.domains.map((domain) => {
                          const label = domain.hostname + (domain.is_default ? " · 默认" : "");
                          return domain.exists
                            ? <Link key={domain.hostname} className={`${domainTag} break-all hover:bg-accent`} to={`/domains/${encodeURIComponent(domain.hostname)}`}>{label}</Link>
                            : <span key={domain.hostname} className={`${domainTag} break-all text-muted-foreground line-through`}>{label}</span>;
                        })}
                      </div>
                    ) : "无",
                  ],
                ]}
              />
              <div className="flex flex-wrap gap-2 pt-2 border-t">
                <Button type="button" variant="outline" size="sm" onClick={() => void requestPassword(selectedAccount, false)}>
                  <EyeIcon className="size-3.5" />
                  显示密码
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => void requestPassword(selectedAccount, true)}>
                  <CopyIcon className="size-3.5" />
                  复制密码
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    const n = selectedAccount.name;
                    setSelectedAccount(null);
                    setAssociating(n);
                  }}
                >
                  <LinkIcon className="size-3.5" />
                  关联域名
                </Button>
              </div>
            </div>
            <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between">
              <Button
                type="button"
                variant="destructive"
                size="sm"
                onClick={() => {
                  const n = selectedAccount.name;
                  setSelectedAccount(null);
                  setRemoveError(null);
                  setRemoving(n);
                }}
              >
                删除
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  const acc = selectedAccount;
                  setSelectedAccount(null);
                  setEditing({ account: acc });
                }}
              >
                编辑
              </Button>
            </SheetFooter>
          </>
        )}
      </SheetContent>
    </Sheet>
    {editing && <AccountEditor account={editing.account} names={data?.map((a) => a.name) ?? []} onClose={() => setEditing(null)} onSaved={async (name) => {
      await refresh();
      if (editing.hostname) await setDefault(name, editing.hostname);
      setEditing(null);
    }} />}
    {linked && <AccountDomains account={linked} accounts={data ?? []} hostnames={hostnames} refresh={refresh} onClose={() => setAssociating(null)} />}
    <ConfirmDialog open={!!deleting} title={`删除应用账号 ${deleting?.name}？`} busy={removeBusy} confirmText={deleting?.domains.length ? "取消关联并删除" : "删除"} onCancel={() => !removeBusy && setRemoving(null)} onConfirm={() => deleting && void remove(deleting)}>
      {!!deleting?.domains.length && <p>还关联着 {deleting.domains.map((d) => d.hostname + (d.is_default ? "（默认）" : "")).join("、")}。删除会先取消这些关联。</p>}
      {removeError != null && <ErrorNote error={removeError} />}
    </ConfirmDialog>
    {verification && <VerifyPassword onClose={() => setVerification(null)} onVerify={async (password) => {
      await readPassword(verification, password);
      setVerification(null);
    }} />}
    {revealed && <RevealedPassword revealed={revealed} onClose={() => setRevealed(null)} />}
  </>;
}

function ChooseDefault({ hostname, accounts, onSelect, onAdd, onClose }: { hostname: string; accounts: AppAccountView[]; onSelect: (name: string) => Promise<void>; onAdd: () => void; onClose: () => void }) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const select = async () => {
    setBusy(true);
    setError(null);
    try { await onSelect(name); }
    catch (e) { setError(e); }
    finally { setBusy(false); }
  };
  return <Panel className="relative mb-3 grid gap-2 px-4 py-3">
    <div className="flex flex-wrap items-center gap-2 pr-7 text-sm">
      <span>为 <strong className="break-all">{hostname}</strong> 选择默认账号：</span>
      <div className="min-w-40 max-w-64 flex-1">
        <Picker value={name} onChange={setName} options={accounts.map((a) => ({ value: a.name, label: `${a.name}（${a.username}）` }))} placeholder="选择账号" />
      </div>
      <Button size="sm" disabled={busy || !accounts.some((a) => a.name === name)} onClick={select}>设为默认</Button>
      <Button variant="ghost" size="sm" disabled={busy} onClick={onAdd}>添加新账号</Button>
    </div>
    <Button className="absolute top-2 right-2" variant="ghost" size="icon-xs" aria-label="关闭默认账号提示" disabled={busy} onClick={onClose}><XIcon /></Button>
    <ErrorNote error={error} />
  </Panel>;
}

function VerifyPassword({ onClose, onVerify }: { onClose: () => void; onVerify: (password: string) => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  return <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>验证 Wharf 登录密码</DialogTitle>
        <DialogDescription>查看应用账号密码前需要再验证一次，验证后 5 分钟内不用重复输入。</DialogDescription>
      </DialogHeader>
      <form className="grid gap-4" onSubmit={async (e) => {
        e.preventDefault();
        if (busy || !password) return;
        setBusy(true);
        setError(null);
        try { await onVerify(password); }
        catch (e) { setError(e); setPassword(""); }
        finally { setBusy(false); }
      }}>
        <Input type="password" autoComplete="current-password" aria-label="Wharf 登录密码" placeholder="Wharf 登录密码" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} />
        <ErrorNote error={error} />
        <DialogFooter>
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>取消</Button>
          <Button disabled={busy || !password}>验证</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>;
}

function RevealedPassword({ revealed, onClose }: { revealed: Revealed; onClose: () => void }) {
  const [seconds, setSeconds] = useState(30);
  useEffect(() => {
    const until = Date.now() + 30_000;
    const tick = window.setInterval(() => setSeconds(Math.max(0, Math.ceil((until - Date.now()) / 1000))), 1000);
    return () => window.clearInterval(tick);
  }, []);
  useEffect(() => { if (seconds === 0) onClose(); }, [seconds, onClose]);
  return <Dialog open onOpenChange={(open) => !open && onClose()}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>{revealed.account.name} 的密码</DialogTitle>
        <DialogDescription>用户名 {revealed.account.username}</DialogDescription>
      </DialogHeader>
      <div className="flex items-center gap-2 rounded-md border bg-muted px-3 py-2 font-mono text-sm break-all">
        <code className="min-w-0 flex-1 whitespace-pre-wrap">{revealed.password}</code>
        <CopyButton text={revealed.password} />
      </div>
      <p className="text-xs text-muted-foreground">{seconds} 秒后自动隐藏</p>
      <DialogFooter><Button onClick={onClose}>关闭</Button></DialogFooter>
    </DialogContent>
  </Dialog>;
}

function AccountDomains({ account, accounts, hostnames, refresh, onClose }: { account: AppAccountView; accounts: AppAccountView[]; hostnames: string[]; refresh: () => Promise<void>; onClose: () => void }) {
  const [host, setHost] = useState("");
  const [makeDefault, setMakeDefault] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const available = hostnames.filter((hostname) => !account.domains.some((d) => d.hostname === hostname));
  const currentDefault = defaultAccount(accounts, host);
  const update = async (hostname: string, isDefault: boolean | null) => {
    setBusy(true);
    setError(null);
    try {
      if (isDefault === null) await api.del(domainPath(account.name, hostname));
      else await api.put(domainPath(account.name, hostname), { is_default: isDefault });
      setHost((value) => value === hostname ? "" : value);
      await refresh();
    } catch (e) { setError(e); }
    finally { setBusy(false); }
  };
  return <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
    <DialogContent aria-describedby={undefined}>
      <DialogHeader><DialogTitle>关联域名 · {account.name}</DialogTitle></DialogHeader>
      {!!account.domains.length && <div className="grid gap-1">
        {account.domains.map((domain) => <div key={domain.hostname} className="flex items-center gap-2 text-xs">
          <span className={`min-w-0 flex-1 break-all font-mono text-xs ${domain.exists ? "" : "text-muted-foreground line-through"}`} title={domain.exists ? undefined : "域名不存在"}>{domain.hostname}</span>
          {domain.exists && (domain.is_default
            ? <span className={domainTag}>默认</span>
            : <Button variant="ghost" size="xs" disabled={busy} onClick={() => void update(domain.hostname, true)}>设为默认</Button>)}
          <Button variant="ghost" size="xs" disabled={busy} onClick={() => void update(domain.hostname, null)}>取消关联</Button>
        </div>)}
      </div>}
      <div className={`grid gap-2 ${account.domains.length ? "border-t pt-3" : ""}`}>
        <div className="flex gap-2">
          <div className="min-w-0 flex-1">
            <Picker value={host} onChange={setHost} options={available.map((hostname) => ({ value: hostname, label: hostname }))} placeholder="选择域名" />
          </div>
          <Button variant="outline" size="sm" disabled={busy || !available.includes(host)} onClick={() => void update(host, makeDefault)}>关联</Button>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <Checkbox checked={makeDefault} disabled={busy} onCheckedChange={(checked) => setMakeDefault(checked === true)} />设为这个域名的默认账号
        </label>
        {currentDefault && <p className="text-xs text-muted-foreground">当前默认是 {currentDefault.name}，勾选会替换</p>}
      </div>
      <ErrorNote error={error} />
      <DialogFooter><Button disabled={busy} onClick={onClose}>完成</Button></DialogFooter>
    </DialogContent>
  </Dialog>;
}

function AccountEditor({ account, names, onClose, onSaved }: { account?: AppAccountView; names: string[]; onClose: () => void; onSaved: (name: string) => Promise<void> }) {
  const [name, setName] = useState(account?.name ?? "");
  const [username, setUsername] = useState(account?.username ?? "");
  const [password, setPassword] = useState("");
  const [visible, setVisible] = useState(false);
  const [note, setNote] = useState(account?.note ?? "");
  const [saving, setSaving] = useState(false);
  const [created, setCreated] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const nameError = account ? null : name.length > 48 ? "名称不能超过 48 个字符"
    : name.startsWith("-") || name.endsWith("-") ? "名称不能以 - 开头或结尾"
    : !created && names.includes(name) ? "应用账号名称已存在" : null;
  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await api.put(accountPath(name), { username, password: password || undefined, note });
      if (!account) setCreated(true);
      toast.success(`已保存 ${name}`);
      await onSaved(name);
    } catch (e) { setError(e); }
    finally { setSaving(false); }
  };
  return <Dialog open onOpenChange={(open) => !open && !saving && onClose()}>
    <DialogContent aria-describedby={undefined}>
      <DialogHeader><DialogTitle>{account ? `编辑 ${account.name}` : "添加应用账号"}</DialogTitle></DialogHeader>
      <div className="grid gap-4">
        {!account && <Field label="名称" htmlFor="app-account-name" help={<>引用时写 <code className="font-mono">[[account.{name || "名称"}.password]]</code></>}>
          <Input id="app-account-name" className="font-mono" aria-invalid={!!nameError} value={name} readOnly={created} onChange={(e) => setName(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ""))} />
          {nameError && <p className="text-xs text-destructive">{nameError}</p>}
        </Field>}
        <Field label="用户名" htmlFor="app-account-user"><Input id="app-account-user" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} /></Field>
        <Field label="密码" htmlFor="app-account-password">
          <div className="relative">
            <Input id="app-account-password" className="pr-10" type={visible ? "text" : "password"} autoComplete="new-password" placeholder={account || created ? "留空保留现有密码" : undefined} value={password} onChange={(e) => setPassword(e.target.value)} />
            <Button className="absolute top-1/2 right-1 -translate-y-1/2" variant="ghost" size="icon-sm" aria-label={visible ? "隐藏密码" : "显示密码"} onClick={() => setVisible(!visible)}>{visible ? <EyeOffIcon /> : <EyeIcon />}</Button>
          </div>
        </Field>
        <Field label="备注" htmlFor="app-account-note"><Textarea id="app-account-note" value={note} onChange={(e) => setNote(e.target.value)} /></Field>
        <ErrorNote error={error} />
      </div>
      <DialogFooter>
        <Button variant="ghost" disabled={saving} onClick={onClose}>取消</Button>
        <Button disabled={!name || !!nameError || !username.trim() || (!account && !created && !password) || saving} onClick={save}>{saving ? "保存中…" : "保存"}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
