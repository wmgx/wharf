import { useEffect, useState } from "react";
import { FlaskConicalIcon, KeyRoundIcon, PlusIcon, SearchIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ago, CopyButton, ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Picker, Segmented, toName } from "@/components/fields";
import { ConfirmDialog, Facts, Panel } from "@/components/kit";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { AppAccounts } from "@/pages/settings/app-accounts";
import { Oidc } from "@/pages/settings/oidc";
import { SsoUsers } from "@/pages/settings/sso-users";
import { useStatus } from "@/status";
import type { GateKeyView, GatePassCreated, GatePassView, RouteView } from "@/types";
import type { AppAccountView, SsoKeysStatusView, SsoRotateKeysResult, SsoTestAllResult, SsoUserView } from "@/types.gen";

type GateSub = "accounts" | "users" | "keys" | "passes" | "oidc";

function GateKeysPanel({
  search,
  addSignal,
  onAddConsumed,
}: {
  search: string;
  addSignal: number;
  onAddConsumed?: () => void;
}) {
  const { data, loading, error, refresh } = usePoll<GateKeyView[]>("/api/gate/keys", 30000);
  const routes = usePoll<RouteView[]>("/api/routes", 30000).data ?? [];
  const [editing, setEditing] = useState<GateKeyView | "new" | null>(null);
  const [name, setName] = useState("");
  const [hosts, setHosts] = useState<string[]>([]);
  const [fresh, setFresh] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [selectedKey, setSelectedKey] = useState<GateKeyView | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(null);

  const edit = (key: GateKeyView | "new") => {
    setEditing(key);
    setName(key === "new" ? "" : key.name);
    setHosts(key === "new" ? [] : key.hosts);
    setFailure(null);
  };

  useEffect(() => {
    if (addSignal > 0) {
      edit("new");
      onAddConsumed?.();
    }
  }, [addSignal, onAddConsumed]);

  const kw = search.trim().toLowerCase();
  const rows = (data ?? []).filter(
    (k) => !kw || `${k.name} ${k.hosts.join(" ")}`.toLowerCase().includes(kw),
  );

  const save = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const res = await api.put<{ key?: string }>(
        `/api/gate/keys/${encodeURIComponent(name)}`,
        { hosts },
      );
      setFresh(res.key ?? null);
      setEditing(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!removing) return;
    setBusy(true);
    setFailure(null);
    try {
      await api.del(`/api/gate/keys/${encodeURIComponent(removing)}`);
      setRemoving(null);
      refresh();
    } catch (e) {
      setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <ErrorNote error={error || failure} />

      {fresh && (
        <Panel className="space-y-2 border-primary/40 bg-primary/5 p-4 text-xs">
          <div className="font-medium">新密钥仅显示这一次：</div>
          <div className="flex items-center gap-2">
            <code className="min-w-0 flex-1 break-all">{fresh}</code>
            <CopyButton text={fresh} />
          </div>
          <Button type="button" variant="ghost" size="xs" onClick={() => setFresh(null)}>
            已保存，收起
          </Button>
        </Panel>
      )}

      <DataTable
        fill
        loading={loading}
        rows={rows}
        rowKey={(k) => k.name}
        onRowClick={(k) => setSelectedKey(k)}
        empty={<EmptyState title={kw ? "没有匹配的门禁密钥" : "暂无门禁密钥"} />}
        cols={[
          { key: "name", header: "名称", cell: (k) => <span className="font-mono font-medium">{k.name}</span> },
          {
            key: "hosts",
            header: "允许域名",
            cell: (k) => (
              <span className="font-mono text-meta break-all">
                {k.hosts.join("、")}
                {k.hosts.length > 1 ? `（还用于 ${k.hosts.length - 1} 个域名）` : ""}
              </span>
            ),
          },
          {
            key: "used",
            header: "最近使用",
            cell: (k) => (
              <span className="text-meta text-muted-foreground">
                {k.last_used_at == null ? "没用过" : ago(new Date(k.last_used_at).toISOString())}
              </span>
            ),
          },
        ]}
      />

      <Sheet open={Boolean(selectedKey)} onOpenChange={(o) => !o && setSelectedKey(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          {selectedKey && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono pr-6">{selectedKey.name}</SheetTitle>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4">
                <Facts
                  items={[
                    ["允许域名", <span className="font-mono text-xs break-all">{selectedKey.hosts.join("、")}</span>],
                    ["最近使用", selectedKey.last_used_at == null ? "没用过" : ago(new Date(selectedKey.last_used_at).toISOString())],
                  ]}
                />
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between">
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    const n = selectedKey.name;
                    setSelectedKey(null);
                    setRemoving(n);
                  }}
                >
                  删除密钥
                </Button>
                <Button
                  type="button"
                  size="sm"
                  onClick={() => {
                    const k = selectedKey;
                    setSelectedKey(null);
                    edit(k);
                  }}
                >
                  修改允许域名
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>{editing === "new" ? "新建门禁密钥" : "修改允许域名"}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <Field label="名称" htmlFor="gk-name">
              <Input
                id="gk-name"
                value={name}
                disabled={editing !== "new"}
                onChange={(e) => setName(toName(e.target.value))}
                className="font-mono"
              />
            </Field>
            <Field label="允许访问的门禁域名">
              <div className="grid gap-1.5">
                {hosts.map((h) => (
                  <div key={h} className="flex items-center gap-2 text-xs">
                    <span className="min-w-0 flex-1 break-all font-mono">{h}</span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => setHosts(hosts.filter((x) => x !== h))}
                    >
                      移除
                    </Button>
                  </div>
                ))}
              </div>
              <Picker
                value=""
                placeholder="添加门禁域名"
                options={routes
                  .filter((r) => r.spec.sso && !r.spec.sso.public && !hosts.includes(r.spec.hostname))
                  .map((r) => ({ value: r.spec.hostname, label: r.spec.hostname }))}
                onChange={(h) => setHosts([...hosts, h])}
              />
            </Field>
            <ErrorNote error={failure} />
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => setEditing(null)}>
              取消
            </Button>
            <Button
              type="button"
              disabled={
                busy ||
                !name ||
                !hosts.length ||
                (editing === "new" && data?.some((k) => k.name === name))
              }
              onClick={save}
            >
              {busy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        open={Boolean(removing)}
        title={`删除门禁密钥 ${removing}？`}
        busy={busy}
        onCancel={() => setRemoving(null)}
        onConfirm={remove}
      />
    </div>
  );
}

function GatePassesPanel({
  search,
  addSignal,
  onAddConsumed,
}: {
  search: string;
  addSignal: number;
  onAddConsumed?: () => void;
}) {
  const { status } = useStatus();
  const { data, loading, error, refresh } = usePoll<GatePassView[]>("/api/gate/passes", 15000);
  const [createOpen, setCreateOpen] = useState(false);
  const [host, setHost] = useState("");
  const [ttlMins, setTtlMins] = useState("60");
  const [maxUses, setMaxUses] = useState("1");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [createdUrl, setCreatedUrl] = useState<string | null>(null);
  const [selectedPass, setSelectedPass] = useState<GatePassView | null>(null);

  const gateHosts = (status?.routes ?? [])
    .filter((r) => r.spec.sso && !r.spec.sso.public)
    .map((r) => r.spec.hostname);

  useEffect(() => {
    if (addSignal > 0) {
      if (gateHosts.length > 0) setCreateOpen(true);
      onAddConsumed?.();
    }
  }, [addSignal, gateHosts.length, onAddConsumed]);

  const kw = search.trim().toLowerCase();
  const rows = (data ?? []).filter(
    (p) => !kw || `${p.host} ${p.note ?? ""}`.toLowerCase().includes(kw),
  );

  const create = async () => {
    const pickedHost = host || gateHosts[0] || "";
    if (!pickedHost) {
      toast.error("没有可用的门禁域名");
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<GatePassCreated>("/api/gate/passes", {
        host: pickedHost,
        ttl_secs: Math.max(60, (Number(ttlMins) || 60) * 60),
        max_uses: Math.max(1, Number(maxUses) || 1),
        note: note.trim(),
      });
      setCreatedUrl(res.url);
      setCreateOpen(false);
      setNote("");
      refresh();
    } catch (e) {
      toast.error("生成失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (id: string) => {
    try {
      await api.del(`/api/gate/passes/${encodeURIComponent(id)}`);
      toast.success("已作废通行链接");
      refresh();
    } catch (e) {
      toast.error("操作失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-3">
      <ErrorNote error={error} />

      {createdUrl && (
        <Panel className="space-y-2 border-primary/40 bg-primary/5 p-4 text-xs">
          <div className="font-medium">一次性通行链接（仅展示这一次）：</div>
          <div className="flex items-center gap-2">
            <code className="min-w-0 flex-1 break-all">{createdUrl}</code>
            <CopyButton text={createdUrl} />
          </div>
          <Button type="button" variant="ghost" size="xs" onClick={() => setCreatedUrl(null)}>
            关闭提示
          </Button>
        </Panel>
      )}

      <DataTable
        fill
        loading={loading}
        rows={rows}
        rowKey={(p) => p.id}
        onRowClick={(p) => setSelectedPass(p)}
        empty={<EmptyState title={kw ? "没有匹配的通行链接" : "暂无临时通行链接"} />}
        cols={[
          { key: "host", header: "域名", cell: (p) => <span className="font-mono">{p.host}</span> },
          { key: "note", header: "备注", cell: (p) => p.note || "-" },
          {
            key: "uses",
            header: "次数",
            cell: (p) => (
              <span className="font-mono tabular-nums">
                {p.used_count} / {p.max_uses}
              </span>
            ),
          },
          {
            key: "status",
            header: "状态",
            bare: true,
            cell: (p) => {
              const bad = p.expired || p.exhausted;
              return (
                <StatusBadge
                  tone={bad ? "idle" : "ok"}
                  text={p.expired ? "已过期" : p.exhausted ? "已用尽" : "有效"}
                />
              );
            },
          },
          {
            key: "expires",
            header: "到期",
            cell: (p) => (
              <span className="text-meta tabular-nums text-muted-foreground">
                {new Date(p.expires_at).toLocaleString("zh-CN")}
              </span>
            ),
          },
        ]}
      />

      <Sheet open={Boolean(selectedPass)} onOpenChange={(o) => !o && setSelectedPass(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          {selectedPass && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="font-mono pr-6">{selectedPass.host}</SheetTitle>
              </SheetHeader>
              <div className="flex-1 overflow-y-auto px-5 py-4">
                <Facts
                  items={[
                    ["备注", selectedPass.note || "—"],
                    ["次数", `${selectedPass.used_count} / ${selectedPass.max_uses}`],
                    ["状态", <StatusBadge tone={selectedPass.expired || selectedPass.exhausted ? "idle" : "ok"} text={selectedPass.expired ? "已过期" : selectedPass.exhausted ? "已用尽" : "有效"} />],
                    ["到期", new Date(selectedPass.expires_at).toLocaleString("zh-CN")],
                  ]}
                />
              </div>
              <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between">
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    const id = selectedPass.id;
                    setSelectedPass(null);
                    void revoke(id);
                  }}
                >
                  作废链接
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={() => setSelectedPass(null)}>
                  关闭
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>生成临时通行链接</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <Field label="目标域名">
              <Picker
                value={host || gateHosts[0] || ""}
                options={gateHosts.map((h) => ({ value: h, label: h }))}
                onChange={setHost}
              />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="有效分钟" htmlFor="gp-ttl">
                <Input
                  id="gp-ttl"
                  type="number"
                  value={ttlMins}
                  onChange={(e) => setTtlMins(e.target.value)}
                />
              </Field>
              <Field label="最多使用次数" htmlFor="gp-uses">
                <Input
                  id="gp-uses"
                  type="number"
                  value={maxUses}
                  onChange={(e) => setMaxUses(e.target.value)}
                />
              </Field>
            </div>
            <Field label="备注" htmlFor="gp-note">
              <Input
                id="gp-note"
                value={note}
                placeholder="临时访客"
                onChange={(e) => setNote(e.target.value)}
              />
            </Field>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={busy} onClick={create}>
              {busy ? "生成中…" : "生成"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export function DomainGatePanel() {
  const { status } = useStatus();
  const [sp, setSp] = useSearchParams();
  const [search, setSearch] = useState("");
  const [addTick, setAddTick] = useState({ accounts: 0, users: 0, keys: 0, passes: 0 });
  const [testAllOpen, setTestAllOpen] = useState(false);
  const [testAllBusy, setTestAllBusy] = useState(false);
  const [testAllRes, setTestAllRes] = useState<SsoTestAllResult | null>(null);
  const [keysOpen, setKeysOpen] = useState(false);
  const [keysStatus, setKeysStatus] = useState<SsoKeysStatusView | null>(null);
  const [keysBusy, setKeysBusy] = useState(false);
  const [keysErr, setKeysErr] = useState<unknown>(null);

  const runTestAll = async () => {
    setTestAllOpen(true);
    setTestAllBusy(true);
    setTestAllRes(null);
    try {
      const res = await api.post<SsoTestAllResult>("/api/sso/test-all", {});
      setTestAllRes(res);
    } catch (e) {
      toast.error("批量测试失败", { description: (e as Error).message });
      setTestAllOpen(false);
    } finally {
      setTestAllBusy(false);
    }
  };

  const loadSsoKeys = async () => {
    setKeysOpen(true);
    setKeysBusy(true);
    setKeysErr(null);
    try {
      const res = await api.get<SsoKeysStatusView>("/api/sso/keys");
      setKeysStatus(res);
    } catch (e) {
      setKeysErr(e);
    } finally {
      setKeysBusy(false);
    }
  };

  const rotateSsoKeys = async (body: { target: "both" | "gate" | "oidc"; finalize?: boolean }) => {
    setKeysBusy(true);
    setKeysErr(null);
    try {
      const res = await api.post<SsoRotateKeysResult>("/api/sso/rotate-keys", body);
      setKeysStatus(res.status);
      toast.success(body.finalize ? "已结束签名密钥过渡期" : "已轮换签名密钥");
    } catch (e) {
      setKeysErr(e);
    } finally {
      setKeysBusy(false);
    }
  };
  const raw = sp.get("sub");
  const sub: GateSub =
    raw === "users" || raw === "keys" || raw === "passes" || raw === "oidc" ? raw : "accounts";

  const hasGateHosts = (status?.routes ?? []).some(
    (r) => r.spec.sso && !r.spec.sso.public,
  );

  const setSub = (next: GateSub) => {
    const p = new URLSearchParams(sp);
    p.set("tab", "gate");
    p.set("sub", next);
    if (next !== "accounts") {
      p.delete("account");
      p.delete("hostname");
    }
    p.delete("new");
    setSp(p, { replace: true });
  };

  const { data: accData } = usePoll<AppAccountView[]>("/api/sso/accounts", 30000);
  const { data: usersData } = usePoll<SsoUserView[]>("/api/sso/users", 30000);
  const { data: keysData } = usePoll<GateKeyView[]>("/api/gate/keys", 30000);
  const { data: passesData } = usePoll<GatePassView[]>("/api/gate/passes", 30000);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Segmented
          value={sub}
          onChange={setSub}
          options={[
            ["accounts", accData ? `应用账号（${accData.length}）` : "应用账号"],
            ["users", usersData ? `登录账号（${usersData.length}）` : "登录账号"],
            ["keys", keysData ? `门禁密钥（${keysData.length}）` : "门禁密钥"],
            ["passes", passesData ? `通行链接（${passesData.length}）` : "通行链接"],
            ["oidc", "OIDC"],
          ]}
        />
        {sub !== "oidc" && (
          <div className="relative w-full sm:w-72">
            <SearchIcon className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label="搜索"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索名称、域名或备注"
              className="h-8 pl-8 text-body"
            />
          </div>
        )}
        <div className="ml-auto flex items-center gap-1.5">
          {sub === "accounts" && (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={testAllBusy}
                onClick={() => void runTestAll()}
              >
                <FlaskConicalIcon className="size-3.5" />
                批量测试代登录
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => setAddTick((t) => ({ ...t, accounts: t.accounts + 1 }))}
              >
                <PlusIcon className="size-3.5" />
                添加账号
              </Button>
            </>
          )}
          {sub === "users" && (
            <Button
              type="button"
              size="sm"
              onClick={() => setAddTick((t) => ({ ...t, users: t.users + 1 }))}
            >
              <PlusIcon className="size-3.5" />
              新建登录账号
            </Button>
          )}
          {sub === "keys" && (
            <>
              <Button type="button" variant="outline" size="sm" onClick={() => void loadSsoKeys()}>
                <KeyRoundIcon className="size-3.5" />
                签名密钥轮换
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => setAddTick((t) => ({ ...t, keys: t.keys + 1 }))}
              >
                <PlusIcon className="size-3.5" />
                新建密钥
              </Button>
            </>
          )}
          {sub === "oidc" && (
            <Button type="button" variant="outline" size="sm" onClick={() => void loadSsoKeys()}>
              <KeyRoundIcon className="size-3.5" />
              签名密钥轮换
            </Button>
          )}
          {sub === "passes" && (
            <Button
              type="button"
              size="sm"
              disabled={!hasGateHosts}
              onClick={() => setAddTick((t) => ({ ...t, passes: t.passes + 1 }))}
            >
              <PlusIcon className="size-3.5" />
              生成通行链接
            </Button>
          )}
        </div>
      </div>

      {sub === "accounts" && (
        <AppAccounts
          selected={sp.get("account")}
          hostname={sp.get("hostname")}
          search={search}
          addSignal={addTick.accounts}
          onAddConsumed={() => setAddTick((t) => ({ ...t, accounts: 0 }))}
        />
      )}
      {sub === "users" && (
        <SsoUsers
          search={search}
          addSignal={addTick.users}
          onAddConsumed={() => setAddTick((t) => ({ ...t, users: 0 }))}
        />
      )}
      {sub === "keys" && (
        <GateKeysPanel
          search={search}
          addSignal={addTick.keys}
          onAddConsumed={() => setAddTick((t) => ({ ...t, keys: 0 }))}
        />
      )}
      {sub === "passes" && (
        <GatePassesPanel
          search={search}
          addSignal={addTick.passes}
          onAddConsumed={() => setAddTick((t) => ({ ...t, passes: 0 }))}
        />
      )}
      {sub === "oidc" && <Oidc />}

      <Dialog open={testAllOpen} onOpenChange={setTestAllOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>批量测试代登录</DialogTitle>
          </DialogHeader>
          {testAllBusy ? (
            <div className="py-4 text-sm text-muted-foreground">正在测试所有启用代登录的域名…</div>
          ) : testAllRes ? (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap gap-2">
                <StatusBadge tone="ok" text={`通过 ${testAllRes.ok}`} />
                {testAllRes.failed > 0 && <StatusBadge tone="bad" text={`失败 ${testAllRes.failed}`} />}
                {testAllRes.skipped > 0 && <StatusBadge tone="idle" text={`跳过 ${testAllRes.skipped}`} />}
              </div>
              <div className="max-h-72 overflow-y-auto divide-y rounded-lg border">
                {testAllRes.results.map((r) => (
                  <div key={r.hostname} className="flex items-center justify-between gap-3 px-3 py-2">
                    <div className="min-w-0">
                      <div className="font-mono font-medium truncate">{r.hostname}</div>
                      {(r.error || r.skip_reason) && (
                        <div className="text-muted-foreground break-words">
                          {r.error ?? r.skip_reason}
                        </div>
                      )}
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <StatusBadge
                        tone={r.skipped ? "idle" : r.ok ? "ok" : "error"}
                        text={r.skipped ? "跳过" : r.ok ? "通过" : "失败"}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setTestAllOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={keysOpen} onOpenChange={setKeysOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>门禁与 OIDC 签名密钥</DialogTitle>
          </DialogHeader>
          <ErrorNote error={keysErr} />
          {keysBusy && !keysStatus ? (
            <div className="py-4 text-sm text-muted-foreground">读取中…</div>
          ) : keysStatus ? (
            <div className="space-y-3 text-xs">
              {(
                [
                  ["门禁 Ed25519", keysStatus.gate],
                  ["OIDC RS256", keysStatus.oidc],
                ] as const
              ).map(([title, slot]) => (
                <Panel key={title} className="p-3 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-sm">{title}</span>
                    <StatusBadge
                      tone={slot.in_grace ? "warn" : "ok"}
                      text={slot.in_grace ? "双槽过渡中" : "单密钥"}
                    />
                  </div>
                  <div className="font-mono text-muted-foreground">当前：{slot.current_id}</div>
                  {slot.previous_id && (
                    <div className="font-mono text-muted-foreground">
                      旧槽：{slot.previous_id}
                      {slot.previous_expires_at ? `（到期 ${ago(slot.previous_expires_at)}）` : ""}
                    </div>
                  )}
                </Panel>
              ))}
              {Boolean(keysStatus.gateways_need_sync?.length) && (
                <div className="text-warning">
                  需同步公钥的网关：{keysStatus.gateways_need_sync!.join("、")}
                </div>
              )}
            </div>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setKeysOpen(false)}>
              关闭
            </Button>
            {(keysStatus?.gate.in_grace || keysStatus?.oidc.in_grace) && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={keysBusy}
                onClick={() => void rotateSsoKeys({ target: "both", finalize: true })}
              >
                收口旧密钥
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              disabled={keysBusy}
              onClick={() => void rotateSsoKeys({ target: "both" })}
            >
              轮换全部签名密钥
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
