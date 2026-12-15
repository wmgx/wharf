import { useState } from "react";
import { PlusIcon, SearchIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { CopyButton, ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field, Segmented } from "@/components/fields";
import { ConfirmDialog } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Accounts } from "@/pages/settings/accounts";
import { Secrets } from "@/pages/settings/secrets";
import { Tokens } from "@/pages/settings/tokens";
import type { SecretView, VarView } from "@/types";

interface RegistryCredRow {
  host: string;
  username: string;
  secret: string;
  secret_exists: boolean;
  created_at: string;
  updated_at: string;
}

function VarsPanel({
  poll,
  toolbarPrefix,
}: {
  poll?: { data: VarView[] | null; error: unknown; refresh: () => void };
  toolbarPrefix?: React.ReactNode;
} = {}) {
  const actions = useActions();
  const own = usePoll<VarView[]>(poll ? null : "/api/vars", 30000);
  const { data, error, refresh } = poll ?? own;
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<{ name: string; value: string; fresh: boolean } | null>(
    null,
  );

  const filtered = (data ?? []).filter((v) => {
    const q = query.trim().toLowerCase();
    return !q || `${v.name} ${v.value}`.toLowerCase().includes(q);
  });

  const save = () => {
    if (!editing) return;
    const name = editing.name.trim().toUpperCase();
    if (!name) {
      toast.error("变量名不能为空");
      return;
    }
    setEditing(null);
    actions.plan({
      title: `${editing.fresh ? "新建" : "更新"}公开变量 ${name}`,
      changes: [{ op: "upsert_var", name, value: editing.value }],
      onApplied: refresh,
    });
  };

  const remove = (name: string) => {
    actions.plan({
      title: `删除公开变量 ${name}`,
      changes: [{ op: "remove_var", name }],
      onApplied: refresh,
    });
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        {toolbarPrefix}
        <div className="relative w-full sm:w-64">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索变量名或值…"
            className="h-8 pl-8 text-body"
          />
        </div>
        <Button
          type="button"
          size="sm"
          className="ml-auto"
          onClick={() => setEditing({ name: "", value: "", fresh: true })}
        >
          <PlusIcon className="size-3.5" />
          添加变量
        </Button>
      </div>

      <ErrorNote error={error} />

      <DataTable
        fill
        rows={filtered}
        rowKey={(v) => v.name}
        onRowClick={(v) => setEditing({ name: v.name, value: v.value, fresh: false })}
        empty={<EmptyState title="暂无公开变量" />}
        cols={[
          { key: "name", header: "变量名", cell: (v) => <span className="font-mono font-medium">{v.name}</span> },
          {
            key: "value",
            header: "值",
            cell: (v) => (
              <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                <code className="max-w-md truncate text-xs">{v.value}</code>
                <CopyButton text={v.value} />
              </div>
            ),
          },
        ]}
      />

      <Sheet open={Boolean(editing)} onOpenChange={(o) => !o && setEditing(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle className="pr-6">{editing?.fresh ? "添加公开变量" : editing?.name}</SheetTitle>
          </SheetHeader>
          {editing && (
            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3 text-sm">
              <Field label="变量名（大写字母/数字/下划线）" htmlFor="var-name">
                <Input
                  id="var-name"
                  disabled={!editing.fresh}
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value.toUpperCase() })}
                  className="font-mono"
                />
              </Field>
              <Field label="值" htmlFor="var-val">
                <Input
                  id="var-val"
                  value={editing.value}
                  onChange={(e) => setEditing({ ...editing, value: e.target.value })}
                  className="font-mono"
                />
              </Field>
            </div>
          )}
          <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
            <div>
              {editing && !editing.fresh && (
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    const n = editing.name;
                    setEditing(null);
                    remove(n);
                  }}
                >
                  删除
                </Button>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>
                取消
              </Button>
              <Button type="button" size="sm" onClick={save}>
                预览改动
              </Button>
            </div>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </div>
  );
}

function RegistriesPanel({ toolbarPrefix }: { toolbarPrefix?: React.ReactNode } = {}) {
  const { data, error, refresh } = usePoll<RegistryCredRow[]>("/api/registries", 30000);
  const [editing, setEditing] = useState<{
    host: string;
    username: string;
    secret: string;
    fresh: boolean;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);

  const save = async () => {
    if (!editing) return;
    const host = editing.host.trim();
    if (!host || !editing.username.trim() || !editing.secret.trim()) {
      toast.error("仓库地址、用户名和密钥名称均不能为空");
      return;
    }
    setBusy(true);
    try {
      await api.put(`/api/registries/${encodeURIComponent(host)}`, {
        username: editing.username.trim(),
        secret: editing.secret.trim(),
      });
      toast.success(`已保存 ${host} 凭据`);
      setEditing(null);
      refresh();
    } catch (e) {
      toast.error("保存失败", { description: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!removing) return;
    try {
      await api.del(`/api/registries/${encodeURIComponent(removing)}`);
      toast.success(`已删除 ${removing}`);
      setRemoving(null);
      refresh();
    } catch (e) {
      toast.error("删除失败", { description: (e as Error).message });
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        {toolbarPrefix}
        <span className="text-xs text-muted-foreground">
          私有镜像仓库拉取凭据（密码引用「应用密钥」里的密钥名）
        </span>
        <Button
          type="button"
          size="sm"
          className="ml-auto"
          onClick={() => setEditing({ host: "", username: "", secret: "", fresh: true })}
        >
          <PlusIcon className="size-3.5" />
          添加仓库凭据
        </Button>
      </div>

      <ErrorNote error={error} />

      <DataTable
        fill
        rows={data ?? []}
        rowKey={(r) => r.host}
        onRowClick={(r) =>
          setEditing({
            host: r.host,
            username: r.username,
            secret: r.secret,
            fresh: false,
          })
        }
        empty={<EmptyState title="暂无私有镜像仓库凭据" />}
        cols={[
          { key: "host", header: "仓库域名", cell: (r) => <span className="font-mono font-medium">{r.host}</span> },
          { key: "user", header: "用户名", cell: (r) => <span className="font-mono">{r.username}</span> },
          {
            key: "secret",
            header: "引用密钥",
            cell: (r) => (
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs">{r.secret}</span>
                {!r.secret_exists && <StatusBadge tone="error" text="密钥不存在" />}
              </div>
            ),
          },
          {
            key: "updated",
            header: "更新时间",
            cell: (r) => <span className="text-meta text-muted-foreground">{ago(r.updated_at)}</span>,
          },
        ]}
      />

      <Sheet open={Boolean(editing)} onOpenChange={(o) => !o && setEditing(null)}>
        <SheetContent className="w-full sm:max-w-md flex flex-col gap-0 p-0">
          <SheetHeader className="border-b px-5 py-4">
            <SheetTitle className="pr-6">{editing?.fresh ? "添加镜像仓库凭据" : editing?.host}</SheetTitle>
          </SheetHeader>
          {editing && (
            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3 text-sm">
              <Field label="仓库主机名" htmlFor="reg-host">
                <Input
                  id="reg-host"
                  disabled={!editing.fresh}
                  value={editing.host}
                  placeholder="ghcr.io"
                  onChange={(e) => setEditing({ ...editing, host: e.target.value })}
                  className="font-mono"
                />
              </Field>
              <Field label="用户名" htmlFor="reg-user">
                <Input
                  id="reg-user"
                  value={editing.username}
                  onChange={(e) => setEditing({ ...editing, username: e.target.value })}
                  className="font-mono"
                />
              </Field>
              <Field label="密码对应的密钥名" htmlFor="reg-sec" help="请先在「密钥」页添加该密钥">
                <Input
                  id="reg-sec"
                  value={editing.secret}
                  placeholder="GHCR_TOKEN"
                  onChange={(e) => setEditing({ ...editing, secret: e.target.value })}
                  className="font-mono"
                />
              </Field>
            </div>
          )}
          <SheetFooter className="border-t px-5 py-3 flex-row items-center justify-between gap-2">
            <div>
              {editing && !editing.fresh && (
                <Button
                  type="button"
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    const h = editing.host;
                    setEditing(null);
                    setRemoving(h);
                  }}
                >
                  删除
                </Button>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>
                取消
              </Button>
              <Button type="button" size="sm" disabled={busy} onClick={save}>
                {busy ? "保存中…" : "保存"}
              </Button>
            </div>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <ConfirmDialog
        open={Boolean(removing)}
        title={`删除镜像仓库凭据 ${removing}？`}
        onCancel={() => setRemoving(null)}
        onConfirm={confirmDelete}
      />
    </div>
  );
}

export function SecurityPage() {
  const [sp, setSp] = useSearchParams();
  const raw = sp.get("tab") ?? "secrets";
  const tab: "secrets" | "tokens" | "external-creds" =
    raw === "tokens"
      ? "tokens"
      : raw === "external-creds" || raw === "accounts" || raw === "registries"
        ? "external-creds"
        : "secrets";
  const secretSub = raw === "vars" || sp.get("sub") === "vars" ? "vars" : "secrets";
  const extSub = raw === "registries" || sp.get("sub") === "registries" ? "registries" : "accounts";

  const setTab = (next: "secrets" | "tokens" | "external-creds") => {
    setSp(next === "secrets" ? {} : { tab: next }, { replace: true });
  };

  const secretsPoll = usePoll<SecretView[]>(tab === "secrets" ? "/api/secrets" : null, 30000);
  const varsPoll = usePoll<VarView[]>(tab === "secrets" ? "/api/vars" : null, 30000);
  const secCount = secretsPoll.data
    ? secretsPoll.data.filter((x) => !x.system && !x.managed).length
    : null;
  const varCount = varsPoll.data ? varsPoll.data.length : null;

  return (
    <div className="space-y-5">
      <PageHeader title="凭据与密钥">
        <Tabs value={tab} onValueChange={(v) => setTab(v as "secrets" | "tokens" | "external-creds")}>
          <TabsList>
            <TabsTrigger value="secrets">密钥与变量</TabsTrigger>
            <TabsTrigger value="tokens">访问令牌</TabsTrigger>
            <TabsTrigger value="external-creds">外部凭据</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab}>
        <TabsContent value="secrets" className="mt-0 space-y-3">
          {(() => {
            const subSwitch = (
              <Segmented
                value={secretSub}
                onChange={(v) => setSp(v === "secrets" ? {} : { tab: "secrets", sub: v }, { replace: true })}
                options={[
                  ["secrets", secCount != null ? `加密密钥库（${secCount}）` : "加密密钥库"],
                  ["vars", varCount != null ? `全局变量（${varCount}）` : "全局变量"],
                ]}
              />
            );
            return secretSub === "secrets" ? (
              <Secrets poll={secretsPoll} toolbarPrefix={subSwitch} />
            ) : (
              <VarsPanel poll={varsPoll} toolbarPrefix={subSwitch} />
            );
          })()}
        </TabsContent>
        <TabsContent value="tokens" className="mt-0">
          <Tokens />
        </TabsContent>
        <TabsContent value="external-creds" className="mt-0 space-y-3">
          {(() => {
            const extSwitch = (
              <Segmented
                value={extSub}
                onChange={(v) => setSp({ tab: "external-creds", sub: v }, { replace: true })}
                options={[
                  ["accounts", "厂商账号"],
                  ["registries", "镜像仓库"],
                ]}
              />
            );
            return extSub === "accounts" ? (
              <Accounts toolbarPrefix={extSwitch} />
            ) : (
              <RegistriesPanel toolbarPrefix={extSwitch} />
            );
          })()}
        </TabsContent>
      </Tabs>
    </div>
  );
}
