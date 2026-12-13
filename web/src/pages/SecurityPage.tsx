import { useState } from "react";
import { PencilIcon, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { CopyButton, ErrorNote, ago } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { ConfirmDialog } from "@/components/kit";
import { PageHeader } from "@/components/PageHeader";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Accounts } from "@/pages/settings/accounts";
import { ExternalServices } from "@/pages/settings/external-status";
import { Secrets } from "@/pages/settings/secrets";
import { ShareDomains } from "@/pages/settings/share-domains";
import { Tokens } from "@/pages/settings/tokens";
import type { VarView } from "@/types";

type SecTab = "secrets" | "vars" | "tokens" | "external-creds" | "registries";
const TABS: SecTab[] = ["secrets", "vars", "tokens", "external-creds", "registries"];

interface RegistryCredRow {
  host: string;
  username: string;
  secret: string;
  secret_exists: boolean;
  created_at: string;
  updated_at: string;
}

function VarsPanel() {
  const actions = useActions();
  const { data, error, refresh } = usePoll<VarView[]>("/api/vars", 30000);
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
      <div className="flex flex-wrap items-center justify-between gap-2">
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
        empty={<EmptyState title="暂无公开变量" description="服务配置可通过 {{变量名}} 引用明文变量" />}
        cols={[
          { key: "name", header: "变量名", cell: (v) => <span className="font-mono font-medium">{v.name}</span> },
          {
            key: "value",
            header: "值",
            cell: (v) => (
              <div className="flex items-center gap-2">
                <code className="max-w-md truncate text-xs">{v.value}</code>
                <CopyButton text={v.value} />
              </div>
            ),
          },
          {
            key: "op",
            header: "",
            right: true,
            bare: true,
            cell: (v) => (
              <div className="inline-flex gap-1">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`编辑 ${v.name}`}
                  onClick={() => setEditing({ name: v.name, value: v.value, fresh: false })}
                >
                  <PencilIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`删除 ${v.name}`}
                  onClick={() => remove(v.name)}
                >
                  <Trash2Icon className="size-3.5 text-muted-foreground" />
                </Button>
              </div>
            ),
          },
        ]}
      />

      <Dialog open={Boolean(editing)} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{editing?.fresh ? "添加公开变量" : `编辑变量 ${editing?.name}`}</DialogTitle>
          </DialogHeader>
          {editing && (
            <div className="space-y-3 text-sm">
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
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditing(null)}>
              取消
            </Button>
            <Button type="button" onClick={save}>
              预览改动
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function RegistriesPanel() {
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
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-muted-foreground">
          私有镜像仓库拉取凭据（密码引用「应用密钥」里的密钥名）
        </span>
        <Button
          type="button"
          size="sm"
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
          {
            key: "op",
            header: "",
            right: true,
            bare: true,
            cell: (r) => (
              <div className="inline-flex gap-1">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`编辑 ${r.host}`}
                  onClick={() =>
                    setEditing({
                      host: r.host,
                      username: r.username,
                      secret: r.secret,
                      fresh: false,
                    })
                  }
                >
                  <PencilIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`删除 ${r.host}`}
                  onClick={() => setRemoving(r.host)}
                >
                  <Trash2Icon className="size-3.5 text-muted-foreground" />
                </Button>
              </div>
            ),
          },
        ]}
      />

      <Dialog open={Boolean(editing)} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{editing?.fresh ? "添加镜像仓库凭据" : `编辑 ${editing?.host}`}</DialogTitle>
          </DialogHeader>
          {editing && (
            <div className="space-y-3 text-sm">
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
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditing(null)}>
              取消
            </Button>
            <Button type="button" disabled={busy} onClick={save}>
              {busy ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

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
  const raw = sp.get("tab") as SecTab | string | null;
  const normalized = raw === "accounts" ? "external-creds" : raw;
  const tab: SecTab =
    normalized && (TABS as readonly string[]).includes(normalized)
      ? (normalized as SecTab)
      : "secrets";

  const setTab = (next: SecTab) => {
    setSp(next === "secrets" ? {} : { tab: next }, { replace: true });
  };

  return (
    <div className="space-y-4">
      <PageHeader title="凭据与密钥">
        <Tabs value={tab} onValueChange={(v) => setTab(v as SecTab)}>
          <TabsList>
            <TabsTrigger value="secrets">密钥</TabsTrigger>
            <TabsTrigger value="vars">公开变量</TabsTrigger>
            <TabsTrigger value="tokens">访问令牌</TabsTrigger>
            <TabsTrigger value="external-creds">厂商账号</TabsTrigger>
            <TabsTrigger value="registries">镜像仓库</TabsTrigger>
          </TabsList>
        </Tabs>
      </PageHeader>

      <Tabs value={tab}>
        <TabsContent value="secrets" className="mt-0">
          <Secrets />
        </TabsContent>
        <TabsContent value="vars" className="mt-0">
          <VarsPanel />
        </TabsContent>
        <TabsContent value="tokens" className="mt-0">
          <Tokens />
        </TabsContent>
        <TabsContent value="external-creds" className="mt-0 space-y-6">
          <Accounts />
          <ExternalServices />
          <ShareDomains />
        </TabsContent>
        <TabsContent value="registries" className="mt-0">
          <RegistriesPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}
