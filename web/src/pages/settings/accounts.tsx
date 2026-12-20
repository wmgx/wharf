import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CloudIcon, KeyRoundIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { ago, CardsSkeleton, ErrorNote, Notice } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Field, toName } from "@/components/fields";
import { ConfirmDialog, Facts } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { AccountView } from "@/types";
import { EdgeImport } from "../edge-import";

export function Accounts({ toolbarPrefix }: { toolbarPrefix?: React.ReactNode } = {}) {
  const { data, error, refresh } = usePoll<AccountView[]>(
    "/api/accounts",
    30000,
  );
  const [params, setParams] = useSearchParams();
  const [addingNow, setAdding] = useState(false);
  const adding = addingNow || params.get("add") === "account";
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [importing, setImporting] = useState<string | null>(null);

  const active = selectedName ? (data ?? []).find((a) => a.name === selectedName) ?? null : null;

  const rediscover = async (name: string) => {
    setBusy(name);
    try {
      const a = await api.post<AccountView>(
        `/api/accounts/${encodeURIComponent(name)}/discover`,
        {},
      );
      toast.success(`${name}：发现 ${a.zones.length} 个域名`);
      refresh();
    } catch (e) {
      toast.error(`重新发现失败`, { description: (e as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const remove = async (name: string) => {
    setRemoving(null);
    try {
      await api.del(`/api/accounts/${encodeURIComponent(name)}`);
      toast.success(`已删除账号 ${name}`);
      if (selectedName === name) setSelectedName(null);
      refresh();
    } catch (e) {
      toast.error(`删除 ${name} 失败`, { description: (e as Error).message });
    }
  };

  const cols: Col<AccountView>[] = [
    {
      key: "name",
      header: "账号",
      cell: (a) => (
        <div className="flex items-center gap-2.5">
          <span className="grid size-7 shrink-0 place-items-center rounded-md border bg-muted text-muted-foreground">
            <KeyRoundIcon className="size-3.5" />
          </span>
          <div className="min-w-0">
            <div className="font-medium">{a.name}</div>
            <div className="font-mono text-xs text-muted-foreground">{a.kind}</div>
          </div>
        </div>
      ),
    },
    {
      key: "token",
      header: "凭证",
      show: "hidden sm:table-cell",
      cell: (a) => <span className="font-mono text-xs text-muted-foreground">{a.token}</span>,
    },
    {
      key: "zones",
      header: "域名",
      cell: (a) =>
        a.zones.length ? (
          <div className="flex flex-wrap gap-1">
            {a.zones.map((z) => (
              <Badge key={z} variant="secondary" className="font-mono font-normal">
                {z}
              </Badge>
            ))}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">无</span>
        ),
    },
    {
      key: "updated",
      header: "更新时间",
      right: true,
      cell: (a) => <span className="text-xs text-muted-foreground">{ago(a.updated_at)}</span>,
    },
  ];

  return (
    <div className="space-y-3">
      <ErrorNote error={error} />
      {!data ? (
        <CardsSkeleton count={1} />
      ) : (
        <DataTable
          fill
          title={toolbarPrefix ?? `厂商账号（${data.length}）`}
          actions={
            <Button size="sm" onClick={() => setAdding(true)}>
              <PlusIcon />
              添加账号
            </Button>
          }
          rows={data}
          rowKey={(a) => a.name}
          cols={cols}
          onRowClick={(a) => setSelectedName(a.name)}
          empty="还没有厂商账号"
        />
      )}
      <Sheet open={!!active} onOpenChange={(o) => !o && setSelectedName(null)}>
        <SheetContent className="w-full sm:max-w-md overflow-y-auto overflow-x-hidden p-5">
          {active && (
            <div className="flex flex-col gap-5">
              <SheetHeader className="p-0">
                <SheetTitle>{active.name}</SheetTitle>
              </SheetHeader>
              <Facts
                items={[
                  ["类型", <span className="font-mono text-xs">{active.kind}</span>],
                  ["凭证", <span className="font-mono text-xs">{active.token}</span>],
                  [
                    "发现域名",
                    active.zones.length ? (
                      <div className="flex flex-wrap gap-1.5">
                        {active.zones.map((z) => (
                          <Badge key={z} variant="secondary" className="font-mono font-normal">
                            {z}
                          </Badge>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">没有发现域名</span>
                    ),
                  ],
                  ["更新时间", ago(active.updated_at)],
                ]}
              />
              {active.warnings?.map((w) => (
                <Notice key={w} kind="warn">{w}</Notice>
              ))}
              <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                {active.kind === "cloudflare" && (
                  <Button size="sm" variant="outline" onClick={() => setImporting(active.name)}>
                    <CloudIcon />
                    Workers / Pages
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy === active.name}
                  onClick={() => rediscover(active.name)}
                >
                  <RefreshCwIcon className={busy === active.name ? "animate-spin" : undefined} />
                  重新发现
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto text-destructive hover:text-destructive"
                  onClick={() => setRemoving(active.name)}
                >
                  <Trash2Icon />
                  删除
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
      {importing && (
        <EdgeImport account={importing} onClose={() => setImporting(null)} />
      )}
      {adding && (
        <AddAccount
          taken={(data ?? []).map((a) => a.name)}
          onClose={() => {
            setAdding(false);
            setParams({});
          }}
          onAdded={() => {
            setAdding(false);
            setParams({});
            refresh();
          }}
        />
      )}
      <ConfirmDialog open={!!removing} title={`删除账号 ${removing}？`} onCancel={() => setRemoving(null)} onConfirm={() => removing && remove(removing)}>只删除 Wharf 保存的 token。</ConfirmDialog>
    </div>
  );
}

/** 只在打开时挂载，关掉就丢弃输入的 token。 */
function AddAccount({
  taken,
  onClose,
  onAdded,
}: {
  taken: string[];
  onClose: () => void;
  onAdded: () => void;
}) {
  const [name, setName] = useState(() => (taken.includes("cf") ? "" : "cf"));
  const [token, setToken] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const a = await api.post<AccountView>("/api/accounts", {
        name,
        kind: "cloudflare",
        token: token.trim(),
      });
      setToken("");
      toast.success(`已添加 ${a.name}`, {
        description: a.zones.length
          ? `发现域名：${a.zones.join("、")}`
          : "没有发现域名，检查 token 权限",
      });
      onAdded();
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined}>
        <DialogHeader>
          <DialogTitle>添加 Cloudflare 账号</DialogTitle>
        </DialogHeader>
        <div className="grid gap-4">
          <Field label="名称" htmlFor="acc-name">
            <Input
              id="acc-name"
              value={name}
              onChange={(e) => setName(toName(e.target.value))}
            />
          </Field>
          <Field
            label="API token"
            htmlFor="acc-token"
            help={
              <>
                权限：Zone.DNS 编辑、Zone 读取；可选 Cloudflare Tunnel、Workers
                Scripts、Cloudflare Pages、Workers Routes 编辑
              </>
            }
          >
            <Input
              id="acc-token"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              className="font-mono"
            />
          </Field>
          {name && taken.includes(name) && (
            <Notice kind="warn">会替换同名账号的 token</Notice>
          )}
          <ErrorNote error={error} />
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button disabled={!name || !token.trim() || saving} onClick={save}>
            {saving ? "验证中…" : "保存"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
