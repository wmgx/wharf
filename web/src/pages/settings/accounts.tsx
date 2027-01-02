import { useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { CloudIcon, PlusIcon, RefreshCwIcon, Trash2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { MachinePrice } from "@/components/CloudPrice";
import { ago, CardsSkeleton, ErrorNote, Notice } from "@/components/common";
import { DataTable, type Col } from "@/components/DataTable";
import { Field, Segmented, toName } from "@/components/fields";
import { ConfirmDialog, Facts } from "@/components/kit";
import { ProviderIcon } from "@/components/ProviderIcon";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { accountLabel } from "@/lib/accountLabel";
import { useStatus } from "@/status";
import type { AccountView } from "@/types";
import type { CloudPoint } from "@/types.gen";
import { EdgeImport } from "../edge-import";
import { AliyunConnect, AliyunDetails, AliyunDialog, type AliyunGroup, aliyunGroups } from "../server/aliyun";
import {
  AccountInventory,
  GoogleConnect,
  GoogleDialog,
  RemoveCloudAccount,
} from "../server/cloud";
import { addPoint, gcpPoints, useCloudPermissions } from "../server/cloud-points";

type AccountKind = "cloudflare" | "gcp" | "aliyun";

function providerName(kind: string) {
  if (kind === "gcp") return "Google Cloud";
  if (kind === "aliyun") return "阿里云";
  return kind === "cloudflare" ? "Cloudflare" : kind;
}

type PendingProject = {
  kind: "gcp";
  project: string;
  servers: { name: string; zone: string; machine?: string | null }[];
};

type AccountRow = AccountView | PendingProject | AliyunGroup;

function cloudLink(account?: string, quote?: URLSearchParams) {
  const next = new URLSearchParams({ add: "cloud" });
  if (account) next.set("account", account);
  for (const key of ["region", "machine"]) {
    const value = quote?.get(key);
    if (value) next.set(key, value);
  }
  return `/servers?${next}`;
}

function CloudPermissionsName({ account }: { account: AccountView }) {
  const { label } = useCloudPermissions(account);
  return <>{account.display_name && `${providerName(account.kind)} · `}{label}</>;
}

function accountSummary(a: AccountRow) {
  if ("servers" in a) return `待关联 · 已识别 ${a.servers.length} 台`;
  if (a.kind === "gcp" || a.kind === "aliyun") return <CloudPermissionsName key={a.updated_at} account={a} />;
  return providerName(a.kind);
}

function AccountHeader({ account, label, refresh }: { account: AccountView; label: string; refresh: () => void }) {
  const [draft, setDraft] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const save = async () => {
    setSaving(true);
    try {
      await api.post(`/api/accounts/${encodeURIComponent(account.name)}/rename`, { display_name: draft });
      refresh();
      setDraft(null);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  };
  return (
    <SheetHeader className="p-0">
      <div className="flex items-center gap-2 pr-6">
        <SheetTitle className="min-w-0 wrap-anywhere">{label}</SheetTitle>
        {draft === null && (
          <Button variant="outline" size="xs" onClick={() => setDraft(account.display_name ?? "")}>改名</Button>
        )}
      </div>
      {draft !== null && (
        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); void save(); }}>
          <Field label="显示名" htmlFor="account-label" help="最多 48 个字符，留空恢复默认">
            <Input id="account-label" autoFocus value={draft} disabled={saving} onChange={(e) => setDraft(e.target.value)} />
          </Field>
          <div className="flex justify-end gap-2">
            <Button type="button" size="sm" variant="ghost" disabled={saving} onClick={() => setDraft(null)}>取消</Button>
            <Button size="sm" disabled={saving || [...draft.trim()].length > 48}>保存</Button>
          </div>
        </form>
      )}
    </SheetHeader>
  );
}

export function Accounts({ toolbarPrefix }: { toolbarPrefix?: React.ReactNode } = {}) {
  const { status } = useStatus();
  const { data, error, refresh } = usePoll<AccountView[]>(
    "/api/accounts?all=true",
    30000,
  );
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const [addingNow, setAdding] = useState(false);
  const addParam = params.get("add");
  const initialKind: AccountKind = addParam === "gcp" || addParam === "aliyun" ? addParam : "cloudflare";
  const adding = addingNow || addParam === "account" || initialKind !== "cloudflare";
  const [removing, setRemoving] = useState<AccountView | null>(null);
  const [linking, setLinking] = useState<AliyunGroup>();
  const [connect, setConnect] = useState<{ initial: CloudPoint[]; current?: CloudPoint[] }>();
  const [busy, setBusy] = useState<string | null>(null);
  const [importing, setImporting] = useState<AccountView | null>(null);

  const projects = new Map<string, PendingProject>();
  for (const server of status?.servers ?? []) {
    const identity = server.report?.gcp;
    if (!identity || data?.some((a) => a.kind === "gcp" && a.project === identity.project)) continue;
    const { project, zone } = identity;
    const group: PendingProject = projects.get(project) ?? { kind: "gcp", project, servers: [] };
    group.servers.push({ name: server.name, zone, machine: server.report?.gcp_machine_type });
    projects.set(project, group);
  }
  const pendingAliyun = [...aliyunGroups(status?.servers ?? []).values()].filter(
    (group) => !data?.some((a) => a.kind === "aliyun" && a.account_id === group.account_id),
  );
  const active = data?.find((a) => a.name === params.get("account"));
  const permission = useCloudPermissions(active?.kind === "gcp" ? active : undefined);
  const pending = data && !active ? projects.get(params.get("project") ?? "") : undefined;
  const select = (choice: Record<string, string> = {}) => setParams({ tab: "external-creds", ...choice }, { replace: true });

  const closeAdd = () => {
    setAdding(false);
    if (!addParam) return;
    if (params.get("from") === "create") {
      navigate(cloudLink(undefined, params), { replace: true });
      return;
    }
    const next = new URLSearchParams(params);
    next.delete("add");
    next.delete("method");
    setParams(next, { replace: true });
  };

  const rediscover = async (name: string) => {
    setBusy(name);
    try {
      const a = await api.post<AccountView>(
        `/api/accounts/${encodeURIComponent(name)}/discover`,
        {},
      );
      if (a.kind === "gcp") toast.success(`${accountLabel(a, data)} · 项目 ${a.project || "已更新"}`);
      if (a.kind === "cloudflare") toast.success(`${accountLabel(a)} · 发现 ${a.zones.length} 个域名`);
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
      toast.success(`已删除账号 ${accountLabel(name, data)}`);
      if (active?.name === name) select();
      refresh();
    } catch (e) {
      toast.error(`删除 ${accountLabel(name, data)} 失败`, { description: (e as Error).message });
    }
  };

  const cols: Col<AccountRow>[] = [
    {
      key: "name",
      header: "账号",
      cell: (a) => (
        <div className="flex items-center gap-2.5">
          <span className="grid size-7 shrink-0 place-items-center rounded-md border bg-muted text-muted-foreground">
            <ProviderIcon kind={a.kind} />
          </span>
          <div className="min-w-0">
            <div className="font-medium wrap-anywhere">{"servers" in a ? providerName(a.kind) : accountLabel(a, data)}</div>
            <div className="text-xs text-muted-foreground">{accountSummary(a)}</div>
          </div>
        </div>
      ),
    },
    {
      key: "token",
      header: "凭证",
      show: "hidden sm:table-cell",
      cell: (a) => <span className="font-mono text-xs text-muted-foreground">{"servers" in a ? "未授权" : a.federation ? "免密钥" : a.token}</span>,
    },
    {
      key: "zones",
      header: "域名 / 项目 / 账号 ID",
      cell: (a) =>
        "servers" in a || a.kind !== "cloudflare" ? (
          <span className="font-mono text-xs text-muted-foreground">
            {(a.kind === "aliyun" ? a.account_id : "project" in a && a.project) || "—"}
          </span>
        ) : a.zones.length ? (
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
      cell: (a) => "servers" in a ? <span className="text-primary">关联账号</span> : <span className="text-xs text-muted-foreground">{ago(a.updated_at)}</span>,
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
          rows={[...data, ...projects.values(), ...pendingAliyun]}
          rowKey={(a) => {
            if (!("servers" in a)) return a.name;
            return a.kind === "aliyun" ? `aliyun/${a.account_id}` : `project/${a.project}`;
          }}
          cols={cols}
          onRowClick={(a) => {
            if (!("servers" in a)) select({ account: a.name });
            else if (a.kind === "aliyun") setLinking(a);
            else select({ project: a.project });
          }}
          empty="还没有厂商账号"
        />
      )}
      <Sheet open={!!active || !!pending} onOpenChange={(o) => !o && select()}>
        <SheetContent aria-describedby={undefined} className="w-full sm:max-w-md overflow-y-auto overflow-x-hidden p-5">
          {pending && (
            <>
              <SheetHeader className="p-0">
                <SheetTitle>Google Cloud</SheetTitle>
                <div className="text-meta text-muted-foreground">{pending.project} · 未授权</div>
              </SheetHeader>
              <h3 className="mt-3 text-body font-medium">Agent 已识别的服务器 · {pending.servers.length} 台</h3>
              <div className="divide-y rounded-xl border px-4">
                {pending.servers.map(({ name, zone, machine }) => (
                  <div key={name} className="space-y-1.5 py-3">
                    <Link to={`/servers/${encodeURIComponent(name)}`} className="flex flex-wrap justify-between gap-1 text-body hover:text-primary">
                      <span className="font-mono font-medium">{name}</span>
                      <span className="text-meta text-muted-foreground">{zone}</span>
                    </Link>
                    {machine && (
                      <div className="flex flex-wrap justify-between gap-1 text-meta text-muted-foreground">
                        <span>{machine}</span><MachinePrice zone={zone} machine={machine} />
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <Button className="self-end" onClick={() => select({ project: pending.project, add: "gcp" })}>
                关联 Google Cloud 账号
              </Button>
            </>
          )}
          {active && (
            <div className="flex flex-col gap-5">
              <AccountHeader key={active.name} account={active} label={accountLabel(active, data)} refresh={refresh} />
              {active.kind === "aliyun" ? (
                <AliyunDetails key={active.name} account={active} refresh={refresh} />
              ) : <Facts
                items={[
                  ["账号标识", <span className="font-mono text-xs wrap-anywhere">{active.name}</span>],
                  ["厂商", providerName(active.kind)],
                  ...(active.kind === "gcp"
                    ? ([
                        ["项目", <span className="font-mono text-xs">{active.project || "—"}</span>],
                        ["权限", permission.label],
                      ] as [string, React.ReactNode][])
                    : []),
                  ["凭证", <span className="font-mono text-xs">{active.federation ? "免密钥" : active.token}</span>],
                  ...(active.kind === "cloudflare"
                    ? ([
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
                      ] as [string, React.ReactNode][])
                    : []),
                  ["更新时间", ago(active.updated_at)],
                ]}
              />}
              {active.warnings?.map((w) => (
                <Notice key={w} kind="warn">{w}</Notice>
              ))}
              {active.kind === "gcp" && (
                <AccountInventory
                  key={active.updated_at}
                  account={active.name}
                  permission={permission}
                  onUpgrade={(granted) => {
                    const current = permission.granted ?? granted;
                    setConnect({ initial: addPoint(current, "firewall", gcpPoints), current });
                  }}
                />
              )}
              <div className="flex flex-wrap items-center gap-2 border-t pt-4">
                {active.kind === "gcp" && (
                  <>
                    <Button asChild size="sm">
                      <Link to={cloudLink(active.name)}><PlusIcon />新建云服务器</Link>
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={permission.loading || !permission.granted}
                      onClick={() => permission.granted && setConnect({
                        initial: permission.granted,
                        current: permission.granted,
                      })}
                    >
                      更改权限
                    </Button>
                  </>
                )}
                {active.kind === "cloudflare" && (
                  <Button size="sm" variant="outline" onClick={() => setImporting(active)}>
                    <CloudIcon />
                    Workers / Pages
                  </Button>
                )}
                {(active.kind === "gcp" || active.kind === "cloudflare") && <Button
                  size="sm"
                  variant="outline"
                  disabled={busy === active.name}
                  onClick={() => rediscover(active.name)}
                >
                  <RefreshCwIcon className={busy === active.name ? "animate-spin" : undefined} />
                  重新发现
                </Button>}
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto text-destructive hover:text-destructive"
                  onClick={() => setRemoving(active)}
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
      {linking && (
        <AliyunDialog accountId={linking.account_id} server={linking.servers[0]} onClose={() => setLinking(undefined)}
          onConnected={(a) => { setLinking(undefined); select({ account: a.name }); refresh(); }} />
      )}
      {connect && active?.kind === "gcp" && (
        <GoogleDialog
          account={active}
          currentPoints={permission.granted ?? connect.current}
          initialPoints={connect.initial}
          permissionsError={permission.error}
          onRetryPermissions={() => void permission.refresh()}
          onClose={() => setConnect(undefined)}
          onConnected={() => { setConnect(undefined); void permission.refresh(); refresh(); }}
        />
      )}
      {adding && (
        <AddAccount
          initialKind={initialKind}
          project={initialKind === "gcp" ? params.get("project") ?? undefined : undefined}
          initialFile={params.get("method") === "json"}
          accounts={data ?? []}
          onClose={closeAdd}
          onAdded={(account) => {
            if (params.get("from") === "create" && account.kind === "gcp") {
              navigate(cloudLink(account.name, params), { replace: true });
              return;
            }
            setAdding(false);
            if (account.kind === "gcp" || account.kind === "aliyun") select({ account: account.name });
            else closeAdd();
            refresh();
          }}
        />
      )}
      {removing && (removing.kind === "aliyun" || removing.federation ? (
        <RemoveCloudAccount name={removing.name} label={accountLabel(removing, data)}
          link={removing.kind === "aliyun" ? "打开阿里云 Cloud Shell" : "打开 Google Cloud Shell"}
          onCancel={() => setRemoving(null)} onConfirm={() => remove(removing.name)} />
      ) : (
        <ConfirmDialog open title={`删除账号 ${accountLabel(removing, data)}？`} onCancel={() => setRemoving(null)} onConfirm={() => remove(removing.name)}>
          只删除 Wharf 保存的凭证。{removing.kind === "gcp" && "云端授权需另外撤销。"}
        </ConfirmDialog>
      ))}
    </div>
  );
}

/** 只在打开时挂载，关掉即丢弃输入的凭据，不落盘不打印。 */
function AddAccount({
  initialKind = "cloudflare",
  initialFile,
  project,
  accounts,
  onClose,
  onAdded,
}: {
  initialKind?: AccountKind;
  initialFile: boolean;
  project?: string;
  accounts: AccountView[];
  onClose: () => void;
  onAdded: (account: AccountView) => void;
}) {
  const taken = accounts.map((a) => a.name);
  const [kind, setKind] = useState<AccountKind>(initialKind);
  const [file, setFile] = useState(initialFile);
  const connecting = kind === "aliyun" || (kind === "gcp" && !file);
  const [name, setName] = useState(() => {
    const def = initialKind === "cloudflare" ? "cf" : initialKind;
    return taken.includes(def) ? "" : def;
  });
  const [nameEdited, setNameEdited] = useState(false);
  const [token, setToken] = useState("");
  const [gcpFileName, setGcpFileName] = useState("");
  const [gcpMeta, setGcpMeta] = useState<{ project?: string; email?: string } | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const resetCredential = () => {
    setFile(false);
    setToken("");
    setGcpFileName("");
    setGcpMeta(null);
    setFileError(null);
    setError(null);
    if (fileRef.current) fileRef.current.value = "";
  };

  const switchKind = (next: AccountKind) => {
    if (saving || next === kind) return;
    setKind(next);
    resetCredential();
    if (!nameEdited) {
      const def = next === "cloudflare" ? "cf" : next;
      setName(taken.includes(def) ? "" : def);
    }
  };

  const onFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    setToken("");
    setError(null);
    setFileError(null);
    setGcpMeta(null);
    if (!file) {
      setToken("");
      setGcpFileName("");
      return;
    }
    setGcpFileName(file.name);
    if (file.size > 32768) {
      setFileError("密钥文件超过 32 KB");
      return;
    }
    try {
      const text = (await file.text()).trim();
      if (fileRef.current?.files?.[0] !== file) return;
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        setToken("");
        setFileError("文件不是有效的服务账号 JSON 对象");
        return;
      }
      const obj = parsed as Record<string, unknown>;
      if (obj.type !== "service_account" || !obj.project_id || !obj.private_key || !obj.client_email) {
        setFileError("不是 Google Cloud 服务账号密钥");
        return;
      }
      if (project && obj.project_id !== project) {
        setFileError(`密钥所属项目与 ${project} 不一致`);
        return;
      }
      setToken(text);
      setGcpMeta({
        project: typeof obj.project_id === "string" ? obj.project_id : undefined,
        email: typeof obj.client_email === "string" ? obj.client_email : undefined,
      });
    } catch {
      setToken("");
      if (fileRef.current?.files?.[0] === file) setFileError("文件不是有效的 JSON");
    }
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const a = await api.post<AccountView>("/api/accounts", {
        name,
        kind,
        token: token.trim(),
      });
      setToken("");
      setGcpFileName("");
      setGcpMeta(null);
      if (fileRef.current) fileRef.current.value = "";
      let description;
      if (a.kind === "gcp" && a.project) description = `项目：${a.project}`;
      if (a.kind === "cloudflare") {
        description = a.zones.length ? `发现域名：${a.zones.join("、")}` : "没有发现域名，检查 token 权限";
      }
      toast.success(`已添加 ${accountLabel(a, accounts)}`, { description });
      onAdded(a);
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };

  const canSave = Boolean(name && token.trim() && !fileError && !saving);

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="grid-cols-1">
        <DialogHeader>
          <DialogTitle>{kind === "aliyun" ? "关联阿里云账号" : connecting ? "关联 Google Cloud 账号" : "添加厂商账号"}</DialogTitle>
        </DialogHeader>
        <div className="grid min-w-0 grid-cols-1 gap-4">
          {project ? (
            !connecting && <div className="text-xs text-muted-foreground wrap-anywhere">Google Cloud · {project}</div>
          ) : (
            <Field label="厂商类型">
              <Segmented value={kind} onChange={switchKind} options={[["cloudflare", "Cloudflare"], ["gcp", "Google Cloud"], ["aliyun", "阿里云"]]} />
            </Field>
          )}
          {kind === "gcp" && connecting && <GoogleConnect project={project} accounts={accounts} onConnected={onAdded} />}
          {!connecting && <Field label="名称" htmlFor="acc-name">
            <Input
              id="acc-name"
              value={name}
              onChange={(e) => {
                setNameEdited(true);
                setName(toName(e.target.value));
              }}
            />
          </Field>}
          {kind === "aliyun" ? (
            <AliyunConnect accounts={accounts} onConnected={onAdded} />
          ) : connecting ? (
            <Button variant="link" size="sm" className="justify-self-start px-0" onClick={() => setFile(true)}>其他方式</Button>
          ) : kind === "cloudflare" ? (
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
          ) : (
            <Field label="服务账号密钥文件 (.json)" htmlFor="acc-gcp-file">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileRef}
                  id="acc-gcp-file"
                  type="file"
                  accept=".json,application/json"
                  onChange={onFileChange}
                  className="hidden"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => fileRef.current?.click()}
                >
                  <UploadIcon className="size-3.5" />
                  选择 JSON 文件
                </Button>
                <span className="font-mono text-xs text-muted-foreground truncate">
                  {gcpFileName || "未选择文件"}
                </span>
              </div>
              {gcpMeta && (gcpMeta.project || gcpMeta.email) && (
                <div className="mt-1 space-y-0.5 rounded-md border bg-muted/40 px-2.5 py-1.5 font-mono text-xs text-muted-foreground">
                  {gcpMeta.project && <div>项目 {gcpMeta.project}</div>}
                  {gcpMeta.email && <div className="truncate">{gcpMeta.email}</div>}
                </div>
              )}
              {fileError && <p className="text-xs text-destructive">{fileError}</p>}
            </Field>
          )}
          {!connecting && name && taken.includes(name) && (
            <Notice kind="warn">会替换同名账号的凭证</Notice>
          )}
          <ErrorNote error={error} />
        </div>
        {!connecting && <DialogFooter>
          {kind === "gcp" && <Button variant="ghost" disabled={saving} onClick={resetCredential}>免密钥关联</Button>}
          <Button variant="ghost" onClick={onClose}>
            取消
          </Button>
          <Button disabled={!canSave} onClick={save}>
            {saving ? "验证中…" : "保存"}
          </Button>
        </DialogFooter>}
      </DialogContent>
    </Dialog>
  );
}
