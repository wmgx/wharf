import { useMemo, useState } from "react";
import { PlusIcon, RefreshCwIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote } from "@/components/common";
import { DataTable } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { Field } from "@/components/fields";
import { StatusBadge } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { accountLabel } from "@/lib/accountLabel";
import { PLAN_ACTION_META, formatPlanAddress } from "@/lib/planDisplay";
import type {
  AccountView,
  DnsDiscoverItem,
  DnsDiscoverResponse,
  DnsRecordView,
  ManagedDnsSpec,
  ManagedDnsType,
  Plan,
} from "@/types";

const RECORD_TYPES: ManagedDnsType[] = ["A", "AAAA", "CNAME", "TXT", "MX", "SRV"];

function makeId(hostname: string, type: ManagedDnsType): string {
  return `${hostname.trim().toLowerCase()}-${type.toLowerCase()}`;
}

export function DomainDnsPanel() {
  const actions = useActions();
  const { data: records, error, refresh } = usePoll<DnsRecordView[]>("/api/dns", 30000);
  const { data: accounts } = usePoll<AccountView[]>("/api/accounts", 60000);

  const [search, setSearch] = useState("");
  const [account, setAccount] = useState("all");
  const [zone, setZone] = useState("all");

  // 发现远端 DNS 记录
  const [discovering, setDiscovering] = useState(false);
  const [discovered, setDiscovered] = useState<DnsDiscoverResponse | null>(null);

  // 单条编辑/新增
  const [editing, setEditing] = useState<{
    id: string;
    isNew: boolean;
    hostname: string;
    type: ManagedDnsType;
    content: string;
    ttl: string;
    proxied: boolean;
    priority: string;
    weight: string;
    port: string;
  } | null>(null);

  // 迁移 DNS 区域
  const [migrateOpen, setMigrateOpen] = useState(false);
  const [fromZone, setFromZone] = useState("");
  const [toZone, setToZone] = useState("");
  const [onlyHosts, setOnlyHosts] = useState("");
  const [excludeHosts, setExcludeHosts] = useState("");
  const [includeDns, setIncludeDns] = useState(true);
  const [noRedirect, setNoRedirect] = useState(false);
  const [migrating, setMigrating] = useState(false);
  const [migratePlan, setMigratePlan] = useState<Plan | null>(null);
  const [applyingPlan, setApplyingPlan] = useState(false);

  const zones = useMemo(
    () =>
      Array.from(
        new Set([
          ...(accounts ?? []).flatMap((a) => a.zones ?? []),
          ...(records ?? []).map((r) => r.zone).filter((z): z is string => Boolean(z)),
        ]),
      ).sort(),
    [accounts, records],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (records ?? []).filter((r) => {
      if (account !== "all" && r.account !== account) return false;
      if (zone !== "all" && r.zone !== zone) return false;
      if (!q) return true;
      return `${r.id} ${r.spec.hostname} ${r.spec.content} ${r.resolved_content ?? ""}`
        .toLowerCase()
        .includes(q);
    });
  }, [records, account, zone, search]);

  const runDiscover = async () => {
    setDiscovering(true);
    try {
      const res = await api.get<DnsDiscoverResponse>("/api/dns/discover");
      setDiscovered(res);
      if (!res.items.length) {
        toast.info("未发现未纳管的 DNS 记录");
      }
    } catch (e) {
      toast.error("扫描 DNS 记录失败", { description: (e as Error).message });
    } finally {
      setDiscovering(false);
    }
  };

  const openCreate = () =>
    setEditing({
      id: "",
      isNew: true,
      hostname: "",
      type: "A",
      content: "",
      ttl: "1",
      proxied: false,
      priority: "",
      weight: "",
      port: "",
    });

  const openEdit = (r: DnsRecordView) =>
    setEditing({
      id: r.id,
      isNew: false,
      hostname: r.spec.hostname,
      type: r.spec.type,
      content: r.spec.content,
      ttl: String(r.spec.ttl ?? 1),
      proxied: Boolean(r.spec.proxied),
      priority: r.spec.priority != null ? String(r.spec.priority) : "",
      weight: r.spec.weight != null ? String(r.spec.weight) : "",
      port: r.spec.port != null ? String(r.spec.port) : "",
    });

  const importDiscovered = (item: DnsDiscoverItem) => {
    const id = makeId(item.hostname, item.type);
    setEditing({
      id,
      isNew: true,
      hostname: item.hostname,
      type: item.type,
      content: item.content,
      ttl: String(item.ttl ?? 1),
      proxied: Boolean(item.proxied),
      priority: item.priority != null ? String(item.priority) : "",
      weight: item.weight != null ? String(item.weight) : "",
      port: item.port != null ? String(item.port) : "",
    });
  };

  const submitEdit = () => {
    if (!editing) return;
    const hostname = editing.hostname.trim().toLowerCase();
    const content = editing.content.trim();
    if (!hostname || !content) {
      toast.error("域名和解析值不能为空");
      return;
    }
    const id = editing.isNew
      ? editing.id.trim() || makeId(hostname, editing.type)
      : editing.id;
    const spec: ManagedDnsSpec = {
      hostname,
      type: editing.type,
      content,
      ttl: Number(editing.ttl) > 0 ? Number(editing.ttl) : 1,
      proxied: editing.proxied,
      ...(editing.priority ? { priority: Number(editing.priority) } : {}),
      ...(editing.weight ? { weight: Number(editing.weight) } : {}),
      ...(editing.port ? { port: Number(editing.port) } : {}),
    };
    setEditing(null);
    actions.plan({
      title: `${editing.isNew ? "添加" : "修改"} DNS 记录 ${hostname}`,
      changes: [{ op: "upsert_dns_record", id, spec }],
      onApplied: refresh,
    });
  };

  const removeRecord = (id: string, hostname: string) => {
    setEditing(null);
    actions.plan({
      title: `删除 DNS 记录 ${hostname}`,
      changes: [{ op: "remove_dns_record", id }],
      forceAlternative: { kind: "dns", name: id },
      onApplied: refresh,
    });
  };

  const previewMigrate = async () => {
    const from = fromZone.trim().toLowerCase();
    const to = toZone.trim().toLowerCase();
    if (!from || !to) {
      toast.error("请填写源根域名与目标根域名");
      return;
    }
    setMigrating(true);
    try {
      const splitTokens = (s: string) => s.trim().split(/[\s,]+/).filter(Boolean);
      const plan = await api.post<Plan>("/api/dns/migrate-zone", {
        from,
        to,
        only: splitTokens(onlyHosts),
        exclude: splitTokens(excludeHosts),
        include_dns: includeDns,
        no_redirect: noRedirect,
      });
      setMigrateOpen(false);
      setMigratePlan(plan);
    } catch (e) {
      toast.error("生成迁移计划失败", { description: (e as Error).message });
    } finally {
      setMigrating(false);
    }
  };

  const applyMigratePlan = async () => {
    if (!migratePlan) return;
    setApplyingPlan(true);
    try {
      const res = await api.apply(migratePlan.plan_id, migratePlan.needs_confirm ?? []);
      const pid = migratePlan.plan_id;
      setMigratePlan(null);
      actions.watch(res.run_id, `迁移 DNS 区域 (${pid})`);
      refresh();
    } catch (e) {
      toast.error("执行迁移失败", { description: (e as Error).message });
    } finally {
      setApplyingPlan(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
          <Input
            aria-label="搜索 DNS 记录"
            placeholder="搜索域名或解析值…"
            className="h-8 pl-8 text-body"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <AppSelect
          ariaLabel="按账号筛选"
          value={account}
          onValueChange={setAccount}
          className="w-36"
          options={[
            { value: "all", label: "全部账号" },
            ...(accounts ?? []).map((a) => ({ value: a.name, label: accountLabel(a) })),
          ]}
        />
        <AppSelect
          ariaLabel="按区域筛选"
          value={zone}
          onValueChange={setZone}
          className="w-40"
          options={[
            { value: "all", label: "全部区域" },
            ...zones.map((z) => ({ value: z, label: z })),
          ]}
        />
        <div className="ml-auto flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="outline" disabled={discovering} onClick={runDiscover}>
            <RefreshCwIcon className="size-3.5" />
            {discovering ? "扫描中…" : "发现解析记录"}
          </Button>
          <Button type="button" size="sm" variant="outline" onClick={() => setMigrateOpen(true)}>
            迁移 DNS 区域
          </Button>
          <Button type="button" size="sm" onClick={openCreate}>
            <PlusIcon className="size-3.5" />
            新建记录
          </Button>
        </div>
      </div>

      <ErrorNote error={error} />

      {!records ? (
        <Skeleton className="h-40 rounded-xl" />
      ) : (
        <DataTable
          fill
          rows={filtered}
          rowKey={(r) => r.id}
          onRowClick={openEdit}
          empty={<EmptyState title={records.length ? "没有符合条件的 DNS 记录" : "暂无纳管的 DNS 记录"} />}
          cols={[
            {
              key: "hostname",
              header: "域名",
              cell: (r) => (
                <div className="min-w-0">
                  <div className="font-mono font-medium break-all">{r.spec.hostname}</div>
                  {r.zone && <div className="text-meta text-muted-foreground">{r.zone}</div>}
                </div>
              ),
            },
            {
              key: "type",
              header: "类型",
              cell: (r) => <span className="font-mono">{r.spec.type}</span>,
            },
            {
              key: "content",
              header: "配置值",
              cell: (r) => (
                <div className="min-w-0">
                  <div className="font-mono text-meta break-all">{r.spec.content}</div>
                  {r.resolved_content && r.resolved_content !== r.spec.content && (
                    <div className="font-mono text-meta text-muted-foreground break-all">
                      解析为 {r.resolved_content}
                    </div>
                  )}
                  {r.resolve_error && (
                    <div className="text-meta text-destructive break-words">{r.resolve_error}</div>
                  )}
                </div>
              ),
            },
            {
              key: "proxy",
              header: "代理",
              cell: (r) => (r.spec.proxied ? "已代理" : "仅 DNS"),
            },
            {
              key: "ttl",
              header: "TTL",
              right: true,
              cell: (r) => (
                <span className="font-mono tabular-nums">
                  {r.spec.ttl && r.spec.ttl > 1 ? `${r.spec.ttl}s` : "自动"}
                </span>
              ),
            },
          ]}
        />
      )}

      {discovered && (
        <div className="space-y-2 rounded-xl border bg-muted/20 p-4">
          <div className="flex items-center justify-between gap-2">
            <div className="text-sm font-medium">
              发现远端记录（{discovered.items.length} 条）
            </div>
            <Button type="button" variant="ghost" size="xs" onClick={() => setDiscovered(null)}>
              收起
            </Button>
          </div>
          {!!discovered.warnings?.length && (
            <div className="text-xs text-warning">{discovered.warnings.join("；")}</div>
          )}
          <DataTable
            fill
            rows={discovered.items}
            rowKey={(d) => `${d.account}:${d.zone}:${d.remote_id}`}
            empty={<EmptyState title="暂无可导入记录" />}
            cols={[
              { key: "hostname", header: "域名", cell: (d) => <span className="font-mono">{d.hostname}</span> },
              { key: "type", header: "类型", cell: (d) => <span className="font-mono">{d.type}</span> },
              { key: "content", header: "解析值", cell: (d) => <span className="font-mono break-all">{d.content}</span> },
              {
                key: "match",
                header: "关联猜测",
                cell: (d) => (
                  <span className="text-meta text-muted-foreground">
                    {d.matched_gateway
                      ? `入口 ${d.matched_gateway}`
                      : d.matched_server
                        ? `服务器 ${d.matched_server}`
                        : "纯 DNS"}
                    {d.conflict_with ? ` · 冲突：${d.conflict_with}` : ""}
                  </span>
                ),
              },
              {
                key: "op",
                header: "",
                right: true,
                bare: true,
                cell: (d) => (
                  <Button type="button" size="xs" variant="outline" onClick={() => importDiscovered(d)}>
                    纳管
                  </Button>
                ),
              },
            ]}
          />
        </div>
      )}

      <Dialog open={Boolean(editing)} onOpenChange={(v) => !v && setEditing(null)}>
        <DialogContent className="max-h-[85svh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{editing?.isNew ? "新建 DNS 记录" : `编辑 ${editing?.hostname}`}</DialogTitle>
          </DialogHeader>
          {editing && (
            <div className="space-y-3 text-sm">
              <Field label="域名" htmlFor="dns-host">
                <Input
                  id="dns-host"
                  value={editing.hostname}
                  disabled={!editing.isNew}
                  placeholder="home.example.com"
                  className="font-mono"
                  onChange={(e) => setEditing({ ...editing, hostname: e.target.value })}
                />
              </Field>
              <Field label="记录类型" htmlFor="dns-type">
                <AppSelect
                  value={editing.type}
                  onValueChange={(v) => setEditing({ ...editing, type: v as ManagedDnsType })}
                  options={RECORD_TYPES.map((t) => ({ value: t, label: t }))}
                />
              </Field>
              <Field label="记录内容" htmlFor="dns-content" help="可填写 IP/目标域名，或 @server:服务器名 / @gateway:入口名">
                <Input
                  id="dns-content"
                  value={editing.content}
                  placeholder="203.0.113.10 或 @server:s1"
                  className="font-mono"
                  onChange={(e) => setEditing({ ...editing, content: e.target.value })}
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="TTL（秒，1 为自动）" htmlFor="dns-ttl">
                  <Input
                    id="dns-ttl"
                    type="number"
                    value={editing.ttl}
                    onChange={(e) => setEditing({ ...editing, ttl: e.target.value })}
                  />
                </Field>
                {(editing.type === "MX" || editing.type === "SRV") && (
                  <Field label="优先级 (priority)" htmlFor="dns-prio">
                    <Input
                      id="dns-prio"
                      type="number"
                      value={editing.priority}
                      onChange={(e) => setEditing({ ...editing, priority: e.target.value })}
                    />
                  </Field>
                )}
              </div>
              {editing.type === "SRV" && (
                <div className="grid grid-cols-2 gap-3">
                  <Field label="权重 (weight)" htmlFor="dns-weight">
                    <Input
                      id="dns-weight"
                      type="number"
                      value={editing.weight}
                      onChange={(e) => setEditing({ ...editing, weight: e.target.value })}
                    />
                  </Field>
                  <Field label="端口 (port)" htmlFor="dns-port">
                    <Input
                      id="dns-port"
                      type="number"
                      value={editing.port}
                      onChange={(e) => setEditing({ ...editing, port: e.target.value })}
                    />
                  </Field>
                </div>
              )}
              {(editing.type === "A" || editing.type === "AAAA" || editing.type === "CNAME") && (
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={editing.proxied}
                    onCheckedChange={(v) => setEditing({ ...editing, proxied: v === true })}
                  />
                  启用 Cloudflare 代理（橙云）
                </label>
              )}
            </div>
          )}
          <DialogFooter className="flex-wrap justify-between gap-2">
            {editing && !editing.isNew ? (
              <Button
                type="button"
                variant="outline"
                className="text-destructive"
                onClick={() => removeRecord(editing.id, editing.hostname)}
              >
                <Trash2Icon className="size-3.5" />
                删除记录
              </Button>
            ) : (
              <span />
            )}
            <div className="flex gap-2">
              <Button type="button" variant="outline" onClick={() => setEditing(null)}>
                取消
              </Button>
              <Button type="button" onClick={submitEdit}>
                预览改动
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={migrateOpen} onOpenChange={setMigrateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>迁移 DNS 区域</DialogTitle>
            <DialogDescription>将旧根域名下的路由（可选含纯 DNS 记录）迁移到新根域名</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-sm">
            <Field label="源根域名" htmlFor="mig-from">
              <Input
                id="mig-from"
                value={fromZone}
                onChange={(e) => setFromZone(e.target.value)}
                placeholder="old.example.org"
                className="font-mono"
              />
            </Field>
            <Field label="目标根域名" htmlFor="mig-to">
              <Input
                id="mig-to"
                value={toZone}
                onChange={(e) => setToZone(e.target.value)}
                placeholder="new.example.net"
                className="font-mono"
              />
            </Field>
            <Field label="仅包含前缀/域名（可选，空格分隔）" htmlFor="mig-only">
              <Input
                id="mig-only"
                value={onlyHosts}
                onChange={(e) => setOnlyHosts(e.target.value)}
                placeholder="app git"
                className="font-mono"
              />
            </Field>
            <Field label="排除前缀/域名（可选，空格分隔）" htmlFor="mig-exclude">
              <Input
                id="mig-exclude"
                value={excludeHosts}
                onChange={(e) => setExcludeHosts(e.target.value)}
                placeholder="legacy"
                className="font-mono"
              />
            </Field>
            <label className="flex items-center gap-2 text-xs">
              <Checkbox checked={includeDns} onCheckedChange={(v) => setIncludeDns(v === true)} />
              同时迁移纯 DNS 纳管记录
            </label>
            <label className="flex items-center gap-2 text-xs">
              <Checkbox checked={noRedirect} onCheckedChange={(v) => setNoRedirect(v === true)} />
              不保留旧域名的 301 跳转规则
            </label>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setMigrateOpen(false)}>
              取消
            </Button>
            <Button type="button" disabled={migrating} onClick={previewMigrate}>
              {migrating ? "生成计划…" : "预览迁移计划"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(migratePlan)} onOpenChange={(v) => !v && setMigratePlan(null)}>
        <DialogContent className="sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="font-mono text-base">
              确认区域迁移计划 {migratePlan?.plan_id}
            </DialogTitle>
          </DialogHeader>
          {migratePlan && (
            <div className="max-h-[55vh] space-y-2.5 overflow-y-auto text-xs">
              {!!migratePlan.warnings?.length && (
                <div className="rounded-md border border-warning/40 bg-warning/10 p-2.5 text-warning">
                  {migratePlan.warnings.join("；")}
                </div>
              )}
              <div className="divide-y rounded-lg border">
                {migratePlan.items.map((it) => {
                  const action = PLAN_ACTION_META[it.action];
                  return (
                    <div key={it.id} className="space-y-1 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-medium break-all" title={it.address}>{formatPlanAddress(it.address)}</span>
                        <StatusBadge tone={action?.tone ?? "warn"} text={action?.text ?? it.action} />
                      </div>
                      <div className="text-muted-foreground wrap-anywhere">{it.reason}</div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setMigratePlan(null)}>
              取消
            </Button>
            <Button type="button" size="sm" disabled={applyingPlan} onClick={applyMigratePlan}>
              {applyingPlan ? "执行中…" : "确认执行迁移"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
