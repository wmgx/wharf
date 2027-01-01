import { useState } from "react";
import { toast } from "sonner";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Field } from "@/components/fields";
import { FirewallWatch } from "@/components/FirewallWatch";
import { Input } from "@/components/ui/input";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { FirewallRule } from "@/types";
import { Retry, useCloudQuery } from "./cloud";
import { api } from "@/api";
import { Button } from "@/components/ui/button";
import { useExposures } from "@/lib/exposure";
import type { UnusedFirewallRule } from "@/types.gen";

type Rule = UnusedFirewallRule & { used: number; idle: string[]; unknown: string[] };
const ruleKey = (r: UnusedFirewallRule) => JSON.stringify([r.rule, r.proto, r.ports, r.source]);

function usage({ used, idle, unknown }: Rule) {
  const text = used ? [`${used} 台在用`] : [];
  if (used && idle.length) text.push(`${idle.join("、")} 没用`);
  if (unknown.length) text.push(`${unknown.join("、")} 尚未核对`);
  return text.join("，") || "没有程序在用";
}

export function AccountFirewall({ account, servers }: { account: string; servers: string[] }) {
  const { views, failed, refresh } = useExposures(servers);
  const [busy, setBusy] = useState(false);
  const missing: string[] = [];
  const errors = [...failed];
  const rules = new Map<string, Rule>();
  for (const [server, view] of views ?? []) {
    const cloud = view.cloud;
    if (cloud?.error) errors.push(server);
    else if (!cloud?.rules || cloud.account !== account || !view.checked_at) missing.push(server);
    if (!cloud?.rules || cloud.account !== account) continue;
    const idle = new Set(cloud.unused?.map(ruleKey));
    for (const r of cloud.rules) {
      const key = ruleKey(r);
      const row: Rule = rules.get(key) ?? { ...r, used: 0, idle: [], unknown: [] };
      if (!view.checked_at) row.unknown.push(server);
      else if (idle.has(key)) row.idle.push(server);
      else row.used++;
      rules.set(key, row);
    }
  }

  async function recheck() {
    setBusy(true);
    const results = await Promise.allSettled(servers.map((s) =>
      api.post(`/api/servers/${encodeURIComponent(s)}/exposure/refresh`, {})));
    const unsuccessful = servers.filter((_, i) => results[i].status === "rejected");
    if (unsuccessful.length) toast.error(`${unsuccessful.join("、")} 核对失败`);
    refresh();
    setBusy(false);
  }

  if (!views) return <p>读取中…</p>;
  return <div className="divide-y wrap-anywhere">
    <div className="flex flex-wrap items-center justify-between gap-2 pb-2">
      <span className="text-meta text-muted-foreground">
        {!servers.length ? "还没有接入服务器" : missing.length === servers.length ? "还没有核对过"
          : missing.length ? `${missing.join("、")} 还没有核对过` : "公网入站规则"}
      </span>
      <Button variant="outline" size="xs" disabled={!servers.length || busy} onClick={recheck}>{busy ? "核对中…" : "重新核对"}</Button>
    </div>
    {errors.length > 0 && <p className="py-2 text-destructive">{errors.join("、")} 核对失败</p>}
    {servers.length > 0 && !errors.length && !missing.length && !rules.size && <p className="py-3">没有对公网开放的规则</p>}
    {[...rules].map(([key, r]) => <div key={key} className="space-y-1.5 py-3">
      <div className="flex flex-wrap justify-between gap-1 font-mono">
        <span>{r.rule}</span><span>{r.proto === "all" ? "全部协议" : r.proto}/{r.ports || "全部端口"}</span>
      </div>
      <div className="text-meta text-muted-foreground">来源 {r.source}</div>
      <div>{usage(r)}</div>
    </div>)}
  </div>;
}

type Ingress = FirewallRule & {
  choice: string;
  name?: string;
  targets?: string;
  disabled?: boolean;
  readonly?: boolean;
  edit_error?: string;
  remove_error?: string;
  destination?: string;
  source_ports?: string;
};
type Group = { name: string; choice: string; readonly?: boolean; rules: Ingress[] };
type IngressList = {
  server: string;
  account: string;
  level: "read" | "manage";
  write_blocked?: string;
  priority_min?: number;
  priority_max?: number;
  priority_default?: number;
  groups: Group[];
  observations: { group: string; run_id: string }[];
};

function portMatches(spec: string, port: number) {
  if (!spec || spec === "1-65535") return true;
  return spec.split(",").some((part) => {
    const [lo, hi = lo] = part.trim().split("-").map(Number);
    return Number.isFinite(lo) && Number.isFinite(hi) && lo <= port && port <= hi;
  });
}

export function ServerFirewall({ account, servers, upgrade }: {
  account: string; servers: string[]; upgrade: () => void;
}) {
  const [chosen, choose] = useState("");
  const server = servers.includes(chosen) ? chosen : servers[0];
  if (!server) return <p>还没有接入服务器</p>;
  return <div className="grid min-w-0 grid-cols-1 gap-3 wrap-anywhere">
    {servers.length > 1 && <Field label="服务器" htmlFor="firewall-server">
      <AppSelect id="firewall-server" value={server} onValueChange={choose} options={servers.map((value) => ({ value, label: value }))} />
    </Field>}
    <IngressGroups key={server} account={account} server={server} upgrade={upgrade} />
  </div>;
}

function IngressGroups({ account, server, upgrade }: { account: string; server: string; upgrade: () => void }) {
  const actions = useActions();
  const list = useCloudQuery<IngressList>(`/api/servers/${encodeURIComponent(server)}/firewall`);
  const { views, refresh } = useExposures([server]);
  const [busy, setBusy] = useState(false);
  const [draft, edit] = useState<{ group: Group; rule?: Ingress; value: FirewallRule }>();
  const exposure = views?.get(server);
  const reload = () => { list.refresh(); refresh(); };
  const recheck = async () => {
    setBusy(true);
    try {
      await api.post(`/api/servers/${encodeURIComponent(server)}/exposure/refresh`, {});
    } catch (e) { toast.error((e as Error).message); }
    finally { setBusy(false); reload(); }
  };
  if (list.error) return <Retry {...list} />;
  if (!list.data) return <p>正在读取入站规则…</p>;
  if (list.data.account !== account) return <p>关联已变化，请重新打开账号。</p>;
  const minPriority = list.data.priority_min ?? 1;
  const maxPriority = list.data.priority_max ?? 100;
  const defaultPriority = list.data.priority_default ?? 100;
  const manage = list.data.level === "manage" && !list.data.write_blocked;
  const preview = (group: Group, rule?: Ingress, value?: FirewallRule) => {
    const previous = draft;
    edit(undefined);
    actions.plan({
      title: !rule ? "新增入站规则" : value ? "修改入站规则" : "删除入站规则",
      cloud: { action: "firewall", server, group: group.choice, rule: rule?.choice, value },
      back: previous ? () => edit(previous) : undefined,
      onSettled: reload,
    });
  };
  const begin = (group: Group, rule?: Ingress) => edit({ group, rule, value: rule ? {
    proto: rule.proto, ports: rule.ports, source: rule.source, policy: rule.policy,
    description: rule.description,
    priority: maxPriority === 100 ? Math.min(rule.priority, 100) : rule.priority,
  } : { proto: "tcp", ports: "", source: "", policy: "allow", description: "", priority: defaultPriority } });
  return <>
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className="text-meta text-muted-foreground">入站规则 · {server}</span>
      <div className="flex flex-wrap items-center gap-2">
        {list.data.write_blocked ? (
          <span className="text-meta text-muted-foreground">{list.data.write_blocked}</span>
        ) : !manage && <Button size="xs" onClick={upgrade}>升级权限</Button>}
        <Button variant="outline" size="xs" disabled={busy} onClick={recheck}>{busy ? "核对中…" : "重新核对"}</Button>
      </div>
    </div>
    {list.data.groups.map((group) => {
      const watch = list.data?.observations.find((o) => o.group === group.choice);
      return <section key={group.choice} className="min-w-0 divide-y">
        <div className="flex flex-wrap items-center justify-between gap-2 py-2">
          <h4 className="font-medium">{group.name}</h4>
          {manage && !watch && !group.readonly && <Button size="xs" onClick={() => begin(group)}>新增规则</Button>}
        </div>
        {watch && <FirewallWatch runId={watch.run_id} onEnd={reload} />}
        {!group.rules.length && <p className="py-3 text-muted-foreground">没有入站规则</p>}
        {group.rules.map((r) => {
          const ported = ["tcp", "udp", "all"].includes(r.proto);
          const used = exposure?.ports?.some((p) => (r.proto === "all" || p.proto === r.proto) && portMatches(r.ports, p.port));
          const usage = !exposure?.checked_at || exposure.outdated ? "尚未核对" : used ? "本机有程序在用" : "本机没有程序在用";
          return <div key={r.choice} className="space-y-1.5 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono">{r.policy === "allow" ? "允许" : r.policy === "deny" ? "拒绝" : "未知"} {r.proto === "all" ? "全部协议" : ported ? r.proto + "/" + r.ports : r.proto.toUpperCase()}</span>
              <span className="text-meta text-muted-foreground">优先级 {r.priority}{r.disabled ? " · 已禁用" : ""}</span>
            </div>
            {(r.name || r.targets) && (
              <div className="text-meta text-muted-foreground">{[r.name, r.targets].filter(Boolean).join(" · ")}</div>
            )}
            <p>来源 {r.source}{r.source_ports && " · 源端口 " + r.source_ports}{r.destination && " · 目标 " + r.destination}</p>
            {r.description && <p className="text-muted-foreground">{r.description}</p>}
            <div className="flex flex-wrap items-center gap-2">
              {r.policy === "allow" && !r.disabled && ported && <span className="mr-auto text-meta">{usage}</span>}
              {manage && !watch && !group.readonly && !r.readonly && <>
                {!r.edit_error && <Button size="xs" variant="outline" onClick={() => begin(group, r)}>修改</Button>}
                {!r.remove_error && <Button size="xs" variant="outline" className="text-destructive" onClick={() => preview(group, r)}>删除</Button>}
              </>}
            </div>
            {manage && !group.readonly && (r.remove_error || r.edit_error) && <p className="text-meta text-muted-foreground">{r.remove_error || r.edit_error}</p>}
          </div>;
        })}
      </section>;
    })}
    {draft && <RuleDialog group={draft.group.name} value={draft.value} rule={draft.rule}
      minPriority={minPriority} maxPriority={maxPriority}
      change={(value) => edit({ ...draft, value })} close={() => edit(undefined)}
      preview={() => preview(draft.group, draft.rule, draft.value)} />}
  </>;
}

function RuleDialog({ group, value, rule, minPriority, maxPriority, change, close, preview }: {
  group: string; value: FirewallRule; rule?: Ingress; minPriority: number; maxPriority: number;
  change: (v: FirewallRule) => void; close: () => void; preview: () => void;
}) {
  const lockedDefault = maxPriority === 100 && rule?.priority === 110;
  return <Dialog open onOpenChange={(open) => !open && close()}>
    <DialogContent className="max-h-[90dvh] grid-cols-1 overflow-y-auto wrap-anywhere" aria-describedby={undefined}>
      <DialogHeader><DialogTitle>{rule ? "修改" : "新增"}入站规则 · {group}</DialogTitle></DialogHeader>
      <Field label="协议" htmlFor="fw-proto">
        <AppSelect id="fw-proto" value={value.proto} onValueChange={(proto) => change({ ...value, proto, ports: proto === "all" ? "1-65535" : value.proto === "all" ? "" : value.ports })}
          options={[{ value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }, { value: "all", label: "全部协议" }]} />
      </Field>
      <Field label="端口" htmlFor="fw-port">
        <Input id="fw-port" value={value.ports} disabled={value.proto === "all"} placeholder="单个端口或范围，如 8000-8010" onChange={(e) => change({ ...value, ports: e.target.value })} />
      </Field>
      <Field label="来源" htmlFor="fw-source">
        <Input id="fw-source" value={value.source} placeholder="IP 地址或 CIDR 网段" onChange={(e) => change({ ...value, source: e.target.value })} />
      </Field>
      <Field label="动作" htmlFor="fw-policy">
        <AppSelect id="fw-policy" value={value.policy} onValueChange={(policy) => change({ ...value, policy })}
          options={[{ value: "allow", label: "允许" }, { value: "deny", label: "拒绝" }]} />
      </Field>
      <Field label="备注" htmlFor="fw-description">
        <Input id="fw-description" value={value.description} maxLength={512} onChange={(e) => change({ ...value, description: e.target.value })} />
      </Field>
      <details className="min-w-0 space-y-2">
        <summary className="cursor-pointer text-body">更多</summary>
        <Field label="优先级" htmlFor="fw-priority" help={lockedDefault ? "默认规则首次修改时按 100 写入" : `${minPriority}–${maxPriority}，数字越小越优先`}>
          <Input id="fw-priority" type="number" min={minPriority} max={maxPriority} disabled={lockedDefault}
            value={Number.isNaN(value.priority) ? "" : value.priority}
            onChange={(e) => change({ ...value, priority: e.target.value === "" ? Number.NaN : Number(e.target.value) })} />
        </Field>
      </details>
      <DialogFooter>
        <Button variant="ghost" onClick={close}>取消</Button>
        <Button disabled={!value.source.trim() || (value.proto !== "all" && !value.ports.trim()) || !Number.isInteger(value.priority) || value.priority < minPriority || value.priority > maxPriority} onClick={preview}>预览计划</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
