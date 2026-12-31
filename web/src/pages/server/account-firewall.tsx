import { useState } from "react";
import { toast } from "sonner";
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
