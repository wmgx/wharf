import { GlobeIcon, PencilIcon, PlusIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { Dot } from "@/components/common";
import { Field } from "@/components/fields";
import { SecretVarInput } from "@/components/SecretVarInput";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { EgressRules } from "@/pages/server/egress";
import type { Change, EgressSpec, EgressView, Status } from "@/types";

interface Provider {
  id: string;
  name: string;
  address: string;
  secret?: string;
  rules: EgressSpec;
  online?: boolean;
}

function managedAddress(ip?: string, port?: number) {
  if (!ip) return "未配置内网地址";
  if (!port) return ip;
  return (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
}

export function providers(status: Status, data: EgressView | null): Provider[] {
  return [
    ...status.servers.filter((s) => s.settings.egress).map((s) => ({
      name: s.name, id: s.name, address: managedAddress(s.private_addr?.ip, data?.serve_port),
      rules: s.settings.egress!, online: s.online,
    })),
    ...Object.entries(data?.proxies ?? {}).map(([name, p]) => ({
      name, id: `proxy:${name}`, address: p.address, secret: p.auth_secret, rules: p.rules,
    })),
  ];
}

type Props = { status: Status; data: EgressView | null; nodes: Provider[]; refresh: () => void };

export function EgressProviders(props: Props) {
  const [edit, setEdit] = useState<Provider | "new">();
  return (
    <Card className="gap-0">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 px-5 pt-4 pb-3">
        <CardTitle className="flex items-center gap-1.5 text-body font-medium">
          <GlobeIcon className="size-4 text-muted-foreground" />出口节点（{props.nodes.length}）
        </CardTitle>
        <Button size="sm" onClick={() => setEdit("new")}><PlusIcon className="size-3.5" />新增出口</Button>
      </CardHeader>
      <CardContent className="grid grid-cols-1 gap-3 px-5 pb-4 md:grid-cols-2 lg:grid-cols-3">
        {!props.nodes.length && <div className="col-span-full rounded-lg border border-dashed py-6 text-center text-body text-muted-foreground">暂无出口</div>}
        {props.nodes.map((p) => {
          const users = borrowers(props, p.id);
          const rules = p.rules.all ? ["全局流量"] : [...(p.rules.presets ?? []), ...Object.keys(p.rules.groups ?? {})];
          return (
            <div key={p.id} className="min-w-0 space-y-2 rounded-xl border p-3 text-xs">
              <div className="flex items-center justify-between gap-1">
                <div className="flex min-w-0 items-center gap-2">
                  {p.online !== undefined && <Dot tone={p.online ? "ok" : "bad"} />}
                  <span className="truncate font-mono font-semibold">{p.name}</span>
                  <Badge variant="secondary" className="text-[10px]">{p.online === undefined ? "外部代理" : "托管机器"}</Badge>
                </div>
                <Button variant="ghost" size="xs" onClick={() => setEdit(p)}><PencilIcon className="size-3" />编辑</Button>
              </div>
              <div className="truncate font-mono text-muted-foreground" title={p.address}>{p.address}</div>
              <div className="flex flex-wrap gap-1">
                {rules.map((rule) => <Badge key={rule} variant="outline" className="font-mono text-[10px]">{rule}</Badge>)}
                {!p.rules.all && !!p.rules.domains?.length && <Badge variant="secondary" className="text-[10px]">+{p.rules.domains.length} 自定义域名</Badge>}
              </div>
              {users.length > 0 && <div className="break-all text-meta text-muted-foreground">{users.join("、")} 在用</div>}
            </div>
          );
        })}
      </CardContent>
      {edit && <ProviderDialog {...props} editing={edit === "new" ? undefined : edit} close={() => setEdit(undefined)} />}
    </Card>
  );
}

function borrowers({ status, data }: Props, id: string) {
  const users = status.servers.filter((s) => s.settings.via?.split(",").some((v) => v.trim() === id)).map((s) => s.name);
  if (data?.via === id) users.push("控制面");
  return users;
}

function ProviderDialog(props: Props & { editing?: Provider; close: () => void }) {
  const { status, data, nodes, editing, close, refresh } = props;
  const actions = useActions();
  const available = status.servers.filter((s) => s.joined && !s.settings.egress);
  const [external, setExternal] = useState(editing ? editing.id.startsWith("proxy:") : !available.length);
  const [name, setName] = useState(editing?.name ?? "");
  const [server, setServer] = useState(editing?.name ?? available[0]?.name ?? "");
  const [address, setAddress] = useState(editing?.address ?? "");
  const [secret, setSecret] = useState(editing?.secret ? `[[${editing.secret}]]` : "");
  const [rules, setRules] = useState<EgressSpec>(editing?.rules ?? { presets: ["github"] });
  const machine = status.servers.find((s) => s.name === server);
  const users = editing ? borrowers(props, editing.id) : [];
  const label = external ? name.trim() : server;

  const preview = (remove: boolean) => {
    if (!remove && !rules.all && !rules.domains?.length && !rules.presets?.length && !Object.keys(rules.groups ?? {}).length) {
      return toast.error("未选择分流规则或自定义域名");
    }
    let change: Change;
    if (external) {
      const auth = secret.trim().match(/^\[\[([^\s\[\]:]+)\]\]$/)?.[1];
      if (!remove && secret.trim() && !auth) return toast.error("认证密钥引用格式不正确");
      if (!editing && nodes.some((p) => p.id === `proxy:${label}`)) return toast.error("外部出口名称重复");
      if (!remove && !/^(?:socks5|http):\/\/[^\s,@/?#]+\/?$/i.test(address.trim())) return toast.error("代理地址须为不含凭据的 HTTP 或 SOCKS5 地址");
      change = remove ? { op: "remove_egress_proxy", name: label }
        : { op: "upsert_egress_proxy", name: label, spec: { address: address.trim(), auth_secret: auth, rules } };
    } else {
      if (!machine || (!editing && machine.settings.egress)) return toast.error("服务器出口状态已变化");
      change = { op: "update_server", name: server, settings: { ...machine.settings, egress: remove ? undefined : rules } };
    }
    close();
    actions.plan({ title: `${remove ? "移除" : editing ? "编辑" : "新增"}出口 · ${label}`, changes: [change], onApplied: refresh });
  };

  return (
    <Dialog open onOpenChange={(v) => { if (!v) close(); }}>
      <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
        <DialogHeader><DialogTitle>{editing ? `编辑出口 · ${label}` : "新增出口节点"}</DialogTitle></DialogHeader>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="出口类型">
            <AppSelect ariaLabel="出口类型" className="w-full" value={external ? "external" : "server"} disabled={!!editing}
              onValueChange={(v) => setExternal(v === "external")} options={[
                { value: "server", label: "托管服务器提供出口" },
                { value: "external", label: "外部 SOCKS5 / HTTP 代理" },
              ]} />
          </Field>
          <Field label="名称 / 机器">
            {external || editing ? (
              <Input aria-label="名称 / 机器" className="font-mono" value={name} disabled={!!editing} onChange={(e) => setName(e.target.value)} />
            ) : (
              <AppSelect ariaLabel="名称 / 机器" className="w-full font-mono" value={server} onValueChange={setServer}
                placeholder="没有可用服务器" options={available.map((s) => ({ value: s.name, label: s.name }))} />
            )}
          </Field>
        </div>
        <Field label="代理地址">
          <Input aria-label="代理地址" className="font-mono" disabled={!external} placeholder={external ? "socks5://proxy.example.org:1080" : ""}
            value={external ? address : managedAddress(machine?.private_addr?.ip, data?.serve_port)} onChange={(e) => setAddress(e.target.value)} />
        </Field>
        {external && (
          <Field label="认证密钥引用" note="用户名:密码">
            <SecretVarInput value={secret} onChange={setSecret} onlySecrets placeholder="[[proxy-auth]]" />
          </Field>
        )}
        <div className="-mx-5">
          <EgressRules egress={rules} presets={data?.presets ?? []} onEgress={setRules} />
        </div>
        <DialogFooter>
          {editing && <Button variant="ghost" className="mr-auto text-destructive" disabled={!!users.length}
            title={users.length ? `${users.join("、")} 在用` : undefined} onClick={() => preview(true)}>移除出口</Button>}
          <Button variant="outline" onClick={close}>取消</Button>
          <Button disabled={!label || (external && !address.trim())} onClick={() => preview(false)}>预览后执行</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
