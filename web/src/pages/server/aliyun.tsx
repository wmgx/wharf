import { ChevronRightIcon, RefreshCwIcon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, Notice } from "@/components/common";
import { Field, Segmented } from "@/components/fields";
import { Facts } from "@/components/kit";
import { ProviderIcon } from "@/components/ProviderIcon";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { accountLabel } from "@/lib/accountLabel";
import { useStatus } from "@/status";
import type { AccountView, ServerView } from "@/types";
import type { AliyunIdentity } from "@/types.gen";
import { ServerFirewall } from "./account-firewall";
import { accountPage, accountsPath, CheckConnection, CloudShell, Retry, type Level, type ShellCommand, useCloudQuery } from "./cloud";

const connectPath = "/api/cloud/aliyun/connect";
const regions: Record<string, string> = {
  "cn-beijing": "北京", "cn-qingdao": "青岛", "cn-zhangjiakou": "张家口", "cn-huhehaote": "呼和浩特",
  "cn-wulanchabu": "乌兰察布", "cn-hangzhou": "杭州", "cn-shanghai": "上海", "cn-shenzhen": "深圳",
  "cn-heyuan": "河源", "cn-guangzhou": "广州", "cn-chengdu": "成都", "cn-hongkong": "中国香港",
  "ap-southeast-1": "新加坡", "ap-southeast-3": "吉隆坡", "ap-southeast-5": "雅加达",
  "ap-southeast-6": "马尼拉", "ap-southeast-7": "曼谷", "ap-northeast-1": "东京", "ap-northeast-2": "首尔",
  "us-east-1": "弗吉尼亚", "us-west-1": "硅谷", "eu-central-1": "法兰克福", "eu-west-1": "伦敦",
};

function regionName(region?: string | null) {
  return region ? regions[region] ?? region : "—";
}

export type AliyunGroup = { kind: "aliyun"; account_id: string; servers: string[] };

export function aliyunGroups(servers: ServerView[]) {
  const groups = new Map<string, AliyunGroup>();
  for (const server of servers) {
    const id = server.report?.aliyun?.account_id;
    if (!id) continue;
    const group: AliyunGroup = groups.get(id) ?? { kind: "aliyun", account_id: id, servers: [] };
    group.servers.push(server.name);
    groups.set(id, group);
  }
  return groups;
}

function policyNote(policies?: string[]) {
  return policies?.length ? `角色还挂有其他策略：${policies.join("、")}` : "";
}

type ConnectProps = {
  accountId?: string;
  server?: string;
  initialLevel?: Level;
  onConnected: (account: AccountView) => void;
};

export function AliyunConnect({ accountId, server, initialLevel = "read", onConnected }: ConnectProps) {
  const { status } = useStatus();
  const [level, setLevel] = useState(initialLevel);
  const [picked, setPicked] = useState("");
  const [deadline] = useState(() => Date.now() + 15 * 60 * 1000);
  const groups = aliyunGroups(status?.servers ?? []);
  const multiple = !accountId && groups.size > 1;
  const target = accountId ?? (multiple ? picked : groups.keys().next().value);
  const machine = server ?? (target && groups.get(target)?.servers[0]);
  const query = useCloudQuery<ShellCommand & { account_id: string }>(
    machine ? `${connectPath}?server=${encodeURIComponent(machine)}&level=${level}` : null,
  );

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3 wrap-anywhere">
      {multiple ? (
        <Field label="账号 ID" htmlFor="aliyun-account">
          <AppSelect id="aliyun-account" className="min-w-0" value={picked} onValueChange={setPicked}
            placeholder="选择账号" options={Array.from(groups, ([value, group]) => ({ value, label: value, hint: group.servers[0] }))} />
        </Field>
      ) : target && <span className="text-xs text-muted-foreground">账号 ID {target}</span>}
      {!machine ? (
        !multiple && <Notice>{!status ? "正在读取服务器…" : "没有识别到阿里云服务器"}</Notice>
      ) : (
        <>
          <div>
            <Segmented<Level> value={level} onChange={setLevel} options={[["read", "只读"], ["manage", "管理"]]} />
            <p className="mt-1 text-body">{level === "manage" ? "可修改入方向规则、开关机和重启。" : "仅查看服务器和安全组。已有管理权限会被移除。"}</p>
          </div>
          {query.loading && <Skeleton className="h-16" />}
          {query.error != null && <Retry {...query} />}
          {query.data && query.data.account_id !== target && <Notice kind="warn">服务器所属账号已变化，请重新打开。</Notice>}
          {query.data && query.data.account_id === target && (
            <>
              <CloudShell data={query.data} link="打开阿里云 Cloud Shell" />
              <CheckConnection key={`${machine}/${level}`} path={connectPath} body={{ server: machine, level }}
                success={(a) => [`阿里云已连接，当前权限“${a.level === "manage" ? "管理" : "只读"}”，关联 ${a.linked} 台服务器`, policyNote(a.extra_policies)].filter(Boolean).join("。")}
                deadline={deadline} onConnected={onConnected} />
            </>
          )}
        </>
      )}
    </div>
  );
}

export function AliyunDialog({ onClose, ...props }: ConnectProps & { onClose: () => void }) {
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="grid-cols-1">
        <DialogHeader><DialogTitle>{props.initialLevel ? "更改权限" : "关联阿里云账号"}</DialogTitle></DialogHeader>
        <AliyunConnect {...props} />
      </DialogContent>
    </Dialog>
  );
}

const powerStates: Record<string, string> = {
  Running: "运行中", Stopped: "已停止", Starting: "启动中", Stopping: "停止中", Pending: "准备中",
};
type Power = { status: string; level: Level; core: boolean; api_via: boolean };

export function AliyunServer({ server, identity }: { server: ServerView; identity: AliyunIdentity }) {
  const accounts = useCloudQuery<AccountView[]>(accountsPath);
  const account = accounts.data?.find((a) => a.kind === "aliyun" && a.account_id === identity.account_id);
  const actions = useActions();
  const power = usePoll<Power>(account ? `/api/servers/${encodeURIComponent(server.name)}/power` : null, 30000);
  const vm = account && !power.error ? power.data : null;
  const plan = (operation: "start" | "stop" | "reboot") => {
    const verb = { start: "开机", stop: "关机", reboot: "重启" }[operation];
    actions.plan({ title: `${server.name} ${verb}`, cloud: { action: "power", server: server.name, operation }, onSettled: power.refresh });
  };
  const [connecting, setConnecting] = useState(false);
  const ip = server.public_ip ?? server.report?.public_ip;
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-4 py-4 sm:px-5">
        <div className="min-w-0 space-y-1">
          <div className="text-meta text-muted-foreground">公网 IPv4</div>
          <div className="font-mono text-lg font-semibold tracking-tight wrap-anywhere">{ip || "—"}</div>
          <div className="flex flex-wrap gap-x-3 gap-y-1 text-meta text-muted-foreground">
            {account && <span>云端 · {vm ? powerStates[vm.status] ?? vm.status : power.error ? "查询失败" : "查询中…"}</span>}
            <span>Agent · {server.online ? "在线" : "离线"}</span>
          </div>
          {power.error && <Retry {...power} />}
          {vm?.level === "manage" && <div className="flex flex-wrap gap-2 pt-2">
            {vm.status === "Stopped" && <Button size="xs" onClick={() => plan("start")}>开机</Button>}
            {vm.status === "Running" && <>
              <Button variant="outline" size="xs" onClick={() => plan("reboot")}>重启</Button>
              {!vm.core && <Button variant="outline" size="xs" className="text-destructive" onClick={() => plan("stop")}>关机</Button>}
            </>}
          </div>}
          {vm?.level === "read" && <Button size="xs" variant="outline" onClick={() => setConnecting(true)}>升级权限</Button>}
        </div>
      </div>
      {accounts.error != null && <div className="px-5 pb-3"><Retry {...accounts} /></div>}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t bg-muted/25 px-4 py-2.5 sm:px-5 text-meta">
        <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground">
          <span className="wrap-anywhere">{regionName(identity.region)}</span>
        </div>
        {account ? (
          <Link className="inline-flex max-w-full items-center gap-1.5 text-primary hover:underline" to={`${accountPage}&account=${encodeURIComponent(account.name)}`}>
            <ProviderIcon kind="aliyun" />
            <span className="truncate">{accountLabel(account, accounts.data)} · {vm ? vm.level === "manage" ? "管理" : "只读" : "权限待核对"}</span>
            <ChevronRightIcon className="size-3.5 shrink-0" />
          </Link>
        ) : accounts.data && (
          <Button variant="link" size="xs" onClick={() => setConnecting(true)}><ProviderIcon kind="aliyun" />阿里云 · 关联账号</Button>
        )}
      </div>
      {connecting && (
        <AliyunDialog accountId={identity.account_id} server={server.name} initialLevel={account ? "manage" : undefined} onClose={() => setConnecting(false)}
          onConnected={() => { setConnecting(false); accounts.refresh(); void power.refresh(); }} />
      )}
    </Card>
  );
}

type AccountCheck = { level: Level; instances: number; servers: string[]; extra_policies?: string[] };

export function AliyunDetails({ account, refresh }: { account: AccountView; refresh: () => void }) {
  const { status } = useStatus();
  const [connecting, setConnecting] = useState<Level>();
  const check = useCloudQuery<AccountCheck>(`/api/accounts/${encodeURIComponent(account.name)}/check`);
  const servers = status?.servers.filter((s) => account.account_id && s.report?.aliyun?.account_id === account.account_id) ?? [];
  const server = check.data?.servers.find(Boolean)
    ?? servers.find((s) => s.report?.aliyun?.region === account.region)?.name ?? servers[0]?.name;
  const note = policyNote(check.data?.extra_policies);
  return (
    <>
      <Facts className="wrap-anywhere" items={[
        ["厂商", "阿里云"],
        ["账号 ID", <span className="font-mono text-xs">{account.account_id || "—"}</span>],
        ["地域", regionName(account.region)],
        ["权限", check.data ? (check.data.level === "manage" ? "管理" : "只读") : "—"],
      ]} />
      <Tabs defaultValue="instances" className="min-w-0 gap-3 text-body">
        <TabsList>
          <TabsTrigger value="instances">实例</TabsTrigger>
          <TabsTrigger value="firewall">防火墙</TabsTrigger>
        </TabsList>
        <TabsContent value="instances" className="space-y-3 wrap-anywhere">
          {check.loading && <Skeleton className="h-16" />}
          <ErrorNote error={check.error} />
          {check.data && <Facts items={[
            ["实例数", check.data.instances],
            ["匹配的服务器", check.data.servers.join("、") || "未匹配到服务器"],
          ]} />}
          {note && <Notice kind="warn">{note}</Notice>}
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" disabled={check.loading} onClick={check.refresh}>
              <RefreshCwIcon />重新核对
            </Button>
            {!check.loading && (
              <Button size="sm" variant="outline" disabled={!server} onClick={() => setConnecting(check.data?.level === "read" ? "manage" : "read")}>
                {check.data ? (check.data.level === "read" ? "升级权限" : "改为只读") : "重新运行授权命令"}
              </Button>
            )}
          </div>
          {!check.loading && !server && <Notice>没有识别到该账号的阿里云服务器</Notice>}
        </TabsContent>
        <TabsContent value="firewall">
          <ServerFirewall key={account.updated_at} upgrade={() => setConnecting("manage")} account={account.name} servers={servers.map((s) => s.name)} />
        </TabsContent>
      </Tabs>
      {connecting && server && (
        <AliyunDialog accountId={account.account_id ?? undefined} server={server} initialLevel={connecting} onClose={() => setConnecting(undefined)}
          onConnected={() => { setConnecting(undefined); refresh(); check.refresh(); }} />
      )}
    </>
  );
}
