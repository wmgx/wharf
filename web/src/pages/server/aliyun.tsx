import { ChevronRightIcon, RefreshCwIcon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { ApiError } from "@/api";
import { AppSelect } from "@/components/AppSelect";
import { ErrorNote, Notice } from "@/components/common";
import { Field } from "@/components/fields";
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
import type { AliyunIdentity, CloudPoint } from "@/types.gen";
import { ServerFirewall } from "./account-firewall";
import {
  accountPage,
  accountsPath,
  CheckConnection,
  CloudShell,
  Retry,
  type ShellCommand,
  useCloudQuery,
} from "./cloud";
import {
  addPoint,
  aliyunPoints,
  formatGranted,
  normalizePoints,
  PointPicker,
} from "./cloud-points";
import { PowerActions, powerStatusLabel, useServerPower } from "./cloud-power";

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

function isAliyunCertChanged(error: unknown) {
  if (!(error instanceof ApiError)) return false;
  return error.body.details?.cert_changed === true
    || error.body.message.includes("证书签发机构变了");
}

type ConnectProps = {
  accountId?: string;
  server?: string;
  accounts?: AccountView[];
  existing?: boolean;
  currentPoints?: CloudPoint[];
  initialPoints?: CloudPoint[];
  allowUnknownReconnect?: boolean;
  permissionsError?: unknown;
  onRetryPermissions?: () => void;
  onConnected: (account: AccountView) => void;
};

export function AliyunConnect({
  accountId,
  server,
  accounts,
  existing,
  currentPoints,
  initialPoints = [],
  allowUnknownReconnect,
  permissionsError,
  onRetryPermissions,
  onConnected,
}: ConnectProps) {
  const { status } = useStatus();
  const [draft, setDraft] = useState<CloudPoint[]>();
  const selected = draft ?? normalizePoints(initialPoints.length ? initialPoints : (currentPoints ?? []), aliyunPoints);
  const [confirmed, setConfirmed] = useState(false);
  const [picked, setPicked] = useState("");
  const [deadline] = useState(() => Date.now() + 15 * 60 * 1000);
  const allGroups = aliyunGroups(status?.servers ?? []);
  const groups = accountId
    ? allGroups
    : new Map(
        [...allGroups].filter(
          ([id]) => !accounts?.some((a) => a.kind === "aliyun" && a.account_id === id),
        ),
      );
  const multiple = !accountId && groups.size > 1;
  const target = accountId ?? (multiple ? picked : groups.keys().next().value);
  const machine = server ?? (target && groups.get(target)?.servers[0]);
  const unknownExisting = Boolean(existing) && currentPoints === undefined;
  const certReconnect = unknownExisting && Boolean(allowUnknownReconnect);
  const blockedUnknown = unknownExisting && !allowUnknownReconnect;
  const allowParam = selected.join(",");
  const canFetch = !blockedUnknown && (!certReconnect || confirmed);
  const query = useCloudQuery<ShellCommand & { account_id: string }>(
    canFetch && machine ? `${connectPath}?server=${encodeURIComponent(machine)}&allow=${allowParam}` : null,
  );

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3 wrap-anywhere">
      {multiple ? (
        <Field label="账号 ID" htmlFor="aliyun-account">
          <AppSelect id="aliyun-account" className="min-w-0" value={picked} onValueChange={setPicked}
            placeholder="选择账号" options={Array.from(groups, ([value, group]) => ({ value, label: value, hint: group.servers[0] }))} />
        </Field>
      ) : target && <span className="text-xs text-muted-foreground">账号 ID {target}</span>}
      {blockedUnknown ? (
        onRetryPermissions ? (
          <Retry error={permissionsError ?? new Error("无法读取当前权限")} refresh={onRetryPermissions} />
        ) : (
          <Notice kind="warn">无法读取当前权限，请关闭后重试。</Notice>
        )
      ) : !machine ? (
        !multiple && <Notice>{!status ? "正在读取服务器…" : accountId ? "没有识别到该账号的阿里云服务器" : "没有待关联的阿里云账号"}</Notice>
      ) : (
        <>
          {certReconnect && (
            <Notice kind="warn">读不到当前权限，没勾选的会被收回</Notice>
          )}
          <PointPicker
            available={aliyunPoints}
            selected={selected}
            current={currentPoints}
            viewDescription="查看服务器和安全组。"
            onChange={setDraft}
          />
          {certReconnect && !confirmed ? (
            <div>
              <Button type="button" onClick={() => setConfirmed(true)}>生成命令</Button>
            </div>
          ) : (
            <>
              {query.loading && <Skeleton className="h-16" />}
              {query.error != null && <Retry {...query} />}
              {query.data && query.data.account_id !== target && <Notice kind="warn">服务器所属账号已变化，请重新打开。</Notice>}
              {query.data && query.data.account_id === target && (
                <>
                  <CloudShell data={query.data} link="打开阿里云 Cloud Shell" />
                  <CheckConnection
                    key={`${machine}/${allowParam}`}
                    path={connectPath}
                    body={{ server: machine, allow: selected }}
                    success={(a) => [`阿里云已连接，当前权限「${formatGranted(a.granted)}」，关联 ${a.linked} 台服务器`, policyNote(a.extra_policies)].filter(Boolean).join("。")}
                    deadline={deadline}
                    onConnected={onConnected}
                  />
                </>
              )}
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
        <DialogHeader><DialogTitle>{props.existing ? "更改权限" : "关联阿里云账号"}</DialogTitle></DialogHeader>
        <AliyunConnect {...props} />
      </DialogContent>
    </Dialog>
  );
}

export function AliyunServer({ server, identity }: { server: ServerView; identity: AliyunIdentity }) {
  const accounts = useCloudQuery<AccountView[]>(accountsPath);
  const account = accounts.data?.find((a) => a.kind === "aliyun" && a.account_id === identity.account_id);
  const power = useServerPower(server.name, Boolean(account));
  const vm = account && !power.error ? power.data : null;
  const [connect, setConnect] = useState<{ initial: CloudPoint[]; current?: CloudPoint[] }>();
  const ip = server.public_ip ?? server.report?.public_ip;
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between gap-3 px-4 py-4 sm:px-5">
        <div className="min-w-0 space-y-1">
          <div className="text-meta text-muted-foreground">公网 IPv4</div>
          <div className="font-mono text-lg font-semibold tracking-tight wrap-anywhere">{ip || "—"}</div>
          <div className="flex flex-wrap gap-x-3 gap-y-1 text-meta text-muted-foreground">
            {account && <span>云端 · {powerStatusLabel(power, vm)}</span>}
            <span>Agent · {server.online ? "在线" : "离线"}</span>
          </div>
          {power.error && <Retry {...power} />}
          <PowerActions
            server={server.name}
            vm={vm}
            onUpgrade={(granted) => setConnect({
              initial: addPoint(granted, "power", aliyunPoints),
              current: granted,
            })}
            onSettled={() => void power.refresh()}
          />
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
            <span className="truncate">{accountLabel(account, accounts.data)} · {vm ? formatGranted(vm.granted) : "权限待核对"}</span>
            <ChevronRightIcon className="size-3.5 shrink-0" />
          </Link>
        ) : accounts.data && (
          <Button variant="link" size="xs" onClick={() => setConnect({ initial: [] })}><ProviderIcon kind="aliyun" />阿里云 · 关联账号</Button>
        )}
      </div>
      {connect && (
        <AliyunDialog
          accountId={identity.account_id}
          server={server.name}
          existing={Boolean(account)}
          currentPoints={account ? (vm?.granted ?? connect.current) : undefined}
          initialPoints={connect.initial}
          permissionsError={power.error}
          onRetryPermissions={() => void power.refresh()}
          onClose={() => setConnect(undefined)}
          onConnected={() => { setConnect(undefined); accounts.refresh(); void power.refresh(); }}
        />
      )}
    </Card>
  );
}

type AccountCheck = { granted: CloudPoint[]; available?: CloudPoint[]; instances: number; servers: string[]; extra_policies?: string[] };

export function AliyunDetails({ account, refresh }: { account: AccountView; refresh: () => void }) {
  const { status } = useStatus();
  const [connect, setConnect] = useState<{
    initial: CloudPoint[];
    current?: CloudPoint[];
    allowUnknownReconnect?: boolean;
  }>();
  const check = useCloudQuery<AccountCheck>(`/api/accounts/${encodeURIComponent(account.name)}/check`);
  const servers = status?.servers.filter((s) => account.account_id && s.report?.aliyun?.account_id === account.account_id) ?? [];
  const server = check.data?.servers.find(Boolean)
    ?? servers.find((s) => s.report?.aliyun?.region === account.region)?.name ?? servers[0]?.name;
  const note = policyNote(check.data?.extra_policies);
  const certChanged = !check.data && isAliyunCertChanged(check.error);
  return (
    <>
      <Facts className="wrap-anywhere" items={[
        ["厂商", "阿里云"],
        ["账号 ID", <span className="font-mono text-xs">{account.account_id || "—"}</span>],
        ["地域", regionName(account.region)],
        ["权限", check.data ? formatGranted(check.data.granted) : "—"],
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
              <Button
                size="sm"
                variant="outline"
                disabled={!server || (!check.data && !certChanged)}
                onClick={() => {
                  if (check.data) {
                    setConnect({ initial: check.data.granted, current: check.data.granted });
                  } else if (certChanged) {
                    setConnect({ initial: [], allowUnknownReconnect: true });
                  }
                }}
              >
                {certChanged ? "重新运行授权命令" : "更改权限"}
              </Button>
            )}
          </div>
          {!check.loading && !server && <Notice>没有识别到该账号的阿里云服务器</Notice>}
        </TabsContent>
        <TabsContent value="firewall">
          <ServerFirewall
            key={account.updated_at}
            upgrade={(granted) => {
              const current = check.data?.granted ?? granted;
              setConnect({ initial: addPoint(current, "firewall", aliyunPoints), current });
            }}
            account={account.name}
            servers={servers.map((s) => s.name)}
          />
        </TabsContent>
      </Tabs>
      {connect && server && (
        <AliyunDialog
          accountId={account.account_id ?? undefined}
          server={server}
          existing
          currentPoints={check.data?.granted ?? connect.current}
          initialPoints={connect.initial}
          allowUnknownReconnect={connect.allowUnknownReconnect}
          permissionsError={check.error}
          onRetryPermissions={check.refresh}
          onClose={() => setConnect(undefined)}
          onConnected={() => { setConnect(undefined); refresh(); check.refresh(); }}
        />
      )}
    </>
  );
}
